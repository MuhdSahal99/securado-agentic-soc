"""Run the agents against a real RP360 on this machine (Phase 7 Batch 6, ADR-0034).

    python -m securado.runtime.rp360_cli run --limit 3 --approver "your name"
    python -m securado.runtime.rp360_cli replay --limit 50
    python -m securado.runtime.rp360_cli check

``run`` pulls unowned incidents from RP360's queue and works them end to end.
When an agent proposes a verdict (or an escalation or a response action), the
command shows it and asks you, the SOC L2 approver, to approve or reject it.
Without --approver nothing is approved and the runs stay parked.

``replay`` works closed incidents read-only and scores the agents' verdicts
against how the analyst closed them (build/rp360-replay/report.json).

``check`` sends one short request to Claude on Bedrock and prints the exact
error when it fails (access, model id, region, credentials). Run it first when
every run escalates or abstains.

Settings come from the environment (.env.example): RP360 at
SECURADO_RISKPULSE_BASE_URL with SECURADO_RISKPULSE_MODE=real, and Claude
Sonnet on Bedrock (SECURADO_LLM_PROVIDER=bedrock and AWS credentials).
State is in memory: a run parked at the end of the command is not resumed.
"""

import argparse
import asyncio
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TextIO

from securado.common.clock import SystemClock
from securado.common.errors import SecuradoError
from securado.common.ids import UlidFactory
from securado.common.settings import Settings, load_settings
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import Vote
from securado.gateways.llm.client import LLMClient, LLMRequest, Message, MessageRole, ModelTier
from securado.gateways.llm.config import LLMGatewayConfig
from securado.harness.tracing import build_tracer_provider, run_tracer
from securado.orchestrator.rp360_intake import Rp360Poller
from securado.riskpulse_client.rp360 import Rp360Client, rp360_client_from_settings
from securado.runtime.local import LocalOptions, LocalStack, build_local_stack
from securado.runtime.worker import RUNS_PER_INCIDENT

ROOT = Path(__file__).resolve().parents[3]
APPROVER_GROUP = "soc-l2"
MAX_REVIEW_ROUNDS = 10

Ask = Callable[[str], str]


def system_ctx(tenant_id: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant_id,
        actor_id="rp360-cli",
        actor_kind=ActorKind.SYSTEM,
        scopes=frozenset({"incidents:create", "runs:read", "approvals:read"}),
    )


def approver_ctx(tenant_id: str, name: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant_id,
        actor_id=f"human:{name}",
        actor_kind=ActorKind.HUMAN,
        scopes=frozenset({"approvals:read", "approvals:decide", f"approver:{APPROVER_GROUP}"}),
    )


def review(
    stack: LocalStack, ctx: TenantContext, approver: TenantContext | None, ask: Ask, out: TextIO
) -> int:
    """Show each open approval and record the person's answer. Returns decisions made."""
    decided = 0
    for request in stack.approvals.list_open(ctx):
        out.write(
            f"\nApproval {request.id} ({request.approver_group}, run {request.run_id})\n"
            f"  action:    {request.action_summary}\n"
            f"  rationale: {request.rationale}\n"
        )
        if approver is None or request.approver_group != APPROVER_GROUP:
            out.write("  left open (no --approver for this group)\n")
            continue
        answer = ask("  approve? [y]es / [n]o / anything else to skip: ").strip().lower()
        vote = {"y": Vote.APPROVE, "yes": Vote.APPROVE, "n": Vote.REJECT, "no": Vote.REJECT}
        if answer in vote:
            stack.approvals.decide(approver, request.id, vote[answer])
            decided += 1
    return decided


def build_stack(
    client: LLMClient,
    llm_config: LLMGatewayConfig,
    rp360: Rp360Client,
    settings: Settings,
    *,
    read_only: bool,
) -> LocalStack:
    return build_local_stack(
        ROOT,
        client=client,
        ids=UlidFactory(),
        clock=SystemClock(),
        tracer=run_tracer(build_tracer_provider(settings)),
        sleep=asyncio.sleep,
        options=LocalOptions(llm_config=llm_config, rp360=rp360, rp360_read_only=read_only),
    )


async def run_live(
    stack: LocalStack,
    rp360: Rp360Client,
    *,
    limit: int,
    approver: str | None,
    ask: Ask,
    out: TextIO,
) -> int:
    ctx = system_ctx(rp360.config.tenant_id)
    person = approver_ctx(rp360.config.tenant_id, approver) if approver else None
    report = await Rp360Poller(rp360, stack.intake).poll(ctx, limit=limit)
    for failure in report.failed:
        out.write(f"intake failed for {failure.incident_id}: {failure.error}\n")
    max_runs = RUNS_PER_INCIDENT * max(len(report.received), 1)
    for _ in range(MAX_REVIEW_ROUNDS):
        await stack.worker("rp360-cli").run_until_idle(max_runs=max_runs)
        if review(stack, ctx, person, ask, out) == 0:
            break
    for view in report.received:
        final = stack.intake.orchestration(ctx, view.run_id)
        verdict = final.verdict.verdict if final.verdict else None
        out.write(
            json.dumps(
                {
                    "incident_id": final.incident_id,
                    "run_id": final.run_id,
                    "state": final.state.value,
                    "outcome": final.outcome,
                    "verdict": verdict,
                    "reason": final.state_reason,
                    "cost_usd": final.cost_usd,
                },
                default=str,
            )
            + "\n"
        )
    return 1 if report.failed else 0


def bedrock(settings: Settings) -> tuple[LLMClient, LLMGatewayConfig]:
    # Imported here: the bedrock extra is optional (uv sync --extra bedrock).
    from securado.gateways.llm.bedrock import (  # noqa: PLC0415
        bedrock_client_from_settings,
        bedrock_llm_config,
    )

    return bedrock_client_from_settings(settings), bedrock_llm_config(settings, ROOT / "configs")


async def bedrock_check(client: LLMClient, llm_config: LLMGatewayConfig, out: TextIO) -> int:
    """One short request straight to the Bedrock client, without the gateway's
    retries, printing the provider's own error message when it fails."""
    model = llm_config.tiers[ModelTier.STANDARD].primary
    region = getattr(client, "region", "?")
    out.write(f"Bedrock check: model {model} in {region}\n")
    request = LLMRequest(
        tenant_id="rp360-check",
        model=model,
        system="You are a connectivity check.",
        messages=(Message(role=MessageRole.USER, content="Reply with the word OK."),),
        max_tokens=64,
    )
    try:
        response = await client.complete(request)
    except SecuradoError as exc:
        cause = exc.__cause__
        out.write(f"FAILED: {exc.code}: {exc}\n")
        if cause is not None:
            status = getattr(cause, "status_code", None)
            out.write(f"  provider error: {type(cause).__name__}")
            out.write(f" (HTTP {status})\n" if status else "\n")
            out.write(f"  message: {str(cause)[:1000]}\n")
        return 1
    out.write(f"OK: stop_reason={response.stop_reason.value} reply={response.content[:200]!r}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="securado.runtime.rp360_cli",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="work unowned RP360 incidents end to end")
    run.add_argument("--limit", type=int, default=3)
    run.add_argument("--approver", default=None, help="your name, as the SOC L2 approver")
    rep = sub.add_parser("replay", help="score the agents on closed RP360 incidents")
    rep.add_argument("--limit", type=int, default=20)
    rep.add_argument("--out", default=str(ROOT / "build" / "rp360-replay"))
    sub.add_parser("check", help="send one request to Claude on Bedrock and show any error")
    args = parser.parse_args(argv)

    settings = load_settings()
    client, llm_config = bedrock(settings)
    if args.command == "check":
        return asyncio.run(bedrock_check(client, llm_config, sys.stdout))
    rp360 = rp360_client_from_settings(settings)
    if args.command == "run":
        stack = build_stack(client, llm_config, rp360, settings, read_only=False)
        return asyncio.run(
            run_live(
                stack, rp360, limit=args.limit, approver=args.approver, ask=input, out=sys.stdout
            )
        )
    # Imported here: replay scoring is not needed for live runs.
    from securado.evals.rp360_replay import replay, write_report  # noqa: PLC0415

    stack = build_stack(client, llm_config, rp360, settings, read_only=True)
    items = asyncio.run(replay(stack, rp360, system_ctx(rp360.config.tenant_id), limit=args.limit))
    summary = write_report(Path(args.out), items)
    sys.stdout.write(json.dumps(summary.__dict__, default=str) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
