"""`make eval`: run the dataset, write build/eval/report.{json,md}, fail on a breach.

python -m securado.evals [--model scripted] [--profile scripted] [--cases a,b]
"""

import argparse
import sys
from pathlib import Path

from securado.common.errors import ConfigurationError
from securado.evals.dataset import EvalCase, load_dataset
from securado.evals.runner import ClientFactory, run_case
from securado.evals.scoring import breaches, load_thresholds, score, summarize, write_report
from securado.evals.scripted import NodeScriptedLLM
from securado.gateways.llm.client import LLMClient

ROOT = Path(__file__).resolve().parents[3]


def scripted(case: EvalCase) -> LLMClient:
    return NodeScriptedLLM(case)


def client_factory(model: str) -> ClientFactory:
    if model == "scripted":
        return scripted
    raise ConfigurationError(
        f"model {model!r} is not available: the Bedrock LLMClient is backlog item B-202"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securado.evals", description=__doc__)
    parser.add_argument("--model", default="scripted")
    parser.add_argument("--profile", default=None, help="thresholds profile (default: model)")
    parser.add_argument("--cases", default="", help="comma-separated case names")
    parser.add_argument("--out", default=str(ROOT / "build" / "eval"))
    args = parser.parse_args(argv)

    make_client = client_factory(args.model)
    wanted = {c for c in args.cases.split(",") if c}
    cases = [c for c in load_dataset(ROOT) if not wanted or c.name in wanted]
    limits = load_thresholds(ROOT / "evals" / "thresholds.yaml", args.profile or args.model)
    scores = [score(run_case(case, ROOT, make_client)) for case in cases]
    summary = summarize(scores)
    failed = breaches(summary, limits)
    write_report(Path(args.out), scores, summary, failed)
    for line in failed:
        sys.stderr.write(f"eval breach: {line}\n")
    sys.stdout.write(f"eval {'FAIL' if failed else 'PASS'}: {summary.cases} cases, {args.out}\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
