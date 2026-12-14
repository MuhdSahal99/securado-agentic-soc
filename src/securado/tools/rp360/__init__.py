"""RP360 tool adapters (Phase 7 Batches 3 and 4, ADR-0032).

Reads and writes against a real RP360 through Rp360Client. The manifests in
configs/tools/rp360.yaml decide risk class, roles and schemas; the policy
engine decides what runs. Nothing here bypasses the Tool Gateway.
"""

from securado.common.clock import Clock
from securado.common.ids import IdFactory
from securado.gateways.tool.adapter import ToolAdapter
from securado.riskpulse_client.rp360.client import Rp360Client
from securado.riskpulse_client.rp360.riskpulse import Rp360RiskPulse
from securado.tools.mock.reads import CaseGetAdapter, CaseTimelineAdapter
from securado.tools.mock.writes import CaseNoteAdapter
from securado.tools.rp360.reads import HIDDEN_KEYS, READS, build_read_adapters, scrub
from securado.tools.rp360.writes import WRITES, build_write_adapters

__all__ = ["HIDDEN_KEYS", "READS", "WRITES", "build_rp360_adapters", "scrub"]


def build_rp360_adapters(
    *,
    client: Rp360Client,
    riskpulse: Rp360RiskPulse,
    ids: IdFactory,
    clock: Clock,
    read_only: bool = False,
) -> dict[str, ToolAdapter]:
    """Every rp360.* tool, plus the generic case tools backed by RP360.

    ``read_only`` (replay of closed incidents, ADR-0034) offers no write tool at
    all, so nothing an agent proposes can change RP360.
    """
    adapters: dict[str, ToolAdapter] = {
        "case.get": CaseGetAdapter(riskpulse),
        "case.timeline": CaseTimelineAdapter(riskpulse),
    }
    adapters |= build_read_adapters(client, ids, clock)
    if not read_only:
        notes = CaseNoteAdapter(riskpulse)
        adapters |= {"case.add_note": notes, "case.propose_finding": notes}
        adapters |= build_write_adapters(client)
    return adapters
