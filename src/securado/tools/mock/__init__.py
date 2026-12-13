"""Mock tool adapters for every manifest in configs/tools (Phase 3 batch 3).

They plug into the real RegistryToolGateway, so tests and local runs go
through the same checks as production. Nothing here bypasses the gateway.
"""

from securado.common.clock import Clock
from securado.common.ids import IdFactory
from securado.gateways.tool.adapter import ToolAdapter
from securado.riskpulse_client.interface import RiskPulseClient
from securado.tools.mock.fixtures import KEY_FIELDS, MockFixtures, load_fixtures
from securado.tools.mock.reads import CaseGetAdapter, CaseTimelineAdapter, FixtureReadAdapter
from securado.tools.mock.writes import (
    CaseNoteAdapter,
    MockActionBackend,
    RecordingWriteAdapter,
    VerifyOutcomeAdapter,
)

__all__ = ["MockActionBackend", "MockFixtures", "build_mock_adapters", "load_fixtures"]


def build_mock_adapters(
    *,
    fixtures: MockFixtures,
    riskpulse: RiskPulseClient,
    backend: MockActionBackend,
    ids: IdFactory,
    clock: Clock,
) -> dict[str, ToolAdapter]:
    reads = FixtureReadAdapter(fixtures, ids, clock)
    actions = RecordingWriteAdapter(backend)
    notes = CaseNoteAdapter(riskpulse)
    adapters: dict[str, ToolAdapter] = dict.fromkeys(KEY_FIELDS, reads)
    adapters |= {
        "case.get": CaseGetAdapter(riskpulse),
        "case.timeline": CaseTimelineAdapter(riskpulse),
        "case.add_note": notes,
        "case.propose_finding": notes,
        "response.verify_outcome": VerifyOutcomeAdapter(backend),
        "response.disable_account": actions,
        "response.block_indicator": actions,
        "response.isolate_host": actions,
        "ticket.create": RecordingWriteAdapter(backend, lambda _c, ref: {"ticket_id": ref}),
        "notify.send": RecordingWriteAdapter(backend, lambda _c, _r: {"delivered": True}),
    }
    return adapters
