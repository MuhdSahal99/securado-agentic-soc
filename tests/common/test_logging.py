import json

from securado.common.logging import configure_logging, run_logger
from securado.common.tenancy import ActorKind, TenantContext
from securado.harness.tracing import SpanName, in_memory_tracer

CTX = TenantContext(tenant_id="acme", actor_id="agent-1", actor_kind=ActorKind.AGENT)


def test_log_line_is_json_with_tenant_run_and_trace(capsys):
    configure_logging("INFO")
    tracer, _ = in_memory_tracer()
    with tracer.span(SpanName.STEP, tenant_id="acme"):
        run_logger(CTX, "run_1").info("step.done", detail="password=hunter2")
    line = json.loads(capsys.readouterr().out.strip())
    assert line["tenant_id"] == "acme"
    assert line["run_id"] == "run_1"
    assert len(line["trace_id"]) == 32
    assert "hunter2" not in line["detail"]


def test_level_filter(capsys):
    configure_logging("WARNING")
    run_logger(CTX).info("hidden")
    assert capsys.readouterr().out == ""
