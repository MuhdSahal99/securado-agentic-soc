import pytest
from pydantic import ValidationError

from securado.common.settings import LLMProvider, Settings, load_settings

BEDROCK = {
    "llm_provider": "bedrock",
    "bedrock_region": "me-central-1",
    "bedrock_model_id": "anthropic.claude-sonnet-x",
}


def test_defaults_are_safe(monkeypatch):
    for var in ("SECURADO_LLM_PROVIDER", "SECURADO_ENV", "SECURADO_RISKPULSE_MODE"):
        monkeypatch.delenv(var, raising=False)
    s = load_settings()
    assert s.llm_provider is LLMProvider.FAKE
    assert not s.bedrock_allow_cross_region
    assert not s.llm_capture_full_prompts


def test_reads_env_and_blank_is_none(monkeypatch):
    monkeypatch.setenv("SECURADO_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("SECURADO_BEDROCK_REGION", "")
    s = Settings()
    assert s.log_level == "DEBUG"
    assert s.bedrock_region is None


def test_bedrock_pinned_region_ok():
    assert Settings(**BEDROCK).bedrock_region == "me-central-1"


@pytest.mark.parametrize(
    "override",
    [{"bedrock_region": None}, {"bedrock_region": "oman"}, {"bedrock_model_id": None}],
)
def test_bedrock_requires_region_and_model(override):
    with pytest.raises(ValidationError):
        Settings(**{**BEDROCK, **override})


def test_cross_region_profile_blocked_unless_allowed():
    profile = {**BEDROCK, "bedrock_model_id": "global.anthropic.claude-sonnet-x"}
    with pytest.raises(ValidationError, match="cross-region"):
        Settings(**profile)
    assert Settings(**profile, bedrock_allow_cross_region=True).bedrock_allow_cross_region


def test_riskpulse_real_needs_url_and_token():
    with pytest.raises(ValidationError, match="riskpulse"):
        Settings(riskpulse_mode="real")


def test_prod_rejects_fake_llm():
    with pytest.raises(ValidationError, match="prod"):
        Settings(env="prod")


def test_secrets_hidden_in_repr():
    s = Settings(riskpulse_token="s3cr3t-value")  # noqa: S106 (fake value)
    assert "s3cr3t-value" not in repr(s)
