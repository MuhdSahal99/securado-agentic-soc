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


US_EAST = {**BEDROCK, "bedrock_region": "us-east-1"}


def test_cross_region_profile_blocked_unless_allowed():
    profile = {**US_EAST, "bedrock_model_id": "us.anthropic.claude-sonnet-5-5"}
    with pytest.raises(ValidationError, match="cross-region"):
        Settings(**profile)
    allowed = Settings(**profile, bedrock_allow_cross_region=True)
    assert allowed.allowed_geo_prefix == "us."


@pytest.mark.parametrize(
    "model_id", ["global.anthropic.claude-sonnet-5-5", "eu.anthropic.claude-sonnet-5-5"]
)
def test_only_the_regions_own_geography_is_ever_allowed(model_id):
    with pytest.raises(ValidationError, match="cross-region"):
        Settings(**{**US_EAST, "bedrock_model_id": model_id}, bedrock_allow_cross_region=True)


def test_cross_region_needs_a_known_geography():
    with pytest.raises(ValidationError, match="geography"):
        Settings(**BEDROCK, bedrock_allow_cross_region=True)


def test_in_region_model_has_no_geo_prefix():
    assert Settings(**US_EAST).allowed_geo_prefix is None


def test_riskpulse_real_needs_url():
    with pytest.raises(ValidationError, match="riskpulse"):
        Settings(riskpulse_mode="real")
    with pytest.raises(ValidationError, match="riskpulse"):
        Settings(riskpulse_mode="real", riskpulse_base_url="ftp://rp360")


def test_rp360_standalone_needs_no_token():
    s = Settings(riskpulse_mode="real", riskpulse_base_url="http://127.0.0.1:8080/rp360/api/v1")
    assert s.riskpulse_token is None
    assert s.rp360_pipeline_id == "securado"


def test_prod_rejects_fake_llm():
    with pytest.raises(ValidationError, match="prod"):
        Settings(env="prod")


def test_secrets_hidden_in_repr():
    s = Settings(riskpulse_token="s3cr3t-value")  # noqa: S106 (fake value)
    assert "s3cr3t-value" not in repr(s)
