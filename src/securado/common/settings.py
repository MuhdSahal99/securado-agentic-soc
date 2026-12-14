"""Runtime settings, read from SECURADO_* environment variables only.

Oman data residency: the Bedrock region is pinned and cross-region inference
profiles (model ids such as ``us.anthropic...``) are rejected unless explicitly
allowed. When allowed (ADR-0030), only the geography profile of the pinned
region is accepted (``us.`` for ``us-east-1``); ``global.`` never is.
"""

import re
from enum import StrEnum
from typing import Literal, Self

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
CROSS_REGION_PREFIXES = ("global.", "us.", "us-gov.", "eu.", "apac.", "jp.", "au.", "ca.")
_GEO_BY_REGION_PREFIX = {"us-gov": "us-gov.", "us": "us.", "eu": "eu.", "ca": "ca."}


def geo_prefix_for_region(region: str) -> str | None:
    """The geography inference-profile prefix that stays in ``region``'s geography."""
    for start, prefix in _GEO_BY_REGION_PREFIX.items():
        if region.startswith(f"{start}-"):
            return prefix
    return None


def model_id_allowed(model_id: str, allowed_geo_prefix: str | None) -> bool:
    """In-region ids always; one geography profile if allowed; ``global.`` never."""
    if not model_id.startswith(CROSS_REGION_PREFIXES):
        return True
    return allowed_geo_prefix is not None and model_id.startswith(allowed_geo_prefix)


class Environment(StrEnum):
    DEV = "dev"
    TEST = "test"
    STAGING = "staging"
    PROD = "prod"


class LLMProvider(StrEnum):
    FAKE = "fake"
    BEDROCK = "bedrock"


class RiskPulseMode(StrEnum):
    MOCK = "mock"
    REAL = "real"


class TraceExporter(StrEnum):
    NONE = "none"
    OTLP = "otlp"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECURADO_", extra="ignore", frozen=True)

    env: Environment = Environment.DEV
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    database_url: SecretStr | None = None
    redis_url: SecretStr | None = None

    llm_provider: LLMProvider = LLMProvider.FAKE
    bedrock_region: str | None = None
    bedrock_model_id: str | None = None
    bedrock_allow_cross_region: bool = False
    """Allow the geography profile of bedrock_region (ADR-0030). Never global."""
    bedrock_effort: Literal["low", "medium", "high"] = "medium"
    aws_profile: str | None = None
    """Optional named AWS profile; otherwise the standard AWS credential chain."""
    llm_capture_full_prompts: bool = False

    # Tracing (ADR-0006): OpenTelemetry, exported over OTLP/HTTP to Langfuse.
    otel_exporter: TraceExporter = TraceExporter.NONE
    otel_service_name: str = "securado-agentic"
    otel_endpoint: str | None = None
    langfuse_public_key: str | None = None
    langfuse_secret_key: SecretStr | None = None

    riskpulse_mode: RiskPulseMode = RiskPulseMode.MOCK
    riskpulse_base_url: str | None = None
    """RP360 API root, e.g. http://127.0.0.1:8080/rp360/api/v1 (ADR-0031)."""
    riskpulse_token: SecretStr | None = None
    """Bearer token. The RP360 standalone bundle has no auth, so it is optional."""
    rp360_pipeline_id: str = "securado"
    """The RP360 tenant (pipeline_id) that our tenant maps to."""
    rp360_tenant_id: str = "securado"
    """Our tenant_id for that pipeline. Calls for any other tenant are refused."""
    rp360_timeout_seconds: float = 20.0

    @field_validator(
        "database_url",
        "redis_url",
        "bedrock_region",
        "bedrock_model_id",
        "aws_profile",
        "riskpulse_base_url",
        "riskpulse_token",
        "otel_endpoint",
        "langfuse_public_key",
        "langfuse_secret_key",
        mode="before",
    )
    @classmethod
    def _blank_is_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if self.llm_provider is LLMProvider.BEDROCK:
            self._check_bedrock()
        if self.riskpulse_mode is RiskPulseMode.REAL and not (
            self.riskpulse_base_url and self.riskpulse_base_url.startswith(("http://", "https://"))
        ):
            raise ValueError("riskpulse_mode=real needs an http(s) riskpulse_base_url")
        if self.otel_exporter is TraceExporter.OTLP:
            self._check_otlp()
        if self.env is Environment.PROD and self.llm_provider is LLMProvider.FAKE:
            raise ValueError("env=prod cannot use the fake LLM provider")
        return self

    def _check_otlp(self) -> None:
        if not self.otel_endpoint or not self.otel_endpoint.startswith(("http://", "https://")):
            raise ValueError("otel_exporter=otlp needs an http(s) otel_endpoint")
        if bool(self.langfuse_public_key) != bool(self.langfuse_secret_key):
            raise ValueError("set both langfuse_public_key and langfuse_secret_key, or neither")

    def _check_bedrock(self) -> None:
        if not self.bedrock_region or not _REGION_RE.match(self.bedrock_region):
            raise ValueError("llm_provider=bedrock needs a valid bedrock_region, e.g. us-east-1")
        if not self.bedrock_model_id:
            raise ValueError("llm_provider=bedrock needs bedrock_model_id")
        if self.bedrock_allow_cross_region and self.allowed_geo_prefix is None:
            raise ValueError(f"no geography inference profile for region {self.bedrock_region}")
        if not model_id_allowed(self.bedrock_model_id, self.allowed_geo_prefix):
            raise ValueError(
                "bedrock_model_id is a cross-region inference profile outside the allowed "
                "geography; set bedrock_allow_cross_region=true only if compliance approves, "
                "and global profiles are never allowed"
            )

    @property
    def allowed_geo_prefix(self) -> str | None:
        """The one cross-region prefix allowed, or None (in-region only)."""
        if not self.bedrock_allow_cross_region or not self.bedrock_region:
            return None
        return geo_prefix_for_region(self.bedrock_region)


def load_settings() -> Settings:
    return Settings()
