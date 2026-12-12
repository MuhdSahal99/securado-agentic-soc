"""Runtime settings, read from SECURADO_* environment variables only.

Oman data residency: the Bedrock region is pinned and cross-region inference
profiles (model ids such as ``us.anthropic...``) are rejected unless explicitly
allowed.
"""

import re
from enum import StrEnum
from typing import Literal, Self

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
_CROSS_REGION_PREFIXES = ("global.", "us.", "us-gov.", "eu.", "apac.", "jp.", "au.", "ca.")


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
    llm_capture_full_prompts: bool = False

    # Tracing (ADR-0006): OpenTelemetry, exported over OTLP/HTTP to Langfuse.
    otel_exporter: TraceExporter = TraceExporter.NONE
    otel_service_name: str = "securado-agentic"
    otel_endpoint: str | None = None
    langfuse_public_key: str | None = None
    langfuse_secret_key: SecretStr | None = None

    riskpulse_mode: RiskPulseMode = RiskPulseMode.MOCK
    riskpulse_base_url: str | None = None
    riskpulse_token: SecretStr | None = None

    @field_validator(
        "database_url",
        "redis_url",
        "bedrock_region",
        "bedrock_model_id",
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
            self.riskpulse_base_url and self.riskpulse_token
        ):
            raise ValueError("riskpulse_mode=real needs riskpulse_base_url and riskpulse_token")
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
        if not self.bedrock_allow_cross_region and self.bedrock_model_id.startswith(
            _CROSS_REGION_PREFIXES
        ):
            raise ValueError(
                "bedrock_model_id is a cross-region inference profile; "
                "set bedrock_allow_cross_region=true only if compliance approves"
            )


def load_settings() -> Settings:
    return Settings()
