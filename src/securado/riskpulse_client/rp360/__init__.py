"""RP360 (the RiskPulse SOC product) as the system of record (ADR-0031).

Only this package knows RP360 paths, fields and states.
"""

from securado.common.clock import Clock
from securado.common.errors import ConfigurationError
from securado.common.settings import RiskPulseMode, Settings
from securado.riskpulse_client.rp360.client import Rp360Client, Rp360Config
from securado.riskpulse_client.rp360.http import Rp360Http, make_http
from securado.riskpulse_client.rp360.riskpulse import Rp360RiskPulse

__all__ = [
    "Rp360Client",
    "Rp360Config",
    "Rp360Http",
    "Rp360RiskPulse",
    "rp360_client_from_settings",
]


def rp360_client_from_settings(settings: Settings) -> Rp360Client:
    if settings.riskpulse_mode is not RiskPulseMode.REAL or not settings.riskpulse_base_url:
        raise ConfigurationError("Settings must select riskpulse_mode=real with a base URL")
    token = settings.riskpulse_token.get_secret_value() if settings.riskpulse_token else None
    http = make_http(
        settings.riskpulse_base_url, timeout_seconds=settings.rp360_timeout_seconds, token=token
    )
    config = Rp360Config(tenant_id=settings.rp360_tenant_id, pipeline_id=settings.rp360_pipeline_id)
    return Rp360Client(http, config)


def rp360_riskpulse(client: Rp360Client, clock: Clock) -> Rp360RiskPulse:
    return Rp360RiskPulse(client, clock)
