"""Application configuration loaded from environment / .env.

All user-facing strings in this project are English; identifiers, comments
and logs stay English per project convention.
"""
from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = Field(alias="DATABASE_URL")
    cors_origins: str = Field(default="http://localhost:5173", alias="CORS_ORIGINS")

    scan_total_deadline_seconds: float = Field(default=60.0, alias="SCAN_TOTAL_DEADLINE_SECONDS")
    scan_per_request_timeout_seconds: float = Field(default=10.0, alias="SCAN_PER_REQUEST_TIMEOUT_SECONDS")
    scan_max_redirects: int = Field(default=5, alias="SCAN_MAX_REDIRECTS")
    scan_max_response_bytes: int = Field(default=2_097_152, alias="SCAN_MAX_RESPONSE_BYTES")
    rate_limit_burst_samples: int = Field(default=15, alias="RATE_LIMIT_BURST_SAMPLES")

    api_rate_limit_max: int = Field(default=10, alias="API_RATE_LIMIT_MAX")
    api_rate_limit_window_seconds: int = Field(default=3600, alias="API_RATE_LIMIT_WINDOW_SECONDS")

    # Number of trusted reverse proxies in front of the app. The client IP is
    # read this many hops from the RIGHT of X-Forwarded-For (each trusted proxy
    # appends the peer it saw), which a client cannot spoof. Defaults to 0
    # (fail-safe): trust only the socket peer, so a directly-exposed deployment
    # cannot have its per-IP rate limit bypassed via a spoofed X-Forwarded-For.
    # Set this to the real proxy count in deployments that sit behind a proxy.
    trusted_proxy_count: int = Field(default=0, alias="TRUSTED_PROXY_COUNT")

    allow_private_targets: bool = Field(default=False, alias="ALLOW_PRIVATE_TARGETS")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
