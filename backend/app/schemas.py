"""Request/response schemas."""
from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class ScanRequest(BaseModel):
    url: str = Field(..., max_length=2048)
    jwt_token: str | None = Field(default=None, max_length=8192)
    consent: bool = Field(default=False)

    @field_validator("url")
    @classmethod
    def _normalize_url(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Please enter a URL.")
        if not v.startswith(("http://", "https://")):
            v = "https://" + v
        return v

    @field_validator("consent")
    @classmethod
    def _require_consent(cls, v: bool) -> bool:
        if not v:
            raise ValueError("You must confirm that you are authorized to scan this URL.")
        return v


class OpenApiScanRequest(BaseModel):
    spec_url: str | None = Field(default=None, max_length=2048)
    spec_text: str | None = Field(default=None, max_length=2_000_000)
    jwt_token: str | None = Field(default=None, max_length=8192)
    consent: bool = Field(default=False)

    @field_validator("consent")
    @classmethod
    def _require_consent(cls, v: bool) -> bool:
        if not v:
            raise ValueError("You must confirm that you are authorized to scan these endpoints.")
        return v

    def resolved_spec_url(self) -> str | None:
        if not self.spec_url:
            return None
        v = self.spec_url.strip()
        if v and not v.startswith(("http://", "https://")):
            v = "https://" + v
        return v
