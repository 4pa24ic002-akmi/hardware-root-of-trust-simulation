"""Validated request models for the dashboard API."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

DEVICE_ID_PATTERN = r"^SIM-DEV-[0-9a-f]{16}$"
PACKAGE_ID_PATTERN = r"^[A-Za-z0-9_-]+$"


class StrictModel(BaseModel):
    """Reject unknown fields so malformed requests fail clearly."""

    model_config = ConfigDict(extra="forbid")


class RegisterRequest(StrictModel):
    device_id: str | None = Field(
        default=None, pattern=DEVICE_ID_PATTERN, max_length=24
    )


class AuthRequest(StrictModel):
    device_id: str | None = Field(
        default=None, pattern=DEVICE_ID_PATTERN, max_length=24
    )


class PackageRequest(StrictModel):
    package_id: str = Field(
        ..., min_length=1, max_length=64, pattern=PACKAGE_ID_PATTERN
    )


class InstallRequest(PackageRequest):
    health_check_ok: bool = True
