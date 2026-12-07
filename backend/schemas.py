"""Foundational Pydantic schemas for Schrödinger's Detector API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    """Health check response matching docs/api_contract.md."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    model_available: bool = False


class ErrorDetail(BaseModel):
    """Structured error payload for controlled API error responses."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str


class ErrorResponse(BaseModel):
    """Standard error wrapper matching docs/api_contract.md."""

    model_config = ConfigDict(extra="forbid")

    detail: ErrorDetail
