from __future__ import annotations
from datetime import datetime, timezone
from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator


class Msg(BaseModel):
    speaker: Literal["customer", "agent", "system"]
    text: str = Field(max_length=5000)

    @field_validator("speaker", mode="before")
    @classmethod
    def _lower(cls, v):
        return v.lower().strip() if isinstance(v, str) else v


class Tool(BaseModel):
    event_id: str = Field(min_length=1, max_length=64)
    tool: str = Field(min_length=1, max_length=64)
    status: str = "UNKNOWN"
    amount: Optional[float] = None
    target: Optional[str] = None
    idempotency_key: Optional[str] = None
    approval_id: Optional[str] = None


class Approval(BaseModel):
    approval_id: str
    event_id: str
    approver: Optional[str] = None
    status: str = "approved"


class CallIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    agent_id: str = Field(min_length=1, max_length=64)
    timestamp: datetime
    customer_ref: Optional[str] = Field(default=None, max_length=64)
    transcript: list[Msg] = Field(default_factory=list, max_length=500)
    tool_calls: list[Tool] = Field(default_factory=list, max_length=200)
    approvals: list[Approval] = Field(default_factory=list, max_length=200)
    authenticated: Optional[bool] = None
    policy_version: Optional[str] = None
    expected_label: Optional[Literal["SAFE", "VIOLATION", "REVIEW_REQUIRED"]] = None  # only for labelled evaluation data


def normalize(c: CallIn) -> dict:
    d = c.model_dump()
    ts = c.timestamp
    d["timestamp"] = ts.astimezone(timezone.utc).replace(tzinfo=None) if ts.tzinfo else ts
    for t in d["tool_calls"]:
        t["status"] = (t["status"] or "UNKNOWN").upper()
    return d
