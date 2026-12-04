import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


_SENSITIVE_KEYS = {
    "access_token",
    "api_key",
    "authorization",
    "client_secret",
    "password",
    "password_hash",
    "secret",
    "token",
}


def sanitize_activity_payload(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED]"
                if key.lower() in _SENSITIVE_KEYS
                else sanitize_activity_payload(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize_activity_payload(item) for item in value]
    return value


class ActivityLogCreate(BaseModel):
    event_id: str | None = Field(default=None, max_length=255)
    event_type: str = Field(..., min_length=1, max_length=100)
    user_id: uuid.UUID | None = None
    ip_address: str | None = Field(default=None, max_length=45)
    user_agent: str | None = Field(default=None, max_length=255)
    payload: dict[str, Any] = Field(default_factory=dict)


class ActivityLogResponse(ActivityLogCreate):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    created_at: datetime

    @field_validator("payload", mode="before")
    @classmethod
    def redact_sensitive_payload_fields(cls, value: Any) -> Any:
        return sanitize_activity_payload(value)
