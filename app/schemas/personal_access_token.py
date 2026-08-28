"""Schemas for Journiv personal access tokens."""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

DEFAULT_SYNC_SCOPES = [
    "journals:read",
    "entries:read",
    "entries:write",
    "entries:delete",
    "moments:read",
    "moments:write",
    "tags:read",
    "tags:write",
]


class PersonalAccessTokenCreate(BaseModel):
    name: str = Field(default="Voice Diary", min_length=1, max_length=120)
    journal_id: uuid.UUID
    scopes: list[str] = Field(default_factory=lambda: list(DEFAULT_SYNC_SCOPES))
    expires_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return value.strip()


class PersonalAccessTokenMetadata(BaseModel):
    id: uuid.UUID
    name: str
    user_id: uuid.UUID
    journal_id: uuid.UUID
    scopes: list[str]
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None

    model_config = {"from_attributes": True}


class PersonalAccessTokenCreated(PersonalAccessTokenMetadata):
    token: str = Field(description="Shown once. Store it securely.")


class IntegrationIdentity(BaseModel):
    user_id: uuid.UUID
    email: str
    name: str
    journal_id: uuid.UUID
    scopes: list[str]
    expires_at: datetime | None
