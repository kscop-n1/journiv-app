"""Owner-bound personal access tokens for background integrations."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import JSON, Field, Index
from sqlmodel import Column as SQLModelColumn

from .base import BaseModel

JSONType = JSONB().with_variant(JSON, "sqlite")


class PersonalAccessToken(BaseModel, table=True):
    """A revocable token whose plaintext secret is never persisted."""

    __tablename__ = "personal_access_token"

    user_id: uuid.UUID = Field(
        sa_column=Column(ForeignKey("user.id", ondelete="CASCADE"), nullable=False)
    )
    journal_id: uuid.UUID = Field(
        sa_column=Column(ForeignKey("journal.id", ondelete="CASCADE"), nullable=False)
    )
    name: str = Field(sa_column=Column(String(120), nullable=False))
    token_digest: str = Field(sa_column=Column(String(64), nullable=False, unique=True))
    scopes: list[str] = Field(
        default_factory=list,
        sa_column=SQLModelColumn(JSONType, nullable=False),
    )
    expires_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )
    last_used_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )
    revoked_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )

    __table_args__ = (
        Index("idx_pat_user_revoked", "user_id", "revoked_at"),
        Index("idx_pat_journal", "journal_id"),
    )
