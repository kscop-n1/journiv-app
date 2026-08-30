"""Unit coverage for owner-bound Journiv personal access tokens."""
from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi import HTTPException
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

import app.models  # noqa: F401 - register every SQLModel table
from app.core.time_utils import utc_now
from app.models.journal import Journal
from app.models.user import User
from app.services.personal_access_token_service import PersonalAccessTokenService


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "app.services.personal_access_token_service.settings.secret_key",
        "test-pat-secret-key-that-is-long-enough",
    )
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    SQLModel.metadata.create_all(engine)
    with Session(engine) as db:
        yield db


def _owner_and_journal(session: Session, suffix: str = "one") -> tuple[User, Journal]:
    user = User(
        email=f"{suffix}@example.test",
        password="hashed-password-placeholder",
        name=f"Owner {suffix}",
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    journal = Journal(title="Voice Diary", user_id=user.id)
    session.add(journal)
    session.commit()
    session.refresh(journal)
    return user, journal


def test_pat_survives_password_change_and_plaintext_is_not_stored(session: Session) -> None:
    owner, journal = _owner_and_journal(session)
    service = PersonalAccessTokenService(session)
    record, raw_token = service.create(
        user_id=owner.id,
        journal_id=journal.id,
        name="Voice Diary",
        scopes=["journals:read", "entries:write"],
        expires_at=None,
    )

    assert raw_token.startswith(f"jv_pat_{record.id.hex}.")
    assert raw_token != record.token_digest
    assert raw_token not in repr(record)
    assert service.authenticate(raw_token).user.id == owner.id

    owner.password = "a-different-password-hash"
    session.add(owner)
    session.commit()

    context = service.authenticate(raw_token)
    assert context.token.journal_id == journal.id
    assert context.token.last_used_at is not None

    owner.auth_version += 1
    session.add(owner)
    session.commit()
    assert service.authenticate(raw_token).user.id == owner.id


def test_pat_is_owner_bound_scoped_and_revocable(session: Session) -> None:
    owner, journal = _owner_and_journal(session, "owner")
    other, other_journal = _owner_and_journal(session, "other")
    service = PersonalAccessTokenService(session)

    with pytest.raises(HTTPException) as wrong_owner:
        service.create(
            user_id=owner.id,
            journal_id=other_journal.id,
            name="Wrong journal",
            scopes=["entries:read"],
            expires_at=None,
        )
    assert wrong_owner.value.status_code == 404

    record, raw_token = service.create(
        user_id=owner.id,
        journal_id=journal.id,
        name="Voice Diary",
        scopes=["entries:read"],
        expires_at=None,
    )
    context = service.authenticate(raw_token)
    context.require("entries:read")
    with pytest.raises(HTTPException) as missing_scope:
        context.require("entries:write")
    assert missing_scope.value.status_code == 403

    with pytest.raises(HTTPException) as foreign_revoke:
        service.revoke(token_id=record.id, user_id=other.id)
    assert foreign_revoke.value.status_code == 404

    service.revoke(token_id=record.id, user_id=owner.id)
    with pytest.raises(HTTPException) as rejected:
        service.authenticate(raw_token)
    assert rejected.value.status_code == 401


def test_expired_and_unknown_scopes_are_rejected(session: Session) -> None:
    owner, journal = _owner_and_journal(session)
    service = PersonalAccessTokenService(session)

    with pytest.raises(HTTPException) as expired:
        service.create(
            user_id=owner.id,
            journal_id=journal.id,
            name="Expired",
            scopes=["entries:read"],
            expires_at=utc_now() - timedelta(seconds=1),
        )
    assert expired.value.status_code == 422

    with pytest.raises(HTTPException) as unknown:
        service.create(
            user_id=owner.id,
            journal_id=journal.id,
            name="Too broad",
            scopes=["admin:*"],
            expires_at=None,
        )
    assert unknown.value.status_code == 422
