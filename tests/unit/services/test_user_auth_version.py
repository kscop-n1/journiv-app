"""Password rotation invalidates browser JWT versions without touching PATs."""

import pytest
from fastapi import HTTPException
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

import app.models  # noqa: F401
from app.api.dependencies import get_current_user
from app.api.v1.endpoints.auth import refresh_token
from app.core.security import (
    create_access_token,
    create_refresh_token,
    get_password_hash,
)
from app.models.user import User
from app.schemas.auth import TokenRefresh
from app.schemas.user import AdminUserUpdate, UserUpdate
from app.services.user_service import UserService


def _session() -> Session:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    SQLModel.metadata.create_all(engine)
    return Session(engine)


def test_self_password_change_increments_auth_version() -> None:
    with _session() as session:
        user = User(
            email="owner@example.test",
            password=get_password_hash("OldPassword1"),
            name="Owner",
        )
        session.add(user)
        session.commit()
        session.refresh(user)

        updated = UserService(session).update_user(
            str(user.id),
            UserUpdate(current_password="OldPassword1", new_password="NewPassword2"),
        )

        assert updated.auth_version == 1


def test_admin_password_change_increments_auth_version_but_email_only_does_not() -> None:
    with _session() as session:
        user = User(
            email="owner@example.test",
            password=get_password_hash("OldPassword1"),
            name="Owner",
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        service = UserService(session)

        email_only = service.update_user_as_admin(
            str(user.id), AdminUserUpdate(email="claimed@example.com")
        )
        assert email_only.auth_version == 0

        password_changed = service.update_user_as_admin(
            str(user.id), AdminUserUpdate(password="NewPassword2")
        )
        assert password_changed.auth_version == 1


@pytest.mark.asyncio
async def test_old_access_and_refresh_tokens_are_rejected_after_rotation() -> None:
    with _session() as session:
        user = User(
            email="owner@example.com",
            password=get_password_hash("OldPassword1"),
            name="Owner",
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        old_access = create_access_token(
            {"sub": str(user.id), "auth_version": user.auth_version}
        )
        old_refresh = create_refresh_token(
            {"sub": str(user.id), "auth_version": user.auth_version}
        )

        UserService(session).update_user_as_admin(
            str(user.id), AdminUserUpdate(password="NewPassword2")
        )

        with pytest.raises(HTTPException) as access_error:
            await get_current_user(token=old_access, session=session, cookie_token=None)
        assert access_error.value.status_code == 401

        with pytest.raises(HTTPException) as refresh_error:
            await refresh_token(TokenRefresh(refresh_token=old_refresh), session)
        assert refresh_error.value.status_code == 401
