"""Creation, verification, and revocation of integration PATs."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime

from fastapi import HTTPException, status
from sqlmodel import Session, col, select

from app.core.config import settings
from app.core.time_utils import ensure_utc, utc_now
from app.models.journal import Journal
from app.models.personal_access_token import PersonalAccessToken
from app.models.user import User
from app.schemas.personal_access_token import DEFAULT_SYNC_SCOPES

ALLOWED_SCOPES = frozenset(DEFAULT_SYNC_SCOPES)
TOKEN_PREFIX = "jv_pat_"


@dataclass(frozen=True)
class PersonalAccessTokenContext:
    token: PersonalAccessToken
    user: User

    def require(self, scope: str) -> None:
        if scope not in self.token.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Personal access token lacks required scope: {scope}",
            )


class PersonalAccessTokenService:
    def __init__(self, session: Session) -> None:
        self._session = session

    @staticmethod
    def _digest(raw_token: str) -> str:
        return hmac.new(
            settings.secret_key.encode("utf-8"),
            raw_token.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def create(
        self,
        *,
        user_id: uuid.UUID,
        journal_id: uuid.UUID,
        name: str,
        scopes: list[str],
        expires_at: datetime | None,
    ) -> tuple[PersonalAccessToken, str]:
        requested = list(dict.fromkeys(scopes))
        unknown = sorted(set(requested) - ALLOWED_SCOPES)
        if unknown:
            raise HTTPException(status_code=422, detail={"unknown_scopes": unknown})
        if not requested:
            raise HTTPException(status_code=422, detail="At least one scope is required")

        journal = self._session.exec(
            select(Journal).where(Journal.id == journal_id, Journal.user_id == user_id)
        ).first()
        if journal is None:
            raise HTTPException(status_code=404, detail="Journal not found")

        normalized_expiry = ensure_utc(expires_at) if expires_at else None
        if normalized_expiry and normalized_expiry <= utc_now():
            raise HTTPException(status_code=422, detail="Token expiry must be in the future")

        token_id = uuid.uuid4()
        raw_token = f"{TOKEN_PREFIX}{token_id.hex}.{secrets.token_urlsafe(32)}"
        record = PersonalAccessToken(
            id=token_id,
            user_id=user_id,
            journal_id=journal_id,
            name=name,
            token_digest=self._digest(raw_token),
            scopes=requested,
            expires_at=normalized_expiry,
        )
        self._session.add(record)
        self._session.commit()
        self._session.refresh(record)
        return record, raw_token

    def list_for_user(self, user_id: uuid.UUID) -> list[PersonalAccessToken]:
        return list(
            self._session.exec(
                select(PersonalAccessToken)
                .where(PersonalAccessToken.user_id == user_id)
                .order_by(col(PersonalAccessToken.created_at).desc())
            )
        )

    def revoke(self, *, token_id: uuid.UUID, user_id: uuid.UUID) -> PersonalAccessToken:
        record = self._session.exec(
            select(PersonalAccessToken).where(
                PersonalAccessToken.id == token_id,
                PersonalAccessToken.user_id == user_id,
            )
        ).first()
        if record is None:
            raise HTTPException(status_code=404, detail="Personal access token not found")
        if record.revoked_at is None:
            record.revoked_at = utc_now()
            record.updated_at = utc_now()
            self._session.add(record)
            self._session.commit()
            self._session.refresh(record)
        return record

    def authenticate(self, raw_token: str) -> PersonalAccessTokenContext:
        credentials_error = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired personal access token",
            headers={"WWW-Authenticate": "Bearer"},
        )
        token_id = self._parse_id(raw_token)
        if token_id is None:
            raise credentials_error
        record = self._session.get(PersonalAccessToken, token_id)
        if record is None or not hmac.compare_digest(
            record.token_digest,
            self._digest(raw_token),
        ):
            raise credentials_error
        now = utc_now()
        if record.revoked_at is not None:
            raise credentials_error
        if record.expires_at is not None and ensure_utc(record.expires_at) <= now:
            raise credentials_error
        user = self._session.get(User, record.user_id)
        if user is None or not user.is_active:
            raise credentials_error
        record.last_used_at = now
        record.updated_at = now
        self._session.add(record)
        self._session.commit()
        self._session.refresh(record)
        return PersonalAccessTokenContext(token=record, user=user)

    @staticmethod
    def _parse_id(raw_token: str) -> uuid.UUID | None:
        if not raw_token.startswith(TOKEN_PREFIX):
            return None
        public_id, separator, secret = raw_token[len(TOKEN_PREFIX):].partition(".")
        if not separator or not secret:
            return None
        try:
            return uuid.UUID(hex=public_id)
        except ValueError:
            return None
