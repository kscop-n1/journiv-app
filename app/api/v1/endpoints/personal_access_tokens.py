"""Personal access token management and journal-scoped integration API."""
from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session, select

from app.api.dependencies import get_current_user
from app.api.v1.endpoints import entries, moments
from app.core.database import get_session
from app.models.entry import Entry
from app.models.journal import Journal
from app.models.user import User
from app.schemas.entry import EntryResponse, EntryUpdate
from app.schemas.journal import JournalResponse
from app.schemas.moment import MomentCreate, MomentResponse, MomentUpdate
from app.schemas.personal_access_token import (
    IntegrationIdentity,
    PersonalAccessTokenCreate,
    PersonalAccessTokenCreated,
    PersonalAccessTokenMetadata,
)
from app.schemas.tag import TagResponse
from app.services.personal_access_token_service import (
    PersonalAccessTokenContext,
    PersonalAccessTokenService,
)

management_router = APIRouter(prefix="/personal-access-tokens", tags=["personal-access-tokens"])
integration_router = APIRouter(prefix="/integration", tags=["integration-api"])
bearer = HTTPBearer(auto_error=False)


def _metadata(record) -> PersonalAccessTokenMetadata:
    return PersonalAccessTokenMetadata.model_validate(record)


async def get_pat_context(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    session: Annotated[Session, Depends(get_session)],
) -> PersonalAccessTokenContext:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Personal access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return PersonalAccessTokenService(session).authenticate(credentials.credentials)


@management_router.post("", response_model=PersonalAccessTokenCreated, status_code=201)
async def create_personal_access_token(
    request: PersonalAccessTokenCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> PersonalAccessTokenCreated:
    record, raw_token = PersonalAccessTokenService(session).create(
        user_id=current_user.id,
        journal_id=request.journal_id,
        name=request.name,
        scopes=request.scopes,
        expires_at=request.expires_at,
    )
    return PersonalAccessTokenCreated(token=raw_token, **_metadata(record).model_dump())


@management_router.get("", response_model=list[PersonalAccessTokenMetadata])
async def list_personal_access_tokens(
    current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> list[PersonalAccessTokenMetadata]:
    return [_metadata(item) for item in PersonalAccessTokenService(session).list_for_user(current_user.id)]


@management_router.delete("/{token_id}", response_model=PersonalAccessTokenMetadata)
async def revoke_personal_access_token(
    token_id: uuid.UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> PersonalAccessTokenMetadata:
    return _metadata(
        PersonalAccessTokenService(session).revoke(token_id=token_id, user_id=current_user.id)
    )


def _require_bound_journal(context: PersonalAccessTokenContext, journal_id: uuid.UUID) -> None:
    if context.token.journal_id != journal_id:
        raise HTTPException(status_code=403, detail="Personal access token is bound to another journal")


def _owned_bound_entry(
    session: Session,
    context: PersonalAccessTokenContext,
    entry_id: uuid.UUID,
) -> Entry:
    entry = session.exec(
        select(Entry).where(Entry.id == entry_id, Entry.user_id == context.user.id)
    ).first()
    if entry is None or entry.journal_id != context.token.journal_id:
        raise HTTPException(status_code=404, detail="Entry not found")
    return entry


def _require_bound_moment(
    session: Session,
    context: PersonalAccessTokenContext,
    moment_id: uuid.UUID,
) -> None:
    entry = session.exec(
        select(Entry).where(Entry.moment_id == moment_id, Entry.user_id == context.user.id)
    ).first()
    if entry is None or entry.journal_id != context.token.journal_id:
        raise HTTPException(status_code=404, detail="Moment not found")


@integration_router.get("/me", response_model=IntegrationIdentity)
async def integration_identity(
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
) -> IntegrationIdentity:
    return IntegrationIdentity(
        user_id=context.user.id,
        email=context.user.email,
        name=context.user.name,
        journal_id=context.token.journal_id,
        scopes=context.token.scopes,
        expires_at=context.token.expires_at,
    )


@integration_router.delete("/token", response_model=PersonalAccessTokenMetadata)
async def revoke_current_integration_token(
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> PersonalAccessTokenMetadata:
    return _metadata(
        PersonalAccessTokenService(session).revoke(
            token_id=context.token.id,
            user_id=context.user.id,
        )
    )


@integration_router.get("/journals", response_model=list[JournalResponse])
async def integration_journals(
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> list[Journal]:
    context.require("journals:read")
    journal = session.exec(
        select(Journal).where(
            Journal.id == context.token.journal_id,
            Journal.user_id == context.user.id,
        )
    ).first()
    if journal is None:
        raise HTTPException(status_code=404, detail="Bound journal not found")
    return [journal]


@integration_router.get("/entries/journal/{journal_id}", response_model=list[EntryResponse])
async def integration_journal_entries(
    journal_id: uuid.UUID,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
    limit: int = 50,
    offset: int = 0,
) -> list[EntryResponse]:
    context.require("entries:read")
    _require_bound_journal(context, journal_id)
    return await entries.get_journal_entries(
        journal_id, context.user, session, limit, offset, False, True
    )


@integration_router.get("/entries/{entry_id}", response_model=EntryResponse)
async def integration_get_entry(
    entry_id: uuid.UUID,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> EntryResponse:
    context.require("entries:read")
    _owned_bound_entry(session, context, entry_id)
    return await entries.get_entry(entry_id, context.user, session)


@integration_router.put("/entries/{entry_id}", response_model=EntryResponse)
async def integration_update_entry(
    entry_id: uuid.UUID,
    request: EntryUpdate,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> EntryResponse:
    context.require("entries:write")
    _owned_bound_entry(session, context, entry_id)
    if request.journal_id is not None:
        _require_bound_journal(context, request.journal_id)
    return await entries.update_entry(entry_id, request, context.user, session)


@integration_router.delete("/entries/{entry_id}", status_code=204)
async def integration_delete_entry(
    entry_id: uuid.UUID,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> None:
    context.require("entries:delete")
    _owned_bound_entry(session, context, entry_id)
    await entries.delete_entry(entry_id, context.user, session)


@integration_router.post("/moments", response_model=MomentResponse)
async def integration_create_moment(
    request: MomentCreate,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> MomentResponse:
    context.require("moments:write")
    context.require("entries:write")
    if request.entry is None:
        raise HTTPException(status_code=422, detail="Integration moments require an entry")
    _require_bound_journal(context, request.entry.journal_id)
    return await moments.create_moment(request, context.user, session)


@integration_router.get("/moments/{moment_id}", response_model=MomentResponse)
async def integration_get_moment(
    moment_id: uuid.UUID,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> MomentResponse:
    context.require("moments:read")
    _require_bound_moment(session, context, moment_id)
    return await moments.get_moment(moment_id, context.user, session)


@integration_router.put("/moments/{moment_id}", response_model=MomentResponse)
async def integration_update_moment(
    moment_id: uuid.UUID,
    request: MomentUpdate,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> MomentResponse:
    context.require("moments:write")
    _require_bound_moment(session, context, moment_id)
    if request.entry_create is not None:
        _require_bound_journal(context, request.entry_create.journal_id)
    if request.entry_update is not None and request.entry_update.journal_id is not None:
        _require_bound_journal(context, request.entry_update.journal_id)
    return await moments.update_moment(moment_id, request, context.user, session)


@integration_router.get("/moments/{moment_id}/tags", response_model=list[TagResponse])
async def integration_get_tags(
    moment_id: uuid.UUID,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> list[TagResponse]:
    context.require("tags:read")
    _require_bound_moment(session, context, moment_id)
    return await moments.get_moment_tags(moment_id, context.user, session)


@integration_router.post("/moments/{moment_id}/tags", response_model=list[TagResponse])
async def integration_add_tags(
    moment_id: uuid.UUID,
    tag_names: list[str],
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> list[TagResponse]:
    context.require("tags:write")
    _require_bound_moment(session, context, moment_id)
    return await moments.bulk_add_tags_to_moment(moment_id, tag_names, context.user, session)


@integration_router.delete("/moments/{moment_id}/tags/{tag_id}", status_code=204)
async def integration_remove_tag(
    moment_id: uuid.UUID,
    tag_id: uuid.UUID,
    context: Annotated[PersonalAccessTokenContext, Depends(get_pat_context)],
    session: Annotated[Session, Depends(get_session)],
) -> None:
    context.require("tags:write")
    _require_bound_moment(session, context, moment_id)
    await moments.remove_tag_from_moment(moment_id, tag_id, context.user, session)
