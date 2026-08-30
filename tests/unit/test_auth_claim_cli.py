from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine
from typer.testing import CliRunner

import app.models  # noqa: F401
from app.cli.commands import auth
from app.core.security import get_password_hash, verify_password
from app.models.journal import Journal
from app.models.personal_access_token import PersonalAccessToken
from app.models.user import User


def test_claim_owner_dry_run_then_apply_preserves_ids(monkeypatch) -> None:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    SQLModel.metadata.create_all(engine)
    monkeypatch.setattr(auth, "engine", engine)

    with Session(engine) as session:
        user = User(
            email="technical@example.com",
            password=get_password_hash("OldPassword1"),
            name="Owner",
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        journal = Journal(title="Voice Diary", user_id=user.id)
        session.add(journal)
        session.commit()
        session.refresh(journal)
        token = PersonalAccessToken(
            user_id=user.id,
            journal_id=journal.id,
            name="Voice Diary",
            token_digest="d" * 64,
            scopes=["entries:read"],
        )
        session.add(token)
        session.commit()
        owner_id = user.id
        journal_id = journal.id
        token_id = token.id

    runner = CliRunner()
    args = [
        "claim-owner",
        "--user-id",
        str(owner_id),
        "--journal-id",
        str(journal_id),
        "--email",
        "human@example.com",
    ]
    check = runner.invoke(auth.app, args)
    assert check.exit_code == 0, check.output
    assert "No changes made" in check.output

    applied = runner.invoke(
        auth.app,
        [*args, "--apply"],
        input="NewPassword2\nNewPassword2\n",
    )
    assert applied.exit_code == 0, applied.output

    with Session(engine) as session:
        claimed = session.get(User, owner_id)
        assert claimed is not None
        assert str(claimed.email) == "human@example.com"
        assert verify_password("NewPassword2", claimed.password)
        assert claimed.auth_version == 1
        assert session.get(Journal, journal_id).user_id == owner_id  # type: ignore[union-attr]
        assert session.get(PersonalAccessToken, token_id).user_id == owner_id  # type: ignore[union-attr]
