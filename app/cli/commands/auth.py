"""
Authentication management commands.

Handles user password recovery and management.
"""
import uuid
from typing import Optional

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.prompt import Prompt
from sqlmodel import Session, col, select

from app.core.database import engine
from app.core.logging_config import log_info, log_warning
from app.models.journal import Journal
from app.models.personal_access_token import PersonalAccessToken
from app.schemas.user import AdminUserUpdate
from app.services.user_service import UserService

app = typer.Typer(help="User authentication management")
console = Console()


@app.command("change-password")
def change_password(
    email: str = typer.Option(..., "--email", "-e", help="User email"),
    password: Optional[str] = typer.Option(None, "--password", "-p", help="New password (prompt if not provided)"),
):
    """
    Change user password (admin recovery tool).

    Use this command when an admin is locked out or needs to reset a user's password.

    Examples:
      # Interactive password prompt (recommended)
      python -m app.cli auth change-password --email admin@example.com

      # Direct password (less secure - visible in shell history)
      python -m app.cli auth change-password --email user@example.com --password newsecurepass123

    Docker:
      docker compose exec app python -m app.cli auth change-password -e admin@example.com
    """
    try:
        # Warn if password provided via CLI (shell history risk)
        if password:
            console.print("[yellow]Warning: Password provided via command line is visible in shell history[/yellow]")
            console.print("[yellow]Consider using interactive prompt instead (omit --password flag)[/yellow]\n")

        # Prompt for password if not provided
        if not password:
            password = Prompt.ask("Enter new password", password=True)
            confirm = Prompt.ask("Confirm new password", password=True)

            if password != confirm:
                console.print("[red]Passwords do not match[/red]")
                raise typer.Exit(code=1)

        # Validate password strength (basic)
        if len(password) < 8:
            console.print("[red]Password must be at least 8 characters[/red]")
            raise typer.Exit(code=1)

        # Update password
        with Session(engine) as db:
            user_service = UserService(db)
            user = user_service.get_user_by_email(email)

            if not user:
                console.print(f"[red]User not found: {email}[/red]")
                raise typer.Exit(code=3)

            user_service.update_user_as_admin(
                str(user.id), AdminUserUpdate(password=password)
            )

            console.print(f"\n[green]✓ Password changed successfully for {email}[/green]")
            log_info(f"Password changed for user: {email}", user_id=str(user.id))

    except typer.Exit:
        raise
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        log_warning(f"Password change failed: {e}", email=email)
        raise typer.Exit(code=4) from None


def _mask_email(email: str) -> str:
    local, separator, domain = email.partition("@")
    if not separator:
        return "***"
    visible = local[:1]
    return f"{visible}***@{domain}"


@app.command("claim-owner")
def claim_owner(
    user_id: str = typer.Option(..., "--user-id", help="Expected owner UUID"),
    journal_id: str = typer.Option(..., "--journal-id", help="Expected journal UUID"),
    email: str = typer.Option(..., "--email", help="New recoverable email"),
    apply: bool = typer.Option(False, "--apply", help="Apply after successful preflight"),
):
    """Claim an existing local owner without changing ownership or integration PATs."""
    try:
        expected_user_id = uuid.UUID(user_id)
        expected_journal_id = uuid.UUID(journal_id)
        update = AdminUserUpdate(email=email)
    except (ValueError, ValidationError) as exc:
        console.print(f"[red]Invalid claim arguments: {exc}[/red]")
        raise typer.Exit(code=2) from None

    try:
        with Session(engine) as db:
            service = UserService(db)
            user = service.get_user_by_id(str(expected_user_id))
            if user is None:
                console.print("[red]Expected owner was not found[/red]")
                raise typer.Exit(code=3)
            if service.is_oidc_user(str(expected_user_id)):
                console.print("[red]OIDC owners cannot be claimed with a local password[/red]")
                raise typer.Exit(code=3)

            journal = db.exec(
                select(Journal).where(
                    Journal.id == expected_journal_id,
                    Journal.user_id == expected_user_id,
                )
            ).first()
            if journal is None:
                console.print("[red]Expected journal is not owned by this user[/red]")
                raise typer.Exit(code=3)

            active_pat = db.exec(
                select(PersonalAccessToken).where(
                    PersonalAccessToken.user_id == expected_user_id,
                    PersonalAccessToken.journal_id == expected_journal_id,
                    col(PersonalAccessToken.revoked_at).is_(None),
                )
            ).first()
            if active_pat is None:
                console.print("[red]No active integration PAT matches this owner and journal[/red]")
                raise typer.Exit(code=3)

            normalized_email = str(update.email)
            collision = service.get_user_by_email(normalized_email)
            if collision is not None and collision.id != expected_user_id:
                console.print("[red]The requested email already belongs to another user[/red]")
                raise typer.Exit(code=3)

            console.print(
                "[green]Preflight passed[/green] "
                f"owner={expected_user_id} journal={expected_journal_id} "
                f"email={_mask_email(normalized_email)}"
            )
            if not apply:
                console.print("[yellow]No changes made. Re-run with --apply.[/yellow]")
                return

            password = Prompt.ask("Enter new Journiv password", password=True)
            confirm = Prompt.ask("Confirm new Journiv password", password=True)
            if password != confirm:
                console.print("[red]Passwords do not match[/red]")
                raise typer.Exit(code=2)

            claimed = service.update_user_as_admin(
                str(expected_user_id),
                AdminUserUpdate(email=normalized_email, password=password),
            )
            console.print(
                "[green]✓ Journiv owner claimed[/green] "
                f"owner={claimed.id} email={_mask_email(str(claimed.email))}"
            )
    except typer.Exit:
        raise
    except (ValueError, ValidationError) as exc:
        console.print(f"[red]Claim rejected: {exc}[/red]")
        raise typer.Exit(code=3) from None
    except Exception as exc:
        console.print(f"[red]Claim failed: {exc}[/red]")
        log_warning("Owner claim failed", user_id=str(user_id))
        raise typer.Exit(code=4) from None
