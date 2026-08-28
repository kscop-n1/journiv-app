"""add owner-bound personal access tokens

Revision ID: 2f7c9a1e4b6d
Revises: e8f9a0b1c2d3
Create Date: 2026-08-27
"""

import sqlalchemy as sa

from alembic import op

revision = "2f7c9a1e4b6d"
down_revision = "e8f9a0b1c2d3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "personal_access_token",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("journal_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("token_digest", sa.String(length=64), nullable=False),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["journal_id"], ["journal.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_digest"),
    )
    op.create_index("idx_pat_user_revoked", "personal_access_token", ["user_id", "revoked_at"])
    op.create_index("idx_pat_journal", "personal_access_token", ["journal_id"])


def downgrade() -> None:
    op.drop_index("idx_pat_journal", table_name="personal_access_token")
    op.drop_index("idx_pat_user_revoked", table_name="personal_access_token")
    op.drop_table("personal_access_token")
