"""add user auth version for session invalidation

Revision ID: 3d8e7f6a5b4c
Revises: 2f7c9a1e4b6d
Create Date: 2026-08-30
"""

import sqlalchemy as sa

from alembic import op

revision = "3d8e7f6a5b4c"
down_revision = "2f7c9a1e4b6d"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("user") as batch_op:
        batch_op.add_column(
            sa.Column("auth_version", sa.Integer(), nullable=False, server_default="0")
        )


def downgrade() -> None:
    with op.batch_alter_table("user") as batch_op:
        batch_op.drop_column("auth_version")
