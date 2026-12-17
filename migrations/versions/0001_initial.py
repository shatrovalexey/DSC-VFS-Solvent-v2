"""Начальная схема БД: пользователи, токены, коды, аккаунты, файлы и части.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-17

Создаёт все таблицы проекта dsc-vfs-solvent согласно ORM-моделям
(`dsc_vfs_solvent.models`).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column("username", sa.String(length=128), nullable=False),
        sa.Column("password_hash", sa.String(length=512), nullable=False),
        sa.Column("key_cipher", sa.String(length=2048), nullable=False, server_default=""),
        sa.Column("is_admin", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("banned", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("banned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("email_confirmed", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column(
            "must_change_password", sa.Boolean(), nullable=False, server_default="false"
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "auth_tokens",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_auth_tokens_user_id", "auth_tokens", ["user_id"])
    op.create_index("ix_auth_tokens_token_hash", "auth_tokens", ["token_hash"], unique=True)

    op.create_table(
        "verification_codes",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column("identifier", sa.String(length=128), nullable=False),
        sa.Column("code_hash", sa.String(length=128), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False, server_default="verify_email"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_verification_codes_identifier", "verification_codes", ["identifier"])
    op.create_index(
        "ix_verification_codes_code_hash", "verification_codes", ["code_hash"], unique=True
    )

    op.create_table(
        "accounts",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("driver", sa.String(length=16), nullable=False),
        sa.Column("label", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("login", sa.String(length=255), nullable=False),
        sa.Column("password_cipher", sa.String(length=1024), nullable=False, server_default=""),
        sa.Column("path", sa.String(length=1024), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_accounts_user_id", "accounts", ["user_id"])

    op.create_table(
        "file_items",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=4096), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("checksum", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("replication", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_file_items_user_id", "file_items", ["user_id"])
    op.create_index("ix_file_items_name", "file_items", ["name"])
    op.create_index("ix_file_items_replication", "file_items", ["replication"])

    op.create_table(
        "file_nodes",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column(
            "file_item_id",
            sa.Integer(),
            sa.ForeignKey("file_items.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "account_id",
            sa.Integer(),
            sa.ForeignKey("accounts.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("remote_id", sa.String(length=1024), nullable=False),
        sa.Column("password", sa.String(length=512), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_file_nodes_file_item_id", "file_nodes", ["file_item_id"])
    op.create_index("ix_file_nodes_account_id", "file_nodes", ["account_id"])


def downgrade() -> None:
    op.drop_table("file_nodes")
    op.drop_table("file_items")
    op.drop_table("accounts")
    op.drop_table("verification_codes")
    op.drop_table("auth_tokens")
    op.drop_table("users")