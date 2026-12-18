"""Публичные ссылки на скачивание файлов.

Revision ID: 0005_public_links
Revises: 0004_file_folders
Create Date: 2026-12-18

Добавляет таблицу `public_links` — бессрочные публичные ссылки на скачивание
файлов (с ручным отзывом). Токен — уникальная секретная строка; ссылку можно
отключить флагом `disabled`. Пароли задействованных аккаунтов сохраняются
зашифрованными серверным master-ключом (`account_passwords_cipher`), чтобы
файл можно было скачать без авторизации владельца.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_public_links"
down_revision = "0004_file_folders"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_links",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("file_id", sa.Integer(), sa.ForeignKey("file_items.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token", sa.String(length=64), nullable=False),
        sa.Column("disabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("account_passwords_cipher", sa.String(length=8192), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_public_links_token", "public_links", ["token"], unique=True)
    op.create_index("ix_public_links_user_id", "public_links", ["user_id"])
    op.create_index("ix_public_links_file_id", "public_links", ["file_id"])


def downgrade() -> None:
    op.drop_index("ix_public_links_file_id", table_name="public_links")
    op.drop_index("ix_public_links_user_id", table_name="public_links")
    op.drop_index("ix_public_links_token", table_name="public_links")
    op.drop_table("public_links")