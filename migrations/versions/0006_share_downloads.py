"""Журнал скачиваний по публичным ссылкам.

Revision ID: 0006_share_downloads
Revises: 0005_public_links
Create Date: 2026-12-18

Добавляет таблицу `share_downloads` — журнал скачиваний файлов по публичным
ссылкам (время, IP, User-Agent, Referer). Позволяет владельцу видеть, кто
скачивал файл по его ссылке.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006_share_downloads"
down_revision = "0005_public_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "share_downloads",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("link_id", sa.Integer(), sa.ForeignKey("public_links.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("user_agent", sa.Text(), nullable=False, server_default=""),
        sa.Column("referer", sa.String(length=2048), nullable=False, server_default=""),
        sa.Column("downloaded_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_share_downloads_link_id", "share_downloads", ["link_id"])
    op.create_index("ix_share_downloads_user_id", "share_downloads", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_share_downloads_user_id", table_name="share_downloads")
    op.drop_index("ix_share_downloads_link_id", table_name="share_downloads")
    op.drop_table("share_downloads")