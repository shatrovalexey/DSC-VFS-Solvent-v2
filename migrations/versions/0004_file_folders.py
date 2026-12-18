"""Папки/структура файлов: колонка file_items.folder.

Revision ID: 0004_file_folders
Revises: 0003_node_checksum
Create Date: 2026-12-18

Добавляет колонку `folder` (путь папки хранилища, пусто — корень) в
`file_items`. Позволяет хранить файлы в папках/структуре и фильтровать
список (`GET /files?folder=...`). Для существующих строк значение пустое
(корень).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_file_folders"
down_revision = "0003_node_checksum"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "file_items",
        sa.Column("folder", sa.String(length=1024), nullable=False, server_default=""),
    )
    op.create_index(
        "ix_file_items_folder", "file_items", ["folder"]
    )


def downgrade() -> None:
    op.drop_index("ix_file_items_folder", table_name="file_items")
    op.drop_column("file_items", "folder")