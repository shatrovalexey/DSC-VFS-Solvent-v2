"""Папки как дерево: таблица folders + folder_id у файлов.

Revision ID: 0007_folders
Revises: 0006_share_downloads
Create Date: 2026-12-18

Добавляет таблицу `folders` — иерархию папок пользователя (папка отдельной
сущностью с родителем). У `file_items` появляется `folder_id` (ссылка на
папку; NULL — корень). Существующее строковое поле `folder` сохраняется для
совместимости; пути существующих файлов не трогаются (folder_id=NULL), новые
возможности (создание папок, перемещение) наполняют дерево.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0007_folders"
down_revision = "0006_share_downloads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "folders",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("parent_id", sa.Integer(), sa.ForeignKey("folders.id", ondelete="CASCADE"), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_folders_user_id", "folders", ["user_id"])
    op.create_index("ix_folders_parent_id", "folders", ["parent_id"])
    # Формальный уникальный индекс по (user_id, parent_id, name) — гарантия
    # отсутствия двух папок с одним именем у одного родителя. В PostgreSQL
    # NULL-значения в unique-индексе не конфликтуют между собой, поэтому
    # корневые папки (parent_id IS NULL) не накладывают лишних ограничений.
    op.create_index(
        "uq_folders_user_parent_name",
        "folders",
        ["user_id", "parent_id", "name"],
        unique=True,
    )

    op.add_column(
        "file_items",
        sa.Column("folder_id", sa.Integer(), nullable=True),
    )
    op.create_foreign_key(
        "fk_file_items_folder_id",
        "file_items",
        "folders",
        ["folder_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_file_items_folder_id", "file_items", ["folder_id"])


def downgrade() -> None:
    op.drop_index("ix_file_items_folder_id", table_name="file_items")
    op.drop_constraint("fk_file_items_folder_id", "file_items", type_="foreignkey")
    op.drop_column("file_items", "folder_id")
    op.drop_index("uq_folders_user_parent_name", table_name="folders")
    op.drop_index("ix_folders_parent_id", table_name="folders")
    op.drop_index("ix_folders_user_id", table_name="folders")
    op.drop_table("folders")