"""Фоновые задачи загрузки файлов (upload_tasks).

Revision ID: 0002_upload_tasks
Revises: 0001_initial
Create Date: 2026-12-17

Добавляет таблицу `upload_tasks` для асинхронной загрузки файлов:
`POST /files` принимает задачу (pending) и возвращает task_id сразу,
а загрузка частей выполняется фоном (running → done | failed).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_upload_tasks"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "upload_tasks",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=4096), nullable=False),
        sa.Column("replication", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column(
            "file_item_id",
            sa.Integer(),
            sa.ForeignKey("file_items.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("processed_chunks", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error", sa.String(length=1024), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_upload_tasks_user_id", "upload_tasks", ["user_id"])
    op.create_index("ix_upload_tasks_status", "upload_tasks", ["status"])


def downgrade() -> None:
    op.drop_index("ix_upload_tasks_status", table_name="upload_tasks")
    op.drop_index("ix_upload_tasks_user_id", table_name="upload_tasks")
    op.drop_table("upload_tasks")