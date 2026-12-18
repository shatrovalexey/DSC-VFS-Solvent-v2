"""SHA-256 контрольная сумма каждой части файла (file_nodes.checksum).

Revision ID: 0003_node_checksum
Revises: 0002_upload_tasks
Create Date: 2026-12-18

Добавляет колонку `checksum` (SHA-256 содержимого части) в `file_nodes`.
Она позволяет проверять целостность части при переносе между аккаунтами
(`migrate_account`) и при восстановлении пропавших реплик (self-healing).
Для существующих строк значение пустое и сверка целостности будет
пропущена до следующей записи части заново.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_node_checksum"
down_revision = "0002_upload_tasks"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "file_nodes",
        sa.Column("checksum", sa.String(length=64), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_column("file_nodes", "checksum")