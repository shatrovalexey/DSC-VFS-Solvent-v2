"""upload_logs table (журнал попыток загрузки частей)

Revision ID: 0013_upload_logs
Revises: 0012_query_indexes
Create Date: 2026-12-20 00:00:00.000000

Модель `UploadLog` (models.py) существовала и активна (StorageManager пишет в
неё при каждой попытке сохранить часть через _log_attempt/record_upload_log),
но ни одна миграция её таблицу не создавала — схема до этого собиралась только
create_all свёжей БД, а Alembic-цепочка таблицу upload_logs пропускала. Чистое
применение миграций с нуля выявляло дрейф: приложение падало на любой загрузке
части. Эта миграция создаёт таблицу и индексы в соответствии с моделю.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "0013_upload_logs"
down_revision: Union[str, Sequence[str], None] = "0012_query_indexes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "upload_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "file_item_id",
            sa.String(length=36),
            sa.ForeignKey("file_items.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column(
            "account_id",
            sa.Integer(),
            sa.ForeignKey("accounts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("driver", sa.String(length=16), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=8), nullable=False, server_default="ok"),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("error", sa.String(length=1024), nullable=False, server_default=""),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_upload_logs_user_id", "upload_logs", ["user_id"])
    op.create_index("ix_upload_logs_file_item_id", "upload_logs", ["file_item_id"])
    op.create_index("ix_upload_logs_account_id", "upload_logs", ["account_id"])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_upload_logs_account_id", table_name="upload_logs")
    op.drop_index("ix_upload_logs_file_item_id", table_name="upload_logs")
    op.drop_index("ix_upload_logs_user_id", table_name="upload_logs")
    op.drop_table("upload_logs")