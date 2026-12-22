"""drop account availability columns (available/last_checked_at/last_error)

Revision ID: 0014_drop_account_availability
Revises: 0013_upload_logs
Create Date: 2026-12-23 00:00:00.000000

Убирает устаревшие колонки accounts.available / last_checked_at / last_error
и вместе с ними ручную проверку доступности аккаунтов (кнопку «Проверить»,
эндпоинт POST /accounts/{id}/check, метки при сборах и тесты). Теперь при
загрузке/выгрузке выбираются ВСЕ включённые аккаунты (enabled), вне
зависимости от какого-либо значения доступности.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0014_drop_account_availability'
down_revision: Union[str, Sequence[str], None] = '0013_upload_logs'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.drop_column('accounts', 'last_error')
    op.drop_column('accounts', 'last_checked_at')
    op.drop_column('accounts', 'available')


def downgrade() -> None:
    """Downgrade schema."""
    op.add_column('accounts', sa.Column('available', sa.Boolean(), nullable=True))
    op.add_column('accounts', sa.Column('last_checked_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('accounts', sa.Column('last_error', sa.Text(), nullable=True))
