"""account availability (available/last_checked_at/last_error)

Revision ID: 0011_account_availability
Revises: 0010_account_timeouts
Create Date: 2026-12-20 00:00:00.000000

Добавляет в таблицу accounts метку доступности:
  * available        — последняя известная проверка (NULL = не проверялся,
                       True = жив, False = недоступен/сбойный);
  * last_checked_at  — момент последней проверки;
  * last_error       — текст последней ошибки (причина недоступности).
Метка отличается от `enabled` (ручной включатель пользователя): она меняется
автоматически фоном/при сбое во время операций и вручную через
«Проверить/перепроверить». Недоступные аккаунты не выбираются при
загрузке/выгрузке.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0011_account_availability'
down_revision: Union[str, Sequence[str], None] = '0010_account_timeouts'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('accounts', sa.Column('available', sa.Boolean(), nullable=True))
    op.add_column('accounts', sa.Column('last_checked_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('accounts', sa.Column('last_error', sa.Text(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('accounts', 'last_error')
    op.drop_column('accounts', 'last_checked_at')
    op.drop_column('accounts', 'available')