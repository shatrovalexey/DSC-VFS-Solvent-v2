"""account timeouts (connect/op)

Revision ID: 0010_account_timeouts
Revises: 8e3dc9396251
Create Date: 2026-12-19 12:00:00.000000

Добавляет в таблицу accounts два таймаута: установление соединения
(timeout_connect) и одну операцию store/fetch/purge (timeout_op), в секундах.
0 означает «взять дефолт по типу драйвера из AppSettings.storage_timeouts».
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0010_account_timeouts'
down_revision: Union[str, Sequence[str], None] = '8e3dc9396251'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('accounts', sa.Column('timeout_connect', sa.Integer(), nullable=False, server_default='0'))
    op.add_column('accounts', sa.Column('timeout_op', sa.Integer(), nullable=False, server_default='0'))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('accounts', 'timeout_op')
    op.drop_column('accounts', 'timeout_connect')