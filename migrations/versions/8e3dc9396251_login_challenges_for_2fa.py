"""login challenges for 2FA login

Revision ID: 8e3dc9396251
Revises: 6841bf4a9175
Create Date: 2026-12-18 21:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '8e3dc9396251'
down_revision: Union[str, Sequence[str], None] = '6841bf4a9175'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('login_challenges',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('challenge_id', sa.String(length=128), nullable=False),
    sa.Column('username', sa.String(length=128), nullable=False),
    sa.Column('code_hash', sa.String(length=128), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_login_challenges_challenge_id'), 'login_challenges', ['challenge_id'], unique=True)
    op.create_index(op.f('ix_login_challenges_username'), 'login_challenges', ['username'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_login_challenges_username'), table_name='login_challenges')
    op.drop_index(op.f('ix_login_challenges_challenge_id'), table_name='login_challenges')
    op.drop_table('login_challenges')