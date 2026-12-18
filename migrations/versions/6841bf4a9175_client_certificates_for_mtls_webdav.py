"""client certificates for mTLS WebDAV

Revision ID: 6841bf4a9175
Revises: 0009_files_uid
Create Date: 2026-12-18 18:40:55.360040

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6841bf4a9175'
down_revision: Union[str, Sequence[str], None] = '0009_files_uid'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('client_certificates',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('fingerprint', sa.String(length=64), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('user_key_cipher', sa.String(length=1024), nullable=False),
    sa.Column('revoked', sa.Boolean(), nullable=False),
    sa.Column('label', sa.String(length=128), nullable=False),
    sa.Column('issued_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_client_certificates_fingerprint'), 'client_certificates', ['fingerprint'], unique=True)
    op.create_index(op.f('ix_client_certificates_user_id'), 'client_certificates', ['user_id'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_client_certificates_user_id'), table_name='client_certificates')
    op.drop_index(op.f('ix_client_certificates_fingerprint'), table_name='client_certificates')
    op.drop_table('client_certificates')
