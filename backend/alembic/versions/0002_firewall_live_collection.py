"""firewall live collection

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-14 03:44:40.875393
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0002'
down_revision: str | None = '0001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column('firewall_devices', sa.Column('connection', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False, server_default=sa.text("'{}'")))
    op.add_column('firewall_devices', sa.Column('encrypted_connection_secret', sa.LargeBinary(), nullable=True))
    op.add_column('firewall_devices', sa.Column('last_collected_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('firewall_devices', sa.Column('last_collection_error', sa.Text(), nullable=False, server_default=''))


def downgrade() -> None:
    op.drop_column('firewall_devices', 'last_collection_error')
    op.drop_column('firewall_devices', 'last_collected_at')
    op.drop_column('firewall_devices', 'encrypted_connection_secret')
    op.drop_column('firewall_devices', 'connection')
