"""Add service_vault_keyring_state table for DB backend (IMPL-043).

Stores the encrypted service vault keyring state with versioning for
compare-and-swap concurrency control. No plaintext key material in DB.

Revision ID: 006
Revises: 005
Create Date: 2026-12-07
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

# revision identifiers, used by Alembic.
revision = '006'
down_revision = '005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'service_vault_keyring_state',
        sa.Column('id', mysql.INTEGER(unsigned=True), autoincrement=False, nullable=False),
        sa.Column('version', sa.Integer(), server_default=sa.text('0'), nullable=False),
        sa.Column('data', sa.LargeBinary(length=16384), nullable=False),
        sa.Column('nonce', sa.VARBINARY(12), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )

    # Add is_php_extension info as table comment (for documentation)
    op.execute("ALTER TABLE service_vault_keyring_state COMMENT='Python extension table (is_php_extension=true)'")


def downgrade() -> None:
    op.drop_table('service_vault_keyring_state')
