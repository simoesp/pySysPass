"""Add service_vault_grants table (GOV-002B / ADR-0010 §18 / ADR-0016).

Python-only extension table (is_php_extension=True). Provisions the durable
authorization record that binds a Service Account to a sealed grant envelope,
master version, root-key version, expiry and granting authority. It is the
only source from which a Service Vault Context may be derived.

Revision ID: 007_service_vault_grants
Revises: 006
Create Date: 2026-12-08
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

# revision identifiers, used by Alembic.
revision = '007'
down_revision = '006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # service_vault_grants table
    op.create_table(
        'service_vault_grants',
        sa.Column('id', mysql.INTEGER(unsigned=True), autoincrement=True, nullable=False),
        sa.Column('grant_id', sa.String(64), nullable=False),
        sa.Column('service_id', sa.String(64), nullable=False),
        sa.Column('grant_kind', sa.String(32), nullable=False, server_default="master"),
        sa.Column('grant_envelope', mysql.LONGVARBINARY(), nullable=False),
        sa.Column('grant_envelope_nonce', mysql.VARBINARY(12), nullable=False),
        sa.Column('master_version', sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column('root_key_version', sa.String(32), nullable=False),
        sa.Column('not_after', sa.DateTime(), nullable=False),
        sa.Column('state', sa.String(32), nullable=False, server_default="active"),
        sa.Column('granted_by', mysql.SMALLINT(unsigned=True), nullable=False),
        sa.Column('approved_by', mysql.SMALLINT(unsigned=True), nullable=True),
        sa.Column('proposal_expires_at', sa.DateTime(), nullable=True),
        sa.Column('scopes', sa.Text(), nullable=True),
        sa.Column('resource_restrictions', sa.Text(), nullable=True),
        sa.Column('resealed_in_rotation', sa.String(64), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('revoked_at', sa.DateTime(), nullable=True),
        sa.Column('revoke_reason', sa.String(190), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('grant_id', name='uk_service_vault_grants_grant_id'),
        sa.ForeignKeyConstraint(
            ['service_id'], ['service_accounts.service_id'],
            name='fk_service_vault_grants_service'
        ),
        sa.ForeignKeyConstraint(
            ['granted_by'], ['User.id'],
            name='fk_service_vault_grants_granted_by'
        ),
        sa.ForeignKeyConstraint(
            ['approved_by'], ['User.id'],
            name='fk_service_vault_grants_approved_by'
        ),
        sa.Index('idx_service_vault_grants_service', 'service_id'),
        sa.Index('idx_service_vault_grants_state', 'state'),
        sa.Index('idx_service_vault_grants_not_after', 'not_after'),
        mysql_engine='InnoDB',
        mysql_charset='utf8mb4',
        mysql_collate='utf8mb4_unicode_ci',
    )

    # Table comment for ADR-0016 registry documentation
    op.execute(
        "ALTER TABLE service_vault_grants COMMENT='Python extension table (is_php_extension=true)'"
    )


def downgrade() -> None:
    op.drop_table('service_vault_grants')
