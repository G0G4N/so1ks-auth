"""Add the create_events permission

Revision ID: c8e1d2a3b4c5
Revises: f37e66a0dfe0

This migration adds the event-submission capability and grants it to accounts
that were already marked as person-verified before the permission model existed.
"""

from alembic import op


revision = "c8e1d2a3b4c5"
down_revision = "f37e66a0dfe0"
branch_labels = None
depends_on = None


def upgrade():
    # Create the capability once; the conflict clause makes deployment rerunnable.
    op.execute(
        "INSERT INTO permissions (name, description) "
        "VALUES ('create_events', 'Can create and submit community events') "
        "ON CONFLICT (name) DO NOTHING"
    )
    # Backfill verified accounts so existing verified users do not lose event access.
    # Existing join rows remain untouched because the insert is conflict-safe.
    op.execute(
        "INSERT INTO user_permissions (user_id, permission_name) "
        "SELECT id, 'create_events' FROM users "
        "WHERE person_verified = TRUE "
        "ON CONFLICT (user_id, permission_name) DO NOTHING"
    )


def downgrade():
    # Remove grants first, then remove the capability from the permission catalog.
    op.execute(
        "DELETE FROM user_permissions "
        "WHERE permission_name = 'create_events'"
    )
    op.execute(
        "DELETE FROM permissions "
        "WHERE name = 'create_events'"
    )
