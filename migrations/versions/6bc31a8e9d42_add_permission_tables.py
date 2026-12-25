"""Add permissions and user permissions

Revision ID: 6bc31a8e9d42
Revises: 7d2b4c3a1e90

This migration introduces the two-table permission model used by account
authorization. `permissions` defines named capabilities and descriptions;
`user_permissions` joins those capabilities to individual users.
"""

from alembic import op
import sqlalchemy as sa


revision = "6bc31a8e9d42"
down_revision = "7d2b4c3a1e90"
branch_labels = None
depends_on = None


def upgrade():
    # The permissions table is the catalog of capabilities the application can grant.
    op.create_table(
        "permissions",
        sa.Column("name", sa.String(length=50), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=True),
        sa.PrimaryKeyConstraint("name"),
    )

    # This join table creates a many-to-many relationship between users and permissions.
    # Deleting a user or permission also removes the corresponding grant row.
    op.create_table(
        "user_permissions",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("permission_name", sa.String(length=50), nullable=False),
        sa.ForeignKeyConstraint(
            ["permission_name"],
            ["permissions.name"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", "permission_name"),
    )

    # Seed the built-in administrator capability idempotently.
    # ON CONFLICT prevents duplicate values if this seed is replayed or another
    # migration has already inserted the same permission.
    op.execute(
        "INSERT INTO permissions (name, description) "
        "VALUES ('admin', 'Administrative access') "
        "ON CONFLICT (name) DO NOTHING"
    )

    # Preserve existing g0g4n administrator access by assigning the new capability
    # to the matching account username. A conflict-safe insert makes reruns safe.
    op.execute(
        "INSERT INTO user_permissions (user_id, permission_name) "
        "SELECT id, 'admin' FROM users "
        "WHERE lower(username) = 'g0g4n' "
        "ON CONFLICT (user_id, permission_name) DO NOTHING"
    )


def downgrade():
    # Drop the join rows first because they reference both users and permissions.
    # Removing permissions second leaves no orphaned foreign-key references.
    op.drop_table("user_permissions")
    op.drop_table("permissions")
