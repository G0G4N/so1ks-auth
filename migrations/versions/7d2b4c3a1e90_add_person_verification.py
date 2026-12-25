"""Add person verification status

Revision ID: 7d2b4c3a1e90
Revises: d831e25300c8

Person verification is a persistent account property used to gate privileged
actions such as event creation. Existing users receive the disabled default.
"""

from alembic import op
import sqlalchemy as sa


revision = "7d2b4c3a1e90"
down_revision = "d831e25300c8"
branch_labels = None
depends_on = None


def upgrade():
    # Batch alteration keeps this compatible with databases that require table
    # reconstruction for ADD COLUMN operations, including SQLite.
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "person_verified",
                sa.Boolean(),
                server_default=sa.false(),
                nullable=False,
            )
        )


def downgrade():
    # Remove the verification column while preserving all other account fields.
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_column("person_verified")
