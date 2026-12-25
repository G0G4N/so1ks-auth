from datetime import datetime, timezone
from uuid import uuid4

from extensions import db


def utc_now():
    # UTC timestamps keep database values consistent across containers and restarts.
    return datetime.now(timezone.utc)


class User(db.Model):
    # The central account record owns credentials, Discord linkage, and permissions.
    __tablename__ = "users"

    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4
    )

    username = db.Column(
        db.String(50),
        unique=True,
        nullable=True
    )

    email = db.Column(
        db.String(255),
        unique=True,
        nullable=True
    )

    email_verified = db.Column(
        db.Boolean,
        nullable=False,
        default=False
    )

    person_verified = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=db.false()
    )

    is_banned = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=db.false()
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utc_now
    )

    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now
    )

    password_credential = db.relationship(
        "PasswordCredential",
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan"
    )

    discord_account = db.relationship(
        "DiscordAccount",
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan"
    )

    permissions = db.relationship(
        "Permission",
        secondary="user_permissions",
        back_populates="users",
    )


class Permission(db.Model):
    __tablename__ = "permissions"

    name = db.Column(db.String(50), primary_key=True)
    description = db.Column(db.String(255), nullable=True)

    users = db.relationship(
        "User",
        secondary="user_permissions",
        back_populates="permissions",
    )


class UserPermission(db.Model):
    __tablename__ = "user_permissions"

    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    permission_name = db.Column(
        db.String(50),
        db.ForeignKey("permissions.name", ondelete="CASCADE"),
        primary_key=True,
    )


class PasswordCredential(db.Model):
    # Password hashes are stored separately so account identity rows stay independent.
    __tablename__ = "password_credentials"

    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True
    )

    password_hash = db.Column(
        db.Text,
        nullable=False
    )

    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now
    )

    user = db.relationship(
        "User",
        back_populates="password_credential"
    )


class DiscordAccount(db.Model):
    # One Discord identity can belong to exactly one local account.
    __tablename__ = "discord_accounts"

    discord_id = db.Column(
        db.String(20),
        primary_key=True
    )

    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False
    )

    username = db.Column(
        db.String(100),
        nullable=True
    )

    linked_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utc_now
    )

    user = db.relationship(
        "User",
        back_populates="discord_account"
    )
# Authentication models: account, password, Discord, and permission database entities.
# Account database entities:
# these classes represent local users, password credentials, Discord links,
# permissions, and the join table between users and assigned capabilities.