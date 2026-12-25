import json

from authlib.integrations.sqla_oauth2 import (
    OAuth2AuthorizationCodeMixin,
    OAuth2TokenMixin,
)

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

from extensions import db


class OAuthClient(db.Model):
    # Registered clients define redirect and grant behavior accepted by this server.
    __tablename__ = "oauth_clients"

    id = db.Column(db.Integer, primary_key=True)

    client_id = db.Column(
        db.String(100),
        unique=True,
        nullable=False,
        index=True,
    )

    client_name = db.Column(
        db.String(100),
        nullable=False,
    )

    redirect_uri = db.Column(
        db.String(500),
        nullable=False,
    )

    enabled = db.Column(
        db.Boolean,
        nullable=False,
        default=True,
    )

    client_metadata_json = db.Column(
        db.Text,
        nullable=False,
        default="{}",
        server_default="{}",
    )

    client_secret_hash = db.Column(
        db.Text,
        nullable=True,
    )

    @property
    def client_metadata(self):
        return json.loads(self.client_metadata_json or "{}")

    @property
    def client_secret(self):
        return self.client_secret_hash

    def set_client_metadata(self, metadata):
        self.client_metadata_json = json.dumps(metadata)

    def get_client_id(self):
        return self.client_id

    def get_default_redirect_uri(self):
        return self.redirect_uri

    def check_redirect_uri(self, redirect_uri):
        return redirect_uri == self.redirect_uri

    def get_allowed_scope(self, scope):
        allowed = set(
            self.client_metadata.get("scope", "").split()
        )
        requested = (scope or "").split()

        return " ".join(
            item for item in requested if item in allowed
        )

    def check_client_secret(self, client_secret):
        if not self.client_secret_hash or not client_secret:
            return False

        try:
            return PasswordHasher().verify(
                self.client_secret_hash,
                client_secret,
            )
        except (VerificationError, InvalidHashError):
            return False

    def check_endpoint_auth_method(self, method, endpoint):
        if endpoint != "token":
            return False

        configured_method = self.client_metadata.get(
            "token_endpoint_auth_method",
            "none",
        )

        return (
            method == configured_method
            and method == "client_secret_basic"
        )

    def check_response_type(self, response_type):
        return response_type in self.client_metadata.get(
            "response_types", []
        )

    def check_grant_type(self, grant_type):
        return grant_type in self.client_metadata.get(
            "grant_types", []
        )


class OAuthAuthorizationCode(db.Model, OAuth2AuthorizationCodeMixin):
    __tablename__ = "oauth_authorization_codes"

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    user = db.relationship("User")


class OAuthToken(db.Model, OAuth2TokenMixin):
    __tablename__ = "oauth_tokens"

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    user = db.relationship("User")
# OIDC database models: authorization codes, tokens, clients, and related entities.
# OIDC and OAuth persistence entities:
# clients, authorization codes, and tokens are stored for server-side validation,
# expiry checks, revocation, and OAuth grant processing.
# Database-backed OIDC models:
# OAuth clients, authorization codes, and tokens include the fields needed for
# validation, userinfo responses, expiry, and revocation.