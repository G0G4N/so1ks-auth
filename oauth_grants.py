from authlib.oauth2.rfc6749 import grants
from authlib.oidc.core import OpenIDCode, UserInfo
from joserfc.jwk import RSAKey

from extensions import db
from models import User
from oidc_models import OAuthAuthorizationCode


class SO1KSAuthorizationCodeGrant(grants.AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ["client_secret_basic"]

    def save_authorization_code(self, code, request):
        authorization_code = OAuthAuthorizationCode(
            code=code,
            client_id=request.client.client_id,
            redirect_uri=request.payload.redirect_uri,
            response_type="code",
            scope=request.scope,
            user_id=request.user.id,
            code_challenge=request.payload.data.get(
                "code_challenge"
            ),
            code_challenge_method=request.payload.data.get(
                "code_challenge_method"
            ),
            nonce=request.payload.data.get("nonce"),
        )

        db.session.add(authorization_code)
        db.session.commit()

        return authorization_code

    def query_authorization_code(self, code, client):
        authorization_code = db.session.scalar(
            db.select(OAuthAuthorizationCode).where(
                OAuthAuthorizationCode.code == code,
                OAuthAuthorizationCode.client_id == client.client_id,
            )
        )

        if authorization_code and not authorization_code.is_expired():
            return authorization_code

        return None

    def delete_authorization_code(self, authorization_code):
        db.session.delete(authorization_code)
        db.session.commit()

    def authenticate_user(self, authorization_code):
        user = db.session.get(
            User,
            authorization_code.user_id,
        )
        return None if user is None or user.is_banned else user


class SO1KSOpenIDCode(OpenIDCode):
    def __init__(self):
        super().__init__(require_nonce=True)

    def exists_nonce(self, nonce, request):
        return False

    def resolve_client_private_key(self, client):
        with open("/app/oidc_private.pem", "rb") as key_file:
            return RSAKey.import_key(
                key_file.read(),
                {"kid": "so1ks-oidc-1"},
            )

    def get_client_claims(self, client):
        return {
            "iss": "https://login.so1ks.org",
            "aud": client.get_client_id(),
        }

    def get_encode_header(self, client):
        return {
            "alg": "RS256",
            "kid": "so1ks-oidc-1",
        }

    def generate_user_info(self, user, scope):
        user_info = UserInfo(sub=str(user.id))
        user_info["is_banned"] = user.is_banned
        user_info["person_verified"] = user.person_verified
        user_info["permissions"] = [
            permission.name for permission in user.permissions
        ]

        if "profile" in scope:
            user_info["preferred_username"] = user.username
            user_info["name"] = user.username

        if "email" in scope:
            user_info["email"] = user.email
            user_info["email_verified"] = user.email_verified

        return user_info
# OAuth authorization grants: custom authorization-code behavior and OIDC claims.
# Custom OAuth grant behavior:
# authorization-code grants and OIDC-specific claims are extended here beyond
# Authlib's defaults, including account state and SO1KS public claims.
# OAuth grant implementations:
# this module extends Authlib authorization-code and OIDC grant handling with
# SO1KS account claims, expiry, and verification metadata.