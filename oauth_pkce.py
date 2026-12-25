from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc6749.errors import InvalidRequestError


class RequiredS256CodeChallenge(CodeChallenge):
    SUPPORTED_CODE_CHALLENGE_METHOD = ["S256"]

    def validate_code_challenge(self, grant, redirect_uri):
        request = grant.request

        challenge = request.payload.data.get("code_challenge")
        method = request.payload.data.get("code_challenge_method")

        if not challenge:
            raise InvalidRequestError(
                "PKCE code_challenge is required."
            )

        if method != "S256":
            raise InvalidRequestError(
                "PKCE code_challenge_method must be S256."
            )

        super().validate_code_challenge(grant, redirect_uri)

    def validate_code_verifier(self, grant, result):
        authorization_code = grant.request.authorization_code

        if not authorization_code.code_challenge:
            raise InvalidRequestError(
                "Authorization code has no PKCE challenge."
            )

        if authorization_code.code_challenge_method != "S256":
            raise InvalidRequestError(
                "Authorization code must use PKCE S256."
            )

        return super().validate_code_verifier(grant, result)
# OAuth PKCE: enforces secure S256 code challenges for public and confidential clients.
# OAuth PKCE extension:
# this module requires and validates the S256 code-challenge method so authorization
# codes cannot be exchanged without proof of possession of the original verifier.
# PKCE grant extension:
# require S256 challenge proofs and reject authorization requests that omit PKCE.