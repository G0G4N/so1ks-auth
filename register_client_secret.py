import os
from pathlib import Path

from argon2 import PasswordHasher

from app import app
from extensions import db
from oidc_models import OAuthClient

SECRET_FILE = Path("/mnt/server/websites/so1ks/.env")

def main():
    values = [
        line.split("=", 1)[1].strip()
        for line in SECRET_FILE.read_text().splitlines()
        if line.startswith("SO1KS_OAUTH_CLIENT_SECRET=")
    ]

    if len(values) != 1 or len(values[0]) < 40:
        raise RuntimeError("OAuth client secret is missing or invalid")

    with app.app_context():
        client = db.session.scalar(
            db.select(OAuthClient).where(
                OAuthClient.client_id == "so1ks"
            )
        )

        if client is None:
            raise RuntimeError("SO1KS client not found")

        if client.client_secret_hash:
            raise RuntimeError("Client secret already registered")

        client.client_secret_hash = PasswordHasher().hash(values[0])

        metadata = dict(client.client_metadata)
        metadata["token_endpoint_auth_method"] = "client_secret_basic"
        client.set_client_metadata(metadata)

        db.session.commit()

        print("SO1KS client secret hash registered successfully")


if __name__ == "__main__":
    main()
# OAuth client registration helper: hashes and stores confidential client secrets.
# OAuth client registration utility:
# this script creates or updates confidential client records and stores only a
# derived secret hash, never the original shared secret.
# OAuth client registration utility:
# generate or update a confidential client record and store only a hash.