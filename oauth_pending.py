import json
import secrets

from redis_client import get_redis_client


PENDING_TTL_SECONDS = 300
KEY_PREFIX = "so1ks:auth:oauth:pending:"


def create_pending(data):
    """Store pending authorization data and return an opaque reference."""
    if not isinstance(data, dict):
        raise ValueError("Pending authorization data must be a dictionary")

    reference = secrets.token_urlsafe(32)
    key = KEY_PREFIX + reference

    client = get_redis_client()
    client.set(key, json.dumps(data), ex=PENDING_TTL_SECONDS)

    return reference


def get_pending(reference):
    """Read pending authorization data without consuming it."""
    if not isinstance(reference, str) or not reference:
        return None

    client = get_redis_client()
    value = client.get(KEY_PREFIX + reference)

    return json.loads(value) if value is not None else None


def consume_pending(reference):
    """Atomically retrieve and delete pending authorization data."""
    if not isinstance(reference, str) or not reference:
        return None

    client = get_redis_client()
    value = client.getdel(KEY_PREFIX + reference)

    return json.loads(value) if value is not None else None

def validate_pending(reference, browser_binding):
    """Validate a pending OAuth request without consuming it."""
    if not reference or not browser_binding:
        return None

    pending = get_pending(reference)

    if not pending:
        return None

    stored_binding = pending.get("browser_binding")

    if not isinstance(stored_binding, str):
        return None

    if not secrets.compare_digest(stored_binding, browser_binding):
        return None

    return pending

def consume_validated_pending(reference, browser_binding):
    """Consume once, then verify the browser binding."""
    if not reference or not browser_binding:
        return None

    pending = consume_pending(reference)

    if not pending:
        return None

    stored_binding = pending.get("browser_binding")

    if not isinstance(stored_binding, str):
        return None

    if not secrets.compare_digest(stored_binding, browser_binding):
        return None

    return pending
# Pending OAuth state: validates, stores, and consumes requests between redirects.
# Short-lived pending OAuth state:
# Redis stores a browser-bound authorization request until the account-side login
# flow completes. Browser binding and server validation prevent replay and mismatch.
# Redis pending-OAuth helpers:
# create, consume, and validate short-lived authorization state that is bound to
# the browser session and cannot be replayed after consumption.