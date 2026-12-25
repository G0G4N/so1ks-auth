import os

import redis


def get_redis_client():
    password = os.environ["REDIS_PASSWORD"]

    if not password:
        raise RuntimeError("REDIS_PASSWORD is not configured")

    return redis.Redis(
        host=os.environ.get("REDIS_HOST", "127.0.0.1"),
        port=int(os.environ.get("REDIS_PORT", "6379")),
        db=int(os.environ.get("REDIS_DB", "0")),
        password=password,
        socket_connect_timeout=3,
        socket_timeout=3,
        decode_responses=True,
    )
# Redis helper: creates the shared Redis connection used by authentication services.
# Redis connection helper:
# authentication services share this client for pending OAuth state and rate limiting.
# Redis client factory:
# provide a shared connection for pending OAuth state and authentication services.