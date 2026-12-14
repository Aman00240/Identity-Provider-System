import json

import redis.asyncio as redis

from app.config import settings

redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)


async def save_authorization_code(
    code: str,
    user_id: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
):
    payload = {
        "user_id": user_id,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
    }

    await redis_client.set(f"auth_code:{code}", json.dumps(payload), ex=300)


async def get_and_delete_authorization_code(code: str) -> dict | None:
    data = await redis_client.getdel(f"auth_code:{code}")
    return json.loads(data) if data else None
