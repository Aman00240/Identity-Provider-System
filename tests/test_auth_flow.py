import uuid
from urllib.parse import parse_qs, urlparse

from httpx import AsyncClient

from app.config import settings

REDIRECT_URI = "http://localhost:3000/callback"


async def _register_user_and_client(
    client: AsyncClient,
) -> tuple[str, str, str, str]:
    suffix = uuid.uuid4().hex[:8]
    email = f"user_{suffix}@example.com"
    password = "password123"
    client_id = f"app-{suffix}"
    client_secret = f"supersecretkey_{suffix}_12345"

    user_res = await client.post(
        "/users/register",
        json={"email": email, "password": password},
    )
    assert user_res.status_code == 201

    client_res = await client.post(
        "/clients/register",
        json={
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uris": [REDIRECT_URI],
        },
    )
    assert client_res.status_code == 201

    return email, password, client_id, client_secret


async def _login_and_get_code(
    client: AsyncClient,
    email: str,
    password: str,
    client_id: str,
    code_challenge: str,
    state: str = "test-state",
) -> str:
    login_res = await client.post(
        "/auth/login",
        data={
            "email": email,
            "password": password,
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
        },
    )
    assert login_res.status_code == 302
    parsed = urlparse(login_res.headers["location"])
    params = parse_qs(parsed.query)
    assert params["state"][0] == state
    return params["code"][0]


async def test_jwks_endpoint(client: AsyncClient):
    res = await client.get("/.well-known/jwks.json")
    assert res.status_code == 200
    keys = res.json()["keys"]
    assert len(keys) == 1
    assert keys[0]["kty"] == "RSA"
    assert keys[0]["alg"] == settings.ALGORITHM
    assert keys[0]["kid"] == settings.KEY_ID


async def test_duplicate_registration_rejected(client: AsyncClient):
    email, password, client_id, client_secret = await _register_user_and_client(client)

    dup_user = await client.post(
        "/users/register", json={"email": email, "password": password}
    )
    assert dup_user.status_code == 400

    dup_client = await client.post(
        "/clients/register",
        json={
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uris": [REDIRECT_URI],
        },
    )
    assert dup_client.status_code == 400


async def test_full_pkce_flow_and_users_me(
    client: AsyncClient, pkce_pair: tuple[str, str]
):
    email, password, client_id, client_secret = await _register_user_and_client(client)
    verifier, challenge = pkce_pair

    # 1. Authorize page renders
    auth_res = await client.get(
        "/auth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "xyz",
        },
    )
    assert auth_res.status_code == 200

    # 2. Login -> auth code
    code = await _login_and_get_code(client, email, password, client_id, challenge)

    # 3. Exchange code + verifier for tokens
    token_res = await client.post(
        "/auth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": verifier,
        },
    )
    assert token_res.status_code == 200
    tokens = token_res.json()
    assert tokens["token_type"] == "bearer"
    assert tokens["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert "access_token" in tokens
    assert "refresh_token" in tokens

    # 4. Access protected endpoint
    me_res = await client.get(
        "/users/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["email"] == email

    # 5. Auth code cannot be replayed (atomic Redis GETDEL)
    replay_res = await client.post(
        "/auth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": verifier,
        },
    )
    assert replay_res.status_code == 400


async def test_pkce_and_open_redirect_security(
    client: AsyncClient, pkce_pair: tuple[str, str]
):
    email, password, client_id, client_secret = await _register_user_and_client(client)
    _, challenge = pkce_pair

    # Open redirect blocked on /auth/login
    evil_login = await client.post(
        "/auth/login",
        data={
            "email": email,
            "password": password,
            "client_id": client_id,
            "redirect_uri": "https://evil.example.com/steal",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert evil_login.status_code == 400

    # Wrong PKCE code_verifier rejected
    code = await _login_and_get_code(client, email, password, client_id, challenge)
    bad_pkce = await client.post(
        "/auth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": "x" * 64,
        },
    )
    assert bad_pkce.status_code == 400
    assert bad_pkce.json()["detail"] == "invalid_grant"


async def test_refresh_rotation_reuse_detection_and_revocation(
    client: AsyncClient, pkce_pair: tuple[str, str]
):
    email, password, client_id, client_secret = await _register_user_and_client(client)
    verifier, challenge = pkce_pair

    # Initial exchange -> R1
    code = await _login_and_get_code(client, email, password, client_id, challenge)
    res1 = await client.post(
        "/auth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": verifier,
        },
    )
    assert res1.status_code == 200
    r1 = res1.json()["refresh_token"]

    # Normal rotation -> R2
    res2 = await client.post(
        "/auth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": r1,
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    assert res2.status_code == 200
    r2 = res2.json()["refresh_token"]
    assert r2 != r1

    # Replay R1 -> triggers family revocation
    replay_r1 = await client.post(
        "/auth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": r1,
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    assert replay_r1.status_code == 400
    assert replay_r1.json()["detail"] == "invalid_grant"

    # R2 must now be dead because its family was revoked
    use_r2 = await client.post(
        "/auth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": r2,
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    assert use_r2.status_code == 400
    assert use_r2.json()["detail"] == "invalid_grant"

    # Explicit revocation via /auth/revoke -> R3
    code2 = await _login_and_get_code(client, email, password, client_id, challenge)
    res3 = await client.post(
        "/auth/token",
        data={
            "grant_type": "authorization_code",
            "code": code2,
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": verifier,
        },
    )
    r3 = res3.json()["refresh_token"]

    revoke_res = await client.post(
        "/auth/revoke",
        data={
            "token": r3,
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    assert revoke_res.status_code == 200

    use_r3 = await client.post(
        "/auth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": r3,
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    assert use_r3.status_code == 400
    assert use_r3.json()["detail"] == "invalid_grant"
