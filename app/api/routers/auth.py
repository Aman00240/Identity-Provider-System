import secrets
import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.api.dependencies import (
    get_oauth_client_repo,
    get_refresh_token_repo,
    get_user_repo,
)
from app.config import settings
from app.core.cache import get_and_delete_authorization_code, save_authorization_code
from app.core.security import (
    create_access_token,
    verify_password,
    verify_pkce_challenge,
)
from app.repositories.oauth_client import OAuthClientRepository
from app.repositories.refresh_token import RefreshTokenRepository
from app.repositories.user import UserRepository

router = APIRouter(prefix="/auth", tags=["Authentication"])
templates = Jinja2Templates(directory="app/templates")


@router.post("/token")
async def token_endpoint(
    grant_type: str = Form(...),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    refresh_token: str | None = Form(None),
    client_id: str = Form(...),
    client_secret: str = Form(...),
    code_verifier: str | None = Form(None),
    client_repo: OAuthClientRepository = Depends(get_oauth_client_repo),
    refresh_token_repo: RefreshTokenRepository = Depends(get_refresh_token_repo),
):
    client = await client_repo.get_client_by_id(client_id)
    if not client or not verify_password(client_secret, client.client_secret_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid client credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if grant_type == "authorization_code":
        if not code or not redirect_uri or not code_verifier:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="code, redirect_uri, and code_verifier are required for authorization_code grant",
            )

        redis_payload = await get_and_delete_authorization_code(code)

        if not redis_payload:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired authorization code",
            )

        if redis_payload["client_id"] != client_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Authorization code does not belong to this client",
            )

        if redis_payload["redirect_uri"] != redirect_uri:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="redirect_uri does not match authorization request",
            )

        if not verify_pkce_challenge(code_verifier, redis_payload["code_challenge"]):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_grant",
            )

        user_id_str = redis_payload["user_id"]
        jwt_payload = {
            "sub": user_id_str,
            "aud": [client_id, "idp-api"],
            "azp": client_id,
        }

        access_token = create_access_token(data=jwt_payload)

        raw_refresh_token, _ = await refresh_token_repo.create_refresh_token(
            user_id=uuid.UUID(user_id_str), client_id=client_id
        )

        return {
            "access_token": access_token,
            "refresh_token": raw_refresh_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        }
    if grant_type == "refresh_token":
        if not refresh_token:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="refresh_token is required",
            )

        stored_token = await refresh_token_repo.get_by_raw_token(refresh_token)
        if not stored_token:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_grant",
            )

        if stored_token.revoked:
            await refresh_token_repo.revoke_family(stored_token.family_id)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_grant",
            )

        if stored_token.client_id != client_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="invalid_grant",
            )

        if stored_token.expires_at <= datetime.now(timezone.utc):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_grant"
            )

        new_refresh_token, _ = await refresh_token_repo.rotate_refresh_token(
            stored_token
        )

        jwt_payload = {
            "sub": str(stored_token.user_id),
            "aud": [client_id, "idp-api"],
            "azp": client_id,
        }

        access_token = create_access_token(data=jwt_payload)

        return {
            "access_token": access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        }
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="unsupported_grant_type",
    )


@router.post("/revoke", status_code=status.HTTP_200_OK)
async def revoke_token(
    token: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
    client_repo: OAuthClientRepository = Depends(get_oauth_client_repo),
    refresh_token_repo: RefreshTokenRepository = Depends(get_refresh_token_repo),
):
    client = await client_repo.get_client_by_id(client_id)
    if not client or not verify_password(client_secret, client.client_secret_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid client credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    stored_token = await refresh_token_repo.get_by_raw_token(token)

    if stored_token and stored_token.client_id == client_id:
        await refresh_token_repo.revoke_family(stored_token.family_id)

    return {"status": "revoked"}


@router.get("/authorize", response_class=HTMLResponse)
async def authorize_user(
    request: Request,
    response_type: str = Query(..., pattern="^code$"),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    code_challenge: str = Query(..., min_length=43, max_length=128),
    code_challenge_method: str = Query("S256", pattern="^S256$"),
    state: str = Query(None),
    client_repo: OAuthClientRepository = Depends(get_oauth_client_repo),
):
    client = await client_repo.get_client_by_id(client_id)

    if not client:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid client_id"
        )

    if redirect_uri not in client.redirect_uris:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid redirect_uri"
        )

    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
        },
    )


@router.post("/login")
async def process_login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    code_challenge: str = Form(..., min_length=43, max_length=128),
    code_challenge_method: str = Form("S256", pattern="^S256$"),
    state: str = Form(None),
    user_repo: UserRepository = Depends(get_user_repo),
    client_repo: OAuthClientRepository = Depends(get_oauth_client_repo),
):

    client = await client_repo.get_client_by_id(client_id)
    if not client:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid client_id"
        )

    if redirect_uri not in client.redirect_uris:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid redirect_uri"
        )

    user = await user_repo.get_user_by_email(email)
    if not user or not verify_password(password, user.hashed_password):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method,
                "error": "Invalid Email or Password",
            },
        )

    auth_code = secrets.token_urlsafe(32)

    await save_authorization_code(
        code=auth_code,
        user_id=str(user.id),
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )

    query_params = {"code": auth_code}
    if state:
        query_params["state"] = state

    final_redirect_url = f"{redirect_uri}?{urlencode(query_params)}"

    return RedirectResponse(url=final_redirect_url, status_code=status.HTTP_302_FOUND)
