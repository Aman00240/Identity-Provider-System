import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import hash_token
from app.models.refresh_token import RefreshToken


class RefreshTokenRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_refresh_token(
        self, user_id: uuid.UUID, client_id: str, family_id: uuid.UUID | None = None
    ) -> tuple[str, RefreshToken]:
        raw_token = secrets.token_urlsafe(64)
        token_record = RefreshToken(
            token_hash=hash_token(raw_token),
            family_id=family_id or uuid.UUID,
            user_id=user_id,
            client_id=client_id,
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )

        self.session.add(token_record)
        await self.session.commit()
        await self.session.refresh(token_record)

        return raw_token, token_record

    async def get_by_raw_token(self, raw_token: str) -> RefreshToken | None:
        stmt = (
            select(RefreshToken)
            .where(RefreshToken.token_hash == hash_token(raw_token))
            .with_for_update()
        )
        
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def rotate_refresh_token(
        self, old_token: RefreshToken
    ) -> tuple[str, RefreshToken]:
        old_token.revoked = True

        raw_token = secrets.token_urlsafe(64)

        new_token = RefreshToken(
            token_hash=hash_token(raw_token),
            family_id=old_token.family_id,
            user_id=old_token.user_id,
            client_id=old_token.client_id,
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )

        self.session.add(new_token)
        await self.session.commit()
        await self.session.refresh(new_token)

        return raw_token, new_token

    async def revoke_family(self, family_id: uuid.UUID) -> None:
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id)
            .values(revoked=True)
        )

        await self.session.execute(stmt)
        await self.session.commit()
