import secrets
from datetime import datetime,timedelta,timezone
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.refresh_token import RefreshToken


class RefreshTokenRepository:
    def __init__(self,session:AsyncSession)->None:
        self.session=session

    async def create_refresh_token(
        self, user_id:str, client_id:str
    )