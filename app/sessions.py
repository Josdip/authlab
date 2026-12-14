import hashlib
import secrets

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuthSession


SESSION_DURATION = timedelta(minutes=30)
COOKIE_NAME = "authlab_session"


def utc_now():
    return datetime.now(
        timezone.utc
    ).replace(tzinfo=None)


def hash_token(token: str) -> str:
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_session(
    db: Session,
    user_id: int,
    auth_method: str,
    duration: timedelta = SESSION_DURATION,
) -> str:

    token = secrets.token_urlsafe(32)

    session = AuthSession(
        user_id=user_id,
        token_hash=hash_token(token),
        auth_method=auth_method,
        expires_at=utc_now() + duration
    )

    db.add(session)

    return token


def get_session(
    db: Session,
    token: str
):

    if not token or len(token) > 128:
        return None

    session = db.scalar(
        select(AuthSession).where(
            AuthSession.token_hash == hash_token(token)
        )
    )

    if not session:
        return None

    if session.expires_at <= utc_now():
        db.delete(session)
        db.commit()
        return None

    return session


def revoke_session(
    db: Session,
    token: str
):

    session = get_session(db, token)

    if session:
        db.delete(session)
        db.commit()
