import secrets
from datetime import timedelta

from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from app.config import SECURE_COOKIE
from app.database import get_db
from app.models import AuditEvent, AuthSession, FailureBudget, MfaChallenge, PasskeyChallenge, User
from app.security import hash_password, verify_password
from app.sessions import COOKIE_NAME, SESSION_DURATION, create_session, get_session, hash_token, utc_now


def write_db(db: Session = Depends(get_db)):
    # Serialize authentication writes across SQLite connections and workers.
    db.execute(text("BEGIN IMMEDIATE"))
    return db


def account_session(request: Request, db: Session):
    session = get_session(db, request.cookies.get(COOKIE_NAME, ""))
    if not session:
        raise HTTPException(401, "Authentication required")
    return session, db.get(User, session.user_id)


def audit(db: Session, user_id: int, event: str):
    db.add(AuditEvent(user_id=user_id, event=event, occurred_at=utc_now()))


def sign_in(db: Session, response: Response, user: User, method: str):
    audit(db, user.id, f"signin.{method}")
    duration = timedelta(minutes=10) if method == "recovery" else SESSION_DURATION
    token = create_session(db, user.id, method, duration)
    username = user.username
    db.commit()
    response.set_cookie(
        COOKIE_NAME, token, max_age=int(duration.total_seconds()), httponly=True,
        secure=SECURE_COOKIE, samesite="strict",
    )
    return {"username": username, "auth_method": method}


def invalidate_sessions(db: Session, user_id: int):
    db.execute(delete(AuthSession).where(AuthSession.user_id == user_id))
    db.execute(delete(MfaChallenge).where(MfaChallenge.user_id == user_id))
    db.execute(delete(PasskeyChallenge).where(PasskeyChallenge.user_id == user_id))


def failure_budget(db: Session, scope: str, limit: int):
    now = utc_now()
    db.execute(delete(FailureBudget).where(FailureBudget.expires_at <= now))
    budget = db.get(FailureBudget, scope)
    if budget is None:
        budget = FailureBudget(scope=scope, failures=0, expires_at=now + timedelta(minutes=10))
        db.add(budget)
    if budget.failures >= limit:
        raise HTTPException(429, "Too many attempts. Try again later.")
    return budget


def issue_challenge(db: Session, user_id: int):
    db.execute(delete(MfaChallenge).where(
        (MfaChallenge.expires_at <= utc_now()) | (MfaChallenge.user_id == user_id),
    ))
    token = secrets.token_urlsafe(32)
    db.add(MfaChallenge(
        user_id=user_id, token_hash=hash_token(token),
        expires_at=utc_now() + timedelta(minutes=5),
    ))
    return token


def read_challenge(db: Session, token: str):
    challenge = db.scalar(select(MfaChallenge).where(
        MfaChallenge.token_hash == hash_token(token),
        MfaChallenge.expires_at > utc_now(),
        MfaChallenge.attempts < 5,
    ))
    if challenge is None:
        raise HTTPException(401, "Sign-in challenge expired or invalid")
    return challenge


DUMMY_HASH = hash_password("dummy-password-not-an-account")


class LoginRequest(BaseModel):
    username: str = Field(
        min_length=1,
        max_length=50
    )
    password: str = Field(
        min_length=1,
        max_length=128
    )


class PasswordProof(BaseModel):
    password: str = Field(min_length=1, max_length=128)


def verify_account(db: Session, username: str, password: str):
    username = username.lower()
    budget = failure_budget(db, f"password:{username}", 10)
    user = db.scalar(select(User).where(User.username == username))
    valid = verify_password(password, user.password_hash if user else DUMMY_HASH)
    if not user or not valid:
        budget.failures += 1
        if user:
            audit(db, user.id, "password.failed")
        db.commit()
        raise HTTPException(401, "Invalid username or password")
    return user


