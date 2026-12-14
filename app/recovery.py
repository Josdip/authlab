import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.auth import (
    LoginRequest, PasswordProof, account_session, audit, failure_budget,
    invalidate_sessions, sign_in, verify_account, write_db,
)
from app.database import get_db
from app.models import AuditEvent, RecoveryCode
from app.sessions import hash_token

router = APIRouter()


class RecoveryRequest(LoginRequest):
    code: str = Field(min_length=32, max_length=64)


@router.post("/account/recovery/codes")
def generate_codes(payload: PasswordProof, request: Request, db: Session = Depends(write_db)):
    session, user = account_session(request, db)
    if session.auth_method not in {"totp", "passkey"}:
        raise HTTPException(403, "Sign in with an enrolled factor to generate recovery codes")
    verify_account(db, user.username, payload.password)
    codes = [secrets.token_hex(16) for _ in range(8)]
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    db.add_all(RecoveryCode(code_hash=hash_token(code), user_id=user.id) for code in codes)
    audit(db, user.id, "recovery.codes_rotated")
    db.commit()
    return {"codes": codes}


@router.post("/login/recovery")
def recover(payload: RecoveryRequest, response: Response, db: Session = Depends(write_db)):
    user = verify_account(db, payload.username, payload.password)
    budget = failure_budget(db, f"recovery:{user.id}", 10)
    code = db.get(RecoveryCode, hash_token(payload.code.strip().lower()))
    if code is None or code.user_id != user.id:
        budget.failures += 1
        audit(db, user.id, "recovery.failed")
        db.commit()
        raise HTTPException(401, "Invalid recovery credentials")
    db.delete(code)
    invalidate_sessions(db, user.id)
    return sign_in(db, response, user, "recovery")


@router.get("/account/audit")
def audit_history(request: Request, db: Session = Depends(get_db)):
    session, user = account_session(request, db)
    if session.auth_method == "recovery":
        raise HTTPException(403, "Enroll a replacement passkey to view activity")
    events = db.scalars(select(AuditEvent).where(AuditEvent.user_id == user.id)
                        .order_by(AuditEvent.id.desc()).limit(50))
    return {"events": [
        {"event": event.event, "at": event.occurred_at.isoformat() + "Z"} for event in events
    ]}
