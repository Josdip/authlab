import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options, generate_registration_options,
    verify_authentication_response, verify_registration_response,
)
from webauthn.helpers import (
    options_to_json_dict, parse_authentication_credential_json, parse_client_data_json,
    parse_registration_credential_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, UserVerificationRequirement,
)

from app.auth import (
    PasswordProof, account_session, audit, failure_budget, invalidate_sessions,
    sign_in, verify_account, write_db,
)
from app.config import ORIGIN, RP_ID
from app.models import Passkey, PasskeyChallenge, RecoveryCode, User
from app.sessions import hash_token, utc_now

router = APIRouter()
REQUIRED = UserVerificationRequirement.REQUIRED


class PasskeyResponse(BaseModel):
    token: str = Field(min_length=32, max_length=128)
    credential: dict


def passkeys_for(db: Session, user_id: int):
    return list(db.scalars(select(Passkey).where(Passkey.user_id == user_id)))


def has_passkey(db: Session, user_id: int):
    return db.scalar(select(Passkey.credential_id).where(Passkey.user_id == user_id).limit(1)) is not None


def user_handle(user_id: int):
    return user_id.to_bytes(8, "big")


def descriptors(keys: list[Passkey]):
    return [PublicKeyCredentialDescriptor(id=key.credential_id) for key in keys]


def issue(db: Session, user_id: int, options, session_hash: str | None = None):
    db.execute(delete(PasskeyChallenge).where(PasskeyChallenge.expires_at <= utc_now()))
    token = secrets.token_urlsafe(32)
    db.execute(delete(PasskeyChallenge).where(
        PasskeyChallenge.user_id == user_id,
        PasskeyChallenge.session_hash == session_hash,
    ))
    db.add(PasskeyChallenge(
        token_hash=hash_token(token), user_id=user_id, challenge=options.challenge,
        expires_at=utc_now() + timedelta(minutes=2), session_hash=session_hash,
    ))
    db.commit()
    return {"token": token, "options": options_to_json_dict(options)}


def consume(db: Session, token: str, session_hash: str | None = None):
    row = db.get(PasskeyChallenge, hash_token(token))
    if row is None or row.expires_at <= utc_now() or row.session_hash != session_hash:
        raise HTTPException(401, "Passkey challenge expired or invalid")
    db.delete(row)
    return row


def deny_cross_origin(client_data_json: bytes):
    if parse_client_data_json(client_data_json).cross_origin:
        raise ValueError("Cross-origin WebAuthn ceremony")


@router.post("/account/passkey/start")
def start_registration(
    payload: PasswordProof, request: Request, db: Session = Depends(write_db),
):
    session, user = account_session(request, db)
    verify_account(db, user.username, payload.password)
    keys = passkeys_for(db, user.id)
    if keys and session.auth_method not in {"passkey", "recovery"}:
        raise HTTPException(403, "Passkey verification required")
    if len(keys) >= 10 and session.auth_method != "recovery":
        raise HTTPException(409, "Passkey limit reached")
    options = generate_registration_options(
        rp_id=RP_ID, rp_name="AuthLab", user_name=user.username, user_id=user_handle(user.id),
        authenticator_selection=AuthenticatorSelectionCriteria(user_verification=REQUIRED),
        exclude_credentials=descriptors(keys),
    )
    return issue(db, user.id, options, session.token_hash)


@router.post("/account/passkey/finish")
def finish_registration(
    payload: PasskeyResponse, request: Request, response: Response,
    db: Session = Depends(write_db),
):
    session, user = account_session(request, db)
    row = consume(db, payload.token, session.token_hash)
    if row.user_id != user.id:
        raise HTTPException(401, "Passkey challenge invalid")
    try:
        credential = parse_registration_credential_json(payload.credential)
        deny_cross_origin(credential.response.client_data_json)
        verified = verify_registration_response(
            credential=credential, expected_challenge=row.challenge,
            expected_rp_id=RP_ID, expected_origin=ORIGIN, require_user_verification=True,
        )
        if db.get(Passkey, verified.credential_id) is not None:
            raise ValueError("Duplicate credential")
    except (WebAuthnException, ValueError, TypeError):
        audit(db, user.id, "passkey.enrollment_failed")
        db.commit()
        raise HTTPException(400, "Passkey registration could not be verified")

    if session.auth_method == "recovery":
        db.execute(delete(Passkey).where(Passkey.user_id == user.id))
        db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
        audit(db, user.id, "passkey.replaced_after_recovery")
    db.add(Passkey(
        credential_id=verified.credential_id, user_id=user.id, public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
    ))
    audit(db, user.id, "passkey.enrolled")
    invalidate_sessions(db, user.id)
    return sign_in(db, response, user, "passkey")


def start_assertion(db: Session, user_id: int):
    keys = passkeys_for(db, user_id)
    options = generate_authentication_options(
        rp_id=RP_ID, user_verification=REQUIRED, allow_credentials=descriptors(keys),
    )
    return issue(db, user_id, options)


@router.post("/login/passkey")
def finish_assertion(payload: PasskeyResponse, response: Response, db: Session = Depends(write_db)):
    row = consume(db, payload.token)
    budget = failure_budget(db, f"passkey:{row.user_id}", 10)
    try:
        credential = parse_authentication_credential_json(payload.credential)
        deny_cross_origin(credential.response.client_data_json)
        key = db.get(Passkey, credential.raw_id)
        if key is None or key.user_id != row.user_id:
            raise ValueError("Unknown credential")
        handle = credential.response.user_handle
        if handle is not None and handle != user_handle(row.user_id):
            raise ValueError("Wrong account handle")
        verified = verify_authentication_response(
            credential=credential, expected_challenge=row.challenge,
            expected_rp_id=RP_ID, expected_origin=ORIGIN,
            credential_public_key=key.public_key, credential_current_sign_count=key.sign_count,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, TypeError):
        budget.failures += 1
        audit(db, row.user_id, "passkey.assertion_failed")
        db.commit()
        raise HTTPException(401, "Passkey assertion could not be verified")
    key.sign_count = verified.new_sign_count
    return sign_in(db, response, db.get(User, row.user_id), "passkey")
