from datetime import timezone

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import (
    LoginRequest, PasswordProof, account_session, audit, failure_budget,
    invalidate_sessions, issue_challenge, read_challenge, sign_in, verify_account,
    write_db,
)
from app.config import ORIGIN, SECURE_COOKIE
from app.database import Base, engine, get_db
from app.models import TotpCredential, User
from app.passkeys import has_passkey, router as passkey_router, start_assertion
from app.recovery import router as recovery_router
from app.security import hash_password
from app.sessions import COOKIE_NAME, revoke_session, utc_now
from app.totp import (
    decrypt_secret, encrypt_secret, generate_provisioning_uri, generate_qr_code,
    generate_secret, verify_totp,
)

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="AuthLab",
    description="Phishing-Resistant Authentication Lab",
    version="0.4.0"
)

app.include_router(passkey_router)
app.include_router(recovery_router)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    origin = request.headers.get("origin")
    site = request.headers.get("sec-fetch-site")
    if request.method == "POST" and (
        origin not in (None, ORIGIN) or site not in (None, "same-origin")
    ):
        response = JSONResponse({"detail": "Origin rejected"}, status_code=403)
    else:
        response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    if SECURE_COOKIE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"

    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "connect-src 'self'; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )

    return response


@app.exception_handler(RequestValidationError)
async def invalid_input(request, exc):
    return JSONResponse({"detail": "Invalid input"}, status_code=422)


app.mount(
    "/static",
    StaticFiles(directory="static"),
    name="static"
)

templates = Jinja2Templates(
    directory="templates"
)


class RegisterRequest(BaseModel):
    username: str = Field(
        min_length=3,
        max_length=50,
        pattern=r"^[a-zA-Z0-9_.-]+$"
    )
    password: str = Field(
        min_length=15,
        max_length=128
    )


@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html"
    )


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.post("/register", status_code=201)
def register(
    request: RegisterRequest,
    db: Session = Depends(get_db)
):
    user = User(
        username=request.username.lower(),
        password_hash=hash_password(request.password)
    )

    db.add(user)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Username already registered"
        )

    db.refresh(user)

    return {
        "message": "User registered successfully",
        "username": user.username
    }


class TotpCode(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class TotpLogin(TotpCode):
    challenge: str = Field(min_length=32, max_length=128)


@app.post("/login")
def login(request: LoginRequest, response: Response, db: Session = Depends(write_db)):
    user = verify_account(db, request.username, request.password)
    if has_passkey(db, user.id):
        return {"mfa_required": "passkey", **start_assertion(db, user.id)}
    credential = db.get(TotpCredential, user.id)
    if credential and credential.enabled:
        challenge = issue_challenge(db, user.id)
        db.commit()
        return {"mfa_required": "totp", "challenge": challenge}
    return sign_in(db, response, user, "password")


def check_totp(credential: TotpCredential, code: str):
    now = utc_now().replace(tzinfo=timezone.utc)
    step = int(now.timestamp()) // 30
    if step <= credential.last_used_step:
        return False
    if not verify_totp(decrypt_secret(credential.encrypted_secret), code, at=now):
        return False
    credential.last_used_step = step
    return True


@app.post("/login/totp")
def finish_totp(payload: TotpLogin, response: Response, db: Session = Depends(write_db)):
    challenge = read_challenge(db, payload.challenge)
    if has_passkey(db, challenge.user_id):
        raise HTTPException(401, "Passkey verification required")
    budget = failure_budget(db, f"totp:{challenge.user_id}", 10)
    credential = db.get(TotpCredential, challenge.user_id)
    if not credential or not credential.enabled or not check_totp(credential, payload.code):
        audit(db, challenge.user_id, "totp.failed")
        challenge.attempts += 1
        budget.failures += 1
        db.commit()
        raise HTTPException(401, "Invalid or previously used code")
    user = db.get(User, challenge.user_id)
    db.delete(challenge)
    return sign_in(db, response, user, "totp")


@app.post("/account/totp/start")
def start_totp(payload: PasswordProof, request: Request, db: Session = Depends(write_db)):
    session, user = account_session(request, db)
    if session.auth_method in {"passkey", "recovery"}:
        raise HTTPException(403, "This account uses passkey authentication")
    verify_account(db, user.username, payload.password)
    credential = db.get(TotpCredential, user.id)
    if credential and credential.enabled:
        raise HTTPException(409, "Authenticator app already enrolled")
    secret = generate_secret()
    encrypted = encrypt_secret(secret)
    if credential:
        credential.encrypted_secret = encrypted
    else:
        db.add(TotpCredential(user_id=user.id, encrypted_secret=encrypted))
    qr = generate_qr_code(generate_provisioning_uri(user.username, secret))
    db.commit()
    return {"secret": secret, "qr": qr}


@app.post("/account/totp/confirm")
def confirm_totp(
    payload: TotpCode, request: Request, response: Response, db: Session = Depends(write_db),
):
    session, user = account_session(request, db)
    if session.auth_method in {"passkey", "recovery"}:
        raise HTTPException(403, "This account uses passkey authentication")
    credential = db.get(TotpCredential, user.id)
    if not credential or credential.enabled:
        raise HTTPException(409, "No pending authenticator app enrollment")
    budget = failure_budget(db, f"totp:{user.id}", 10)
    if not check_totp(credential, payload.code):
        budget.failures += 1
        db.commit()
        raise HTTPException(401, "Invalid code")
    audit(db, user.id, "totp.enrolled")
    credential.enabled = True
    invalidate_sessions(db, user.id)
    return sign_in(db, response, user, "totp")


@app.get("/me")
def current_user(request: Request, db: Session = Depends(get_db)):
    session, user = account_session(request, db)
    totp = db.get(TotpCredential, user.id)
    return {
        "username": user.username,
        "auth_method": session.auth_method,
        "session_expires": session.expires_at,
        "totp_enabled": bool(totp and totp.enabled),
        "passkey_enabled": has_passkey(db, user.id),
    }


@app.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(write_db)):
    revoke_session(db, request.cookies.get(COOKIE_NAME, ""))
    response.delete_cookie(
        COOKIE_NAME, path="/", httponly=True, secure=SECURE_COOKIE, samesite="strict",
    )
    return {"message": "Logged out successfully"}
