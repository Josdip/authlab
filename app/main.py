from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi import Request, Response

from app.sessions import (
	COOKIE_NAME,
	create_session,
	get_session,
	revoke_session
)
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import Base, engine, get_db
from app.models import User
from app.security import hash_password, verify_password

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="AuthLab",
    description="Phishing-Resistant Authentication Lab",
    version="0.3.0"
)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )

    return response

app.mount(
    "/static",
    StaticFiles(directory="static"),
    name="static"
)

templates = Jinja2Templates(
    directory="templates"
)

DUMMY_HASH = hash_password("dummy-password-not-an-account")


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


class LoginRequest(BaseModel):
    username: str = Field(
        min_length=1,
        max_length=50
    )
    password: str = Field(
        min_length=1,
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


@app.post("/login")
def login(
    request: LoginRequest,
    response: Response,
    db: Session = Depends(get_db)
):
    user = db.scalar(
        select(User).where(
            User.username == request.username.lower()
        )
    )

    stored_hash = (
        user.password_hash if user else DUMMY_HASH
    )

    valid = verify_password(
        request.password, stored_hash
    )

    if not user or not valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    token = create_session(
        db,
        user.id,
        auth_method="password"
    )

    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=False,
        samesite="strict",
        max_age=1800,
        path="/"
    )

    return {
        "message": "Login successful",
        "username": user.username,
        "auth_method": "password"
    }

@app.get("/me")
def current_user(
    request: Request,
    db: Session = Depends(get_db)
):
    token = request.cookies.get(COOKIE_NAME)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication required"
        )

    session = get_session(db, token)

    if not session:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session"
        )

    user = db.get(User, session.user_id)

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid session"
        )

    return {
        "username": user.username,
        "auth_method": session.auth_method,
        "session_expires": session.expires_at
    }

@app.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    token = request.cookies.get(COOKIE_NAME)

    if token:
        revoke_session(db, token)

    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict"
    )

    return {
        "message": "Logged out successfully"
    }
