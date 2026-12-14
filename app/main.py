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
    version="0.2.0"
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
def home():
    return {
        "application": "AuthLab",
        "status": "running",
        "version": "0.2.0"
    }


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

    return {
        "message": "Password verified successfully",
        "username": user.username
    }
