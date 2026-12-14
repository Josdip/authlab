import os
from functools import lru_cache
import base64
import io

from pathlib import Path

import pyotp
import qrcode

from cryptography.fernet import Fernet


@lru_cache(maxsize=1)
def cipher():
    key = os.environ.get("AUTHLAB_MFA_KEY")
    return Fernet(key.encode() if key else Path("data/totp.key").read_bytes().strip())


def generate_secret() -> str:
    return pyotp.random_base32()


def encrypt_secret(secret: str) -> str:
    return cipher().encrypt(
        secret.encode()
    ).decode()


def decrypt_secret(encrypted: str) -> str:
    return cipher().decrypt(
        encrypted.encode()
    ).decode()


def generate_provisioning_uri(
    username: str,
    secret: str
) -> str:

    return pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="AuthLab"
    )


def generate_qr_code(uri: str) -> str:
    image = qrcode.make(uri)

    buffer = io.BytesIO()
    image.save(buffer, format="PNG")

    encoded = base64.b64encode(
        buffer.getvalue()
    ).decode()

    return "data:image/png;base64," + encoded


def verify_totp(secret: str, code: str, at=None) -> bool:
    if len(code) != 6:
        return False

    if not code.isascii() or not code.isdigit():
        return False

    return pyotp.TOTP(secret).verify(
        code,
        for_time=at, valid_window=0
    )
