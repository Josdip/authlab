import pyotp

from app.totp import (
    generate_secret,
    encrypt_secret,
    decrypt_secret,
    generate_provisioning_uri,
    generate_qr_code,
    verify_totp
)


def test_secret_generation():
    secret = generate_secret()
    assert len(secret) >= 32


def test_unique_secrets():
    assert generate_secret() != generate_secret()


def test_secret_encryption():
    secret = generate_secret()
    encrypted = encrypt_secret(secret)

    assert encrypted != secret
    assert decrypt_secret(encrypted) == secret


def test_valid_totp():
    secret = generate_secret()
    code = pyotp.TOTP(secret).now()

    assert verify_totp(secret, code)


def test_invalid_totp():
    secret = generate_secret()
    valid = pyotp.TOTP(secret).now()

    invalid = str(
        (int(valid) + 1) % 1000000
    ).zfill(6)

    assert not verify_totp(secret, invalid)


def test_malformed_totp():
    secret = generate_secret()

    assert not verify_totp(secret, "abc123")
    assert not verify_totp(secret, "123")
    assert not verify_totp(secret, "")


def test_provisioning_uri():
    secret = generate_secret()

    uri = generate_provisioning_uri(
        "testuser", secret
    )

    assert uri.startswith("otpauth://totp/")
    assert "AuthLab" in uri


def test_qr_generation():
    secret = generate_secret()

    uri = generate_provisioning_uri(
        "testuser", secret
    )

    qr = generate_qr_code(uri)

    assert qr.startswith("data:image/png;base64,")
