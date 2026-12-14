import base64
import hashlib
import json
import secrets
from datetime import timedelta

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from app.sessions import utc_now
from test_auth import ACCOUNT, register_and_login


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class TestAuthenticator:
    __test__ = False

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = secrets.token_bytes(32)

    def response(
        self, ceremony, *, registration=False, flags=5, rp="localhost",
        origin="http://localhost:8000", count=1, cross_origin=False,
    ):
        options = ceremony["options"]
        client_data = json.dumps({
            "type": "webauthn.create" if registration else "webauthn.get",
            "challenge": options["challenge"],
            "origin": origin,
            "crossOrigin": cross_origin,
        }).encode()
        auth_data = hashlib.sha256(rp.encode()).digest()
        auth_data += bytes([flags | 64 if registration else flags])
        auth_data += (0 if registration else count).to_bytes(4, "big")
        response = {"clientDataJSON": encode(client_data)}
        if registration:
            key = self.key.public_key().public_numbers()
            cose = cbor2.dumps({
                1: 2, 3: -7, -1: 1,
                -2: key.x.to_bytes(32, "big"),
                -3: key.y.to_bytes(32, "big"),
            })
            auth_data += bytes(16) + len(self.credential_id).to_bytes(2, "big")
            auth_data += self.credential_id + cose
            response["attestationObject"] = encode(cbor2.dumps({
                "fmt": "none", "attStmt": {}, "authData": auth_data,
            }))
        else:
            signed = auth_data + hashlib.sha256(client_data).digest()
            response.update(
                authenticatorData=encode(auth_data),
                signature=encode(self.key.sign(signed, ec.ECDSA(hashes.SHA256()))),
            )
        credential_id = encode(self.credential_id)
        return {
            "token": ceremony["token"],
            "credential": {
                "id": credential_id, "rawId": credential_id,
                "type": "public-key", "response": response,
            },
        }


def begin_registration(client):
    result = client.post("/account/passkey/start", json={"password": ACCOUNT["password"]})
    assert result.status_code == 200, result.text
    ceremony = result.json()
    assert ceremony["options"]["authenticatorSelection"]["userVerification"] == "required"
    return ceremony


def enroll(client, authenticator):
    ceremony = begin_registration(client)
    payload = authenticator.response(ceremony, registration=True)
    response = client.post("/account/passkey/finish", json=payload)
    assert response.status_code == 200, response.text
    assert response.json()["auth_method"] == "passkey"


def begin_assertion(client):
    response = client.post("/login", json=ACCOUNT)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["mfa_required"] == "passkey"
    assert result["options"]["userVerification"] == "required"
    assert "set-cookie" not in response.headers
    return result


@pytest.mark.parametrize("invalid", [
    {"flags": 1},
    {"origin": "https://other.example"},
    {"rp": "other.example"},
    {"cross_origin": True},
])
def test_registration_requires_user_verification_and_correct_context(client, invalid):
    register_and_login(client)
    authenticator = TestAuthenticator()
    ceremony = begin_registration(client)
    response = client.post("/account/passkey/finish", json=authenticator.response(
        ceremony, registration=True, **invalid,
    ))
    assert response.status_code == 400
    assert client.post("/account/passkey/finish", json=authenticator.response(
        ceremony, registration=True,
    )).status_code == 401
    assert client.get("/me").json()["passkey_enabled"] is False


@pytest.mark.parametrize("invalid", [
    {"flags": 1},
    {"origin": "https://other.example"},
    {"rp": "other.example"},
    {"cross_origin": True},
])
def test_assertion_requires_user_verification_and_correct_context(client, invalid):
    register_and_login(client)
    authenticator = TestAuthenticator()
    enroll(client, authenticator)
    client.cookies.clear()

    ceremony = begin_assertion(client)
    assert client.get("/me").status_code == 401
    response = client.post("/login/passkey", json=authenticator.response(ceremony, **invalid))
    assert response.status_code == 401
    assert client.post("/login/passkey", json=authenticator.response(ceremony)).status_code == 401
    assert client.get("/me").status_code == 401


def test_passkey_signed_assertions_expiry_and_counter(client, monkeypatch):
    register_and_login(client)
    authenticator = TestAuthenticator()
    enroll(client, authenticator)
    client.cookies.clear()

    ceremony = begin_assertion(client)
    later = utc_now() + timedelta(minutes=3)
    with monkeypatch.context() as clock:
        clock.setattr("app.passkeys.utc_now", lambda: later)
        assert client.post(
            "/login/passkey", json=authenticator.response(ceremony),
        ).status_code == 401

    ceremony = begin_assertion(client)
    payload = authenticator.response(ceremony)
    assert client.post("/login/passkey", json=payload).json()["auth_method"] == "passkey"
    assert client.post("/login/passkey", json=payload).status_code == 401
    client.cookies.clear()
    ceremony = begin_assertion(client)
    assert client.post(
        "/login/passkey", json=authenticator.response(ceremony, count=1),
    ).status_code == 401
    ceremony = begin_assertion(client)
    assert client.post(
        "/login/passkey", json=authenticator.response(ceremony, count=2),
    ).status_code == 200


def test_recovery_is_single_use_and_requires_replacement_passkey(client):
    register_and_login(client)
    password = {"password": ACCOUNT["password"]}
    assert client.post("/account/recovery/codes", json=password).status_code == 403
    original = TestAuthenticator()
    enroll(client, original)
    old_cookie = client.cookies["authlab_session"]

    first_codes = client.post("/account/recovery/codes", json=password).json()["codes"]
    codes = client.post("/account/recovery/codes", json=password).json()["codes"]
    assert len(codes) == len(set(codes)) == 8
    client.cookies.clear()
    assert client.post("/login/recovery", json={**ACCOUNT, "code": first_codes[0]}).status_code == 401
    response = client.post("/login/recovery", json={**ACCOUNT, "code": codes[0]})
    assert response.json()["auth_method"] == "recovery"
    assert client.get("/account/audit").status_code == 403
    assert client.post("/account/recovery/codes", json=password).status_code == 403
    assert client.post("/account/totp/start", json=password).status_code == 403
    assert client.post("/login/recovery", json={**ACCOUNT, "code": codes[0]}).status_code == 401
    assert client.get("/me", headers={"Cookie": f"authlab_session={old_cookie}"}).status_code == 401

    replacement = TestAuthenticator()
    enroll(client, replacement)
    events = client.get("/account/audit").json()["events"]
    assert "passkey.replaced_after_recovery" in {event["event"] for event in events}
    assert codes[0] not in json.dumps(events)
    client.cookies.clear()
    ceremony = begin_assertion(client)
    assert client.post("/login/passkey", json=original.response(ceremony)).status_code == 401
    ceremony = begin_assertion(client)
    assert client.post("/login/passkey", json=replacement.response(ceremony)).status_code == 200


def test_registration_challenge_is_bound_to_initiating_session(client):
    register_and_login(client)
    authenticator = TestAuthenticator()
    ceremony = begin_registration(client)
    client.cookies.clear()
    assert client.post("/login", json=ACCOUNT).status_code == 200
    assert client.post("/account/passkey/finish", json=authenticator.response(
        ceremony, registration=True,
    )).status_code == 401


def test_audit_is_scoped_to_current_account(client):
    register_and_login(client)
    enroll(client, TestAuthenticator())
    assert client.get("/account/audit").status_code == 200
    client.cookies.clear()
    another = {**ACCOUNT, "username": "another-user"}
    assert client.post("/register", json=another).status_code == 201
    assert client.post("/login", json=another).status_code == 200
    events = client.get("/account/audit").json()["events"]
    assert [event["event"] for event in events] == ["signin.password"]


def test_passkey_enrollment_retires_pending_totp_sign_in(client, monkeypatch):
    from datetime import datetime, timezone

    import pyotp

    now = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    monkeypatch.setattr("app.main.utc_now", lambda: now.replace(tzinfo=None))
    register_and_login(client)
    setup = client.post("/account/totp/start", json={"password": ACCOUNT["password"]})
    assert setup.status_code == 200
    totp = pyotp.TOTP(setup.json()["secret"])
    assert client.post(
        "/account/totp/confirm", json={"code": totp.at(now.timestamp())},
    ).status_code == 200
    pending_totp = client.post("/login", json=ACCOUNT).json()
    assert pending_totp["mfa_required"] == "totp"

    authenticator = TestAuthenticator()
    enroll(client, authenticator)
    client.cookies.clear()
    now += timedelta(seconds=30)
    assert client.post("/login/totp", json={
        "challenge": pending_totp["challenge"], "code": totp.at(now.timestamp()),
    }).status_code == 401
    assert client.get("/me").status_code == 401
    ceremony = begin_assertion(client)
    assert client.post("/login/passkey", json=authenticator.response(ceremony)).status_code == 200
