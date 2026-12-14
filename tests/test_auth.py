from datetime import datetime, timedelta, timezone

import pyotp


ACCOUNT = {"username": "labuser", "password": "long-test-password"}


def register_and_login(client):
    assert client.post("/register", json=ACCOUNT).status_code == 201
    assert client.post("/login", json=ACCOUNT).json()["auth_method"] == "password"


def test_totp_enrollment_enforcement_and_replay(client, monkeypatch):
    now = datetime(2026, 1, 1, 12)
    monkeypatch.setattr("app.main.utc_now", lambda: now)
    register_and_login(client)
    old_cookie = client.cookies["authlab_session"]
    setup = client.post("/account/totp/start", json={"password": ACCOUNT["password"]})
    assert setup.status_code == 200
    totp = pyotp.TOTP(setup.json()["secret"])
    code = totp.at(now.replace(tzinfo=timezone.utc).timestamp())
    response = client.post("/account/totp/confirm", json={"code": code})
    assert response.json()["auth_method"] == "totp"
    client.cookies.clear()
    assert client.get("/me", headers={"Cookie": f"authlab_session={old_cookie}"}).status_code == 401

    challenge = client.post("/login", json=ACCOUNT).json()
    assert challenge["mfa_required"] == "totp"
    assert client.get("/me").status_code == 401
    payload = {"challenge": challenge["challenge"], "code": code}
    assert client.post("/login/totp", json=payload).status_code == 401
    now += timedelta(seconds=30)
    payload["code"] = totp.at(now.replace(tzinfo=timezone.utc).timestamp())
    assert client.post("/login/totp", json=payload).status_code == 200
    assert client.post("/login/totp", json=payload).status_code == 401


def test_cross_origin_post_and_validation_redaction(client):
    response = client.post("/register", json=ACCOUNT, headers={"Origin": "https://other.example"})
    assert response.status_code == 403
    response = client.post("/register", json={**ACCOUNT, "password": "secret123"})
    assert response.status_code == 422
    assert "secret123" not in response.text


def test_password_rate_limit(client):
    assert client.post("/register", json=ACCOUNT).status_code == 201
    wrong = {**ACCOUNT, "password": "incorrect"}
    for _ in range(10):
        assert client.post("/login", json=wrong).status_code == 401
    assert client.post("/login", json=ACCOUNT).status_code == 429


def test_existing_browser_entry_points(client):
    homepage = client.get("/")
    assert homepage.status_code == 200
    assert "/static/app.js" in homepage.text
    assert "frame-ancestors 'none'" in homepage.headers["content-security-policy"]
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/health").json() == {"status": "healthy"}
    assert client.get("/docs").status_code == 200
    register_and_login(client)
    assert client.post("/register", json=ACCOUNT).status_code == 409
    assert client.get("/me").headers["cache-control"] == "no-store"
    assert client.post("/logout").status_code == 200
    assert client.get("/me").status_code == 401
