# AuthLab

AuthLab is a local authentication lab for testing password sign-in, authenticator apps, WebAuthn passkeys, and account recovery.

## Run locally

Use Python 3.12 on Linux or macOS. Run the commands from the repository root. If you already have an AuthLab database and TOTP key, keep both files. Startup adds the new tables alongside the existing tables.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
mkdir -p data
if [ ! -f data/totp.key ]; then
    (umask 077
     set -C
     python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())' > data/totp.key)
fi
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --loop uvloop
```

Open **http://localhost:8000**. Use the hostname in that address even though the server binds to the loopback IP. WebAuthn ties credentials to the relying party ID, which AuthLab derives from the configured hostname. The project uses the browser's native WebAuthn JSON methods and requires a browser that supports them.

| Setting | Default |
| --- | --- |
| `AUTHLAB_ORIGIN` | `http://localhost:8000`. For HTTPS, set the exact public origin including any non-default port. |
| `AUTHLAB_DB_PATH` | `data/authlab.db` |
| `AUTHLAB_MFA_KEY` | Reads `data/totp.key` when the environment variable is unset. Use the same key with the existing database. |

For HTTPS, terminate TLS at your trusted proxy and set `AUTHLAB_ORIGIN` to the browser-facing HTTPS origin. AuthLab then sets Secure session cookies and HSTS. Keep the database and encryption key in private storage. Back up both before changing configuration. Changing the RP hostname requires enrolling new passkeys for that hostname.

## Sign-in and recovery

| Account setup | Sign-in requirement |
| --- | --- |
| No enrolled factor | Password |
| Authenticator app enrolled | Password and current TOTP code |
| At least one passkey enrolled | Password and a WebAuthn assertion with user verification |

The dashboard enrolls factors after password confirmation. TOTP accepts the current 30-second step and records its use so the same code cannot be submitted twice. Passkeys take precedence over TOTP once enrolled. WebAuthn verifies the exact configured origin, RP ID, single-use challenge, signature, and user-verification flag. The sign counter is checked when the authenticator supplies one. Enrollment revokes existing sessions and signs you back in with the enrolled factor.

Generate recovery codes after enrolling a factor. Eight random codes are displayed once. Save them offline. Generating a new set replaces the previous one. Recovery requires the account password and one unused code. It revokes active sessions and opens a 10-minute session for enrolling a replacement passkey. Completing recovery revokes prior passkeys and remaining recovery codes. Generate a new set afterward. If you lose every enrolled factor and all recovery codes, there is no self-service reset.

The account dashboard displays up to 50 recent security events for the signed-in account. AuthLab stores recovery-code digests, encrypted TOTP secrets, and passkey public keys. Activity events contain neither factor secrets nor submitted credentials.

## Tests and CI

```sh
python -m pytest -q -W error
node --check static/app.js
```

Tests use a temporary SQLite database and an ephemeral Fernet key. Tests exercise signed WebAuthn registration and assertions with generated test credentials. GitHub Actions checks the pinned install, dependency consistency, tests, JavaScript syntax, and tracked filenames on pushes and pull requests.

Use a disposable account for these device checks:

1. Scan a QR code with an authenticator app, confirm enrollment, sign out, and sign in with the next code. Try reusing that code from a fresh sign-in challenge and confirm rejection.
2. Enroll a platform passkey with a PIN or biometric. Sign out and sign back in. Cancel one verification prompt and confirm that no session opens.
3. Repeat with a physical FIDO2 security key configured with a PIN. Use a separate browser profile to confirm the key works independently of a synced platform passkey.
4. Generate codes, recover with one, and confirm the recovery session only allows replacement passkey enrollment. After replacing the passkey, verify that a previously enrolled key and the old codes fail.
5. After signing back in, review the account's recent activity.

AuthLab uses local SQLite and account-level attempt limits. TOTP and recovery codes are transferable secrets and can be phished. The audit history is stored in the application database and has no independent retention or tamper protection. WebAuthn requests no identifying attestation, so AuthLab does not enforce authenticator models or distinguish hardware keys from synced passkeys.
