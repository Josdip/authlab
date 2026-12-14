const totpLogin = document.getElementById("totp-login");
const totpStart = document.getElementById("totp-start");
const totpConfirm = document.getElementById("totp-confirm");
let pendingLogin;
const passkeyStart = document.getElementById("passkey-start");
const recoveryCodes = document.getElementById("recovery-codes");
const auditPanel = document.getElementById("audit-panel");
const recoveryTab = document.getElementById("recovery-tab");

function hideCodes() {
    document.getElementById("recovery-output").hidden = true;
    document.getElementById("recovery-list").replaceChildren();
}

function renderList(id, entries) {
    const list = document.getElementById(id);
    list.replaceChildren(...entries.map((entry) => {
        const item = document.createElement("li");
        item.textContent = entry;
        return item;
    }));
}

async function refreshAudit() {
    const response = await fetch("/account/audit");
    if (!response.ok) {
        throw new Error("Unable to load security activity.");
    }
    const {events} = await response.json();
    renderList("audit-list", events.map(({event, at}) =>
        new Date(at).toLocaleString() + " · " + event.replaceAll(".", " ").replaceAll("_", " ")
    ));
}

async function verifyPasskey(data, registration = false) {
    const credentialType = window.PublicKeyCredential;
    if (!credentialType?.parseCreationOptionsFromJSON ||
        !credentialType?.parseRequestOptionsFromJSON) {
        throw new Error("Passkeys require a supported browser on localhost or HTTPS.");
    }
    const publicKey = registration
        ? credentialType.parseCreationOptionsFromJSON(data.options)
        : credentialType.parseRequestOptionsFromJSON(data.options);
    const credential = registration
        ? await navigator.credentials.create({publicKey})
        : await navigator.credentials.get({publicKey});
    if (!credential) {
        throw new Error("Passkey verification was cancelled.");
    }
    const path = registration ? "/account/passkey/finish" : "/login/passkey";
    await post(path, {token: data.token, credential: credential.toJSON()});
}


async function post(path, payload) {
    const response = await fetch(path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "Request failed.");
    }
    return data;
}

function clearTotpSetup() {
    totpConfirm.hidden = true;
    totpConfirm.reset();
    document.getElementById("totp-qr").removeAttribute("src");
    document.getElementById("totp-secret").textContent = "";
}

function resetLogin() {
    pendingLogin = undefined;
    totpLogin.hidden = true;
    totpLogin.reset();
    form.hidden = false;
}


let mode = "login";

const form = document.getElementById("auth-form");
const message = document.getElementById("message");
const authPanel = document.getElementById("auth-panel");
const dashboard = document.getElementById("dashboard");
const submitButton = document.getElementById("submit-button");
const passwordInput = document.getElementById("password");
const loginTab = document.getElementById("login-tab");
const registerTab = document.getElementById("register-tab");
const logoutButton = document.getElementById("logout-button");
const dashboardMessage =
    document.getElementById("dashboard-message");

function setMode(newMode) {
    mode = newMode;
    resetLogin();

    loginTab.classList.toggle(
        "active", mode === "login"
    );

    registerTab.classList.toggle(
        "active", mode === "register"
    );

    recoveryTab.classList.toggle("active", mode === "recovery");
    document.getElementById("recovery-input").hidden = mode !== "recovery";
    const recoveryCode = document.getElementById("recovery-code");
    recoveryCode.required = mode === "recovery";
    recoveryCode.value = "";
    submitButton.textContent = {
        login: "Sign in", register: "Create account", recovery: "Recover account",
    }[mode];

    passwordInput.minLength =
        mode === "register" ? 15 : 1;

    passwordInput.autocomplete =
        mode === "register"
            ? "new-password"
            : "current-password";

    passwordInput.value = "";
    message.textContent = "";
}

loginTab.addEventListener("click", () => setMode("login"));
registerTab.addEventListener("click", () => setMode("register"));
recoveryTab.addEventListener("click", () => setMode("recovery"));

function showMessage(text, success = false) {
    message.textContent = text;
    message.className = success ? "success" : "error";
}

function showLogin() {
    clearTotpSetup();
    hideCodes();
    renderList("audit-list", []);
    dashboard.hidden = true;
    authPanel.hidden = false;
    dashboardMessage.textContent = "";
}

async function checkSession() {
    try {
        const response = await fetch("/me", {
            cache: "no-store"
        });

        if (!response.ok) {
            showLogin();

            if (response.status !== 401) {
                showMessage("Unable to verify session.");
            }

            return;
        }

        const data = await response.json();

        document.getElementById(
            "current-username"
        ).textContent = data.username;

        document.getElementById(
            "current-method"
        ).textContent = data.auth_method;

        document.getElementById(
            "session-expiry"
        ).textContent = data.session_expires;

        const recovering = data.auth_method === "recovery";
        totpStart.hidden = recovering || data.totp_enabled || data.passkey_enabled;
        recoveryCodes.hidden = recovering || data.auth_method === "password";
        auditPanel.hidden = recovering;
        document.getElementById("factor-status").textContent = recovering
            ? "Enroll a replacement passkey to finish recovery. Previously enrolled passkeys and unused recovery codes will be revoked."
            : data.passkey_enabled
                ? "Passkey required for sign-in."
                : data.totp_enabled
                    ? "Authenticator code required for sign-in."
                    : "Add a passkey or authenticator app to protect sign-in.";
        authPanel.hidden = true;
        dashboard.hidden = false;
        if (!recovering) {
            await refreshAudit().catch((error) => dashboardError(error.message));
        }

    } catch {
        showLogin();
        showMessage("Unable to connect to AuthLab.");
    }
}

form.addEventListener("submit", async (event) => {
    event.preventDefault();

    const username =
        document.getElementById("username").value;

    const password = passwordInput.value;
    const action = mode;

    submitButton.disabled = true;
    loginTab.disabled = true;
    registerTab.disabled = true;
    recoveryTab.disabled = true;

    try {
        const payload = {username, password};
        if (action === "recovery") {
            const code = document.getElementById("recovery-code");
            payload.code = code.value.trim();
            code.value = "";
        }
        const path = action === "recovery" ? "/login/recovery" : "/" + action;
        const data = await post(path, payload);

        if (action === "register") {
            setMode("login");
            showMessage(
                "Account created. You can now sign in.",
                true
            );
        } else {
            passwordInput.value = "";
            if (data.mfa_required === "totp") {
                pendingLogin = data.challenge;
                form.hidden = true;
                totpLogin.hidden = false;
                document.getElementById("login-code").focus();
            } else {
                if (data.mfa_required === "passkey") {
                    await verifyPasskey(data);
                }
                await checkSession();
            }
        }

    } catch (error) {
        showMessage(error.message);
    } finally {
        submitButton.disabled = false;
        loginTab.disabled = false;
        registerTab.disabled = false;
        recoveryTab.disabled = false;
    }
});

logoutButton.addEventListener("click", async () => {
    logoutButton.disabled = true;

    try {
        const response = await fetch("/logout", {
            method: "POST"
        });

        if (!response.ok) {
            throw new Error("Logout failed");
        }

        form.reset();
        setMode("login");
        showLogin();
        showMessage("Signed out successfully.", true);

    } catch {
        dashboardMessage.textContent =
            "Unable to sign out. Please try again.";

        dashboardMessage.className = "error";

    } finally {
        logoutButton.disabled = false;
    }
});

function bindForm(element, handler, report) {
    element.addEventListener("submit", async (event) => {
        event.preventDefault();
        const button = event.submitter;
        button.disabled = true;
        try {
            await handler();
        } catch (error) {
            report(error.message);
        } finally {
            button.disabled = false;
        }
    });
}

function dashboardError(text) {
    dashboardMessage.textContent = text;
    dashboardMessage.className = "error";
}

bindForm(totpLogin, async () => {
    await post("/login/totp", {
        challenge: pendingLogin,
        code: document.getElementById("login-code").value,
    });
    resetLogin();
    await checkSession();
}, showMessage);

bindForm(totpStart, async () => {
    const password = document.getElementById("setup-password");
    const value = password.value;
    password.value = "";
    const data = await post("/account/totp/start", {password: value});
    document.getElementById("totp-qr").src = data.qr;
    document.getElementById("totp-secret").textContent = data.secret;
    dashboardMessage.textContent = "";
    totpConfirm.hidden = false;
}, dashboardError);

bindForm(totpConfirm, async () => {
    await post("/account/totp/confirm", {code: document.getElementById("setup-code").value});
    clearTotpSetup();
    dashboardMessage.textContent = "";
    await checkSession();
}, dashboardError);

document.getElementById("hide-codes").addEventListener("click", hideCodes);

function takePassword(id) {
    const input = document.getElementById(id);
    const password = input.value;
    input.value = "";
    return password;
}

bindForm(passkeyStart, async () => {
    const data = await post("/account/passkey/start", {password: takePassword("passkey-password")});
    await verifyPasskey(data, true);
    clearTotpSetup();
    hideCodes();
    dashboardMessage.textContent = "";
    await checkSession();
}, dashboardError);

bindForm(recoveryCodes, async () => {
    const data = await post("/account/recovery/codes", {password: takePassword("recovery-password")});
    renderList("recovery-list", data.codes);
    document.getElementById("recovery-output").hidden = false;
    dashboardMessage.textContent = "";
    await refreshAudit();
}, dashboardError);

checkSession();
