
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

    loginTab.classList.toggle(
        "active", mode === "login"
    );

    registerTab.classList.toggle(
        "active", mode === "register"
    );

    submitButton.textContent =
        mode === "login" ? "Sign in" : "Create account";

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

function showMessage(text, success = false) {
    message.textContent = text;
    message.className = success ? "success" : "error";
}

function showLogin() {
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

        authPanel.hidden = true;
        dashboard.hidden = false;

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

    try {
        const response = await fetch("/" + action, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ username, password })
        });

        const data = await response.json();

        if (!response.ok) {
            showMessage(
                typeof data.detail === "string"
                    ? data.detail
                    : "Please check your input."
            );
            return;
        }

        if (action === "register") {
            setMode("login");
            showMessage(
                "Account created. You can now sign in.",
                true
            );
        } else {
            passwordInput.value = "";
            await checkSession();
        }

    } catch {
        showMessage("Unable to connect to AuthLab.");
    } finally {
        submitButton.disabled = false;
        loginTab.disabled = false;
        registerTab.disabled = false;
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

checkSession();
