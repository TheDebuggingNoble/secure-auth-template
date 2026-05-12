const registerForm = document.getElementById("registerForm");
const loginForm = document.getElementById("loginForm");
const logoutButton = document.getElementById("logoutButton");
const session = document.getElementById("session");
const audit = document.getElementById("audit");
const registerPassword = registerForm.elements.password;

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "content-type": "application/json", ...(options.headers || {}) },
    credentials: "same-origin",
    ...options
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed.");
  return data;
}

function renderUser(user) {
  session.innerHTML = `
    <b>${user.name}</b><br>
    ${user.email}<br>
    Role: ${user.role}<br>
    Created: ${new Date(user.createdAt).toLocaleString()}
  `;
}

function renderAudit(events) {
  audit.innerHTML = events.length
    ? events.map((event) => `
      <div class="audit-event">
        <b>${event.event}</b><br>
        <span class="muted">${new Date(event.timestamp).toLocaleString()}</span><br>
        <code>${JSON.stringify(event.details)}</code>
      </div>
    `).join("")
    : "No audit events yet.";
}

function updatePolicy() {
  const password = registerPassword.value;
  const checks = {
    length: password.length >= 12,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    symbol: /[^a-zA-Z0-9]/.test(password)
  };
  document.querySelectorAll("#policyList li").forEach((item) => {
    item.classList.toggle("ok", Boolean(checks[item.dataset.check]));
  });
}

async function refreshSession() {
  try {
    const data = await api("/api/me");
    renderUser(data.user);
    if (data.user.role === "admin") {
      const events = await api("/api/audit");
      renderAudit(events.events);
    } else {
      audit.textContent = "Admin role required for audit log.";
    }
  } catch (error) {
    session.textContent = error.message;
    audit.textContent = "No audit events loaded.";
  }
}

async function submitForm(form, path) {
  const button = form.querySelector("button[type='submit']");
  button.disabled = true;
  try {
    const data = Object.fromEntries(new FormData(form).entries());
    const result = await api(path, { method: "POST", body: JSON.stringify(data) });
    renderUser(result.user);
    await refreshSession();
  } catch (error) {
    session.textContent = error.message;
  } finally {
    button.disabled = false;
  }
}

registerForm.addEventListener("submit", (event) => {
  event.preventDefault();
  submitForm(registerForm, "/api/register");
});

loginForm.addEventListener("submit", (event) => {
  event.preventDefault();
  submitForm(loginForm, "/api/login");
});

logoutButton.addEventListener("click", async () => {
  await api("/api/logout", { method: "POST", body: "{}" });
  await refreshSession();
});

refreshSession();
updatePolicy();
registerPassword.addEventListener("input", updatePolicy);
