//! Minimal self-hosted web interface served by the RSS cloud API.
//!
//! The UI is static HTML, CSS and JavaScript with no external resources. It
//! never embeds credentials or server data in HTML; authentication is either a
//! pasted API token kept in session storage or an HttpOnly session cookie
//! created by interactive login/SSO. All data is rendered with DOM
//! `textContent` to prevent markup injection.

/// Dashboard HTML shell served at `/` and `/ui`.
pub const UI_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Rust Security Scanner — Cloud dashboard</title>
  <link rel="stylesheet" href="/ui/style.css">
</head>
<body>
  <header>
    <h1>Rust Security Scanner</h1>
    <span>Cloud dashboard</span>
    <button id="logout-button" type="button" hidden>Sign out</button>
  </header>
  <main>
    <section id="auth" class="panel">
      <h2>Sign in</h2>
      <form id="login-form">
        <label for="login-email">Email</label>
        <input id="login-email" type="email" autocomplete="username" required>
        <label for="login-password">Password</label>
        <input id="login-password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form>
      <p><a id="sso-link" href="/v1/auth/oidc/start" hidden>Sign in with SSO</a></p>
      <details>
        <summary>Use an API bearer token instead</summary>
        <form id="token-form">
          <label for="token-input">Bearer token</label>
          <input id="token-input" type="password" autocomplete="off" spellcheck="false" required>
          <button type="submit">Connect with token</button>
          <button id="clear-token" type="button">Clear token</button>
        </form>
        <p class="muted">Tokens are kept only in this tab's session storage and are sent only to this server.</p>
      </details>
    </section>
    <div id="status" class="status" role="status"></div>
    <div id="app" hidden>
      <section class="panel">
        <h2>Projects</h2>
        <form id="create-project">
          <label for="project-name">New project</label>
          <input id="project-name" required maxlength="128" placeholder="Project name">
          <input id="project-description" maxlength="1024" placeholder="Description (optional)">
          <button type="submit">Create project</button>
        </form>
        <ul id="projects"></ul>
      </section>
      <section id="project-panel" class="panel" hidden>
        <h2 id="project-title"></h2>
        <div class="columns">
          <div>
            <h3>Queue scan</h3>
            <form id="create-scan">
              <label for="scan-url">Authorized target URL</label>
              <input id="scan-url" type="url" required placeholder="https://example.example">
              <label class="check">
                <input id="scan-authorized" type="checkbox" required>
                I confirm I am authorized to assess this target.
              </label>
              <button type="submit">Queue passive scan</button>
            </form>
            <h3>Agents</h3>
            <form id="enroll-agent">
              <label for="agent-name">Enroll local agent</label>
              <input id="agent-name" required maxlength="128" placeholder="agent-name">
              <button type="submit">Enroll</button>
            </form>
            <ul id="agents"></ul>
            <h3>Domain ownership</h3>
            <form id="domain-form">
              <label for="domain-input">Project domain</label>
              <input id="domain-input" required maxlength="253" placeholder="example.com">
              <button type="submit">Create challenge</button>
            </form>
            <ul id="domains"></ul>
            <h3>Project token</h3>
            <button id="create-token-button" type="button">Create member token</button>
          </div>
          <div>
            <h3>Scans</h3>
            <ul id="scans"></ul>
          </div>
        </div>
        <div id="findings-panel" hidden>
          <h2>Findings</h2>
          <ul id="findings"></ul>
        </div>
      </section>
      <section id="users-panel" class="panel" hidden>
        <h2>Users</h2>
        <form id="user-form">
          <label for="user-email">Email</label>
          <input id="user-email" type="email" required maxlength="254">
          <label for="user-password">Initial password (min 12 chars)</label>
          <input id="user-password" type="password" autocomplete="new-password" required minlength="12">
          <label for="user-role">Role</label>
          <select id="user-role"><option value="member">Member</option><option value="owner">Owner</option></select>
          <label for="user-project">Project scope (optional)</label>
          <select id="user-project"><option value="">Organization-wide</option></select>
          <button type="submit">Create user</button>
        </form>
        <ul id="users"></ul>
      </section>
      <section id="audit-panel" class="panel" hidden>
        <h2>Audit log</h2>
        <button id="refresh-audit-button" type="button">Refresh</button>
        <ul id="audit"></ul>
      </section>
    </div>
  </main>
  <script src="/ui/app.js"></script>
</body>
</html>
"#;

/// Dashboard stylesheet served at `/ui/style.css`.
pub const UI_CSS: &str = r#":root { color-scheme: light dark; font-family: system-ui, sans-serif; }
body { margin: 0; background: Canvas; color: CanvasText; }
header { display: flex; gap: 1rem; align-items: baseline; padding: 1rem 1.5rem; border-bottom: 1px solid GrayText; }
header h1 { font-size: 1.2rem; margin: 0; }
header button { margin-left: auto; }
main { max-width: 1100px; margin: 0 auto; padding: 1rem 1.5rem 3rem; }
.panel { border: 1px solid GrayText; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
form { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: end; margin-bottom: 0.75rem; }
label { display: flex; flex-direction: column; gap: 0.25rem; font-size: 0.9rem; }
label.check { flex-direction: row; align-items: center; gap: 0.4rem; width: 100%; }
input, select { padding: 0.4rem 0.5rem; min-width: 12rem; }
button { padding: 0.4rem 0.75rem; cursor: pointer; }
.status { min-height: 1.5rem; margin: 0.5rem 0; white-space: pre-wrap; word-break: break-word; }
ul { list-style: none; padding: 0; margin: 0; display: grid; gap: 0.4rem; }
li { border: 1px solid GrayText; border-radius: 6px; padding: 0.5rem 0.65rem; }
li button { margin-right: 0.4rem; }
.columns { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1rem; }
.muted { opacity: 0.75; font-size: 0.85rem; }
code { word-break: break-all; }
"#;

/// Dashboard client script served at `/ui/app.js`.
pub const UI_JS: &str = r#"(function () {
  "use strict";
  var tokenKey = "rss_api_token";
  var token = sessionStorage.getItem(tokenKey) || "";
  var currentProject = null;
  var authInfo = null;
  var statusEl = document.getElementById("status");
  var appEl = document.getElementById("app");
  var projectPanel = document.getElementById("project-panel");
  var projectTitle = document.getElementById("project-title");
  var projectsEl = document.getElementById("projects");
  var scansEl = document.getElementById("scans");
  var findingsPanel = document.getElementById("findings-panel");
  var findingsEl = document.getElementById("findings");
  var agentsEl = document.getElementById("agents");
  var domainsEl = document.getElementById("domains");
  var usersPanel = document.getElementById("users-panel");
  var usersEl = document.getElementById("users");
  var auditPanel = document.getElementById("audit-panel");
  var auditEl = document.getElementById("audit");
  var logoutButton = document.getElementById("logout-button");
  var userProjectSelect = document.getElementById("user-project");

  function setStatus(message) {
    statusEl.textContent = message || "";
  }

  function el(tag, text) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function api(path, options) {
    var opts = options || {};
    var headers = { "Accept": "application/json" };
    if (token) {
      headers["Authorization"] = "Bearer " + token;
    }
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    return fetch(path, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      credentials: "same-origin"
    }).then(function (response) {
      return response.text().then(function (text) {
        var parsed = null;
        try { parsed = text ? JSON.parse(text) : null; } catch (_err) { parsed = null; }
        if (!response.ok) {
          var message = parsed && parsed.error && parsed.error.message
            ? parsed.error.message
            : parsed && parsed.error && parsed.error.type
              ? parsed.error.type
              : "request failed (HTTP " + response.status + ")";
          throw new Error(message);
        }
        return parsed;
      });
    });
  }

  function roleIsOwner() {
    return authInfo && authInfo.role === "owner";
  }

  function refreshMe() {
    return api("/v1/auth/me").then(function (envelope) {
      authInfo = envelope.data;
      logoutButton.hidden = !(authInfo && authInfo.auth_kind === "session");
      usersPanel.hidden = !roleIsOwner();
      auditPanel.hidden = !roleIsOwner();
      if (roleIsOwner()) {
        loadUsers().catch(function (err) { setStatus(err.message); });
        loadAudit().catch(function (err) { setStatus(err.message); });
      }
    });
  }

  function connect() {
    appEl.hidden = false;
    setStatus("Loading...");
    refreshMe().then(function () {
      return loadProjects();
    }).then(function () { setStatus(""); }).catch(function (err) {
      appEl.hidden = true;
      setStatus(err.message);
    });
  }

  function loadProjects() {
    return api("/v1/projects?limit=100").then(function (envelope) {
      projectsEl.replaceChildren();
      userProjectSelect.replaceChildren();
      var globalOption = el("option", "Organization-wide");
      globalOption.value = "";
      userProjectSelect.appendChild(globalOption);
      (envelope.data || []).forEach(function (project) {
        var item = el("li");
        var button = el("button", project.name);
        button.type = "button";
        button.addEventListener("click", function () { selectProject(project); });
        item.appendChild(button);
        if (project.description) {
          item.appendChild(el("span", " " + project.description));
        }
        projectsEl.appendChild(item);
        var option = el("option", project.name);
        option.value = project.id;
        userProjectSelect.appendChild(option);
      });
      if (!envelope.data || envelope.data.length === 0) {
        projectsEl.appendChild(el("li", "No projects yet."));
      }
    });
  }

  function selectProject(project) {
    currentProject = project;
    projectTitle.textContent = project.name;
    projectPanel.hidden = false;
    findingsPanel.hidden = true;
    setStatus("");
    Promise.all([loadScans(), loadAgents(), loadDomains()]).catch(function (err) {
      setStatus(err.message);
    });
  }

  function loadScans() {
    if (!currentProject) { return Promise.resolve(); }
    return api("/v1/scans?project_id=" + encodeURIComponent(currentProject.id) + "&limit=100")
      .then(function (envelope) {
        scansEl.replaceChildren();
        (envelope.data || []).forEach(function (scan) {
          var item = el("li");
          var select = el("button", scan.status + " — " + scan.target);
          select.type = "button";
          select.addEventListener("click", function () { loadFindings(scan.id); });
          item.appendChild(select);
          item.appendChild(el("span", " (" + (scan.findings_count || 0) + " findings) "));
          var terminal = ["completed", "completed_with_errors", "failed", "cancelled"].indexOf(scan.status) >= 0;
          if (!terminal) {
            var cancel = el("button", "Cancel");
            cancel.type = "button";
            cancel.addEventListener("click", function () {
              api("/v1/scans/" + encodeURIComponent(scan.id) + "/cancel", { method: "POST" })
                .then(loadScans)
                .catch(function (err) { setStatus(err.message); });
            });
            item.appendChild(cancel);
          }
          scansEl.appendChild(item);
        });
        if (!envelope.data || envelope.data.length === 0) {
          scansEl.appendChild(el("li", "No scans queued."));
        }
      });
  }

  function loadFindings(scanId) {
    return api("/v1/scans/" + encodeURIComponent(scanId) + "/findings?limit=100")
      .then(function (envelope) {
        findingsPanel.hidden = false;
        findingsEl.replaceChildren();
        (envelope.data || []).forEach(function (finding) {
          var item = el("li");
          item.appendChild(el("strong", "[" + finding.severity + "] " + finding.title));
          item.appendChild(el("div", finding.rule_id + " — " + finding.category + " — " + finding.status));
          item.appendChild(el("div", finding.evidence_summary));
          var select = document.createElement("select");
          ["new", "confirmed", "accepted", "resolved"].forEach(function (status) {
            var option = el("option", status);
            option.value = status;
            if (status === finding.status) { option.selected = true; }
            select.appendChild(option);
          });
          select.addEventListener("change", function () {
            api("/v1/findings/" + encodeURIComponent(finding.id) + "/status", {
              method: "POST",
              body: { status: select.value }
            }).then(function () {
              setStatus("Finding status updated.");
              return loadFindings(scanId);
            }).catch(function (err) { setStatus(err.message); });
          });
          item.appendChild(select);
          findingsEl.appendChild(item);
        });
        if (!envelope.data || envelope.data.length === 0) {
          findingsEl.appendChild(el("li", "No findings reported for this scan yet."));
        }
      });
  }

  function loadAgents() {
    if (!currentProject) { return Promise.resolve(); }
    return api("/v1/agents?project_id=" + encodeURIComponent(currentProject.id))
      .then(function (envelope) {
        agentsEl.replaceChildren();
        (envelope.data || []).forEach(function (agent) {
          var item = el("li");
          item.appendChild(el("span", agent.name + " (" + agent.id + ") " + (agent.active ? "active" : "revoked") + " "));
          if (agent.active) {
            var revoke = el("button", "Revoke");
            revoke.type = "button";
            revoke.addEventListener("click", function () {
              api("/v1/agents/" + encodeURIComponent(agent.id) + "/revoke", { method: "POST" })
                .then(loadScans)
                .then(loadAgents)
                .catch(function (err) { setStatus(err.message); });
            });
            item.appendChild(revoke);
          }
          agentsEl.appendChild(item);
        });
      });
  }

  function loadDomains() {
    if (!currentProject) { return Promise.resolve(); }
    return api("/v1/projects/" + encodeURIComponent(currentProject.id) + "/domains")
      .then(function (envelope) {
        domainsEl.replaceChildren();
        (envelope.data || []).forEach(function (domain) {
          var item = el("li");
          item.appendChild(el("strong", domain.domain + (domain.verified ? " — verified" : " — pending")));
          item.appendChild(el("div", "TXT: " + domain.challenge_name + " = " + domain.txt_value));
          if (!domain.verified) {
            var verify = el("button", "Verify");
            verify.type = "button";
            verify.addEventListener("click", function () {
              api("/v1/projects/" + encodeURIComponent(currentProject.id) + "/domains/" + encodeURIComponent(domain.domain) + "/verify", { method: "POST" })
                .then(loadDomains)
                .catch(function (err) { setStatus(err.message); });
            });
            item.appendChild(verify);
          }
          if (roleIsOwner()) {
            var remove = el("button", "Delete");
            remove.type = "button";
            remove.addEventListener("click", function () {
              api("/v1/projects/" + encodeURIComponent(currentProject.id) + "/domains/" + encodeURIComponent(domain.domain), { method: "DELETE" })
                .then(loadDomains)
                .catch(function (err) { setStatus(err.message); });
            });
            item.appendChild(remove);
          }
          domainsEl.appendChild(item);
        });
        if (!envelope.data || envelope.data.length === 0) {
          domainsEl.appendChild(el("li", "No domains configured."));
        }
      });
  }

  function loadUsers() {
    return api("/v1/users?limit=200").then(function (envelope) {
      usersEl.replaceChildren();
      (envelope.data || []).forEach(function (user) {
        var item = el("li");
        item.appendChild(el("span", user.email + " — " + user.role + (user.project_id ? " — " + user.project_id : "") + (user.active ? " — active " : " — disabled ")));
        if (user.active) {
          var disable = el("button", "Disable");
          disable.type = "button";
          disable.addEventListener("click", function () {
            api("/v1/users/" + encodeURIComponent(user.id) + "/disable", { method: "POST" })
              .then(loadUsers)
              .catch(function (err) { setStatus(err.message); });
          });
          item.appendChild(disable);
        }
        usersEl.appendChild(item);
      });
    });
  }

  function loadAudit() {
    return api("/v1/audit?limit=100").then(function (envelope) {
      auditEl.replaceChildren();
      (envelope.data || []).forEach(function (event) {
        auditEl.appendChild(el("li", event.timestamp + " — " + event.action + " — " + event.actor + " — " + (event.outcome || "")));
      });
    });
  }

  document.getElementById("token-form").addEventListener("submit", function (event) {
    event.preventDefault();
    token = document.getElementById("token-input").value.trim();
    if (token) {
      sessionStorage.setItem(tokenKey, token);
    } else {
      sessionStorage.removeItem(tokenKey);
    }
    document.getElementById("token-input").value = "";
    connect();
  });

  document.getElementById("clear-token").addEventListener("click", function () {
    token = "";
    sessionStorage.removeItem(tokenKey);
    setStatus("API token cleared.");
  });

  document.getElementById("login-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var email = document.getElementById("login-email").value.trim();
    var password = document.getElementById("login-password").value;
    api("/v1/auth/login", { method: "POST", body: { email: email, password: password } })
      .then(function () {
        document.getElementById("login-password").value = "";
        token = "";
        sessionStorage.removeItem(tokenKey);
        connect();
      })
      .catch(function (err) { setStatus(err.message); });
  });

  logoutButton.addEventListener("click", function () {
    api("/v1/auth/logout", { method: "POST", body: {} })
      .then(function () {
        token = "";
        sessionStorage.removeItem(tokenKey);
        authInfo = null;
        currentProject = null;
        appEl.hidden = true;
        projectPanel.hidden = true;
        logoutButton.hidden = true;
        setStatus("Signed out.");
      })
      .catch(function (err) { setStatus(err.message); });
  });

  document.getElementById("create-project").addEventListener("submit", function (event) {
    event.preventDefault();
    var name = document.getElementById("project-name").value.trim();
    var description = document.getElementById("project-description").value.trim();
    var body = { name: name };
    if (description) { body.description = description; }
    api("/v1/projects", { method: "POST", body: body }).then(function () {
      event.target.reset();
      setStatus("Project created.");
      return loadProjects();
    }).catch(function (err) { setStatus(err.message); });
  });

  document.getElementById("create-scan").addEventListener("submit", function (event) {
    event.preventDefault();
    if (!currentProject) { return; }
    api("/v1/scans", {
      method: "POST",
      body: {
        project_id: currentProject.id,
        target_url: document.getElementById("scan-url").value.trim(),
        authorized: document.getElementById("scan-authorized").checked,
        options: { tags: [], engines: [] }
      }
    }).then(function () {
      event.target.reset();
      setStatus("Scan queued.");
      return loadScans();
    }).catch(function (err) { setStatus(err.message); });
  });

  document.getElementById("enroll-agent").addEventListener("submit", function (event) {
    event.preventDefault();
    if (!currentProject) { return; }
    api("/v1/agents/enroll", {
      method: "POST",
      body: {
        project_id: currentProject.id,
        name: document.getElementById("agent-name").value.trim()
      }
    }).then(function (envelope) {
      event.target.reset();
      setStatus("Agent enrolled (token shown once): " + JSON.stringify(envelope.data));
      return loadAgents();
    }).catch(function (err) { setStatus(err.message); });
  });

  document.getElementById("domain-form").addEventListener("submit", function (event) {
    event.preventDefault();
    if (!currentProject) { return; }
    api("/v1/projects/" + encodeURIComponent(currentProject.id) + "/domains", {
      method: "POST",
      body: { domain: document.getElementById("domain-input").value.trim() }
    }).then(function () {
      event.target.reset();
      setStatus("Domain challenge created.");
      return loadDomains();
    }).catch(function (err) { setStatus(err.message); });
  });

  document.getElementById("create-token-button").addEventListener("click", function () {
    if (!currentProject) { return; }
    api("/v1/tokens", {
      method: "POST",
      body: { role: "member", project_id: currentProject.id }
    }).then(function (envelope) {
      setStatus("Project token created (shown once): " + JSON.stringify(envelope.data));
    }).catch(function (err) { setStatus(err.message); });
  });

  document.getElementById("user-form").addEventListener("submit", function (event) {
    event.preventDefault();
    var body = {
      email: document.getElementById("user-email").value.trim(),
      password: document.getElementById("user-password").value,
      role: document.getElementById("user-role").value
    };
    var projectId = document.getElementById("user-project").value;
    if (projectId) { body.project_id = projectId; }
    api("/v1/users", { method: "POST", body: body }).then(function () {
      event.target.reset();
      setStatus("User created.");
      return loadUsers();
    }).catch(function (err) { setStatus(err.message); });
  });

  document.getElementById("refresh-audit-button").addEventListener("click", function () {
    loadAudit().catch(function (err) { setStatus(err.message); });
  });

  fetch("/health")
    .then(function (response) { return response.json(); })
    .then(function (health) {
      if (health && health.oidc_enabled) {
        document.getElementById("sso-link").hidden = false;
      }
    })
    .catch(function () {});

  connect();
})();
"#;

/// Static dashboard assets.
pub fn asset(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/" | "/ui" | "/ui/" => Some(("text/html; charset=utf-8", UI_HTML)),
        "/ui/app.js" => Some(("application/javascript; charset=utf-8", UI_JS)),
        "/ui/style.css" => Some(("text/css; charset=utf-8", UI_CSS)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_assets_have_no_inline_script_or_external_resources() {
        assert!(UI_HTML.contains("/ui/app.js"));
        assert!(UI_HTML.contains("/ui/style.css"));
        assert!(!UI_HTML.contains("src=\"http"));
        assert!(!UI_HTML.contains("href=\"http"));
        assert!(!UI_CSS.contains("url(http"));
        assert!(!UI_HTML.contains("<script>"));
        assert!(!UI_JS.contains("innerHTML"));
        assert!(!UI_JS.contains("document.write"));
        assert!(asset("/ui/app.js").is_some());
        assert!(asset("/missing").is_none());
    }
}
