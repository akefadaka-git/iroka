(() => {
  const year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());

  const main = document.querySelector("main");
  if (!main) return;
  const path = window.location.pathname.replace(/\/$/, "") || "/";
  const el = (tag, text, className) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  };
  const link = (label, href, className = "button button-quiet") => {
    const node = el("a", label, className);
    node.href = href;
    return node;
  };
  const shell = (eyebrow, heading, description) => {
    main.replaceChildren();
    const section = el("section", undefined, "app-page section-wrap");
    section.append(link("← IROKA welcome", "/"));
    section.append(el("div", eyebrow, "eyebrow"));
    section.append(el("h1", heading));
    if (description) section.append(el("p", description, "app-page-copy"));
    main.append(section);
    return section;
  };
  const api = async (url, options = {}) => {
    const response = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || "request_failed");
      error.status = response.status;
      throw error;
    }
    return data;
  };
  const field = (label, type, name, autocomplete) => {
    const wrap = el("label", undefined, "app-field");
    wrap.append(el("span", label));
    const input = el("input");
    input.type = type;
    input.name = name;
    input.required = true;
    input.autocomplete = autocomplete;
    wrap.append(input);
    return { wrap, input };
  };
  const button = (label, className = "button button-primary") => {
    const node = el("button", label, className);
    node.type = "submit";
    return node;
  };
  const notice = (parent, message, bad = false) => {
    const node = el("p", message, bad ? "app-notice app-notice-error" : "app-notice");
    parent.append(node);
    return node;
  };

  async function signIn() {
    document.title = "Sign in · IROKA";
    const section = shell("IDENTITY & ACCESS", "Your IROKA identity",
      "Sign in to your private workspace. Accounts are provisioned by an authorized owner; public registration is disabled.");
    const form = el("form", undefined, "app-form");
    const email = field("Email address", "email", "email", "username");
    const password = field("Password", "password", "password", "current-password");
    const submit = button("Sign in");
    const status = el("div");
    form.append(email.wrap, password.wrap, submit, status);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      submit.disabled = true;
      status.replaceChildren();
      try {
        await api("/v1/auth/login", { method: "POST", body: JSON.stringify({
          email: email.input.value, password: password.input.value
        })});
        window.location.assign("/workspace");
      } catch (error) {
        notice(status, error.status === 401 ? "Email or password is incorrect." : "Sign-in is temporarily unavailable. Please try again.", true);
      } finally { submit.disabled = false; }
    });
    section.append(form);
    section.append(link("Security model", "/security"));
  }

  async function workspace() {
    document.title = "Workspace · IROKA";
    const section = shell("PERSONAL WORKSPACE", "Your workspace", "Private conversations and work, scoped to your authenticated identity.");
    let user;
    try { user = (await api("/v1/me")).user; }
    catch (error) { if (error.status === 401) return window.location.assign("/signin"); throw error; }

    const top = el("div", undefined, "workspace-toolbar");
    top.append(el("p", "Signed in as " + user.display_name + " · " + user.role));
    const logout = el("button", "Sign out", "button button-quiet");
    logout.type = "button";
    logout.addEventListener("click", async () => {
      try { await api("/v1/auth/logout", { method: "POST", body: "{}" }); } finally { window.location.assign("/signin"); }
    });
    top.append(logout);
    section.append(top);

    const layout = el("div", undefined, "workspace-layout");
    const sidebar = el("aside", undefined, "workspace-sidebar");
    const newConversation = el("button", "+ New conversation", "button button-primary");
    newConversation.type = "button";
    const conversationList = el("div", undefined, "conversation-list");
    sidebar.append(newConversation, conversationList);
    const panel = el("section", undefined, "conversation-panel");
    const title = el("h2", "Choose a conversation");
    const messages = el("div", undefined, "message-list");
    const form = el("form", undefined, "message-form");
    const input = el("textarea");
    input.name = "content";
    input.required = true;
    input.maxLength = 20000;
    input.placeholder = "Write a message…";
    const send = button("Send");
    form.append(input, send);
    panel.append(title, messages, form);
    layout.append(sidebar, panel);
    section.append(layout);

    let activeId = null;
    const loadMessages = async (id, conversationTitle) => {
      activeId = id;
      title.textContent = conversationTitle;
      messages.replaceChildren();
      const data = await api("/v1/conversations/" + encodeURIComponent(id) + "/messages");
      data.items.forEach((message) => {
        const item = el("article", undefined, "chat-message chat-" + message.role);
        item.append(el("strong", message.role === "user" ? user.display_name : "IROKA"));
        item.append(el("p", message.content));
        messages.append(item);
      });
      messages.scrollTop = messages.scrollHeight;
    };
    const loadConversations = async () => {
      conversationList.replaceChildren();
      const data = await api("/v1/conversations");
      data.items.forEach((conversation) => {
        const item = el("button", conversation.title, "conversation-item");
        item.type = "button";
        item.addEventListener("click", () => loadMessages(conversation.id, conversation.title).catch(() => notice(panel, "Unable to load this conversation.", true)));
        conversationList.append(item);
      });
      if (!activeId && data.items.length) await loadMessages(data.items[0].id, data.items[0].title);
    };
    newConversation.addEventListener("click", async () => {
      try {
        const data = await api("/v1/conversations", { method: "POST", body: JSON.stringify({ title: "New conversation" }) });
        activeId = data.id;
        await loadConversations();
        await loadMessages(data.id, data.title);
      } catch { notice(panel, "Could not create a conversation.", true); }
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!activeId || !input.value.trim()) return;
      send.disabled = true;
      try {
        const data = await api("/v1/conversations/" + encodeURIComponent(activeId) + "/messages", {
          method: "POST", body: JSON.stringify({ content: input.value })
        });
        input.value = "";
        await loadMessages(activeId, title.textContent);
        if (data.assistant_status === "provider_not_configured") {
          notice(messages, "Your message is saved. AI response generation is not connected in this release.");
        }
      } catch { notice(panel, "Message could not be saved.", true); }
      finally { send.disabled = false; }
    });
    try { await loadConversations(); }
    catch (error) { if (error.status === 401) window.location.assign("/signin"); else notice(panel, "Workspace service is unavailable.", true); }
  }

  async function admin() {
    document.title = "Administration · IROKA";
    const section = shell("CONTROL PLANE", "IROKA administration", "Live operational data. All administrative reads are permission-checked by the API.");
    let user;
    try { user = (await api("/v1/me")).user; }
    catch (error) { if (error.status === 401) return window.location.assign("/signin"); throw error; }
    try {
      const overview = await api("/v1/admin/overview");
      const stats = el("div", undefined, "admin-stats");
      [["Users", overview.users], ["Active sessions", overview.active_sessions], ["Conversations", overview.conversations]]
        .forEach(([label, value]) => {
          const card = el("article", undefined, "admin-stat");
          card.append(el("span", label), el("strong", String(value)));
          stats.append(card);
        });
      section.append(stats);
      const [users, audit] = await Promise.all([api("/v1/admin/users"), api("/v1/admin/audit")]);
      const userHeading = el("h2", "Users");
      const userTable = el("table", undefined, "admin-table");
      const userHead = el("tr");
      ["Name", "Email", "Role", "Status"].forEach((label) => userHead.append(el("th", label)));
      userTable.append(userHead);
      users.items.forEach((item) => {
        const row = el("tr");
        [item.display_name, item.email, item.role, item.status].forEach((value) => row.append(el("td", value)));
        userTable.append(row);
      });
      section.append(userHeading, userTable);
      const auditHeading = el("h2", "Recent audit activity");
      const auditTable = el("table", undefined, "admin-table");
      const auditHead = el("tr");
      ["Action", "Target", "Outcome", "Recorded"].forEach((label) => auditHead.append(el("th", label)));
      auditTable.append(auditHead);
      audit.items.forEach((item) => {
        const row = el("tr");
        [item.action, item.target_type, item.outcome, new Date(item.created_at).toLocaleString()].forEach((value) => row.append(el("td", value)));
        auditTable.append(row);
      });
      section.append(auditHeading, auditTable);
      section.append(el("p", "Administrator: " + user.email, "app-muted"));
    } catch (error) {
      if (error.status === 403) notice(section, "Access denied. This account does not have administrator permission.", true);
      else if (error.status === 401) window.location.assign("/signin");
      else notice(section, "Administrative data is unavailable.", true);
    }
  }

  async function statusPage() {
    document.title = "Service status · IROKA";
    const section = shell("SERVICE OBSERVABILITY", "Service status", "Live readiness is read from the IROKA API. A ready response confirms the API can reach its database; it does not imply full production acceptance.");
    try {
      const data = await api("/health/ready");
      section.append(el("div", "API and database: " + data.status.toUpperCase(), "service-state"));
    } catch { section.append(el("div", "API readiness unavailable", "service-state")); }
  }

  const staticRoutes = {
    "/security": ["Security · IROKA", "TRUST BY DESIGN", "Security is part of the architecture",
      "IROKA separates identity, governance, authorization, execution and assurance. Model output cannot grant permissions or execute protected actions. Production acceptance still requires independent review of data residency, key custody, recovery, retention and infrastructure controls."],
    "/developer": ["Developers · IROKA", "DEVELOPER PLATFORM", "Build with governed interfaces",
      "The versioned API is under development. Developer credentials, public API keys, usage metering and external integrations are not available in W1. Do not send production credentials to this site."]
  };

  if (path === "/signin") signIn().catch(() => {});
  else if (path === "/workspace") workspace().catch(() => {});
  else if (path === "/admin") admin().catch(() => {});
  else if (path === "/status") statusPage().catch(() => {});
  else if (staticRoutes[path]) {
    const [title, eyebrow, heading, body] = staticRoutes[path];
    document.title = title;
    const section = shell(eyebrow, heading, body);
    section.append(link("Back to welcome", "/"));
  }
})();
