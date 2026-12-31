(() => {
  const year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());

  const main = document.querySelector("main");
  if (!main) return;
  const rawPath = window.location.pathname.replace(/\/$/, "") || "/";
  const path = rawPath === "/chat" ? "/workspace" : rawPath;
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
        const result = await api("/v1/auth/login", { method: "POST", body: JSON.stringify({
          email: email.input.value, password: password.input.value
        })});
        window.location.assign(result.user.must_change_password ? "/change-password" : "/workspace");
      } catch (error) {
        notice(status, error.status === 401 ? "Email or password is incorrect." : "Sign-in is temporarily unavailable. Please try again.", true);
      } finally { submit.disabled = false; }
    });
    section.append(form);
    section.append(link("Security model", "/security"));
  }

  async function workspace() {
    document.title = "Chat · IROKA";
    const section = shell("PERSONAL WORKSPACE", "Your conversations", "Private conversations are scoped to your authenticated identity. AI generation remains unavailable until a provider is separately configured.");
    let user;
    try { user = (await api("/v1/me")).user; }
    catch (error) { if (error.status === 401) return window.location.assign("/signin"); throw error; }
    if (user.must_change_password) return window.location.assign("/change-password");

    const top = el("div", undefined, "workspace-toolbar");
    const identity = el("p", "Signed in as " + user.display_name + " · " + user.role);
    top.append(identity);
    section.append(top);

    const layout = el("div", undefined, "workspace-layout");
    const sidebar = el("aside", undefined, "workspace-sidebar");
    sidebar.setAttribute("aria-label", "Conversation history");
    const newConversation = el("button", "+ New conversation", "button button-primary workspace-new");
    newConversation.type = "button";
    const historyHeading = el("div", "RECENT CONVERSATIONS", "workspace-history-label");
    const historySearch = el("input");
    historySearch.type = "search";
    historySearch.placeholder = "Find a conversation…";
    historySearch.setAttribute("aria-label", "Search conversation history");
    historySearch.className = "conversation-search";
    const conversationList = el("div", undefined, "conversation-list");
    const historyNoMatches = el("p", "No conversations match this search.", "conversation-history-empty");
    historyNoMatches.hidden = true;
    sidebar.append(newConversation, historyHeading, historySearch, conversationList, historyNoMatches);

    const panel = el("section", undefined, "conversation-panel");
    panel.setAttribute("aria-label", "Conversation");
    const conversationHeader = el("div", undefined, "conversation-header");
    const title = el("h2", "Start a conversation");
    const conversationMeta = el("span", "PRIVATE · ACCOUNT-SCOPED", "conversation-meta");
    conversationHeader.append(title, conversationMeta);
    const providerState = el("div", undefined, "provider-state");
    providerState.append(el("span", "●", "provider-state-dot"), el("span", "AI responses are not connected in this release. Your messages can still be saved."));
    const messages = el("div", undefined, "message-list");
    messages.setAttribute("aria-live", "polite");
    messages.setAttribute("aria-label", "Conversation messages");
    const emptyState = el("div", undefined, "conversation-empty");
    emptyState.append(el("span", "✳", "conversation-empty-mark"), el("h3", "A clear space to think."), el("p", "Start a conversation or select one from your history. Saved messages remain private to your account."));
    const form = el("form", undefined, "message-form");
    const input = el("textarea");
    input.name = "content";
    input.required = true;
    input.maxLength = 20000;
    input.rows = 2;
    input.setAttribute("aria-label", "Message IROKA");
    input.placeholder = "Message IROKA…";
    const composerFooter = el("div", undefined, "composer-footer");
    const hint = el("span", readPreference("chat.enterToSend", true) ? "Enter to send · Shift + Enter for a new line" : "Enter for a new line · Send with the button", "composer-hint");
    const characterCount = el("span", "0 / 20000", "composer-count");
    const send = el("button", "↑", "button button-primary composer-send");
    send.type = "submit";
    send.setAttribute("aria-label", "Send message");
    send.title = "Send message";
    composerFooter.append(hint, characterCount, send);
    form.append(input, composerFooter);
    const feedback = el("div", undefined, "workspace-feedback");
    panel.append(conversationHeader, providerState, messages, emptyState, feedback, form);
    layout.append(sidebar, panel);
    section.append(layout);

    let activeId = null;
    let conversations = [];
    const updateComposer = () => {
      send.disabled = !activeId || !input.value.trim();
      characterCount.textContent = input.value.length.toLocaleString() + " / 20000";
      input.style.height = "auto";
      input.style.height = Math.min(input.scrollHeight, 220) + "px";
    };
    const setFeedback = (message, bad = false) => {
      feedback.replaceChildren();
      if (message) notice(feedback, message, bad);
    };
    const markActiveConversation = () => {
      conversationList.querySelectorAll("[data-conversation-id]").forEach((item) => {
        const selected = item.dataset.conversationId === activeId;
        item.classList.toggle("is-active", selected);
        if (selected) item.setAttribute("aria-current", "true");
        else item.removeAttribute("aria-current");
      });
    };
    const loadMessages = async (id, conversationTitle) => {
      activeId = id;
      title.textContent = conversationTitle || "Conversation";
      markActiveConversation();
      messages.replaceChildren();
      emptyState.hidden = true;
      setFeedback("");
      const data = await api("/v1/conversations/" + encodeURIComponent(id) + "/messages");
      data.items.forEach((message) => {
        const role = message.role === "user" ? "user" : "assistant";
        const item = el("article", undefined, "chat-message chat-" + role);
        item.append(el("span", role === "user" ? user.display_name : "IROKA", "chat-message-author"));
        item.append(el("p", message.content));
        if (message.created_at) {
          const time = el("time", new Date(message.created_at).toLocaleString(), "chat-message-time");
          time.dateTime = message.created_at;
          item.append(time);
        }
        messages.append(item);
      });
      if (!data.items.length) emptyState.hidden = false;
      messages.scrollTop = messages.scrollHeight;
      updateComposer();
    };
    const filterConversationHistory = () => {
      const term = historySearch.value.trim().toLocaleLowerCase();
      let visible = 0;
      conversationList.querySelectorAll("[data-conversation-id]").forEach((item) => {
        const match = item.textContent.toLocaleLowerCase().includes(term);
        item.hidden = !match;
        if (match) visible += 1;
      });
      historyNoMatches.hidden = !term || visible > 0 || conversations.length === 0;
    };
    historySearch.addEventListener("input", filterConversationHistory);
    const loadConversations = async () => {
      const data = await api("/v1/conversations");
      conversations = data.items || [];
      conversationList.replaceChildren();
      conversations.forEach((conversation) => {
        const item = el("button", conversation.title || "Untitled conversation", "conversation-item");
        item.type = "button";
        item.dataset.conversationId = conversation.id;
        item.addEventListener("click", async () => {
          try { await loadMessages(conversation.id, conversation.title); }
          catch (error) { if (error.status === 401) window.location.assign("/signin"); else setFeedback("Unable to load this conversation. Please try again.", true); }
        });
        conversationList.append(item);
      });
      filterConversationHistory();
      if (!conversations.length) {
        const emptyHistory = el("p", "Your saved conversations will appear here.", "conversation-history-empty");
        conversationList.append(emptyHistory);
        activeId = null;
        title.textContent = "Start a conversation";
        messages.replaceChildren();
        emptyState.hidden = false;
      } else if (!activeId || !conversations.some((item) => item.id === activeId)) {
        await loadMessages(conversations[0].id, conversations[0].title);
      } else {
        markActiveConversation();
      }
      updateComposer();
    };
    newConversation.addEventListener("click", async () => {
      newConversation.disabled = true;
      setFeedback("");
      try {
        const data = await api("/v1/conversations", { method: "POST", body: JSON.stringify({ title: "New conversation" }) });
        activeId = data.id;
        await loadConversations();
        await loadMessages(data.id, data.title);
        input.focus();
      } catch (error) {
        setFeedback("Could not create a conversation. Please try again.", true);
      } finally { newConversation.disabled = false; }
    });
    input.addEventListener("input", updateComposer);
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey && !event.isComposing && readPreference("chat.enterToSend", true)) {
        event.preventDefault();
        if (!send.disabled) form.requestSubmit();
      }
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const content = input.value.trim();
      if (!activeId || !content) return;
      const conversationId = activeId;
      send.disabled = true;
      setFeedback("");
      try {
        const data = await api("/v1/conversations/" + encodeURIComponent(conversationId) + "/messages", {
          method: "POST", body: JSON.stringify({ content })
        });
        input.value = "";
        await loadMessages(conversationId, title.textContent);
        if (data.assistant_status === "provider_not_configured") {
          setFeedback("Your message is saved. IROKA did not generate a reply because no model provider is connected.");
        }
      } catch (error) {
        if (error.status === 401) window.location.assign("/signin");
        else setFeedback("Message could not be saved. Your draft has been retained; try again.", true);
      } finally { updateComposer(); }
    });
    updateComposer();
    try { await loadConversations(); }
    catch (error) {
      if (error.status === 401) window.location.assign("/signin");
      else setFeedback("Workspace service is unavailable. Please retry in a moment.", true);
    }
  }

  const readPreference = (key, fallback = false) => {
    try { const value = window.localStorage.getItem("iroka." + key); return value === null ? fallback : value === "true"; }
    catch { return fallback; }
  };
  const writePreference = (key, value) => {
    try { window.localStorage.setItem("iroka." + key, String(value)); return true; }
    catch { return false; }
  };
  const applyUiPreferences = () => {
    document.body.classList.toggle("iroka-compact", readPreference("ui.compact"));
    document.body.classList.toggle("iroka-reduced-motion", readPreference("ui.reducedMotion"));
  };

  async function profile() {
    document.title = "Profile · IROKA";
    const section = shell("YOUR ACCOUNT", "Account profile", "Identity details are read from the authenticated IROKA account record.");
    let user;
    try { user = (await api("/v1/me")).user; }
    catch (error) { if (error.status === 401) return window.location.assign("/signin"); throw error; }
    if (user.must_change_password) return window.location.assign("/change-password");
    const card = el("section", undefined, "profile-card");
    const avatar = el("span", (user.display_name || "I").trim().slice(0, 1).toUpperCase(), "profile-avatar");
    const identity = el("div", undefined, "profile-identity");
    identity.append(el("h2", user.display_name), el("p", user.email));
    card.append(avatar, identity);
    const details = el("dl", undefined, "profile-details");
    [["Display name", user.display_name], ["Email address", user.email], ["Account role", user.role], ["Account ID", user.id]].forEach(([label, value]) => {
      details.append(el("dt", label), el("dd", value));
    });
    section.append(card, details);
    section.append(link("Change password", "/change-password"));
    section.append(el("p", "Profile editing, recovery contacts and multi-factor authentication are not available in this release.", "app-muted"));
  }

  async function settings() {
    document.title = "Preferences · IROKA";
    const section = shell("YOUR ACCOUNT", "Workspace preferences", "These presentation and composer preferences are stored in this browser only. They do not change server policy, account security or model configuration.");
    try {
      const user = (await api("/v1/me")).user;
      if (user.must_change_password) return window.location.assign("/change-password");
    } catch (error) {
      if (error.status === 401) return window.location.assign("/signin");
      notice(section, "Account information is unavailable. Preferences cannot be saved until the account is verified.", true);
      return;
    }
    applyUiPreferences();
    const form = el("form", undefined, "settings-form");
    const toggles = [];
    const addToggle = (title, description, key, defaultValue = false) => {
      const row = el("label", undefined, "settings-toggle");
      const checkbox = el("input");
      checkbox.type = "checkbox";
      checkbox.checked = readPreference(key, defaultValue);
      const copy = el("span", undefined, "settings-toggle-copy");
      copy.append(el("strong", title), el("small", description));
      row.append(checkbox, copy);
      form.append(row);
      toggles.push({ checkbox, key });
    };
    addToggle("Compact workspace", "Reduce spacing in supported workspace panels.", "ui.compact");
    addToggle("Reduce motion", "Limit decorative transitions and movement.", "ui.reducedMotion");
    addToggle("Enter sends messages", "When disabled, Enter inserts a new line and the send button submits.", "chat.enterToSend", true);
    const info = el("div", undefined, "settings-info-grid");
    const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "Browser default";
    [["Language", "English interface · Amharic translation planned"], ["Time zone", timezone], ["Appearance", "Dark interface"], ["Preference scope", "This browser only"]].forEach(([label, value]) => {
      const item = el("div", undefined, "settings-info");
      item.append(el("span", label), el("strong", value));
      info.append(item);
    });
    const feedback = el("div");
    const save = button("Save preferences");
    form.append(info, save, feedback);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      let saved = true;
      toggles.forEach(({ checkbox, key }) => { if (!writePreference(key, checkbox.checked)) saved = false; });
      applyUiPreferences();
      if (saved) notice(feedback, "Preferences saved in this browser.");
      else notice(feedback, "Your browser blocked local preference storage. Changes may not persist.", true);
    });
    section.append(form);
    section.append(el("p", "Provider credentials, memory retention, permissions and governance policies are intentionally not configured from this preferences page.", "app-muted"));
  }

  async function dashboard() {
    document.title = "Dashboard · IROKA";
    const section = shell("PERSONAL WORKSPACE", "Your IROKA dashboard", "A private starting point for conversations and governed personal work.");
    let user;
    try { user = (await api("/v1/me")).user; }
    catch (error) { if (error.status === 401) return window.location.assign("/signin"); throw error; }
    if (user.must_change_password) return window.location.assign("/change-password");

    const welcome = el("div", undefined, "dashboard-welcome");
    welcome.append(el("span", "SIGNED-IN IDENTITY", "eyebrow"));
    welcome.append(el("h2", "Welcome, " + user.display_name));
    welcome.append(el("p", user.email + " · " + user.role, "app-page-copy"));
    section.append(welcome);

    const cards = el("div", undefined, "dashboard-cards");
    const chat = el("a", undefined, "dashboard-card");
    chat.href = "/chat";
    chat.append(el("span", "✳", "dashboard-card-icon"), el("h3", "Start a conversation"), el("p", "Open your private AI conversation workspace and continue your saved discussions."), el("span", "OPEN CHAT →", "dashboard-card-link"));
    cards.append(chat);
    const security = el("a", undefined, "dashboard-card");
    security.href = "/security";
    security.append(el("span", "◇", "dashboard-card-icon"), el("h3", "Trust & security"), el("p", "Review how identity, governance, authorization and assurance boundaries work."), el("span", "READ SECURITY MODEL →", "dashboard-card-link"));
    cards.append(security);
    if (user.role === "owner" || user.role === "admin") {
      const adminCard = el("a", undefined, "dashboard-card");
      adminCard.href = "/admin";
      adminCard.append(el("span", "⚙", "dashboard-card-icon"), el("h3", "Administration"), el("p", "Open the permission-controlled administration console."), el("span", "OPEN CONTROL PLANE →", "dashboard-card-link"));
      cards.append(adminCard);
    }
    section.append(cards);
    section.append(el("p", "Account-scoped activity and usage metrics will appear here when their authoritative APIs are available. No sample metrics are displayed.", "app-muted"));
  }

  async function admin() {
    document.title = "Administration · IROKA";
    const section = shell("CONTROL PLANE", "IROKA administration", "Live operational data. Mutating identity operations are restricted to the IROKA owner.");
    section.id = "admin-overview";
    const adminNav = el("nav", undefined, "admin-section-nav");
    adminNav.setAttribute("aria-label", "Administration sections");
    [["Overview","#admin-overview"],["User directory","#admin-users"],["Audit activity","#admin-audit"]].forEach(([label,href]) => adminNav.append(link(label,href,"admin-section-link")));
    section.append(adminNav);
    let user;
    try { user = (await api("/v1/me")).user; }
    catch (error) { if (error.status === 401) return window.location.assign("/signin"); throw error; }
    if (user.must_change_password) return window.location.assign("/change-password");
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

      if (user.role === "owner") {
        const createHeading = el("h2", "Provision an account");
        const form = el("form", undefined, "app-form admin-create-form");
        const name = field("Display name", "text", "display_name", "name");
        const email = field("Email address", "email", "email", "email");
        const password = field("Temporary password (14+ characters)", "password", "temporary_password", "new-password");
        const roleWrap = el("label", undefined, "app-field");
        roleWrap.append(el("span", "Initial role"));
        const role = el("select");
        [["user","User"],["admin","Administrator"],["auditor","Auditor"]].forEach(([value,label]) => {
          const option = el("option", label); option.value = value; role.append(option);
        });
        roleWrap.append(role);
        const submit = button("Create account");
        const feedback = el("div");
        form.append(name.wrap,email.wrap,password.wrap,roleWrap,submit,feedback);
        form.addEventListener("submit", async (event) => {
          event.preventDefault(); submit.disabled = true; feedback.replaceChildren();
          try {
            await api("/v1/admin/users", {method:"POST",body:JSON.stringify({
              display_name:name.input.value,email:email.input.value,temporary_password:password.input.value,role:role.value
            })});
            notice(feedback,"Account created. The user must change the temporary password at first sign-in.");
            form.reset();
            await admin();
          } catch (error) {
            notice(feedback,error.status === 409 ? "That email address is already registered." : "Account creation failed. Check the input and your owner permissions.",true);
          } finally { submit.disabled = false; }
        });
        section.append(createHeading,form);
      }

      const users = await api("/v1/admin/users");
      const userHeading = el("h2", "User directory");
      userHeading.id = "admin-users";
      const userSearch = el("input");
      userSearch.type = "search";
      userSearch.placeholder = "Search users by name, email, role or status";
      userSearch.setAttribute("aria-label", "Search user directory");
      userSearch.className = "admin-search";
      const userTable = el("table", undefined, "admin-table");
      userTable.setAttribute("aria-label", "IROKA user directory");
      const userHead = el("tr");
      ["Name","Email","Role","Status","First sign-in","Owner actions"].forEach(label => userHead.append(el("th",label)));
      userTable.append(userHead);
      users.items.forEach(item => {
        const row = el("tr");
        row.dataset.userRow = "true";
        [item.display_name,item.email,item.role,item.status,item.must_change_password ? "Password change required" : "Ready"].forEach(value => row.append(el("td",value)));
        const actions = el("td");
        if (user.role === "owner" && item.role !== "owner" && item.id !== user.id) {
          const roleSelect = el("select",undefined,"admin-inline-select");
          [["user","User"],["admin","Admin"],["auditor","Auditor"]].forEach(([value,label]) => {
            const option=el("option",label);option.value=value;option.selected=item.role===value;roleSelect.append(option);
          });
          roleSelect.addEventListener("change",async()=>{
            try { await api("/v1/admin/users/"+encodeURIComponent(item.id)+"/role",{method:"PATCH",body:JSON.stringify({role:roleSelect.value})}); await admin(); }
            catch { notice(section,"Role change failed.",true); }
          });
          const statusButton=el("button",item.status==="active"?"Suspend":"Reactivate","button button-quiet admin-action");
          statusButton.type="button";
          statusButton.addEventListener("click",async()=>{
            const status=item.status==="active"?"suspended":"active";
            if (!window.confirm((status==="suspended"?"Suspend":"Reactivate")+" "+item.email+"?")) return;
            try { await api("/v1/admin/users/"+encodeURIComponent(item.id)+"/status",{method:"PATCH",body:JSON.stringify({status})}); await admin(); }
            catch { notice(section,"Status change failed.",true); }
          });
          const revoke=el("button","Revoke sessions","button button-quiet admin-action");
          revoke.type="button";
          revoke.addEventListener("click",async()=>{
            if (!window.confirm("Revoke all active sessions for "+item.email+"?")) return;
            try { await api("/v1/admin/users/"+encodeURIComponent(item.id)+"/sessions/revoke",{method:"POST",body:"{}"}); notice(section,"Sessions revoked."); }
            catch { notice(section,"Session revocation failed.",true); }
          });
          actions.append(roleSelect,statusButton,revoke);
        } else actions.append(el("span",item.role==="owner"?"Protected owner":"Read only","app-muted"));
        row.append(actions); userTable.append(row);
      });
      section.append(userHeading,userSearch,userTable);
      userSearch.addEventListener("input", () => {
        const term = userSearch.value.trim().toLocaleLowerCase();
        userTable.querySelectorAll("tr[data-user-row]").forEach(row => { row.hidden = !row.textContent.toLocaleLowerCase().includes(term); });
      });

      const audit = await api("/v1/admin/audit");
      const auditHeading = el("h2","Recent audit activity");
      auditHeading.id = "admin-audit";
      const auditTable = el("table",undefined,"admin-table");
      const auditHead = el("tr");
      ["Action","Target","Outcome","Recorded"].forEach(label=>auditHead.append(el("th",label)));
      auditTable.append(auditHead);
      audit.items.forEach(item=>{
        const row=el("tr");
        [item.action,item.target_type,item.outcome,new Date(item.created_at).toLocaleString()].forEach(value=>row.append(el("td",value)));
        auditTable.append(row);
      });
      section.append(auditHeading,auditTable);
      section.append(el("p","Signed in as "+user.email+" · "+user.role,"app-muted"));
    } catch (error) {
      if (error.status===403) notice(section,"Access denied. Administrator permission is required.",true);
      else if (error.status===401) window.location.assign("/signin");
      else notice(section,"Administrative data is unavailable.",true);
    }
  }

  async function changePassword() {
    document.title = "Change password · IROKA";
    const section = shell("IDENTITY & ACCESS","Set a new password","For account security, provisioned users must replace their temporary password before accessing the workspace.");
    try { await api("/v1/me"); }
    catch (error) { if (error.status===401) return window.location.assign("/signin"); throw error; }
    const form=el("form",undefined,"app-form");
    const current=field("Current password","password","current_password","current-password");
    const next=field("New password (14+ characters)","password","new_password","new-password");
    const submit=button("Update password");
    const feedback=el("div");
    form.append(current.wrap,next.wrap,submit,feedback);
    form.addEventListener("submit",async(event)=>{
      event.preventDefault();submit.disabled=true;feedback.replaceChildren();
      try {
        await api("/v1/auth/change-password",{method:"POST",body:JSON.stringify({current_password:current.input.value,new_password:next.input.value})});
        notice(feedback,"Password updated. Opening your workspace…");
        window.location.assign("/workspace");
      } catch(error) {
        notice(feedback,error.status===401?"Current password is incorrect.":"Password update failed. Use at least 14 characters.",true);
      } finally { submit.disabled=false; }
    });
    section.append(form);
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

  const plannedModules = {
    "/knowledge": ["Knowledge", "Sources, collections, indexing and provenance", "Knowledge APIs, document storage, indexing jobs, source permissions and provenance records."],
    "/memory": ["Memory", "Reviewable, purpose-bound personal memory", "Memory read/write APIs, user consent, source attribution, retention and deletion controls."],
    "/files": ["Files", "Private files and governed document access", "Private object storage, upload/download authorization, malware scanning and indexing."],
    "/projects": ["Projects", "Projects, tasks and deliverables", "Project/task APIs, ownership, collaboration permissions, status transitions and audit events."],
    "/agents": ["Agents", "Specialized agents and capability boundaries", "Agent registry, versioned instructions, capability grants, tool allowlists and approval policy."],
    "/orchestration": ["Orchestration", "Workflows, runs and human approvals", "Workflow definitions, execution state, run receipts, approval queues and cancellation APIs."],
    "/models": ["Models", "Provider registry, model routing and budgets", "Provider adapters, secret custody, model catalog, routing policy, usage metering and spend limits."],
    "/integrations": ["Integrations", "Connected services and scoped consent", "OAuth lifecycle, encrypted credential storage, scope review, revocation and integration health."],
    "/governance": ["Governance", "Policies, risk decisions and assurance", "Policy registry, versioning, risk classification, approval decisions and immutable audit evidence."],
    "/notifications": ["Notifications", "User alerts and delivery preferences", "Notification events, delivery channels, read state, preference APIs and quiet-hour scheduling."],
    "/activity": ["Activity", "Account-scoped events and usage history", "Authorized activity events, usage aggregation, retention policy and account-scoped query APIs."],
    "/sessions": ["Sessions", "Active sessions and device-level controls", "Session inventory, device metadata, revocation APIs, MFA and recovery flows."]
  };

  function plannedModulePage(path) {
    const [name, purpose, dependencies] = plannedModules[path];
    document.title = name + " · Planned · IROKA";
    const section = shell("PLANNED MODULE · BACKEND REQUIRED", name, purpose);
    const state = el("div", "NOT CONNECTED · This route is a navigation placeholder. No module data is loaded or changed.", "module-readiness-state");
    state.setAttribute("role", "status");
    const detail = el("section", undefined, "module-dependency-card");
    detail.append(el("h2", "Backend implementation required"));
    detail.append(el("p", dependencies));
    detail.append(el("p", "This page is intentionally non-operational until the corresponding API, authorization rules, data model, audit events and acceptance tests are implemented."));
    section.append(state, detail, link("Return to workspace", "/dashboard"));
  }

  applyUiPreferences();

  if (path === "/signin") signIn().catch(() => {});
  else if (path === "/change-password") changePassword().catch(() => {});
  else if (path === "/workspace") workspace().catch(() => {});
  else if (path === "/dashboard") dashboard().catch(() => {});
  else if (path === "/admin" && !window.IROKAAdminConsole) admin().catch(() => {});
  else if (path === "/profile") profile().catch(() => {});
  else if (path === "/settings") settings().catch(() => {});
  else if (path === "/status") statusPage().catch(() => {});
  else if (staticRoutes[path]) {
    const [title, eyebrow, heading, body] = staticRoutes[path];
    document.title = title;
    const section = shell(eyebrow, heading, body);
    section.append(link("Back to welcome", "/"));
  } else if (plannedModules[path]) plannedModulePage(path);
})();
