(() => {
  "use strict";
  const main = document.querySelector("main");
  if (!main || window.location.pathname.replace(/\/$/, "") !== "/admin") return;

  const el = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  };
  const api = async (path, options = {}) => {
    const response = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options
    });
    const type = response.headers.get("content-type") || "";
    if (!type.includes("application/json")) {
      const error = new Error("api_unavailable");
      error.status = response.status || 503;
      throw error;
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || "request_failed");
      error.status = response.status;
      throw error;
    }
    return data;
  };
  const button = (label, action, cls = "admin-action-button") => {
    const b = el("button", label, cls);
    b.type = "button";
    if (action) b.addEventListener("click", action);
    return b;
  };
  const link = (label, href, cls = "") => {
    const a = el("a", label, cls);
    a.href = href;
    return a;
  };
  const notice = (parent, message, bad = false) => {
    const n = el("p", message, bad ? "admin-notice is-error" : "admin-notice");
    n.setAttribute("role", "status");
    parent.append(n);
    return n;
  };
  const time = (value) => {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
  };
  const stateLabel = (state) => {
    const n = el("span", state, "admin-state");
    n.dataset.state = String(state).toLowerCase().replace(/[^a-z0-9_-]/g, "-");
    return n;
  };

  const root = el("section", undefined, "admin-console");
  root.setAttribute("aria-label", "IROKA administration command centre");
  main.replaceChildren(root);
  const header = el("div", undefined, "admin-console-heading");
  const titleBlock = el("div");
  titleBlock.append(el("span", "IROKA CONTROL PLANE · MCC-1", "eyebrow"));
  titleBlock.append(el("h1", "Command centre"));
  titleBlock.append(el("p", "Operate and inspect the IROKA platform from one governed, mobile-first workspace."));
  const identity = el("div", undefined, "admin-identity-chip");
  identity.append(el("span", "●", "admin-identity-dot"), el("span", "Verifying identity…"));
  header.append(titleBlock, identity);
  root.append(header);

  const freshness = el("div", undefined, "admin-freshness");
  const freshnessText = el("span", "Live data is being checked…");
  const refresh = button("↻ Refresh", () => loadOverview(), "admin-refresh");
  freshness.append(freshnessText, refresh);
  root.append(freshness);

  const navItems = [
    ["overview", "Overview", "⌂"],
    ["operations", "Operations", "⌘"],
    ["cognition", "Cognition", "◉"],
    ["agents", "Agents", "✳"],
    ["learning", "Learning", "↗"],
    ["access", "Access & audit", "⛨"]
  ];
  const nav = el("nav", undefined, "admin-command-nav");
  nav.setAttribute("aria-label", "Command centre sections");
  const views = el("div", undefined, "admin-view");
  const mobileNav = el("nav", undefined, "admin-mobile-nav");
  mobileNav.setAttribute("aria-label", "Mobile command centre navigation");
  let active = "overview";
  const panels = new Map();
  const navButtons = new Map();
  const selectView = (key) => {
    active = key;
    panels.forEach((panel, name) => { panel.hidden = name !== key; });
    navButtons.forEach((item, name) => {
      const selected = name === key;
      item.classList.toggle("is-active", selected);
      if (selected) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    });
    mobileNav.querySelectorAll("[data-view]").forEach((item) => {
      const selected = item.dataset.view === key;
      item.classList.toggle("is-active", selected);
      if (selected) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    });
    const heading = navItems.find((item) => item[0] === key);
    document.title = (heading ? heading[1] : "Command centre") + " · IROKA Admin";
  };
  navItems.forEach(([key, label, glyph]) => {
    const item = button("", () => selectView(key), "admin-command-tab");
    item.append(el("span", glyph, "admin-tab-icon"), el("span", label));
    item.dataset.view = key;
    nav.append(item);
    navButtons.set(key, item);
    const mobile = button("", () => selectView(key), "admin-mobile-tab");
    mobile.dataset.view = key;
    mobile.append(el("span", glyph, "admin-mobile-icon"), el("span", label));
    mobileNav.append(mobile);
  });
  root.append(nav, views);
  document.body.append(mobileNav);

  const panel = (key) => {
    const p = el("section", undefined, "admin-panel");
    p.dataset.panel = key;
    p.hidden = true;
    views.append(p);
    panels.set(key, p);
    return p;
  };
  const overviewPanel = panel("overview");
  const operationsPanel = panel("operations");
  const cognitionPanel = panel("cognition");
  const agentsPanel = panel("agents");
  const learningPanel = panel("learning");
  const accessPanel = panel("access");

  let currentUser = null;
  let overviewData = null;
  let auditData = [];
  let usersData = [];
  let lastRefresh = null;

  const sectionHeading = (parent, eyebrow, heading, copy) => {
    const block = el("div", undefined, "admin-section-heading");
    block.append(el("span", eyebrow, "eyebrow"), el("h2", heading));
    if (copy) block.append(el("p", copy));
    parent.append(block);
    return block;
  };
  const metric = (label, value, note) => {
    const card = el("article", undefined, "admin-metric-card");
    card.append(el("span", label, "admin-metric-label"));
    card.append(el("strong", value === undefined || value === null ? "—" : value, "admin-metric-value"));
    if (note) card.append(el("small", note, "admin-metric-note"));
    return card;
  };
  const emptyState = (parent, titleText, bodyText, status = "NOT INSTRUMENTED") => {
    const card = el("article", undefined, "admin-empty-state");
    card.append(stateLabel(status), el("h3", titleText), el("p", bodyText));
    parent.append(card);
    return card;
  };
  const endpointCard = (titleText, description, endpoint, state = "NOT VERIFIED") => {
    const card = el("article", undefined, "admin-endpoint-card");
    const top = el("div", undefined, "admin-endpoint-top");
    top.append(el("h3", titleText), stateLabel(state));
    card.append(top, el("p", description), el("code", endpoint));
    return card;
  };
  const renderOverview = () => {
    overviewPanel.replaceChildren();
    sectionHeading(overviewPanel, "SYSTEM OVERVIEW", "Your IROKA at a glance", "Authoritative W1 account data is shown below. Infrastructure and cognitive telemetry remain explicitly separate.");
    const metrics = el("div", undefined, "admin-metrics-grid");
    metrics.append(
      metric("Registered accounts", overviewData?.users, "W1 admin overview"),
      metric("Active sessions", overviewData?.active_sessions, "W1 admin overview"),
      metric("Saved conversations", overviewData?.conversations, "W1 admin overview")
    );
    overviewPanel.append(metrics);

    const statusBlock = el("div", undefined, "admin-subsection");
    const statusHead = el("div", undefined, "admin-subsection-heading");
    statusHead.append(el("h3", "Infrastructure status"), stateLabel("API ROUTE UNVERIFIED"));
    statusBlock.append(statusHead);
    const statusGrid = el("div", undefined, "admin-endpoint-grid");
    statusGrid.append(
      endpointCard("Authenticated W1 API", "The admin data below is read through authenticated W1 endpoints. This does not prove that the separate public Plesk proxy is healthy.", "/v1/admin/overview", overviewData ? "RESPONDING" : "UNAVAILABLE"),
      endpointCard("Liveness probe", "A lightweight process probe. A response must be JSON from the API, not the static website fallback.", "/health/live"),
      endpointCard("Readiness probe", "Readiness should confirm required dependencies. It is not equivalent to full production acceptance.", "/health/ready")
    );
    statusBlock.append(statusGrid);
    overviewPanel.append(statusBlock);

    const growth = el("div", undefined, "admin-subsection");
    sectionHeading(growth, "GROWTH & ASSURANCE", "Growth is measured, not guessed", "Account totals are current W1 snapshots. Time-series growth, retention, cognitive quality and agent outcomes require dedicated telemetry.");
    const growthGrid = el("div", undefined, "admin-endpoint-grid");
    growthGrid.append(
      endpointCard("Product adoption", "Current registered-account count is available; historical active-user and retention trends are not yet instrumented.", "W1 /v1/admin/overview"),
      endpointCard("Cognitive quality", "No live benchmark, calibration, groundedness or reasoning-stage time series is exposed by W1.", "G03 / BRAIN / INGA"),
      endpointCard("Governance assurance", "Recent account-administration audit records are available. Full Kernel/G11 assurance telemetry is not part of this endpoint.", "W1 /v1/admin/audit")
    );
    growth.append(growthGrid);
    overviewPanel.append(growth);

    const latest = el("div", undefined, "admin-subsection");
    const latestHead = el("div", undefined, "admin-subsection-heading");
    latestHead.append(el("h3", "Latest administrative events"), link("Open full audit", "#admin-audit", "admin-inline-link"));
    latest.append(latestHead);
    latest.append(renderAuditTable(auditData.slice(0, 5), true));
    overviewPanel.append(latest);
  };
  const renderAuditTable = (items, compact = false) => {
    const wrap = el("div", undefined, "admin-table-wrap");
    const table = el("table", undefined, "admin-data-table");
    table.setAttribute("aria-label", "IROKA audit events");
    const head = el("tr");
    ["Action", "Target", "Outcome", "Recorded"].forEach((label) => head.append(el("th", label)));
    table.append(head);
    (items || []).forEach((item) => {
      const row = el("tr");
      [item.action, item.target_type, item.outcome, time(item.created_at)].forEach((value) => row.append(el("td", value || "—")));
      table.append(row);
    });
    if (!items || !items.length) {
      const row = el("tr");
      const cell = el("td", "No audit events were returned by the W1 API.");
      cell.colSpan = 4;
      row.append(cell);
      table.append(row);
    }
    wrap.append(table);
    return wrap;
  };
  const renderOperations = () => {
    operationsPanel.replaceChildren();
    sectionHeading(operationsPanel, "OPERATIONS CENTRE", "Approved operational controls", "MCC-1 exposes verified status and existing W1 administration only. Server-side typed commands will be introduced in MCC-2.");
    const banner = el("div", undefined, "admin-safety-banner");
    banner.append(el("span", "READ-ONLY FOUNDATION", "admin-safety-label"), el("p", "No arbitrary shell, SQL, filesystem, service-manager or Plesk command is exposed to the browser. Every future command must be a fixed server-side handler with policy checks, audit evidence and bounded output."));
    operationsPanel.append(banner);
    const grid = el("div", undefined, "admin-endpoint-grid");
    grid.append(
      endpointCard("API liveness", "Check whether the API process responds through the configured public route.", "GET /health/live"),
      endpointCard("API readiness", "Check the API's declared dependency readiness.", "GET /health/ready"),
      endpointCard("W1 administrative overview", "Read current account, session and conversation totals.", "GET /v1/admin/overview", overviewData ? "AVAILABLE" : "UNAVAILABLE"),
      endpointCard("Audit history", "Read administrative events visible to this identity.", "GET /v1/admin/audit", "AVAILABLE")
    );
    operationsPanel.append(grid);
    const catalog = el("div", undefined, "admin-subsection");
    sectionHeading(catalog, "COMMAND CATALOG", "Command execution is not enabled yet", "These are planned typed operations, not executable buttons.");
    const table = el("div", undefined, "admin-command-catalog");
    [
      ["system.health.read", "Read-only", "MCC-2 · pending API route"],
      ["system.readiness.read", "Read-only", "MCC-2 · pending API route"],
      ["system.metrics.read", "Read-only", "Instrumentation required"],
      ["system.queue.read", "Read-only", "Queue telemetry required"],
      ["config.change.propose", "Owner approval", "Governed configuration API required"],
      ["service.restart.request", "Owner approval", "Maintenance and policy gate required"]
    ].forEach(([id, risk, status]) => {
      const row = el("div", undefined, "admin-command-row");
      row.append(el("code", id), el("span", risk), stateLabel(status));
      table.append(row);
    });
    catalog.append(table);
    operationsPanel.append(catalog);
  };
  const renderCognition = () => {
    cognitionPanel.replaceChildren();
    sectionHeading(cognitionPanel, "COGNITIVE STUDIO", "Inspect how IROKA thinks", "Cognitive operations must be grounded in real BRAIN and INGA execution records, adapter provenance and evaluation results.");
    const cards = el("div", undefined, "admin-cognitive-grid");
    emptyState(cards, "BRAIN task telemetry", "Task lifecycle, outcomes, budgets, cancellation and queue age are not currently exposed through the deployed W1 admin API.");
    emptyState(cards, "INGA evaluator telemetry", "Circuit versions, cells and synapses evaluated, deterministic provenance and resource use need a dedicated telemetry endpoint.");
    emptyState(cards, "Model adapter health", "No connected provider or model invocation is inferred from saved conversations. Adapter availability must come from the runtime.");
    emptyState(cards, "Memory operations", "WORKING, EPISODIC and DURABLE memory access, retention and deletion need authorized G05 instrumentation.");
    cognitionPanel.append(cards);
    const note = el("div", undefined, "admin-safety-banner");
    note.append(el("span", "NO SYNTHETIC SCORES", "admin-safety-label"), el("p", "IROKA will not display a fabricated IQ score or growth curve. Capability improvement will be measured with frozen benchmarks, calibration, groundedness, robustness, latency and cost."));
    cognitionPanel.append(note);
  };
  const renderAgents = () => {
    agentsPanel.replaceChildren();
    sectionHeading(agentsPanel, "AGENT FACTORY", "Build governed specialist agents", "Agent creation will be a versioned, evaluated and approved lifecycle—not a prompt with unrestricted tools.");
    const stages = el("div", undefined, "admin-lifecycle");
    ["Draft manifest", "Validate schema", "Sandbox evaluation", "Security & policy review", "Owner approval", "Staged activation", "Monitor / revoke"].forEach((label, index) => {
      const item = el("div", undefined, "admin-lifecycle-step");
      item.append(el("span", String(index + 1).padStart(2, "0")), el("strong", label));
      stages.append(item);
    });
    agentsPanel.append(stages);
    emptyState(agentsPanel, "Agent registry not connected", "W1 has no agent registry or agent lifecycle endpoints. Agent creation and execution controls will remain disabled until G07/G08/G09 authority, capability scopes, delegation ceilings, evaluation and revocation are implemented.", "BACKEND REQUIRED");
  };
  const renderLearning = () => {
    learningPanel.replaceChildren();
    sectionHeading(learningPanel, "LEARNING LAB", "Evaluate before learning", "Separate evaluation, feedback, learning proposals and actual model training.");
    const grid = el("div", undefined, "admin-learning-grid");
    [
      ["Evaluation", "Run a frozen benchmark suite and compare a candidate against its baseline.", "Evaluation API required"],
      ["Feedback", "Capture human judgments with consent, provenance and retention rules.", "Feedback registry required"],
      ["Dataset governance", "Track lineage, classification, deduplication and approved train/validation/test splits.", "G10 governance required"],
      ["Training pipeline", "Reproducible training with resource limits, artifact hashes and independent promotion approval.", "Not implemented"]
    ].forEach(([heading, copy, status]) => {
      const card = el("article", undefined, "admin-learning-card");
      card.append(stateLabel(status), el("h3", heading), el("p", copy));
      grid.append(card);
    });
    learningPanel.append(grid);
    const note = el("div", undefined, "admin-safety-banner");
    note.append(el("span", "NO IN-PLACE WEIGHT MUTATION", "admin-safety-label"), el("p", "No model weights will be changed from this console until dataset consent, reproducibility, safety evaluation, artifact provenance, rollback and independent promotion gates are in place."));
    learningPanel.append(note);
  };
  const renderUsers = () => {
    accessPanel.replaceChildren();
    sectionHeading(accessPanel, "IDENTITY & ASSURANCE", "Accounts and audit", "Existing W1 identity operations are retained and remain subject to server-side authorization.");
    const stats = el("div", undefined, "admin-metrics-grid");
    stats.append(metric("Registered accounts", overviewData?.users), metric("Active sessions", overviewData?.active_sessions), metric("Saved conversations", overviewData?.conversations));
    accessPanel.append(stats);
    if (currentUser.role === "owner") {
      const formCard = el("article", undefined, "admin-provision-card");
      formCard.append(el("h3", "Provision an account"), el("p", "Owner-only W1 account provisioning. The new account must change its temporary password at first sign-in."));
      const form = el("form", undefined, "admin-provision-form");
      const field = (label, type, name, autocomplete) => {
        const wrap = el("label", undefined, "admin-form-field");
        wrap.append(el("span", label));
        const input = el("input");
        input.type = type; input.name = name; input.required = true; input.autocomplete = autocomplete;
        wrap.append(input);
        return {wrap,input};
      };
      const name = field("Display name", "text", "display_name", "name");
      const email = field("Email address", "email", "email", "email");
      const password = field("Temporary password (14+ characters)", "password", "temporary_password", "new-password");
      const roleWrap = el("label", undefined, "admin-form-field");
      roleWrap.append(el("span", "Initial role"));
      const role = el("select");
      [["user","User"],["admin","Administrator"],["auditor","Auditor"]].forEach(([value,label]) => {
        const option = el("option", label); option.value = value; role.append(option);
      });
      roleWrap.append(role);
      const submit = el("button", "Create account", "admin-primary-button");
      submit.type = "submit";
      const feedback = el("div");
      form.append(name.wrap,email.wrap,password.wrap,roleWrap,submit,feedback);
      form.addEventListener("submit", async (event) => {
        event.preventDefault(); submit.disabled = true; feedback.replaceChildren();
        try {
          await api("/v1/admin/users", {method:"POST",body:JSON.stringify({display_name:name.input.value,email:email.input.value,temporary_password:password.input.value,role:role.value})});
          notice(feedback, "Account created. Password change is required at first sign-in.");
          form.reset();
          await loadOverview();
          await loadUsers();
        } catch (error) {
          notice(feedback, error.status === 409 ? "That email address is already registered." : "Account creation failed. Check your input and owner permissions.", true);
        } finally { submit.disabled = false; }
      });
      formCard.append(form);
      accessPanel.append(formCard);
    }
    const usersBlock = el("div", undefined, "admin-subsection");
    const usersHead = el("div", undefined, "admin-subsection-heading");
    usersHead.append(el("h3", "User directory"));
    const search = el("input");
    search.type = "search"; search.placeholder = "Search name, email, role or status"; search.setAttribute("aria-label", "Search user directory");
    search.className = "admin-directory-search";
    usersBlock.append(usersHead, search);
    const list = el("div", undefined, "admin-user-list");
    const paint = () => {
      list.replaceChildren();
      const term = search.value.trim().toLowerCase();
      const filtered = usersData.filter((item) => [item.display_name,item.email,item.role,item.status].join(" ").toLowerCase().includes(term));
      if (!filtered.length) list.append(el("p", "No matching accounts.", "admin-muted"));
      filtered.forEach((item) => {
        const card = el("article", undefined, "admin-user-card");
        const top = el("div", undefined, "admin-user-top");
        const details = el("div");
        details.append(el("strong", item.display_name), el("span", item.email));
        top.append(details, stateLabel(item.status || "unknown"));
        card.append(top);
        const meta = el("div", undefined, "admin-user-meta");
        meta.append(el("span", "Role: " + item.role), el("span", item.must_change_password ? "Password change required" : "First sign-in complete"));
        card.append(meta);
        if (currentUser.role === "owner" && item.role !== "owner" && item.id !== currentUser.id) {
          const actions = el("div", undefined, "admin-user-actions");
          const roleSelect = el("select", undefined, "admin-role-select");
          [["user","User"],["admin","Admin"],["auditor","Auditor"]].forEach(([value,label]) => {
            const option = el("option", label); option.value = value; option.selected = item.role === value; roleSelect.append(option);
          });
          roleSelect.setAttribute("aria-label", "Role for " + item.email);
          roleSelect.addEventListener("change", async () => {
            roleSelect.disabled = true;
            try { await api("/v1/admin/users/" + encodeURIComponent(item.id) + "/role", {method:"PATCH",body:JSON.stringify({role:roleSelect.value})}); await loadUsers(); }
            catch { notice(card, "Role change failed.", true); roleSelect.value = item.role; }
            finally { roleSelect.disabled = false; }
          });
          actions.append(roleSelect);
          actions.append(button(item.status === "active" ? "Suspend" : "Reactivate", async () => {
            const status = item.status === "active" ? "suspended" : "active";
            if (!window.confirm((status === "suspended" ? "Suspend " : "Reactivate ") + item.email + "?")) return;
            try { await api("/v1/admin/users/" + encodeURIComponent(item.id) + "/status", {method:"PATCH",body:JSON.stringify({status})}); await loadUsers(); await loadOverview(); }
            catch { notice(card, "Account status change failed.", true); }
          }));
          actions.append(button("Revoke sessions", async () => {
            if (!window.confirm("Revoke all active sessions for " + item.email + "?")) return;
            try { await api("/v1/admin/users/" + encodeURIComponent(item.id) + "/sessions/revoke", {method:"POST",body:"{}"}); notice(card, "Sessions revoked."); }
            catch { notice(card, "Session revocation failed.", true); }
          }));
          card.append(actions);
        }
        list.append(card);
      });
    };
    search.addEventListener("input", paint);
    usersBlock.append(list);
    accessPanel.append(usersBlock);
    const auditBlock = el("div", undefined, "admin-subsection");
    auditBlock.id = "admin-audit";
    auditBlock.append(el("h3", "Recent audit activity"));
    auditBlock.append(renderAuditTable(auditData));
    accessPanel.append(auditBlock);
    paint();
  };

  async function loadUsers() {
    const data = await api("/v1/admin/users");
    usersData = Array.isArray(data.items) ? data.items : [];
    renderUsers();
  }
  async function loadOverview() {
    refresh.disabled = true;
    freshnessText.textContent = "Refreshing authoritative W1 data…";
    try {
      const [overviewResult, auditResult] = await Promise.allSettled([
        api("/v1/admin/overview"),
        api("/v1/admin/audit")
      ]);
      overviewData = overviewResult.status === "fulfilled" ? overviewResult.value : null;
      auditData = auditResult.status === "fulfilled" && Array.isArray(auditResult.value.items) ? auditResult.value.items : [];
      lastRefresh = new Date();
      freshnessText.textContent = (overviewResult.status === "fulfilled" ? "W1 data refreshed: " : "Refresh attempted: ") + lastRefresh.toLocaleTimeString() + (overviewResult.status === "fulfilled" ? "" : " · Overview unavailable");
      renderOverview();
      renderOperations();
      renderUsers();
      if (overviewResult.status === "rejected") notice(overviewPanel, "W1 overview could not be loaded. Check API routing and administrator authorization.", true);
      if (auditResult.status === "rejected") notice(overviewPanel, "Audit data is currently unavailable.", true);
    } finally {
      refresh.disabled = false;
    }
  }

  async function mount() {
    try {
      const data = await api("/v1/me");
      currentUser = data.user;
      if (currentUser.must_change_password) return window.location.assign("/change-password");
      if (!["owner", "admin"].includes(currentUser.role)) {
        root.replaceChildren();
        sectionHeading(root, "ACCESS CONTROL", "Administrator access required", "Your authenticated account does not have permission to open the IROKA control plane.");
        root.append(link("Return to workspace", "/dashboard", "admin-primary-link"));
        return;
      }
      identity.replaceChildren(el("span", "●", "admin-identity-dot"), el("span", currentUser.display_name + " · " + currentUser.role));
      renderCognition(); renderAgents(); renderLearning(); renderOperations();
      selectView("overview");
      await loadOverview();
      await loadUsers();
      selectView("overview");
    } catch (error) {
      if (error.status === 401) return window.location.assign("/signin");
      root.replaceChildren();
      sectionHeading(root, "CONTROL PLANE UNAVAILABLE", "Could not verify your admin session", "The console failed closed because the authenticated W1 identity could not be verified.");
      root.append(link("Sign in", "/signin", "admin-primary-link"));
    }
  }

  window.IROKAAdminConsole = { mount };
  mount();
})();
