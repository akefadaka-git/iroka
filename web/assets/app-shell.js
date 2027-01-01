(() => {
  "use strict";

  const path = window.location.pathname.replace(/\/$/, "") || "/";
  const aliases = { "/login": "/signin", "/home": "/", "/welcome": "/" };
  if (aliases[path]) {
    window.history.replaceState({}, "", aliases[path] + window.location.search + window.location.hash);
  }

  const node = (tag, text, className) => {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    if (className) item.className = className;
    return item;
  };
  const anchor = (label, href, className = "") => {
    const item = node("a", label, className);
    item.href = href;
    return item;
  };
  const current = aliases[path] || path;
  const publicRoutes = new Set(["/", "/about", "/security", "/developer", "/status"]);
  const authRoutes = new Set(["/signin", "/change-password"]);
  const plannedRoutes = ["/knowledge", "/memory", "/files", "/projects", "/agents", "/orchestration", "/models", "/integrations", "/governance", "/notifications", "/activity", "/sessions"];
  const appRoutes = new Set(["/workspace", "/dashboard", "/chat", "/admin", "/profile", "/settings", ...plannedRoutes]);
  const main = document.querySelector("main");

  function addPublicNavigation() {
    const nav = document.querySelector(".main-nav");
    if (nav && !nav.querySelector('[href="/about"]')) {
      nav.append(anchor("About", "/about"));
    }
    const footerLinks = document.querySelector(".site-footer > div");
    if (footerLinks && !footerLinks.querySelector('[href="/about"]')) {
      footerLinks.prepend(anchor("About", "/about"));
    }
  }

  function aboutPage() {
    if (!main) return;
    document.title = "About IROKA · Intelligence Guided by Wisdom";
    main.replaceChildren();
    const section = node("section", undefined, "about-page section-wrap");
    const intro = node("div", undefined, "about-hero");
    intro.append(node("div", "THE PURPOSE BEHIND IROKA", "eyebrow"));
    intro.append(node("h1", "Intelligence guided by wisdom. Governed by integrity."));
    intro.append(node("p", "IROKA is a governed personal intelligence environment designed to help people reason, organize knowledge and move work forward while keeping authority, consent and accountability explicit."));
    section.append(intro);
    const grid = node("div", undefined, "about-grid");
    [
      ["Human authority", "AI can assist with analysis and preparation. It does not grant itself permission or make consequential decisions on a person's behalf."],
      ["Governed capability", "Identity, policy, authorization, execution and assurance remain distinct responsibilities with clear boundaries."],
      ["Evidence over appearance", "System state, sources, uncertainty and failures should be inspectable. The interface must never invent activity or readiness."],
      ["Privacy by design", "Personal work belongs to its authenticated owner. Access is scoped, reviewable and revocable."]
    ].forEach(([heading, body], index) => {
      const card = node("article", undefined, "about-card");
      card.append(node("span", String(index + 1).padStart(2, "0"), "about-number"));
      card.append(node("h2", heading), node("p", body));
      grid.append(card);
    });
    section.append(grid);
    const architecture = node("section", undefined, "about-architecture");
    architecture.append(node("div", "THE IROKA GENOME", "eyebrow"));
    architecture.append(node("h2", "One coherent system. Independent domains."));
    architecture.append(node("p", "IROKA is organized around twelve logical domains. These are architectural boundaries, not a claim that every capability is already available in the deployed product."));
    const genes = node("div", undefined, "about-gene-grid");
    [["G01","Identity"],["G02","Governance"],["G03","Cognitive"],["G04","Knowledge"],["G05","Memory"],["G06","Perception"],["G07","Agent"],["G08","Orchestration"],["G09","Execution"],["G10","Learning"],["G11","Assurance"],["G12","Evolution"]].forEach(([code,label]) => {
      const item = node("div", undefined, "about-gene");
      item.append(node("b", code), node("span", label));
      genes.append(item);
    });
    architecture.append(genes);
    section.append(architecture);
    const actions = node("div", undefined, "about-actions");
    actions.append(anchor("Enter IROKA", "/signin", "button button-primary"), anchor("Read the security model", "/security", "text-link"));
    section.append(actions);
    main.append(section);
  }

  function appShell() {
    if (!main || publicRoutes.has(current)) {
      if (current === "/about") { addPublicNavigation(); aboutPage(); }
      else addPublicNavigation();
      return;
    }
    const oldHeader = document.querySelector(".site-header");
    const oldFooter = document.querySelector(".site-footer");
    if (oldHeader) oldHeader.remove();
    if (oldFooter) oldFooter.remove();

    const shell = node("div", undefined, "iroka-app");
    const header = node("header", undefined, "app-topbar");
    const brand = anchor("", "/workspace", "app-brand");
    const mark = node("span", "I", "brand-mark");
    const brandText = node("span", "IROKA", "app-brand-name");
    brandText.append(node("small", "PERSONAL INTELLIGENCE", "app-brand-subtitle"));
    brand.append(mark, brandText);
    header.append(brand);
    const topActions = node("div", undefined, "app-top-actions");
    let accountToggle, accountIdentity, accountEmail;
    topActions.append(node("span", "Governed workspace", "app-top-status"));
    topActions.append(anchor("Public site ↗", "/", "app-public-link"));
    if (appRoutes.has(current)) {
      const account = node("div", undefined, "app-account");
    accountToggle = node("button", "Account ▾", "app-account-toggle");
    accountToggle.type = "button";
    accountToggle.setAttribute("aria-haspopup", "true");
    accountToggle.setAttribute("aria-expanded", "false");
    const accountMenu = node("div", undefined, "app-account-menu");
    accountMenu.hidden = true;
    accountIdentity = node("div", "Loading identity…", "app-account-identity");
    accountEmail = node("div", "", "app-account-email");
    accountMenu.append(accountIdentity, accountEmail);
    accountMenu.append(anchor("Profile", "/profile", "app-account-link"));
    accountMenu.append(anchor("Preferences", "/settings", "app-account-link"));
    accountMenu.append(anchor("Security model", "/security", "app-account-link"));
    const signOut = node("button", "Sign out", "app-account-signout");
    signOut.type = "button";
    const signOutFeedback = node("span", "", "app-account-feedback");
    accountMenu.append(signOut, signOutFeedback);
    accountToggle.addEventListener("click", () => {
      const open = accountMenu.hidden;
      accountMenu.hidden = !open;
      accountToggle.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", (event) => {
      if (!account.contains(event.target)) {
        accountMenu.hidden = true;
        accountToggle.setAttribute("aria-expanded", "false");
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !accountMenu.hidden) {
        accountMenu.hidden = true;
        accountToggle.setAttribute("aria-expanded", "false");
        accountToggle.focus();
      }
    });
    signOut.addEventListener("click", async () => {
      signOut.disabled = true;
      signOutFeedback.textContent = "";
      try {
        const response = await fetch("/v1/auth/logout", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: "{}" });
        if (!response.ok) throw new Error("logout_failed");
        window.location.assign("/signin");
      } catch {
        signOutFeedback.textContent = "Sign-out failed. Please retry.";
        signOut.disabled = false;
      }
    });
    account.append(accountToggle, accountMenu);
      topActions.append(account);
    }
    header.append(topActions);

    const body = node("div", undefined, "app-body");
    if (appRoutes.has(current)) {
      const sidebar = node("aside", undefined, "app-sidebar");
      sidebar.setAttribute("aria-label", "Workspace navigation");
      const makeNavGroup = (label) => {
        const group = node("div", undefined, "app-nav-group");
        group.append(node("span", label, "app-nav-label"));
        return group;
      };
      const makeNavItem = (label, href, glyph) => {
        const item = anchor("", href, "app-nav-item");
        if (current === href || ((current === "/workspace" || current === "/chat") && href === "/chat")) {
          item.classList.add("is-active");
          item.setAttribute("aria-current", "page");
        }
        item.append(node("span", glyph, "app-nav-icon"), node("span", label));
        return item;
      };
      const workspaceGroup = makeNavGroup("WORKSPACE");
      workspaceGroup.append(makeNavItem("Overview", "/dashboard", "⌂"), makeNavItem("AI Chat", "/chat", "✳"));
      const accountGroup = makeNavGroup("YOUR ACCOUNT");
      accountGroup.append(makeNavItem("Profile", "/profile", "◉"), makeNavItem("Preferences", "/settings", "⚙"));
      const intelligenceGroup = makeNavGroup("INTELLIGENCE · PLANNED");
      [["Knowledge","/knowledge","▤"],["Memory","/memory","◉"],["Files","/files","▧"],["Projects","/projects","▦"],["Agents","/agents","✳"],["Orchestration","/orchestration","⌘"],["Models","/models","◇"],["Integrations","/integrations","↔"],["Governance","/governance","⛨"],["Notifications","/notifications","♧"],["Activity","/activity","◷"],["Sessions","/sessions","◎"]].forEach(([label,href,glyph]) => intelligenceGroup.append(makeNavItem(label,href,glyph)));
      const controlGroup = makeNavGroup("CONTROL");
      const adminItem = makeNavItem("Administration", "/admin", "⛨");
      adminItem.hidden = true;
      controlGroup.append(adminItem);
      sidebar.append(workspaceGroup, accountGroup, intelligenceGroup, controlGroup);
      fetch("/v1/me", { credentials: "same-origin" }).then((response) => {
        if (!response.ok) throw new Error("identity_unavailable");
        return response.json();
      }).then((data) => {
        const user = data.user || {};
        accountToggle.textContent = (user.display_name || "Account") + " ▾";
        accountIdentity.textContent = user.display_name || "Signed-in account";
        accountEmail.textContent = user.email || "";
        adminItem.hidden = !(user.role === "owner" || user.role === "admin");
      }).catch(() => {
        accountIdentity.textContent = "Account details unavailable";
        accountEmail.textContent = "";
      });
      const sidebarFoot = node("div", undefined, "app-sidebar-foot");
      sidebarFoot.append(node("span", "MODEL EXECUTION", "app-nav-label"), node("p", "Provider connection is managed separately. The interface will report availability from the service.", "app-sidebar-note"));
      sidebar.append(sidebarFoot);
      body.append(sidebar);
    }
    const content = node("div", undefined, authRoutes.has(current) ? "app-content auth-content" : "app-content");
    content.append(main);
    body.append(content);
    shell.append(header, body);

    const footer = node("footer", undefined, "app-shell-footer");
    footer.append(node("span", "IROKA · Intelligence Guided by Wisdom", "app-footer-brand"));
    footer.append(node("span", "Human authority · Governed capability · Evidence", "app-footer-note"));
    shell.append(footer);
    document.body.classList.add("iroka-app-mode");
    if (current === "/admin") document.body.classList.add("iroka-admin-mode");
    const skipLink = document.querySelector(".skip-link");
    if (skipLink && skipLink.nextSibling) document.body.insertBefore(shell, skipLink.nextSibling);
    else document.body.append(shell);
  }

  if (current === "/about") aboutPage();
  else if (!publicRoutes.has(current)) appShell();
  else addPublicNavigation();
})();
