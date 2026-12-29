(() => {
  const year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());

  const routes = {
    "/signin": {
      title: "Sign in · IROKA",
      eyebrow: "IDENTITY & ACCESS",
      heading: "Your IROKA identity",
      body: "The identity service is not connected yet. Sign-in, invitations, verification and account recovery will be enabled only after the server-side identity and session controls pass security review.",
      state: "AUTHENTICATION NOT AVAILABLE",
      links: [["Back to welcome", "/"]]
    },
    "/workspace": {
      title: "Workspace · IROKA",
      eyebrow: "PERSONAL WORKSPACE",
      heading: "A governed place to think and work",
      body: "The workspace interface is being prepared. Conversations, projects, files, knowledge and memory will appear here only when their authenticated APIs are connected. No sample conversations or fabricated account data are shown.",
      state: "WORKSPACE SERVICE NOT CONNECTED",
      links: [["Review capabilities", "/#capabilities"], ["Back to welcome", "/"]]
    },
    "/admin": {
      title: "Administration · IROKA",
      eyebrow: "CONTROL PLANE",
      heading: "IROKA administration",
      body: "This is the administrative console entry point. Server-enforced administrator identity, least-privilege roles, policy APIs and audit access are not yet connected. Administrative access is therefore disabled.",
      state: "ADMIN ACCESS BLOCKED — NOT CONNECTED",
      links: [["Security model", "/security"], ["Back to welcome", "/"]]
    },
    "/status": {
      title: "Service status · IROKA",
      eyebrow: "SERVICE OBSERVABILITY",
      heading: "Service status",
      body: "Live health checks are not connected. This page will report verified API, database, queue and dependency health when the operational endpoints are deployed. No uptime or availability figures are estimated.",
      state: "LIVE STATUS UNKNOWN",
      links: [["API health contract", "/developer"], ["Back to welcome", "/"]]
    },
    "/security": {
      title: "Security · IROKA",
      eyebrow: "TRUST BY DESIGN",
      heading: "Security is part of the architecture",
      body: "IROKA separates identity, governance, authorization, execution and assurance. Model output is an untrusted draft; it cannot grant permissions or execute protected actions. Production readiness still requires independent review of data residency, key custody, recovery, retention and infrastructure controls.",
      state: "PRODUCTION SECURITY ACCEPTANCE PENDING",
      links: [["Architecture", "/#architecture"], ["Back to welcome", "/"]]
    },
    "/developer": {
      title: "Developers · IROKA",
      eyebrow: "DEVELOPER PLATFORM",
      heading: "Build with governed interfaces",
      body: "The versioned API contract is being prepared. API credentials, developer accounts, usage metering and production endpoints are not available yet. Do not send production credentials to this site.",
      state: "DEVELOPER API NOT PUBLISHED",
      links: [["Service status", "/status"], ["Back to welcome", "/"]]
    }
  };

  const route = routes[window.location.pathname.replace(/\\/$/, "") || "/"];
  if (!route) return;

  document.title = route.title;
  const main = document.querySelector("main");
  if (!main) return;
  main.innerHTML = `
    <section class="app-page section-wrap">
      <a class="back-link" href="/">← IROKA welcome</a>
      <div class="eyebrow">${route.eyebrow}</div>
      <h1>${route.heading}</h1>
      <p class="app-page-copy">${route.body}</p>
      <div class="service-state"><span class="state-dot"></span><strong>${route.state}</strong></div>
      <div class="app-page-links">${route.links.map(([label, href]) => `<a class="button button-quiet" href="${href}">${label}</a>`).join("")}</div>
    </section>`;
})();
