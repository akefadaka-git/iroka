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
    document.title = "Workspace · IROKA";
    const section = shell("PERSONAL WORKSPACE", "Your workspace", "Private conversations and work, scoped to your authenticated identity.");
    let user;
    try { user = (await api("/v1/me")).user; }
    catch (error) { if (error.status === 401) return window.location.assign("/signin"); throw error; }
    if (user.must_change_password) return window.location.assign("/change-password");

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
    input.name = "content"; input.required = true; input.maxLength = 20000; input.placeholder = "Write a message…";
    const send = button("Send"), stop = el("button", "Stop generating", "button button-quiet");
    stop.type = "button"; stop.disabled = true;
    const gatewayState = el("p", "Checking model gateway…", "app-notice generative-status");
    form.append(input, send, stop); panel.append(title, gatewayState, messages, form);
    layout.append(sidebar, panel); section.append(layout);
    let activeId = null, activeRequestId = null, gatewayEnabled = false;
    try { const g = await api("/v1/generative/status"); gatewayEnabled = g.enabled === true;
      gatewayState.textContent = gatewayEnabled ? "Model gateway ready · " + (g.model || "configured model") + " · daily usage " + (g.daily_tokens_used || 0) + "/" + (g.daily_token_limit || 0) + " tokens" : "AI generation unavailable: server-side model gateway is not configured.";
      if (!gatewayEnabled) gatewayState.classList.add("app-notice-error");
    } catch { gatewayState.textContent = "Model gateway status is unavailable."; gatewayState.classList.add("app-notice-error"); }
    const loadMessages = async (id, conversationTitle) => {
      activeId = id; title.textContent = conversationTitle; messages.replaceChildren();
      const data = await api("/v1/conversations/" + encodeURIComponent(id) + "/messages");
      data.items.forEach((message) => { const item=el("article",undefined,"chat-message chat-"+message.role);
        item.append(el("strong",message.role==="user"?user.display_name:"IROKA"),el("p",message.content));messages.append(item); });
      messages.scrollTop=messages.scrollHeight;
    };
    const loadConversations = async () => {
      conversationList.replaceChildren();const data=await api("/v1/conversations");
      data.items.forEach((c)=>{const item=el("button",c.title,"conversation-item");item.type="button";
        item.addEventListener("click",()=>loadMessages(c.id,c.title).catch(()=>notice(panel,"Unable to load this conversation.",true)));conversationList.append(item);});
      if(!activeId&&data.items.length)await loadMessages(data.items[0].id,data.items[0].title);
    };
    newConversation.addEventListener("click",async()=>{try{const d=await api("/v1/conversations",{method:"POST",body:JSON.stringify({title:"New conversation"})});activeId=d.id;await loadConversations();await loadMessages(d.id,d.title);}catch{notice(panel,"Could not create a conversation.",true);}});
    stop.addEventListener("click",async()=>{if(!activeRequestId)return;stop.disabled=true;try{await api("/v1/generative/requests/"+encodeURIComponent(activeRequestId)+"/cancel",{method:"POST",body:"{}"});}catch{notice(panel,"Cancellation could not be confirmed.",true);}});
    form.addEventListener("submit",async(event)=>{event.preventDefault();const prompt=input.value.trim();if(!activeId||!prompt||!gatewayEnabled)return;
      send.disabled=true;input.disabled=true;stop.disabled=false;activeRequestId=null;
      const assistant=el("article",undefined,"chat-message chat-assistant");assistant.append(el("strong","IROKA"));const output=el("p","");assistant.append(output);messages.append(assistant);
      try{
        const response=await fetch("/v1/generative/chat/stream",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({conversation_id:activeId,content:prompt})});
        if(!response.ok){const f=await response.json().catch(()=>({}));throw new Error(f.error||"generation_failed");}
        if(!response.body)throw new Error("stream_unavailable");const reader=response.body.getReader(),decoder=new TextDecoder();let buffer="",eventName="",completed=false;
        while(true){const {value,done}=await reader.read();if(done)break;buffer+=decoder.decode(value,{stream:true});let n;
          while((n=buffer.indexOf("\n"))>=0){const line=buffer.slice(0,n).replace(/\r$/,"");buffer=buffer.slice(n+1);
            if(!line){eventName="";continue;}if(line.startsWith("event:")){eventName=line.slice(6).trim();continue;}if(!line.startsWith("data:"))continue;const data=line.slice(5).trim();
            if(eventName==="started"){try{activeRequestId=JSON.parse(data).request_id;}catch{}}
            else if(eventName==="delta"){output.textContent+=data;messages.scrollTop=messages.scrollHeight;}
            else if(eventName==="error"){notice(panel,"Model stream interrupted; partial output was saved.",true);}
            else if(eventName==="done"){completed=true;}
          }
        }
        if(!completed)notice(panel,"Stream ended before completion; reloading saved conversation.",true);
        input.value="";await loadMessages(activeId,title.textContent);
      }catch(error){notice(panel,error.message==="daily_usage_limit_reached"?"Daily AI usage limit reached.":error.message==="provider_not_configured"?"AI provider is not configured.":"Generation failed. Your prompt is preserved; retry when ready.",true);
        try{await loadMessages(activeId,title.textContent);}catch{}
      }finally{activeRequestId=null;send.disabled=false;input.disabled=false;stop.disabled=true;input.focus();}
    });

    const converter = el("details", undefined, "amharic-converter");
    const converterTitle = el("summary", "የአማርኛ ጽሑፍ ማዕከል · Amharic Text Studio");
    const converterBody = el("div", undefined, "amharic-converter-body");
    const operation = el("select");
    [["normalize","Unicode normalization"],["clean","Clean spacing and punctuation"],["romanize","Romanize · IROKA phonetic v1"],["analyze","Analyze script"],["proofread","AI proofread"],["translate","AI translate"]].forEach(([value,label])=>{const option=el("option",label);option.value=value;operation.append(option);});
    const targetLanguage = el("input"); targetLanguage.placeholder = "Target language (e.g. English)";
    const sourceText = el("textarea"); sourceText.placeholder = "አማርኛ ጽሑፍዎን እዚህ ያስገቡ…"; sourceText.maxLength = 100000;
    const documentFile = el("input"); documentFile.type = "file"; documentFile.accept = ".txt,text/plain";
    const convertButton = button("Convert text");
    const downloadButton = button("Download result");
    const conversionOutput = el("pre", "Your converted text will appear here.", "conversion-output");
    const conversionStatus = el("p", "Local text tools work without a model provider. AI proofread/translate sends your text to the configured server gateway; raw text is not stored in the conversion ledger.", "app-notice");
    converterBody.append(operation,targetLanguage,documentFile,sourceText,convertButton,downloadButton,conversionStatus,conversionOutput);
    converter.append(converterTitle,converterBody);
    panel.append(converter);
    documentFile.addEventListener("change",async()=>{const file=documentFile.files&&documentFile.files[0];if(!file)return;
      if(!file.name.toLowerCase().endsWith(".txt")||file.size>300000){conversionStatus.textContent="Only plain-text .txt files up to 400 KB are supported.";return;}
      sourceText.value=await file.text();conversionStatus.textContent="Loaded "+file.name+" · "+sourceText.value.length+" characters.";
    });
    operation.addEventListener("change",()=>{targetLanguage.hidden=operation.value!=="translate";});
    targetLanguage.hidden=true;
    let latestConversion="";
    convertButton.addEventListener("click",async()=>{const text=sourceText.value;if(!text.trim()){conversionStatus.textContent="Enter or import text first.";return;}
      convertButton.disabled=true;conversionStatus.textContent="Converting…";
      try{const result=await api("/v1/conversions/amharic",{method:"POST",body:JSON.stringify({operation:operation.value,text,target_language:targetLanguage.value,romanization_scheme:"iroka-phonetic-v1"})});
        if(result.analysis){latestConversion=JSON.stringify(result.analysis,null,2);}else{latestConversion=result.result_text;}
        conversionOutput.textContent=latestConversion;
        conversionStatus.textContent="Completed · "+(result.result_characters??result.analysis?.characters??0)+" output characters"+(result.provider_assisted?" · AI-assisted; review before use.":" · local deterministic conversion.");
      }catch(error){conversionStatus.textContent=error.message==="provider_not_configured"?"AI provider is not configured; choose a local conversion operation.":error.message==="daily_usage_limit_reached"?"Daily conversion usage limit reached.":"Conversion failed: "+error.message;}
      finally{convertButton.disabled=false;}
    });
    downloadButton.addEventListener("click",()=>{if(!latestConversion)return;const blob=new Blob([latestConversion],{type:"text/plain;charset=utf-8"});const url=URL.createObjectURL(blob);const anchor=el("a","Download");anchor.href=url;anchor.download="iroka-amharic-conversion.txt";anchor.click();URL.revokeObjectURL(url);});
    try { await loadConversations(); }
    catch (error) { if (error.status === 401) window.location.assign("/signin"); else notice(panel, "Workspace service is unavailable.", true); }
  }

  async function admin() {
    document.title = "Administration · IROKA";
    const section = shell("CONTROL PLANE", "IROKA administration", "Live operational data. Mutating identity operations are restricted to the IROKA owner.");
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
      const userTable = el("table", undefined, "admin-table");
      const userHead = el("tr");
      ["Name","Email","Role","Status","First sign-in","Owner actions"].forEach(label => userHead.append(el("th",label)));
      userTable.append(userHead);
      users.items.forEach(item => {
        const row = el("tr");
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
      section.append(userHeading,userTable);

      const audit = await api("/v1/admin/audit");
      const auditHeading = el("h2","Recent audit activity");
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

  if (path === "/signin") signIn().catch(() => {});
  else if (path === "/change-password") changePassword().catch(() => {});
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
