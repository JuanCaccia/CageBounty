"use strict";

(() => {
  const tokenMeta = document.querySelector('meta[name="cb-ui-token"]');
  const UI_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const state = {
    view: "dashboard",
    execMode: "local",
    workspace: { cases: [], policies: [], suites: [] },
    runs: [],
    selectedFile: null, // { kind, filename }
    selectedRunId: null,
    lastDryRun: null,
    killSwitchActive: false,
    lastReportContent: "",
    lastReportFormat: "markdown",
    lastReportRunId: "",
  };

  const VIEW_META = {
    dashboard: [
      "Dashboard",
      "Runs recientes, estados deterministas y salud de auditoría",
    ],
    cases: [
      "Cases",
      "Crear, importar (HAR / Burp), editar y promover casos y policies VDP",
    ],
    execute: [
      "Execute",
      "Revisar plan, generar dry-run (0 tráfico), aprobar SHA-256 y ejecutar",
    ],
    runs: [
      "Runs",
      "Historial de corridas, matriz de 3 controles, evidencias y comparador",
    ],
    reports: [
      "Reports",
      "Inspeccionar, copiar y exportar reportes técnicos y Responsible Disclosure",
    ],
  };

  async function api(path, options = {}) {
    const headers = Object.assign(
      { "X-CageBounty-UI-Token": UI_TOKEN },
      options.headers || {}
    );
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({ error: "Respuesta inválida del servidor" }));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function showToast(message, type = "ok") {
    const bar = document.getElementById("toast-bar");
    bar.textContent = message;
    bar.className = `toast-bar ${type}`;
    bar.classList.remove("hidden");
    window.clearTimeout(bar._timer);
    bar._timer = window.setTimeout(() => bar.classList.add("hidden"), 5000);
  }

  function el(tag, attrs = {}, text = null) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    if (text !== null) node.textContent = String(text);
    return node;
  }

  function verdictBadge(verdict) {
    const v = String(verdict || "NONE").toUpperCase();
    let cls = "badge badge-neutral";
    if (v === "CONFIRMED") cls = "badge badge-confirmed";
    else if (v === "DISPROVEN") cls = "badge badge-disproven";
    else if (v === "UNRESOLVED") cls = "badge badge-unresolved";
    return el("span", { class: cls }, v);
  }

  function switchView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    const meta = VIEW_META[viewName] || [viewName, ""];
    document.getElementById("page-title").textContent = meta[0];
    document.getElementById("page-subtitle").textContent = meta[1];

    if (viewName === "dashboard") loadDashboard();
    else if (viewName === "cases") loadWorkspace();
    else if (viewName === "execute") loadWorkspace();
    else if (viewName === "runs") loadRuns();
    else if (viewName === "reports") loadRuns();
  }

  function updateKillSwitchUi(active) {
    state.killSwitchActive = Boolean(active);
    const badge = document.getElementById("ks-badge");
    const btn = document.getElementById("btn-toggle-ks");
    const execBtn = document.getElementById("btn-exec-ks");
    if (state.killSwitchActive) {
      badge.textContent = "ACTIVO";
      badge.className = "badge badge-confirmed";
      btn.textContent = "Desactivar Emergency Stop";
      execBtn.textContent = "Kill-Switch ACTIVO (Desactivar)";
    } else {
      badge.textContent = "INACTIVO";
      badge.className = "badge badge-neutral";
      btn.textContent = "Activar Emergency Stop";
      execBtn.textContent = "Activar Emergency Stop";
    }
  }

  async function toggleKillSwitch() {
    try {
      const res = await api("/api/kill-switch", {
        method: "POST",
        body: JSON.stringify({ active: !state.killSwitchActive }),
      });
      updateKillSwitchUi(res.active);
      showToast(
        res.active
          ? "Emergency Stop ACTIVADO: toda ejecución live será detenida inmediatamente."
          : "Emergency Stop desactivado.",
        res.active ? "err" : "ok"
      );
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function renderEnvChips(vars, containerId) {
    const container = document.getElementById(containerId);
    container.textContent = "";
    const activeCount = vars.filter((v) => v.is_set).length;
    document.getElementById("ram-summary").textContent = `${activeCount}/${vars.length} activos`;
    for (const v of vars) {
      const chip = el("div", { class: "env-chip" });
      chip.appendChild(el("span", {}, v.name));
      const badgeCls =
        v.source === "ram"
          ? "badge badge-live"
          : v.source === "shell"
          ? "badge badge-disproven"
          : "badge badge-neutral";
      chip.appendChild(el("span", { class: badgeCls }, v.source.toUpperCase()));
      container.appendChild(chip);
    }
  }

  /* ================= 1. DASHBOARD ================= */
  async function loadDashboard() {
    try {
      const data = await api("/api/dashboard");
      document.getElementById("kpi-confirmed").textContent = String(data.counts.CONFIRMED);
      document.getElementById("kpi-disproven").textContent = String(data.counts.DISPROVEN);
      document.getElementById("kpi-unresolved").textContent = String(data.counts.UNRESOLVED);
      const totalWs =
        data.workspace_counts.cases +
        data.workspace_counts.policies +
        data.workspace_counts.suites;
      document.getElementById("kpi-workspace").textContent = String(totalWs);
      document.getElementById(
        "kpi-workspace-meta"
      ).textContent = `${data.workspace_counts.cases} casos · ${data.workspace_counts.policies} policies · ${data.workspace_counts.suites} suites`;

      const auditEl = document.getElementById("topbar-audit");
      auditEl.textContent = `Audit: ${data.audit.valid ? "VALID" : "CORRUPT"} (${data.audit.entries})`;
      auditEl.className = `audit-pill ${data.audit.valid ? "ok" : "bad"}`;

      updateKillSwitchUi(data.kill_switch_active);
      renderEnvChips(data.runtime_env || [], "dash-env-chips");

      const tbody = document.getElementById("dash-runs-body");
      tbody.textContent = "";
      if (!data.recent_runs.length) {
        tbody.appendChild(
          el("tr", {}, null)
        );
        tbody.firstChild.appendChild(
          el("td", { colspan: "7", class: "empty-cell" }, "Sin corridas registradas aún.")
        );
        return;
      }
      for (const r of data.recent_runs) {
        const tr = el("tr");
        const tdV = el("td");
        tdV.appendChild(verdictBadge(r.verdict));
        tr.appendChild(tdV);
        tr.appendChild(el("td", {}, r.engine.toUpperCase()));
        tr.appendChild(el("td", {}, r.test_case_name));
        tr.appendChild(el("td", { class: "mono-sm" }, r.target_origin));
        tr.appendChild(el("td", {}, r.state));
        tr.appendChild(el("td", { class: "mono-sm" }, r.started_at.slice(0, 19).replace("T", " ")));
        const tdAct = el("td");
        const btn = el("button", { class: "btn btn-secondary btn-sm", type: "button" }, "Ver");
        btn.addEventListener("click", () => {
          state.selectedRunId = r.run_id;
          switchView("runs");
          loadRunDetail(r.run_id);
        });
        tdAct.appendChild(btn);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  /* ================= 2. CASES ================= */
  async function loadWorkspace() {
    try {
      const ws = await api("/api/workspace");
      state.workspace = ws;
      document.getElementById("ws-path-label").textContent = ws.workspace_dir;
      renderWorkspaceLists(ws);
      populateExecuteSelectors(ws);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function renderWorkspaceLists(ws) {
    const casesBox = document.getElementById("ws-cases-list");
    casesBox.textContent = "";
    if (!ws.cases.length) {
      casesBox.appendChild(el("div", { class: "help-text" }, "Sin casos todavía. Creá uno o importá un HAR."));
    }
    for (const c of ws.cases) {
      const btn = el("button", { class: "ws-item", type: "button" });
      if (state.selectedFile && state.selectedFile.kind === "cases" && state.selectedFile.filename === c.filename) {
        btn.classList.add("selected");
      }
      const top = el("div", { class: "ws-item-top" });
      top.appendChild(el("span", {}, c.name || c.filename));
      const tagText = c.valid
        ? `${String(c.engine).toUpperCase()}${c.graphql ? "·GQL" : ""} · ${c.target_mode}`
        : "INVALID";
      const tagCls = !c.valid
        ? "badge badge-confirmed"
        : c.target_mode === "live"
        ? "badge badge-live"
        : "badge badge-neutral";
      top.appendChild(el("span", { class: tagCls }, tagText));
      btn.appendChild(top);
      btn.appendChild(
        el("div", { class: "ws-item-meta" }, c.valid ? `${c.filename} · ${c.method} ${c.path}` : `${c.filename} · ${c.error}`)
      );
      btn.addEventListener("click", () => openWorkspaceFile("cases", c.filename, c));
      casesBox.appendChild(btn);
    }

    const polBox = document.getElementById("ws-policies-list");
    polBox.textContent = "";
    if (!ws.policies.length) {
      polBox.appendChild(el("div", { class: "help-text" }, "Sin policies VDP configuradas."));
    }
    for (const p of ws.policies) {
      const btn = el("button", { class: "ws-item", type: "button" });
      if (state.selectedFile && state.selectedFile.kind === "policies" && state.selectedFile.filename === p.filename) {
        btn.classList.add("selected");
      }
      const top = el("div", { class: "ws-item-top" });
      top.appendChild(el("span", {}, p.program_name || p.filename));
      top.appendChild(el("span", { class: p.valid ? "badge badge-live" : "badge badge-confirmed" }, p.valid ? "POLICY" : "INVALID"));
      btn.appendChild(top);
      btn.appendChild(el("div", { class: "ws-item-meta" }, p.valid ? `${p.filename} · ${(p.in_scope_origins || []).join(", ")}` : p.error));
      btn.addEventListener("click", () => openWorkspaceFile("policies", p.filename, p));
      polBox.appendChild(btn);
    }

    const suiteBox = document.getElementById("ws-suites-list");
    suiteBox.textContent = "";
    if (!ws.suites.length) {
      suiteBox.appendChild(el("div", { class: "help-text" }, "Sin suites todavía."));
    }
    for (const s of ws.suites) {
      const btn = el("button", { class: "ws-item", type: "button" });
      if (state.selectedFile && state.selectedFile.kind === "suites" && state.selectedFile.filename === s.filename) {
        btn.classList.add("selected");
      }
      const top = el("div", { class: "ws-item-top" });
      top.appendChild(el("span", {}, s.name || s.filename));
      top.appendChild(el("span", { class: "badge badge-neutral" }, `${s.count || 0} casos`));
      btn.appendChild(top);
      btn.appendChild(el("div", { class: "ws-item-meta" }, s.filename));
      btn.addEventListener("click", () => openWorkspaceFile("suites", s.filename, s));
      suiteBox.appendChild(btn);
    }
  }

  async function openWorkspaceFile(kind, filename, meta) {
    try {
      const data = await api(`/api/workspace/${encodeURIComponent(kind)}/${encodeURIComponent(filename)}`);
      state.selectedFile = { kind, filename, meta };
      document.getElementById("editor-title").textContent = `${kind}/${filename}`;
      document.getElementById("editor-meta").textContent =
        "Editá el JSON y presioná 'Validar y Guardar'. Se valida contra el esquema estricto antes de escribir en disco.";
      document.getElementById("ws-json-editor").value = data.content;
      document.getElementById("btn-save-file").disabled = false;
      document.getElementById("btn-delete-file").classList.remove("hidden");
      const canPromote = kind === "cases" && meta && meta.engine === "bola" && meta.target_mode === "local";
      document.getElementById("btn-promote-open").classList.toggle("hidden", !canPromote);
      document.getElementById("promote-panel").classList.add("hidden");
      renderWorkspaceLists(state.workspace);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function saveSelectedFile() {
    if (!state.selectedFile) return;
    const { kind, filename } = state.selectedFile;
    const content = document.getElementById("ws-json-editor").value;
    try {
      const res = await api(`/api/workspace/${encodeURIComponent(kind)}/${encodeURIComponent(filename)}`, {
        method: "PUT",
        body: JSON.stringify({ content }),
      });
      document.getElementById("ws-json-editor").value = res.content;
      showToast(`Guardado y validado: ${kind}/${filename}`);
      await loadWorkspace();
    } catch (err) {
      showToast(`Error de validación: ${err.message}`, "err");
    }
  }

  async function deleteSelectedFile() {
    if (!state.selectedFile) return;
    const { kind, filename } = state.selectedFile;
    if (!window.confirm(`¿Eliminar ${kind}/${filename} del workspace?`)) return;
    try {
      await api(`/api/workspace/${encodeURIComponent(kind)}/${encodeURIComponent(filename)}`, {
        method: "DELETE",
      });
      state.selectedFile = null;
      document.getElementById("ws-json-editor").value = "";
      document.getElementById("btn-save-file").disabled = true;
      document.getElementById("btn-delete-file").classList.add("hidden");
      document.getElementById("btn-promote-open").classList.add("hidden");
      showToast(`Eliminado: ${kind}/${filename}`);
      await loadWorkspace();
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function openPromotePanel() {
    if (!state.selectedFile) return;
    const sel = document.getElementById("prom-policy");
    sel.textContent = "";
    for (const p of state.workspace.policies.filter((x) => x.valid)) {
      sel.appendChild(el("option", { value: p.filename }, `${p.program_name} (${p.filename})`));
    }
    const base = state.selectedFile.filename.replace(/\.json$/, "");
    document.getElementById("prom-output").value = `live-${base}.json`;
    document.getElementById("prom-ack").checked = false;
    document.getElementById("promote-panel").classList.remove("hidden");
  }

  async function submitPromote() {
    if (!state.selectedFile) return;
    try {
      const res = await api("/api/cases/promote", {
        method: "POST",
        body: JSON.stringify({
          draft_filename: state.selectedFile.filename,
          policy_filename: document.getElementById("prom-policy").value,
          target_origin: document.getElementById("prom-origin").value.trim(),
          output_filename: document.getElementById("prom-output").value.trim(),
          acknowledge_markers_reviewed: document.getElementById("prom-ack").checked,
        }),
      });
      document.getElementById("promote-panel").classList.add("hidden");
      showToast(`Promovido a Live (v${res.schema_version}): cases/${res.output_filename}`);
      await loadWorkspace();
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function handleCreateCase(ev) {
    ev.preventDefault();
    const authScheme = document.getElementById("nc-auth").value;
    const authName = document.getElementById("nc-auth-name").value.trim();
    const isMut = document.getElementById("nc-allow-mut").checked;
    const gqlQuery = document.getElementById("nc-gql-query").value.trim();
    const payload = {
      engine: document.getElementById("nc-engine").value,
      filename: document.getElementById("nc-filename").value.trim(),
      name: document.getElementById("nc-name").value.trim(),
      target_mode: document.getElementById("nc-mode").value,
      port: Number(document.getElementById("nc-port").value || 8765),
      target_origin: document.getElementById("nc-origin").value.trim() || null,
      method: document.getElementById("nc-method").value,
      path_template: document.getElementById("nc-path").value.trim(),
      auth_scheme: authScheme,
      auth_header_name: authScheme === "header" ? authName : null,
      auth_cookie_name: authScheme === "cookie" ? authName : null,
      marker_json_path: document.getElementById("nc-marker-path").value.trim(),
      resource_id_json_path: document.getElementById("nc-id-path").value.trim(),
      resource_a_id: document.getElementById("nc-res-a").value.trim(),
      resource_b_id: document.getElementById("nc-res-b").value.trim(),
      negative_resource_id: document.getElementById("nc-res-neg").value.trim(),
      marker_a: document.getElementById("nc-marker-a").value.trim(),
      marker_b: document.getElementById("nc-marker-b").value.trim(),
      negative_statuses: document.getElementById("nc-neg-statuses").value.trim(),
      negative_empty_json_path: document.getElementById("nc-neg-empty").value.trim(),
      disproven_empty_json_path: document.getElementById("nc-disp-empty").value.trim(),
      graphql_operation_name: document.getElementById("nc-gql-name").value.trim(),
      graphql_query: gqlQuery,
      graphql_variables: document.getElementById("nc-gql-vars").value.trim(),
      graphql_mutation: Boolean(gqlQuery && isMut),
      allow_state_changing: isMut,
      canary_attestation: document.getElementById("nc-canary").value.trim(),
      extra_headers: document.getElementById("nc-extra-hdrs").value,
      query_params: document.getElementById("nc-query-params").value,
      csrf_header_name: document.getElementById("nc-csrf-hdr").value.trim(),
      csrf_token_ref: document.getElementById("nc-csrf-ref").value.trim(),
    };
    try {
      const res = await api("/api/cases/create", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showToast(`Caso creado (${res.engine.toUpperCase()}): cases/${res.filename}`);
      await loadWorkspace();
      activateSubtab("cases-list");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function handleCreatePolicy(ev) {
    ev.preventDefault();
    try {
      const res = await api("/api/policies/create", {
        method: "POST",
        body: JSON.stringify({
          filename: document.getElementById("pol-filename").value.trim(),
          program_name: document.getElementById("pol-name").value.trim(),
          program_url: document.getElementById("pol-url").value.trim(),
          researcher_handle: document.getElementById("pol-handle").value.trim(),
          max_requests_per_minute: Number(document.getElementById("pol-rpm").value || 10),
          in_scope_origins: document.getElementById("pol-origins").value,
          in_scope_path_prefixes: document.getElementById("pol-in-paths").value,
          out_of_scope_path_prefixes: document.getElementById("pol-oos-paths").value,
          out_of_scope_hosts: document.getElementById("pol-oos-hosts").value,
        }),
      });
      showToast(`Policy guardada: policies/${res.filename}`);
      await loadWorkspace();
      activateSubtab("cases-list");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function handleImportCapture() {
    const fileA = document.getElementById("imp-file-a").files[0];
    const fileB = document.getElementById("imp-file-b").files[0];
    if (!fileA) {
      showToast("Seleccioná al menos el archivo de Captura A (.har o .xml).", "err");
      return;
    }
    try {
      const textA = await fileA.text();
      const body = {
        prefix: document.getElementById("imp-prefix").value.trim() || "draft",
        target_port: document.getElementById("imp-port").value.trim() || null,
      };
      if (fileB) {
        body.content_a = textA;
        body.content_b = await fileB.text();
      } else {
        body.content = textA;
      }
      const res = await api("/api/cases/import-capture", {
        method: "POST",
        body: JSON.stringify(body),
      });
      const box = document.getElementById("import-result");
      box.textContent = "";
      box.classList.remove("hidden");
      box.appendChild(
        el(
          "div",
          {},
          `Formato: ${res.source_format} · Entradas inspeccionadas: ${res.entries_inspected} · Borradores creados: ${res.draft_count} · Descartadas: ${res.skipped_count}`
        )
      );
      if (res.saved_files.length) {
        box.appendChild(el("div", { class: "mono-sm" }, `Archivos guardados: ${res.saved_files.join(", ")}`));
      }
      const reasons = Object.entries(res.skip_reasons || {});
      if (reasons.length) {
        box.appendChild(
          el(
            "div",
            { class: "mono-sm" },
            `Desglose de descartes: ${reasons.map(([k, v]) => `${k}=${v}`).join(", ")}`
          )
        );
      }
      showToast(`Importación completada: ${res.draft_count} borrador(es) generado(s).`);
      await loadWorkspace();
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  /* ================= 3. EXECUTE ================= */
  function populateExecuteSelectors(ws) {
    const caseSel = document.getElementById("exec-case-select");
    const prevCase = caseSel.value;
    caseSel.textContent = "";
    const filteredCases = ws.cases.filter(
      (c) => c.valid && (state.execMode === "live" ? c.target_mode === "live" : c.target_mode === "local")
    );
    if (!filteredCases.length) {
      caseSel.appendChild(el("option", { value: "" }, `(Sin casos ${state.execMode} en workspace)`));
    }
    for (const c of filteredCases) {
      caseSel.appendChild(
        el("option", { value: c.filename }, `${c.name} [${c.engine.toUpperCase()} · ${c.filename}]`)
      );
    }
    if (prevCase && filteredCases.some((c) => c.filename === prevCase)) caseSel.value = prevCase;

    const suiteSel = document.getElementById("exec-suite-select");
    suiteSel.textContent = "";
    for (const s of ws.suites.filter((x) => x.valid)) {
      suiteSel.appendChild(el("option", { value: s.filename }, `${s.name} (${s.count} casos)`));
    }

    const polSel = document.getElementById("exec-policy-select");
    polSel.textContent = "";
    for (const p of ws.policies.filter((x) => x.valid)) {
      polSel.appendChild(el("option", { value: p.filename }, `${p.program_name} (${p.filename})`));
    }
  }

  function updateExecuteUi() {
    const isLive = state.execMode === "live";
    const isSuite = document.getElementById("exec-target-kind").value === "suite";
    const localBackend = document.getElementById("exec-local-backend").value;

    document.querySelectorAll(".mode-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.execMode === state.execMode);
    });
    document.getElementById("exec-case-wrap").classList.toggle("hidden", isSuite);
    document.getElementById("exec-suite-wrap").classList.toggle("hidden", !isSuite);
    document.getElementById("exec-policy-wrap").classList.toggle("hidden", !isLive);
    document.getElementById("exec-local-backend-wrap").classList.toggle("hidden", isLive);
    document.getElementById("exec-local-port-wrap").classList.toggle("hidden", isLive || localBackend !== "port");
    document.getElementById("btn-exec-local").classList.toggle("hidden", isLive);
    document.getElementById("btn-exec-dryrun").classList.toggle("hidden", !isLive);
    if (!isLive) {
      document.getElementById("dryrun-panel").classList.add("hidden");
    }
    populateExecuteSelectors(state.workspace);
  }

  function renderExecResult(res) {
    const panel = document.getElementById("exec-result-panel");
    const body = document.getElementById("exec-result-body");
    panel.classList.remove("hidden");
    body.textContent = "";

    const runId = res.run_id || (res.result && res.result.run_id) || null;
    const btnRun = document.getElementById("btn-exec-open-run");
    const btnRep = document.getElementById("btn-exec-open-report");
    btnRun.classList.toggle("hidden", !runId);
    btnRep.classList.toggle("hidden", !runId);
    btnRun.onclick = () => {
      state.selectedRunId = runId;
      switchView("runs");
      loadRunDetail(runId);
    };
    btnRep.onclick = () => {
      state.selectedRunId = runId;
      switchView("reports");
    };

    const pre = el("pre", { class: "code-output" }, JSON.stringify(res, null, 2));
    body.appendChild(pre);
  }

  async function runLocalExecution() {
    const isSuite = document.getElementById("exec-target-kind").value === "suite";
    const backend = document.getElementById("exec-local-backend").value;
    const payload = {};
    if (isSuite) payload.suite_filename = document.getElementById("exec-suite-select").value;
    else payload.case_filename = document.getElementById("exec-case-select").value;

    if (backend === "mock_vulnerable") payload.mock_mode = "vulnerable";
    else if (backend === "mock_secure") payload.mock_mode = "secure";
    else payload.authorized_port = Number(document.getElementById("exec-local-port").value);

    try {
      const res = await api("/api/execute/local", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      renderExecResult(res);
      showToast(`Ejecución local completada: ${res.verdict || res.suite_name || "OK"}`);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function runLiveDryRun() {
    const isSuite = document.getElementById("exec-target-kind").value === "suite";
    const payload = {
      policy_filename: document.getElementById("exec-policy-select").value,
    };
    if (isSuite) payload.suite_filename = document.getElementById("exec-suite-select").value;
    else payload.case_filename = document.getElementById("exec-case-select").value;

    try {
      const res = await api("/api/execute/live-dry-run", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.lastDryRun = Object.assign({}, payload, { digest: res.plan_approval_digest });
      document.getElementById("dryrun-text").textContent = res.plan_text;
      document.getElementById("dryrun-digest").textContent = res.plan_approval_digest;
      document.getElementById("approve-checkbox").checked = false;
      document.getElementById("btn-exec-live-approve").disabled = true;
      document.getElementById("dryrun-panel").classList.remove("hidden");
      showToast("Dry-run generado (0 tráfico enviado). Revisá el plan antes de aprobar.");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function runLiveApproved() {
    if (!state.lastDryRun) return;
    if (!document.getElementById("approve-checkbox").checked) return;
    try {
      const payload = Object.assign({}, state.lastDryRun, {
        approved_plan_digest: state.lastDryRun.digest,
        human_confirmed: true,
      });
      const res = await api("/api/execute/live-run", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      renderExecResult(res);
      showToast("Ejecución Live completada y auditada en audit.jsonl.");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  /* ================= 4. RUNS & 5. REPORTS ================= */
  async function loadRuns() {
    try {
      const data = await api("/api/runs");
      state.runs = data.runs || [];
      renderRunsTable();
      populateRunSelectors();
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function renderRunsTable() {
    const verdictFilter = document.getElementById("runs-filter-verdict").value;
    const q = document.getElementById("runs-filter-search").value.trim().toLowerCase();
    const tbody = document.getElementById("runs-table-body");
    tbody.textContent = "";

    const filtered = state.runs.filter((r) => {
      if (verdictFilter !== "ALL" && r.verdict !== verdictFilter) return false;
      if (
        q &&
        !`${r.test_case_name} ${r.target_origin} ${r.run_id}`.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });

    if (!filtered.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "7", class: "empty-cell" }, "No hay corridas que coincidan."));
      tbody.appendChild(tr);
      return;
    }

    for (const r of filtered) {
      const tr = el("tr");
      const tdV = el("td");
      tdV.appendChild(verdictBadge(r.verdict));
      tr.appendChild(tdV);
      tr.appendChild(el("td", {}, r.engine.toUpperCase()));
      tr.appendChild(el("td", {}, r.test_case_name));
      tr.appendChild(el("td", { class: "mono-sm" }, r.target_origin));
      tr.appendChild(el("td", {}, r.state));
      tr.appendChild(el("td", { class: "mono-sm" }, `${r.run_id.slice(0, 12)}…`));
      const tdAct = el("td");
      const btn = el("button", { class: "btn btn-secondary btn-sm", type: "button" }, "Detalle");
      btn.addEventListener("click", () => loadRunDetail(r.run_id));
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  function populateRunSelectors() {
    const bolaRuns = state.runs.filter((r) => r.engine === "bola");
    for (const id of ["cmp-run-a", "cmp-run-b"]) {
      const sel = document.getElementById(id);
      const prev = sel.value;
      sel.textContent = "";
      for (const r of bolaRuns) {
        sel.appendChild(
          el("option", { value: r.run_id }, `${r.verdict} · ${r.test_case_name} (${r.run_id.slice(0, 8)})`)
        );
      }
      if (prev) sel.value = prev;
    }

    const repSel = document.getElementById("rep-run-select");
    const prevRep = state.selectedRunId || repSel.value;
    repSel.textContent = "";
    for (const r of state.runs) {
      repSel.appendChild(
        el(
          "option",
          { value: r.run_id },
          `[${r.engine.toUpperCase()}] ${r.verdict} · ${r.test_case_name} (${r.run_id.slice(0, 8)})`
        )
      );
    }
    if (prevRep && state.runs.some((r) => r.run_id === prevRep)) {
      repSel.value = prevRep;
    }
  }

  async function loadRunDetail(runId) {
    try {
      const d = await api(`/api/runs/${encodeURIComponent(runId)}`);
      state.selectedRunId = runId;
      document.getElementById("run-detail-panel").classList.remove("hidden");
      document.getElementById("rd-title").textContent = `${d.test_case_name} (${d.run_id.slice(0, 8)})`;

      const isBola = d.engine === "bola";
      document.getElementById("btn-rd-verify").classList.toggle("hidden", !isBola);
      document.getElementById("btn-rd-purge").classList.toggle("hidden", !isBola);

      const meta = document.getElementById("rd-meta");
      meta.textContent = "";
      const cells = [
        ["Veredicto", `${d.verdict} (${d.rule_id})`],
        ["Estado", d.state],
        ["Target", d.target_origin],
        ["Reason Codes", (d.reason_codes || []).join(", ") || "—"],
        ["Config Digest", d.config_digest ? `${d.config_digest.slice(0, 24)}…` : "—"],
        [
          "Integridad SHA-256",
          d.integrity ? (d.integrity.all_valid ? "VALID" : "CORRUPT") : "BFLA in-memory",
        ],
      ];
      for (const [label, val] of cells) {
        const cell = el("div", { class: "meta-cell" });
        cell.appendChild(el("div", { class: "meta-cell-label" }, label));
        cell.appendChild(el("div", { class: "meta-cell-val" }, val));
        meta.appendChild(cell);
      }

      const tbody = document.getElementById("rd-controls-body");
      tbody.textContent = "";
      for (const c of d.controls || []) {
        const tr = el("tr");
        tr.appendChild(el("td", {}, c.sequence_number));
        tr.appendChild(el("td", { class: "mono-sm" }, c.control_type));
        tr.appendChild(el("td", {}, c.method));
        tr.appendChild(el("td", { class: "mono-sm" }, c.url));
        tr.appendChild(el("td", {}, c.status === null ? "ERROR" : String(c.status)));
        tr.appendChild(el("td", { class: "mono-sm" }, c.body_structure || "—"));
        const integText =
          typeof c.integrity_valid === "boolean"
            ? c.integrity_valid
              ? "VALID"
              : `CORRUPT (${c.integrity_reason})`
            : "OK";
        tr.appendChild(el("td", {}, integText));
        tbody.appendChild(tr);
      }

      const diagBox = document.getElementById("rd-diagnostics");
      diagBox.textContent = "";
      for (const diag of d.diagnostics || []) {
        const card = el("div", { class: "diag-card" });
        card.appendChild(
          el(
            "div",
            {},
            `Diagnóstico (${diag.control_type}) · status=${diag.status} · ct=${diag.content_type || "none"} · shape=${diag.json_structure}`
          )
        );
        card.appendChild(el("div", {}, `Causa: ${diag.cause}`));
        if (diag.suggestion) {
          card.appendChild(el("div", {}, `Sugerencia: ${diag.suggestion}`));
        }
        diagBox.appendChild(card);
      }
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function verifySelectedRun() {
    if (!state.selectedRunId) return;
    try {
      const res = await api(`/api/runs/${encodeURIComponent(state.selectedRunId)}/verify`, {
        method: "POST",
        body: "{}",
      });
      showToast(
        `Verificación SHA-256: ${res.all_valid ? "VALID" : "CORRUPT"} (${res.verdict_reason})`,
        res.all_valid ? "ok" : "err"
      );
      await loadRunDetail(state.selectedRunId);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function purgeSelectedRun() {
    if (!state.selectedRunId) return;
    if (!window.confirm(`¿Purgar permanentemente la evidencia de ${state.selectedRunId}?`)) return;
    try {
      await api(`/api/runs/${encodeURIComponent(state.selectedRunId)}`, {
        method: "DELETE",
        body: JSON.stringify({ confirm: true }),
      });
      document.getElementById("run-detail-panel").classList.add("hidden");
      state.selectedRunId = null;
      showToast("Evidencia purgada correctamente.");
      await loadRuns();
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function handleCompareRuns() {
    const runA = document.getElementById("cmp-run-a").value;
    const runB = document.getElementById("cmp-run-b").value;
    if (!runA || !runB) {
      showToast("Necesitás al menos dos corridas BOLA para comparar.", "err");
      return;
    }
    try {
      const res = await api("/api/runs/compare", {
        method: "POST",
        body: JSON.stringify({ run_a: runA, run_b: runB }),
      });
      const out = document.getElementById("cmp-output");
      out.textContent = res.markdown;
      out.classList.remove("hidden");
      showToast(`Comparación: ${res.verdict_transition}`);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function handleRenderReport() {
    const runId = document.getElementById("rep-run-select").value;
    if (!runId) {
      showToast("Seleccioná una corrida primero.", "err");
      return;
    }
    const fmt = document.getElementById("rep-format").value;
    const template = document.getElementById("rep-template").value;
    const ai = document.getElementById("rep-ai").value;
    try {
      const res = await api("/api/reports/render", {
        method: "POST",
        body: JSON.stringify({ run_id: runId, format: fmt, template, ai_advisor: ai }),
      });
      state.lastReportContent = res.content;
      state.lastReportFormat = fmt;
      state.lastReportRunId = runId;
      document.getElementById("rep-preview").textContent = res.content;
      document.getElementById("btn-rep-copy").disabled = false;
      document.getElementById("btn-rep-download").disabled = false;
      showToast(`Reporte ${template} (${fmt}) generado.`);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  /* ================= RAM VAULT MODAL ================= */
  async function openVaultModal() {
    try {
      const res = await api("/api/runtime-env");
      renderVaultList(res.variables || []);
      document.getElementById("vault-modal").classList.remove("hidden");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function renderVaultList(vars) {
    const box = document.getElementById("vault-list");
    box.textContent = "";
    renderEnvChips(vars, "dash-env-chips");
    for (const v of vars) {
      const row = el("div", { class: "env-row" });
      row.appendChild(el("span", {}, v.name));
      const right = el("div", { class: "btn-row" });
      right.appendChild(el("span", { class: v.is_set ? "badge badge-disproven" : "badge badge-neutral" }, v.source.toUpperCase()));
      if (v.source === "ram") {
        const rm = el("button", { class: "btn btn-secondary btn-sm", type: "button" }, "Quitar");
        rm.addEventListener("click", async () => {
          await api("/api/runtime-env", {
            method: "DELETE",
            body: JSON.stringify({ name: v.name }),
          });
          const refreshed = await api("/api/runtime-env");
          renderVaultList(refreshed.variables || []);
        });
        right.appendChild(rm);
      }
      row.appendChild(right);
      box.appendChild(row);
    }
  }

  function activateSubtab(name) {
    document.querySelectorAll(".subtab").forEach((b) => {
      b.classList.toggle("active", b.dataset.subtab === name);
    });
    document.querySelectorAll(".subview").forEach((v) => {
      v.classList.toggle("active", v.id === `subview-${name}`);
    });
  }

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll(".subtab").forEach((btn) => {
      btn.addEventListener("click", () => activateSubtab(btn.dataset.subtab));
    });
    document.getElementById("btn-refresh").addEventListener("click", () => switchView(state.view));
    document.getElementById("dash-go-execute").addEventListener("click", () => switchView("execute"));
    document.getElementById("btn-toggle-ks").addEventListener("click", toggleKillSwitch);
    document.getElementById("btn-exec-ks").addEventListener("click", toggleKillSwitch);

    document.getElementById("btn-open-vault").addEventListener("click", openVaultModal);
    document.getElementById("dash-open-vault").addEventListener("click", openVaultModal);
    document.getElementById("btn-close-vault").addEventListener("click", () => {
      document.getElementById("vault-modal").classList.add("hidden");
    });
    document.getElementById("form-vault-set").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const nameEl = document.getElementById("vault-var-name");
      const valEl = document.getElementById("vault-var-val");
      try {
        const res = await api("/api/runtime-env", {
          method: "POST",
          body: JSON.stringify({ name: nameEl.value.trim(), value: valEl.value }),
        });
        valEl.value = "";
        renderVaultList(res.variables || []);
        showToast(`${res.updated} cargado en RAM (no persistido en disco).`);
      } catch (err) {
        showToast(err.message, "err");
      }
    });
    document.getElementById("btn-vault-clear-all").addEventListener("click", async () => {
      try {
        const res = await api("/api/runtime-env", {
          method: "DELETE",
          body: JSON.stringify({ all: true }),
        });
        const refreshed = await api("/api/runtime-env");
        renderVaultList(refreshed.variables || []);
        showToast(`RAM limpiada (${res.cleared} variable(s) removida(s)).`);
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    // Cases
    document.getElementById("btn-save-file").addEventListener("click", saveSelectedFile);
    document.getElementById("btn-delete-file").addEventListener("click", deleteSelectedFile);
    document.getElementById("btn-promote-open").addEventListener("click", openPromotePanel);
    document.getElementById("btn-promote-cancel").addEventListener("click", () => {
      document.getElementById("promote-panel").classList.add("hidden");
    });
    document.getElementById("btn-promote-submit").addEventListener("click", submitPromote);
    document.getElementById("form-create-case").addEventListener("submit", handleCreateCase);
    document.getElementById("form-create-policy").addEventListener("submit", handleCreatePolicy);
    document.getElementById("btn-run-import").addEventListener("click", handleImportCapture);
    document.getElementById("nc-engine").addEventListener("change", (ev) => {
      const isBfla = ev.target.value === "bfla";
      document.getElementById("nc-bola-fields").classList.toggle("hidden", isBfla);
      if (isBfla) {
        document.getElementById("nc-path").value = "/api/v1/admin/audit-summary";
        document.getElementById("nc-marker-path").value = "admin.marker";
      } else {
        document.getElementById("nc-path").value = "/api/v1/resources/{resource_id}";
        document.getElementById("nc-marker-path").value = "resource.marker";
      }
    });

    // Execute
    document.querySelectorAll(".mode-btn").forEach((b) => {
      b.addEventListener("click", () => {
        state.execMode = b.dataset.execMode;
        updateExecuteUi();
      });
    });
    document.getElementById("exec-target-kind").addEventListener("change", updateExecuteUi);
    document.getElementById("exec-local-backend").addEventListener("change", updateExecuteUi);
    document.getElementById("btn-exec-local").addEventListener("click", runLocalExecution);
    document.getElementById("btn-exec-dryrun").addEventListener("click", runLiveDryRun);
    document.getElementById("approve-checkbox").addEventListener("change", (ev) => {
      document.getElementById("btn-exec-live-approve").disabled = !ev.target.checked;
    });
    document.getElementById("btn-exec-live-approve").addEventListener("click", runLiveApproved);

    // Runs & Reports
    document.getElementById("runs-filter-verdict").addEventListener("change", renderRunsTable);
    document.getElementById("runs-filter-search").addEventListener("input", renderRunsTable);
    document.getElementById("btn-rd-verify").addEventListener("click", verifySelectedRun);
    document.getElementById("btn-rd-purge").addEventListener("click", purgeSelectedRun);
    document.getElementById("btn-rd-report").addEventListener("click", () => switchView("reports"));
    document.getElementById("btn-compare-runs").addEventListener("click", handleCompareRuns);
    document.getElementById("btn-rep-render").addEventListener("click", handleRenderReport);
    document.getElementById("btn-rep-copy").addEventListener("click", async () => {
      if (!state.lastReportContent) return;
      await navigator.clipboard.writeText(state.lastReportContent);
      showToast("Reporte copiado al portapapeles.");
    });
    document.getElementById("btn-rep-download").addEventListener("click", () => {
      if (!state.lastReportContent) return;
      const ext = state.lastReportFormat === "json" ? "json" : "md";
      const blob = new Blob([state.lastReportContent], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `cagebounty-report-${state.lastReportRunId.slice(0, 8)}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });
  }

  bindEvents();
  updateExecuteUi();
  loadDashboard();
})();
