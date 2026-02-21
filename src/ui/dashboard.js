function toText(value) {
  return value == null ? "-" : String(value);
}

function isApproverEndpoint(url) {
  return (
    url === "/v1/pending"
    || url === "/v1/approve"
    || url === "/v1/deny"
    || url === "/v1/policy"
    || url === "/v1/policy/reload"
    || url === "/policy"
    || url === "/policy/reload"
  );
}

function isAuthError(error) {
  const message = String(error?.message || error || "").toLowerCase();
  return (
    message.includes("http 401")
    || message.includes("http 403")
    || message.includes("missing approval token")
    || message.includes("invalid approval token")
  );
}

function summarizeError(error) {
  return String(error?.message || error || "Unknown error");
}

function isNotFoundError(error) {
  const message = String(error?.message || error || "").toLowerCase();
  return message.includes("http 404") || message.includes("not found");
}

async function fetchPolicyResponse() {
  const endpoints = ["/v1/policy", "/policy"];
  let lastError = null;

  for (const endpoint of endpoints) {
    try {
      return await fetchJson(endpoint);
    } catch (error) {
      lastError = error;
      if (!isNotFoundError(error)) {
        throw error;
      }
    }
  }

  throw lastError;
}

async function postPolicy(body) {
  const endpoints = ["/v1/policy", "/policy"];
  let lastError = null;

  for (const endpoint of endpoints) {
    try {
      return await fetchJson(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body)
      });
    } catch (error) {
      lastError = error;
      if (!isNotFoundError(error)) {
        throw error;
      }
    }
  }

  throw lastError;
}

function setPendingEmptyState(message, isError = false) {
  const pendingBody = document.getElementById("pendingTableBody");
  if (!pendingBody) return;

  pendingBody.innerHTML = "";
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = 5;
  cell.textContent = message;
  cell.style.color = isError ? "var(--bad)" : "var(--ink-muted)";
  row.appendChild(cell);
  pendingBody.appendChild(row);
}

function renderPendingEntries(entries) {
  const pendingBody = document.getElementById("pendingTableBody");
  pendingBody.innerHTML = "";

  if (!entries.length) {
    setPendingEmptyState("No pending approvals");
    return;
  }

  for (const [index, entry] of entries.entries()) {
    pendingBody.appendChild(rowForPending(entry, index));
  }
}

function getApproverToken() {
  const tokenInput = document.getElementById("approverToken");
  return tokenInput?.value.trim() || "";
}

function approverHeaders() {
  const token = getApproverToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function fetchJson(url, options = {}) {
  const headers = {
    ...(options.headers || {})
  };

  if (isApproverEndpoint(url)) {
    Object.assign(headers, approverHeaders());
  }

  const response = await fetch(url, {
    ...options,
    headers
  });
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data?.message || data?.error || `HTTP ${response.status}`);
  }

  return data;
}

function formatRequestArguments(args) {
  if (!args || typeof args !== "object") {
    return "-";
  }

  if (args.path) {
    return `path: ${args.path}`;
  }

  if (args.url) {
    return `url: ${args.url}`;
  }

  return JSON.stringify(args).slice(0, 140);
}

function setText(id, value) {
  const node = document.getElementById(id);
  node.textContent = value;
}

function setStatus(message, state = "connecting") {
  const statusNode = document.getElementById("status");
  if (!statusNode) return;
  statusNode.textContent = message;
  statusNode.classList.remove("status-online", "status-offline", "status-connecting");
  statusNode.classList.add(`status-${state}`);
}

function setPolicyStatus(message, isError = false) {
  const node = document.getElementById("policyStatus");
  if (!node) return;
  node.textContent = message;
  node.style.color = isError ? "var(--bad)" : "var(--ink-muted)";
}

function prettyPolicy(policy) {
  return JSON.stringify(policy, null, 2);
}

function applyRowAnimationDelay(row, index) {
  if (row?.style) {
    row.style.setProperty("--row-delay", `${Math.min(index, 12) * 45}ms`);
  }
}

function renderList(rootId, items, formatter) {
  const root = document.getElementById(rootId);
  root.innerHTML = "";

  if (!items.length) {
    const row = document.createElement("li");
    row.textContent = "No data yet";
    root.appendChild(row);
    return;
  }

  for (const [index, item] of items.entries()) {
    const row = document.createElement("li");
    row.className = "list-item";
    applyRowAnimationDelay(row, index);
    row.textContent = formatter(item);
    root.appendChild(row);
  }
}

function createActionButton(label, className, handler) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", handler);
  return button;
}

function rowForEvent(event, index) {
  const row = document.createElement("tr");
  applyRowAnimationDelay(row, index);

  const principal = `${event.request?.principal?.id || "anonymous"} (${event.request?.principal?.role || "none"})`;
  const decision = event.decision?.decision || "unknown";

  row.innerHTML = `
    <td>${toText(event.timestamp)}</td>
    <td>${toText(principal)}</td>
    <td>${toText(event.request?.tool)}</td>
    <td class="decision ${decision}">${toText(decision.toUpperCase())}</td>
    <td>${toText(event.decision?.reason || "-")}</td>
  `;

  return row;
}

function rowForPending(pending, index) {
  const row = document.createElement("tr");
  applyRowAnimationDelay(row, index);

  const principal = `${pending.principal?.id || "anonymous"} (${pending.principal?.role || "none"})`;
  const details = `${toText(pending.tool)} | ${formatRequestArguments(pending.args || {})}`;
  const created = new Date(pending.createdAt || pending.createdAtIso || Date.now()).toLocaleString();

  const actionsCell = document.createElement("td");
  const approve = createActionButton("Approve", "approve-btn", async () => {
    const err = document.getElementById("error");
    err.textContent = "";
    try {
      await fetchJson("/v1/approve", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ requestId: pending.requestId })
      });
      await refreshAll();
    } catch (error) {
      err.textContent = `Failed to approve ${pending.requestId}: ${error.message || error}`;
    }
  });

  const deny = createActionButton("Deny", "deny-btn", async () => {
    const err = document.getElementById("error");
    err.textContent = "";
    try {
      await fetchJson("/v1/deny", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ requestId: pending.requestId })
      });
      await refreshAll();
    } catch (error) {
      err.textContent = `Failed to deny ${pending.requestId}: ${error.message || error}`;
    }
  });

  actionsCell.appendChild(approve);
  actionsCell.appendChild(deny);

  row.innerHTML = `
    <td>${toText(created)}</td>
    <td>${toText(principal)}</td>
    <td>${toText(pending.tool)}</td>
    <td>${details}</td>
  `;
  row.appendChild(actionsCell);

  return row;
}

async function refreshAll() {
  const eventLimit = Number.parseInt(document.getElementById("eventLimit").value, 10);
  const limit = Number.isNaN(eventLimit) ? 25 : eventLimit;

  const errorNode = document.getElementById("error");
  errorNode.textContent = "";

  try {
    const fetches = await Promise.allSettled([
      fetchJson("/health"),
      fetchJson(`/v1/metrics?window=${Math.max(limit, 100)}`),
      fetchJson(`/v1/audit?limit=${limit}`),
      fetchJson("/v1/pending")
    ]);

    const [healthResult, metricsResult, auditResult, pendingResult] = fetches;
    if (healthResult.status === "rejected") {
      setStatus("Status: Offline", "offline");
      errorNode.textContent = `Failed to connect: ${summarizeError(healthResult.reason)}`;
      return;
    }

    const health = healthResult.value;
    const metrics = metricsResult.status === "fulfilled" ? metricsResult.value : null;
    const audit = auditResult.status === "fulfilled" ? auditResult.value : null;
    const pending = pendingResult.status === "fulfilled" ? pendingResult.value : null;
    const pendingError = pendingResult.status === "rejected" ? pendingResult.reason : null;

    if (metricsResult.status === "rejected") {
      errorNode.textContent = `Failed to load metrics: ${summarizeError(metricsResult.reason)}`;
    }

    if (auditResult.status === "rejected" && !errorNode.textContent) {
      errorNode.textContent = `Failed to load events: ${summarizeError(auditResult.reason)}`;
    }

    if (pendingResult.status === "rejected" && !errorNode.textContent && !isAuthError(pendingError)) {
      errorNode.textContent = `Failed to load pending: ${summarizeError(pendingError)}`;
    }

    setStatus("Status: Online", "online");
    setText("policyVersion", toText(health.policyVersion));

    if (metrics) {
      setText("totalEvents", toText(metrics.totals?.total || 0));
      setText("allowedEvents", toText(metrics.totals?.allow || 0));
      setText("deniedEvents", toText(metrics.totals?.deny || 0));
      setText("askEvents", toText(metrics.totals?.ask || 0));
      renderList("topTools", metrics.topTools || [], (item) => `${item.name} (${item.count})`);
      renderList("topPrincipals", metrics.topPrincipals || [], (item) => `${item.name} (${item.count})`);
    } else {
      setText("totalEvents", toText("-"));
      setText("allowedEvents", toText("-"));
      setText("deniedEvents", toText("-"));
      setText("askEvents", toText("-"));
      renderList("topTools", [], () => "");
      renderList("topPrincipals", [], () => "");
    }

    if (audit?.events) {
      const eventsBody = document.getElementById("eventsTableBody");
      eventsBody.innerHTML = "";
      for (const [index, event] of audit.events.entries()) {
        eventsBody.appendChild(rowForEvent(event, index));
      }
    } else {
      const eventsBody = document.getElementById("eventsTableBody");
      eventsBody.innerHTML = "";
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.textContent = isAuthError(auditResult?.reason) ? "Failed to load events" : "No events available";
      cell.style.color = isAuthError(auditResult?.reason) ? "var(--bad)" : "var(--ink-muted)";
      row.appendChild(cell);
      eventsBody.appendChild(row);
    }

    if (pending) {
      setText("pendingCount", toText(pending.count || 0));
      renderPendingEntries(pending.pending || []);
      return;
    }

    if (pendingError && isAuthError(pendingError)) {
      setPendingEmptyState("Approver token required to load pending approvals", false);
      setText("pendingCount", "0");
      return;
    }

    setPendingEmptyState(`Failed to load pending approvals: ${summarizeError(pendingError)}`, true);
    setText("pendingCount", "0");
  } catch (error) {
    setStatus("Status: Offline", "offline");
    errorNode.textContent = `Failed to refresh: ${error.message || error}`;
  }
}

async function refreshPolicy() {
  const errorMessageBase = "Failed to load policy";
  const policyEditor = document.getElementById("policyEditor");

  try {
    const policyResponse = await fetchPolicyResponse();
    const policyData = policyResponse?.policy ?? policyResponse;
    if (policyData && policyEditor) {
      policyEditor.value = prettyPolicy(policyData);
    }

    setPolicyStatus(
      policyResponse?.policyFile
        ? `Loaded policy from ${policyResponse.policyFile}`
        : "Loaded policy from runtime (not persisted to disk)"
    );
  } catch (error) {
    const text = String(error?.message || error || errorMessageBase);
    if (text.includes("HTTP 401") || text.includes("HTTP 403")) {
      setPolicyStatus("Approver token required to view or edit policy");
      return;
    }

    if (text.includes("HTTP 404") || text.includes("Not found")) {
      setPolicyStatus("Policy endpoint not available on this gateway build");
      return;
    }

    setPolicyStatus(`Failed to load policy: ${text}`, true);
  }
}

async function applyPolicy() {
  const errorNode = document.getElementById("error");
  const policyEditor = document.getElementById("policyEditor");
  if (!policyEditor) return;

  let policy;
  try {
    policy = JSON.parse(policyEditor.value);
  } catch (error) {
    setPolicyStatus(`Invalid JSON: ${error.message}`, true);
    errorNode.textContent = `Invalid policy JSON: ${error.message}`;
    return;
  }

  setPolicyStatus("Applying policy...");
  errorNode.textContent = "";
  try {
    const result = await postPolicy({ policy });
    if (result?.status === "updated") {
      const persistedMessage = result.persisted ? "persisted" : "runtime-only";
      setPolicyStatus(`Policy updated (${persistedMessage}). version ${result.policyVersion}`);
      await Promise.all([
        refreshAll(),
        refreshPolicy()
      ]);
    } else {
      setPolicyStatus("Policy applied");
    }
  } catch (error) {
    setPolicyStatus(`Failed to apply: ${error.message || error}`, true);
    errorNode.textContent = `Failed to apply policy: ${error.message || error}`;
  }
}

function persistApproverToken() {
  const token = getApproverToken();
  if (token) {
    localStorage.setItem("agentSafetyGatewayApproverToken", token);
  } else {
    localStorage.removeItem("agentSafetyGatewayApproverToken");
  }
}

function initApproverToken() {
  const savedToken = localStorage.getItem("agentSafetyGatewayApproverToken") || "";
  const tokenInput = document.getElementById("approverToken");
  if (tokenInput) {
    tokenInput.value = savedToken;
  }

  const saveButton = document.getElementById("saveApproverToken");
  if (saveButton) {
    saveButton.addEventListener("click", () => {
      persistApproverToken();
      void Promise.all([
        refreshAll(),
        refreshPolicy()
      ]);
    });
  }

  const clearButton = document.getElementById("clearApproverToken");
  if (clearButton) {
    clearButton.addEventListener("click", () => {
      if (tokenInput) {
        tokenInput.value = "";
      }
      persistApproverToken();
      void Promise.all([
        refreshAll(),
        refreshPolicy()
      ]);
    });
  }
}

document.getElementById("refreshBtn").addEventListener("click", () => {
  void refreshAll();
});

document.getElementById("eventLimit").addEventListener("change", () => {
  void refreshAll();
});

document.getElementById("reloadPolicyBtn").addEventListener("click", () => {
  void refreshPolicy();
});

document.getElementById("savePolicyBtn").addEventListener("click", () => {
  void applyPolicy();
});

initApproverToken();
void refreshPolicy();
void refreshAll();
