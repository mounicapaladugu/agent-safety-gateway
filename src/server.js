import fs from "node:fs/promises";
import http from "node:http";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPolicyEvaluator } from "./policy-engine.js";
import { appendAuditEvent } from "./audit.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const uiBaseDir = path.resolve(__dirname, "ui");

function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 10_000_000) {
        reject(new Error("Payload too large"));
      }
    });
    req.on("end", () => {
      if (!body) {
        resolve({});
        return;
      }

      try {
        resolve(JSON.parse(body));
      } catch (error) {
        reject(error);
      }
    });
    req.on("error", (error) => {
      reject(error);
    });
  });
}

function jsonResponse(res, statusCode, body) {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "content-type": "application/json",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(payload)
  });
  res.end(payload);
}

function textResponse(res, statusCode, body, contentType = "text/plain") {
  const payload = Buffer.from(body, "utf8");
  res.writeHead(statusCode, {
    "content-type": `${contentType}; charset=utf-8`,
    "cache-control": "no-store",
    "content-length": payload.length
  });
  res.end(payload);
}

function parseLimit(rawLimit, defaultValue) {
  const limit = Number.parseInt(rawLimit ?? String(defaultValue), 10);
  if (!Number.isFinite(limit) || Number.isNaN(limit) || limit < 1) {
    return Number(defaultValue);
  }

  return Math.min(limit, 5000);
}

function coerceObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null;
}

function safeJsonParse(raw) {
  if (typeof raw !== "string") {
    return null;
  }

  try {
    return JSON.parse(raw);
  } catch (error) {
    return null;
  }
}

function normalizePrincipal(rawPrincipal, req) {
  const principal = { ...(coerceObject(rawPrincipal) || {}) };
  const headers = req?.headers || {};
  const principalId = headers["x-principal-id"] || headers["x-agent-id"];
  const principalRole = headers["x-principal-role"] || headers["x-agent-role"];
  const sourceAgent = headers["x-agent-name"] || headers["x-agent"];

  if (!principal.id && typeof principalId === "string" && principalId.trim()) {
    principal.id = principalId.trim();
  }

  if (!principal.role && typeof principalRole === "string" && principalRole.trim()) {
    principal.role = principalRole.trim();
  }

  if (!principal.name && typeof sourceAgent === "string" && sourceAgent.trim()) {
    principal.name = sourceAgent.trim();
  }

  return principal;
}

function parseAgentToolPayload(rawBody, req) {
  const body = coerceObject(rawBody);
  if (!body) {
    return {
      ok: false,
      error: "Request body must be a JSON object"
    };
  }

  let tool = typeof body.tool === "string" && body.tool.trim() ? body.tool.trim() : "";
  let action = body.action || "invoke";
  let args = body.args !== undefined ? body.args : {};
  let source = "direct";
  let requestId = null;

  const toolCalls = Array.isArray(body.tool_calls) ? body.tool_calls : [];
  if (!tool && toolCalls.length > 0) {
    const firstCall = toolCalls[0];
    const fn = firstCall?.function || firstCall;
    const functionName = typeof fn?.name === "string" ? fn.name.trim() : "";
    if (!functionName) {
      return {
        ok: false,
        error: "tool_calls entry missing function.name"
      };
    }

    const parsedArguments = typeof fn?.arguments === "string" ? safeJsonParse(fn.arguments) : fn?.arguments;
    if (typeof fn?.arguments === "string" && parsedArguments === null) {
      return {
        ok: false,
        error: "tool_calls[0].function.arguments must be valid JSON"
      };
    }

    tool = functionName;
    args = parsedArguments === null ? fn?.arguments : parsedArguments;
    source = "openai";
    action = body.action || firstCall?.action || "invoke";
    requestId = firstCall?.id;
  } else if (!tool && body?.function_call && typeof body.function_call?.name === "string") {
    const parsedArguments = typeof body.function_call?.arguments === "string"
      ? safeJsonParse(body.function_call.arguments)
      : body.function_call?.arguments;
    if (typeof body.function_call?.arguments === "string" && parsedArguments === null) {
      return {
        ok: false,
        error: "function_call.arguments must be valid JSON"
      };
    }

    tool = body.function_call.name.trim();
    args = parsedArguments === null ? body.function_call?.arguments : parsedArguments;
    source = "openai-legacy";
    action = body.action || "invoke";
    requestId = body.function_call?.id;
  } else if (!tool && (body.method === "tools/call" || (body.jsonrpc === "2.0" && body.method === "tools/call"))) {
    const params = coerceObject(body.params) || {};
    const paramsName = typeof params.name === "string" ? params.name.trim() : "";
    if (!paramsName) {
      return {
        ok: false,
        error: "tools/call payload missing params.name"
      };
    }

    const parsedArguments = typeof params?.arguments === "string" ? safeJsonParse(params.arguments) : params?.arguments;
    if (typeof params?.arguments === "string" && parsedArguments === null) {
      return {
        ok: false,
        error: "tools/call params.arguments must be valid JSON"
      };
    }

    tool = paramsName;
    args = parsedArguments === null ? params?.arguments : parsedArguments;
    source = "mcp";
    requestId = body.id || params.requestId;
  }

  if (!tool) {
    return {
      ok: false,
      error: "No tool found. Send `tool` or supported tool-call payload (OpenAI function call or MCP tools/call)."
    };
  }

  const principal = normalizePrincipal(body.principal, req);
  if (!principal.source) {
    principal.source = source;
  }

  return {
    ok: true,
    tool,
    action,
    args,
    source,
    requestId,
    principal
  };
}

function toCallContext(body, req) {
  const parsed = parseAgentToolPayload(body, req);
  if (!parsed.ok) {
    return { ok: false, error: parsed.error };
  }

  const tool = parsed.tool;
  const context = {
    principal: parsed.principal,
    action: parsed.action || "invoke",
    tool,
    args: parsed.args,
    resource: extractResource(tool || "", parsed.args || {})
  };

  return {
    ok: true,
    context,
    source: parsed.source,
    requestId: parsed.requestId
  };
}

function normalizeNotificationHeaders(rawHeaders) {
  if (!rawHeaders || typeof rawHeaders !== "object") {
    return {};
  }

  const headers = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (typeof key !== "string" || typeof value !== "string") {
      continue;
    }

    if (!key) {
      continue;
    }

    headers[key] = value;
  }

  return headers;
}

function normalizeNotificationTargets(rawTargets) {
  if (!Array.isArray(rawTargets)) {
    return [];
  }

  const targets = [];

  for (const rawTarget of rawTargets) {
    if (typeof rawTarget === "string") {
      const url = rawTarget.trim();
      if (!url) {
        continue;
      }

      targets.push({ url, headers: {} });
      continue;
    }

    if (rawTarget && typeof rawTarget === "object") {
      const url = String(rawTarget.url || "").trim();
      if (!url) {
        continue;
      }

      targets.push({
        url,
        headers: normalizeNotificationHeaders(rawTarget.headers),
        name: typeof rawTarget.name === "string" ? rawTarget.name.trim() : ""
      });
    }
  }

  return targets;
}

function extractResource(tool, args) {
  if (tool?.startsWith("fs.")) {
    return { path: args?.path };
  }

  if (tool?.startsWith("http.")) {
    return {
      host: args?.url ? new URL(args.url).host : undefined,
      method: args?.method || "GET"
    };
  }

  return {};
}

async function forwardToolCall(baseUrl, request) {
  const response = await fetch(baseUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json"
    },
    body: JSON.stringify(request)
  });

  const body = await response.text();
  let parsedBody = null;

  if (body) {
    try {
      parsedBody = JSON.parse(body);
    } catch (error) {
      parsedBody = body;
    }
  }

  return {
    status: response.status,
    ok: response.ok,
    body: parsedBody
  };
}

function parseAuditLine(line) {
  const separator = line.indexOf(" ");
  if (separator <= 0) {
    return null;
  }

  const timestamp = line.slice(0, separator);
  const payload = line.slice(separator + 1);
  if (!payload) {
    return null;
  }

  try {
    const data = JSON.parse(payload);
    return {
      timestamp,
      ...data
    };
  } catch (error) {
    return null;
  }
}

async function readAuditEvents(auditPath, limit = 100) {
  let raw = "";
  try {
    raw = await fs.readFile(auditPath, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") {
      return [];
    }
    throw error;
  }

  const lines = raw.split(/\r?\n/).filter(Boolean);
  const events = [];

  for (let index = lines.length - 1; index >= 0 && events.length < limit; index -= 1) {
    const parsed = parseAuditLine(lines[index]);
    if (parsed) {
      events.push(parsed);
    }
  }

  return events;
}

function toSortedBuckets(map, limit) {
  return Object.entries(map)
    .map(([name, value]) => ({ name, count: value }))
    .sort((first, second) => second.count - first.count)
    .slice(0, limit);
}

function computeMetrics(events) {
  const totals = {
    total: events.length,
    allow: 0,
    deny: 0,
    ask: 0,
    other: 0
  };

  const topTools = {};
  const topPrincipals = {};

  for (const event of events) {
    const decision = (event.decision?.decision || "other").toLowerCase();
    totals[totals[decision] === undefined ? "other" : decision] += 1;

    const tool = event.request?.tool || "unknown";
    const principal = event.request?.principal?.id || "anonymous";

    topTools[tool] = (topTools[tool] || 0) + 1;
    topPrincipals[principal] = (topPrincipals[principal] || 0) + 1;
  }

  return {
    totals,
    topTools: toSortedBuckets(topTools, 10),
    topPrincipals: toSortedBuckets(topPrincipals, 10)
  };
}

async function serveUiAsset(res, filename, contentType) {
  const candidate = path.resolve(uiBaseDir, filename);
  if (!candidate.startsWith(uiBaseDir)) {
    textResponse(res, 403, "Invalid asset path", "text/plain");
    return;
  }

  try {
    const payload = await fs.readFile(candidate, "utf8");
    textResponse(res, 200, payload, contentType);
    return;
  } catch (error) {
    if (error?.code === "ENOENT") {
      textResponse(res, 404, "Asset not found", "text/plain");
      return;
    }

    throw error;
  }
}

export function createServer(policyConfig, options = {}) {
  let evaluator = createPolicyEvaluator(policyConfig);
  let activePolicy = policyConfig;
  const policyFilePath = options.policyPath || options.configPath || options.policyFile || "";
  const auditPath = options.auditPath || policyConfig.audit?.path || "logs/audit.log";
  const pendingPath = options.pendingPath || policyConfig.approval?.pendingPath || "logs/pending.jsonl";
  const port = options.port || 4000;
  const host = options.host || policyConfig.server?.host || process.env.GATEWAY_HOST || "127.0.0.1";
  const pendingApprovals = new Map();
  const MAX_PENDING_AGE_MS = 1000 * 60 * 60;
  const envApproverToken = process.env.GATEWAY_APPROVER_TOKEN || process.env.APPROVER_TOKEN || "";
  const notificationConfig = policyConfig.notifications || {};
  const notificationTargets = normalizeNotificationTargets(
    notificationConfig.webhooks || notificationConfig.targets
  );
  const notificationsEnabled = notificationConfig.enabled !== false && notificationTargets.length > 0;
  const notifyEvents = new Set(
    Array.isArray(notificationConfig.events) && notificationConfig.events.length > 0
      ? notificationConfig.events.map((value) => String(value).toLowerCase())
      : ["ask", "manual_allowed", "manual_denied"]
  );
  let pendingInitialized = false;

  async function emitNotification(event, payload = {}) {
    if (!notificationsEnabled) {
      return;
    }

    const eventType = String(event || "").toLowerCase();
    if (!notifyEvents.has(eventType)) {
      return;
    }

    const body = JSON.stringify({
      event: eventType,
      timestamp: new Date().toISOString(),
      policyVersion: evaluator.config.version,
      ...payload
    });

    for (const target of notificationTargets) {
      try {
        const response = await fetch(target.url, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            ...target.headers
          },
          body
        });

        if (!response.ok) {
          await response.text().catch(() => null);
        }
      } catch (error) {
        continue;
      }
    }
  }

  function getConfiguredApproverToken() {
    return activePolicy.approval?.token || envApproverToken || "";
  }

  function isApproverAuthRequired() {
    return activePolicy.approval?.requireAuth === true || getConfiguredApproverToken().length > 0;
  }

  function normalizePolicyForResponse(policy) {
    const sanitized = JSON.parse(JSON.stringify(policy || {}));
    if (sanitized?.approval && typeof sanitized.approval === "object") {
      delete sanitized.approval.token;
    }
    return sanitized;
  }

  async function loadPolicyFromDisk() {
    if (!policyFilePath) {
      return null;
    }

    const resolvedPath = path.resolve(policyFilePath);
    const raw = await fs.readFile(resolvedPath, "utf8");
    return JSON.parse(raw);
  }

  async function persistPolicy(policy) {
    if (!policyFilePath) {
      return false;
    }

    const resolvedPath = path.resolve(policyFilePath);
    await fs.mkdir(path.dirname(resolvedPath), { recursive: true });
    await fs.writeFile(resolvedPath, `${JSON.stringify(policy, null, 2)}\n`, "utf8");
    return true;
  }

  function applyPolicy(policy) {
    const nextEvaluator = createPolicyEvaluator(policy);
    activePolicy = policy;
    evaluator = nextEvaluator;
  }

  async function loadPendingApprovals() {
    if (pendingInitialized) {
      return;
    }

    pendingApprovals.clear();
    let raw = "";
    try {
      raw = await fs.readFile(pendingPath, "utf8");
    } catch (error) {
      if (error?.code !== "ENOENT") {
        throw error;
      }
      pendingInitialized = true;
      return;
    }

    const lines = raw.split(/\r?\n/).filter(Boolean);
    for (const line of lines) {
      try {
        const parsed = JSON.parse(line);
        if (!parsed?.requestId) {
          continue;
        }

        const createdAt = Number(parsed.createdAt);
        if (!Number.isFinite(createdAt) || createdAt <= 0) {
          continue;
        }

        pendingApprovals.set(parsed.requestId, parsed);
      } catch (error) {
        continue;
      }
    }

    pendingInitialized = true;
    await prunePending();
  }

  async function persistPendingApprovals() {
    await fs.mkdir(path.dirname(pendingPath), { recursive: true });
    const rows = [...pendingApprovals.values()].sort((first, second) => second.createdAt - first.createdAt);
    const payload = rows.map((entry) => JSON.stringify(entry)).join("\n");
    await fs.writeFile(pendingPath, payload ? `${payload}\n` : "", "utf8");
  }

  function getApprovalToken(req) {
    const authorization = req.headers.authorization || req.headers.Authorization || "";
    if (authorization.startsWith("Bearer ")) {
      return authorization.slice(7).trim();
    }

    return req.headers["x-approver-token"] || "";
  }

  function validateApproverToken(req) {
    const configuredToken = getConfiguredApproverToken();
    if (!isApproverAuthRequired()) {
      return { allowed: true };
    }

    const incomingToken = getApprovalToken(req);
    if (!incomingToken) {
      return {
        allowed: false,
        statusCode: 401,
        body: { error: "Missing approval token" }
      };
    }

    if (incomingToken !== configuredToken) {
      return {
        allowed: false,
        statusCode: 401,
        body: { error: "Invalid approval token" }
      };
    }

    return { allowed: true };
  }

  async function prunePending() {
    const now = Date.now();
    let changed = false;
    for (const [requestId, entry] of pendingApprovals.entries()) {
      if (now - entry.createdAt > MAX_PENDING_AGE_MS) {
        pendingApprovals.delete(requestId);
        changed = true;
      }
    }

    if (changed) {
      await persistPendingApprovals();
    }
  }

  async function resolveApproval({ requestId, reason, outcome }) {
    await prunePending();
    const pending = pendingApprovals.get(requestId);
    if (!pending) {
      return {
        statusCode: 404,
        body: { error: `No pending request found for id ${requestId}` }
      };
    }

    pendingApprovals.delete(requestId);
    await persistPendingApprovals();

    const context = {
      principal: pending.principal,
      action: pending.action,
      tool: pending.tool,
      args: pending.args,
      resource: pending.resource
    };

    const decision = {
      decision: outcome === "deny" ? "deny" : "allow",
      reason: reason || (outcome === "deny" ? "manually denied" : "manually approved"),
      policyId: evaluator.config.version,
      matchedRule: null,
      context
    };

    if (outcome === "deny") {
      await appendAuditEvent(
        { auditPath, redactKeys: evaluator.config.redact },
        {
          event: "tool_call_manual_denied",
          decision,
          requestId,
          request: {
            principal: context.principal,
            tool: context.tool,
            action: context.action
          },
          args: context.args,
          resource: context.resource,
          reason
        }
      );

      await emitNotification("manual_denied", {
        requestId,
        tool: context.tool,
        principal: context.principal,
        action: context.action,
        reason: decision.reason,
        args: context.args,
        resource: context.resource
      });

      return {
        statusCode: 200,
        body: {
          requestId,
          status: "denied",
          decision
        }
      };
    }

    const route = evaluator.config.routes?.[context.tool];
    let execution = null;

    if (!route?.url) {
      await appendAuditEvent(
        { auditPath, redactKeys: evaluator.config.redact },
        {
          event: "tool_call_manual_allowed",
          decision,
          requestId,
          request: {
            principal: context.principal,
            tool: context.tool,
            action: context.action
          },
          args: context.args,
          resource: context.resource,
          execution: {
            status: "skipped",
            reason: `No route configured for tool ${context.tool}`
          }
        }
      );

      await emitNotification("manual_allowed", {
        requestId,
        tool: context.tool,
        principal: context.principal,
        action: context.action,
        decision: decision.decision,
        decisionReason: decision.reason,
        routeConfigured: false,
        args: context.args,
        resource: context.resource
      });

      return {
        statusCode: 200,
        body: {
          requestId,
          status: "approved_no_route",
          decision,
          execution: {
            status: "skipped",
            reason: `No route configured for tool ${context.tool}`
          }
        }
      };
    }

    execution = await forwardToolCall(route.url, {
      tool: context.tool,
      action: context.action,
      principal: context.principal,
      args: context.args
    });

    await appendAuditEvent(
      { auditPath, redactKeys: evaluator.config.redact },
      {
        event: "tool_call_manual_allowed",
        decision,
        requestId,
        request: {
          principal: context.principal,
          tool: context.tool,
          action: context.action
        },
        args: context.args,
        resource: context.resource,
        execution
      }
    );

    await emitNotification("manual_allowed", {
      requestId,
      tool: context.tool,
      principal: context.principal,
      action: context.action,
      decision: decision.decision,
      decisionReason: decision.reason,
      routeConfigured: true,
      routeUrl: route.url,
      execution,
      args: context.args,
      resource: context.resource
    });

    return {
      statusCode: 200,
      body: {
        requestId,
        status: "approved",
        decision,
        execution
      }
    };
  }

  async function executeToolCall(req, options = {}) {
    const body = await parseJsonBody(req);
    const normalized = toCallContext(body, req);
    if (!normalized.ok) {
      return {
        statusCode: 400,
        body: { error: normalized.error }
      };
    }

    const context = normalized.context;
    const requestSource = normalized.source;
    const upstreamRequestId = normalized.requestId;
    let requestId;

    const decision = evaluator.evaluate(context);
    const auditEvent = {
      event: "tool_call",
      decision,
      request: {
        principal: context.principal,
        tool: context.tool,
        action: context.action
      },
      args: context.args,
      resource: context.resource
    };

    if (decision.decision === "ask") {
      requestId = randomUUID();
      const pending = {
        requestId,
        tool: context.tool,
        action: context.action,
        principal: context.principal,
        args: context.args,
        resource: context.resource,
        source: requestSource,
        upstreamRequestId,
        createdAt: Date.now(),
        createdAtIso: new Date().toISOString()
      };

      if (options.adapter) {
        pending.adapter = options.adapter;
      }

      pendingApprovals.set(requestId, pending);
      await prunePending();
      await persistPendingApprovals();

      auditEvent.event = "tool_call_awaiting_approval";
      auditEvent.requestId = requestId;
    }

    await appendAuditEvent(
      { auditPath, redactKeys: evaluator.config.redact },
      auditEvent
    );

    if (decision.decision === "ask") {
      await emitNotification("ask", {
        requestId,
        tool: context.tool,
        principal: context.principal,
        action: context.action,
        reason: decision.reason,
        source: requestSource,
        upstreamRequestId,
        args: context.args,
        resource: context.resource,
        adapter: options.adapter || "direct"
      });

      return {
        statusCode: 200,
        body: {
          ...decision,
          status: "awaiting_approval",
          requestId: auditEvent.requestId,
          createdAt: pendingApprovals.get(auditEvent.requestId)?.createdAtIso,
          source: requestSource
        }
      };
    }

    if (decision.decision !== "allow") {
      return {
        statusCode: 200,
        body: decision
      };
    }

    const route = evaluator.config.routes?.[context.tool];
    if (!route?.url) {
      return {
        statusCode: 200,
        body: {
          ...decision,
          source: requestSource,
          execution: {
            status: "skipped",
            reason: `No route configured for tool ${context.tool}`
          }
        }
      };
    }

    const forward = await forwardToolCall(route.url, {
      tool: context.tool,
      action: context.action,
      principal: context.principal,
      args: context.args
    });

    return {
      statusCode: 200,
      body: {
        ...decision,
        source: requestSource,
        execution: forward
      }
    };
  }

  const server = http.createServer(async (req, res) => {
    const method = req.method?.toUpperCase();
    const requestUrl = new URL(req.url || "/", "http://localhost");
    const pathname = requestUrl.pathname.endsWith("/") && requestUrl.pathname.length > 1
      ? requestUrl.pathname.replace(/\/+$/, "")
      : requestUrl.pathname;

    try {
      if (method === "GET" && pathname === "/health") {
        return jsonResponse(res, 200, {
          ok: true,
          policyVersion: evaluator.config.version
        });
      }

      if (method === "GET" && (pathname === "/dashboard" || pathname === "/dashboard.html")) {
        return serveUiAsset(res, "dashboard.html", "text/html");
      }

      if (method === "GET" && pathname === "/dashboard.js") {
        return serveUiAsset(res, "dashboard.js", "application/javascript");
      }

      if (method === "GET" && pathname === "/dashboard.css") {
        return serveUiAsset(res, "dashboard.css", "text/css");
      }

      if (method === "GET" && pathname === "/v1/audit") {
        const limit = parseLimit(requestUrl.searchParams.get("limit"), 50);
        const events = await readAuditEvents(auditPath, limit);
        return jsonResponse(res, 200, {
          events,
          count: events.length,
          limit
        });
      }

      if (method === "GET" && pathname === "/v1/metrics") {
        const windowLimit = parseLimit(requestUrl.searchParams.get("window"), 500);
        const events = await readAuditEvents(auditPath, windowLimit);
        const metrics = computeMetrics(events);
        return jsonResponse(res, 200, {
          windowLimit,
          generatedAt: new Date().toISOString(),
          ...metrics,
          newestEvent: events[0] || null,
          oldestEvent: events[events.length - 1] || null
        });
      }

      if (method === "POST" && pathname === "/v1/eval") {
        const request = await parseJsonBody(req);
        const tool = request.tool;
        const context = {
          principal: request.principal || {},
          action: request.action || "invoke",
          tool,
          args: request.args,
          resource: extractResource(tool || "", request.args || {})
        };

        const decision = evaluator.evaluate(context);
        await appendAuditEvent(
          { auditPath, redactKeys: evaluator.config.redact },
          {
            event: "tool_eval",
            decision,
            request: {
              principal: context.principal,
              tool: context.tool,
              action: context.action
            },
            args: context.args,
            resource: context.resource
          }
        );

        return jsonResponse(res, 200, decision);
      }

      if (method === "GET" && (pathname === "/v1/policy" || pathname === "/policy")) {
        const authCheck = validateApproverToken(req);
        if (!authCheck.allowed) {
          return jsonResponse(res, authCheck.statusCode, authCheck.body);
        }

        return jsonResponse(res, 200, {
          policy: normalizePolicyForResponse(activePolicy),
          persisted: Boolean(policyFilePath),
          policyFile: policyFilePath || ""
        });
      }

      if (method === "POST" && (pathname === "/v1/policy" || pathname === "/policy")) {
        const authCheck = validateApproverToken(req);
        if (!authCheck.allowed) {
          return jsonResponse(res, authCheck.statusCode, authCheck.body);
        }

        const body = await parseJsonBody(req);
        const nextPolicy = body?.policy || body;
        if (!nextPolicy || typeof nextPolicy !== "object" || Array.isArray(nextPolicy)) {
          return jsonResponse(res, 400, { error: "policy payload must be a JSON object" });
        }

        try {
          const nextPolicyWithAuth = JSON.parse(JSON.stringify(nextPolicy));
          const existingToken = getConfiguredApproverToken();
          if (
            existingToken
            && (!nextPolicyWithAuth.approval
              || nextPolicyWithAuth.approval.token === undefined
            )
          ) {
            nextPolicyWithAuth.approval = {
              ...(nextPolicyWithAuth.approval || {}),
              token: existingToken
            };
          }

          createPolicyEvaluator(nextPolicyWithAuth);
          applyPolicy(nextPolicyWithAuth);
          const persisted = await persistPolicy(nextPolicyWithAuth);
          return jsonResponse(res, 200, {
            status: "updated",
            persisted,
            policyFile: policyFilePath || "",
            policyVersion: evaluator.config.version
          });
        } catch (error) {
          return jsonResponse(res, 400, { error: error?.message || "Invalid policy payload" });
        }
      }

      if (method === "POST" && (pathname === "/v1/policy/reload" || pathname === "/policy/reload")) {
        const authCheck = validateApproverToken(req);
        if (!authCheck.allowed) {
          return jsonResponse(res, authCheck.statusCode, authCheck.body);
        }

        if (!policyFilePath) {
          return jsonResponse(res, 400, { error: "No policy path is configured for reload" });
        }

        try {
          const nextPolicy = await loadPolicyFromDisk();
          applyPolicy(nextPolicy || {});
          return jsonResponse(res, 200, {
            status: "reloaded",
            policyFile: policyFilePath,
            policyVersion: evaluator.config.version
          });
        } catch (error) {
          return jsonResponse(res, 400, { error: error?.message || "Failed to reload policy" });
        }
      }

      if (method === "GET" && pathname === "/v1/pending") {
        const authCheck = validateApproverToken(req);
        if (!authCheck.allowed) {
          return jsonResponse(res, authCheck.statusCode, authCheck.body);
        }

        await prunePending();
        const pending = [...pendingApprovals.values()].sort((first, second) => second.createdAt - first.createdAt);

        return jsonResponse(res, 200, {
          pending,
          count: pending.length
        });
      }

      if (method === "POST" && (pathname === "/v1/approve" || pathname === "/v1/deny")) {
        const authCheck = validateApproverToken(req);
        if (!authCheck.allowed) {
          return jsonResponse(res, authCheck.statusCode, authCheck.body);
        }

        const body = await parseJsonBody(req);
        const requestId = body?.requestId;
        const reason = body?.reason;

        if (!requestId || typeof requestId !== "string") {
          return jsonResponse(res, 400, { error: "requestId is required" });
        }

        const outcome = pathname === "/v1/deny" ? "deny" : "allow";
        const resolved = await resolveApproval({ requestId, reason, outcome });
        return jsonResponse(res, resolved.statusCode, resolved.body);
      }

      if (method === "POST" && pathname === "/v1/call") {
        const result = await executeToolCall(req);
        return jsonResponse(res, result.statusCode, result.body);
      }

      if (method === "POST" && pathname === "/v1/agent/call") {
        const result = await executeToolCall(req, { adapter: "agent" });
        return jsonResponse(res, result.statusCode, result.body);
      }

      return jsonResponse(res, 404, { error: "Not found" });
    } catch (error) {
      return jsonResponse(res, 500, {
        error: "Request failed",
        message: error?.message || "Unknown"
      });
    }
  });

  return {
    evaluator,
    async start() {
      await loadPendingApprovals();
      return new Promise((resolve, reject) => {
        server.listen(port, host, (error) => {
          if (error) {
            reject(error);
            return;
          }
          resolve(port);
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        server.close((error) => {
          if (error) {
            reject(error);
            return;
          }
          resolve();
        });
      });
    }
  };
}
