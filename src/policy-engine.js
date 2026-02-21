import { matchPattern } from "./utils/patterns.js";

export function createDefaultDecision(policy) {
  return (policy?.defaults?.decision || "deny").toLowerCase();
}

function getDefaultedPolicy(policy) {
  return {
    version: policy?.version || "1.0",
    defaults: {
      decision: createDefaultDecision(policy),
      reason: policy?.defaults?.reason
    },
    limits: {
      maxPayloadBytes: policy?.limits?.maxPayloadBytes ?? 256000,
      maxArgsDepth: policy?.limits?.maxArgsDepth ?? 12
    },
    rules: Array.isArray(policy?.rules) ? policy.rules : [],
    routes: policy?.routes || {},
    redact: policy?.redact || [
      "authorization",
      "apiKey",
      "token",
      "password",
      "secret",
      "privateKey",
      "access_token",
      "refresh_token"
    ]
  };
}

function valueDepth(value, depth = 0) {
  if (value === null || typeof value !== "object") {
    return 1;
  }

  if (depth > 64) {
    return Number.POSITIVE_INFINITY;
  }

  return 1 + Math.max(0, ...Object.values(value).map((entry) => valueDepth(entry, depth + 1)));
}

function normalizeArgs(args, seen = new Set()) {
  if (args === null || args === undefined) {
    return args;
  }

  if (typeof args !== "object") {
    return args;
  }

  if (seen.has(args)) {
    return "<circular>";
  }

  if (Array.isArray(args)) {
    seen.add(args);
    return args.map((entry) => normalizeArgs(entry, seen));
  }

  seen.add(args);
  return Object.fromEntries(
    Object.entries(args).map(([key, value]) => [key, normalizeArgs(value, seen)])
  );
}

function payloadBytes(payload) {
  return Buffer.byteLength(JSON.stringify(payload ?? {}), "utf8");
}

function matchConditions(rule, context) {
  const principal = context.principal || {};
  const resource = context.resource || {};

  const principals = rule?.principals || {};
  if (!matchPattern(principal.id, principals.ids)) {
    return false;
  }
  if (!matchPattern(principal.role, principals.roles)) {
    return false;
  }
  if (!matchPattern(context.tool, rule?.tools)) {
    return false;
  }
  if (!matchPattern(context.action, rule?.action)) {
    return false;
  }

  const conditions = rule?.conditions || {};
  const allowPath = conditions.pathAllow;
  const denyPath = conditions.pathDeny;
  if (allowPath !== undefined && !matchPattern(resource.path, allowPath, false)) {
    return false;
  }
  if (denyPath !== undefined && matchPattern(resource.path, denyPath, false)) {
    return false;
  }

  const hosts = conditions.hosts || {};
  if (hosts.allow !== undefined && !matchPattern(resource.host, hosts.allow, false)) {
    return false;
  }
  if (hosts.deny !== undefined && matchPattern(resource.host, hosts.deny, false)) {
    return false;
  }

  return true;
}

export function createPolicyEvaluator(policy) {
  const normalized = getDefaultedPolicy(policy);

  return {
    config: normalized,
    evaluate(context) {
      const normalizedContext = {
        principal: context.principal || {},
        action: context.action || "invoke",
        tool: context.tool,
        resource: {
          path: context.resource?.path,
          host: context.resource?.host,
          method: context.resource?.method
        },
        args: normalizeArgs(context.args)
      };

      const payloadSize = payloadBytes(normalizedContext.args);
      if (payloadSize > normalized.limits.maxPayloadBytes) {
        return {
          decision: "deny",
          reason: `payload exceeds limit ${normalized.limits.maxPayloadBytes} bytes`,
          policyId: null,
          matchedRule: null
        };
      }

      const argDepth = valueDepth(normalizedContext.args);
      if (argDepth > normalized.limits.maxArgsDepth) {
        return {
          decision: "deny",
          reason: `payload depth exceeds limit ${normalized.limits.maxArgsDepth}`,
          policyId: null,
          matchedRule: null
        };
      }

      for (const rule of normalized.rules) {
        if (!rule?.enabled && rule?.enabled !== undefined) {
          continue;
        }

        const matches = matchConditions(rule, normalizedContext);
        if (!matches) {
          continue;
        }

        const decision = (rule.effect || "ask").toLowerCase();
        if (!["allow", "deny", "ask"].includes(decision)) {
          continue;
        }

        return {
          decision,
          reason: rule.reason || `${decision.toUpperCase()} by rule ${rule.id || "unnamed"}`,
          policyId: normalized.version,
          matchedRule: rule.id || null,
          context: normalizedContext
        };
      }

      return {
        decision: normalized.defaults.decision,
        reason: normalized.defaults.reason || `No matching rule. Falling back to default ${normalized.defaults.decision}`,
        policyId: normalized.version,
        matchedRule: null,
        context: normalizedContext
      };
    }
  };
}
