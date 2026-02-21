import fs from "node:fs/promises";
import path from "node:path";

function redactionRegex(keys) {
  const map = new Set(keys.map((entry) => String(entry).toLowerCase()));
  return function shouldRedact(key, value) {
    if (map.has(key.toLowerCase())) {
      return "***redacted***";
    }

    if (typeof value === "string" && /(^|_)(token|secret|password|key|apikey|api_key)/i.test(key)) {
      return "***redacted***";
    }

    return value;
  };
}

function redactObject(value, shouldRedactKey) {
  if (value === null || value === undefined) {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((entry) => redactObject(entry, shouldRedactKey));
  }

  if (typeof value !== "object") {
    return value;
  }

  return Object.fromEntries(
    Object.entries(value).map(([key, val]) => [
      key,
      shouldRedactKey(key, val) === "***redacted***"
        ? "***redacted***"
        : redactObject(val, shouldRedactKey)
    ])
  );
}

export async function appendAuditEvent({ auditPath, redactKeys }, event) {
  const normalizedPath = path.resolve(auditPath || "logs/audit.log");
  const shouldRedact = redactionRegex(redactKeys || []);
  const redacted = redactObject(event, shouldRedact);
  const line = `${new Date().toISOString()} ${JSON.stringify(redacted)}\n`;

  await fs.mkdir(path.dirname(normalizedPath), { recursive: true });
  await fs.appendFile(normalizedPath, line, "utf8");
}
