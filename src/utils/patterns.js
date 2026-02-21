export function toRegex(pattern) {
  if (typeof pattern !== "string") {
    throw new Error("pattern must be a string");
  }

  if (pattern.startsWith("regex:") || pattern.startsWith("re:")) {
    const body = pattern.replace(/^re:|^regex:/, "");
    return new RegExp(body);
  }

  const escaped = pattern
    .replace(/[|\\{}()[\]^$+?.]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");

  return new RegExp(`^${escaped}$`);
}

export function matchPattern(value, pattern, defaultOnMissing = true) {
  if (pattern === undefined || pattern === null) {
    return defaultOnMissing;
  }

  if (Array.isArray(pattern)) {
    return pattern.some((entry) => matchPattern(value, entry, defaultOnMissing));
  }

  if (value === undefined || value === null) {
    return false;
  }

  const regex = toRegex(String(pattern));
  return regex.test(String(value));
}
