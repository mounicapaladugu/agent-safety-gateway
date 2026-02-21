# Agent Safety Gateway

A lightweight, local policy gateway that intercepts agent/tool calls, evaluates them against configurable rules, and either allows, denies, or asks for approval.

## Why this exists

Agent workflows are powerful and fast. This gateway makes them safer by ensuring tool calls are constrained by explicit, reviewable policy.

## Features

- Rule-based allow/deny/ask decisions
- Principal- and tool-based policy matching
- Resource path and network host allow/deny constraints
- Payload size and argument limits
- Audit logs with sensitive value redaction
- Local HTTP API (`/v1/eval`, `/v1/call`, `/v1/agent/call`, `/v1/audit`, `/v1/metrics`, `/v1/pending`, `/v1/approve`, `/v1/deny`, `/health`)
- Optional forwarding to downstream tool services

## Quick start

1. Install dependencies (none required, pure Node.js)
2. Start the gateway:

```bash
node scripts/cli.js start --config config/default-policy.json --host 0.0.0.0 --port 4000
```

Optional:

```bash
node scripts/cli.js start --config config/default-policy.json --pendingPath logs/pending.jsonl
```

For the same host/port across local agents, set:

```bash
export GATEWAY_HOST=0.0.0.0
export GATEWAY_APPROVER_TOKEN=<token>
node scripts/cli.js start --config config/default-policy.json --port 4000
```

3. Evaluate a request:

```bash
node scripts/cli.js eval --config config/default-policy.json '{"principal":{"id":"alice","role":"developer"},"tool":"fs.read_file","action":"invoke","args":{"path":"/Users/mounicapaladugu/projects"}}'
```

4. Call a tool through the gateway:

```bash
curl -s -XPOST http://localhost:4000/v1/call \
  -H 'content-type: application/json' \
  -d '{"principal":{"id":"alice","role":"developer"},"tool":"fs.read_file","action":"invoke","args":{"path":"/Users/mounicapaladugu/projects"}}'
```

5. Use universal adapter endpoint (supports OpenAI tool call and MCP tool payloads):

```bash
curl -s -XPOST http://localhost:4000/v1/agent/call \
  -H 'content-type: application/json' \
  -d '{"tool_calls":[{"id":"tool_01","type":"function","function":{"name":"fs.read_file","arguments":"{\"path\":\"/tmp/example.txt\"}"}}],"principal":{"id":"alice","role":"developer"}}'
```

### Multi-agent setup

Standardize local agents around one endpoint:

```bash
export GATEWAY_URL=http://127.0.0.1:4000/v1/agent/call
```

Then direct each agent or wrapper to post tool calls to `$GATEWAY_URL` while preserving your existing agent payload shape.

## Monitor dashboard

Open the built-in dashboard:

`http://localhost:4000/dashboard`

The dashboard polls:

- `/v1/metrics`
- `/v1/audit`
- `/v1/pending`

It shows:

- Health status and active policy version
- Allow/deny/ask totals
- Pending approvals count
- Top tools and principals
- Latest events table in near real time

## Config

The default policy file at `config/default-policy.json` includes safe defaults and examples.

### Policy schema

Use `config/policy.schema.json` in editors for JSON validation/autocomplete.

- Add this to each policy file:

```json
{
  "$schema": "./policy.schema.json",
  ...
}
```

- The schema describes:
  - `defaults`, `limits`, `rules`, and `conditions`
  - `approval` and `notifications`
  - `routes` for execution endpoints
  - `audit` and `server` settings used by the gateway

- `defaults.decision` is the fallback when no rule matches (`allow`, `deny`, `ask`)
- `rules` are processed top-to-bottom and first match wins
- `routes` may map a tool to an upstream service URL for actual execution
- `server.host` sets the interface to bind the gateway when `--host` is not passed.
- `approval.pendingPath` controls where pending approval requests are persisted. If omitted, the default is `logs/pending.jsonl`.
- `approval.token` optionally defines a shared approver token for manual endpoints.
- `approval.requireAuth` defaults to `true` when a token is configured.
- `notifications.webhooks` lets you send approval events to external systems (Slack, Teams, PagerDuty, custom webhook).

You can also set host defaults with `GATEWAY_HOST` and override with `--host` at startup.

## Environment config

Copy the template and customize before running locally:

```bash
cp .env.example .env
# edit .env as needed
```

Supported variables:

- `GATEWAY_HOST` (default: `127.0.0.1`)
- `GATEWAY_PORT` (default: `4000`)
- `GATEWAY_APPROVER_TOKEN` or `APPROVER_TOKEN` (shared token for manual approval endpoints)
- `GATEWAY_POLICY_PATH` (optional override path to policy JSON)

## Running & checks

### Local validation

```bash
npm run check
```

For an optional runtime smoke check, set:

```bash
AGENT_SAFETY_GATEWAY_RUN_SMOKE=1 npm run check
```

### GitHub-ready setup

Recommended steps before sharing the repo:

1. keep only source artifacts in git (`node_modules`, `.logs`, `*.log` are ignored)
2. keep `.env` out of git, and commit `.env.example` instead
3. include `config/default-policy.json`, `config/policy.schema.json`, and at least one concrete example policy such as `config/github-mcp-policy.json`
4. keep `README.md` policy + endpoint docs updated when you add new config fields
5. run `npm run check` and ensure it passes on Linux/CI (the workflow in `.github/workflows/ci.yml`)

## API

### POST /v1/eval
Validate without executing.

### POST /v1/call
Validate and execute if allowed.

### POST /v1/agent/call
Proxy-compatible endpoint for common agent tool payload shapes:
- OpenAI-style: `{ "tool_calls": [ { "id", "type": "function", "function": { "name", "arguments" } } ] }`
- OpenAI legacy `function_call`
- MCP `tools/call` JSON-RPC style payloads

### GET /dashboard
Openable monitoring UI for live metrics and audit events.

### GET /health
Gateway health + loaded config metadata.

### GET /v1/audit
Read recent audit events (defaults to latest 50, optional `limit` query parameter).

### GET /v1/metrics
Read short-window stats used by the dashboard (`allow`, `deny`, `ask`, top tools, top principals).

### GET /v1/pending
List pending `ask` decisions awaiting manual approval. If approval auth is enabled, include one of:

- `Authorization: Bearer <token>`
- `x-approver-token: <token>`

### GET /v1/policy
Read the active policy as JSON. The token field is intentionally omitted from responses.

Compatibility:

- `GET /policy` is also accepted for same payload as `GET /v1/policy`.

This endpoint can return:

- `policy` (redacted for runtime secrecy)
- `persisted` (`true` when a policy file is configured on the gateway)
- `policyFile` (resolved policy file path, if any)

### POST /v1/approve
Approve a pending request: `{"requestId":"<id>"}`. Requires the same approver token headers if auth is enabled.

### POST /v1/deny
Deny a pending request: `{"requestId":"<id>"}`. Requires the same approver token headers if auth is enabled.

### POST /v1/policy
Update gateway policy at runtime. Send either:

- `{"policy": { ...policyConfig... }}` or
- `{ ...policyConfig... }`

The policy payload is validated before activation. If the server was started with a config file path, it will also be persisted to that file.

### POST /v1/policy/reload
Reload the policy from disk and reinitialize evaluator state. Requires the same approver token headers if auth is enabled.

### Policy editing from dashboard
Open `/dashboard` and use the **Policy Configuration** panel to load, edit, and apply policy JSON directly.

### Manual approval auth configuration

You can configure approver access in policy JSON:

```json
"approval": {
  "token": "super-secret-approver-token",
  "requireAuth": true,
  "pendingPath": "logs/pending.jsonl"
}
```

You can also set the token via environment variables `GATEWAY_APPROVER_TOKEN` or `APPROVER_TOKEN` instead of inline policy.

Compatibility:

- `POST /policy` is also accepted for same payload as `POST /v1/policy`.

### External notifications for approvals

You can publish approval lifecycle events from the gateway to your team chat or incident tooling with HTTP webhooks.

Example:

```json
"notifications": {
  "enabled": true,
  "events": ["ask", "manual_allowed", "manual_denied"],
  "webhooks": [
    {
      "name": "slack-alerts",
      "url": "https://hooks.slack.com/services/XXX/YYY/ZZZ",
      "headers": {
        "content-type": "application/json"
      }
    }
  ]
}
```

Payload includes:

- `event` (`ask`, `manual_allowed`, `manual_denied`)
- `requestId`
- `tool`
- `principal`
- `action`
- `args`
- `resource`
- `reason` / `decisionReason` where available

Slack users can point each webhook URL at an incoming webhook that accepts JSON payloads and format a message downstream with a small bridge (AWS Lambda, Cloudflare Worker, Vercel Function, etc.).

## Security notes

- This project intentionally favors explicit allow/deny over permissive defaults.
- All request logs are redacted based on `redact` keys.
- Start with `defaults.decision: "deny"` in production and explicitly allow only required actions.
