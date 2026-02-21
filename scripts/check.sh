#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[check] syntax"
node --check src/server.js
node --check scripts/cli.js
node --check src/audit.js
node --check src/index.js
node --check src/policy-engine.js
node --check src/ui/dashboard.js

if [ "${AGENT_SAFETY_GATEWAY_RUN_SMOKE:-0}" = "1" ]; then
  echo "[check] runtime smoke"
  node <<'NODE'
  import fs from 'node:fs/promises';
  import { createServer } from './src/server.js';

  const policy = JSON.parse(await fs.readFile('config/default-policy.json', 'utf8'));
  policy.approval = {
    ...policy.approval,
    requireAuth: false,
    pendingPath: '.tmp-agent-sg-check-pending.jsonl'
  };

  const server = createServer(policy, {
    port: 4310,
    pendingPath: 'logs/.tmp-agent-sg-check-pending.jsonl'
  });

  await server.start();

  const call = await fetch('http://127.0.0.1:4310/v1/call', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      principal: { id: 'check', role: 'guest' },
      tool: 'unknown.tool',
      action: 'invoke',
      args: {}
    })
  });
  const callData = await call.json();
  if (callData.decision !== 'ask') {
    console.error('Expected ask decision for unknown.tool under defaults, got', callData.decision);
    process.exit(1);
  }

  const pending = await (await fetch('http://127.0.0.1:4310/v1/pending')).json();
  if (!pending?.pending?.some((entry) => entry.requestId === callData.requestId)) {
    console.error('Expected request to be present in pending list');
    process.exit(1);
  }

  const openAiCall = await fetch('http://127.0.0.1:4310/v1/agent/call', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      tool_calls: [
        {
          id: 'tool-01',
          type: 'function',
          function: {
            name: 'unknown.tool',
            arguments: '{}'
          }
        }
      ],
      principal: { id: 'check', role: 'guest' }
    })
  });
  const openAiCallData = await openAiCall.json();
  if (openAiCallData.decision !== 'ask') {
    console.error('Expected ask decision for /v1/agent/call tool_calls input, got', openAiCallData.decision);
    process.exit(1);
  }

  const approved = await fetch('http://127.0.0.1:4310/v1/approve', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ requestId: callData.requestId })
  });
  const approvedData = await approved.json();
  if (approvedData.status !== 'approved_no_route') {
    console.error('Expected approved_no_route for approved request without route');
    process.exit(1);
  }

  await server.close();
  await fs.rm('logs/.tmp-agent-sg-check-pending.jsonl', { force: true });
  console.log('[check] smoke pass');
NODE
else
  echo "[check] runtime smoke skipped (set AGENT_SAFETY_GATEWAY_RUN_SMOKE=1 to enable)"
fi

echo "[check] done"
