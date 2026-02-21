#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { createServer } from "../src/server.js";
import { createPolicyEvaluator } from "../src/policy-engine.js";

function usage() {
  return `agent-safety-gateway

Commands:
  start    Start the policy gateway
  eval     Evaluate a request without execution

Usage:
  node scripts/cli.js start --config <path> [--host <address>] [--port <number>] [--auditPath <path>] [--pendingPath <path>]
  node scripts/cli.js eval --config <path> --input '<json>'

Examples:
  node scripts/cli.js start --config config/default-policy.json --port 4000
  node scripts/cli.js start --config config/default-policy.json --host 0.0.0.0 --port 4000
  node scripts/cli.js start --config config/default-policy.json --pendingPath logs/pending.jsonl
  node scripts/cli.js eval --config config/default-policy.json '{"principal":{"id":"alice","role":"developer"},"tool":"fs.read_file","action":"invoke","args":{"path":"/tmp"}}'
`;
}

function parseArgs(argv) {
  const options = {};
  const args = [];

  for (let index = 0; index < argv.length; index += 1) {
    const current = argv[index];
    if (current.startsWith("--")) {
      const key = current.slice(2);
      const next = argv[index + 1];
      options[key] = (!next || next.startsWith("--")) ? true : next;
      if (next && !next.startsWith("--")) {
        index += 1;
      }
    } else {
      args.push(current);
    }
  }

  return { args, options };
}

async function readPolicy(configPath) {
  const resolved = path.resolve(configPath || "config/default-policy.json");
  const raw = await fs.readFile(resolved, "utf8");
  return JSON.parse(raw);
}

async function startGateway(rawOptions) {
  const resolvedConfigPath = path.resolve(rawOptions.config || "config/default-policy.json");
  const config = await readPolicy(resolvedConfigPath);
  const port = Number.parseInt(rawOptions.port || process.env.PORT || "4000", 10);
  const host = rawOptions.host || process.env.GATEWAY_HOST || "127.0.0.1";
  const server = createServer(config, {
    port,
    host,
    auditPath: rawOptions.auditPath,
    pendingPath: rawOptions.pendingPath,
    policyPath: resolvedConfigPath
  });
  await server.start();

  console.log(`agent-safety-gateway started on ${host}:${port}`);
}

async function evaluateRequest(rawOptions, payloadArg) {
  const config = await readPolicy(rawOptions.config);
  const evaluator = createPolicyEvaluator(config);
  const payload = payloadArg ? JSON.parse(payloadArg) : JSON.parse(await fs.readFile(0, "utf8"));
  const decision = evaluator.evaluate(payload);
  process.stdout.write(`${JSON.stringify(decision, null, 2)}\n`);
}

async function main() {
  const { args, options } = parseArgs(process.argv.slice(2));
  const command = args[0];

  if (!command || command === "help" || options.help || options.h) {
    console.log(usage());
    process.exit(0);
  }

  if (!options.config) {
    throw new Error("Missing --config path");
  }

  if (command === "start") {
    await startGateway(options);
    return;
  }

  if (command === "eval") {
    await evaluateRequest(options, args[1]);
    return;
  }

  console.log(usage());
  process.exitCode = 1;
}

main().catch((error) => {
  console.error(error.message || error);
  process.exit(1);
});
