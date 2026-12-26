#!/usr/bin/env node
import { scanPath, formatHuman, clean, VERSION, RULES } from "../src/gate.mjs";

function escapeJsonOutput(text) {
  // JSON.stringify already escapes control characters and keeps structural
  // newlines, so only raw characters that it leaves intact are escaped here.
  return text.replace(/[\u007f-\u009f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

function usage() {
  return [
    "agentmail-inbox-gate " + VERSION,
    "Usage: agentmail-inbox-gate <path> [--json] [--list-rules]",
    "",
    "Offline inbox preflight for AgentMail MCP calls, messages, threads, and webhook deliveries.",
    "Reads local fixture files only and never sends mail or contacts a server.",
    "",
    "Exit codes: 0 PASS, 2 BLOCKED, 1 usage or IO error.",
    "",
  ].join("\n");
}

function onPipeError(err) {
  if (err && err.code === "EPIPE") return;
  process.exitCode = 1;
}
process.stdout.on("error", onPipeError);
process.stderr.on("error", onPipeError);

const args = process.argv.slice(2);
let json = false;
let target = null;
let stop = false;
let afterDash = false;

function failUsage(message) {
  process.exitCode = 1;
  if (json || args.includes("--json")) {
    process.stdout.write(escapeJsonOutput(JSON.stringify({
      tool: "agentmail-inbox-gate",
      version: VERSION,
      error: clean(message),
      exit_code: 1,
      verdict: "ERROR",
    })) + "\n");
  } else {
    process.stderr.write(clean(message) + "\n");
  }
  stop = true;
}

for (let i = 0; i < args.length && !stop; i++) {
  const arg = args[i];
  if (!afterDash && arg === "--") {
    afterDash = true;
    continue;
  }
  if (!afterDash && (arg === "--json")) { json = true; continue; }
  if (!afterDash && (arg === "--help" || arg === "-h")) {
    process.exitCode = 0;
    process.stdout.write(usage());
    stop = true;
    continue;
  }
  if (!afterDash && (arg === "--version" || arg === "-v")) {
    process.exitCode = 0;
    process.stdout.write(VERSION + "\n");
    stop = true;
    continue;
  }
  if (!afterDash && arg === "--list-rules") {
    process.exitCode = 0;
    for (const id of Object.keys(RULES).sort()) {
      process.stdout.write(id + "  " + RULES[id].title + "\n");
    }
    stop = true;
    continue;
  }
  if (!afterDash && arg.startsWith("-")) {
    failUsage("agentmail-inbox-gate: unknown option " + arg);
    continue;
  }
  if (target === null) target = arg;
  else failUsage("agentmail-inbox-gate: only one path is accepted");
}

if (!stop && target === null) failUsage("agentmail-inbox-gate: a file or directory path is required");

if (!stop) {
  let report;
  try {
    report = scanPath(target);
  } catch (err) {
    const message = err && err.message ? err.message : "scan failed";
    process.exitCode = 1;
    process.stderr.write("agentmail-inbox-gate: " + clean(message) + "\n");
    report = null;
  }
  if (report) {
    process.exitCode = report.exit_code;
    if (json) process.stdout.write(escapeJsonOutput(JSON.stringify(report, null, 2)) + "\n");
    else process.stdout.write(formatHuman(report));
  }
}
