import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scanPath } from "../src/gate.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const bin = path.join(root, "bin", "agentmail-inbox-gate.mjs");

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "amg-"));
}

function write(name, value) {
  const dir = tmp();
  const file = path.join(dir, name);
  fs.writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value));
  return file;
}

function run(args) {
  return spawnSync(process.execPath, [bin, ...args], { encoding: "utf8", maxBuffer: 10 * 1024 * 1024 });
}

test("clean fixture passes", () => {
  const result = run([path.join(root, "fixtures", "pass.json")]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /verdict=PASS/);
});

test("blocked fixture exits 2", () => {
  const report = scanPath(path.join(root, "fixtures", "blocked.json"));
  assert.equal(report.exit_code, 2);
  assert.equal(report.verdict, "BLOCKED");
  const ids = new Set(report.findings.map((f) => f.id));
  assert.equal(ids.has("AMG002"), true);
  assert.equal(ids.has("AMG004"), true);
  assert.equal(ids.has("AMG005"), true);
  assert.equal(ids.has("AMG006"), true);
});

test("missing thread id on a message is blocked", () => {
  const file = write("m.json", { inbox_id: "agent@agentmail.to", message_id: "<a@example.com>", from: "jordan@example.com" });
  const report = scanPath(file);
  assert.equal(report.exit_code, 2);
  assert.equal(report.findings.some((f) => f.id === "AMG002"), true);
});

test("in reply to missing from references is blocked", () => {
  const file = write("m.json", {
    thread_id: "t1",
    message_id: "<b@example.com>",
    in_reply_to: "<a@example.com>",
    references: ["<other@example.com>"],
  });
  const report = scanPath(file);
  assert.equal(report.findings.some((f) => f.id === "AMG003"), true);
  assert.equal(report.exit_code, 2);
});

test("reply without message id is blocked", () => {
  const file = write("m.json", {
    tool: "reply_to_message",
    arguments: { inboxId: "agent@agentmail.to", text: "hi" },
    headers: { "Idempotency-Key": "reply-1" },
  });
  const report = scanPath(file);
  assert.equal(report.findings.some((f) => f.id === "AMG003"), true);
});

test("signed webhook with verification passes", () => {
  const file = write("w.json", {
    kind: "webhook",
    event_type: "message.received",
    event_id: "evt",
    headers: { "svix-id": "id", "svix-timestamp": "1", "svix-signature": "v1,abc" },
    verification: { secret_configured: true, verified: true },
    message: { thread_id: "t", message_id: "<m@example.com>", inbox_id: "agent@agentmail.to", from: "jordan@example.com" },
  });
  const report = scanPath(file);
  assert.equal(report.exit_code, 0, JSON.stringify(report.findings));
});

test("webhook verification false is blocked", () => {
  const file = write("w.json", {
    kind: "webhook",
    event_type: "message.received",
    headers: { "svix-id": "id", "svix-timestamp": "1", "svix-signature": "v1,abc" },
    verification: { secret_configured: true, verified: false },
    message: { thread_id: "t", message_id: "<m@example.com>", from: "jordan@example.com" },
  });
  const report = scanPath(file);
  assert.equal(report.findings.some((f) => f.id === "AMG004"), true);
});

test("auto submitted and precedence bulk are loops", () => {
  const file = write("l.json", {
    thread_id: "t",
    message_id: "<m@example.com>",
    from: "bot@example.com",
    headers: { "Auto-Submitted": "auto-replied", Precedence: "bulk" },
  });
  const report = scanPath(file);
  assert.equal(report.findings.filter((f) => f.id === "AMG005").length >= 2, true);
});

test("send without idempotency key is blocked", () => {
  const file = write("s.json", {
    tool: "send_message",
    arguments: { inboxId: "agent@agentmail.to", to: ["jordan@example.com"], text: "hello" },
  });
  const report = scanPath(file);
  assert.equal(report.findings.some((f) => f.id === "AMG006"), true);
});

test("send with idempotency key passes", () => {
  const file = write("s.json", {
    tool: "send_message",
    arguments: { inboxId: "agent@agentmail.to", to: ["jordan@example.com"], text: "hello" },
    idempotencyKey: "send-1",
  });
  const report = scanPath(file);
  assert.equal(report.exit_code, 0, JSON.stringify(report.findings));
});

test("unsafe attachment and redirect are blocked", () => {
  const file = write("a.json", {
    tool: "send_message",
    idempotency_key: "send-2",
    arguments: {
      inboxId: "agent@agentmail.to",
      to: ["jordan@example.com"],
      attachments: [{ filename: "../secret.exe", url: "http://example.com/a" }],
    },
    redirect_url: "javascript:alert(1)",
  });
  const report = scanPath(file);
  const ids = new Set(report.findings.map((f) => f.id));
  assert.equal(ids.has("AMG007"), true);
  assert.equal(ids.has("AMG008"), true);
});

test("jsonl clean line passes", () => {
  const file = write("a.jsonl", JSON.stringify({
    thread_id: "t",
    message_id: "<m@example.com>",
    from: "jordan@example.com",
    inbox_id: "agent@agentmail.to",
  }) + "\n");
  const report = scanPath(file);
  assert.equal(report.exit_code, 0, JSON.stringify(report.findings));
});

test("help exits 0", () => {
  const result = run(["--help"]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Exit codes/);
});
