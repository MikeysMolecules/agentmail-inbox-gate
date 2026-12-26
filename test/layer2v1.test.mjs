import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const bin = path.join(root, "bin", "agentmail-inbox-gate.mjs");
const passFixture = path.join(root, "fixtures", "pass.json");

function tmp() {
  return fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), "amg-l2-"));
}

function write(name, value) {
  const file = path.join(tmp(), name);
  fs.writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value));
  return file;
}

function run(args) {
  return spawnSync(process.execPath, [bin, ...args], { encoding: "utf8", maxBuffer: 10 * 1024 * 1024 });
}

function codes(res) {
  try { return JSON.parse(res.stdout).findings.map((f) => f.id || f.code); } catch { return []; }
}

const message = () => ({
  inbox_id: "agent@agentmail.to",
  thread_id: "thread_456def",
  message_id: "<msg-2@example.com>",
  labels: ["received"],
  from: "Jordan Smith <jordan@example.com>",
  to: ["agent@agentmail.to"],
  subject: "Question",
});

const WHSEC = "whsec_" + "A".repeat(20);
const BEARER = "Bearer " + "B".repeat(24);

test("baseline message record passes", () => {
  const res = run([write("m.json", message()), "--json"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

test("AMG-01 JSON null document and JSONL null lines are blocked", () => {
  let res = run([write("null.json", "null"), "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.ok(codes(res).includes("AMG001"));
  res = run([write("null.jsonl", "null\n"), "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.ok(codes(res).includes("AMG001"));
  res = run([write("mixed.ndjson", "null\n" + JSON.stringify(message()) + "\n"), "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.ok(codes(res).includes("AMG001"));
  res = run([write("bad.json", "{not json"), "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.equal(codes(res).filter((c) => c === "AMG001").length, 1, "parse failure is reported once");
});

test("AMG-02 secrets on unwrapped wrapper objects are scanned", () => {
  const cases = [
    { records: [message()], note: WHSEC },
    { messages: [message()], leak: BEARER },
    { items: [message()], note: WHSEC },
    { events: [message()], note: WHSEC },
    { threads: [message()], note: WHSEC },
    { records: [message()], meta: { token: WHSEC } },
  ];
  const keyed = JSON.parse('{"records":[' + JSON.stringify(message()) + '],"' + WHSEC + '":"x"}');
  cases.push(keyed);
  cases.forEach((doc, i) => {
    const res = run([write("w" + i + ".json", doc), "--json"]);
    assert.equal(res.status, 2, JSON.stringify(Object.keys(doc)) + " " + res.stdout);
    assert.ok(codes(res).includes("AMG009"), res.stdout);
    assert.equal(res.stdout.includes(WHSEC), false);
  });
  const line = run([write("w.jsonl", JSON.stringify({ records: [message()], note: WHSEC }) + "\n"), "--json"]);
  assert.equal(line.status, 2, line.stdout);
  assert.ok(codes(line).includes("AMG009"));
  const clean = run([write("ok.json", { records: [message()], note: "fine" }), "--json"]);
  assert.equal(clean.status, 0, clean.stdout);
});

test("AMG-03 pretty --json output parses as JSON", () => {
  for (const target of [passFixture, path.join(root, "fixtures", "blocked.json")]) {
    const res = run([target, "--json"]);
    assert.ok(res.status === 0 || res.status === 2, res.stderr);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.verdict === "PASS" || parsed.verdict === "BLOCKED");
    assert.ok(res.stdout.includes("\n  "), "report stays pretty printed");
  }
  const usage = run(["--json", "--wat"]);
  assert.equal(usage.status, 1);
  JSON.parse(usage.stdout);
});

test("AMG-04 executable attachment names with trailing space, dot, tab, or stream suffix are blocked", () => {
  const names = ["payload.exe", "payload.EXE", "payload.exe ", "payload.exe.", "payload.exe\t", "payload.exe::$DATA", "payload.exe. . ", "payload.bat:$DATA"];
  names.forEach((filename, i) => {
    const doc = { ...message(), attachments: [{ filename, content: "Zg==" }] };
    const res = run([write("a" + i + ".json", doc), "--json"]);
    assert.equal(res.status, 2, JSON.stringify(filename) + " " + res.stdout);
    assert.ok(codes(res).includes("AMG007"), res.stdout);
  });
  const ok = run([write("ok.json", { ...message(), attachments: [{ filename: "ok.pdf", content: "Zg==" }] }), "--json"]);
  assert.equal(ok.status, 0, ok.stdout);
});

test("AMG-05 redirect and attachment URLs to local addresses are blocked", () => {
  const bad = [
    "https://127.0.0.1/",
    "https://[::1]/",
    "https://[::ffff:127.0.0.1]/",
    "https://169.254.169.254/",
    "https://10.0.0.1/",
    "https://192.168.0.1/",
    "https://172.16.5.5/",
    "https://localhost./",
    "https://[fd00::1]/",
    "https://[fe80::1]/",
    "https://[::]/",
    "https://100.64.0.1/",
    "https://0.0.0.0/",
  ];
  bad.forEach((redirect_url, i) => {
    const res = run([write("r" + i + ".json", { ...message(), redirect_url }), "--json"]);
    assert.equal(res.status, 2, redirect_url + " " + res.stdout);
    assert.ok(codes(res).includes("AMG008"), redirect_url + " " + res.stdout);
  });
  const att = run([write("att.json", { ...message(), attachments: [{ filename: "a.pdf", url: "https://127.0.0.1/a" }] }), "--json"]);
  assert.equal(att.status, 2, att.stdout);
  assert.ok(codes(att).includes("AMG007"));
  for (const redirect_url of ["https://example.com/x", "https://example.com./x", "https://8.8.8.8/"]) {
    const res = run([write("good.json", { ...message(), redirect_url }), "--json"]);
    assert.equal(res.status, 0, redirect_url + " " + res.stdout);
  }
});
