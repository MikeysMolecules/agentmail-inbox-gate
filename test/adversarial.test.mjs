import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scanPath, clean } from "../src/gate.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const bin = path.join(root, "bin", "agentmail-inbox-gate.mjs");

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "amg-adv-"));
}

function run(args) {
  return spawnSync(process.execPath, [bin, ...args], { encoding: "utf8", maxBuffer: 10 * 1024 * 1024 });
}

test("malformed json is blocked", () => {
  const dir = tmp();
  const file = path.join(dir, "bad.json");
  fs.writeFileSync(file, "{not json");
  const result = run([file]);
  assert.equal(result.status, 2);
  assert.match(result.stdout, /AMG001/);
});

test("oversized input is blocked", () => {
  const dir = tmp();
  const file = path.join(dir, "big.json");
  fs.writeFileSync(file, "{\"a\":\"" + "x".repeat(1_000_010) + "\"}");
  const result = run([file]);
  assert.equal(result.status, 2);
  assert.match(result.stdout, /AMG012/);
});

test("deep nesting is blocked", () => {
  const dir = tmp();
  const file = path.join(dir, "deep.json");
  fs.writeFileSync(file, "[".repeat(60) + "]".repeat(60));
  const report = scanPath(file);
  assert.equal(report.exit_code, 2);
  assert.equal(report.findings.some((f) => f.id === "AMG012"), true);
});

test("path traversal is an io error", () => {
  const result = run(["../fixtures/pass.json"]);
  assert.equal(result.status, 1);
  assert.match(result.stderr + result.stdout, /traversal/);
});

test("symlink file is rejected", () => {
  const dir = tmp();
  const target = path.join(dir, "real.json");
  fs.writeFileSync(target, JSON.stringify({ thread_id: "t", message_id: "<m@example.com>" }));
  const link = path.join(dir, "link.json");
  fs.symlinkSync(target, link);
  const result = run([link]);
  assert.equal(result.status, 1);
  assert.match(result.stderr + result.stdout, /symlink/);
});

test("symlink inside a directory is rejected", () => {
  const dir = tmp();
  const target = path.join(dir, "real.json");
  fs.writeFileSync(target, JSON.stringify({ thread_id: "t", message_id: "<m@example.com>" }));
  fs.symlinkSync(target, path.join(dir, "link.json"));
  const result = run([dir]);
  assert.equal(result.status, 1);
});

test("hardlink is rejected", () => {
  const dir = tmp();
  const target = path.join(dir, "real.json");
  fs.writeFileSync(target, JSON.stringify({ thread_id: "t", message_id: "<m@example.com>" }));
  const link = path.join(dir, "hard.json");
  fs.linkSync(target, link);
  const result = run([link]);
  assert.equal(result.status, 1);
  assert.match(result.stderr + result.stdout, /hardlink/);
});

test("unreadable mode 000 fails closed for non root", () => {
  const dir = tmp();
  const file = path.join(dir, "locked.json");
  fs.writeFileSync(file, JSON.stringify({ thread_id: "t", message_id: "<m@example.com>" }));
  fs.chmodSync(file, 0);
  const result = run([file]);
  fs.chmodSync(file, 0o644);
  assert.equal((result.stderr + result.stdout).includes("    at "), false);
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    assert.ok(result.status === 0 || result.status === 1 || result.status === 2);
  } else {
    assert.equal(result.status, 1);
  }
});

test("ansi escape injection is stripped from output", () => {
  const result = run(["--bad\u001b[31mRED"]);
  assert.equal(result.status, 1);
  const text = result.stderr + result.stdout;
  assert.equal(text.includes("\u001b"), false);
  assert.equal(text.includes("\x1b"), false);
});

test("prototype pollution key is blocked and does not pollute", () => {
  const dir = tmp();
  const file = path.join(dir, "pollute.json");
  fs.writeFileSync(file, "{\"thread_id\":\"t\",\"message_id\":\"<m@example.com>\",\"__proto__\":{\"polluted\":true}}");
  const report = scanPath(file);
  assert.equal(report.exit_code, 2);
  assert.equal(report.findings.some((f) => f.id === "AMG010"), true);
  assert.equal({}.polluted, undefined);
});

test("cli flag injection is a usage error", () => {
  const result = run(["--json", "--not-a-real-flag"]);
  assert.equal(result.status, 1);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.exit_code, 1);
  assert.match(parsed.error, /unknown option/);
});

test("missing path is a usage error", () => {
  const result = run([]);
  assert.equal(result.status, 1);
});

test("source has no network, shell, or eval", () => {
  const files = ["src/gate.mjs", "bin/agentmail-inbox-gate.mjs", "src/index.mjs"];
  for (const rel of files) {
    const text = fs.readFileSync(path.join(root, rel), "utf8");
    assert.equal(/node:(net|http|https|dgram|dns|tls|child_process)/.test(text), false, rel);
    assert.equal(/\beval\s*\(/.test(text), false, rel);
    assert.equal(/new Function\b/.test(text), false, rel);
  }
});

test("clean escapes control characters", () => {
  const out = clean("a\u001b[31mb\u0007c");
  assert.equal(out.includes("\u001b"), false);
  assert.equal(out.includes("\u0007"), false);
});

test("duplicate json key is blocked", () => {
  const dir = tmp();
  const file = path.join(dir, "dup.json");
  fs.writeFileSync(file, "{\"thread_id\":\"t\",\"message_id\":\"<m@example.com>\",\"thread_id\":\"other\"}");
  const report = scanPath(file);
  assert.equal(report.findings.some((f) => f.id === "AMG011"), true);
  assert.equal(report.exit_code, 2);
});
