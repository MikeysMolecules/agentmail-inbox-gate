import fs from "node:fs";
import path from "node:path";

export const VERSION = "0.1.0";

const MAX_FILE_BYTES = 1_000_000;
const MAX_FILES = 500;
const MAX_DIR_DEPTH = 16;
const MAX_JSON_DEPTH = 40;
const MAX_RECORDS = 4000;
const MAX_FINDINGS = 2000;
const MAX_STRING = 200_000;

const SKIP_DIRS = new Set([".git", "node_modules", "_work", "proof", ".venv", "__pycache__"]);
const SCAN_EXT = new Set([".json", ".jsonl", ".ndjson"]);

const SEND_TOOLS = new Set([
  "send_message",
  "reply_to_message",
  "forward_message",
  "send_draft",
]);

const DANGEROUS_EXT = new Set([
  ".exe", ".bat", ".cmd", ".js", ".jse", ".scr", ".msi", ".dll", ".sh", ".ps1", ".vbs", ".com", ".jar", ".hta",
]);

const POLLUTION_KEYS = new Set(["__proto__", "prototype", "constructor"]);

export const RULES = Object.freeze({
  AMG001: { severity: "block", title: "Input is not valid JSON" },
  AMG002: { severity: "block", title: "Thread ID is missing" },
  AMG003: { severity: "block", title: "In-Reply-To or References threading is broken" },
  AMG004: { severity: "block", title: "Webhook is unsigned or unverified" },
  AMG005: { severity: "block", title: "Auto reply or self reply loop" },
  AMG006: { severity: "block", title: "Idempotency key is missing on a send" },
  AMG007: { severity: "block", title: "Unsafe attachment" },
  AMG008: { severity: "block", title: "Unsafe redirect" },
  AMG009: { severity: "block", title: "Secret shaped value is present" },
  AMG010: { severity: "block", title: "Prototype pollution key is present" },
  AMG011: { severity: "block", title: "Duplicate JSON key hides an earlier value" },
  AMG012: { severity: "block", title: "Input exceeds a size or depth cap" },
});

export function clean(value) {
  const text = String(value ?? "");
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x1b) {
      const next = text.charCodeAt(i + 1);
      if (next === 0x5b) {
        i += 2;
        while (i < text.length) {
          const n = text.charCodeAt(i);
          if (n >= 0x40 && n <= 0x7e) break;
          i++;
        }
        continue;
      }
      if (next === 0x5d) {
        i += 2;
        while (i < text.length && text.charCodeAt(i) !== 0x07) i++;
        continue;
      }
      i++;
      continue;
    }
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || c === 0x061c || (c >= 0x200b && c <= 0x200f) || c === 0x2028 || c === 0x2029 || (c >= 0x202a && c <= 0x202e) || (c >= 0x2060 && c <= 0x2069) || c === 0xfeff) {
      out += "\\u" + c.toString(16).padStart(4, "0");
      continue;
    }
    out += text[i];
  }
  return out;
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function own(obj, key) {
  return isObject(obj) && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

function pick(obj, names) {
  if (!isObject(obj)) return undefined;
  for (const name of names) {
    if (Object.prototype.hasOwnProperty.call(obj, name)) return obj[name];
  }
  return undefined;
}

function asString(value) {
  return typeof value === "string" ? value : "";
}

function headerMap(value) {
  const out = Object.create(null);
  if (!isObject(value)) return out;
  for (const key of Object.keys(value)) {
    const v = value[key];
    if (typeof v === "string" || typeof v === "number") out[key.toLowerCase()] = String(v);
  }
  return out;
}

function emailOf(value) {
  if (typeof value !== "string") return "";
  const angle = value.match(/<([^>]+)>/);
  const raw = (angle ? angle[1] : value).trim().toLowerCase();
  return raw;
}

function listEmails(value) {
  if (typeof value === "string") return [emailOf(value)].filter(Boolean);
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const item of value) {
    if (typeof item === "string") {
      const e = emailOf(item);
      if (e) out.push(e);
    }
  }
  return out;
}


function stripAngles(value) {
  let text = String(value);
  if (text.startsWith("<")) text = text.slice(1);
  if (text.endsWith(">")) text = text.slice(0, -1);
  return text;
}

function idempotencyCharsOk(value) {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 46 || c === 95 || c === 126;
    if (!ok) return false;
  }
  return true;
}

function messageIdNorm(value) {
  if (typeof value !== "string") return "";
  return value.trim();
}

function looksLikeMessageId(value) {
  if (typeof value !== "string") return false;
  const t = value.trim();
  if (t.length < 3 || t.length > 998) return false;
  if (/\s/.test(t)) return false;
  return t.includes("@") || (t.startsWith("<") && t.endsWith(">"));
}

function toNullProto(value, depth) {
  if (depth > MAX_JSON_DEPTH + 2 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    const out = [];
    for (let i = 0; i < value.length; i++) out.push(toNullProto(value[i], depth + 1));
    return out;
  }
  const out = Object.create(null);
  for (const key of Object.keys(value)) {
    Object.defineProperty(out, key, {
      value: toNullProto(value[key], depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function nestingTooDeep(text) {
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) {
      if (esc) esc = false;
      else if (c === 92) esc = true;
      else if (c === 34) inStr = false;
      continue;
    }
    if (c === 34) inStr = true;
    else if (c === 123 || c === 91) {
      depth++;
      if (depth > MAX_JSON_DEPTH) return true;
    } else if (c === 125 || c === 93) {
      if (depth > 0) depth--;
    }
  }
  return false;
}

function decodeJsonString(raw) {
  try {
    return JSON.parse('"' + raw + '"');
  } catch {
    return raw;
  }
}

function hasDuplicateKeys(text) {
  const stack = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      let j = i + 1;
      let esc = false;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (esc) esc = false;
        else if (d === 92) esc = true;
        else if (d === 34) break;
        j++;
      }
      const raw = text.slice(i + 1, j);
      let k = j + 1;
      while (k < n && (text.charCodeAt(k) === 32 || text.charCodeAt(k) === 9 || text.charCodeAt(k) === 10 || text.charCodeAt(k) === 13)) k++;
      if (text.charCodeAt(k) === 58 && stack.length && stack[stack.length - 1].kind === "object") {
        const key = decodeJsonString(raw);
        const keys = stack[stack.length - 1].keys;
        if (keys.has(key)) return true;
        keys.add(key);
      }
      i = j + 1;
      continue;
    }
    if (c === 123) stack.push({ kind: "object", keys: new Set() });
    else if (c === 91) stack.push({ kind: "array" });
    else if (c === 125 || c === 93) stack.pop();
    i++;
  }
  return false;
}

function looksBinary(buf) {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function hasDotDot(input) {
  const parts = String(input).split(/[\\/]/);
  return parts.some((p) => p === "..");
}

class Report {
  constructor() {
    this.findings = [];
    this.truncated = false;
  }
  add(id, file, line, message) {
    if (this.findings.length >= MAX_FINDINGS) {
      this.truncated = true;
      return;
    }
    const rule = RULES[id];
    this.findings.push({
      id,
      severity: rule ? rule.severity : "block",
      file: clean(file),
      line,
      message: clean(message),
    });
  }
}

function walkPollution(value, file, line, report, depth) {
  if (depth > MAX_JSON_DEPTH + 2 || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) walkPollution(item, file, line, report, depth + 1);
    return;
  }
  for (const key of Object.keys(value)) {
    if (POLLUTION_KEYS.has(key)) {
      report.add("AMG010", file, line, "object key " + key + " is not allowed");
    }
    walkPollution(value[key], file, line, report, depth + 1);
  }
}

const SECRET_PATTERNS = [
  /whsec_[A-Za-z0-9+/=]{8,}/,
  /\bam_(?:eu_)?[A-Za-z0-9]{16,}\b/,
  /\bBearer\s+[A-Za-z0-9._\-]{16,}/i,
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bxai-[A-Za-z0-9]{20,}\b/,
];

function scanSecrets(value, file, line, report, depth, keyName) {
  if (depth > MAX_JSON_DEPTH + 2) return;
  if (typeof value === "string") {
    if (value.length > MAX_STRING) {
      report.add("AMG012", file, line, "string exceeds " + MAX_STRING + " characters");
      return;
    }
    for (const re of SECRET_PATTERNS) {
      if (re.test(value)) {
        report.add("AMG009", file, line, "secret shaped value is present" + (keyName ? " in " + clean(keyName) : ""));
        return;
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) scanSecrets(item, file, line, report, depth + 1, keyName);
    return;
  }
  if (!isObject(value)) return;
  for (const key of Object.keys(value)) {
    for (const re of SECRET_PATTERNS) {
      if (re.test(key)) {
        report.add("AMG009", file, line, "secret shaped value is present in an object key");
        break;
      }
    }
    scanSecrets(value[key], file, line, report, depth + 1, key);
  }
}

function unsafeUrl(value) {
  if (typeof value !== "string" || value.trim() === "") return "empty url";
  const raw = value.trim();
  const lower = raw.toLowerCase();
  if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("file:") || lower.startsWith("vbscript:")) {
    return "url scheme is not allowed";
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return "url is not absolute";
  }
  if (parsed.protocol !== "https:") return "url is not https";
  if (parsed.username || parsed.password) return "url contains credentials";
  let host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  while (host.endsWith(".")) host = host.slice(0, -1);
  if (host === "localhost" || host.endsWith(".localhost")) return "url points at a local host";
  if (host === "metadata.google.internal" || host === "metadata") return "url points at a metadata host";
  if (host.includes(":")) {
    if (unsafeIpv6(host)) return "url points at a loopback, private, or link local address";
  } else {
    const v4 = parseIpv4(host);
    if (v4 && unsafeIpv4(v4)) return "url points at a loopback, private, or link local address";
  }
  if (host.endsWith(".local") || host.endsWith(".internal")) return "url points at an internal host";
  return null;
}

function parseIpv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((n) => n > 255)) return null;
  return parts;
}

function unsafeIpv4(p) {
  const [a, b] = p;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

function expandIpv6(host) {
  let text = host;
  const zone = text.indexOf("%");
  if (zone >= 0) text = text.slice(0, zone);
  const dotted = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(text);
  if (dotted) {
    const v4 = parseIpv4(dotted[1]);
    if (!v4) return null;
    text = text.slice(0, dotted.index) + ((v4[0] << 8) | v4[1]).toString(16) + ":" + ((v4[2] << 8) | v4[3]).toString(16);
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  let groups;
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    groups = [...head, ...Array(fill).fill("0"), ...tail];
  } else groups = head;
  if (groups.length !== 8) return null;
  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out;
}

function unsafeIpv6(host) {
  const g = expandIpv6(host);
  if (!g) return true;
  const firstFiveZero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  if (g.every((x) => x === 0)) return true;
  if (firstFiveZero && g[5] === 0 && g[6] === 0 && g[7] === 1) return true;
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  if ((g[0] & 0xffc0) === 0xfec0) return true;
  const embedded = (hi, lo) => [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
  if (firstFiveZero && (g[5] === 0xffff || g[5] === 0) && unsafeIpv4(embedded(g[6], g[7]))) return true;
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && unsafeIpv4(embedded(g[6], g[7]))) return true;
  if (g[0] === 0x2002 && unsafeIpv4(embedded(g[1], g[2]))) return true;
  return false;
}

function filenameUnsafe(name) {
  if (typeof name !== "string" || name === "") return null;
  if (name.includes("\0") || name.includes("/") || name.includes("\\") || name.split(/[\\/]/).includes("..") || name === ".." || name.startsWith("..")) {
    return "attachment filename has a path separator or parent segment";
  }
  for (const ch of name) {
    const c = ch.codePointAt(0);
    if (c < 0x20 || c === 0x7f) return "attachment filename has a control character";
  }
  let lower = name.toLowerCase();
  const stream = lower.indexOf(":");
  if (stream >= 0) lower = lower.slice(0, stream);
  lower = lower.replace(/[ .]+$/, "");
  const dot = lower.lastIndexOf(".");
  if (dot >= 0 && DANGEROUS_EXT.has(lower.slice(dot))) return "attachment filename has an executable extension";
  return null;
}

function checkAttachments(list, file, line, report) {
  if (list === undefined) return;
  if (!Array.isArray(list)) {
    report.add("AMG007", file, line, "attachments is not an array");
    return;
  }
  for (const item of list) {
    if (!isObject(item)) {
      report.add("AMG007", file, line, "attachment is not an object");
      continue;
    }
    const filename = pick(item, ["filename", "fileName", "name"]);
    const why = filenameUnsafe(filename);
    if (why) report.add("AMG007", file, line, why);
    const hasContent = typeof pick(item, ["content"]) === "string" && pick(item, ["content"]) !== "";
    const url = pick(item, ["url", "downloadUrl", "download_url"]);
    const hasUrl = typeof url === "string" && url !== "";
    if (hasContent && hasUrl) report.add("AMG007", file, line, "attachment sets both content and url");
    if (hasUrl) {
      const bad = unsafeUrl(url);
      if (bad) report.add("AMG007", file, line, "attachment " + bad);
    }
    const ctype = asString(pick(item, ["content_type", "contentType"])).toLowerCase();
    if (ctype.includes("javascript") || ctype === "application/x-msdownload" || ctype === "application/x-sh") {
      report.add("AMG007", file, line, "attachment content type is executable");
    }
  }
}

function checkRedirects(record, file, line, report) {
  const headers = headerMap(pick(record, ["headers", "response_headers", "responseHeaders"]));
  const candidates = [];
  if (headers.location) candidates.push(headers.location);
  for (const key of ["redirect_url", "redirectUrl", "redirect", "location"]) {
    const v = own(record, key);
    if (typeof v === "string") candidates.push(v);
  }
  for (const url of candidates) {
    const bad = unsafeUrl(url);
    if (bad) report.add("AMG008", file, line, "redirect " + bad);
  }
}

function collectHeaders(record) {
  const merged = headerMap(pick(record, ["headers"]));
  const args = pick(record, ["arguments", "args", "input", "body"]);
  if (isObject(args)) {
    const inner = headerMap(pick(args, ["headers"]));
    for (const k of Object.keys(inner)) if (!(k in merged)) merged[k] = inner[k];
  }
  const message = pick(record, ["message"]);
  if (isObject(message)) {
    const inner = headerMap(pick(message, ["headers"]));
    for (const k of Object.keys(inner)) if (!(k in merged)) merged[k] = inner[k];
  }
  return merged;
}

function toolName(record) {
  const direct = pick(record, ["tool", "toolName", "tool_name", "operation", "method"]);
  if (typeof direct === "string") return direct.trim();
  const name = own(record, "name");
  if (typeof name === "string" && (SEND_TOOLS.has(name) || name.includes("_"))) return name.trim();
  return "";
}

function argsOf(record) {
  const args = pick(record, ["arguments", "args", "input"]);
  if (isObject(args)) return args;
  return record;
}

function idempotencyPresent(record) {
  const args = argsOf(record);
  const fields = [
    pick(record, ["idempotency_key", "idempotencyKey", "Idempotency-Key"]),
    pick(args, ["idempotency_key", "idempotencyKey", "Idempotency-Key"]),
  ];
  for (const v of fields) {
    if (typeof v === "string" && v.trim() !== "") return true;
  }
  const headers = collectHeaders(record);
  const h = headers["idempotency-key"];
  return typeof h === "string" && h.trim() !== "";
}

function threadIdOf(obj) {
  const v = pick(obj, ["thread_id", "threadId"]);
  if (typeof v === "string" && v.trim() !== "") return v.trim();
  return "";
}

function inboxOf(record) {
  const args = argsOf(record);
  const candidates = [
    pick(record, ["inbox_id", "inboxId", "inbox_email", "inboxEmail"]),
    pick(args, ["inbox_id", "inboxId"]),
    pick(pick(record, ["inbox"]), ["email", "inbox_id", "inboxId", "address"]),
    pick(pick(record, ["data"]), ["inboxId", "inbox_id"]),
    pick(pick(record, ["message"]), ["inbox_id", "inboxId"]),
  ];
  for (const v of candidates) {
    if (typeof v === "string" && v.includes("@")) return emailOf(v);
  }
  return "";
}

function isWebhook(record) {
  if (!isObject(record)) return false;
  const kind = asString(pick(record, ["kind", "record_type", "recordType"])).toLowerCase();
  if (kind === "webhook" || kind === "webhook_delivery" || kind === "mcp_event") return true;
  const eventType = asString(pick(record, ["event_type", "eventType"]));
  if (eventType) return true;
  const name = asString(own(record, "name"));
  if (name.startsWith("message.") || name.startsWith("domain.")) return true;
  if (asString(own(record, "type")) === "event" && (own(record, "event_id") || own(record, "eventId"))) return true;
  const headers = headerMap(pick(record, ["headers"]));
  if (headers["svix-signature"] || headers["svix-id"] || headers["webhook-signature"] || headers["webhook-id"]) return true;
  return false;
}

function verificationState(record) {
  const bags = [record, pick(record, ["verification"]), pick(record, ["webhook_verification"]), pick(record, ["webhookVerification"])];
  let secret = null;
  let verified = null;
  for (const bag of bags) {
    if (!isObject(bag)) continue;
    for (const key of ["secret_configured", "secretConfigured", "webhook_secret_configured", "webhookSecretConfigured"]) {
      if (Object.prototype.hasOwnProperty.call(bag, key)) secret = bag[key] === true;
    }
    for (const key of ["verified", "signature_verified", "signatureVerified"]) {
      if (Object.prototype.hasOwnProperty.call(bag, key)) verified = bag[key] === true;
    }
  }
  return { secret, verified };
}

function checkWebhook(record, file, line, report) {
  const headers = headerMap(pick(record, ["headers"]));
  const svix = Boolean(headers["svix-id"] && headers["svix-timestamp"] && headers["svix-signature"]);
  const standard = Boolean(headers["webhook-id"] && headers["webhook-timestamp"] && headers["webhook-signature"]);
  if (!svix && !standard) {
    report.add("AMG004", file, line, "webhook is missing Svix or Standard Webhooks signature headers");
  } else {
    const sig = headers["svix-signature"] || headers["webhook-signature"] || "";
    if (!/(?:^|\s)v1,[A-Za-z0-9+/=]+/.test(sig)) {
      report.add("AMG004", file, line, "webhook signature header is not a v1 signature list");
    }
  }
  const state = verificationState(record);
  if (state.verified === false) {
    report.add("AMG004", file, line, "webhook signature verification failed");
  } else if (state.verified !== true && state.secret !== true) {
    report.add("AMG004", file, line, "webhook verification secret is not configured and verification is not confirmed");
  }
}

function headerValue(headers, name) {
  return typeof headers[name] === "string" ? headers[name] : "";
}

function checkLoop(record, file, line, report) {
  const headers = collectHeaders(record);
  const auto = headerValue(headers, "auto-submitted").trim().toLowerCase();
  if (auto && auto !== "no") {
    report.add("AMG005", file, line, "Auto-Submitted header marks an automatic reply");
  }
  const precedence = headerValue(headers, "precedence").trim().toLowerCase();
  if (precedence === "bulk" || precedence === "junk" || precedence === "list") {
    report.add("AMG005", file, line, "Precedence header marks bulk or list mail");
  }
  if (headerValue(headers, "x-autoreply") || headerValue(headers, "x-autorespond") || headerValue(headers, "x-auto-response-suppress")) {
    report.add("AMG005", file, line, "auto response header is present");
  }

  const inbox = inboxOf(record);
  const args = argsOf(record);
  const message = isObject(pick(record, ["message"])) ? pick(record, ["message"]) : null;
  const data = isObject(pick(record, ["data"])) ? pick(record, ["data"]) : null;
  const fromCandidates = [
    pick(record, ["from"]),
    pick(args, ["from"]),
    message ? pick(message, ["from"]) : undefined,
    data ? pick(data, ["from"]) : undefined,
  ];
  let from = "";
  for (const v of fromCandidates) {
    if (typeof v === "string" && v) { from = emailOf(v); break; }
  }
  const tool = toolName(record);
  const recipients = []
    .concat(listEmails(pick(record, ["to"])))
    .concat(listEmails(pick(args, ["to"])))
    .concat(listEmails(pick(record, ["cc"])))
    .concat(listEmails(pick(args, ["cc"])))
    .concat(listEmails(message ? pick(message, ["to"]) : undefined))
    .concat(listEmails(data ? pick(data, ["to"]) : undefined));

  if (inbox && from && from === inbox) {
    report.add("AMG005", file, line, "sender is the inbox itself");
  }
  if (inbox && (tool === "reply_to_message" || tool === "send_message" || tool === "forward_message") && recipients.includes(inbox)) {
    report.add("AMG005", file, line, "outbound mail is addressed to the sending inbox");
  }
  if (pick(record, ["self_reply", "selfReply"]) === true || pick(args, ["self_reply", "selfReply"]) === true) {
    report.add("AMG005", file, line, "record is marked as a self reply");
  }
}

function referencesOf(obj) {
  const v = pick(obj, ["references", "References"]);
  if (Array.isArray(v)) return v.filter((x) => typeof x === "string").map((x) => x.trim()).filter(Boolean);
  if (typeof v === "string" && v.trim()) return v.trim().split(/\s+/);
  return null;
}

function inReplyToOf(obj) {
  const v = pick(obj, ["in_reply_to", "inReplyTo", "In-Reply-To"]);
  if (typeof v === "string") return v.trim();
  return "";
}

function checkThreading(record, file, line, report) {
  const tool = toolName(record);
  const args = argsOf(record);
  const message = isObject(pick(record, ["message"])) ? pick(record, ["message"]) : null;
  const data = isObject(pick(record, ["data"])) ? pick(record, ["data"]) : null;

  const objects = args === record ? [record] : [record, args];
  if (message) objects.push(message);
  if (data) objects.push(data);

  const isThreadObject = Array.isArray(own(record, "messages")) && (own(record, "thread_id") !== undefined || own(record, "threadId") !== undefined || own(record, "last_message_id") !== undefined || own(record, "lastMessageId") !== undefined);
  const looksMessage = objects.some((o) => isObject(o) && (pick(o, ["message_id", "messageId"]) !== undefined || pick(o, ["in_reply_to", "inReplyTo"]) !== undefined || pick(o, ["references"]) !== undefined));

  if (isThreadObject && !threadIdOf(record)) {
    report.add("AMG002", file, line, "thread record has no thread ID");
  }

  if (tool === "get_thread" || tool === "get_attachment") {
    if (!threadIdOf(args) && !threadIdOf(record)) report.add("AMG002", file, line, tool + " is missing threadId");
  }

  if (tool === "reply_to_message" || tool === "forward_message") {
    const mid = pick(args, ["message_id", "messageId"]) ?? pick(record, ["message_id", "messageId"]);
    if (typeof mid !== "string" || mid.trim() === "") {
      report.add("AMG003", file, line, tool + " is missing the message ID it replies to");
    } else if (!looksLikeMessageId(mid)) {
      report.add("AMG003", file, line, tool + " message ID is not a usable message ID");
    }
  }

  const draftReply = pick(args, ["inReplyTo", "in_reply_to"]);
  if (tool === "create_draft" && typeof draftReply === "string" && draftReply.trim() && !looksLikeMessageId(draftReply)) {
    report.add("AMG003", file, line, "draft inReplyTo is not a usable message ID");
  }

  const replyCall = tool === "reply_to_message" || tool === "forward_message" || tool === "send_message" || tool === "send_draft" || tool === "create_draft";
  for (const obj of objects) {
    if (!isObject(obj)) continue;
    const mid = pick(obj, ["message_id", "messageId"]);
    const tid = threadIdOf(obj);
    const irt = inReplyToOf(obj);
    const refs = referencesOf(obj);
    const headers = headerMap(pick(obj, ["headers"]));
    const headerIrt = (headers["in-reply-to"] || "").trim();
    const headerRefs = (headers["references"] || "").trim();

    const messageLike = typeof mid === "string" || irt !== "" || refs !== null || headerIrt !== "";
    if (messageLike && !tid && !threadIdOf(record) && !(message && threadIdOf(message)) && !(data && threadIdOf(data))) {
      // webhook envelopes carry thread id on the nested message; checked per object
      if (!replyCall && (typeof mid === "string" || irt !== "" || refs !== null)) {
        report.add("AMG002", file, line, "message is missing thread ID");
      }
    }

    if (irt && !looksLikeMessageId(irt)) {
      report.add("AMG003", file, line, "In-Reply-To is not a usable message ID");
    }
    if (typeof mid === "string" && irt && messageIdNorm(mid) === messageIdNorm(irt)) {
      report.add("AMG003", file, line, "In-Reply-To points at the message itself");
    }
    if (irt && refs && refs.length && !refs.includes(irt) && !refs.includes(stripAngles(irt)) && !refs.map((r) => stripAngles(r)).includes(stripAngles(irt))) {
      report.add("AMG003", file, line, "In-Reply-To is not listed in References");
    }
    if ((irt || headerIrt) && refs && refs.length === 0) {
      report.add("AMG003", file, line, "References is empty while In-Reply-To is set");
    }
    if (headerIrt && irt && headerIrt !== irt) {
      report.add("AMG003", file, line, "header In-Reply-To disagrees with in_reply_to");
    }
    if (headerRefs && refs) {
      const headerList = headerRefs.split(/\s+/).filter(Boolean);
      if (headerList.join(" ") !== refs.join(" ")) {
        report.add("AMG003", file, line, "header References disagrees with references");
      }
    }
    if (refs) {
      for (const ref of refs) {
        if (!looksLikeMessageId(ref)) {
          report.add("AMG003", file, line, "References contains a value that is not a message ID");
          break;
        }
      }
    }
  }

  if (Array.isArray(own(record, "messages"))) {
    const parentThread = threadIdOf(record);
    for (const msg of record.messages) {
      if (!isObject(msg)) continue;
      const child = threadIdOf(msg);
      if (parentThread && child && parentThread !== child) {
        report.add("AMG003", file, line, "message thread ID does not match its thread");
      }
      if (!child && !parentThread) {
        report.add("AMG002", file, line, "thread message is missing thread ID");
      }
    }
  }

  void looksMessage;
}

function checkIdempotency(record, file, line, report) {
  const tool = toolName(record);
  if (!SEND_TOOLS.has(tool)) return;
  if (!idempotencyPresent(record)) {
    report.add("AMG006", file, line, tool + " has no Idempotency-Key");
  } else {
    const args = argsOf(record);
    const headers = collectHeaders(record);
    const key = pick(record, ["idempotency_key", "idempotencyKey"]) ?? pick(args, ["idempotency_key", "idempotencyKey"]) ?? headers["idempotency-key"];
    if (typeof key === "string") {
      if (key.length > 256 || !idempotencyCharsOk(key)) {
        report.add("AMG006", file, line, "Idempotency-Key uses characters or a length AgentMail does not allow");
      }
    }
  }
}

function checkRecord(record, file, line, report) {
  if (!isObject(record)) {
    report.add("AMG001", file, line, "record is not a JSON object");
    return;
  }
  walkPollution(record, file, line, report, 0);
  scanSecrets(record, file, line, report, 0, "");
  checkThreading(record, file, line, report);
  checkLoop(record, file, line, report);
  checkIdempotency(record, file, line, report);
  checkRedirects(record, file, line, report);

  const args = argsOf(record);
  checkAttachments(pick(record, ["attachments"]), file, line, report);
  if (args !== record) checkAttachments(pick(args, ["attachments"]), file, line, report);
  const message = pick(record, ["message"]);
  if (isObject(message)) checkAttachments(pick(message, ["attachments"]), file, line, report);

  if (isWebhook(record)) checkWebhook(record, file, line, report);

  if (Array.isArray(own(record, "messages"))) {
    for (const msg of record.messages) {
      if (isObject(msg)) {
        checkLoop(msg, file, line, report);
        checkRedirects(msg, file, line, report);
        checkAttachments(pick(msg, ["attachments"]), file, line, report);
      }
    }
  }
}

function unwrap(value) {
  if (Array.isArray(value)) return value;
  if (!isObject(value)) return null;
  for (const key of ["records", "items", "messages", "threads", "events", "webhooks", "calls", "deliveries"]) {
    if (Array.isArray(own(value, key)) && !threadIdOf(value)) return value[key];
  }
  if (Array.isArray(own(value, "records"))) return value.records;
  return [value];
}

const FAILED = Object.freeze({ failed: true });

function parseDocument(text, file, line, report) {
  if (nestingTooDeep(text)) {
    report.add("AMG012", file, line, "JSON nesting is deeper than " + MAX_JSON_DEPTH);
    return FAILED;
  }
  if (hasDuplicateKeys(text)) {
    report.add("AMG011", file, line, "duplicate JSON key");
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    report.add("AMG001", file, line, "document is not valid JSON");
    return FAILED;
  }
  return { value: toNullProto(parsed, 0) };
}

function inspectText(text, file, report, jsonl) {
  if (!jsonl) {
    const result = parseDocument(text, file, 1, report);
    if (result === FAILED) return;
    const parsed = result.value;
    if (parsed === null) {
      report.add("AMG001", file, 1, "document is not an object or array");
      return;
    }
    const records = unwrap(parsed);
    if (!records) {
      report.add("AMG001", file, 1, "document is not an object or array");
      return;
    }
    if (records.length > MAX_RECORDS) {
      report.add("AMG012", file, 1, "record count exceeds " + MAX_RECORDS);
      return;
    }
    // wrapper-level pollution and secrets
    if (isObject(parsed) && records !== parsed && !(records.length === 1 && records[0] === parsed)) {
      walkPollution(parsed, file, 1, report, 0);
      scanSecrets(parsed, file, 1, report, 0, "");
    }
    records.forEach((rec, idx) => checkRecord(rec, file, idx + 1, report));
    return;
  }
  const lines = text.split(/\n/);
  let count = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    count++;
    if (count > MAX_RECORDS) {
      report.add("AMG012", file, i + 1, "record count exceeds " + MAX_RECORDS);
      return;
    }
    const result = parseDocument(line, file, i + 1, report);
    if (result === FAILED) continue;
    const parsed = result.value;
    if (parsed === null) {
      report.add("AMG001", file, i + 1, "record is not a JSON object");
      continue;
    }
    if (isObject(parsed)) {
      const inner = unwrap(parsed);
      if (Array.isArray(inner) && inner !== parsed && !(inner.length === 1 && inner[0] === parsed)) {
        walkPollution(parsed, file, i + 1, report, 0);
        scanSecrets(parsed, file, i + 1, report, 0, "");
      }
    }
    if (Array.isArray(parsed)) {
      for (const rec of parsed) checkRecord(rec, file, i + 1, report);
    } else {
      checkRecord(parsed, file, i + 1, report);
    }
  }
}

function readRegularFile(full, rel, report) {
  let st;
  try {
    st = fs.lstatSync(full);
  } catch {
    return { error: "path does not exist or cannot be read" };
  }
  if (st.isSymbolicLink()) return { error: "path is a symlink, and symlinks are not followed" };
  if (!st.isFile()) return { error: "path is not a regular file" };
  if (st.nlink > 1) return { error: "path is a hardlink, and hardlinks are rejected" };
  if (st.size > MAX_FILE_BYTES) {
    report.add("AMG012", rel, 1, "file is larger than " + MAX_FILE_BYTES + " bytes");
    return { blocked: true };
  }
  let fd;
  try {
    fd = fs.openSync(full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) return { error: "path is not a regular file" };
    if (fst.nlink > 1) return { error: "path is a hardlink, and hardlinks are rejected" };
    if (fst.size > MAX_FILE_BYTES) {
      report.add("AMG012", rel, 1, "file is larger than " + MAX_FILE_BYTES + " bytes");
      return { blocked: true };
    }
    const buf = Buffer.alloc(Math.min(fst.size, MAX_FILE_BYTES + 1));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    const data = buf.subarray(0, n);
    if (data.length > MAX_FILE_BYTES) {
      report.add("AMG012", rel, 1, "file is larger than " + MAX_FILE_BYTES + " bytes");
      return { blocked: true };
    }
    if (looksBinary(data)) {
      report.add("AMG001", rel, 1, "file is binary, not JSON");
      return { blocked: true };
    }
    let text = data.toString("utf8");
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    return { text };
  } catch (err) {
    const code = err && err.code ? err.code : "";
    if (code === "ELOOP") return { error: "path is a symlink, and symlinks are not followed" };
    return { error: "path cannot be read" };
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function walkDir(rootReal, report) {
  const files = [];
  const stack = [{ dir: rootReal, depth: 0 }];
  const seen = new Set();
  while (stack.length) {
    const { dir, depth } = stack.pop();
    if (depth > MAX_DIR_DEPTH) return { error: "directory depth exceeds " + MAX_DIR_DEPTH };
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return { error: "directory cannot be read" };
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        return { error: "directory entry cannot be read" };
      }
      if (st.isSymbolicLink()) return { error: "path is a symlink, and symlinks are not followed" };
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        let real;
        try { real = fs.realpathSync(full); } catch { return { error: "directory cannot be read" }; }
        const rel = path.relative(rootReal, real);
        if (rel.startsWith("..") || path.isAbsolute(rel)) return { error: "directory leaves the scan root" };
        if (seen.has(real)) continue;
        seen.add(real);
        stack.push({ dir: real, depth: depth + 1 });
        continue;
      }
      if (!st.isFile()) return { error: "path is not a regular file" };
      if (st.nlink > 1) return { error: "path is a hardlink, and hardlinks are rejected" };
      const ext = path.extname(ent.name).toLowerCase();
      if (!SCAN_EXT.has(ext)) continue;
      if (files.length >= MAX_FILES) return { error: "file count exceeds " + MAX_FILES };
      files.push({ full, rel: path.relative(rootReal, full).split(path.sep).join("/") });
    }
  }
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { files };
}

export function scanPath(target) {
  const started = process.hrtime.bigint();
  const report = new Report();
  const finish = (exit, verdict, extra) => {
    const elapsed = Number(process.hrtime.bigint() - started) / 1e6;
    return {
      tool: "agentmail-inbox-gate",
      version: VERSION,
      verdict,
      exit_code: exit,
      findings: report.findings,
      finding_count: report.findings.length,
      elapsed_ms: Math.round(elapsed * 1000) / 1000,
      ...(extra || {}),
    };
  };

  if (typeof target !== "string" || target.length === 0) {
    return finish(1, "ERROR", { error: "path is required" });
  }
  if (target.startsWith("-")) {
    return finish(1, "ERROR", { error: "path looks like an option" });
  }
  if (hasDotDot(target)) {
    return finish(1, "ERROR", { error: "path traversal is rejected" });
  }

  let st;
  try {
    st = fs.lstatSync(target);
  } catch {
    return finish(1, "ERROR", { error: "path does not exist or cannot be read" });
  }
  if (st.isSymbolicLink()) return finish(1, "ERROR", { error: "path is a symlink, and symlinks are not followed" });

  const files = [];
  if (st.isDirectory()) {
    let real;
    try { real = fs.realpathSync(target); } catch { return finish(1, "ERROR", { error: "directory cannot be read" }); }
    const walked = walkDir(real, report);
    if (walked.error) return finish(1, "ERROR", { error: walked.error });
    for (const f of walked.files) files.push(f);
  } else if (st.isFile()) {
    if (st.nlink > 1) return finish(1, "ERROR", { error: "path is a hardlink, and hardlinks are rejected" });
    files.push({ full: path.resolve(target), rel: path.basename(target) });
  } else {
    return finish(1, "ERROR", { error: "path is not a regular file or directory" });
  }

  for (const file of files) {
    const read = readRegularFile(file.full, file.rel, report);
    if (read.error) return finish(1, "ERROR", { error: read.error });
    if (read.blocked) continue;
    const ext = path.extname(file.rel).toLowerCase();
    const jsonl = ext === ".jsonl" || ext === ".ndjson";
    inspectText(read.text, file.rel, report, jsonl);
  }

  if (report.truncated) report.add("AMG012", ".", 1, "finding count exceeded the cap");
  if (report.findings.length) return finish(2, "BLOCKED");
  return finish(0, "PASS");
}

export function formatHuman(report) {
  const lines = [];
  lines.push("agentmail-inbox-gate " + VERSION);
  if (report.error) lines.push("error: " + clean(report.error));
  for (const f of report.findings) {
    lines.push(clean(f.id) + " " + clean(f.file) + ":" + f.line + " " + clean(f.message));
  }
  lines.push("SUMMARY verdict=" + report.verdict + " exit=" + report.exit_code + " findings=" + report.finding_count);
  return lines.map((line) => clean(line)).join("\n") + "\n";
}
