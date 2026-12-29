import { test } from "node:test";
import assert from "node:assert/strict";
import { auditConfig, parseConfig, extractServers, sanitizeConfig, markdownReport, SAMPLE_RISKY, SAMPLE_SAFE } from "../src/core.js";

const ids = (r) => r.findings.map((f) => f.id);

test("risky sample grades F with critical findings", () => {
  const r = auditConfig(SAMPLE_RISKY);
  assert.equal(r.ok, true);
  assert.equal(r.grade, "F");
  assert.ok(r.counts.critical >= 4, JSON.stringify(r.counts));
});

test("safe sample grades A with zero findings", () => {
  const r = auditConfig(SAMPLE_SAFE);
  assert.equal(r.ok, true);
  assert.equal(r.grade, "A");
  assert.equal(r.score, 100);
  assert.equal(r.findings.length, 0);
});

test("hardcoded GitHub token in env is critical and redacted", () => {
  const r = auditConfig(SAMPLE_RISKY);
  const f = r.findings.find((x) => x.id === "hardcoded-secret");
  assert.ok(f);
  assert.equal(f.severity, "critical");
  assert.ok(!f.detail.includes("1234567890abcdefghijklmnopqrstuv"), "full secret must never be echoed");
});

test("unpinned npx package and @latest are flagged; pinned is not", () => {
  const r = auditConfig(SAMPLE_RISKY);
  assert.ok(ids(r).includes("unpinned-package"));
  const pinned = auditConfig(JSON.stringify({ mcpServers: { a: { command: "npx", args: ["-y", "@scope/pkg@1.2.3"] } } }));
  assert.ok(!ids(pinned).includes("unpinned-package"));
  const scoped = auditConfig(JSON.stringify({ mcpServers: { a: { command: "npx", args: ["-y", "@scope/pkg"] } } }));
  assert.ok(ids(scoped).includes("unpinned-package"), "scoped name without version is unpinned");
});

test("shell command, broad filesystem and docker privileged are critical/high", () => {
  const r = auditConfig(SAMPLE_RISKY);
  for (const id of ["shell-access", "broad-filesystem", "docker-privileged", "remote-http", "auto-approve-dangerous"]) {
    assert.ok(ids(r).includes(id), `missing ${id}`);
  }
});

test("VS Code 'servers' format is understood", () => {
  const cfg = JSON.stringify({ servers: { docs: { url: "http://example.com/mcp" } } });
  const r = auditConfig(cfg);
  assert.equal(r.ok, true);
  assert.ok(ids(r).includes("remote-http"));
});

test("JSONC comments and trailing commas parse", () => {
  const r = auditConfig(`{ // my config
    "mcpServers": { "a": { "command": "npx", "args": ["-y", "pkg@1.0.0",], }, },
  }`);
  assert.equal(r.ok, true);
});

test("invalid JSON and empty input fail cleanly, no throw", () => {
  assert.equal(auditConfig("{nope").ok, false);
  assert.equal(auditConfig("").ok, false);
  assert.equal(auditConfig("{}").ok, false);
});

test("variable references are not flagged as secrets", () => {
  const cfg = JSON.stringify({ mcpServers: { a: { command: "npx", args: ["-y", "pkg@1.0.0"], env: { API_KEY: "${API_KEY}" } } } });
  assert.equal(auditConfig(cfg).findings.length, 0);
});

test("database URL with password is a hardcoded secret", () => {
  const r = auditConfig(SAMPLE_RISKY);
  assert.ok(r.findings.some((f) => f.detail.includes("••••") && f.server === "db"));
});

test("sanitized config removes secrets and dangerous auto-approve", () => {
  const { config } = parseConfig(SAMPLE_RISKY);
  const clean = sanitizeConfig(config);
  assert.ok(!clean.includes("ghp_1234"));
  assert.ok(!clean.includes("s3cretpass"));
  assert.ok(clean.includes("${GITHUB_PERSONAL_ACCESS_TOKEN}"));
  assert.ok(!clean.includes("delete_file"));
  JSON.parse(clean); // still valid JSON
});

test("secret in args and 0.0.0.0 bind are flagged", () => {
  const cfg = JSON.stringify({ mcpServers: { a: { command: "node", args: ["server.js", "--host", "0.0.0.0", "--key", "sk-1234567890abcdefghijklmnop"] } } });
  const r = auditConfig(cfg);
  assert.ok(ids(r).includes("secret-in-args"));
  assert.ok(ids(r).includes("bind-all-interfaces"));
});

test("markdown report carries grade and never the full secret", () => {
  const md = markdownReport(auditConfig(SAMPLE_RISKY));
  assert.ok(md.includes("Grade F"));
  assert.ok(!md.includes("1234567890abcdefghijklmnopqrstuv"));
});

test("extractServers handles bare server maps", () => {
  assert.deepEqual(Object.keys(extractServers({ a: { command: "npx" } })), ["a"]);
  assert.deepEqual(extractServers({ unrelated: true }), {});
});
