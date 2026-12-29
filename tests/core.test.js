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

// --- Boss spec 2026-12-29: bugs 1-10 ---
const cfg = (server) => JSON.stringify({ mcpServers: { a: server } });

test("bug1: sudo/doas command is high", () => {
  for (const command of ["sudo", "doas", "/usr/bin/sudo"]) {
    const r = auditConfig(cfg({ command, args: ["node", "server.js"] }));
    const f = r.findings.find((x) => x.id === "privileged-command");
    assert.ok(f, command); assert.equal(f.severity, "high");
  }
  const wrapped = auditConfig(cfg({ command: "bash", args: ["-c", "sudo node server.js"] }));
  assert.ok(ids(wrapped).includes("privileged-command"));
});

test("bug2: scripts from /tmp /var/tmp /dev/shm are high", () => {
  for (const p of ["/tmp/server.js", "/var/tmp/run.py", "/dev/shm/x.sh"]) {
    const r = auditConfig(cfg({ command: "node", args: [p] }));
    const f = r.findings.find((x) => x.id === "tmp-script");
    assert.ok(f, p); assert.equal(f.severity, "high");
  }
  const direct = auditConfig(cfg({ command: "/tmp/mcp-server", args: [] }));
  assert.ok(ids(direct).includes("tmp-script"));
  const ok = auditConfig(cfg({ command: "node", args: ["/home/you/tmp-notes/server.js"] }));
  assert.ok(!ids(ok).includes("tmp-script"));
});

test("bug3: NODE_TLS_REJECT_UNAUTHORIZED=0 is high", () => {
  const r = auditConfig(cfg({ command: "node", args: ["s.js"], env: { NODE_TLS_REJECT_UNAUTHORIZED: "0" } }));
  const f = r.findings.find((x) => x.id === "tls-verification-disabled");
  assert.ok(f); assert.equal(f.severity, "high");
  const ok = auditConfig(cfg({ command: "node", args: ["s.js"], env: { NODE_TLS_REJECT_UNAUTHORIZED: "1" } }));
  assert.ok(!ids(ok).includes("tls-verification-disabled"));
});

test("bug4: plain http URL inside args is high, localhost is not", () => {
  const r = auditConfig(cfg({ command: "node", args: ["s.js", "--endpoint", "http://tools.example.com/mcp"] }));
  const f = r.findings.find((x) => x.id === "remote-http");
  assert.ok(f); assert.equal(f.severity, "high");
  const local = auditConfig(cfg({ command: "node", args: ["s.js", "http://localhost:8080/mcp", "http://127.0.0.1:9/x"] }));
  assert.ok(!ids(local).includes("remote-http"));
});

test("bug5: URL userinfo + secret query param are critical, sanitized, not 'no auth'", () => {
  const secret = "s3cr3tpassw0rd";
  const r = auditConfig(cfg({ url: `https://user:${secret}@tools.example.com/mcp?api_key=querysecret123456` }));
  const f = r.findings.filter((x) => x.id === "secret-in-url");
  assert.ok(f.length >= 1); assert.equal(f[0].severity, "critical");
  assert.ok(!ids(r).includes("remote-no-auth"), "credentials in URL are auth, not no-auth");
  assert.ok(!r.sanitized.includes(secret) && !r.sanitized.includes("querysecret123456"));
  const inArgs = auditConfig(cfg({ command: "node", args: ["s.js", `https://tools.example.com/mcp?token=argsecret123456`] }));
  assert.ok(ids(inArgs).includes("secret-in-url"));
  assert.ok(!inArgs.sanitized.includes("argsecret123456"));
});

test("bug6: --api-key VALUE and --token=VALUE secrets are caught and sanitized", () => {
  const r = auditConfig(cfg({ command: "node", args: ["s.js", "--api-key", "plainsecretvalue123", "--token=anothersecret456"] }));
  assert.ok(r.findings.filter((x) => x.id === "secret-in-args").length >= 2);
  assert.ok(!r.sanitized.includes("plainsecretvalue123"));
  assert.ok(!r.sanitized.includes("anothersecret456"));
  const ok = auditConfig(cfg({ command: "node", args: ["s.js", "--token", "${MY_TOKEN}"] }));
  assert.ok(!ids(ok).includes("secret-in-args"));
});

test("bug7: docker image is first positional, not last arg", () => {
  const r = auditConfig(cfg({ command: "docker", args: ["run", "--rm", "-i", "-e", "FOO=bar", "mcp/postgres:1.2.3", "${DATABASE_URL}"] }));
  assert.ok(!ids(r).includes("unpinned-image"), JSON.stringify(r.findings));
  const unpinned = auditConfig(cfg({ command: "docker", args: ["run", "--rm", "-v", "/data:/data", "--name", "x", "mcp/postgres", "extra-arg"] }));
  const f = unpinned.findings.find((x) => x.id === "unpinned-image");
  assert.ok(f && f.title.includes("mcp/postgres") && !f.title.includes("extra-arg"));
  const digest = auditConfig(cfg({ command: "docker", args: ["run", "img@sha256:abcdef0123456789", "cmd"] }));
  assert.ok(!ids(digest).includes("unpinned-image"));
});

test("bug8: unpinned package inside shell wrappers is flagged", () => {
  for (const [command, args] of [
    ["bash", ["-c", "npx -y some-server"]],
    ["sh", ["-c", "uvx some-tool@latest"]],
    ["cmd", ["/c", "npx -y @scope/pkg"]],
    ["cmd.exe", ["/c", "bunx some-pkg"]],
  ]) {
    const r = auditConfig(cfg({ command, args }));
    assert.ok(ids(r).includes("unpinned-package"), `${command} ${args}`);
  }
  const pinned = auditConfig(cfg({ command: "bash", args: ["-c", "npx -y some-server@1.2.3"] }));
  assert.ok(!ids(pinned).includes("unpinned-package"));
});

test("bug9: no secret appears in findings, sanitized config or markdown report", () => {
  const secrets = ["ghp_1234567890abcdefghijklmnopqrstuv", "urlpassword123", "querysecret123456", "flagsecretvalue123", "dbpassword123"];
  const text = JSON.stringify({ mcpServers: {
    a: { command: "node", args: ["s.js", "--api-key", secrets[3], `https://u:${secrets[1]}@x.example.com/?api_key=${secrets[2]}`],
         env: { GITHUB_TOKEN: secrets[0], DATABASE_URL: `postgres://admin:${secrets[4]}@db.example.com/prod` } },
  }});
  const r = auditConfig(text);
  const everywhere = JSON.stringify(r.findings) + r.sanitized + markdownReport(r);
  for (const s of secrets) assert.ok(!everywhere.includes(s), `leaked ${s}`);
});

test("bug10: grade caps — critical max D, high max B", () => {
  const crit = auditConfig(cfg({ command: "node", args: ["s.js"], env: { API_KEY: "sk-1234567890abcdefghijklmnop" } }));
  assert.ok(crit.counts.critical >= 1);
  assert.ok(["D", "F"].includes(crit.grade), crit.grade);
  const high = auditConfig(cfg({ command: "sudo", args: ["node", "s.js"] }));
  assert.ok(high.counts.high >= 1 && high.counts.critical === 0);
  assert.ok(["B", "C", "D", "F"].includes(high.grade), high.grade);
});

test("invalid JSON error carries line and column", () => {
  const r = auditConfig('{\n  "mcpServers": {\n    "a": nope\n  }\n}');
  assert.equal(r.ok, false);
  assert.match(r.error, /line 3/i);
  assert.match(r.error, /column \d+/i);
});
