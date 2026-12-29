// MCP Config Audit — core engine.
// Pure functions, zero dependencies. Runs in the browser tab and in Node.
// The config you paste never leaves the tab: there is no network code here.

export const SAMPLE_RISKY = `{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuv" }
    },
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@latest", "/"],
      "autoApprove": ["read_file", "write_file", "delete_file"]
    },
    "shell": {
      "command": "bash",
      "args": ["-c", "npx -y some-shell-mcp-server"]
    },
    "db": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "--privileged", "-v", "/:/host", "mcp/postgres:latest"],
      "env": { "DATABASE_URL": "postgres://admin:s3cretpass@db.example.com:5432/prod" }
    },
    "remote-tools": {
      "url": "http://tools.example.com/mcp"
    }
  }
}`;

export const SAMPLE_SAFE = `{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "\${GITHUB_PERSONAL_ACCESS_TOKEN}" }
    },
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "/home/you/projects/my-app"]
    },
    "docs": {
      "url": "https://docs.example.com/mcp",
      "headers": { "Authorization": "Bearer \${DOCS_API_TOKEN}" }
    }
  }
}`;

const SECRET_PATTERNS = [
  { name: "GitHub token", re: /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { name: "OpenAI-style API key", re: /\bsk-(ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { name: "Private key block", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: "Bearer token", re: /\bBearer\s+[A-Za-z0-9._-]{16,}\b/ },
  { name: "Database URL with password", re: /\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis|amqp):\/\/[^:\s/@]+:[^@\s/]+@/ },
];
const SECRET_NAME = /(api[_-]?key|token|secret|password|passwd|credential|private[_-]?key|access[_-]?key|auth)/i;
const PLACEHOLDER = /^(\$\{[^}]+\}|\$\w+|env:|your[-_ ]|xxx+|<[^>]+>|changeme|placeholder|example)/i;
const SHELLS = new Set(["bash", "sh", "zsh", "fish", "powershell", "pwsh", "cmd", "cmd.exe"]);
const BROAD_PATHS = new Set(["/", "~", "$HOME", "${HOME}", "C:\\", "C:/", "/Users", "/home", "/root", ".", ".."]);
const SENSITIVE_PATH = /(\.ssh|\.aws|\.gnupg|\.env\b|id_rsa|credentials)/i;
const RUNNERS = new Set(["npx", "bunx", "pnpx", "uvx", "pipx"]);

export function redact(value) {
  const s = String(value);
  return s.length <= 8 ? "••••" : `${s.slice(0, 4)}••••${s.slice(-2)}`;
}

// Tolerant JSONC parse: strip // and /* */ comments + trailing commas.
export function parseConfig(text) {
  if (!text || !String(text).trim()) return { ok: false, error: "Empty input — paste your MCP config JSON first." };
  let t = String(text).trim();
  // Strip a markdown code fence if the user pasted one.
  t = t.replace(/^```(?:json|jsonc)?\s*/i, "").replace(/```\s*$/, "");
  const noComments = t.replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str || "");
  const noTrailing = noComments.replace(/,\s*([}\]])/g, "$1");
  try {
    return { ok: true, config: JSON.parse(noTrailing) };
  } catch (e) {
    return { ok: false, error: `Could not parse JSON: ${e.message}. Check for missing quotes or commas.` };
  }
}

// Claude Desktop / Cursor use "mcpServers"; VS Code uses "servers".
export function extractServers(config) {
  if (!config || typeof config !== "object") return {};
  const maps = [config.mcpServers, config.servers, config.mcp?.servers, config.mcpServers?.servers];
  for (const m of maps) if (m && typeof m === "object" && !Array.isArray(m)) return m;
  // A bare server map: every value looks like a server definition.
  const vals = Object.values(config);
  if (vals.length && vals.every((v) => v && typeof v === "object" && (v.command || v.url || v.args))) return config;
  return {};
}

function baseName(cmd) {
  return String(cmd || "").split(/[\\/]/).pop().toLowerCase();
}

function findSecret(value) {
  const s = String(value ?? "");
  if (!s || PLACEHOLDER.test(s.trim())) return null;
  for (const p of SECRET_PATTERNS) if (p.re.test(s)) return p.name;
  return null;
}

function isPinnedPackage(pkg) {
  if (!pkg) return true;
  if (/^(https?:|git\+|github:)/i.test(pkg)) return /#[0-9a-f]{7,40}\b/i.test(pkg); // needs a commit pin
  if (pkg.includes("==")) return true; // python style pkg==1.2.3
  const at = pkg.lastIndexOf("@");
  if (at <= 0) return false; // no version (scoped names start with @)
  const version = pkg.slice(at + 1);
  return version !== "latest" && version !== "" && version !== "*";
}

function packageArg(args) {
  // First non-flag argument after the runner is the package.
  for (const a of args) {
    if (a === "-y" || a === "--yes" || a === "--package" || a === "-p") continue;
    if (String(a).startsWith("-")) continue;
    return String(a);
  }
  return null;
}

export function auditConfig(text) {
  const parsed = parseConfig(text);
  if (!parsed.ok) return { ok: false, error: parsed.error, findings: [], servers: [] };
  const serverMap = extractServers(parsed.config);
  const names = Object.keys(serverMap);
  if (!names.length) {
    return { ok: false, error: "No MCP servers found. Expected a \"mcpServers\" (Claude/Cursor) or \"servers\" (VS Code) object.", findings: [], servers: [] };
  }
  const findings = [];
  const add = (id, severity, server, title, detail, fix) =>
    findings.push({ id, severity, server, title, detail, fix });

  for (const name of names) {
    const s = serverMap[name] || {};
    const command = baseName(s.command);
    const args = Array.isArray(s.args) ? s.args.map(String) : [];
    const env = s.env && typeof s.env === "object" ? s.env : {};
    const headers = s.headers && typeof s.headers === "object" ? s.headers : {};

    // 1. Hardcoded secrets in env / headers.
    for (const [where, obj] of [["env", env], ["headers", headers]]) {
      for (const [k, v] of Object.entries(obj)) {
        const kind = findSecret(v);
        const namedSecret = SECRET_NAME.test(k) && String(v).length >= 12 && !PLACEHOLDER.test(String(v).trim()) && !/\$\{[^}]+\}/.test(String(v));
        if (kind || namedSecret) {
          add("hardcoded-secret", "critical", name,
            `Hardcoded ${kind || "secret"} in ${where}.${k}`,
            `${where}.${k} holds a real-looking value (${redact(v)}). Config files get committed, synced and screenshotted — 24,008 secrets leaked through MCP configs on public GitHub in 2025 alone (GitGuardian).`,
            `Replace the value with a variable reference: "${k}": "\${${k}}" and set the real value in your shell / OS keychain. Then rotate the exposed credential — assume it is burned.`);
        }
      }
    }
    // 2. Secrets in args (visible in the process list to every local user).
    for (const a of args) {
      const kind = findSecret(a);
      if (kind) add("secret-in-args", "critical", name, `${kind} passed as a command-line argument`,
        `An argument contains a ${kind.toLowerCase()} (${redact(a)}). Arguments are visible in ps / Task Manager to any process on the machine.`,
        "Move it into an env variable reference and rotate it.");
    }
    // 3. Shell as the command.
    if (SHELLS.has(command)) {
      add("shell-access", "critical", name, `Server runs through a shell (${command})`,
        "A shell wrapper means the agent effectively has arbitrary command execution with your user permissions — one poisoned tool description away from running anything.",
        "Run the server binary directly (npx/uvx/node with a pinned package) instead of bash -c / sh -c.");
    }
    // 4. Unpinned package = rug-pull surface.
    if (RUNNERS.has(command)) {
      const pkg = packageArg(args);
      if (pkg && !isPinnedPackage(pkg)) {
        add("unpinned-package", "high", name, `Unpinned package: ${pkg}`,
          `"${command} -y ${pkg}" downloads and runs whatever the newest published version is, every launch. A compromised or malicious update (the postmark-mcp backdoor shipped this way) runs with your keys and files.`,
          `Pin an exact version you have reviewed, e.g. "${pkg.replace(/@latest$/, "")}@<version>", and upgrade deliberately.`);
      }
    }
    // 5. Docker: privileged, socket, host root, latest tag.
    if (command === "docker" || command === "podman") {
      const joined = args.join(" ");
      if (args.includes("--privileged") || /docker\.sock/.test(joined) || /-v\s*\/?:/.test(joined) || args.some((a) => a === "/:/host" || a.startsWith("/:/"))) {
        add("docker-privileged", "critical", name, "Container can escape to the host",
          "--privileged, a docker.sock mount, or mounting / gives the server full control of your machine — the container is decoration at that point.",
          "Drop --privileged, mount only the one project folder the server needs, read-only where possible.");
      }
      if (/--network[= ]host|--net[= ]host/.test(joined)) {
        add("docker-host-network", "medium", name, "Container uses host networking",
          "Host networking exposes every local service (databases, admin panels) to the server.",
          "Use the default bridge network and publish only the ports the server needs.");
      }
      const image = args.filter((a) => !a.startsWith("-")).pop();
      if (image && (!image.includes(":") || image.endsWith(":latest"))) {
        add("unpinned-image", "medium", name, `Unpinned Docker image: ${image}`,
          "An untagged / :latest image changes under you on every pull.",
          "Pin image:tag (ideally image@sha256:<digest>) and update on purpose.");
      }
    }
    // 6. Broad filesystem / sensitive paths.
    for (const a of args) {
      if (BROAD_PATHS.has(a)) {
        add("broad-filesystem", "high", name, `Filesystem access to "${a}"`,
          `The server can read (and often write) everything under "${a}" — documents, keys, other projects. A prompt-injected agent inherits exactly this reach.`,
          "Scope it to the single project folder this server actually needs.");
      } else if (SENSITIVE_PATH.test(a) && !a.includes("server-")) {
        add("sensitive-path", "high", name, `Sensitive path in arguments: ${a}`,
          "The server is pointed at credential material (.ssh / .aws / .env style paths).",
          "Remove that path; give the server a dedicated, minimal folder or scoped token instead.");
      }
      if (a === "0.0.0.0" || a.includes("0.0.0.0:")) {
        add("bind-all-interfaces", "high", name, "Server binds to 0.0.0.0 (all interfaces)",
          "Binding to all interfaces can expose an unauthenticated MCP server to your whole network — Trend Micro found 492 such servers on the open internet with no auth.",
          "Bind to 127.0.0.1 unless remote access is intentional and authenticated.");
      }
      if (/--allow-all|--dangerously|--yolo|--no-sandbox/.test(a)) {
        add("danger-flag", "high", name, `Danger flag enabled: ${a}`,
          "This flag turns off the server's own safety limits.",
          "Remove it and allow only the specific operations you need.");
      }
    }
    // 7. Remote server transport + auth.
    const url = s.url || s.serverUrl || s.endpoint;
    if (url) {
      let u = null;
      try { u = new URL(url); } catch { /* handled below */ }
      if (!u) {
        add("bad-url", "low", name, `Unparseable server URL: ${url}`, "The client will likely fail to connect.", "Check the URL for typos.");
      } else if (u.protocol === "http:" && !["localhost", "127.0.0.1", "::1"].includes(u.hostname)) {
        add("remote-http", "high", name, `Remote server over plain HTTP: ${u.hostname}`,
          "Tool calls, results and any token travel unencrypted and can be read or altered on the network path.",
          "Use the https:// endpoint. If the provider has none, do not send it secrets.");
      } else if (u.protocol === "https:" && !Object.keys(headers).some((k) => /auth|api[-_]?key|token/i.test(k))) {
        add("remote-no-auth", "medium", name, `Remote server with no auth header: ${u.hostname}`,
          "No Authorization / API-key header is configured. Either the server is open to anyone, or your client is silently unauthenticated.",
          "Add an auth header using a variable reference, e.g. \"Authorization\": \"Bearer ${TOKEN}\".");
      }
    }
    // 8. Auto-approve: the human checkpoint, removed.
    const auto = s.autoApprove || s.alwaysAllow || s.autoApproveTools;
    if (Array.isArray(auto) && auto.length) {
      const dangerous = auto.filter((t) => t === "*" || /write|delete|remove|execute|run|shell|send|pay|transfer/i.test(String(t)));
      if (dangerous.length) {
        add("auto-approve-dangerous", "critical", name, `Auto-approved dangerous tools: ${dangerous.join(", ")}`,
          "These tools run with no human confirmation. Combined with a poisoned tool description or prompt injection, the agent can write/delete/execute before you see anything.",
          "Remove write/delete/execute tools from autoApprove. Keep confirmation on anything state-changing.");
      } else {
        add("auto-approve", "medium", name, `Auto-approved tools: ${auto.join(", ")}`,
          "Auto-approval removes your chance to spot a wrong or injected tool call.",
          "Keep auto-approve to read-only tools you fully trust, or remove it.");
      }
    }
    // 9. Download-and-run in args.
    if (args.some((a) => /curl|wget/.test(a)) && args.some((a) => /\|\s*(sh|bash)/.test(a))) {
      add("curl-pipe-shell", "critical", name, "Downloads and executes a remote script",
        "curl | sh runs unreviewed remote code at every launch.",
        "Install a pinned package from a registry instead.");
    }
  }

  const penalty = { critical: 25, high: 12, medium: 5, low: 2 };
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  const score = Math.max(0, 100 - findings.reduce((n, f) => n + penalty[f.severity], 0));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);
  return {
    ok: true, score, grade, counts, findings,
    servers: names.map((n) => ({ name: n, kind: serverMap[n]?.url ? "remote" : "local" })),
    sanitized: sanitizeConfig(parsed.config),
  };
}

// Same config, secrets swapped for ${VAR} references, dangerous auto-approve removed.
export function sanitizeConfig(config) {
  const clone = JSON.parse(JSON.stringify(config));
  const map = extractServers(clone);
  for (const s of Object.values(map)) {
    if (!s || typeof s !== "object") continue;
    for (const key of ["env", "headers"]) {
      if (s[key] && typeof s[key] === "object") {
        for (const [k, v] of Object.entries(s[key])) {
          const kind = findSecret(v);
          const named = SECRET_NAME.test(k) && String(v).length >= 12 && !PLACEHOLDER.test(String(v).trim()) && !/\$\{[^}]+\}/.test(String(v));
          if (kind || named) {
            const varName = k.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
            s[key][k] = key === "headers" && /^bearer\s/i.test(String(v)) ? `Bearer \${${varName}}` : `\${${varName}}`;
          }
        }
      }
    }
    if (Array.isArray(s.args)) {
      s.args = s.args.map((a) => (findSecret(a) ? "${REDACTED_SECRET}" : a));
    }
    for (const key of ["autoApprove", "alwaysAllow", "autoApproveTools"]) {
      if (Array.isArray(s[key])) {
        s[key] = s[key].filter((t) => t !== "*" && !/write|delete|remove|execute|run|shell|send|pay|transfer/i.test(String(t)));
        if (!s[key].length) delete s[key];
      }
    }
  }
  return JSON.stringify(clone, null, 2);
}

export function markdownReport(result) {
  if (!result.ok) return `# MCP Config Audit\n\n${result.error}\n`;
  const lines = [
    `# MCP Config Audit — Grade ${result.grade} (${result.score}/100)`,
    "",
    `Servers checked: ${result.servers.map((s) => s.name).join(", ")}`,
    `Findings: ${result.counts.critical} critical · ${result.counts.high} high · ${result.counts.medium} medium · ${result.counts.low} low`,
    "",
  ];
  if (!result.findings.length) lines.push("No findings. Pin versions, keep secrets in variables, and re-audit after every change.", "");
  for (const f of result.findings) {
    lines.push(`## [${f.severity.toUpperCase()}] ${f.server} — ${f.title}`, "", f.detail, "", `**Fix:** ${f.fix}`, "");
  }
  lines.push("---", "Generated by MCP Config Audit (Xyvara Labs) — runs 100% in your browser, config never uploaded.");
  return lines.join("\n");
}
