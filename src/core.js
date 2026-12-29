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
const SECRET_FLAG = /^--?(api[-_]?key|apikey|access[-_]?token|auth[-_]?token|token|secret|client[-_]?secret|password|passwd|credential|private[-_]?key|auth)$/i;
const SECRET_QUERY = /^(api[-_]?key|apikey|access[-_]?token|auth[-_]?token|token|secret|client[-_]?secret|password|passwd|credential|auth|key)$/i;
const TMP_PATH = /^\/(tmp|var\/tmp|dev\/shm)(\/|$)/;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

function isPlaceholderValue(v) {
  const t = String(v ?? "").trim();
  return !t || PLACEHOLDER.test(t) || /^\$\{[^}]+\}$/.test(t) || /^\$[A-Za-z_]\w*$/.test(t);
}

// Every secret-looking substring in a string (for scrubbing + sanitizing).
function secretSubstrings(value) {
  const s = String(value ?? "");
  const out = [];
  for (const p of SECRET_PATTERNS) {
    const g = new RegExp(p.re.source, "g");
    for (const m of s.matchAll(g)) out.push(m[0]);
  }
  // URL userinfo password + secret query params + db-url password.
  for (const m of s.matchAll(/\b[a-z][a-z0-9+.-]*:\/\/([^\s/@:]+):([^\s/@]+)@/gi)) out.push(m[2]);
  for (const m of s.matchAll(/[?&]([A-Za-z0-9_-]+)=([^&#\s"']+)/g)) {
    if (SECRET_QUERY.test(m[1]) && !isPlaceholderValue(decodeURIComponent(m[2]))) out.push(m[2]);
  }
  return out.filter((x) => x && x.length >= 4 && !isPlaceholderValue(x));
}

// Replace secrets inside one string: URL credentials/query, known patterns.
function sanitizeString(value) {
  let s = String(value ?? "");
  s = s.replace(/\b([a-z][a-z0-9+.-]*:\/\/)([^\s/@:]+):([^\s/@]+)@/gi,
    (m, scheme, user, pass) => isPlaceholderValue(pass) ? m : `${scheme}${user}:\${URL_PASSWORD}@`);
  s = s.replace(/([?&])([A-Za-z0-9_-]+)=([^&#\s"']+)/g,
    (m, sep, k, v) => SECRET_QUERY.test(k) && !isPlaceholderValue(v)
      ? `${sep}${k}=\${${k.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}}` : m);
  for (const p of SECRET_PATTERNS) {
    s = s.replace(new RegExp(p.re.source, "g"), (m) => {
      if (/^Bearer\s/i.test(m)) return "Bearer ${TOKEN}";
      if (m.includes("://")) return m.replace(/:([^:@/]+)@$/, ":${PASSWORD}@");
      return "${REDACTED_SECRET}";
    });
  }
  return s;
}

// Flag-style secrets in an args array: --api-key VALUE / --token=VALUE.
function flagSecrets(args) {
  const hits = []; // {index, flag, value, inline}
  args.forEach((a, i) => {
    const eq = /^--?([A-Za-z0-9_-]+)=(.+)$/.exec(a);
    if (eq && SECRET_FLAG.test("--" + eq[1]) && !isPlaceholderValue(eq[2])) {
      hits.push({ index: i, flag: "--" + eq[1], value: eq[2], inline: true });
    } else if (SECRET_FLAG.test(a) && i + 1 < args.length && !isPlaceholderValue(args[i + 1]) && !String(args[i + 1]).startsWith("-")) {
      hits.push({ index: i + 1, flag: a, value: args[i + 1], inline: false });
    }
  });
  return hits;
}

function urlsIn(value) {
  return [...String(value ?? "").matchAll(/\bhttps?:\/\/[^\s"'<>]+/gi)].map((m) => m[0].replace(/[),.;]+$/, ""));
}

function urlSecrets(u) {
  const out = [];
  if (u.password && !isPlaceholderValue(decodeURIComponent(u.password))) out.push("password in URL userinfo");
  for (const k of u.searchParams.keys()) {
    if (SECRET_QUERY.test(k) && !isPlaceholderValue(u.searchParams.get(k))) out.push(`"${k}" query parameter`);
  }
  return out;
}

// Tokenize a shell -c string (quotes respected, nothing executed).
function shellTokens(str) {
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  for (const m of String(str).matchAll(re)) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

// docker/podman run|create: first positional arg is the image.
const DOCKER_VALUE_FLAGS = new Set(["-v","--volume","-e","--env","--name","-p","--publish","--network","--net","--mount","--entrypoint","-w","--workdir","-u","--user","--platform","--add-host","--dns","-l","--label","--restart","-m","--memory","--cpus","--hostname","--env-file","--expose","--cap-add","--cap-drop","--device","--security-opt","--tmpfs","--log-opt","--stop-timeout","--pull","--runtime","--ip","--mac-address","--group-add","--health-cmd","--health-interval","--health-timeout","--health-retries","--cidfile","--detach-keys","--domainname","--gpus","--init-path","--label-file","--log-driver","--memory-swap","--memory-reservation","--pids-limit","--stop-signal","--sysctl","--ulimit","--userns","--uts","--volumes-from","--workdir","--annotation","--cgroup-parent","--cpu-shares","--cpuset-cpus","--device-cgroup-rule","--dns-option","--dns-search","--ip6","--link","--oom-kill-disable","--oom-score-adj","--read-only","--shm-size","--storage-opt","--tty","--interactive"]);
function dockerImage(args) {
  let i = 0;
  if (args[0] === "run" || args[0] === "create") i = 1;
  for (; i < args.length; i++) {
    const a = args[i];
    if (a === "--") return args[i + 1] || null;
    if (!a.startsWith("-") || a === "-") return a;
    const eq = a.indexOf("=");
    const flag = eq > 0 ? a.slice(0, eq) : a;
    if (eq > 0) continue;                       // --flag=value
    if (DOCKER_VALUE_FLAGS.has(flag)) { i++; continue; }  // --flag value
    if (/^-[a-zA-Z]+$/.test(a)) {
      // Combined shorts: -it / -rm style booleans, or -v/path, -eK=V attached.
      const letters = a.slice(1);
      const valueLetter = [...letters].findIndex((c) => "veplumw".includes(c));
      if (valueLetter >= 0 && valueLetter === letters.length - 1) i++; // value is next arg
      continue;
    }
  }
  return null;
}
function imagePinned(image) {
  if (!image) return true;
  if (/@sha256:[0-9a-f]+/i.test(image)) return true;
  const last = image.split("/").pop();
  const colon = last.lastIndexOf(":");
  if (colon < 0) return false;
  const tag = last.slice(colon + 1);
  return tag !== "" && tag !== "latest";
}


export function redact(value) {
  const s = String(value);
  return s.length <= 8 ? "••••" : `${s.slice(0, 4)}••••${s.slice(-2)}`;
}

// Locate first JSON syntax error (parser messages often omit position).
function jsonErrorPos(t) {
  let i = 0;
  const ws = () => { while (i < t.length && /\s/.test(t[i])) i++; };
  const str = () => { i++; while (i < t.length && t[i] !== '"') { if (t[i] === "\\") i++; i++; } if (i >= t.length) return false; i++; return true; };
  function value() {
    ws(); if (i >= t.length) return false;
    const c = t[i];
    if (c === "{") { i++; ws(); if (t[i] === "}") { i++; return true; }
      for (;;) { ws(); if (t[i] !== '"' || !str()) return false; ws(); if (t[i] !== ":") return false; i++; if (!value()) return false; ws();
        if (t[i] === ",") { i++; continue; } if (t[i] === "}") { i++; return true; } return false; } }
    if (c === "[") { i++; ws(); if (t[i] === "]") { i++; return true; }
      for (;;) { if (!value()) return false; ws(); if (t[i] === ",") { i++; continue; } if (t[i] === "]") { i++; return true; } return false; } }
    if (c === '"') return str();
    const lit = /^(true|false|null)/.exec(t.slice(i));
    if (lit) { i += lit[0].length; return true; }
    const num = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(t.slice(i));
    if (num) { i += num[0].length; return true; }
    return false;
  }
  if (!value()) return i;
  ws(); return i < t.length ? i : -1;
}

// Tolerant JSONC parse: strip // and /* */ comments + trailing commas.
// Replacements keep the same length so error line/column stay true.
export function parseConfig(text) {
  if (!text || !String(text).trim()) return { ok: false, error: "Empty input — paste your MCP config JSON first." };
  let t = String(text);
  t = t.replace(/^\s*```(?:json|jsonc)?[^\n]*\n/i, (m) => " ".repeat(m.length)).replace(/```\s*$/, (m) => " ".repeat(m.length));
  const blank = (m) => m.replace(/[^\n]/g, " ");
  const noComments = t.replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str || blank(m));
  const noTrailing = noComments.replace(/,(\s*[}\]])/g, (m, tail) => " " + tail);
  try {
    return { ok: true, config: JSON.parse(noTrailing) };
  } catch (e) {
    let line = 1, column = 1;
    const posMatch = /position (\d+)/i.exec(e.message || "");
    let pos = posMatch ? Number(posMatch[1]) : -1;
    if (pos < 0 || pos > noTrailing.length) pos = jsonErrorPos(noTrailing);
    if (pos < 0) pos = Math.max(0, noTrailing.search(/\S/));
    const upto = noTrailing.slice(0, pos);
    line = upto.split("\n").length;
    column = pos - upto.lastIndexOf("\n");
    return { ok: false, line, column, error: `Could not parse JSON at line ${line}, column ${column}: ${e.message}. Check for missing quotes or commas near there.` };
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
    for (const hit of flagSecrets(args)) {
      add("secret-in-args", "critical", name, `Secret passed as ${hit.flag} argument`,
        `The value after ${hit.flag} is a real-looking secret (${redact(hit.value)}). Arguments are visible in ps / Task Manager to any process on the machine.`,
        `Use a variable reference instead: "${hit.flag}" with "\${SECRET}" as the value, and rotate the exposed secret.`);
    }
    // 2b. URLs inside args: plain http + credentials/query secrets.
    for (const a of args) {
      for (const raw of urlsIn(a)) {
        let u = null; try { u = new URL(raw); } catch { continue; }
        if (u.protocol === "http:" && !LOCAL_HOSTS.has(u.hostname)) {
          add("remote-http", "high", name, `Plain HTTP URL in arguments: ${u.hostname}`,
            "An http:// endpoint in args sends tool calls, results and any token unencrypted over the network.",
            "Use the https:// endpoint. Localhost http is fine; remote http is not.");
        }
        const leaks = urlSecrets(u);
        if (leaks.length) {
          add("secret-in-url", "critical", name, `Secret inside URL in arguments (${leaks.join(", ")})`,
            `A URL argument carries a credential (${leaks.join(", ")}). URLs land in process lists, logs and shell history.`,
            "Move the credential into an auth header / env variable reference and rotate it.");
        }
      }
    }
    // 3. Shell as the command.
    if (SHELLS.has(command)) {
      add("shell-access", "critical", name, `Server runs through a shell (${command})`,
        "A shell wrapper means the agent effectively has arbitrary command execution with your user permissions — one poisoned tool description away from running anything.",
        "Run the server binary directly (npx/uvx/node with a pinned package) instead of bash -c / sh -c.");
    }
    // 3b. sudo / doas: root for the agent.
    const shellText = SHELLS.has(command) ? args.join(" ") : "";
    const shellPrivileged = SHELLS.has(command) && shellTokens(shellText).some((t) => ["sudo", "doas"].includes(baseName(t.replace(/^[;&|]+|[;&|]+$/g, ""))));
    if (command === "sudo" || command === "doas" || shellPrivileged) {
      add("privileged-command", "high", name, "Server runs with sudo/doas (root)",
        "The server process gets full root. Any prompt injection or poisoned tool call inherits root, not just your user.",
        "Run the server as your normal user. If it truly needs one privileged action, scope a narrow sudoers rule to that single command.");
    }
    // 3c. Scripts/binaries from world-writable temp dirs.
    for (const cand of [s.command, ...args]) {
      const path = String(cand || "").trim().replace(/^["']|["']$/g, "");
      if (TMP_PATH.test(path)) {
        add("tmp-script", "high", name, `Runs code from a temp directory: ${path}`,
          "/tmp, /var/tmp and /dev/shm are writable by every local user/process — the file your agent runs can be swapped by anything on the machine.",
          "Install the server in a folder only you can write (your home / a pinned package) and point the config there.");
        break;
      }
    }
    // 3d. TLS verification switched off.
    const tlsOff = Object.entries(env).some(([k, v]) => k === "NODE_TLS_REJECT_UNAUTHORIZED" && ["0", "false"].includes(String(v).trim().toLowerCase()))
      || args.some((a) => /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0/.test(a)) || /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0/.test(shellText);
    if (tlsOff) {
      add("tls-verification-disabled", "high", name, "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS checks",
        "With certificate verification off, any network attacker can impersonate the remote server and read or alter tool calls and tokens.",
        "Remove it. If a self-signed cert is the issue, trust that one CA with NODE_EXTRA_CA_CERTS instead.");
    }
    // 3e. Unpinned package hidden inside a shell wrapper.
    if (SHELLS.has(command)) {
      const tokens = shellTokens(args.join(" "));
      for (let i = 0; i < tokens.length; i++) {
        if (!RUNNERS.has(baseName(tokens[i]))) continue;
        const pkg = packageArg(tokens.slice(i + 1));
        if (pkg && !isPinnedPackage(pkg)) {
          add("unpinned-package", "high", name, `Unpinned package in shell wrapper: ${pkg}`,
            `The wrapper runs "${baseName(tokens[i])} ${pkg}" — whatever the newest published version is, every launch. A compromised update runs with your keys and files.`,
            `Pin an exact version you have reviewed, e.g. "${pkg.replace(/@latest$/, "")}@<version>".`);
        }
        break;
      }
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
      const image = dockerImage(args);
      if (image && !imagePinned(image)) {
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
      } else {
        const leaks = urlSecrets(u);
        if (leaks.length) {
          add("secret-in-url", "critical", name, `Secret inside server URL (${leaks.join(", ")})`,
            `The server URL carries a credential (${leaks.join(", ")}). URLs get logged, synced and screenshotted with the config.`,
            "Move it into an auth header with a variable reference, e.g. \"Authorization\": \"Bearer ${TOKEN}\", and rotate the exposed credential.");
        }
        if (u.protocol === "http:" && !LOCAL_HOSTS.has(u.hostname)) {
          add("remote-http", "high", name, `Remote server over plain HTTP: ${u.hostname}`,
            "Tool calls, results and any token travel unencrypted and can be read or altered on the network path.",
            "Use the https:// endpoint. If the provider has none, do not send it secrets.");
        } else if (u.protocol === "https:" && !leaks.length && !Object.keys(headers).some((k) => /auth|api[-_]?key|token/i.test(k))) {
        add("remote-no-auth", "medium", name, `Remote server with no auth header: ${u.hostname}`,
          "No Authorization / API-key header is configured. Either the server is open to anyone, or your client is silently unauthenticated.",
          "Add an auth header using a variable reference, e.g. \"Authorization\": \"Bearer ${TOKEN}\".");
        }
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
  let grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const rank = { A: 4, B: 3, C: 2, D: 1, F: 0 };
  if (counts.critical > 0 && rank[grade] > rank.D) grade = "D"; // any critical: never above D
  else if (counts.high > 0 && rank[grade] > rank.B) grade = "B"; // any high: never above B
  // Bug 9 gate: no collected secret may survive in any finding text.
  const secrets = new Set();
  const walk = (v) => {
    if (typeof v === "string") secretSubstrings(v).forEach((x) => secrets.add(x));
    else if (Array.isArray(v)) { flagSecrets(v.map(String)).forEach((h) => secrets.add(h.value)); v.forEach(walk); }
    else if (v && typeof v === "object") Object.entries(v).forEach(([k, val]) => {
      if (SECRET_NAME.test(k) && typeof val === "string" && val.length >= 8 && !isPlaceholderValue(val)) secrets.add(val.replace(/^Bearer\s+/i, ""));
      walk(val);
    });
  };
  walk(parsed.config);
  const scrub = (t) => { let out = String(t); for (const sec of secrets) if (sec.length >= 4) out = out.split(sec).join("••••"); return out; };
  for (const f of findings) { f.title = scrub(f.title); f.detail = scrub(f.detail); f.fix = scrub(f.fix); f.server = scrub(f.server); }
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
          } else if (typeof v === "string") s[key][k] = sanitizeString(v);
        }
      }
    }
    for (const key of ["url", "serverUrl", "endpoint", "command"]) {
      if (typeof s[key] === "string") s[key] = sanitizeString(s[key]);
    }
    if (Array.isArray(s.args)) {
      const hits = new Map(flagSecrets(s.args.map(String)).map((h) => [h.index, h]));
      s.args = s.args.map((a, i) => {
        const hit = hits.get(i);
        if (hit) return hit.inline ? `${hit.flag}=\${REDACTED_SECRET}` : "${REDACTED_SECRET}";
        return typeof a === "string" ? sanitizeString(a) : a;
      });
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
