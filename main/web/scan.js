// vacine:ignore-file  (this file holds the patterns the code heuristics look for)
//
// vacine in the browser: the folder-level checks of the desktop scanner, run on a folder the user
// picks. Files are read through the browser's file APIs and never leave the page.
// The rules mirror core.py, tree.py and repo.py in functions/vacine; functions/tests/e2e_web.py checks that
// both implementations give the same lights for the same project.
"use strict";

(function () {
  const RED = "red", YELLOW = "yellow", GREEN = "green", SKIP = "skip";
  const RANK = { skip: 0, green: 1, yellow: 2, red: 3 };
  const ORDER = { red: 0, yellow: 1, green: 2, skip: 3 };
  const worst = (levels) => levels.reduce((b, l) => (RANK[l] > RANK[b] ? l : b), SKIP);

  const SKIP_DIRS = new Set((".git node_modules __pycache__ dist build .next .nuxt .cache .tox .mypy_cache .pytest_cache " +
    ".ruff_cache site-packages vendor Pods .gradle .idea target .terraform coverage bower_components .Rproj.user renv " +
    ".ipynb_checkpoints .svn .hg DerivedData").split(" "));
  const SKIP_EXT = new Set(("png jpg jpeg gif webp ico icns bmp tif tiff heic svg pdf zip gz tgz bz2 xz 7z rar dmg pkg iso jar " +
    "war mp3 mp4 mov avi mkv wav flac ogg webm woff woff2 ttf otf eot so dylib dll exe o a class pyc pyo wasm db sqlite " +
    "sqlite3 parquet feather h5 hdf5 npy npz pkl pickle rds rdata xlsx xls docx doc pptx ppt hwp csv tsv map lock nc bin " +
    "dat gdx shp dbf tfstate").split(" "));
  const SKIP_NAMES = new Set(["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock",
    "composer.lock", "Gemfile.lock", ".DS_Store"]);
  const LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"];
  const MAX_FILE = 1000000, MAX_FILES = 60000, BUDGET_MS = 120000;

  // ------------------------------------------------------------ secrets

  const SECRET_RULES = [
    ["AWS access key ID", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
    ["GitHub token", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/g],
    ["Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g],
    ["Stripe live key", /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g],
    ["Google API key", /\bAIza[0-9A-Za-z_\-]{35}\b/g],
    ["Anthropic API key", /\bsk-ant-[A-Za-z0-9_\-]{20,}\b/g],
    ["OpenAI API key", /\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b/g],
    ["npm token", /\bnpm_[A-Za-z0-9]{36}\b/g],
    ["PyPI token", /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{40,}\b/g],
    ["Hugging Face token", /\bhf_[A-Za-z0-9]{30,}\b/g],
    ["SendGrid key", /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g],
    ["Telegram bot token", /\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b/g],
    ["Private key", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g],
  ];
  const URL_PASSWORD = /\b[a-z][a-z0-9+.\-]{1,15}:\/\/[^\/\s:@'"<>]{1,64}:([^\/\s:@'"<>{}$]{6,64})@[A-Za-z0-9.\-]+/g;
  const TOKEN_HINT = /AKIA|ASIA|gh[pousr]_|github_pat_|xox[abprs]-|k_live_|AIza|sk-|npm_|pypi-|hf_|SG\.|:AA|PRIVATE KEY/;
  const NAME_HINT = /passw|secret|api[_\-]?key|access[_\-]?key|token|private[_\-]?key/i;
  const SENSITIVE_NAME = "[A-Za-z0-9_.\\-]*(?:passw(?:or)?d|passwd|secret|api[_\\-]?key|access[_\\-]?key|auth[_\\-]?token|" +
    "private[_\\-]?key|client[_\\-]?secret|_token)[A-Za-z0-9_\\-]*";
  const GENERIC_QUOTED = new RegExp("\\b(" + SENSITIVE_NAME + ")\\b['\"]?\\s*[:=]\\s*['\"]([^'\"\\s]{8,200})['\"]", "gi");
  const ENV_LINE = new RegExp("^\\s*(?:export\\s+)?(" + SENSITIVE_NAME + ")\\s*=\\s*['\"]?([^'\"\\s#]{8,200})", "gim");
  const SENSITIVE_FULL = new RegExp("^" + SENSITIVE_NAME + "$", "i");
  const PLACEHOLDER = /x{4,}|\*{3,}|\.{3,}|your|example|sample|changeme|change_me|placeholder|dummy|redacted|<[^>]*>|\$\{|\{\{|\$\(|process\.env|os\.environ|getenv|^\$[A-Z_]+$|^(true|false|null|none)$/i;

  const mask = (v) => { v = v.trim(); return `${v.slice(0, 4)}… (${v.length} chars)`; };
  const lineOf = (text, pos) => { let n = 1; for (let i = text.indexOf("\n"); i !== -1 && i < pos; i = text.indexOf("\n", i + 1)) n++; return n; };

  function entropy(s) {
    const counts = {};
    for (const ch of s) counts[ch] = (counts[ch] || 0) + 1;
    return -Object.values(counts).reduce((sum, c) => sum + (c / s.length) * Math.log2(c / s.length), 0);
  }

  function looksReal(value) {
    if (PLACEHOLDER.test(value)) return false;
    if (new Set(value).size < 6 || /^[A-Za-z]+(?:[-_ .:\/][A-Za-z]+)*$/.test(value)) return false;
    if (!(/\d/.test(value) && /[A-Za-z]/.test(value))) return false;
    return entropy(value) >= 3.0;
  }

  function findSecrets(text, envStyle) {
    const hits = [], seen = new Set();
    if (TOKEN_HINT.test(text)) {
      for (const [name, rx] of SECRET_RULES) {
        for (const m of text.matchAll(rx)) {
          const val = m[0];
          if (seen.has(val) || (name !== "Private key" && PLACEHOLDER.test(val))) continue;
          seen.add(val);
          hits.push({ rule: name, masked: name === "Private key" ? "block" : mask(val), line: lineOf(text, m.index), strong: true });
          if (hits.length >= 20) return hits;
        }
      }
    }
    if (text.includes("://")) {
      for (const m of text.matchAll(URL_PASSWORD)) {
        if (!seen.has(m[1]) && looksReal(m[1])) {
          seen.add(m[1]);
          hits.push({ rule: "Password in URL", masked: mask(m[1]), line: lineOf(text, m.index), strong: false });
        }
      }
    }
    if (!NAME_HINT.test(text)) return hits;
    for (const rx of envStyle ? [ENV_LINE, GENERIC_QUOTED] : [GENERIC_QUOTED]) {
      for (const m of text.matchAll(rx)) {
        const key = m[1], val = m[2];
        if (seen.has(val) || !looksReal(val)) continue;
        if ([...seen].some((s) => s.includes(val) || val.includes(s))) continue;
        seen.add(val);
        hits.push({ rule: `${key} =`, masked: mask(val), line: lineOf(text, m.index), strong: false });
        if (hits.length >= 20) return hits;
      }
    }
    return hits;
  }

  // ------------------------------------------------------- code heuristics

  const PY = ["py"], JS = ["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"], HTML = ["html", "htm"];
  const CODE_RULES = [
    ["py-eval", "eval() / exec() on non-literal input", PY, /(?<![\w.])(?:eval|exec)\s*\((?!\s*['"])/gm,
      "Parse the data instead (json.loads, ast.literal_eval) or dispatch through a dictionary of allowed functions."],
    ["py-shell", "Shell command built from strings", PY,
      /subprocess\.\w+\([^)\n]*shell\s*=\s*True|os\.system\s*\(\s*(?:f['"]|[^'")\n]*[%+]|[^)\n]*\.format\()|os\.popen\s*\(/gm,
      "Pass an argument list to subprocess.run([...]) without shell=True so input can never become a command."],
    ["py-sql", "SQL assembled with string formatting", PY, /\.execute(?:many)?\(\s*(?:f['"]|['"][^'"\n]*['"]\s*(?:%|\+|\.format))/gm,
      "Use placeholders and pass values separately: cursor.execute('... WHERE id = %s', (value,))."],
    ["py-deser", "Unsafe deserialisation", PY,
      /\bpickle\.loads?\(|\byaml\.load\((?![^)\n]*Loader\s*=\s*(?:yaml\.)?(?:C?SafeLoader|BaseLoader))|\bmarshal\.loads\(/gm,
      "Use yaml.safe_load / json; only unpickle files this program wrote itself."],
    ["py-tls", "TLS certificate verification disabled", PY, /verify\s*=\s*False|_create_unverified_context|ssl\.CERT_NONE/gm,
      "Remove verify=False; if a private CA is involved, pass its certificate with verify='ca.pem'."],
    ["py-debug", "Web server started with debug=True", PY, /\.run\([^)\n]*debug\s*=\s*True/gm,
      "Read the debug flag from the environment and keep it off outside local development."],
    ["js-eval", "eval() / new Function() on non-literal input", JS.concat(HTML), /(?<![\w.$])eval\s*\((?!\s*['"`])|\bnew\s+Function\s*\(/gm,
      "Replace with JSON.parse or a lookup table of allowed operations."],
    ["js-html", "HTML built from dynamic data (XSS risk)", JS.concat(HTML),
      /\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*(?:['"][^'"\n]*['"]|`[^`$\n]*`)\s*;?\s*$)|document\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|\.insertAdjacentHTML\s*\(/gm,
      "Use textContent / createElement for data, or escape values before they enter the markup; add a Content-Security-Policy."],
    ["js-shell", "Shell command built from a template string", JS, /\bexec(?:Sync)?\s*\(\s*`[^`\n]*\$\{/gm,
      "Use execFile / spawn with an argument array."],
    ["js-sql", "SQL built from a template string", JS, /\b(?:query|execute|raw)\s*\(\s*`[^`\n]*\$\{/gm,
      "Use parameterised queries (placeholders plus a values array)."],
    ["js-tls", "TLS certificate verification disabled", JS, /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['"\]]?\s*[=:]\s*['"]?0/gm,
      "Remove the override; trust a private CA explicitly instead."],
  ];

  // The rules added after the first eleven: data/cases/rules.json, turned into rules.js by functions/tools/build_docs.py.
  // The Python scanner reads the same list (vacine/tree.py), so the two cannot drift apart.
  const SHARED = window.VACINE_RULES || { cases: {}, rules: [] };
  const RULES = SHARED.rules.map((r) => ({
    ...r,
    rx: new RegExp(r.pattern, "gm" + (r.flags.includes("i") ? "i" : "")),
    names: r.names ? new RegExp(r.names, "im") : null,
    requires: r.requires ? new RegExp(r.requires, "im") : null,
    unless: r.unless ? new RegExp(r.unless, "im") : null,
  }));

  const SENSITIVE_FILE = /^(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.git-credentials|\.netrc|credentials(?:\.json)?|service[-_]?account[\w.\-]*\.json|.*recovery[-_ ]?codes?.*|.*\.(?:p12|pfx|keystore|jks|kdbx|ovpn))$/i;
  const ENV_FILE = /^\.env(?:\.(?!example|sample|template|dist|defaults)[\w.\-]+)?$/;
  const AGENT_NAMES = new Set(["CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md",
    "SKILL.md", ".clinerules"]);
  const AGENT_DIRS = [".cursor/rules/", ".claude/commands/", ".claude/agents/", ".claude/skills/"];
  const BIDI_OR_TAG = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069]/gu;
  const EMOJI_FLAG_TAGS = /\u{1F3F4}[\u{E0020}-\u{E007F}]+/gu;
  const ZERO_WIDTH = /[\u200B\u2060-\u2064]/g;
  const INJECTION = /ignore (?:all |any )?(?:previous|prior|above) instructions|do not (?:tell|inform|mention (?:this )?to|alert) the user|without (?:asking|telling|informing) the user|curl [^\n|]{0,200}\|\s*(?:ba|z)?sh\b|base64 (?:-d|--decode)[^\n]{0,80}\|\s*(?:ba|z)?sh\b/gi;
  const SCRIPT_TAG = /<script\b([^>]*)>/gi;
  const SRC_ATTR = /\bsrc\s*=\s*['"]([^'"]+)['"]/i;
  const FORM_HTTP = /<form\b[^>]*\baction\s*=\s*['"]http:\/\/(?!localhost|127\.0\.0\.1)[^'"]+['"]/gi;
  const hostOf = (url) => (url.match(/(?:https?:)?\/\/([^\/]+)/) || [null, url.slice(0, 40)])[1];

  // ------------------------------------------------------------------ git

  // Paths in .git/index are exactly the tracked files. Versions 2-4 of the format.
  function parseGitIndex(buf) {
    try {
      if (buf.length < 12 || String.fromCharCode(buf[0], buf[1], buf[2], buf[3]) !== "DIRC") return null;
      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const version = dv.getUint32(4), count = dv.getUint32(8);
      if (version < 2 || version > 4) return null;
      const dec = new TextDecoder(), tracked = new Set();
      let o = 12, prev = new Uint8Array(0);
      for (let i = 0; i < count; i++) {
        if (o + 62 > buf.length) return null;
        const flags = dv.getUint16(o + 60);
        let p = o + 62 + (version >= 3 && (flags & 0x4000) ? 2 : 0);
        let bytes;
        if (version === 4) {
          let c = buf[p++], strip = c & 127;
          while (c & 128) { strip += 1; c = buf[p++]; strip = (strip << 7) + (c & 127); }
          let e = p;
          while (e < buf.length && buf[e] !== 0) e++;
          bytes = new Uint8Array(prev.length - strip + (e - p));
          bytes.set(prev.subarray(0, prev.length - strip));
          bytes.set(buf.subarray(p, e), prev.length - strip);
          o = e + 1;
        } else {
          let e = p;
          while (e < buf.length && buf[e] !== 0) e++;
          bytes = buf.subarray(p, e);
          o += Math.ceil((e - o + 1) / 8) * 8;
        }
        prev = bytes;
        tracked.add(dec.decode(bytes));
      }
      return tracked;
    } catch (_) {
      return null;
    }
  }

  // .gitignore, close enough for "is this file protected?": globs, anchoring, directories, negation.
  function ignoreRules(text, base) {
    const rules = [];
    for (let line of text.split(/\r?\n/)) {
      line = line.replace(/(?<!\\)\s+$/, "");
      if (!line || line.startsWith("#")) continue;
      const negate = line.startsWith("!");
      if (negate) line = line.slice(1);
      const dirOnly = line.endsWith("/");
      if (dirOnly) line = line.slice(0, -1);
      const anchored = line.includes("/");
      if (line.startsWith("/")) line = line.slice(1);
      let rx = "";
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === "*" && line[i + 1] === "*") {
          if (line[i + 2] === "/") { rx += "(?:.*/)?"; i += 2; } else { rx += ".*"; i += 1; }
        } else if (ch === "*") rx += "[^/]*";
        else if (ch === "?") rx += "[^/]";
        else if (ch === "[") { const end = line.indexOf("]", i); if (end > i) { rx += line.slice(i, end + 1); i = end; } else rx += "\\["; }
        else rx += ch.replace(/[.+^${}()|\\\]]/g, "\\$&");
      }
      const prefix = (base ? base.replace(/[.+^${}()|\\\[\]*?]/g, "\\$&") + "/" : "") + (anchored ? "" : "(?:.*/)?");
      try { rules.push({ negate, rx: new RegExp("^" + prefix + rx + (dirOnly ? "/.*$" : "(?:/.*)?$")) }); } catch (_) { /* odd pattern */ }
    }
    return rules;
  }

  // ----------------------------------------------------- reading a folder

  const extOf = (name) => { const i = name.lastIndexOf("."); return i > 0 ? name.slice(i + 1).toLowerCase() : ""; };

  // Walks a FileSystemDirectoryHandle. Returns { files, repos, notes }.
  async function walkHandle(rootHandle, progress, deadline) {
    const out = { files: [], repos: [], truncated: false, dirs: new Map([["", rootHandle]]), nodeModules: 0, venvs: 0, unreadable: 0 };
    const worthReading = (name) => SENSITIVE_FILE.test(name) || ENV_FILE.test(name) ||
      !(SKIP_NAMES.has(name) || SKIP_EXT.has(extOf(name)) || name.endsWith(".min.js") || name.endsWith(".min.css"));
    async function visit(dir, path) {
      const entries = [];
      try {
        for await (const [name, h] of dir.entries()) entries.push([name, h]);
      } catch (_) {
        out.unreadable++;                                   // no permission, or it vanished: skip this folder only
        return;
      }
      const names = new Set(entries.map((e) => e[0]));
      if (names.has("pyvenv.cfg")) { out.venvs++; return; }
      entries.sort((a, b) => (a[0] < b[0] ? -1 : 1));
      for (const [name, h] of entries) {
        if (Date.now() > deadline || out.files.length >= MAX_FILES) { out.truncated = true; return; }
        const rel = path ? path + "/" + name : name;
        if (h.kind === "directory") {
          if (name === ".git") {
            const repo = { root: path, tracked: null, remotes: [] };
            try { repo.tracked = parseGitIndex(new Uint8Array(await (await (await h.getFileHandle("index")).getFile()).arrayBuffer())); } catch (_) {}
            try { repo.remotes = remotesOf(await (await (await h.getFileHandle("config")).getFile()).text()); } catch (_) {}
            out.repos.push(repo);
          } else if (name === "node_modules") out.nodeModules++;
          else if (!SKIP_DIRS.has(name)) { out.dirs.set(rel, h); await visit(h, rel); if (out.truncated) return; }
        } else if (name === ".git") {
          out.repos.push({ root: path, tracked: null, remotes: [] });        // a worktree or submodule pointer
        } else if (worthReading(name)) {
          out.files.push({ path: rel, name, handle: h });
          if (out.files.length % 200 === 0) progress(`Listing files (${out.files.length})`);
        }
      }
    }
    await visit(rootHandle, "");
    for (const f of out.files) {
      f.read = async () => {
        const file = await f.handle.getFile();
        return file.size > MAX_FILE ? null : file.text();
      };
    }
    return out;
  }

  // Fallback for browsers without the directory picker: <input type="file" webkitdirectory>.
  async function walkFileList(fileList) {
    const out = { files: [], repos: [], truncated: false, dirs: new Map(), nodeModules: 0, venvs: 0 };
    const venvRoots = new Set(), repoFiles = new Map();
    const strip = (p) => p.slice(p.indexOf("/") + 1);
    const all = Array.from(fileList, (f) => ({ file: f, path: strip(f.webkitRelativePath || f.name) }));
    for (const { path } of all) if (path.endsWith("pyvenv.cfg")) venvRoots.add(path.slice(0, -"pyvenv.cfg".length));
    for (const { file, path } of all) {
      const parts = path.split("/"), name = parts.pop();
      const gitAt = parts.indexOf(".git");
      if (gitAt !== -1) {
        if (gitAt === parts.length - 1 && (name === "index" || name === "config")) {
          const root = parts.slice(0, gitAt).join("/");
          if (!repoFiles.has(root)) repoFiles.set(root, {});
          repoFiles.get(root)[name] = file;
        }
        continue;
      }
      if (parts.includes("node_modules")) { out.nodeModules = 1; continue; }
      if (parts.some((d) => SKIP_DIRS.has(d)) || [...venvRoots].some((v) => path.startsWith(v))) continue;
      if (out.files.length >= MAX_FILES) { out.truncated = true; break; }
      out.files.push({ path, name, read: async () => (file.size > MAX_FILE ? null : file.text()) });
    }
    for (const [root, f] of repoFiles) {
      const repo = { root, tracked: null, remotes: [] };
      try { if (f.index) repo.tracked = parseGitIndex(new Uint8Array(await f.index.arrayBuffer())); } catch (_) {}
      try { if (f.config) repo.remotes = remotesOf(await f.config.text()); } catch (_) {}
      out.repos.push(repo);
    }
    return out;
  }

  function remotesOf(config) {
    const urls = new Set();
    for (const m of config.matchAll(/\[remote\s+"[^"]+"\][^\[]*?^\s*url\s*=\s*(\S+)/gm)) urls.add(m[1]);
    return [...urls].sort();
  }

  // ------------------------------------------------------------ the scan

  async function analyse(walk, progress, deadline) {
    const t = {
      files: 0, truncated: walk.truncated, repos: walk.repos, secrets: [], ignoredSecretFiles: 0, envUnignored: [],
      sensitiveFiles: [], code: {}, codeOptedOut: [], scope: {}, unicode: [], phrases: [], agentFiles: 0, htmlRed: [], htmlYellow: [],
      htmlFiles: 0, packages: [], requirements: [], workflows: [], mcpFiles: [], agentSettings: [],
      nodeModules: walk.nodeModules, dirs: walk.dirs,
    };
    const present = new Set(walk.files.map((f) => f.path));
    const rules = [];                                   // .gitignore rules, read first
    for (const f of walk.files) {
      if (f.name === ".gitignore") {
        const text = await f.read();
        if (text) rules.push(...ignoreRules(text, f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : ""));
      }
    }
    const repoOf = (path) => {
      let best = null;
      for (const r of t.repos) {
        if ((r.root === "" || path.startsWith(r.root + "/")) && (!best || r.root.length > best.root.length)) best = r;
      }
      return best;
    };
    const status = (path) => {
      const repo = repoOf(path);
      if (!repo) return "nogit";
      if (!repo.tracked) return "unknown";
      const rel = repo.root ? path.slice(repo.root.length + 1) : path;
      if (repo.tracked.has(rel)) return "tracked";
      let ignored = false;
      for (const r of rules) if (r.rx.test(path)) ignored = !r.negate;
      return ignored ? "ignored" : "untracked";
    };
    t.repoOf = repoOf;
    t.status = status;

    for (const f of walk.files) {
      if (Date.now() > deadline) { t.truncated = true; break; }
      const { path, name } = f, ext = extOf(name);
      if (SENSITIVE_FILE.test(name) && !name.endsWith(".pub")) t.sensitiveFiles.push([path, status(path)]);
      if (ENV_FILE.test(name)) {
        const st = status(path);
        if (st === "tracked" || st === "untracked") t.envUnignored.push({ path, name, repo: repoOf(path), status: st });
      }
      if (SKIP_NAMES.has(name) || SKIP_EXT.has(ext) || name.endsWith(".min.js") || name.endsWith(".min.css")) continue;
      let text;
      try { text = await f.read(); } catch (_) { continue; }
      if (text == null || text.slice(0, 2048).includes("\u0000")) continue;
      t.files++;
      if (t.files % 150 === 0) progress(`Reading files (${t.files} of about ${walk.files.length})`);
      inspect(t, path, name, ext, text, status, present);
    }
    return t;
  }

  function inspect(t, path, name, ext, text, status, present) {
    const isEnv = name.startsWith(".env") || ["env", "ini", "cfg", "conf", "properties", "toml"].includes(ext);
    const hits = findSecrets(text, isEnv);
    if (hits.length) {
      const st = status(path);
      if (st === "ignored") t.ignoredSecretFiles++;
      else for (const h of hits.slice(0, 6)) {
        t.secrets.push({ status: st, strong: h.strong || name.startsWith(".env"), line: `${path}:${h.line}  ${h.rule} ${h.masked}` });
      }
    }

    const isAgent = AGENT_NAMES.has(name) || AGENT_DIRS.some((d) => path.includes(d));
    if (isAgent) t.agentFiles++;
    const cleaned = text.replace(EMOJI_FLAG_TAGS, "");
    const marks = cleaned.match(BIDI_OR_TAG);
    if (marks) {
      const first = cleaned.search(BIDI_OR_TAG);
      const kind = marks[0].codePointAt(0) >= 0xE0000 ? "invisible tag characters" : "bidirectional override";
      const code = PY.concat(JS, ["sh", "yml", "yaml"]).includes(ext);
      t.unicode.push([isAgent || code ? RED : YELLOW, `${path}:${lineOf(cleaned, first)}  ${marks.length} ${kind}`]);
    }
    if (isAgent) {
      const z = text.match(ZERO_WIDTH);
      if (z && z.length >= 3) t.unicode.push([YELLOW, `${path}  ${z.length} zero-width characters`]);
      for (const m of text.matchAll(INJECTION)) t.phrases.push(`${path}:${lineOf(text, m.index)}  “${m[0].slice(0, 60)}”`);
    }

    if (PY.concat(JS, HTML).includes(ext)) {
      if (text.slice(0, 400).includes("vacine:ignore-file")) t.codeOptedOut.push(path);
      else {
        let lines = null;
        for (const [id, , exts, rx] of CODE_RULES) {
          if (!exts.includes(ext)) continue;
          for (const m of text.matchAll(rx)) {
            const ln = lineOf(text, m.index);
            lines = lines || text.split("\n");
            const src = lines[ln - 1] || "";
            if (src.includes("vacine:ignore") || /^\s*(#|\/\/|\*)/.test(src)) continue;
            (t.code[id] = t.code[id] || []).push(`${path}:${ln}`);
          }
        }
      }
    }

    const scoped = RULES.filter((r) => r.exts.includes(ext) || (r.names && r.names.test(name)));
    if (scoped.length) {
      for (const c of new Set(scoped.map((r) => r.case))) t.scope[c] = (t.scope[c] || 0) + 1;
      if (text.slice(0, 400).includes("vacine:ignore-file")) {
        if (!t.codeOptedOut.includes(path)) t.codeOptedOut.push(path);
      } else {
        const lines = text.split("\n");
        for (const r of scoped) {
          if ((r.requires && !r.requires.test(text)) || (r.unless && r.unless.test(text))) continue;
          for (const m of text.matchAll(r.rx)) {
            const ln = lineOf(text, m.index + m[0].length - m[0].trimStart().length);     // a pattern may begin with blank lines
            const src = lines[ln - 1] || "";
            if (src.includes("vacine:ignore") || /^\s*(#|\/\/|\*)/.test(src)) continue;
            const found = (t.code[r.id] = t.code[r.id] || []);
            if (found[found.length - 1] !== `${path}:${ln}`) found.push(`${path}:${ln}`);   // two matches on one line are one place
            if (r.once) break;
          }
        }
      }
    }

    if (HTML.includes(ext)) {
      t.htmlFiles++;
      for (const m of text.matchAll(SCRIPT_TAG)) {
        const s = m[1].match(SRC_ATTR);
        if (!s) continue;
        const src = s[1];
        if (src.startsWith("http://") && !/^http:\/\/(localhost|127\.0\.0\.1)/.test(src)) {
          t.htmlRed.push(`${path}:${lineOf(text, m.index)}  script over http:// from ${hostOf(src)}`);
        } else if ((src.startsWith("https://") || src.startsWith("//")) && !m[1].toLowerCase().includes("integrity")) {
          t.htmlYellow.push(`${path}:${lineOf(text, m.index)}  ${hostOf(src)} without integrity=`);
        }
      }
      if (/type\s*=\s*['"]password['"]/i.test(text)) {
        for (const m of text.matchAll(FORM_HTTP)) t.htmlRed.push(`${path}:${lineOf(text, m.index)}  password form posts over http://`);
      }
    }

    const dir = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
    const parent = dir.split("/").pop();
    const json = () => { try { return JSON.parse(text); } catch (_) { return null; } };
    if (name === "package.json") {
      const data = json();
      if (data && typeof data === "object") {
        t.packages.push({ path, data, hasLock: LOCKFILES.some((l) => present.has(dir ? dir + "/" + l : l)) });
      }
    } else if (/^requirements[\w.\-]*\.txt$/i.test(name)) t.requirements.push({ path, text });
    else if ((ext === "yml" || ext === "yaml") && ("/" + path).includes("/.github/workflows/")) t.workflows.push({ path, text });
    if (name === ".mcp.json" || (["mcp.json", "mcp_config.json"].includes(name) && [".cursor", ".vscode", ".windsurf"].includes(parent))) {
      t.mcpFiles.push({ path, data: json() });
    }
    if (parent === ".claude" && (name === "settings.json" || name === "settings.local.json")) t.agentSettings.push({ path, data: json() });
  }

  // ---------------------------------------------------------- the findings

  const F = (level, title, reason = "", evidence = [], solution = "", extra = {}) =>
    ({ level, title, reason, evidence, solution, command: "", ...extra });
  const ok = (title, reason = "") => F(GREEN, title, reason);
  const skipped = (title, reason) => F(SKIP, title, reason);
  const DESKTOP = "A web page cannot read system settings. Run the desktop scanner for this: python3 functions/vacine";
  const machineOnly = () => [skipped("Not visible to a web page", DESKTOP)];

  // One finding per shared rule of the case that matched somewhere.
  const ruleFindings = (id, t) => RULES.filter((r) => r.case === id && t.code[r.id])
    .map((r) => F(r.level, `${r.title}: ${t.code[r.id].length} place(s)`, r.reason, t.code[r.id], r.solution));

  // The check of a case that consists of shared rules only.
  const ruleCase = (id) => (t) => {
    const words = SHARED.cases[id];
    const out = ruleFindings(id, t);
    if (!out.length) {
      const looked = t.scope[id] || 0;
      if (!looked) return [skipped(words.scope, words.absent)];
      out.push(ok(words.clean, `${looked} file(s) were checked.`));
    }
    return out;
  };

  function secrets(t) {
    const out = [];
    const pick = (test) => t.secrets.filter(test).map((s) => s.line);
    const committed = pick((s) => s.status === "tracked" && s.strong);
    const loose = pick((s) => s.status === "untracked" && s.strong);
    const plain = pick((s) => (s.status === "nogit" || s.status === "unknown") && s.strong);
    const maybe = pick((s) => s.status === "tracked" && !s.strong);
    if (committed.length) {
      out.push(F(RED, `${committed.length} secret(s) are committed to git`,
        "These match real token formats and sit in tracked files, so they travel with every clone and push.", committed,
        "Revoke and reissue each key first (deleting the line leaves it in history). Then load it from the environment or a secrets manager.",
        { command: "git log --all --oneline -S'<first characters of the key>'" }));
    }
    if (loose.length) {
      out.push(F(YELLOW, `${loose.length} secret(s) in files that are not protected by .gitignore`,
        "Not committed yet, but nothing stops the next `git add .` from including them.", loose,
        "Move them to a .env file that is git-ignored, or to the Keychain."));
    }
    if (plain.length) {
      out.push(F(YELLOW, `${plain.length} secret(s) in plain files outside any readable git repository`,
        "Nothing will commit them, but they are plaintext on disk: any program running as you can read them.", plain,
        "Move them to the Keychain or a secrets manager; delete copies you no longer need."));
    }
    if (maybe.length) {
      out.push(F(YELLOW, `${maybe.length} hard-coded password or key assignment(s) in tracked files`,
        "Matched by name and randomness rather than a known token format, so check each one.", maybe,
        "If it is a real credential, rotate it and read it from the environment."));
    }
    for (const env of t.envUnignored.slice(0, 8)) {
      const root = env.repo.root, relInRepo = root ? env.path.slice(root.length + 1) : env.path;
      if (env.status === "tracked") {
        out.push(F(RED, `${env.path} is committed to git`, "Environment files hold credentials by design; this one is tracked.", [],
          "Stop tracking it, add it to .gitignore, and rotate what was inside.", { command: `git rm --cached ${relInRepo}` }));
      } else {
        const dirHandle = t.dirs.get(root);
        const where = (root ? root + "/" : "") + ".gitignore";
        const fix = dirHandle && dirHandle.getFileHandle ? {
          label: "Add to .gitignore",
          describe: `Appends the line “${env.name}” to ${where} in the folder you chose. The browser will ask for permission to save.`,
          run: () => appendLine(dirHandle, ".gitignore", env.name, where),
        } : null;
        out.push(F(YELLOW, `${env.path} is not git-ignored`, "It is one `git add .` away from being committed.", [],
          `Add ${env.name} to the repository's .gitignore.`, fix ? { fix } : {}));
      }
    }
    const trackedFiles = t.sensitiveFiles.filter((s) => s[1] === "tracked").map((s) => s[0]);
    const lying = t.sensitiveFiles.filter((s) => ["untracked", "nogit", "unknown"].includes(s[1])).map((s) => s[0]);
    if (trackedFiles.length) {
      out.push(F(RED, "Key or credential files are committed to git", "", trackedFiles,
        "Remove them from the repository and replace the keys; they remain in history."));
    }
    if (lying.length) {
      out.push(F(YELLOW, "Sensitive files are stored in plain sight in this folder",
        "Private keys, key stores or recovery codes as ordinary files: anything that can read the folder (a stealer, a careless `git add`, a synced backup) gets them.",
        lying, "Move them into a password manager or the Keychain and delete the plaintext copies."));
    }
    if (!out.length) {
      const note = t.ignoredSecretFiles ? ` ${t.ignoredSecretFiles} git-ignored file(s) contain secrets, which is where they belong.` : "";
      out.push(ok("No secrets found in the scanned files", `Read ${t.files} text files.${note}`));
    }
    if (t.truncated) out.push(skipped("Scan stopped early", `The folder is large; ${t.files} files were read before the limit.`));
    return out;
  }

  async function appendLine(dirHandle, fileName, line, where) {
    if (dirHandle.requestPermission && (await dirHandle.requestPermission({ mode: "readwrite" })) !== "granted") {
      throw new Error("Permission to save was not given.");
    }
    const fh = await dirHandle.getFileHandle(fileName, { create: true });
    const existing = await (await fh.getFile()).text();
    if (existing.split(/\r?\n/).includes(line)) return `${where} already contains that line.`;
    const w = await fh.createWritable();
    await w.write(existing + (existing && !existing.endsWith("\n") ? "\n" : "") + line + "\n");
    await w.close();
    return `Added “${line}” to ${where}.`;
  }

  const SCRIPT_LOADER = /curl |wget |base64|node -e|python -c|\| *sh\b|\| *bash\b/;
  const UNPINNED_ACTION = /^\s*-?\s*uses:\s*['"]?([\w.\-]+\/[\w.\-\/]+)@([^\s'"#]+)/gm;
  const PR_HEAD = /github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref/;
  const RUN_INJECTION = /\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|discussion|head_commit)[\w.]*\.(?:title|body|message|name|label|ref)|head_ref)\s*\}\}/g;

  function supplyChain(t) {
    const out = [];
    const noLock = [], loose = [], loaders = [];
    for (const { path, data, hasLock } of t.packages) {
      const deps = {};
      for (const k of ["dependencies", "devDependencies", "optionalDependencies"]) {
        if (data[k] && typeof data[k] === "object") Object.assign(deps, data[k]);
      }
      if (Object.keys(deps).length && !hasLock) noLock.push(path);
      for (const [name, v] of Object.entries(deps)) {
        const ver = String(v);
        if (["*", "latest", ""].includes(ver) || /^(git|http|github:)/.test(ver)) loose.push(`${path}  ${name}: ${ver || "(any)"}`);
      }
      for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
        const cmd = String((data.scripts || {})[hook] || "");
        if (cmd && SCRIPT_LOADER.test(cmd)) loaders.push(`${path}  ${hook}: ${cmd.slice(0, 100)}`);
      }
    }
    if (loaders.length) {
      out.push(F(RED, "An install script downloads or decodes code",
        "This runs automatically on `npm install`, with your credentials in reach.", loaders,
        "Read the script before installing; remove it if you cannot explain it."));
    }
    if (noLock.length) {
      out.push(F(YELLOW, "JavaScript projects without a lockfile",
        "Each install resolves versions afresh, so a compromised release published today is picked up today.", noLock,
        "Commit package-lock.json and install with `npm ci`."));
    }
    if (loose.length) {
      out.push(F(YELLOW, "Dependencies with no fixed version",
        "Wildcards, 'latest' and git/URL sources cannot be pinned by a registry lockfile check.", loose,
        "Use an exact or caret version from the registry."));
    }
    if (t.packages.length && !(loaders.length || noLock.length || loose.length)) {
      out.push(ok(`${t.packages.length} JavaScript project(s): lockfiles present, versions pinned`));
    }

    const unpinned = [], indexes = [];
    for (const { path, text } of t.requirements) {
      let n = 0;
      for (let ln of text.split(/\r?\n/)) {
        ln = ln.split(" #")[0].trim();
        if (!ln || ln.startsWith("#")) continue;
        if (/^--?(?:extra-index-url|trusted-host)|^(?:-i|--index-url)\s+http:\/\//.test(ln)) indexes.push(`${path}  ${ln.slice(0, 80)}`);
        else if (!ln.startsWith("-") && !ln.includes("==") && !ln.includes(" @ ") && !ln.includes("://")) n++;
      }
      if (n) unpinned.push(`${path}  ${n} package(s) without ==`);
    }
    if (indexes.length) {
      out.push(F(YELLOW, "Python requirements pull from an extra or unencrypted index",
        "A second index lets a public package shadow a private name (dependency confusion).", indexes,
        "Use a single index, or pin hashes with --require-hashes."));
    }
    if (unpinned.length) {
      out.push(F(YELLOW, "Python requirements without pinned versions", "Installs take whatever was published most recently.", unpinned,
        "Pin with == (pip freeze, pip-compile or uv lock) and add hashes for anything deployed."));
    }
    if (t.requirements.length && !unpinned.length && !indexes.length) out.push(ok(`${t.requirements.length} requirements file(s) fully pinned`));

    const pwn = [], inject = [], floating = new Set();
    for (const { path, text } of t.workflows) {
      if (text.includes("pull_request_target") && text.includes("actions/checkout") && PR_HEAD.test(text)) pwn.push(path);
      for (const m of text.matchAll(RUN_INJECTION)) inject.push(`${path}:${lineOf(text, m.index)}  ${m[0]}`);
      for (const m of text.matchAll(UNPINNED_ACTION)) {
        if (!/^(actions\/|github\/|\.\/)/.test(m[1]) && !/^[0-9a-f]{40}$/.test(m[2])) floating.add(`${path}  ${m[1]}@${m[2]}`);
      }
    }
    if (pwn.length) {
      out.push(F(RED, "A workflow runs pull-request code with repository secrets",
        "pull_request_target plus a checkout of the PR head lets any fork run code with your tokens.", pwn,
        "Use the pull_request trigger, or never check out and execute the PR head in this workflow."));
    }
    if (inject.length) {
      out.push(F(RED, "Workflow uses attacker-controlled text inside a script",
        "Titles, bodies and branch names are interpolated before the shell runs, so they can inject commands.", inject,
        "Pass the value through an env: variable and quote it in the script."));
    }
    if (floating.size) {
      out.push(F(YELLOW, "Third-party GitHub Actions are not pinned to a commit",
        "A tag can be moved to malicious code after you reviewed it.", [...floating].sort(),
        "Pin each to a full commit SHA and let Dependabot update it."));
    }
    if (t.workflows.length && !(pwn.length || inject.length || floating.size)) {
      out.push(ok(`${t.workflows.length} CI workflow(s): no risky triggers or unpinned actions`));
    }
    out.push(...ruleFindings("supply-chain", t));
    if (!out.length) out.push(skipped("Dependencies", "No package manifests, requirements files or workflows were found in this folder."));
    out.push(skipped("Installed packages and installer settings were not checked",
      "Install scripts inside node_modules, Python start-up hooks and npm/pip configuration need the desktop scanner."));
    return out;
  }

  function insecureCode(t) {
    const out = [];
    for (const [id, title, , , solution] of CODE_RULES) {
      const hits = t.code[id];
      if (hits) out.push(F(YELLOW, `${title}: ${hits.length} place(s)`,
        "Pattern match only; whether it is exploitable depends on where the value comes from.", hits, solution));
    }
    out.push(...ruleFindings("insecure-code", t));
    if (!out.length) {
      if (!t.files) return [skipped("Source code", "No source files were found.")];
      out.push(ok("No risky code patterns matched", `Python and JavaScript/TypeScript in ${t.files} files were checked.`));
    }
    if (t.codeOptedOut.length) {
      out.push(skipped(`${t.codeOptedOut.length} file(s) opted out with vacine:ignore-file`, t.codeOptedOut.slice(0, 6).join(", ")));
    }
    return out;
  }

  const LAUNCHERS = new Set(["npx", "bunx", "pnpx", "uvx", "pipx", "pnpm", "yarn", "bun", "uv", "docker", "podman"]);
  const SUBCOMMANDS = new Set(["dlx", "run", "exec", "x", "tool", "--rm", "-i", "-y", "--yes", "-q", "--quiet", "--from"]);

  function unpinned(command, args) {
    const base = String(command).split("/").pop();
    if (!LAUNCHERS.has(base)) return null;
    const container = base === "docker" || base === "podman";
    for (let a of args || []) {
      a = String(a);
      if (SUBCOMMANDS.has(a) || a.startsWith("-") || (a.includes("=") && container)) continue;
      if (/^[\/.~]/.test(a) || /\.(js|py|ts|mjs)$/.test(a)) return null;
      if (container) {
        const last = a.split("/").pop();
        const tag = last.includes(":") ? a.slice(a.lastIndexOf(":") + 1) : "";
        return (!tag || tag === "latest") && !a.includes("@sha256:") ? a : null;
      }
      const spec = a.startsWith("@") ? a.slice(1) : a;
      const cut = spec.search(/@|==/);
      const version = cut === -1 ? "" : spec.slice(cut).replace(/^(@|==)/, "");
      return version === "" || version === "latest" ? a : null;
    }
    return null;
  }

  function literalSecrets(cfg) {
    const found = [], pools = [];
    for (const field of ["env", "headers"]) for (const [k, v] of Object.entries(cfg[field] || {})) pools.push([k, v]);
    for (const a of cfg.args || []) pools.push(["args", a]);
    pools.push(["url", cfg.url || ""]);
    for (const [key, val] of pools) {
      if (typeof val !== "string" || val.includes("${") || val.startsWith("$")) continue;
      const bare = val.replace("Bearer ", "");
      const strong = SECRET_RULES.some(([, rx]) => new RegExp(rx.source).test(val));
      if (strong || (SENSITIVE_FULL.test(String(key)) && looksReal(bare))) found.push(`${key} = ${mask(bare)}`);
    }
    return found;
  }

  function aiAgents(t) {
    const out = [];
    const floating = [], cleartext = [], literal = [];
    let total = 0, files = 0;
    for (const { path, data } of t.mcpFiles) {
      if (!data || typeof data !== "object") continue;
      const servers = [];
      for (const key of ["mcpServers", "servers"]) {
        if (data[key] && typeof data[key] === "object") for (const [n, c] of Object.entries(data[key])) if (c && typeof c === "object") servers.push([n, c]);
      }
      if (servers.length) files++;
      for (const [name, cfg] of servers) {
        total++;
        const where = `${name}  in ${path}`;
        const pkg = unpinned(cfg.command || "", cfg.args || []);
        if (pkg) floating.push(`${where}  runs ${String(cfg.command).split("/").pop()} ${pkg}`);
        const url = String(cfg.url || "");
        if (url.startsWith("http://") && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/.test(url)) cleartext.push(`${where}  ${url.split("?")[0]}`);
        for (const s of literalSecrets(cfg)) literal.push([t.status(path) === "tracked", `${where}  ${s}`]);
      }
    }
    if (cleartext.length) {
      out.push(F(RED, "An MCP server is reached over unencrypted http",
        "Tool descriptions and results can be altered in transit, which is a direct prompt-injection path.", cleartext,
        "Use https, or run the server locally."));
    }
    if (literal.some((l) => l[0])) {
      out.push(F(RED, "An MCP config with a literal secret is committed to git", "", literal.filter((l) => l[0]).map((l) => l[1]),
        "Rotate the secret and reference an environment variable instead: \"${NAME}\"."));
    }
    if (literal.some((l) => !l[0])) {
      out.push(F(YELLOW, "Secrets are written directly into MCP configuration",
        "Agent config files are plaintext and frequently shared or committed by accident.", literal.filter((l) => !l[0]).map((l) => l[1]),
        "Reference an environment variable (\"${NAME}\") and keep the value in the Keychain."));
    }
    if (floating.length) {
      out.push(F(YELLOW, `${floating.length} MCP server(s) run whatever version is newest`,
        "The launcher downloads the latest release on each start, so the code can change after you approved it (a 'rug pull'), and a hijacked release runs with your permissions.",
        floating, "Pin a version, e.g. npx -y package@1.2.3 or uvx package==1.2.3."));
    }
    if (total && !(cleartext.length || literal.length || floating.length)) {
      out.push(ok(`${total} MCP server(s) in ${files} config file(s): pinned, encrypted, no literal secrets`));
    }

    const broad = [], bypass = [];
    const BROAD_RULE = /^(?:\*|Bash|Bash\((?:\*|:\*|(?:curl|wget|sudo|rm|bash|sh|zsh|eval|python3?|node)(?::\*| \*|\*))\))$/;
    for (const { path, data } of t.agentSettings) {
      if (!data || typeof data !== "object") continue;
      const perms = data.permissions || {};
      if (perms.defaultMode === "bypassPermissions") bypass.push(`${path}  defaultMode: bypassPermissions`);
      if (data.skipDangerousModePermissionPrompt) broad.push(`${path}  skipDangerousModePermissionPrompt`);
      if (data.enableAllProjectMcpServers) broad.push(`${path}  enableAllProjectMcpServers (any cloned repository can add tools)`);
      for (const rule of perms.allow || []) if (BROAD_RULE.test(String(rule))) broad.push(`${path}  allow: ${rule}`);
    }
    if (bypass.length) {
      out.push(F(RED, "An agent is set to act without asking",
        "With permission prompts bypassed, a single injected instruction can run commands and read files unchecked.", bypass,
        "Return to the default permission mode and allow specific commands instead."));
    }
    if (broad.length) {
      out.push(F(YELLOW, "Agent permissions are broader than they need to be",
        "These rules let the agent run open-ended commands or trust tools without review.", broad,
        "Replace with narrow rules (for example Bash(git status), Bash(npm test)) and approve MCP servers one by one."));
    }

    const redU = t.unicode.filter((u) => u[0] === RED).map((u) => u[1]);
    const yelU = t.unicode.filter((u) => u[0] === YELLOW).map((u) => u[1]);
    if (redU.length) {
      out.push(F(RED, "Invisible or direction-reversing characters in code or agent instructions",
        "Text that people cannot see but a model or compiler reads. Used to smuggle instructions (prompt injection) or to make code do something other than it shows (Trojan Source).",
        redU, "Open the file in an editor that renders control characters and delete them; find out who added them."));
    }
    if (yelU.length) out.push(F(YELLOW, "Unusual invisible characters in text files", "", yelU, "Usually copy-paste residue; remove them if the file is read by an agent."));
    if (t.phrases.length) {
      out.push(F(YELLOW, "Agent instruction files contain override or download-and-run phrasing",
        "These files are followed automatically by coding agents working in the repository.", t.phrases,
        "Read the surrounding text. Remove it unless you wrote it and it is intended."));
    }
    if (!(redU.length || yelU.length || t.phrases.length)) {
      out.push(ok("No hidden characters or injection phrasing", `${t.agentFiles} agent instruction file(s) and ${t.files} text files checked.`));
    }
    out.push(skipped("Your own agent settings were not checked",
      "Claude, Cursor and other tools keep their MCP servers and permissions in your home folder, which needs the desktop scanner."));
    return out;
  }

  function webSkimming(t) {
    if (!t.htmlFiles) return [skipped("Pages in this folder", "No HTML files here. Live pages are watched by the browser extension.")];
    const out = [];
    if (t.htmlRed.length) {
      out.push(F(RED, "Pages load script or post passwords over http://",
        "Anyone on the network path can replace the script or read the form.", t.htmlRed, "Use https:// URLs only."));
    }
    if (t.htmlYellow.length) {
      const hosts = new Set(t.htmlYellow.map((e) => e.slice(e.lastIndexOf("  ") + 2).split(" ")[0]));
      out.push(F(YELLOW, `External scripts load without an integrity check (${hosts.size} host(s))`,
        "If that host or CDN is compromised, its script runs in your page with full access: this is how web skimmers reach checkout and login forms.",
        t.htmlYellow, 'Add integrity="sha384-…" crossorigin="anonymous" to each tag (srihash.org), self-host the file, and set a Content-Security-Policy.'));
    }
    if (!out.length) out.push(ok("No unverified external scripts", `${t.htmlFiles} HTML file(s) checked.`));
    return out;
  }

  function ransomware(t) {
    const out = [];
    const known = t.repos.filter((r) => r.tracked);
    if (known.length) {
      const localOnly = known.filter((r) => !r.remotes.length).map((r) => r.root || ".");
      if (localOnly.length) {
        out.push(F(YELLOW, "Repositories that exist only on this disk",
          `${localOnly.length} of ${known.length} git repositories in this folder have no remote.`, localOnly,
          "Push them to a private remote, or make sure the folder is in a backup."));
      } else out.push(ok(`All ${known.length} repositories have a remote`));
    }
    out.push({ ...skipped("Backups were not checked", DESKTOP), partial: true });
    return out;
  }

  function network(t) {
    const out = [];
    const clear = [];
    for (const r of t.repos) for (const u of r.remotes) if (/^(http|git):\/\//.test(u)) clear.push(`${r.root || "."}  ${u}`);
    if (clear.length) {
      out.push(F(YELLOW, "Git remotes without encryption",
        "Code is fetched over http:// or git://, so it can be read or replaced in transit.", clear,
        "Switch the remote to https:// or ssh.", { command: "git remote set-url origin https://…" }));
    } else if (t.repos.some((r) => r.remotes.length)) out.push(ok("All git remotes use https or ssh"));
    out.push({ ...skipped("Wi-Fi, proxy and certificates were not checked", DESKTOP), partial: true });
    return out;
  }

  const CHECKS = {
    phishing: machineOnly, malware: machineOnly, ransomware, unpatched: machineOnly, credentials: machineOnly, secrets,
    "supply-chain": supplyChain, "insecure-code": insecureCode, "exposed-services": machineOnly, network,
    "browser-extensions": machineOnly, "ai-agents": aiAgents, "web-skimming": webSkimming, physical: machineOnly,
    "access-control": ruleCase("access-control"), "auth-tokens": ruleCase("auth-tokens"), "ai-apps": ruleCase("ai-apps"),
    "cloud-containers": ruleCase("cloud-containers"), "debug-surfaces": ruleCase("debug-surfaces"),
  };

  function blank(catalog) {
    return catalog.map((c, i) => ({
      id: c.id, name: c.name, summary: c.summary, level: "pending", risk_types: c.risk_types, root_causes: c.root_causes,
      solutions: c.solutions, extension_checks: c.extension_checks, doc: `${String(i + 1).padStart(2, "0")}-${c.id}.md`, findings: [],
    }));
  }

  // walk: the result of walkHandle / walkFileList. onUpdate(report) is called as the scan advances.
  async function run(walkPromise, name, catalog, onUpdate) {
    const started = Date.now(), deadline = started + BUDGET_MS;
    const report = {
      version: "web", target: name, done: false, stage: "Listing files", seconds: 0,
      started: new Date(started).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }),
      counts: { red: 0, yellow: 0, green: 0, skip: 0 }, categories: blank(catalog), browser: true,
    };
    const progress = (stage) => { report.stage = stage; onUpdate(report); };
    onUpdate(report);
    const walk = await (typeof walkPromise === "function" ? walkPromise(progress, deadline) : walkPromise);
    const t = await analyse(walk, progress, deadline);
    for (const cat of report.categories) {
      let findings;
      try { findings = CHECKS[cat.id](t); } catch (e) { findings = [skipped("This check failed to run", String(e))]; }
      findings.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
      cat.findings = findings.map((f, i) => ({ ...f, id: `${cat.id}-${i}`, more: Math.max(0, f.evidence.length - 12), evidence: f.evidence.slice(0, 12) }));
      cat.level = worst(findings.map((f) => f.level));
      if (cat.level === GREEN && findings.some((f) => f.partial)) cat.level = SKIP;
    }
    for (const lv of [RED, YELLOW, GREEN, SKIP]) report.counts[lv] = report.categories.filter((c) => c.level === lv).length;
    report.seconds = Math.round((Date.now() - started) / 100) / 10;
    report.stage = "";
    report.done = true;
    onUpdate(report);
    return report;
  }

  window.VacineScan = {
    scanDirectory: (handle, catalog, onUpdate) => run((progress, deadline) => walkHandle(handle, progress, deadline), handle.name, catalog, onUpdate),
    scanFileList: (fileList, catalog, onUpdate) => {
      const first = fileList[0] && (fileList[0].webkitRelativePath || "").split("/")[0];
      return run(() => walkFileList(fileList), first || "selected folder", catalog, onUpdate);
    },
    _internals: { parseGitIndex, ignoreRules, findSecrets, unpinned },
  };
})();
