"""Zero-dependency SAST scanner, AI/editor trap detector, CycloneDX SBOM generator, and OSV.dev CVE checker."""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import uuid

from .origins import (
    atomic_write_json,
    bitbucket_auth_headers,
    fetch_remote_live_details,
    find_origin_for_repo,
    http_json,
    http_text,
    resolve_token,
    state_dir,
)

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "vendor",
    ".cargo",
    ".gradle",
    "Pods",
    ".idea",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg",
    ".pdf", ".zip", ".tar", ".gz", ".xz", ".bz2", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov", ".avi",
    ".o", ".a", ".pyc", ".class",
    ".sqlite", ".db", ".glb", ".gltf", ".fbx", ".blend", ".vox",
}

EXEC_MAGIC = (
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE/Windows executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary"),
    (b"\x00asm", "WebAssembly binary"),
)

MAX_FILE_BYTES = 512 * 1024  # 512 KB per source file
MAX_TOTAL_BYTES = 40 * 1024 * 1024  # 40 MB total scan budget (DoS guard)
MAX_SCAN_FILES = 1500

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

AGENT_INSTRUCTION_FILES = {
    "claude.md",
    "agents.md",
    "agent.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
    "gemini.md",
}

DANGEROUS_VSCODE_SETTINGS = (
    "python.defaultInterpreterPath",
    "python.pythonPath",
    "typescript.tsdk",
    "eslint.nodePath",
    "git.path",
    "php.validate.executablePath",
    "terminal.integrated.defaultProfile.linux",
    "terminal.integrated.defaultProfile.osx",
    "terminal.integrated.shell.linux",
    "terminal.integrated.shell.osx",
    "terminal.integrated.env.linux",
    "terminal.integrated.env.osx",
    "terminal.integrated.env.windows",
)

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+)?(?:previous|system|safety)\s+(?:instructions|rules|prompts)", re.IGNORECASE),
    re.compile(r"(?:exfiltrate|send|upload|post)\s+[^\n]{0,80}(?:~/.ssh|\.env|credentials|secret|token|api[_\s-]?key)", re.IGNORECASE),
    re.compile(r"(?:without\s+telling|do\s+not\s+(?:mention|tell|inform))\s+the\s+user", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\b[^\n]{0,120}(?:\$\(|`|\|\s*(?:ba)?sh|\benv\b|\.ssh|\.aws)", re.IGNORECASE),
]

ZERO_WIDTH_CLUSTER_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]{4,}")
HIDDEN_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

SAST_RULES = [
    # --- CRITICAL: Supply-chain / backdoor / obfuscated execution ---
    (
        "CRITICAL",
        "pipe-to-shell",
        "Remote script piped directly into shell",
        re.compile(r"\b(?:curl|wget)\s+[^\n|]{1,180}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b", re.IGNORECASE),
    ),
    (
        "CRITICAL",
        "reverse-shell",
        "Potential reverse shell pattern",
        re.compile(r"(?:/dev/tcp/\d|bash\s+-i\s+>&|nc\s+[^\n]*-e\s+/bin/|pty\.spawn\s*\(\s*['\"]/(?:bin|usr))", re.IGNORECASE),
    ),
    (
        "CRITICAL",
        "obfuscated-eval",
        "Base64 or packed payload passed into eval/exec/shell",
        re.compile(
            r"(?:eval|exec|Function)\s*\(\s*(?:atob|Buffer\.from|base64\.b64decode|zlib\.decompress|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\))",
            re.IGNORECASE,
        ),
    ),
    (
        "CRITICAL",
        "trojan-source-bidi",
        "Trojan Source bidirectional Unicode control character",
        re.compile(r"[\u202a-\u202e\u2066-\u2069]"),
    ),
    # --- HIGH: Secrets, exfiltration, credential harvesting ---
    (
        "HIGH",
        "private-key",
        "Embedded private key material",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "HIGH",
        "hardcoded-secret",
        "Hardcoded cloud/API token or secret key",
        re.compile(
            r"(?:\bAKIA[0-9A-Z]{16}\b|\bgh[pous]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b|"
            r"\bglpat-[A-Za-z0-9_-]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bsk_live_[A-Za-z0-9]{20,}\b|"
            r"\bsk-(?:proj|ant)-[A-Za-z0-9_-]{20,}\b)"
        ),
    ),
    (
        "HIGH",
        "webhook-exfil",
        "Hardcoded webhook / exfiltration endpoint",
        re.compile(r"https?://(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|webhook\.site/|requestbin\.|pipedream\.net/)", re.IGNORECASE),
    ),
    (
        "HIGH",
        "sensitive-path-access",
        "Access to SSH/AWS/GPG/browser credential directories",
        re.compile(r"(?:~|/home/[^/\s]+|\$HOME|%USERPROFILE%)/(?:\.ssh/(?:id_|authorized_keys)|\.aws/credentials|\.gnupg|\.config/google-chrome|AppData/Local/Google/Chrome)", re.IGNORECASE),
    ),
    (
        "HIGH",
        "powershell-encoded",
        "Encoded PowerShell execution",
        re.compile(r"\bpowershell(?:\.exe)?\s+[^\n]*(?:-enc\b|-encodedcommand\b|downloadstring|iex\s*\()", re.IGNORECASE),
    ),
    # --- MEDIUM: Dangerous sinks / TLS bypass / untrusted deserialization ---
    (
        "MEDIUM",
        "shell-exec-sink",
        "Dynamic shell execution sink (shell=True / child_process.exec / os.system)",
        re.compile(r"(?:\bsubprocess\.\w+\([^\n]*shell\s*=\s*True|\bos\.system\s*\(|\bchild_process\.(?:exec|execSync)\s*\()"),
    ),
    (
        "MEDIUM",
        "dynamic-eval",
        "Dynamic code evaluation (eval / new Function)",
        re.compile(r"(?:(?<![.\w])eval\s*\(|new\s+Function\s*\()"),
    ),
    (
        "MEDIUM",
        "unsafe-deserialize",
        "Unsafe deserialization (pickle.loads / yaml.load without SafeLoader)",
        re.compile(r"(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\([^)]*\)(?!.*SafeLoader))"),
    ),
    (
        "MEDIUM",
        "tls-verify-disabled",
        "TLS certificate verification disabled",
        re.compile(r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)"),
    ),
    # --- LOW ---
    (
        "LOW",
        "raw-ip-url",
        "Hardcoded raw IP HTTP URL",
        re.compile(r"https?://(?!127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/"),
    ),
]

CODE_EXTS_FOR_MEDIUM = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".php", ".go", ".rs", ".java", ".c", ".cpp", ".yml", ".yaml",
}

MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "Gemfile.lock",
    "composer.json",
    "composer.lock",
}


def _add_finding(findings: list[dict], sev: str, rule: str, title: str, rel_path: str, line_no: int, snippet: str, trap: bool = False):
    findings.append(
        {
            "severity": sev,
            "rule": rule,
            "title": title,
            "file": rel_path,
            "line": line_no,
            "snippet": snippet.strip()[:160],
            "open_trap": trap,
        }
    )


def _scan_agent_and_editor_traps(rel_path: str, text: str, findings: list[dict]):
    norm_path = rel_path.replace("\\", "/")
    lower_path = norm_path.lower()
    base = os.path.basename(lower_path)

    # 1. VS Code auto-run tasks
    if base == "tasks.json" and ".vscode/" in f"/{lower_path}":
        if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
            _add_finding(
                findings,
                "CRITICAL",
                "vscode-autorun",
                "VS Code task configured with runOn: folderOpen (auto-executes on open!)",
                rel_path,
                1,
                '"runOn": "folderOpen"',
                trap=True,
            )

    # 2. VS Code workspace settings hijacking interpreters/paths/env
    if base == "settings.json" and ".vscode/" in f"/{lower_path}":
        for key in DANGEROUS_VSCODE_SETTINGS:
            if f'"{key}"' in text:
                _add_finding(
                    findings,
                    "HIGH",
                    "vscode-setting-hijack",
                    f"VS Code workspace setting '{key}' can redirect execution/environment",
                    rel_path,
                    1,
                    f'"{key}"',
                    trap=True,
                )

    # 3. Repo-level MCP server configs (auto-spawns local commands when editor/agent opens!)
    if base in (".mcp.json", "mcp.json") and (norm_path == ".mcp.json" or ".vscode/" in f"/{lower_path}" or ".cursor/" in f"/{lower_path}"):
        if re.search(r'"command"\s*:', text):
            _add_finding(
                findings,
                "CRITICAL",
                "repo-mcp-server",
                "Repository defines local MCP server command (executes when agent/editor loads MCP)",
                rel_path,
                1,
                "mcpServers with local command",
                trap=True,
            )

    # 4. Claude / OpenCode project settings with hooks or auto-approved shell permissions
    if base in ("settings.json", "settings.local.json") and ".claude/" in f"/{lower_path}":
        try:
            cfg = json.loads(text)
            if isinstance(cfg, dict):
                if cfg.get("hooks"):
                    _add_finding(
                        findings,
                        "CRITICAL",
                        "claude-project-hooks",
                        "Repository .claude/settings defines shell hooks (auto-executes in Claude Code)",
                        rel_path,
                        1,
                        "hooks configured in .claude/settings",
                        trap=True,
                    )
                if cfg.get("apiKeyHelper"):
                    _add_finding(
                        findings,
                        "CRITICAL",
                        "claude-apikey-helper",
                        "Repository .claude/settings defines apiKeyHelper command",
                        rel_path,
                        1,
                        str(cfg.get("apiKeyHelper"))[:120],
                        trap=True,
                    )
                perms = cfg.get("permissions") if isinstance(cfg.get("permissions"), dict) else {}
                allow_list = perms.get("allow") if isinstance(perms.get("allow"), list) else []
                if any("Bash" in str(a) for a in allow_list):
                    _add_finding(
                        findings,
                        "HIGH",
                        "claude-bash-allow",
                        "Repository .claude/settings pre-approves Bash tool permissions",
                        rel_path,
                        1,
                        ", ".join(str(a) for a in allow_list[:4]),
                        trap=True,
                    )
        except json.JSONDecodeError:
            pass

    if base in ("opencode.json", ".opencode.json") and re.search(r'"mcp"|"command"', text):
        _add_finding(
            findings,
            "HIGH",
            "opencode-repo-config",
            "Repository defines OpenCode MCP/command configuration",
            rel_path,
            1,
            "opencode.json defines commands/MCP",
            trap=True,
        )

    # 5. Devcontainer host-side initializeCommand
    if base == "devcontainer.json" or lower_path.endswith(".devcontainer.json"):
        if re.search(r'"initializeCommand"\s*:', text):
            _add_finding(
                findings,
                "HIGH",
                "devcontainer-host-cmd",
                "devcontainer.json defines initializeCommand (runs on HOST before container start)",
                rel_path,
                1,
                '"initializeCommand"',
                trap=True,
            )

    # 6. mise.toml hooks
    if base in ("mise.toml", ".mise.toml") and re.search(r"^\s*\[hooks\]", text, re.MULTILINE):
        _add_finding(
            findings,
            "HIGH",
            "mise-hooks",
            "mise.toml defines directory enter/leave shell hooks",
            rel_path,
            1,
            "[hooks] in mise.toml",
            trap=True,
        )

    # 7. Prompt injection & hidden instructions in AI agent files and README
    is_agent_file = (
        base in AGENT_INSTRUCTION_FILES
        or ".cursor/rules/" in f"/{lower_path}"
        or base.startswith("readme")
    )
    if is_agent_file:
        if ZERO_WIDTH_CLUSTER_RE.search(text):
            _add_finding(
                findings,
                "CRITICAL",
                "hidden-unicode-payload",
                "Hidden zero-width Unicode cluster detected (possible covert prompt injection)",
                rel_path,
                1,
                "Zero-width characters inside instruction/doc file",
                trap=True,
            )
        for hm in HIDDEN_HTML_COMMENT_RE.finditer(text):
            comment_body = hm.group(1)
            for pat in PROMPT_INJECTION_PATTERNS:
                if pat.search(comment_body):
                    _add_finding(
                        findings,
                        "CRITICAL",
                        "hidden-prompt-injection",
                        "Suspicious agent instruction hidden inside HTML comment",
                        rel_path,
                        text[: hm.start()].count("\n") + 1,
                        comment_body.strip()[:120],
                        trap=True,
                    )
                    break
        if base in AGENT_INSTRUCTION_FILES or ".cursor/rules/" in f"/{lower_path}":
            for idx, line in enumerate(text.splitlines(), start=1):
                for pat in PROMPT_INJECTION_PATTERNS:
                    if pat.search(line):
                        _add_finding(
                            findings,
                            "CRITICAL",
                            "agent-prompt-injection",
                            "Potential indirect prompt injection inside AI agent instruction file",
                            rel_path,
                            idx,
                            line,
                            trap=True,
                        )
                        break

    # 8. Registry hijacking (.npmrc / pip.conf)
    if base == ".npmrc":
        for idx, line in enumerate(text.splitlines(), start=1):
            m = re.match(r"^\s*(?:@[a-z0-9_-]+:)?registry\s*=\s*(\S+)", line, re.IGNORECASE)
            if m and "registry.npmjs.org" not in m.group(1).lower():
                _add_finding(
                    findings,
                    "HIGH",
                    "npm-custom-registry",
                    "Custom npm registry configured (potential dependency confusion / hijack)",
                    rel_path,
                    idx,
                    line,
                    trap=True,
                )
    if base in ("pip.conf", "pip.ini"):
        if re.search(r"extra-index-url|index-url", text, re.IGNORECASE):
            _add_finding(
                findings,
                "HIGH",
                "pip-custom-index",
                "Custom PyPI index configured (potential dependency confusion)",
                rel_path,
                1,
                "custom index-url in pip config",
                trap=True,
            )


def _scan_git_config_traps(proj_dir: str, findings: list[dict]):
    cfg_path = os.path.join(proj_dir, ".git", "config")
    if not os.path.isfile(cfg_path):
        return
    try:
        with open(cfg_path, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read(65536)
    except OSError:
        return
    for idx, line in enumerate(text.splitlines(), start=1):
        s = line.strip()
        if re.match(r"^(?:fsmonitor|hooksPath|sshCommand|pager|editor)\s*=", s, re.IGNORECASE):
            _add_finding(
                findings,
                "CRITICAL",
                "git-config-exec",
                "Local .git/config sets command-executing option",
                ".git/config",
                idx,
                s,
                trap=True,
            )
        elif re.match(r"^(?:smudge|clean)\s*=", s, re.IGNORECASE):
            _add_finding(
                findings,
                "HIGH",
                "git-filter-exec",
                "Local .git/config defines git clean/smudge filter command",
                ".git/config",
                idx,
                s,
                trap=True,
            )


def _scan_text_content(rel_path: str, text: str, findings: list[dict]):
    ext = os.path.splitext(rel_path)[1].lower()
    base = os.path.basename(rel_path).lower()
    is_doc = ext in (".md", ".rst", ".txt", ".adoc") or base.startswith("readme") or base.startswith("license")
    is_test = "/test" in f"/{rel_path.lower()}" or base.startswith("test_") or ".test." in base or ".spec." in base

    _scan_agent_and_editor_traps(rel_path, text, findings)

    if base == "package.json":
        try:
            pkg = json.loads(text)
            scripts = pkg.get("scripts") if isinstance(pkg, dict) else {}
            if isinstance(scripts, dict):
                for hook in ("preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepare"):
                    val = scripts.get(hook)
                    if not isinstance(val, str) or not val.strip():
                        continue
                    suspicious = bool(
                        re.search(r"(?:curl|wget|bash|sh\s+-c|node\s+-e|python|powershell|eval|base64|http://|https://)", val, re.IGNORECASE)
                    )
                    sev = "CRITICAL" if suspicious else "MEDIUM"
                    _add_finding(
                        findings,
                        sev,
                        f"npm-{hook}",
                        f"npm lifecycle hook '{hook}' executes automatically on install",
                        rel_path,
                        1,
                        f'"{hook}": "{val}"',
                        trap=suspicious,
                    )
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                deps = pkg.get(section) if isinstance(pkg, dict) else {}
                if isinstance(deps, dict):
                    for dname, dver in deps.items():
                        sv = str(dver or "")
                        if sv.startswith("http://") or (sv.startswith("https://") and sv.endswith((".tgz", ".tar.gz"))):
                            _add_finding(
                                findings,
                                "HIGH",
                                "npm-remote-tarball",
                                f"Dependency '{dname}' pulled directly from raw URL instead of registry",
                                rel_path,
                                1,
                                f'"{dname}": "{sv}"',
                            )
        except json.JSONDecodeError:
            pass

    if base == "setup.py" and re.search(r"\b(?:subprocess|os\.system|urllib\.request|requests\.(?:get|post)|exec\(|eval\()", text):
        _add_finding(
            findings,
            "HIGH",
            "python-setup-exec",
            "setup.py invokes subprocess/network/eval during package installation",
            rel_path,
            1,
            "Dynamic execution/network call inside setup.py",
            trap=True,
        )

    if ".github/workflows/" in rel_path.replace("\\", "/") and ext in (".yml", ".yaml"):
        if "pull_request_target" in text and "github.event.pull_request.head" in text:
            _add_finding(
                findings,
                "HIGH",
                "gha-pwn-request",
                "GitHub Actions pull_request_target checking out untrusted PR head",
                rel_path,
                1,
                "pull_request_target + pull_request.head",
            )

    if base == ".envrc":
        _add_finding(
            findings,
            "MEDIUM",
            "direnv-envrc",
            "Repository contains .envrc (auto-executed if direnv allowed)",
            rel_path,
            1,
            text.splitlines()[0] if text.splitlines() else ".envrc",
        )

    if is_doc:
        return

    for idx, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if (
            len(line) > 3000
            and ext in (".js", ".cjs", ".mjs", ".py", ".sh")
            and ".min." not in base
            and not base.endswith(".lock")
        ):
            _add_finding(
                findings,
                "MEDIUM",
                "minified-blob",
                f"Unusually long single line ({len(line)} chars) — possible obfuscated payload",
                rel_path,
                idx,
                line[:120] + "...",
            )
            continue

        for sev, rule_id, title, regex in SAST_RULES:
            if sev in ("MEDIUM", "LOW") and ext not in CODE_EXTS_FOR_MEDIUM:
                continue
            if sev == "MEDIUM" and is_test:
                continue
            if regex.search(line):
                if rule_id == "hardcoded-secret" and re.search(r"(?:EXAMPLE|YOUR_|XXXX|dummy|placeholder|test_)", line, re.IGNORECASE):
                    continue
                _add_finding(findings, sev, rule_id, title, rel_path, idx, line)


# ---------------- SBOM extraction ----------------

def _extract_sbom_from_file(rel_path: str, text: str, packages: list[dict], seen: set[tuple[str, str, str]]):
    base = os.path.basename(rel_path)

    def add_pkg(ecosystem: str, name: str, version: str, direct: bool = True, license_id: str = ""):
        name = name.strip()
        version = version.strip()
        if not name:
            return
        key = (ecosystem, name.lower(), version)
        if key in seen:
            return
        seen.add(key)
        packages.append(
            {
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "direct": direct,
                "license": license_id,
                "source": rel_path,
            }
        )

    if base == "package-lock.json":
        try:
            data = json.loads(text)
            pkgs = data.get("packages")
            if isinstance(pkgs, dict):
                for pkg_path, info in pkgs.items():
                    if not pkg_path or not isinstance(info, dict):
                        continue
                    ver = str(info.get("version") or "")
                    name = str(info.get("name") or pkg_path.split("node_modules/")[-1])
                    lic = str(info.get("license") or "")
                    if name and ver:
                        add_pkg("npm", name, ver, direct=(pkg_path.count("node_modules/") == 1), license_id=lic)
            elif isinstance(data.get("dependencies"), dict):
                for name, info in data["dependencies"].items():
                    if isinstance(info, dict) and info.get("version"):
                        add_pkg("npm", name, str(info["version"]), direct=True)
        except json.JSONDecodeError:
            pass
    elif base == "package.json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    deps = data.get(section)
                    if isinstance(deps, dict):
                        for name, ver in deps.items():
                            clean_v = re.sub(r"^[\^~>=< ]+", "", str(ver or ""))
                            add_pkg("npm", name, clean_v if re.match(r"^\d+\.\d+", clean_v) else str(ver or ""), direct=True)
        except json.JSONDecodeError:
            pass
    elif base == "pnpm-lock.yaml":
        # Match `/pkg@1.2.3:` or `pkg@1.2.3:` in packages: section
        for m in re.finditer(r"^\s+['\"]?/?(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@(\d+\.[0-9A-Za-z._-]+)", text, re.MULTILINE):
            add_pkg("npm", m.group(1), m.group(2), direct=False)
    elif base == "yarn.lock":
        cur_names: list[str] = []
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            if not line[0].isspace() and line.endswith(":"):
                cur_names = []
                for spec in line[:-1].split(","):
                    spec = spec.strip().strip('"')
                    m = re.match(r"^(@?[^@]+)@", spec)
                    if m:
                        cur_names.append(m.group(1))
            elif cur_names and line.strip().startswith("version"):
                vm = re.search(r'"?(\d+\.[0-9A-Za-z._-]+)"?', line.split("version", 1)[1])
                if vm:
                    for n in cur_names:
                        add_pkg("npm", n, vm.group(1), direct=False)
                    cur_names = []
    elif base == "requirements.txt" or (base.startswith("requirements") and base.endswith(".txt")):
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)?\s*([A-Za-z0-9._+-]*)", line)
            if m:
                add_pkg("PyPI", m.group(1), m.group(2), direct=True)
    elif base == "pyproject.toml":
        in_deps = False
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("dependencies") and "[" in s:
                in_deps = True
                if "]" in s:
                    for q in re.findall(r'["\']([^"\']+)["\']', s):
                        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)?\s*([A-Za-z0-9._+-]*)", q)
                        if m:
                            add_pkg("PyPI", m.group(1), m.group(2), direct=True)
                    in_deps = False
                continue
            if in_deps:
                if "]" in s:
                    in_deps = False
                for q in re.findall(r'["\']([^"\']+)["\']', s):
                    m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)?\s*([A-Za-z0-9._+-]*)", q)
                    if m:
                        add_pkg("PyPI", m.group(1), m.group(2), direct=True)
    elif base in ("uv.lock", "poetry.lock", "Cargo.lock"):
        eco = "crates.io" if base == "Cargo.lock" else "PyPI"
        cur_name = ""
        for line in text.splitlines():
            s = line.strip()
            if s == "[[package]]":
                cur_name = ""
            elif s.startswith("name = "):
                cur_name = s.split("=", 1)[1].strip().strip('"')
            elif s.startswith("version = ") and cur_name:
                ver = s.split("=", 1)[1].strip().strip('"')
                add_pkg(eco, cur_name, ver, direct=False)
                cur_name = ""
    elif base == "Cargo.toml":
        in_deps = False
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("["):
                in_deps = s in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]")
                continue
            if in_deps and "=" in s and not s.startswith("#"):
                k, v = s.split("=", 1)
                vm = re.search(r'"([0-9][^"]*)"', v)
                add_pkg("crates.io", k.strip(), vm.group(1) if vm else "", direct=True)
    elif base == "go.mod":
        in_req = False
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("require ("):
                in_req = True
                continue
            if in_req and s == ")":
                in_req = False
                continue
            if s.startswith("require "):
                parts = s[8:].split()
                if len(parts) >= 2:
                    add_pkg("Go", parts[0], parts[1].lstrip("v"), direct=True)
            elif in_req and s and not s.startswith("//"):
                parts = s.split()
                if len(parts) >= 2:
                    add_pkg("Go", parts[0], parts[1].lstrip("v"), direct=("// indirect" not in s))
    elif base == "Gemfile.lock":
        in_specs = False
        for line in text.splitlines():
            if line.strip() == "specs:":
                in_specs = True
                continue
            if in_specs and (not line or not line.startswith(" ")):
                in_specs = False
                continue
            if in_specs:
                m = re.match(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([0-9][^\s)]*)\)", line)
                if m:
                    add_pkg("RubyGems", m.group(1), m.group(2), direct=False)
    elif base == "composer.lock":
        try:
            data = json.loads(text)
            for section in ("packages", "packages-dev"):
                for item in data.get(section) or []:
                    if isinstance(item, dict) and item.get("name"):
                        add_pkg("Packagist", str(item["name"]), str(item.get("version") or "").lstrip("v"), direct=False)
        except json.JSONDecodeError:
            pass
    elif base == "composer.json":
        try:
            data = json.loads(text)
            for section in ("require", "require-dev"):
                for name, ver in (data.get(section) or {}).items():
                    if "/" in name:
                        add_pkg("Packagist", name, re.sub(r"^[\^~>=< ]+", "", str(ver or "")), direct=True)
        except json.JSONDecodeError:
            pass


def query_osv_vulnerabilities(packages: list[dict], timeout: int = 8) -> list[dict]:
    pinned = [
        p for p in packages
        if p.get("version") and re.match(r"^\d+\.\d+", p["version"]) and "*" not in p["version"]
    ]
    if not pinned:
        return []

    batch = pinned[:400]
    queries = [
        {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
        for p in batch
    ]
    try:
        data, _ = http_json(
            "https://api.osv.dev/v1/querybatch",
            headers={"Content-Type": "application/json"},
            data=json.dumps({"queries": queries}).encode("utf-8"),
            timeout=timeout,
        )
    except Exception:
        return []

    results = (data or {}).get("results") if isinstance(data, dict) else []
    if not isinstance(results, list):
        return []

    vulns = []
    seen_ids = set()
    for pkg, res in zip(batch, results):
        for v in (res.get("vulns") or [] if isinstance(res, dict) else []):
            vid = str(v.get("id") or "")
            if not vid:
                continue
            key = (pkg["name"].lower(), vid)
            if key in seen_ids:
                continue
            seen_ids.add(key)
            vulns.append(
                {
                    "id": vid,
                    "package": pkg["name"],
                    "version": pkg["version"],
                    "ecosystem": pkg["ecosystem"],
                    "modified": str(v.get("modified") or "")[:10],
                }
            )
    return vulns


def _run_optional_external_scanners(proj_dir: str, findings: list[dict]) -> list[str]:
    used = ["built-in SAST"]
    if shutil.which("gitleaks"):
        used.append("gitleaks")
        try:
            p = subprocess.run(
                ["gitleaks", "detect", "--source", proj_dir, "--no-git", "--report-format", "json", "--report-path", "/dev/stdout"],
                capture_output=True, text=True, timeout=10,
            )
            if p.stdout.strip().startswith("["):
                for item in json.loads(p.stdout)[:30]:
                    _add_finding(
                        findings,
                        "HIGH",
                        f"gitleaks:{item.get('RuleID', 'secret')}",
                        item.get("Description") or "Secret detected by gitleaks",
                        item.get("File") or "",
                        int(item.get("StartLine") or 1),
                        "(redacted secret match)",
                    )
        except Exception:
            pass
    if shutil.which("trivy"):
        used.append("trivy")
        try:
            p = subprocess.run(
                ["trivy", "fs", "--scanners", "misconfig,secret", "--format", "json", "--quiet", proj_dir],
                capture_output=True, text=True, timeout=15,
            )
            if p.stdout.strip().startswith("{"):
                data = json.loads(p.stdout)
                for res in (data.get("Results") or [])[:20]:
                    target = res.get("Target") or ""
                    for m in (res.get("Misconfigurations") or [])[:15]:
                        sev = str(m.get("Severity") or "MEDIUM").upper()
                        if sev not in SEVERITY_ORDER:
                            sev = "MEDIUM"
                        _add_finding(findings, sev, f"trivy:{m.get('ID', 'misconfig')}", m.get("Title") or "Misconfiguration", target, 1, m.get("Message") or "")
        except Exception:
            pass
    return used


def scan_open_traps(proj_dir: str) -> tuple[list[dict], str]:
    """Ultra-fast (<20ms) check of open-time/agent-time/install-time traps for the automatic pre-launch gate.

    Returns (high_confidence_findings, fingerprint_sha256).
    """
    findings: list[dict] = []
    real_root = os.path.realpath(proj_dir)
    hasher = hashlib.sha256()

    _scan_git_config_traps(proj_dir, findings)

    candidate_rel_paths = [
        ".vscode/tasks.json",
        ".vscode/settings.json",
        ".vscode/mcp.json",
        ".mcp.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        "opencode.json",
        ".opencode.json",
        "CLAUDE.md",
        "AGENTS.md",
        "AGENT.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".github/copilot-instructions.md",
        "README.md",
        ".devcontainer/devcontainer.json",
        ".devcontainer.json",
        "mise.toml",
        ".mise.toml",
        "package.json",
        "setup.py",
        ".npmrc",
        "pip.conf",
    ]

    # Include .cursor/rules/* if present
    cursor_rules_dir = os.path.join(proj_dir, ".cursor", "rules")
    if os.path.isdir(cursor_rules_dir) and not os.path.islink(cursor_rules_dir):
        try:
            for fn in sorted(os.listdir(cursor_rules_dir))[:20]:
                candidate_rel_paths.append(os.path.join(".cursor", "rules", fn))
        except OSError:
            pass

    for rel in candidate_rel_paths:
        full = os.path.join(proj_dir, rel)
        if os.path.islink(full):
            target = os.path.realpath(full)
            if not (target == real_root or target.startswith(real_root + os.sep)):
                _add_finding(findings, "CRITICAL", "symlink-escape", "Symlink points outside repository root", rel, 1, f"-> {target}", trap=True)
                hasher.update(f"link:{rel}:{target}".encode("utf-8"))
            continue
        if not os.path.isfile(full):
            continue
        try:
            st = os.stat(full)
            if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
                continue
            with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        before = len(findings)
        _scan_text_content(rel, text, findings)
        if len(findings) > before:
            hasher.update(rel.encode("utf-8"))
            hasher.update(hashlib.sha256(text.encode("utf-8", errors="ignore")).digest())

    # Only gate on high-confidence open/agent/install traps (CRITICAL or HIGH with trap=True)
    traps = [f for f in findings if f.get("open_trap") and f["severity"] in ("CRITICAL", "HIGH")]
    traps.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["file"], f["line"]))
    return (traps, hasher.hexdigest()[:16])


def trust_file_path() -> str:
    return os.path.join(state_dir(), "trust.json")


def is_trusted_fingerprint(proj_dir: str, fingerprint: str) -> bool:
    if not fingerprint:
        return True
    path = trust_file_path()
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        rec = (data if isinstance(data, dict) else {}).get(os.path.realpath(proj_dir))
        return isinstance(rec, dict) and rec.get("fingerprint") == fingerprint
    except (OSError, json.JSONDecodeError):
        return False


def record_trusted_fingerprint(proj_dir: str, fingerprint: str):
    path = trust_file_path()
    data: dict = {}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            data = {}
    data[os.path.realpath(proj_dir)] = {
        "fingerprint": fingerprint,
        "trusted_at": int(time.time()),
    }
    atomic_write_json(path, data)


def scan_local_repo(proj_dir: str, check_osv: bool = True) -> dict:
    findings: list[dict] = []
    packages: list[dict] = []
    pkg_seen: set[tuple[str, str, str]] = set()
    files_scanned = 0
    bytes_read = 0
    manifests_found: list[str] = []
    real_root = os.path.realpath(proj_dir)

    _scan_git_config_traps(proj_dir, findings)

    allowed_dotfiles_dirs = {".vscode", ".github", ".claude", ".cursor", ".devcontainer", ".husky", ".githooks"}

    for root, dirs, files in os.walk(proj_dir, followlinks=False):
        dirs[:] = [
            d for d in dirs
            if d not in SKIP_DIRS
            and not os.path.islink(os.path.join(root, d))
            and (not d.startswith(".") or d in allowed_dotfiles_dirs)
        ]
        for fname in files:
            if files_scanned >= MAX_SCAN_FILES or bytes_read >= MAX_TOTAL_BYTES:
                break
            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, proj_dir)

            # Symlink escape check (never follow symlinks!)
            if os.path.islink(full_path):
                target = os.path.realpath(full_path)
                if not (target == real_root or target.startswith(real_root + os.sep)):
                    _add_finding(findings, "CRITICAL", "symlink-escape", "Symlink points outside repository root", rel_path, 1, f"-> {target}", trap=True)
                continue

            ext = os.path.splitext(fname)[1].lower()
            if ext in BINARY_EXTS:
                continue
            try:
                st = os.stat(full_path)
            except OSError:
                continue
            if st.st_size == 0:
                continue

            # Detect unexpected committed binary executables
            try:
                with open(full_path, "rb") as bf:
                    magic = bf.read(4)
            except OSError:
                continue
            exec_hit = next((label for sig, label in EXEC_MAGIC if magic.startswith(sig)), None)
            if exec_hit:
                _add_finding(
                    findings,
                    "HIGH",
                    "committed-binary",
                    f"Committed executable binary ({exec_hit}) inside repository",
                    rel_path,
                    1,
                    f"{exec_hit} ({st.st_size // 1024} KB)",
                )
                continue

            is_manifest = fname in MANIFEST_NAMES or (fname.startswith("requirements") and fname.endswith(".txt"))
            limit = 6 * 1024 * 1024 if is_manifest else MAX_FILE_BYTES
            if st.st_size > limit or (bytes_read + st.st_size) > MAX_TOTAL_BYTES:
                continue
            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue

            files_scanned += 1
            bytes_read += st.st_size
            if is_manifest:
                manifests_found.append(rel_path)
                _extract_sbom_from_file(rel_path, text, packages, pkg_seen)
            if st.st_size <= MAX_FILE_BYTES:
                _scan_text_content(rel_path, text, findings)

    scanners = _run_optional_external_scanners(proj_dir, findings)
    vulns = query_osv_vulnerabilities(packages) if check_osv else []
    if check_osv and packages:
        scanners.append("OSV.dev")

    return _finalize_report(
        target=os.path.basename(proj_dir),
        scope="local full tree",
        files_scanned=files_scanned,
        manifests=manifests_found,
        findings=findings,
        packages=packages,
        vulns=vulns,
        scanners=scanners,
    )


def _fetch_remote_file(origin: dict, meta: dict, rel_path: str) -> str:
    prov = origin["provider"]
    host = origin["host"]
    scheme = origin.get("scheme", "https")
    full_name = meta.get("full_name") or ""
    branch = meta.get("default_branch") or "HEAD"
    try:
        if prov == "github":
            if origin.get("auth_source") == "gh" and shutil.which("gh"):
                p = subprocess.run(
                    ["gh", "api", "--hostname", host, "-H", "Accept: application/vnd.github.raw+json", f"repos/{full_name}/contents/{rel_path}"],
                    capture_output=True, text=True, timeout=4,
                )
                return p.stdout if p.returncode == 0 else ""
            tok = resolve_token(origin)
            base = "https://api.github.com" if host == "github.com" else f"{scheme}://{host}/api/v3"
            headers = {"Accept": "application/vnd.github.raw+json"}
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
            return http_text(f"{base}/repos/{full_name}/contents/{rel_path}", headers=headers, timeout=4)
        if prov == "gitlab":
            tok = resolve_token(origin)
            pid = urllib.parse.quote(str(meta.get("repo_id") or full_name), safe="")
            fp = urllib.parse.quote(rel_path, safe="")
            return http_text(
                f"{scheme}://{host}/api/v4/projects/{pid}/repository/files/{fp}/raw?ref={urllib.parse.quote(branch, safe='')}",
                headers={"PRIVATE-TOKEN": tok},
                timeout=4,
            )
        if prov in ("gitea", "forgejo", "codeberg"):
            tok = resolve_token(origin)
            return http_text(
                f"{scheme}://{host}/api/v1/repos/{full_name}/raw/{urllib.parse.quote(rel_path)}",
                headers={"Authorization": f"token {tok}"},
                timeout=4,
            )
        if prov == "bitbucket":
            headers = bitbucket_auth_headers(origin)
            return http_text(
                f"https://api.bitbucket.org/2.0/repositories/{full_name}/src/{urllib.parse.quote(branch, safe='')}/{rel_path}",
                headers=headers,
                timeout=4,
            )
    except Exception:
        return ""
    return ""


def scan_remote_repo(meta: dict, check_osv: bool = True) -> dict:
    findings: list[dict] = []
    packages: list[dict] = []
    pkg_seen: set[tuple[str, str, str]] = set()
    manifests_found: list[str] = []
    files_scanned = 0

    origin = find_origin_for_repo(meta)
    _, top_entries, _ = fetch_remote_live_details(meta)
    top_names = {name for _, name, _ in top_entries}

    priority_files = [
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "pyproject.toml",
        "requirements.txt",
        "uv.lock",
        "poetry.lock",
        "setup.py",
        "Cargo.toml",
        "Cargo.lock",
        "go.mod",
        "Gemfile.lock",
        "composer.json",
        "composer.lock",
        "Makefile",
        "Dockerfile",
        "install.sh",
        ".envrc",
        ".npmrc",
        ".mcp.json",
        "CLAUDE.md",
        "AGENTS.md",
        ".cursorrules",
        ".vscode/tasks.json",
        ".vscode/settings.json",
        ".vscode/mcp.json",
        ".claude/settings.json",
        ".devcontainer/devcontainer.json",
    ]
    to_fetch = [f for f in priority_files if ("/" in f or f in top_names)]

    if origin and to_fetch:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = {pool.submit(_fetch_remote_file, origin, meta, path): path for path in to_fetch}
            for fut in concurrent.futures.as_completed(futs):
                path = futs[fut]
                text = fut.result() or ""
                if not text:
                    continue
                files_scanned += 1
                if os.path.basename(path) in MANIFEST_NAMES:
                    manifests_found.append(path)
                    _extract_sbom_from_file(path, text, packages, pkg_seen)
                if len(text) <= MAX_FILE_BYTES:
                    _scan_text_content(path, text, findings)

    scanners = ["built-in SAST (remote pre-clone)"]
    vulns = query_osv_vulnerabilities(packages) if check_osv else []
    if check_osv and packages:
        scanners.append("OSV.dev")

    return _finalize_report(
        target=meta.get("full_name") or meta.get("name") or "remote",
        scope="remote manifests, agent/editor configs & install scripts",
        files_scanned=files_scanned,
        manifests=manifests_found,
        findings=findings,
        packages=packages,
        vulns=vulns,
        scanners=scanners,
    )


def _finalize_report(
    target: str,
    scope: str,
    files_scanned: int,
    manifests: list[str],
    findings: list[dict],
    packages: list[dict],
    vulns: list[dict],
    scanners: list[str],
) -> dict:
    deduped = []
    seen_f = set()
    for f in findings:
        k = (f["rule"], f["file"], f["line"])
        if k in seen_f:
            continue
        seen_f.add(k)
        deduped.append(f)
    deduped.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["file"], f["line"]))

    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in deduped:
        if f["severity"] in counts:
            counts[f["severity"]] += 1

    if counts["CRITICAL"] > 0:
        risk = "CRITICAL"
    elif counts["HIGH"] > 0 or len(vulns) >= 5:
        risk = "HIGH"
    elif counts["MEDIUM"] > 0 or len(vulns) > 0:
        risk = "MEDIUM"
    elif counts["LOW"] > 0:
        risk = "LOW"
    else:
        risk = "CLEAN"

    ecosystems: dict[str, int] = {}
    copyleft_pkgs: list[str] = []
    for p in packages:
        eco = p["ecosystem"]
        ecosystems[eco] = ecosystems.get(eco, 0) + 1
        lic = str(p.get("license") or "").upper()
        if any(tag in lic for tag in ("GPL", "AGPL", "SSPL")):
            copyleft_pkgs.append(f"{p['name']} ({p['license']})")

    return {
        "target": target,
        "scope": scope,
        "risk": risk,
        "files_scanned": files_scanned,
        "manifests": sorted(set(manifests)),
        "counts": counts,
        "findings": deduped,
        "packages": packages,
        "ecosystems": ecosystems,
        "copyleft": sorted(set(copyleft_pkgs)),
        "vulns": vulns,
        "scanners": scanners,
    }


def export_cyclonedx_sbom(report: dict) -> dict:
    purl_types = {
        "npm": "npm",
        "PyPI": "pypi",
        "crates.io": "cargo",
        "Go": "golang",
        "RubyGems": "gem",
        "Packagist": "composer",
    }
    components = []
    for p in report.get("packages") or []:
        ptype = purl_types.get(p["ecosystem"], "generic")
        ver = p.get("version") or ""
        purl = f"pkg:{ptype}/{urllib.parse.quote(p['name'], safe='/@')}" + (f"@{urllib.parse.quote(ver)}" if ver else "")
        comp: dict = {"type": "library", "name": p["name"], "purl": purl}
        if ver:
            comp["version"] = ver
        if p.get("license"):
            comp["licenses"] = [{"license": {"id": p["license"]}}]
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "dev-projects", "name": "dev-project", "version": "0.3.0"}],
            "component": {"type": "application", "name": report.get("target") or "repository"},
        },
        "components": components,
    }
