"""Zero-dependency SAST scanner, CycloneDX SBOM generator, and OSV.dev CVE checker."""

from __future__ import annotations

import concurrent.futures
import datetime
import json
import os
import re
import shutil
import subprocess
import urllib.parse
import uuid

from .origins import (
    fetch_remote_live_details,
    find_origin_for_repo,
    http_json,
    http_text,
    resolve_token,
    bitbucket_auth_headers,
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
    ".so", ".dll", ".dylib", ".exe", ".bin", ".o", ".a", ".pyc", ".class", ".wasm",
    ".sqlite", ".db", ".glb", ".gltf", ".fbx", ".blend", ".vox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB per source file
MAX_SCAN_FILES = 1500

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# High-signal supply-chain, trojan, secret, and dangerous-sink SAST rules
SAST_RULES = [
    # --- CRITICAL: Supply-chain / backdoor / obfuscated execution ---
    (
        "CRITICAL",
        "pipe-to-shell",
        "Remote script piped directly into shell",
        re.compile(r"\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b", re.IGNORECASE),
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
        re.compile(r"powershell(?:\.exe)?[^\n]*(?:-enc|-encodedcommand|downloadstring|iex\s*\()", re.IGNORECASE),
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
    # --- LOW: Worth noting in untrusted repos ---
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


def _add_finding(findings: list[dict], sev: str, rule: str, title: str, rel_path: str, line_no: int, snippet: str):
    findings.append(
        {
            "severity": sev,
            "rule": rule,
            "title": title,
            "file": rel_path,
            "line": line_no,
            "snippet": snippet.strip()[:160],
        }
    )


def _scan_text_content(rel_path: str, text: str, findings: list[dict]):
    ext = os.path.splitext(rel_path)[1].lower()
    base = os.path.basename(rel_path).lower()
    is_doc = ext in (".md", ".rst", ".txt", ".adoc") or base.startswith("readme") or base.startswith("license")
    is_test = "/test" in f"/{rel_path.lower()}" or base.startswith("test_") or ".test." in base or ".spec." in base

    # Special structured checks first
    if base == "tasks.json" and ".vscode" in rel_path.replace("\\", "/"):
        if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
            _add_finding(
                findings,
                "CRITICAL",
                "vscode-autorun",
                "VS Code task configured with runOn: folderOpen (auto-executes on open!)",
                rel_path,
                1,
                '"runOn": "folderOpen"',
            )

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
        _add_finding(findings, "MEDIUM", "direnv-envrc", "Repository contains .envrc (auto-executed if direnv allowed)", rel_path, 1, text.splitlines()[0] if text.splitlines() else ".envrc")

    # Line-by-line regex rules
    if is_doc:
        return

    for idx, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        # Detect suspicious giant obfuscated single-line JS/PY blobs outside lockfiles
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
                # Skip obvious placeholder examples
                if rule_id == "hardcoded-secret" and re.search(r"(?:EXAMPLE|YOUR_|XXXX|dummy|placeholder|test_)", line, re.IGNORECASE):
                    continue
                _add_finding(findings, sev, rule_id, title, rel_path, idx, line)


# ---------------- SBOM extraction ----------------

def _extract_sbom_from_file(rel_path: str, text: str, packages: list[dict], seen: set[tuple[str, str, str]]):
    base = os.path.basename(rel_path)

    def add_pkg(ecosystem: str, name: str, version: str, direct: bool = True, source: str = ""):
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
                "source": source or rel_path,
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
                    if name and ver:
                        add_pkg("npm", name, ver, direct=(pkg_path.count("node_modules/") == 1))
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
                            if re.match(r"^\d+\.\d+", clean_v):
                                add_pkg("npm", name, clean_v, direct=True)
                            else:
                                add_pkg("npm", name, str(ver or ""), direct=True)
        except json.JSONDecodeError:
            pass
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
    elif base == "Cargo.lock":
        cur_name = ""
        for line in text.splitlines():
            s = line.strip()
            if s == "[[package]]":
                cur_name = ""
            elif s.startswith("name = "):
                cur_name = s.split("=", 1)[1].strip().strip('"')
            elif s.startswith("version = ") and cur_name:
                ver = s.split("=", 1)[1].strip().strip('"')
                add_pkg("crates.io", cur_name, ver, direct=False)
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
                k = k.strip()
                vm = re.search(r'"([0-9][^"]*)"', v)
                add_pkg("crates.io", k, vm.group(1) if vm else "", direct=True)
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
    """Batch-query api.osv.dev for pinned package versions. Returns list of vuln dicts."""
    # Prefer exact pinned semver-like versions (OSV requires concrete versions)
    pinned = [
        p for p in packages
        if p.get("version") and re.match(r"^\d+\.\d+", p["version"]) and "*" not in p["version"]
    ]
    if not pinned:
        return []

    # Cap to 400 queries per batch for speed
    batch = pinned[:400]
    queries = [
        {
            "package": {"name": p["name"], "ecosystem": p["ecosystem"]},
            "version": p["version"],
        }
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
    """If gitleaks/trivy/semgrep are installed, run them with tight timeouts and merge."""
    used = ["built-in SAST"]
    if shutil.which("gitleaks"):
        used.append("gitleaks")
        try:
            p = subprocess.run(
                ["gitleaks", "detect", "--source", proj_dir, "--no-git", "--report-format", "json", "--report-path", "/dev/stdout"],
                capture_output=True,
                text=True,
                timeout=10,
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
    return used


def scan_local_repo(proj_dir: str, check_osv: bool = True) -> dict:
    findings: list[dict] = []
    packages: list[dict] = []
    pkg_seen: set[tuple[str, str, str]] = set()
    files_scanned = 0
    manifests_found: list[str] = []

    manifest_names = {
        "package.json", "package-lock.json", "requirements.txt", "pyproject.toml",
        "Cargo.toml", "Cargo.lock", "go.mod", "composer.json",
    }

    for root, dirs, files in os.walk(proj_dir):
        # Allow .vscode and .github, skip heavy/internal dirs
        dirs[:] = [
            d for d in dirs
            if d not in SKIP_DIRS and (not d.startswith(".") or d in (".vscode", ".github"))
        ]
        for fname in files:
            if files_scanned >= MAX_SCAN_FILES:
                break
            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, proj_dir)
            ext = os.path.splitext(fname)[1].lower()
            if ext in BINARY_EXTS:
                continue
            try:
                st = os.stat(full_path)
            except OSError:
                continue
            is_manifest = fname in manifest_names or (fname.startswith("requirements") and fname.endswith(".txt"))
            # Lockfiles can be >512KB; allow up to 6MB for SBOM parsing
            limit = 6 * 1024 * 1024 if is_manifest else MAX_FILE_BYTES
            if st.st_size == 0 or st.st_size > limit:
                continue
            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue

            files_scanned += 1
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
    """Remote pre-clone security triage: inspects key manifests, install scripts, and CI files via API."""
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
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "Cargo.toml",
        "Cargo.lock",
        "go.mod",
        "composer.json",
        "Makefile",
        "Dockerfile",
        "install.sh",
        ".envrc",
        ".vscode/tasks.json",
    ]
    to_fetch = [f for f in priority_files if ("/" in f or f in top_names)]

    if origin and to_fetch:
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            futs = {pool.submit(_fetch_remote_file, origin, meta, path): path for path in to_fetch}
            for fut in concurrent.futures.as_completed(futs):
                path = futs[fut]
                text = fut.result() or ""
                if not text:
                    continue
                files_scanned += 1
                if os.path.basename(path) in ("package.json", "package-lock.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "Cargo.lock", "go.mod", "composer.json"):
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
        scope="remote manifests & install scripts (clone for full code scan)",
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
    # Deduplicate identical (rule, file, line)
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
    for p in packages:
        eco = p["ecosystem"]
        ecosystems[eco] = ecosystems.get(eco, 0) + 1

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
        "vulns": vulns,
        "scanners": scanners,
    }


def export_cyclonedx_sbom(report: dict) -> dict:
    """Convert scan report packages into a valid CycloneDX 1.5 JSON SBOM."""
    purl_types = {
        "npm": "npm",
        "PyPI": "pypi",
        "crates.io": "cargo",
        "Go": "golang",
        "Packagist": "composer",
    }
    components = []
    for p in report.get("packages") or []:
        ptype = purl_types.get(p["ecosystem"], "generic")
        ver = p.get("version") or ""
        purl = f"pkg:{ptype}/{urllib.parse.quote(p['name'], safe='/@')}" + (f"@{urllib.parse.quote(ver)}" if ver else "")
        comp = {
            "type": "library",
            "name": p["name"],
            "purl": purl,
        }
        if ver:
            comp["version"] = ver
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "dev-projects", "name": "dev-project", "version": "0.2.0"}],
            "component": {"type": "application", "name": report.get("target") or "repository"},
        },
        "components": components,
    }
