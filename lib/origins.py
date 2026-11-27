"""Configuration loading, multi-provider remote origin discovery, fetching, and caching."""

from __future__ import annotations

import base64
import concurrent.futures
import datetime
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

SCHEMA_VERSION = 3

PROVIDER_LABELS = {
    "github": "GitHub",
    "gitlab": "GitLab",
    "bitbucket": "Bitbucket",
    "gitea": "Gitea",
    "forgejo": "Forgejo",
    "codeberg": "Codeberg",
    "azure": "Azure DevOps",
    "sourcehut": "SourceHut",
}

DEFAULT_HOSTS = {
    "github": "github.com",
    "gitlab": "gitlab.com",
    "bitbucket": "bitbucket.org",
    "codeberg": "codeberg.org",
    "azure": "dev.azure.com",
    "sourcehut": "git.sr.ht",
}


def config_dir() -> str:
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(xdg, "dev-projects")


def config_path() -> str:
    return os.path.join(config_dir(), "config.json")


def legacy_origins_path() -> str:
    return os.path.join(config_dir(), "origins.json")


def state_dir() -> str:
    xdg = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return os.path.join(xdg, "dev-projects")


def load_config() -> dict:
    """Load ~/.config/dev-projects/config.json (merging legacy origins.json if present)."""
    cfg: dict = {}
    for path in (legacy_origins_path(), config_path()):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                cfg.update(data)
            elif isinstance(data, list):
                cfg["origins"] = data
        except (OSError, json.JSONDecodeError):
            pass
    return cfg


def is_config_file_safe(path: str) -> bool:
    """Refuse to execute commands from config files writable by group or others."""
    if not os.path.isfile(path):
        return True
    try:
        st = os.stat(path)
        if st.st_uid != os.getuid():
            return False
        return (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) == 0
    except OSError:
        return False


def resolve_secret(obj: dict, prefix: str = "token") -> str:
    """Resolve a secret from _<prefix>, <prefix>, <prefix>_env, or <prefix>_cmd (without shell=True)."""
    cached = obj.get(f"_{prefix}")
    if cached:
        return str(cached).strip()
    if obj.get(prefix):
        return str(obj[prefix]).strip()
    env_key = obj.get(f"{prefix}_env")
    if env_key:
        val = os.environ.get(str(env_key), "").strip()
        if val:
            return val
    cmd = obj.get(f"{prefix}_cmd")
    if cmd:
        if not is_config_file_safe(config_path()) or not is_config_file_safe(legacy_origins_path()):
            return ""
        try:
            argv = shlex.split(str(cmd))
            if not argv:
                return ""
            proc = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                return proc.stdout.strip()
        except Exception:
            pass
    return ""


def resolve_token(origin: dict) -> str:
    return resolve_secret(origin, "token")


def strip_scheme(url_or_host: str) -> tuple[str, str]:
    s = (url_or_host or "").strip().rstrip("/")
    if not s:
        return ("https", "")
    if "://" in s:
        parsed = urllib.parse.urlparse(s)
        return (parsed.scheme or "https", parsed.netloc)
    return ("https", s)


def parse_gh_hosts() -> list[dict]:
    if not shutil.which("gh"):
        return []
    gh_cfg = os.environ.get("GH_CONFIG_DIR") or os.path.join(
        os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
        "gh",
    )
    hosts_yml = os.path.join(gh_cfg, "hosts.yml")
    hosts: list[tuple[str, str]] = []
    if os.path.isfile(hosts_yml):
        try:
            cur_host = None
            cur_proto = "https"
            with open(hosts_yml, "r", encoding="utf-8") as fh:
                for line in fh:
                    m = re.match(r"^([A-Za-z0-9._-]+):\s*$", line)
                    if m:
                        if cur_host:
                            hosts.append((cur_host, cur_proto))
                        cur_host = m.group(1)
                        cur_proto = "https"
                    elif cur_host:
                        pm = re.match(r"^\s+git_protocol:\s*(\S+)", line)
                        if pm:
                            cur_proto = pm.group(1).strip().strip("'\"")
            if cur_host:
                hosts.append((cur_host, cur_proto))
        except OSError:
            pass
    if not hosts:
        try:
            p = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True, timeout=3)
            if p.returncode == 0:
                hosts.append(("github.com", "https"))
        except Exception:
            pass
    return [
        {
            "id": f"github:{host}",
            "provider": "github",
            "host": host,
            "scheme": "https",
            "label": "GitHub" if host == "github.com" else f"GitHub ({host})",
            "protocol": proto,
            "auth_source": "gh",
        }
        for host, proto in hosts
    ]


def parse_glab_hosts() -> list[dict]:
    cfg_dir = os.environ.get("GLAB_CONFIG_DIR") or os.path.join(
        os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
        "glab-cli",
    )
    cfg_file = os.path.join(cfg_dir, "config.yml")
    if not os.path.isfile(cfg_file):
        return []
    origins = []
    try:
        in_hosts = False
        cur_host = None
        cur_data: dict[str, str] = {}
        with open(cfg_file, "r", encoding="utf-8") as fh:
            for raw in fh:
                if re.match(r"^hosts:\s*$", raw):
                    in_hosts = True
                    continue
                if in_hosts and raw and not raw[0].isspace():
                    break
                if not in_hosts:
                    continue
                hm = re.match(r"^  ([A-Za-z0-9._:-]+):\s*$", raw)
                if hm:
                    if cur_host and cur_data.get("token"):
                        origins.append((cur_host, dict(cur_data)))
                    cur_host = hm.group(1)
                    cur_data = {}
                elif cur_host:
                    km = re.match(r"^    ([a-zA-Z0-9_]+):\s*(.*)$", raw)
                    if km:
                        cur_data[km.group(1)] = km.group(2).strip().strip("'\"")
        if cur_host and cur_data.get("token"):
            origins.append((cur_host, dict(cur_data)))
    except OSError:
        return []

    return [
        {
            "id": f"gitlab:{host}",
            "provider": "gitlab",
            "host": host,
            "scheme": data.get("api_protocol") or "https",
            "label": "GitLab" if host == "gitlab.com" else f"GitLab ({host})",
            "protocol": data.get("git_protocol") or "https",
            "auth_source": "glab",
            "_token": data.get("token", ""),
        }
        for host, data in origins
    ]


def parse_tea_logins() -> list[dict]:
    cfg_file = os.path.join(
        os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
        "tea",
        "config.yml",
    )
    if not os.path.isfile(cfg_file):
        return []
    logins = []
    try:
        in_logins = False
        cur: dict[str, str] = {}
        with open(cfg_file, "r", encoding="utf-8") as fh:
            for raw in fh:
                if re.match(r"^logins:\s*$", raw):
                    in_logins = True
                    continue
                if in_logins and raw and not raw[0].isspace() and not raw.startswith("-"):
                    break
                if not in_logins:
                    continue
                if re.match(r"^\s*-\s+", raw):
                    if cur.get("url") and cur.get("token"):
                        logins.append(dict(cur))
                    cur = {}
                    rest = re.sub(r"^\s*-\s+", "", raw)
                    km = re.match(r"^([a-zA-Z0-9_]+):\s*(.*)$", rest)
                    if km:
                        cur[km.group(1)] = km.group(2).strip().strip("'\"")
                else:
                    km = re.match(r"^\s+([a-zA-Z0-9_]+):\s*(.*)$", raw)
                    if km:
                        cur[km.group(1)] = km.group(2).strip().strip("'\"")
        if cur.get("url") and cur.get("token"):
            logins.append(dict(cur))
    except OSError:
        return []

    out = []
    for item in logins:
        scheme, host = strip_scheme(item.get("url", ""))
        if not host:
            continue
        provider = "codeberg" if host.lower() == "codeberg.org" else "gitea"
        label = item.get("name") or ("Codeberg" if provider == "codeberg" else f"Gitea ({host})")
        out.append(
            {
                "id": f"{provider}:{host}",
                "provider": provider,
                "host": host,
                "scheme": scheme,
                "label": label,
                "protocol": "https",
                "auth_source": "tea",
                "_token": item.get("token", ""),
            }
        )
    return out


def discover_env_origins() -> list[dict]:
    found = []
    gh_tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if gh_tok.strip():
        found.append(
            {
                "id": "github:github.com",
                "provider": "github",
                "host": "github.com",
                "scheme": "https",
                "label": "GitHub",
                "protocol": "https",
                "auth_source": "env",
                "_token": gh_tok.strip(),
            }
        )

    gl_tok = os.environ.get("GITLAB_TOKEN") or os.environ.get("GL_TOKEN") or ""
    if gl_tok.strip():
        scheme, host = strip_scheme(os.environ.get("GITLAB_HOST") or "gitlab.com")
        found.append(
            {
                "id": f"gitlab:{host}",
                "provider": "gitlab",
                "host": host,
                "scheme": scheme,
                "label": "GitLab" if host == "gitlab.com" else f"GitLab ({host})",
                "protocol": "https",
                "auth_source": "env",
                "_token": gl_tok.strip(),
            }
        )

    bb_user = os.environ.get("BITBUCKET_USERNAME", "").strip()
    bb_pass = os.environ.get("BITBUCKET_APP_PASSWORD", "").strip()
    bb_tok = os.environ.get("BITBUCKET_TOKEN", "").strip()
    if (bb_user and bb_pass) or bb_tok:
        found.append(
            {
                "id": "bitbucket:bitbucket.org",
                "provider": "bitbucket",
                "host": "bitbucket.org",
                "scheme": "https",
                "label": "Bitbucket",
                "protocol": "https",
                "username": bb_user,
                "auth_source": "env",
                "_token": bb_pass or bb_tok,
                "auth_mode": "basic" if (bb_user and bb_pass) else "bearer",
            }
        )

    for env_prefix, prov, default_url in [
        ("GITEA", "gitea", ""),
        ("FORGEJO", "forgejo", ""),
        ("CODEBERG", "codeberg", "https://codeberg.org"),
    ]:
        tok = os.environ.get(f"{env_prefix}_TOKEN", "").strip()
        url = os.environ.get(f"{env_prefix}_URL", default_url).strip()
        if tok and url:
            scheme, host = strip_scheme(url)
            if host:
                found.append(
                    {
                        "id": f"{prov}:{host}",
                        "provider": prov,
                        "host": host,
                        "scheme": scheme,
                        "label": PROVIDER_LABELS[prov] if host == DEFAULT_HOSTS.get(prov) else f"{PROVIDER_LABELS[prov]} ({host})",
                        "protocol": "https",
                        "auth_source": "env",
                        "_token": tok,
                    }
                )

    az_org = os.environ.get("AZURE_DEVOPS_ORG", "").strip()
    az_pat = os.environ.get("AZURE_DEVOPS_PAT", "").strip()
    if az_org and az_pat:
        found.append(
            {
                "id": f"azure:dev.azure.com/{az_org}",
                "provider": "azure",
                "host": "dev.azure.com",
                "org": az_org,
                "scheme": "https",
                "label": f"Azure DevOps ({az_org})",
                "protocol": "https",
                "auth_source": "env",
                "_token": az_pat,
            }
        )

    srht_tok = os.environ.get("SOURCEHUT_TOKEN", "").strip()
    if srht_tok:
        scheme, host = strip_scheme(os.environ.get("SOURCEHUT_HOST") or "git.sr.ht")
        found.append(
            {
                "id": f"sourcehut:{host}",
                "provider": "sourcehut",
                "host": host,
                "scheme": scheme,
                "label": "SourceHut",
                "protocol": "https",
                "auth_source": "env",
                "_token": srht_tok,
            }
        )
    return found


def load_user_config_origins() -> tuple[list[dict], set[str]]:
    cfg = load_config()
    items = cfg.get("origins") if isinstance(cfg.get("origins"), list) else []
    configured = []
    disabled_keys = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        provider = str(item.get("type") or item.get("provider") or "").strip().lower()
        if provider not in PROVIDER_LABELS:
            continue
        raw_host = str(item.get("url") or item.get("host") or DEFAULT_HOSTS.get(provider, "")).strip()
        scheme, host = strip_scheme(raw_host)
        if not host:
            continue
        org = str(item.get("org") or "").strip()
        key_id = f"{provider}:{host}/{org}" if org else f"{provider}:{host}"
        if item.get("enabled") is False:
            disabled_keys.add(key_id.lower())
            continue
        label = str(item.get("name") or item.get("label") or "").strip()
        if not label:
            base = PROVIDER_LABELS[provider]
            if org:
                label = f"{base} ({org})"
            elif host == DEFAULT_HOSTS.get(provider):
                label = base
            else:
                label = f"{base} ({host})"
        configured.append(
            {
                "id": key_id,
                "provider": provider,
                "host": host,
                "org": org,
                "scheme": scheme,
                "label": label,
                "protocol": str(item.get("protocol") or "https").lower(),
                "username": str(item.get("username") or "").strip(),
                "token": item.get("token"),
                "token_env": item.get("token_env"),
                "token_cmd": item.get("token_cmd"),
                "auth_mode": str(item.get("auth_mode") or "").lower(),
                "auth_source": "config",
            }
        )
    return (configured, disabled_keys)


def discover_origins() -> list[dict]:
    configured, disabled_keys = load_user_config_origins()
    ordered: list[dict] = []
    seen: set[str] = set()

    def add(origin: dict):
        oid = origin["id"].lower()
        if oid in disabled_keys or oid in seen:
            return
        seen.add(oid)
        ordered.append(origin)

    for o in configured:
        add(o)
    for o in parse_gh_hosts():
        add(o)
    for o in parse_glab_hosts():
        add(o)
    for o in parse_tea_logins():
        add(o)
    for o in discover_env_origins():
        add(o)
    return ordered


def http_json(url: str, headers: dict[str, str] | None = None, data: bytes | None = None, timeout: int = 12):
    req_headers = {"User-Agent": "dev-projects/0.2", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return json.loads(body) if body.strip() else None, resp_headers


def http_text(url: str, headers: dict[str, str] | None = None, timeout: int = 6) -> str:
    req_headers = {"User-Agent": "dev-projects/0.2"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_next_link(link_header: str) -> str:
    if not link_header:
        return ""
    for part in link_header.split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return ""


def normalize_repo_base(origin: dict, item: dict) -> dict:
    item.setdefault("provider", origin["provider"])
    item.setdefault("origin_id", origin["id"])
    item.setdefault("origin_label", origin["label"])
    item.setdefault("host", origin["host"])
    item.setdefault("auth_source", origin.get("auth_source", ""))
    return item


def fetch_github(origin: dict) -> tuple[bool, list[dict]]:
    host = origin["host"]
    proto = origin.get("protocol", "https")
    raw_items: list[dict] = []

    if origin.get("auth_source") == "gh" and shutil.which("gh"):
        try:
            proc = subprocess.run(
                [
                    "gh",
                    "api",
                    "--hostname",
                    host,
                    "--paginate",
                    "/user/repos?per_page=100&sort=pushed&direction=desc&affiliation=owner,collaborator,organization_member",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0:
                return (False, [])
            raw = proc.stdout.strip()
            decoder = json.JSONDecoder()
            idx = 0
            while idx < len(raw):
                while idx < len(raw) and raw[idx].isspace():
                    idx += 1
                if idx >= len(raw):
                    break
                chunk, idx = decoder.raw_decode(raw, idx)
                raw_items.extend(chunk if isinstance(chunk, list) else [chunk])
        except Exception:
            return (False, [])
    else:
        token = resolve_token(origin)
        if not token:
            return (False, [])
        base = "https://api.github.com" if host == "github.com" else f"{origin.get('scheme', 'https')}://{host}/api/v3"
        url = f"{base}/user/repos?per_page=100&sort=pushed&direction=desc&affiliation=owner,collaborator,organization_member"
        headers = {"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28"}
        pages = 0
        while url and pages < 15:
            try:
                data, resp_headers = http_json(url, headers=headers)
            except Exception:
                return (pages > 0, [])
            if isinstance(data, list):
                raw_items.extend(data)
            url = parse_next_link(resp_headers.get("link", ""))
            pages += 1

    repos = []
    seen = set()
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        full_name = item.get("full_name") or ""
        name = item.get("name") or (full_name.split("/")[-1] if "/" in full_name else full_name)
        if not full_name or not name or full_name.lower() in seen:
            continue
        seen.add(full_name.lower())
        lic = item.get("license")
        lic_spdx = (lic.get("spdx_id") or lic.get("name") or "") if isinstance(lic, dict) else ""
        if lic_spdx == "NOASSERTION":
            lic_spdx = ""
        topics = item.get("topics") if isinstance(item.get("topics"), list) else []
        clone_url = (
            (item.get("ssh_url") if proto == "ssh" else item.get("clone_url"))
            or item.get("clone_url")
            or f"https://{host}/{full_name}.git"
        )
        repos.append(
            normalize_repo_base(
                origin,
                {
                    "full_name": full_name,
                    "name": name,
                    "repo_id": full_name,
                    "clone_url": clone_url,
                    "html_url": item.get("html_url") or f"https://{host}/{full_name}",
                    "private": bool(item.get("private", False)),
                    "visibility": "archived" if item.get("archived") else ("private" if item.get("private") else "public"),
                    "archived": bool(item.get("archived", False)),
                    "fork": bool(item.get("fork", False)),
                    "size_kb": int(item.get("size") or 0),
                    "default_branch": item.get("default_branch") or "",
                    "language": item.get("language") or "",
                    "description": (item.get("description") or "").replace("\r", " ").replace("\n", " ").strip(),
                    "pushed_at": item.get("pushed_at") or "",
                    "created_at": item.get("created_at") or "",
                    "updated_at": item.get("updated_at") or "",
                    "stars": int(item.get("stargazers_count") or 0),
                    "forks": int(item.get("forks_count") or 0),
                    "open_issues": int(item.get("open_issues_count") or 0),
                    "license": lic_spdx,
                    "topics": [str(t) for t in topics[:10]],
                },
            )
        )
    return (True, repos)


def fetch_gitlab(origin: dict) -> tuple[bool, list[dict]]:
    token = resolve_token(origin)
    if not token:
        return (False, [])
    host = origin["host"]
    scheme = origin.get("scheme", "https")
    proto = origin.get("protocol", "https")
    headers = {"PRIVATE-TOKEN": token}
    repos = []
    seen = set()
    page = "1"
    pages = 0

    while page and pages < 15:
        url = (
            f"{scheme}://{host}/api/v4/projects"
            f"?membership=true&per_page=100&page={page}&order_by=last_activity_at&sort=desc&statistics=true"
        )
        try:
            data, resp_headers = http_json(url, headers=headers)
        except Exception:
            return (pages > 0, repos)
        if not isinstance(data, list) or not data:
            break
        for item in data:
            if not isinstance(item, dict):
                continue
            full_name = item.get("path_with_namespace") or ""
            name = item.get("path") or (full_name.split("/")[-1] if "/" in full_name else full_name)
            if not full_name or not name or full_name.lower() in seen:
                continue
            seen.add(full_name.lower())
            gl_vis = str(item.get("visibility") or "private").lower()
            is_arch = bool(item.get("archived", False))
            stats = item.get("statistics") if isinstance(item.get("statistics"), dict) else {}
            repo_bytes = stats.get("repository_size")
            size_kb = int(repo_bytes) // 1024 if isinstance(repo_bytes, (int, float)) else None
            clone_url = (
                (item.get("ssh_url_to_repo") if proto == "ssh" else item.get("http_url_to_repo"))
                or item.get("http_url_to_repo")
                or f"{scheme}://{host}/{full_name}.git"
            )
            topics = item.get("topics") or item.get("tag_list") or []
            repos.append(
                normalize_repo_base(
                    origin,
                    {
                        "full_name": full_name,
                        "name": name,
                        "repo_id": str(item.get("id") or urllib.parse.quote(full_name, safe="")),
                        "clone_url": clone_url,
                        "html_url": item.get("web_url") or f"{scheme}://{host}/{full_name}",
                        "private": gl_vis != "public",
                        "visibility": "archived" if is_arch else gl_vis,
                        "archived": is_arch,
                        "fork": bool(item.get("forked_from_project")),
                        "size_kb": size_kb,
                        "default_branch": item.get("default_branch") or "",
                        "language": "",
                        "description": (item.get("description") or "").replace("\r", " ").replace("\n", " ").strip(),
                        "pushed_at": item.get("last_activity_at") or "",
                        "created_at": item.get("created_at") or "",
                        "updated_at": item.get("last_activity_at") or "",
                        "stars": int(item.get("star_count") or 0),
                        "forks": int(item.get("forks_count") or 0),
                        "open_issues": int(item.get("open_issues_count") or 0),
                        "license": "",
                        "topics": [str(t) for t in topics[:10]] if isinstance(topics, list) else [],
                    },
                )
            )
        page = resp_headers.get("x-next-page", "").strip()
        pages += 1
    return (True, repos)


def bitbucket_auth_headers(origin: dict) -> dict[str, str]:
    token = resolve_token(origin)
    if not token:
        return {}
    username = origin.get("username") or ""
    mode = origin.get("auth_mode") or ("basic" if username else "bearer")
    if mode == "basic" and username:
        b64 = base64.b64encode(f"{username}:{token}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {b64}"}
    return {"Authorization": f"Bearer {token}"}


def fetch_bitbucket(origin: dict) -> tuple[bool, list[dict]]:
    headers = bitbucket_auth_headers(origin)
    if not headers:
        return (False, [])
    proto = origin.get("protocol", "https")
    url = "https://api.bitbucket.org/2.0/repositories?role=member&sort=-updated_on&pagelen=100"
    repos = []
    seen = set()
    pages = 0

    while url and pages < 15:
        try:
            data, _ = http_json(url, headers=headers)
        except Exception:
            return (pages > 0, repos)
        if not isinstance(data, dict):
            break
        for item in data.get("values") or []:
            if not isinstance(item, dict):
                continue
            full_name = item.get("full_name") or ""
            name = item.get("slug") or item.get("name") or (full_name.split("/")[-1] if "/" in full_name else full_name)
            if not full_name or not name or full_name.lower() in seen:
                continue
            seen.add(full_name.lower())
            links = item.get("links") if isinstance(item.get("links"), dict) else {}
            clone_links = {c.get("name"): c.get("href") for c in (links.get("clone") or []) if isinstance(c, dict)}
            clone_url = (
                (clone_links.get("ssh") if proto == "ssh" else clone_links.get("https"))
                or clone_links.get("https")
                or f"https://bitbucket.org/{full_name}.git"
            )
            html_url = (links.get("html") or {}).get("href") or f"https://bitbucket.org/{full_name}"
            mainbranch = item.get("mainbranch") if isinstance(item.get("mainbranch"), dict) else {}
            size_bytes = item.get("size")
            size_kb = int(size_bytes) // 1024 if isinstance(size_bytes, (int, float)) else None
            is_priv = bool(item.get("is_private", True))
            repos.append(
                normalize_repo_base(
                    origin,
                    {
                        "full_name": full_name,
                        "name": name,
                        "repo_id": full_name,
                        "clone_url": clone_url,
                        "html_url": html_url,
                        "private": is_priv,
                        "visibility": "private" if is_priv else "public",
                        "archived": False,
                        "fork": bool(item.get("parent")),
                        "size_kb": size_kb,
                        "default_branch": mainbranch.get("name") or "",
                        "language": item.get("language") or "",
                        "description": (item.get("description") or "").replace("\r", " ").replace("\n", " ").strip(),
                        "pushed_at": item.get("updated_on") or "",
                        "created_at": item.get("created_on") or "",
                        "updated_at": item.get("updated_on") or "",
                        "stars": 0,
                        "forks": 0,
                        "open_issues": 0,
                        "license": "",
                        "topics": [],
                    },
                )
            )
        url = data.get("next") or ""
        pages += 1
    return (True, repos)


def fetch_gitea(origin: dict) -> tuple[bool, list[dict]]:
    token = resolve_token(origin)
    if not token:
        return (False, [])
    host = origin["host"]
    scheme = origin.get("scheme", "https")
    proto = origin.get("protocol", "https")
    headers = {"Authorization": f"token {token}"}
    repos = []
    seen = set()
    page = 1

    while page <= 20:
        url = f"{scheme}://{host}/api/v1/user/repos?limit=50&page={page}"
        try:
            data, _ = http_json(url, headers=headers)
        except Exception:
            return (page > 1, repos)
        if not isinstance(data, list) or not data:
            break
        for item in data:
            if not isinstance(item, dict):
                continue
            full_name = item.get("full_name") or ""
            name = item.get("name") or (full_name.split("/")[-1] if "/" in full_name else full_name)
            if not full_name or not name or full_name.lower() in seen:
                continue
            seen.add(full_name.lower())
            is_priv = bool(item.get("private", False))
            is_arch = bool(item.get("archived", False))
            clone_url = (
                (item.get("ssh_url") if proto == "ssh" else item.get("clone_url"))
                or item.get("clone_url")
                or f"{scheme}://{host}/{full_name}.git"
            )
            repos.append(
                normalize_repo_base(
                    origin,
                    {
                        "full_name": full_name,
                        "name": name,
                        "repo_id": full_name,
                        "clone_url": clone_url,
                        "html_url": item.get("html_url") or f"{scheme}://{host}/{full_name}",
                        "private": is_priv,
                        "visibility": "archived" if is_arch else ("private" if is_priv else "public"),
                        "archived": is_arch,
                        "fork": bool(item.get("fork", False)),
                        "size_kb": int(item.get("size") or 0),
                        "default_branch": item.get("default_branch") or "",
                        "language": item.get("language") or "",
                        "description": (item.get("description") or "").replace("\r", " ").replace("\n", " ").strip(),
                        "pushed_at": item.get("updated_at") or "",
                        "created_at": item.get("created_at") or "",
                        "updated_at": item.get("updated_at") or "",
                        "stars": int(item.get("stars_count") or 0),
                        "forks": int(item.get("forks_count") or 0),
                        "open_issues": int(item.get("open_issues_count") or 0),
                        "license": "",
                        "topics": [],
                    },
                )
            )
        if len(data) < 50:
            break
        page += 1
    return (True, repos)


def fetch_azure(origin: dict) -> tuple[bool, list[dict]]:
    token = resolve_token(origin)
    org = origin.get("org") or ""
    if not token or not org:
        return (False, [])
    proto = origin.get("protocol", "https")
    b64 = base64.b64encode(f":{token}".encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {b64}"}
    url = f"https://dev.azure.com/{urllib.parse.quote(org)}/_apis/git/repositories?api-version=7.1"
    try:
        data, _ = http_json(url, headers=headers)
    except Exception:
        return (False, [])
    if not isinstance(data, dict):
        return (False, [])

    repos = []
    for item in data.get("value") or []:
        if not isinstance(item, dict) or item.get("isDisabled"):
            continue
        proj = (item.get("project") or {}).get("name") or org
        name = item.get("name") or ""
        if not name:
            continue
        full_name = f"{proj}/{name}"
        branch = (item.get("defaultBranch") or "").replace("refs/heads/", "")
        size_bytes = item.get("size")
        size_kb = int(size_bytes) // 1024 if isinstance(size_bytes, (int, float)) else None
        clone_url = (item.get("sshUrl") if proto == "ssh" else item.get("remoteUrl")) or item.get("remoteUrl") or ""
        proj_vis = str((item.get("project") or {}).get("visibility") or "private").lower()
        repos.append(
            normalize_repo_base(
                origin,
                {
                    "full_name": full_name,
                    "name": name,
                    "repo_id": str(item.get("id") or ""),
                    "azure_project": proj,
                    "azure_org": org,
                    "clone_url": clone_url,
                    "html_url": item.get("webUrl") or "",
                    "private": proj_vis != "public",
                    "visibility": proj_vis,
                    "archived": False,
                    "fork": bool(item.get("isFork", False)),
                    "size_kb": size_kb,
                    "default_branch": branch,
                    "language": "",
                    "description": ((item.get("project") or {}).get("description") or "").replace("\r", " ").replace("\n", " ").strip(),
                    "pushed_at": "",
                    "created_at": "",
                    "updated_at": "",
                    "stars": 0,
                    "forks": 0,
                    "open_issues": 0,
                    "license": "",
                    "topics": [],
                },
            )
        )
    return (True, repos)


def fetch_sourcehut(origin: dict) -> tuple[bool, list[dict]]:
    token = resolve_token(origin)
    if not token:
        return (False, [])
    host = origin["host"]
    scheme = origin.get("scheme", "https")
    proto = origin.get("protocol", "https")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    repos = []
    cursor = None
    owner_name = ""

    for _ in range(10):
        c_arg = f'(cursor: "{cursor}")' if cursor else ""
        query = (
            "{ me { canonicalName repositories"
            + c_arg
            + " { cursor results { name visibility description updated HEAD { name } } } } }"
        )
        try:
            data, _ = http_json(
                f"{scheme}://{host}/query",
                headers=headers,
                data=json.dumps({"query": query}).encode("utf-8"),
            )
        except Exception:
            return (bool(repos), repos)
        me = ((data or {}).get("data") or {}).get("me") or {}
        owner_name = me.get("canonicalName") or owner_name
        repo_block = me.get("repositories") or {}
        results = repo_block.get("results") or []
        for item in results:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or ""
            if not name:
                continue
            full_name = f"{owner_name}/{name}" if owner_name else name
            vis_raw = str(item.get("visibility") or "PRIVATE").lower()
            is_priv = vis_raw != "public"
            clone_url = f"git@{host}:{full_name}" if proto == "ssh" else f"{scheme}://{host}/{full_name}"
            repos.append(
                normalize_repo_base(
                    origin,
                    {
                        "full_name": full_name,
                        "name": name,
                        "repo_id": full_name,
                        "clone_url": clone_url,
                        "html_url": f"{scheme}://{host}/{full_name}",
                        "private": is_priv,
                        "visibility": vis_raw,
                        "archived": False,
                        "fork": False,
                        "size_kb": None,
                        "default_branch": (item.get("HEAD") or {}).get("name") or "",
                        "language": "",
                        "description": (item.get("description") or "").replace("\r", " ").replace("\n", " ").strip(),
                        "pushed_at": item.get("updated") or "",
                        "created_at": "",
                        "updated_at": item.get("updated") or "",
                        "stars": 0,
                        "forks": 0,
                        "open_issues": 0,
                        "license": "",
                        "topics": [],
                    },
                )
            )
        cursor = repo_block.get("cursor")
        if not cursor or not results:
            break
    return (True, repos)


FETCHERS = {
    "github": fetch_github,
    "gitlab": fetch_gitlab,
    "bitbucket": fetch_bitbucket,
    "gitea": fetch_gitea,
    "forgejo": fetch_gitea,
    "codeberg": fetch_gitea,
    "azure": fetch_azure,
    "sourcehut": fetch_sourcehut,
}


def fetch_and_save_cache(cache_file: str):
    origins = discover_origins()
    if not origins:
        return

    all_repos: list[dict] = []
    any_success = False
    origin_summaries = []

    def run_one(orig: dict):
        fn = FETCHERS.get(orig["provider"])
        if not fn:
            return (orig, False, [])
        ok, items = fn(orig)
        return (orig, ok, items)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(origins))) as pool:
        for orig, ok, items in pool.map(run_one, origins):
            origin_summaries.append(
                {
                    "id": orig["id"],
                    "provider": orig["provider"],
                    "host": orig["host"],
                    "label": orig["label"],
                    "auth_source": orig.get("auth_source", ""),
                    "ok": ok,
                    "count": len(items),
                }
            )
            if ok:
                any_success = True
                all_repos.extend(items)

    if not any_success:
        return

    payload = {
        "schema_version": SCHEMA_VERSION,
        "fetched_at": time.time(),
        "origins": origin_summaries,
        "repos": all_repos,
    }
    atomic_write_json(cache_file, payload)


def atomic_write_json(path: str, data: dict):
    dir_name = os.path.dirname(path)
    os.makedirs(dir_name, mode=0o700, exist_ok=True)
    try:
        os.chmod(dir_name, 0o700)
    except OSError:
        pass
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp.", dir=dir_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def normalize_git_url(url: str):
    url = url.strip()
    if not url:
        return None
    m = re.match(r"^(?:[^@]+@)?([^:/]+):(.+)$", url)
    if m and "://" not in url:
        host, path = m.group(1), m.group(2)
    else:
        m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^@/]+@)?([^/:]+)(?::\d+)?/(.+)$", url)
        if not m:
            return None
        host, path = m.group(1), m.group(2)
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if host.lower() == "dev.azure.com":
        am = re.match(r"^[^/]+/([^/]+)/_git/(.+)$", path)
        if am:
            path = f"{am.group(1)}/{am.group(2)}"
    if "/" not in path:
        return None
    return (host.lower(), path.lower())


def read_git_remotes(project_path: str) -> list[str]:
    git_entry = os.path.join(project_path, ".git")
    config_path_git = None
    if os.path.isdir(git_entry):
        config_path_git = os.path.join(git_entry, "config")
    elif os.path.isfile(git_entry):
        try:
            with open(git_entry, "r", encoding="utf-8") as fh:
                first = fh.readline().strip()
            if first.startswith("gitdir:"):
                gd = first[len("gitdir:"):].strip()
                if not os.path.isabs(gd):
                    gd = os.path.normpath(os.path.join(project_path, gd))
                common_dir_file = os.path.join(gd, "commondir")
                if os.path.isfile(common_dir_file):
                    with open(common_dir_file, "r", encoding="utf-8") as cf:
                        cd = cf.read().strip()
                    if not os.path.isabs(cd):
                        cd = os.path.normpath(os.path.join(gd, cd))
                    config_path_git = os.path.join(cd, "config")
                else:
                    config_path_git = os.path.join(gd, "config")
        except OSError:
            return []

    if not config_path_git or not os.path.isfile(config_path_git):
        return []

    remotes = []
    in_remote = False
    try:
        with open(config_path_git, "r", encoding="utf-8", errors="ignore") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                if line.startswith("["):
                    in_remote = line.lower().startswith("[remote ")
                    continue
                if in_remote and "=" in line:
                    key, val = line.split("=", 1)
                    if key.strip().lower() == "url":
                        remotes.append(val.strip())
    except OSError:
        pass
    return remotes


def find_origin_for_repo(repo_meta: dict) -> dict | None:
    oid = (repo_meta.get("origin_id") or "").lower()
    host = (repo_meta.get("host") or "").lower()
    prov = (repo_meta.get("provider") or "").lower()
    origins = discover_origins()
    for o in origins:
        if oid and o["id"].lower() == oid:
            return o
    for o in origins:
        if o["provider"] == prov and o["host"].lower() == host:
            return o
    return None


def fetch_remote_live_details(repo_meta: dict) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, int]], str]:
    """Return (commits[(sha,msg,date,author)], entries[(type,name,size)], readme_text)."""
    origin = find_origin_for_repo(repo_meta)
    if not origin:
        return ([], [], "")
    prov = origin["provider"]
    host = origin["host"]
    scheme = origin.get("scheme", "https")
    full_name = repo_meta.get("full_name") or ""
    branch = repo_meta.get("default_branch") or ""
    commits: list[tuple[str, str, str, str]] = []
    entries: list[tuple[str, str, int]] = []
    readme = ""

    def run_cmd(cmd, timeout=4):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return p.stdout if p.returncode == 0 else ""
        except Exception:
            return ""

    if prov == "github":
        use_gh = origin.get("auth_source") == "gh" and shutil.which("gh")
        token = resolve_token(origin) if not use_gh else ""
        base = "https://api.github.com" if host == "github.com" else f"{scheme}://{host}/api/v3"
        headers = {"Authorization": f"Bearer {token}"} if token else {}

        def get_c():
            try:
                if use_gh:
                    data = json.loads(run_cmd(["gh", "api", "--hostname", host, f"repos/{full_name}/commits?per_page=8"]) or "[]")
                else:
                    data, _ = http_json(f"{base}/repos/{full_name}/commits?per_page=8", headers=headers, timeout=4)
                out = []
                for c in (data if isinstance(data, list) else []):
                    cobj = c.get("commit") or {}
                    msg = (cobj.get("message") or "").splitlines()[0] if cobj.get("message") else ""
                    out.append(((c.get("sha") or "")[:7], msg, ((cobj.get("author") or {}).get("date") or "")[:10], (cobj.get("author") or {}).get("name") or ""))
                return out
            except Exception:
                return []

        def get_f():
            try:
                if use_gh:
                    data = json.loads(run_cmd(["gh", "api", "--hostname", host, f"repos/{full_name}/contents"]) or "[]")
                else:
                    data, _ = http_json(f"{base}/repos/{full_name}/contents", headers=headers, timeout=4)
                return [("dir" if e.get("type") == "dir" else "file", e.get("name") or "", int(e.get("size") or 0)) for e in (data if isinstance(data, list) else [])]
            except Exception:
                return []

        def get_r():
            try:
                if use_gh:
                    return run_cmd(["gh", "api", "--hostname", host, "-H", "Accept: application/vnd.github.raw+json", f"repos/{full_name}/readme"])
                rh = dict(headers)
                rh["Accept"] = "application/vnd.github.raw+json"
                return http_text(f"{base}/repos/{full_name}/readme", headers=rh, timeout=4)
            except Exception:
                return ""

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            fc, ff, fr = pool.submit(get_c), pool.submit(get_f), pool.submit(get_r)
            commits, entries, readme = fc.result(), ff.result(), fr.result()

    elif prov == "gitlab":
        token = resolve_token(origin)
        if not token:
            return ([], [], "")
        pid = urllib.parse.quote(str(repo_meta.get("repo_id") or full_name), safe="")
        headers = {"PRIVATE-TOKEN": token}
        base = f"{scheme}://{host}/api/v4/projects/{pid}"

        def get_c():
            try:
                data, _ = http_json(f"{base}/repository/commits?per_page=8", headers=headers, timeout=4)
                return [((c.get("short_id") or "")[:7], c.get("title") or "", (c.get("committed_date") or "")[:10], c.get("author_name") or "") for c in (data if isinstance(data, list) else [])]
            except Exception:
                return []

        def get_f():
            try:
                data, _ = http_json(f"{base}/repository/tree?per_page=50", headers=headers, timeout=4)
                return [("dir" if e.get("type") == "tree" else "file", e.get("name") or "", 0) for e in (data if isinstance(data, list) else [])]
            except Exception:
                return []

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fc, ff = pool.submit(get_c), pool.submit(get_f)
            commits, entries = fc.result(), ff.result()

        for etype, ename, _ in entries:
            if etype == "file" and ename.lower().startswith("readme"):
                try:
                    ref = urllib.parse.quote(branch or "HEAD", safe="")
                    readme = http_text(f"{base}/repository/files/{urllib.parse.quote(ename, safe='')}/raw?ref={ref}", headers=headers, timeout=4)
                except Exception:
                    pass
                break

    elif prov == "bitbucket":
        headers = bitbucket_auth_headers(origin)
        if not headers:
            return ([], [], "")
        base = f"https://api.bitbucket.org/2.0/repositories/{full_name}"

        def get_c():
            try:
                data, _ = http_json(f"{base}/commits?pagelen=8", headers=headers, timeout=4)
                out = []
                for c in (data.get("values") or [] if isinstance(data, dict) else []):
                    msg = (c.get("message") or "").splitlines()[0] if c.get("message") else ""
                    author = ((c.get("author") or {}).get("raw") or "").split("<")[0].strip()
                    out.append(((c.get("hash") or "")[:7], msg, (c.get("date") or "")[:10], author))
                return out
            except Exception:
                return []

        def get_f():
            try:
                ref = urllib.parse.quote(branch or "HEAD", safe="")
                data, _ = http_json(f"{base}/src/{ref}/?pagelen=50", headers=headers, timeout=4)
                return [("dir" if e.get("type") == "commit_directory" else "file", (e.get("path") or "").split("/")[-1], int(e.get("size") or 0)) for e in (data.get("values") or [] if isinstance(data, dict) else [])]
            except Exception:
                return []

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fc, ff = pool.submit(get_c), pool.submit(get_f)
            commits, entries = fc.result(), ff.result()

    elif prov in ("gitea", "forgejo", "codeberg"):
        token = resolve_token(origin)
        if not token:
            return ([], [], "")
        headers = {"Authorization": f"token {token}"}
        base = f"{scheme}://{host}/api/v1/repos/{full_name}"

        def get_c():
            try:
                data, _ = http_json(f"{base}/commits?limit=8", headers=headers, timeout=4)
                out = []
                for c in (data if isinstance(data, list) else []):
                    cobj = c.get("commit") or {}
                    msg = (cobj.get("message") or "").splitlines()[0] if cobj.get("message") else ""
                    out.append(((c.get("sha") or "")[:7], msg, ((cobj.get("author") or {}).get("date") or "")[:10], (cobj.get("author") or {}).get("name") or ""))
                return out
            except Exception:
                return []

        def get_f():
            try:
                data, _ = http_json(f"{base}/contents", headers=headers, timeout=4)
                return [("dir" if e.get("type") == "dir" else "file", e.get("name") or "", int(e.get("size") or 0)) for e in (data if isinstance(data, list) else [])]
            except Exception:
                return []

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fc, ff = pool.submit(get_c), pool.submit(get_f)
            commits, entries = fc.result(), ff.result()

        for etype, ename, _ in entries:
            if etype == "file" and ename.lower().startswith("readme"):
                try:
                    readme = http_text(f"{base}/raw/{urllib.parse.quote(ename)}", headers=headers, timeout=4)
                except Exception:
                    pass
                break

    elif prov == "azure":
        token = resolve_token(origin)
        org = repo_meta.get("azure_org") or origin.get("org") or ""
        proj = repo_meta.get("azure_project") or ""
        rid = repo_meta.get("repo_id") or ""
        if token and org and proj and rid:
            b64 = base64.b64encode(f":{token}".encode("utf-8")).decode("ascii")
            headers = {"Authorization": f"Basic {b64}"}
            try:
                data, _ = http_json(
                    f"https://dev.azure.com/{urllib.parse.quote(org)}/{urllib.parse.quote(proj)}/_apis/git/repositories/{urllib.parse.quote(rid)}/commits?searchCriteria.$top=8&api-version=7.1",
                    headers=headers,
                    timeout=4,
                )
                for c in (data.get("value") or [] if isinstance(data, dict) else []):
                    commits.append(((c.get("commitId") or "")[:7], (c.get("comment") or "").splitlines()[0], ((c.get("author") or {}).get("date") or "")[:10], (c.get("author") or {}).get("name") or ""))
            except Exception:
                pass

    return (commits, entries, readme)


def fmt_size(kb) -> str:
    if kb is None or kb < 0:
        return "—"
    if kb < 1024:
        return f"{kb} KB"
    mb = kb / 1024.0
    if mb < 100:
        return f"{mb:.1f} MB"
    if mb < 1024:
        return f"{mb:.0f} MB"
    return f"{mb / 1024.0:.1f} GB"


def parse_iso_ts(value: str) -> float:
    if not value:
        return 0.0
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return datetime.datetime.fromisoformat(value).timestamp()
    except ValueError:
        return 0.0


def rel_time(ts: float, now: float) -> str:
    if ts <= 0:
        return "—"
    diff = max(0, int(now - ts))
    if diff < 60:
        return "just now"
    if diff < 3600:
        return f"{diff // 60}m ago"
    if diff < 86400:
        return f"{diff // 3600}h ago"
    if diff < 86400 * 30:
        return f"{diff // 86400}d ago"
    return time.strftime("%Y-%m-%d", time.localtime(ts))
