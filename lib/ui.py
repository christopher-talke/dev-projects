"""Full-width table renderer, basic preview bar, and interactive 'i' detail pager."""

from __future__ import annotations

import base64
import json
import os
import re
import select
import shutil
import subprocess
import sys
import termios
import threading
import time
import tty
import unicodedata

from .llm import detect_llm_backend, generate_catchup_brief, get_cached_summary, summarize_repo, triage_security_report
from .origins import (
    PROVIDER_LABELS,
    discover_origins,
    fetch_remote_live_details,
    fmt_size,
    normalize_git_url,
    parse_iso_ts,
    read_git_remotes,
    rel_time,
)
from .security import (
    is_trusted_fingerprint,
    record_trusted_fingerprint,
    scan_local_repo,
    scan_open_traps,
    scan_remote_repo,
)


def project_mtime(path: str) -> float:
    candidates = [
        path,
        os.path.join(path, ".git", "HEAD"),
        os.path.join(path, ".git", "index"),
        os.path.join(path, ".git", "FETCH_HEAD"),
        os.path.join(path, ".git", "logs", "HEAD"),
    ]
    latest = 0.0
    for c in candidates:
        try:
            m = os.path.getmtime(c)
            if m > latest:
                latest = m
        except OSError:
            pass
    return latest


def detect_local_language(path: str) -> str:
    markers = [
        ("tsconfig.json", "TypeScript"),
        ("Cargo.toml", "Rust"),
        ("go.mod", "Go"),
        ("pyproject.toml", "Python"),
        ("requirements.txt", "Python"),
        ("setup.py", "Python"),
        ("Gemfile", "Ruby"),
        ("composer.json", "PHP"),
        ("Package.swift", "Swift"),
        ("CMakeLists.txt", "C++"),
        ("package.json", "JavaScript"),
    ]
    for fname, lang in markers:
        if os.path.exists(os.path.join(path, fname)):
            return lang
    return ""


def read_local_git_info(path: str):
    branch = ""
    commit_ts = 0.0
    size_kb = None
    if not os.path.exists(os.path.join(path, ".git")):
        return branch, commit_ts, size_kb
    try:
        p = subprocess.run(["git", "-C", path, "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, timeout=1.5)
        if p.returncode == 0:
            branch = p.stdout.strip()
    except Exception:
        pass
    try:
        p = subprocess.run(["git", "-C", path, "log", "-1", "--format=%ct"], capture_output=True, text=True, timeout=1.5)
        if p.returncode == 0 and p.stdout.strip().isdigit():
            commit_ts = float(p.stdout.strip())
    except Exception:
        pass
    try:
        p = subprocess.run(["git", "-C", path, "count-objects", "-v"], capture_output=True, text=True, timeout=1.5)
        if p.returncode == 0:
            total = 0
            for line in p.stdout.splitlines():
                if line.startswith("size:") or line.startswith("size-pack:"):
                    val = line.split(":", 1)[1].strip()
                    if val.isdigit():
                        total += int(val)
            size_kb = total
    except Exception:
        pass
    return branch, commit_ts, size_kb


def decode_meta(b64: str) -> dict:
    if not b64:
        return {}
    try:
        return json.loads(base64.b64decode(b64).decode("utf-8"))
    except Exception:
        return {}


def collect_catalog(dev_dir: str, state_file: str, remote_cache_file: str, include_remote: bool = True):
    """Collect normalized local projects and uncloned remote repos."""
    cached_repos = []
    remote_by_key = {}
    if os.path.isfile(remote_cache_file):
        try:
            with open(remote_cache_file, "r", encoding="utf-8") as fh:
                cache_data = json.load(fh)
            for repo in (cache_data.get("repos") if isinstance(cache_data, dict) else []) or []:
                if not isinstance(repo, dict):
                    continue
                host = (repo.get("host") or "github.com").lower()
                full_name = repo.get("full_name") or ""
                if not full_name:
                    continue
                cached_repos.append(repo)
                remote_by_key[(host, full_name.lower())] = repo
        except (OSError, json.JSONDecodeError):
            cached_repos = []

    opened = {}
    if os.path.isfile(state_file):
        try:
            with open(state_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.rstrip("\n")
                    if "\t" not in line:
                        continue
                    ts_str, name = line.split("\t", 1)
                    try:
                        ts = float(ts_str)
                    except ValueError:
                        continue
                    if ts > opened.get(name, 0.0):
                        opened[name] = ts
        except OSError:
            pass

    projects = []
    local_remote_keys = set()
    if os.path.isdir(dev_dir):
        for entry in os.scandir(dev_dir):
            if entry.name.startswith(".") or not entry.is_dir(follow_symlinks=True):
                continue
            remotes = read_git_remotes(entry.path)
            matched_remote = None
            origin_url = remotes[0] if remotes else ""
            for rurl in remotes:
                norm = normalize_git_url(rurl)
                if norm:
                    local_remote_keys.add(norm)
                    if matched_remote is None and norm in remote_by_key:
                        matched_remote = remote_by_key[norm]

            branch, commit_ts, git_size_kb = read_local_git_info(entry.path)
            mtime_ts = project_mtime(entry.path)
            sort_ts = max(opened.get(entry.name, 0.0), commit_ts, mtime_ts)
            display_commit_ts = commit_ts if commit_ts > 0 else mtime_ts

            if matched_remote:
                vis = matched_remote.get("visibility") or (
                    "archived" if matched_remote.get("archived") else ("private" if matched_remote.get("private") else "public")
                )
                lang = matched_remote.get("language") or detect_local_language(entry.path)
                size_kb = git_size_kb if git_size_kb is not None else matched_remote.get("size_kb")
                lmeta = {
                    "name": entry.name,
                    "full_name": matched_remote.get("full_name") or entry.name,
                    "provider": matched_remote.get("provider") or "",
                    "origin_label": matched_remote.get("origin_label") or "",
                    "branch": branch,
                    "origin": origin_url,
                    "html_url": matched_remote.get("html_url") or "",
                    "visibility": vis,
                    "language": lang,
                    "size_kb": size_kb,
                    "description": matched_remote.get("description") or "",
                    "stars": matched_remote.get("stars", 0),
                    "forks": matched_remote.get("forks", 0),
                    "open_issues": matched_remote.get("open_issues", 0),
                    "license": matched_remote.get("license") or "",
                    "topics": matched_remote.get("topics") or [],
                }
            else:
                lmeta = {
                    "name": entry.name,
                    "full_name": entry.name,
                    "provider": "",
                    "origin_label": "",
                    "branch": branch,
                    "origin": origin_url,
                    "html_url": "",
                    "visibility": "local",
                    "language": detect_local_language(entry.path),
                    "size_kb": git_size_kb,
                    "description": "",
                }
            projects.append((entry.name, sort_ts, display_commit_ts, lmeta))

    uncloned_remotes = []
    if include_remote:
        for repo in cached_repos:
            host = (repo.get("host") or "github.com").lower()
            full_name = repo.get("full_name") or ""
            if (host, full_name.lower()) in local_remote_keys:
                continue
            uncloned_remotes.append(repo)

    return projects, uncloned_remotes


def render_list(
    dev_dir: str,
    state_file: str,
    top_n: int,
    remote_cache_file: str,
    use_ansi: bool,
    include_remote: bool,
    term_cols: int,
    origin_filter: str = "",
):
    now = time.time()
    term_cols = max(78, term_cols)

    BOLD = "\033[1m" if use_ansi else ""
    DIM = "\033[2m" if use_ansi else ""
    YELLOW = "\033[33m" if use_ansi else ""
    GREEN = "\033[32m" if use_ansi else ""
    CYAN = "\033[36m" if use_ansi else ""
    DIM_CYAN = "\033[2;36m" if use_ansi else ""
    DIM_RED = "\033[2;31m" if use_ansi else ""
    MAGENTA = "\033[35m" if use_ansi else ""
    RESET = "\033[0m" if use_ansi else ""

    usable_w = max(72, term_cols - 6)
    COL_COMMIT = 12
    COL_SIZE = 9
    COL_VIS = 10
    COL_LANG = 14
    GUTTER = "  "
    RIGHT_BLOCK = COL_COMMIT + COL_SIZE + COL_VIS + COL_LANG + len(GUTTER) * 4
    COL_NAME = max(24, usable_w - RIGHT_BLOCK)
    ROW_TOTAL_W = COL_NAME + RIGHT_BLOCK

    def trunc(text: str, width: int) -> str:
        if len(text) <= width:
            return text
        return text[:width] if width <= 1 else text[: width - 1] + "…"

    def style_vis(vis: str) -> str:
        padded = trunc(vis, COL_VIS).ljust(COL_VIS)
        if vis == "public":
            return f"{GREEN}{padded}{RESET}"
        if vis in ("private", "internal"):
            return f"{YELLOW}{padded}{RESET}"
        if vis == "archived":
            return f"{DIM_RED}{padded}{RESET}"
        return f"{DIM_CYAN}{padded}{RESET}"

    def style_lang(lang: str) -> str:
        text = lang or "—"
        padded = trunc(text, COL_LANG).ljust(COL_LANG)
        return f"{DIM}{padded}{RESET}" if text == "—" else f"{MAGENTA}{padded}{RESET}"

    def format_row(icon_styled: str, name_plain: str, name_styled: str, commit_str: str, size_str: str, vis_str: str, lang_str: str) -> str:
        name_avail = max(10, COL_NAME - 2)
        if len(name_plain) > name_avail:
            t_plain = trunc(name_plain, name_avail)
            if "/" in t_plain and name_styled != name_plain:
                owner_p, rest_p = t_plain.rsplit("/", 1)
                name_cell = f"{DIM}{owner_p}/{RESET}{rest_p}"
            else:
                name_cell = t_plain
            pad_n = 0
        else:
            name_cell = name_styled
            pad_n = name_avail - len(name_plain)
        return GUTTER.join(
            [
                f"{icon_styled}{name_cell}{' ' * pad_n}",
                f"{DIM}{trunc(commit_str, COL_COMMIT).ljust(COL_COMMIT)}{RESET}",
                f"{DIM}{trunc(size_str, COL_SIZE).rjust(COL_SIZE)}{RESET}",
                style_vis(vis_str),
                style_lang(lang_str),
            ]
        )

    projects, uncloned_remotes = collect_catalog(dev_dir, state_file, remote_cache_file, include_remote)

    filt = origin_filter.strip().lower()
    grouped_remotes: dict[str, list[tuple[dict, float]]] = {}
    origin_order: list[str] = []
    origin_meta: dict[str, tuple[str, str]] = {}

    for repo in uncloned_remotes:
        host = (repo.get("host") or "github.com").lower()
        prov = (repo.get("provider") or "github").lower()
        oid = repo.get("origin_id") or f"{prov}:{host}"
        olabel = repo.get("origin_label") or PROVIDER_LABELS.get(prov, prov.title())
        if filt and (filt not in prov and filt not in host and filt not in olabel.lower() and filt not in oid.lower()):
            continue
        if oid not in grouped_remotes:
            grouped_remotes[oid] = []
            origin_order.append(oid)
            origin_meta[oid] = (olabel, host)
        grouped_remotes[oid].append((repo, parse_iso_ts(repo.get("pushed_at") or "")))

    if not projects and not origin_order:
        return

    col_hdr = GUTTER.join(
        [
            f"{'  NAME':<{COL_NAME}}",
            f"{'LAST COMMIT':<{COL_COMMIT}}",
            f"{'SIZE':>{COL_SIZE}}",
            f"{'VISIBILITY':<{COL_VIS}}",
            f"{'LANGUAGE':<{COL_LANG}}",
        ]
    )
    print(f"colheader\t\t\t{BOLD}{DIM}{col_hdr}{RESET}\t")

    if projects and not filt:
        by_recent = sorted(projects, key=lambda item: (-item[1], item[0].lower()))
        top_recent = by_recent[:top_n]
        top_names = {item[0] for item in top_recent}
        remaining = sorted((i for i in projects if i[0] not in top_names), key=lambda i: i[0].lower())

        for name, _st, commit_ts, lmeta in top_recent:
            row = format_row(
                f"{YELLOW}★{RESET} ",
                name,
                name,
                rel_time(commit_ts, now),
                fmt_size(lmeta.get("size_kb")),
                lmeta.get("visibility") or "local",
                lmeta.get("language") or "",
            )
            meta_b64 = base64.b64encode(json.dumps(lmeta, separators=(",", ":")).encode("utf-8")).decode("ascii")
            print(f"local\t{name}\t{meta_b64}\t{row}\t")

        for name, _st, commit_ts, lmeta in remaining:
            row = format_row(
                "  ",
                name,
                name,
                rel_time(commit_ts, now),
                fmt_size(lmeta.get("size_kb")),
                lmeta.get("visibility") or "local",
                lmeta.get("language") or "",
            )
            meta_b64 = base64.b64encode(json.dumps(lmeta, separators=(",", ":")).encode("utf-8")).decode("ascii")
            print(f"local\t{name}\t{meta_b64}\t{row}\t")

    for oid in origin_order:
        items = grouped_remotes[oid]
        items.sort(
            key=lambda item: (
                1 if item[0].get("archived") else 0,
                -item[1],
                (item[0].get("full_name") or "").lower(),
            )
        )
        olabel, host = origin_meta[oid]
        if len(origin_order) == 1:
            label_text = f"── Remote origins ({olabel} · {len(items)}) "
        elif host in olabel:
            label_text = f"── Remote · {olabel} · {len(items)} "
        else:
            label_text = f"── Remote · {olabel} ({host} · {len(items)}) "
        dash_fill = "─" * max(4, ROW_TOTAL_W - len(label_text))
        hdr_meta = base64.b64encode(
            json.dumps({"label": olabel, "host": host, "count": len(items)}, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        print(f"header\t\t{hdr_meta}\t\t{DIM_CYAN}{label_text}{dash_fill}{RESET}")

        for repo, pushed_ts in items:
            full_name = repo["full_name"]
            if "/" in full_name:
                owner, repo_short = full_name.rsplit("/", 1)
                styled_name = f"{DIM}{owner}/{RESET}{repo_short}"
            else:
                styled_name = full_name
            vis = repo.get("visibility") or ("archived" if repo.get("archived") else ("private" if repo.get("private") else "public"))
            row = format_row(
                f"{CYAN}↓{RESET} ",
                full_name,
                styled_name,
                rel_time(pushed_ts, now),
                fmt_size(repo.get("size_kb")),
                vis,
                repo.get("language") or "",
            )
            meta_b64 = base64.b64encode(json.dumps(repo, separators=(",", ":")).encode("utf-8")).decode("ascii")
            print(f"remote\t{full_name}\t{meta_b64}\t{row}\t")


ANSI_SGR_RE = re.compile(r"\x1b\[[0-9;]*m")
ANSI_ANY_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _char_width(ch: str) -> int:
    if not ch or ord(ch) < 32 or ord(ch) == 127:
        return 0
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def visible_len(text: str) -> int:
    return sum(_char_width(ch) for ch in ANSI_ANY_RE.sub("", text))


def wrap_ansi_line(text: str, width: int, subsequent_indent: str = "  ") -> list[str]:
    """Word-wrap a single line containing ANSI SGR codes to fit within `width` columns."""
    width = max(20, width)
    if not text:
        return [""]

    # Tokenize into (is_ansi, token_str)
    tokens: list[tuple[bool, str]] = []
    pos = 0
    for m in ANSI_ANY_RE.finditer(text):
        if m.start() > pos:
            tokens.append((False, text[pos : m.start()]))
        tokens.append((True, m.group(0)))
        pos = m.end()
    if pos < len(text):
        tokens.append((False, text[pos:]))

    # Expand plain text into individual characters paired with their active ANSI state
    cells: list[tuple[str, str]] = []
    active_sgr = ""
    for is_ansi, tok in tokens:
        if is_ansi:
            if ANSI_SGR_RE.fullmatch(tok):
                active_sgr = "" if tok in ("\x1b[0m", "\x1b[m") else (active_sgr + tok)
            continue
        for ch in tok:
            if ch == "\t":
                for _ in range(4):
                    cells.append((" ", active_sgr))
            else:
                cells.append((ch, active_sgr))

    if not cells:
        return [""]

    sub_indent = subsequent_indent if len(subsequent_indent) < width - 8 else "  "
    sub_indent_w = sum(_char_width(c) for c in sub_indent)

    def render_cells(slice_cells: list[tuple[str, str]], prefix: str = "") -> str:
        out = [prefix]
        cur = ""
        for ch, sgr in slice_cells:
            if sgr != cur:
                if cur:
                    out.append("\x1b[0m")
                if sgr:
                    out.append(sgr)
                cur = sgr
            out.append(ch)
        if cur:
            out.append("\x1b[0m")
        return "".join(out)

    result: list[str] = []
    idx = 0
    total = len(cells)
    first_line = True

    while idx < total:
        max_w = width if first_line else max(8, width - sub_indent_w)
        prefix = "" if first_line else sub_indent

        # Skip leading spaces on wrapped continuation lines
        if not first_line:
            while idx < total and cells[idx][0] == " ":
                idx += 1
            if idx >= total:
                break

        w = 0
        end = idx
        last_space = -1
        while end < total:
            ch = cells[end][0]
            cw = _char_width(ch)
            if w + cw > max_w:
                break
            if ch == " ":
                last_space = end
            w += cw
            end += 1

        if end == total:
            result.append(render_cells(cells[idx:end], prefix))
            break

        # Prefer breaking at the last space (only if it isn't leading whitespace)
        if last_space > idx and any(c[0] != " " for c in cells[idx:last_space]):
            chunk = cells[idx:last_space]
            # Trim trailing spaces before break
            while chunk and chunk[-1][0] == " ":
                chunk.pop()
            result.append(render_cells(chunk, prefix))
            idx = last_space + 1
        else:
            if end == idx:
                end = idx + 1
            result.append(render_cells(cells[idx:end], prefix))
            idx = end

        first_line = False

    return result or [""]


def format_kv_row(label: str, value: str, key_width: int = 12, color: str = "\033[36m") -> tuple[str, str]:
    """Build a vertically aligned key/value row with matching continuation indent."""
    RESET = "\033[0m"
    padded_key = f"{label}:".ljust(key_width + 1)
    line = f"  {color}{padded_key}{RESET}  {value}"
    indent = " " * (2 + key_width + 1 + 2)
    return (line, indent)


def render_preview(dev_dir: str, kind: str, item_id: str, meta_b64: str):
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    MAGENTA = "\033[35m"
    RESET = "\033[0m"
    meta = decode_meta(meta_b64)

    cols = int(os.environ.get("FZF_PREVIEW_COLUMNS") or 0) or shutil.get_terminal_size((120, 35)).columns
    max_w = max(40, cols - 1)

    def emit_kv(label: str, value: str, key_w: int = 7):
        line, indent = format_kv_row(label, value, key_width=key_w, color=CYAN)
        for wrapped in wrap_ansi_line(line, max_w, subsequent_indent=indent):
            print(wrapped)

    if kind == "local":
        proj_dir = os.path.join(dev_dir, item_id)
        branch = meta.get("branch") or ""
        origin = meta.get("origin") or ""
        vis = meta.get("visibility") or "local"
        lang = meta.get("language") or "—"
        size_str = fmt_size(meta.get("size_kb"))
        full_name = meta.get("full_name") or item_id
        desc = meta.get("description") or ""
        if not desc:
            cached_ai = get_cached_summary(f"local:{full_name.lower()}")
            if cached_ai:
                first_line = cached_ai.splitlines()[0].replace("Purpose:", "").strip()
                desc = f"{CYAN}✦{RESET} {first_line}"

        status_summary = ""
        latest_commit = ""
        if os.path.exists(os.path.join(proj_dir, ".git")):
            try:
                st = subprocess.run(["git", "-C", proj_dir, "status", "--porcelain"], capture_output=True, text=True, timeout=2)
                if st.returncode == 0:
                    st_lines = [l for l in st.stdout.splitlines() if l.strip()]
                    status_summary = f"{GREEN}clean{RESET}" if not st_lines else f"{YELLOW}{len(st_lines)} modified{RESET}"
            except Exception:
                pass
            try:
                lg = subprocess.run(["git", "-C", proj_dir, "log", "-1", "--format=%h %s (%cr)"], capture_output=True, text=True, timeout=2)
                if lg.returncode == 0:
                    latest_commit = lg.stdout.strip()
            except Exception:
                pass

        vis_color = GREEN if vis == "public" else (YELLOW if vis in ("private", "internal") else (DIM if vis == "archived" else CYAN))
        emit_kv("Repo", f"{BOLD}{item_id}{RESET}  {DIM}({proj_dir}){RESET}")
        info_parts = [f"{vis_color}{vis}{RESET}", f"{MAGENTA}{lang}{RESET}", size_str]
        if branch:
            info_parts.append(f"branch: {branch}" + (f" ({status_summary})" if status_summary else ""))
        emit_kv("Info", "  ·  ".join(info_parts))
        if origin:
            emit_kv("Origin", f"{DIM}{origin}{RESET}")
        if latest_commit:
            emit_kv("Latest", latest_commit)
        if desc:
            emit_kv("About", desc)

    elif kind == "remote":
        full_name = meta.get("full_name") or item_id
        repo_name = meta.get("name") or (full_name.split("/")[-1] if "/" in full_name else full_name)
        html_url = meta.get("html_url") or ""
        host = (meta.get("host") or "github.com").lower()
        olabel = meta.get("origin_label") or PROVIDER_LABELS.get(meta.get("provider", ""), "Remote")
        vis = meta.get("visibility") or ("private" if meta.get("private") else "public")
        vis_color = DIM if meta.get("archived") else (YELLOW if vis in ("private", "internal") else GREEN)
        lang = meta.get("language") or "—"
        size_str = fmt_size(meta.get("size_kb"))
        branch = meta.get("default_branch") or "—"
        pushed = (meta.get("pushed_at") or "")[:10] or "—"
        desc = meta.get("description") or ""
        if not desc:
            cached_ai = get_cached_summary(f"{host}:{full_name.lower()}")
            if cached_ai:
                first_line = cached_ai.splitlines()[0].replace("Purpose:", "").strip()
                desc = f"{CYAN}✦{RESET} {first_line}"
            else:
                desc = f"{DIM}(no description — press 'a' for AI summary){RESET}"

        target = os.path.join(dev_dir, repo_name)
        if os.path.exists(target):
            target = os.path.join(dev_dir, full_name.replace("/", "-"))

        emit_kv("Repo", f"{BOLD}{full_name}{RESET}  ·  {CYAN}{olabel}{RESET}  {DIM}({html_url}){RESET}")
        emit_kv(
            "Info",
            f"{vis_color}{vis}{RESET}  ·  {MAGENTA}{lang}{RESET}  ·  {size_str}"
            f"  ·  branch: {branch}  ·  {DIM}pushed {pushed}{RESET}",
        )
        emit_kv("About", desc)
        emit_kv("Clone", f"{YELLOW}Not cloned locally{RESET}  ·  {DIM}Enter → {target}{RESET}")

    else:
        olabel = meta.get("label") or "Remote origins"
        host = meta.get("host") or ""
        cnt = meta.get("count")
        title = f"{olabel} ({host})" if host else olabel
        emit_kv("Origin", f"{BOLD}{title}{RESET}" + (f"  ·  {DIM}{cnt} uncloned repos{RESET}" if cnt is not None else ""))
        emit_kv("Help", f"{DIM}Press r / Ctrl-R to refresh  ·  / to search  ·  dev --origins for config{RESET}")


SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")


def _expand_entries(entries: list, cols: int, spinner_frame: str = "⠋") -> list[str]:
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    RESET = "\033[0m"
    max_w = max(24, cols - 2)
    rule_str = f"  {DIM}{'─' * max(20, max_w - 2)}{RESET}"
    out: list[str] = []
    for entry in entries:
        if isinstance(entry, tuple):
            tag = entry[0]
            if tag in ("__SECTION_START__", "__SECTION_END__"):
                continue
            if tag == "__SPINNER__":
                _, _task_tag, title, label, color = entry
                if title:
                    out.append("")
                    out.append(f"  {BOLD}{color}{title}{RESET}")
                    out.append(rule_str)
                out.extend(
                    wrap_ansi_line(
                        f"  {color or CYAN}{spinner_frame}{RESET}  {DIM}{label}{RESET}",
                        max_w,
                        subsequent_indent="     ",
                    )
                )
                continue
            text, sub_indent = entry
            if text == "__RULE__":
                out.append(rule_str)
                continue
            out.extend(wrap_ansi_line(text, max_w, subsequent_indent=sub_indent))
        else:
            if entry == "__RULE__":
                out.append(rule_str)
                continue
            out.extend(wrap_ansi_line(str(entry), max_w, subsequent_indent="  "))
    return out


def _remove_tagged_section(entries: list, tag: str) -> int | None:
    """Remove any existing section or spinner for `tag`; return its start index if found."""
    start_idx = None
    end_idx = None
    for idx, item in enumerate(entries):
        if isinstance(item, tuple):
            if item[0] == "__SPINNER__" and item[1] == tag:
                del entries[idx]
                return idx
            if item[0] == "__SECTION_START__" and item[1] == tag:
                start_idx = idx
            elif item[0] == "__SECTION_END__" and item[1] == tag and start_idx is not None:
                end_idx = idx
                break
    if start_idx is not None and end_idx is not None:
        del entries[start_idx : end_idx + 1]
        return start_idx
    return None


def _wrap_tagged_section(tag: str, block: list) -> list:
    if not block:
        return []
    return [("__SECTION_START__", tag), *block, ("__SECTION_END__", tag)]


def _run_pager(entries: list, open_url: str = "", extra_handler=None, extra_hint: str = "", initial_tasks: list | None = None):
    tasks: list[dict] = []

    def start_task(tag: str, label: str, worker_fn, title: str = "", color: str = "\033[36m", position: str = "top"):
        # Avoid duplicate concurrent task with the same tag
        if any(t["tag"] == tag and not t["done"].is_set() for t in tasks):
            return
        prev_idx = _remove_tagged_section(entries, tag)
        spinner_marker = ("__SPINNER__", tag, title, label, color)
        if prev_idx is not None:
            entries.insert(prev_idx, spinner_marker)
        elif position == "top":
            insert_at = min(2, len(entries))
            entries.insert(insert_at, spinner_marker)
        else:
            entries.append(spinner_marker)

        done_ev = threading.Event()
        task = {
            "tag": tag,
            "label": label,
            "done": done_ev,
            "result": [],
        }

        def runner():
            try:
                task["result"] = worker_fn() or []
            except Exception as exc:
                task["result"] = [f"  \033[31mError: {exc}\033[0m"]
            finally:
                done_ev.set()

        th = threading.Thread(target=runner, daemon=True)
        tasks.append(task)
        th.start()

    def harvest_done_tasks() -> bool:
        changed = False
        remaining = []
        for task in tasks:
            if task["done"].is_set():
                changed = True
                idx = _remove_tagged_section(entries, task["tag"])
                block = _wrap_tagged_section(task["tag"], task["result"])
                if block:
                    if idx is not None:
                        entries[idx:idx] = block
                    else:
                        entries.extend(block)
            else:
                remaining.append(task)
        tasks[:] = remaining
        return changed

    # Non-TTY fallback: run any initial tasks synchronously and print wrapped output
    try:
        tty_in = open("/dev/tty", "rb", buffering=0)
        tty_out = open("/dev/tty", "w", encoding="utf-8", buffering=1)
    except OSError:
        for spec in initial_tasks or []:
            start_task(**spec)
        for task in list(tasks):
            task["done"].wait(timeout=40)
        harvest_done_tasks()
        cols, _ = shutil.get_terminal_size((120, 35))
        for l in _expand_entries(entries, cols):
            print(l)
        return

    fd = tty_in.fileno()
    old_settings = termios.tcgetattr(fd)
    scroll = 0
    spin_i = 0

    def render():
        nonlocal scroll
        cols, rows = shutil.get_terminal_size((120, 35))
        frame = SPINNER_FRAMES[spin_i % len(SPINNER_FRAMES)]
        wrapped = _expand_entries(entries, cols, spinner_frame=frame)
        body_rows = max(1, rows - 2)
        max_scroll = max(0, len(wrapped) - body_rows)
        scroll = max(0, min(scroll, max_scroll))

        buf = ["\033[?1049h\033[?25l\033[H\033[2J"]
        for idx, line in enumerate(wrapped[scroll : scroll + body_rows]):
            buf.append(f"\033[{idx + 1};1H{line}\033[K")

        if tasks:
            active_label = tasks[0]["label"]
            footer = f" {frame} {active_label}  ·  ↑↓/jk scroll  ·  q / Esc cancel "
        else:
            pct = 100 if max_scroll == 0 else int((scroll / max_scroll) * 100)
            open_hint = "  ·  o open URL" if open_url else ""
            eh = f"  ·  {extra_hint}" if extra_hint else ""
            footer = f" ↑↓/jk scroll ({pct}%){open_hint}{eh}  ·  i / q / Esc close "
        buf.append(f"\033[{rows};1H\033[7m{footer.ljust(cols)[:cols]}\033[0m")
        tty_out.write("".join(buf))
        tty_out.flush()

    try:
        tty.setraw(fd)
        for spec in initial_tasks or []:
            start_task(**spec)
        render()
        while True:
            timeout = 0.08 if tasks else 0.5
            r, _, _ = select.select([fd], [], [], timeout)
            harvested = harvest_done_tasks()
            if not r:
                if tasks or harvested:
                    spin_i += 1
                    render()
                continue

            ch = os.read(fd, 1)
            if not ch:
                break
            if ch in (b"q", b"Q", b"i", b"I", b"\r", b"\n", b"\x03"):
                break
            if ch in (b"o", b"O") and open_url and open_url.startswith(("https://", "http://")) and shutil.which("xdg-open"):
                subprocess.Popen(
                    ["xdg-open", open_url],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                continue
            if extra_handler and extra_handler(ch, start_task):
                scroll = 0
                render()
                continue
            if ch == b"\x1b":
                r2, _, _ = select.select([fd], [], [], 0.03)
                if not r2:
                    break
                seq = os.read(fd, 8)
                page_step = max(1, shutil.get_terminal_size((120, 35)).lines - 4)
                if seq == b"[A":
                    scroll -= 1
                elif seq == b"[B":
                    scroll += 1
                elif seq == b"[5~":
                    scroll -= page_step
                elif seq == b"[6~":
                    scroll += page_step
                elif seq in (b"[H", b"[1~"):
                    scroll = 0
                elif seq in (b"[F", b"[4~"):
                    scroll = 10**9
                render()
                continue
            page_step = max(1, shutil.get_terminal_size((120, 35)).lines - 4)
            if ch in (b"j", b" "):
                scroll += 1 if ch == b"j" else page_step
                render()
            elif ch in (b"k", b"b"):
                scroll -= 1 if ch == b"k" else page_step
                render()
            elif ch == b"g":
                scroll = 0
                render()
            elif ch == b"G":
                scroll = 10**9
                render()
            elif harvested:
                render()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        tty_out.write("\033[?25h\033[?1049l")
        tty_out.flush()
        tty_in.close()
        tty_out.close()


def _style_markdown_inline(text: str) -> str:
    """Convert inline markdown (**bold**, `code`, [label](url)) into clean ANSI text."""
    BOLD = "\033[1m"
    CYAN = "\033[36m"
    RESET = "\033[0m"
    # [label](url) -> label (url)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", text)
    # `code` -> cyan text without backticks
    text = re.sub(r"`([^`]+)`", lambda m: f"{CYAN}{m.group(1)}{RESET}", text)
    # **bold** or __bold__ -> ANSI bold without asterisks/underscores
    text = re.sub(r"\*\*([^*]+)\*\*", lambda m: f"{BOLD}{m.group(1)}{RESET}", text)
    text = re.sub(r"__([^_]+)__", lambda m: f"{BOLD}{m.group(1)}{RESET}", text)
    # *italic* -> plain text (avoid stray asterisks)
    text = re.sub(r"(?<!\w)\*([^*]+)\*(?!\w)", r"\1", text)
    return text


def _format_ai_block(title: str, text: str, ok: bool, color: str) -> list:
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    RED = "\033[31m"
    RESET = "\033[0m"
    block: list = ["", f"  {BOLD}{color}{title}{RESET}", "__RULE__"]
    if not ok:
        block.append((f"  {RED}{text}{RESET}", "  "))
        return block

    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("```"):
            continue
        # Strip markdown heading prefixes (e.g. ### Heading)
        hm = re.match(r"^#{1,6}\s+(.*)$", s)
        if hm:
            heading = _style_markdown_inline(hm.group(1).strip())
            block.append((f"  {BOLD}{heading}{RESET}", "  "))
            continue

        # Detect optional bullet or numbered list prefix
        is_bullet = bool(re.match(r"^(?:[-*•]|\d+[.)])\s+", s))
        stripped = re.sub(r"^(?:[-*•]|\d+[.)])\s+", "", s)

        # Match `**Label:** value`, `**Label**: value`, or `Label: value`
        kv_m = re.match(r"^(?:\*\*|__)?([A-Za-z][A-Za-z0-9 _-]{1,18}?)(?:\*\*|__)?:(?:\*\*|__)?\s+(.*)$", stripped)
        if kv_m:
            label = kv_m.group(1).strip()
            val = _style_markdown_inline(kv_m.group(2).strip())
            block.append(format_kv_row(label, val, key_width=12, color=CYAN))
        elif is_bullet:
            val = _style_markdown_inline(stripped)
            block.append((f"  {DIM}·{RESET}  {val}", "     "))
        else:
            val = _style_markdown_inline(stripped)
            block.append((f"  {val}", "  "))
    return block


def render_detail(dev_dir: str, kind: str, item_id: str, meta_b64: str, auto_summarize: bool = False):
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    MAGENTA = "\033[35m"
    BLUE = "\033[94m"
    RESET = "\033[0m"
    KEY_W = 12

    def kv(label: str, value: str) -> tuple[str, str]:
        return format_kv_row(label, value, key_width=KEY_W, color=CYAN)

    def run_cmd(cmd, timeout=4):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return proc.stdout if proc.returncode == 0 else ""
        except Exception:
            return ""

    meta = decode_meta(meta_b64)
    entries: list = []
    initial_tasks: list[dict] = []
    open_url = meta.get("html_url") or ""
    llm_info = detect_llm_backend()
    llm_desc = llm_info.get("provider", "LLM")
    if llm_info.get("model"):
        llm_desc = f"{llm_desc} ({llm_info['model']})"
    has_cached_ai = False

    if kind == "local":
        proj_dir = os.path.join(dev_dir, item_id)
        branch = meta.get("branch") or ""
        origin = meta.get("origin") or ""
        vis = meta.get("visibility") or "local"
        lang = meta.get("language") or "—"
        size_str = fmt_size(meta.get("size_kb"))
        desc = meta.get("description") or ""
        full_name = meta.get("full_name") or item_id
        olabel = meta.get("origin_label") or ""
        summary_key = f"local:{full_name.lower()}"
        vis_color = GREEN if vis == "public" else (YELLOW if vis in ("private", "internal") else (DIM if vis == "archived" else CYAN))

        entries.append(f"  {BOLD}{CYAN}{full_name}{RESET}  {DIM}(local repository){RESET}")
        entries.append("__RULE__")
        entries.append(kv("Path", proj_dir))
        if origin:
            entries.append(kv("Origin", origin + (f"  {DIM}({olabel}){RESET}" if olabel else "")))
        if open_url:
            entries.append(kv("Web URL", open_url))
        if branch:
            upstream = run_cmd(["git", "-C", proj_dir, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], 2).strip()
            ab = ""
            if upstream:
                counts = run_cmd(["git", "-C", proj_dir, "rev-list", "--left-right", "--count", f"{upstream}...HEAD"], 2).strip().split()
                if len(counts) == 2:
                    behind, ahead = int(counts[0]), int(counts[1])
                    parts = []
                    if ahead:
                        parts.append(f"{GREEN}↑{ahead}{RESET}")
                    if behind:
                        parts.append(f"{YELLOW}↓{behind}{RESET}")
                    ab = f"  {DIM}({upstream}" + (f" {' '.join(parts)}" if parts else ", up to date") + f"){RESET}"
            entries.append(kv("Branch", f"{branch}{ab}"))
        entries.append(kv("Visibility", f"{vis_color}{vis}{RESET}"))
        entries.append(kv("Language", f"{MAGENTA}{lang}{RESET}" if lang != "—" else f"{DIM}—{RESET}"))
        entries.append(kv("Size", size_str))
        if meta.get("stars") is not None:
            entries.append(
                kv(
                    "Stats",
                    f"★ {meta.get('stars', 0)} stars  ·  ⑂ {meta.get('forks', 0)} forks  ·  ⊙ {meta.get('open_issues', 0)} issues",
                )
            )
        if meta.get("license"):
            entries.append(kv("License", str(meta["license"])))
        if meta.get("topics"):
            entries.append(kv("Topics", ", ".join(meta["topics"])))
        if desc:
            entries.append(kv("Description", desc))

        cached_ai = get_cached_summary(summary_key)
        if cached_ai:
            has_cached_ai = True
            entries.extend(_wrap_tagged_section("ai_summary", _format_ai_block("✦ AI Summary", cached_ai, True, CYAN)))

        if os.path.exists(os.path.join(proj_dir, ".git")):
            st_out = run_cmd(["git", "-C", proj_dir, "status", "-sb"], 2).splitlines()
            entries.append("")
            entries.append(f"  {BOLD}Working Tree{RESET}")
            entries.append("__RULE__")
            if len(st_out) <= 1:
                entries.append(f"  {GREEN}Clean working tree{RESET}")
            else:
                for l in st_out[1:21]:
                    entries.append((f"  {l}", "     "))

            log_out = run_cmd(
                ["git", "-C", proj_dir, "log", "-n", "12", "--color=always", "--format=%C(yellow)%h%C(reset) %C(auto)%d%C(reset) %s %C(dim)(%cr, %an)%C(reset)"],
                3,
            ).splitlines()
            if log_out:
                entries.append("")
                entries.append(f"  {BOLD}Recent Commits{RESET}")
                entries.append("__RULE__")
                for l in log_out:
                    entries.append((f"  {l}", "           "))

            br_out = run_cmd(["git", "-C", proj_dir, "branch", "-a", "--color=always"], 2).splitlines()
            if br_out:
                entries.append("")
                entries.append(f"  {BOLD}Branches{RESET}")
                entries.append("__RULE__")
                for l in br_out[:12]:
                    entries.append((f"  {l}", "    "))

        entries.append("")
        entries.append(f"  {BOLD}Files{RESET}")
        entries.append("__RULE__")
        if shutil.which("eza"):
            ls_out = run_cmd(["eza", "-la", "--group-directories-first", "--color=always", proj_dir], 3).splitlines()
        else:
            ls_out = run_cmd(["ls", "-la", proj_dir], 3).splitlines()
        for l in ls_out[:30]:
            entries.append((f"  {l}", "    "))

    elif kind == "remote":
        full_name = meta.get("full_name") or item_id
        repo_name = meta.get("name") or (full_name.split("/")[-1] if "/" in full_name else full_name)
        olabel = meta.get("origin_label") or PROVIDER_LABELS.get(meta.get("provider", ""), "Remote")
        host = meta.get("host") or ""
        clone_url = meta.get("clone_url") or ""
        vis = meta.get("visibility") or ("private" if meta.get("private") else "public")
        vis_str = vis + (" · archived" if meta.get("archived") and vis != "archived" else "") + (" · fork" if meta.get("fork") else "")
        vis_color = DIM if meta.get("archived") else (YELLOW if vis in ("private", "internal") else GREEN)
        lang = meta.get("language") or "—"
        size_str = fmt_size(meta.get("size_kb"))
        branch = meta.get("default_branch") or "—"
        desc = meta.get("description") or ""
        target = os.path.join(dev_dir, repo_name)
        if os.path.exists(target):
            target = os.path.join(dev_dir, full_name.replace("/", "-"))
        summary_key = f"{host.lower()}:{full_name.lower()}"

        entries.append(f"  {BOLD}{CYAN}{full_name}{RESET}  {DIM}({olabel} · {host} — not cloned locally){RESET}")
        entries.append("__RULE__")
        if open_url:
            entries.append(kv("Web URL", open_url))
        if clone_url:
            entries.append(kv("Clone URL", clone_url))
        entries.append(kv("Clone Path", target))
        entries.append(kv("Visibility", f"{vis_color}{vis_str}{RESET}"))
        entries.append(kv("Language", f"{MAGENTA}{lang}{RESET}" if lang != "—" else f"{DIM}—{RESET}"))
        entries.append(kv("Size", size_str))
        entries.append(kv("Branch", branch))
        entries.append(
            kv(
                "Stats",
                f"★ {meta.get('stars', 0)} stars  ·  ⑂ {meta.get('forks', 0)} forks  ·  ⊙ {meta.get('open_issues', 0)} issues",
            )
        )
        if meta.get("license"):
            entries.append(kv("License", str(meta["license"])))
        if meta.get("created_at"):
            entries.append(kv("Created", meta["created_at"][:10]))
        if meta.get("pushed_at"):
            entries.append(kv("Last Push", meta["pushed_at"].replace("T", " ").rstrip("Z")[:19] + " UTC"))
        if meta.get("topics"):
            entries.append(kv("Topics", ", ".join(meta["topics"])))
        if desc:
            entries.append(kv("Description", desc))

        cached_ai = get_cached_summary(summary_key)
        if cached_ai:
            has_cached_ai = True
            entries.extend(_wrap_tagged_section("ai_summary", _format_ai_block("✦ AI Summary", cached_ai, True, CYAN)))

        def load_remote_live() -> list:
            out_block: list = []
            commits_data, contents_data, readme_text = fetch_remote_live_details(meta)
            if commits_data:
                out_block.append("")
                out_block.append(f"  {BOLD}Recent Commits ({branch}){RESET}")
                out_block.append("__RULE__")
                for sha, msg, cdate, author in commits_data:
                    out_block.append((f"  {YELLOW}{sha}{RESET}  {msg} {DIM}({cdate}, {author}){RESET}", "           "))

            if contents_data:
                out_block.append("")
                out_block.append(f"  {BOLD}Top-Level Contents{RESET}")
                out_block.append("__RULE__")
                dirs = sorted((e for e in contents_data if e[0] == "dir"), key=lambda e: e[1].lower())
                files = sorted((e for e in contents_data if e[0] != "dir"), key=lambda e: e[1].lower())
                all_items = dirs + files[:25]
                name_col = min(48, max((len(e[1]) + (1 if e[0] == "dir" else 0) for e in all_items), default=20) + 2)
                for etype, ename, sz in all_items:
                    if etype == "dir":
                        out_block.append(f"  {BLUE}{(ename + '/').ljust(name_col)}{RESET}  {DIM}{'dir':>10}{RESET}")
                    else:
                        sz_s = (f"{sz} B" if sz < 1024 else f"{sz / 1024:.1f} KB") if sz else "—"
                        out_block.append(f"  {ename.ljust(name_col)}  {DIM}{sz_s:>10}{RESET}")

            if readme_text.strip():
                out_block.append("")
                out_block.append(f"  {BOLD}README{RESET}")
                out_block.append("__RULE__")
                for rl in readme_text.splitlines()[:40]:
                    out_block.append((f"  {rl}", "  "))
                if len(readme_text.splitlines()) > 40:
                    out_block.append(f"  {DIM}... (truncated){RESET}")
            return out_block

        initial_tasks.append(
            {
                "tag": "remote_live",
                "label": f"Fetching commits, files & README from {olabel}...",
                "worker_fn": load_remote_live,
                "title": "",
                "color": CYAN,
                "position": "bottom",
            }
        )
    else:
        return

    def make_summary_worker(force: bool):
        def _worker():
            ok, text = summarize_repo(dev_dir, kind, item_id, meta, force=force)
            return _format_ai_block("✦ AI Summary", text, ok, CYAN)
        return _worker

    def make_brief_worker():
        def _worker():
            ok, text = generate_catchup_brief(dev_dir, item_id)
            return _format_ai_block("✦ Where You Left Off", text, ok, GREEN)
        return _worker

    if auto_summarize and not has_cached_ai:
        initial_tasks.insert(
            0,
            {
                "tag": "ai_summary",
                "label": f"Generating AI summary via {llm_desc}...",
                "worker_fn": make_summary_worker(force=False),
                "title": "✦ AI Summary",
                "color": CYAN,
                "position": "top",
            },
        )

    def on_key(ch: bytes, start_task_fn) -> bool:
        if ch in (b"a", b"A"):
            force = ch == b"A"
            start_task_fn(
                tag="ai_summary",
                label=f"{'Regenerating' if force else 'Generating'} AI summary via {llm_desc}...",
                worker_fn=make_summary_worker(force=force),
                title="✦ AI Summary",
                color=CYAN,
                position="top",
            )
            return True
        if ch in (b"b", b"B") and kind == "local":
            start_task_fn(
                tag="catchup_brief",
                label=f"Generating catch-up brief via {llm_desc}...",
                worker_fn=make_brief_worker(),
                title="✦ Where You Left Off",
                color=GREEN,
                position="top",
            )
            return True
        if ch == b"S":
            start_task_fn(
                tag="security_audit",
                label="Running SAST scan, SBOM inventory & OSV CVE check...",
                worker_fn=lambda: _build_audit_body(
                    scan_local_repo(os.path.join(dev_dir, item_id)) if kind == "local" else scan_remote_repo(meta),
                    compact=True,
                ),
                title="✦ Security Audit (SAST / SBOM)",
                color=YELLOW,
                position="top",
            )
            return True
        return False

    hint = "a AI summary  ·  b brief  ·  S security audit" if kind == "local" else "a AI summary  ·  S security audit"
    _run_pager(entries, open_url=open_url, extra_handler=on_key, extra_hint=hint, initial_tasks=initial_tasks)


def _sev_badge(sev: str) -> str:
    BOLD = "\033[1m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    DIM = "\033[2m"
    RESET = "\033[0m"
    if sev == "CRITICAL":
        return f"{BOLD}{RED}{sev:<8}{RESET}"
    if sev == "HIGH":
        return f"{RED}{sev:<8}{RESET}"
    if sev == "MEDIUM":
        return f"{YELLOW}{sev:<8}{RESET}"
    if sev == "LOW":
        return f"{CYAN}{sev:<8}{RESET}"
    if sev == "CLEAN":
        return f"{GREEN}{sev}{RESET}"
    return f"{DIM}{sev:<8}{RESET}"


def _build_audit_body(report: dict, compact: bool = False) -> list:
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    MAGENTA = "\033[35m"
    RESET = "\033[0m"

    def kv(label: str, val: str) -> tuple[str, str]:
        return format_kv_row(label, val, key_width=12, color=CYAN)

    counts = report.get("counts") or {}
    findings = report.get("findings") or []
    packages = report.get("packages") or []
    vulns = report.get("vulns") or []
    ecos = report.get("ecosystems") or {}
    risk = report.get("risk") or "CLEAN"

    risk_color = GREEN if risk == "CLEAN" else (CYAN if risk == "LOW" else (YELLOW if risk == "MEDIUM" else RED))
    sast_summary = (
        f"{RED}{counts.get('CRITICAL', 0)} critical{RESET}  ·  "
        f"{RED}{counts.get('HIGH', 0)} high{RESET}  ·  "
        f"{YELLOW}{counts.get('MEDIUM', 0)} medium{RESET}  ·  "
        f"{CYAN}{counts.get('LOW', 0)} low{RESET}"
    )
    eco_summary = (
        f"{len(packages)} packages (" + ", ".join(f"{k}: {v}" for k, v in sorted(ecos.items())) + ")"
        if packages
        else f"{DIM}no dependency manifests detected{RESET}"
    )
    cve_summary = (
        f"{RED}{len(vulns)} known advisories (OSV.dev){RESET}"
        if vulns
        else (f"{GREEN}0 known advisories{RESET}" if packages else f"{DIM}—{RESET}")
    )

    out: list = []
    if compact:
        out.append("")
        out.append(f"  {BOLD}{YELLOW}✦ Security Audit (SAST / SBOM){RESET}")
        out.append("__RULE__")

    out.append(kv("Risk Level", f"{BOLD}{risk_color}{risk}{RESET}"))
    out.append(kv("Scope", str(report.get("scope") or "")))
    out.append(kv("Scanned", f"{report.get('files_scanned', 0)} files  ·  manifests: {', '.join(report.get('manifests') or []) or 'none'}"))
    out.append(kv("SAST", sast_summary))
    out.append(kv("SBOM", eco_summary))
    out.append(kv("CVEs", cve_summary))
    copyleft = report.get("copyleft") or []
    if copyleft:
        out.append(kv("Copyleft", f"{YELLOW}{', '.join(copyleft[:6])}{RESET}" + (f" (+{len(copyleft) - 6} more)" if len(copyleft) > 6 else "")))
    out.append(kv("Scanners", ", ".join(report.get("scanners") or [])))

    # SAST Findings section
    out.append("")
    out.append(f"  {BOLD}SAST Findings ({len(findings)}){RESET}")
    out.append("__RULE__")
    if not findings:
        out.append(f"  {GREEN}No dodgy patterns, secrets, or suspicious install hooks detected.{RESET}")
    else:
        limit = 15 if compact else 60
        for f in findings[:limit]:
            loc = f"{f['file']}:{f['line']}"
            out.append((f"  {_sev_badge(f['severity'])}  {BOLD}{f['rule']}{RESET}  {DIM}{loc}{RESET}", "            "))
            out.append((f"            {f['title']}", "            "))
            if f.get("snippet"):
                out.append((f"            {DIM}{f['snippet']}{RESET}", "            "))
        if len(findings) > limit:
            out.append(f"  {DIM}... and {len(findings) - limit} more findings{RESET}")

    # OSV Vulnerabilities section
    if vulns:
        out.append("")
        out.append(f"  {BOLD}{RED}Known Vulnerabilities (OSV.dev · {len(vulns)}){RESET}")
        out.append("__RULE__")
        for v in vulns[:30]:
            out.append(
                (
                    f"  {RED}{v['id']:<20}{RESET}  {MAGENTA}{v['ecosystem']:<10}{RESET}  {v['package']}@{v['version']}",
                    "                        ",
                )
            )
        if len(vulns) > 30:
            out.append(f"  {DIM}... and {len(vulns) - 30} more advisories{RESET}")

    # SBOM inventory preview
    if packages and not compact:
        out.append("")
        out.append(f"  {BOLD}SBOM Dependencies ({len(packages)}){RESET}  {DIM}(export CycloneDX JSON: dev --sbom {report.get('target')}){RESET}")
        out.append("__RULE__")
        direct = [p for p in packages if p.get("direct")]
        shown = (direct or packages)[:40]
        name_w = min(40, max((len(p["name"]) for p in shown), default=20) + 2)
        for p in shown:
            tag = "" if p.get("direct") else f"  {DIM}(transitive){RESET}"
            out.append(
                f"  {MAGENTA}{p['ecosystem']:<10}{RESET}  {p['name'].ljust(name_w)}  {DIM}{(p.get('version') or '—'):<16}{RESET}{tag}"
            )
        if len(packages) > len(shown):
            out.append(f"  {DIM}... and {len(packages) - len(shown)} more dependencies (run `dev --sbom` for full CycloneDX JSON){RESET}")

    return out


def render_audit(dev_dir: str, kind: str, item_id: str, meta_b64: str, auto_ai: bool = False):
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    YELLOW = "\033[33m"
    RESET = "\033[0m"

    meta = decode_meta(meta_b64)
    full_name = meta.get("full_name") or item_id
    open_url = meta.get("html_url") or ""
    llm_info = detect_llm_backend()
    llm_desc = llm_info.get("provider", "LLM")
    if llm_info.get("model"):
        llm_desc = f"{llm_desc} ({llm_info['model']})"

    subtitle = "local repository" if kind == "local" else f"{meta.get('origin_label') or 'remote'} · pre-clone triage"
    entries: list = [
        f"  {BOLD}{YELLOW}Security Audit{RESET}  ·  {BOLD}{CYAN}{full_name}{RESET}  {DIM}({subtitle}){RESET}",
        "__RULE__",
    ]

    report_holder: dict = {"report": None}

    def run_scan_worker() -> list:
        rep = scan_local_repo(os.path.join(dev_dir, item_id)) if kind == "local" else scan_remote_repo(meta)
        report_holder["report"] = rep
        body = _build_audit_body(rep, compact=False)
        if auto_ai:
            ok, ai_text = triage_security_report(rep)
            body = _wrap_tagged_section("ai_triage", _format_ai_block("✦ AI Security Triage", ai_text, ok, CYAN)) + [""] + body
        return body

    def run_ai_triage_worker() -> list:
        rep = report_holder.get("report")
        if rep is None:
            rep = scan_local_repo(os.path.join(dev_dir, item_id)) if kind == "local" else scan_remote_repo(meta)
            report_holder["report"] = rep
        ok, ai_text = triage_security_report(rep)
        return _format_ai_block("✦ AI Security Triage", ai_text, ok, CYAN)

    initial_tasks = [
        {
            "tag": "audit_scan",
            "label": (
                f"Running SAST, SBOM, OSV CVE check & AI triage ({llm_desc})..."
                if auto_ai
                else "Running SAST scan, SBOM inventory & OSV.dev CVE check..."
            ),
            "worker_fn": run_scan_worker,
            "title": "",
            "color": YELLOW,
            "position": "bottom",
        }
    ]

    def on_key(ch: bytes, start_task_fn) -> bool:
        if ch in (b"a", b"A"):
            start_task_fn(
                tag="ai_triage",
                label=f"Combing through findings with {llm_desc}...",
                worker_fn=run_ai_triage_worker,
                title="✦ AI Security Triage",
                color=CYAN,
                position="top",
            )
            return True
        return False

    _run_pager(entries, open_url=open_url, extra_handler=on_key, extra_hint="a AI security triage", initial_tasks=initial_tasks)


def run_trust_gate(proj_dir: str, label: str) -> bool:
    """Silent on clean or previously trusted repos; prompts only on new/changed open-time traps.

    Returns True to allow opening, False to abort.
    """
    traps, fp = scan_open_traps(proj_dir)
    if not traps or is_trusted_fingerprint(proj_dir, fp):
        return True

    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    RESET = "\033[0m"

    try:
        tty_in = open("/dev/tty", "rb", buffering=0)
        tty_out = open("/dev/tty", "w", encoding="utf-8", buffering=1)
    except OSError:
        # Non-interactive invocation: warn on stderr and refuse silently opening CRITICAL traps
        sys.stderr.write(f"Security gate blocked {label}: {len(traps)} untrusted open-time trap(s) found.\n")
        for f in traps[:6]:
            sys.stderr.write(f"  [{f['severity']}] {f['rule']} @ {f['file']}:{f['line']} — {f['title']}\n")
        sys.stderr.write("Run `dev --audit <repo>` to inspect or pass `--no-guard` to override.\n")
        return False

    dev_dir = os.path.dirname(proj_dir)
    item_id = os.path.basename(proj_dir)
    meta_b64 = base64.b64encode(json.dumps({"name": item_id, "full_name": label}, separators=(",", ":")).encode("utf-8")).decode("ascii")

    def draw_prompt():
        cols, _ = shutil.get_terminal_size((100, 30))
        rule = f"  {DIM}{'─' * max(20, cols - 4)}{RESET}"
        tty_out.write("\033[2J\033[H")
        tty_out.write(f"\n  {BOLD}{RED}⚠  Pre-Launch Security Gate{RESET}  ·  {BOLD}{CYAN}{label}{RESET}\n")
        tty_out.write(f"{rule}\n")
        tty_out.write(
            f"  Detected {BOLD}{len(traps)}{RESET} untrusted open/agent/install trap(s) before launching editor & agent:\n\n"
        )
        for f in traps[:10]:
            loc = f"{f['file']}:{f['line']}"
            tty_out.write(f"  {_sev_badge(f['severity'])}  {BOLD}{f['rule']}{RESET}  {DIM}{loc}{RESET}\n")
            for w in wrap_ansi_line(f"            {f['title']}", max(40, cols - 2), subsequent_indent="            "):
                tty_out.write(f"{w}\n")
            if f.get("snippet"):
                for w in wrap_ansi_line(f"            {DIM}{f['snippet']}{RESET}", max(40, cols - 2), subsequent_indent="            "):
                    tty_out.write(f"{w}\n")
        if len(traps) > 10:
            tty_out.write(f"  {DIM}... and {len(traps) - 10} more{RESET}\n")
        tty_out.write(f"\n{rule}\n")
        tty_out.write(
            f"  {BOLD}[S]{RESET} Full audit   "
            f"{BOLD}[a]{RESET} AI triage   "
            f"{BOLD}[t]{RESET} Trust & open (remember)   "
            f"{BOLD}[o]{RESET} Open once   "
            f"{BOLD}[q]{RESET} Abort\n\n"
            f"  Choice: "
        )
        tty_out.flush()

    fd = tty_in.fileno()
    try:
        while True:
            draw_prompt()
            old = termios.tcgetattr(fd)
            try:
                tty.setraw(fd)
                ch = os.read(fd, 1)
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
            if not ch or ch in (b"q", b"Q", b"\x1b", b"\x03"):
                tty_out.write("aborted.\n")
                return False
            if ch in (b"t", b"T"):
                record_trusted_fingerprint(proj_dir, fp)
                tty_out.write("trusted.\n")
                return True
            if ch in (b"o", b"O"):
                tty_out.write("opening once.\n")
                return True
            if ch in (b"s", b"S"):
                render_audit(dev_dir, "local", item_id, meta_b64, auto_ai=False)
                continue
            if ch in (b"a", b"A"):
                render_audit(dev_dir, "local", item_id, meta_b64, auto_ai=True)
                continue
    finally:
        tty_in.close()
        tty_out.close()


def show_origins_info():
    origins = discover_origins()
    llm = detect_llm_backend()
    print("Configured & auto-discovered remote origins:")
    if not origins:
        print("  (none detected)")
    else:
        print(f"  {'PROVIDER':<14}  {'HOST':<28}  {'LABEL':<26}  {'AUTH':<10}  {'PROTO'}")
        print(f"  {'─'*14}  {'─'*28}  {'─'*26}  {'─'*10}  {'─'*5}")
        for o in origins:
            host_disp = f"{o['host']}/{o['org']}" if o.get("org") else o["host"]
            print(
                f"  {PROVIDER_LABELS.get(o['provider'], o['provider']):<14}  "
                f"{host_disp:<28}  {o['label']:<26}  {o.get('auth_source', ''):<10}  {o.get('protocol', 'https')}"
            )

    print("")
    print(f"Active LLM backend:  {llm.get('provider')} ({llm.get('detail')})")
    print(f"Supported providers: {', '.join(PROVIDER_LABELS.values())}")
    print("Auto-detected CLIs:  gh, glab, tea + env vars (GITHUB_TOKEN, GITLAB_TOKEN, BITBUCKET_*, GITEA_*, FORGEJO_*, CODEBERG_TOKEN, AZURE_DEVOPS_*, SOURCEHUT_TOKEN)")
    print(f"Config file:         {os.path.join(os.environ.get('XDG_CONFIG_HOME') or os.path.expanduser('~/.config'), 'dev-projects', 'config.json')}")
