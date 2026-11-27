"""Full-width table renderer, basic preview bar, and interactive 'i' detail pager."""

from __future__ import annotations

import base64
import json
import os
import select
import shutil
import subprocess
import sys
import termios
import time
import tty

from .llm import detect_llm_backend, generate_catchup_brief, get_cached_summary, summarize_repo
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


def render_preview(dev_dir: str, kind: str, item_id: str, meta_b64: str):
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    MAGENTA = "\033[35m"
    RESET = "\033[0m"
    meta = decode_meta(meta_b64)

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
                    lines = [l for l in st.stdout.splitlines() if l.strip()]
                    status_summary = f"{GREEN}clean{RESET}" if not lines else f"{YELLOW}{len(lines)} modified{RESET}"
            except Exception:
                pass
            try:
                lg = subprocess.run(["git", "-C", proj_dir, "log", "-1", "--format=%h %s (%cr)"], capture_output=True, text=True, timeout=2)
                if lg.returncode == 0:
                    latest_commit = lg.stdout.strip()
            except Exception:
                pass

        vis_color = GREEN if vis == "public" else (YELLOW if vis in ("private", "internal") else (DIM if vis == "archived" else CYAN))
        parts = [f"{BOLD}{item_id}{RESET}", f"{DIM}{proj_dir}{RESET}"]
        if branch:
            parts.append(f"{CYAN}git:{RESET} {branch}")
        if status_summary:
            parts.append(status_summary)
        print("  ·  ".join(parts))

        info = [f"{vis_color}{vis}{RESET}", f"{MAGENTA}{lang}{RESET}", size_str]
        if origin:
            info.append(f"{DIM}{origin}{RESET}")
        print("  ·  ".join(info))

        if latest_commit:
            print(f"{DIM}latest:{RESET} {latest_commit}")
        if desc:
            print(desc)
        print(f"{DIM}Enter: open  ·  i: details  ·  a: AI summary{RESET}")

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

        print(f"{BOLD}{full_name}{RESET}  ·  {CYAN}{olabel}{RESET}  ·  {DIM}{html_url}{RESET}")
        print(
            f"{vis_color}{vis}{RESET}  ·  {MAGENTA}{lang}{RESET}  ·  {size_str}"
            f"  ·  {CYAN}branch:{RESET} {branch}  ·  {DIM}pushed {pushed}{RESET}"
        )
        print(desc)
        print(f"{YELLOW}Not cloned locally{RESET}  ·  {DIM}Enter: clone into {target} & open  ·  i: details  ·  a: AI summary{RESET}")

    else:
        olabel = meta.get("label") or "Remote origins"
        host = meta.get("host") or ""
        cnt = meta.get("count")
        title = f"{olabel} ({host})" if host else olabel
        print(f"{BOLD}{title}{RESET}" + (f"  ·  {DIM}{cnt} uncloned repos{RESET}" if cnt is not None else ""))
        print("Remote repositories not yet cloned in ~/Projects/Dev.")
        print(f"{DIM}Press r / Ctrl-R to refresh  ·  / to search  ·  dev --origins for config{RESET}")


def _run_pager(lines: list[str], open_url: str = "", extra_handler=None, extra_hint: str = ""):
    try:
        tty_in = open("/dev/tty", "rb", buffering=0)
        tty_out = open("/dev/tty", "w", encoding="utf-8", buffering=1)
    except OSError:
        for l in lines:
            print(l)
        return

    fd = tty_in.fileno()
    old_settings = termios.tcgetattr(fd)
    scroll = 0

    def render(status_msg: str = ""):
        nonlocal scroll
        cols, rows = shutil.get_terminal_size((120, 35))
        body_rows = max(1, rows - 2)
        max_scroll = max(0, len(lines) - body_rows)
        scroll = max(0, min(scroll, max_scroll))

        buf = ["\033[?1049h\033[?25l\033[H\033[2J"]
        for idx, line in enumerate(lines[scroll : scroll + body_rows]):
            buf.append(f"\033[{idx + 1};1H{line}\033[K")
        if status_msg:
            footer = f" {status_msg} "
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
        render()
        while True:
            ch = os.read(fd, 1)
            if not ch:
                break
            if ch in (b"q", b"Q", b"i", b"I", b"\r", b"\n", b"\x03"):
                break
            if ch in (b"o", b"O") and open_url and shutil.which("xdg-open"):
                subprocess.Popen(
                    ["xdg-open", open_url],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                continue
            if extra_handler and extra_handler(ch, lines, render):
                render()
                continue
            if ch == b"\x1b":
                r, _, _ = select.select([fd], [], [], 0.03)
                if not r:
                    break
                seq = os.read(fd, 8)
                if seq == b"[A":
                    scroll -= 1
                elif seq == b"[B":
                    scroll += 1
                elif seq == b"[5~":
                    scroll -= max(1, shutil.get_terminal_size((120, 35)).lines - 4)
                elif seq == b"[6~":
                    scroll += max(1, shutil.get_terminal_size((120, 35)).lines - 4)
                elif seq in (b"[H", b"[1~"):
                    scroll = 0
                elif seq in (b"[F", b"[4~"):
                    scroll = len(lines)
                render()
                continue
            if ch in (b"j", b" "):
                scroll += 1 if ch == b"j" else max(1, shutil.get_terminal_size((120, 35)).lines - 4)
                render()
            elif ch in (b"k", b"b"):
                scroll -= 1 if ch == b"k" else max(1, shutil.get_terminal_size((120, 35)).lines - 4)
                render()
            elif ch == b"g":
                scroll = 0
                render()
            elif ch == b"G":
                scroll = len(lines)
                render()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        tty_out.write("\033[?25h\033[?1049l")
        tty_out.flush()
        tty_in.close()
        tty_out.close()


def render_detail(dev_dir: str, kind: str, item_id: str, meta_b64: str, auto_summarize: bool = False):
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[94m"
    RED = "\033[31m"
    RESET = "\033[0m"

    def run_cmd(cmd, timeout=4):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return proc.stdout if proc.returncode == 0 else ""
        except Exception:
            return ""

    meta = decode_meta(meta_b64)
    term_cols, _ = shutil.get_terminal_size((120, 35))
    rule = f"{DIM}{'─' * max(40, term_cols - 2)}{RESET}"
    lines: list[str] = []
    open_url = meta.get("html_url") or ""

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

        lines.append(f"{BOLD}{CYAN}  {full_name}{RESET}  {DIM}(local repository){RESET}")
        lines.append(rule)
        lines.append(f"  {CYAN}Path:{RESET}        {proj_dir}")
        if origin:
            lines.append(f"  {CYAN}Origin:{RESET}      {origin}" + (f"  {DIM}({olabel}){RESET}" if olabel else ""))
        if open_url:
            lines.append(f"  {CYAN}Web URL:{RESET}     {open_url}")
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
            lines.append(f"  {CYAN}Branch:{RESET}      {branch}{ab}")
        lines.append(f"  {CYAN}Visibility:{RESET}  {vis}   {CYAN}Language:{RESET} {lang}   {CYAN}Size:{RESET} {size_str}")
        if meta.get("stars") is not None or meta.get("license") or meta.get("topics"):
            stats = []
            if meta.get("stars") is not None:
                stats.append(f"★ {meta.get('stars', 0)} stars")
                stats.append(f"⑂ {meta.get('forks', 0)} forks")
                stats.append(f"⊙ {meta.get('open_issues', 0)} issues")
            if meta.get("license"):
                stats.append(f"License: {meta['license']}")
            if stats:
                lines.append(f"  {CYAN}Remote:{RESET}      {'  ·  '.join(stats)}")
            if meta.get("topics"):
                lines.append(f"  {CYAN}Topics:{RESET}      {', '.join(meta['topics'])}")
        if desc:
            lines.append("")
            lines.append(f"  {desc}")

        cached_ai = get_cached_summary(summary_key)
        if cached_ai:
            lines.append("")
            lines.append(f"  {BOLD}{CYAN}✦ AI Summary{RESET}")
            lines.append(rule)
            for sl in cached_ai.splitlines():
                lines.append(f"  {sl}")

        if os.path.exists(os.path.join(proj_dir, ".git")):
            st_out = run_cmd(["git", "-C", proj_dir, "status", "-sb"], 2).splitlines()
            lines.append("")
            lines.append(f"  {BOLD}Working Tree{RESET}")
            lines.append(rule)
            if len(st_out) <= 1:
                lines.append(f"  {GREEN}Clean working tree{RESET}")
            else:
                for l in st_out[1:21]:
                    lines.append(f"  {l}")

            log_out = run_cmd(
                ["git", "-C", proj_dir, "log", "-n", "12", "--color=always", "--format=%C(yellow)%h%C(reset) %C(auto)%d%C(reset) %s %C(dim)(%cr, %an)%C(reset)"],
                3,
            ).splitlines()
            if log_out:
                lines.append("")
                lines.append(f"  {BOLD}Recent Commits{RESET}")
                lines.append(rule)
                for l in log_out:
                    lines.append(f"  {l}")

            br_out = run_cmd(["git", "-C", proj_dir, "branch", "-a", "--color=always"], 2).splitlines()
            if br_out:
                lines.append("")
                lines.append(f"  {BOLD}Branches{RESET}")
                lines.append(rule)
                for l in br_out[:12]:
                    lines.append(f"  {l}")

        lines.append("")
        lines.append(f"  {BOLD}Files{RESET}")
        lines.append(rule)
        if shutil.which("eza"):
            ls_out = run_cmd(["eza", "-la", "--group-directories-first", "--color=always", proj_dir], 3).splitlines()
        else:
            ls_out = run_cmd(["ls", "-la", proj_dir], 3).splitlines()
        for l in ls_out[:30]:
            lines.append(f"  {l}")

    elif kind == "remote":
        full_name = meta.get("full_name") or item_id
        repo_name = meta.get("name") or (full_name.split("/")[-1] if "/" in full_name else full_name)
        olabel = meta.get("origin_label") or PROVIDER_LABELS.get(meta.get("provider", ""), "Remote")
        host = meta.get("host") or ""
        clone_url = meta.get("clone_url") or ""
        vis = meta.get("visibility") or ("private" if meta.get("private") else "public")
        vis_str = vis + (" · archived" if meta.get("archived") and vis != "archived" else "") + (" · fork" if meta.get("fork") else "")
        lang = meta.get("language") or "—"
        size_str = fmt_size(meta.get("size_kb"))
        branch = meta.get("default_branch") or "—"
        desc = meta.get("description") or ""
        target = os.path.join(dev_dir, repo_name)
        if os.path.exists(target):
            target = os.path.join(dev_dir, full_name.replace("/", "-"))
        summary_key = f"{host.lower()}:{full_name.lower()}"

        lines.append(f"{BOLD}{CYAN}  {full_name}{RESET}  {DIM}({olabel} · {host} — not cloned locally){RESET}")
        lines.append(rule)
        if open_url:
            lines.append(f"  {CYAN}Web URL:{RESET}     {open_url}")
        if clone_url:
            lines.append(f"  {CYAN}Clone URL:{RESET}   {clone_url}")
        lines.append(f"  {CYAN}Clone Path:{RESET}  {target}")
        lines.append(f"  {CYAN}Visibility:{RESET}  {vis_str}   {CYAN}Language:{RESET} {lang}   {CYAN}Size:{RESET} {size_str}")
        lines.append(f"  {CYAN}Branch:{RESET}      {branch}   {CYAN}Stars:{RESET} {meta.get('stars', 0)}   {CYAN}Forks:{RESET} {meta.get('forks', 0)}   {CYAN}Issues:{RESET} {meta.get('open_issues', 0)}")
        if meta.get("license"):
            lines.append(f"  {CYAN}License:{RESET}     {meta['license']}")
        dates = []
        if meta.get("created_at"):
            dates.append(f"Created {meta['created_at'][:10]}")
        if meta.get("pushed_at"):
            dates.append(f"Last push {meta['pushed_at'].replace('T', ' ').rstrip('Z')[:19]}")
        if dates:
            lines.append(f"  {CYAN}Activity:{RESET}    {'  ·  '.join(dates)}")
        if meta.get("topics"):
            lines.append(f"  {CYAN}Topics:{RESET}      {', '.join(meta['topics'])}")
        if desc:
            lines.append("")
            lines.append(f"  {desc}")

        cached_ai = get_cached_summary(summary_key)
        if cached_ai:
            lines.append("")
            lines.append(f"  {BOLD}{CYAN}✦ AI Summary{RESET}")
            lines.append(rule)
            for sl in cached_ai.splitlines():
                lines.append(f"  {sl}")

        commits_data, contents_data, readme_text = fetch_remote_live_details(meta)
        if commits_data:
            lines.append("")
            lines.append(f"  {BOLD}Recent Commits ({branch}){RESET}")
            lines.append(rule)
            for sha, msg, cdate, author in commits_data:
                lines.append(f"  {YELLOW}{sha}{RESET} {msg} {DIM}({cdate}, {author}){RESET}")

        if contents_data:
            lines.append("")
            lines.append(f"  {BOLD}Top-Level Contents{RESET}")
            lines.append(rule)
            dirs = sorted((e for e in contents_data if e[0] == "dir"), key=lambda e: e[1].lower())
            files = sorted((e for e in contents_data if e[0] != "dir"), key=lambda e: e[1].lower())
            for etype, ename, sz in dirs + files[:25]:
                if etype == "dir":
                    lines.append(f"  {BLUE}{ename}/{RESET}")
                else:
                    sz_s = (f"{sz} B" if sz < 1024 else f"{sz / 1024:.1f} KB") if sz else ""
                    lines.append(f"  {ename:<40} {DIM}{sz_s:>10}{RESET}")

        if readme_text.strip():
            lines.append("")
            lines.append(f"  {BOLD}README{RESET}")
            lines.append(rule)
            for rl in readme_text.splitlines()[:40]:
                lines.append(f"  {rl}")
            if len(readme_text.splitlines()) > 40:
                lines.append(f"  {DIM}... (truncated){RESET}")
    else:
        return

    if auto_summarize:
        ok, text = summarize_repo(dev_dir, kind, item_id, meta, force=False)
        insert_block = ["", f"  {BOLD}{CYAN}✦ AI Summary{RESET}", rule]
        if ok:
            insert_block.extend(f"  {sl}" for sl in text.splitlines())
        else:
            insert_block.append(f"  {RED}{text}{RESET}")
        lines[2:2] = insert_block

    def on_key(ch: bytes, buf_lines: list[str], render_fn) -> bool:
        if ch in (b"a", b"A"):
            render_fn("Generating AI summary...")
            ok, text = summarize_repo(dev_dir, kind, item_id, meta, force=(ch == b"A"))
            block = ["", f"  {BOLD}{CYAN}✦ AI Summary{RESET}", rule]
            block.extend((f"  {sl}" for sl in text.splitlines()) if ok else [f"  {RED}{text}{RESET}"])
            buf_lines[2:2] = block
            return True
        if ch in (b"b", b"B") and kind == "local":
            render_fn("Generating catch-up brief...")
            ok, text = generate_catchup_brief(dev_dir, item_id)
            block = ["", f"  {BOLD}{GREEN}✦ Where You Left Off{RESET}", rule]
            block.extend((f"  {sl}" for sl in text.splitlines()) if ok else [f"  {RED}{text}{RESET}"])
            buf_lines[2:2] = block
            return True
        return False

    hint = "a AI summary  ·  b catch-up brief" if kind == "local" else "a AI summary"
    _run_pager(lines, open_url=open_url, extra_handler=on_key, extra_hint=hint)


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
