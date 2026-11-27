#!/usr/bin/env python3
"""Internal CLI dispatcher for dev-projects."""

from __future__ import annotations

import json
import os
import re
import sys

# Ensure parent directory is importable so `lib.*` works regardless of CWD
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from lib.llm import generate_catchup_brief, semantic_search_repos, summarize_repo  # noqa: E402
from lib.origins import SCHEMA_VERSION, config_path, fetch_and_save_cache, is_config_file_safe, load_config  # noqa: E402
from lib.security import export_cyclonedx_sbom, scan_local_repo, scan_remote_repo  # noqa: E402
from lib.ui import collect_catalog, decode_meta, render_audit, render_detail, render_list, render_preview, run_trust_gate, show_origins_info  # noqa: E402


def cmd_ask(dev_dir: str, state_file: str, remote_cache_file: str, query: str):
    projects, remotes = collect_catalog(dev_dir, state_file, remote_cache_file, include_remote=True)
    catalog = []
    for name, _st, _ct, lmeta in projects:
        full = lmeta.get("full_name") or name
        catalog.append(
            {
                "kind": "local",
                "id": name,
                "origin": lmeta.get("origin_label") or "local",
                "language": lmeta.get("language") or "",
                "visibility": lmeta.get("visibility") or "local",
                "description": lmeta.get("description") or "",
                "topics": lmeta.get("topics") or [],
                "summary_key": f"local:{full.lower()}",
                "meta": lmeta,
            }
        )
    for r in remotes:
        host = (r.get("host") or "github.com").lower()
        full = r.get("full_name") or ""
        catalog.append(
            {
                "kind": "remote",
                "id": full,
                "origin": r.get("origin_label") or r.get("provider") or "remote",
                "language": r.get("language") or "",
                "visibility": r.get("visibility") or "",
                "description": r.get("description") or "",
                "topics": r.get("topics") or [],
                "summary_key": f"{host}:{full.lower()}",
                "meta": r,
            }
        )

    ok, res = semantic_search_repos(query, catalog)
    if not ok:
        sys.stderr.write(f"{res}\n")
        sys.exit(1)
    if not res:
        print("No matching repositories found.")
        return

    BOLD = "\033[1m" if sys.stdout.isatty() else ""
    CYAN = "\033[36m" if sys.stdout.isatty() else ""
    YELLOW = "\033[33m" if sys.stdout.isatty() else ""
    DIM = "\033[2m" if sys.stdout.isatty() else ""
    RESET = "\033[0m" if sys.stdout.isatty() else ""

    for item in res:
        icon = f"{YELLOW}★{RESET}" if item["kind"] == "local" else f"{CYAN}↓{RESET}"
        print(f"{icon} {BOLD}{item['id']}{RESET}  {DIM}({item['origin']} · {item.get('language') or '—'}){RESET}")
        if item.get("reason"):
            print(f"    {item['reason']}")


def validate_clone_params(dev_dir: str, folder_name: str, clone_url: str) -> tuple[bool, str]:
    """Validate repo folder name and clone URL to prevent path traversal and git argument/ext:: injection."""
    if not folder_name or folder_name.startswith((".", "-")) or "/" in folder_name or "\\" in folder_name or ".." in folder_name:
        return (False, f"Unsafe repository folder name rejected: {folder_name!r}")
    real_dev = os.path.realpath(dev_dir)
    real_target = os.path.realpath(os.path.join(real_dev, folder_name))
    if not real_target.startswith(real_dev + os.sep):
        return (False, f"Target path escapes projects directory: {real_target}")
    url = (clone_url or "").strip()
    if not url or url.startswith("-") or url.lower().startswith("ext::"):
        return (False, f"Unsafe clone URL rejected: {url!r}")
    if not re.match(r"^(?:https://|ssh://|git@[A-Za-z0-9._-]+:)", url):
        return (False, f"Unsupported clone URL scheme (only https://, ssh://, git@host: allowed): {url!r}")
    return (True, real_target)


def cmd_get_config_val(key: str):
    cfg = load_config()
    val = cfg.get(key, "")
    if key == "open_cmd" and val and not is_config_file_safe(config_path()):
        sys.stderr.write("dev-project: ignoring open_cmd because config.json is group/world-writable\n")
        return
    if isinstance(val, bool):
        print("true" if val else "false")
    elif isinstance(val, (dict, list)):
        print(json.dumps(val))
    elif val is not None:
        print(val)


def _resolve_target(dev_dir: str, state_file: str, cache_file: str, target: str):
    projects, remotes = collect_catalog(dev_dir, state_file, cache_file, include_remote=True)
    for name, _st, _ct, lmeta in projects:
        if name.lower() == target.lower() or (lmeta.get("full_name") or "").lower() == target.lower():
            return ("local", name, lmeta)
    for r in remotes:
        if (r.get("full_name") or "").lower() == target.lower() or (r.get("name") or "").lower() == target.lower():
            return ("remote", r["full_name"], r)
    return (None, None, None)


def main():
    if len(sys.argv) < 2:
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "fetch":
        fetch_and_save_cache(sys.argv[2])
    elif cmd == "schema-ok":
        cache_file = sys.argv[2]
        if not os.path.isfile(cache_file):
            sys.exit(1)
        try:
            with open(cache_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            sys.exit(0 if int(data.get("schema_version", 0)) >= SCHEMA_VERSION else 1)
        except Exception:
            sys.exit(1)
    elif cmd == "list":
        render_list(
            dev_dir=sys.argv[2],
            state_file=sys.argv[3],
            top_n=int(sys.argv[4]),
            remote_cache_file=sys.argv[5],
            use_ansi=(sys.argv[6] == "true"),
            include_remote=(sys.argv[7] == "true"),
            term_cols=int(sys.argv[8]),
            origin_filter=sys.argv[9] if len(sys.argv) > 9 else "",
        )
    elif cmd == "preview":
        render_preview(
            sys.argv[2],
            sys.argv[3] if len(sys.argv) > 3 else "",
            sys.argv[4] if len(sys.argv) > 4 else "",
            sys.argv[5] if len(sys.argv) > 5 else "",
        )
    elif cmd == "detail":
        render_detail(
            sys.argv[2],
            sys.argv[3] if len(sys.argv) > 3 else "",
            sys.argv[4] if len(sys.argv) > 4 else "",
            sys.argv[5] if len(sys.argv) > 5 else "",
            auto_summarize=(len(sys.argv) > 6 and sys.argv[6] == "summarize"),
        )
    elif cmd == "audit":
        render_audit(
            sys.argv[2],
            sys.argv[3] if len(sys.argv) > 3 else "",
            sys.argv[4] if len(sys.argv) > 4 else "",
            sys.argv[5] if len(sys.argv) > 5 else "",
            auto_ai=(len(sys.argv) > 6 and sys.argv[6] == "ai"),
        )
    elif cmd == "audit-target":
        import base64

        dev_dir, state_file, cache_file, target = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
        auto_ai = len(sys.argv) > 6 and sys.argv[6] == "ai"
        kind, item_id, meta = _resolve_target(dev_dir, state_file, cache_file, target)
        if not kind:
            sys.stderr.write(f"Repository not found: {target}\n")
            sys.exit(1)
        meta_b64 = base64.b64encode(json.dumps(meta, separators=(",", ":")).encode("utf-8")).decode("ascii")
        render_audit(dev_dir, kind, item_id, meta_b64, auto_ai=auto_ai)
    elif cmd == "sbom":
        dev_dir, state_file, cache_file, target = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
        kind, item_id, meta = _resolve_target(dev_dir, state_file, cache_file, target)
        if not kind:
            sys.stderr.write(f"Repository not found: {target}\n")
            sys.exit(1)
        rep = scan_local_repo(os.path.join(dev_dir, item_id), check_osv=False) if kind == "local" else scan_remote_repo(meta, check_osv=False)
        print(json.dumps(export_cyclonedx_sbom(rep), indent=2))
    elif cmd == "origins":
        show_origins_info()
    elif cmd == "ask":
        cmd_ask(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif cmd == "brief":
        ok, text = generate_catchup_brief(sys.argv[2], sys.argv[3])
        if not ok:
            sys.stderr.write(f"{text}\n")
            sys.exit(1)
        print(text)
    elif cmd == "summarize":
        dev_dir, state_file, cache_file, target = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
        projects, remotes = collect_catalog(dev_dir, state_file, cache_file, include_remote=True)
        for name, _st, _ct, lmeta in projects:
            if name.lower() == target.lower() or (lmeta.get("full_name") or "").lower() == target.lower():
                ok, text = summarize_repo(dev_dir, "local", name, lmeta, force=True)
                if not ok:
                    sys.stderr.write(f"{text}\n")
                    sys.exit(1)
                print(text)
                return
        for r in remotes:
            if (r.get("full_name") or "").lower() == target.lower() or (r.get("name") or "").lower() == target.lower():
                ok, text = summarize_repo(dev_dir, "remote", r["full_name"], r, force=True)
                if not ok:
                    sys.stderr.write(f"{text}\n")
                    sys.exit(1)
                print(text)
                return
        sys.stderr.write(f"Repository not found: {target}\n")
        sys.exit(1)
    elif cmd == "config-get":
        cmd_get_config_val(sys.argv[2])
    elif cmd == "guard":
        ok = run_trust_gate(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else os.path.basename(sys.argv[2]))
        sys.exit(0 if ok else 2)
    elif cmd == "validate-clone":
        ok, msg = validate_clone_params(sys.argv[2], sys.argv[3], sys.argv[4])
        if not ok:
            sys.stderr.write(f"{msg}\n")
            sys.exit(1)
        print(msg)
    else:
        sys.stderr.write(f"Unknown command: {cmd}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
