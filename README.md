# dev-projects

A fast, zero-dependency, full-width terminal repository picker and workspace launcher that unifies your **local projects** and **uncloned remote repositories** across GitHub, GitLab, Bitbucket, Gitea, Forgejo, Codeberg, Azure DevOps, and SourceHut — with pluggable launchers and optional LLM intelligence.

## Features

- **Full-width multi-column TUI** (`fzf` + Python 3 stdlib, no `pip` packages):
  - Columns: `NAME`, `LAST COMMIT`, `SIZE`, `VISIBILITY`, `LANGUAGE`
  - Pinned column headers, responsive terminal width & live `resize` support
  - Top 5 most recently used local projects (`★`) followed by remaining local repos A–Z, then uncloned remote repos grouped by origin (`↓`)
- **Automatic deduplication:** Reads `.git/config` across local folders (including worktrees, GitLab subgroups, and Azure DevOps URLs) so cloned repos appear once under Local and inherit remote metadata.
- **Compact bottom summary + `i` detail overlay:**
  - Highlighting any repo shows crisp basic info below the table.
  - Press **`i`** for a full-screen scrollable detail inspector (working tree, recent commits, branches, files, README — fetched live for remote repos before cloning!).
  - Press **`o`** inside the detail view to open the repo in your browser.
- **8 remote forges out of the box:**
  - Auto-detects `gh`, `glab`, and `tea` CLIs plus standard environment variables, or configure self-hosted instances & secret manager commands in `~/.config/dev-projects/config.json`.
  - Parallel fetching with local atomic caching (5-minute TTL + background refresh).
- **Pluggable workspace launchers:**
  - `auto` (default), `omarchy-hyprland`, `tmux`, `vscode`, `cursor`, `editor`, `print` (`--print-path`), or a custom `open_cmd`.
- **Optional LLM support (pluggable backend):**
  - **`a` (AI Repo Summary):** Generates a cached 3-line summary (`Purpose`, `Stack`, `Status`) for any local or remote repo from its file tree, README, and recent commits — fills in missing descriptions automatically in the bottom preview bar.
  - **`--ask "<query>"`:** Natural-language semantic search across all local + remote repos (e.g., `dev --ask "that rust screen recorder"`).
  - **`--brief <project>` (or `b` in local detail view):** "Where you left off" catch-up brief from git status, diff stats, branches, stashes, and recent commits.
  - Auto-detects `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, local **Ollama**, `claude` CLI, `opencode` CLI, or a custom `llm.cmd`.

## Installation

### Requirements
- `bash`, `python3`, `fzf` (≥ 0.56 recommended for `--no-input`/`transform`), `git`, `jq`
- Optional: `gh`, `glab`, `tea`, `eza`

### Install from checkout (recommended for dotfiles / DR)
```bash
git clone https://github.com/christopher-talke/dev-projects.git ~/Projects/Dev/dev-projects
cd ~/Projects/Dev/dev-projects
./install.sh --link
```

Add an alias to `~/.bashrc` or `~/.zshrc`:
```bash
alias dev='dev-project'
```

Or add a shell `cd` helper for headless/SSH machines:
```bash
devcd() { local p; p="$(dev-project --print-path "$@")" && [ -n "$p" ] && cd "$p"; }
```

### Arch Linux / Omarchy package
```bash
cd packaging && makepkg -si
```

## Keybindings

| Key | Action |
| --- | --- |
| `↑` `↓` / `j` `k` / `g` `G` | Navigate repositories |
| `/` | Enter search mode (`Esc` returns to browse mode keeping filter; second `Esc` clears filter) |
| `i` (or `Alt-i` while searching) | Open detailed view (`i` / `q` / `Esc` closes, `o` opens URL, `a` AI summary, `b` catch-up brief) |
| `a` | Generate / view cached AI summary |
| `Enter` | Open local repo (or clone remote repo into `~/Projects/Dev` and open) |
| `r` / `Ctrl-R` | Force refresh remote origins |
| `q` / `Esc` | Quit |

## CLI Usage

```bash
dev                              # Interactive full-width picker
dev voxel                        # Pre-filter picker (or open exact local match)
dev --list                       # Print formatted table to stdout
dev --local                      # Show local projects only
dev --origin gitlab              # Filter to a specific remote origin/provider
dev --origins                    # Inspect detected origins & active LLM backend
dev --refresh                    # Force refresh remote cache
dev --print-path                 # Print selected/cloned directory path
dev --launcher tmux              # Override launcher preset

# LLM commands
dev --ask "three.js meadow app"  # Natural-language repo finder
dev --summarize voxel-meadow     # Generate/print AI summary for a repo
dev --brief cozy-voxel-farm      # "Where you left off" catch-up brief
```

## Configuration

Create `~/.config/dev-projects/config.json` (see [examples/config.json](examples/config.json)):

- **Tokens & API keys** support three resolution methods so secrets never need to be hardcoded:
  - `"token_cmd": "pass show gitlab/token"` (or `secret-tool`, `op read`, etc.)
  - `"token_env": "GITLAB_TOKEN"`
  - `"token": "..."`
- **Custom launcher:** set `"launcher": "tmux"` (or `"vscode"`, `"cursor"`, `"editor"`, `"omarchy-hyprland"`, `"print"`), or provide `"open_cmd": "kitty --directory {dir}"`.
- **LLM backend:** set `"llm": { "provider": "auto" }` (or `"claude"`, `"opencode"`, `"ollama"`, `"openai"`, `"anthropic"`, `"gemini"`, `"cmd"`, `"none"`).

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
