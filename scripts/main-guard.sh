#!/usr/bin/env bash
# Refuse to build or publish unless the commit is on origin/main (FD-95).
#
# Usage (command): scripts/main-guard.sh [/path/to/repo] [REF]
# Usage (sourced): source scripts/main-guard.sh; guard_on_main /path/to/repo [REF]
#
# REF defaults to HEAD; when REF is HEAD the checkout must also be clean.
# The default branch is fetched explicitly so the guard works in a detached
# release tag checkout too; a shallow clone (actions/checkout fetch-depth 1)
# cannot prove ancestry, so CI checkouts that call this use fetch-depth: 0.
#
# Reuses the shared guard in agent-comms/scripts/main_guard.py, with an
# identical vendored copy at scripts/main_guard.py for CI. Set
# SSH_KEY_SYNC_MAIN_GUARD to override the path to main_guard.py.

guard_on_main() {
  local repo="${1:?usage: guard_on_main REPO [REF]}"
  local ref="${2:-HEAD}"
  local here
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

  if ! git -C "$repo" rev-parse --git-dir >/dev/null 2>&1; then
    echo "refusing: $repo is not a git checkout; cannot verify it is on origin/main" >&2
    exit 1
  fi
  if [[ "$ref" == "HEAD" && -n "$(git -C "$repo" status --porcelain)" ]]; then
    echo "refusing: $repo has uncommitted changes; commit and merge to main first" >&2
    exit 1
  fi
  local commit
  if ! commit="$(git -C "$repo" rev-parse --verify --quiet "$ref^{commit}")"; then
    echo "refusing: $ref is not a commit" >&2
    exit 1
  fi
  if ! git -C "$repo" fetch --quiet --prune origin \
      +refs/heads/main:refs/remotes/origin/main; then
    echo "refusing: could not fetch origin main; cannot verify $commit" >&2
    exit 1
  fi

  python3 - "$repo" "$commit" "$here" <<'PY'
import importlib.util
import os
import sys

repo, sha, here = sys.argv[1], sys.argv[2], sys.argv[3]
candidates = [
    os.environ.get("SSH_KEY_SYNC_MAIN_GUARD", ""),
    "/home/mike/src/JazminProjects/agent-comms/scripts/main_guard.py",
    "/Users/mike/src/JazminProjects/agent-comms/scripts/main_guard.py",
    os.path.expanduser("~/src/JazminProjects/agent-comms/scripts/main_guard.py"),
    os.path.join(here, "main_guard.py"),
]
path = next((p for p in candidates if p and os.path.isfile(p)), None)
if path is None:
    raise SystemExit("refusing: main_guard.py not found (set SSH_KEY_SYNC_MAIN_GUARD)")
spec = importlib.util.spec_from_file_location("main_guard", path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
full = mod.require_on_main(repo, sha, fetch=False)
print(f"main guard: {full[:12]} is on origin/main")
PY
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  guard_on_main "${1:-$PWD}" "${2:-HEAD}"
fi
