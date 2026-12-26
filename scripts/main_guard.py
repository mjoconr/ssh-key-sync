#!/usr/bin/env python3
"""Main-only ancestry guard for build, deploy and publish scripts.

A commit may only be built, deployed or published after it is merged to
origin/main. The caller fetches origin first, then this checks the exact commit
with git merge-base --is-ancestor against origin/main (or the equivalent
upstream ref the caller already fetched).
"""

import subprocess


def require_on_main(repo, sha, *, fetch=True, remote="origin", main_ref="origin/main"):
    """Return the full commit SHA, or raise SystemExit with a clear refusal.

    Runs `git -C repo fetch --prune <remote>` first when fetch is true. The
    caller may pass fetch=False when it has just fetched upstream itself.
    """
    if not sha:
        raise SystemExit("refusing: no commit SHA given")
    if fetch:
        p = subprocess.run(["git", "-C", repo, "fetch", "--quiet", "--prune", remote],
                           capture_output=True, text=True, check=False)
        if p.returncode != 0:
            detail = ((p.stderr or "") + (p.stdout or "")).strip()[:300]
            raise SystemExit(f"refusing: could not fetch {remote}: {detail}")
    p = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet",
                        f"{sha}^{{commit}}"], capture_output=True, text=True,
                       check=False)
    if p.returncode != 0:
        raise SystemExit(f"refusing: {sha} is not a commit")
    full = p.stdout.strip()
    p = subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", full, main_ref],
                       capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise SystemExit(f"refusing: {full[:12]} is not on origin/main; merge it first")
    return full
