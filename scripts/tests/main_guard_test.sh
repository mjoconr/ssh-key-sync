#!/usr/bin/env bash
# Hermetic test for scripts/main-guard.sh (FD-95): a commit on origin/main
# passes; an unmerged commit, a dirty checkout, and an unknown ref are refused.
# No root, no network: throwaway repos only.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
GUARD="$HERE/../main-guard.sh"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/skys-main-guard.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

git init -q --bare "$TMP/origin.git"
git clone -q "$TMP/origin.git" "$TMP/repo" 2>/dev/null
g() { git -C "$TMP/repo" -c user.name=test -c user.email=test@example.invalid "$@"; }
g checkout -q -b main
printf 'one\n' > "$TMP/repo/file"
g add file; g commit -q -m main-commit
g push -q origin main
g branch -q --set-upstream-to=origin/main main

# 1. Clean checkout of a commit on origin/main passes.
bash "$GUARD" "$TMP/repo" >/dev/null
echo "main commit: pass"

# 2. A tag on that commit is also accepted by ref.
g tag -a v-test -m v-test
bash "$GUARD" "$TMP/repo" "v-test^{commit}" >/dev/null
echo "tag on main: pass"

# 3. A commit only on a branch is refused.
g checkout -q -b feature
printf 'two\n' >> "$TMP/repo/file"
g add file; g commit -q -m unmerged-commit
if out="$(bash "$GUARD" "$TMP/repo" 2>&1)"; then
  echo "unmerged commit: FAIL (not refused)" >&2
  exit 1
fi
case "$out" in
  *"is not on origin/main"*) echo "unmerged commit: refused" ;;
  *) echo "unmerged commit: FAIL (wrong message: $out)" >&2; exit 1 ;;
esac

# 4. A tag pointing at an unmerged commit is refused.
g tag -a v-unmerged -m v-unmerged
if bash "$GUARD" "$TMP/repo" "v-unmerged^{commit}" >/dev/null 2>&1; then
  echo "unmerged tag: FAIL (not refused)" >&2
  exit 1
fi
echo "unmerged tag: refused"

# 5. A dirty checkout of main is refused.
g checkout -q main
printf 'dirty\n' >> "$TMP/repo/file"
if bash "$GUARD" "$TMP/repo" >/dev/null 2>&1; then
  echo "dirty checkout: FAIL (not refused)" >&2
  exit 1
fi
echo "dirty checkout: refused"

# 6. An unknown ref is refused.
g checkout -q -- . 2>/dev/null || true
if bash "$GUARD" "$TMP/repo" "no-such-ref" >/dev/null 2>&1; then
  echo "unknown ref: FAIL (not refused)" >&2
  exit 1
fi
echo "unknown ref: refused"

echo "main_guard_test: PASS"
