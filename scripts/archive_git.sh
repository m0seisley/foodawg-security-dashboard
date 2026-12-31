#!/usr/bin/env bash
# Separate, data-only archive branch; never alter main or force push.
set -euo pipefail
mode="${1:?open or publish}"
store="${2:?archive directory}"
: "${GH_TOKEN:?GitHub job token required}"
: "${GITHUB_REPOSITORY:?GitHub repository required}"
if [[ ! "$GITHUB_REPOSITORY" =~ ^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$ ]]; then
  echo "Unexpected repository name"; exit 1
fi
export GIT_TERMINAL_PROMPT=0
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.https://github.com/.extraheader
export GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)"
if [[ "$mode" == open ]]; then
  if [[ -e "$store" ]]; then echo "Archive working copy already exists"; exit 1; fi
  # GitHub repositories use SHA-1 object IDs; do not inherit a local SHA-256 default.
  git init -q --object-format=sha1 -b dashboard-history "$store"
  git -C "$store" remote add origin "https://github.com/$GITHUB_REPOSITORY.git"
  if git -C "$store" ls-remote --exit-code --heads origin refs/heads/dashboard-history >/dev/null; then
    git -C "$store" fetch -q --no-tags --depth=1 origin refs/heads/dashboard-history
    git -C "$store" ls-tree -r FETCH_HEAD | python3 -c 'import sys,re
for line in sys.stdin:
    if not re.fullmatch(r"100644 blob [0-9a-f]+\tsnapshots/\d{4}-\d{2}-\d{2}\.json\n",line):
        raise SystemExit("Unexpected archive branch content; review manually")'
    git -C "$store" checkout -q -B dashboard-history FETCH_HEAD
  else
    status=$?
    if [[ "$status" != 2 ]]; then echo "Archive branch lookup failed"; exit "$status"; fi
    echo "First run: archive branch will be created."
  fi
  mkdir -p "$store/snapshots"
elif [[ "$mode" == publish ]]; then
  git -C "$store" config user.name "github-actions[bot]"
  git -C "$store" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  git -C "$store" add -- snapshots/
  if git -C "$store" diff --cached --quiet; then echo "Archive unchanged"; exit 0; fi
  git -C "$store" commit -q -m "Update public daily dashboard snapshots"
  git -C "$store" push origin HEAD:refs/heads/dashboard-history
else
  echo "Invalid archive mode"; exit 1
fi
