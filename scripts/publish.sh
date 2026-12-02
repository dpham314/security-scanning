#!/usr/bin/env bash
# Commits reports to the private repo and edits one pinned summary issue.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$(cd "${OUT_DIR:-out}" && pwd)"
REPORTS_DIR="${REPORTS_DIR:-reports-repo}"
REPORTS_REPO="${REPORTS_REPO:-dpham314/security-scanning-reports}"
ISSUE_TITLE="${ISSUE_TITLE:-Latest scan status}"
DATE="$(cat "$OUT_DIR/date.txt" 2>/dev/null || date -u +%F)"

if [[ ! -f "$OUT_DIR/summary.md" ]]; then
  printf 'summary.md is missing; nothing to publish\n' >&2
  exit 1
fi

target="$REPORTS_DIR/reports/$DATE"
mkdir -p "$target"
cp -R "$OUT_DIR/." "$target/"
cp "$OUT_DIR/summary.md" "$REPORTS_DIR/LATEST.md"

cd "$REPORTS_DIR"
git config user.name "security-scanning-bot"
git config user.email "security-scanning-bot@users.noreply.github.com"
git add -A
if git diff --cached --quiet; then
  printf 'No report changes to commit\n'
else
  git commit -m "Scan report $DATE" >/dev/null
  branch="$(git rev-parse --abbrev-ref HEAD)"
  # Keep git's stderr suppressed: the origin URL contains the PAT and could
  # otherwise end up in the (public) workflow log.
  if ! git push -u origin "$branch" >/dev/null 2>&1; then
    printf 'Push failed; rebasing on origin/%s and retrying\n' "$branch" >&2
    if ! git pull --rebase origin "$branch" >/dev/null 2>&1 \
        || ! git push -u origin "$branch" >/dev/null 2>&1; then
      printf 'Push retry failed; giving up\n' >&2
      exit 1
    fi
  fi
fi

number="$(
  gh issue list --repo "$REPORTS_REPO" --state all \
    --search "in:title \"$ISSUE_TITLE\"" --json number \
    --jq '.[0].number // empty' 2>/dev/null || true
)"
if [[ -z "$number" ]]; then
  number="$(gh issue create --repo "$REPORTS_REPO" --title "$ISSUE_TITLE" \
    --body-file "$OUT_DIR/summary.md")"
else
  gh issue edit "$number" --repo "$REPORTS_REPO" \
    --body-file "$OUT_DIR/summary.md" >/dev/null
fi

# Editing an issue does not notify subscribers; add a comment only when the
# scan has high or critical findings. Keep finding details out of workflow logs.
python3 "$SCRIPT_DIR/notify.py" "$OUT_DIR/summary.json" "$REPORTS_REPO" "$number"
