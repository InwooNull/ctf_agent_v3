#!/usr/bin/env bash
# Periodic experience-card sync (run by ctf-cards-sync.timer, as the practice user).
#
# Exports the practice lane's verified+unverified cards to the git-tracked NDJSON and
# pushes, so other boxes (above all the interactive ctf-solve contest solver) import the
# gram's growth via ops.cards_sync. The cards.db itself stays gitignored / per-box.
#
# SAFE for the gram's own `git pull --ff-only` (the thing that must never break on an
# unattended box):
#   * pull --ff-only FIRST, so we commit on top of origin and local never diverges,
#   * commit ONLY when the export actually changed (no empty churn),
#   * push on the SAME branch we track, and if the push is rejected (someone else pushed
#     first = non-fast-forward) we `reset --hard HEAD~1` to drop the un-pushed snapshot so
#     the next `git pull --ff-only` still fast-forwards. The next tick re-exports and retries.
# No model usage, no submit, touches no governance file -- it only moves existing card rows.
set -uo pipefail

REPO="${REPO:-/home/inwoo/ctf_agent_v3}"
BRANCH="${CARDS_SYNC_BRANCH:-koth-pipeline-promote}"
EXPORT_PATH="growth/cards_export.ndjson"
log() { printf '[cards-sync] %s\n' "$*"; }

cd "$REPO" || { log "repo $REPO missing"; exit 1; }

cur="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
if [ "$cur" != "$BRANCH" ]; then
  log "on '$cur', expected '$BRANCH' -- skip (no guessing which branch to push)"
  exit 0
fi

# ensure a commit identity exists (set once; harmless if already set)
git config user.email >/dev/null 2>&1 || git config user.email "gram-practice@local"
git config user.name  >/dev/null 2>&1 || git config user.name  "gram-practice"

if ! git pull --ff-only -q origin "$BRANCH"; then
  log "local is not a fast-forward of origin -- skip this tick (will not force)"
  exit 0
fi

if ! python3 -m ops.cards_sync export "$EXPORT_PATH"; then
  log "export failed -- skip"
  exit 0
fi

git add "$EXPORT_PATH"
if git diff --cached --quiet; then
  log "no card changes"
  exit 0
fi

n="$(wc -l < "$EXPORT_PATH" | tr -d ' ')"
git commit -q -m "practice(growth): card snapshot (${n} cards, $(date -u +%F))"
if git push -q origin "$BRANCH"; then
  log "pushed ${n} cards"
else
  log "push rejected (non-ff) -- rolling back local snapshot so ff-pull keeps working"
  git reset --hard HEAD~1 -q
fi
