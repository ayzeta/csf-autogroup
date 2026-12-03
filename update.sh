#!/bin/bash
# ═══════════════════════════════════════════════════════════════
# CSF Auto-Group — quick update.  Run as root:  bash update.sh
# Pulls ONLY if the GitHub remote is ahead, then redeploys with your
# saved settings (no prompts; config.env thresholds/lang preserved).
#   bash update.sh --check   only tells whether GitHub is ahead (exit 10 = update available)
# ═══════════════════════════════════════════════════════════════
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
CHECK=0
# every message follows MSG_LANG (config.env; tools/args-lib.sh tx / txf, 1.16.36). The panel's update window shows this output as is
. tools/args-lib.sh || { echo "ERROR: tools/args-lib.sh not found." >&2; exit 1; }   # dil-yok: dil yardımcısı yüklenemedi
# An unknown argument does nothing and prints the supported ones (it used to be ignored: the update ran)
ag_args "$(tx "Kullanım: bash update.sh [--check]   (argümansız: GitHub ilerideyse günceller; --check: yalnız söyler)" "Usage: bash update.sh [--check]   (no argument: update if GitHub is ahead; --check: only tell)")" '--check' "$@"
[ "${1:-}" = --check ] && CHECK=1

[ "$(id -u)" -eq 0 ] || { tx "HATA: root olarak çalıştırın (kurulum adımı cron ister)." "ERROR: run as root (install step needs cron)."; echo; exit 1; }
[ -d .git ] || { tx "HATA: git deposu değil — depoyu 'git clone' ile alıp oradan çalıştırın." "ERROR: not a git checkout — 'git clone' the repo and run from it."; echo; exit 1; }
# Aynı anda tek güncelleme (panelde çift tıklama, iki yönetici). Kilit .git içinde: depoda iz bırakmaz.
if command -v flock >/dev/null 2>&1; then
  exec 7>.git/csf_autogroup_update.lock
  flock -n 7 || { tx "Başka bir güncelleme zaten çalışıyor." "Another update is already running."; echo; exit 3; }
fi

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
txf "'%s' dalında güncelleme denetleniyor…\n" "Checking for updates on '%s'…\n" "$BRANCH"
GIT_TERMINAL_PROMPT=0 timeout 60 git fetch --quiet origin "$BRANCH"

LOCAL="$(git rev-parse @)"
REMOTE="$(git rev-parse "origin/$BRANCH")"
BASE="$(git merge-base @ "origin/$BRANCH")"

if [ "$LOCAL" = "$REMOTE" ]; then
  txf "Zaten güncel (%s).\n" "Already up to date (%s).\n" "$(git rev-parse --short @)"
  exit 0
fi
if [ "$LOCAL" != "$BASE" ]; then
  txf "Yerel dal origin/%s'ten ayrılmış (yerel commit var).\n" "Local branch has diverged from origin/%s (local commits present).\n" "$BRANCH"
  tx "Elle çözün:  git status   /   git log --oneline @{u}..@" "Resolve manually:  git status   /   git log --oneline @{u}..@"; echo
  exit 1
fi

txf "Güncelleme var: %s → %s\n" "Update available: %s → %s\n" "$(git rev-parse --short @)" "$(git rev-parse --short "origin/$BRANCH")"
git log --oneline "@..origin/$BRANCH" | sed 's/^/  /'
if [ "$CHECK" = 1 ]; then tx "Kurmak için: csf-autogroup update" "Run 'csf-autogroup update' to install it."; echo; exit 10; fi
git merge --ff-only "origin/$BRANCH"

echo
bash install.sh --yes
echo
txf "Güncellendi: commit %s.\n" "Updated to commit %s.\n" "$(git rev-parse --short @)"
