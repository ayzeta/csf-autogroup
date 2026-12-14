#!/bin/bash
# ═══════════════════════════════════════════════════════════════
# CSF Auto-Group — installer.  Run as root:  bash install.sh
# Writes config.env next to the script and installs a root cron job.
# Re-runnable; remembers answers in .install.conf.
# ═══════════════════════════════════════════════════════════════
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$SRC/csf_autogroup.sh"
CONF="$SRC/.install.conf"
# -y / --yes : non-interactive re-deploy using saved answers (for update.sh).
AUTO=0
# Defaults (overridden by a previous run). Read before anything is printed: every message follows the saved language
# (tools/args-lib.sh tx / txf, 1.16.36); a first install speaks English until the language question is answered
MSG_LANG="en"; ALERT_MAIL="whm"; CRON_MIN="*/10"
[ -f "$CONF" ] && . "$CONF"
[[ "$MSG_LANG" =~ ^(en|tr)$ ]] || MSG_LANG=en
. "$SRC/tools/args-lib.sh" || { echo "ERROR: tools/args-lib.sh not found next to install.sh." >&2; exit 1; }   # dil-yok: dil yardımcısı yüklenemedi
USAGE="$(tx "Kullanım: bash install.sh [-y|--yes]   (argümansız: soruları sorar; --yes: kayıtlı cevaplarla yeniden kurar)" "Usage: bash install.sh [-y|--yes]   (no argument: ask the questions; --yes: reinstall with the saved answers)")"
# An unknown argument does nothing and prints the supported ones (it used to be ignored: the interactive install started)
case "${1:-}" in -y|--yes) AUTO=1;; "") ;;
    *) ag_args "$USAGE" '' "$@" ;; esac

# 1.17 one-time conversion: the provider ban moved to the plugin's own rule, one rule per provider. The old shared settings in config.env
# (ASN_ALL, ASN_MODE, ASN_TCP, ASN_UDP) become ASN_LIST plus a rule per provider in CLOUD_MODES; the engine no longer reads the old
# names. Runs right after the code is updated (the old update.sh runs this install.sh), before anything else; touches nothing when
# there is nothing to convert. Remove this step and tools/migrate-1.17.sh once installed servers have been converted.
[ -f "$SRC/tools/migrate-1.17.sh" ] && [ -f "$SRC/config.env" ] && MSG_LANG="$MSG_LANG" bash "$SRC/tools/migrate-1.17.sh" "$SRC/config.env"

[ "$(id -u)" -eq 0 ] || { tx "HATA: root olarak çalıştırın (cron ve CSF gerekir)." "ERROR: run as root (needs cron + CSF)."; echo; exit 1; }
[ -f "$SCRIPT" ] || { tx "HATA: install.sh'ın yanında csf_autogroup.sh yok." "ERROR: csf_autogroup.sh not found next to install.sh."; echo; exit 1; }
command -v csf >/dev/null 2>&1 || [ -x /sbin/csf ] || { tx "UYARI: csf bulunamadı — bu araç ConfigServer Security & Firewall gerektirir." "WARNING: csf not found — this tool requires ConfigServer Security & Firewall."; echo; }
command -v dig >/dev/null 2>&1 || command -v host >/dev/null 2>&1 || { tx "NOT: 'dig' de 'host' da yok — e-postalardaki sahip / ad bilgisi ve CC_IGNORE / csf.rignore denetimleri için bind-utils kurun (dnf install bind-utils)." "NOTE: neither 'dig' nor 'host' found — install bind-utils (dnf install bind-utils) for owner/hostname info in emails and CC_IGNORE/csf.rignore checks."; echo; }

ask() { local p="$1" d="$2" v; read -r -p "$p [$d]: " v || true; echo "${v:-$d}"; }
# .install.conf her güncellemede kabukta okunur: yalnız güvenli karakterlere izin verilir.
valid() {   # KEY VALUE
    local LC_ALL=C   # tr_TR'de "i" [a-z] aralığına girmez
    case "$1" in
        MSG_LANG)   [[ "$2" =~ ^(en|tr)$ ]] ;;
        # whm = WHM'deki iletişim adresi. Desen motorun cfg_check'iyle ve panelle AYNI (tests/ayar-tutarliligi karşılaştırır; 1.15.134'e
        # kadar burada "a@.." gibi motorun reddettiği adresler geçiyordu)
        ALERT_MAIL) [ "$2" = whm ] || { [[ "$2" =~ ^[A-Za-z0-9._%+-]+(@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?$ ]] && [ ${#2} -le 254 ]; } ;;
        CRON_MIN)   [[ "$2" =~ ^(\*/([1-9]|[1-5][0-9])|[0-9]|[1-5][0-9])$ ]] ;;   # crontab dakika alanı: */1–*/59 ya da 0–59 (önce */99, 75 de geçiyordu)
    esac
}
ask_valid() {   # KEY PROMPT DEFAULT
    local v
    while :; do
        v="$(ask "$2" "$3")"
        valid "$1" "$v" && { echo "$v"; return; }
        txf "  geçersiz değer: %s\n" "  invalid value: %s\n" "$v" >&2
    done
}

if [ $AUTO -eq 1 ]; then
    # Non-interactive: reuse saved answers, keep config.env (thresholds/lang) as-is.
    [ -f "$CONF" ] || { tx "HATA: kayıtlı cevap yok (.install.conf). Önce bir kez soru-cevaplı 'bash install.sh' çalıştırın." "ERROR: no saved config (.install.conf). Run 'bash install.sh' once interactively first."; echo; exit 1; }
    for k in MSG_LANG ALERT_MAIL CRON_MIN; do
        valid "$k" "${!k}" || { txf "HATA: .install.conf'ta geçersiz %s: %s  — soru-cevaplı 'bash install.sh' çalıştırın.\n" "ERROR: invalid %s in .install.conf: %s  — run 'bash install.sh' interactively.\n" "$k" "${!k}"; exit 1; }
    done
    txf "── Güncelleme (sorusuz) ──  dil: %s  bildirim: %s  cron: %s\n" "── Update (non-interactive) ──  lang: %s  notifications: %s  cron: %s\n" "$MSG_LANG" "$ALERT_MAIL" "$CRON_MIN"
    [ -f "$SRC/config.env" ] || { cp "$SRC/config.env.example" "$SRC/config.env"
        sed -i -e "s/^MSG_LANG=.*/MSG_LANG=$MSG_LANG/" -e "s#^ALERT_MAIL=.*#ALERT_MAIL=$ALERT_MAIL#" "$SRC/config.env"; }
else
    tx "── CSF Auto-Group kurulumu ──" "── CSF Auto-Group install ──"; echo
    # dil sorusu iki dilde (cevaptan önce hangi dilin seçileceği bilinmez); cevaptan sonraki her metin o dilde
    MSG_LANG="$(ask_valid MSG_LANG 'Language for logs/emails · Günlük ve e-posta dili (en/tr)' "$MSG_LANG")"   # dil-yok: iki dilde soru
    ag_lang
    ALERT_MAIL="$(ask_valid ALERT_MAIL "$(tx "Bildirim e-posta adresi (whm = WHM'deki iletişim adresi)" "Email address for notifications (whm = the contact address set in WHM)")" "$ALERT_MAIL")"
    CRON_MIN="$(ask_valid CRON_MIN "$(tx "Cron dakika alanı (ör. */10)" "Cron minute field (e.g. */10)")" "$CRON_MIN")"

    echo
    txf "  dil      : %s\n" "  language : %s\n" "$MSG_LANG"
    txf "  bildirim : %s\n" "  notify   : %s\n" "$ALERT_MAIL"
    txf "  zamanlama: %s * * * *   (%s)\n" "  schedule : %s * * * *   (%s)\n" "$CRON_MIN" "$SCRIPT"
    read -r -p "$(tx "Devam edilsin mi? [e/H]: " "Proceed? [y/N]: ")" ok; case "${ok:-N}" in y|Y|e|E) ;; *) tx "Vazgeçildi." "Aborted."; echo; exit 0;; esac

    # motorun install_conf_write'ıyla aynı satır (panelden dil / bildirim / cron değişince o yazar)
    printf 'MSG_LANG="%s"; ALERT_MAIL="%s"; CRON_MIN="%s"\n' "$MSG_LANG" "$ALERT_MAIL" "$CRON_MIN" > "$CONF"

    # config.env (keep any thresholds already customized; only set the two prompts)
    if [ -f "$SRC/config.env" ]; then
        sed -i -e "s/^MSG_LANG=.*/MSG_LANG=$MSG_LANG/" -e "s#^ALERT_MAIL=.*#ALERT_MAIL=$ALERT_MAIL#" "$SRC/config.env"
        grep -q '^MSG_LANG='  "$SRC/config.env" || echo "MSG_LANG=$MSG_LANG"   >> "$SRC/config.env"     # dil-yok: ayar satırı
        grep -q '^ALERT_MAIL=' "$SRC/config.env" || echo "ALERT_MAIL=$ALERT_MAIL" >> "$SRC/config.env"   # dil-yok: ayar satırı
    else
        cp "$SRC/config.env.example" "$SRC/config.env"
        sed -i -e "s/^MSG_LANG=.*/MSG_LANG=$MSG_LANG/" -e "s#^ALERT_MAIL=.*#ALERT_MAIL=$ALERT_MAIL#" "$SRC/config.env"
    fi
fi
chmod 700 "$SCRIPT"; [ -f "$SRC/config.env" ] && chmod 600 "$SRC/config.env"

# Cron (idempotent, safe under set -e)
CRON_LINE="$CRON_MIN * * * * $SCRIPT >/dev/null 2>&1"
EXISTING="$(crontab -l 2>/dev/null | grep -vF "$SCRIPT" || true)"
printf '%s\n%s\n' "$EXISTING" "$CRON_LINE" | crontab -

# ── Log rotation (logrotate varsa) ──────────────────────────────────
# Günlük LOG_ROTATE_MB'ı geçince döndürülür, son LOG_ROTATE_KEEP arşiv sıkıştırılmış saklanır. Betik bu dosyayı görünce
# kendi kırpmasını bırakır; logrotate yoksa LOG_KEEP_DAYS günden eski satırları siler.
ROTATE="$(tx "atlandı (logrotate yok)" "skipped (logrotate not found)")"
if [ -d /etc/logrotate.d ] && command -v logrotate >/dev/null 2>&1; then
    # boyut ve arşiv sayısı config.env'den (Ayarlar sekmesi): dosyayı betiğin kendisi yazar
    if R="$("$SCRIPT" --logrotate 2>/dev/null)"; then ROTATE="$R"; else ROTATE="$(txf "başarısız (deneyin: %s --logrotate)" "failed (try: %s --logrotate)" "$SCRIPT")"; fi
fi

# ── WHM plugin (cPanel servers only) ────────────────────────────────
# Page + JSON endpoints under WHM → Plugins. Root / "all"-privileged WHM users only.
# Files are written next to their target and renamed into place, so a request
# arriving mid-update never reads a half-written PHP file.
REGISTER=/usr/local/cpanel/bin/register_appconfig
CGI=/usr/local/cpanel/whostmgr/docroot/cgi/csf_autogroup
PLUGIN="$(tx "atlandı (cPanel sunucusu değil)" "skipped (not a cPanel server)")"
if [ -x "$REGISTER" ] && [ -d "$SRC/whm" ]; then
    PHP=""
    for c in /usr/local/cpanel/3rdparty/bin/php /usr/local/bin/php /usr/bin/php; do
        [ -x "$c" ] && { PHP="$c"; break; }
    done
    LINT_OK=1
    if [ -n "$PHP" ]; then
        for f in "$SRC"/whm/*.php; do
            if ! "$PHP" -l "$f" >/dev/null 2>&1; then txf "PHP sözdizimi hatası: %s\n" "PHP syntax error: %s\n" "$f"; LINT_OK=0; fi
        done
    fi
    if [ -z "$PHP" ]; then
        PLUGIN="$(tx "atlandı (PHP yok)" "skipped (PHP not found)")"
    elif [ "$LINT_OK" != 1 ]; then
        PLUGIN="$(tx "atlandı (PHP sözdizimi denetimi başarısız — eklenti olduğu gibi bırakıldı)" "skipped (PHP syntax check failed — the plugin was left as it was)")"
    else
        put() {   # MODE SOURCE TARGET [SHEBANG-PHP]
            local tmp="$3.new.$$"
            install -m "$1" "$2" "$tmp" || return 1
            if [ -n "${4:-}" ]; then sed -i "1s|^#!.*|#!$4|" "$tmp"; fi
            mv -f "$tmp" "$3"
        }
        install -d -m 0755 "$CGI" "$CGI/assets"
        install -d -m 0700 /var/cpanel/csf_autogroup
        put 0600 "$SRC/whm/lib.php" "$CGI/lib.php"                 # library first, entry points last
        for a in "$SRC"/whm/assets/*; do put 0644 "$a" "$CGI/assets/$(basename "$a")"; done
        V="$(sed -n 's/^VERSION="\([^"]*\)".*/\1/p' "$SCRIPT")"
        G="$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || true)"
        printf '{"version":"%s","commit":"%s","repo":"%s","installed":"%s"}\n' \
            "$V" "$G" "$SRC" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$CGI/version.json.new" && mv -f "$CGI/version.json.new" "$CGI/version.json"
        put 0755 "$SRC/whm/api.php" "$CGI/api.php" "$PHP"
        put 0755 "$SRC/whm/index.php" "$CGI/index.php" "$PHP"
        chown -R root:root "$CGI"
        install -d -m 0755 /var/cpanel/apps
        install -m 0600 "$SRC/whm/csf_autogroup.conf" /var/cpanel/apps/csf_autogroup.conf
        for d in /usr/local/cpanel/whostmgr/docroot/addon_plugins /usr/local/cpanel/whostmgr/docroot/themes/x/icons; do
            if [ -d "$d" ]; then install -m 0644 "$SRC/whm/csf_autogroup.svg" "$d/csf_autogroup.svg"; break; fi
        done
        if "$REGISTER" /var/cpanel/apps/csf_autogroup.conf >/dev/null 2>&1; then
            PLUGIN="WHM → Plugins → CSF Auto-Group"
        else
            PLUGIN="$(tx "dosyalar kuruldu, ama register_appconfig başarısız" "files installed, but register_appconfig failed")"
        fi
    fi
fi

# ── Management command ──────────────────────────────────────────────
# Short command for the usual jobs: "csf-autogroup update" instead of "cd …; bash update.sh". In /usr/sbin like CSF's own
# "csf": sudo's secure_path on RHEL-family systems has no /usr/local/bin. Written next to its target and renamed into place;
# a file of that name that this installer did not write is left alone.
WRAPPER=/usr/sbin/csf-autogroup
MARK='# CSF Auto-Group management command'
if [ -e "$WRAPPER" ] && ! grep -qF "$MARK" "$WRAPPER" 2>/dev/null; then
    CMD="$(txf "atlandı (%s var ve bu kurulum yazmamış)" "skipped (%s exists and was not written by this installer)" "$WRAPPER")"
else
    {
        echo '#!/bin/bash'
        echo "$MARK — written by install.sh, do not edit (re-run install.sh to refresh)."
        printf 'REPO=%q\n' "$SRC"
        printf 'SCRIPT=%q\n' "$SCRIPT"
        echo 'logf() { local l; l=$(sed -n "s/^LOG_FILE=//p" "$REPO/config.env" 2>/dev/null | tail -n 1); l="${l%\"}"; echo "${l#\"}"; }'
        echo 'case "${1:-}" in'
        echo '  update)    exec bash "$REPO/update.sh" ;;'
        echo '  check)     exec bash "$REPO/update.sh" --check ;;'
        echo '  reinstall) exec bash "$REPO/install.sh" --yes ;;'
        # every engine mode is a sub-command: "csf-autogroup WORD …" runs "csf_autogroup.sh --WORD …" with all options passed on
        # (status --json, dry-run --set …, action ban1 IP --ttl 3600, config get, events latest, digest --send, inside CIDR …).
        # A new engine mode needs no change here; an unknown word gets the engine's own "unknown option" and exit 2 (1.16.35)
        echo '  run)       shift; AG_MANUAL=1 exec "$SCRIPT" "$@" ;;'
        echo '  log)       L=$(logf); exec tail -n 50 -f "${L:-/var/log/csf_autogroup.log}" ;;'
        echo '  version)   echo "CSF Auto-Group $("$SCRIPT" --version) ($(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo "no git")) — $REPO" ;;'
        # yardım metni burada yazılmaz: tools/args-lib.sh ag_cmd_usage, her çalışmada o anki dille (1.16.36, KARARLAR 9)
        echo '  ""|help|-h|--help)'
        echo '     . "$REPO/tools/args-lib.sh" && ag_cmd_usage; echo'
        echo '     "$SCRIPT" --help | sed -n -E "/^(Usage|Kullanım):/,\$p" ;;'   # dil-tanı: motorun iki yardım bloğunun başlığı
        echo '  -*) exec "$SCRIPT" "$@" ;;'
        echo '  *)  w="$1"; shift; exec "$SCRIPT" "--$w" "$@" ;;'
        echo 'esac'
    } > "$WRAPPER.new.$$" && chmod 0755 "$WRAPPER.new.$$" && mv -f "$WRAPPER.new.$$" "$WRAPPER" \
        && CMD="$WRAPPER   (csf-autogroup help: update · check · run · status · lookup IP · action … · config … · log · version)" \
        || { rm -f "$WRAPPER.new.$$"; CMD="$(txf "%s yazılamadı" "failed to write %s" "$WRAPPER")"; }
fi

echo
tx "── Bitti ──" "── Done ──"; echo
txf "Kurulan cron: %s\n" "Installed cron: %s\n" "$CRON_LINE"
txf "WHM eklentisi: %s\n" "WHM plugin: %s\n" "$PLUGIN"
txf "Günlük döndürme: %s\n" "Log rotation: %s\n" "$ROTATE"
txf "Komut: %s\n" "Command: %s\n" "$CMD"
txf "Ayar: %s/config.env   ·   Günlük: /var/log/csf_autogroup.log\n" "Config: %s/config.env   ·   Log: /var/log/csf_autogroup.log\n" "$SRC"
echo
tx "⚠️  Bu araç /24 aralıklarını kendiliğinden banlar. Yöneticilerin IP'leri csf.allow'da olmalı," "⚠️  This auto-bans /24 subnets. Make sure the admin IPs are in csf.allow,"; echo
tx "    yüksek eşiklerle başlanmalı ve günlük birkaç gün izlenmeli:" "    start with high thresholds, and watch the log for a few days:"; echo
echo "      tail -f /var/log/csf_autogroup.log"   # dil-yok: komut
txf "Şimdi bir tur denemek için:  %s\n" "Test one run now with:  %s\n" "$SCRIPT"
