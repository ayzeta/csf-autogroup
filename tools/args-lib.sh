#!/bin/bash
# Araçların ortak argüman kuralı ve dili — TEK KAYNAK (1.16.35 argüman, KARARLAR 8; 1.16.36 dil, KARARLAR 9). Her araç ilk iş olarak bunu
# okur ve ag_args çağırır; kurulum (install.sh, update.sh), kısa komut (/usr/sbin/csf-autogroup) ve motorun argüman hataları da okur:
#   -h | --help              kullanım stdout'a, çıkış 0
#   izinli ilk argüman       (ya da hiç argüman yok) devam
#   başka her şey            "bilinmeyen argüman" + kullanım stderr'e, çıkış 2; hiçbir iş yapılmaz
# Önce her araç kendi yolunu kuruyordu: ban-guard kullanımı stdout'a basıyordu, block-hits "bilinmeyen" demiyordu, ban-leak geçersiz
# sayıyı sessizce 24 sayıyordu, --help hiçbir araçta yoktu. Çıkış kodları motorla aynı tablo (README "Exit codes").
#   ag_args "KULLANIM" "İZİNLİ (düzenli ifade; boş = argüman almaz)" "$@"
#
# Dil: kullanıcıya ya da günlüğe giden HER metin tx / txf ile iki dilde yazılır (motorun M_* metinleri gibi). Önce araçlar hep Türkçe,
# kurulum / güncelleme / kısa komut hep İngilizce yazıyordu: MSG_LANG=en sunucuda günlük yarı Türkçe, csf.allow'a Türkçe yorum giriyordu.
# Dil sırası: ortamdaki MSG_LANG (motor dışa aktarır) → deponun config.env'i (csfpost.sh'taki --apply satırı, elle çalıştırma: motorun
# ortamı yok) → en (motorun varsayılanı). Makinenin okuduğu metin (günlükte sayılan satır, dosyada tanınan yorum) dile bağlı olamaz:
# okuyan iki dili de tanır (tests/metin "araç / kurulum metni" kuralı).
#   tx  "Türkçe" "English"                 → seçili dildeki metin (satır sonu yok)
#   txf "Türkçe %s" "English %s" ARG…      → printf biçimi
ag_lang() {
    local l="${MSG_LANG:-}" d
    if [ -z "$l" ]; then
        d="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd)"
        # || l="": update.sh "set -euo pipefail" ile okur; config.env yoksa sed'in hatası atamayı düşürüp betiği sessizce bitirirdi
        l=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}MSG_LANG=//p' "$d/config.env" 2>/dev/null | tail -n 1 | tr -d "\"' \r") || l=""
    fi
    [ "$l" = tr ] && MSG_TR=1 || MSG_TR=0
}
ag_lang
# YOLLAR TEK TANIM (S6, 1.17.13): araç elle ya da csfpost.sh'tan çalışınca motorun ortamı yoktur. Yol ayarları (config.env.example
# "dosya yolları": DENY_FILE, CSF_CONF, CSF_VAR, LOG_FILE, SAYAC_FILE, LFD_LOG) motorun okuduğu config.env'den okunur; önce her aracın
# kendi sabit varsayılanı vardı — durum dizini başka yere alınmış sunucuda elle çalışan araç boş dizine bakıyordu. Sıra: ortam
# (motor ya da csfpost satırı verir; araç "${AD:-$(ag_path …)}" yazar) → config.env → aşağıdaki varsayılan (motorunkiyle aynı: bekçi
# tests/tek-kaynak "yol varsayılanları"). CONFIG_ENV: yalnız test.
ag_path() {      # ANAHTAR → stdout: yol
    local d v def
    case "$1" in
        DENY_FILE)  def=/etc/csf/csf.deny ;;
        CSF_CONF)   def=/etc/csf/csf.conf ;;
        CSF_VAR)    def=/var/lib/csf ;;
        LOG_FILE)   def=/var/log/csf_autogroup.log ;;
        SAYAC_FILE) def=/var/lib/csf_autogroup/counter ;;
        LFD_LOG)    def=/var/log/lfd.log ;;
        *) return 1 ;;
    esac
    d="${CONFIG_ENV:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd)/config.env}"
    v=$(sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}$1=//p" "$d" 2>/dev/null | tail -n 1 | tr -d "\"'\r") || v=""
    v="${v%%[[:space:]]#*}"; v="${v%"${v##*[![:space:]]}"}"
    [[ "$v" == /* ]] || v=""            # yalnız mutlak yol; boş ya da bozuk satır varsayılana düşer
    printf '%s' "${v:-$def}"
}
tx()  { if [ "$MSG_TR" = 1 ]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }
txf() { local f; if [ "$MSG_TR" = 1 ]; then f="$1"; else f="$2"; fi; shift 2; printf -- "$f" "$@"; }
# Kısa komutun (/usr/sbin/csf-autogroup, install.sh yazar) yardımı: komut dosyası her çalışmada bunu okur, dil o anki MSG_LANG'dan
# (kurulumda dondurulmaz: panelden dil değişince komut da değişir). Ardından motorun kendi "Usage:" / "Kullanım:" bölümü gelir
ag_cmd_usage() {
    tx 'Kullanım: csf-autogroup KOMUT [SEÇENEKLER]' 'Usage: csf-autogroup COMMAND [OPTIONS]'; echo
    tx '  update     GitHub ilerideyse çeker, kayıtlı ayarlarla yeniden kurar' '  update     pull from GitHub if it is ahead, then reinstall with the saved settings'; echo
    tx '  check      yalnız güncelleme var mı söyler (çıkış 10: var)' '  check      only tell whether an update is available (exit 10: there is one)'; echo
    tx '  reinstall  kurulu sürümü yeniden kurar (cron, WHM eklentisi, günlük döndürme)' '  reinstall  reinstall the current version (cron, WHM plugin, log rotation)'; echo
    tx '  run        hemen bir tur (çıkış 3: başka bir tur sürüyor)' '  run        one run now (exit 3: another run is in progress)'; echo
    tx '  log        günlüğü izler' '  log        follow the log'; echo
    tx '  version    kurulu sürüm ve commit' '  version    installed version and commit'; echo
    tx '  motorun her seçeneği, tiresiz ve argümanlarıyla:' '  any engine option without its dashes, with its arguments:'; echo
    echo '    dry-run [--set K=V]   status [--json]   lookup IP   events latest   inside CIDR   digest [--send]'
    printf '    action ban1|ban24|unban|allow1|unallow1|ignore|forget|… %s   config get|set K=V|test-mail\n' "$(tx HEDEF TARGET)"
}
ag_args() {
    local u="$1" ok="$2"; shift 2
    case "${1:-}" in -h|--help) printf '%s\n' "$u"; exit 0 ;; esac
    # root denetimi (1.16.39; motorla aynı): root olmayan kullanıcıda iptables / ipset hataları 2>/dev/null ile yutuluyordu. Yardım önce
    [ -n "${SIM_ROOT:-}" ] || [ "$(id -u)" = 0 ] || { tx "HATA: root olarak çalıştırın (CSF ve iptables gerekir)." "ERROR: run as root (needs CSF and iptables)." >&2; echo >&2; exit 1; }
    [ $# -eq 0 ] && return 0
    [ -n "$ok" ] && [[ "$1" =~ ^($ok)$ ]] && return 0
    printf '%s\n%s\n' "$(txf 'bilinmeyen argüman: %s' 'unknown argument: %s' "$1")" "$u" >&2
    exit 2
}
