#!/bin/bash
# CSF Auto-Group — banlı blokların "hâlâ deneniyor mu" sayacı.
#
# Bir blok banlanınca güvenlik duvarı ondan gelen bağlantıları kapıda düşürür; lfd o denemeleri hiç görmez, CSF de
# banlı adres başına sayaç tutmaz (LF_IPSET'te bütün banlar tek kümede, tek toplam sayaç). Bu araç csf.deny'deki
# aralıkları blok başına sayaçlı bir ipset'e (ag_hits) koyar ve mangle PREROUTING'in en başına EYLEMSİZ bir kural ekler:
# kural hiçbir bağlantıyı engellemez ya da geçirmez, yalnız sayar. En başta durur, çünkü kiralık liste (AG_CLOUD) ve ban
# koruması (AG_GUARD) da mangle PREROUTING'te düşürür: sayaç onlardan sonra olsaydı oralarda düşen denemeler sayılmazdı
# (önceki sürüm LOCALINPUT'taydı). Eklenti her turda sayaçları okuyup paket gelen bloğa
# "son deneme" tarihi yazar; eski blok temizliği yakın zamanda denenen bloğu kaldırmaz.
#
# CSF her yeniden yüklemede (csf -r) kuralı da kümeyi de siler (gerçek CSF 16.33 ile ölçüldü, 2026-10-09);
# /etc/csf/csfpost.sh'taki tek satır (--apply) ikisini csf.deny'den yeniden kurar. Normalde eklenti yönetir:
#   block-hits.sh --sync     kümeyi ve kuralı kur / güncelle + csfpost.sh satırını denetle
#   block-hits.sh --apply    yalnız kümeyi ve kuralı kur (csfpost.sh bunu çağırır)
#   block-hits.sh --read     paket görülen aralıklar: "CIDR PAKET" satırları
#   block-hits.sh --remove   kuralı, kümeyi ve csfpost.sh satırını kaldır
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: $0 --sync | --apply | --read | --remove" "usage: $0 --sync | --apply | --read | --remove")" '--sync|--apply|--read|--remove' "$@"
DENY="${DENY:-$(ag_path DENY_FILE)}"
CSF_DIR="${CSF_DIR:-$(dirname "$(ag_path CSF_CONF)")}"
LOG_FILE="${LOG_FILE:-$(ag_path LOG_FILE)}"
SET=ag_hits MARK="# csf_autogroup hits"
# CSF yalnız birini çalıştırır: /usr/local/csf/bin/csfpost.sh varsa onu, yoksa /etc/csf/csfpost.sh (csf.pl, CSF 16.33'te
# ölçüldü). Satır CSF'in çalıştıracağı dosyaya yazılır; öteki dosyada kalmış eski satır temizlenir.
POST="$CSF_DIR/csfpost.sh"; POST2=""
if [ "$CSF_DIR" = /etc/csf ] && [ -e /usr/local/csf/bin/csfpost.sh ]; then POST=/usr/local/csf/bin/csfpost.sh; POST2="$CSF_DIR/csfpost.sh"; fi
post_strip() { [ -f "$1" ] && grep -qF "$MARK" "$1" || return 0; grep -vF "$MARK" "$1" > "$1.ag.tmp" && cat "$1.ag.tmp" > "$1"; rm -f "$1.ag.tmp"; }
SELF_PATH="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/$(basename "$0")"
RULE=(PREROUTING ! -i lo -m set --match-set "$SET" src)
M() { iptables -t mangle "$@"; }
rule_first() {   # sayan kural mangle PREROUTING'te tek ve ilk sırada; eski sürümün LOCALINPUT kuralı kalkar
    while iptables -D LOCALINPUT ! -i lo -m set --match-set "$SET" src 2>/dev/null; do :; done
    [ "$(M -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | head -n 1)" = "-A PREROUTING ! -i lo -m set --match-set $SET src" ] &&
        [ "$(M -S PREROUTING 2>/dev/null | grep -- "^-A PREROUTING " | sed "s/[[:space:]]*$//" | grep -c -- "--match-set $SET src$")" = 1 ] && return 0
    # önce başa ekle, sonra öteki kopyaları sil (silip eklemek arada sayılmayan paket bırakıyordu)
    M -I PREROUTING 1 "${RULE[@]:1}" || return 1
    local n
    for n in $(M -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | grep -n -- "--match-set $SET src\$" | cut -d: -f1 | sort -rn); do
        [ "$n" = 1 ] || M -D PREROUTING "$n"
    done
}

log() { printf '[%s] block-hits: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE" 2>/dev/null; }
have() { command -v ipset >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1; }

hook_add() {     # csfpost.sh'a tek satır (kiralık liste aracıyla aynı kalıp; Imunify'nin ipset_sync satırı en sonda kalır)
    local line="[ -r \"$SELF_PATH\" ] && DENY=\"$DENY\" LOG_FILE=\"$LOG_FILE\" bash \"$SELF_PATH\" --apply $MARK"
    [ -n "$POST2" ] && post_strip "$POST2"
    if [ -f "$POST" ] && grep -qF "$MARK" "$POST"; then
        grep -qF "$line" "$POST" && return 0
        grep -vF "$MARK" "$POST" > "$POST.ag.tmp" && cat "$POST.ag.tmp" > "$POST"; rm -f "$POST.ag.tmp"
    fi
    [ -f "$POST" ] || { printf '#!/bin/bash\n' > "$POST"; chmod 700 "$POST"; }
    cp -p "$POST" "$POST.autogroup.bak" 2>/dev/null
    if grep -q 'ipset_sync' "$POST"; then
        awk -v l="$line" '!d && /ipset_sync/ { print l; d = 1 } { print }' "$POST" > "$POST.ag.tmp" && cat "$POST.ag.tmp" > "$POST"; rm -f "$POST.ag.tmp"
    else printf '%s\n' "$line" >> "$POST"; fi
    log "$(tx "csfpost.sh'a satır eklendi" "line added to csfpost.sh")"
}
hook_del() {
    [ -n "$POST2" ] && post_strip "$POST2"
    [ -f "$POST" ] && grep -qF "$MARK" "$POST" || return 0
    cp -p "$POST" "$POST.autogroup.bak" 2>/dev/null
    grep -vF "$MARK" "$POST" > "$POST.ag.tmp" && cat "$POST.ag.tmp" > "$POST"; rm -f "$POST.ag.tmp"
    log "$(tx "csfpost.sh'tan satır kaldırıldı" "line removed from csfpost.sh")"
}
apply() {        # csf.deny'deki IPv4 aralıklarıyla (ana dosya, düz satır) kümeyi yeniden kur; kural LOCALINPUT'un başında
    have || return 1
    local tmp n
    tmp=$(mktemp) || return 1
    { echo "create ${SET}_t hash:net counters -exist"; echo "flush ${SET}_t"
      awk '{ t = $1 } t ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/(1[6-9]|2[0-9]|3[0-2])$/ { print "add '"${SET}_t"' " t " -exist" }' "$DENY" 2>/dev/null
    } > "$tmp"
    n=$(grep -c '^add ' "$tmp")
    ipset restore 2>/dev/null < "$tmp" || { rm -f "$tmp"; ipset destroy "${SET}_t" 2>/dev/null; log "$(tx "küme kurulamadı" "could not build the set")"; return 1; }
    rm -f "$tmp"
    ipset create "$SET" hash:net counters -exist 2>/dev/null
    ipset swap "${SET}_t" "$SET" && ipset destroy "${SET}_t" 2>/dev/null
    rule_first
    log "$(txf "uygulandı: %s aralık" "applied: %s ranges" "$n")"
}
remove() {
    while M -D "${RULE[@]}" 2>/dev/null; do :; done
    while iptables -D LOCALINPUT ! -i lo -m set --match-set "$SET" src 2>/dev/null; do :; done
    ipset destroy "$SET" 2>/dev/null; ipset destroy "${SET}_t" 2>/dev/null
    hook_del; log "$(tx "kaldırıldı" "removed")"
}
case "${1:-}" in
    --apply)  apply ;;
    --sync)   apply && hook_add ;;
    --read)   have && ipset list "$SET" 2>/dev/null | awk '$2 == "packets" && $3 > 0 { print $1, $3 }' ;;
    --remove) remove ;;
    *) echo "$(tx "kullanım: $0 --sync | --apply | --read | --remove" "usage: $0 --sync | --apply | --read | --remove")" >&2; exit 2 ;;
esac
