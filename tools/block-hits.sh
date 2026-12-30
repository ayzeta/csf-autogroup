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
#   block-hits.sh --read6    aynısı IPv6 aralıkları için (sayacın IPv6 ikizi ag6_hits; adres tek yazımla)
# IPv6 (V8b, 1.19.23): csf.deny'deki IPv6 aralıkları (/16–/128, "/" yazılmış satırlar; IPv4'teki /16–/32'nin karşılığı) ag6_hits kümesine
# (inet6, sayaçlı), ip6tables mangle PREROUTING'in en başına aynı eylemsiz kural. Yalnız IPv6 kapısı açıkken (ag_v6_gate); kapalıyken kurulmaz,
# varsa kaldırılır — IPv4 kümesi ve kuralı öncekiyle aynı. Kurulamazsa IPv4 sayacı yine kurulur, araç başarılı döner; sebep durum dizinindeki
# .hits.v6fail'e ("zaman sebep"), motor sağlık kaydında söyler (Rules6Fail). --sync (her tur) taze arızada (bir saatten yeni) IPv6'yı yeniden
# denemez: saatte bir; --apply (CSF her yüklemede) her zaman dener
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: $0 --sync | --apply | --read | --read6 | --remove" "usage: $0 --sync | --apply | --read | --read6 | --remove")" '--sync|--apply|--read|--read6|--remove' "$@"
DENY="${DENY:-$(ag_path DENY_FILE)}"
CSF_DIR="${CSF_DIR:-$(dirname "$(ag_path CSF_CONF)")}"
LOG_FILE="${LOG_FILE:-$(ag_path LOG_FILE)}"
STATE_DIR="${STATE_DIR:-$(dirname "$(ag_path SAYAC_FILE)")}"     # eklentinin durum dizini (IPv6 arıza kaydı; motor verir, csfpost satırında varsayılan)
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
# ── IPv6 İKİZİ (V8b) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
. "$(dirname "$SELF_PATH")/allow-list.sh" || exit 1      # A6_AWK (IPv6 adres katmanı), ag_v6_gate, ag_chain_new / ag_jump_place (ortak)
SET6=ag6_hits V6FAIL="$STATE_DIR/.hits.v6fail" V6_WHY=""
RULE6=(PREROUTING ! -i lo -m set --match-set "$SET6" src)
I6() { ip6tables -t mangle "$@"; }
rule6_first() {  # IPv6 sayan kural ip6tables mangle PREROUTING'te tek ve ilk sırada (IPv4 rule_first'ün ikizi: önce başa ekle, sonra kopyaları sil)
    local n
    [ "$(I6 -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | head -n 1)" = "-A PREROUTING ! -i lo -m set --match-set $SET6 src" ] &&
        [ "$(I6 -S PREROUTING 2>/dev/null | grep -- "^-A PREROUTING " | sed "s/[[:space:]]*$//" | grep -c -- "--match-set $SET6 src$")" = 1 ] && return 0
    I6 -I PREROUTING 1 "${RULE6[@]:1}" || return 1
    for n in $(I6 -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | grep -n -- "--match-set $SET6 src\$" | cut -d: -f1 | sort -rn); do
        [ "$n" = 1 ] || I6 -D PREROUTING "$n"
    done
}
remove6() {      # IPv6 sayan kural, küme, arıza kaydı (ip6tables / küme yoksa bir şey yapılmaz)
    if command -v ip6tables >/dev/null 2>&1; then while I6 -D "${RULE6[@]}" 2>/dev/null; do :; done; fi
    ipset destroy "$SET6" 2>/dev/null; ipset destroy "${SET6}_t" 2>/dev/null
    rm -f "$V6FAIL"
    return 0
}
v6_fail_fresh() { # 0: IPv6 arızası kayıtlı ve bir saatten yeni (--sync yeniden denemez)
    local t _; [ -s "$V6FAIL" ] || return 1
    read -r t _ < "$V6FAIL"; [[ "$t" =~ ^[0-9]+$ ]] || return 1
    [ $(( $(date +%s) - t )) -lt 3600 ]
}
apply6() {       # 0: kuruldu ya da kapı kapalı (kaldırıldı); 1: kurulamadı (V6_WHY)
    ag_v6_gate || { remove6; return 0; }
    V6_WHY=""
    local tmp n
    tmp=$(mktemp) || { V6_WHY="mktemp"; return 1; }
    { echo "create ${SET6}_t hash:net family inet6 counters -exist"; echo "flush ${SET6}_t"
      LC_ALL=C awk "$A6_AWK"'{ t = $1 } index(t, ":") && index(t, "/") { x = a6net(t); if (x != "" && A6B >= 16) print "add '"${SET6}_t"' " x " -exist" }' "$DENY" 2>/dev/null
    } > "$tmp"
    n=$(grep -c '^add ' "$tmp")
    ipset restore 2>/dev/null < "$tmp" || { rm -f "$tmp"; ipset destroy "${SET6}_t" 2>/dev/null; V6_WHY="$(tx "IPv6 kümesi kurulamadı" "could not build the IPv6 set")"; return 1; }
    rm -f "$tmp"
    ipset create "$SET6" hash:net family inet6 counters -exist 2>/dev/null
    ipset swap "${SET6}_t" "$SET6" && ipset destroy "${SET6}_t" 2>/dev/null
    # kural kurulamazsa küme de kalkar (ölçüldü: legacy arka uçta IPv6 mangle yokken küme kuruluyor, kural kurulamıyordu): kuralsız küme hiçbir
    # şey saymaz ama "csf -g" adresi orada gösterir — dışarıdan okuyan (csf-selfunblock) sayacı engel sanmasın
    rule6_first || { ipset destroy "$SET6" 2>/dev/null; V6_WHY="$(tx "IPv6 mangle PREROUTING zincirine kural eklenemedi" "could not add the rule to the IPv6 mangle PREROUTING chain")"; return 1; }
    log "$(txf "IPv6 uygulandı: %s aralık" "IPv6 applied: %s ranges" "$n")"
}
v6_step() {      # KİP (apply | sync) → IPv6 ikizi; arıza kaydı (IPv4'ü etkilemez)
    if [ "$1" = sync ] && ag_v6_gate && v6_fail_fresh; then return 0; fi
    if apply6; then rm -f "$V6FAIL"
    else
        local e; e=$(I6 -S PREROUTING 2>&1 >/dev/null | head -n 1)
        printf '%s %s\n' "$(date +%s)" "${V6_WHY:-?}${e:+ ($e)}" > "$V6FAIL" 2>/dev/null
        log "${V6_WHY:-?}${e:+ ($e)}"
    fi
    return 0
}
case "${1:-}" in
    # IPv4 sayacı kurulamadıysa (ipset / iptables yok) IPv6 denenmez: IPv4'ün dönüşü aynen
    --apply)  apply; r=$?; [ "$r" = 0 ] && v6_step apply; exit $r ;;
    --sync)   apply && hook_add; r=$?; [ "$r" = 0 ] && v6_step sync; exit $r ;;
    --read)   have && ipset list "$SET" 2>/dev/null | awk '$2 == "packets" && $3 > 0 { print $1, $3 }' ;;
    # ipset'in yazımı (ölçüldü: "2001:db8:0:0:1::/127 packets 0 bytes 0"; /128 öneksiz) motorun tek yazımına çevrilir
    --read6)  have && ipset list "$SET6" 2>/dev/null | LC_ALL=C awk "$A6_AWK"'$2 == "packets" && $3 > 0 && index($1, ":") { x = a6net($1); if (x != "") print x, $3 }' ;;
    --remove) remove; remove6 ;;
    *) echo "$(tx "kullanım: $0 --sync | --apply | --read | --remove" "usage: $0 --sync | --apply | --read | --remove")" >&2; exit 2 ;;
esac
