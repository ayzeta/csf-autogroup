#!/bin/bash
# CSF Auto-Group — yönlendirilen bağlantılarda CSF'in porta bağlı banlarını koru.
#
# Imunify360 bazı trafiği nat'ta kendi WebShield portlarına çevirir ve INPUT zincirinin başındaki kendi zincirinde,
# CSF'ten ÖNCE kabul eder: cPanel'in 2082 ve 2083'ünü HER adres için (sunucuda ölçüldü: 2082 → 52230,
# 2083 → 52229), web ve öteki cPanel portlarını (80, 443, 2086–2096) yalnız gri / splash / captcha listesindeki adresler
# için. Port bakan banlar (csf.deny'deki kısmi banlar "tcp|in|d=80,443|s=…", CC_DENY_PORTS'taki sağlayıcı / ülke banları)
# yönlendirilen bağlantıda WebShield portunu gördüğü için eşleşmez: böyle banlı bir adres JavaScript doğrulamasını geçince sitelere
# ulaşabiliyordu (sunucuda ölçüldü 2026-10-10, tools/ban-leak.sh). Tam banlar (kalıcı, geçici, blok, "her şey") bundan
# etkilenmez: port bakmazlar ve Imunify yalnız bağlantının ilk paketini kabul eder, sonrakiler CSF'te düşer.
#
# TCP ve UDP banları birlikte kopyalanır (1.15.135): Imunify'ın UDP'yi yönlendirip yönlendirmediğine bakılmaz — yönlendirmeyen
# sunucuda ek kural zararsızdır (CSF o trafiği zaten düşürür), yönlendiren sunucuda UDP kısmi banı da (ör. HTTP/3, UDP 443) delinmez.
# Ölçülen sunucuda (2026-11-26) nat'ta UDP yönlendirmesi yoktu; karar o sunucuya bağlanmadı.
#
# Kural mangle tablosunun PREROUTING zincirinde durur: nat yönlendirmesinden ÖNCE çalışır (hedef port henüz asıl port)
# ve Imunify360'ın INPUT'taki zinciriyle sıra yarışına girmez (Imunify kendi zincirini INPUT'un başına yeniden koyuyor;
# INPUT'ta kalan kural bir dakika içinde ikinci sıraya düşüyordu, sunucuda ölçüldü 2026-10-11). Yalnız yeni gelen
# bağlantılar: önce izin listesi (csf.allow + Include ettikleri, izinli servisler, csf'nin geçici izinleri; ag_allow
# kümesi — CSF de izni bandan önce uygular), sonra kısmi banlar ve CC_DENY_PORTS kümeleri. CSF'in kendisi de bu
# trafiği zaten düşürür; burada yalnız Imunify'ın yönlendirmesinden önce yakalanır. Sunucunun kendi açtığı
# bağlantıların cevaplarına dokunmaz (yalnız NEW).
#
# CSF her yeniden başlatmada zincirleri sıfırlar; kural /etc/csf/csfpost.sh'taki tek satırla (--apply) geri kurulur.
# Eklenti her turda --check ile kuralı ve kaynakların (csf.deny, csf.conf, izin listeleri) değişmediğini denetler.
#   ban-guard.sh --apply | --sync | --check | --remove
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: $0 --apply | --sync | --check | --remove" "usage: $0 --apply | --sync | --check | --remove")" '--apply|--sync|--check|--remove' "$@"
CSF_DIR="${CSF_DIR:-$(dirname "$(ag_path CSF_CONF)")}"
CSF_VAR="${CSF_VAR:-$(ag_path CSF_VAR)}"
LOG_FILE="${LOG_FILE:-$(ag_path LOG_FILE)}"
STATE="${STATE:-$(dirname "$(ag_path SAYAC_FILE)")/guard.sum}"
CHAIN=AG_GUARD MARK="# csf_autogroup guard" OWN="AG_GUARD|AG_CLOUD" ASET=ag_allow
# CSF yalnız birini çalıştırır: /usr/local/csf/bin/csfpost.sh varsa onu, yoksa /etc/csf/csfpost.sh (csf.pl, CSF 16.33'te
# ölçüldü). Satır CSF'in çalıştıracağı dosyaya yazılır; öteki dosyada kalmış eski satır temizlenir.
POST="$CSF_DIR/csfpost.sh"; POST2=""
if [ "$CSF_DIR" = /etc/csf ] && [ -e /usr/local/csf/bin/csfpost.sh ]; then POST=/usr/local/csf/bin/csfpost.sh; POST2="$CSF_DIR/csfpost.sh"; fi
post_strip() { [ -f "$1" ] && grep -qF "$MARK" "$1" || return 0; grep -vF "$MARK" "$1" > "$1.ag.tmp" && cat "$1.ag.tmp" > "$1"; rm -f "$1.ag.tmp"; }
SELF_PATH="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/$(basename "$0")"

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "ban-guard: $1" >> "$LOG_FILE" 2>/dev/null; }
conf() { sed -n "s/^$1 *= *\"\(.*\)\".*/\1/p" "$CSF_DIR/csf.conf" 2>/dev/null | head -n 1 | tr -d ' '; }
M() { iptables -t mangle "$@"; }
have() { M -L "$1" -n >/dev/null 2>&1; }
# izin listesi: allow-list.sh (kiralık listeyle ortak). Bütün portlara izinli adres kümede (RETURN); tek portluk izin
# yalnız kendi portunda geçer — SSH için açılmış müşteri satırı, aynı aralığın web kısmi banını delmesin.
. "$(dirname "$SELF_PATH")/allow-list.sh" || exit 1
# kuralların kaynağı: csf.deny'deki gelişmiş TCP satırları, CC_DENY_PORTS ayarları ve CSF'in o an yüklediği cc_ kümeleri
# (küme sonradan yüklenince kural kurulsun), izin listeleri — değişince yeniden kurulur
src_sum() {
    local c
    { grep -E '^(tcp|udp)\|in\|' "$CSF_DIR/csf.deny" 2>/dev/null; conf CC_DENY_PORTS; conf CC_DENY_PORTS_TCP; conf CC_DENY_PORTS_UDP
      for c in $(conf CC_DENY_PORTS | tr ',' ' '); do ipset list -n "cc_${c,,}" >/dev/null 2>&1 && echo "set:$c"; done
      ag_allow_sum; } | cksum | cut -d' ' -f1
}

jump_del() {     # bütün atlamalar: mangle PREROUTING (şimdiki) ve eski sürümün filter INPUT'u
    while M -D PREROUTING ! -i lo -j "$CHAIN" 2>/dev/null; do :; done
    while iptables -D INPUT ! -i lo -j "$CHAIN" 2>/dev/null; do :; done
}
rules_del() {
    jump_del
    M -F "$CHAIN" 2>/dev/null; M -X "$CHAIN" 2>/dev/null
    iptables -F "$CHAIN" 2>/dev/null; iptables -X "$CHAIN" 2>/dev/null       # eski sürüm (filter)
    ipset destroy "$ASET" 2>/dev/null; ipset destroy "${ASET}_t" 2>/dev/null
    return 0
}
order_ok() {     # 0: atlama mangle PREROUTING'te tek; önünde yalnız eklentinin kendi zincirleri var
    local s n
    s=$(M -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//')
    n=$(printf '%s\n' "$s" | grep -n -- "-j $CHAIN\$" | cut -d: -f1)
    [ -n "$n" ] && [ "$(printf '%s\n' "$n" | grep -c .)" -eq 1 ] || return 1
    [ "$n" -eq 1 ] && return 0
    ! printf '%s\n' "$s" | head -n $(( n - 1 )) | grep -vqE -- "-j ($OWN)\$|--match-set ag_hits src\$"   # banlı blok sayacı en başta durur
}
order_fix() {
    have "$CHAIN" || return 1
    order_ok && return 0
    while iptables -D INPUT ! -i lo -j "$CHAIN" 2>/dev/null; do :; done                 # eski sürümün yeri (filter)
    ag_jump_place "$CHAIN" "$(hits_pos)" || { log "$(tx "mangle PREROUTING zincirine kural eklenemedi" "could not add the rule to the mangle PREROUTING chain")"; return 1; }
    log "$(tx "kural mangle PREROUTING zincirinin başına alındı" "rule moved to the top of the mangle PREROUTING chain")"
}
apply() {
    command -v iptables >/dev/null 2>&1 && command -v ipset >/dev/null 2>&1 || return 1
    iptables -L LOCALINPUT -n >/dev/null 2>&1 || { log "$(tx "CSF yüklü değil (LOCALINPUT yok)" "CSF is not loaded (no LOCALINPUT chain)")"; return 1; }
    # eski sürümün filter INPUT'taki zinciri kalkar
    while iptables -D INPUT ! -i lo -j "$CHAIN" 2>/dev/null; do :; done; iptables -F "$CHAIN" 2>/dev/null; iptables -X "$CHAIN" 2>/dev/null
    # izin kümesi (boşluksuz takas)
    ipset create "$ASET" hash:net family inet hashsize 4096 maxelem 262144 -exist || return 1
    ipset create "${ASET}_t" hash:net family inet hashsize 4096 maxelem 262144 -exist || return 1
    ipset flush "${ASET}_t"
    local ents; ents=$(ag_allow_entries)
    printf '%s\n' "$ents" | awk -v s="${ASET}_t" '$1 == "F" { print "add " s " " $2 " -exist" }' | ipset restore -exist || { log "$(tx "izin kümesi doldurulamadı" "could not fill the allow set")"; return 1; }
    ipset swap "${ASET}_t" "$ASET" && ipset destroy "${ASET}_t"
    # kurallar kuyruğa yazılır, sonda TEK işlemde yüklenir (ag_chain_load): zincir yeniden kurulurken boş kaldığı an yok
    ag_chain_new
    # izin (RETURN) kuralları DROP'lardan önce ve hepsi kurulmalı: biri eklenemezse (ör. xtables kilidi) zincir boşaltılır — izinli
    # adres hiçbir durumda kısmi ban / port banında düşmesin. Önce çıkış kodlarına bakılmıyordu: eksik RETURN'le DROP'lar kuruluyor,
    # durum dosyası yazıldığı için --check de düzeltmiyordu (kiralık liste aracı aynı yerde zaten || return 1 kullanıyor)
    rfail() { M -F "$CHAIN" 2>/dev/null; rm -f "$STATE"; log "$(tx "izin kuralı eklenemedi; koruma zinciri boşaltıldı (sonraki turda yeniden kurulur)" "could not add an allow rule; guard chain flushed (rebuilt on the next run)")"; }
    ag_rule ! "$CHAIN" -m conntrack ! --ctstate NEW -j RETURN
    ag_rule ! "$CHAIN" -m set --match-set "$ASET" src -j RETURN
    local pr pa pp
    while read -r _ pr pa pp; do
        [ -n "$pa" ] || continue
        if [ "$pp" = all ]; then ag_rule ! "$CHAIN" -p "$pr" -s "$pa" -j RETURN
        else ag_rule ! "$CHAIN" -p "$pr" -s "$pa" --dport "$pp" -j RETURN; fi
    done < <(printf '%s\n' "$ents" | grep '^P ')
    local cs; for cs in $(ag_allow_sets); do ag_rule ! "$CHAIN" -m set --match-set "$cs" src -j RETURN; done   # CSF'in CC_ALLOW kümeleri
    # kısmi banlar (csf.deny: tcp|in|d=PORTLAR|s=ARALIK ve udp|in|…); /8'den geniş kaynak port kuralıdır, alınmaz
    local l s d p n=0 c cc ports bad=0 pt
    while IFS= read -r l; do
        l="${l%%#*}"; l="${l//[[:space:]]/}"; pt="${l%%|*}"
        [[ "$l" =~ \|s=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/([0-9]+))?) ]] || continue; s="${BASH_REMATCH[1]}"
        [ -n "${BASH_REMATCH[3]}" ] && [ "${BASH_REMATCH[3]}" -lt 8 ] && continue
        [[ "$l" =~ \|d=([0-9,_:]+) ]] || continue; d="${BASH_REMATCH[1]//_/:}"
        for p in ${d//,/ }; do ag_rule "$CHAIN" -p "$pt" -s "$s" --dport "$p" -j DROP; n=$((n + 1)); done
    done < <(grep -E '^(tcp|udp)\|in\|' "$CSF_DIR/csf.deny" 2>/dev/null)
    # port listesiyle banlı sağlayıcı / ülke kümeleri (CC_DENY_PORTS × CC_DENY_PORTS_TCP / _UDP)
    for pt in tcp udp; do
        ports=$(conf "CC_DENY_PORTS_${pt^^}"); [ -n "$ports" ] || continue
        for c in $(conf CC_DENY_PORTS | tr ',' ' '); do
            cc="cc_${c,,}"; ipset list -n "$cc" >/dev/null 2>&1 || continue
            for p in ${ports//,/ }; do ag_rule "$CHAIN" -p "$pt" -m set --match-set "$cc" src --dport "${p//_/:}" -j DROP; n=$((n + 1)); done
        done
    done
    # 1: izin (RETURN) kuralı eklenemedi → zincir boşaltılır; 3: bazı ban kuralları eklenemedi (yalnız yedek yolda: tek işlemli
    # yüklemede kurallar ya hep birlikte girer ya hiç)
    ag_chain_load "$CHAIN"; case $? in 0) ;; 3) bad=1 ;; *) rfail; return 1 ;; esac
    order_fix || return 1
    # eksik ban kuralı varsa durum dosyası yazılmaz: --check "kaynaklar değişti" der, sonraki tur yeniden kurar
    if [ "$bad" = 1 ]; then rm -f "$STATE"; log "$(tx "bazı ban kuralları eklenemedi; sonraki turda yeniden kurulacak" "some ban rules could not be added; they will be rebuilt on the next run")"; return 1; fi
    src_sum > "$STATE" 2>/dev/null
    return 0
}
hook_add() {     # csfpost.sh'a tek satır (kiralık liste satırıyla aynı yöntem: Imunify satırının önüne)
    local line="[ -r \"$SELF_PATH\" ] && STATE=\"$STATE\" LOG_FILE=\"$LOG_FILE\" bash \"$SELF_PATH\" --apply $MARK"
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
    grep -vF "$MARK" "$POST" > "$POST.ag.tmp" && cat "$POST.ag.tmp" > "$POST"; rm -f "$POST.ag.tmp"
    log "$(tx "csfpost.sh'tan satır kaldırıldı" "line removed from csfpost.sh")"
}
case "${1:-}" in
    # --apply yalnız csfpost.sh'tan gelir (CSF her yüklemede çalıştırır): zamanı eklentinin "CSF yeniden yüklendi" kaydına
    # (ban altında ihlalin sebebi; dışarıdan yapılan csf -r / csf -ra da böyle görünür)
    --apply) date +%s >> "$(dirname "$STATE")/csfpost.times" 2>/dev/null; apply; exit $? ;;
    --sync) hook_add; apply; exit $? ;;
    # her turda: kural yerinde ve önde mi (sıra bozulmuşsa düzelt); kaynaklar değiştiyse 3 (yeniden kur)
    --check) have "$CHAIN" || exit 1; grep -qF "$MARK" "$POST" 2>/dev/null || exit 1; order_fix || exit 1
             [ "$(cat "$STATE" 2>/dev/null)" = "$(src_sum)" ] || exit 3; exit 0 ;;
    --remove) rules_del; hook_del; rm -f "$STATE"; log "$(tx "kaldırıldı" "removed")"; exit 0 ;;
    *) echo "$(tx "kullanım: $0 --apply | --sync | --check | --remove" "usage: $0 --apply | --sync | --check | --remove")" >&2; exit 2 ;;   # argümansız: kullanım stderr (eskiden stdout)
esac
