#!/bin/bash
# CSF Auto-Group — bulut firmalarının kiraladığı sunucuların yayımlanmış adres listeleriyle ban (yalnız seçilen portlar).
#
# Saldırıların çoğu bulut sunucularından geliyor; ama bir bulut sağlayıcısının bütün ASN'ini banlamak kendi
# servislerini de keser (ör. Google'ın AS15169'unda Googlebot ve Gmail de var). Firmalar herkese kiraladıkları
# sunucuların adreslerini ayrıca yayımlıyor (Google Cloud cloud.json, AWS EC2, Oracle Cloud, DigitalOcean, Linode,
# Vultr, Azure); bu araç o listeleri indirir, ag_cloud ipset'ine yükler ve mangle tablosunun PREROUTING zincirine
# yalnız seçilen portlarda yeni bağlantıları düşüren bir kural ekler. Orada kural nat yönlendirmesinden ÖNCE çalışır
# (Imunify360 gri listeyi kendi WebShield portlarına çevirip CSF'ten önce kabul ediyor) ve Imunify'ın INPUT'taki
# zinciriyle sıra yarışına girmez. İzin listesi (csf.allow ve Include ettikleri, izinli servisler) ve sunucunun kendi
# IP'leri kümede muaftır (nomatch). Kural yalnız gelen YENİ bağlantıya uygulanır: sunucunun o bulutlara kendi açtığı
# bağlantılar (yedek hedefleri, API'ler) etkilenmez.
#
# CSF her yeniden başlatmada zincirleri sıfırlar; kural /etc/csf/csfpost.sh'taki tek satırla (--apply) geri
# kurulur. Normalde eklenti yönetir (Sağlayıcılar → Bulut listeleriyle ban):
#   cloud-ban.sh            listeleri indir ve uygula
#   cloud-ban.sh --apply    indirmeden, son listelerle uygula (csfpost.sh bunu çağırır)
#   cloud-ban.sh --sync     --apply + csfpost.sh satırını denetle
#   cloud-ban.sh --remove   kuralı, ipset'i ve csfpost.sh satırını kaldır
# Durum dosyaları CACHE altında: active (kaynak adları), ports (liste başına "p AD KİP TCP UDP"; eski biçim tcp=… / udp=… bütün
# listeler için), self (sunucu IP'leri), <ad>.txt, groups (uygulanan küme başına "küme kip tcp udp üye"; üye cl / as / mix; tools/ban-leak.sh okur).
# IPv6 (1.19.14): <ad>.txt6 (listenin IPv6 aralıkları, aynı dosyadan), groups6 (IPv6 kümeleri); durum satırının 8. alanı IPv6 aralık sayısı.
# Kipler: svc = yalnız seçilen portlarda yeni bağlantı düşer · all = her yeni bağlantı düşer · exc = seçilen portlar dışında her yeni
# bağlantı düşer. Aynı politikadaki listeler tek kümede; politika tekse küme ag_cloud, birden çoksa ag_cl1, ag_cl2 … (ag_cloud her
# zaman bütün listelerin birleşimi: eklentinin sayım ve "bu IP listede mi" sorusu ondan okur)
set -u
# Tanınmayan argümanda hiçbir şey yapılmaz, desteklenen argümanlar yazılır (önce yok sayılıyor, argümansız çağrı gibi çalışıyordu)
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: $0 [--apply | --sync | --check | --remove]   (argümansız: listeleri indirir ve uygular)" "usage: $0 [--apply | --sync | --check | --remove]   (no argument: download the lists and apply them)")" '--apply|--sync|--check|--remove' "$@"
CACHE="${CACHE:-$(dirname "$(ag_path SAYAC_FILE)")/cloud}"
CSF_DIR="${CSF_DIR:-$(dirname "$(ag_path CSF_CONF)")}"
CSF_VAR="${CSF_VAR:-$(ag_path CSF_VAR)}"
LOG_FILE="${LOG_FILE:-$(ag_path LOG_FILE)}"
SET=ag_cloud CHAIN=AG_CLOUD MARK="# csf_autogroup cloud"
# CSF yalnız birini çalıştırır: /usr/local/csf/bin/csfpost.sh varsa onu, yoksa /etc/csf/csfpost.sh (csf.pl, CSF 16.33'te
# ölçüldü). Satır CSF'in çalıştıracağı dosyaya yazılır; öteki dosyada kalmış eski satır temizlenir.
POST="$CSF_DIR/csfpost.sh"; POST2=""
if [ "$CSF_DIR" = /etc/csf ] && [ -e /usr/local/csf/bin/csfpost.sh ]; then POST=/usr/local/csf/bin/csfpost.sh; POST2="$CSF_DIR/csfpost.sh"; fi
post_strip() { [ -f "$1" ] && grep -qF "$MARK" "$1" || return 0; grep -vF "$MARK" "$1" > "$1.ag.tmp" && cat "$1.ag.tmp" > "$1"; rm -f "$1.ag.tmp"; }
SELF_PATH="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/$(basename "$0")"
. "$(dirname "$SELF_PATH")/allow-list.sh" || exit 1
. "$(dirname "$SELF_PATH")/fetch-lib.sh" || exit 1     # ipv4_list, link_re, page_link, fetch_to, list_accept (izinli servislerle ortak)
UA="Mozilla/5.0 (compatible; csf-autogroup cloud-ban)"
# Microsoft'un indirme sayfası kısa UA'ya 403 döner: tam tarayıcı kimliği ve başlıklar gerekir
BUA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "cloud-ban: $1" >> "$LOG_FILE" 2>/dev/null; }
# süzgeç (tools/src-filter.pl, izinli servislerle ortak): kaynak satırının üçüncü alanı — "j:ALAN=DEĞER…" JSON nesneleri,
# "t:METİN" satırlar; yoksa ya da "-" ise dosyadaki bütün IPv4 aralıkları. Hazır AWS (j:service=EC2) ve Azure (j:name=AzureCloud)
# listelerinin süzgeci motorun kataloğundan gelir (önce burada ada bağlı awk idi; gerçek dosyalarda aynı aralıkları verdiği ölçüldü)
FILTER="$(dirname "$SELF_PATH")/src-filter.pl"
pick() {         # [SÜZGEÇ] → stdin süzülür
    if [ -n "${1:-}" ] && [ "$1" != "-" ]; then perl "$FILTER" "$1" | ipv4_list 10; else ipv4_list 10; fi
}
# IPv6 ikizi (V8a): aynı indirilen dosyadan, aynı süzgeçle IPv6 önekleri. Sınır /19: gerçek listelerde en geniş önek /32 (AWS, Linode;
# ölçüldü 2026-12-27: Google Cloud /44, Azure AzureCloud /36, Oracle /35, Vultr /38, DigitalOcean /48)
pick6() {        # [SÜZGEÇ] → stdin süzülür
    if [ -n "${1:-}" ] && [ "$1" != "-" ]; then SRCF_FAM=6 perl "$FILTER" "$1" | ipv6_list 19; else ipv6_list 19; fi
}
fetch() {        # DOSYA ADRES [DESEN] → 0 = tam liste DOSYA'da (FETCH_ERR'e bak). Desen varsa adres bir sayfadır: sayfada desene uyan ilk
    # bağlantı indirilir (Microsoft Service Tags her hafta yeni adla yayımlanır; sabit olan indirme sayfası — hazır Azure kutusu da böyle)
    local u="$2"
    if [ -n "${3:-}" ]; then
        page_link "$u" "$3" || { FETCH_ERR="$(tx "sayfada bağlantı bulunamadı" "no matching link on the page")"; FETCH_CODE="nolink"; : > "$1"; return 1; }
        fetch_to "$1" "$REPLY" 120 "$BUA"; return
    fi
    fetch_to "$1" "$u" 60 "$UA"
}
hook_add() {     # csfpost.sh'a tek satır: CSF yeniden başlayınca kural geri gelsin (Imunify satırı en sonda kalır)
    local line="[ -r \"$SELF_PATH\" ] && CACHE=\"$CACHE\" LOG_FILE=\"$LOG_FILE\" bash \"$SELF_PATH\" --apply $MARK"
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
M() { iptables -t mangle "$@"; }
jump_del() {     # bütün atlamalar: mangle PREROUTING (şimdiki), eski sürümlerin filter INPUT'u ve LOCALINPUT'u
    while M -D PREROUTING ! -i lo -j "$CHAIN" 2>/dev/null; do :; done
    while iptables -D INPUT ! -i lo -j "$CHAIN" 2>/dev/null; do :; done
    while iptables -D LOCALINPUT ! -i lo -j "$CHAIN" 2>/dev/null; do :; done
}
rules_del() {
    jump_del
    M -F "$CHAIN" 2>/dev/null; M -X "$CHAIN" 2>/dev/null
    iptables -F "$CHAIN" 2>/dev/null; iptables -X "$CHAIN" 2>/dev/null     # eski sürüm (filter)
    ipset destroy "$SET" 2>/dev/null; ipset destroy "${SET}_t" 2>/dev/null
    local x; for x in $(ipset list -n 2>/dev/null | grep -E '^ag_cl[0-9]+(_t)?$'); do ipset destroy "$x" 2>/dev/null; done
    xchains_del
    rm -f "$CACHE/groups"
    rules6_del
    return 0
}
# ── IPv6 İKİZİ (V8a, 1.19.14) ──────────────────────────────────────────────────────────────────────────────────────────────────────────
# Aynı listelerin IPv6 aralıkları (CACHE/<ad>.txt6) aynı politikayla ip6tables mangle PREROUTING'te: zincir ve alt zincir adları IPv4'teki
# (AG_CLOUD, AG_CLX<n>), kümeler ag6_cloud (birleşim) ve ag6_cl<n> (politika grubu; n IPv4'teki grup numarası). Yalnız IPv6 kapısı açıkken
# (ag_v6_gate: CSF'te IPV6 = "1", sunucunun genel IPv6 adresi, ip6tables); kapalıyken ikiz kurulmaz, varsa kaldırılır — IPv4 kuralı aynı.
# Muafiyetler IPv4'tekinin aynısı: izin listesinin IPv6 kayıtları (ag_allow_entries6) ve sunucunun IPv6 adresleri kümede nomatch, tek portluk
# izin zincirde RETURN, CSF'in IPv6 CC_ALLOW kümeleri (cc_6_<kod>) RETURN. Ban korumasının (ban-guard.sh) ve sayacın (block-hits.sh) IPv6
# ikizi de var (V8b, 1.19.23): sıra IPv4'teki gibi sayaç (ag6_hits) → AG_GUARD / AG_CLOUD. CSF her yeniden yüklemede IPv6 mangle tablosunu da siler (ölçüldü); csfpost.sh'taki aynı --apply satırı
# ikisini birlikte geri kurar (yeni satır yok). groups6: IPv6 kümeleri, groups'la aynı biçim (ban-leak.sh groups'u okur, ona dokunulmaz)
SET6=ag6_cloud
I6() { ip6tables -t mangle "$@"; }
rules6_del() {   # IPv6 ikizinin hepsi: atlama, zincir, alt zincirler, kümeler. ip6tables / küme yoksa bir şey yapılmaz
    local x
    if command -v ip6tables >/dev/null 2>&1; then
        while I6 -D PREROUTING ! -i lo -j "$CHAIN" 2>/dev/null; do :; done
        I6 -F "$CHAIN" 2>/dev/null; I6 -X "$CHAIN" 2>/dev/null
        for x in $(I6 -S 2>/dev/null | awk '$1 == "-N" && $2 ~ /^AG_CLX[0-9]+$/ { print $2 }'); do I6 -F "$x" 2>/dev/null; I6 -X "$x" 2>/dev/null; done
    fi
    for x in $(ipset list -n 2>/dev/null | grep -E '^ag6_(cloud|cl[0-9]+)(_t)?$'); do ipset destroy "$x" 2>/dev/null; done
    rm -f "$CACHE/groups6" "$CACHE/.v6fail" "$CACHE/.v6kept"
    return 0
}
# IPv6 İKİZİ KURULAMAZSA (H24, 1.19.19): IPv4 kuralı yine geçerlidir — araç başarılı döner, IPv6 arızası sebebiyle CACHE/.v6fail'e yazılır
# ("zaman sebep"; motorun sağlık kaydı Rules6Fail okur, --check saatte bir yeniden kurdurur). ÖLÇÜLDÜ (scratchpad asn\legacy-olc.sh: legacy
# arka uç, çekirdekte IPv6 mangle tablosu yüklü değil): önce bütün araç 1 dönüyordu; IPv4 kuralı kurulu olduğu halde motor kiralık listeyi her
# turda "kurulamadı" sayıp yeniden kuruyordu, indirme yolunda listeyi başarısız sayıyordu. Sebep: aracın adımı + ip6tables'ın kendi hatası
V6_WHY=""; V6_TOUCH=0
v6_fail_rec() {
    local e; e=$(I6 -S PREROUTING 2>&1 >/dev/null | head -n 1)
    printf '%s %s\n' "$(date +%s)" "${V6_WHY:-?}${e:+ ($e)}" > "$CACHE/.v6fail" 2>/dev/null
    # önceki başarılı kurulumun zinciri yerinde mi (1.19.20): kural YENİLENEMEDİ ama eski kural kesmeyi sürdürüyorsa CACHE/.v6kept durur —
    # motor (v6_cl_files) o zaman IPv6 adresini yine listede sayar; zincir hiç yoksa (ilk kurulum da olmadı) sayılmaz. Yalnız arıza zincire
    # DOKUNULMADAN önceyse (V6_TOUCH=0: ipset yok, küme doldurulamadı): zincir yüklemesi başladıktan sonraki arızada yedek yol zinciri
    # boşaltmış olabilir (ag_chain_load: -F, sonra kural kural), var olan zincir eksiksiz sayılmaz
    if [ "$V6_TOUCH" = 0 ] && I6 -L "$CHAIN" -n >/dev/null 2>&1; then : > "$CACHE/.v6kept" 2>/dev/null; else rm -f "$CACHE/.v6kept"; fi
    return 0
}
v6_fail_due() {  # 0: IPv6 ikizi kurulamamış ve son denemeden bu yana bir saat geçti (--check yeniden kurdurur)
    local t _; [ -s "$CACHE/.v6fail" ] && ag_v6_gate || return 1
    read -r t _ < "$CACHE/.v6fail"; [[ "$t" =~ ^[0-9]+$ ]] || return 0
    [ $(( $(date +%s) - t )) -ge 3600 ]
}
order6_ok() {    # 0: IPv6 atlaması mangle PREROUTING'te tek, önünde yalnız eklentinin zincirleri
    local s n
    s=$(I6 -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//')
    n=$(printf '%s\n' "$s" | grep -n -- "-j $CHAIN\$" | cut -d: -f1)
    [ -n "$n" ] && [ "$(printf '%s\n' "$n" | grep -c .)" -eq 1 ] || return 1
    ! { [ "$n" -gt 1 ] && printf '%s\n' "$s" | head -n $(( n - 1 )) | grep -vqE -- '-j (AG_GUARD|AG_CLOUD)$|--match-set ag6_hits src$'; }
}
order6_fix() {
    I6 -L "$CHAIN" -n >/dev/null 2>&1 || return 1
    order6_ok && return 0
    # sıra IPv4'teki gibi (V8b, 1.19.23): IPv6 sayacı (ag6_hits) varsa onun ardına, yoksa başa
    XT_IPT=ip6tables ag_jump_place "$CHAIN" "$(XT_IPT=ip6tables hits_pos)" || { log "$(tx "IPv6 mangle PREROUTING zincirine kural eklenemedi" "could not add the rule to the IPv6 mangle PREROUTING chain")"; return 1; }
    log "$(tx "IPv6 kuralı mangle PREROUTING zincirinin başına alındı" "IPv6 rule moved to the top of the mangle PREROUTING chain")"
}
check6() {       # --check'in IPv6 payı: kapı açık ve ikiz kuruluysa yerinde mi; kapı kapalıyken ikiz duruyorsa 1 (--sync kaldırır)
    if ag_v6_gate; then
        [ -s "$CACHE/groups6" ] || return 0
        order6_fix; return
    fi
    command -v ip6tables >/dev/null 2>&1 && I6 -L "$CHAIN" -n >/dev/null 2>&1 && return 1
    ipset list -n 2>/dev/null | grep -qE '^ag6_(cloud|cl[0-9]+)$' && return 1
    return 0
}
apply6() {       # apply'ın içinden (onun GK / GL / gmap / all_l değişkenleriyle): IPv6 kümeleri ve kuralları. Hiçbir listede IPv6 aralığı
    # yoksa ikiz kaldırılır
    ag_v6_gate || { rules6_del; return 0; }
    local g x s S X pk pt pu pr pa pp ents6 nom6 alf gon="" any=0 wide6=0 ct6="" cu6=""
    local -a GS6=() XC6=()
    if [ ${#GK[@]} -eq 1 ]; then GS6=("$SET6"); else for g in "${!GK[@]}"; do GS6+=("ag6_cl$((g + 1))"); done; fi
    for g in "${!GK[@]}"; do for x in ${GL[g]}; do [ -s "$CACHE/$x.txt6" ] && { gon+=" $((g + 1)) "; any=1; break; }; done; done
    [ "$any" = 1 ] || { rules6_del; return 0; }
    command -v ipset >/dev/null 2>&1 || { V6_WHY="ipset"; return 1; }
    ents6=$(ag_allow_entries6)
    nom6=$( { ag_self6; printf '%s\n' "$ents6" | awk '$1 == "F" { print $2 }'; } | LC_ALL=C sort -u | sed '/^$/d')
    # izinli aralıklar başlangıca göre sıralı ("alt üst", 32 hane; dizgi sırası sayı sırası): izinli bir aralığın tamamen içinde kalan liste
    # aralığı hiç eklenmez, izinli adres daha darsa nomatch (IPv4'teki al_cut kuralı; ikili arama)
    alf=$(mktemp) || { V6_WHY="mktemp"; return 1; }
    printf '%s\n' "$ents6" | LC_ALL=C awk "$A6_AWK"'$1 == "F" && a6net($2) != "" { print A6LO, A6HI }' | LC_ALL=C sort > "$alf"
    for x in $all_l; do awk -v n="$x" 'index($0, ":") { print n, $1 }' "$CACHE/$x.txt6" 2>/dev/null; done |
        LC_ALL=C awk -v gmap="$gmap" -v ng="${#GK[@]}" -v gon="$gon" -v un="$SET6" -v nom="$nom6" -v alf="$alf" "$A6_AWK"'
            function head(s) { print "create " s " hash:net family inet6 hashsize 4096 maxelem 262144 -exist"
                               print "create " s "_t hash:net family inet6 hashsize 4096 maxelem 262144 -exist"; print "flush " s "_t" }
            function tail(s,   i) { for (i = 1; i <= nn; i++) print "add " s "_t " NM[i] " nomatch -exist"; print "swap " s "_t " s; print "destroy " s "_t" }
            BEGIN { k = split(gmap, a, " "); for (i = 1; i <= k; i++) { split(a[i], b, "="); G[b[1]] = b[2] }
                    nn = split(nom, NM, "\n"); if (nn == 1 && NM[1] == "") nn = 0
                    while ((getline l < alf) > 0) { split(l, x, " ")
                        if (an && (x[1] "") <= (AH[an] "")) { if ((x[2] "") > (AH[an] "")) AH[an] = x[2] } else { an++; AL[an] = x[1]; AH[an] = x[2] } } }
            { g = G[$1]; if (g == "") next; e = a6net($2); if (e == "") next; lo = A6LO; hi = A6HI
              q = 1; z = an; j = 0; while (q <= z) { c = int((q + z) / 2); if ((AL[c] "") <= (lo "")) { j = c; q = c + 1 } else z = c - 1 }
              if (j && (AH[j] "") >= (hi "")) next
              if (!((g, e) in SG)) { SG[g, e] = 1; C[g]++; E[g, C[g]] = e }
              if (!(e in SU)) { SU[e] = 1; U[++cu] = e } }
            END { if (ng > 1) for (g = 1; g <= ng; g++) { if (!index(gon, " " g " ")) continue
                      s = "ag6_cl" g; head(s); for (i = 1; i <= C[g]; i++) print "add " s "_t " E[g, i] " -exist"; tail(s) }
                  head(un); for (i = 1; i <= cu; i++) print "add " un "_t " U[i] " -exist"; tail(un) }' |
        ipset restore -exist || { rm -f "$alf"; V6_WHY="$(tx "IPv6 kümesi doldurulamadı" "could not fill the IPv6 set")"; log "$V6_WHY"; return 1; }
    rm -f "$alf"
    ag_chain_new
    for g in "${!GK[@]}"; do read -r pk pt pu <<< "${GK[g]}"; [ "$pt" = - ] && pt=""; [ "$pu" = - ] && pu=""
        case "$pk" in svc) ct6+="${ct6:+,}$pt"; cu6+="${cu6:+,}$pu" ;; *) wide6=1 ;; esac; done
    while read -r _ pr pa pp; do
        [ -n "$pa" ] || continue
        if [ "$pp" = all ]; then ag_rule ! "$CHAIN" -p "$pr" -s "$pa" -j RETURN; continue; fi
        if [ "$wide6" = 0 ]; then case "$pr" in tcp) ag_port_hit "$pp" "$ct6" || continue ;; udp) ag_port_hit "$pp" "$cu6" || continue ;; esac; fi
        ag_rule ! "$CHAIN" -p "$pr" -s "$pa" --dport "$pp" -j RETURN
    done < <(printf '%s\n' "$ents6" | grep '^P ')
    for s in $(ag_allow_sets6); do ag_rule ! "$CHAIN" -m set --match-set "$s" src -j RETURN; done
    : > "$CACHE/groups6.tmp.$$"
    for g in "${!GK[@]}"; do
        [[ "$gon" == *" $((g + 1)) "* ]] || continue
        read -r pk pt pu <<< "${GK[g]}"; [ "$pt" = - ] && pt=""; [ "$pu" = - ] && pu=""; S="${GS6[g]}"
        case "$pk" in
            svc) for s in ${pt//,/ }; do ag_rule ! "$CHAIN" -p tcp --dport "$s" -m conntrack --ctstate NEW -m set --match-set "$S" src -j DROP; done
                 for s in ${pu//,/ }; do ag_rule ! "$CHAIN" -p udp --dport "$s" -m conntrack --ctstate NEW -m set --match-set "$S" src -j DROP; done ;;
            all) ag_rule ! "$CHAIN" -m conntrack --ctstate NEW -m set --match-set "$S" src -j DROP ;;
            exc) X="AG_CLX$((g + 1))"; XC6+=("$X")
                 for s in ${pt//,/ }; do ag_rule ! "$X" -p tcp --dport "$s" -j RETURN; done
                 for s in ${pu//,/ }; do ag_rule ! "$X" -p udp --dport "$s" -j RETURN; done
                 ag_rule ! "$X" -j DROP
                 ag_rule ! "$CHAIN" -m conntrack --ctstate NEW -m set --match-set "$S" src -j "$X" ;;
        esac
        local gm="" gx; for gx in ${GL[g]}; do if [[ "$gx" =~ ^as[0-9]+$ ]]; then [ "${gm:-as}" = as ] && gm=as || gm=mix; else [ "${gm:-cl}" = cl ] && gm=cl || gm=mix; fi; done
        printf '%s %s %s %s %s\n' "$S" "$pk" "${pt:--}" "${pu:--}" "${gm:-cl}" >> "$CACHE/groups6.tmp.$$"
    done
    V6_TOUCH=1
    XT_IPT=ip6tables ag_chain_load "${XC6[@]}" "$CHAIN" || { rm -f "$CACHE/groups6.tmp.$$"; V6_WHY="$(tx "IPv6 kuralları yüklenemedi" "could not load the IPv6 rules")"; log "$V6_WHY"; return 1; }
    for s in $(I6 -S 2>/dev/null | awk '$1 == "-N" && $2 ~ /^AG_CLX[0-9]+$/ { print $2 }'); do
        printf '%s\n' "${XC6[@]}" | grep -qx "$s" || { I6 -F "$s" 2>/dev/null; I6 -X "$s" 2>/dev/null; }
    done
    mv -f "$CACHE/groups6.tmp.$$" "$CACHE/groups6"
    for s in $(ipset list -n 2>/dev/null | grep -E '^ag6_cl[0-9]+$'); do
        [ ${#GK[@]} -gt 1 ] && [[ "$gon" == *" ${s#ag6_cl} "* ]] || ipset destroy "$s" 2>/dev/null
    done
    order6_fix || { V6_WHY="$(tx "IPv6 mangle PREROUTING zincirine kural eklenemedi" "could not add the rule to the IPv6 mangle PREROUTING chain")"; return 1; }
}
xchains_del() {  # "hariç" kiplerinin alt zincirleri (AG_CLX1 …); ana zincirden atlama kalmamış olmalı
    local x; for x in $(M -S 2>/dev/null | awk '$1 == "-N" && $2 ~ /^AG_CLX[0-9]+$/ { print $2 }'); do M -F "$x" 2>/dev/null; M -X "$x" 2>/dev/null; done
}
# Yer: mangle PREROUTING, nat'tan önce. Imunify360 kendi zincirini INPUT'un başına yeniden koyuyor; kural INPUT'tayken
# bir dakika içinde ikinci sıraya düşüyor ve gri listedeki adresler yine geçiyordu (sunucuda ölçüldü 2026-10-11).
order_ok() {     # 0: atlama mangle PREROUTING'te tek, önünde yalnız eklentinin kendi zincirleri; eski yerlerde yok
    local s n
    s=$(M -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//')
    n=$(printf '%s\n' "$s" | grep -n -- "-j $CHAIN\$" | cut -d: -f1)
    [ -n "$n" ] && [ "$(printf '%s\n' "$n" | grep -c .)" -eq 1 ] || return 1
    if [ "$n" -gt 1 ] && printf '%s\n' "$s" | head -n $(( n - 1 )) | grep -vqE -- '-j (AG_GUARD|AG_CLOUD)$|--match-set ag_hits src$'; then return 1; fi
    ! iptables -C INPUT ! -i lo -j "$CHAIN" 2>/dev/null && ! iptables -C LOCALINPUT ! -i lo -j "$CHAIN" 2>/dev/null
}
order_fix() {
    M -L "$CHAIN" -n >/dev/null 2>&1 || return 1
    # rule.since: kuralın doğru yerde (etkin) olduğu andan beri; tools/ban-leak.sh bundan önceki istekleri sızıntı saymaz
    # (yeri bozulmuşken gelenler eski durumdur). Dosya yoksa ilk denetimde "şimdi" yazılır.
    order_ok && { [ -s "$CACHE/rule.since" ] || date +%s > "$CACHE/rule.since"; return 0; }
    while iptables -D INPUT ! -i lo -j "$CHAIN" 2>/dev/null; do :; done                 # eski sürümlerin yerleri (filter)
    while iptables -D LOCALINPUT ! -i lo -j "$CHAIN" 2>/dev/null; do :; done
    iptables -F "$CHAIN" 2>/dev/null; iptables -X "$CHAIN" 2>/dev/null
    ag_jump_place "$CHAIN" "$(hits_pos)" || { log "$(tx "mangle PREROUTING zincirine kural eklenemedi" "could not add the rule to the mangle PREROUTING chain")"; return 1; }
    date +%s > "$CACHE/rule.since"
    log "$(tx "kural mangle PREROUTING zincirinin başına alındı" "rule moved to the top of the mangle PREROUTING chain")"
}
# İzin listesi (allow-list.sh, ban korumasıyla ortak): kural CSF'in izin listesinden ÖNCE çalıştığı için CSF'in içeri
# aldığı adresler burada da geçer. Bütün portlara izinli adres kümede muaf (nomatch); tek portluk izin yalnız o portta
# geçer (zincirde kümeden önce RETURN) — müşteriye SSH için açılan satır, listedeki adresin web'ine yol açmasın.
allow_sum() { ag_allow_sum; }
apply() {        # son listelerle ipset'i doldur, zinciri kur (değişmiş olsa da boşluk olmadan: ipset swap)
    local names tcp="" udp="" list n s k v pk pt pu g gk
    command -v ipset >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1 || { log "$(tx "ipset ya da iptables yok" "ipset or iptables is missing")"; return 1; }
    names=$(cat "$CACHE/active" 2>/dev/null)
    # politika: liste başına "p AD KİP TCP UDP" (boş "-"); eski biçim (tcp=… / udp=…) bütün listeler için "svc" kipi
    local -A PK=() PT=() PU=() GI=(); local -a GK=() GL=()
    if [ -r "$CACHE/ports" ]; then
        while read -r k n pk pt pu; do
            case "$k" in
                p) [[ "$n" =~ ^[a-z0-9-]+$ && "$pk" =~ ^(svc|all|exc|none)$ ]] || continue
                   [ "$pt" = - ] && pt=""; [ "$pu" = - ] && pu=""
                   [[ "$pt" =~ ^[0-9,:]*$ && "$pu" =~ ^[0-9,:]*$ ]] || continue
                   PK[$n]="$pk"; PT[$n]="$pt"; PU[$n]="$pu" ;;
                tcp=*) tcp="${k#tcp=}" ;;
                udp=*) udp="${k#udp=}" ;;
            esac
        done < "$CACHE/ports"
    fi
    [[ "$tcp" =~ ^[0-9,:]*$ && "$udp" =~ ^[0-9,:]*$ ]] || { tcp=""; udp=""; }
    for n in $names; do
        [[ "$n" =~ ^[a-z0-9-]+$ ]] || continue
        if [ -n "${PK[$n]:-}" ]; then pk="${PK[$n]}"; pt="${PT[$n]}"; pu="${PU[$n]}"; else pk=svc; pt="$tcp"; pu="$udp"; fi
        [ "$pk" = svc ] && [ -z "$pt$pu" ] && pk=none
        [ "$pk" = none ] && continue                      # bu liste hiçbir şeyi kapatmıyor
        [ -s "$CACHE/$n.txt" ] || [ -s "$CACHE/$n.txt6" ] || continue     # yalnız IPv6 aralığı olan liste de grubundadır (1.19.15)
        gk="$pk ${pt:--} ${pu:--}"
        if [ -z "${GI[$gk]:-}" ]; then GK+=("$gk"); GL+=(""); GI[$gk]=${#GK[@]}; fi
        g=$(( ${GI[$gk]} - 1 )); GL[g]+="${GL[g]:+ }$n"
    done
    list=$(for n in $names; do [[ "$n" =~ ^[a-z0-9-]+$ ]] && cat "$CACHE/$n.txt" 2>/dev/null; done | grep -E '^[0-9.]+(/[0-9]+)?$' | sort -u)
    if [ -z "$names" ] || [ ${#GK[@]} -eq 0 ]; then rules_del; return 0; fi
    # hiç IPv4 aralığı yok: yalnız IPv6 aralıklı liste varken ve IPv6 kuralı kurulabiliyorken devam edilir (IPv4 kümesi boş kurulur, IPv6
    # ikizi apply6'da). 1.19.15: önce bu durumda bütün kural kaldırılıyordu — yalnız IPv6 yayımlayan liste kabul edilse de hiçbir şey kesmiyordu
    if [ -z "$list" ]; then
        local h6=0; for n in $names; do [[ "$n" =~ ^[a-z0-9-]+$ ]] && [ -s "$CACHE/$n.txt6" ] && h6=1; done
        [ "$h6" = 1 ] && ag_v6_gate || { rules_del; return 0; }
    fi
    # izinli adresler (csf.allow + Include, izinli servisler; Googlebot'un bir kısmı Google Cloud aralıklarında): kural
    # CSF'in izin listesinden önce çalıştığı için kümede muaf. İzinli bir aralığın tamamen içinde kalan liste aralığı
    # hiç eklenmez; izinli adres daha darsa nomatch olarak eklenir (hash:net'te en dar eşleşme geçerli)
    local ents allow alr=""; ents=$(ag_allow_entries); allow=$(printf '%s\n' "$ents" | awk '$1 == "F" { print $2 }')
    # izinli aralıklar başlangıca göre sıralı ve birleşik; her liste aralığı için ikili arama
    [ -n "$allow" ] && alr=$(printf '%s\n' "$allow" | awk -F'[./]' '{ b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' | sort -n -k1,1)
    al_cut() {   # stdin "… ARALIK" satırları (aralık son alanda) → izinli bir aralığın tamamen içinde kalanlar atılmış
        [ -n "$alr" ] || { cat; return; }
        awk -v al="$alr" '
            BEGIN { k = split(al, A, "\n"); n = 0
                    for (i = 1; i <= k; i++) { split(A[i], x, " "); lo = x[1] + 0; hi = x[2] + 0
                        if (n && lo <= H[n] + 1) { if (hi > H[n]) H[n] = hi } else { n++; L[n] = lo; H[n] = hi } } }
            { split($NF, s, "/"); split(s[1], p, "."); b = (s[2] == "" ? 32 : s[2] + 0)
              lo = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; hi = lo + 2 ^ (32 - b) - 1
              a = 1; z = n; j = 0; while (a <= z) { c = int((a + z) / 2); if (L[c] <= lo) { j = c; a = c + 1 } else z = c - 1 }
              if (j && H[j] >= hi) next; print }'
    }
    # Kümeler TEK geçişte ve TEK ipset çağrısıyla kurulur: her liste bir kez okunur, izinli aralıklar bir kez ayıklanır, bütün kümelerin
    # komutları (oluştur, doldur, yer değiştir, geçiciyi sil) tek "ipset restore" akışında gider. Önce her küme için ayrı ayrı liste okuma,
    # sıralama, izin döngüsü ve dört ipset çağrısı vardı: 16 ayrı kurallı 16 listede uygulama 4–5 sn sürüyordu (ölçüldü), bu süre CSF her
    # yeniden yüklendiğinde kuralın geri gelmesini geciktiriyordu. Sıra: önce kuralların baktığı grup kümeleri, sonda birleşim (ag_cloud:
    # sayım ve IP sorgusu). Politika tekse tek küme ag_cloud'dur, kural da ona bakar. İzinliler ve sunucunun kendi IP'leri her kümede
    # nomatch; dolan küme boşluksuz devreye girer (swap).
    local all_l="" gmap="" x; for g in "${!GK[@]}"; do all_l+="${all_l:+ }${GL[g]}"; for x in ${GL[g]}; do gmap+="$x=$((g + 1)) "; done; done
    local -a GS=()
    if [ ${#GK[@]} -eq 1 ]; then GS=("$SET"); else for g in "${!GK[@]}"; do GS+=("ag_cl$((g + 1))"); done; fi
    local nom; nom=$( { for x in $(cat "$CACHE/self" 2>/dev/null); do [[ "$x" =~ ^[0-9.]+$ ]] && echo "$x/32"; done
                        for x in $allow; do [[ "$x" == */* ]] || x="$x/32"; echo "$x"; done; } | sort -u)
    for x in $all_l; do awk -v n="$x" '/^[0-9.]+(\/[0-9]+)?$/ { print n, $0 }' "$CACHE/$x.txt" 2>/dev/null; done | al_cut |
        awk -v gmap="$gmap" -v ng="${#GK[@]}" -v un="$SET" -v nom="$nom" '
            function head(s) { print "create " s " hash:net family inet hashsize 4096 maxelem 262144 -exist"
                               print "create " s "_t hash:net family inet hashsize 4096 maxelem 262144 -exist"; print "flush " s "_t" }
            function tail(s,   i) { for (i = 1; i <= nn; i++) print "add " s "_t " NM[i] " nomatch -exist"; print "swap " s "_t " s; print "destroy " s "_t" }
            BEGIN { k = split(gmap, a, " "); for (i = 1; i <= k; i++) { split(a[i], b, "="); G[b[1]] = b[2] }
                    nn = split(nom, NM, "\n"); if (nn == 1 && NM[1] == "") nn = 0 }
            { g = G[$1]; if (g == "") next
              if (!((g, $2) in SG)) { SG[g, $2] = 1; C[g]++; E[g, C[g]] = $2 }
              if (!($2 in SU)) { SU[$2] = 1; U[++cu] = $2 } }
            END { if (ng > 1) for (g = 1; g <= ng; g++) { s = "ag_cl" g; head(s); for (i = 1; i <= C[g]; i++) print "add " s "_t " E[g, i] " -exist"; tail(s) }
                  head(un); for (i = 1; i <= cu; i++) print "add " un "_t " U[i] " -exist"; tail(un) }' |
        ipset restore -exist || { log "$(tx "ipset doldurulamadı" "could not fill the ipset")"; return 1; }
    # kurallar kuyruğa yazılır, sonda TEK işlemde yüklenir (ag_chain_load): zincir yeniden kurulurken boş kaldığı an yok
    ag_chain_new; local -a XC=()
    # tek portluk izinler: kapatılan portlarla kesişenler (bir "her şey" ya da "hariç" kipi varsa hepsi: kapalı port kümesi geniş)
    local pr pa pp wide=0 ctu="" cuu=""
    for g in "${!GK[@]}"; do read -r pk pt pu <<< "${GK[g]}"; [ "$pt" = - ] && pt=""; [ "$pu" = - ] && pu=""
        case "$pk" in svc) ctu+="${ctu:+,}$pt"; cuu+="${cuu:+,}$pu" ;; *) wide=1 ;; esac; done
    while read -r _ pr pa pp; do
        [ -n "$pa" ] || continue
        if [ "$pp" = all ]; then ag_rule ! "$CHAIN" -p "$pr" -s "$pa" -j RETURN; continue; fi
        if [ "$wide" = 0 ]; then case "$pr" in tcp) ag_port_hit "$pp" "$ctu" || continue ;; udp) ag_port_hit "$pp" "$cuu" || continue ;; esac; fi
        ag_rule ! "$CHAIN" -p "$pr" -s "$pa" --dport "$pp" -j RETURN
    done < <(printf '%s\n' "$ents" | grep '^P ')
    for s in $(ag_allow_sets); do ag_rule ! "$CHAIN" -m set --match-set "$s" src -j RETURN; done   # CSF'in CC_ALLOW kümeleri
    # küme başına kural. svc: her port (ya da a:b aralığı) için ayrı DROP; mangle PREROUTING'te hedef port henüz asıl port (nat sonra
    # gelir). all: kümeden her yeni bağlantı. exc: alt zincir — açık portlar RETURN (ana zincirde öteki kümelere bakılmaya devam
    # edilir), gerisi DROP. Yalnız ctstate NEW: sunucunun bu adreslere açtığı bağlantıların cevapları hiçbir kipte düşmez.
    local S X; : > "$CACHE/groups.tmp.$$"
    for g in "${!GK[@]}"; do
        read -r pk pt pu <<< "${GK[g]}"; [ "$pt" = - ] && pt=""; [ "$pu" = - ] && pu=""; S="${GS[g]}"
        case "$pk" in
            svc) for s in ${pt//,/ }; do ag_rule ! "$CHAIN" -p tcp --dport "$s" -m conntrack --ctstate NEW -m set --match-set "$S" src -j DROP; done
                 for s in ${pu//,/ }; do ag_rule ! "$CHAIN" -p udp --dport "$s" -m conntrack --ctstate NEW -m set --match-set "$S" src -j DROP; done ;;
            all) ag_rule ! "$CHAIN" -m conntrack --ctstate NEW -m set --match-set "$S" src -j DROP ;;
            exc) X="AG_CLX$((g + 1))"; XC+=("$X")
                 for s in ${pt//,/ }; do ag_rule ! "$X" -p tcp --dport "$s" -j RETURN; done
                 for s in ${pu//,/ }; do ag_rule ! "$X" -p udp --dport "$s" -j RETURN; done
                 ag_rule ! "$X" -j DROP
                 ag_rule ! "$CHAIN" -m conntrack --ctstate NEW -m set --match-set "$S" src -j "$X" ;;
        esac
        # 5. alan: kümenin üyeleri — cl yalnız kiralık liste, as yalnız sağlayıcı (as<N>), mix ikisi (aynı kural aynı kümede)
        local gm="" gx; for gx in ${GL[g]}; do if [[ "$gx" =~ ^as[0-9]+$ ]]; then [ "${gm:-as}" = as ] && gm=as || gm=mix; else [ "${gm:-cl}" = cl ] && gm=cl || gm=mix; fi; done
        printf '%s %s %s %s %s\n' "$S" "$pk" "${pt:--}" "${pu:--}" "${gm:-cl}" >> "$CACHE/groups.tmp.$$"
    done
    # alt zincirler ana zincirden ÖNCE bildirilir (ana zincirin kuralı onlara atlar); artık kullanılmayan alt zincir yüklemeden sonra silinir
    ag_chain_load "${XC[@]}" "$CHAIN" || { rm -f "$CACHE/groups.tmp.$$"; log "$(tx "kurallar yüklenemedi" "could not load the rules")"; return 1; }
    for s in $(M -S 2>/dev/null | awk '$1 == "-N" && $2 ~ /^AG_CLX[0-9]+$/ { print $2 }'); do
        printf '%s\n' "${XC[@]}" | grep -qx "$s" || { M -F "$s" 2>/dev/null; M -X "$s" 2>/dev/null; }
    done
    mv -f "$CACHE/groups.tmp.$$" "$CACHE/groups"
    # artık kullanılmayan grup kümeleri (politika sayısı azaldı)
    for s in $(ipset list -n 2>/dev/null | grep -E '^ag_cl[0-9]+$'); do printf '%s\n' "${GS[@]}" | grep -qx "$s" || ipset destroy "$s" 2>/dev/null; done
    order_fix || return 1
    # IPv6 ikizi (kapı kapalıysa ya da IPv6 aralığı yoksa kaldırılır); kurulamazsa IPv4 kuralı yine geçerli, arıza .v6fail'de (H24)
    if apply6; then rm -f "$CACHE/.v6fail" "$CACHE/.v6kept"; else v6_fail_rec; fi
    allow_sum > "$CACHE/.allowsum" 2>/dev/null
    return 0
}

case "${1:-}" in
    # --apply yalnız csfpost.sh'tan gelir (CSF her yüklemede çalıştırır): zamanı eklentinin "CSF yeniden yüklendi" kaydına
    --apply) date +%s >> "$(dirname "$CACHE")/csfpost.times" 2>/dev/null; apply; exit $? ;;
    # her turda (eklenti): kural yerinde ve Imunify'dan önce mi; sıra bozulmuşsa düzelt. csf.allow değiştiyse 3 döner
    # (muafiyetler yeniden kurulmalı: --sync)
    --check) M -L "$CHAIN" -n >/dev/null 2>&1 || exit 1; order_fix || exit 1; check6 || exit 1; v6_fail_due && exit 3
             [ "$(cat "$CACHE/.allowsum" 2>/dev/null)" = "$(allow_sum)" ] || exit 3; exit 0 ;;
    --sync) hook_add; apply; exit $? ;;          # eklenti: indirmeden csfpost satırı + kural (portlar ya da kaynak seçimi değişti)
    --remove) rules_del; hook_del; rm -f "$CACHE/status" "$CACHE/active"; log "$(tx "kaldırıldı" "removed")"; exit 0 ;;
esac

# indir: her etkin kaynak "ad|adres[|süzgeç]" (SRC, satır satır); indirilemezse ya da yarıdan çok küçülürse önceki liste korunur.
# Adres "asn:NNN" ise kaynak bir sağlayıcıdır: liste eklentinin ASN verisinden gelir (ASN_DIR, varsayılan CACHE'in yanındaki asn/)
# ONLY="ad ad" verilirse yalnız o kaynaklar işlenir; ötekilerin durum satırı ve listesi olduğu gibi kalır (motor: yalnız bir sağlayıcının
# listesi yenilenecekken bütün kiralık listeler yeniden indirilmesin)
mkdir -p "$CACHE" 2>/dev/null
st=""
if [ -n "${ONLY:-}" ] && [ -r "$CACHE/status" ]; then
    while IFS= read -r s; do [ -n "$s" ] || continue; [[ " $ONLY " == *" ${s%%|*} "* ]] || st+="$s"$'\n'; done < "$CACHE/status"
fi
while IFS= read -r s; do
    [ -n "$s" ] || continue
    name="${s%%|*}"; src="${s#*|}"; flt=""; lnk=""
    [ -z "${ONLY:-}" ] || [[ " $ONLY " == *" $name "* ]] || continue
    [[ "$src" == *"|"* ]] && { flt="${src#*|}"; src="${src%%|*}"; }
    [[ "$flt" == *"|"* ]] && { lnk="${flt#*|}"; flt="${flt%%|*}"; }; [ "$lnk" = "-" ] && lnk=""
    [[ "$name" =~ ^[a-z0-9-]+$ ]] || continue
    old="$CACHE/$name.txt"; prev=0; [ -s "$old" ] && prev=$(grep -c . "$old")
    raw="$CACHE/$name.dl.$$"; FETCH_ERR=""; FETCH_CODE=""; IPV4_WIDE_F="$CACHE/$name.wide.$$"; IPV6_WIDE_F="$CACHE/$name.wide6.$$"; rm -f "$IPV4_WIDE_F" "$IPV6_WIDE_F"; new6=""
    if [[ "$src" =~ ^asn:([0-9]{1,10})$ ]]; then
        # sağlayıcı (ASN): aralıklar indirilmez, yerel ağ verisinden üretilmiş listeden alınır (tools/asn-cidr.pl; motor bu
        # araçtan önce çalıştırır). Liste yoksa / boşsa "nodata": önceki liste korunur (kabul kuralı aşağıda, öteki kaynaklarla aynı)
        af="${ASN_DIR:-$(dirname "$CACHE")/asn}/lists/as${BASH_REMATCH[1]}.txt"
        # yalnız IPv6 duyuran sağlayıcı: IPv4 listesi boş ama IPv6 ikizi dolu → "nodata" değil (kabul kuralı aşağıda, yalnız IPv6 kaynağınki)
        if [ -s "$af" ]; then new=$(pick "" < "$af"); elif [ -s "${af}6" ]; then new=""; else new=""; FETCH_CODE="nodata"; FETCH_ERR="$(tx "ağ verisinde bu sağlayıcının duyurduğu aralık yok" "the network data has no announced range for this provider")"; fi
        [ -s "${af}6" ] && new6=$(pick6 "" < "${af}6")       # IPv6 ikizi aynı araçtan (asn-cidr.pl .txt6; IPv6 dizini yoksa dosya yok)
    elif fetch "$raw" "$src" "$lnk"; then new=$(pick "$flt" < "$raw"); new6=$(pick6 "$flt" < "$raw"); else new=""; fi
    rm -f "$raw"; wd=$(cat "$IPV4_WIDE_F" 2>/dev/null); [[ "$wd" =~ ^[0-9]+$ ]] || wd=0; rm -f "$IPV4_WIDE_F"
    wd6=$(cat "$IPV6_WIDE_F" 2>/dev/null); [[ "$wd6" =~ ^[0-9]+$ ]] || wd6=0; rm -f "$IPV6_WIDE_F"
    n=$(printf '%s' "$new" | grep -c .)
    ot=$(stat -c %Y "$old" 2>/dev/null || echo 0); err=""
    if ! list_accept46 "$CACHE" "$name" "$n" "$prev" "$new6" "${old}6" 1 "$s"; then
        # indi ama içinden aralık çıkmadıysa ya da yarıdan fazla küçüldüyse sebep o (panel ve bildirim "neden" der)
        [ -n "$FETCH_CODE" ] || { if [ "$n" -gt 0 ]; then FETCH_CODE="shrink:$n:$prev"; elif [ -n "$flt" ] && [ "$flt" != "-" ]; then FETCH_CODE="noflt"; else FETCH_CODE="empty"; fi; }
        log "$(txf "%s: liste alınamadı ya da beklenenden az (%s%s, önceki %s; %s); önceki liste korunuyor" "%s: list not received or smaller than expected (%s%s, previous %s; %s); the previous list is kept" "$name" "${FETCH_ERR:+$FETCH_ERR; }" "$n" "$prev" "$FETCH_CODE")"
        n=$prev; err="$FETCH_CODE"
        [ -s "$CACHE/$name.fail" ] || date +%s > "$CACHE/$name.fail"
    else
        # geçici dosyaya yaz, sonra yer değiştir: başka bir okuyucu (csfpost.sh'taki --apply, dışarıdan okuyan araç) yarım dosya görmesin
        printf '%s\n' "$new" > "$old.tmp.$$" && mv -f "$old.tmp.$$" "$old" || rm -f "$old.tmp.$$"
        # IPv6 listesi kaynağın kabulüne bağlı (list_accept46): kabul edildiyse yeniden yazılır (boş da olabilir), reddedildiyse önceki kalır
        printf '%s' "$new6${new6:+$'\n'}" > "${old}6.tmp.$$" && mv -f "${old}6.tmp.$$" "${old}6" || rm -f "${old}6.tmp.$$"
        ot=$(date +%s); rm -f "$CACHE/$name.fail"
    fi
    ff=$(cat "$CACHE/$name.fail" 2>/dev/null); [[ "$ff" =~ ^[0-9]+$ ]] || ff=0
    n6=$(grep -c . "${old}6" 2>/dev/null); [[ "$n6" =~ ^[0-9]+$ ]] || n6=0
    # 6. alan: sınırdan (/10) geniş olduğu için alınmayan aralık, 7. alan: sınır, 8. alan: IPv6 aralık sayısı, 9. / 10. alan: IPv6'nın
    # 6. / 7. alanı (1.19.16: sınırdan (/19, pick6) geniş olduğu için alınmayan IPv6 aralığı ve sınır)
    st+="$name|$n|$ot|$err|$ff|$wd|10|$n6|$wd6|19"$'\n'
done <<< "${SRC:-}"
printf '%s' "$st" > "$CACHE/status.tmp.$$" && mv -f "$CACHE/status.tmp.$$" "$CACHE/status"
[ "${NOAPPLY:-0}" = 1 ] && exit 0          # yalnız indir (eklentinin yoklaması: seçili olmayan listeler, CSF'e yazılmaz)
hook_add
apply || exit 1
log "$(txf "uygulandı: %s aralık" "applied: %s ranges" "$(ipset list -t "$SET" 2>/dev/null | awk -F': ' '/^Number of entries/ { print $2 }')")"
[ -s "$CACHE/groups6" ] && log "$(txf "IPv6 uygulandı: %s aralık" "IPv6 applied: %s ranges" "$(ipset list -t "$SET6" 2>/dev/null | awk -F': ' '/^Number of entries/ { print $2 }')")"
exit 0
