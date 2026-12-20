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
    return 0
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
        [ -s "$CACHE/$n.txt" ] || continue
        gk="$pk ${pt:--} ${pu:--}"
        if [ -z "${GI[$gk]:-}" ]; then GK+=("$gk"); GL+=(""); GI[$gk]=${#GK[@]}; fi
        g=$(( ${GI[$gk]} - 1 )); GL[g]+="${GL[g]:+ }$n"
    done
    list=$(for n in $names; do [[ "$n" =~ ^[a-z0-9-]+$ ]] && cat "$CACHE/$n.txt" 2>/dev/null; done | grep -E '^[0-9.]+(/[0-9]+)?$' | sort -u)
    if [ -z "$names" ] || [ -z "$list" ] || [ ${#GK[@]} -eq 0 ]; then rules_del; return 0; fi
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
    allow_sum > "$CACHE/.allowsum" 2>/dev/null
    return 0
}

case "${1:-}" in
    # --apply yalnız csfpost.sh'tan gelir (CSF her yüklemede çalıştırır): zamanı eklentinin "CSF yeniden yüklendi" kaydına
    --apply) date +%s >> "$(dirname "$CACHE")/csfpost.times" 2>/dev/null; apply; exit $? ;;
    # her turda (eklenti): kural yerinde ve Imunify'dan önce mi; sıra bozulmuşsa düzelt. csf.allow değiştiyse 3 döner
    # (muafiyetler yeniden kurulmalı: --sync)
    --check) M -L "$CHAIN" -n >/dev/null 2>&1 || exit 1; order_fix || exit 1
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
    raw="$CACHE/$name.dl.$$"; FETCH_ERR=""; FETCH_CODE=""; IPV4_WIDE_F="$CACHE/$name.wide.$$"; rm -f "$IPV4_WIDE_F"
    if [[ "$src" =~ ^asn:([0-9]{1,10})$ ]]; then
        # sağlayıcı (ASN): aralıklar indirilmez, yerel ağ verisinden üretilmiş listeden alınır (tools/asn-cidr.pl; motor bu
        # araçtan önce çalıştırır). Liste yoksa / boşsa "nodata": önceki liste korunur (kabul kuralı aşağıda, öteki kaynaklarla aynı)
        af="${ASN_DIR:-$(dirname "$CACHE")/asn}/lists/as${BASH_REMATCH[1]}.txt"
        if [ -s "$af" ]; then new=$(pick "" < "$af"); else new=""; FETCH_CODE="nodata"; FETCH_ERR="$(tx "ağ verisinde bu sağlayıcının duyurduğu aralık yok" "the network data has no announced range for this provider")"; fi
    elif fetch "$raw" "$src" "$lnk"; then new=$(pick "$flt" < "$raw"); else new=""; fi
    rm -f "$raw"; wd=$(cat "$IPV4_WIDE_F" 2>/dev/null); [[ "$wd" =~ ^[0-9]+$ ]] || wd=0; rm -f "$IPV4_WIDE_F"
    n=$(printf '%s' "$new" | grep -c .)
    ot=$(stat -c %Y "$old" 2>/dev/null || echo 0); err=""
    if ! list_accept "$CACHE" "$name" "$n" "$prev"; then
        # indi ama içinden aralık çıkmadıysa ya da yarıdan fazla küçüldüyse sebep o (panel ve bildirim "neden" der)
        [ -n "$FETCH_CODE" ] || { if [ "$n" -gt 0 ]; then FETCH_CODE="shrink:$n:$prev"; elif [ -n "$flt" ] && [ "$flt" != "-" ]; then FETCH_CODE="noflt"; else FETCH_CODE="empty"; fi; }
        log "$(txf "%s: liste alınamadı ya da beklenenden az (%s%s, önceki %s; %s); önceki liste korunuyor" "%s: list not received or smaller than expected (%s%s, previous %s; %s); the previous list is kept" "$name" "${FETCH_ERR:+$FETCH_ERR; }" "$n" "$prev" "$FETCH_CODE")"
        n=$prev; err="$FETCH_CODE"
        [ -s "$CACHE/$name.fail" ] || date +%s > "$CACHE/$name.fail"
    else
        # geçici dosyaya yaz, sonra yer değiştir: başka bir okuyucu (csfpost.sh'taki --apply, dışarıdan okuyan araç) yarım dosya görmesin
        printf '%s\n' "$new" > "$old.tmp.$$" && mv -f "$old.tmp.$$" "$old" || rm -f "$old.tmp.$$"
        ot=$(date +%s); rm -f "$CACHE/$name.fail"
    fi
    ff=$(cat "$CACHE/$name.fail" 2>/dev/null); [[ "$ff" =~ ^[0-9]+$ ]] || ff=0
    st+="$name|$n|$ot|$err|$ff|$wd|10"$'\n'     # 6. alan: sınırdan (/10) geniş olduğu için alınmayan aralık, 7. alan: sınır
done <<< "${SRC:-}"
printf '%s' "$st" > "$CACHE/status.tmp.$$" && mv -f "$CACHE/status.tmp.$$" "$CACHE/status"
[ "${NOAPPLY:-0}" = 1 ] && exit 0          # yalnız indir (eklentinin yoklaması: seçili olmayan listeler, CSF'e yazılmaz)
hook_add
apply || exit 1
log "$(txf "uygulandı: %s aralık" "applied: %s ranges" "$(ipset list -t "$SET" 2>/dev/null | awk -F': ' '/^Number of entries/ { print $2 }')")"
exit 0
