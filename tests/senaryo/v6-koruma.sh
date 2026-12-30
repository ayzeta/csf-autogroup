#!/bin/bash
# BAN KORUMASININ (ban-guard.sh) VE BLOK SAYACININ (block-hits.sh) IPv6 İKİZİ (1.19.23, V8b). Taklit ipset / iptables / ip6tables / ip ile (gerçek
# çekirdeğe yazılmaz): kapı (CSF IPV6 = "1", sunucunun genel IPv6 adresi, ip6tables), kopyalanan IPv6 banları ve muafiyetler, tek işlemli yükleme
# (ip6tables-restore), sayacın inet6 kümesi ve okuması, mangle sırası (sayaç → koruma / liste), kapı kapalıyken IPv6'nın hiç kurulmaması ve
# IPv6 kurulamayınca IPv4'ün başarılı kalması (arıza kaydı, saatte bir yeniden deneme). CSF'in IPv6 kısmi ban kuralı ve gerçek trafik
# ölçüldü: scratchpad asn\v23-olc.sh (DENYIN "-s ADRES -p tcp --dport P -j DROP"), asn\v23-gercek.sh.
#   bash tests/senaryo/v6-koruma.sh        (birim.sh çağırır; TOOLS=dizin: başka araç kopyasını sınar — eski kodla düşürme)
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"; TL="${TOOLS:-$REPO/tools}"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
F=0
k() { if [ "$2" = 0 ]; then echo "  ✓ $1"; else F=1; echo "  ✗ $1"; fi; }
B=$T/bin; mkdir -p "$B"
printf '%s\n' '#!/bin/bash' 'echo "ipset $*" >> "$LOGD/ipset"' \
    'case "$1" in' \
    '  restore) t=$(cat); printf "%s\n" "$t" >> "$LOGD/ipset"; [ -n "${FAILSET6:-}" ] && printf "%s" "$t" | grep -q inet6 && exit 1; exit 0 ;;' \
    '  list) [ "$2" = -n ] && case "$3" in cc_as64500|cc_6_as64500) echo "$3"; exit 0 ;; "") exit 0 ;; *) exit 1 ;; esac' \
    '        [ "$2" = ag6_hits ] && { printf "%s\n" "Name: ag6_hits" "Members:" "2001:db8:0:0:1::/127 packets 3 bytes 240" "2001:db8:a::/64 packets 0 bytes 0" "2001:db8::5 packets 7 bytes 560"; exit 0; }' \
    '        [ "$2" = ag_hits ] && { printf "%s\n" "Members:" "198.51.100.0/24 packets 2 bytes 80"; exit 0; }; exit 1 ;;' \
    'esac' 'exit 0' > $B/ipset
printf '%s\n' '#!/bin/bash' 'echo "iptables $*" >> "$LOGD/ipt"' 'case " $* " in *" -L "*|*" -S "*) exit 0 ;; *" -D "*|*" -C "*) exit 1 ;; esac' 'exit 0' > $B/iptables
printf '%s\n' '#!/bin/bash' 'echo "ARG $*" >> "$LOGD/iptr"; cat >> "$LOGD/iptr"' > $B/iptables-restore
printf '%s\n' '#!/bin/bash' 'echo "ip6tables $*" >> "$LOGD/ip6t"' \
    'case " $* " in' \
    '  *" -S PREROUTING "*) cat "$LOGD/pre6" 2>/dev/null; exit 0 ;;' \
    '  *" -L LOCALINPUT "*) exit 0 ;;' \
    '  *" -L AG_GUARD "*) [ -s "$LOGD/ip6tr" ] && [ -z "${FAIL6:-}" ] && exit 0; exit 1 ;;' \
    '  *" -A "*|*" -F "*) [ -n "${FAIL6:-}" ] && exit 1; exit 0 ;;' \
    '  *" -L "*|*" -D "*|*" -C "*) exit 1 ;;' \
    'esac' 'exit 0' > $B/ip6tables
printf '%s\n' '#!/bin/bash' '[ -n "${FAIL6:-}" ] && { cat > /dev/null; exit 1; }' 'echo "ARG $*" >> "$LOGD/ip6tr"; cat >> "$LOGD/ip6tr"' > $B/ip6tables-restore
printf '%s\n' '#!/bin/bash' 'case "$*" in "-6 -o addr show"*) echo "2: eth0    inet6 2001:db8:ff::10/64 scope global \\       valid_lft forever" ;; esac' 'exit 0' > $B/ip
chmod +x $B/*
kur() {   # KÖK IPV6_DEĞERİ
    local R=$1; rm -rf "$R"; mkdir -p $R/csf $R/var $R/st $R/log
    printf '%s\n' "IPV6 = \"$2\"" 'CC_ALLOW = ""' 'CC_DENY_PORTS = "AS64500"' 'CC_DENY_PORTS_TCP = "22"' 'CC_DENY_PORTS_UDP = "443"' > $R/csf/csf.conf
    printf '%s\n' '2001:db8:a::1 # ofis6' 'tcp|in|d=22|s=2001:db8:b::/48' '203.0.113.5' > $R/csf/csf.allow
    printf '%s\n' '#!/bin/bash' > $R/csf/csfpost.sh
    # IPv4 ve IPv6 kısmi banlar; IPv6'da: gelen yön, udp, virgüllü port, /16'dan geniş (alınmaz), dışarı yön (alınmaz), alan sırası ters (alınmaz)
    printf '%s\n' 'tcp|in|d=80,443|s=198.51.100.0/24 # v4 kısmi' \
        'tcp|in|d=80,443|s=2001:db8:a::/64 # v6 kısmi' 'udp|in|d=443|s=2001:DB8:C:0:0:0:0:7 # v6 udp, uzun yazım' \
        'tcp|in|d=25|s=2001:d00::/12 # genis: port kurali' 'tcp|out|d=443|d=2001:db8:e::1 # disari' 'tcp|in|s=2001:db8:f::1|d=22 # sira ters' \
        '2001:db8:a::/64 # Auto-grouped IPv6 /64' '2001:db8::5/128 # tek adres, egik cizgili' '2001:db8:9::9 # cizgisiz tek adres (sayaca girmez)' \
        '2001:d00::/12 # genis aralik (sayaca girmez)' '198.51.100.0/24 # v4 aralik' > $R/csf/csf.deny
}
g() { local R=$1; shift; LOGD=$R/log PATH="$B:$PATH" CSF_DIR=$R/csf CSF_VAR=$R/var STATE=$R/st/guard.sum LOG_FILE=$R/log/ag.log MSG_LANG=tr bash "$TL/ban-guard.sh" "$@" >/dev/null 2>&1; }
h() { local R=$1; shift; LOGD=$R/log PATH="$B:$PATH" CSF_DIR=$R/csf DENY=$R/csf/csf.deny STATE_DIR=$R/st LOG_FILE=$R/log/ag.log MSG_LANG=tr bash "$TL/block-hits.sh" "$@" 2>/dev/null; }
# ── 1. ban koruması, kapı açık ──
R=$T/acik; kur $R 1; g $R --sync; rc=$?
Y=$R/log/ip6tr; S=$R/log/ipset
k "koruma: araç başarılı ($rc), IPv6 zinciri tek ip6tables-restore akışında (--noflush, :AG_GUARD)" "$([ "$rc" = 0 ] && [ "$(grep -c '^ARG ' $Y)" = 1 ] && grep -qx 'ARG --noflush' $Y && grep -qx ':AG_GUARD - \[0:0\]' $Y; echo $?)"
k "koruma: IPv6 izin kümesi ag6_allow (inet6), izinli IPv6 adresi kümede" "$(grep -q '^ipset create ag6_allow hash:net family inet6' $S && grep -q '^add ag6_allow_t 2001:db8:a::1 -exist' $S; echo $?)"
k "koruma: muafiyetler DROP'lardan önce (yeni olmayan bağlantı, ag6_allow, tek portluk IPv6 izni)" "$(grep -q -- '^-A AG_GUARD -m conntrack ! --ctstate NEW -j RETURN$' $Y && grep -q -- '^-A AG_GUARD -m set --match-set ag6_allow src -j RETURN$' $Y && grep -q -- '^-A AG_GUARD -p tcp -s 2001:db8:b::/48 --dport 22 -j RETURN$' $Y && [ "$(grep -n -- '-j RETURN$' $Y | tail -1 | cut -d: -f1)" -lt "$(grep -n -- '-j DROP$' $Y | head -1 | cut -d: -f1)" ]; echo $?)"
k "koruma: IPv6 kısmi banlar kopyalanır (TCP iki port, UDP; adres tek yazımla)" "$(grep -q -- '^-A AG_GUARD -p tcp -s 2001:db8:a::/64 --dport 80 -j DROP$' $Y && grep -q -- '^-A AG_GUARD -p tcp -s 2001:db8:a::/64 --dport 443 -j DROP$' $Y && grep -q -- '^-A AG_GUARD -p udp -s 2001:db8:c::7 --dport 443 -j DROP$' $Y; echo $?)"
k "koruma: CSF'in IPv6 ülke / sağlayıcı kümesi (cc_6_as64500) TCP ve UDP port listesiyle" "$(grep -q -- '^-A AG_GUARD -p tcp -m set --match-set cc_6_as64500 src --dport 22 -j DROP$' $Y && grep -q -- '^-A AG_GUARD -p udp -m set --match-set cc_6_as64500 src --dport 443 -j DROP$' $Y; echo $?)"
k "koruma: /16'dan geniş kaynak, dışarı yön ve ters alan sırası alınmaz; IPv6 akışında IPv4 adresi yok" "$(! grep -qE '2001:d00::|2001:db8:e::1|2001:db8:f::1|198\.51\.100' $Y; echo $?)"
k "koruma: IPv4 akışında IPv6 adresi ve ag6_ kümesi yok" "$(! grep -qE ':[0-9a-f]*:|ag6_' $R/log/iptr; echo $?)"
k "koruma: IPv6 atlaması mangle PREROUTING'e (sayaç yoksa 1. sıra)" "$(grep -q 'ip6tables -t mangle -I PREROUTING 1 ! -i lo -j AG_GUARD' $R/log/ip6t; echo $?)"
k "koruma: --check kurulu ikizde 0" "$(g $R --check; echo $?)"
# sayaç varken sıra: ag6_hits ilk kuralsa koruma 2. sıraya (IPv4'teki hits_pos kuralı; iptables-nft -S satır sonuna boşluk koyar)
R=$T/sira; kur $R 1; printf '%s\n' '-P PREROUTING ACCEPT' '-A PREROUTING ! -i lo -m set --match-set ag6_hits src ' > $R/log/pre6; g $R --apply
k "koruma: IPv6 sayacı ilk kuralsa atlama 2. sıraya (sayaç en başta kalır)" "$(grep -q 'ip6tables -t mangle -I PREROUTING 2 ! -i lo -j AG_GUARD' $R/log/ip6t; echo $?)"
k "liste aracının IPv6 sırası da aynı işlevden (hits_pos XT_IPT=ip6tables → 2; IPv4 sırası IPv6 sayacına bakmaz → 1)" "$([ "$(LOGD=$R/log PATH="$B:$PATH" bash -c ". '$TL/allow-list.sh'; XT_IPT=ip6tables hits_pos")" = 2 ] && [ "$(LOGD=$R/log PATH="$B:$PATH" bash -c ". '$TL/allow-list.sh'; hits_pos")" = 1 ]; echo $?)"
# ── 2. kapı kapalı: IPv6 hiç kurulmaz, IPv4 akışı kapı açıkkenkiyle aynı ──
R2=$T/kapali; kur $R2 0; g $R2 --sync
k "kapı kapalı: inet6 küme, ip6tables-restore ve IPv6 atlaması yok" "$(! grep -q inet6 $R2/log/ipset && [ ! -s $R2/log/ip6tr ] && ! grep -q -- '-I PREROUTING' $R2/log/ip6t 2>/dev/null; echo $?)"
k "kapı kapalı: IPv4 kural akışı kapı açıkkenkiyle birebir" "$(cmp -s $T/acik/log/iptr $R2/log/iptr; echo $?)"
k "kapı kapalı: --check 0 (ikiz yok)" "$(g $R2 --check; echo $?)"
# kapı kapanınca var olan ikiz kaldırılır: --check 1 (motor --sync çağırır), --apply ip6tables zincirini ve ag6_allow'u siler
sed -i 's/^IPV6 = .*/IPV6 = "0"/' $T/acik/csf/csf.conf; : > $T/acik/log/ip6t
k "kapı kapanınca: --check 1 (ikiz duruyor)" "$(g $T/acik --check; [ $? = 1 ]; echo $?)"
g $T/acik --apply
k "kapı kapanınca: --apply IPv6 zincirini ve ag6_allow kümesini kaldırır" "$(grep -q 'ip6tables -t mangle -X AG_GUARD' $T/acik/log/ip6t && grep -q '^ipset destroy ag6_allow$' $T/acik/log/ipset; echo $?)"
# ── 3. IPv6 kurulamaz: IPv4 başarılı, arıza kaydı, saatte bir ──
R3=$T/ariza; kur $R3 1; FAIL6=1 g $R3 --sync; rc=$?
k "IPv6 kurulamıyor: araç başarılı ($rc), IPv4 imzası yazıldı, .guard.v6fail sebebiyle" "$([ "$rc" = 0 ] && [ -s $R3/st/guard.sum ] && grep -q '^[0-9]* IPv6 kuralları yüklenemedi' $R3/st/.guard.v6fail; echo $?)"
k "taze arızada --check 0 (her turda yeniden kurmaz)" "$(FAIL6=1 g $R3 --check; echo $?)"
sed -i "s/^[0-9]* /$(( $(date +%s) - 4000 )) /" $R3/st/.guard.v6fail
k "bir saat sonra --check 3 (yeniden kur)" "$(FAIL6=1 g $R3 --check; [ $? = 3 ]; echo $?)"
g $R3 --apply
k "kurulunca .guard.v6fail silinir" "$([ ! -e $R3/st/.guard.v6fail ]; echo $?)"
# ── 4. sayaç, kapı açık ──
R=$T/s1; kur $R 1; h $R --sync >/dev/null; rc=$?; S=$R/log/ipset
k "sayaç: araç başarılı ($rc), ag6_hits inet6 sayaçlı küme" "$([ "$rc" = 0 ] && grep -q '^create ag6_hits_t hash:net family inet6 counters -exist' $S; echo $?)"
k "sayaç: csf.deny'nin eğik çizgili IPv6 aralıkları (tek yazımla), çizgisiz tek adres ve /16'dan geniş aralık yok" "$(grep -q '^add ag6_hits_t 2001:db8:a::/64 -exist' $S && grep -q '^add ag6_hits_t 2001:db8::5 -exist' $S && ! grep -qE 'ag6_hits_t (2001:db8:9::9|2001:d00::)' $S; echo $?)"
k "sayaç: IPv4 kümesine IPv6 girmez" "$(! grep -E '^add ag_hits_t ' $S | grep -q ':'; echo $?)"
k "sayaç: IPv6 kuralı ip6tables mangle PREROUTING'in başında, eylemsiz" "$(grep -q 'ip6tables -t mangle -I PREROUTING 1 ! -i lo -m set --match-set ag6_hits src$' $R/log/ip6t; echo $?)"
x=$(h $R --read6 | tr '\n' ' ')
k "sayaç: --read6 paket gören IPv6 aralıkları, motorun tek yazımıyla ($x)" "$([ "$x" = '2001:db8:0:0:1::/127 3 2001:db8::5 7 ' ]; echo $?)"
k "sayaç: --read yalnız IPv4" "$([ "$(h $R --read | tr '\n' ' ')" = '198.51.100.0/24 2 ' ]; echo $?)"
R2=$T/s2; kur $R2 0; h $R2 --sync >/dev/null
k "sayaç kapı kapalı: inet6 küme ve ip6tables kuralı yok; IPv4 kümesi kapı açıkkenkiyle aynı" "$(! grep -q inet6 $R2/log/ipset && ! grep -q -- '-I PREROUTING' $R2/log/ip6t 2>/dev/null && [ "$(grep '^add ag_hits_t' $R2/log/ipset)" = "$(grep '^add ag_hits_t' $T/s1/log/ipset)" ]; echo $?)"
R3=$T/s3; kur $R3 1; FAILSET6=1 h $R3 --sync >/dev/null; rc=$?
k "sayaç IPv6 kurulamıyor: araç başarılı ($rc), .hits.v6fail sebebiyle" "$([ "$rc" = 0 ] && grep -q '^[0-9]* IPv6 kümesi kurulamadı' $R3/st/.hits.v6fail; echo $?)"
n1=$(grep -c 'inet6' $R3/log/ipset); FAILSET6=1 h $R3 --sync >/dev/null
k "sayaç: taze arızada --sync IPv6'yı yeniden denemez (saatte bir)" "$([ "$(grep -c 'inet6' $R3/log/ipset)" = "$n1" ]; echo $?)"
sed -i "s/^[0-9]* /$(( $(date +%s) - 4000 )) /" $R3/st/.hits.v6fail; h $R3 --sync >/dev/null
k "sayaç: bir saat sonra yeniden dener, kurulunca kayıt silinir" "$([ "$(grep -c 'inet6' $R3/log/ipset)" -gt "$n1" ] && [ ! -e $R3/st/.hits.v6fail ]; echo $?)"
h $T/s1 --remove >/dev/null
k "sayaç --remove: IPv6 kuralı ve ag6_hits kaldırılır" "$(grep -q 'ip6tables -t mangle -D PREROUTING ! -i lo -m set --match-set ag6_hits src' $T/s1/log/ip6t && grep -q '^ipset destroy ag6_hits$' $T/s1/log/ipset; echo $?)"
[ "$F" = 0 ] && echo "ban korumasının ve blok sayacının IPv6 ikizi (kapı, kopyalanan banlar, sıra, arıza; 31 denetim)"
exit "$F"
