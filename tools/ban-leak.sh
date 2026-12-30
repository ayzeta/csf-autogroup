#!/bin/bash
# CSF Auto-Group — ban sızıntısı denetimi (yalnız okur, hiçbir şeyi değiştirmez).
#
# Son SAAT saatin (varsayılan 24) web günlüklerindeki her isteğe bakar: istek geldiği AN o IP hangi bandaydı?
# Ban yürürlükteyken siteye ulaşmış istekler katman katman sayılır (kalıcı/geçici tekil, blok/ağ, kısmi ban,
# sağlayıcı/ülke banı, kiralık sunucu listesi). İzinli adresler (CSF'in izin listesinin tamamı) sayılmaz:
# onların geçmesi doğrudur. Ayrıca güvenlik duvarında CSF'ten ÖNCE adres çeviren (DNAT) ya da kabul eden kuralları
# listeler (ör. Imunify360 WebShield): bunlar CSF banlarının atlanabileceği yollardır.
#
#   bash tools/ban-leak.sh [SAAT]
#
# Notlar: geçici banların zamanı lfd günlüklerinden (döndürülmüşler dahil) okunur; sağlayıcı/ülke kümelerinin ve kiralık
# listenin ne zamandan beri yürürlükte olduğu bilinmez, şu anki içerikleriyle bütün pencere boyunca var sayılır.
# Web günlüğünde bağlantı portu yazmaz: -ssl_log dosyaları 443, diğerleri 80 sayılır. Protokol istek satırından: "HTTP/3"
# ile biten istek UDP 443 (QUIC), ötekiler TCP (ölçüldü: LiteSpeed HTTP/3 isteğini SSL günlüğüne "GET /yol HTTP/3" yazar).
# Port listeleri protokolüyle taşınır ("T:80,443;U:443"; boş = bütün portlar): yalnız TCP kapatan ban altında HTTP/3 isteği
# sızıntı değildir, UDP 443 kapatan ban altında ise sızıntıdır (önce yalnız TCP satırları okunuyordu).
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: bash $0 [SAAT]   (son SAAT saatin web günlükleri; varsayılan 24)" "usage: bash $0 [HOURS]   (web logs of the last HOURS hours; default 24)")" '[0-9]+' "$@"   # geçersiz sayı artık sessizce 24 sayılmaz
H="${1:-24}"
CSF_DIR="${CSF_DIR:-$(dirname "$(ag_path CSF_CONF)")}"; CSF_VAR="${CSF_VAR:-$(ag_path CSF_VAR)}"; LFD_LOG="${LFD_LOG:-$(ag_path LFD_LOG)}"
STATE_DIR="${STATE_DIR:-$(dirname "$(ag_path SAYAC_FILE)")}"     # eklentinin durum dizini (test başka dizin verir)
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
NOW=$(date +%s); SINCE=$(( NOW - H * 3600 )); SKEY=$(date -d "@$SINCE" +%Y%m%d%H%M%S)
# çıktı ekrana ve rapor dosyasına (uzun çıktı terminalde kaybolmasın)
OUT="${OUT:-/root/ban-leak-$(date +%Y%m%d-%H%M).txt}"; { : > "$OUT"; } 2>/dev/null || OUT="$W/rapor.txt"
exec > >(tee "$OUT") 2>&1
adim() { printf '[%3d sn] %s\n' "$SECONDS" "$*"; }
echo "$(txf "Ban sızıntısı denetimi — son %s saat · rapor: %s" "Ban leak check — last %s hours · report: %s" "$H" "$OUT")"
# rapor etiketleri (awk'a -v ile geçer; katman adı olarak raporda yazılır, başka yerde ayrıştırılmaz)
L_PERM="$(tx "tekil kalıcı ban" "permanent single ban")"
L_NET="$(tx "ağ banı (eklenti)" "network ban (plugin)")"
L_BLK="$(tx "blok banı (eklenti)" "block ban (plugin)")"
L_RNG="$(tx "aralık banı (elle / başka araç)" "range ban (manual / other tool)")"
L_PART="$(tx "kısmi ban (portlar)" "partial ban (ports)")"
L_TMP="$(tx "tekil geçici ban (lfd)" "single temporary ban (lfd)")"
L_TBLK="$(tx "geçici blok banı" "temporary block ban")"
L_CCA="$(tx "sağlayıcı / ülke banı (her şey): " "provider / country ban (everything): ")"
L_CCP="$(tx "sağlayıcı / ülke banı (port listesi): " "provider / country ban (port list): ")"
L_CLD="$(tx "kiralık liste" "rented-server list")"
L_ASN="$(tx "sağlayıcı banı" "provider ban")"
L_MIX="$(tx "kiralık liste / sağlayıcı banı" "rented-server list / provider ban")"
L_NOW="$(tx "şu an kümede" "currently in the set")"

conf() { sed -n "s/^$1 *= *\"\(.*\)\".*/\1/p" "$CSF_DIR/csf.conf" 2>/dev/null | head -n 1 | tr -d ' ' | tr '[:lower:]' '[:upper:]'; }
CCD=",$(conf CC_DENY),"; CCP=",$(conf CC_DENY_PORTS),"; CCPT="T:$(conf CC_DENY_PORTS_TCP);U:$(conf CC_DENY_PORTS_UDP)"

# 1) izin listesi: CSF'in içeri aldığı adresler (tools/allow-list.sh, kiralık liste ve ban korumasıyla aynı tanım:
#    csf.allow + Include, izinli servisler, GLOBAL_ALLOW, DYNDNS, geçici izinler). Web günlüğü yalnız 80/443'ü görür: tek
#    portluk izinlerden yalnız web portuna (ya da protokolün bütün portlarına) açılanlar izinli sayılır.
adim "$(tx "izin listesi okunuyor (csf.allow, izinli servisler, GLOBAL_ALLOW, geçici izinler)" "reading the allow list (csf.allow, allowed services, GLOBAL_ALLOW, temporary allows)")"
. "$(cd "$(dirname "$0")" && pwd)/allow-list.sh"
ag_allow_entries > "$W/allow.raw"
rng() { sort -u | awk -F'[./]' '{ b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' | sort -n -k1,1; }
awk '$1 == "F" { print $2; next }
      $1 == "P" && $2 == "tcp" { if ($4 == "all") { print $3; next }; n = split($4, r, ":"); lo = r[1] + 0; hi = (n == 2 ? r[2] : r[1]) + 0
                                 if ((lo <= 80 && hi >= 80) || (lo <= 443 && hi >= 443)) print $3 }' "$W/allow.raw" | rng > "$W/allow"
# UDP 443 (HTTP/3) için izinli: düz kayıtlar ve UDP 443 e açılan tek portluk izinler
awk '$1 == "F" { print $2; next }
      $1 == "P" && $2 == "udp" { if ($4 == "all") { print $3; next }; n = split($4, r, ":"); lo = r[1] + 0; hi = (n == 2 ? r[2] : r[1]) + 0
                                 if (lo <= 443 && hi >= 443) print $3 }' "$W/allow.raw" | rng > "$W/allowu"

adim "$(txf "izinli aralık: %s" "allowed ranges: %s" "$(grep -c . "$W/allow")")"
# IPv6 (V8b, 1.19.23): yalnız IPv6 kapısı açıkken (ag_v6_gate: CSF'te IPV6 = "1", sunucunun genel IPv6 adresi, ip6tables) — kapalıyken CSF IPv6
# banını yüklemez, günlükteki IPv6 istemciler eskisi gibi atlanır ve rapor IPv4'te öncekiyle aynı. Aralıklar "ALT ÜST" (32 haneli onaltılık; dizgi
# sırası sayı sırası, karşılaştırma hep dizgi: tamamı rakam olan onaltılık dizgi awk'ta sayı sanılır)
V6=0; ag_v6_gate && V6=1
if [ "$V6" = 1 ]; then
    rng6() { LC_ALL=C awk "$A6_AWK"'{ if (a6net($0) != "") print A6LO, A6HI }' | LC_ALL=C sort -u | LC_ALL=C sort -k1,1; }
    ag_allow_entries6 > "$W/allow6.raw"
    awk '$1 == "F" { print $2; next }
          $1 == "P" && $2 == "tcp" { if ($4 == "all") { print $3; next }; n = split($4, r, ":"); lo = r[1] + 0; hi = (n == 2 ? r[2] : r[1]) + 0
                                     if ((lo <= 80 && hi >= 80) || (lo <= 443 && hi >= 443)) print $3 }' "$W/allow6.raw" | rng6 > "$W/allow6"
    awk '$1 == "F" { print $2; next }
          $1 == "P" && $2 == "udp" { if ($4 == "all") { print $3; next }; n = split($4, r, ":"); lo = r[1] + 0; hi = (n == 2 ? r[2] : r[1]) + 0
                                     if (lo <= 443 && hi >= 443) print $3 }' "$W/allow6.raw" | rng6 > "$W/allowu6"
    adim "$(txf "izinli IPv6 aralık: %s" "allowed IPv6 ranges: %s" "$(grep -c . "$W/allow6")")"
else : > "$W/allow6"; : > "$W/allowu6"; fi
adim "$(tx "banlar okunuyor (csf.deny, lfd günlüğü, csf.tempban)" "reading bans (csf.deny, lfd log, csf.tempban)")"
# 2) zamanlı banlar: "CIDR|başlangıç|bitiş|katman|portlar"  (portlar boş = bütün portlar)
# 2a) csf.deny: tarih yorumun sonunda ("- Thu Oct  9 14:02:38 2026")
awk -v now="$NOW" -v L_PERM="$L_PERM" -v L_NET="$L_NET" -v L_BLK="$L_BLK" -v L_RNG="$L_RNG" -v L_PART="$L_PART" '
    function de(s,  a, k, M, i, h) { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " "); k = split(s, a, /[ \t]+/)
        if (k < 4 || a[k] !~ /^[0-9][0-9][0-9][0-9]$/ || a[k - 1] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return 0
        split(a[k - 1], h, ":"); for (i = 1; i <= 12; i++) if (M[i] == a[k - 3]) return mktime(a[k] " " i " " a[k - 2] " " h[1] " " h[2] " " h[3])
        return 0 }
    /^[[:space:]]*(#|$)/ { next }
    { c = $0; sub(/[ \t]*#.*/, "", c); t = de($0); if (t <= 0) t = -1          # -1: tarih okunamadı
      if (c ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { print c "|" t "|9999999999|" L_PERM "|"; next }
      if (c ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) {
          k = ($0 ~ /Auto-grouped|csf_autogroup/) ? (c ~ /\/16$/ ? L_NET : L_BLK) : L_RNG
          print c "|" t "|9999999999|" k "|"; next }
      if (c ~ /\|s=/ && c ~ /(^|\|)in(\||$)/ || c ~ /^(tcp|udp)\|in\|/) {          # gelişmiş satır: tcp|in|d=80,443|s=CIDR
          s = c; sub(/.*s=/, "", s); sub(/\|.*/, "", s); d = ""; if (match(c, /d=[0-9,_:]+/)) { d = substr(c, RSTART + 2, RLENGTH - 2) }
          split(s, sq, "/"); if (sq[2] != "" && sq[2] + 0 < 8) next      # /8 den geniş kaynak: herkese port kuralı, ban değil
          if (d == "") next                                              # portsuz gelişmiş satır: CSF reddeder
          if (s ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ && c ~ /^(tcp|udp)/) print s "|" t "|9999999999|" L_PART "|" (c ~ /^udp/ ? "U:" : "T:") d } }' "$CSF_DIR/csf.deny" 2>/dev/null > "$W/bans"
# IPv6 banları ayrı dosyada (önce adresle: "ADRES|başlangıç|bitiş|katman|portlar", sonra aralığa çevrilir). csf.deny: tekil, aralık (eklentinin
# kendi banı: /64 ve dar blok, daha genişi ağ), kısmi ban — gelişmiş satır CSF'in alan sırasıyla (yön alanından sonraki ilk s= / d= port,
# sonraki adres; IPv6 adresi iki nokta içerdiği için IPv4'teki desen kullanılamaz). /16'dan geniş kaynak port kuralıdır, ban değil
: > "$W/bans6t"
[ "$V6" = 1 ] && awk -v L_PERM="$L_PERM" -v L_NET="$L_NET" -v L_BLK="$L_BLK" -v L_RNG="$L_RNG" -v L_PART="$L_PART" '
    function de(s,  a, k, M, i, h) { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " "); k = split(s, a, /[ \t]+/)
        if (k < 4 || a[k] !~ /^[0-9][0-9][0-9][0-9]$/ || a[k - 1] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return 0
        split(a[k - 1], h, ":"); for (i = 1; i <= 12; i++) if (M[i] == a[k - 3]) return mktime(a[k] " " i " " a[k - 2] " " h[1] " " h[2] " " h[3])
        return 0 }
    /^[[:space:]]*(#|$)/ { next }
    { c = $0; sub(/[ \t]*#.*/, "", c); gsub(/^[ \t]+|[ \t]+$/, "", c); if (index(c, ":") == 0) next
      t = de($0); if (t <= 0) t = -1
      if (index(c, "|") == 0) {
          if (c ~ /^[0-9A-Fa-f:.]+$/) { print c "|" t "|9999999999|" L_PERM "|"; next }
          if (c ~ /^[0-9A-Fa-f:.]+\/[0-9]+$/) { split(c, q, "/"); k = ($0 ~ /Auto-grouped|csf_autogroup/) ? (q[2] + 0 >= 64 ? L_BLK : L_NET) : L_RNG
              print c "|" t "|9999999999|" k "|" }
          next }
      if (c !~ /^(tcp|udp)\|in\|/) next
      n = split(c, f, "|"); pk = ""; pv = ""; ak = ""; av = ""; u = 0
      for (i = 3; i <= n; i++) {
          if (f[i] ~ /^[ug]=/) u = 1
          else if (f[i] ~ /^[sd]=/) { if (pk == "") { pk = substr(f[i], 1, 1); pv = substr(f[i], 3) } else if (ak == "") { ak = substr(f[i], 1, 1); av = substr(f[i], 3) } } }
      if (u || pk != "d" || ak != "s" || index(av, ":") == 0 || pv !~ /^[0-9,_:]+$/) next
      split(av, sq, "/"); if (sq[2] != "" && sq[2] + 0 < 16) next
      print av "|" t "|9999999999|" L_PART "|" (f[1] == "udp" ? "U:" : "T:") pv }' "$CSF_DIR/csf.deny" 2>/dev/null >> "$W/bans6t"
# 2b) geçici banlar lfd günlüğünden: "*Blocked in csf* for N secs"; erken kaldırma ("temporary block removed") bitişi öne çeker
#     pencereden 1 gün öncesinden beri değişmiş bütün lfd günlükleri, eskiden yeniye (döndürme biçiminden bağımsız:
#     lfd.log.1, lfd.log-20261012, .gz); geçici ban pencereden önce başlamış olabilir
while IFS= read -r f; do zcat -f "$f" 2>/dev/null; done < <(find "$(dirname "$LFD_LOG")" -maxdepth 1 -name "$(basename "$LFD_LOG")*" -newermt "@$(( SINCE - 86400 ))" -printf '%T@ %p\n' 2>/dev/null | sort -n | cut -d' ' -f2-) | awk -v now="$NOW" -v L_TMP="$L_TMP" -v v6="$V6" -v f6="$W/bans6t" '
    function lt(s,  a, M, i, y, h, t) { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", M, " "); split(s, a, /[ \t]+/); split(a[3], h, ":")
        y = strftime("%Y", now); for (i = 1; i <= 12; i++) if (M[i] == a[1]) { t = mktime(y " " i " " a[2] " " h[1] " " h[2] " " h[3]); if (t > now + 86400) t = mktime((y - 1) " " i " " a[2] " " h[1] " " h[2] " " h[3]); return t }
        return 0 }
    /\*Blocked in csf\* for [0-9]+ secs/ && match($0, /(by|from) [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ \(/) {
        ip = substr($0, RSTART, RLENGTH - 2); sub(/^(by|from) /, "", ip); t = lt($0)
        match($0, /for [0-9]+ secs/); d = substr($0, RSTART + 4, RLENGTH - 9) + 0
        n = ++N[ip]; S[ip, n] = t; E[ip, n] = t + d; next }
    /Incoming IP [0-9.]+ temporary block removed/ { ip = $0; sub(/.*Incoming IP /, "", ip); sub(/ .*/, "", ip); t = lt($0)
        for (n = N[ip]; n >= 1; n--) if (S[ip, n] <= t) { if (E[ip, n] > t) E[ip, n] = t; break } }
    # IPv6 (yalnız kapı açıkken; ayrı dizilerde, IPv6 ban dosyasına). lfd satırları ölçüldü (WSL CSF 16.33): "(sshd) Failed SSH login from
    # 2001:db8:1::1 (Unknown): 10 in the last 3600 secs - *Blocked in csf* for 43200 secs [LF_TRIGGER]", "Incoming IP fd00:99::2 temporary block removed"
    v6 && /\*Blocked in csf\* for [0-9]+ secs/ && match($0, /(by|from) [0-9A-Fa-f]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]* \(/) {
        ip = tolower(substr($0, RSTART, RLENGTH - 2)); sub(/^(by|from) /, "", ip); t = lt($0)
        match($0, /for [0-9]+ secs/); d = substr($0, RSTART + 4, RLENGTH - 9) + 0
        n = ++N6[ip]; S6[ip, n] = t; E6[ip, n] = t + d; next }
    v6 && /Incoming IP [0-9A-Fa-f]*:[0-9A-Fa-f:]* temporary block removed/ { ip = $0; sub(/.*Incoming IP /, "", ip); sub(/ .*/, "", ip); ip = tolower(ip); t = lt($0)
        for (n = N6[ip]; n >= 1; n--) if (S6[ip, n] <= t) { if (E6[ip, n] > t) E6[ip, n] = t; break } }
    END { for (k in S) { split(k, x, SUBSEP); print x[1] "|" S[k] "|" E[k] "|" L_TMP "|" }
          for (k in S6) { split(k, x, SUBSEP); print x[1] "|" S6[k] "|" E6[k] "|" L_TMP "|" >> f6 } }' >> "$W/bans"
# 2c) şu anki csf.tempban (eklentinin geçici blok banları dahil: aralıklar, portlu geçici banlar)
# port alanı "80,443" ya da "443;udp": virgülle ayrılan her parçanın kendi protokolü, yoksa tcp (csf.pl; geçici izinle aynı biçim)
awk -F'|' -v L_TBLK="$L_TBLK" -v L_TMP="$L_TMP" '$2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ { k = ($2 ~ /\//) ? L_TBLK : L_TMP
    pl = ""; if ($3 != "" && $3 != "*") { n = split($3, a, ","); tl = ""; ul = ""
        for (i = 1; i <= n; i++) { m = split(a[i], q, ";"); if (m > 1 && q[2] == "udp") ul = ul (ul == "" ? "" : ",") q[1]; else tl = tl (tl == "" ? "" : ",") q[1] }
        pl = "T:" tl ";U:" ul }
    print $2 "|" $1 "|" ($1 + $5) "|" k "|" pl }' "$CSF_VAR/csf.tempban" 2>/dev/null >> "$W/bans"
# IPv6 satırları aynı kuralla (aralık → geçici blok banı); sonra bütün IPv6 banları aralığa: "ALT|ÜST|başlangıç|bitiş|katman|portlar|adres"
if [ "$V6" = 1 ]; then
    awk -F'|' -v L_TBLK="$L_TBLK" -v L_TMP="$L_TMP" 'index($2, ":") { k = ($2 ~ /\//) ? L_TBLK : L_TMP
        pl = ""; if ($3 != "" && $3 != "*") { n = split($3, a, ","); tl = ""; ul = ""
            for (i = 1; i <= n; i++) { m = split(a[i], q, ";"); if (m > 1 && q[2] == "udp") ul = ul (ul == "" ? "" : ",") q[1]; else tl = tl (tl == "" ? "" : ",") q[1] }
            pl = "T:" tl ";U:" ul }
        print $2 "|" $1 "|" ($1 + $5) "|" k "|" pl }' "$CSF_VAR/csf.tempban" 2>/dev/null >> "$W/bans6t"
    LC_ALL=C awk -F'|' "$A6_AWK"'{ x = a6net($1); if (x == "" || A6B < 16) next; print A6LO "|" A6HI "|" $2 "|" $3 "|" $4 "|" $5 "|" x }' "$W/bans6t" > "$W/bans6"
else : > "$W/bans6"; fi

# 3) kümeler (zamansız): sağlayıcı/ülke banları (cc_*) ve kiralık sunucu listesi (ag_cloud; nomatch muaf); Imunify gri listesi (yalnız not)
# "küme lo hi" (kümeye ve başlangıca göre sıralı) + "küme|tür|portlar" tanımları; kiralık listenin nomatch girdileri ayrı küme
adim "$(txf "zamanı bilinen ban: %s" "bans with a known time: %s" "$(grep -c . "$W/bans")")"
adim "$(tx "kümeler okunuyor (sağlayıcı/ülke, kiralık liste, Imunify gri listesi)" "reading sets (provider/country, rented-server list, Imunify graylist)")"
# kiralık liste kümeleri ve web portlarından (80, 443) hangilerini kapattıkları: cloud-ban.sh'ın groups dosyası ("küme kip tcp udp";
# liste başına kip: svc = yalnız seçilen portlar, all = her şey, exc = seçilenler dışında her şey). Dosya yoksa (eski sürüm) ag_cloud ve
# ports dosyasının tcp= satırı
# 5. alan kümenin üyeleri (cl kiralık liste, as sağlayıcı, mix ikisi; eski dosyada yok = kiralık liste): etiket ondan
CGR=""; CGM=""
if [ -r "$STATE_DIR/cloud/groups" ]; then
    while read -r gs gk gt gu gm; do
        [[ "$gs" =~ ^ag_cl(oud|[0-9]+)$ ]] || continue; [ "$gt" = - ] && gt=""; [ "${gu:-}" = - ] && gu=""; w=""; wu=""
        for p in 80 443; do
            case "$gk" in all) w+="${w:+,}$p" ;; svc) [[ ",$gt," == *",$p,"* ]] && w+="${w:+,}$p" ;; exc) [[ ",$gt," == *",$p,"* ]] || w+="${w:+,}$p" ;; esac
        done
        case "$gk" in all) wu=443 ;; svc) [[ ",${gu:-}," == *",443,"* ]] && wu=443 ;; exc) [[ ",${gu:-}," == *",443,"* ]] || wu=443 ;; esac
        CGR+="$gs=T:${w:-0};U:${wu:-0} "      # web portu kapatmayan küme: 0 (boş liste inport'ta "her port" sayılır)
        case "${gm:-cl}" in as|mix) CGM+="$gs=$gm " ;; esac
    done < "$STATE_DIR/cloud/groups"
fi
CPT=$(sed -n 's/^tcp=//p' "$STATE_DIR/cloud/ports" 2>/dev/null); [ -n "$CPT" ] || CPT="80,443"
CPU=$(sed -n 's/^udp=//p' "$STATE_DIR/cloud/ports" 2>/dev/null)
[ -n "$CGR" ] || CGR="ag_cloud=T:$CPT;U:${CPU:-0}"
# kiralık liste kuralının doğru yerde olduğu an (tools/cloud-ban.sh yazar): öncesindeki istekler eski durumdur, sayılmaz
CSN=$(cat "$STATE_DIR/cloud/rule.since" 2>/dev/null); [[ "$CSN" =~ ^[0-9]+$ ]] || CSN=0
[ "$CSN" -gt 0 ] && adim "$(txf "kiralık liste kuralı %s'den beri yerinde: öncesindeki istekler sayılmaz" "rented-server list rule in place since %s: earlier requests are not counted" "$(date -d "@$CSN" '+%d.%m %H:%M')")"
ipset save 2>/dev/null | grep -E '^add (cc_|ag_cloud |ag_cl[0-9]+ |[^ ]*graylist )' > "$W/ipset"     # yalnız gereken kümeler, bir kez
awk -v ccd="$CCD" -v ccp="$CCP" -v ccpt="$CCPT" -v cgr="$CGR" -v csn="$CSN" -v df="$W/setdef" -v L_CCA="$L_CCA" -v L_CCP="$L_CCP" -v L_CLD="$L_CLD" -v L_ASN="$L_ASN" -v L_MIX="$L_MIX" -v cgm="$CGM" '
    function out(k, c,  s, p, b, lo) { split(c, s, "/"); split(s[1], p, "."); b = (s[2] == "" ? 32 : s[2] + 0); lo = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]
        printf "%s %.0f %.0f\n", k, lo, lo + 2 ^ (32 - b) - 1 }
    $1 == "add" && $2 ~ /^cc_/ { c = toupper(substr($2, 4))
        if (index(ccd, "," c ",")) { if (!D[$2]++) print $2 "|" L_CCA c "|" > df; out($2, $3) }
        else if (index(ccp, "," c ",")) { if (!D[$2]++) print $2 "|" L_CCP c "|" ccpt > df; out($2, $3) } }
    BEGIN { n = split(cgr, g, " "); for (i = 1; i <= n; i++) { e = index(g[i], "="); GP[substr(g[i], 1, e - 1)] = substr(g[i], e + 1) }
            n = split(cgm, g, " "); for (i = 1; i <= n; i++) { split(g[i], q, "="); GM[q[1]] = (q[2] == "as" ? L_ASN : L_MIX) } }
    # kural kümeleri (politika tekse ag_cloud, birden çoksa ag_cl1 …; o zaman ag_cloud yalnız birleşim, kural değil)
    $1 == "add" && ($2 in GP) { k = ($4 == "nomatch") ? "ag_cloud_nomatch" : $2
        if (!D[k]++) print k "|" (k == "ag_cloud_nomatch" ? "muaf" : (($2 in GM) ? GM[$2] : L_CLD)) "|" (k == "ag_cloud_nomatch" ? "" : GP[$2]) "|" (k == "ag_cloud_nomatch" ? 0 : csn) > df; out(k, $3) }' "$W/ipset" | sort -k1,1 -k2,2n > "$W/sets"
awk '$2 ~ /graylist$/ { print $3 }' "$W/ipset" > "$W/gray"
adim "$(txf "küme aralığı: %s · gri listede: %s" "set ranges: %s · on the graylist: %s" "$(grep -c . "$W/sets")" "$(grep -c . "$W/gray")")"
# IPv6 kümeleri: CSF'in IPv6 ülke / sağlayıcı kümeleri (cc_6_<kod>, yalnız CC6_LOOKUPS açıkken) ve kiralık liste / sağlayıcı kuralının IPv6 ikizi
# (ag6_cloud, ag6_cl<N>; politika cloud-ban.sh'ın groups6 dosyasından, groups ile aynı biçim). IPv6 kuralı kurulamamışsa (cloud/.v6fail, önceki
# kural da yerinde değil: .v6kept yok) liste kümesi kesmiyordur: sayılmaz (motorun v6_rule_up ölçütü). Satırlar "küme ALT ÜST" (dizgi sırasıyla)
: > "$W/sets6"; : > "$W/setdef6"
if [ "$V6" = 1 ]; then
    CGR6=""; CGM6=""
    if [ -r "$STATE_DIR/cloud/groups6" ] && { [ ! -s "$STATE_DIR/cloud/.v6fail" ] || [ -e "$STATE_DIR/cloud/.v6kept" ]; }; then
        while read -r gs gk gt gu gm; do
            [[ "$gs" =~ ^ag6_cl(oud|[0-9]+)$ ]] || continue; [ "$gt" = - ] && gt=""; [ "${gu:-}" = - ] && gu=""; w=""; wu=""
            for p in 80 443; do
                case "$gk" in all) w+="${w:+,}$p" ;; svc) [[ ",$gt," == *",$p,"* ]] && w+="${w:+,}$p" ;; exc) [[ ",$gt," == *",$p,"* ]] || w+="${w:+,}$p" ;; esac
            done
            case "$gk" in all) wu=443 ;; svc) [[ ",${gu:-}," == *",443,"* ]] && wu=443 ;; exc) [[ ",${gu:-}," == *",443,"* ]] || wu=443 ;; esac
            CGR6+="$gs=T:${w:-0};U:${wu:-0} "
            case "${gm:-cl}" in as|mix) CGM6+="$gs=$gm " ;; esac
        done < "$STATE_DIR/cloud/groups6"
    fi
    ipset save 2>/dev/null | grep -E '^add (cc_6_|ag6_cloud |ag6_cl[0-9]+ )' > "$W/ipset6"
    LC_ALL=C awk -v ccd="$CCD" -v ccp="$CCP" -v ccpt="$CCPT" -v cgr="$CGR6" -v csn="$CSN" -v df="$W/setdef6" -v L_CCA="$L_CCA" -v L_CCP="$L_CCP" -v L_CLD="$L_CLD" -v L_ASN="$L_ASN" -v L_MIX="$L_MIX" -v cgm="$CGM6" "$A6_AWK"'
        function out(k, c) { if (a6net(c) != "") print k, A6LO, A6HI }
        BEGIN { n = split(cgr, g, " "); for (i = 1; i <= n; i++) { e = index(g[i], "="); GP[substr(g[i], 1, e - 1)] = substr(g[i], e + 1) }
                n = split(cgm, g, " "); for (i = 1; i <= n; i++) { split(g[i], q, "="); GM[q[1]] = (q[2] == "as" ? L_ASN : L_MIX) } }
        $1 == "add" && $2 ~ /^cc_6_/ { c = toupper(substr($2, 6))
            if (index(ccd, "," c ",")) { if (!D[$2]++) print $2 "|" L_CCA c "|" > df; out($2, $3) }
            else if (index(ccp, "," c ",")) { if (!D[$2]++) print $2 "|" L_CCP c "|" ccpt > df; out($2, $3) } }
        $1 == "add" && ($2 in GP) { k = ($4 == "nomatch") ? "ag6_cloud_nomatch" : $2
            if (!D[k]++) print k "|" (k == "ag6_cloud_nomatch" ? "muaf" : (($2 in GM) ? GM[$2] : L_CLD)) "|" (k == "ag6_cloud_nomatch" ? "" : GP[$2]) "|" (k == "ag6_cloud_nomatch" ? 0 : csn) > df; out(k, $3) }' "$W/ipset6" |
        LC_ALL=C sort -k1,1 -k2,2 > "$W/sets6"
    adim "$(txf "IPv6: zamanı bilinen ban: %s · küme aralığı: %s" "IPv6: bans with a known time: %s · set ranges: %s" "$(grep -c . "$W/bans6")" "$(grep -c . "$W/sets6")")"
fi

# 4) web günlükleri: son H saatte değişmiş dosyalar, her istek → ban anında mıydı?
DIR=""; for d in ${DOMLOGS:-} /var/log/apache2/domlogs /usr/local/apache/domlogs /etc/apache2/logs/domlogs; do [ -d "$d" ] && { DIR="$d"; break; }; done
[ -n "$DIR" ] || { echo "$(tx "Web günlükleri bulunamadı (domlogs)." "Web logs not found (domlogs).")"; exit 1; }
find -L "$DIR" -type f -mmin -$(( H * 60 )) ! -name '*bytes_log*' ! -name '*.offset*' ! -name '*.gz' -printf '%D:%i\t%p\n' 2>/dev/null | LC_ALL=C sort -t "$(printf '\t')" -k1,1 -u | cut -f2- > "$W/files"      # aygıt:inode ile tekil: aynı günlük iki yoldan (cPanel domlogs/SİTE ve domlogs/KULLANICI/SİTE) bir kez
# CDN arkasındaki siteler (motorun günlük taraması; yoksa geçici dosyaya, eklentinin durumuna yazmadan): bu sitelere gelen
# istekler güvenlik duvarına CDN'den gelir, ziyaretçinin IP'si görünmez → sızıntı değil, ayrı bölüm
CDNF="$STATE_DIR/cdn_sites"
if [ ! -r "$CDNF" ] && [ -r "$(dirname "$0")/cdn-sites.sh" ]; then adim "$(tx "CDN arkasındaki siteler taranıyor (DNS)" "scanning sites behind a CDN (DNS)")"; OUT="$W/cdn" DOMLOGS="$DIR" bash "$(dirname "$0")/cdn-sites.sh" >/dev/null 2>&1; CDNF="$W/cdn"; fi
adim "$(txf "web günlükleri taranıyor: %s dosya, %s" "scanning web logs: %s files, %s" "$(grep -c . "$W/files")" "$(tr '\n' '\0' < "$W/files" | xargs -0 -r stat -L -c %s 2>/dev/null | awk '{ t += $1 } END { printf "%.0f MB", t / 1048576 }')")"

# rapor metinleri (awk'a -v ile geçer; yalnız insan okur)
F_WIN="$(tx "pencere içindeki istek: %d" "requests in the window: %d")"
F_UNK1="$(tx "Not: %d istek (%d IP) tarihi okunamayan bir banın içinde; sızıntı sayılmadı. Tam ban (IP ya da aralık) CSF içinde" "Note: %d requests (%d IPs) fall under a ban whose date could not be read; not counted as a leak. A full ban (IP or range) is applied in CSF")"
T_UNK2="$(tx "iki yönlü uygulandığı için atlatılamaz: bu istekler ban konmadan önce gelmiş; banın tarihi okunamadığı için ayrılamadı." "in both directions and cannot be bypassed: these requests arrived before the ban was set; they could not be told apart because the ban's date is unreadable.")"
F_CDN1="$(tx "CDN arkasındaki sitelere gelen ve banlı adreslerden görünen istek: %d (sızıntı sayılmadı)" "Requests to sites behind a CDN that appear to come from banned addresses: %d (not counted as a leak)")"
F_CDN2="$(tx "    %-30s %5d istek, %d IP · %s" "    %-30s %5d requests, %d IPs · %s")"
T_CDNO="$(tx "başka adres" "other address")"
T_CDN3="$(tx "  Bu sitelerin (ya da www adlarının) istekleri güvenlik duvarına CDN sunucusundan gelir; ziyaretçinin adresi görünmez," "  Requests to these sites (or their www names) reach the firewall from the CDN server; the visitor's address is not visible,")"
T_CDN4="$(tx "  CSF banı onları kesemez. Kesmenin yeri CDN panelinin kendisi (IP ya da ASN engeli)." "  so a CSF ban cannot stop them. The place to block them is the CDN panel itself (IP or ASN block).")"
T_NONE="$(tx "Ban yürürlükteyken siteye ulaşan istek yok." "No request reached a site while a ban was in force.")"
F_TOT="$(tx "Ban yürürlükteyken siteye ulaşan istek: %d (%d IP)" "Requests that reached a site while a ban was in force: %d (%d IPs)")"
F_LAY="$(tx "■ %s — %d istek, %d IP (ilk %s, son %s)" "■ %s — %d requests, %d IPs (first %s, last %s)")"
F_TOPIP="$(tx "    %-15s %5d istek%s · %s" "    %-15s %5d requests%s · %s")"
T_GRAY="$(tx " · Imunify gri listesinde" " · on the Imunify graylist")"
T_BAN="$(tx " · ban " " · ban ")"
awk -v since="$SINCE" -v skey="$SKEY" -v bf="$W/bans" -v sf="$W/sets" -v df="$W/setdef" -v af="$W/allow" -v auf="$W/allowu" -v gf="$W/gray" -v lf="$W/files" -v cdf="$CDNF" -v L_NOW="$L_NOW" -v F_WIN="$F_WIN" -v F_UNK1="$F_UNK1" -v T_UNK2="$T_UNK2" -v F_CDN1="$F_CDN1" -v F_CDN2="$F_CDN2" -v T_CDNO="$T_CDNO" -v T_CDN3="$T_CDN3" -v T_CDN4="$T_CDN4" -v T_NONE="$T_NONE" -v F_TOT="$F_TOT" -v F_LAY="$F_LAY" -v F_TOPIP="$F_TOPIP" -v T_GRAY="$T_GRAY" -v T_BAN="$T_BAN" -v v6="$V6" -v bf6="$W/bans6" -v sf6="$W/sets6" -v df6="$W/setdef6" -v af6="$W/allow6" -v auf6="$W/allowu6" "$A6_AWK"'
    function v4(s,  p) { split(s, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    # ── IPv6 (V8b): aralıklar 32 haneli onaltılık dizgi; her karşılaştırma dizgi (x "") — tamamı rakam olan dizgi sayı sanılmasın ──
    function rd6(f, L, H,  l, x, n, lo, hi) { n = 0      # "ALT ÜST" satırları (sıralı) → birleşik aralıklar L[1..n] / H[1..n]
        while ((getline l < f) > 0) { split(l, x, " "); lo = x[1] ""; hi = x[2] ""
            if (n && lo <= H[n]) { if (hi > H[n]) H[n] = hi } else { n++; L[n] = lo; H[n] = hi } }
        return n }
    function in6(v, L, H, n,  a, z, c, j) { a = 1; z = n; j = 0
        while (a <= z) { c = int((a + z) / 2); if (L[c] <= v) { j = c; a = c + 1 } else z = c - 1 }
        return j && H[j] >= v }
    function bs6(k, v,  a, z, c, j) { a = 1; z = SN6[k]; j = 0; while (a <= z) { c = int((a + z) / 2); if (SL6[k, c] <= v) { j = c; a = c + 1 } else z = c - 1 }
        return j && SM6[k, j] >= v }
    function hits6(v,  i, o, k, m, cc) {     # IPv6 adresi (32 hane) için eşleşen banlar: "t:numara" (zamanlı) ya da "s:küme"
        o = ""; m = split(B6Q[substr(v, 1, 8)] " " B6W, cc, " ")      # kova: ilk 32 bit (/32 ve dar); daha geniş aralıklar her adreste
        for (i = 1; i <= m; i++) { if (cc[i] == "") continue; k = cc[i] + 0; if (B6L[k] <= v && B6H[k] >= v) o = o " t:" k }
        if (SN6["ag6_cloud_nomatch"] && bs6("ag6_cloud_nomatch", v)) NOM6[v] = 1
        for (i = 1; i <= kn6; i++) { k = KN6[i]; if (k == "ag6_cloud_nomatch") continue; if (k ~ /^ag6_cl(oud|[0-9]+)$/ && NOM6[v]) continue; if (bs6(k, v)) o = o " s:" k }
        return o }
    function rg(c, r,  s, b) { split(c, s, "/"); b = (s[2] == "" ? 32 : s[2] + 0); r[1] = v4(s[1]); r[2] = r[1] + 2 ^ (32 - b) - 1 }
    # port listesi "T:80,443;U:443" (boş = bütün portlar, her protokol); pr "T" ya da "U"
    function inport(pr, port, list,  n, a, i, x, s) { if (list == "") return 1
        s = ""; n = split(list, a, ";"); for (i = 1; i <= n; i++) if (substr(a[i], 1, 2) == pr ":") s = substr(a[i], 3)
        if (s == "") return 0
        gsub(/_/, ":", s); n = split(s, a, ","); for (i = 1; i <= n; i++) { split(a[i], x, ":"); if (x[2] == "") x[2] = x[1]; if (port >= x[1] + 0 && port <= x[2] + 0) return 1 }; return 0 }
    function bs(k, v,  a, z, c, j) {     # küme k (sıralı, önek-en-büyük bitişli) v adresini kapsıyor mu
        a = 1; z = SN[k]; j = 0; while (a <= z) { c = int((a + z) / 2); if (SL[k, c] <= v) { j = c; a = c + 1 } else z = c - 1 }
        return j && SM[k, j] >= v }
    BEGIN {
        while ((getline l < af) > 0) { split(l, x, " "); lo = x[1] + 0; hi = x[2] + 0          # izin aralıkları (sıralı) → birleşik
            if (an && lo <= AH[an] + 1) { if (hi > AH[an]) AH[an] = hi } else { an++; AL[an] = lo; AH[an] = hi } }
        while ((getline l < auf) > 0) { split(l, x, " "); lo = x[1] + 0; hi = x[2] + 0          # UDP 443 için izinli aralıklar
            if (un && lo <= UH[un] + 1) { if (hi > UH[un]) UH[un] = hi } else { un++; UL[un] = lo; UH[un] = hi } }
        while ((getline l < bf) > 0) { split(l, x, "|"); bn++; BC[bn] = x[1]; BS[bn] = x[2] + 0; BE[bn] = x[3] + 0; BK[bn] = x[4]; BP[bn] = x[5]
            if (x[1] ~ /\//) { rg(x[1], r); BLO[bn] = r[1]; BHI[bn] = r[2]; o8 = int(r[1] / 16777216); h8 = int(r[2] / 16777216)
                for (j = o8; j <= h8; j++) OCT[j] = OCT[j] " " bn } else EXB[x[1]] = EXB[x[1]] " " bn }
        while ((getline l < sf) > 0) { split(l, x, " "); k = x[1]; n = ++SN[k]; SL[k, n] = x[2] + 0; h = x[3] + 0
            SM[k, n] = (n > 1 && SM[k, n - 1] > h) ? SM[k, n - 1] : h }
        while ((getline l < df) > 0) { split(l, x, "|"); KN[++kn] = x[1]; KK[x[1]] = x[2]; KP[x[1]] = x[3]; KS[x[1]] = x[4] + 0 }
        while ((getline l < gf) > 0) GRAY[l] = 1
        while ((getline l < cdf) > 0) { split(l, x, "|"); if (x[1] != "#t" && x[1] != "" && (CDN[x[1]] == "" || CDN[x[1]] == "other")) CDN[x[1]] = x[4] }
        while ((getline l < lf) > 0) if (l != "") ARGV[ARGC++] = l
        split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", MN, " "); for (i = 1; i <= 12; i++) MI[MN[i]] = i
        if (v6) {
            an6 = rd6(af6, AL6, AH6); un6 = rd6(auf6, UL6, UH6)
            while ((getline l < bf6) > 0) { split(l, x, "|"); bn6++; B6L[bn6] = x[1] ""; B6H[bn6] = x[2] ""; B6S[bn6] = x[3] + 0; B6E[bn6] = x[4] + 0
                B6K[bn6] = x[5]; B6P[bn6] = x[6]; B6C[bn6] = x[7]
                if (substr(B6L[bn6], 1, 8) == substr(B6H[bn6], 1, 8)) B6Q[substr(B6L[bn6], 1, 8)] = B6Q[substr(B6L[bn6], 1, 8)] " " bn6; else B6W = B6W " " bn6 }
            while ((getline l < sf6) > 0) { split(l, x, " "); k = x[1]; n = ++SN6[k]; SL6[k, n] = x[2] ""; h = x[3] ""
                SM6[k, n] = (n > 1 && SM6[k, n - 1] > h) ? SM6[k, n - 1] : h }
            while ((getline l < df6) > 0) { split(l, x, "|"); KN6[++kn6] = x[1]; KK[x[1]] = x[2]; KP[x[1]] = x[3]; KS[x[1]] = x[4] + 0 } } }
    function allowed(ip,  v, a, z, c, j) { v = v4(ip); a = 1; z = an; j = 0
        while (a <= z) { c = int((a + z) / 2); if (AL[c] <= v) { j = c; a = c + 1 } else z = c - 1 }
        return j && AH[j] >= v }
    function allowedu(ip,  v, a, z, c, j) { v = v4(ip); a = 1; z = un; j = 0
        while (a <= z) { c = int((a + z) / 2); if (UL[c] <= v) { j = c; a = c + 1 } else z = c - 1 }
        return j && UH[j] >= v }
    function hits(ip,  v, i, o, k, m, cc) {     # bu IP için eşleşen banlar: numara (zamanlı) ya da "s:küme" (zamansız), IP başına bir kez
        v = v4(ip); o = EXB[ip]; m = split(OCT[int(v / 16777216)], cc, " ")
        for (i = 1; i <= m; i++) { k = cc[i] + 0; if (v >= BLO[k] && v <= BHI[k]) o = o " " k }
        if (SN["ag_cloud_nomatch"] && bs("ag_cloud_nomatch", v)) NOM[ip] = 1
        for (i = 1; i <= kn; i++) { k = KN[i]; if (k == "ag_cloud_nomatch") continue; if (k ~ /^ag_cl(oud|[0-9]+)$/ && NOM[ip]) continue; if (bs(k, v)) o = o " s:" k }
        return o }
    { if (substr($4, 1, 1) != "[") next
      split(substr($4, 2), a, /[\/:]/); tk = a[3] sprintf("%02d", MI[a[2]]) a[1] a[4] a[5] a[6]; if (tk < skey) next     # pencere dışı: hiçbir kontrol yok
      # IPv6 istemci (yalnız kapı açıkken): Apache combined ilk alana adresi köşeli ayraçsız yazar (ölçüldü, WSL httpd 2.4.62:
      # "fd00:99::2 - - [30/Dec/2026:21:48:06 +0300] \"GET …"); adres tek yazımla (rapor ve sayım aynı adres için bir kez)
      ip = $1; f6 = 0
      if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { if (!v6 || index(ip, ":") == 0) next
          if (!(ip in H6)) { H6[ip] = a6hex(ip); T6[ip] = (H6[ip] == "" ? "" : a6text(H6[ip], "")) }
          if (H6[ip] == "") next; f6 = H6[ip]; ip = T6[ip] }
      LINES++
      q = index($0, "\""); rq = substr($0, q + 1); e = index(rq, "\""); rq = substr(rq, 1, e - 1); rest = substr($0, q + e + 2); split(rest, f, " ")
      port = (FILENAME ~ /-ssl_log$/) ? 443 : 80
      pr = (port == 443 && rq ~ / HTTP\/3(\.0)?$/) ? "U" : "T"          # HTTP/3 = QUIC = UDP 443
      if (pr == "U") { if (!(ip in AU)) AU[ip] = (f6 ? in6(f6, UL6, UH6, un6) : allowedu(ip)); if (AU[ip]) next }
      else { if (!(ip in AW)) AW[ip] = (f6 ? in6(f6, AL6, AH6, an6) : allowed(ip)); if (AW[ip]) next }
      if (!(ip in HT)) HT[ip] = (f6 ? hits6(f6) : hits(ip)); if (HT[ip] == "") next
      ts = mktime(a[3] " " MI[a[2]] " " a[1] " " a[4] " " a[5] " " a[6])
      site = FILENAME; sub(/.*\//, "", site); sub(/-ssl_log$/, "", site)
      nm = split(HT[ip], hh, " ")
      if (site in CDN) { CQ[site]++; CIP[site, ip] = 1; CDT++; next }    # CDN üzerinden: güvenlik duvarı bu ziyaretçiyi görmez
      for (i = 1; i <= nm; i++) { h = hh[i]; if (h == "") continue
          if (h ~ /^s:/) { k = substr(h, 3); if (!inport(pr, port, KP[k])) continue; if (KS[k] && ts < KS[k]) continue; lay = KK[k]; st = 0; det = L_NOW }
          else if (h ~ /^t:/) { k = substr(h, 3) + 0; if (!inport(pr, port, B6P[k])) continue; if (B6S[k] == -1) { UNK++; UNKI[ip] = 1; continue }; if (ts < B6S[k] + 5 || ts >= B6E[k]) continue; lay = B6K[k]; st = B6S[k]; det = B6C[k] }
          else { k = h + 0; if (!inport(pr, port, BP[k])) continue; if (BS[k] == -1) { UNK++; UNKI[ip] = 1; continue }; if (ts < BS[k] + 5 || ts >= BE[k]) continue; lay = BK[k]; st = BS[k]; det = BC[k] }
          LN[lay]++; LI[lay, ip]++; if (!((lay, ip) in LSEEN)) { LSEEN[lay, ip] = 1; LU[lay]++ }
          if (!(lay in LF) || ts < LF[lay]) LF[lay] = ts; if (ts > LL[lay]) LL[lay] = ts
          if (!((lay, ip) in EX)) EX[lay, ip] = strftime("%d.%m %H:%M:%S", ts) " " site " " f[1] " " substr(rq, 1, 60) (pr == "U" ? " · UDP 443" : "") (st ? T_BAN strftime("%d.%m %H:%M", st) : "") " · " det
          TOT++; TIP[ip] = 1
          break } }                           # bir istek tek katmanda sayılır (ilk eşleşen)
    END {
        printf "\n" F_WIN "\n\n", LINES
        if (UNK) { nu = 0; for (i in UNKI) nu++
            printf F_UNK1 "\n", UNK, nu
            printf "%s\n\n", T_UNK2 }
        if (CDT) { printf F_CDN1 "\n", CDT
            for (k in CQ) { n = 0; for (j in CIP) { split(j, x, SUBSEP); if (x[1] == k) n++ }
                printf F_CDN2 "\n", k, CQ[k], n, (CDN[k] == "other" ? T_CDNO : CDN[k]) }
            printf "%s\n", T_CDN3
            printf "%s\n\n", T_CDN4 }
        if (!TOT) { print T_NONE; exit }
        nt = 0; for (i in TIP) nt++
        printf F_TOT "\n\n", TOT, nt
        for (lay in LN) { printf F_LAY "\n", lay, LN[lay], LU[lay], strftime("%d.%m %H:%M", LF[lay]), strftime("%d.%m %H:%M", LL[lay])
            c = 0; for (k in LI) { split(k, x, SUBSEP); if (x[1] != lay) continue; T[x[2]] = LI[k] }
            while (c < 6) { b = ""; bv = 0; for (ip in T) if (T[ip] > bv) { bv = T[ip]; b = ip }; if (b == "") break
                printf F_TOPIP "\n", b, bv, (b in GRAY ? T_GRAY : ""), EX[lay, b]; delete T[b]; c++ }
            for (ip in T) delete T[ip]; print "" } }'

# 5) etkisiz banlar: csf.deny'deki tek IP'lerden izin listesinde olanlar (CSF izni bandan önce uygular, ban işlemez)
echo; echo "$(tx "Banlı ama izin listesinde (bu banlar etkisiz):" "Banned but on the allow list (these bans have no effect):")"
# izin listesi 1. adımdaki tanımın kendisi (allow-list.sh "F" kayıtları: bütün portlara izin; kiralık liste ve ban korumasıyla ortak).
# Önce burada ayrı bir okuyucu vardı (yalnız csf.allow, izinli servisler ve bir düzey Include; GLOBAL_ALLOW, geçici izin, DYNDNS yok).
# İzinli servis kaydının adı raporda kalsın: servis dosyasındaki "csf_autogroup: service AD" yorumundan.
{ awk '{ a = $1; if (match($0, /csf_autogroup: service [A-Za-z0-9_-]+/)) print "N", a, substr($0, RSTART + 23, RLENGTH - 23) }' "$CSF_DIR/csf_autogroup.services.allow" 2>/dev/null
  ag_allow_entries | awk '$1 == "F" { print "F", $2 }'
  [ "$V6" = 1 ] && ag_allow_entries6 | awk '$1 == "F" { print "F", $2 }'          # IPv6 (V8b; yalnız kapı açıkken)
  echo "#--"; grep -oE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ' "$CSF_DIR/csf.deny" 2>/dev/null
  [ "$V6" = 1 ] && awk '{ t = $1 } index(t, ":") && !index(t, "|") && !index(t, "/") && t !~ /^#/ { print t }' "$CSF_DIR/csf.deny" 2>/dev/null; } | awk -v F_SUM="$(tx "  toplam: %d" "  total: %d")" "$A6_AWK"'
    function v4(x,  p) { split(x, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    !S && $1 == "N" { SV[$2] = $3; next }
    !S && $1 == "F" && index($2, ":") { a = $2; if (a6net(a) != "") { n6++; L6[n6] = A6LO; H6[n6] = A6HI; N6[n6] = (a in SV) ? SV[a] " (" a ")" : a }; next }
    !S { if ($0 == "#--") { S = 1; next }; a = $2; split(a, q, "/"); b = (q[2] == "" ? 32 : q[2] + 0); n++; L[n] = v4(q[1]); H[n] = L[n] + 2 ^ (32 - b) - 1
         N[n] = (a in SV) ? SV[a] " (" a ")" : a; next }
    index($1, ":") { v = a6hex($1); if (v == "") next; for (i = 1; i <= n6; i++) if ((L6[i] "") <= v && (H6[i] "") >= v) { c++; if (c <= 20) printf "  %-15s %s\n", a6text(v, ""), N6[i]; break }; next }
    { ip = $1; v = v4(ip); for (i = 1; i <= n; i++) if (v >= L[i] && v <= H[i]) { c++; if (c <= 20) printf "  %-15s %s\n", ip, N[i]; break } }
    END { printf F_SUM "\n", c + 0 }'

# 6) atlatma yolları: CSF'ten (LOCALINPUT) önce adres çeviren ya da kabul eden kurallar
echo; adim "$(tx "bitti" "done")"
echo "$(tx "CSF'ten önce çalışan çeviri/kabul kuralları (CSF banlarını atlatabilir):" "Translation/accept rules that run before CSF (they can bypass CSF bans):")"
iptables -t nat -S PREROUTING 2>/dev/null | grep -E 'DNAT|REDIRECT|-j [A-Za-z_]+' | grep -v '^-P' | sed 's/^/  nat  /'
iptables -t nat -S 2>/dev/null | grep -E -- '-j (DNAT|REDIRECT)' | grep -vE 'remote_proxy' | awk '{ print "  nat  " $0 }' | head -n 20
iptables -S INPUT 2>/dev/null | awk '/-j LOCALINPUT/ { exit } /^-A/ { print "  filter  " $0 }'
iptables -S 2>/dev/null | grep -- '-j ACCEPT' | grep -iE '^-A [^ ]*imunify[^ ]* ' | sed 's/^/  filter  /' | head -n 20   # adı imunify içeren her zincir (sabit ad değil; motorun imu_rules kuralı)
# IPv6 tablosunun aynı yolları (V8b; yalnız kapı açıkken): satırın başında "ip6"
if [ "$V6" = 1 ]; then
    ip6tables -t nat -S PREROUTING 2>/dev/null | grep -E 'DNAT|REDIRECT|-j [A-Za-z_]+' | grep -v '^-P' | sed 's/^/  ip6 nat  /'
    ip6tables -S INPUT 2>/dev/null | awk '/-j LOCALINPUT/ { exit } /^-A/ { print "  ip6 filter  " $0 }'
    ip6tables -S 2>/dev/null | grep -- '-j ACCEPT' | grep -iE '^-A [^ ]*imunify[^ ]* ' | sed 's/^/  ip6 filter  /' | head -n 20
fi
echo; echo "$(txf "Rapor: %s" "Report: %s" "$OUT")"
