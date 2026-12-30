#!/bin/bash
# CSF'in izin listesi — kiralık liste (cloud-ban.sh) ve ban koruması (ban-guard.sh) için ortak tanım. İkisinin kuralı da
# mangle PREROUTING'te, CSF'in izin zincirinden ÖNCE çalışır; CSF'in içeri aldığı adres orada da geçmeli.
#
#   F ADRES                 bütün portlara izin (csf.allow düz satırı, GLOBAL_ALLOW, DYNDNS, portsuz geçici izin, izinli servisler)
#   P tcp|udp ADRES PORT    yalnız o porta izin (gelişmiş satır tcp|in|d=22|s=…, portlu geçici izin); PORT "a:b" aralık
#
# Kaynaklar CSF'in yüklediklerinin aynısı (csf.pl, CSF 16.33): csf.allow ve Include ettikleri (5 düzey), csf.gallow,
# csf.tempdyn, csf.tempgdyn, süresi dolmamış csf.tempallow satırları; ayrıca eklentinin izinli servis dosyası.
# Gelişmiş satır CSF'in sırasıyla okunur (csf.pl linefilter): yön alanından sonraki ilk s= / d= alanı port, sonraki adres; ilk
# alan adresse ("tcp|in|s=IP") CSF satırı reddeder, burada da alınmaz. Gelen bağlantıya izin yalnız "d=PORT … s=ADRES" biçimi.
# Dışarı giden (out) ve kullanıcıya bağlı (u=/g=) satırlar gelen bağlantıyı ilgilendirmez; /8'den geniş kaynak izin değil
# port kuralıdır, alınmaz. Eklentinin "exception for" satırları da burada tek portluk izindir: banlı aralığın açık bırakılan
# servisleri yalnız o portlarda geçer.
ag_allow_includes() {   # DOSYA [DERİNLİK] → dosya ve Include ettikleri
    [ -r "$1" ] || return 0
    printf '%s\n' "$1"
    [ "${2:-0}" -lt 5 ] || return 0
    local f
    while IFS= read -r f; do ag_allow_includes "$f" $(( ${2:-0} + 1 )); done < <(awk '/^[[:space:]]*Include[[:space:]]/ { print $2 }' "$1")
}
ag_allow_files() {
    printf '%s\n' "$CSF_DIR/csf_autogroup.services.allow" "$CSF_VAR/csf.gallow" "$CSF_VAR/csf.tempdyn" "$CSF_VAR/csf.tempgdyn" "$CSF_VAR/csf.tempallow"
    ag_allow_includes "$CSF_DIR/csf.allow"
}
ag_allow_entries() {
    local f fs=()
    while IFS= read -r f; do [ -r "$f" ] && fs+=("$f"); done < <(ag_allow_files)
    [ ${#fs[@]} -gt 0 ] || return 0
    awk -v now="$(date +%s)" '
        function net(a,  n, p) {
            if (a !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) return ""
            n = split(a, p, "/"); if (n == 2 && p[2] + 0 < 8) return ""
            return a }
        function ports(pr, a, d,  n, x, i) {
            n = split(d, x, ",")
            for (i = 1; i <= n; i++) if (x[i] ~ /^[0-9]+([_:][0-9]+)?$/) { gsub(/_/, ":", x[i]); print "P", pr, a, x[i] } }
        FILENAME ~ /csf\.tempallow$/ {          # zaman|ip|port|yön|süre|not (port: "22,53;udp"; boşsa bütün portlar)
            n = split($0, t, "|"); if (n < 5 || t[4] !~ /in/ || now - t[1] >= t[5] + 0) next
            a = net(t[2]); if (a == "") next
            if (t[3] == "") { print "F", a; next }
            m = split(t[3], q, ","); for (i = 1; i <= m; i++) { split(q[i], r, ";"); ports(r[2] == "" ? "tcp" : r[2], a, r[1]) }
            next }
        { sub(/#.*/, ""); gsub(/^[ \t]+|[ \t]+$/, ""); if ($0 == "" || $1 == "Include") next
          if (index($1, "|") == 0) { a = net($1); if (a != "") print "F", a; next }
          n = split($1, f, "|"); pr = "tcp"; dir = "in"; pk = ""; pv = ""; ak = ""; av = ""; u = 0
          for (i = 1; i <= n; i++) {
              if (f[i] == "tcp" || f[i] == "udp") pr = f[i]
              else if (f[i] == "in" || f[i] == "out") dir = f[i]
              else if (f[i] ~ /^[ug]=/) u = 1
              else if (f[i] ~ /^[sd]=/) { if (pk == "") { pk = substr(f[i], 1, 1); pv = substr(f[i], 3) } else if (ak == "") { ak = substr(f[i], 1, 1); av = substr(f[i], 3) } } }
          if (u || dir != "in" || pk != "d" || ak != "s" || pv ~ /\./) next
          a = net(av); if (a == "") next
          ports(pr, a, pv) }' "${fs[@]}" | sort -u
}
ag_port_hit() {        # PORT ("a" ya da "a:b") LİSTE ("x,y:z,…") → 0: kesişiyor
    local lo="${1%%:*}" hi="${1##*:}" x a b
    for x in ${2//,/ }; do
        x="${x//_/:}"; a="${x%%:*}"; b="${x##*:}"
        [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ && "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || continue
        (( lo <= b && hi >= a )) && return 0
    done
    return 1
}
hits_pos() {            # mangle PREROUTING'te zincirin ekleneceği sıra: banlı blok sayacı (block-hits.sh) en başta kalır
    # XT_IPT=ip6tables (V8b, 1.19.23): IPv6 tablosunda sayacın IPv6 ikizi ag6_hits'e bakılır; verilmezse IPv4 (çağrı ve sonuç değişmedi)
    local ipt="${XT_IPT:-iptables}" s=ag_hits; [ "$ipt" = ip6tables ] && s=ag6_hits
    "$ipt" -t mangle -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | head -n 1 | grep -q -- "--match-set $s src\$" && echo 2 || echo 1
}
ag_jump_place() {       # ZİNCİR SIRA → mangle PREROUTING'te atlama önce SIRA'ya eklenir, sonra öteki kopyaları silinir: arada
    # zincirin devre dışı kaldığı an yok (önce silip sonra eklemek, her yeniden yerleştirmede kiralık liste / banlı paketi geçiriyordu)
    # XT_IPT (V8a): ip6tables verilirse IPv6 tablosunda; verilmezse iptables (IPv4 çağrıları değişmedi)
    local ch=$1 pos=$2 n ipt="${XT_IPT:-iptables}"
    "$ipt" -t mangle -I PREROUTING "$pos" ! -i lo -j "$ch" || return 1
    for n in $("$ipt" -t mangle -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | grep -n -- "-j $ch\$" | cut -d: -f1 | sort -rn); do
        [ "$n" = "$pos" ] || "$ipt" -t mangle -D PREROUTING "$n"
    done
    return 0
}
# ZİNCİRİN KURALLARI TEK İŞLEMDE DEĞİŞİR (1.17.16). Önce zincir boşaltılıp kurallar tek tek ekleniyordu (kural başına bir iptables
# çağrısı): boşaltma ile son DROP kuralı arasında zincir hiçbir şeyi kesmiyordu. Sunucuda ölçüldü (2026-12-16): kiralık liste / sağlayıcı
# kuralı altındaki iki adresin bütün istekleri, liste yenilemesinde kuralların yeniden kurulduğu saniyelerde geçmişti. Şimdi kurallar
# kuyruğa yazılır (ag_rule), sonda tek "iptables-restore --noflush" ile yüklenir: dosyada adı geçen zincir boşaltılıp yeni kurallarıyla
# AYNI işlemde yerine konur, tablonun kalanına dokunulmaz. iptables-restore, kullanılan iptables'ın YANINDAKİ dosyadır (aynı arka uç:
# nft / legacy; taklit iptables'lı testte gerçek tabloya yazılmaz). Yoksa ya da yükleme reddedilirse eski yol: boşalt, tek tek ekle.
ag_chain_new() { AGC_L=(); AGC_M=(); }
ag_rule() {             # [!] ZİNCİR KURAL… → kuyruğa; "!" zorunlu kural (yedek yolda eklenemezse yükleme başarısız sayılır)
    local IFS=$' \t\n' m=0; [ "$1" = '!' ] && { m=1; shift; }
    local c=$1; shift; AGC_L+=("-A $c $*"); AGC_M+=("$m")
}
ag_chain_load() {       # ZİNCİR… → 0 yüklendi · 1 zorunlu kural eklenemedi (zincir eksik kalmış olabilir) · 3 bazı kurallar eklenemedi
    # XT_IPT (V8a): ip6tables verilirse IPv6 tablosuna, ip6tables'ın yanındaki ip6tables-restore ile; verilmezse iptables (IPv4 aynı)
    local IFS=$' \t\n' c i rc=0 ipr ipt="${XT_IPT:-iptables}"
    ipr="$(command -v "$ipt" 2>/dev/null)"; ipr="${ipr%/*}/$ipt-restore"
    if [ -x "$ipr" ]; then
        { echo '*mangle'; for c in "$@"; do echo ":$c - [0:0]"; done
          [ "${#AGC_L[@]}" -gt 0 ] && printf '%s\n' "${AGC_L[@]}"; echo COMMIT; } | "$ipr" --noflush 2>/dev/null && return 0
    fi
    for c in "$@"; do "$ipt" -t mangle -N "$c" 2>/dev/null; "$ipt" -t mangle -F "$c" || return 1; done
    for i in "${!AGC_L[@]}"; do
        # shellcheck disable=SC2086
        "$ipt" -t mangle ${AGC_L[$i]} || { [ "${AGC_M[$i]}" = 1 ] && return 1; rc=3; }
    done
    return $rc
}
ag_allow_cc() {         # → CC_ALLOW kodları (büyük harf, boşlukla): csf.conf'tan
    sed -n 's/^CC_ALLOW *= *"\([^"]*\)".*/\1/p' "$CSF_DIR/csf.conf" 2>/dev/null | head -n 1 | tr ',' ' ' | tr '[:lower:]' '[:upper:]'
}
ag_allow_sets() {       # → CSF'in CC_ALLOW için kurduğu kümeler (cc_<kod>; yüklü olanlar). CSF bunları LOCALINPUT'un en başında kabul
    # eder (csf.pl: -I LOCALINPUT -j CC_ALLOW, "-m set --match-set cc_$cc src -j ACCEPT"; ölçüldü 2026-11-10): mangle'daki kural
    # (kiralık liste, ban koruması) CSF'ten önce çalıştığı için bu adresleri de geçirmeli. Önce bilinmiyordu: CSF'in izin verdiği
    # ülkeden / sağlayıcıdan gelen trafik kiralık listede ya da port banında düşüyordu
    local c
    for c in $(ag_allow_cc); do ipset list -n "cc_${c,,}" >/dev/null 2>&1 && echo "cc_${c,,}"; done
}
ag_allow_sum() {        # izin kaynaklarının imzası (değişince kurallar yeniden kurulur)
    # IPv6 kapısı açıkken (V8a) kapının kendisi ve sunucunun IPv6 adresleri de imzada: kapı açılınca / kapanınca ya da sunucunun adresi
    # değişince kural yeniden kurulur. Kapı kapalıyken imza eskisiyle aynı (satır eklenmez)
    local f
    { while IFS= read -r f; do [ -r "$f" ] && cat "$f"; done < <(ag_allow_files); echo "CC_ALLOW $(ag_allow_cc)"
      ag_v6_gate && echo "V6 $(ag_self6 | tr '\n' ' ')"; } | cksum | cut -d' ' -f1
}
# ── IPv6 (V8a, 1.19.14) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
# Araçlar motoru çağırmaz: IPv6 adres katmanının awk ikizi burada. a6hex / a6span motorun AWK_A6'sındakiyle HARFİ HARFİNE aynı (bekçi
# tests/tek-kaynak "araçların IPv6 adres katmanı"); a6text motorun ip6_text kuralı (RFC 5952: baştaki sıfırlar atılır, en uzun sıfır dizisi
# — en az iki grup, eşitlikte ilki — "::" olur), /128 yazılmaz. Adres 32 haneli küçük harf onaltılık dizgi; karşılaştırma DİZGİ olarak
A6_AWK='
function a6hex(s,   i, t, g, k, nl, nr, m, o, L, R, P) {
    s = tolower(s); if (s !~ /^[0-9a-f:.]+$/ || index(s, ":") == 0) return ""
    if (index(s, ".")) {
        t = s; sub(/^.*:/, "", t); if (split(t, P, ".") != 4) return ""
        for (i = 1; i <= 4; i++) if (P[i] !~ /^[0-9]+$/ || length(P[i]) > 3 || P[i] + 0 > 255) return ""
        sub(/[0-9.]+$/, "", s); s = s sprintf("%x:%x", P[1] * 256 + P[2], P[3] * 256 + P[4])
    }
    if (s ~ /:::/) return ""
    k = s; if (gsub(/::/, "", k) > 1) return ""
    i = index(s, "::")
    if (i) {
        t = substr(s, 1, i - 1); g = substr(s, i + 2)
        if (t ~ /^:/ || t ~ /:$/ || g ~ /^:/ || g ~ /:$/) return ""
        nl = (t == "" ? 0 : split(t, L, ":")); nr = (g == "" ? 0 : split(g, R, ":")); m = 8 - nl - nr; if (m < 1) return ""
    } else {
        if (s ~ /^:/ || s ~ /:$/) return ""
        nl = split(s, L, ":"); nr = 0; m = 0; if (nl != 8) return ""
    }
    o = ""
    for (i = 1; i <= nl; i++) { if (L[i] !~ /^[0-9a-f]+$/ || length(L[i]) > 4) return ""; o = o substr("0000" L[i], length(L[i]) + 1) }
    for (i = 1; i <= m; i++) o = o "0000"
    for (i = 1; i <= nr; i++) { if (R[i] !~ /^[0-9a-f]+$/ || length(R[i]) > 4) return ""; o = o substr("0000" R[i], length(R[i]) + 1) }
    return o
}
function a6span(h, b,   f, p, v, d, lo, hi) {
    f = int(b / 4); p = b % 4; lo = substr(h, 1, f); hi = lo
    if (p) { d = 2 ^ (4 - p); v = int((index("0123456789abcdef", substr(h, f + 1, 1)) - 1) / d) * d
        lo = lo substr("0123456789abcdef", v + 1, 1); hi = hi substr("0123456789abcdef", v + d, 1) }
    while (length(lo) < 32) { lo = lo "0"; hi = hi "f" }
    A6LO = lo; A6HI = hi
}
function a6text(h, b,   i, g, o, bs, bl, cs, cl, G) {
    bs = -1; bl = 0; cs = -1
    for (i = 0; i < 8; i++) { g = substr(h, i * 4 + 1, 4); sub(/^0+/, "", g); if (g == "") g = "0"; G[i] = g
        if (g == "0") { if (cs < 0) cs = i; cl = i - cs + 1; if (cl > bl) { bs = cs; bl = cl } } else cs = -1 }
    if (bl < 2) bs = -1
    o = ""
    for (i = 0; i < 8; i++) {
        if (i == bs) { o = o "::"; i = bs + bl - 1; continue }
        if (o != "" && o !~ /::$/) o = o ":"; o = o G[i] }
    return o (b != "" && b + 0 < 128 ? "/" b : "")
}
function a6net(s,   x, b) {      # "adres[/n]" → A6LO / A6HI / A6B ve dönüş = ağ adresiyle tek yazım; geçersizse ""
    b = 128; x = index(s, "/")
    if (x) { b = substr(s, x + 1); s = substr(s, 1, x - 1); if (b !~ /^[0-9]+$/ || b + 0 < 1 || b + 0 > 128) return ""; b += 0 }
    s = a6hex(s); if (s == "") return ""
    a6span(s, b); A6B = b; return a6text(A6LO, b)
}'
# IPv6 KAPISI — araçların TEK tanımı; motorun v6_gate'iyle aynı ölçüt: CSF'te IPV6 = "1" VE sunucunun genel kapsamlı IPv6 adresi var; ayrıca
# ip6tables bulunmalı (kural onunla kurulur). Kapı kapalıyken IPv6 kümesi / zinciri kurulmaz, varsa kaldırılır; IPv4 kuralı değişmez.
# csf.conf'un okunuşu motorun conf_val kuralıyla (son satır geçerli; boşluk, tırnak, CR atılır). Süreçte bir kez (V6G_T)
ag_v6_gate() {
    if [ -z "${V6G_T:-}" ]; then
        local v
        v=$(LC_ALL=C awk '{ sub(/\r$/, "") } match($0, /^[ \t]*IPV6[ \t]*=/) { r = substr($0, RLENGTH + 1); gsub(/[ \t\r\f\v"]/, "", r) } END { print r }' "$CSF_DIR/csf.conf" 2>/dev/null)
        V6G_T=0
        [ "$v" = 1 ] && command -v ip6tables >/dev/null 2>&1 && ip -6 -o addr show 2>/dev/null | grep -q ' scope global' && V6G_T=1
    fi
    [ "$V6G_T" = 1 ]
}
ag_self6() {            # → sunucunun IPv6 adresleri (her kapsam, tek yazımla, satır başına bir); kümede nomatch
    ip -6 -o addr show 2>/dev/null | awk '{ print $4 }' | LC_ALL=C awk "$A6_AWK"'{ sub(/\/.*/, ""); x = a6net($0); if (x != "") print x }' | LC_ALL=C sort -u
}
# İzin listesinin IPv6 kayıtları: ag_allow_entries'in kuralıyla aynı kaynaklar ve satır biçimleri (ölçüldü 2026-12-20, CSF 16.33: csf.allow düz
# satır "2001:db8::1", gelişmiş "tcp|in|d=22|s=2001:db8:a::1", csf.tempallow "zaman|adres||inout|300|not"). Adres tek yazımla, aralık ağ
# adresiyle; /16'dan geniş kaynak izin değil port kuralıdır (IPv4'teki /8 sınırının karşılığı), alınmaz
ag_allow_entries6() {
    local f fs=()
    while IFS= read -r f; do [ -r "$f" ] && fs+=("$f"); done < <(ag_allow_files)
    [ ${#fs[@]} -gt 0 ] || return 0
    LC_ALL=C awk -v now="$(date +%s)" "$A6_AWK"'
        function net(a,  x) {
            if (index(a, ":") == 0) return ""
            x = a6net(a); if (x == "" || A6B < 16) return ""
            return x }
        function ports(pr, a, d,  n, x, i) {
            n = split(d, x, ",")
            for (i = 1; i <= n; i++) if (x[i] ~ /^[0-9]+([_:][0-9]+)?$/) { gsub(/_/, ":", x[i]); print "P", pr, a, x[i] } }
        FILENAME ~ /csf\.tempallow$/ {
            n = split($0, t, "|"); if (n < 5 || t[4] !~ /in/ || now - t[1] >= t[5] + 0) next
            a = net(t[2]); if (a == "") next
            if (t[3] == "") { print "F", a; next }
            m = split(t[3], q, ","); for (i = 1; i <= m; i++) { split(q[i], r, ";"); ports(r[2] == "" ? "tcp" : r[2], a, r[1]) }
            next }
        { sub(/#.*/, ""); gsub(/^[ \t]+|[ \t]+$/, ""); if ($0 == "" || $1 == "Include") next
          if (index($1, "|") == 0) { a = net($1); if (a != "") print "F", a; next }
          n = split($1, f, "|"); pr = "tcp"; dir = "in"; pk = ""; pv = ""; ak = ""; av = ""; u = 0
          for (i = 1; i <= n; i++) {
              if (f[i] == "tcp" || f[i] == "udp") pr = f[i]
              else if (f[i] == "in" || f[i] == "out") dir = f[i]
              else if (f[i] ~ /^[ug]=/) u = 1
              else if (f[i] ~ /^[sd]=/) { if (pk == "") { pk = substr(f[i], 1, 1); pv = substr(f[i], 3) } else if (ak == "") { ak = substr(f[i], 1, 1); av = substr(f[i], 3) } } }
          if (u || dir != "in" || pk != "d" || ak != "s" || pv ~ /[.:]/) next
          a = net(av); if (a == "") next
          ports(pr, a, pv) }' "${fs[@]}" | LC_ALL=C sort -u
}
ag_allow_sets6() {      # → CSF'in CC_ALLOW için kurduğu IPv6 kümeleri (cc_6_<kod>; yalnız yüklü olanlar: csf IPv6 ülke kümesini CC6_LOOKUPS
    # açıkken kurar, csf 2315 / 2619). IPv4'teki ag_allow_sets'in ikizi
    local c
    for c in $(ag_allow_cc); do ipset list -n "cc_6_${c,,}" >/dev/null 2>&1 && echo "cc_6_${c,,}"; done
}
