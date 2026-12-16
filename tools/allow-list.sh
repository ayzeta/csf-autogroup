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
    iptables -t mangle -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | head -n 1 | grep -q -- '--match-set ag_hits src$' && echo 2 || echo 1
}
ag_jump_place() {       # ZİNCİR SIRA → mangle PREROUTING'te atlama önce SIRA'ya eklenir, sonra öteki kopyaları silinir: arada
    # zincirin devre dışı kaldığı an yok (önce silip sonra eklemek, her yeniden yerleştirmede kiralık liste / banlı paketi geçiriyordu)
    local ch=$1 pos=$2 n
    iptables -t mangle -I PREROUTING "$pos" ! -i lo -j "$ch" || return 1
    for n in $(iptables -t mangle -S PREROUTING 2>/dev/null | grep -- '^-A PREROUTING ' | sed 's/[[:space:]]*$//' | grep -n -- "-j $ch\$" | cut -d: -f1 | sort -rn); do
        [ "$n" = "$pos" ] || iptables -t mangle -D PREROUTING "$n"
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
    local IFS=$' \t\n' c i rc=0 ipr
    ipr="$(command -v iptables 2>/dev/null)"; ipr="${ipr%/*}/iptables-restore"
    if [ -x "$ipr" ]; then
        { echo '*mangle'; for c in "$@"; do echo ":$c - [0:0]"; done
          [ "${#AGC_L[@]}" -gt 0 ] && printf '%s\n' "${AGC_L[@]}"; echo COMMIT; } | "$ipr" --noflush 2>/dev/null && return 0
    fi
    for c in "$@"; do iptables -t mangle -N "$c" 2>/dev/null; iptables -t mangle -F "$c" || return 1; done
    for i in "${!AGC_L[@]}"; do
        # shellcheck disable=SC2086
        iptables -t mangle ${AGC_L[$i]} || { [ "${AGC_M[$i]}" = 1 ] && return 1; rc=3; }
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
    local f
    { while IFS= read -r f; do [ -r "$f" ] && cat "$f"; done < <(ag_allow_files); echo "CC_ALLOW $(ag_allow_cc)"; } | cksum | cut -d' ' -f1
}
