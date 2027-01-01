#!/bin/bash
# Liste indirme kitaplığı — TEK KAYNAK (1.15.134). Kiralık listeler (cloud-ban.sh) ve izinli servisler (services-allow.sh) bu
# dosyayı okur. Önce ikisinde ayrı kopyalar vardı: services-allow.sh işlevleri cloud-ban.sh'ın metninden awk ile kesip eval
# ediyordu, IPv4 ayıklayıcı iki ayrı sınırla iki kez yazılmıştı ve "liste gerçekten küçüldü" kuralı yalnız izinli serviste vardı
# (gerçekten küçülen bir kiralık liste hiç güncellenmiyor, her turda "beklenenden az" hatası veriyordu).
# Kullanan araç önce UA (ve isterse BUA: tam tarayıcı kimliği) tanımlar.
type tx >/dev/null 2>&1 || . "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/args-lib.sh"   # tx / txf (araç args-lib'i zaten okumuşsa atlanır)

# IPv4 adres ve aralıkları; EN GENİŞ ÖNEK'ten geniş aralık ve geçersiz sekizli alınmaz (bozuk bir liste her şeyi açmasın / kapatmasın).
# IPV4_WIDE_F verilmişse sınırdan geniş olduğu için alınmayan farklı aralık sayısı oraya yazılır (1.16.45): araç durum dosyasına koyar,
# panel kaynağın kutusunda söyler. Önce bu aralıklar sessizce düşüyordu
ipv4_list() {     # [EN GENİŞ ÖNEK, varsayılan 16] — kiralık listeler 10, izinli servisler 16 (Microsoft 365 12)
    local mn="${1:-16}"
    grep -oE '(^|[^0-9.])[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' |
        awk -F'[./]' -v mn="$mn" -v wf="${IPV4_WIDE_F:-}" '{ ok = 1; for (i = 1; i <= 4; i++) if ($i > 255) ok = 0; if (NF == 5 && $5 > 32) ok = 0
            if (ok && NF == 5 && $5 < mn) { ok = 0; if (!($0 in WS)) { WS[$0] = 1; w++ } }
            if (ok) print } END { if (wf != "") print w + 0 > wf }' | sort -u
}
# IPv6 öneklerinin ikizi (V8a, 1.19.14): metindeki IPv6 adres ve önekleri (en az iki ":"), kısaltılmış ya da tam yazım; ağ adresine
# indirilir, tek yazıma (RFC 5952) çevrilir, sıralı ve tekil. EN GENİŞ ÖNEK'ten geniş önek alınmaz; IPV6_WIDE_F verilmişse sayısı oraya
# yazılır (ipv4_list'in kuralı). Geçersiz yazım (saat "12:34:56", MAC adresi) a6hex'ten geçmez
type ag_v6_gate >/dev/null 2>&1 || . "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/allow-list.sh"   # A6_AWK (adres katmanı), ag_v6_gate
ipv6_list() {     # [EN GENİŞ ÖNEK, varsayılan 32]
    local mn="${1:-32}"
    grep -oE '[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(/[0-9]{1,3})?' | LC_ALL=C awk -v mn="$mn" -v wf="${IPV6_WIDE_F:-}" "$A6_AWK"'
        { x = a6net($0); if (x == "") next
          # yayımlanmış listede anlamı olmayan adresler: ilk 80 bit sıfır (::, ::1, IPv4 eşlemeli ::ffff:a.b.c.d — CSF onu IPv4 olarak
          # banlar, ölçüldü 2026-12-22), bağlantı yerel fe80::/10, çoklu yayın ff00::/8 (ölçüldü: "fe80::1%eth0" yazımından "fe80::1" çıkıyordu)
          if (A6LO ~ /^00000000000000000000/ || A6LO ~ /^fe[89ab]/ || A6LO ~ /^ff/) next
          if (A6B < mn) { if (!(x in WS)) { WS[x] = 1; w++ }; next }
          print x }
        END { if (wf != "") print w + 0 > wf }' | LC_ALL=C sort -u
}
link_re() {      # DESEN (harf, rakam, . _ ~ / : - ve * her şey) → REPLY = bağlantıyı bulan genişletilmiş düzenli ifade: https:// ile başlar, desendeki
    # metin harfi harfine aranır, * tırnak, boşluk ve köşeli ayraç dışında her şey
    local d="$1" r="" c i
    [[ "$d" =~ ^[A-Za-z0-9._~/*:-]+$ ]] || { REPLY='^$'; return 1; }
    for (( i = 0; i < ${#d}; i++ )); do c="${d:i:1}"
        case "$c" in '*') r+="[^\"'<>[:space:]]*" ;; [A-Za-z0-9]) r+="$c" ;; *) r+="[$c]" ;; esac
    done
    REPLY="https://([^\"'<>[:space:]]*)?$r"
}
page_link() {    # SAYFA DESEN → REPLY = sayfada desene uyan ilk bağlantı. Sayfadaki mutlak https adresleri ve href / src değerleri
    # okunur; göreli bağlantı ("/yol", "//alan/yol") sayfanın alanıyla tamamlanır (Cloudflare'ın ips sayfası "/ips-v4/#" yazıyor,
    # Microsoft'unki mutlak adres; ikisi de ölçüldü 2026-11-05). Kiralık listeler ve izinli servisler ortak kullanır.
    local re o pg ua="${BUA:-$UA}"
    link_re "$2" || return 1; re="$REPLY"; o=$(printf '%s' "$1" | grep -oE '^https://[^/]+')
    pg=$(curl -fsSL --max-time 30 -A "$ua" -H 'Accept: text/html,application/xhtml+xml' -H 'Accept-Language: en-US,en;q=0.9' "$1" 2>/dev/null) || return 1
    REPLY=$( { printf '%s\n' "$pg" | grep -oE 'https://[^"'\''<>[:space:]]+'
               printf '%s\n' "$pg" | grep -oE '(href|src)=["'\''][^"'\''<>[:space:]]+' | sed -E 's/^(href|src)=.//' |
                   awk -v o="$o" '/^\/\// { print "https:" $0; next } /^\// { print o $0 }'
             } | grep -oE "$re" | head -n 1)
    [[ "$REPLY" == https://* ]]
}
fetch_to() {     # DOSYA ADRES SÜRE UA → 0 = liste TAMAMEN indi (DOSYA'da); değilse FETCH_ERR sebebi, DOSYA boş. Kiralık listeler ve
    # izinli servisler ortak kullanır (services-allow.sh bu işlevi buradan alır). Önce "curl | ayrıştırıcı" boru hattıydı: curl'ün çıkış
    # kodu görülmüyordu, süre aşımında ya da bağlantı koptuğunda o ana kadar gelen parça ayrıştırılıp — önceki listenin yarısından
    # büyükse — eksik liste olarak kabul ediliyordu. Şimdi: curl sıfırdan farklı çıkarsa (HTTP hatası, süre aşımı, eksik aktarım,
    # bağlantı kopması) indirme yok sayılır; içerik JSON ise baştan sona ayrıştırılabilmeli (yarım JSON ayrıştırılamaz).
    # FETCH_CODE: durum dosyasının hata alanına giden kısa kod (panel, bildirim ve günlük sebebi buradan söyler; yalnız [a-z0-9:]).
    # HTTP kodu -w ile: -f hatasında da yazılır (ölçüldü curl 7.76: 403 → rc 22 kod 403; süre aşımı 28 / DNS 6 → kod 000)
    # FETCH_HDR (isteğe bağlı): cevap başlıklarının yazılacağı dosya — kaynağın Last-Modified tarihi için (ASN verisi; ölçüldü curl 7.76:
    # https ve file:// ikisinde de "Last-Modified:" satırı gelir, yönlendirmede her cevabın başlığı sırayla yazılır)
    # FETCH_MAX (isteğe bağlı): en çok bayt (curl --max-filesize; aşılırsa çıkış 63 → "curl:63") — adresi kullanıcının yazdığı kaynaklar için
    local f="$1" rc code; local -a hx=(); [ -n "${FETCH_HDR:-}" ] && hx=(-D "$FETCH_HDR"); [ -n "${FETCH_MAX:-}" ] && hx+=(--max-filesize "$FETCH_MAX")
    FETCH_ERR=""; FETCH_CODE=""
    code=$(curl -fsSL --max-time "$3" -A "$4" ${hx[@]+"${hx[@]}"} -o "$f" -w '%{http_code}' "$2" 2>/dev/null); rc=$?
    if [ "$rc" != 0 ]; then
        code="${code//[^0-9]/}"
        case "$rc" in
            22) FETCH_ERR="HTTP ${code:-$(tx "hatası" "error")}"; FETCH_CODE="http:${code:-0}" ;;
            28) FETCH_ERR="$(txf "süre aşımı (%s sn)" "timed out (%s s)" "$3")"; FETCH_CODE="timeout:$3" ;;
            18) FETCH_ERR="$(tx "eksik aktarım" "incomplete transfer")"; FETCH_CODE="partial" ;;
            6)  FETCH_ERR="$(tx "adres çözülemedi (DNS)" "address could not be resolved (DNS)")"; FETCH_CODE="dns" ;;
            7)  FETCH_ERR="$(tx "bağlanılamadı" "could not connect")"; FETCH_CODE="conn" ;;
            35|51|58|59|60|77|80|83|90|91) FETCH_ERR="$(txf "TLS / sertifika hatası (curl %s)" "TLS / certificate error (curl %s)" "$rc")"; FETCH_CODE="tls:$rc" ;;
            *)  FETCH_ERR="$(txf "curl çıkış kodu %s" "curl exit code %s" "$rc")"; FETCH_CODE="curl:$rc" ;;
        esac
        : > "$f"; return 1
    fi
    if [ "$(head -c 4096 "$f" | tr -d ' \t\r\n' | head -c 1)" = "{" ] || [ "$(head -c 4096 "$f" | tr -d ' \t\r\n' | head -c 1)" = "[" ]; then
        perl -MJSON::PP -e 'local $/; my $s = <STDIN>; JSON::PP->new->decode($s); exit 0' 2>/dev/null < "$f" ||
            { FETCH_ERR="$(tx "yarım ya da bozuk JSON" "incomplete or malformed JSON")"; FETCH_CODE="badjson"; : > "$f"; return 1; }
    fi
    return 0
}
# Yeni liste kabul edilsin mi: boş liste ve öncekinin yarısından küçük liste kabul edilmez (yarıda kalmış ya da bozuk indirme
# önceki iyi listeyi silmesin); ama aynı küçük sayı ÜST ÜSTE 3 KEZ gelirse kaynak gerçekten küçülmüştür, kabul edilir.
# KAYNAK TANIMI (H50, 1.19.25): verilmişse (aracın kaynak satırı "ad|adres|süzgeç|desen") özeti DİZİN/AD.src'de tutulur; tanım son kabulden
# beri DEĞİŞTİYSE (yönetici adresi ya da süzgeci değiştirdi) küçülme ilk seferde kabul edilir. Ölçüldü (asn\h50-olc-11924.out): önce
# bilerek küçük listeye çevrilen kaynak iki kez reddediliyordu (izinli serviste araç yalnız ayar değişince ve günlük yenilemede çalışır — svc_enforce: yani günlerce). Özet dosyası yoksa
# (önceki sürüm) tanım değişmemiş sayılır. Boş liste tanım değişse de kabul edilmez.
# DİZİN AD YENİ ÖNCEKİ [YAZMA: 1 = sayaç / özet dosyasına yaz] [KAYNAK TANIMI] → 0 kabul, 1 ret (FETCH_CODE boşsa sebebi "empty" / "noflt" /
# "shrink:Y:Ö" çağıran koyar). Sayaç DİZİN/AD.shrink ("sayı|kaç kez").
list_accept() {
    local d="$1" nm="$2" n="$3" prev="$4" wr="${5:-1}" def="${6:-}" shr sc sn ds="" os=""
    shr="$d/$nm.shrink"
    if [ -n "$def" ]; then ds=$(printf '%s' "$def" | cksum | cut -d' ' -f1); os=$(cat "$d/$nm.src" 2>/dev/null); fi
    if [ "$n" -gt 0 ] && [ "$prev" -gt 0 ] && [ "$n" -lt $(( prev / 2 )) ] && { [ -z "$os" ] || [ "$os" = "$ds" ]; }; then
        sc=$(cut -d'|' -f2 "$shr" 2>/dev/null); sn=$(cut -d'|' -f1 "$shr" 2>/dev/null)
        if [ "$sn" = "$n" ]; then sc=$(( ${sc:-0} + 1 )); else sc=1; fi
        [ "$wr" = 1 ] && printf '%s|%s\n' "$n" "$sc" > "$shr"
        [ "$sc" -ge 3 ] || return 1
    else
        rm -f "$shr" 2>/dev/null
        [ "$n" -gt 0 ] || return 1
    fi
    [ -n "$ds" ] && [ "$wr" = 1 ] && [ "$os" != "$ds" ] && { printf '%s\n' "$ds" > "$d/$nm.src.tmp.$$" && mv -f "$d/$nm.src.tmp.$$" "$d/$nm.src" || rm -f "$d/$nm.src.tmp.$$"; }
    return 0
}
# Kaynağın kabul kararı — iki araçta tek işlev (1.19.15). IPv4 listesi list_accept'in kuralıyla; IPv4'ü boş kaynak (önceki IPv4 listesi de
# yokken ve indirme hatasız) YALNIZ IPv6 YAYIMLIYORSA IPv6 listesi aynı kuralla kabul edilir: boş değil, öncekinin yarısından küçük değil
# (aynı küçük sayı üst üste 3 kez gelirse kabul; sayaç DİZİN/AD.6.shrink). Önce böyle bir kaynak "empty" diye reddediliyordu (IPv6 listesi
# IPv4'ün kabulüne bağlıydı). IPv4'ü olan kaynakta karar list_accept'inkiyle birebir aynı.
# DİZİN AD N ÖNCEKİ YENİ_IPv6_LİSTESİ ÖNCEKİ_IPv6_DOSYASI [YAZMA] [KAYNAK TANIMI] → 0 kabul, 1 ret (IPv6 listesi küçüldüyse FETCH_CODE "shrink:Y:Ö")
list_accept46() {
    local d="$1" nm="$2" n="$3" prev="$4" wr="${7:-1}" def="${8:-}" n6 p6=0
    list_accept "$d" "$nm" "$n" "$prev" "$wr" "$def" && return 0
    [ "$n" = 0 ] && [ "$prev" = 0 ] && [ -z "$FETCH_CODE" ] || return 1
    n6=$(printf '%s' "$5" | grep -c .); [ -s "$6" ] && p6=$(grep -c . "$6")
    list_accept "$d" "$nm.6" "$n6" "$p6" "$wr" "$def" && return 0
    [ "$n6" -gt 0 ] && FETCH_CODE="shrink:$n6:$p6"
    return 1
}
