#!/bin/bash
# CSF Auto-Group — AĞ VERİSİ: "bu adres kimin, hangi aralıkta duyuruluyor, hangi kurumdan ne zaman tahsis edilmiş" sorularının YEREL
# kaynağı. Üç dosya indirilir, doğrulanır ve aranabilir dizine çevrilir (arama: tools/net-lookup.pl, dizinde ikili arama):
#   ris    RIPE RIS dökümü (kaynak AS <sekme> önek <sekme> gören eş) → ris.idx     adres → AS + duyurulan aralık
#   ris6   aynı dökümün IPv6'sı → ris6.idx   (sağlayıcı listelerinin IPv6 ikizi: tools/asn-cidr.pl; adres araması yok)
#   nro    NRO birleşik tahsis dosyası (kurum|ülke|ipv4|başlangıç|adet|tarih|durum) → nro.idx   adres → kayıt kurumu, ülke, tahsis tarihi
#   names  RIPE asn.txt ("ASN AD, ÜLKE") → names.idx                               AS → ad
#   net-data.sh --fetch [ris|ris6|nro|names]…   indir, doğrula, dizini kur, yerine koy (ad verilmezse NET_FILES'takiler)
#   net-data.sh --show                     durum satırlarını okunur yaz
# DIŞ VERİ KAYNAĞI STANDARDI (1.18.0): indirme tek işlevden (fetch-lib.sh fetch_to); doğrulama dört basamak — aktarım (curl), bütünlük
# (gzip -t / başlıktaki kayıt sayısı), biçim (ilk satırlar), büyüklük (alt sınır + list_accept küçülme koruması); biri düşerse eldeki
# dizin DEĞİŞMEZ; yerine koyma aynı dizinde ad.tmp.$$ + mv; durum kaynak başına bir satır:
#   "ad|kayıt|son başarılı|hata kodu|ilk hata anı|kaynağın dosyayı son değiştirdiği an"   (DIR/status; hata yokken 4. alan boş, 5. alan 0)
# Dizin kurucu awk + sort (bellekte tablo yok); satırlar sabit genişlikte, anahtar onaltılık ve DİZGİ olarak karşılaştırılır
# ("7e28000010" gibi bir anahtarı awk sayı sanar: iki ayrı kayıt birleşiyordu — ölçüldü 2026-12-16).
# Ölçüldü (2026-12-16): ris 5,7 MB / 1,27 milyon satır / dizin 54 MB / kurma ~32 sn; nro 57 MB / 272.690 ipv4 kaydı / dizin 11 MB /
# ~12 sn; names 6,3 MB / 123.595 satır. Çıkış: 0 hepsi tamam, 1 en az biri alınamadı, 2 kullanım, 3 araç / dizin yok.
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
USG="$(tx "kullanım: $0 --fetch [ris|ris6|nro|names]… | --show" "usage: $0 --fetch [ris|ris6|nro|names]… | --show")"
ag_args "$USG" '--fetch|--show' "$@"
DIR="${DIR:-$(dirname "$(ag_path SAYAC_FILE)")/net}"
NET_RIS_URL="${NET_RIS_URL:-https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz}"
NET_RIS6_URL="${NET_RIS6_URL:-https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz}"
NET_NRO_URL="${NET_NRO_URL:-https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats}"
NET_NAMES_URL="${NET_NAMES_URL:-https://ftp.ripe.net/ripe/asnames/asn.txt}"
NET_FILES="${NET_FILES:-ris,ris6,nro,names}"
NET_RIS_PEERS="${NET_RIS_PEERS:-10}"; [[ "$NET_RIS_PEERS" =~ ^[0-9]+$ ]] || NET_RIS_PEERS=10    # önek en az bu kadar eşte görülmeli
NET_MIN_RIS="${NET_MIN_RIS:-500000}"; NET_MIN_RIS6="${NET_MIN_RIS6:-100000}"; NET_MIN_NRO="${NET_MIN_NRO:-100000}"; NET_MIN_NAMES="${NET_MIN_NAMES:-50000}"   # testte küçültülür
LOG_FILE="${LOG_FILE:-$(ag_path LOG_FILE)}"
SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
UA="Mozilla/5.0 (compatible; csf-autogroup net-data)"
. "$SELF_DIR/fetch-lib.sh" || exit 1
ST="$DIR/status"
RIS_W=48; RIS6_W=88; NRO_W=40; NAMES_W=96          # dizin satır genişlikleri (satır sonu dahil); net-lookup.pl aynı sayıları kullanır
log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "net-data: $1" >> "$LOG_FILE" 2>/dev/null; }
[ $# -gt 0 ] || { printf '%s\n' "$USG" >&2; exit 2; }

st_get() { awk -F'|' -v k="$1" -v f="$2" '$1 == k { print $f; exit }' "$ST" 2>/dev/null; }      # AD ALAN → durum satırının alanı
st_put() {       # AD KAYIT ZAMAN HATA İLKHATA KAYNAKTARİHİ → durum satırı yenilenir (öteki satırlar aynen)
    { [ -r "$ST" ] && awk -F'|' -v k="$1" '$1 != k' "$ST"; printf '%s|%s|%s|%s|%s|%s\n' "$@"; } > "$ST.tmp.$$" 2>/dev/null && mv -f "$ST.tmp.$$" "$ST"
}
if [ "$1" = --show ]; then
    [ -r "$ST" ] || { txf "henüz yok: %s\n" "not there yet: %s\n" "$ST"; exit 0; }
    awk -F'|' -v l1="$(tx "kayıt" "records")" -v l2="$(tx "indirildi" "downloaded")" -v l3="$(tx "hata" "error")" -v l4="$(tx "kaynakta son değişme" "last changed at the source")" \
        '{ printf "%-6s %s %s · %s %s%s%s\n", $1, $2, l1, l2, ($3 > 0 ? strftime("%Y-%m-%d %H:%M", $3) : "-"), ($6 > 0 ? " · " l4 " " strftime("%Y-%m-%d %H:%M", $6) : ""), ($4 != "" ? " · " l3 " " $4 : "") }' "$ST"
    exit 0
fi

# --fetch
shift
want=("$@"); [ "${#want[@]}" -gt 0 ] || IFS=', ' read -ra want <<< "$NET_FILES"
for s in ${want[@]+"${want[@]}"}; do case "$s" in ris|ris6|nro|names) ;; *) txf "bilinmeyen dosya: %s (ris, ris6, nro, names)\n" "unknown file: %s (ris, ris6, nro, names)\n" "$s" >&2; exit 2 ;; esac; done
mkdir -p "$DIR" 2>/dev/null || { txf "dizin açılamadı: %s\n" "cannot create the directory: %s\n" "$DIR" >&2; exit 3; }
for b in awk sort gzip curl; do command -v "$b" >/dev/null 2>&1 || { txf "%s yok\n" "%s is missing\n" "$b" >&2; exit 3; }; done
raw="$DIR/dl.$$"; new="$DIR/new.$$"; hdr="$DIR/hdr.$$"
trap 'rm -f "$raw" "$new" "$hdr" "$new.s"' EXIT
src_t() { local v; v=$(tr -d '\r' 2>/dev/null < "$hdr" | awk 'tolower($1) == "last-modified:" { sub(/^[^:]*: */, ""); v = $0 } END { print v }')
          [ -n "$v" ] && v=$(date -d "$v" +%s 2>/dev/null); [[ "$v" =~ ^[0-9]+$ ]] && echo "$v" || echo 0; }
bad() { FETCH_CODE="$1"; FETCH_ERR="$2"; }

# Kurucular: stdin = ham dosya (düz metin) → stdout = dizin. Çıkış 1: biçim tutmuyor
build_ris() {    # "AS<TAB>önek/uzunluk<TAB>eş"; AS kümesi ({…}), /8'den geniş ve eşiğin altında görülen önek alınmaz. Aynı önekte en çok
                 # görülen AS başta, en çok 4 AS (çok kaynaklı önek; ölçüldü: 1,14 milyon önekten 4.654'ü)
    awk -F'\t' -v mp="$NET_RIS_PEERS" '/^%/ || !NF { next } { seen++ }
        $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ && $3 ~ /^[0-9]+$/ { okf++; if ($3 + 0 < mp) next
            split($2, q, "/"); if (q[2] + 0 < 8 || q[2] + 0 > 32) next; split(q[1], p, ".")
            printf "%08x%02x %04d %s\n", ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4], q[2], 9999 - ($3 > 9999 ? 9999 : $3), $1 }
        END { if (seen == 0 || okf * 10 < seen * 9) exit 1 }' > "$new.s" || return 1
    ris_merge "$RIS_W"
}
ris_merge() {    # GENİŞLİK → "$new.s" ("anahtar ters-eş AS") sıralanır, aynı önekin AS'leri tek satırda (iki ailenin ortak adımı)
    LC_ALL=C sort -S 64M "$new.s" | awk -v w="$(( $1 - 1 ))" '{ key = $1 ""
        if (key == k) { if (n < 4 && index("," as ",", "," $3 ",") == 0) { as = as "," $3; n++ } }
        else { if (k != "") printf "%-*s\n", w, k " " c " " as; k = key; c = 9999 - $2; as = $3; n = 1 } }
        END { if (k != "") printf "%-*s\n", w, k " " c " " as }'
}
build_ris6() {   # IPv6 dökümü, biçim aynı; anahtar 32 onaltılık basamak + uzunluk (2). /16'dan geniş önek (::/0 varsayılan yol dahil) ve
                 # eşiğin altında görülen alınmaz. Ölçüldü 2026-12-19: 321.664 satır, eşik 10 ile 276.856; en geniş /16, en çok /48
    awk -F'\t' -v mp="$NET_RIS_PEERS" '
        function g4(s) { return (length(s) < 1 || length(s) > 4) ? "x" : substr("0000", 1, 4 - length(s)) s }
        function x6(a,   k, l, r, nl, nr, i, o, L, R) {      # adres → 32 onaltılık basamak; açılamazsa ""
            a = tolower(a); k = index(a, "::")
            if (k) { l = substr(a, 1, k - 1); r = substr(a, k + 2); nl = (l == "" ? 0 : split(l, L, ":")); nr = (r == "" ? 0 : split(r, R, ":"))
                if (nl + nr > 7) return ""
                o = ""; for (i = 1; i <= nl; i++) o = o g4(L[i]); for (i = nl + nr; i < 8; i++) o = o "0000"; for (i = 1; i <= nr; i++) o = o g4(R[i]) }
            else { if (split(a, L, ":") != 8) return ""; o = ""; for (i = 1; i <= 8; i++) o = o g4(L[i]) }
            return (length(o) == 32 ? o : "") }
        /^%/ || !NF { next } { seen++ }
        $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9a-fA-F:]+\/[0-9]+$/ && $3 ~ /^[0-9]+$/ { okf++; if ($3 + 0 < mp) next
            split($2, q, "/"); if (q[2] + 0 < 16 || q[2] + 0 > 128) next; h = x6(q[1]); if (h == "") next
            printf "%s%02x %04d %s\n", h, q[2], 9999 - ($3 > 9999 ? 9999 : $3), $1 }
        END { if (seen == 0 || okf * 10 < seen * 9) exit 1 }' > "$new.s" || return 1
    ris_merge "$RIS6_W"
}
build_nro() {    # ilk satır "2|nro|tarih|KAYIT SAYISI|…": veri satırı sayısı onunla aynı olmalı (yarım dosya); yalnız ipv4 satırları
    awk -F'|' 'NR == 1 { want = $4 + 0; if ($2 != "nro" || want < 1) { bad = 1; exit }; next } /^#/ || $NF == "summary" { next } { n++ }
        $3 == "ipv4" && $4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $5 ~ /^[0-9]+$/ { split($4, p, "."); s = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]
            printf "%08x%08x %-8s%-2s%-8s%s\n", s, s + $5 - 1, substr($1, 1, 8), ($2 ~ /^[A-Z][A-Z]$/ ? $2 : "ZZ"), ($6 ~ /^[0-9]{8}$/ ? $6 : "00000000"), substr($7 "x", 1, 1) }
        END { if (bad || NR < 2 || n != want) exit 1 }' > "$new.s" || return 1
    LC_ALL=C sort -S 64M "$new.s" | awk -v w="$(( NRO_W - 1 ))" '{ printf "%-*s\n", w, $0 }'
}
build_names() {  # "ASN AD, ÜLKE" → "0000ASN AD" (10 haneli sıfır dolgulu AS; ad en çok 84 bayt, ASCII dışı ve denetim karakteri atılır)
    LC_ALL=C awk -v w="$(( NAMES_W - 1 ))" '{ seen++ } $1 ~ /^[0-9]+$/ && NF >= 2 { okf++; a = $1; sub(/^[0-9]+[ \t]+/, ""); gsub(/[^ -~]/, ""); gsub(/[|\t]/, " ")
            printf "%-*s\n", w, sprintf("%010d %s", a, substr($0, 1, 84)) }
        END { if (seen == 0 || okf * 10 < seen * 9) exit 1 }' > "$new.s" || return 1
    LC_ALL=C sort -S 64M -u -k1,1 "$new.s"
}

rc=0
for s in "${want[@]}"; do
    case "$s" in ris) url="$NET_RIS_URL"; mn="$NET_MIN_RIS"; to=180 ;; ris6) url="$NET_RIS6_URL"; mn="$NET_MIN_RIS6"; to=180 ;; nro) url="$NET_NRO_URL"; mn="$NET_MIN_NRO"; to=300 ;; names) url="$NET_NAMES_URL"; mn="$NET_MIN_NAMES"; to=120 ;; esac
    idx="$DIR/$s.idx"; n=0; FETCH_ERR=""; FETCH_CODE=""; : > "$hdr"
    prev=$(st_get "$s" 2); [[ "$prev" =~ ^[0-9]+$ ]] || prev=0; [ -s "$idx" ] || prev=0
    ot=$(st_get "$s" 3); [[ "$ot" =~ ^[0-9]+$ ]] || ot=0
    if FETCH_HDR="$hdr" fetch_to "$raw" "$url" "$to" "$UA"; then
        if [ "$(head -c 2 "$raw" | od -An -tx1 | tr -d ' \n')" = 1f8b ]; then      # sıkıştırılmış: önce bütünlük, sonra aç
            if gzip -t "$raw" 2>/dev/null; then gzip -dc "$raw" > "$new" 2>/dev/null && mv -f "$new" "$raw" || bad badgz "$(tx "sıkıştırılmış dosya açılamadı" "the compressed file could not be unpacked")"
            else bad badgz "$(tx "sıkıştırılmış dosya yarım ya da bozuk" "the compressed file is incomplete or damaged")"; fi
        fi
        if [ -z "$FETCH_CODE" ]; then
            "build_$s" < "$raw" > "$new" 2>/dev/null || bad badfmt "$(tx "dosya beklenen biçimde değil ya da eksik" "the file is not in the expected format or is incomplete")"
        fi
        [ -z "$FETCH_CODE" ] && n=$(wc -l < "$new")
        if [ -z "$FETCH_CODE" ] && [ "$n" -lt "$mn" ]; then bad "short:$n" "$(txf "dosya beklenenden kısa (%s kayıt)" "the file is shorter than expected (%s records)" "$n")"; fi
    fi
    rm -f "$raw" "$new.s"
    if [ -z "$FETCH_CODE" ] && list_accept "$DIR" "$s" "$n" "$prev"; then
        mv -f "$new" "$idx" || { rc=1; continue; }
        rm -f "$DIR/$s.fail"
        st_put "$s" "$n" "$(date +%s)" "" 0 "$(src_t)"
        log "$(txf "ağ verisi indirildi (%s): %s kayıt" "network data downloaded (%s): %s records" "$s" "$n")"
        continue
    fi
    rm -f "$new"
    [ -n "$FETCH_CODE" ] || FETCH_CODE="shrink:$n:$prev"
    [ -s "$DIR/$s.fail" ] || date +%s > "$DIR/$s.fail"
    ff=$(cat "$DIR/$s.fail" 2>/dev/null); [[ "$ff" =~ ^[0-9]+$ ]] || ff=0
    os=$(st_get "$s" 6); [[ "$os" =~ ^[0-9]+$ ]] || os=0
    st_put "$s" "$prev" "$ot" "$FETCH_CODE" "$ff" "$os"
    log "$(txf "ağ verisi alınamadı (%s: %s%s); önceki dizin korunuyor (%s kayıt)" "network data not received (%s: %s%s); the previous index is kept (%s records)" "$s" "${FETCH_ERR:+$FETCH_ERR; }" "$FETCH_CODE" "$prev")"
    rc=1
done
exit $rc
