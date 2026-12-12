#!/bin/bash
# CSF Auto-Group — ASN verisi: "hangi adres aralığı hangi sağlayıcının" tablosunu (iptoasn ip2asn-combined.tsv; CSF'in de kullandığı
# dosya) eklentinin kendi dizinine indirir ve istenen sağlayıcıların adres listelerini ondan üretir. Sağlayıcı banı eklentinin kendi
# kuralıyla uygulandığında CSF'in ayarında sağlayıcı kodu kalmaz; lfd veriyi yalnız kendi ayarında kod varken indirir (lfd.pl 16.33'te
# ölçüldü), bu yüzden veriyi eklenti indirir.
#   asn-data.sh --fetch            veriyi indir (sıkıştırılmış ya da düz), denetle, yerine koy
#   asn-data.sh --lists ASN…       veriden listeler: DIR/lists/asNNN.txt (IPv4) ve asNNN.txt6 (IPv6); tools/asn-cidr.pl
#   asn-data.sh --show             durum satırını okunur yaz
# Dosyalar (DIR, varsayılan /var/lib/csf_autogroup/asn): ip2asn-combined.tsv, status ("ip2asn|satır|zaman|hata kodu|ilk hata anı"),
# ip2asn.fail (ilk başarısız denemenin anı; indirilince silinir), ip2asn.shrink (küçülme sayacı), lists/.
# Kabul kuralı (kiralık listelerle aynı, tools/fetch-lib.sh): indirme TAM olmalı (curl hatasız), dosya ASN tablosu biçiminde olmalı ve
# en az ASN_MIN_LINES satır taşımalı; öncekinin yarısından küçükse ancak aynı küçük sayı üst üste üç kez gelince kabul edilir. Kabul
# edilmeyen indirmede önceki veri yerinde kalır. Çıkış: 0 tamam, 1 alınamadı / kabul edilmedi, 2 kullanım, 3 veri ya da araç yok.
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: $0 --fetch | --lists ASN… | --show" "usage: $0 --fetch | --lists ASN… | --show")" '--fetch|--lists|--show' "$@"
DIR="${DIR:-/var/lib/csf_autogroup/asn}"
ASN_URL="${ASN_URL:-https://iptoasn.com/data/ip2asn-combined.tsv.gz}"
ASN_MIN_LINES="${ASN_MIN_LINES:-100000}"                   # gerçek dosya ~720.000 satır (2026-12); testte küçültülür
LOG_FILE="${LOG_FILE:-/var/log/csf_autogroup.log}"
SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
UA="Mozilla/5.0 (compatible; csf-autogroup asn-data)"
. "$SELF_DIR/fetch-lib.sh" || exit 1                       # fetch_to, list_accept (kiralık listeler ve izinli servislerle ortak)
DATA="$DIR/ip2asn-combined.tsv"; ST="$DIR/status"
log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "asn-data: $1" >> "$LOG_FILE" 2>/dev/null; }
[ $# -gt 0 ] || { tx "kullanım: $0 --fetch | --lists ASN… | --show" "usage: $0 --fetch | --lists ASN… | --show" >&2; echo >&2; exit 2; }   # argümansız iş yok

case "$1" in
    --show)
        [ -r "$ST" ] || { txf "henüz yok: %s\n" "not there yet: %s\n" "$ST"; exit 0; }
        awk -F'|' -v l1="$(tx "satır" "lines")" -v l2="$(tx "indirildi" "downloaded")" -v l3="$(tx "hata" "error")" \
            '{ printf "%s %s · %s %s%s\n", $2, l1, l2, ($3 > 0 ? strftime("%Y-%m-%d %H:%M", $3) : "-"), ($4 != "" ? " · " l3 " " $4 : "") }' "$ST"
        exit 0 ;;
    --lists)
        shift
        [ $# -gt 0 ] || { tx "ASN verilmedi" "no ASN given" >&2; echo >&2; exit 2; }
        for a in "$@"; do [[ "$a" =~ ^[0-9]{1,10}$ ]] || { txf "geçersiz ASN: %s\n" "invalid ASN: %s\n" "$a" >&2; exit 2; }; done
        [ -s "$DATA" ] || { txf "ASN verisi yok: %s\n" "no ASN data: %s\n" "$DATA" >&2; exit 3; }
        command -v perl >/dev/null 2>&1 || { tx "perl yok" "perl is missing" >&2; echo >&2; exit 3; }
        mkdir -p "$DIR/lists" 2>/dev/null
        perl "$SELF_DIR/asn-cidr.pl" "$DATA" "$DIR/lists" "$@"
        exit $? ;;
esac

# --fetch
mkdir -p "$DIR" 2>/dev/null || { txf "dizin açılamadı: %s\n" "cannot create the directory: %s\n" "$DIR" >&2; exit 3; }
raw="$DIR/ip2asn.dl.$$"; new="$DIR/ip2asn.new.$$"
trap 'rm -f "$raw" "$new"' EXIT
prev=0; [ -s "$DATA" ] && prev=$(wc -l < "$DATA")
ot=$(stat -c %Y "$DATA" 2>/dev/null || echo 0)
n=0; FETCH_ERR=""; FETCH_CODE=""
if fetch_to "$raw" "$ASN_URL" 180 "$UA"; then
    if [ "$(head -c 2 "$raw" | od -An -tx1 | tr -d ' \n')" = 1f8b ]; then      # gzip imzası: yarıda kalmış sıkıştırılmış dosya düz metin sanılmasın
        gzip -dc "$raw" > "$new" 2>/dev/null || { FETCH_CODE="badgz"; FETCH_ERR="$(tx "sıkıştırılmış dosya yarım ya da bozuk" "the compressed file is incomplete or damaged")"; : > "$new"; }
    else mv -f "$raw" "$new"; fi
    # biçim: ilk 2000 satırın hepsi "başlangıç<TAB>bitiş<TAB>sayı<TAB>…" (bir HTML hata sayfası ya da başka bir dosya veri sayılmasın)
    if [ -z "$FETCH_CODE" ] && ! awk -F'\t' 'NR > 2000 { exit } NF < 5 || $3 !~ /^[0-9]+$/ || $1 !~ /^[0-9a-fA-F.:]+$/ { bad = 1; exit } END { exit (NR == 0 || bad) }' "$new"; then
        FETCH_CODE="badfmt"; FETCH_ERR="$(tx "dosya ASN tablosu biçiminde değil" "the file is not in ASN table format")"
    fi
    [ -z "$FETCH_CODE" ] && n=$(wc -l < "$new")
    if [ -z "$FETCH_CODE" ] && [ "$n" -lt "$ASN_MIN_LINES" ]; then FETCH_CODE="short:$n"; FETCH_ERR="$(txf "dosya beklenenden kısa (%s satır)" "the file is shorter than expected (%s lines)" "$n")"; fi
fi
if [ -z "$FETCH_CODE" ] && list_accept "$DIR" ip2asn "$n" "$prev"; then
    mv -f "$new" "$DATA" || exit 1
    rm -f "$DIR/ip2asn.fail"
    printf 'ip2asn|%s|%s||0\n' "$n" "$(date +%s)" > "$ST.tmp.$$" && mv -f "$ST.tmp.$$" "$ST"
    log "$(txf "ASN verisi indirildi: %s satır" "ASN data downloaded: %s lines" "$n")"
    exit 0
fi
[ -n "$FETCH_CODE" ] || FETCH_CODE="shrink:$n:$prev"
[ -s "$DIR/ip2asn.fail" ] || date +%s > "$DIR/ip2asn.fail"
ff=$(cat "$DIR/ip2asn.fail" 2>/dev/null); [[ "$ff" =~ ^[0-9]+$ ]] || ff=0
printf 'ip2asn|%s|%s|%s|%s\n' "$prev" "$ot" "$FETCH_CODE" "$ff" > "$ST.tmp.$$" && mv -f "$ST.tmp.$$" "$ST"
log "$(txf "ASN verisi alınamadı (%s%s); önceki veri korunuyor (%s satır)" "ASN data not received (%s%s); the previous data is kept (%s lines)" "${FETCH_ERR:+$FETCH_ERR; }" "$FETCH_CODE" "$prev")"
exit 1
