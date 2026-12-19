#!/bin/bash
# CSF Auto-Group — ASN verisi: "hangi adres aralığı hangi sağlayıcının" tablosunu (iptoasn ip2asn-combined.tsv; CSF'in de kullandığı
# dosya) eklentinin kendi dizinine indirir ve istenen sağlayıcıların adres listelerini ondan üretir. Sağlayıcı banı eklentinin kendi
# kuralıyla uygulandığında CSF'in ayarında sağlayıcı kodu kalmaz; lfd veriyi yalnız kendi ayarında kod varken indirir (lfd.pl 16.33'te
# ölçüldü), bu yüzden veriyi eklenti indirir.
#   asn-data.sh --fetch            veriyi indir (sıkıştırılmış ya da düz), denetle, yerine koy
#   asn-data.sh --lists ASN…       veriden listeler: DIR/lists/asNNN.txt (IPv4) ve asNNN.txt6 (IPv6); tools/asn-cidr.pl. ASN_RIPE=1 ise
#                                  IPv4 listesi RIPEstat'ın duyurulan önekleriyle tamamlanır (tools/asn-fill.pl; lists/asNNN.ripe, fill.status)
#   asn-data.sh --show             durum satırını okunur yaz
# Dosyalar (DIR, varsayılan /var/lib/csf_autogroup/asn): ip2asn-combined.tsv, status ("ip2asn|satır|zaman|hata kodu|ilk hata anı|kaynağın dosyayı son değiştirdiği an"; son alan 0 = bilinmiyor),
# ip2asn.fail (ilk başarısız denemenin anı; indirilince silinir), ip2asn.shrink (küçülme sayacı), lists/.
# Kabul kuralı (kiralık listelerle aynı, tools/fetch-lib.sh): indirme TAM olmalı (curl hatasız), dosya ASN tablosu biçiminde olmalı ve
# en az ASN_MIN_LINES satır taşımalı; öncekinin yarısından küçükse ancak aynı küçük sayı üst üste üç kez gelince kabul edilir. Kabul
# edilmeyen indirmede önceki veri yerinde kalır. Çıkış: 0 tamam, 1 alınamadı / kabul edilmedi, 2 kullanım, 3 veri ya da araç yok.
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: $0 --fetch | --lists ASN… | --show" "usage: $0 --fetch | --lists ASN… | --show")" '--fetch|--lists|--show' "$@"
DIR="${DIR:-$(dirname "$(ag_path SAYAC_FILE)")/asn}"
ASN_URL="${ASN_URL:-https://iptoasn.com/data/ip2asn-combined.tsv.gz}"
ASN_RIPE_URL="${ASN_RIPE_URL:-https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%s}"   # %s = AS numarası
ASN_MIN_LINES="${ASN_MIN_LINES:-100000}"                  # gerçek dosya ~720.000 satır (2026-12); testte küçültülür
LOG_FILE="${LOG_FILE:-$(ag_path LOG_FILE)}"
SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
UA="Mozilla/5.0 (compatible; csf-autogroup asn-data)"
. "$SELF_DIR/fetch-lib.sh" || exit 1                       # fetch_to, list_accept (kiralık listeler ve izinli servislerle ortak)
DATA="$DIR/ip2asn-combined.tsv"; ST="$DIR/status"
log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "asn-data: $1" >> "$LOG_FILE" 2>/dev/null; }
[ $# -gt 0 ] || { tx "kullanım: $0 --fetch | --lists ASN… | --show" "usage: $0 --fetch | --lists ASN… | --show" >&2; echo >&2; exit 2; }   # argümansız iş yok

case "$1" in
    --show)
        [ -r "$ST" ] || { txf "henüz yok: %s\n" "not there yet: %s\n" "$ST"; exit 0; }
        awk -F'|' -v l1="$(tx "satır" "lines")" -v l2="$(tx "indirildi" "downloaded")" -v l3="$(tx "hata" "error")" -v l4="$(tx "kaynakta son değişme" "last changed at the source")" \
            '{ printf "%s %s · %s %s%s%s\n", $2, l1, l2, ($3 > 0 ? strftime("%Y-%m-%d %H:%M", $3) : "-"), ($6 > 0 ? " · " l4 " " strftime("%Y-%m-%d %H:%M", $6) : ""), ($4 != "" ? " · " l3 " " $4 : "") }' "$ST"
        exit 0 ;;
    --lists)
        shift
        [ $# -gt 0 ] || { tx "ASN verilmedi" "no ASN given" >&2; echo >&2; exit 2; }
        for a in "$@"; do [[ "$a" =~ ^[0-9]{1,10}$ ]] || { txf "geçersiz ASN: %s\n" "invalid ASN: %s\n" "$a" >&2; exit 2; }; done
        # KAYNAK (1.18.9): ASN_RIS dolu ve okunuyorsa (motor verir: yerel ağ verisinin duyurulan aralık dizini) IPv4 listesi ONDAN kurulur
        # — IP kartının "bu adres hangi sağlayıcının" cevabıyla aynı veri ve aynı kural (en dar önek); IPv6 listesi ASN verisi varsa
        # ondan. Tamamlama (RIPEstat) o zaman gereksizdir: dizin zaten bugün duyurulan önekler. Kaynağın adı lists/source'ta
        RIS="${ASN_RIS:-}"; [ -n "$RIS" ] && [ -s "$RIS" ] || RIS=""
        [ -s "$DATA" ] || [ -n "$RIS" ] || { txf "ASN verisi yok: %s\n" "no ASN data: %s\n" "$DATA" >&2; exit 3; }
        command -v perl >/dev/null 2>&1 || { tx "perl yok" "perl is missing" >&2; echo >&2; exit 3; }
        mkdir -p "$DIR/lists" 2>/dev/null
        if [ -n "$RIS" ]; then
            perl "$SELF_DIR/asn-cidr.pl" --ris "$RIS" "$DATA" "$DIR/lists" "$@" || exit $?
            echo ris > "$DIR/lists/source.tmp.$$" && mv -f "$DIR/lists/source.tmp.$$" "$DIR/lists/source"
            rm -f "$DIR/lists/fill.status"
            exit 0
        fi
        perl "$SELF_DIR/asn-cidr.pl" "$DATA" "$DIR/lists" "$@" || exit $?
        echo ip2asn > "$DIR/lists/source.tmp.$$" && mv -f "$DIR/lists/source.tmp.$$" "$DIR/lists/source"
        # TAMAMLAMA (ASN_RIPE=1): sağlayıcının bugün duyurduğu önekler RIPEstat'tan (sağlayıcı başına bir istek; ASN_RIPE_AGE saniyeden
        # yeni kayıt yeniden sorulmaz), verinin kimseye yazmadığı adresler listeye eklenir (tools/asn-fill.pl). Sorulamayan sağlayıcıda
        # önceki kayıt kullanılır; hiç kaydı yoksa liste yalnız veriden kalır. Durum: lists/fill.status
        # "asNNN|eklenen adres|çekişmeli adres|son başarılı sorgu|hata kodu|son deneme". ASN_RIPE=0: kayıtlar kullanılmaz, durum silinir.
        FS="$DIR/lists/fill.status"
        if [ "${ASN_RIPE:-0}" != 1 ]; then rm -f "$FS"; exit 0; fi
        now=$(date +%s); age="${ASN_RIPE_AGE:-72000}"; [[ "$age" =~ ^[0-9]+$ ]] || age=72000
        : > "$FS.tmp.$$"; trap 'rm -f "$FS.tmp.$$" "$DIR/lists/ripe.dl.$$" "$DIR/lists/ripe.new.$$"' EXIT
        declare -A RT=() RE=() RY=()
        if [ -r "$FS" ]; then while IFS='|' read -r k _ _ t e y; do RT[$k]="$t"; RE[$k]="$e"; RY[$k]="$y"; done < "$FS"; fi
        for a in "$@"; do
            k="as$a"; rf="$DIR/lists/$k.ripe"; t="${RT[$k]:-0}"; [[ "$t" =~ ^[0-9]+$ ]] || t=0
            y="${RY[$k]:-0}"; [[ "$y" =~ ^[0-9]+$ ]] || y=0
            # başarılı sorgu süreden yeniyse yeniden sorulmaz; başarısız deneme bir saat sonra yinelenir (cevap vermeyen kaynak her turda
            # beklenmesin, ama bir süre aşımı yüzünden bir gün de kaybedilmesin — gerçek kaynakta 574 KB'lik cevap bir kez 20 sn'yi aştı)
            # ASN_RIPE_AGE=0 (panelin "Şimdi yenile"si): hepsi şimdi sorulur, başarısız deneme de beklenmez
            # ASN_RIPE_ASK=0 (motor tur dışında çağırdı: panel eylemi): hiç sorulmaz, eldeki kayıtlar kullanılır
            [ "${ASN_RIPE_ASK:-1}" = 1 ] || continue
            if [ "$age" = 0 ]; then :
            elif [ -n "${RE[$k]:-}" ]; then [ $(( now - y )) -lt 3600 ] && continue
            elif [ -e "$rf" ] && [ $(( now - t )) -lt "$age" ]; then continue; fi
            [ $(( $(date +%s) - now )) -le 90 ] || continue      # toplam süre sınırı: kalan sağlayıcılar sonraki çağrıda sorulur (tur beklemesin)
            RY[$k]="$now"; FETCH_ERR=""; FETCH_CODE=""
            # shellcheck disable=SC2059
            if fetch_to "$DIR/lists/ripe.dl.$$" "$(printf "$ASN_RIPE_URL" "$a")" 30 "$UA" &&
               perl -MJSON::PP -e 'local $/; my $d = eval { decode_json(<STDIN>) }; exit 1 unless ref $d eq "HASH" && ($d->{status} // "") eq "ok" && ref $d->{data} eq "HASH" && ref $d->{data}{prefixes} eq "ARRAY";
                                   for my $p (@{ $d->{data}{prefixes} }) { my $x = ref $p eq "HASH" ? ($p->{prefix} // "") : ""; print "$x\n" if $x =~ m{^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$}; }' \
                   < "$DIR/lists/ripe.dl.$$" > "$DIR/lists/ripe.new.$$" 2>/dev/null; then
                mv -f "$DIR/lists/ripe.new.$$" "$rf"; RT[$k]="$now"; RE[$k]=""
            else
                RE[$k]="${FETCH_CODE:-badjson}"
                log "$(txf "AS%s için duyurulan önekler alınamadı (%s); %s" "announced prefixes for AS%s not received (%s); %s" "$a" "${FETCH_ERR:+$FETCH_ERR; }${RE[$k]}" "$([ -e "$rf" ] && tx "önceki kayıt kullanılıyor" "the previous record is in use" || tx "liste yalnız ASN verisinden" "the list comes from the ASN data only")")"
            fi
        done
        declare -A FA=() FC=()
        while IFS=$'\t' read -r a n c; do FA[as$a]="$n"; FC[as$a]="$c"; done < <(perl "$SELF_DIR/asn-fill.pl" "$DATA" "$DIR/lists" "$@")
        for a in "$@"; do k="as$a"; printf '%s|%s|%s|%s|%s|%s\n' "$k" "${FA[$k]:-0}" "${FC[$k]:-0}" "${RT[$k]:-0}" "${RE[$k]:-}" "${RY[$k]:-0}"; done > "$FS.tmp.$$"
        mv -f "$FS.tmp.$$" "$FS"
        exit 0 ;;
esac

# --fetch
mkdir -p "$DIR" 2>/dev/null || { txf "dizin açılamadı: %s\n" "cannot create the directory: %s\n" "$DIR" >&2; exit 3; }
raw="$DIR/ip2asn.dl.$$"; new="$DIR/ip2asn.new.$$"
trap 'rm -f "$raw" "$new"' EXIT
prev=0; [ -s "$DATA" ] && prev=$(wc -l < "$DATA")
ot=$(stat -c %Y "$DATA" 2>/dev/null || echo 0)
n=0; FETCH_ERR=""; FETCH_CODE=""
# kaynağın dosyayı en son değiştirdiği an (Last-Modified başlığı; yoksa ya da okunamazsa 0 = bilinmiyor). "İndirildi" verinin taze
# olduğunu söylemez: kaynak haftalarca güncellenmeyebilir (ölçüldü 2026-12: dosya 44 gündür aynı), yaş panelde ayrıca gösterilir
hdr="$DIR/ip2asn.hdr.$$"; trap 'rm -f "$raw" "$new" "$hdr"' EXIT
src_t() { local v; v=$(tr -d '\r' 2>/dev/null < "$hdr" | awk 'tolower($1) == "last-modified:" { sub(/^[^:]*: */, ""); v = $0 } END { print v }')
          [ -n "$v" ] && v=$(date -d "$v" +%s 2>/dev/null); [[ "$v" =~ ^[0-9]+$ ]] && echo "$v" || echo 0; }
if FETCH_HDR="$hdr" fetch_to "$raw" "$ASN_URL" 180 "$UA"; then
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
    printf 'ip2asn|%s|%s||0|%s\n' "$n" "$(date +%s)" "$(src_t)" > "$ST.tmp.$$" && mv -f "$ST.tmp.$$" "$ST"
    log "$(txf "ASN verisi indirildi: %s satır" "ASN data downloaded: %s lines" "$n")"
    exit 0
fi
[ -n "$FETCH_CODE" ] || FETCH_CODE="shrink:$n:$prev"
[ -s "$DIR/ip2asn.fail" ] || date +%s > "$DIR/ip2asn.fail"
ff=$(cat "$DIR/ip2asn.fail" 2>/dev/null); [[ "$ff" =~ ^[0-9]+$ ]] || ff=0
os=$(awk -F'|' 'NR == 1 { print $6 + 0 }' "$ST" 2>/dev/null); [[ "$os" =~ ^[0-9]+$ ]] || os=0      # alınamadı: eldeki verinin kaynak tarihi aynen kalır
printf 'ip2asn|%s|%s|%s|%s|%s\n' "$prev" "$ot" "$FETCH_CODE" "$ff" "$os" > "$ST.tmp.$$" && mv -f "$ST.tmp.$$" "$ST"
log "$(txf "ASN verisi alınamadı (%s%s); önceki veri korunuyor (%s satır)" "ASN data not received (%s%s); the previous data is kept (%s lines)" "${FETCH_ERR:+$FETCH_ERR; }" "$FETCH_CODE" "$prev")"
exit 1
