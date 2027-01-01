#!/bin/bash
# CSF Auto-Group — yayımlanmış servis adreslerini CSF'in izin listesine yazar.
#
# Bir ağı ya da ASN'i (CC_DENY / CC_DENY_PORTS) banlarken aynı ağdan gelen meşru servisler kesilmesin diye:
# Google'ın botları ve araçları (Googlebot, AdsBot, Storebot, site doğrulama, Gmail görsel önbelleği …) ile
# adreslerini yayımlayan ödeme ve servis sağlayıcıları (ör. Mollie). CSF önce izin listesine, sonra ban
# listelerine bakar; buradaki adresler ülke/ASN banından da geçer.
#
# Adresler ayrı bir dosyaya yazılır ve csf.allow'a Include edilir (ilk çalıştırmada satır eklenir). Düz IP
# aralığı olarak yazıldıkları için CSF onları ipset'e koyar: sayıları ne olursa olsun paket başına tek sorgu.
# Kaynak indirilemezse ya da beklenenden çok az adres dönerse o kaynağın önceki listesi korunur (Googlebot bir
# indirme hatası yüzünden kesilmesin). Dosya değiştiyse fark CSF'in izin kümesine (chain_ALLOW) doğrudan uygulanır;
# csf -r yalnız ilk kurulumda ya da küme kullanılamıyorsa çalışır (csf -r sırasında güvenlik duvarı birkaç saniye açık kalır).
#
# Normalde eklenti yönetir (Ayarlar → Sağlayıcı banı → İzinli servisler): seçilen kaynakları SRC ile verir,
# günde bir kez yeniler, kapatılınca --remove ile kaldırır. Elle de çalışır:
#   services-allow.sh            listeleri güncelle
#   services-allow.sh --check    yalnız göster: kaynak başına adres sayısı, değişecek mi
#   services-allow.sh --remove   Include satırını ve listeyi kaldır
#
# IPv6 (1.19.14): kaynakların IPv6 aralıkları da ayıklanır (CACHE/<ad>.txt6, durum satırının 8. alanı sayıları). Dosyaya yalnız IPv6 kapısı
# açıkken girer (tools/allow-list.sh ag_v6_gate: CSF'te IPV6 = "1" ve sunucunun genel IPv6 adresi); kapalıyken dosya eskisiyle aynı.
# 1.19.24 (H10): EXCEPT'in IPv6 girdileri IPv6 aralıklarına da aynı kuralla uygulanır (except_filter6), ve istisnalar düşülmüş IPv6 listesi
# kapıdan bağımsız CACHE/.export6'ya yazılır (eklentinin birleşik dosyasının IPv6 ikizi: services-all6.txt; web sunucusu kuralı içindir).
#
# Kendi kaynaklarınız: EXTRA dosyasına "ad|https://adres" satırları (her biri IP ya da CIDR listesi döndüren
# bir adres, JSON ya da düz metin). Tek tek adres: "ad|1.2.3.4" ya da "ad|1.2.3.0/24".
set -u
# Tanınmayan argümanda hiçbir şey yapılmaz, desteklenen argümanlar yazılır (önce yok sayılıyor, argümansız çağrı gibi çalışıyordu)
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # ortak argüman kuralı (-h/--help, bilinmeyen → 2)
ag_args "$(tx "kullanım: $0 [--check | --remove]   (argümansız: listeleri günceller)" "usage: $0 [--check | --remove]   (no argument: update the lists)")" '--check|--remove' "$@"
CSF_DIR="${CSF_DIR:-$(dirname "$(ag_path CSF_CONF)")}"
OUT="${OUT:-$CSF_DIR/csf_autogroup.services.allow}"
ALLOW="${ALLOW:-$CSF_DIR/csf.allow}"
EXTRA="${EXTRA:-$CSF_DIR/csf_autogroup.services.extra}"
CACHE="${CACHE:-$(dirname "$(ag_path SAYAC_FILE)")/services}"
CSF_BIN="${CSF_BIN:-/usr/sbin/csf}"
LOG_FILE="${LOG_FILE:-$(ag_path LOG_FILE)}"
EXCEPT="${EXCEPT:-}"     # eklenti verir; elle çalıştırmada boş (set -u altında tanımsızdı: elle çalıştırma liste üretemiyordu)
SOURCES=(
    "google-common|https://developers.google.com/static/crawling/ipranges/common-crawlers.json"
    "google-special|https://developers.google.com/static/crawling/ipranges/special-crawlers.json"
    "google-user|https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json"
    "google-user-google|https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json"
    "mollie|https://ip-ranges.mollie.com/ips.txt"
)
# eklenti seçilen kaynakları satır satır "ad|adres" olarak verir; verilmezse yukarıdaki liste
if [ -n "${SRC:-}" ]; then SOURCES=(); while IFS= read -r l; do [ -n "$l" ] && SOURCES+=("$l"); done <<< "$SRC"; fi
CHECK=0; [ "${1:-}" = "--check" ] && CHECK=1
UA="Mozilla/5.0 (compatible; csf-autogroup services-allow)"
. "$(dirname "$0")/fetch-lib.sh" || exit 1     # ipv4_list, link_re, page_link, fetch_to, list_accept (kiralık listelerle ortak)

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "services-allow: $1" | tee -a "$LOG_FILE" 2>/dev/null; }
# EXCEPT: izinli servis listelerinde olsa da izinli sayılmayacak adresler (boşluk/virgül; IP ya da CIDR). Kapsayan aralık
# o adresler dışarıda kalacak şekilde en az parçaya bölünür; böylece o adresin csf.deny'deki banı çalışır.
except_filter() {
    [ -n "${EXCEPT// /}" ] || { cat; return; }
    awk -v ex="${EXCEPT//,/ }" '
        function v4(x,  p) { split(x, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        function ip(v) { return int(v / 16777216) "." int(v / 65536) % 256 "." int(v / 256) % 256 "." v % 256 }
        function st(lo, hi,  i, o) { o = 0; for (i = 1; i <= n; i++) { if (EL[i] <= lo && EH[i] >= hi) return 2; if (EL[i] <= hi && EH[i] >= lo) o = 1 }; return o }
        function part(lo, b,  hi, k) { hi = lo + 2 ^ (32 - b) - 1; k = st(lo, hi)
            if (k == 0) { print ip(lo) (b == 32 ? "" : "/" b); return }
            if (k == 2 || b >= 32) return
            part(lo, b + 1); part(lo + 2 ^ (31 - b), b + 1) }
        BEGIN { m = split(ex, E, /[ 	]+/); for (i = 1; i <= m; i++) { if (E[i] !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) continue
                    split(E[i], q, "/"); b = (q[2] == "" ? 32 : q[2] + 0); n++; EL[n] = v4(q[1]); EH[n] = EL[n] + 2 ^ (32 - b) - 1 } }
        { split($1, q, "/"); b = (q[2] == "" ? 32 : q[2] + 0); lo = v4(q[1]); lo = lo - lo % (2 ^ (32 - b)); part(lo, b) }'
}
# IPv6 ikizi (H10, 1.19.24): AYNI kural — istisnayı içeren aralık, istisna dışarıda kalacak şekilde en az parçaya bölünür, istisnanın
# bütünüyle kapsadığı aralık düşer. 128 bit sayı awk'ta olmadığı için adres 32 haneli onaltılık dizgi (A6_AWK; karşılaştırma dizgi olarak),
# ikiye bölmede ikinci yarı ağ adresinin b. biti 1 yapılarak bulunur. EXCEPT'in IPv4 girdileri burada, IPv6 girdileri except_filter'da yok sayılır
except_filter6() {
    [ -n "${EXCEPT// /}" ] || { cat; return; }
    LC_ALL=C awk -v ex="${EXCEPT//,/ }" "$A6_AWK"'
        function st(lo, hi,  i, o) { o = 0; for (i = 1; i <= n; i++) { if (EL[i] <= lo && EH[i] >= hi) return 2; if (EL[i] <= hi && EH[i] >= lo) o = 1 }; return o }
        function setb(h, b,  f, v) { f = int(b / 4); v = index("0123456789abcdef", substr(h, f + 1, 1)) - 1 + 2 ^ (3 - b % 4)
            return substr(h, 1, f) substr("0123456789abcdef", v + 1, 1) substr(h, f + 2) }
        function part(lo, b,  hi, k) { a6span(lo, b); hi = A6HI; k = st(lo, hi)
            if (k == 0) { print a6text(lo, b); return }
            if (k == 2 || b >= 128) return
            part(lo, b + 1); part(setb(lo, b), b + 1) }
        BEGIN { m = split(ex, E, /[ 	]+/); for (i = 1; i <= m; i++) { if (index(E[i], ":") == 0 || a6net(E[i]) == "") continue
                    n++; EL[n] = A6LO; EH[n] = A6HI } }
        { if (a6net($1) == "") next; part(A6LO, A6B) }'
}

# Güvenlik duvarını açmadan uygulama: csf -r bütün kuralları silip yeniden kurar; o sürede (ölçüldü, CSF 16.33: 4,2 sn'lik yeniden
# yüklemenin ~2,7 sn'si) INPUT ilkesi ACCEPT ve CSF zincirleri yok, hiçbir ban işlemez. CSF, Include edilen izin dosyalarındaki düz
# IP / CIDR satırlarını chain_ALLOW kümesine (hash:net) koyar (ölçüldü): dosyanın eski ve yeni hâli arasındaki fark kümeye doğrudan
# uygulanır. Bir adres başka bir izin kaynağında da varsa (csf.allow, öteki Include'lar) kümeden silinmez. Küme yoksa, LF_IPSET
# kapalıysa ya da ipset bir adımı yapamazsa 1 döner: çağıran eskisi gibi csf -r çalıştırır. Sonraki her csf -r kümeyi dosyalardan
# yeniden kurar, sonuç aynıdır.
ents() { [ -r "$1" ] && awk '{ sub(/#.*/, ""); sub(/^[ \t]+/, ""); sub(/[ \t].*/, "") } /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/' "$1" | sort -u; }
other_allow() {   # csf.allow ve (bu dosya dışındaki) Include'larının düz IP / CIDR kayıtları
    local f; { ents "$ALLOW"; for f in $(awk '$1 == "Include" { print $2 }' "$ALLOW" 2>/dev/null); do [ "$f" = "$OUT" ] || ents "$f"; done; } | sort -u
}
live_apply() {    # ESKİ_DOSYA YENİ_DOSYA → 0: fark kümeye uygulandı
    local conf; conf="$(dirname "$ALLOW")/csf.conf"
    [ "${SVC_LIVE:-1}" = 1 ] || return 1
    command -v ipset >/dev/null 2>&1 && ipset list -n chain_ALLOW >/dev/null 2>&1 || return 1
    grep -qE '^[[:space:]]*LF_IPSET[[:space:]]*=[[:space:]]*"?1"?' "$conf" 2>/dev/null || return 1
    local a d oth x na=0 nd=0
    a=$(comm -13 <(ents "$1") <(ents "$2")); oth=$(other_allow)
    d=$(comm -23 <(ents "$1") <(ents "$2") | comm -23 - <(printf '%s\n' "$oth" | sed '/^$/d'))
    for x in $a; do ipset add chain_ALLOW "$x" -exist 2>/dev/null || return 1; na=$((na + 1)); done
    for x in $d; do ipset del chain_ALLOW "$x" -exist 2>/dev/null || return 1; nd=$((nd + 1)); done
    # IPv6 satırları (V8a): CSF Include edilen dosyanın IPv6 satırını chain_6_ALLOW kümesine koyar (ölçüldü 2026-12-27, CSF 16.33 IPV6=1).
    # Fark yoksa kümeye bakılmaz (kapı kapalıyken dosyada IPv6 satırı yok: IPv4 yolu eskisiyle aynı); fark varken küme yoksa 1 → csf -r
    a=$(LC_ALL=C comm -13 <(ents6 "$1") <(ents6 "$2"))
    d=$(LC_ALL=C comm -23 <(ents6 "$1") <(ents6 "$2") | LC_ALL=C comm -23 - <(other_allow6))
    if [ -n "$a$d" ]; then
        ipset list -n chain_6_ALLOW >/dev/null 2>&1 || return 1
        for x in $a; do ipset add chain_6_ALLOW "$x" -exist 2>/dev/null || return 1; na=$((na + 1)); done
        for x in $d; do ipset del chain_6_ALLOW "$x" -exist 2>/dev/null || return 1; nd=$((nd + 1)); done
    fi
    LIVE_MSG="+$na −$nd"
}
# IPv6 izin satırları (V8a), tek yazımla (elle yazılmış uzun / büyük harfli satır da kısa yazıma döner: karşılaştırma doğru olsun)
ents6() { [ -r "$1" ] && LC_ALL=C awk "$A6_AWK"'{ sub(/#.*/, ""); sub(/^[ \t]+/, ""); sub(/[ \t].*/, "") } index($0, ":") && !index($0, "|") { x = a6net($0); if (x != "") print x }' "$1" | LC_ALL=C sort -u; }
other_allow6() {  # csf.allow ve (bu dosya dışındaki) Include'larının IPv6 kayıtları
    local f; { ents6 "$ALLOW"; for f in $(awk '$1 == "Include" { print $2 }' "$ALLOW" 2>/dev/null); do [ "$f" = "$OUT" ] || ents6 "$f"; done; } | LC_ALL=C sort -u
}

if [ "${1:-}" = "--remove" ]; then
    ch=0; lv=1
    if grep -qE "^Include[[:space:]]+$OUT([[:space:]]|$)" "$ALLOW" 2>/dev/null; then
        live_apply "$OUT" /dev/null || lv=0                    # kümeden önce: Include satırı silinince "öteki kaynak" hesabı doğru kalır
        cp -p "$ALLOW" "$ALLOW.autogroup.bak" 2>/dev/null
        grep -vE "^Include[[:space:]]+$OUT([[:space:]]|$)|^# CSF Auto-Group: (yayımlanmış servis adresleri|published service addresses)" "$ALLOW" > "$ALLOW.tmp.$$" && cat "$ALLOW.tmp.$$" > "$ALLOW"; rm -f "$ALLOW.tmp.$$"; ch=1   # dil-tanı
    fi
    [ -e "$OUT" ] && { rm -f "$OUT"; ch=1; }
    rm -f "$CACHE/status" "$CACHE/.export6"
    if [ "$ch" = 1 ]; then
        if [ "$lv" = 1 ]; then log "$(txf "kaldırıldı (Include satırı ve liste; izin kümesinden %s, csf -r gerekmedi)" "removed (Include line and list; %s taken out of the allow set, csf -r not needed)" "${LIVE_MSG:-}")"
        else "$CSF_BIN" -r >/dev/null 2>&1; log "$(tx "kaldırıldı (Include satırı ve liste)" "removed (Include line and list)")"; fi
    fi
    exit 0
fi
mkdir -p "$CACHE" 2>/dev/null
st=""   # kaynak başına durum: ad|adres sayısı|son başarılı güncelleme|hata (panel gösterir)
[ -r "$EXTRA" ] && while IFS= read -r l; do
    l="${l%%#*}"; l="${l//[[:space:]]/}"; [[ "$l" == *"|"* ]] && SOURCES+=("$l")
done < "$EXTRA"

body=""; total=0; tot6=0; exp6=""
for s in "${SOURCES[@]}"; do
    name="${s%%|*}"; src="${s#*|}"; flt=""; lnk=""
    [[ "$src" == *"|"* ]] && { flt="${src#*|}"; src="${src%%|*}"; }   # süzgeç (tools/src-filter.pl, kiralık listelerle ortak)
    [[ "$flt" == *"|"* ]] && { lnk="${flt#*|}"; flt="${flt%%|*}"; }   # adres bir sayfa: listenin bağlantısını bulan desen ("-" = yok)
    [ "$lnk" = "-" ] && lnk=""
    [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || continue
    old="$CACHE/$name.txt"; prev=0; [ -s "$old" ] && prev=$(grep -c . "$old"); FETCH_ERR=""; FETCH_CODE=""
    mn=16; IPV4_WIDE_F="$CACHE/$name.wide.$$"; IPV6_WIDE_F="$CACHE/$name.wide6.$$"; rm -f "$IPV4_WIDE_F" "$IPV6_WIDE_F"
    if [[ "$src" == http* ]]; then
        # Microsoft 365 kendi posta sunucuları için /13'e kadar aralık yayımlıyor (40.96.0.0/13); yalnız bu kaynakta izin verilir
        [[ "$name" == microsoft365* ]] && mn=12
        FETCH_ERR=""; FETCH_CODE=""
        if [ -n "$lnk" ]; then           # sayfada desene uyan ilk bağlantı
            if page_link "$src" "$lnk"; then src="$REPLY"; else src=""; FETCH_ERR="$(tx "sayfada bağlantı bulunamadı" "no matching link on the page")"; FETCH_CODE="nolink"; fi
        fi
        raw="$CACHE/$name.dl.$$"; new=""; new6=""
        if [[ "$src" == https://* ]] && fetch_to "$raw" "$src" 60 "$UA"; then
            if [ -n "$flt" ] && [ "$flt" != "-" ]; then new=$(perl "$(dirname "$0")/src-filter.pl" "$flt" < "$raw" | ipv4_list "$mn")
                new6=$(SRCF_FAM=6 perl "$(dirname "$0")/src-filter.pl" "$flt" < "$raw" | ipv6_list 29)
            else new=$(ipv4_list "$mn" < "$raw"); new6=$(ipv6_list 29 < "$raw"); fi
        fi
        rm -f "$raw"
    else
        new=$(printf '%s\n' "$src" | ipv4_list); new6=$(printf '%s\n' "$src" | ipv6_list 29)
    fi
    n=$(printf '%s' "$new" | grep -c .)
    wd=$(cat "$IPV4_WIDE_F" 2>/dev/null); [[ "$wd" =~ ^[0-9]+$ ]] || wd=0; rm -f "$IPV4_WIDE_F"
    wd6=$(cat "$IPV6_WIDE_F" 2>/dev/null); [[ "$wd6" =~ ^[0-9]+$ ]] || wd6=0; rm -f "$IPV6_WIDE_F"
    ot=$(stat -c %Y "$old" 2>/dev/null || echo 0); err=""
    if ! list_accept46 "$CACHE" "$name" "$n" "$prev" "$new6" "${old}6" "$([ "$CHECK" = 0 ] && echo 1 || echo 0)" "$s"; then
        # sebep kodu durum dosyasına (panel, bildirim): indirme hatası fetch_to'dan; indi ama aralık çıkmadıysa / küçüldüyse burada
        [ -n "$FETCH_CODE" ] || { if [ "$n" -gt 0 ]; then FETCH_CODE="shrink:$n:$prev"; elif [ -n "$flt" ] && [ "$flt" != "-" ]; then FETCH_CODE="noflt"; else FETCH_CODE="empty"; fi; }
        log "$(txf "%s: geçerli adres alınamadı ya da beklenenden az (%s%s, önceki %s; %s); önceki liste korunuyor" "%s: no valid addresses received or fewer than expected (%s%s, previous %s; %s); keeping the previous list" "$name" "${FETCH_ERR:+$FETCH_ERR; }" "$n" "$prev" "$FETCH_CODE")"
        new=$(cat "$old" 2>/dev/null); n=$prev; err="$FETCH_CODE"; new6=$(cat "${old}6" 2>/dev/null)
        # ilk başarısızlık anı (bildirim 3 günü buradan sayar; hiç başarılı indirme olmasa da)
        [ "$CHECK" = 0 ] && [ ! -s "$CACHE/$name.fail" ] && date +%s > "$CACHE/$name.fail"
    elif [ "$CHECK" = 0 ]; then
        # geçici dosyaya yaz, sonra yer değiştir: başka bir okuyucu (dışarıdan bu listeyi okuyan araç) yarım ya da boş dosya görmesin
        printf '%s\n' "$new" > "$old.tmp.$$" && mv -f "$old.tmp.$$" "$old" || rm -f "$old.tmp.$$"
        # IPv6 listesi (V8a) kaynağın kabulüne bağlı (list_accept46): kabul edildiyse yeniden yazılır (boş da olabilir), reddedildiyse önceki kalır
        printf '%s' "$new6${new6:+$'\n'}" > "${old}6.tmp.$$" && mv -f "${old}6.tmp.$$" "${old}6" || rm -f "${old}6.tmp.$$"
        ot=$(date +%s); rm -f "$CACHE/$name.fail"
    fi
    ff=$(cat "$CACHE/$name.fail" 2>/dev/null); [[ "$ff" =~ ^[0-9]+$ ]] || ff=0
    n6=$(printf '%s' "$new6" | grep -c .)
    # 6. alan: sınırdan geniş olduğu için alınmayan aralık, 7. alan: sınır (/16; Microsoft 365 /12), 8. alan: IPv6 aralık sayısı, 9. / 10. alan:
    # IPv6'nın 6. / 7. alanı (1.19.16: sınırdan (/29) geniş olduğu için alınmayan IPv6 aralığı ve sınır)
    st+="$name|$n|$ot|$err|$ff|$wd|$mn|$n6|$wd6|29"$'\n'
    printf '%-20s %5s %s\n' "$name" "$n" "$(tx "IP / aralık" "IPs / ranges")"
    [ "$n" -gt 0 ] && body+="# $name ($src)"$'\n'"$(printf '%s\n' "$new" | except_filter | sed "s|\$| # csf_autogroup: service $name|")"$'\n'
    # IPv6 aralıkları (V8a): yalnız IPv6 kapısı açıkken dosyaya girer (kapalıyken dosya eskisiyle aynı). EXCEPT'in IPv6 girdileri (H10, 1.19.24)
    # IPv4'teki kuralla düşülür (except_filter6); istisnalar düşülmüş liste kapıdan bağımsız birleşik dosyanın IPv6 listesine (exp6)
    # yalnız IPv6 yayımlayan kaynak (1.19.15): başlık satırı IPv6 satırlarının önünde (IPv4'ü varsa zaten yazıldı); dosyaya girenler sayılır
    if [ "$n6" -gt 0 ]; then
        f6=$(printf '%s\n' "$new6" | except_filter6); [ -n "$f6" ] && exp6+="$f6"$'\n'
        if ag_v6_gate; then
            [ "$n" -gt 0 ] || body+="# $name ($src)"$'\n'
            [ -n "$f6" ] && body+="$(printf '%s\n' "$f6" | sed "s|\$| # csf_autogroup: service $name|")"$'\n'; tot6=$(( tot6 + n6 ))
        fi
    fi
    total=$(( total + n ))
done

if [ -s "$OUT" ] && [ "$(grep -vE '^# (güncellendi|updated) ' "$OUT")" = "${body%$'\n'}" ]; then changed=0; else changed=1; fi   # dil-tanı
printf '%s\n' "$(txf "toplam %s IP / aralık · %s" "total %s IPs / ranges · %s" "$total" "$([ "$changed" = 1 ] && tx "değişecek" "will change" || tx "değişiklik yok" "no change")")"
[ "$CHECK" = 1 ] && exit 0
printf '%s' "$st" > "$CACHE/status.tmp.$$" 2>/dev/null && mv -f "$CACHE/status.tmp.$$" "$CACHE/status"
# birleşik dosyanın IPv6 listesi (H10): kaynakların istisnalar düşülmüş IPv6 aralıkları, kapıdan bağımsız (eklenti services-all6.txt'yi bundan yazar;
# boşsa da yazılır: eklenti "liste alındı, IPv6 aralığı yok" ile "araç henüz çalışmadı"yı ayırır). Nokta önekli: list_prune *.txt'yi budar
printf '%s' "$exp6" | LC_ALL=C sort -u > "$CACHE/.export6.tmp.$$" 2>/dev/null && mv -f "$CACHE/.export6.tmp.$$" "$CACHE/.export6"
[ $(( total + tot6 )) -gt 0 ] || { log "$(tx "hiç adres yok, dosyaya dokunulmadı" "no addresses, file left untouched")"; exit 1; }

inc=0
if ! grep -qE "^Include[[:space:]]+$OUT([[:space:]]|$)" "$ALLOW" 2>/dev/null; then
    cp -p "$ALLOW" "$ALLOW.autogroup.bak" 2>/dev/null
    printf '\n# CSF Auto-Group: %s (tools/services-allow.sh)\nInclude %s\n' "$(tx "yayımlanmış servis adresleri" "published service addresses")" "$OUT" >> "$ALLOW" || exit 1
    inc=1; log "$(txf "csf.allow'a Include satırı eklendi: %s" "Include line added to csf.allow: %s" "$OUT")"
fi
prevf=""
if [ "$changed" = 1 ]; then
    prevf=$(mktemp) && { cat "$OUT" > "$prevf" 2>/dev/null || :; }   # fark için eski hâl (yoksa boş)
    { printf '%s\n' "$(txf '# güncellendi %s — elle düzenlemeyin, tools/services-allow.sh yeniden yazar' '# updated %s - do not edit by hand, tools/services-allow.sh rewrites it' "$(date '+%Y-%m-%d %H:%M')")"; printf '%s' "$body"; } > "$OUT.tmp.$$" && mv -f "$OUT.tmp.$$" "$OUT" || { rm -f "$prevf"; exit 1; }
    log "$(txf "izin listesi güncellendi: %s IP / aralık" "allow list updated: %s IPs / ranges" "$total")"
fi
# Include satırı yeni eklendiyse CSF dosyayı ancak yeniden yüklemede okur (ilk kurulum); yalnız içerik değiştiyse fark kümeye uygulanır
if [ "$inc" = 1 ]; then "$CSF_BIN" -r >/dev/null 2>&1 && log "$(tx "csf -r çalıştı" "csf -r ran")"
elif [ "$changed" = 1 ]; then
    if live_apply "$prevf" "$OUT"; then log "$(txf "izin kümesine uygulandı (%s), csf -r gerekmedi" "applied to the allow set (%s), csf -r not needed" "$LIVE_MSG")"
    else "$CSF_BIN" -r >/dev/null 2>&1 && log "$(tx "csf -r çalıştı" "csf -r ran")"; fi
fi
rm -f "$prevf"
exit 0
