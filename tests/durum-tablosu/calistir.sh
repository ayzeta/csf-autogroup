#!/bin/bash
# Durum × ekran tablosu: panelin her ekranının (IP kartı, Dikkat edilecekler, Aktif blok banları, İzlenenler,
# Geçmiş menüsü, banla penceresi) her ban durumunda hangi eylemleri sunduğunu motorun gerçek çıktısıyla çıkarır
# ve kurallara göre denetler (render.js). Sunucuda değil, geliştirme makinesinde çalışır; bash ve node gerekir.
# CSF, DNS ve diğer dış araçlar bin/ altındaki taklitlerdir; hiçbir şey sisteme yazılmaz.
#
#   bash tests/durum-tablosu/calistir.sh        tablo + kural sonucu
#   bash tests/durum-tablosu/calistir.sh -q     yalnız kural sonucu (ihlal varsa çıkış kodu 1)
#   AG_KOK=cvbkl,cvbklm bash …/calistir.sh -q   yalnız adı verilen kökler (virgüllü, * kalıbı olur: 'cv*'): yeni ya da değişen
#       kuralı saniyeler içinde denemek için (tam koşu ~10 dk). Öteki köklerde motor çağrılmaz, kurallar atlanır; ekran tablosu
#       (render.js) ve K7 bütün kökleri ister, atlanır. Kural tam koşuda bir kez daha koşulmadan bitmiş sayılmaz.
#
# Senaryolar: ağ 151.80.0.0/16, blok 151.80.7.0/24, IP 151.80.7.9 (taklit DNS'te AS16276, FR).
# KARAR DOSYASI (1.16.55): bu takım durum dosyalarını motorun dışından yazıp durum ister — karar dosyası okunmaz, her istek hesaplar
# (dosyalı yolun eşdeğerliği tests/olcek'te sınanır)
export AG_KARAR=0
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
export NET_RIS_URL="file:///yok/ris" NET_RIS6_URL="file:///yok/ris6" NET_NRO_URL="file:///yok/nro" NET_NAMES_URL="file:///yok/names"   # ağ verisi (tools/net-data.sh) testte internetten indirilmez; indiren kök kendi örneğini verir
W="$(mktemp -d)"; trap '[ -n "${AG_KEEP:-}" ] && echo "kökler duruyor: $W" || rm -rf "$W"' EXIT   # AG_KEEP=1: inceleme için kökler silinmez
mkdir -p "$W/out" "$W/bin"; cp "$H"/bin/* "$W/bin/"; chmod +x "$W"/bin/*
wp() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
NOW=$(date +%s); DT=$(LC_ALL=C date '+%a %b %d %H:%M:%S %Y')

# İlerleme: AG_ILERLEME=dosya verilirse her kök kurulurken ve her kural sonuçlanınca o dosyaya saatli bir satır yazılır (koşu ~25 dk
# sürer, sonuç tablosu en sonda basılır; yarıda kalan ya da takılan koşuda nerede kaldığı buradan okunur)
PROG="${AG_ILERLEME:-/dev/null}"; : > "$PROG" 2>/dev/null || PROG=/dev/null
ilerle() { printf '%s %s\n' "$(date +%T)" "$1" >> "$PROG"; }
kok_on() {   # şu anki kök ($R) AG_KOK süzgecinde mi (süzgeç yoksa hepsi)
    [ -z "${AG_KOK:-}" ] && return 0
    local p n="${R##*/}"; for p in ${AG_KOK//,/ }; do [[ "$n" == $p ]] && return 0; done; return 1
}
SKIPN=0
mk() {   # ad → temiz kök: boş listeler, sınırlar, taklit araçlar
    R="$W/roots/$1"; D="$R/etc/csf/csf.deny"; T="$R/var/lib/csf/csf.tempban"; A="$R/etc/csf/csf.allow"; C="$R/var/lib/csf_autogroup/counter"
    kok_on || return 0                     # süzgeç dışı kök kurulmaz
    ilerle "kök $1"
    mkdir -p "$R/app" "$R/etc/csf" "$R/var/lib/csf" "$R/var/lib/csf_autogroup"
    D="$R/etc/csf/csf.deny"; T="$R/var/lib/csf/csf.tempban"; A="$R/etc/csf/csf.allow"; C="$R/var/lib/csf_autogroup/counter"
    : > "$D"; : > "$T"; : > "$C"; printf '127.0.0.1\n' > "$A"; : > "$R/etc/csf/csf.ignore"; : > "$R/etc/csf/csf.rignore"
    printf '%s\n' 'DENY_IP_LIMIT = "200"' 'DENY_TEMP_IP_LIMIT = "100"' > "$R/etc/csf/csf.conf"
    # CSF'in bölge dosyaları: ülke / ASN banı yalnız bunlar varken işler (csf.pl); test ağı 151.80.0.0/16 = AS16276 FR (taklit DNS)
    mkdir -p "$R/var/lib/csf/zone"; for z in fr as16276; do echo 151.80.0.0/16 > "$R/var/lib/csf/zone/$z.zone"; done
    cp "${AG_ENGINE:-$REPO/csf_autogroup.sh}" "$R/app/csf_autogroup.sh"   # AG_ENGINE: yeni kuralı eski motorla sınamak için
    # CSF'in iplookup'ı (lfd'nin CC_IGNORE kararı) taklit modülden: gerçek CSF kurulu makinede de gerçek coğrafi veri okunmasın
    mkdir -p "$W/lib/ConfigServer"; cp "$REPO/tests/durum-tablosu/LookUpIP.pm" "$W/lib/ConfigServer/LookUpIP.pm"
    printf '%s\n' "MSG_LANG=tr" "ALERT_MAIL=" "DENY_FILE=$D" "CSF_CONF=$R/etc/csf/csf.conf" "CSF_BIN=$W/bin/csf" \
        "CSF_VAR=$R/var/lib/csf" "LOG_FILE=$R/autogroup.log" "SAYAC_FILE=$C" "IMUNIFY_BIN=$W/bin/imunify360-agent" "CSF_LIB=$W/lib" \
        "RULE_B24_SLOW_ON=0" "LFD_LOG=$R/lfd.log" "OWNER_SOURCES=cymru,ripestat" "WEBSHIELD_LOG=$R/ws.log" > "$R/app/config.env"   # sahip sırası sabit: taklit Cymru bütün deneme adreslerini, taklit RIPEstat yalnız 151.80'i bilir; WebShield günlüğü kökün kendi (yoksa yok: makinenin gerçeği okunmaz)
    : > "$R/lfd.log"
    # LFD_LOG her kökte KENDİ boş dosyası (1.16.8): ayarsız kök makinenin GERÇEK /var/log/lfd.log'unu okuyordu — aynı makinede gerçek CSF
    # testi koşarken (ya da test makinesinin kendi banlarıyla) ilgisiz kökte izinli IP ihlali doğuyor, o da deneme önbelleğini ilk turda
    # kuruyordu ("CDN arkasındaki site" kuralı sonradan eklenen günlük satırını göremeyip düşüyordu; ölçüldü 2026-12-01). Günlük isteyen
    # kural kendi satırlarını bu dosyaya yazar
    # RULE_B24_SLOW_ON=0 (1.15.177): dağınık yolun kuralları onu kendi günlükleriyle açar (RULE_B24_SLOW_ON=1); öteki kökler yalnız sınadığı
    # yolu çalıştırsın
}
# $R/bin: yalnız o köke özel taklit araçlar (ör. ipset; ortak $W/bin'e konsa "ipset yok" varsayan kurallar değişir)
run() { kok_on || return 0; env SIM_ROOT="$R" PATH="$R/bin:$W/bin:/usr/bin:/bin" AG_BY=root bash "$R/app/csf_autogroup.sh" "$@"; }
single() { printf '%s\n' "$1 # lfd: ($2) Failed login from $1 (FR/France/-): 5 in the last 3600 secs - ${3:-$DT}" >> "$D"; }   # 3. parametre: tarih
dump() {
    run --status --json > "$W/out/$1.status.json" 2>/dev/null
    run --lookup 151.80.7.9 --json > "$W/out/$1.lookup.json" 2>/dev/null
    run --inside 151.80.7.0/24 --json > "$W/out/$1.in24.json" 2>/dev/null
    run --inside 151.80.0.0/16 --json > "$W/out/$1.in16.json" 2>/dev/null
    run --obj-state 151.80.7.9 151.80.7.0/24 151.80.0.0/16 --json > "$W/out/$1.now.json" 2>/dev/null   # Geçmiş öğelerinin kaydı (states)
}
quiet() { run "$@" >/dev/null 2>&1; }

mk none;       dump none
mk single;     single 151.80.7.9 sshd; dump single
mk temp;       printf '%s\n' "$NOW|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9" >> "$T"; dump temp
mk watched;    printf '%s\n' "$NOW|151.80.7.0/24||inout|43200|csf_autogroup: temp block 151.80.7.0/24" >> "$T"
               printf '%s\n' "151.80.7 $(date +%F)" >> "$C"; dump watched
mk b24auto;    for x in 1 2 3 4 5 6; do single 151.80.7.$x sshd; done; quiet; dump b24auto
mk b24full;    quiet --action ban24 151.80.7; dump b24full
mk b24part;    quiet --action ban24 151.80.7 --mode svc --svc web; dump b24part
mk b16full;    quiet --action ban16 151.80; dump b16full
mk b16part;    quiet --action ban16 151.80 --mode svc --svc ssh; dump b16part
mk b16p_b24f;  quiet --action ban16 151.80 --mode svc --svc ssh; quiet --action ban24 151.80.7; dump b16p_b24f
mk b16f_other; printf '%s\n' "151.80.0.0/16 # Manually denied: hosting range - $DT" >> "$D"; single 151.80.8.4 sshd; dump b16f_other
mk cc;         printf '%s\n' 'CC_DENY = "FR"' >> "$R/etc/csf/csf.conf"; single 151.80.7.5 sshd; quiet; dump cc
mk wl;         printf '%s\n' "151.80.7.0/24 # müşteri" >> "$A"; for x in 1 2 3 4 5 6; do single 151.80.7.$x sshd; done; quiet; dump wl
mk alwip;      printf '%s\n' "151.80.7.9 # ofis" >> "$A"; dump alwip          # tek IP izni: Geçmiş menüsü "IP'yi banla" sunmaz (kartla aynı)
mk review16;   for x in 7.1 7.2 8.1 8.2 9.1 10.1; do single 151.80.$x sshd; done; quiet; dump review16
mk partopen;   quiet --action ban24 151.80.7 --mode svc --svc web
               for x in 1 2 3; do single 151.80.7.$x sshd "$(LC_ALL=C date -d '+1 min' '+%a %b %d %H:%M:%S %Y')"; done; dump partopen

# ── motor kuralları (ekran dışı): yazılan satırlar ve uyarılar ──
MF=0; ML=""
mcheck() { kok_on || { SKIPN=$((SKIPN + 1)); return; }; [ -n "$2" ] || { ML+="  ✗ motor: $1 (kuralın komutu boş)"$'\n'; MF=$((MF + 1)); return; }   # tırnak hatası sessizce geçmesin
    if eval "$2"; then ML+="  ✓ $1"$'\n'; ilerle "  ✓ $1"; else ML+="  ✗ motor: $1"$'\n'; MF=$((MF + 1)); ilerle "  ✗ $1"; fi; }
R="$W/roots/b24part"
mcheck "web kısmi banı UDP 443'ü de kapatır (HTTP/3)" "grep -q '^udp|in|d=443|s=151.80.7.0/24 ' '$R/etc/csf/csf.deny'"
# P15 (1.15.143): Kontrol edilecekler'in HER satırı düşme tarihini motordan taşır ("drop"; panel hesaplamaz). Önce yalnız izinli satırlarda
# vardı, öteki türlerde panel son kayıt + kontrol süresinden kendisi hesaplıyordu
mcheck "düşme tarihi motordan: Kontrol edilecekler'in her satırında drop (şüpheli ağ, açık servis, izinli)" "node -e 'let n=0; for (const k of [\"review16\",\"partopen\",\"wl\"]) { const s=JSON.parse(require(\"fs\").readFileSync(\"$W/out/\"+k+\".status.json\",\"utf8\")); for (const r of s.review||[]) { n++; if (!(r.drop > r.t - 1)) process.exit(1) } } process.exit(n ? 0 : 2)'"
mk b24exc; quiet --action ban24 151.80.7 --mode exc --svc web
mcheck "istisnada Web açıkken UDP 443 iki yönde açık" "grep -q '^udp|in|d=443|s=151.80.7.0/24 ' '$A' && grep -q '^udp|out|s=443|d=151.80.7.0/24 ' '$A'"
# "Başka portlar"da /udp: son eksiz TCP, "443/udp" ve "5000-5010/udp" UDP (kısmi ban, istisna satırları, kiralık liste kuralı)
mk b24udp; quiet --action ban24 151.80.7 --mode svc --svc ftp --ports '8080,443/udp,5000-5010/udp'
mcheck "kısmi ban: ek portta /udp → UDP satırı (tekil ve aralık), son eksiz TCP; yorumda ports= işareti korunur" "grep -q '^tcp|in|d=21,8080|s=151.80.7.0/24 ' '$R/etc/csf/csf.deny' && grep -q '^udp|in|d=443|s=151.80.7.0/24 ' '$R/etc/csf/csf.deny' && grep -q '^udp|in|d=5000_5010|s=151.80.7.0/24 ' '$R/etc/csf/csf.deny' && grep -q ';ports=8080,443/udp,5000-5010/udp\]' '$R/etc/csf/csf.deny' && ! grep -q '^tcp|in|d=[0-9,_]*443[0-9,_]*|' '$R/etc/csf/csf.deny'"
mk b24exu; quiet --action ban24 151.80.7 --mode exc --svc ssh --ports '53/udp'
mcheck "istisna: ek portta /udp → UDP iki yönlü izin (TCP 53 açılmaz)" "grep -q '^udp|in|d=53|s=151.80.7.0/24 ' '$A' && grep -q '^udp|out|s=53|d=151.80.7.0/24 ' '$A' && ! grep -q '^tcp|in|d=53|s=151.80.7.0/24' '$A'"
mk b24udpx; quiet --action ban24 151.80.7 --mode svc --ports '443/xyz'
mcheck "ek port deseni: bilinmeyen son ek reddedilir (ban konmaz)" "! grep -q 's=151.80.7.0/24' '$R/etc/csf/csf.deny' && ! grep -q '^151.80.7.0/24' '$R/etc/csf/csf.deny'"
mk oldpart;    for x in 7.1 7.2 8.1 8.2 9.1 10.1; do single 151.80.$x sshd; done; quiet --action ban16 151.80 --mode svc --svc web --keep; quiet
mcheck "kısmi bandan önceki tekiller şüpheli ağ uyarısı üretmez" "! grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\"' '$R/var/lib/csf_autogroup/events.jsonl'"
printf 'WARN16_151.80 %s\n' "$(date +%F)" >> "$C"          # bugün bandan önce bildirilmiş say
for x in 20.1 21.1 22.1 23.1 24.1; do printf '%s|151.80.%s||in|3600|lfd: (sshd) Failed SSH login from 151.80.%s\n' "$(( $(date +%s) + 5 ))" "$x" "$x" >> "$T"; done
quiet
mcheck "kısmi bandan sonraki yeni saldırılar aynı gün de bildirilir" "grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\".*\"after\":' '$R/var/lib/csf_autogroup/events.jsonl'"
mk legacy;     printf '%s\n' "tcp|in|d=80,443|s=151.80.0.0/16 # csf_autogroup: elle /16 kısmi ban (root) [svc=web] - do not delete - $DT" >> "$D"; quiet; quiet
mcheck "eski kısmi web banına UDP 443 bir kez eklenir" "[ \$(grep -c '^udp|in|d=443|s=151.80.0.0/16 ' '$D') = 1 ]"

# sağlayıcı banı (1.17): eklentinin KENDİ kuralıyla (kiralık liste aracı), sağlayıcı başına kural. CSF'in ayarına yazılmış sağlayıcı kodu
# (eski sürümün yazdığı ya da elle yazılmış) devralınır; kural kurulu ölçülünce kod CSF'in ayarından silinir — ülke kodu ve kullanıcının
# port listesi kalır. ipset yoksa devralma yapılmaz: kod CSF'te kalır, okuyucular onu banlı gösterir. Sağlayıcı banı kapalıyken elle
# yazılmış koda dokunulmaz.
# AĞ VERİSİ FİKSTÜRÜ (1.18.12): şu anki kökte duyurulan aralık dizini (net/ris.idx; tools/net-data.sh'ın biçimi: "adres+uzunluk onaltılık,
# eş, AS", 47 karakter, sıralı) + onu okuyan iki araç. Durum satırı ve .refreshed taze yazılır: tur indirmeyi denemez. RISN="AS=ad;AS=ad"
# verilirse ad dizini de (names.idx, 95 karakter). Sağlayıcı verisinin tek kaynağı bu dizin (eski ASN tablosu fikstürlerinin yerine)
riskur() {   # [ASN a.b.c.d/uzunluk]…
    kok_on || return 0
    local d="$R/var/lib/csf_autogroup/net" a p o1 o2 o3 o4 x nf=ris
    mkdir -p "$d" "$R/app/tools"; cp "$REPO/tools/asn-cidr.pl" "$REPO/tools/net-lookup.pl" "$R/app/tools/"
    while [ $# -ge 2 ]; do a="$1"; p="$2"; shift 2; IFS=. read -r o1 o2 o3 o4 <<< "${p%/*}"
        printf '%-47s\n' "$(printf '%02x%02x%02x%02x%02x' "$o1" "$o2" "$o3" "$o4" "${p#*/}") 300 $a"; done | LC_ALL=C sort > "$d/ris.idx"
    printf 'ris|%s|%s||0|0\n' "$(grep -c . "$d/ris.idx")" "$(date +%s)" > "$d/status"
    if [ -n "${RISN:-}" ]; then nf=ris,names
        while IFS= read -r -d ';' x; do [ -n "$x" ] && printf '%-95s\n' "$(printf '%010d %s' "${x%%=*}" "${x#*=}")"; done <<< "$RISN;" | LC_ALL=C sort > "$d/names.idx"
        printf 'names|%s|%s||0|0\n' "$(grep -c . "$d/names.idx")" "$(date +%s)" >> "$d/status"; fi
    date +%s > "$d/.refreshed"
    grep -q '^NET_FILES=' "$R/app/config.env" || echo "NET_FILES=$nf" >> "$R/app/config.env"
}
provkur() {  # ad → kök + araçlar + taklit ipset (her komutu kabul eder) + ağ verisinin duyurulan aralık dizini
    mk "$1"; kok_on || return 0
    mkdir -p "$R/app/tools" "$R/bin" "$R/var/lib/csf_autogroup/asn"; cp "$REPO"/tools/*.sh "$REPO"/tools/*.pl "$R/app/tools/"
    printf '#!/bin/bash\ncase "$1" in restore) cat > /dev/null ;; esac\nexit 0\n' > "$R/bin/ipset"; chmod +x "$R/bin/ipset"
    # taklit iptables (yalnız bu kökler): her komut başarılı, silme (-D) "kural yok" der (araçların "sil, kalmayana kadar" döngüleri biter),
    # mangle PREROUTING'te kiralık liste atlaması başta görünür (aracın sıra denetimi)
    printf '%s\n' '#!/bin/bash' 'case " $* " in *" -D "*) exit 1 ;; esac' \
        'case "$*" in *"-S PREROUTING"*) printf -- "-P PREROUTING ACCEPT\n-A PREROUTING ! -i lo -j AG_CLOUD\n" ;; *"-S LOCALINPUT"*) echo "-N LOCALINPUT" ;; esac' 'exit 0' > "$R/bin/iptables"; chmod +x "$R/bin/iptables"
    riskur 396982 34.64.0.0/16 14061 45.55.0.0/16
}
# zamanlanmış tur (AG_BY yok: cron) sağlayıcı olaylarına kim alanı yazmaz; panelin başlattığı işlem (AG_BY dolu) yazar. Önce her
# zaman "root" yazılıyordu (ölü "${AG_BY:-cron}" yedeği): canlıda turun taşıma olayı "root tarafından" göründü
provkur provby; printf '%s\n' 'CC_DENY_PORTS = "AS396982"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' >> "$R/etc/csf/csf.conf"
kok_on && env -u AG_BY SIM_ROOT="$R" PATH="$R/bin:$W/bin:/usr/bin:/bin" bash "$R/app/csf_autogroup.sh" >/dev/null 2>&1
mcheck "sağlayıcı banı: zamanlanmış turun yazdığı olaylar kim alanı taşımaz (panel 'root tarafından' demez)" \
    "grep -q '\"type\":\"provider\".*\"op\":\"migrate\"' '$R/var/lib/csf_autogroup/events.jsonl' && ! grep '\"type\":\"provider\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"by\"'"
# ASN verisinde aralığı olmayan sağlayıcı (durum satırı hatalı: "nodata") kiralık listelerin "inemeyen liste var, saatte bir yeniden dene"
# işaretini (.refreshed.retry) KURMAZ: kiralık listeler eksiksiz inmişken her saat yeniden indirilmez. Sağlık kaydı da onu kiralık liste saymaz
provkur provrt; kok_on && { printf '198.51.100.0/24\n' > "$R/lst.txt"
    printf '%s\n' CLOUD_BAN=1 CLOUD_SOURCES= "CLOUD_EXTRA=\"test|file://$R/lst.txt\"" ASN_BAN=1 ASN_LIST=AS396982,AS64777 >> "$R/app/config.env"; }
quiet
mcheck "sağlayıcı banı: verisi olmayan sağlayıcı kiralık listeleri saatte bir yeniden indirtmez (.retry yok; liste inmiş, sağlayıcı satırı hatalı)" \
    "[ -s '$R/var/lib/csf_autogroup/cloud/x-test.txt' ] && grep -q '^as64777|.*|nodata|' '$R/var/lib/csf_autogroup/cloud/status' && [ -s '$R/var/lib/csf_autogroup/cloud/.refreshed' ] && [ ! -e '$R/var/lib/csf_autogroup/cloud/.refreshed.retry' ]"
# liste üreten araç çalışamazsa (asn-cidr.pl yok) günlük GERÇEK sebebi söyler; önce yalnız liste aracının "ASN verisinde aralığı yok" satırı vardı
provkur provlf; kok_on && { rm -f "$R/app/tools/asn-cidr.pl"; printf '%s\n' ASN_BAN=1 ASN_LIST=AS396982 >> "$R/app/config.env"; }
quiet
mcheck "sağlayıcı banı: liste aracı çalışamazsa günlük sebebi söyler (üretilemedi + çıkış kodu), kural kurulmuş sayılmaz" \
    "grep -qE 'üretilemedi|could not be built' '$R/autogroup.log' && [ ! -s '$R/var/lib/csf_autogroup/cloud/as396982.txt' ] && ! grep -q '^asn=AS396982' '$R/var/lib/csf_autogroup/provider' 2>/dev/null"
provkur prov;  printf '%s\n' 'CC_DENY = "VN,AS14061"' 'CC_DENY_PORTS = "AS396982"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' >> "$R/etc/csf/csf.conf"
quiet
mcheck "sağlayıcı banı: CSF'in ayarındaki kodlar devralınır, kural kurulunca oradan silinir; ülke kodu kalır" \
    "grep -q '^CC_DENY = \"VN\"' '$R/etc/csf/csf.conf' && grep -q '^CC_DENY_PORTS = \"\"' '$R/etc/csf/csf.conf' && grep -q '^ASN_BAN=1' '$R/app/config.env' && grep -qE '^ASN_LIST=AS(14061,AS396982|396982,AS14061)' '$R/app/config.env'"
mcheck "sağlayıcı banı: devralınan kural CSF'tekiyle aynı (CC_DENY → her şey, CC_DENY_PORTS 80,443 + 443 → web)" \
    "grep -q 'as14061=all::' '$R/app/config.env' && grep -q '^p as14061 all - -' '$R/var/lib/csf_autogroup/cloud/ports' && grep -qE '^p as396982 svc 80,443 443' '$R/var/lib/csf_autogroup/cloud/ports'"
mcheck "sağlayıcı banı: uygulanan durum kaydı yeni biçimde, olaylar devralma + taşıma + uygulanan liste" \
    "grep -q '^v=2' '$R/var/lib/csf_autogroup/provider' && grep -q '\"type\":\"provider\".*\"op\":\"take\"' '$R/var/lib/csf_autogroup/events.jsonl' && grep -q '\"type\":\"provider\".*\"op\":\"migrate\"' '$R/var/lib/csf_autogroup/events.jsonl' && grep -q '\"type\":\"provider\",\"asn\":\"AS396982\",\"all\":\"AS14061\",\"mode\":\"own\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mcheck "sağlayıcı banı: durum çıktısında banlı sağlayıcı kendi kuralıyla (how, aralık sayısı, portlar sonda)" \
    "run --status --json 2>/dev/null > '$W/out/prov.st.json'; grep -q '\"asn\":\"396982\",\"name\":\"[^\"]*\",\"how\":\"ports\",\"n\":1,\"tcp\":\"80,443\",\"udp\":\"443\",\"n6\":0}' '$W/out/prov.st.json' && grep -q '\"asn\":\"14061\",\"name\":\"[^\"]*\",\"how\":\"all\",\"n\":1,\"tcp\":\"\",\"udp\":\"\",\"n6\":0}' '$W/out/prov.st.json'"
# sağlayıcının listesi aracın durum dosyasında satırdır ama KİRALIK LİSTE değildir: panelin kiralık liste kaynakları (cloud.src) onu taşımaz
# (önce katmanın "son indirme" saati ve alınamayan liste sayısı sağlayıcı listelerini de sayıyordu; haftalık özet ve yenileme tablosu da)
mcheck "sağlayıcı banı: sağlayıcının listesi kiralık liste kaynağı sayılmaz (durum dosyasında var, cloud.src'de yok)" \
    "grep -q '^as396982|' '$R/var/lib/csf_autogroup/cloud/status' && grep -q '\"cloud\":{' '$W/out/prov.st.json' && ! grep -o '\"cloud\":{.*\"cc\":' '$W/out/prov.st.json' | grep -o '\"src\":\[[^]]*\]' | grep -q '\"n\":\"as[0-9]'"
e0=$(kok_on && grep -c '"type":"provider"' "$R/var/lib/csf_autogroup/events.jsonl"); c0=$(kok_on && cksum < "$R/etc/csf/csf.conf"); quiet
mcheck "sağlayıcı banı: ikinci turda değişiklik yok (olay yok, csf.conf aynı)" "[ \"\$(grep -c '\"type\":\"provider\"' '$R/var/lib/csf_autogroup/events.jsonl')\" = '$e0' ] && [ \"\$(cksum < '$R/etc/csf/csf.conf')\" = '$c0' ]"
quiet --config set ASN_BAN=0; quiet --prov-apply
mcheck "sağlayıcı banı kapatılınca kural kalkar, CSF'in ayarına geri yazılmaz" \
    "! [ -s '$R/var/lib/csf_autogroup/cloud/active' ] && ! [ -e '$R/var/lib/csf_autogroup/provider' ] && grep -q '^CC_DENY_PORTS = \"\"' '$R/etc/csf/csf.conf' && grep -q '^CC_DENY = \"VN\"' '$R/etc/csf/csf.conf'"
# eski sürüm ortak port listesini kendisi yazdıysa (ports=1) ve CC_DENY_PORTS boşaldıysa kullanıcının önceki değeri geri gelir
provkur prov2; printf '%s\n' 'CC_DENY_PORTS = "AS396982"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' >> "$R/etc/csf/csf.conf"
kok_on && { printf 'asn=AS396982\nports=1\nprev_tcp=22\nprev_udp=\nself=\n' > "$R/var/lib/csf_autogroup/provider"; printf '%s\n' ASN_BAN=1 ASN_LIST=AS396982 >> "$R/app/config.env"; }
quiet
mcheck "sağlayıcı banı: eski sürümün yazdığı ortak port listesi, kod silinince kullanıcının önceki değerine döner" \
    "grep -q '^CC_DENY_PORTS = \"\"' '$R/etc/csf/csf.conf' && grep -q '^CC_DENY_PORTS_TCP = \"22\"' '$R/etc/csf/csf.conf' && grep -q '^CC_DENY_PORTS_UDP = \"\"' '$R/etc/csf/csf.conf'"
# ipset yok (düz kök): kural kurulamaz → devralma yok, CSF'in ayarı ve config.env değişmez; okuyucular CSF'te duran kodu banlı gösterir
mk prov3;      printf '%s\n' 'CC_DENY = "AS14061"' 'CC_DENY_PORTS = "AS396982"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' >> "$R/etc/csf/csf.conf"
before=$(kok_on && grep '^CC_DENY' "$R/etc/csf/csf.conf"); quiet
mcheck "sağlayıcı banı: ipset yoksa devralma yapılmaz (CSF'in ayarı ve config.env aynı)" "[ \"\$(grep '^CC_DENY' '$R/etc/csf/csf.conf')\" = \"\$before\" ] && ! grep -q '^ASN_LIST=' '$R/app/config.env'"
mcheck "sağlayıcı banı: CSF'in ayarında duran kod banlı görünür (CSF'in kuralıyla: her şey / port listesi)" \
    "run --status --json 2>/dev/null > '$W/out/prov3.st.json'; grep -q '\"asn\":\"14061\",\"name\":\"[^\"]*\",\"how\":\"all\"' '$W/out/prov3.st.json' && grep -q '\"asn\":\"396982\",\"name\":\"[^\"]*\",\"how\":\"ports\",\"n\":[-0-9]*,\"tcp\":\"80,443\",\"udp\":\"443\",\"n6\":0}' '$W/out/prov3.st.json'"
# sağlayıcı banı kapalıyken (kaydedilmiş 0) elle yazılmış koda dokunulmaz
provkur prov4; printf '%s\n' 'CC_DENY_PORTS = "AS396982"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' >> "$R/etc/csf/csf.conf"
kok_on && printf '%s\n' ASN_BAN=0 >> "$R/app/config.env"
before=$(kok_on && grep '^CC_DENY' "$R/etc/csf/csf.conf"); quiet
# kayıtlı kuralı web olmayan sağlayıcı: durum çıktısı (IFS=, altında çağırır) kuralı varsayılan web diye yazıyordu — cl_pol CLOUD_MODES'u
# çağıranın IFS'iyle bölüyordu (gerçek CSF denemesi buldu, 2026-12-14); IP sorgusu aynı kuralı doğru veriyordu
provkur prov5; kok_on && printf '%s\n' ASN_BAN=1 ASN_LIST=AS396982 'CLOUD_MODES="aws=svc:web: as396982=svc::2222"' >> "$R/app/config.env"
quiet
mcheck "sağlayıcı banı: durum çıktısı ve IP sorgusu sağlayıcının kayıtlı kuralını aynı söyler (port 2222; varsayılan web değil)" \
    "run --status --json 2>/dev/null | grep -q '\"asn\":\"396982\",\"name\":\"[^\"]*\",\"how\":\"ports\",\"n\":1,\"tcp\":\"2222\",\"udp\":\"\",\"n6\":0}' && run --lookup 34.64.1.1 --json 2>/dev/null | grep -q '\"kind\":\"ccport\",\"what\":\"AS396982\",\"tcp\":\"2222\",\"udp\":\"\"}'"
R="$W/roots/prov4"
mcheck "sağlayıcı banı kapalıyken CSF'e elle yazılmış koda dokunulmaz" "[ \"\$(grep '^CC_DENY' '$R/etc/csf/csf.conf')\" = \"\$before\" ] && ! [ -s '$R/var/lib/csf_autogroup/cloud/active' ]"

# Kontrol edilecekler eskiyen kaydı bugünkü veriyle yeniden sınar: olay kaydından önceki (yalnız sayaçta tarihli) şüpheli ağ
# uyarısı, ölçütü bugün tutmuyorsa ya da saldırılan servisi başka bir katman kapatıyorsa listede kalmaz
rvhas() { run --status --json 2>/dev/null | grep -o '"review":\[.*\],"ignored"' | grep -q "\"cidr\":\"$1\""; }
mk rvstale;   printf 'WARN16_151.80 %s\n' "$(date -d '-3 days' +%F)" >> "$C"; single 151.80.7.1 sshd; single 151.80.8.1 sshd
mcheck "eski uyarı: tekilleri eşiğin altına inmişse Kontrol edilecekler'de kalmaz" "! rvhas 151.80.0.0/16"
mk rvgone;    printf 'WARN16_151.80 %s\n' "$(date -d '-3 days' +%F)" >> "$C"
mcheck "eski uyarı: dayandığı tekil banlar kalmamışsa listede kalmaz" "! rvhas 151.80.0.0/16"
mk rvcover;   printf 'WARN16_151.80 %s\n' "$(date -d '-3 days' +%F)" >> "$C"; printf '%s\n' 'CC_DENY = "FR"' >> "$R/etc/csf/csf.conf"
for x in 7.1 7.2 8.1 8.2 9.1; do single 151.80.$x sshd; done
for p in 7 8 9; do printf '151.80.%s|16276|FR|OVH - OVH SAS, FR|%s|151.80.0.0/16\n' "$p" "$NOW" >> "$R/var/lib/csf_autogroup/owners"; done   # sahibi bilinen IP'ler (sunucudaki gibi)
mcheck "eski uyarı: saldırılan servisi ülke/sağlayıcı/kiralık liste kapatıyorsa listede kalmaz" "! rvhas 151.80.0.0/16"
mk rvkeep;    printf 'WARN16_151.80 %s\n' "$(date -d '-3 days' +%F)" >> "$C"; for x in 7.1 7.2 8.1 8.2 9.1; do single 151.80.$x sshd; done
mcheck "eski uyarı: ölçütü bugün de tutuyorsa IP listesi ve servisiyle kalır" "run --status --json 2>/dev/null | grep -q '\"cidr\":\"151.80.0.0/16\",\"day\":\"[0-9-]*\",\"hist\":true[^]]*\"n\":5[^]]*\"svc\":\"ssh\"'"
# İzinli ama saldıran (lfd günlüğü; biçimler gerçek lfd 16.33'te ölçüldü): her saldırgan en geniş tutan grupta bir kez
lfdl() { printf '%s lin lfd[1001]: %s\n' "$(LC_ALL=C date -d "@$(( NOW - $1 ))" '+%b %e %H:%M:%S')" "$2" >> "$R/lfd.log"; }
lfdb() { lfdl "$1" "(sshd) Failed SSH login from $2 (FR/France/-): 5 in the last 3600 secs - *Blocked in csf* for 43200 secs [LF_SSHD]"; }
lfdi() { lfdl "$1" "Failed SSH login from $2 - ignored"; }
# sunucu IP'sinin denemeleri: durumun "accts" haritası (denemeler önbelleği; terminal IP sorgusu önbelleği kurar)
sacct() { run --lookup 203.0.113.10 >/dev/null 2>&1; run --status --json 2>/dev/null | grep -o '"accts":{.*' | grep -o '"203\.0\.113\.10":\[[^]]*\]'; }
rvrow() { run --status --json 2>/dev/null | grep -o '"review":\[.*\],"ignored"' | sed 's/^"review":\[//; s/,{"t":/\n{"t":/g' | grep -E "^\{\"t\":[0-9]+,\"type\":\"[a-z_0-9]+\",\"cidr\":\"$1\"" | head -n 1; }   # satır başına bir kayıt
mkl() { mk "$1"; kok_on || return 0; echo "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"; }
mkl aab;  printf '151.80.7.9 # müşteri\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "izinli IP lfd'de banlandı → 'Ban işlemiyor' (tam izin)" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\".*\"bk\":\"b\".*\"full\":1'"
# günlükte NUL bloğu (logrotate copytruncate, çökme): GNU grep "binary file matches" deyip sonraki satırları yazmıyordu → bloktan
# sonraki ban kaybolup eski "yoksaydı" kayıtları satırı belirliyordu (gerçek CSF testinde ölçüldü)
# izlenen blok turun ölçütüyle: sayaç tarihi izleme süresi (180 gün) içindeyse izleniyor; süresi dolan satır turun sonunda silinene
# kadar panel onu "izleniyor" (kalan gün negatif) gösteriyordu, tur ise kalıcıya almıyordu
mk watchexp; printf '%s\n' "151.80.7 $(date -d '-182 days' +%F)" "151.80.8 $(date -d '-179 days' +%F)" >> "$C"
mcheck "süresi dolmuş izleme İzlenenler'de yok, süresi içindeki var; IP kartı da aynı" "run --status --json 2>/dev/null | grep -o '\"pending\":\[[^]]*\]' | grep -q '\"prefix\":\"151.80.8\"' && ! run --status --json 2>/dev/null | grep -o '\"pending\":\[[^]]*\]' | grep -q '\"prefix\":\"151.80.7\"' && run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"pend\":\"\"'"
# lfd satırı tek tanım (P2 M-L, 1.16.44, AWK_LFD): lfd'nin ağ banı (NETBLOCK) satırındaki ilk adres aralığın ağ adresidir, tek IP banı
# değil. Önce izinli IP okuyucusu onu IP sayıyordu: ağ adresi izinliyse Kontrol edilecekler'de sahte "Ban işlemiyor" satırı açılırdı
mkl aanb; printf '151.80.7.0 # müşteri\n' >> "$A"
kok_on && lfdl 600 "(NETBLOCK) 151.80.7.0/24 (-) has had more than 4 blocks in the last 86400 secs - *Blocked in csf* [LF_TRIGGER]"
kok_on && lfdb 300 151.80.8.9
mcheck "lfd ağ banı satırı tek IP banı sayılmaz (izinli ağ adresine sahte 'Ban işlemiyor' yok); aynı günlükteki tek IP banı ban geçmişinde" \
    "! rvrow 151.80.7.0 | grep -q 'allow_' && run --lookup 151.80.8.9 --json 2>/dev/null | grep -q '\"bl\":\[\[\"t\"'"
# Imunify360 listeleri sayfa sayfa (1.16.44, imu_pages): izin listesi 1234 kayıt → hepsi önbellekte. Önce tek sayfada en çok 1000
# okunuyordu, fazlası sessizce düşüyordu (liste ban kararında kullanılır)
mk imupg; kok_on && { echo 1234 > "$R/imu.white"; quiet; }
mcheck "Imunify izin listesi sayfa sayfa: 1234 kaydın hepsi (sonuncusu 198.18.4.209)" \
    "[ \"\$(grep -c . '$R/var/lib/csf_autogroup/imunify_white')\" = 1234 ] && grep -q '^198\.18\.4\.209|' '$R/var/lib/csf_autogroup/imunify_white'"
mkl aanul; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdi 7200 151.80.7.9; head -c 4096 /dev/zero >> "$R/lfd.log"; printf '\n' >> "$R/lfd.log"; lfdb 600 151.80.7.9
mcheck "lfd günlüğünde NUL bloğundan sonraki ban da okunur → 'Ban işlemiyor'" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\".*\"bk\":\"b\".*\"full\":1'"
# satır, panelin yazdığı düşme anında düşer (son kayıt + REVIEW_DAYS, saatiyle): motor kayıtları gün gün topluyor, pencerenin
# ilk gününü bütünüyle tuttuğu için satır bir gün geç düşüyordu (kullanıcı: "24 Eki'de düşer" yazıyor, 24 Eki'de duruyor)
mkl aadrop1; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdi $(( 7 * 86400 + 3600 )) 151.80.7.9
mcheck "izinli IP satırı: son kayıt 7 gün + 1 saat önce → listeden düşmüş (panelin düşme tarihiyle aynı)" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
mkl aadrop2; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdi $(( 7 * 86400 - 3600 )) 151.80.7.9
mcheck "izinli IP satırı: son kayıt 7 gün − 1 saat önce → hâlâ listede" "[ -n \"\$(rvrow 151.80.7.9)\" ]"
mkl aai;  printf '151.80.7.9 # müşteri\n' >> "$A"; for x in 1 2 3; do lfdi $(( 600 * x )) 151.80.7.9; done
mcheck "IGNORE_ALLOW açıkken izinli IP yoksayıldı → 'lfd yoksaydı', 3 kez, tam izin" "rvrow 151.80.7.9 | grep -q '\"bk\":\"i\",\"cnt\":3,\"full\":1'"
rvt() { local r a b; r=$(rvrow "$1"); a="${r#*\"t\":}"; a="${a%%,*}"; b="${r#*\"ips\":[}"; b="${b#*\"t\":}"; b="${b%%,*}"; echo $((b - a)); }   # IP'nin son kaydı − satırın zamanı (saniye)
mcheck "izinli IP satırı: İşaretlendi ilk kayıt (30 dk önce), IP'nin zamanı son kayıt (10 dk önce)" "d=\$(rvt 151.80.7.9); [ \$d -ge 1150 ] && [ \$d -le 1250 ]"
mkl aay;  printf '151.80.7.9\n' >> "$R/etc/csf/csf.ignore"; lfdi 600 151.80.7.9
mcheck "csf.ignore IP'si yoksayıldı → 'Yoksayılıyor' (tam izin değil: elle ban işler)" "rvrow 151.80.7.9 | grep -q '\"bk\":\"i\",\"cnt\":1,\"full\":0'"
# Geçmiş'e kalıcı kayıt: tur, izinli IP'den ihlali IP başına günde bir olay olarak yazar (ikinci tur tekrar yazmaz)
mkl aaev; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdb 3600 151.80.7.9; quiet; quiet
mcheck "izinli IP'den ihlal: tur Geçmiş'e bir olay yazar (ssh, ban işlemiyor, 1 kez); ikinci tur tekrarlamaz" "[ \$(grep -c '\"type\":\"allow_viol\",\"cidr\":\"151.80.7.9\",\"svc\":\"ssh\",\"n\":1,\"kind\":\"b\"' '$R/var/lib/csf_autogroup/events.jsonl') = 1 ]"
# web kısmi banından sonra 2 kalıcı + 1 geçici SSH tekili (hiçbir eşik tek başına dolmaz, blok banlanmaz): açık servis
mk poev; quiet --action ban24 151.80.7 --mode svc --svc web; DT2=$(LC_ALL=C date -d '+2 min' '+%a %b %d %H:%M:%S %Y'); for x in 1 2; do single 151.80.7.$x sshd "$DT2"; done
printf '%s|151.80.7.3||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.3\n' "$(( $(date +%s) + 5 ))" >> "$T"; quiet; quiet
mcheck "açık servis: tur Geçmiş'e bir olay yazar (web kısmi banından sonra 3 SSH ihlali); ikinci tur tekrarlamaz" "[ \$(grep -c '\"type\":\"part_open\",\"cidr\":\"151.80.7.0/24\",\"svc\":\"web\".*\"n\":3' '$R/var/lib/csf_autogroup/events.jsonl') = 1 ]"
mkl aaevd; lfdb 3600 151.80.7.9; quiet
mcheck "izinsiz IP'nin banı işliyor: Geçmiş'e izinli ihlal olayı yazılmaz" "! grep -q '\"type\":\"allow_viol\"' '$R/var/lib/csf_autogroup/events.jsonl'"
# e-posta sınıfları (IE_*): tur bildirimi kapalıyken blok banı mail yazmaz; liste doluyor uyarısı aynı turda yine gider, ban bölümü girmez
mkm() { mk "$1"; kok_on || return 0; sed -i 's/^ALERT_MAIL=$/ALERT_MAIL=root@test.invalid/' "$R/app/config.env"; printf '%s\n' "SENDMAIL_BIN=$W/bin/sendmail" "DIGEST=0" "IE_RUN=$2" "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"; }   # boş lfd günlüğü: makinenin gerçek lfd.log'u maile karışmasın
mtext() { awk '/^Content-Type: text\/plain/ { f = 1 } f && /^--/ { exit } f && !/^Content-/ && NF' "$R/mails/01.eml" | base64 -d 2>/dev/null; }   # ilk mailin düz metni
amtext() { local f; for f in "$R"/mails/*.eml; do [ -e "$f" ] || continue; awk '/^Content-Type: text\/plain/ { g = 1 } g && /^--/ { exit } g && !/^Content-/ && NF' "$f" | base64 -d 2>/dev/null; done; }   # bütün maillerin düz metni
mkm mailcat1 1; for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
mcheck "IE_RUN=1: blok banı yazan tur bir e-posta gönderir, blok içinde" "[ \$(grep -c sendmail '$R/mail_calls.log') = 1 ] && mtext | grep -q '151.80.7.0/24'"
mkm mailcat0 0; for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
mcheck "IE_RUN=0: aynı tur e-posta göndermez" "[ ! -e '$R/mail_calls.log' ]"
mkm mailcatl 0; printf '%s\n' 'DENY_IP_LIMIT = "4"' 'DENY_TEMP_IP_LIMIT = "100"' > "$R/etc/csf/csf.conf"; for x in 1 2 3 4; do single 151.80.7.$x sshd; done; quiet
mcheck "IE_RUN=0, IE_LISTFULL=1: liste doluyor uyarısı tek mailde gider, blok banı bölümü girmez" "[ \$(grep -c sendmail '$R/mail_calls.log') = 1 ] && mtext | grep -q 'csf.deny' && ! mtext | grep -q '151.80.7.0/24'"
# gönderilemeyen mail kaybolmaz: kuyruğa alınır, sonraki tur gönderir (önce çıkış koduna bakılmıyordu; günlük işaret yazıldığı için
# o gün bir daha denenmiyordu)
mkm mailq 1; printf '%s\n' '#!/bin/bash' 'cat >/dev/null; echo "sendmail: bağlantı reddedildi" >&2; exit 75' > "$R/sm-fail"; chmod +x "$R/sm-fail"
echo "SENDMAIL_BIN=$R/sm-fail" >> "$R/app/config.env"; for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
mcheck "mail kuyruğu: gönderilemeyen mail kuyrukta, günlükte sebebiyle" "ls '$R/var/lib/csf_autogroup/mailq/'*.s >/dev/null 2>&1 && grep -q 'E-posta gönderilemedi (sendmail: bağlantı reddedildi)' '$R/autogroup.log'"
echo "SENDMAIL_BIN=$W/bin/sendmail" >> "$R/app/config.env"; quiet
mcheck "mail kuyruğu: sonraki tur bekleyen maili gönderir, kuyruk boşalır" "! ls '$R/var/lib/csf_autogroup/mailq/'*.s >/dev/null 2>&1 && mtext | grep -q '151.80.7.0/24'"
# uzun süren tur sebebini söyler: 2 saniyeyi aşan bölüm run olayına "steps" (yavaş mail gönderimi → "notify:N"), durum çıktısının
# tur listesinde 8. alan (panelin Tur süresi ipucu)
mkm slowmail 1; printf '%s\n' '#!/bin/bash' 'cat >/dev/null; sleep 3' > "$R/sm-slow"; chmod +x "$R/sm-slow"; echo "SENDMAIL_BIN=$R/sm-slow" >> "$R/app/config.env"
for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
mcheck "tur süresi: yavaş mail gönderimi run olayında 'notify' adımı olarak, durum listesinde de" "grep '\"type\":\"run\"' '$R/var/lib/csf_autogroup/events.jsonl' | tail -n 1 | grep -qE '\"steps\":\"([a-z0-9]+:[0-9]+,)*notify:[3-9]' && run --status --json 2>/dev/null | grep -qE '\"list\":\[\[[0-9]+,[0-9]+,\"[^\"]*\",[0-9]+,[0-9]+,[0-9]+,[0-9]+,\"[^\"]*notify:[3-9]'"
# izinli IP'den ihlal: kendi sınıfı (IE_REVIEW), maildeki izin kaydı panelle aynı (satır yorumuyla); yoksayılan IP bildirilmez
mkav() { mkm "$1" 1; echo "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"; printf '151.80.7.9 # Ofis yedek - Tue Oct 31 2023\n' >> "$A"; lfdb 3600 151.80.7.9; }
mkav avmail; quiet
mcheck "izinli IP ihlali: mail gider, izin kaydı yorumuyla (panelle aynı); olay kaynağında da yorum" "mtext | grep -q '151.80.7.9.*csf.allow: 151.80.7.9 (Ofis yedek - Tue Oct 31 2023)' && grep -q '\"type\":\"allow_viol\".*Ofis yedek' '$R/var/lib/csf_autogroup/events.jsonl'"
# deneme turu aynı bildirimi gösterir (önce bu üç bildirimi hiç hesaplamıyordu); olay, gün işareti ve mail yazılmaz, sonraki gerçek tur bildirir
mkav avdry; run --dry-run > "$W/out/avdry.txt" 2>&1
mcheck "deneme turu: izinli IP ihlali bildirimini gösterir; olay, işaret ve mail yazmaz" "grep -q '151.80.7.9.*csf.allow: 151.80.7.9 (Ofis yedek' '$W/out/avdry.txt' && ! grep -q '\"type\":\"allow_viol\"' '$R/var/lib/csf_autogroup/events.jsonl' 2>/dev/null && [ ! -s '$R/var/lib/csf_autogroup/allowviol.seen' ] && [ ! -e '$R/mail_calls.log' ]"
quiet
mcheck "deneme turundan sonraki gerçek tur bildirimi yine yapar" "grep -q '\"type\":\"allow_viol\"' '$R/var/lib/csf_autogroup/events.jsonl' && mtext | grep -q '151.80.7.9'"
mkav avcat; echo "IE_REVIEW=0" >> "$R/app/config.env"; quiet
mcheck "IE_REVIEW=0: izinli IP ihlali mail yazmaz (IE_RUN açık olsa da), Geçmiş'e yine yazılır" "[ ! -e '$R/mail_calls.log' ] && grep -q '\"type\":\"allow_viol\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mkav avign; quiet --action ignore 151.80.7.9 0; quiet
mcheck "yoksayılan IP: izinli ihlal olayı da maili de yazılmaz" "[ ! -e '$R/mail_calls.log' ] && ! grep -q '\"type\":\"allow_viol\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mkav avign2; printf '151.80.7.0/25 9999-12-31 root\n' > "$R/var/lib/csf_autogroup/ignored"; quiet
mcheck "IP'yi içine alan yoksayılmış aralık da bildirimi durdurur (panelle aynı kural)" "[ ! -e '$R/mail_calls.log' ] && ! grep -q '\"type\":\"allow_viol\"' '$R/var/lib/csf_autogroup/events.jsonl'"
# yoksayma kaydı kimi ve zamanı taşır; eski satırda zaman olay kaydından
mk igsince; quiet --action ignore 151.80.7.9 0
mcheck "yoksayma: Yoksayılanlar kaydında yoksayan ve zaman, IP kartında da" "run --status --json 2>/dev/null | grep -q '\"cidr\":\"151.80.7.9\",\"until\":\"9999-12-31\",\"by\":\"root\",\"since\":[0-9]' && run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"ign_by\":\"root\".*\"ign_t\":[0-9]'"
mk igold; quiet --action ignore 151.80.7.9 0; sed -i 's/^\(151\.80\.7\.9 [^ ]* [^ ]*\) [0-9]*$/\1/' "$R/var/lib/csf_autogroup/ignored"
mcheck "1.15.3 öncesi yoksayma satırı (zaman alanı yok): zaman olay kaydından" "grep -qx '151.80.7.9 9999-12-31 root' '$R/var/lib/csf_autogroup/ignored' && run --status --json 2>/dev/null | grep -q '\"cidr\":\"151.80.7.9\",\"until\":\"9999-12-31\",\"by\":\"root\",\"since\":[0-9]'"
mk igskip; printf '151.80.7.0/24 # müşteri\n' >> "$A"; printf '151.80.7.0/24 9999-12-31 root 1\n' > "$R/var/lib/csf_autogroup/ignored"; for x in 1 2 3 4 5 6; do single 151.80.7.$x sshd; done; quiet
mcheck "yoksayılan aralık izin yüzünden atlansa da 'atlandı' olayı/bildirimi yazılmaz" "! grep -q '\"type\":\"skip_wl\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mkl aano; lfdb 3600 151.80.7.9
mcheck "izinsiz IP banlandı → ban işliyor, listede yok" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
mkl aaport; printf 'tcp|in|d=22|s=151.80.7.9 # müşteri yalnız SSH\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "tek portluk izin: ban öteki portlarda işler → listede yok" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
mkl aagrp; printf '151.80.7.0/25 # müşteri ağı\n' >> "$A"; lfdb 3600 151.80.7.9; lfdb 3000 151.80.7.20
mcheck "izin aralığından 2 IP → tek 'İzinli aralık' satırı (IP'ler altında)" "rvrow 151.80.7.0/25 | grep -q '\"type\":\"allow_grp\".*\"aa\":2' && [ -z \"\$(rvrow 151.80.7.9)\" ]"
mkl aamix; printf '151.80.7.9\n151.80.7.10\n' >> "$A"; lfdb 3600 151.80.7.9; lfdb 3000 151.80.7.10; single 151.80.7.30 sshd
# rozet tek anlam: "Atlandı" yalnız turun eşiği dolup izin yüzünden banlamadığı blok. İzinli IP'lerin denemeleri ban sayılıp blok
# satırı kurulmaz (1.15.99'a kadar kuruluyordu: turun hiç değerlendirmediği blok "Atlandı" görünüyordu); her izinli IP kendi satırında
mcheck "/24'te 2 izinli + 1 izinsiz tekil: 'Atlandı' satırı kurulmaz, izinli IP'ler kendi satırında" "[ -z \"\$(rvrow 151.80.7.0/24)\" ] && rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\"' && rvrow 151.80.7.10 | grep -q '\"type\":\"allow_ban\"'"
mkl aaold; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdb $(( 9 * 86400 )) 151.80.7.9
mcheck "7 günden eski kayıt → listede yok" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
mkl aarot; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdb 172800 151.80.7.9; mv "$R/lfd.log" "$R/lfd.log.1"; gzip -f "$R/lfd.log.1"; : > "$R/lfd.log"
mcheck "döndürülmüş, sıkıştırılmış günlük (lfd.log.1.gz) sayılır" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\"'"
# Sunucunun kendi IP'si (taklit ip: 203.0.113.10; günlük tarihleri bugün: yalnız Kontrol edilecekler penceresi sayılır): lfd kendi adreslerini her zaman yoksayar → full=2; posta günlüğünden
# (csf.conf SMTPAUTH_LOG, exim biçimi) hangi hesapla denendiği, çoktan aza
mkl aaself; for x in 1 2 3; do lfdl $(( 600 * x )) "Failed SMTP AUTH login from 203.0.113.10 - ignored"; done
printf 'SMTPAUTH_LOG = "%s"\n' "$R/exim_mainlog" >> "$R/etc/csf/csf.conf"
printf '%s\n' "$(date +%F)"' 13:34:31 dovecot_login authenticator failed for H=(site-a.example) [203.0.113.10]:56816: 535 Incorrect authentication data (set_id=info@site-a.example)' \
    "$(date +%F)"' 14:48:59 dovecot_login authenticator failed for H=(site-b.example) [203.0.113.10]:36256: 535 Incorrect authentication data (set_id=info@site-b.example)' \
    "$(date +%F)"' 05:07:23 dovecot_login authenticator failed for H=(site-a.example) [203.0.113.10]:38634: 535 Incorrect authentication data (set_id=info@site-a.example)' \
    "$(date +%F)"' 06:00:00 dovecot_login authenticator failed for H=(x) [203.0.113.99]:1: 535 Incorrect authentication data (set_id=baska@site.example)' > "$R/exim_mainlog"
mcheck "sunucunun kendi IP'si yoksayıldı → 'Sunucunun kendi IP'si' (full=2), kaynak 'sunucu IP'si'" "rvrow 203.0.113.10 | grep -q '\"wl\":\"sunucu IP.si: 203.0.113.10\".*\"bk\":\"i\",\"cnt\":3,\"full\":2'"
mcheck "kendi IP'si: posta günlüğündeki hesaplar çoktan aza, yalnız bu IP'ninkiler (satırda tarama yok)" "sacct | grep -qF '[{\"s\":\"mail\",\"u\":\"info@site-a.example\",\"n\":2,\"p\":\"smtp\"},{\"s\":\"mail\",\"u\":\"info@site-b.example\",\"n\":1,\"p\":\"smtp\"}]' && ! rvrow 203.0.113.10 | grep -q acct"
# dovecot (POP3D_LOG / IMAPD_LOG, aynı dosya bir kez okunur): user=<hesap> … rip=IP; satır başına bir deneme (lfd gibi); exim ile birleşir
mkl aaselfd; lfdl 600 "Failed IMAP login from 203.0.113.10 - ignored"
printf 'SMTPAUTH_LOG = "%s"\nPOP3D_LOG = "%s"\nIMAPD_LOG = "%s"\n' "$R/exim_mainlog" "$R/maillog" "$R/maillog" >> "$R/etc/csf/csf.conf"
printf '%s\n' "$(date +%F)"' 05:07:23 dovecot_login authenticator failed for H=(site-a.example) [203.0.113.10]:38634: 535 Incorrect authentication data (set_id=info@site-a.example)' > "$R/exim_mainlog"
printf '%s\n' "$(LC_ALL=C date '+%b %e')"' 04:28:26 lin dovecot[570645]: imap-login: Login aborted: Connection closed (auth failed, 3 attempts in 21 secs) (auth_failed): user=<info@site-c.example>, method=PLAIN, rip=203.0.113.10, lip=203.0.113.10, TLS, session=<a>' \
    "$(LC_ALL=C date '+%b %e')"' 04:28:46 lin dovecot[570645]: pop3-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<info@site-a.example>, method=PLAIN, rip=203.0.113.10, lip=203.0.113.10, TLS, session=<b>' \
    "$(LC_ALL=C date '+%b %e')"' 04:29:00 lin dovecot[570645]: imap-login: Login aborted: Connection closed (auth failed, 3 attempts in 18 secs) (auth_failed): user=<info>, method=PLAIN, rip=203.0.113.100, lip=203.0.113.10, TLS, session=<c>' > "$R/maillog"
mcheck "kendi IP'si: dovecot satırı lfd gibi bir deneme sayılır, exim'inkilerle birleşir (1 + 1, 1); servisler ayrı ayrı (exim gönderme, dovecot okuma)" "sacct | grep -qF '[{\"s\":\"mail\",\"u\":\"info@site-a.example\",\"n\":2,\"p\":\"smtp,mread\"},{\"s\":\"mail\",\"u\":\"info@site-c.example\",\"n\":1,\"p\":\"mread\"}]'"
# döndürülmüş günlük (exim_mainlog-YYYYMMDD.gz, pencere içinde): hesaplar oradan da okunur, kaynak adı asıl dosya
mkl aaselfr; lfdl 600 "Failed SMTP AUTH login from 203.0.113.10 - ignored"
printf 'SMTPAUTH_LOG = "%s"\n' "$R/exim_mainlog" >> "$R/etc/csf/csf.conf"; : > "$R/exim_mainlog"
printf '%s\n' "$(date -d '-2 days' +%F)"' 05:07:23 dovecot_login authenticator failed for H=(site-r.example) [203.0.113.10]:38634: 535 Incorrect authentication data (set_id=info@site-r.example)' > "$R/exim_mainlog-20261011"; gzip -f "$R/exim_mainlog-20261011"
mcheck "kendi IP'si: döndürülmüş (gz) posta günlüğündeki hesap da listelenir" "sacct | grep -qF '[{\"s\":\"mail\",\"u\":\"info@site-r.example\",\"n\":1,\"p\":\"smtp\"}]'"
mkl aaselfa; printf '203.0.113.10 # kendi\n' >> "$A"; lfdl 600 "Failed SMTP AUTH login from 203.0.113.10 - ignored"
mcheck "kendi IP'si csf.allow'da da olsa önce 'sunucu IP'si' sayılır" "rvrow 203.0.113.10 | grep -q '\"wl\":\"sunucu IP.si: 203.0.113.10\".*\"full\":2'"
# Denemeler her IP için (sunucu IP'si değil de): durum haritası (IP listeleri), IP kartı, mail satırları. Tarihler bugün:
# yalnız Kontrol edilecekler penceresindeki satırlar sayılır
DTI=$(date '+%F %T'); DTS=$(LC_ALL=C date '+%b %e %H:%M:%S'); DTA=$(LC_ALL=C date '+%a %b %d %H:%M:%S.000000 %Y')
amail() { printf 'SMTPAUTH_LOG = "%s"\n' "$R/exim_mainlog" >> "$R/etc/csf/csf.conf"
    printf '%s dovecot_login authenticator failed for H=(x) [%s]:1: 535 Incorrect authentication data (set_id=%s)\n' "$DTI" "$1" info@site-a.example "$DTI" "$1" info@site-a.example "$DTI" "$1" info@site-b.example "$DTI" 198.51.100.77 baska@site.example > "$R/exim_mainlog"; }
mkav avacct; amail 151.80.7.9; quiet
mcheck "izinli IP: durumda deneme haritası (yalnız ekrandaki IP'ler), mail satırında denenen posta hesapları" "run --status --json 2>/dev/null | grep -q '\"accts\":{\"151.80.7.9\":\[{\"s\":\"mail\",\"u\":\"info@site-a.example\",\"n\":2,\"p\":\"smtp\"},{\"s\":\"mail\",\"u\":\"info@site-b.example\",\"n\":1,\"p\":\"smtp\"}\]}' && mtext | grep -q 'denenen posta hesapları: info@site-a.example (2 hatalı giriş), info@site-b.example (1 hatalı giriş)'"
mk lkacct; amail 198.51.100.77
mcheck "IP kartı: listede olmayan IP'nin de denedikleri (terminal önbelleği kurar, sonra JSON)" "run --lookup 198.51.100.77 2>/dev/null | grep -q 'Denemeler *denenen posta hesapları: info@site-a.example (2 hatalı giriş), baska@site.example (1 hatalı giriş), info@site-b.example (1 hatalı giriş)' && run --lookup 198.51.100.77 --json 2>/dev/null | grep -q '\"acct\":\[{\"s\":\"mail\",\"u\":\"info@site-a.example\",\"n\":2,\"p\":\"smtp\"},{\"s\":\"mail\",\"u\":\"baska@site.example\",\"n\":1,\"p\":\"smtp\"},{\"s\":\"mail\",\"u\":\"info@site-b.example\",\"n\":1,\"p\":\"smtp\"}\]'"
# denemeler önbelleğinin yaşı (1.16.43, bulgu 10): IP sorgusu ve durum çıktısı önbelleğin kurulduğu anı taşır (kart "günlüklerden … okundu")
mcheck "denemeler önbelleğinin zamanı IP sorgusunda ve durum çıktısında (önbellek dosyasının zamanı)" "at=\$(stat -c %Y '$R/var/lib/csf_autogroup/denemeler'); run --lookup 198.51.100.77 --json 2>/dev/null | grep -q \"\\\"acct_t\\\":\$at\" && run --status --json 2>/dev/null | grep -q '\"accts_t\":[0-9]'"
# İHLAL EDİLEN SERVİSLER TEK CEVAP (1.16.61; canlıda 129.121.74.149: lfd eşiğinin altında kaldığı için hiç banlanmamış, kartı "denenen posta
# hesapları" gösteriyor, ban penceresi "kayıtlı ihlal sebebi yok" diyordu). Ban geçmişi olmayan IP'nin exim denemesi: sorguda att smtp,
# aralık sorgusunda o IP serviste sayılı ve kaynağı deneme ("a":1); dovecot denemesi eklenince okuma da
mcheck "hiç banlanmamış IP'nin günlükteki exim denemesi sorguda ayrı alanda (try: Posta gönderme), ihlal (att) boş" "run --lookup 198.51.100.77 --json 2>/dev/null | grep -q '\"att\":{},\"try\":{\"smtp\":1}'"
# 1.16.63: deneme ihlal değil — aralık sorgusunda ihlal sayısına ve IP listesine GİRMEZ, ayrı alanda (tries) sayılır
mcheck "günlükteki deneme aralığın ihlal sayısına girmez, ayrı alanda (tries) sayılır" "x=\$(run --inside 198.51.100.0/24 --json 2>/dev/null); grep -q '\"tries\":{[^}]*\"smtp\":1' <<< \"\$x\" && ! grep -q '\"attacks\":{[^}]*\"smtp\"' <<< \"\$x\" && ! grep -q '\"a\":1' <<< \"\$x\""
printf 'POP3D_LOG = "%s"\nIMAPD_LOG = "%s"\n' "$R/maillog" "$R/maillog" >> "$R/etc/csf/csf.conf"
printf '%s lin dovecot[1]: imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<info@site-a.example>, method=PLAIN, rip=198.51.100.77, lip=203.0.113.10, TLS, session=<a>\n' "$DTS" > "$R/maillog"
rm -f "$R/var/lib/csf_autogroup/denemeler"; run --lookup 198.51.100.77 >/dev/null 2>&1
mcheck "günlükteki denemeler: dovecot denemesi Posta okuma olarak eklenir (try: gönderme + okuma)" "run --lookup 198.51.100.77 --json 2>/dev/null | grep -q '\"att\":{},\"try\":{\"smtp\":1,\"mread\":1}'"
# eski biçimli önbellek (5. sütunsuz; güncellemeden kalan) taze olsa da eskimiş sayılır: yeniden kurulur, servisler gelir (1.16.62;
# canlıda 1.16.61 kurulduktan sonra öneri 2 saate kadar boş kalıyordu)
printf '198.51.100.77\t[{"s":"mail","u":"eski@site.example","n":1}]\tmail:eski@site.example (1)\t-\n' > "$R/var/lib/csf_autogroup/denemeler"
run --lookup 198.51.100.77 >/dev/null 2>&1
mcheck "denemeler önbelleği eski biçimdeyse (servis sütunu yok) taze olsa da yeniden kurulur" "run --lookup 198.51.100.77 --json 2>/dev/null | grep -q '\"att\":{},\"try\":{\"smtp\":1,\"mread\":1}'"
mkm mailacct 1; amail 151.80.7.1; for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
mcheck "blok banı maili: tekil satırında denenen posta hesapları" "mtext | grep -q '151.80.7.1 .*denenen posta hesapları: info@site-a.example (2 hatalı giriş)'"
mcheck "blok banı maili: IP satırı panelle aynı sırada (servis · sebep · hesaplar; 1.15.85'e kadar servis adı yoktu)" "mtext | grep -q '151.80.7.1 .*  SSH · .*sshd.* · denenen posta hesapları' && mtext | grep -q '151.80.7.2 .*  SSH · .*sshd'"
mk acold; printf 'SMTPAUTH_LOG = "%s"\n' "$R/exim_mainlog" >> "$R/etc/csf/csf.conf"
printf '%s dovecot_login authenticator failed for H=(x) [198.51.100.77]:1: 535 Incorrect authentication data (set_id=eski@site.example)\n' "$(date -d '-9 days' '+%F %T')" > "$R/exim_mainlog"
mcheck "Kontrol edilecekler penceresinden (7 gün) eski deneme sayılmaz" "! run --lookup 198.51.100.77 2>/dev/null | grep -q 'eski@site.example' && [ -e '$R/var/lib/csf_autogroup/denemeler' ] && ! run --lookup 198.51.100.77 --json 2>/dev/null | grep -q 'eski@site.example'"
mk acbg; amail 198.51.100.77
mcheck "panel (IP kartı JSON) önbellek yokken beklemez: kurulum arka planda, sonraki istekte denemeler gelir" "run --lookup 198.51.100.77 --json >/dev/null 2>&1; for i in 1 2 3 4 5 6 7 8 9 10; do [ -s '$R/var/lib/csf_autogroup/denemeler' ] && break; sleep 0.5; done; run --lookup 198.51.100.77 --json 2>/dev/null | grep -q '\"u\":\"baska@site.example\"'"
# SSH, FTP, cPanel/WHM, web şifresi, ModSecurity: örnek satırlar lfd'nin biçiminde (denemeler-ornek.txt; aşağıda lfd'nin kendi
# ayrıştırıcısıyla da karşılaştırılır). ModSecurity "Warning" satırları (404 izleme) lfd gibi sayılmaz; 2024 tarihli login_log satırı da.
ORNEK="$(dirname "$0")/denemeler-ornek.txt"
ornek() {
    local k e l f
    printf '%s\n' "SSHD_LOG = \"$R/secure\"" "FTPD_LOG = \"$R/messages\"" "CPANEL_LOG = \"$R/login_log\"" "MODSEC_LOG = \"$R/error_log\"" "HTACCESS_LOG = \"$R/error_log\"" >> "$R/etc/csf/csf.conf"
    while IFS=$'\t' read -r k e l; do
        l="${l//\{DTI\}/$DTI}"; l="${l//\{DTS\}/$DTS}"; l="${l//\{DTA\}/$DTA}"
        case "$k" in SSHD) f=secure ;; FTPD) f=messages ;; CPANEL) f=login_log ;; *) f=error_log ;; esac
        printf '%s\n' "$l" >> "$R/$f"
    done < "$ORNEK"
}
mk acall; ornek
AL=$(run --lookup 198.51.100.50 2>/dev/null | grep '^  Denemeler')
mcheck "SSH: lfd'nin saydığı satırlardaki kullanıcılar (sshd ve sshd-session; tanıtım dizgisi gelmeyen satır hesap taşımaz)" "grep -q 'denenen SSH kullanıcıları: root (2 hatalı giriş), admin (1 hatalı giriş), guest (1 hatalı giriş)' <<< \"\$AL\""
mcheck "FTP: pure-ftpd satırındaki hesap" "grep -q 'denenen FTP hesapları: admin (1 hatalı giriş)' <<< \"\$AL\""
mcheck "cPanel/WHM: hesap ve giriş türü, API anahtarı ayrı; 2024 tarihli satır sayılmaz" "grep -q 'denenen cPanel/WHM girişleri: root · WHM (1 hatalı giriş), root · WHM API (1 hatalı giriş)' <<< \"\$AL\" && ! grep -q eski <<< \"\$AL\""
mcheck "web şifresi (htpasswd): Apache 2.2 ve 2.4 biçimi (pid, client:port)" "grep -q 'denenen web şifresi kullanıcıları: webadmin (1 hatalı giriş), webadmin2 (1 hatalı giriş)' <<< \"\$AL\""
mcheck "ModSecurity: yalnız Access denied satırlarının site ve adresi; Warning (404 izleme) sayılmaz" "grep -q 'hedef: site-a.example: /wp-login.php (2 engellendi); site-b.example: /x (1 engellendi)' <<< \"\$AL\" && ! grep -q '/2399' <<< \"\$AL\""
mcheck "IP kartı JSON'unda servis ve web kuralı" "run --lookup 198.51.100.50 --json 2>/dev/null | grep -q '{\"s\":\"web\",\"u\":\"site-a.example /wp-login.php\",\"n\":2,\"i\":\"1302\"}'"
# sınırdan (servis başına 10) fazla deneme (1.16.66): gösterilenin ardından "ve N tane daha"; gerçek toplam önbellekte (6. sütun) ve
# JSON'da grubun ilk öğesinde "of" (panelin satırı ve kartı ondan)
mk acmore; printf 'SSHD_LOG = "%s"\n' "$R/secure" >> "$R/etc/csf/csf.conf"
for x in 01 02 03 04 05 06 07 08 09 10 11 12; do printf '%s lin sshd[1%s]: Failed password for invalid user kul%s from 198.51.100.60 port 40%s ssh2\n' "$DTS" "$x" "$x" "$x" >> "$R/secure"; done
run --lookup 198.51.100.60 >/dev/null 2>&1
mcheck "sınırdan fazla deneme: 10 kayıt + 've 2 tane daha', JSON'da gerçek toplam (of), önbellekte 6. sütun" "run --lookup 198.51.100.60 2>/dev/null | grep '^  Denemeler' | grep -q '(1 hatalı giriş), ve 2 tane daha' && run --lookup 198.51.100.60 --json 2>/dev/null | grep -q '\"n\":1,\"of\":12}' && grep -q \$'\\tssh=12\$' '$R/var/lib/csf_autogroup/denemeler'"
# kullanıcı adında " from IP" ya da boşluk (1.19.2): sshd adı aynen yazar, gerçek istemci SONDA. Satırlar gerçek sshd'den (OpenSSH 9.9,
# ad "root from 203.0.113.7", "x y z" ve boş ad; yalnız istemci adresi deneme ağına çevrildi). Deneme gerçek istemciye yazılır, adın
# içindeki adrese değil; boş adlı satır hesap taşımaz
mk acssh; printf 'SSHD_LOG = "%s"\n' "$R/secure" >> "$R/etc/csf/csf.conf"
printf '%s\n' "$DTS lin sshd-session[1655792]: Invalid user root from 203.0.113.7 from 198.51.100.61 port 40344" \
    "$DTS lin sshd-session[1655792]: Connection closed by invalid user root from 203.0.113.7 198.51.100.61 port 40344 [preauth]" \
    "$DTS lin sshd-session[1655796]: Invalid user x y z from 198.51.100.61 port 40358" \
    "$DTS lin sshd-session[1655804]: Invalid user  from 198.51.100.61 port 40374" >> "$R/secure"
run --lookup 198.51.100.61 >/dev/null 2>&1
ALS=$(run --lookup 198.51.100.61 2>/dev/null | grep '^  Denemeler')
mcheck "SSH: adında ' from IP' olan deneme gerçek istemciye yazılır (sondaki adres), boşluklu ad bütün okunur" "grep -q 'root from 203.0.113.7 (1 hatalı giriş)' <<< \"\$ALS\" && grep -q 'x y z (1 hatalı giriş)' <<< \"\$ALS\" && ! run --lookup 203.0.113.7 2>/dev/null | grep -q '^  Denemeler'"
# posta servisi (smtp / mread) öteki günlüklerin satırları okunduktan sonra da kalır: tarih çözücü (dk) servis dizisiyle aynı adlı genel
# diziye yazıyordu, ModSecurity / cPanel biçimli her satır servisleri siliyordu (lin'de 1.16.61-62: sorguda att boş; test verisinde posta
# günlüğünden sonra başka günlük yoktu)
mk acdk; amail 198.51.100.77; ornek
run --lookup 198.51.100.77 >/dev/null 2>&1
mcheck "posta servisi öteki günlüklerin (ModSecurity, cPanel) satırlarından sonra da kalır" "run --lookup 198.51.100.77 --json 2>/dev/null | grep -q '\"att\":{},\"try\":{\"smtp\":1}'"
mkm acweb 1; ornek
printf '%s\n' "198.51.100.50 # lfd: (mod_security) mod_security (id:9999) triggered by 198.51.100.50 (FR/France/-): 5 in the last 3600 secs - $DT" >> "$D"
for x in 51 52; do single 198.51.100.$x sshd; done; quiet
mcheck "blok banı maili: ModSecurity tekilinde yalnız banı doğuran kuralın hedefi (id:9999 → site-b), öteki servisler de" "mtext | grep -q '198.51.100.50 .*denenen SSH kullanıcıları: root (2 hatalı giriş).*hedef: site-b.example: /x (1 engellendi)' && ! mtext | grep -q 'wp-login'"
# lfd'nin kendi ayrıştırıcısı (CSF kuruluysa): örnek satırları lfd de aynı IP ve hesapla sayıyor mu
if [ -r /usr/local/csf/lib/ConfigServer/RegexMain.pm ]; then
    LK=$(DTI="$DTI" DTS="$DTS" DTA="$DTA" "$(command -v /usr/local/cpanel/3rdparty/bin/perl || command -v perl)" "$(dirname "$0")/lfd-karsilastir.pl" "$ORNEK" 2>&1)
    mcheck "lfd'nin ayrıştırıcısı (RegexMain.pm) örnek satırları aynı IP ve hesapla sayıyor: $(tail -n 1 <<< "$LK")" "grep -q 'farklı yok' <<< \"\$LK\""
fi
# sunucu IP'si satırının hesapları da IP kartıyla aynı pencerede (satırın kendi tarihi)
mkl aaselfo; lfdl 600 "Failed SMTP AUTH login from 203.0.113.10 - ignored"; printf 'SMTPAUTH_LOG = "%s"\n' "$R/exim_mainlog" >> "$R/etc/csf/csf.conf"
printf '%s dovecot_login authenticator failed for H=(x) [203.0.113.10]:1: 535 Incorrect authentication data (set_id=%s)\n' "$(date '+%F %T')" yeni@site.example "$(date -d '-9 days' '+%F %T')" eski@site.example > "$R/exim_mainlog"
mcheck "sunucu IP'si satırı: 7 günden eski posta denemesi sayılmaz (IP kartıyla aynı)" "sacct | grep -qF '[{\"s\":\"mail\",\"u\":\"yeni@site.example\",\"n\":1,\"p\":\"smtp\"}]'"
# IP kartı: aynı IP için tek portluk ve tam izin satırı varsa tam izin gösterilir (ban işlemez)
mk wlbest; printf '%s\n' 'tcp|in|d=22|s=151.80.7.9 # ssh ofis' '151.80.7.9 # tam izin' > "$A"
mcheck "IP kartı: tam izin satırı tek portluk satırdan önce (karar 'ban işlemiyor')" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wl\":\"csf.allow: 151.80.7.9 (tam izin)\"'"
# İzinli IP'nin banı işlemez (CSF izni bandan önce uygular; csf -td izin denetlemez): hiçbir sayıma girmez
izgec() { printf '151.80.7.9 # musteri\n' >> "$A"; printf '%s|151.80.7.9||in|3600|lfd: (pop3d) Failed POP3 login from 151.80.7.9 (FR/France/-): 5 in the last 3600 secs\n' "$NOW" >> "$T"; }
mk izw16; izgec; for x in 7.1 8.1 8.2 9.1; do single 151.80.$x sshd; done; printf 'WARN16_151.80 %s\n' "$(date -d '-3 days' +%F)" >> "$C"
mcheck "izinli IP'nin geçici banı şüpheli ağ sayımına girmez (4 tekil + izinli IP, eşik 5: uyarı yok)" "! run --status --json 2>/dev/null | grep -q '\"cidr\":\"151.80.0.0/16\"'"
mcheck "IP kartının eşiğe uzaklığı izinli IP'nin banını saymaz" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"blk\":{\"s\":1,\"o\":0,\"t\":0,'"
mcheck "durum çıktısında panelin eşik önizlemesi için \"dist\" yok (etki deneme turundan; 1.15.86)" "! run --status --json 2>/dev/null | grep -q '\"dist\":'"
mkm izblk 1; printf '151.80.7.9 # musteri\n' >> "$A"; for x in 7.1 7.2 7.9; do single 151.80.$x sshd; done; quiet
mcheck "blok eşiği: 2 tekil + izinli IP'nin kalıcı banı eşiği doldurmaz (ban da 'atlandı' satırı da yok)" "! grep -q '^151.80.7.0/24' '$D' && ! grep -q '\"type\":\"skip_wl\"' '$R/var/lib/csf_autogroup/events.jsonl' 2>/dev/null"
mk iztmp; izgec; for x in 1 2; do printf '%s|151.80.7.%s||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.%s\n' "$NOW" "$x" "$x" >> "$T"; done; quiet
mcheck "geçici blok eşiği: 2 geçici tekil + izinli IP'nin geçici banı eşiği doldurmaz" "! grep -q '151.80.7.0/24' '$T'"
# lfd günlüğünde kaydı olmayan işlemeyen ban (izin bandan sonra eklenmiş, günlük dönmüş): yine "Ban işlemiyor" satırı
mkl izperm; printf '151.80.7.9 # musteri\n' >> "$A"; single 151.80.7.9 pop3d
mcheck "izinli IP'nin kalıcı banı, lfd günlüğünde kayıt yokken de 'Ban işlemiyor' satırı (izin kaydı, sebep)" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\".*\"why\":\"(pop3d) Failed login\".*\"al\":\"csf.allow: 151.80.7.9 (musteri)\",\"bk\":\"b\",\"cnt\":1,\"full\":1'"
mkl iztemp; izgec
mcheck "izinli IP'nin geçici banı, lfd günlüğünde kayıt yokken de 'Ban işlemiyor' satırı" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\".*\"bk\":\"b\",\"cnt\":1,\"full\":1'"
mkl izboth; izgec; lfdb 600 151.80.7.9
mcheck "lfd günlüğünde de kaydı varsa satır bir kez, sayı lfd'den (CSF'teki ban ikinci kez sayılmaz)" "rvrow 151.80.7.9 | grep -q '\"bk\":\"b\",\"cnt\":1,'"
mkl izold; printf '151.80.7.9 # musteri\n' >> "$A"; single 151.80.7.9 pop3d "$(LC_ALL=C date -d '-9 days' '+%a %b %d %H:%M:%S %Y')"
mcheck "pencereden (7 gün) eski işlemeyen ban satır açmaz" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
# 2026-10-23 olayı: AG_PROF=1 ile durum çıktısında ölçüm saati (/proc/uptime) IFS=, yüzünden sözdizimi hatası verdi, bash case
# bloğunu terk edip tura düştü, tur csf.deny'yi ikinci kez okuyup her tekili iki kez saydı ve 2 tekilli /24'ü banladı
mk profst; for x in 1 2; do single 151.80.7.$x sshd; done; cp "$D" "$W/profst.deny"
PJ=$(env SIM_ROOT="$R" PATH="$W/bin:/usr/bin:/bin" AG_BY=root AG_PROF=1 PROF_CLK=uptime bash "$R/app/csf_autogroup.sh" --status --json 2>"$W/profst.err")
mcheck "AG_PROF=1 (/proc/uptime saati) ile durum çıktısı eksiksiz, hata yok, tura düşmez (csf.deny aynı, blok banı yok)" "[[ \"\$PJ\" == '{\"ok\":true'*'}' ]] && ! grep -qiE 'hata|error|subscript|syntax|sözdizimi' '$W/profst.err' && grep -q 'PROF  saat: uptime' '$W/profst.err' && cmp -s '$D' '$W/profst.deny'"
mcheck "aynı veride AG_PROF=1 ile deneme turu da hatasız (date ve epoch saatleri)" "( for c in date epoch uptime; do env SIM_ROOT='$R' PATH='$W/bin:/usr/bin:/bin' AG_BY=root AG_PROF=1 PROF_CLK=\$c bash '$R/app/csf_autogroup.sh' --dry-run 2>&1 >/dev/null | grep -qi 'sözdizimi\|syntax' && exit 1; done; exit 0 )"
# PERMBLOCK: lfd'nin nedeni (kaç geçici ban, hangi sürede) kesilmez, okunur metne çevrilir
mk permwhy; printf 'WARN16_151.80 %s\n' "$(date -d '-3 days' +%F)" >> "$C"; for x in 7.1 7.2 8.1 8.2; do single 151.80.$x sshd; done
printf '%s\n' "151.80.9.1 # lfd: (PERMBLOCK) 151.80.9.1 (FR/France/-) has had more than 3 temp blocks in the last 86400 secs - $DT" >> "$D"
mcheck "PERMBLOCK tekili: 'son 1 gün içinde en az 4 geçici ban aldı, kalıcıya alındı'" "run --status --json 2>/dev/null | grep -q '\"ip\":\"151.80.9.1\",\"host\":\"\",\"why\":\"Tekrar ban (PERMBLOCK): son 1 gün içinde en az 4 geçici ban aldı, kalıcıya alındı\"'"
# tekrar banın mail / Slack satırı aynı şeyi iki kez söylemez: servis "tekrar banlanan", sebep oradan devam eder (önce "tekrar banlanan ·
# Tekrar ban (PERMBLOCK): son …"). Olay kaydındaki sebep metni değişmez (panel tekrar banı o sözcükle tanır; yukarıdaki kural).
mkm permmail 1; for x in 1 2; do single 151.80.7.$x sshd; done
printf '%s\n' "151.80.7.3 # lfd: (PERMBLOCK) 151.80.7.3 (FR/France/-) has had more than 3 temp blocks in the last 86400 secs - $DT" >> "$D"; quiet
mcheck "tekrar ban maili: 'tekrar banlanan · son 1 gün içinde …', 'Tekrar ban (PERMBLOCK)' yinelenmez; olay kaydında metin tam" "mtext | grep -q '151.80.7.3 .*tekrar banlanan · son 1 gün içinde en az 4 geçici ban aldı' && ! mtext | grep -q 'tekrar banlanan · Tekrar ban' && grep -q '\"ip\":\"151.80.7.3\"[^}]*\"why\":\"Tekrar ban (PERMBLOCK): son 1 gün' '$R/var/lib/csf_autogroup/events.jsonl'"
# "*SSH login*" başarılı giriş bildirimi (izinli IP'den), saldırı değil: listeye girmez
mkl aassh; printf '151.80.7.9 # ofis\n' >> "$A"; lfdl 600 "*SSH login* from 151.80.7.9 into the root account using password authentication - ignored"
mcheck "'*SSH login*' bildirimi (başarılı giriş) izinli saldırgan sayılmaz" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
# yoksayılan IP'de lfd'nin eşiği: lfd yoksaydığı IP'yi saymaz, her hatalı giriş için bir "- ignored" satırı yazar (lfd.pl 16.33). Kayıt ve
# bildirim, satırlar lfd'nin sayım penceresinde (LF_INTERVAL) eşiğine (LF_TRIGGER ya da uygulamanın LF_*'ı) ulaşınca oluşur — izinli IP'de
# lfd'nin eşikte banlamasıyla aynı ölçüt. Önce tek yanlış şifre satır açıp bildirim atıyordu (kullanıcının kendi IP'si, csf.ignore)
mkthr() { mkl "$1"; printf '%s\n' 'LF_TRIGGER = "10"' 'LF_INTERVAL = "3600"' >> "$R/etc/csf/csf.conf"; printf '151.80.7.9 # ofis\n' >> "$A"; }
mkthr aathr1; lfdl 600 "Failed cPanel login from 151.80.7.9 - ignored"; quiet
mcheck "yoksayılan IP: tek hatalı giriş (eşik 10) satır açmaz, olay ve bildirim yazmaz" "[ -z \"\$(rvrow 151.80.7.9)\" ] && ! grep -q '\"type\":\"allow_viol\"' '$R/var/lib/csf_autogroup/events.jsonl' 2>/dev/null"
mkthr aathr10; for x in 1 2 3 4 5 6 7 8 9 10; do lfdl $(( 300 * x )) "Failed cPanel login from 151.80.7.9 - ignored"; done; quiet
mcheck "yoksayılan IP: pencere içinde 10 hatalı giriş → satır (10 kayıt) ve olay" "rvrow 151.80.7.9 | grep -qE '\"(cnt|n)\":10[,}]' && grep -q '\"type\":\"allow_viol\",\"cidr\":\"151.80.7.9\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mkthr aathrs; for x in 1 2 3 4 5 6 7 8 9 10; do lfdl $(( 1200 * x )) "Failed cPanel login from 151.80.7.9 - ignored"; done
mcheck "yoksayılan IP: 10 hatalı giriş ama pencereye (3600 sn) en çok 4'ü sığıyor → satır yok" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
mkl aathru; printf '%s\n' 'LF_TRIGGER = "0"' 'LF_CPANEL = "2"' 'LF_SSHD = "5"' >> "$R/etc/csf/csf.conf"; printf '151.80.7.9 # ofis\n' >> "$A"; lfdl 600 "Failed cPanel login from 151.80.7.9 - ignored"; lfdl 500 "Failed SSH login from 151.80.7.9 - ignored"; lfdl 400 "Failed cPanel login from 151.80.7.9 - ignored"
mcheck "yoksayılan IP: LF_TRIGGER kapalıyken uygulamanın eşiği (cPanel 2 → satır; SSH 5'e tek kayıt yetmez ama satır cPanel'den açılır)" "[ -n \"\$(rvrow 151.80.7.9)\" ]"
# csf.allow satırındaki yorum kaynağın yanında
mkl aacm; printf '151.80.7.9 # ofis\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "csf.allow yorumu satırda (wlc) ve IP listesinde (al)" "rvrow 151.80.7.9 | grep -q '\"wl\":\"csf.allow: 151.80.7.9\",\"wlc\":\"ofis\".*\"al\":\"csf.allow: 151.80.7.9 (ofis)\"'"
# Gelişmiş izin satırı ve banın yönü (gerçek CSF 16.33'te ölçüldü): ban gelen yönü, iki yönlüyse giden yönü de keser, kurulmuş
# bağlantıların kabulü ondan sonra gelir → tek yönlü satır iki yönlü banı aşmaz; lfd'nin geçici banı LF_SELECT=0 iken "inout"
mkl aawide; printf 'tcp|in|d=1:65535|s=151.80.7.9 # ofis\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "tcp|in|d=1:65535 tek başına: lfd'nin iki yönlü banı işler ('Ban işlemiyor' değil)" "! rvrow 151.80.7.9 | grep -q '\"full\":1'"
mkl aawide2; printf '%s\n' 'tcp|in|d=1:65535|s=151.80.7.9 # ofis' 'tcp|out|s=1:65535|d=151.80.7.9 # ofis' >> "$A"; lfdb 3600 151.80.7.9
mcheck "tcp|in + tcp|out 1:65535 çifti tam izin: 'Ban işlemiyor'" "rvrow 151.80.7.9 | grep -q '\"bk\":\"b\".*\"full\":1'"
mkl aawide3; printf '%s\n' 'LF_SELECT = "1"' 'LF_TRIGGER = "0"' 'LF_BLOCKINONLY = "1"' >> "$R/etc/csf/csf.conf"; printf 'tcp|in|d=1:65535|s=151.80.7.9 # ofis\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "tcp|in|d=1:65535, lfd banları yalnız gelen yönü keserken (LF_SELECT=1, LF_TRIGGER=0, LF_BLOCKINONLY=1): 'Ban işlemiyor'" "rvrow 151.80.7.9 | grep -q '\"bk\":\"b\".*\"full\":1'"
mkl aaout; printf 'tcp|out|d=1:65535|d=151.80.7.9 # ofis\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "yalnız dışarı satırı (tcp|out|d=1:65535) tam izin değil" "! rvrow 151.80.7.9 | grep -q '\"full\":1'"
mkl aaport0; printf 'tcp|in|s=151.80.7.9 # ofis\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "portsuz gelişmiş satır (CSF kural kurmaz) tam izin değil" "! rvrow 151.80.7.9 | grep -q '\"full\":1'"
# CSF'te duran ban kendi yönüyle: geçici ban satırındaki yön, kalıcı tekil LF_BLOCKINONLY'ye göre
tb1() { printf 'tcp|in|d=1:65535|s=151.80.7.9 # ofis\n' >> "$A"; printf '%s|151.80.7.9||%s|3600|lfd: (pop3d) Failed POP3 login from 151.80.7.9 (FR/France/-): 5 in the last 3600 secs\n' "$NOW" "$1" >> "$T"; }
mkl aatin; tb1 in
mcheck "geçici ban 'in' + tcp|in|d=1:65535: 'Ban işlemiyor' (cevaplar giden yönde serbest)" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\".*\"full\":1'"
# IP kartı Kontrol edilecekler'le aynı ölçüt (önce kart "engelli … yalnız o portu açar" diyordu, liste "Ban işlemiyor")
mcheck "IP kartı: geçici ban 'in' + tcp|in|d=1:65535 tam izin, yönü söyler (liste satırıyla aynı karar)" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wfull\":1,\"wfin\":1'"
mkl aatio; tb1 inout
mcheck "geçici ban 'inout' + tcp|in|d=1:65535: ban işler" "! rvrow 151.80.7.9 | grep -q '\"full\":1'"
mcheck "IP kartı: geçici ban 'inout' + tcp|in|d=1:65535 tam izin değil" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wfull\":0'"
mkl aapin; printf 'tcp|in|d=1:65535|s=151.80.7.9 # ofis\n' >> "$A"; single 151.80.7.9 pop3d
mcheck "kalıcı tekil + tcp|in|d=1:65535 (LF_BLOCKINONLY=0): ban işler" "! rvrow 151.80.7.9 | grep -q '\"full\":1'"
mkl aapio; printf 'LF_BLOCKINONLY = "1"\n' >> "$R/etc/csf/csf.conf"; printf 'tcp|in|d=1:65535|s=151.80.7.9 # ofis\n' >> "$A"; single 151.80.7.9 pop3d
mcheck "kalıcı tekil + tcp|in|d=1:65535 (LF_BLOCKINONLY=1): 'Ban işlemiyor'" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\".*\"full\":1'"
# IP kartı: gelişmiş satırın banla birlikte ne yaptığı (wle)
# fsame IP: kartın HIZLI aşaması izin kararını (wl, wle, wfull, self) saklanan izin satırlarından verir (1.18.8: bütün izin listesi
# yüklenmez — AG_PROF çıktısında liste yükleme adımı yok) ve tam cevapla aynı değerleri verir. Önce tam sorgu koşar (satırları saklar)
fsame() {
    local t f k; t=$(run --lookup "$1" --json 2>/dev/null); f=$(AG_PROF=1 run --lookup "$1" --json --fast 2>"$W/out/fsame.prof")
    grep -q 'wl_dosyalar' "$W/out/fsame.prof" && return 1
    grep -q '"part":"fast"' <<< "$f" || return 1
    for k in wl wle wfull self; do
        [ -n "$(grep -o "\"$k\":[^,]*" <<< "$t" | head -n 1)" ] && [ "$(grep -o "\"$k\":[^,]*" <<< "$t" | head -n 1)" = "$(grep -o "\"$k\":[^,]*" <<< "$f" | head -n 1)" ] || return 1
    done
}
mk wleo; printf 'tcp|out|d=443|d=151.80.7.9 # imunify\n' >> "$A"; single 151.80.7.9 sshd
mcheck "IP kartı: yalnız dışarı satırı → wle out" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wle\":\"out\"'"
mcheck "yalnız dışarı satırı · hızlı aşama: izin kararı saklanan satırlardan (liste yüklenmez), tam cevapla aynı" "fsame 151.80.7.9"
mk wlei; printf 'tcp|in|d=22|s=151.80.7.9 # ofis\n' >> "$A"; single 151.80.7.9 sshd
mcheck "IP kartı: gelen yön satırı + kalıcı ban (iki yönlü) → wle in_x" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wle\":\"in_x\"'"
mk wlep; printf '%s\n' 'tcp|in|d=22|s=151.80.7.9 # ofis' 'tcp|out|s=22|d=151.80.7.9 # ofis' >> "$A"; single 151.80.7.9 sshd
mcheck "IP kartı: karşı yön satırıyla çift → wle pair" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wle\":\"pair\"'"
mcheck "çift satır · hızlı aşama: izin kararı saklanan satırlardan (liste yüklenmez), tam cevapla aynı" "fsame 151.80.7.9"
mk wlepx; printf '%s\n' 'tcp|in|d=22|s=151.80.7.9 # ofis' 'tcp|out|d=22|d=151.80.7.9 # ofis' >> "$A"; single 151.80.7.9 sshd
mcheck "IP kartı: aynı türde port (in d=22 + out d=22) çift değil → wle in_x (gerçek CSF'te bağlantı kesiliyor)" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wle\":\"in_x\"'"
mcheck "aynı türde port · hızlı aşama: izin kararı saklanan satırlardan (liste yüklenmez), tam cevapla aynı" "fsame 151.80.7.9"
mk wlet;printf 'tcp|in|d=22|s=151.80.7.9 # ofis\n' >> "$A"; printf '%s|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9\n' "$NOW" >> "$T"
mcheck "IP kartı: gelen yön satırı + geçici 'in' ban → wle in_ok" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wle\":\"in_ok\"'"
mcheck "gelen yön + geçici ban · hızlı aşama: izin kararı saklanan satırlardan (liste yüklenmez), tam cevapla aynı" "fsame 151.80.7.9"
mk wletio; printf 'tcp|in|d=22|s=151.80.7.9 # ofis\n' >> "$A"; printf '%s|151.80.7.9||inout|3600|lfd: (sshd) Failed SSH login from 151.80.7.9\n' "$NOW" >> "$T"
mcheck "IP kartı: gelen yön satırı + geçici 'inout' ban → wle in_x" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"wle\":\"in_x\"'"
# Hiçbir listede olmayan yoksayma: kaynak lfd'nin sırasıyla aranır — CC_IGNORE (lfd'nin iplookup'ı, CSF verisi; 1.15.134'e kadar sahip
# önbelleğinden), csf.rignore (lfd'nin dnscache'i)
mkl aacc; printf 'CC_IGNORE = "FR"\nCC_LOOKUPS = "1"\n' >> "$R/etc/csf/csf.conf"; printf '151.80.7|16276|FR|OVH - OVH SAS, FR|%s|151.80.0.0/16\n' "$NOW" >> "$R/var/lib/csf_autogroup/owners"; lfdi 600 151.80.7.9
mcheck "yoksayma kaynağı CC_IGNORE (ülke, sahip önbellekten) satırda" "rvrow 151.80.7.9 | grep -q '\"wl\":\"CC_IGNORE: FR\".*\"full\":0'"
mkl aarig; printf 'googlebot.com\n' > "$R/etc/csf/csf.rignore"; printf '151.80.7.9|151.80.7.9|crawl-151-80-7-9.googlebot.com\n' > "$R/var/lib/csf/csf.dnscache"; lfdi 600 151.80.7.9
mcheck "yoksayma kaynağı csf.rignore (lfd'nin ters DNS önbelleğinden, sorgusuz)" "rvrow 151.80.7.9 | grep -q '\"wl\":\"csf.rignore: googlebot.com (151.80.7.9 = crawl-151-80-7-9.googlebot.com)\"'"
mkl aanone; lfdi 600 151.80.7.9
mcheck "hiçbir kaynakta yoksa kaynak boş (panel nerelere bakıldığını yazar)" "rvrow 151.80.7.9 | grep -q '\"wl\":\"\",\"aa\":1'"
# Yoksay: izinli saldırgan satırının hedefi tek IP, izinli aralık satırınınki izin aralığı (/25); /16 ve /24 dışı da kabul edilir
mkl aaign; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdb 3600 151.80.7.9; quiet --action ignore 151.80.7.9 10
mcheck "tek IP yoksayılınca Kontrol edilecekler'den düşer, Yoksayılanlar'da görünür" "[ -z \"\$(rvrow 151.80.7.9)\" ] && run --status --json 2>/dev/null | grep -q '\"ignored\":\[{\"cidr\":\"151.80.7.9\"'"
quiet --action unignore 151.80.7.9
mcheck "yoksayma kaldırılınca satır geri gelir" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\"'"
mkl aaigngrp; printf '151.80.7.0/25 # müşteri ağı\n' >> "$A"; lfdb 3600 151.80.7.9; lfdb 3000 151.80.7.20; quiet --action ignore 151.80.7.0/25 10
mcheck "izin aralığı (/25) yoksayılınca 'İzinli aralık' satırı düşer" "[ -z \"\$(rvrow 151.80.7.0/25)\" ]"
mcheck "/7 gibi aralık yoksayma hedefi olarak reddedilir" "run --action ignore 128.0.0.0/7 10 2>&1 | grep -q 'Geçersiz hedef'"
# süresiz yoksayma: 0 gün → dosyada 9999-12-31, durumda ignored kaydı; IP kartı "süresiz" yazar; kaldırılabilir
mkl aaignf; printf '151.80.7.9 # müşteri\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "süresiz yoksayma (0 gün) kabul edilir, mesajı 'elle kaldırılana kadar susturuldu'" "run --action ignore 151.80.7.9 0 2>&1 | grep -q 'elle kaldırılana kadar susturuldu' && grep -q '^151.80.7.9 9999-12-31 ' '$R/var/lib/csf_autogroup/ignored'"
mcheck "süresiz yoksayılan IP listede yok, Yoksayılanlar'da 9999-12-31 ile, IP kartında 'süresiz'" "[ -z \"\$(rvrow 151.80.7.9)\" ] && run --status --json 2>/dev/null | grep -q '\"cidr\":\"151.80.7.9\",\"until\":\"9999-12-31\"' && run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"ign\":\"151.80.7.9 → süresiz\"'"
quiet --action unignore 151.80.7.9
mcheck "süresiz yoksayma kaldırılınca satır geri gelir" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\"'"
mk paopen; quiet --action ban24 151.80.7 --mode svc --svc web
for x in 1 2 3; do printf '%s\n' "151.80.7.$x # lfd: (sshd) Failed SSH login from 151.80.7.$x (FR/France/-): 5 in the last 3600 secs - $(LC_ALL=C date -d '+1 min' '+%a %b %d %H:%M:%S %Y')" >> "$D"; done
mcheck "kısmi web banından sonra SSH'ye blok eşiği kadar saldırı → 'Kısmi yetmiyor'" "rvrow 151.80.7.0/24 | grep -q '\"type\":\"part_open\".*\"ssh\":3'"
# açık servis de Kontrol edilecekler penceresine bağlı: bandan sonra ama 7 günden eski ihlaller satır açmaz (csf.deny'de dursa da)
pdt() { LC_ALL=C date -d "$1" '+%a %b %d %H:%M:%S %Y'; }
mk poold; printf '%s\n' "tcp|in|d=80,443|s=151.80.7.0/24 # csf_autogroup: elle /24 kısmi ban (root) [svc=web] - do not delete - $(pdt '-20 days')" >> "$D"
for x in 1 2 3; do single 151.80.7.$x sshd "$(pdt '-10 days')"; done
mcheck "açık servis: bandan sonraki ama 7 günden eski ihlaller satır açmaz" "[ -z \"\$(rvrow 151.80.7.0/24)\" ]"
mk ponew; printf '%s\n' "tcp|in|d=80,443|s=151.80.7.0/24 # csf_autogroup: elle /24 kısmi ban (root) [svc=web] - do not delete - $(pdt '-20 days')" >> "$D"
for x in 1 2; do single 151.80.7.$x sshd "$(pdt '-10 days')"; done; for x in 3 4 5; do single 151.80.7.$x sshd "$(pdt '-1 day')"; done
mcheck "açık servis: son 7 gündeki ihlaller sayılır (eskiler değil), satır son ihlal zamanını taşır" "rvrow 151.80.7.0/24 | grep -q '\"type\":\"part_open\".*\"ssh\":3,*.*\"n\":3,\"last\":[0-9]'"
# tek IP'nin kısmi banı (aralık değil): eşik hesabı IP'yi /32 sayar (1.15.71'e kadar "[: IP: integer expression expected" yazıp
# ağ eşiğine düşüyordu; gerçek sunucu kopyasında durum çıktısı ve tur bunu stderr'e basıyordu)
mk po1; quiet --action ban1 151.80.7.9 --mode svc --svc web; single 151.80.7.9 sshd "$(pdt '+1 min')"
mcheck "açık servis: tek IP kısmi banında eşik hesabı hatasız (durum ve tur stderr'i temiz)" "! { run --status --json; run; } 2>&1 >/dev/null | grep -q 'integer expression'"
# eski blok: kararı motor verir (expire_blocks ile aynı ölçüt, BLOCK_ACTIVE_DAYS ayardan); panel "old" alanını okur
mk oldblk; echo "BLOCK_ACTIVE_DAYS=60" >> "$R/app/config.env"
for b in 7 8; do printf '151.80.%s.0/24 # Auto-grouped /24: 3 kalıcı tekil nedeniyle kalıcı banlandı - %s\n' "$b" "$(pdt '-400 days')" >> "$D"; done
printf '151.80.7.0/24 %s\n' "$(( NOW - 45 * 86400 ))" > "$R/var/lib/csf_autogroup/block_hits"
mcheck "eski blok: 45 gün önce denenen blok BLOCK_ACTIVE_DAYS=60 iken eski değil, denenmeyen eski (durum 'old')" "run --status --json 2>/dev/null | grep -o '\"groups\":\[.*' | grep -q '\"cidr\":\"151.80.8.0/24\"[^}]*\"old\":true' && ! run --status --json 2>/dev/null | grep -o '\"groups\":\[.*' | grep -q '\"cidr\":\"151.80.7.0/24\"[^}]*\"old\":true'"
mcheck "eski blok: tur yalnız durumun 'eski' dediğini kaldırır (BLOCK_EXPIRE_AUTO=1)" "echo BLOCK_EXPIRE_AUTO=1 >> '$R/app/config.env'; run >/dev/null 2>&1; grep -q '^151.80.7.0/24' '$D' && ! grep -q '^151.80.8.0/24' '$D'"
# geçici liste tek okuyucu (tb_load): doluluk lfd'nin ölçüsüyle (DENY_TEMP_IP_LIMIT satır sayısıyla karşılaştırılır; ölçüldü
# lfd.pl ipunblock), port başına değil; tur, durum ve özet aynı sayıyı verir
mk tbcnt; printf '%s\n' "$NOW|151.80.7.9|22,80,443|in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9" "$NOW|151.80.8.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.8.9" >> "$T"; quiet
mcheck "geçici liste: doluluk satır sayısı (çok portlu satır bir) — durum ve tur aynı" "run --status --json 2>/dev/null | grep -q '\"temp\":\[2,100\]' && grep '\"type\":\"run\"' '$R/var/lib/csf_autogroup/events.jsonl' | tail -n 1 | grep -q '\"temp_used\":2'"
# satır dosyada = ban duruyor (lfd süresi dolanı bir sonraki taramasında kuralla birlikte siler): süresi dolmuş ama duran satır
# IP kartında "lfd kaldırıyor" der (eksi dakika değil); blok sayımında tur ve IP kartı aynı sayar
mk tbexp; printf '%s\n' "$(( NOW - 7200 ))|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9" "$(date +%s)|151.80.7.10||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.10" >> "$T"   # an: takım uzun sürse de kalan süre doğru
mcheck "geçici liste: süresi dolmuş ama duran satır IP kartında 'lfd kaldırıyor' (eksi süre değil)" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q 'süresi doldu, lfd kaldırıyor'"
# kalan süre ayrı alan (kart "Kendi banı: Geçici · N kaldı"; 1.15.150): süren banda saniye, süresi dolmuşta alan yok
mcheck "geçici liste: IP kartı kalan süreyi alan olarak taşır (süren banda var, dolmuşta yok)" "run --lookup 151.80.7.10 --json 2>/dev/null | grep -qE '\"tleft\":(3[0-5][0-9][0-9]|3600)[,}]' && ! run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"tleft\"'"
# susturma tek ölçüt (ign_covers): IP'yi içine alan aralık susturulmuşsa Kontrol edilecekler'de de yok (önce yalnız birebir kayda
# bakılıyordu: /24 susturulunca mail gelmiyor, IP satırı listede kalıyordu)
mkl ignc; printf '151.80.7.9 # ofis\n' >> "$A"; lfdb 3600 151.80.7.9
mcheck "susturma: önce izinli IP satırı listede (karşılaştırma)" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\"'"
# düşme anı motordan: izinli satırın "drop"u = en son kayıt + REVIEW_DAYS (panel bunu yazar; karışık satırlarda ilk kayıttan hesaplıyordu)
rvdrop() { local r a b; r=$(rvrow "$1"); a="${r#*\"drop\":}"; a="${a%%,*}"; b="${r#*\"ips\":[}"; b="${b#*\"t\":}"; b="${b%%,*}"; [ "$a" = "$(( b + 7 * 86400 ))" ]; }
mcheck "Kontrol edilecekler: izinli satırın düşme anı (drop) = son kayıt + 7 gün" "rvdrop 151.80.7.9"
quiet --action ignore 151.80.7.0/24 7
mcheck "susturma: IP'yi içine alan /24 susturulunca izinli IP satırı Kontrol edilecekler'de yok" "[ -z \"\$(rvrow 151.80.7.9)\" ]"
# tam izin tek ölçüt: IP kartı motorun kararını taşır ("wfull", wl_full_idx); panel etiketten tahmin etmez (önce Imunify etiketini
# tam izin, 1:65535 giriş+çıkış çiftini port izni sayıyordu)
mk wfull; printf '%s\n' '151.80.7.9 # ofis' 'tcp|in|d=22|s=151.80.7.10' 'tcp|in|d=1:65535|s=151.80.7.11' 'tcp|out|d=1:65535|d=151.80.7.11' >> "$A"
wfc() { run --lookup "$1" --json 2>/dev/null | grep -q "\"wfull\":$2"; }
mcheck "tam izin: düz IP 1, tek port 0, 1:65535 giriş+çıkış çifti 1 (motorun ölçütü)" "wfc 151.80.7.9 1 && wfc 151.80.7.10 0 && wfc 151.80.7.11 1"
# ülke / sağlayıcı banı yalnız CSF'in verisiyle kapsar: bölge dosyası yoksa CSF'in kümesi boş, hiçbir şey düşmez (csf.pl). Önce Team
# Cymru'nun ülkesi kullanılıyordu: kapanmayan blok "kapsanıyor" sayılıp banlanmıyordu
geoz() { mk "$1"; printf '%s\n' 'CC_DENY = "FR"' >> "$R/etc/csf/csf.conf"; [ "$2" = yok ] && rm -f "$R/var/lib/csf/zone/fr.zone"
    for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet; }
geoz geoz1 var
mcheck "ülke banı: CSF'in bölge dosyası varken FR bloğu kapsanıyor sayılır (banlanmaz)" "! grep -q '^151.80.7.0/24' '$D'"
geoz geoz0 yok
mcheck "ülke banı: bölge dosyası yokken CSF FR'yi kapatmaz → blok banlanır (Cymru'nun ülkesine bakılmaz)" "grep -q '^151.80.7.0/24' '$D'"
mcheck "ülke banı: bölge dosyası yokken IP kartı ülke banı göstermez" "! run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"kind\":\"cc\"'"
# ağ sayımı yalnız gerçekten banlanan bloğun tekillerini düşer: beyaz liste yüzünden banlanmayan (Atlandı) bloğun tekilleri ağa sayılır
# (önce eşiği aşan her bloğun tekilleri düşülüyordu: ne blok banına ne ağ uyarısına giriyorlardı)
mk ncskip; printf '151.80.7.50 # müşteri\n' >> "$R/etc/csf/csf.ignore"; for x in 7.1 7.2 7.3 8.1 8.2; do single 151.80.$x sshd; done; quiet   # csf.ignore: banla kesilirdi, blok atlanır (1.15.176; csf.allow'daki izinli artık bloğu atlatmıyor)
mcheck "ağ sayımı: beyaz liste yüzünden banlanmayan bloğun tekilleri ağ uyarısına girer (3 + 2, eşik 5)" "! grep -q '^151.80.7.0/24' '$D' && grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\",\"n\":5' '$R/var/lib/csf_autogroup/events.jsonl'"
mk ncban; for x in 7.1 7.2 7.3 8.1 8.2; do single 151.80.$x sshd; done; quiet
mcheck "ağ sayımı: bu turda banlanan bloğun tekilleri ağa sayılmaz (3 banlandı + 2 → uyarı yok)" "grep -q '^151.80.7.0/24' '$D' && ! grep -q '\"type\":\"warn16\"' '$R/var/lib/csf_autogroup/events.jsonl'"
# "web kapalı mı" tek tanım (svc_uports): web TCP 80/443 + UDP 443 (HTTP/3). Ülke port banı UDP 443'ü kapatmıyorsa web ihlalleri
# kapsanmış sayılmaz → şüpheli ağ uyarısı verilir (önce yalnız TCP'ye bakılıyordu, uyarı düşüyordu); UDP 443 de kapalıysa uyarı yok
udpw() { mk "$1"; printf '%s\n' 'CC_DENY_PORTS = "FR"' 'CC_DENY_PORTS_TCP = "80,443"' "CC_DENY_PORTS_UDP = \"$2\"" >> "$R/etc/csf/csf.conf"
    for x in 7.1 7.2 8.1 8.2 9.1 10.1; do single 151.80.$x mod_security; done; quiet; }
udpw udpw0 ""
mcheck "web kapalı mı: ülke port banı UDP 443'ü kapatmıyorsa web ihlalli ağ uyarılır" "grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\"' '$R/var/lib/csf_autogroup/events.jsonl'"
udpw udpw1 "443"
mcheck "web kapalı mı: TCP 80/443 + UDP 443 kapalıysa web ihlalli ağ uyarılmaz (kapsanıyor)" "! grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\"' '$R/var/lib/csf_autogroup/events.jsonl'"
# ağ (/16) sayımı tek hesap (net_count): Kontrol edilecekler'in sayaçtan gelen eski satırı da turun ölçütüyle sayar — kalıcı tekil
# penceresinden eski tekiller sayılmaz (önce sayılıyordu: tur uyarmazken satır duruyordu); IP kartının ağ sayısı turun uyarısıyla aynı
mk nc16; printf 'WARN16_151.80 %s\n' "$(date +%F)" >> "$C"
for x in 7.1 7.2 8.1; do single 151.80.$x sshd; done; for x in 9.1 9.2 10.1; do single 151.80.$x sshd "$(pdt '-120 days')"; done
mcheck "ağ sayımı: sayaçtaki eski uyarı satırı pencereden eski tekilleri saymaz (3 yeni + 3 eski, eşik 5 → satır yok)" "[ -z \"\$(rvrow 151.80.0.0/16)\" ]"
R="$W/roots/review16"
ncsame() { local n; n=$(grep -o '"type":"warn16","cidr":"151.80.0.0/16","n":[0-9]*' "$R/var/lib/csf_autogroup/events.jsonl" | tail -n 1 | grep -o '[0-9]*$')
    [ -n "$n" ] && run --lookup 151.80.7.1 --json 2>/dev/null | grep -q "\"net\":{\"pp\":\[{\"p\":\"all\",\"n\":$n,"; }
mcheck "ağ sayımı: IP kartının ağ sayısı turun uyarısındaki sayıyla aynı" "ncsame"
# Şüpheli aralık hiyerarşisi (1.15.75): duyurulan aralık /17–/23 (sahip önbelleğinin 6. alanı) → "şüpheli aralık"; /16 yalnız aynı
# sahibin tekilleri en az 2 farklı alt birimden (aralık ya da blok; banlı blok da) geliyorsa; farklı sahiplerin banları birbirine eklenmez
own() { printf '%s|%s|FR|%s|%s|%s\n' "$1" "$2" "$3" "$NOW" "$4" >> "$R/var/lib/csf_autogroup/owners"; }   # blok ASN ad aralık
EVF() { echo "$R/var/lib/csf_autogroup/events.jsonl"; }
mk hpfx1; for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done
for x in 7.1 7.2 8.1 8.2 9.1; do single 151.80.$x sshd; done; quiet
mcheck "hiyerarşi: tekiller tek duyurulan aralıkta (/20, 3 blok, 5 tekil) → şüpheli aralık uyarısı" "grep -q '\"type\":\"warnpfx\",\"cidr\":\"151.80.0.0/20\",\"n\":5,' \"\$(EVF)\""
mcheck "hiyerarşi: tek aralıktaki tekiller /16 uyarısı vermez (öneri o aralık)" "! grep -q '\"type\":\"warn16\"' \"\$(EVF)\""
mcheck "hiyerarşi: Kontrol edilecekler'de şüpheli aralık satırı, /16 satırı yok" "rvrow 151.80.0.0/20 | grep -q '\"type\":\"warnpfx\"' && [ -z \"\$(rvrow 151.80.0.0/16)\" ]"
mcheck "hiyerarşi: IP kartı aralık basamağı turla aynı (5 tekil, 3 blok, tutuyor), ağ basamağı aralığın tekillerini yeniden saymaz (0)" "run --lookup 151.80.7.1 --json 2>/dev/null | grep -q '\"net\":{\"pp\":\[{\"p\":\"all\",\"n\":0,\"t\":5,\"r\":1,\"u\":0,\"su\":2}\]},\"pnet\":{\"p\":\"151.80.0.0/20\",\"pp\":\[{\"p\":\"all\",\"n\":5,\"t\":4,\"r\":1,\"u\":3,\"su\":2,\"hit\":1}\]}'"
printf '{"t":%s,"type":"warn16","cidr":"151.80.0.0/16","n":5,"perm":5,"temp":0,"subnets":3,"total":5,"ips":[{"ip":"151.80.7.1","why":"x"},{"ip":"151.80.8.1","why":"x"}]}\n' "$NOW" >> "$(EVF)"
mcheck "hiyerarşi: eski sürümün /16 olay satırı bugünkü ölçütle yeniden sınanır (tekiller tek aralıkta → satır yok, aralık satırı var)" "[ -z \"\$(rvrow 151.80.0.0/16)\" ] && rvrow 151.80.0.0/20 | grep -q warnpfx"
mk hpfx2;for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for p in 200 201; do own 151.80.$p 16276 OVH 151.80.192.0/20; done
for x in 7.1 7.2 8.1 200.1 201.1; do single 151.80.$x sshd; done; quiet
mcheck "hiyerarşi: aynı sahibin tekilleri 2 duyurulan aralıkta (3 + 2, eşik 5) → şüpheli ağ; aralıklar eşiğin altında" "grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\",\"n\":5,' \"\$(EVF)\" && ! grep -q '\"type\":\"warnpfx\"' \"\$(EVF)\""
mk gcov; printf '%s\n' 'CC_DENY = "FR"' >> "$R/etc/csf/csf.conf"
printf '151.80.7.0/24 # csf_autogroup: Auto-grouped /24 - Mon Nov 09 10:00:00 2026\n198.51.100.0/24 # csf_autogroup: Auto-grouped /24 - Mon Nov 09 10:00:00 2026\n' >> "$D"
# 1.15.142: "gcov" alanı yerine listelerin tek durum kaydı ("sts"); kapatanlar arasında ülke banı CSF verisinden
mcheck "ülke banı kapsaması CSF verisinden (sts kaydı): FR bölgesindeki blok ülke banıyla kapalı, dışındaki değil" "run --status --json 2>/dev/null | grep -oE '\"151\\.80\\.7\\.0/24\":\\{\"e\":\"[a-z]+\",\"k\":\\[[^]]*\\]' | grep -q '\"t\":\"cc\",\"a\":\"FR\",\"m\":\"all\"' && ! run --status --json 2>/dev/null | grep -oE '\"198\\.51\\.100\\.0/24\":\\{\"e\":\"[a-z]+\",\"k\":\\[[^]]*\\]' | grep -q '\"t\":\"cc\"'"
# durum çıktısında aynı nesnede iki kez geçen anahtar yok (JSON.parse sonrakini sessizce alır; 1.15.142 ilk hâli "now" ile sunucu
# saatini ezdi, panel tarih hesabında çöktü)
mcheck "durum çıktısı: aynı nesnede tekrarlanan anahtar yok" "run --status --json 2>/dev/null | node '$REPO/tests/durum-tablosu/json-cift.js'"
# aynı ülkenin bitişik iki bölge satırı bir /16'yı birlikte kapatır (birleştirme; eski geo_ranges_cover da böyle sayıyordu)
printf '151.81.0.0/17\n151.81.128.0/17\n' > "$R/var/lib/csf/zone/fr.zone"; printf '151.81.0.0/16 # csf_autogroup: elle /16 - do not delete\n' >> "$D"
mcheck "ülke banı kapsaması: bitişik iki bölge satırı bir /16'yı birlikte kapatır" "run --obj-state 151.81.0.0/16 2>/dev/null | grep -q '\"t\":\"cc\",\"a\":\"FR\",\"m\":\"all\"'"
mk hown; for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/16; done; for p in 9 10; do own 151.80.$p 64500 BASKA 151.80.$p.0/24; done
for x in 7.1 7.2 8.1 9.1 9.2 10.1; do single 151.80.$x sshd; done; quiet
mcheck "hiyerarşi: aynı /16'da iki sahibin tekilleri (3 + 3, eşik 5) birbirine eklenmez → uyarı yok" "! grep -q '\"type\":\"warn16\"' \"\$(EVF)\""
mk hblk; for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; own 151.80.100 16276 OVH 151.80.96.0/19
printf '151.80.100.0/24 # csf_autogroup: Auto-grouped /24 - Mon Nov 09 10:00:00 2026\n' >> "$D"
for x in 7.1 7.2 8.1 8.2 9.1; do single 151.80.$x sshd; done; quiet
mcheck "hiyerarşi: 5 tekil tek aralıkta + başka aralıkta banlı blok → yalnız aralık uyarısı (bildirilen aralığın tekilleri /16'da yeniden sayılmaz)" "grep -q '\"type\":\"warnpfx\",\"cidr\":\"151.80.0.0/20\"' \"\$(EVF)\" && ! grep -q '\"type\":\"warn16\"' \"\$(EVF)\""
mk hpfx3; for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for p in 200 201 202; do own 151.80.$p 16276 OVH 151.80.$p.0/24; done
for x in 7.1 7.2 8.1 8.2 9.1 200.1 200.2 201.1 201.2 202.1; do single 151.80.$x sshd; done; quiet
mcheck "hiyerarşi: aralıkta 5 + aralığın dışında 3 blokta 5 tekil → aralık uyarısı 5, ağ uyarısı yalnız dışındaki 5 ile (10 değil)" "grep -q '\"type\":\"warnpfx\",\"cidr\":\"151.80.0.0/20\",\"n\":5,' \"\$(EVF)\" && grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\",\"n\":5,' \"\$(EVF)\""
mk tbexp2; printf '%s\n' "$(( NOW - 7200 ))|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9" "$(date +%s)|151.80.7.10||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.10" >> "$T"   # an: takım uzun sürse de kalan süre doğru
mcheck "geçici liste: IP kartının blok geçici sayısı duran satırları sayar (tur gibi: 2)" "run --lookup 151.80.7.10 --json 2>/dev/null | grep -q '\"blk\":{[^}]*\"t\":2,'"
# İzlemeyi yeniden başlat: sayaç satırının tarihi bugün olur, olay yazılır; izlenmeyen blok reddedilir
mk rewatch; printf '151.80.7 %s\n151.80.9 %s\n' "$(date -d '-10 days' +%F)" "$(date -d '-3 days' +%F)" >> "$C"
mcheck "izlemeyi yeniden başlat: tarih bugün, öteki satır dokunulmaz, olay kaydı" "run --action rewatch 151.80.7 2>&1 | grep -q 'izleme süresi yeniden başladı' && grep -q \"^151.80.7 $(date +%F)\$\" '$C' && grep -q \"^151.80.9 $(date -d '-3 days' +%F)\$\" '$C' && grep -q '\"type\":\"manual_rewatch\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mcheck "izlenmeyen blok için 'izlenmiyor'" "run --action rewatch 151.80.8 2>&1 | grep -q 'izlenmiyor'"
# Otomatik /24: tekiller silinmez (1.15.175; önce dosyadan siliniyordu) ve csf -dr hiç çağrılmaz (lfd'nin tekrar ban sayacını siler)
R="$W/roots/b24auto"
mcheck "otomatik /24 banı tekilleri silmez, csf -dr çağırmaz" "grep -q '^151.80.7.0/24 ' '$R/etc/csf/csf.deny' && [ \"\$(grep -cE '^151\.80\.7\.[1-6] ' '$R/etc/csf/csf.deny')\" = 6 ] && ! grep -q 'csf -dr' '$R/csf_calls.log'"
# Tam aralık banı izlemeye dokunmaz (1.15.175; önce sayaç satırını alıp geri yükleme dosyasına yazıyordu). Süresi dolmuş satır turun
# sayaç temizliğine kalır. --keep (eski çağrı) etkisiz, sonuç aynı
W10=$(date -d '-10 days' +%F); W400=$(date -d '-400 days' +%F)
mk rwatch;  printf '151.80.7 %s\n151.80.9 %s\n' "$W10" "$W400" >> "$C"; quiet --action ban16 151.80
mcheck "tam /16 banı izleme satırlarına dokunmaz, geri yükleme dosyası yazılmaz" "grep -q '^151.80.7 $W10\$' '$C' && grep -q '^151.80.9 $W400\$' '$C' && [ ! -e '$R/var/lib/csf_autogroup/restore/151.80.0.0_16' ]"
quiet --action unban 151.80.0.0/16
mcheck "ban kalkınca izleme satırı yerinde" "grep -q '^151.80.7 $W10\$' '$C'"
mk rwatchk; printf '151.80.7 %s\n' "$W10" >> "$C"; quiet --action ban16 151.80 --keep
mcheck "kapsananlar tutulursa (--keep) izleme de sürer" "grep -q '^151.80.7 $W10\$' '$C'"
mk rwatcho; printf '151.80.7 %s\n' "$W10" >> "$C"; quiet --action ban16 151.80; sed -i '/^151\.80\.0\.0\/16 /d' "$D"; quiet
mcheck "ban CSF ekranından kaldırılınca (artık temizliği) izleme geri gelir" "grep -q '^151.80.7 $W10\$' '$C'"

# CSF'in liste sınırı (DENY_IP_LIMIT) eklentinin işaretsiz /24'ünü silerse: izlemeye alınır, bildirilir; eklentinin kendi
# kaldırması sayılmaz; izlenen blok yeniden eşiğe gelince silinmez işaretli kalıcı ban
a24() { printf '%s\n' "$1 # Auto-grouped /24: 3 kalıcı tekil nedeniyle kalıcı banlandı - $DT" >> "$D"; }
mk lgone; a24 151.80.7.0/24; a24 151.80.8.0/24; quiet; sed -i '/^151\.80\.7\.0\/24 /d' "$D"; sleep 1; quiet
mcheck "CSF'in sildiği otomatik /24 izlemeye alınır ve olay yazılır" "grep -q '^151.80.7 ' '$C' && grep -q '\"type\":\"limit_gone\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' && ! grep -q '\"cidr\":\"151.80.8.0/24\".*limit_gone\|limit_gone.*\"cidr\":\"151.80.8.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl'"
quiet
mcheck "aynı kayıp bir sonraki turda yeniden bildirilmez" "[ \$(grep -c '\"type\":\"limit_gone\"' '$R/var/lib/csf_autogroup/events.jsonl') = 1 ]"
# turun kendi blok banı CSF'in sınırını doldurup eski bloğu sildirirse aynı turda fark edilir (önce görüntü bu silmeden sonra
# yazılıyor, kayıp hiç bildirilmiyordu); taklit csf -d csf.pl'nin DENY_IP_LIMIT silmesini yapar
mk lgturn; sed -i 's/^DENY_IP_LIMIT = .*/DENY_IP_LIMIT = "4"/' "$R/etc/csf/csf.conf"; a24 151.80.7.0/24; quiet; sleep 1
for x in 1 2 3; do single 151.80.9.$x sshd; done; quiet
mcheck "liste sınırı: turun kendi banının sildirdiği eski blok aynı turda izlemeye alınır ve bildirilir" "grep -q '^151.80.9.0/24' '$D' && ! grep -q '^151.80.7.0/24' '$D' && grep -q '\"type\":\"limit_gone\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' && grep -q '^151.80.7 ' '$C'"
mk lgself; a24 151.80.7.0/24; quiet; sleep 1; quiet --action unban 151.80.7.0/24; quiet
mcheck "eklentinin kendi kaldırması 'CSF sildi' sayılmaz" "! grep -q '\"type\":\"limit_gone\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mk lgback; printf '151.80.7 %s\n' "$(date -d '-3 days' +%F)" >> "$C"; for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
mcheck "izlenen blok kalıcı tekillerle yeniden eşiğe gelince silinmez işaretli banlanır, izleme biter" "grep -q '^151.80.7.0/24 .*do not delete' '$D' && ! grep -q '^151.80.7 ' '$C'"

# Etkisini ölç: CDN arkasındaki sitenin istekleri kendi kovasında (güvenlik duvarı ziyaretçiyi görmez), öteki kovalara girmez
mk impcdn; mkdir -p "$R/var/lib/csf/Geo" "$R/domlogs"
riskur 16276 151.80.0.0/16
echo "DOMLOGS=$R/domlogs" >> "$R/app/config.env"
TL=$(LC_ALL=C date -d '-1 hour' '+%d/%b/%Y:%H:%M:%S %z')
printf '151.80.7.9 - - [%s] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n' "$TL" > "$R/domlogs/dogrudan.test"
printf '151.80.7.9 - - [%s] "GET /a HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n151.80.8.4 - - [%s] "GET /b HTTP/1.1" 404 10 "-" "curl"\n' "$TL" "$TL" > "$R/domlogs/cdnsite.test-ssl_log"
printf '#t|%s\ncdnsite.test|www.cdnsite.test|203.0.113.80|QUIC.cloud\n' "$NOW" > "$R/var/lib/csf_autogroup/cdn_sites"
mcheck "Etkisini ölç: CDN arkasındaki sitenin 2 isteği kendi kovasında, açık kovada yalnız doğrudan sitenin isteği" "run --asn-impact AS16276 --json 2>/dev/null | grep -q '\"cdn\":{\"req\":2,\"ips\":2,.*\"cdnsite.test\":\[2,\"QUIC.cloud\"\].*\"open\":{\"req\":1,'"

# Etkisini ölç: izinli servisin (Googlebot) 2xx/3xx dışı cevap aldığı istekler örnek olarak listelenir (kod · site · istek, sayı, servis, örnek IP)
mk impaf; mkdir -p "$R/var/lib/csf/Geo" "$R/domlogs"
riskur 15169 66.249.64.0/19
echo "DOMLOGS=$R/domlogs" >> "$R/app/config.env"
printf '66.249.64.0/19 # csf_autogroup: service googlebot\n' > "$R/etc/csf/csf_autogroup.services.allow"
TL=$(LC_ALL=C date -d '-1 hour' '+%d/%b/%Y:%H:%M:%S %z')
printf '66.249.66.1 - - [%s] "GET /gizli HTTP/1.1" 403 10 "-" "Googlebot/2.1"\n66.249.66.1 - - [%s] "GET /gizli HTTP/1.1" 403 10 "-" "Googlebot/2.1"\n66.249.66.2 - - [%s] "GET / HTTP/1.1" 200 10 "-" "Googlebot/2.1"\n' "$TL" "$TL" "$TL" > "$R/domlogs/site.test"
kok_on && { mkdir -p "$R/var/lib/csf_autogroup/services"; printf '66.249.64.0/19\n' > "$R/var/lib/csf_autogroup/services/googlebot.txt"; }
# 1.16.32 (canlıda görüldü): izinli servis kutusunun ayrıntısından Etkisini ölç (svc:) — önce motor "geçerli bir AS numarası değil" diyordu
mcheck "Etkisini ölç: izinli servis kutusu anahtarı (svc:) ölçülür, istekler izinli kovada" "run --asn-impact svc:googlebot --json 2>/dev/null | grep -q '\"ok\":true' && ! run --asn-impact svc:googlebot --json 2>/dev/null | grep -q bad_asn"
mcheck "Etkisini ölç: izinli servisin 403 aldığı istek örnekte (kod · site · istek ×2, servis, örnek IP); başarılı istek listede değil" "run --asn-impact AS15169 --json 2>/dev/null | grep -q '\"afails\":\[\[\"403 · site.test · GET /gizli\",2,0,\"googlebot\",\"66.249.66.1\"\]\]'"
# 1.16.59 (server status monitor, lin): durum kaydının geçici dizini (st_prep) boru hattının alt kabuğunda açılınca silinmiyordu —
# 11 günde 329 dizin, tmpfs'te ~950 MB. Ölçüm, eylem sonrası durum yenilemesi ve kaynak ayrıntısı geçici dizinde iz bırakmaz
TMQ=$(mktemp -d)
mcheck "geçici dizin: Etkisini ölç, durum yenilemesi (--states) ve kaynak ayrıntısı (--src-ips) çıkarken kendi dizinlerini siler" "TMPDIR='$TMQ' run --asn-impact AS15169 --json >/dev/null 2>&1; TMPDIR='$TMQ' run --asn-impact AS15169 --states 66.249.66.1 --json >/dev/null 2>&1; TMPDIR='$TMQ' run --src-ips AS15169 --json >/dev/null 2>&1; [ -z \"\$(ls -A '$TMQ')\" ]"
# 1.16.61 TEK KÖK: 1.16.60 kurulduktan sonra lin'de yine bir st_prep dizini kaldı. Ölçüldü (bash 5.1.8): x=\$(işlev) kalıbında alt kabuğun
# EXIT tuzağı çalışmıyor. Bütün geçici dizinler ana sürecin kökünün altında (tmp_dir): salt okur kiplerin hiçbiri iz bırakmaz; dizin
# hangi alt kabukta açılırsa açılsın (kalıbın kendisi de sınanır: motorun tmp_dir'i komut ikamesindeki işlevden çağrılır)
mcheck "geçici dizin: durum, IP sorgusu, aralık sorgusu, durum kaydı, IP bilgisi ve deneme turu da iz bırakmaz (tek kök)" "for a in '--status --json' '--lookup 151.80.7.9 --json' '--inside 151.80.7.0/24 --json' '--obj-state 151.80.7.9 --json' '--ip-info 151.80.7.9' '--events --json' '--dry-run'; do TMPDIR='$TMQ' run \$a >/dev/null 2>&1; done; [ -z \"\$(ls -A '$TMQ')\" ]"
# yarıda ölen sürecin kökü ve eski sürümlerin sızdırdığı durum dizinleri: tur süpürür (2 saatten eski, sabit önek ya da tb + alw + ims
# üçlüsü); taze kök ve başka programın dizini kalır
mkdir -p "$TMQ/csf_autogroup.eskikok/tmp.x" "$TMQ/tmp.eskidurum" "$TMQ/tmp.baska" "$TMQ/csf_autogroup.tazekok"
: > "$TMQ/tmp.eskidurum/tb"; : > "$TMQ/tmp.eskidurum/alw"; : > "$TMQ/tmp.eskidurum/ims"; : > "$TMQ/tmp.baska/tb"
touch -d '3 hours ago' "$TMQ/csf_autogroup.eskikok" "$TMQ/tmp.eskidurum" "$TMQ/tmp.baska"
mcheck "geçici dizin: tur, yarıda ölen sürecin kökünü ve eski sürümün sızdırdığı durum dizinini süpürür; taze kök ve yabancı dizin kalır" "TMPDIR='$TMQ' run >/dev/null 2>&1; [ \"\$(ls '$TMQ' | sort | tr '\\n' ' ')\" = 'csf_autogroup.tazekok tmp.baska ' ]"
rm -rf "$TMQ"/*
mcheck "geçici dizin açan her yer tmp_dir kullanır (motorda çıplak 'mktemp -d' yalnız kökün kendisi ve tmp_dir'in yedeği)" "[ \"\$(grep -c 'mktemp -d' '$R/app/csf_autogroup.sh')\" = \"\$(grep -c '^TMP_ROOT=\$(mktemp -d\\|^tmp_dir() {' '$R/app/csf_autogroup.sh')\" ]"

# Tek IP banı (IP kartı, --action ban1): kalıcı, geçici (iki yönlü, süre), seçilen servisler (kalıcı kısmi satır, /udp dahil); aynı IP
# ikinci kez banlanmaz, geçici ban servisle konmaz, sunucunun kendi IP'si ve beyaz liste (onaysız) reddedilir; kaldırma (unban) üçünde de
mk ip1; EVF="$R/var/lib/csf_autogroup/events.jsonl"
quiet --action ban1 151.80.7.50; quiet --action ban1 151.80.7.51 --ttl 3600; quiet --action ban1 151.80.7.52 --mode svc --svc ssh --ports 443/udp
mcheck "tek IP: kalıcı ban csf.deny'de kendi yorumuyla (do not delete), olay kind=ip" "grep -q '^151.80.7.50 # csf_autogroup: elle tekil ban (root) - do not delete' '$D' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"151.80.7.50\".*\"kind\":\"ip\".*\"mode\":\"all\",\"ttl\":0' '$EVF'"
mcheck "tek IP: geçici ban iki yönlü ve süreli (csf -td … -d inout)" "grep -q '|151.80.7.51||inout|3600|csf_autogroup: elle geçici tekil ban (root)' '$T'"
mcheck "tek IP: seçilen servisler kalıcı kısmi satır (SSH TCP, UDP 443), tam ban satırı yok" "grep -q '^tcp|in|d=22|s=151.80.7.52 # csf_autogroup: elle /32 kısmi ban' '$D' && grep -q '^udp|in|d=443|s=151.80.7.52 ' '$D' && ! grep -q '^151.80.7.52 ' '$D'"
quiet --action ban1 151.80.7.50; quiet --action ban1 151.80.7.53 --mode svc --svc web --ttl 600; quiet --action ban1 203.0.113.10
mcheck "tek IP: banlı IP ikinci kez banlanmaz, geçici ban servisle konmaz, sunucunun kendi IP'si banlanmaz" "[ \"\$(grep -c '^151.80.7.50 ' '$D')\" = 1 ] && ! grep -q '151.80.7.53' '$D' '$T' && ! grep -q '203.0.113.10' '$D' '$T'"
# eklentinin kendi tek IP banları (kalıcı, süreli, kısmi) durum çıktısının ban listesinde: Geçmiş'in "şu an banlı" notu ve menüsü
# buradan okur. 1.15.97'ye kadar tam tek IP banları listede yoktu: Geçmiş "artık banlı değil" diyor, IP kartı "tamamen banlı" (canlıda)
gst() { run --status --json 2>/dev/null | grep -o '"groups":\[.*\],"karar_v"'; }     # 1.16.55: groups'tan sonra karar bölümü gelir
mcheck "tek IP: eklentinin kalıcı ve süreli tek IP banı durum listesinde (elle; süreli olan kalan süreyle), kısmi olan da" "gst | grep -q '{\"cidr\":\"151.80.7.50\",\"kind\":\"manual\",\"dnd\":true' && gst | grep -q '{\"cidr\":\"151.80.7.51\",\"kind\":\"manual\",\"dnd\":false,\"n\":0,\"added\":[0-9]*,\"ttl\":3[0-9][0-9][0-9]' && gst | grep -q '{\"cidr\":\"151.80.7.52\",\"since\":{[^}]*},\"kind\":\"partial\"'"
single 151.80.7.59 sshd
mcheck "tek IP: lfd'nin tekil banı listeye girmez (yalnız eklentinin kendi banları)" "! gst | grep -q '\"cidr\":\"151.80.7.59\"'"
sed -i '/^151\.80\.7\.59 /d' "$D"
printf '151.80.7.54 # müşteri\n' >> "$A"
mcheck "tek IP: beyaz listedeki IP onaysız banlanmaz (kod 4)" "run --action ban1 151.80.7.54 --json 2>/dev/null | grep -q '\"code\":4' && ! grep -q '^151.80.7.54 ' '$D'"
LP=$(run --lookup 151.80.7.52 --json 2>/dev/null)
mcheck "tek IP: IP kartı kısmi tek IP banını kendi satırı olarak gösterir (Banı kaldır düğmesi için)" "printf '%s' '$LP' | grep -q '\"kind\":\"port\"[^}]*\"cidr\":\"151.80.7.52\"'"
quiet --action unban 151.80.7.50; quiet --action unban 151.80.7.51; quiet --action unban 151.80.7.52
mcheck "tek IP: Banı kaldır kalıcı, geçici ve kısmi tek IP banlarını kaldırır" "! grep -q '151.80.7.5[012]' '$D' && ! grep -q '|151.80.7.51|' '$T'"
# iki tur arasında konup kaldırılan elle ban ban geçmişinde kalır (canlıda geçmişten tamamen kayboluyordu): bitiş = kaldırma anı,
# geçicide asıl bitiş lfd süresiyle (süresi dolmadan kaldırıldı); kısmi /32 servis banı tekil ban değil
quiet; BLF="$R/var/lib/csf_autogroup/banlog"
mcheck "tek IP: tur görmeden konup kaldırılan elle banlar ban geçmişinde (kalıcı ve geçici, bitişleri kaldırma anı)" "awk -F'|' '\$1 == \"151.80.7.50\" && \$2 == \"p\" && \$4 >= \$3 && \$4 > 0 && \$5 ~ /elle tekil ban \\(root\\)\$/' '$BLF' | grep -q . && awk -F'|' '\$1 == \"151.80.7.51\" && \$2 == \"t\" && \$4 - \$3 < 600 && \$6 - \$3 >= 3590 && \$5 ~ /elle geçici tekil ban/' '$BLF' | grep -q . && ! grep -q '^151.80.7.52|' '$BLF'"
# 1.16.23 (KARARLAR 5): her geçici banda Kalıcıya al — tek IP (--replace: kalıcı eklenir, geçici kalkar; ölçüldü CSF 16.33) ve her genişlikte
# aralık (kalıcı elle ban konunca aynı aralığın geçici katmanı kalkar); tek IP banında "her şey, seçilenler hariç" kipi
mk ip1p; EVF="$R/var/lib/csf_autogroup/events.jsonl"
quiet --action ban1 151.80.7.61 --ttl 3600; quiet --action ban1 151.80.7.61 --replace
mcheck "Kalıcıya al (tek IP): geçici ban kalıcı olur, geçici katman kalkar, olayda promoted" "grep -q '^151.80.7.61 # csf_autogroup: elle tekil ban' '$D' && ! grep -q '|151.80.7.61|' '$T' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"151.80.7.61\".*\"promoted\":1' \"\$(EVF)\""
kok_on && { run --action ban1 151.80.7.62 --ttl 3600 >/dev/null 2>&1; run --action ban1 151.80.7.62 > "$W/out/ip1p.dup" 2>&1; }
mcheck "Kalıcıya al yalnız --replace ile: geçici banlı IP'ye düz ban yine 'zaten banlı'" "! grep -q '^151.80.7.62 ' '$D' && grep -q '|151.80.7.62|' '$T'"
quiet --action ban1 151.80.7.63 --mode exc --svc web
mcheck "tek IP banı 'her şey, seçilenler hariç': kalıcı ban + web için iki yönlü istisna satırları; Banı kaldır istisnaları da siler" "grep -q '^151.80.7.63 # csf_autogroup' '$D' && grep -q '^tcp|in|d=80,443|s=151.80.7.63 # csf_autogroup: exception for 151.80.7.63 \[svc=web\]' '$A' && grep -q '^tcp|out|s=80,443|d=151.80.7.63 ' '$A'"
quiet --action unban 151.80.7.63
mcheck "tek IP hariçli ban kaldırılınca istisna satırları da kalkar" "! grep -q '151.80.7.63' '$D' '$A'"
# 1.16.23: Süreyi değiştir — geçici ban (port, yön ve not aynı) ve geçici izin (--layer allow); geçici kaydı olmayan hedefte hata
quiet --action ban1 151.80.7.64 --ttl 3600; printf '%s\n' "$(date +%s)|151.80.7.65|22|in|600|lfd: (sshd) Failed SSH login" >> "$T"
quiet --action chttl 151.80.7.64 --ttl 7200; quiet --action chttl 151.80.7.65 --ttl 86400
mcheck "Süreyi değiştir (geçici ban): yeni süre, yön ve not aynı; portlu lfd satırı aynı portla" "grep -q '|151.80.7.64||inout|7200|csf_autogroup: elle geçici tekil ban (root)' '$T' && ! grep -q '|151.80.7.64||inout|3600|' '$T' && grep -q '|151.80.7.65|22|in|86400|lfd: (sshd) Failed SSH login' '$T'"
quiet --action allow1 151.80.7.66 --ttl 3600; quiet --action chttl 151.80.7.66 --ttl 21600 --layer allow
mcheck "Süreyi değiştir (geçici izin): yeni süre, geçici ban dokunulmaz" "grep -q '|151.80.7.66||inout|21600|' '$R/var/lib/csf/csf.tempallow' && grep -q '|151.80.7.64||inout|7200|' '$T'"
mcheck "Süreyi değiştir: geçici kaydı olmayan adreste hata (kod 1), olay manual_change ttl" "run --action chttl 151.80.7.99 --ttl 3600 --json 2>/dev/null | grep -q '\"code\":1' && grep -q '\"type\":\"manual_change\",\"cidr\":\"151.80.7.64\".*\"what\":\"ttl\"' \"\$(EVF)\""
# 1.16.24: elle izinler listesi — durum çıktısı panelden verilen izinleri taşır (kalıcı notuyla, geçici kalan süresiyle; kim)
quiet --action allow1 151.80.7.67 --note "ofis hattı"; quiet --action allow1 151.80.7.68 --ttl 3600
mcheck "elle izinler: kalıcı izin notu ve vereniyle, geçici izin kalan süresiyle durum çıktısında" "run --status --json 2>/dev/null | grep -q '\"allows\":\[[^]]*{\"ip\":\"151.80.7.67\",\"k\":\"perm\",\"by\":\"root\",\"note\":\"ofis hattı\"}[^]]*{\"ip\":\"151.80.7.68\",\"k\":\"temp\",\"by\":\"root\",\"note\":\"\",\"left\":3[0-9][0-9][0-9]}'"
quiet --action ban24 151.80.9 --ttl 3600; kok_on && run --action ban24 151.80.9 > "$W/out/ip1p.r24" 2>&1
mcheck "Kalıcıya al (aralık): kalıcı elle ban konunca aynı aralığın geçici katmanı kalkar, ileti söyler" "grep -q '^151.80.9.0/24 ' '$D' && ! grep -q '|151.80.9.0/24|' '$T' && grep -q 'geçici ban kalıcıya alındı' '$W/out/ip1p.r24'"
# Banı değiştir (--replace): tek IP'nin eklenti kısmi banı yeni seçimle değişir (satırlar yeniden yazılır, olay manual_change); --replace
# olmadan yine "zaten banlı"; kısmi → her şey: kısmi satırlar kalkar, kalıcı tam ban yazılır. Kalıcı tam banı olan IP'de --replace işlemez
mk ip1r; EVF="$R/var/lib/csf_autogroup/events.jsonl"
quiet --action ban1 151.80.7.60 --mode svc --svc ssh; quiet --action ban1 151.80.7.60 --mode svc --svc web
mcheck "tek IP değiştir: --replace olmadan ikinci kısmi ban reddedilir (SSH satırı kalır, web yok)" "grep -q '^tcp|in|d=22|s=151.80.7.60 ' '$D' && ! grep -q '|d=80,443|s=151.80.7.60 ' '$D'"
quiet --action ban1 151.80.7.60 --mode svc --svc web --replace
mcheck "tek IP değiştir: --replace ile servis değişir (SSH satırı gider, web gelir), olay manual_change kind=ip" "! grep -q '^tcp|in|d=22|s=151.80.7.60 ' '$D' && grep -q '^tcp|in|d=80,443|s=151.80.7.60 # csf_autogroup:' '$D' && grep -q '\"type\":\"manual_change\",\"cidr\":\"151.80.7.60\".*\"kind\":\"ip\".*\"mode\":\"svc\"' '$EVF'"
quiet --action ban1 151.80.7.60 --replace
mcheck "tek IP değiştir: kısmi → her şey (kısmi satırlar kalkar, kalıcı tam ban yazılır)" "! grep -q '|s=151.80.7.60 ' '$D' && grep -q '^151.80.7.60 # csf_autogroup: elle tekil ban' '$D' && grep -q '\"type\":\"manual_change\",\"cidr\":\"151.80.7.60\".*\"mode\":\"all\"' '$EVF'"
mcheck "tek IP değiştir: tam banlı IP'de --replace yine 'zaten banlı' (satır tek)" "run --action ban1 151.80.7.60 --mode svc --svc ssh --replace --json 2>/dev/null | grep -q '\"code\":1' && [ \"\$(grep -c '151.80.7.60' '$D')\" = 1 ]"
# aralık kartı: eklentinin olmayan port sınırlı satırları yorumlarıyla ("portc", "ports" ile aynı sıra). Biçim sunucudaki gerçek lfd satırından
# (2026-11-08: lfd AUTHRELAY banını posta portlarına ayrı satırlarla yazar); yorumdaki tırnak ve ters bölü JSON'u bozmamalı
mk inport
printf '%s\n' 'tcp|in|d=25|s=151.80.7.44 # lfd: 151.80.7.44 (TR/Turkey/-) AUTHRELAY limit exceeded - Fri Jun 26 13:32:31 2026' \
    'tcp|in|d=465|s=151.80.7.44 # lfd: 151.80.7.44 (TR/Turkey/-) AUTHRELAY limit exceeded - Fri Jun 26 13:32:31 2026' \
    'tcp|in|d=26|s=151.80.7.44 # lfd: 151.80.7.44 (TR/Turkey/-) AUTHRELAY limit exceeded - Fri Jun 26 13:32:31 2026' \
    'tcp|in|d=587|s=151.80.7.44 # lfd: 151.80.7.44 (TR/Turkey/-) AUTHRELAY limit exceeded - Fri Jun 26 13:32:31 2026' \
    'tcp|in|d=22|s=151.80.7.45 # elle "ofis" \ deneme' >> "$D"
IPJ=$(run --inside 151.80.0.0/16 --json 2>/dev/null)
printf '%s' "$IPJ" > "$W/out/inport.json"
mcheck "aralık kartı: port satırları yorumlarıyla (portc ports ile aynı sıra), tırnaklı yorum kaçışlı" "node '$(wp "$H/portc.js")' < '$W/out/inport.json'"
mcheck "aralık kartı: port satırı metni portları bir kez yazar (adı çıkmayan port varsa ham liste parantezde yinelenmez)" "node '$(wp "$H/portline.js")' '$(wp "$REPO/whm/assets/ag.js")' < '$W/out/inport.json'"
# IP kartı: aynı adresin port satırları her ekranda bir kez (Üst seviyeler grubu, sonuç kutusu); motorun gerçek --lookup çıktısıyla
run --lookup 151.80.7.44 --json 2>/dev/null > "$W/out/inport-ip.json"
mcheck "IP kartı: adresin port satırları tek grup (sonuç kutusunda adres bir kez, sebep ve tarih)" "node '$(wp "$H/portline.js")' '$(wp "$REPO/whm/assets/ag.js")' ip < '$W/out/inport-ip.json'"
# posta portları sunucudan (her sunucuda farklı olabilir): exim.conf daemon_smtp_ports (WHM "exim on another port" 26 ekler), yoksa
# varsayılan; durum JSON svcp çiplerin portlarını verir. Taklit kökte ss'e bakılmaz (makinenin süreçleri test verisi değil)
printf '%s\n' '# exim' 'daemon_smtp_ports = 25 : 26 : 465 : 587' 'tls_on_connect_ports = 465' > "$R/exim.conf"
mcheck "posta portları: exim.conf'tan (25, 26, 465, 587), dosya yoksa varsayılan 25, 465, 587; IMAP/POP varsayılanı" "EXIM_CONF='$R/exim.conf' run --status --json 2>/dev/null | grep -q '\"smtp\":\"25,26,465,587\",\"mread\":\"110,143,993,995\",' && EXIM_CONF='$R/yok.conf' run --status --json 2>/dev/null | grep -q '\"smtp\":\"25,465,587\"'"
mcheck "posta portları: SMTP servisli kısmi ban sunucunun portlarını kapatır (26 dahil)" "EXIM_CONF='$R/exim.conf' run --action ban24 151.80.9 --mode svc --svc smtp >/dev/null 2>&1; grep -q '^tcp|in|d=25,26,465,587|s=151.80.9.0/24 ' '$D'"
# sahip önbelleği: süresi geçmiş kayıt gösterilir (önce okunmuyor, listelerde "—" kalıyordu); kısmi ban, susturulan ve tekilin bloğu
# haritada; IP kartının taze sorgusu önbellekten farklı sahip görünce blok işaretlenir ve tur onu yeniden sorar
mk own1; OF="$R/var/lib/csf_autogroup/owners"
printf '151.80.7|9999|FR|ESKI-AS - Eski Sahip, FR|%s|\n' $(( NOW - 40 * 86400 )) > "$OF"
printf '151.80.8|9998|FR|KISMI-AS - Kismi, FR|%s|\n151.80.9|9997|FR|SUS-AS - Sus, FR|%s|\n' "$NOW" "$NOW" >> "$OF"
single 151.80.7.9 sshd; quiet --action ban24 151.80.8 --mode svc --svc web
printf '151.80.9.0/24 9999-12-31 root %s\n' "$NOW" > "$R/var/lib/csf_autogroup/ignored"
run --status --json > "$W/out/own1.sahip.json" 2>/dev/null
mcheck "sahip: süresi geçmiş önbellek kaydı gösterilir; kısmi banın ve susturulanın bloğu da haritada" "grep -q '\"151.80.7\":\[\"9999\"' '$W/out/own1.sahip.json' && grep -q '\"151.80.8\":\[\"9998\"' '$W/out/own1.sahip.json' && grep -q '\"151.80.9\":\[\"9997\"' '$W/out/own1.sahip.json'"
# Geçmiş'teki olayın adresi listede durmuyorsa da sahibi haritada (aynı ekranda listedekinin olayında sahip görünüyordu)
printf '151.80.10|9996|FR|OLAY-AS - Olay, FR|%s|\n' "$NOW" >> "$OF"
printf '{"t":%s,"type":"manual_unban","cidr":"151.80.10.5","by":"root"}\n' "$NOW" >> "$R/var/lib/csf_autogroup/events.jsonl"
run --status --json > "$W/out/own1.olay.json" 2>/dev/null
mcheck "sahip: olay kaydındaki adresin bloğu da haritada (listede durmasa da)" "grep -q '\"151.80.10\":\[\"9996\"' '$W/out/own1.olay.json'"
# olay kaydından önceki işler (günlükten çıkarılan kayıtlar) Geçmiş'te aynı listede: onların adresi de (canlıda 1.15.99 sonrası
# yalnız "eski kayıt" satırları sahipsiz kalmıştı)
printf '151.80.11|9995|FR|ESKIKAYIT-AS - Eski Kayit, FR|%s|\n' "$NOW" >> "$OF"
printf '{"t":%s,"type":"warn16t","cidr":"151.80.11.0/24","day":"2026-01-01","n":5,"subnets":3,"src":"log"}\n' $(( NOW - 90 * 86400 )) > "$R/var/lib/csf_autogroup/loghist.v3.jsonl"
run --status --json > "$W/out/own1.eski.json" 2>/dev/null
mcheck "sahip: olay kaydından önceki kaydın (günlükten) adresi de haritada" "grep -q '\"151.80.11\":\[\"9995\"' '$W/out/own1.eski.json'"
mk own2; OF="$R/var/lib/csf_autogroup/owners"
printf '151.80.7|9999|FR|ESKI-AS - Eski Sahip, FR|%s|\n' "$NOW" > "$OF"; single 151.80.7.9 sshd
run --lookup 151.80.7.9 --json > /dev/null 2>&1
mcheck "sahip: IP kartı önbellekten farklı sahip görünce blok işaretlenir" "grep -qx '151.80.7' '$OF.stale'"
quiet
mcheck "sahip: tur işaretli bloğu yeniden sorar (önbellek taze sahiple, işaret temizlenir)" "grep -q '^151.80.7|16276|' '$OF' && [ ! -s '$OF.stale' ]"
# sahip aynı, duyurulan aralık farklı (önbellekte /20, sorguda /16): blok yine işaretlenir (1.15.91; liste menüsü kartla aynı aralığı önersin)
mk own3; OF="$R/var/lib/csf_autogroup/owners"
printf '151.80.7|16276|FR|OVH - OVH SAS, FR|%s|151.80.0.0/20\n' "$NOW" > "$OF"; single 151.80.7.9 sshd
run --lookup 151.80.7.9 --json > /dev/null 2>&1
mcheck "sahip: IP kartı önbellekten farklı duyurulan aralık görünce de blok işaretlenir" "grep -qx '151.80.7' '$OF.stale'"
# Team Cymru sorulamadı (sunucunun çözücüsü SERVFAIL; "dig +short" boş ve 0 döner — ölçüldü 2026-11-26): "kayıt yok" sayılmaz.
# Önbellekteki duyurulan aralık silinmez, IP kartı sebebi ve önbellekteki aralığı verir, blok "eskimiş" işaretlenmez,
# üç arızadan sonra yalnız Cymru sorguları kapanır (ters DNS sürer). Eski motor aralığı boşla eziyordu
mk cyf; OF="$R/var/lib/csf_autogroup/owners"; kok_on && echo "OWNER_SOURCES=cymru" >> "$R/app/config.env"   # yedek kaynak kapalı
printf '151.80.7|16276|FR|OVH - OVH SAS, FR|%s|151.80.0.0/20\n' "$NOW" > "$OF"; single 151.80.7.9 sshd
DIG_FAIL=cymru run --lookup 151.80.7.9 --json > "$W/out/cyf.kart.json" 2>/dev/null
mcheck "Cymru SERVFAIL: IP kartı sebebi ve önbellekteki aralığı verir, blok eskimiş işaretlenmez" "grep -q '\"serr\":\"Team Cymru: SERVFAIL\"' '$W/out/cyf.kart.json' && grep -q '\"pfx\":\"151.80.0.0/20\"' '$W/out/cyf.kart.json' && grep -q '\"pfxc\":true' '$W/out/cyf.kart.json' && [ ! -s '$OF.stale' ]"
mk cyf2; OF="$R/var/lib/csf_autogroup/owners"; kok_on && echo "OWNER_SOURCES=cymru" >> "$R/app/config.env"
for b in 7 8 9 10; do printf '151.80.%s|16276|FR|OVH - OVH SAS, FR|%s|151.80.0.0/20\n' "$b" $(( NOW - 40 * 86400 )) >> "$OF"; single "151.80.$b.9" sshd; done
DIG_FAIL=cymru quiet
mcheck "Cymru SERVFAIL: tur süresi geçen kayıtları yenilerken bilinen duyurulan aralığı silmez" "[ \$(grep -c '^151\.80\.[0-9]*|.*|151\.80\.0\.0/20' '$OF') -eq 4 ]"
mcheck "Cymru SERVFAIL: üç arızadan sonra yalnız Cymru sorguları kapanır, günlükte sebebiyle" "grep -q 'Team Cymru.*SERVFAIL' '$R/autogroup.log' && ! grep -q 'DNS sorguları art arda\|DNS lookups failed' '$R/autogroup.log'"
# SAHİP KAYNAKLARI (1.16.20): sırayla sorulur; sorulamayan atlanır ("kayıt yok" cevaptır, sonrakine geçilmez); her biri açılıp kapatılır,
# sıra değiştirilir; Team Cymru'nun çözücüsü seçilir. Taklit RIPEstat 151.80 = /17, taklit Cymru /16: aralık hangi kaynaktan, sınanır
mk osr1; RL="$R/ripe.log"; single 151.80.7.9 sshd
RIPE_LOG="$RL" run --lookup 151.80.7.9 --json > "$W/out/osr1.json" 2>/dev/null
mcheck "sahip kaynakları · Cymru cevap verince RIPEstat hiç sorulmaz, aralık Cymru'dan" "grep -q '\"pfx\":\"151.80.0.0/16\"' '$W/out/osr1.json' && grep -q '\"psrc\":\"cymru\"' '$W/out/osr1.json' && grep -q '\"serr\":\"\"' '$W/out/osr1.json' && [ ! -s '$RL' ]"
DIG_FAIL=cymru RIPE_LOG="$RL" run --lookup 151.80.7.9 --json > "$W/out/osr1b.json" 2>/dev/null
mcheck "sahip kaynakları · Cymru SERVFAIL → RIPEstat yedeği: aralık ve sağlayıcı adı ondan, kart ilk kaynağın sebebini söyler" "grep -q '\"pfx\":\"151.80.0.0/17\"' '$W/out/osr1b.json' && grep -q '\"psrc\":\"ripestat\"' '$W/out/osr1b.json' && grep -q '\"serr\":\"Team Cymru: SERVFAIL\"' '$W/out/osr1b.json' && grep -q '\"asname\":\"OVH OVH SAS\"' '$W/out/osr1b.json' && ! grep -q pfxc '$W/out/osr1b.json'"
DIG_FAIL=cymru RIPE_FAIL=1 run --lookup 151.80.7.9 --json > "$W/out/osr1c.json" 2>/dev/null
mcheck "sahip kaynakları · ikisi de sorulamazsa sebepleri sırayla, aralık bilinmiyor" "grep -q '\"serr\":\"Team Cymru: SERVFAIL; RIPEstat: TIMEOUT\"' '$W/out/osr1c.json' && grep -q '\"pfx\":\"\"' '$W/out/osr1c.json'"
# SORULAMAYAN KAYNAK SONA (1.17.18): ilk kaynak sorulamayınca sonraki İSTEKTE (yeni süreç) önce cevap veren sorulur, sorulamayana hiç
# gidilmez (lin'de her IP kartı ilk kaynağın zaman aşımını bekliyordu); kart sebebi yine yazar; süre dolunca yeniden denenir
mk osr6; SLF="$R/var/lib/csf_autogroup/owners.slow"
DIG_FAIL=cymru quiet --lookup 151.80.7.9 --json
DIG_LOG="$R/dig.log" RIPE_LOG="$R/ripe.log" run --lookup 151.80.7.9 --json > "$W/out/osr6.json" 2>/dev/null
mcheck "sahip kaynakları · sorulamayan kaynak sonraki istekte sorulmaz, cevap öteki kaynaktan, kart sebebi yazar" "grep -q '^cymru [0-9]* SERVFAIL' '$SLF' && ! grep -q cymru '$R/dig.log' 2>/dev/null && grep -q network-info '$R/ripe.log' && grep -q '\"psrc\":\"ripestat\"' '$W/out/osr6.json' && grep -q '\"serr\":\"Team Cymru: SERVFAIL\"' '$W/out/osr6.json'"
kok_on && { echo "cymru $(( $(date +%s) - 700 )) SERVFAIL" > "$SLF"; rm -f "$R/dig.log"; }
DIG_LOG="$R/dig.log" run --lookup 151.80.7.9 --json > "$W/out/osr6b.json" 2>/dev/null
mcheck "sahip kaynakları · süre dolunca kaynak yeniden ilk sırada sorulur" "grep -q 'origin.asn.cymru.com' '$R/dig.log' && grep -q '\"psrc\":\"cymru\"' '$W/out/osr6b.json' && grep -q '\"serr\":\"\"' '$W/out/osr6b.json'"
mk osr7; kok_on && sed -i '/^OWNER_SOURCES=/d' "$R/app/config.env"
DIG_LOG="$R/dig.log" RIPE_LOG="$R/ripe.log" run --lookup 151.80.7.9 --json > "$W/out/osr7.json" 2>/dev/null
mcheck "sahip kaynakları · ayar yazılmamışken önce yerel ağ verisi: veri yokken atlanır (kart sebebi yazar), RIPEstat sorulur, cevap verince Team Cymru'ya gidilmez" "grep -q network-info '$R/ripe.log' && ! grep -q cymru '$R/dig.log' 2>/dev/null && grep -q '\"psrc\":\"ripestat\"' '$W/out/osr7.json' && grep -q '\"serr\":\"Yerel ağ verisi: ' '$W/out/osr7.json'"
# YEREL AĞ VERİSİ (1.18.0): sahip kaynağı "local" — dizinleri tools/net-data.sh kurar (örnekler tests/senaryo/ornek; indirmenin doğrulama
# kuralları birim testinde). Dizin hazırken ilk sıradaki yerel veri cevap verir, ağa çıkılmaz; kayıt kurumu ve tahsis tarihi kaynak
# kapalıyken de ondan. Tur dizini yenileme saatinde (dizin yoksa hemen) indirir; inemeyen dosya saatte bir, bildirim süresi ilk hatadan
NO="$REPO/tests/senaryo/ornek"
netenv() { NET_MIN_RIS=1 NET_MIN_RIS6=1 NET_MIN_NRO=1 NET_MIN_NAMES=1 NET_RIS_URL="${NRU:-file://$R/ris.gz}" NET_RIS6_URL="file://$NO/ris6-ornek.txt" NET_NRO_URL="file://$NO/nro-ornek.txt" NET_NAMES_URL="file://$NO/asn-ornek.txt" "$@"; }
netkur() {  # şu anki köke araçlar ve sıkıştırılmış ris örneği; "dizin" verilirse ağ verisi dizini de kurulur
    kok_on || return 0
    mkdir -p "$R/app/tools"; cp "$REPO"/tools/*.sh "$REPO"/tools/*.pl "$R/app/tools/"; gzip -c "$NO/ris-ornek.txt" > "$R/ris.gz"
    [ "${1:-}" = dizin ] && DIR="$R/var/lib/csf_autogroup/net" LOG_FILE="$R/autogroup.log" SIM_ROOT=1 netenv bash "$R/app/tools/net-data.sh" --fetch >/dev/null 2>&1
    return 0
}
mk osr8; kok_on && sed -i '/^OWNER_SOURCES=/d' "$R/app/config.env"; netkur dizin
DIG_LOG="$R/dig.log" RIPE_LOG="$R/ripe.log" run --lookup 151.80.7.9 --json > "$W/out/osr8.json" 2>/dev/null
mcheck "yerel ağ verisi · dizin hazırken ilk sırada cevap verir: duyurulan aralık (en dar önek), kayıt kurumu ve tahsis tarihi ondan; RIPEstat ve Team Cymru sorulmaz" "grep -q '\"psrc\":\"local\"' '$W/out/osr8.json' && grep -q '\"pfx\":\"151.80.7.0/24\"' '$W/out/osr8.json' && grep -q '\"reg\":\"ripencc\"' '$W/out/osr8.json' && grep -q '\"alloc\":\"2011-10-19\"' '$W/out/osr8.json' && grep -q '\"serr\":\"\"' '$W/out/osr8.json' && [ ! -s '$R/ripe.log' ] && ! grep -q cymru '$R/dig.log' 2>/dev/null"
kok_on && { echo "OWNER_SOURCES=ripestat" >> "$R/app/config.env"; : > "$R/ripe.log"; }
RIPE_LOG="$R/ripe.log" run --lookup 151.80.7.9 --json > "$W/out/osr8b.json" 2>/dev/null
mcheck "yerel ağ verisi · kaynak kapalıyken de kayıt kurumu ve tahsis tarihi yerel veriden (aralık RIPEstat'tan)" "grep -q network-info '$R/ripe.log' && grep -q '\"psrc\":\"ripestat\"' '$W/out/osr8b.json' && grep -q '\"pfx\":\"151.80.0.0/17\"' '$W/out/osr8b.json' && grep -q '\"reg\":\"ripencc\"' '$W/out/osr8b.json' && grep -q '\"alloc\":\"2011-10-19\"' '$W/out/osr8b.json'"
# SAĞLAYICI LİSTESİ YEREL AĞ VERİSİNDEN (1.18.9): duyurulan aralık dizini yerindeyse liste ondan kurulur (ASN verisinde o sağlayıcı hiç
# olmasa da), RIPEstat tamamlaması sorulmaz, ayar ekranı kaynağı söyler; dizin seçimden çıkınca liste yeniden ASN verisinden
provkur provris; kok_on && sed -i '/^NET_FILES=/d' "$R/app/config.env"; netkur dizin; PRL="$R/var/lib/csf_autogroup/asn/lists"
kok_on && printf '%s\n' ASN_BAN=1 ASN_LIST=AS16276 >> "$R/app/config.env"
RIPE_LOG="$R/ripe.log" quiet
mcheck "sağlayıcı listesi ağ verisinden: dizindeki duyurulan aralık listede (ASN verisinde yok), RIPEstat sorulmaz" \
    "grep -qx '151.80.0.0/16' '$PRL/as16276.txt' && ! grep -q announced-prefixes '$R/ripe.log' 2>/dev/null"
mcheck "sağlayıcı listesi ağ verisinden: IPv6 ikizi de IPv6 dizininden (ris6; ASN verisinde bu sağlayıcının IPv6 satırı yok)" \
    "grep -qx '2001:41d0::/32' '$PRL/as16276.txt6' && run --config get --json 2>/dev/null | grep -q '\"k\":\"ris6\",\"n\":[1-9]'"
mcheck "sağlayıcı listesi ağ verisinden: ayar çıktısında tamamlama kaynağı yok, durum çıktısı verinin anını taşır" \
    "! run --config get --json 2>/dev/null | grep -q '\"ripe\":' && run --status --json 2>/dev/null | grep -q '\"geo_t\":[1-9][0-9]*,\"ipset\":[a-z]*,\"ris\":true}'"
# 1.18.10: "hangi sağlayıcı" sorusu da ağ verisinden
mcheck "ağ verisi varken IP kartının sağlayıcısı ondan (en dar duyurulan aralık; kaynak 'local'), eski ASN verisinin yazdığı sağlayıcı görünmez" \
    "run --lookup 151.80.7.9 --json 2>/dev/null > '$W/out/provris.lk'; grep -q '\"asrc\":\"local\"' '$W/out/provris.lk' && grep -qE '\"asn\":\"?16276' '$W/out/provris.lk' && ! grep -q 64999 '$W/out/provris.lk'"
mcheck "ağ verisi varken banlı olmayan sağlayıcının kaynak ayrıntısı da ondan: liste dizinden kurulup saklanır (asn/probe)" \
    "run --src-ips AS2497 --json >/dev/null 2>&1; grep -qx '126.40.0.0/16' '$R/var/lib/csf_autogroup/asn/probe/as2497.txt'"
kok_on && echo "NET_FILES=nro,names" >> "$R/app/config.env"; RIPE_LOG="$R/ripe.log" quiet
mcheck "sağlayıcı listesi: dizin seçimden çıkınca liste kurulamaz — önceki liste kuralda kalır, durum bunu söyler (nodata), günlüğe yazılır" \
    "grep -qx '151.80.0.0/16' '$R/var/lib/csf_autogroup/cloud/as16276.txt' && run --status --json 2>/dev/null | grep -q '\"state\":\"nodata\"' && run --status --json 2>/dev/null | grep -q '\"ris\":false}' && grep -q 'Sağlayıcı listeleri kurulamıyor' '$R/autogroup.log'"
mk osr9; netkur; NDIR="$R/var/lib/csf_autogroup/net"; NEV="$R/var/lib/csf_autogroup/events.jsonl"
netenv quiet
mcheck "ağ verisi · tur dizin yokken hemen indirir (üç dizin kurulur), tur kaydının işi 'net' (ölçülen sonuç)" "[ -s '$NDIR/ris.idx' ] && [ -s '$NDIR/nro.idx' ] && [ -s '$NDIR/names.idx' ] && [ -s '$NDIR/.refreshed' ] && [ ! -e '$NDIR/.refreshed.retry' ] && tail -n 1 '$NEV' | grep -qE '\"jobs\":\"([a-z0-9:/]+,)*net[,\"]'"
NRU="file://$R/yok.gz" netenv quiet --refresh net
mcheck "ağ verisi · Şimdi yenile (--refresh net): inemeyen dosyada önceki dizin yerinde, sebep durum satırında, saatlik yeniden deneme işareti, tur kaydı net:3/4; bildirim süresi dolmadan olay yok" "[ -s '$NDIR/ris.idx' ] && grep -q '^ris|9|[0-9]*|curl:37|[1-9]' '$NDIR/status' && [ -s '$NDIR/ris.fail' ] && [ -s '$NDIR/.refreshed.retry' ] && tail -n 1 '$NEV' | grep -q 'net:3/4' && ! grep -q '\"type\":\"net_fail\"' '$NEV'"
kok_on && sed -i "s/^\\(ris|[^|]*|[^|]*|[^|]*|\\)[0-9]*|/\\1$(( $(date +%s) - 4 * 86400 ))|/" "$NDIR/status"
NRU="file://$R/yok.gz" netenv quiet
mcheck "ağ verisi · bildirim süresinden uzun indirilemeyen dosya bildirilir (olay net_fail: gün, dosya ve sebep), saatlik deneme dolmadan yeniden indirilmez, ayar çıktısı aynı ölçümü taşır" "grep -qE '\"type\":\"net_fail\",\"days\":4,\"names\":\"Duyurulan aralıklar \\(' '$NEV' && ! tail -n 1 '$NEV' | grep -q '\"jobs\":\"[^\"]*net' && run --config get --json 2>/dev/null | grep -qE '\"net\":\\{\"on\":true,\"n\":26,\"t\":[0-9]+,\"over\":4,\"e\":\"Duyurulan aralıklar \\('"
netenv quiet --refresh net
mcheck "ağ verisi · yeniden inince arıza kapanır (ilk hata anı silinir, düzeldi olayı), yeniden deneme işareti kalkar" "[ ! -e '$NDIR/ris.fail' ] && [ ! -e '$NDIR/.refreshed.retry' ] && grep -q '\"type\":\"health_ok\"' '$NEV' && grep -q '^ris|9|[0-9]*||0|' '$NDIR/status'"
kok_on && echo "NET_FILES=ris,nro" >> "$R/app/config.env"; netenv quiet
mcheck "ağ verisi · NET_FILES'tan çıkarılan dosyanın dizini ve durum satırı silinir (eski veri okunmaz), öteki dizinler kalır" "[ ! -e '$NDIR/names.idx' ] && ! grep -q '^names|' '$NDIR/status' && [ -s '$NDIR/ris.idx' ] && [ -s '$NDIR/nro.idx' ]"
mcheck "ağ verisi · ayar doğrulaması: bilinmeyen dosya reddedilir, yinelenen atılır, boş değer kabul" "! run --config set NET_FILES=ris,whois >/dev/null 2>&1 && run --config set NET_FILES=nro,nro,ris >/dev/null 2>&1 && grep -q '^NET_FILES=nro,ris$' '$R/app/config.env' && run --config set NET_FILES= >/dev/null 2>&1"
# 1.18.12: dizini olmayan seçili dosya yenileme saatini beklemez (lin: güncellemeyle gelen yeni dosya ertesi sabahı bekliyordu)
kok_on && sed -i 's/^NET_FILES=.*/NET_FILES=nro,ris,names/' "$R/app/config.env"; netenv quiet
mcheck "ağ verisi · dizini olmayan seçili dosya yenileme saatini beklemez: seçime geri eklenen dosya aynı turda iner" "[ -s '$NDIR/names.idx' ] && grep -q '^names|[1-9]' '$NDIR/status'"
# araç HİÇ çalışamazsa (çıkış 3: curl / gzip yok, dizin açılamıyor) durum satırı ve ilk hata anı yine oluşur — yoksa bildirim hiç çıkmazdı
mk osr10; netkur; NDIR="$R/var/lib/csf_autogroup/net"; kok_on && printf '#!/bin/bash\nexit 3\n' > "$R/app/tools/net-data.sh"
netenv quiet
mcheck "ağ verisi · indirme aracı çalışamayınca her dosyanın satırında sebep (noapp) ve ilk hata anı, tur kaydında net:0/4" "[ \"\$(grep -c '^[a-z0-9]*|0|0|noapp|[1-9][0-9]*|' '$NDIR/status')\" = 4 ] && [ -s '$NDIR/ris.fail' ] && grep -q '\"jobs\":\"[^\"]*net:0/4' '$R/var/lib/csf_autogroup/events.jsonl' && run --config get --json 2>/dev/null | grep -q 'indirme aracı çalışamadı'"
# ARALIK / KURAL DOSYASI SAKLANIR (1.18.1): girdi değişmedikçe ikinci istek saklanan kopyayı kullanır (imza aynı kalır — CSF dosyaları her
# istekte başka bir geçici dizinden okunduğu için imza tam yolu DEĞİL dosya adını taşır; ilk yazımda imza her istekte değişiyor, kopya hiç
# kullanılmıyordu), cevap aynıdır; bir girdi (csf.conf) değişince yeniden kurulur
mk stsak; SSG="$R/var/lib/csf_autogroup/st.sig"; single 151.80.7.9 sshd
run --lookup 151.80.7.9 --json > "$W/out/stsak1.json" 2>/dev/null; SS1=$(cat "$SSG" 2>/dev/null)
AG_PROF=1 run --lookup 151.80.7.9 --json > "$W/out/stsak2.json" 2> "$W/out/stsak2.prof"; SS2=$(cat "$SSG" 2>/dev/null)
kok_on && touch -d "@$(( $(date +%s) + 120 ))" "$R/etc/csf/csf.conf"
run --lookup 151.80.7.9 --json > "$W/out/stsak3.json" 2>/dev/null; SS3=$(cat "$SSG" 2>/dev/null)
mcheck "durum kaydı · aralık ve kural dosyası saklanır: ikinci istekte imza aynı ve saklanan kopya kullanılır, cevap aynı; girdi değişince yeniden kurulur" "[ -n '$SS1' ] && [ '$SS1' = '$SS2' ] && grep -q 'blok listesi (saklanan)' '$W/out/stsak2.prof' && [ -s '$R/var/lib/csf_autogroup/st.geo' -o -e '$R/var/lib/csf_autogroup/st.geo' ] && cmp -s <(sed -E 's/\"(left|ttl|tleft|age)\":[0-9]+/x/g' '$W/out/stsak1.json') <(sed -E 's/\"(left|ttl|tleft|age)\":[0-9]+/x/g' '$W/out/stsak2.json') && [ '$SS3' != '$SS1' ] && grep -q '\"st\":{' '$W/out/stsak3.json'"
# İZİN SATIRLARI SAKLANIR (1.18.4): durum kaydı izin listesini her soruda baştan yüklemez. İkinci soruda saklanan kopya kullanılır ve
# cevap aynıdır; csf.allow değişince kopya yeniden kurulur (yeni izin hemen görünür); geçici izin varken kopyanın geçerliliği o iznin
# bitişini aşmaz (süresi dolan izin saklanan kopyada yaşamaz)
mk alwsak; AMT="$R/var/lib/csf_autogroup/st.alw.meta"; TA="$R/var/lib/csf/csf.tempallow"
single 151.80.7.60 sshd; single 151.80.7.61 sshd; kok_on && printf '151.80.7.60 # ofis\n' >> "$A"
run --obj-state 151.80.7.60 151.80.7.61 > "$W/out/alwsak1.txt" 2>/dev/null; AM1=$(sed -n 1p "$AMT" 2>/dev/null)
run --obj-state 151.80.7.60 151.80.7.61 > "$W/out/alwsak2.txt" 2>/dev/null; AG_PROF=1 run --ip-info 151.80.7.60 > /dev/null 2> "$W/out/alwsak2.prof"
kok_on && printf '151.80.7.61 # ev\n' >> "$A"
AG_PROF=1 run --ip-info 151.80.7.60 > /dev/null 2> "$W/out/alwsak3.prof"; run --obj-state 151.80.7.60 151.80.7.61 > "$W/out/alwsak3.txt" 2>/dev/null
AWN=$(date +%s); kok_on && printf '%s|151.80.7.62||inout|40|deneme\n' "$AWN" >> "$TA"
run --obj-state 151.80.7.62 > "$W/out/alwsak4.txt" 2>/dev/null; AM4=$(sed -n 2p "$AMT" 2>/dev/null)
mcheck "durum kaydı · izin satırları saklanır: ikinci soruda saklanan kopya kullanılır, cevap aynı; csf.allow değişince yeniden kurulur ve yeni izin görünür; geçerlilik en yakın geçici izin bitişini aşmaz" "[ -n '$AM1' ] && [ -s '$R/var/lib/csf_autogroup/st.alw' ] && grep -q 'izin satırları (saklanan)' '$W/out/alwsak2.prof' && [ -s '$W/out/alwsak1.txt' ] && cmp -s '$W/out/alwsak1.txt' '$W/out/alwsak2.txt' && [ -s '$W/out/alwsak3.prof' ] && ! grep -q 'izin satırları (saklanan)' '$W/out/alwsak3.prof' && ! cmp -s '$W/out/alwsak1.txt' '$W/out/alwsak3.txt' && [ '${AM4:-0}' -gt 0 ] && [ '${AM4:-0}' -le $(( AWN + 40 )) ]"
# AÇILIŞ (1.18.5): yol tanımları kabukta çözülür — soru başına dirname programı çalıştırılmaz (önce 38 kez); taklit dirname sayar
DIRNAME_LOG="$W/out/alwsak.dn" run --ip-info 151.80.7.60 > "$W/out/alwsak5.json" 2>/dev/null
mcheck "açılış · soru başına dirname programı çalıştırılmaz, cevap tam" "[ ! -s '$W/out/alwsak.dn' ] && grep -q '\"ok\":true' '$W/out/alwsak5.json'"
# KİLİTLİ KOPYA (1.18.6): CSF dizinlerinin bağları dizin başına tek ln çağrısıyla kurulur (önce dosya başına bir program), saklanan
# dosyalar yerinden okunur (bağ kurulmaz); cevap bir önceki soruyla aynı. Taklit ln sayar
LN_LOG="$W/out/alwsak.ln" run --ip-info 151.80.7.60 > "$W/out/alwsak6.json" 2>/dev/null
mcheck "kilitli kopya · soru başına en çok iki ln çağrısı (dizin başına bir), cevap aynı" "[ -s '$W/out/alwsak.ln' ] && [ \"\$(wc -l < '$W/out/alwsak.ln')\" -le 2 ] && grep -q '\"ok\":true' '$W/out/alwsak6.json' && cmp -s '$W/out/alwsak5.json' '$W/out/alwsak6.json'"
# KARTIN HIZLI AŞAMASI (1.18.2): --lookup --fast yalnız karar alanlarını verir; verdiği HER alan tam cevaptakiyle aynı değerdir (kalan süre
# alanları dışında), pahalı bölümler (ban geçmişi, sayımlar, denemeler) cevapta yoktur
mk lkfast; single 151.80.7.9 sshd; single 151.80.7.10 sshd
run --lookup 151.80.7.9 --json > "$W/out/lkfast-t.json" 2>/dev/null; run --lookup 151.80.7.9 --json --fast > "$W/out/lkfast-f.json" 2>/dev/null
mcheck "IP sorgusu · hızlı aşama: yalnız karar alanları (durum kaydı, üst seviyeler, kapsamalar var; ban geçmişi ve sayımlar yok), her alan tam cevapla aynı" "node -e 'const fs=require(\"fs\"),t=JSON.parse(fs.readFileSync(process.argv[1])),f=JSON.parse(fs.readFileSync(process.argv[2]));const n=x=>JSON.stringify(x,(k,v)=>/^(left|tleft|ttl|age|end)\$/.test(k)&&typeof v===\"number\"?0:v);const bad=Object.keys(f).filter(k=>k!==\"part\"&&n(f[k])!==n(t[k]));process.exit(f.part===\"fast\"&&f.st&&f.lvs&&f.covers&&!(\"bl\" in f)&&!(\"blk\" in f)&&!(\"net\" in f)&&(\"bl\" in t)&&bad.length===0?0:1)' '$W/out/lkfast-t.json' '$W/out/lkfast-f.json'"
mcheck "sunucunun kendi adresi · hızlı aşama: izin kararı saklanan satırlardan (liste yüklenmez), tam cevapla aynı" "fsame 203.0.113.10"
mcheck "izinsiz adres · hızlı aşama: izin kararı saklanan satırlardan (liste yüklenmez), tam cevapla aynı" "fsame 151.80.7.9"
mk osr2; RL="$R/ripe.log"; kok_on && echo "OWNER_SOURCES=ripestat,cymru" >> "$R/app/config.env"
RIPE_LOG="$RL" run --lookup 151.80.7.9 --json > "$W/out/osr2.json" 2>/dev/null
mcheck "sahip kaynakları · sıra değişince önce RIPEstat sorulur (Cymru çalışsa da)" "grep -q '\"pfx\":\"151.80.0.0/17\"' '$W/out/osr2.json' && grep -q '\"psrc\":\"ripestat\"' '$W/out/osr2.json' && grep -q network-info '$RL'"
mk osr3; RL="$R/ripe.log"; kok_on && echo "OWNER_SOURCES=" >> "$R/app/config.env"
DIG_LOG="$R/dig.log" RIPE_LOG="$RL" run --lookup 151.80.7.9 --json > "$W/out/osr3.json" 2>/dev/null
mcheck "sahip kaynakları · hepsi kapalıyken ne Cymru ne RIPEstat sorulur, sebep yazılmaz" "[ ! -s '$RL' ] && ! grep -q cymru '$R/dig.log' 2>/dev/null && grep -q '\"serr\":\"\"' '$W/out/osr3.json' && grep -q '\"pfx\":\"\"' '$W/out/osr3.json'"
mk osr4; kok_on && echo "CYMRU_DNS=192.0.2.53" >> "$R/app/config.env"; PTR_GOOGLE=1 DIG_LOG="$R/dig.log" quiet --lookup 151.80.7.9 --json
mcheck "sahip kaynakları · Team Cymru seçilen çözücüye sorulur, ters DNS sunucunun çözücüsüne" "grep -q '@192.0.2.53 -t TXT 9.7.80.151.origin.asn.cymru.com' '$R/dig.log' && grep -q '^+noall.*-t PTR 9.7.80.151.in-addr.arpa' '$R/dig.log' && ! grep -q '@192.0.2.53.*in-addr' '$R/dig.log'"
mk osr5; OF="$R/var/lib/csf_autogroup/owners"; RL="$R/ripe.log"; single 151.80.7.9 sshd
DIG_FAIL=cymru RIPE_LOG="$RL" quiet
mcheck "sahip kaynakları · tur Cymru sorulamayınca bloğun aralığını RIPEstat'tan yazar, kaynakların durumu kaydedilir" "grep -q '^151\.80\.7|16276|.*|151\.80\.0\.0/17' '$OF' && grep -q '^cymru|0|[1-9][0-9]*|SERVFAIL$' '$OF.src' && grep -q '^ripestat|[1-9][0-9]*|0|$' '$OF.src'"
mcheck "sahip kaynakları · ayar ekranı kaynakları sırayla ve son durumlarıyla verir" "run --config get --json 2>/dev/null | grep -q '\"src\":\[{\"k\":\"cymru\",\"on\":true,\"ok\":0,\"f\":[1-9][0-9]*,\"e\":\"SERVFAIL\"},{\"k\":\"ripestat\",\"on\":true,\"ok\":[1-9][0-9]*,\"f\":0,\"e\":\"\"},{\"k\":\"local\",\"on\":false,\"ok\":0,\"f\":0,\"e\":\"\"}\]'"
mcheck "sahip kaynakları · ayar doğrulaması: bilinmeyen kaynak ve geçersiz çözücü reddedilir, sıra ve boş değer kabul" "! run --config set OWNER_SOURCES=cymru,whois >/dev/null 2>&1 && ! run --config set CYMRU_DNS=1.1.1.300 >/dev/null 2>&1 && run --config set OWNER_SOURCES=ripestat,cymru >/dev/null 2>&1 && run --config set CYMRU_DNS=2606:4700:4700::1111 >/dev/null 2>&1 && run --config set CYMRU_DNS= >/dev/null 2>&1 && grep -q '^OWNER_SOURCES=ripestat,cymru' '$R/app/config.env'"
# TEK DURUM (obj_state, 1.15.136): bir nesnenin şu anki durumu tek kayıttan; her kenar durumu ve her yol (IP kartı) aynı kaydı verir.
# Imunify kuralları sunucunun gerçek çıktısından (imunify-kurallar.txt, lin 2026-11-26); kümeler kök başına taklit ipset'ten
mk st1; mkdir -p "$R/bin" "$R/var/lib/csf_autogroup/cloud"
cp "$REPO/tests/durum-tablosu/imunify-kurallar.txt" "$R/imr"
printf '#!/bin/bash\n[ "$1" = -S ] && [ -z "$2" ] && { cat "%s"; exit 0; }\n[ "$1" = -S ] && [ "$2" = LOCALINPUT ] && { echo "-N LOCALINPUT"; exit 0; }\nexit 1\n' "$R/imr" > "$R/bin/iptables"
printf '#!/bin/bash\ncase "$1 $2" in\n "list -n") [ "$3" = ag_cloud ] && exit 0; exit 1;;\n "test ag_cloud") exit 0;;\n "list -o") case "$4" in\n  i360.ipv4.whitelist) echo "add $4 151.80.20.5";;\n  i360.ipv4.blacklist) echo "add $4 151.80.21.5"; echo "add $4 151.80.20.5"; echo "add $4 200.0.0.0/7"; echo "add $4 9.9.9.9";;\n  i360.ipv4.graylist) echo "add $4 151.80.22.5";;\n esac; exit 0;;\nesac\nexit 1\n' > "$R/bin/ipset"; chmod +x "$R/bin/iptables" "$R/bin/ipset"
single 151.80.7.9 sshd; single 151.80.7.10 sshd; printf '151.80.7.10 # ofis\n' >> "$A"
printf 'tcp|in|d=80,443|s=151.80.8.0/24 # csf_autogroup: kısmi ban [svc=web]\nudp|in|d=443|s=151.80.8.0/24 # csf_autogroup: kısmi ban [svc=web]\n' >> "$D"
printf '%s\n' "$NOW|151.80.9.5||in|3600|lfd: (sshd) Failed SSH login" "$NOW|151.80.9.6|22|in|3600|lfd: (sshd) Failed SSH login" "$NOW|151.80.10.0/24||inout|7200|csf_autogroup: elle süreli" >> "$T"
printf '151.70.1.0/24\n' > "$R/var/lib/csf_autogroup/cloud/oracle.txt"; printf '45.32.0.0/16\n' > "$R/var/lib/csf_autogroup/cloud/vultr.txt"
printf '%s\n' CLOUD_BAN=1 CLOUD_SOURCES=oracle,vultr 'CLOUD_MODES="oracle=all:: vultr=svc:web:"' >> "$R/app/config.env"; printf 'oracle vultr\n' > "$R/var/lib/csf_autogroup/cloud/active"
printf 'SPAMDROP|86400|0|http://www.spamhaus.org/drop/drop.txt\n' > "$R/etc/csf/csf.blocklists"; printf '151.80.11.0/24\n' > "$R/var/lib/csf/csf.block.SPAMDROP"
printf '151.80.12 %s\n' "$(date +%F)" >> "$C"; printf '151.80.13.0/24 9999-12-31 root %s\n' "$NOW" > "$R/var/lib/csf_autogroup/ignored"
run --obj-state 151.80.7.9 151.80.7.10 151.80.8.5 151.80.9.5 151.80.9.6 151.80.10.5 151.70.1.5 45.32.1.1 151.80.11.5 151.80.20.5 151.80.21.5 151.80.22.5 151.80.12.5 151.80.13.5 151.80.8.0/24 > "$W/out/st1.txt" 2>/dev/null
sto() { awk -F'\t' -v k="$1" '$1 == k { print $2 "\t" $3 }' "$W/out/st1.txt"; }
stc() { sto "$1" | grep -qE "^$2	.*$3"; }
mcheck "tek durum: tekil ban → engelli (ip); izinli + banlı → izinli, kapatan yine listede (ban işlemiyor bulgusunun dayanağı)" "stc 151.80.7.9 ban '\"t\":\"ip\"' && stc 151.80.7.10 alw '\"t\":\"ip\".*\"al\":\\{\"ff\":1'"
mcheck "tek durum: eklentinin kısmi banı → kısmi (TCP 80,443 ve UDP 443 aynı kayıtta); aralığın kendisi de kısmi" "stc 151.80.8.5 part '\"t\":\"port\",\"a\":\"151.80.8.0/24\",\"m\":\"ports\",\"tcp\":\"80,443\",\"udp\":\"443\".*\"own\":1' && stc 151.80.8.0/24 part"
mcheck "tek durum: lfd geçici tekil → engelli (bitişiyle); portlu geçici satır → kısmi; süreli aralık banının içi → engelli" "stc 151.80.9.5 ban '\"t\":\"temp\",\"a\":\"151.80.9.5\",\"m\":\"all\".*\"end\":[1-9]' && stc 151.80.9.6 part '\"t\":\"temp\",\"a\":\"151.80.9.6\",\"m\":\"ports\",\"tcp\":\"22\"' && stc 151.80.10.5 ban '\"t\":\"temp\",\"a\":\"151.80.10.0/24\",\"m\":\"all\"'"
mcheck "tek durum: kiralık liste her şey kipi → engelli; servis kipi → kısmi" "stc 151.70.1.5 ban '\"t\":\"cl\",\"a\":\"oracle\",\"m\":\"all\"' && stc 45.32.1.1 part '\"t\":\"cl\",\"a\":\"vultr\",\"m\":\"ports\"'"
mcheck "tek durum: CSF blok listesi → engelli" "stc 151.80.11.5 ban '\"t\":\"bk\",\"a\":\"SPAMDROP\"'"
mcheck "tek durum: Imunify kuralları sırasıyla — beyaz liste RETURN (kara listede de olsa ne izin ne ban), kara liste engelli, gri liste kısmi" "stc 151.80.20.5 none && ! sto 151.80.20.5 | grep -q imu && stc 151.80.21.5 ban '\"t\":\"imu\",\"a\":\"i360.ipv4.blacklist\",\"m\":\"all\"' && stc 151.80.22.5 part '\"t\":\"imu\",\"a\":\"i360.ipv4.graylist\",\"m\":\"ports\",\"end\":0,\"ws\":1'"
mcheck "tek durum: izlenen blok ve susturma kayıtta" "stc 151.80.12.5 none '\"w\":\"' && stc 151.80.13.5 none '\"ig\":\"9999-12-31\"'"
LK=$(run --lookup 151.80.21.5 --json 2>/dev/null | grep -o '"st":{.*}' | head -c 2000)
mcheck "tek durum: IP kartı (--lookup) aynı kaydı taşır" "[ -n \"\$(printf '%s' '$LK')\" ] && printf '%s' '$LK' | grep -qF \"\$(sto 151.80.21.5 | cut -f2)\""
# panelin "states" ucu (Geçmiş "şu an" notu, 1.15.140): aynı kayıt JSON nesnesinde; geçersiz anahtar reddedilir
mcheck "tek durum: --obj-state --json (Geçmiş notunun kaynağı) aynı kaydı verir, geçersiz anahtar reddedilir" "run --obj-state 151.80.9.5 151.80.10.0/24 --json 2>/dev/null | grep -qF \"{\\\"ok\\\":true,\\\"st\\\":{\\\"151.80.9.5\\\":\$(sto 151.80.9.5 | cut -f2)\" && run --obj-state 'x;y' --json 2>/dev/null | grep -q bad_input"
# KÜME ÜYELERİ KOVAYLA (1.18.3): durum kaydı Imunify kümelerinden yalnız sorulan anahtarların ilk sekizlisindeki üyeleri yükler; /8'den
# geniş üye (200.0.0.0/7) başka sekizlide yazılı olsa da kapsadığı anahtarı (201.x) kapatır, ilgisiz sekizlideki üye (9.9.9.9) etkilemez.
# (Süzgeçsiz eski motorda da geçer: kural süzgecin yanlış yazılmasına karşı — geniş üye istisnası silinirse düşer)
run --obj-state 201.5.5.5 8.8.4.4 > "$W/out/st1w.txt" 2>/dev/null
mcheck "tek durum: küme üyeleri kovayla — /8'den geniş üye başka sekizlideki anahtarı da kapatır, ilgisiz sekizlideki üye etkilemez" "awk -F'\t' '\$1 == \"201.5.5.5\" && \$2 == \"ban\" && /\"t\":\"imu\"/ { a = 1 } \$1 == \"8.8.4.4\" && \$2 == \"none\" { b = 1 } END { exit !(a && b) }' '$W/out/st1w.txt'"
IN1=$(run --inside 151.80.10.0/24 --states 151.80.10.5 --json 2>/dev/null)
mcheck "tek durum: aralık kartı (--inside) süreli aralık banını görür (kartın hükmü engelli) ve IP satırının kaydı tek durum kaydıyla aynı" "printf '%s' '$IN1' | grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"temp\",\"a\":\"151.80.10.0/24\"' && printf '%s' '$IN1' | grep -qF \"\\\"151.80.10.5\\\":\$(sto 151.80.10.5 | cut -f2)\" && run --inside 151.80.10.0/24 --states 'x;y' --json 2>/dev/null | grep -q bad_states"
# IMUNIFY KURALLARI VERİDEN (1.19.15): giriş zincirleri sabit adla değil filtre tablosundan (INPUT'tan, ara zincir üzerinden de, adı imunify
# içeren zincire atlama; büyük / küçük harf fark etmez) ve adres için değerlendirilemeyen koşullu kural (mark) karar sayılmaz. Kurallar
# lin örneğinden (imunify-kurallar.txt) türetilir: zincir adları değişmiş + kara liste zincirinde DROP'tan önce mark ile ACCEPT
imk() {   # ad SED_İFADESİ [EK_SATIR…] → lin kural örneğinden türetilmiş taklit iptables ve aynı kümeler (st1'in taklit ipset'i)
    mk "$1"; kok_on || return 0; mkdir -p "$R/bin"; local e="$2"; shift 2
    { sed "$e" "$REPO/tests/durum-tablosu/imunify-kurallar.txt"; [ $# -gt 0 ] && printf '%s\n' "$@"; } > "$R/imr"
    printf '#!/bin/bash\n[ "$1" = -S ] && [ -z "$2" ] && { cat "%s"; exit 0; }\n[ "$1" = -S ] && [ "$2" = LOCALINPUT ] && { echo "-N LOCALINPUT"; exit 0; }\nexit 1\n' "$R/imr" > "$R/bin/iptables"
    printf '#!/bin/bash\ncase "$1 $2" in\n "list -n") exit 1;;\n "list -o") case "$4" in\n  i360.ipv4.whitelist) echo "add $4 151.80.20.5";;\n  i360.ipv4.blacklist) echo "add $4 151.80.21.5"; echo "add $4 151.80.20.5";;\n  i360.ipv4.graylist) echo "add $4 151.80.22.5";;\n esac; exit 0;;\nesac\nexit 1\n' > "$R/bin/ipset"; chmod +x "$R/bin/iptables" "$R/bin/ipset"; }
imk imr1 's/-A INPUT -j INPUT_imunify360/-A INPUT -j ARA_ZINCIR/; s/INPUT_imunify360/Imunify_Giris/g; s/imunify360_log_bl\b/IMUNIFY_kara/g' '-A ARA_ZINCIR -j Imunify_Giris'
run --obj-state 151.80.20.5 151.80.21.5 151.80.22.5 > "$W/out/imr1.txt" 2>/dev/null
mcheck "Imunify kuralları veriden: zincir adı değişse (büyük / küçük harf, ara zincir üzerinden giriş) beyaz liste RETURN, kara liste engelli, gri liste kısmi — lin örneğiyle aynı sonuç" \
    "awk -F'\t' '\$1 == \"151.80.20.5\" && \$2 == \"none\" && \$3 !~ /imu/ { a = 1 } \$1 == \"151.80.21.5\" && \$2 == \"ban\" && \$3 ~ /\"t\":\"imu\",\"a\":\"i360.ipv4.blacklist\",\"m\":\"all\"/ { b = 1 } \$1 == \"151.80.22.5\" && \$2 == \"part\" && \$3 ~ /\"ws\":1/ { c = 1 } END { exit !(a && b && c) }' '$W/out/imr1.txt'"
imk imr2 's/^-A imunify360_log_bl -j NFLOG/-A imunify360_log_bl -m mark --mark 0x10\/0x10 -j ACCEPT\n&/'
run --obj-state 151.80.21.5 > "$W/out/imr2.txt" 2>/dev/null
mcheck "Imunify kuralları: adresle ilgisi olmayan koşullu kural (-m mark … -j ACCEPT) karar sayılmaz — kara listedeki adres izinli değil engelli" \
    "awk -F'\t' '\$1 == \"151.80.21.5\" && \$2 == \"ban\" && \$3 ~ /\"t\":\"imu\"/ && \$3 !~ /Imunify360:/ { a = 1 } END { exit !a }' '$W/out/imr2.txt'"
# PORTSUZ PROTOKOL KURALI (1.19.16, H21): adrese özgü "-p tcp … -j DROP" (portsuz) o protokolün bütün portlarını kapatır → kısmi ban (tcp / udp
# 1:65535), tam ban da değil "banlı değil" de değil; aynı koşulla ACCEPT izin sayılmaz. Önce bu kurallar hiç okunmuyordu (-p yalnız --dport ile)
imk imr3 's/^$//' '-A INPUT_imunify360 -p tcp -s 151.80.30.5/32 -j DROP' '-A INPUT_imunify360 -p udp -s 151.80.31.5/32 -j REJECT --reject-with icmp-port-unreachable' \
    '-A INPUT_imunify360 -p tcp -s 151.80.32.5/32 -j ACCEPT' '-A INPUT_imunify360 -p tcp -s 151.80.21.5/32 -j DROP'
run --obj-state 151.80.30.5 151.80.31.5 151.80.32.5 151.80.21.5 > "$W/out/imr3.txt" 2>/dev/null
kok_on && run --ip-info 151.80.30.5 > "$W/out/imr3.ii" 2>/dev/null
mcheck "Imunify portsuz -p tcp / -p udp DROP / REJECT → kısmi ban (yalnız o protokol, 1:65535); -p tcp ACCEPT izin sayılmaz; tam ban (kara liste) önde kalır; ip_info kara liste türü, kural tcp:1:65535" \
    "awk -F'\t' '\$1 == \"151.80.30.5\" && \$2 == \"part\" && \$3 ~ /\"t\":\"imu\",\"a\":\"151.80.30.5\\/32\",\"m\":\"ports\",\"tcp\":\"1:65535\",\"end\":0}/ { a = 1 } \$1 == \"151.80.31.5\" && \$2 == \"part\" && \$3 ~ /\"m\":\"ports\",\"udp\":\"1:65535\",\"end\":0}/ { b = 1 } \$1 == \"151.80.32.5\" && \$2 == \"none\" && \$3 !~ /imu|Imunify/ { c = 1 } \$1 == \"151.80.21.5\" && \$2 == \"ban\" && \$3 ~ /\"a\":\"i360.ipv4.blacklist\",\"m\":\"all\"/ { d = 1 } END { exit !(a && b && c && d) }' '$W/out/imr3.txt' && grep -q '\"kind\":\"i360_black\",\"entry\":\"151.80.30.5/32\",\"rule\":\"tcp:1:65535\"' '$W/out/imr3.ii'"
mk st2; printf 'CC_DENY = "AS16276"\nCC_DENY_PORTS = "FR"\nCC_DENY_PORTS_TCP = "22"\n' >> "$R/etc/csf/csf.conf"
mcheck "tek durum: sağlayıcı banı (CC_DENY) → engelli; ülke port listesi (CC_DENY_PORTS) kısmi kapatan olarak aynı kayıtta" "run --obj-state 151.80.7.9 2>/dev/null | grep -qE '	ban	.*\"t\":\"asn\",\"a\":\"AS16276\",\"m\":\"all\".*\"t\":\"cc\",\"a\":\"FR\",\"m\":\"ports\",\"tcp\":\"22\"'"
# 1.16.75: sayfanın "Şu an" kayıtları (durum çıktısının sts alanı) aynı kaydı taşır. Durum çıktısı IFS=, ile çalışırken st_prep kod
# listesini (CC_DENY …) sözcüklere bölemiyordu: sts'e ülke / sağlayıcı / kiralık liste kapsaması hiç girmiyor, liste "banlı değil",
# aynı adresin kartı "kısmi banlı" diyordu (çapraz bekçi buldu)
single 151.80.7.9 sshd
kok_on && sed -i 's/^CC_DENY_PORTS = "FR"/CC_DENY_PORTS = "FR,ZZ"/' "$R/etc/csf/csf.conf"     # liste en az iki öğeli: tek öğe bölünmeden de okunuyordu
mcheck "tek durum: durum çıktısının sts kaydı sağlayıcı / ülke kapsamasını taşır (kartla aynı kayıt)" "run --status --json 2>/dev/null | grep -o '\"sts\":{.*' | grep -qE '\"151\\.80\\.7\\.9\":\\{\"e\":\"ban\",\"k\":\\[[^]]*\"t\":\"asn\",\"a\":\"AS16276\",\"m\":\"all\"[^]]*\"t\":\"cc\",\"a\":\"FR\"'"
# Etkisini ölç arşivi (1.15.137): cPanel site günlüğünü her istatistik çalışmasında boşaltıp kullanıcının aylık arşivine yeni gzip parçası
# olarak ekler (sunucuda ölçüldü). Günlük pencerenin başından sonra başlıyorsa eksik kısım arşivden; başlık imzası ilk parçadan, sahte
# başlıklar (sıkıştırılmış verideki rastgele 1f 8b 08) elenir; bozuk arşiv kullanılmaz ve kapsam kısa bildirilir (sessiz bozulma yok)
mk arc; mkdir -p "$R/domlogs/root" "$R/home/root/logs" "$R/var/lib/csf/Geo"; printf 'root:x:0:0:root:%s:/bin/bash\n' "$R/home/root" > "$R/etc/passwd"
riskur 16276 151.80.0.0/16
printf 'DOMLOGS=%s\n' "$R/domlogs" >> "$R/app/config.env"
agl() { printf '%s - - [%s] "GET /%s HTTP/1.1" 200 10 "-" "curl"\n' "$1" "$(LC_ALL=C date -d "@$2" '+%d/%b/%Y:%H:%M:%S %z')" "$3"; }
AN=$(date +%s); AMO=$(LC_ALL=C date +%b-%Y); AGZ="$R/home/root/logs/site.test-$AMO.gz"
{ agl 151.80.7.1 $((AN - 3600)) a; agl 151.80.7.2 $((AN - 1800)) b; } > "$R/domlogs/root/site.test"
agl 151.80.7.3 $((AN - 60 * 3600)) x > "$W/out/arc.m1"
{ agl 151.80.7.4 $((AN - 25 * 3600)) y; agl 151.80.7.5 $((AN - 20 * 3600)) c; agl 151.80.7.6 $((AN - 10 * 3600)) d; agl 151.80.7.7 $((AN - 3 * 3600)) e; } > "$W/out/arc.m2"
python3 "$REPO/tests/durum-tablosu/gz-arsiv.py" "$AGZ" "$((AN - 50 * 3600)):$W/out/arc.m1" "$((AN - 2 * 3600)):$W/out/arc.m2@sahte"
# CDN ayrımı: yalnız yanıt başlığından CDN olduğu anlaşılan site CDN kovasında; "other" (sitenin web'i başka sunucuda, sunucuda ölçüldü:
# 14 sitenin 11'i) normal sayılır. Saat dilimi: cf.test'in ilk satırının gerçek zamanı pencereden önce (25 sa) ama +1400 diliminde
# yazıldığı için duvar saati pencerenin içinde görünür; satırın kendi ekiyle sayılmaz (eski kod sayıyordu)
printf '#t|%s\nsite.test|site.test|192.0.2.10|other\ncf.test|cf.test|104.16.0.1|Cloudflare\n' "$AN" > "$R/var/lib/csf_autogroup/cdn_sites"
{ printf '151.80.7.9 - - [%s] "GET /eski HTTP/1.1" 200 10 "-" "curl"\n' "$(TZ=Etc/GMT-14 LC_ALL=C date -d "@$((AN - 25 * 3600))" '+%d/%b/%Y:%H:%M:%S %z')"; agl 151.80.7.8 $((AN - 3600)) f; } > "$R/domlogs/root/cf.test"
AJ=$(run --asn-impact AS16276 --json 2>/dev/null)
mcheck "Etkisini ölç arşivi: günlük pencereden sonra başlıyor → pencereye düşen arşiv satırları sayılır (2 + 3), pencere öncesi ve sahte başlıklar değil; kapsam tam" "printf '%s' '$AJ' | grep -q '\"open\":{\"req\":5,' && printf '%s' '$AJ' | grep -q '\"cov\":{\"since\":[0-9]*,\"n\":2,\"a\":1,\"s\":0,'"
mcheck "Etkisini ölç: 'other' etiketli site (web'i başka sunucuda) açık sayılır, yalnız CDN olduğu bilinen site CDN kovasında; başka saat diliminde yazılmış pencere dışı satır sayılmaz" "printf '%s' '$AJ' | grep -q '\"cdn\":{\"req\":1,' && printf '%s' '$AJ' | grep -q '\"total\":6,'"
# süre sınırı: aşılınca kalan sitelerin arşivi okunmaz, kapsam "time" sebebiyle kısa; ölçüm yine sonuç verir (canlıda 1.15.137 bütün
# arşivlerde 180 sn sınırını aşıp sonuçsuz kalmıştı)
AJ=$(ARCH_BUDGET=0 run --asn-impact AS16276 --json 2>/dev/null)
mcheck "Etkisini ölç arşivi: süre sınırı aşılınca arşiv okunmaz, kapsam kısa ve sebebi 'time' (ölçüm yine sonuç verir)" "printf '%s' '$AJ' | grep -q '\"total\":3,' && printf '%s' '$AJ' | grep -q '\"r\":{\"time\":1}'"
head -c -12 "$AGZ" > "$AGZ.k" && cat "$AGZ.k" > "$AGZ"; rm -f "$AGZ.k"
AJ=$(run --asn-impact AS16276 --json 2>/dev/null)
mcheck "Etkisini ölç arşivi: bozuk arşiv kullanılmaz (yalnız günlüklerin 3 isteği), kapsam kısa ve sebebi 'bad'" "printf '%s' '$AJ' | grep -q '\"total\":3,' && printf '%s' '$AJ' | grep -q '\"cov\":{\"since\":[0-9]*,\"n\":2,\"a\":0,\"s\":1,\"from\":[1-9][0-9]*,\"r\":{\"bad\":1}}'"
rm -f "$AGZ"; AJ=$(run --asn-impact AS16276 --json 2>/dev/null)
mcheck "Etkisini ölç arşivi: arşiv yoksa kapsam kısa ve sebebi 'noarch'" "printf '%s' '$AJ' | grep -q '\"total\":3,' && printf '%s' '$AJ' | grep -q '\"r\":{\"noarch\":1}'"
# kapsama SİTE sayar, günlük dosyası değil (1.16.19): aynı sitenin HTTPS günlüğü (site.test-ssl_log) ikinci site sayılmaz. Önce canlıda
# "23 / 782 sitede" yazıyordu: 391 sitenin HTTP ve HTTPS günlükleri ayrı sayılıyordu
agl 151.80.7.9 $((AN - 600)) s > "$R/domlogs/root/site.test-ssl_log"; AJ=$(run --asn-impact AS16276 --json 2>/dev/null)
mcheck "Etkisini ölç kapsamı site sayar: HTTP ve HTTPS günlüğü olan site bir kez (2 site, 3 günlük dosyası)" "printf '%s' '$AJ' | grep -q '\"cov\":{\"since\":[0-9]*,\"n\":2,'"
# sağlayıcı sıralaması: durum çıktısı sıralama ağırlığını verir (panel çubuğu ondan çizer); elle konan blok banı ağırlık almaz
mk asnw; OF="$R/var/lib/csf_autogroup/owners"
printf '151.80.7|9999|FR|AGIR-AS - Agir, FR|%s|\n151.80.8|9999|FR|AGIR-AS - Agir, FR|%s|\n' "$NOW" "$NOW" > "$OF"
single 151.80.7.9 sshd; quiet --action ban24 151.80.8
mcheck "sağlayıcı sıralaması: ağırlık durum çıktısında, elle blok banı ağırlıksız (1 elle blok + 1 tekil → w 1)" "run --status --json 2>/dev/null | grep -o '\"asn_top\":\[[^]]*\]' | grep -q '\"asn\":\"9999\".*\"groups\":1,\"blocks\":0,\"singles\":1,\"w\":1,'"
# sağlayıcının "en sık" sebebi tarihsiz (1.16.60; canlıda "… in 10 seconds - Mon Dec  7 12:00:26 2026"): ban geçmişinden gelen geçici
# kaydın notuna son ihlal zamanı için lfd biçiminde tarih eklenir, sebep seçilirken atılmıyordu
mk asnwhy; printf '151.80.7|9998|FR|WHY-AS - Why, FR|%s|\n' "$NOW" > "$R/var/lib/csf_autogroup/owners"
printf '{"t":%s,"type":"temp24","cidr":"151.80.7.0/24","n":1,"ips":[{"ip":"151.80.7.21","why":"ModSecurity 2008: Blocked: 404 burst"}]}\n' "$(( NOW - 3600 ))" > "$R/var/lib/csf_autogroup/events.jsonl"; quiet
mcheck "sağlayıcı sıralaması: en sık sebep CSF tarihi olmadan (ban geçmişindeki geçici ban)" "run --status --json 2>/dev/null | grep -o '\"asn_top\":\[[^]]*\]' | grep -q '\"asn\":\"9998\",\"name\":\"[^\"]*\",\"why\":\"ModSecurity 2008: Blocked: 404 burst\",'"

# Tek IP'ye izin (IP kartı, --action allow1 / unallow1): süresiz csf -a (CSF kalıcı tekil satırı siler, "do not delete" satırı
# kalır — ölçüldü), süreli csf -ta (iki yönlü); not satıra yazılır, geçersiz not ve zaten izinli IP reddedilir; IP kartı kendi
# iznini (satır / kalan süre) taşır; kaldırma ikisinde de
mk alw1; EVF="$R/var/lib/csf_autogroup/events.jsonl"; TA="$R/var/lib/csf/csf.tempallow"
single 151.80.7.60 sshd; printf '151.80.7.61 # elle - do not delete - Sat Sep 26 12:00:00 2026\n' >> "$D"
quiet --action allow1 151.80.7.60 --note ofis; quiet --action allow1 151.80.7.61; quiet --action allow1 151.80.7.62 --ttl 3600
mcheck "izin: süresiz izin csf.allow'da notuyla; kalıcı tekil ban CSF'ten kalktı, olay undeny ve not taşır" "grep -q '^151.80.7.60 # csf_autogroup: elle izin (root) - ofis' '$A' && ! grep -q '^151.80.7.60 ' '$D' && grep -q '\"type\":\"manual_allow\",\"cidr\":\"151.80.7.60\".*\"ttl\":0,\"note\":\"ofis\",\"undeny\":true' '$EVF'"
mcheck "izin: do not delete işaretli ban satırı kalır (olay undeny=false)" "grep -q '^151.80.7.61 # elle - do not delete' '$D' && grep -q '^151.80.7.61 # csf_autogroup: elle izin (root)' '$A' && grep -q '\"cidr\":\"151.80.7.61\".*\"undeny\":false' '$EVF'"
mcheck "izin: süreli izin iki yönlü ve süreli (csf -ta … -d inout)" "grep -q '|151.80.7.62||inout|3600|csf_autogroup: elle geçici izin (root)' '$TA' && ! grep -q '^151.80.7.62 ' '$A'"
mcheck "izin: zaten izinli IP ve geçersiz not reddedilir (kod 1 / 2)" "run --action allow1 151.80.7.60 --json 2>/dev/null | grep -q '\"code\":1' && run --action allow1 151.80.7.63 --note 'a#b' --json 2>/dev/null | grep -q '\"code\":2' && ! grep -q '151.80.7.63' '$A' '$TA'"
mcheck "izin: IP kartı kendi iznini taşır (csf.allow satırı / geçici izin kalan süresi)" "run --lookup 151.80.7.60 --json 2>/dev/null | grep -q '\"alw\":{\"k\":\"perm\",\"line\":\"151.80.7.60 # csf_autogroup: elle izin' && run --lookup 151.80.7.62 --json 2>/dev/null | grep -q '\"alw\":{\"k\":\"temp\",\"left\":3[0-9][0-9][0-9]}' && ! run --lookup 151.80.7.64 --json 2>/dev/null | grep -q '\"alw\"'"
printf '%s|151.80.7.65|22|in|3600|lfd yerine elle\n%s|151.80.7.66||inout|60|eski\n' "$NOW" $(( NOW - 600 )) >> "$TA"
mcheck "izin: beyaz liste geçici izni okur (önce csf.tempallow satırları atlanıyordu); kalıcı izinde yorum kullanıcının notu" "run --lookup 151.80.7.62 --json 2>/dev/null | grep -q '\"wl\":\"csf.tempallow: 151.80.7.62\"' && run --lookup 151.80.7.60 --json 2>/dev/null | grep -q '\"wl\":\"csf.allow: 151.80.7.60 (ofis)\"'"
mcheck "izin: tek portluk geçici izin tam izin değil, süresi dolmuş geçici izin sayılmaz" "run --lookup 151.80.7.65 --json 2>/dev/null | grep -q '\"wl\":\"csf.tempallow (tcp in d=22): 151.80.7.65 (lfd yerine elle)\"' && run --lookup 151.80.7.66 --json 2>/dev/null | grep -q '\"wl\":\"\"' && run --action allow1 151.80.7.65 --json 2>/dev/null | grep -q '\"ok\":true'"
printf '151.80.7.67 # Manually allowed: 151.80.7.67 (TR/Turkey/151.80.7.67.dynamic.ttnet.com.tr) - Sat Nov  1 12:00:00 2026\n151.80.7.68 # bu yorum seksen karakterden uzun olan bir açıklama: ofisin yedek hattı ve uzaktan bağlanan muhasebe bilgisayarı\n' >> "$A"
mcheck "izin yorumu: CSF'in tarih eki atılır (önce 80. karakterde kesilip '- S' kalıyordu), uzun yorum sözcük sınırında …" "run --lookup 151.80.7.67 --json 2>/dev/null | grep -q '\"wl\":\"csf.allow: 151.80.7.67 (Manually allowed: 151.80.7.67 (TR/Turkey/151.80.7.67.dynamic.ttnet.com.tr))\"' && run --lookup 151.80.7.68 --json 2>/dev/null | grep -q '\"wl\":\"csf.allow: 151.80.7.68 (bu yorum seksen karakterden uzun olan bir açıklama: ofisin yedek hattı ve…)\"'"
quiet --action unallow1 151.80.7.60; quiet --action unallow1 151.80.7.62
mcheck "izin: İzni kaldır csf.allow satırını ve geçici izni siler; izni olmayan IP'de kod 1" "! grep -q '^151.80.7.60 ' '$A' && ! grep -q '|151.80.7.62|' '$TA' && run --action unallow1 151.80.7.64 --json 2>/dev/null | grep -q '\"code\":1' && grep -q '\"type\":\"manual_unallow\",\"cidr\":\"151.80.7.62\".*\"kind\":\"temp\"' '$EVF'"

# Süreli aralık banı (--ttl, yalnız "Her şey"): csf -td CIDR iki yönlü; içindeki tekiller yerinde kalır; durum çıktısında elle +
# kalan süre; servis kipi ve değiştirme ile reddedilir; aynı aralığa ikinci süreli ban reddedilir; Banı kaldır geçici listeden siler
mk rtt1; EVF="$R/var/lib/csf_autogroup/events.jsonl"
single 151.80.20.5 sshd; single 151.80.20.6 sshd
quiet --action ban24 151.80.20 --ttl 7200; quiet --action ban16 151.81 --ttl 3600; quiet --action banpfx 151.82.0.0/20 --ttl 600
mcheck "süreli aralık: /24, /16 ve duyurulan aralık geçici listede iki yönlü, kendi yorumuyla" "grep -q '|151.80.20.0/24||inout|7200|csf_autogroup: elle geçici /24 ban (root)' '$T' && grep -q '|151.81.0.0/16||inout|3600|csf_autogroup: elle geçici /16 ban (root)' '$T' && grep -q '|151.82.0.0/20||inout|600|csf_autogroup: elle geçici /20 ban (root)' '$T'"
mcheck "süreli aralık: içindeki tekiller csf.deny'de kalır, kalıcı satır yok, olay ttl taşır" "grep -q '^151.80.20.5 ' '$D' && grep -q '^151.80.20.6 ' '$D' && ! grep -q '^151.80.20.0/24' '$D' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"151.80.20.0/24\".*\"ttl\":7200' '$EVF'"
run --status --json > "$W/out/rtt1.sahip.json" 2>/dev/null
mcheck "süreli aralık: durum çıktısında elle ban, kalan süreyle (her genişlik)" "grep -qE '\"cidr\":\"151.80.20.0/24\",\"kind\":\"manual\",\"dnd\":false,\"n\":0,\"added\":[0-9]*,\"ttl\":7([01][0-9][0-9]|200)[,}]' '$W/out/rtt1.sahip.json' && grep -q '\"cidr\":\"151.81.0.0/16\",\"kind\":\"manual\"' '$W/out/rtt1.sahip.json' && grep -q '\"cidr\":\"151.82.0.0/20\",\"kind\":\"manual\"' '$W/out/rtt1.sahip.json'"
mcheck "süreli aralık: servis kipiyle ve aynı aralığa ikinci kez reddedilir" "run --action ban24 151.80.21 --mode svc --svc web --ttl 600 --json 2>/dev/null | grep -q '\"code\":2' && ! grep -q '151.80.21' '$D' '$T' && run --action ban24 151.80.20 --ttl 600 --json 2>/dev/null | grep -q '\"code\":1' && [ \"\$(grep -c '|151.80.20.0/24|' '$T')\" = 1 ]"
quiet --action unban 151.80.20.0/24
mcheck "süreli aralık: Banı kaldır geçici listeden siler, tekiller yerinde" "! grep -q '|151.80.20.0/24|' '$T' && grep -q '^151.80.20.5 ' '$D'"

# Kiralık liste başına kip (CLOUD_MODES): her ekran listenin kendi kuralını söyler. gcp "her şeyi kapat, web hariç", oracle kipsiz
# (eski ortak port listesi: web), vultr "her şey". IP kartı, aralık penceresi, Etkisini ölç (web istekleri yalnız web'i kapatan listede
# "zaten kapalı") ve ayar doğrulaması
mk clmode; mkdir -p "$R/var/lib/csf_autogroup/cloud" "$R/domlogs"
printf '151.80.0.0/16\n' > "$R/var/lib/csf_autogroup/cloud/gcp.txt"; printf '152.70.0.0/16\n' > "$R/var/lib/csf_autogroup/cloud/oracle.txt"; printf '45.32.0.0/16\n' > "$R/var/lib/csf_autogroup/cloud/vultr.txt"
printf '%s\n' CLOUD_BAN=1 CLOUD_SOURCES=gcp,oracle,vultr 'CLOUD_MODES="gcp=exc:web: vultr=all::"' "DOMLOGS=$R/domlogs" >> "$R/app/config.env"
TL=$(LC_ALL=C date -d '-1 hour' '+%d/%b/%Y:%H:%M:%S %z')
printf '151.80.7.9 - - [%s] "GET / HTTP/1.1" 200 10 "-" "curl"\n152.70.1.1 - - [%s] "GET / HTTP/1.1" 200 10 "-" "curl"\n' "$TL" "$TL" > "$R/domlogs/site.test"
LG=$(run --lookup 151.80.7.9 --json 2>/dev/null); LO=$(run --lookup 152.70.1.1 --json 2>/dev/null); LV=$(run --lookup 45.32.1.1 --json 2>/dev/null)
mcheck "kip: IP kartında hariç listesi exc + açık kalan portlar, kipsiz liste eski ortak portlar, her şey kipi all" "printf '%s' '$LG' | grep -q '\"kind\":\"cloud\",\"what\":\"gcp\",\"mode\":\"exc\",\"tcp\":\"80,443\",\"udp\":\"443\"' && printf '%s' '$LO' | grep -q '\"kind\":\"cloud\",\"what\":\"oracle\",\"mode\":\"svc\",\"tcp\":\"80,443\",\"udp\":\"443\"' && printf '%s' '$LV' | grep -q '\"kind\":\"cloud\",\"what\":\"vultr\",\"mode\":\"all\",\"tcp\":\"\",\"udp\":\"\"'"
# komut satırı sorgusu (csf-autogroup lookup IP) kiralık listeyi kendi adıyla yazar; önce "CC_DENY <liste adı>" diye çıkıyordu
mcheck "kip: düz metin sorguda kiralık liste kendi satırında (kural: her şey), CC_DENY diye değil" "run --lookup 45.32.1.1 2>/dev/null | grep -q 'Kiralık liste .*her şey' && ! run --lookup 45.32.1.1 2>/dev/null | grep -q 'CC_DENY'"
mcheck "kip: aralık penceresi listenin kipini taşır" "run --inside 151.80.7.0/24 --json 2>/dev/null | grep -q '\"cloud\":\"gcp\",\"cloud_mode\":\"exc\",\"cloud_tcp\":\"80,443\",\"cloud_udp\":\"443\"'"
mcheck "kip: Etkisini ölç — web'i kapatan listeler oracle ve vultr; web'i açık bırakan gcp'nin isteği 'zaten kapalı' sayılmaz (0); ölçülen listenin (oracle) kendi adresi o kovada değil, sızıntı denetiminde (1.15.126)" "run --asn-impact cl:gcp --json 2>/dev/null | grep -q '\"cloud\":{\"web\":true,\"lists\":\"oracle vultr\",\"req\":0,' && run --asn-impact cl:oracle --json 2>/dev/null | grep -q '\"cloud\":{\"web\":true,\"lists\":\"vultr\",\"req\":0,'"
# sızıntı denetimi (1.15.126): açık ve web'i kapatan kiralık listede liste açık görüldükten (kapsama defteri) sonra listedeki adresten
# gelen istek "liste kesmedi" sayılır; web'i açık bırakan listede (gcp) denetim yok
kok_on && printf 'cl:oracle|svc|80,443|443|%s\n' "$(( $(date +%s) - 7200 ))" > "$R/var/lib/csf_autogroup/covers"
mcheck "kip: açık kiralık listede Etkisini ölç sızıntı denetimi (açık görüldükten sonra listedeki adresten istek sayılır); web'i açık bırakan listede yok" "run --asn-impact cl:oracle --json 2>/dev/null | grep -q '\"after\":{\"web\":1,\"since\":[1-9][0-9]*,\"req\":1,\"ips\":1,.*\"ban\":\"list\"' && run --asn-impact cl:gcp --json 2>/dev/null | grep -q '\"after\":{\"web\":0,'"
kok_on && rm -f "$R/var/lib/csf_autogroup/covers"
mcheck "kip: ayar doğrulaması (svc'de servis ya da port gerekir, bilinmeyen kip ve giden servis reddedilir)" "! run --config set 'CLOUD_MODES=gcp=svc::' >/dev/null 2>&1 && ! run --config set 'CLOUD_MODES=gcp=hepsi::' >/dev/null 2>&1 && ! run --config set 'CLOUD_MODES=gcp=svc:mout:' >/dev/null 2>&1 && run --config set 'CLOUD_MODES=gcp=svc:web,ssh:8080,30000-35000' >/dev/null 2>&1 && grep -q '^CLOUD_MODES=\"\{0,1\}gcp=svc:web,ssh:8080,30000-35000\"\{0,1\}$' '$R/app/config.env'"
quiet --config set 'CLOUD_MODES=gcp=svc::443/udp oracle=exc:ssh:443/udp'
mcheck "kip: ek portta /udp — yalnız UDP 443 kapatan liste ve hariç kipinde UDP 443 açık kalan liste" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"what\":\"gcp\",\"mode\":\"svc\",\"tcp\":\"\",\"udp\":\"443\"' && run --lookup 152.70.1.1 --json 2>/dev/null | grep -q '\"what\":\"oracle\",\"mode\":\"exc\",\"tcp\":\"22\",\"udp\":\"443\"'"
# Etkisini ölç port port: yalnız 443'ü kapatan listede (AWS'deki gibi) -ssl_log'daki istek "zaten kapalı", 80'deki "açık"
quiet --config set 'CLOUD_MODES=gcp=svc::443'
printf '151.80.7.9 - - [%s] "GET /s HTTP/1.1" 200 10 "-" "curl"\n' "$TL" > "$R/domlogs/site.test-ssl_log"
mcheck "kip: Etkisini ölç 80 ve 443'ü ayrı sayar (443'ü kapatan listede ssl isteği kapalı, 80 isteği açık)" "run --asn-impact cl:gcp --json 2>/dev/null | grep -q '\"cloud\":{\"web\":true,\"lists\":\"gcp[^\"]*\",\"req\":1,.*\"pt\":{\"443\":1}' && run --asn-impact cl:gcp --json 2>/dev/null | grep -q '\"open\":{\"req\":1,.*\"pt\":{\"80\":1}'"
# eylemden sonra ekran: ölçümdeki IP'lerin durumu günlük okumadan (--states), ölçümün "open.top" durumuyla aynı; ban konunca değişir
# 1.15.136: satır durumu tek durum kaydıdır (obj_state); ölçümün kendi hesabı (ipst) kalktı — kayıt --obj-state ile bire bir aynı
ST0=$(run --obj-state 151.80.7.9 2>/dev/null | cut -f3)
mcheck "durum kipi: Etkisini ölç satır durumu tek durum kaydıyla aynı (ölçümde ve --states'te); ban konunca yeni kayıt; hatalı girdi reddedilir" "[ -n '$ST0' ] && run --asn-impact cl:gcp --json 2>/dev/null | grep -qF '[\"151.80.7.9\",' && run --asn-impact cl:gcp --json 2>/dev/null | grep -qF '$ST0' && run --asn-impact cl:gcp --states 151.80.7.9 --json 2>/dev/null | grep -qxF '{\"ok\":true,\"st\":{\"151.80.7.9\":$ST0}}' && run --action ban1 151.80.7.9 >/dev/null 2>&1 && run --asn-impact cl:gcp --states 151.80.7.9 --json 2>/dev/null | grep -q '\"151.80.7.9\":{\"e\":\"ban\",\"k\":\[{\"t\":\"ip\"' && run --asn-impact cl:gcp --states 'x;y' --json 2>/dev/null | grep -q bad_states"

# Kaynak ayrıntısı (--src-ips): kiralık liste kutusundaki ihlal eden IP sayısı (durumun prov.cloud.pot) ile ayrıntının tablosu aynı
# kaynaklardan (olay kaydı, csf.deny tekilleri, geçici liste) ve aynı sayıda; her IP'nin şu anki durumu (kalıcı, geçici, aralık banı)
mk srcips; mkdir -p "$R/var/lib/csf_autogroup/cloud/probe"; printf '151.80.0.0/16\n' > "$R/var/lib/csf_autogroup/cloud/probe/gcp.txt"
printf '{"t":%s,"type":"temp24","cidr":"151.80.7.0/24","n":1,"ips":[{"ip":"151.80.7.9","host":"","why":"lfd - (sshd) Failed SSH login"}]}\n' "$NOW" > "$R/var/lib/csf_autogroup/events.jsonl"
single 151.80.7.10 sshd; single 198.51.100.5 sshd
printf '%s\n' "$NOW|151.80.7.11||in|3600|lfd: (smtpauth) Failed SMTP AUTH login from 151.80.7.11" >> "$T"
printf '%s\n' "151.80.9.0/24 # csf_autogroup: elle blok banı - do not delete" >> "$D"; single 151.80.9.20 sshd; sed -i '/^151.80.9.20 /d' "$D"
printf '{"t":%s,"type":"warn16","cidr":"151.80.0.0/16","n":1,"ips":[{"ip":"151.80.9.20","host":"","why":"lfd - (sshd) Failed SSH login"}]}\n' "$NOW" >> "$R/var/lib/csf_autogroup/events.jsonl"
SI=$(run --src-ips cl:gcp --json 2>/dev/null); PO=$(run --status --json 2>/dev/null | grep -o '"pot":{[^}]*}' | grep -o '"gcp":[0-9]*' | cut -d: -f2)
mcheck "kaynak ayrıntısı: kutudaki sayı (pot) = ayrıntının IP sayısı, listenin dışındaki IP sayılmaz" "[ \"\$(printf '%s' '$SI' | grep -o '\"n\":[0-9]*')\" = '\"n\":4' ] && [ '$PO' = 4 ] && ! printf '%s' '$SI' | grep -q 198.51.100.5"
mcheck "kaynak ayrıntısı: şu anki durum — tekil kalıcı, geçici, aralık banı içinde, banlı değil" "printf '%s' '$SI' | grep -q '\"151.80.7.10\",\"ssh\",[^]]*,\"deny\",{\"e\":\"ban\",\"k\":\[{\"t\":\"ip\",\"a\":\"151.80.7.10\"' && printf '%s' '$SI' | grep -q '\"151.80.7.11\",\"smtp\",[^]]*,\"temp\",{\"e\":\"ban\",\"k\":\[{\"t\":\"temp\",\"a\":\"151.80.7.11\",\"m\":\"all\"' && printf '%s' '$SI' | grep -q '\"151.80.9.20\",[^]]*{\"e\":\"ban\",\"k\":\[{\"t\":\"cidr\",\"a\":\"151.80.9.0/24\"' && printf '%s' '$SI' | grep -q '\"151.80.7.9\",\"ssh\",[^]]*,\"temp24\",{\"e\":\"none\",\"k\":\[\]}\]'"
printf '%s\n' "151.80.7.10 # ofis" "tcp|in|d=22|s=151.80.7.11" >> "$A"
SI=$(run --src-ips cl:gcp --json 2>/dev/null)
mcheck "kaynak ayrıntısı: bütün portlara izinli IP'nin banı 'izinli' (IP kartı: ban işlemiyor); tek portluk izin banı bozmaz" "printf '%s' '$SI' | grep -q '\"151.80.7.10\",[^]]*,{\"e\":\"alw\"' && printf '%s' '$SI' | grep -q '\"151.80.7.11\",[^]]*,{\"e\":\"ban\",\"k\":\[{\"t\":\"temp\"' && run --lookup 151.80.7.10 --json 2>/dev/null | grep -q '\"wl\":\"csf.allow: 151.80.7.10'"
mcheck "kaynak ayrıntısı: hatalı anahtar reddedilir" "run --src-ips 'cl:../x' --json 2>/dev/null | grep -q bad_key"
# 1.16.31 (KARARLAR 7): izinli servis kutusunun ayrıntısı (svc:ad, birden çok kaynak +) — listedeki adreslerden ihlal edenler, aynı yol
kok_on && { mkdir -p "$R/var/lib/csf_autogroup/services"; printf '# yorum\n151.80.7.0/24\n' > "$R/var/lib/csf_autogroup/services/google.txt"; printf '151.80.9.20\n' > "$R/var/lib/csf_autogroup/services/bing.txt"; }
mcheck "kaynak ayrıntısı: izinli servis kutusu (svc:google+bing) listedeki ihlal eden IP'leri verir, liste dışındakini vermez" "SV=\$(run --src-ips svc:google+bing --json 2>/dev/null); printf '%s' \"\$SV\" | grep -q '\"151.80.7.10\"' && printf '%s' \"\$SV\" | grep -q '\"151.80.9.20\"' && ! printf '%s' \"\$SV\" | grep -q '198.51.100.5' && run --src-ips svc:yok --json 2>/dev/null | grep -q '\"ok\":false'"
# 1.16.34 (bulgu 92): ülke banı (cc:XX) aynı yolda — CSF'in bölge dosyasından; verisi olmayan ülke "veri yok"; durum çıktısında ülke katmanı
# (kip, bölge dosyasının aralık sayısı); ölçüm anahtarı kabul edilir (önce src_rng / desenler cc: bilmiyordu)
kok_on && printf 'CC_DENY = "FR"\nCC_DENY_PORTS = "DE,AS16276"\n' >> "$R/etc/csf/csf.conf"
mcheck "kaynak ayrıntısı: ülke banı (cc:FR) bölge dosyasındaki ihlal eden IP'leri verir; verisi olmayan ülke veri yok; durumda ülke katmanı" "SC=\$(run --src-ips cc:FR --json 2>/dev/null); printf '%s' \"\$SC\" | grep -q '\"151.80.7.10\"' && ! printf '%s' \"\$SC\" | grep -q '198.51.100.5' && run --src-ips cc:DE --json 2>/dev/null | grep -q no_asn_data && run --src-ips cc:fr --json 2>/dev/null | grep -q bad_key && run --status --json 2>/dev/null | grep -q '\"cc\":\[{\"c\":\"FR\",\"m\":\"all\",\"n\":-\?[0-9]*,\"z\":1},{\"c\":\"DE\",\"m\":\"ports\",\"n\":-\?[0-9]*,\"z\":-1}\]' && ! run --asn-impact cc:FR --json 2>/dev/null | grep -q bad_asn"

# Imunify360 8.15 "port bilen" beyaz listesi (v3/imunify360-csf.txt, csf.allow'a Include ile): satırlar tek yönlü ve tek portlu
# (sunucuda ölçüldü 2026-11-01: 224 × tcp|out|d=443|d=IP, 18 × tcp|out|d=8883, 5 × tcp|in|d=22|s=IP, 1 × udp|out|d=53). Ban altında tek
# yönlü satır hiçbir şey geçirmez (gerçek CSF'te ölçüldü) → o IP'yi kapsayan /24 otomatik banlanmamalı, IP kartı izni doğru adlandırmalı
for v in "out443|tcp|out|d=443|d=151.80.7.50|out" "in22|tcp|in|d=22|s=151.80.7.50|in_ok" "udp53|udp|out|d=53|d=151.80.7.50|out"; do
    nm="${v%%|*}"; r="${v#*|}"; wle="${r##*|}"; ln="${r%|*}"
    mk "imv3$nm"; printf '%s\n' "# Imunify360 infrastructure whitelist, CSF advanced-filter format." "$ln" > "$R/etc/csf/imunify360-csf.txt"
    printf 'Include %s\n' "$R/etc/csf/imunify360-csf.txt" >> "$A"
    for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
    mcheck "Imunify v3 '$ln' (Include): IP kartı izni '$wle', kapsayan /24 otomatik banlanmaz ('Atlandı')" "run --lookup 151.80.7.50 --json 2>/dev/null | grep -q '\"wle\":\"$wle\"' && ! grep -q '^151.80.7.0/24' '$D' && rvrow 151.80.7.0/24 | grep -q '\"type\":\"skip_wl\"'"
done

# Etkisini ölç: olay kaydında olmayan blok banı — yorumunda sebep yoksa "sebebi kayıtlı değil", sebep yazıyorsa o servis (diğer değil)
mk impnr; mkdir -p "$R/var/lib/csf/Geo" "$R/domlogs"
riskur 16276 151.80.0.0/16
echo "DOMLOGS=$R/domlogs" >> "$R/app/config.env"
printf '151.80.7.9 - - [%s] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n' "$(LC_ALL=C date -d '-1 hour' '+%d/%b/%Y:%H:%M:%S %z')" > "$R/domlogs/site.test"
printf '151.80.7.0/24      # 3 IP\n151.80.8.0/24 # 4 IP do not delete\n151.80.9.0/24 # (sshd) elle, 5 IP\n' >> "$D"
mcheck "Etkisini ölç: yorumunda sebep olmayan blok banları 'sebebi kayıtlı değil' (2), yorumda lfd sebebi olan o servis (ssh 1)" "run --asn-impact AS16276 --json 2>/dev/null | grep -o '\"svc\":{[^}]*}' | grep -q '\"norec\":2' && run --asn-impact AS16276 --json 2>/dev/null | grep -o '\"svc\":{[^}]*}' | grep -q '\"ssh\":1' && ! run --asn-impact AS16276 --json 2>/dev/null | grep -o '\"svc\":{[^}]*}' | grep -q other"

# ekran: yazısı aralık olan öğe IP kartı değil aralık kartı açar (tıklanan şey ile açılan şey aynı)
AGJS="$REPO/whm/assets/ag.js"                 # yol tek tırnak içerebilir ("Drive'ım"): değişkenle verilir
mcheck "aralığa tıklamak aralık kartını açar (bağlantı adresi açar, openDrawer aralığı yönlendirir)" "grep -qF \"openDrawer(ipEl.getAttribute('data-ip'));\" \"\$AGJS\" && grep -qF 'if (RANGE_RE.test(ip)) { recentAdd(ip); openRange(ip); return; }' \"\$AGJS\""
# aralık kartı /16–/24 dışındaki önekleri de tarar (CSF'teki /26 ya da /12 banına tıklanınca kart o aralığı anlatır)
mk insany; single 151.80.7.9 sshd; single 151.80.7.100 sshd; printf '%s\n' "151.80.7.0/26 # Manually denied - $DT" >> "$D"
mcheck "aralık kartı · /26: kendi banı kapsar, içindeki 1 tekil sayılır" "run --inside 151.80.7.0/26 --json 2>/dev/null | grep -q '\"cover\":\"151.80.7.0/26\".*\"singles\":1,'"
mk insatmp; single 151.80.7.9 sshd; printf '%s|151.80.7.20||inout|3600|lfd: (pop3d) Failed POP3 login from 151.80.7.20 (FR/France/-): 5 in the last 3600 secs\n' "$NOW" >> "$T"
mcheck "aralık kartı · geçici tek IP banı da listede, kalan süreyle (kart '1 geçici ban' diyor)" "run --inside 151.80.7.0/24 --json 2>/dev/null | grep -q '\"sgl\":\[{\"ip\":\"151.80.7.9\"[^]]*{\"ip\":\"151.80.7.20\",\"why\":\"[^\"]*\",\"svc\":\"mread\",\"dnd\":false,\"temp\":[0-9]*}\]'"
mcheck "aralık kartı · /12 geçerli cevap (içinde tekil yok)" "run --inside 151.0.0.0/12 --json 2>/dev/null | grep -q '\"singles\":0,'"
mcheck "aralık kartı · hizasız aralık reddedilir" "run --inside 151.80.7.5/26 --json 2>/dev/null | grep -q 'bad_input'"

# Kayıt saklama gün olarak (önce satır sayısıyla: tur sıklığı değişince kapsadığı süre de değişiyordu). Varsayılan: olaylar 180,
# tur kayıtları 31 gün; günlük (logrotate yoksa) 30 gün
evl() { printf '{"t":%s,"type":"%s","cidr":"151.80.%s.0/24"}\n' "$(( NOW - $1 * 86400 ))" "$2" "$3" >> "$R/var/lib/csf_autogroup/events.jsonl"; }
mk keep; evl 200 add24 1; evl 100 add24 2; evl 33 run 3; evl 10 run 4; evl 1 add24 5
printf '[%s] TEST-ESKI-SATIR\n[%s] TEST-YENI-SATIR\n' "$(date -d '40 days ago' '+%Y-%m-%d %H:%M:%S')" "$(date -d '2 days ago' '+%Y-%m-%d %H:%M:%S')" > "$R/autogroup.log"
echo "LOGROTATE_CONF=$R/yok" >> "$R/app/config.env"; quiet
EVF="$R/var/lib/csf_autogroup/events.jsonl"
mcheck "saklama · 180 günden eski olay silinir, 100 günlük kalır" "! grep -q '151.80.1.0' '$EVF' && grep -q '151.80.2.0' '$EVF' && grep -q '151.80.5.0' '$EVF'"
mcheck "saklama · 31 günden eski tur kaydı silinir, 10 günlük kalır" "! grep -q '151.80.3.0' '$EVF' && grep -q '151.80.4.0' '$EVF'"
mcheck "saklama · logrotate yokken günlükte 30 günden eski satır silinir" "! grep -q 'TEST-ESKI-SATIR' '$R/autogroup.log' && grep -q 'TEST-YENI-SATIR' '$R/autogroup.log'"
mcheck "saklama · ayar ekranı olay kaydının kapsamını verir (sayı, en eski)" "run --config get --json 2>/dev/null | grep -q '\"ev\":{\"n\":[0-9]*,\"oldest\":[0-9]*,\"runs\":[0-9]*,\"runs_oldest\":[0-9]*' && run --config get --json 2>/dev/null | grep -q '\"EVENTS_DAYS\":\"180\",\"RUN_DAYS\":\"31\"'"
# banı ya da izlemesi duran aralığın kaydı süreden bağımsız kalır (eski blok banları 365 güne kadar durur; dayandığı IP'ler
# kartta görünsün), duranı olmayanın kaydı silinir
mk keep3; evl 200 add24 7; evl 200 add24 8; evl 200 temp24 9
printf '151.80.7.0/24 # Auto-grouped /24: 3 kalıcı tekil nedeniyle kalıcı banlandı - %s\n' "$DT" >> "$D"; printf '151.80.9 %s\n' "$(date +%F)" >> "$C"; quiet
mcheck "saklama · duran blok banının ve izlenen bloğun 200 günlük kaydı kalır, duranı olmayanınki silinir" "grep -q '151.80.7.0' '$R/var/lib/csf_autogroup/events.jsonl' && grep -q '151.80.9.0' '$R/var/lib/csf_autogroup/events.jsonl' && ! grep -q '151.80.8.0' '$R/var/lib/csf_autogroup/events.jsonl'"
mcheck "saklama · durum çıktısı olay kaydının başlangıcını verir (kaydı olmayan eski ban için)" "run --status --json 2>/dev/null | grep -q '\"ev_start\":[1-9][0-9]*,'"
# kalıcı banın kapsadığı geçici ban kaldırılmaz (1.15.175; önce csf -tr ile kaldırılıp clean_temp yazılıyordu): kendi süresiyle biter
mk tclean; single 151.80.7.9 sshd; printf '%s|151.80.7.9||in|3600|lfd: (pop3d) Failed POP3 login from 151.80.7.9 (FR/France/-): 5 in the last 3600 secs\n' "$NOW" >> "$T"; quiet
mcheck "kalıcı banın kapsadığı geçici ban yerinde kalır, clean_temp yazılmaz" "grep -q '|151.80.7.9|' '$T' && ! grep -q '\"type\":\"clean_temp\"' '$R/var/lib/csf_autogroup/events.jsonl'"
# 40'tan fazla IP'li şüpheli ağ: kayıt hepsini tutar (mail ilk 40'ı yazar); 23 blok × 2 tekil (blok eşiği 3'ün altında)
mk w16big; for b in $(seq 10 32); do single "151.80.$b.1" sshd; single "151.80.$b.2" sshd; done; quiet
mcheck "kayıt · 46 IP'li şüpheli ağ uyarısında 46 IP de kayıtta (önce ilk 40)" "[ \$(grep '\"type\":\"warn16\"' '$R/var/lib/csf_autogroup/events.jsonl' | head -n 1 | grep -o '\"ip\":\"' | wc -l) = 46 ]"
# eski blok banı kendiliğinden kaldırılınca kaldırma kaydı banın IP'lerini taşır (asıl ban kaydı saklama süresinde silinir);
# sebepte köşeli parantez, tırnak ve kaçış olsa da satır geçerli JSON
mk expips; printf '{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":2,"ips":[{"ip":"151.80.7.1","why":"(sshd) Failed [LF_SSHD] \\"x\\" ]["},{"ip":"151.80.7.2","why":"b"}],"total":2}\n' "$(( NOW - 400 * 86400 ))" > "$R/var/lib/csf_autogroup/events.jsonl"
printf '151.80.7.0/24 # Auto-grouped /24: 2 kalıcı tekil nedeniyle kalıcı banlandı - %s\n' "$(LC_ALL=C date -d '400 days ago' '+%a %b %d %H:%M:%S %Y')" >> "$D"
echo "BLOCK_EXPIRE_AUTO=1" >> "$R/app/config.env"; quiet
mcheck "kayıt · eski blok banı kaldırılınca kaldırma kaydı banın IP'lerini taşır, satır geçerli JSON" "grep '\"type\":\"expire\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"ips\":\[{\"ip\":\"151.80.7.1\".*{\"ip\":\"151.80.7.2\",\"why\":\"b\"}\]' && grep '\"type\":\"expire\"' '$R/var/lib/csf_autogroup/events.jsonl' | node -e 'let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{JSON.parse(s.trim());})'"
# PERMBLOCK'un servisi: tur geçici banı sebebiyle ban geçmişine yazar (lfd günlüğü dönse de kalıcıya alınınca bilinsin); aralık
# kartı servis tablosu aynı yoldan sayar ve servis başına IP listesini verir (sayı tıklanınca)
mk pbcache; printf '%s|151.80.7.30||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.30 (FR/France/-): 5 in the last 3600 secs\n' "$NOW" >> "$T"; quiet
mcheck "PERMBLOCK servisi · tur geçici banı sebebiyle ban geçmişine yazar" "grep -q '^151.80.7.30|t|.*(sshd)' '$R/var/lib/csf_autogroup/banlog'"
: > "$T"; printf '%s\n' "151.80.7.30 # lfd: (PERMBLOCK) 151.80.7.30 (FR/France/-) has had more than 3 temp blocks in the last 259200 secs - $DT" >> "$D"
mcheck "PERMBLOCK servisi · aralık kartı önbellekteki servisle sayar ve IP listesini verir (tekrar banlanan değil)" "run --inside 151.80.7.0/24 --json 2>/dev/null | grep -q '\"attacks\":{\"ssh\":1},\"attack_ips\":{\"ssh\":\[{\"ip\":\"151.80.7.30\",\"why\":\"Tekrar ban (PERMBLOCK)'"
# elle blok banı kaldırma: banın yerini aldığı tekiller olay kaydından geri yüklenir (seçilirse); geri yüklenenler bloğu yeniden
# banlatmaz (yalnız kaldırmadan sonraki tekiller sayılır)
ubev() { printf '{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":3,"ips":[{"ip":"151.80.7.1","why":"(sshd) Failed SSH login"},{"ip":"151.80.7.2","why":"(sshd) Failed SSH login"},{"ip":"151.80.7.3","why":"Tekrar ban (PERMBLOCK): son 72 saat"}],"total":3}\n' "$(( NOW - 86400 ))" > "$R/var/lib/csf_autogroup/events.jsonl"
         printf '151.80.7.0/24 # Auto-grouped /24: 3 kalıcı tekil nedeniyle kalıcı banlandı - %s\n' "$DT" >> "$D"; }
mk ubrs; ubev; quiet --action unban 151.80.7.0/24 --restore
mcheck "kaldırma · geri yükle seçiliyken banın 3 tekili geri gelir (sebep ve notla), blok kalkar" "[ \$(grep -c 'kaldırılınca geri yüklendi' '$D') = 3 ] && grep -q '^151.80.7.3 # lfd: Tekrar ban (PERMBLOCK)' '$D' && ! grep -q '^151.80.7.0/24' '$D'"
quiet
mcheck "kaldırma · geri yüklenen 3 tekil normal tekil gibi sayılır: eşik 3 dolu, sonraki tur bloğu yeniden banlar" "grep -q '^151.80.7.0/24' '$D'"
mk ub2; printf '{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":2,"ips":[{"ip":"151.80.7.1","why":"a"},{"ip":"151.80.7.2","why":"b"}],"total":2}\n' "$(( NOW - 86400 ))" > "$R/var/lib/csf_autogroup/events.jsonl"
printf '151.80.7.0/24 # Auto-grouped /24: 2 kalıcı tekil nedeniyle kalıcı banlandı - %s\n' "$DT" >> "$D"; quiet --action unban 151.80.7.0/24 --restore; quiet
mcheck "kaldırma · 2 tekil geri yüklenince blok banlanmaz (eşik 3)" "! grep -q '^151.80.7.0/24' '$D'"
NDT=$(LC_ALL=C date -d "+2 min" "+%a %b %d %H:%M:%S %Y"); single 151.80.7.9 sshd "$NDT"; quiet
mcheck "kaldırma · 2 geri yüklenen + 1 yeni tekil = eşik 3: blok banlanır" "grep -q '^151.80.7.0/24' '$D'"
# P13 (1.15.143): kaldırma penceresinin önizlemesi (--restore-plan) ile kaldırma eylemi AYNI tekilleri seçer (restore_plan). İzinli
# (151.80.7.2) ve zaten banlı (151.80.7.3) IP önizlemede de yok; önce pencere olay kaydının üç IP'sini birden gösteriyordu
mk ubpl; ubev; printf '151.80.7.2 # izin\n' >> "$A"; printf '151.80.7.3 # lfd: (sshd) Failed SSH login - %s\n' "$DT" >> "$D"
RPL=$(run --restore-plan 151.80.7.0/24 2>/dev/null); quiet --action unban 151.80.7.0/24 --restore
mcheck "kaldırma önizlemesi = kaldırma eylemi: izinli ve zaten banlı IP ikisinde de yok, yalnız 151.80.7.1 geri gelir" "[ '$RPL' = '{\"ok\":true,\"ips\":[{\"ip\":\"151.80.7.1\",\"why\":\"(sshd) Failed SSH login\"}],\"in\":[{\"ip\":\"151.80.7.3\",\"k\":\"p\",\"why\":\"(sshd) Failed SSH login\"}]}' ] && [ \$(grep -c 'kaldırılınca geri yüklendi' '$D') = 1 ] && grep -q '^151.80.7.1 # lfd: .*kaldırılınca geri yüklendi' '$D'"
mk ubno; ubev; quiet --action unban 151.80.7.0/24
mcheck "kaldırma · geri yükle seçili değilse tekil geri gelmez" "! grep -q 'kaldırılınca geri yüklendi' '$D' && ! grep -q '^151.80.7.0/24' '$D'"
# 1.15.134 (P0, ev_ips_of): ban altında ihlal kaydı banın aralığıyla ve ihlal eden IP'lerle yazılır; geri yükleme ve kaldırma kaydı
# yalnız banı koyduran olayın IP'lerini alır (önce aralığın SON kaydını alıyordu: ihlal eden 151.80.7.99 csf.deny'ye yazılıyordu)
mk ubub; ubev; printf '{"t":%s,"type":"under_ban","cidr":"151.80.7.0/24","ck":"ban","n":1,"ips":[{"ip":"151.80.7.99","why":"(sshd) Failed SSH login"}],"total":1}\n' "$(( NOW - 3600 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"
quiet --action unban 151.80.7.0/24 --restore
mcheck "kaldırma · ban altında ihlal kaydından sonra geri yükleme banın 3 tekilini alır, ihlal eden IP'yi değil; kaldırma kaydı da banın IP'lerini taşır" "[ \$(grep -c 'kaldırılınca geri yüklendi' '$D') = 3 ] && ! grep -q '^151.80.7.99 ' '$D' && grep '\"type\":\"manual_unban\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '151.80.7.3' && ! grep '\"type\":\"manual_unban\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '151.80.7.99'"
mk keep2; evl 175 add24 1; evl 20 run 2; quiet
mcheck "saklama · süresi dolmamış kayıt varken dosya yeniden yazılmaz (yalnız tur satırı eklenir)" "grep -q '151.80.1.0' '$R/var/lib/csf_autogroup/events.jsonl' && grep -q '151.80.2.0' '$R/var/lib/csf_autogroup/events.jsonl'"

# günlük işler: kiralık sunucu yenilemesinin sırası geldi ama çalışamadı (taklit kökte ipset yok) → gün kapanmaz, sonraki tur
# yeniden dener; kiralık sunucu banı kapalıyken gün kapanır (önce başarısız yenileme de "yapıldı" sayılıyor, bir gün bekletiyordu)
# haftalık özet ile Etkinlik grafiği aynı sayım (evcls + sınıf / adres / gün tekilleştirme): aynı bloğun aynı gündeki iki kaydı bir
# kez; elle aralık banı blok banı sayılır, elle tek IP banı sayılmaz. Önce özet ham olay sayıyordu, grafik elle tek IP banını da sayıyordu
mk dgsay; EV="$R/var/lib/csf_autogroup/events.jsonl"
printf '{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":3}\n{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":3}\n{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":3}\n' $(( NOW - 40 )) $(( NOW - 35 )) $(( NOW - 30 )) >> "$EV"   # üç ham kayıt, tek blok banı
printf '{"t":%s,"type":"manual_ban","cidr":"151.80.9.0/24","by":"root"}\n{"t":%s,"type":"manual_ban","cidr":"151.80.10.5","by":"root","kind":"ip"}\n{"t":%s,"type":"temp24","cidr":"151.80.11.0/24","n":3}\n' $(( NOW - 25 )) $(( NOW - 20 )) $(( NOW - 15 )) >> "$EV"
# aynı adresin başka türden kaydı (ban altında ihlal) banın sebebi sanılmaz; elle tek IP banı "Yeni blok banları" listesinde de yok
printf '{"t":%s,"type":"under_ban","cidr":"151.80.9.0/24","ck":"ban","n":1,"ips":[{"ip":"151.80.9.9","why":"(sshd) Failed SSH login"}]}\n' $(( NOW - 10 )) >> "$EV"
run --digest > "$W/out/dgsay.txt" 2>&1; run --status --json > "$W/out/dgsay.json" 2>/dev/null
mcheck "haftalık özet listesi: elle banın satırında başka kaydın IP'leri yok; elle tek IP banı listede yok" "grep -q '151.80.9.0/24' '$W/out/dgsay.txt' && ! grep '151.80.9.0/24' '$W/out/dgsay.txt' | grep -q 'Failed SSH' && ! grep -q '151.80.10.5' '$W/out/dgsay.txt'"
mcheck "haftalık özet: blok banı sayısı grafikle aynı kuralla (2 blok banı, 1 geçici blok banı, 2 elle işlem)" "grep -q '2 blok / aralık banı · 1 geçici blok / aralık banı' '$W/out/dgsay.txt' && grep -q ' 2 elle işlem' '$W/out/dgsay.txt'"
mcheck "Etkinlik grafiği: aynı veride bugünün blok banı 2 (elle tek IP banı sayılmaz), geçici 1" "grep -qE '\"A\":\[[0-9,]*,2\],\"T\":\[[0-9,]*,1\]' '$W/out/dgsay.json'"
# haftalık özetin sağlayıcı banı satırı panelin kural metniyle (1.15.162; önce ham "TCP 80, 443", sütun başlığı "Kapalı")
mk dgpb; printf '%s\n' 'CC_DENY_PORTS = "AS64500"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' 'CC_DENY = "AS64501"' >> "$R/etc/csf/csf.conf"
run --digest > "$W/out/dgpb.txt" 2>&1
mcheck "haftalık özet: sağlayıcı banı satırı kural metniyle (port listesi 'kapalı: Web', CC_DENY 'her şey kapalı'), ham port yok" "grep 'AS64500' '$W/out/dgpb.txt' | grep -q 'kapalı: Web' && grep 'AS64501' '$W/out/dgpb.txt' | grep -q 'her şey kapalı' && ! grep -q 'TCP 80' '$W/out/dgpb.txt'"
# Geçmiş araması (1.15.165): motor bütün olay kaydında arar; IP / aralık kesişmesi, AS ve ad metni, sayfa (before + more)
mk evq; EV="$R/var/lib/csf_autogroup/events.jsonl"
printf '{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":3,"owner":"AS16276 OVH - OVH SAS, FR","asn":"16276","ips":[{"ip":"151.80.7.5","why":"x"}]}\n{"t":%s,"type":"manual_ban","cidr":"203.0.113.9","by":"root","kind":"ip"}\n{"t":%s,"type":"run","n":1}\n{"t":%s,"type":"manual_unban","cidr":"151.80.7.0/24","by":"root"}\n' $(( NOW - 300 )) $(( NOW - 200 )) $(( NOW - 150 )) $(( NOW - 100 )) >> "$EV"
evq() { run --events "$@" 2>/dev/null; }
mcheck "Geçmiş araması: olayda geçmeyen IP onu içeren /24 banını ve kaldırılışını bulur, başka olayı ve tur kaydını getirmez" "evq latest 0 300 151.80.7.200 | grep -q '\"type\":\"add24\"' && evq latest 0 300 151.80.7.200 | grep -q '\"type\":\"manual_unban\"' && ! evq latest 0 300 151.80.7.200 | grep -qE '203.0.113.9|\"type\":\"run\"'"
mcheck "Geçmiş araması: aralık içindeki tekil olayı, AS numarası ve sahip adı (büyük-küçük harf ayırmadan) bulur" "evq latest 0 300 203.0.113.0/24 | grep -q '203.0.113.9' && evq latest 0 300 AS16276 | grep -q add24 && evq latest 0 300 'ovh sas' | grep -q add24 && evq latest 0 300 zzqq | grep -q '\"events\":\[\]'"
mcheck "Geçmiş araması: sayfa (n=1 → more, before ile önceki eşleşme); tırnaklı girdi reddedilir" "evq latest 0 1 151.80.7.0/24 | grep -q '\"more\":true.*manual_unban' && evq before $(( NOW - 101 )) 1 151.80.7.0/24 | grep -q add24 && evq latest 0 300 'a\"b' | grep -q bad_input"
mk daily; printf '%s\n' "CLOUD_BAN=1" "CLOUD_SOURCES=aws" >> "$R/app/config.env"; quiet
mcheck "yenileme: kiralık sunucu yenilemesi çalışamazsa .refreshed yazılmaz (sonraki tur yeniden dener)" "[ ! -e '$R/var/lib/csf_autogroup/cloud/.refreshed' ]"
# Imunify360 listesi IMUNIFY_REFRESH_MIN (60) dakikada bir: liste turun birkaç saniye içinde alınır, karşılaştırmada pay olmazsa
# 60 dk sonraki tur birkaç saniye eksik kalıp yenileme bir tur kayıyordu (sunucuda 15 dk'lık turlarla 75 dk'da bir). Alındığı tur
# run olayına "imu" işini yazar (Tur süresi ipucu uzun turun sebebini söyler)
imu() {   # ad önbellek-yaşı-saniye (boş: önbellek yok)
    mk "$1"; mkdir -p "$R/bin"; printf '%s\n' '#!/bin/bash' "echo \"\$*\" >> '$R/imu.log'" \
        "echo '{\"items\": [{\"ip\": \"203.0.113.5\", \"comment\": null}], \"max_count\": 1}'" > "$R/bin/imunify360-agent"
    chmod +x "$R/bin/imunify360-agent"; printf '%s\n' "IMUNIFY_BIN=$R/bin/imunify360-agent" >> "$R/app/config.env"
    # yaş şimdiki saatten (testin başındaki NOW değil: yavaş makinede koşu buraya 8+ dk sonra gelince 50 dk'lık önbellek 58 dk'ya
    # kayıp yenileniyordu — ölçüldü, paralel koşuda düştü)
    [ -n "$2" ] && printf '%s\n' "#t|$(( $(date +%s) - $2 ))" "#total|0" > "$R/var/lib/csf_autogroup/imunify"
    quiet
}
imu imu0
mcheck "Imunify listesi: önbellek yokken alınır, tur kaydında 'imu' işi" "grep -q 'purpose drop' '$R/imu.log' && tail -n 1 '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"jobs\":\"imu\"' && grep -q '^203.0.113.5|' '$R/var/lib/csf_autogroup/imunify'"
mcheck "tur kaydı: durum çıktısının son turu [zaman, süre, işler, csf -r, ms, lfd, izinli servis csf -r, uzun adımlar] (Tur süresi ipucu)" "run --status --json 2>/dev/null | grep -qE '\[[0-9]+,[0-9]+,\"([a-z0-9:/]+,)*imu(,[a-z0-9:/]+)*\",[0-9]+,[0-9]+,0,0,\"[a-z0-9,:]*\"\]\]'"
imu imu59 3550
mcheck "Imunify listesi: ayar 60 dk, önbellek 59 dk 10 sn → bu turda yenilenir (pay)" "grep -q 'purpose drop' '$R/imu.log' && tail -n 1 '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"jobs\":\"imu\"'"
imu imu50 3000
mcheck "Imunify listesi: önbellek 50 dk → alınmaz, tur kaydında iş yok" "[ ! -e '$R/imu.log' ] && tail -n 1 '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"jobs\":\"\"'"

# geçici eşik: son turdan bu yana AYNI ANDA geçici banlı tekiller (lfd günlüğündeki "for N secs" + geçici liste); tur aralığından
# bağımsız. tw AD [since-saniye-önce|-] "ip:başlangıç-saniye-önce:süre" … (lfd satırları; since yoksa ilk tur)
tw() {
    mk "$1"; local s="$2"; shift 2; printf '%s\n' "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"
    [ "$s" = - ] || echo $(( $(date +%s) - s )) > "$R/var/lib/csf_autogroup/temp.since"
    local x ip b d; for x in "$@"; do IFS=: read -r ip b d <<< "$x"
        printf '%s lin lfd[1]: (sshd) Failed SSH login from %s (FR/France/-): 10 in the last 3600 secs - *Blocked in csf* for %s secs [LF_TRIGGER]\n' \
            "$(LC_ALL=C date -d "@$(( $(date +%s) - b ))" '+%b %e %H:%M:%S')" "$ip" "$d" >> "$R/lfd.log"; done
}
twban() { grep -q '"type":"temp24","cidr":"151.80.7.0/24"' "$R/var/lib/csf_autogroup/events.jsonl" 2>/dev/null; }
tw twov 1800 151.80.7.1:1500:600 151.80.7.2:1400:600 151.80.7.3:1300:600
run --lookup 151.80.7.9 --json > "$W/out/twov.lookup.json" 2>/dev/null; quiet
mcheck "geçici eşik: iki tur arasında açılıp kapanan, çakışan 3 ban → blok geçici banlanır" "twban"
mcheck "geçici eşik: IP kartının blok durumu turla aynı sayıyı verir (aynı anda 3)" "grep -q '\"blk\":{\"s\":0,\"o\":0,\"t\":3,' '$W/out/twov.lookup.json'"
mcheck "geçici eşik: tur pencerenin başını kaydeder (sonraki tur aynı banları yeniden saymaz)" "[ \$(( \$(date +%s) - \$(cat '$R/var/lib/csf_autogroup/temp.since') )) -lt 120 ]"
tw twseq 1800 151.80.7.1:1700:60 151.80.7.2:1500:60 151.80.7.3:1300:60; quiet
mcheck "geçici eşik: aynı blokta 3 ban ama hiçbiri çakışmıyor → banlanmaz" "! twban"
tw twfirst - 151.80.7.1:1500:7200 151.80.7.2:1400:600 151.80.7.3:1300:600; quiet
mcheck "geçici eşik: güncellemeden sonraki ilk tur geçmiş günlüğü geriye taramaz" "! twban"
tw twold 1800 151.80.7.1:9000:600 151.80.7.2:1400:600 151.80.7.3:1300:600; quiet
mcheck "geçici eşik: son turdan önce bitmiş ban sayılmaz" "! twban"
tw twrot 1800 151.80.7.1:1500:600 151.80.7.2:1400:600 151.80.7.3:1300:600
mv "$R/lfd.log" "$R/lfd.log-20261031"; gzip "$R/lfd.log-20261031"; : > "$R/lfd.log"; quiet
mcheck "geçici eşik: arada döndürülmüş (.gz) lfd günlüğü de okunur" "twban"
tw twlist 1800; for x in 1 2 3; do printf '%s|151.80.7.%s||in|3600|Manually added: 151.80.7.%s\n' "$(date +%s)" "$x" "$x" >> "$T"; done; quiet
mcheck "geçici eşik: elle konan geçici banlar (günlükte yok, geçici listede) sayılır" "twban"
tw twallow 1800 151.80.7.1:1500:600 151.80.7.2:1400:600 151.80.7.3:1300:600; printf '%s\n' "151.80.7.3 # müşteri" >> "$A"; quiet
mcheck "geçici eşik: izinli IP'nin geçici banı sayılmaz (3 çakışan, biri izinli → banlanmaz)" "! twban"
tw twperm 1800 151.80.7.1:1500:600 151.80.7.2:1400:600 151.80.7.3:1300:600; single 151.80.7.3 sshd; quiet
mcheck "geçici eşik: sonradan kalıcıya alınmış IP geçici sayıma girmez" "! twban"

# ban geçmişi (banlog): lfd günlüğü + geçici liste + csf.deny; erken kaldırma; saklama; IP kartı; PERMBLOCK'un servisi
BL="var/lib/csf_autogroup/banlog"
tw blog 1800 151.80.9.1:1500:600 151.80.9.2:900:7200; single 151.80.8.5 sshd
# süren ban listede de durur; liste satırı günlükten 1 sn sonra (lfd ikisini ayrı anlarda yazar; süre yine 7200 olmalı — iki ayrı date
# çağrısı saniye sınırına düşünce test ara sıra düşüyordu: başlangıç günlükten, bitiş listeden alınıyordu)
printf '%s|151.80.9.2||inout|7200|lfd: (sshd) Failed SSH login from 151.80.9.2 (FR/France/-): 10 in the last 3600 secs\n' "$(( $(date +%s) - 899 ))" >> "$T"
printf '%s lin lfd[1]: (PERMBLOCK) 151.80.8.6 (FR/France/-) has had more than 3 temp blocks in the last 259200 secs - *Blocked in csf* [LF_TRIGGER]\n' "$(LC_ALL=C date -d '-10 min' '+%b %e %H:%M:%S')" >> "$R/lfd.log"
quiet
mcheck "ban geçmişi: lfd günlüğündeki geçici banlar süreleriyle yazılır" "grep -q '^151.80.9.1|t|' '$R/$BL' && awk -F'|' '\$1 == \"151.80.9.2\" && \$4 - \$3 == 7200' '$R/$BL' | grep -q ."
mcheck "ban geçmişi: csf.deny tekili kalıcı ve sürüyor (bitiş 0)" "awk -F'|' '\$1 == \"151.80.8.5\" && \$2 == \"p\" && \$4 == 0' '$R/$BL' | grep -q ."
mcheck "ban geçmişi: listede olmayan lfd kalıcı banı da yazılır (CSF silmiş sayılır)" "awk -F'|' '\$1 == \"151.80.8.6\" && \$2 == \"p\" && \$4 > 0' '$R/$BL' | grep -q ."
run --lookup 151.80.9.2 --json > "$W/out/blog.lookup.json" 2>/dev/null
mcheck "ban geçmişi: IP kartı geçmişi verir (geçici, süresiyle)" "grep -q '\"bl\":\[\[\"t\",' '$W/out/blog.lookup.json'"
# erken kaldırma: geçici listede duran ban (süresi bitmemiş) elle kaldırılınca bitişi son güncellemenin anı olur
mk blrm; printf '%s\n' "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"
printf '%s|151.80.9.7||in|43200|lfd: (sshd) Failed SSH login from 151.80.9.7 (FR/France/-): 10 in the last 3600 secs\n' "$(( $(date +%s) - 600 ))" >> "$T"; quiet
mk0=$(cat "$R/$BL.mark"); : > "$T"; quiet
mcheck "ban geçmişi: süresi bitmeden listeden kalkan geçici banın bitişi kalktığı turla düzelir" "awk -F'|' -v m=$mk0 '\$1 == \"151.80.9.7\" && \$4 == m' '$R/$BL' | grep -q ."
# saklama: BANLOG_DAYS (en az RULE_B24_PERM_WIN) kadar; süresi geçen kayıt silinir, süren kalıcı silinmez
mk blkeep; printf '%s\n' "BANLOG_DAYS=30" "RULE_B24_PERM_WIN=30" >> "$R/app/config.env"; n0=$(date +%s)
printf '%s\n' "151.80.9.10|t|$((n0 - 50 * 86400))|$((n0 - 49 * 86400))|lfd: eski" "151.80.9.11|t|$((n0 - 10 * 86400))|$((n0 - 9 * 86400))|lfd: yeni" > "$R/$BL"; echo "$n0" > "$R/$BL.mark"; quiet
mcheck "ban geçmişi: saklama süresinden eski kayıt silinir, yenisi kalır" "! grep -q '^151.80.9.10|' '$R/$BL' && grep -q '^151.80.9.11|' '$R/$BL'"
# PERMBLOCK'un servisi ban geçmişindeki önceki geçici bandan (lfd günlüğü dönmüş olsa da)
mk blpb; n0=$(date +%s); printf '%s\n' "151.80.9.20|t|$((n0 - 86400))|$((n0 - 43200))|lfd: (sshd) Failed SSH login from 151.80.9.20 (FR/France/-): 10 in the last 3600 secs" > "$R/$BL"; echo "$n0" > "$R/$BL.mark"
printf '%s\n' "151.80.9.20 # lfd: (PERMBLOCK) 151.80.9.20 (FR/France/-) has had more than 3 temp blocks in the last 259200 secs - $DT" >> "$D"
run --inside 151.80.9.0/24 --json > "$W/out/blpb.in.json" 2>/dev/null
mcheck "ban geçmişi: PERMBLOCK'un servisi önceki geçici bandan bulunur (SSH)" "grep -q '\"ssh\":1' '$W/out/blpb.in.json'"

# kalıcı tekil penceresi (RULE_B24_PERM_WIN, varsayılan 30; 1.15.185 öncesi 90): eski kalıcı tekil blok ve ağ eşiğine sayılmaz; tarihsiz sayılır
OLDDT=$(LC_ALL=C date -d '-120 days' '+%a %b %d %H:%M:%S %Y')
p24() { grep -q '^151.80.7.0/24' "$D"; }
mk pwold; single 151.80.7.1 sshd; single 151.80.7.2 sshd; single 151.80.7.3 sshd "$OLDDT"; quiet
mcheck "kalıcı pencere: 2 yeni + 1 eski (120 gün) tekil → blok banlanmaz (eşik 3)" "! p24"
run --lookup 151.80.7.1 --json > "$W/out/pwold.lookup.json" 2>/dev/null
mcheck "kalıcı pencere: IP kartı eski tekili ayrıca söyler (o: 1)" "grep -q '\"blk\":{\"s\":2,\"o\":1,' '$W/out/pwold.lookup.json'"
mk pw45; single 151.80.7.1 sshd; single 151.80.7.2 sshd; single 151.80.7.3 sshd "$(LC_ALL=C date -d '-45 days' '+%a %b %d %H:%M:%S %Y')"; quiet
mcheck "kalıcı pencere: varsayılan 30 gün, 45 günlük tekil sayılmaz (2 yeni + 1 eski → blok banlanmaz)" "! p24"
mk pwnew; for x in 1 2 3; do single 151.80.7.$x sshd; done; single 151.80.7.4 sshd "$OLDDT"; quiet
mcheck "kalıcı pencere: 3 yeni + 1 eski → blok banlanır, tekiller (eski dahil) yerinde" "p24 && grep -q '^151.80.7.4 ' '$D'"
mk pwnodate; single 151.80.7.1 sshd; single 151.80.7.2 sshd; printf '%s\n' "151.80.7.3 # elle eklendi" >> "$D"; quiet
mcheck "kalıcı pencere: tarihsiz tekil sayılır (2 yeni + 1 tarihsiz → blok banlanır)" "p24"
mk pw16; for x in 7.1 8.1 9.1; do single 151.80.$x sshd; done; for x in 10.1 11.1 12.1; do single 151.80.$x sshd "$OLDDT"; done; quiet
mcheck "kalıcı pencere: /16 uyarısı eski tekilleri saymaz (3 yeni + 3 eski, eşik 5 → uyarı yok)" "! grep -q '\"type\":\"warn16\"' '$R/var/lib/csf_autogroup/events.jsonl' 2>/dev/null"
# 1.16.25 (KARARLAR 6): kalıcı tekil sayan her hücrenin kendi dönemi (önce bütün hücreler RULE_B24_PERM_WIN'i sessizce kullanıyordu)
D45=$(LC_ALL=C date -d '-45 days' '+%a %b %d %H:%M:%S %Y')
mk pwall; kok_on && printf '%s\n' "RULE_B24_PERM_ON=0" "RULE_B24_ALL_ON=1" "RULE_B24_ALL_BAN=perm" "RULE_B24_ALL_WIN=60" >> "$R/app/config.env"; for x in 1 2 3; do single 151.80.7.$x sshd "$D45"; done; quiet
mcheck "dönem hücre başına: blok ALL yolu kendi dönemiyle (60 gün) 45 günlük 3 kalıcı tekili sayar, blok banlanır (blok PERM dönemi 30)" "p24"
mk pwall2; kok_on && printf '%s\n' "RULE_B24_PERM_ON=0" "RULE_B24_ALL_ON=1" "RULE_B24_ALL_BAN=perm" >> "$R/app/config.env"; for x in 1 2 3; do single 151.80.7.$x sshd "$D45"; done; quiet
mcheck "dönem hücre başına: blok ALL varsayılan 30 gün → 45 günlük tekiller sayılmaz" "! p24"
mk pwn16; kok_on && echo "RULE_N16_ALL_WIN=60" >> "$R/app/config.env"; for x in 7.1 8.1 9.1 10.1 11.1; do single 151.80.$x sshd "$D45"; done; quiet
mcheck "dönem hücre başına: ağ ALL yolu kendi dönemiyle 45 günlük tekilleri sayar (blok dönemi 30 iken), ağ uyarısı olur" "grep -q '\"type\":\"warn16\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mk pw16b; for x in 7.1 8.1 9.1 10.1 11.1; do single 151.80.$x sshd; done; quiet
mcheck "kalıcı pencere: aynı /16'da 5 yeni tekil → uyarı verilir (karşılaştırma)" "grep -q '\"type\":\"warn16\"' '$R/var/lib/csf_autogroup/events.jsonl'"
# izinli servis (services.allow, csf.allow'a Include) içinden ihlal: tek IP "izinli" satırı, aynı kayıttan birden çok IP grup satırı;
# menülerinde "İzinli servislerden hariç tut" (K7 aşağıda liste ↔ Geçmiş karşılaştırır: 1.15.83'e kadar liste yalnız IP'yi, Geçmiş
# kaydın bütün /24'ünü hariç tutuyordu)
mkl svcab
printf '%s\n' '151.80.7.0/24 # csf_autogroup: service googlebot' '151.80.8.0/24 # csf_autogroup: service googlebot' > "$R/etc/csf/csf_autogroup.services.allow"
printf 'Include %s\n' "$R/etc/csf/csf_autogroup.services.allow" >> "$A"
lfdb 3600 151.80.7.9; for x in 1 2 3 4; do single 151.80.8.$x sshd; done; quiet; quiet
mcheck "izinli servisten ihlal: tek IP 'izinli' satırı servis adıyla (services.allow (googlebot))" "rvrow 151.80.7.9 | grep -q '\"type\":\"allow_ban\".*services.allow (googlebot): 151.80.7.0/24'"
mcheck "izinli servisten ihlal: aynı kayıttan 4 IP grup satırı, blok banlanmaz" "rvrow 151.80.8.0/24 | grep -q '\"type\":\"allow_grp\".*\"n\":4' && ! grep -q '^151.80.8.0/24' '$D'"
# /16'dan geniş duyurulan aralık banı (1.15.88, /8–/23): izin denetimi aralığın bütün bloklarını sorar — /11'in ilk /16'sı 151.64, CC_IGNORE
# kapsamındaki blok 151.80.7 (FR). Önce yalnız ilk /16'nın blokları soruluyordu (izinli blok sorulmadan banlanırdı)
mk wpfx; printf 'CC_IGNORE = "FR"\nCC_LOOKUPS = "1"\n' >> "$R/etc/csf/csf.conf"; single 151.80.7.9 sshd
mcheck "geniş duyurulan aralık (/11): ilk /16 dışındaki bloğun CC_IGNORE kaydı da sorulur, ban durur" "run --action banpfx 151.64.0.0/11 2>&1 | grep -q 'CC_IGNORE' && ! grep -q '^151.64.0.0/11' '$D'"
# 1.15.134 (P0, CC_IGNORE / CC_ALLOW tek kaynak): otomatik blok banının izin denetimi lfd ve CSF ile AYNI veriden karar verir.
# CC_IGNORE = lfd'nin iplookup'ı (CSF'in coğrafi verisi; CC_LOOKUPS kapalıyken lfd CC_IGNORE'u kapatır), CC_ALLOW = CSF'in bölge
# dosyaları. Önce ikisi de Team Cymru'nun ilk IP için verdiği ülkeye bakıyordu (taklit DNS: 151.80 = FR).
mk ccoff; printf 'CC_IGNORE = "FR"\n' >> "$R/etc/csf/csf.conf"; for i in 1 2 3; do single 151.80.7.$i sshd; done; quiet
mcheck "CC_IGNORE · CC_LOOKUPS kapalıyken lfd gibi yok sayılır: blok banlanır" "grep -q '^151.80.7.0/24' '$D'"
mk ccdat; printf 'CC_IGNORE = "FR"\nCC_LOOKUPS = "1"\n' >> "$R/etc/csf/csf.conf"; mkdir -p "$R/var/lib/csf/Geo"; echo '151.80.7. DE AS3320' > "$R/var/lib/csf/Geo/ccmap"
for i in 1 2 3; do single 151.80.7.$i sshd; done; quiet
mcheck "CC_IGNORE · karar CSF'in verisinden (151.80.7 = DE), Team Cymru'dan (FR) değil: blok banlanır" "grep -q '^151.80.7.0/24' '$D'"
mk ccign; printf 'CC_IGNORE = "DE"\nCC_LOOKUPS = "1"\n' >> "$R/etc/csf/csf.conf"; mkdir -p "$R/var/lib/csf/Geo"; echo '151.80.7. DE AS3320' > "$R/var/lib/csf/Geo/ccmap"
for i in 1 2 3; do single 151.80.7.$i sshd; done; quiet
mcheck "CC_IGNORE · CSF'in verisi DE diyorsa (Cymru FR) blok banlanmaz, atlanma kaydı CC_IGNORE: DE" "! grep -q '^151.80.7.0/24' '$D' && grep -q 'CC_IGNORE: DE' '$R/var/lib/csf_autogroup/events.jsonl'"
mk ccalw; printf 'CC_ALLOW = "DE"\n' >> "$R/etc/csf/csf.conf"; echo 151.80.7.0/24 > "$R/var/lib/csf/zone/de.zone"
for i in 1 2 3; do single 151.80.7.$i sshd; done; quiet
mcheck "CC_ALLOW · CSF'in bölge dosyası (de.zone) bloğu kapsıyorsa blok banlanmaz (Cymru FR dese de)" "! grep -q '^151.80.7.0/24' '$D' && grep -q 'CC_ALLOW: DE' '$R/var/lib/csf_autogroup/events.jsonl'"
# 1.15.134 (P0, kısmi ban TCP / UDP): sağlayıcı banının bir kısmi banı kapsayıp kapsamadığı TCP portları TCP listesiyle, UDP portları
# UDP listesiyle karşılaştırılır (önce pb_load ikisini tek listede topluyordu: UDP 5000 TCP listesinde aranıp "kapsıyor" deniyordu)
pcudp() {   # CC_DENY_PORTS_UDP değeri → sağlayıcı AS16276 port listesiyle banlı (taklit ipset kümesi), 151.80.7.0/24 kısmi banlı (TCP 8080, UDP 5000)
    printf 'CC_DENY_PORTS = "AS16276"\nCC_DENY_PORTS_TCP = "80,443,8080,5000"\nCC_DENY_PORTS_UDP = "%s"\n' "$1" >> "$R/etc/csf/csf.conf"
    mkdir -p "$R/bin"; printf '#!/bin/bash\n[ "$1" = list ] || exit 1\n[ "$2" = -n ] && { [ "$3" = cc_as16276 ] && echo cc_as16276 && exit 0; exit 1; }\n[ "$2" = cc_as16276 ] || exit 1\nprintf "Name: cc_as16276\\nMembers:\\n151.80.0.0/16\\n"\n' > "$R/bin/ipset"; chmod +x "$R/bin/ipset"
    local mk="csf_autogroup: kısmi ban [svc=;ports=8080,5000/udp] - do not delete - $DT"
    printf '%s\n' "tcp|in|d=8080|s=151.80.7.0/24 # $mk" "udp|in|d=5000|s=151.80.7.0/24 # $mk" >> "$D"; }
# 1.15.134 (P0-7, sahip kaynağı; 1.18.12: sağlayıcı artık yerel ağ verisinden): sağlayıcı (ASN, ad) ağ verisinin dizinlerinden, ülke CSF'in
# iplookup'ından; duyurulan aralık sahip kaynağından (taklit Cymru).
# Taklit: Cymru (taklit DNS) 151.80 = AS16276 FR; CSF verisi 151.80.7 = AS3320 DE, 151.80.8 = AS16276 NL. Önce hepsi Cymru'dandı:
# ekrandaki sağlayıcı / ülke CSF'in ban kararında kullandığından farklı olabiliyordu (ölçüldü: 1.104 blokta ASN 22, ülke 637 farklı)
mk own1; printf 'CC_LOOKUPS = "1"\n' >> "$R/etc/csf/csf.conf"; mkdir -p "$R/var/lib/csf/Geo"
RISN="3320=DTAG Deutsche Telekom AG;16276=OVH;5000=Kayit Adi" riskur 16276 151.80.0.0/16 3320 151.80.7.0/24 5000 151.82.0.0/16
printf '151.80.7. DE\n151.80.8. NL\n151.80. FR\n' > "$R/var/lib/csf/Geo/ccmap"
printf '151.80.8|16276|FR|OVH - OVH SAS, FR|%s|151.80.0.0/16\n' "$(( NOW - 86400 ))" > "$R/var/lib/csf_autogroup/owners"   # 1.15.134 öncesi biçim (kaynaksız)
for i in 1 2; do single 151.80.7.$i sshd; done; quiet
mcheck "sahip kaynağı · tur yeni bloğun sağlayıcısını ağ verisinden (AS3320, kaynak local), ülkesini CSF verisinden (DE) yazar; duyurulan aralık Cymru'dan" "grep -q '^151.80.7|3320|DE|DTAG Deutsche Telekom AG|[0-9]*|151.80.0.0/16|local|csf\$' '$R/var/lib/csf_autogroup/owners'"
mcheck "sahip kaynağı · eski biçimdeki kaydın ülkesi turda CSF verisine geçer (NL); sağlayıcısı, zamanı ve duyurulan aralığı korunur" "grep -q '^151.80.8|16276|NL|OVH - OVH SAS, FR|$(( NOW - 86400 ))|151.80.0.0/16|cymru|csf\$' '$R/var/lib/csf_autogroup/owners'"
mcheck "sahip kaynağı · IP kartı aynı çözücüden: AS3320 (kaynak local), DE (kaynak csf), duyurulan aralık Cymru'dan" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"asname\":\"DTAG Deutsche Telekom AG\",\"pfx\":\"151.80.0.0/16\",\"cc\":\"DE\".*\"asrc\":\"local\",\"csrc\":\"csf\"'"
# 1.15.152: CSF verisinde bir alan boşken öteki alanlar kaymaz. Önce sekme ayraçlı okunuyordu (bash ardışık sekmeleri birleştirir):
# sağlayıcısı bilinmeyen IP'de ülke ASN yerine geçiyordu (canlı kopyada IP kartı "Sağlayıcı ASUS"), ülkesi olmayan IP'de ad ülke yerine
printf '151.81. US\n' >> "$R/var/lib/csf/Geo/ccmap"
mcheck "sahip kaynağı · ASN'si bulunmayan IP'de ülke ASN yerine geçmez; ülkesi bulunmayan IP'de ad ülke yerine geçmez" "! run --lookup 151.81.1.5 --json 2>/dev/null | grep -q '\"asn\":\"US\"' && run --lookup 151.82.1.5 --json 2>/dev/null | grep -q '\"asname\":\"Kayit Adi\"' && ! run --lookup 151.82.1.5 --json 2>/dev/null | grep -q '\"cc\":\"Kayit'"
pcg() { run --status --json 2>/dev/null | grep -oE '\{"cidr":"151\.80\.7\.0/24","since":\{[^}]*\},[^}]*\}'; }   # kısmi banın grup nesnesi
mk pcudp; pcudp ""
mcheck "kısmi ban UDP 5000 kapatıyor, sağlayıcı yalnız TCP'de: kapsamıyor (pcov yok), ports TCP, uports UDP ayrı" "pcg | grep -q '\"ports\":\"8080\",\"uports\":\"5000\"' && ! pcg | grep -q pcov"
mk pcudp2; pcudp "5000"
mcheck "aynı kısmi ban, sağlayıcı UDP 5000'i de kapatıyor: kapsıyor (pcov AS16276)" "pcg | grep -q '\"pcov\":\"AS16276\"'"
mk wpfx2
mcheck "geniş duyurulan aralık (/12) banlanır: csf.deny'de tek satır, eklentinin yorumuyla" "quiet --action banpfx 151.80.0.0/12; grep -q '^151.80.0.0/12 # csf_autogroup:' '$D'"
mcheck "duyurulan aralık eylemi /16 almaz (ağ banı ban16)" "! run --action banpfx 151.80.0.0/16 >/dev/null 2>&1 && ! grep -q '^151.80.0.0/16' '$D'"
# ── Kapsama defteri + tek karar (1.15.94) ──
# Defter (covers): tur her kapsamayı ilk gördüğü anla yazar; karar tekil başına tek yerde (cov_decide): kapsamadan önce banlanan sessiz,
# kapsamanın kapatmadığı servise gelen eşiğe sayılır, kapattığı servise sonradan gelen "ban altında ihlal" olayı (under_ban).
# cvback: defterdeki başlangıçları geriye alır (kapsama "N saniyedir yürürlükte"); tekiller o anın tarihiyle (pdt now) yazılır.
CVF() { echo "$R/var/lib/csf_autogroup/covers"; }
cvback() { sed -i -E "s/\|[0-9]+\$/|$(( $(date +%s) - $1 ))/" "$(CVF)"; }
uev() { grep -c '"type":"under_ban"' "$(EVF)" 2>/dev/null; }
ccfr() { printf '%s\n' 'CC_DENY = "FR"' >> "$R/etc/csf/csf.conf"; }
s5() { local x dn; dn=$(pdt now); for x in 7.1 7.2 8.1 8.2 9.1; do single 151.80.$x sshd "$dn"; done; }
mk cvled; ccfr; printf '%s\n' "151.80.50.0/24 # Manually denied - $DT" >> "$D"
quiet --action ban24 151.80.7 --mode svc --svc web; quiet; cp "$(CVF)" "$W/cvled.1" 2>/dev/null; quiet
mcheck "kapsama defteri: tur her kapsamayı (tam aralık, kısmi, ülke) başlangıcıyla yazar; ikinci tur başlangıcı değiştirmez" "grep -qE '^ban:151\.80\.50\.0/24\|[0-9]+\$' \"\$(CVF)\" && grep -qE '^cc:FR\|all\|\|\|[0-9]+\$' \"\$(CVF)\" && grep -qE '^part:151\.80\.7\.0/24\|,80,443,\|,443,\|[0-9]+\$' \"\$(CVF)\" && cmp -s \"\$(CVF)\" '$W/cvled.1'"
sed -i '/^CC_DENY = /d' "$R/etc/csf/csf.conf"; quiet
mcheck "kapsama defteri: kalkan kapsamanın satırı silinir, kalanlar durur" "! grep -q '^cc:FR' \"\$(CVF)\" && grep -q '^ban:151.80.50.0/24|' \"\$(CVF)\""
mk cvdry; ccfr; quiet --dry-run
mcheck "kapsama defteri: deneme turu yazmaz; gerçek tur yazar" "[ ! -e \"\$(CVF)\" ] && { quiet; [ -s \"\$(CVF)\" ]; }"
mk cvund; ccfr; quiet; cvback 172800; s5; quiet; quiet
mcheck "ban altında ihlal: ülke banı 2 gündür yürürlükteyken banlanan 5 tekil → ağ uyarısı yok, tek olay (ülke FR, 5 IP); ikinci tur yinelemez" "! grep -q '\"type\":\"warn16\"' \"\$(EVF)\" && [ \"\$(uev)\" = 1 ] && grep -q '\"type\":\"under_ban\",\"ck\":\"cc\",\"cn\":\"FR\".*\"n\":5,' \"\$(EVF)\""
single 151.80.10.1 sshd "$(pdt now)"; quiet
mcheck "ban altında ihlal: aynı gün yeni IP gelse de kapsama başına günde bir olay" "[ \"\$(uev)\" = 1 ]"
sed -i "s/^$(date +%F)\t/$(date -d yesterday +%F)\t/" "$R/var/lib/csf_autogroup/under.seen"; quiet; quiet
mcheck "ban altında ihlal: ertesi gün yalnız yeni IP bildirilir (1 IP), sonra yinelenmez" "[ \"\$(uev)\" = 2 ] && grep '\"type\":\"under_ban\"' \"\$(EVF)\" | tail -n 1 | grep -q '\"n\":1,.*\"ips\":\[{\"ip\":\"151.80.10.1\"'"
# Kontrol edilecekler satırı: geniş kapsamada (ülke banı) IP başına bir satır, olayla aynı alanlar (ck, cn, cm) + since, last
mcheck "ban altında ihlal satırı: ülke banında IP başına satır (6 IP → 6 satır), kapatan ban alanlarıyla" "[ \$(run --status --json 2>/dev/null | grep -o '\"type\":\"under_ban\",\"cidr\":\"151\.80\.[0-9.]*\",\"ck\":\"cc\",\"cn\":\"FR\",\"cm\":\"all\"' | wc -l) = 6 ] && rvrow 151.80.10.1 | grep -q '\"since\":[0-9]*,\"n\":1,\"last\":[0-9]*,\"csfr\":0,.*\"ips\":\[{\"ip\":\"151.80.10.1\".*\"svc\":\"ssh\"'"
mk cvfirst; ccfr; s5; quiet
mcheck "ilk kurulum: zaten duran kapsamanın başlangıcı ilk turun anı — önceki tekiller 'önce' (olay yok, uyarı yok), defter yazıldı" "[ \"\$(uev)\" = 0 ] && ! grep -q '\"type\":\"warn16\"' \"\$(EVF)\" && grep -q '^cc:FR|' \"\$(CVF)\""
mk cvpay; ccfr; quiet; cvback 1800; s5; quiet
mcheck "sayım payı: kapsama 30 dk önce başladı, lfd penceresi 3600 sn (varsayılan) → banlar 'önce' (olay yok, uyarı yok)" "[ \"\$(uev)\" = 0 ] && ! grep -q '\"type\":\"warn16\"' \"\$(EVF)\" && [ -s \"\$(CVF)\" ]"
mk cvpay2; ccfr; printf '%s\n' 'LF_INTERVAL = "600"' >> "$R/etc/csf/csf.conf"; quiet; cvback 1800; s5; quiet
mcheck "sayım payı: LF_INTERVAL 600 iken aynı banlar pencerenin dışında → ban altında ihlal" "[ \"\$(uev)\" = 1 ]"
# geniş kapsamada karar tekil başına: önce "IP'lerin hepsi kapalıysa" bütün uyarı atlanıyor, biri açıksa hepsi sayılıyordu
s8() { local x dn; dn=$(pdt now); for x in 7.1 8.1 9.1; do single 151.80.$x mod_security "$dn"; done; for x in 10.1 11.1 12.1 13.1 14.1; do single 151.80.$x sshd "$dn"; done; }
mk cvmix; printf '%s\n' 'CC_DENY_PORTS = "FR"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' >> "$R/etc/csf/csf.conf"; quiet; cvback 172800; s8; quiet
mcheck "tekil başına karar: web'i kapatan ülke port banı altında 3 web + 5 SSH tekili → ağ uyarısı yalnız 5 SSH ile, 3 web ban altında ihlal" "grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\",\"n\":5,' \"\$(EVF)\" && grep -q '\"type\":\"under_ban\",\"ck\":\"cc\",\"cn\":\"FR\".*\"n\":3,' \"\$(EVF)\""
pline() { printf '%s\n' "tcp|in|d=80,443|s=$1 # csf_autogroup: elle kısmi ban (root) [svc=web] - do not delete - $(pdt "$2")" "udp|in|d=443|s=$1 # csf_autogroup: elle kısmi ban (root) [svc=web] - do not delete - $(pdt "$2")" >> "$D"; }
mk cvpart; pline 151.80.0.0/16 '-2 days'; s8; quiet
mcheck "kısmi ban: kapalı servise (web) bandan sonra gelen 3 tekil ban altında ihlal, açık servise (SSH) gelen 5 tekil ağ uyarısı" "grep -q '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\",\"n\":5,' \"\$(EVF)\" && grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.0.0/16\",\"ck\":\"part\".*\"n\":3,' \"\$(EVF)\""
mcheck "satır = adres: şüpheli ağ satırı varken açık servis de ikinci satır açmaz, o satıra eklenir (po: web kapalı, SSH 5); önce hiç görünmüyordu" "rvrow 151.80.0.0/16 | grep -q '\"type\":\"warn16\".*\"po\":{\"svc\":\"web\",\"extra\":\"\",\"since\":{\"ssh\":5},\"n\":5,'"
mcheck "ban altında ihlal satırı: aralığın başka satırı (şüpheli ağ) varken ikinci satır açılmaz, kayıt o satıra eklenir (ub: kısmi ban, 3 IP)" "rvrow 151.80.0.0/16 | grep -q '\"type\":\"warn16\".*\"ub\":{\"ck\":\"part\",\"cn\":\"151.80.0.0/16\",\"cm\":\"ports\",\"tcp\":\"80,443\",\"udp\":\"443\",\"since\":[0-9]*,\"n\":3,.*\"ips\":\[{\"ip\":\"151.80.7.1\"' && [ \$(run --status --json 2>/dev/null | grep -o '\"review\":\[.*\],\"ignored\"' | grep -o '\"cidr\":\"151.80.0.0/16\"' | wc -l) = 1 ]"
mk cvp24; for x in 1 2 3; do single 151.80.7.$x sshd "$(pdt '-2 days')"; done; pline 151.80.7.0/24 '-1 day'; quiet
mcheck "kısmi bandan önceki tekiller blok eşiğine sayılmaz (servisleri açık kalsa da): blok tam banlanmaz" "! grep -q '^151.80.7.0/24' '$D'"
mcheck "IP kartı: blok sayacı eşiğe sayılan tekili de verir (3 tekil, sayılan 0; önce yalnız '3/3 · banlı değil' görünüyordu)" "run --lookup 151.80.7.1 --json 2>/dev/null | grep -q '\"blk\":{\"s\":3,[^}]*\"e\":0[,}]'"
for x in 4 5 6; do single 151.80.7.$x sshd "$(pdt now)"; done; quiet
mcheck "kısmi bandan sonra açık servise gelen 3 tekil blok eşiğini doldurur: blok banlanır" "grep -q '^151.80.7.0/24' '$D'"
mk cvban; printf '%s\n' "151.80.7.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"; quiet; cvback 172800
grep '"type":"run"' "$(EVF)" | tail -n 1 | sed -E "s/\"t\":[0-9]+/\"t\":$(date +%s)/; s/\"csfr\":[0-9]+/\"csfr\":1/" >> "$(EVF)"      # o an csf -r çalıştıran bir tur kaydı
single 151.80.7.9 sshd "$(pdt now)"; quiet
mcheck "ban altında ihlal: tam aralık banının içinde sonradan banlanan tekil → olay (aralık banı); ban anında csf -r çalıştıysa sayısı yazılır" "grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.7.0/24\",\"ck\":\"ban\".*\"n\":1,\"csfr\":1,' \"\$(EVF)\""
mcheck "ban altında ihlal satırı: aralık banında aralık başına tek satır, csf -r sayısıyla; IP kartı aynı satırı bulur (ips)" "rvrow 151.80.7.0/24 | grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.7.0/24\",\"ck\":\"ban\".*\"n\":1,.*\"csfr\":1,.*\"ips\":\[{\"ip\":\"151.80.7.9\"'"
mk cvtmp; printf '%s\n' "$(( NOW - 3 * 86400 ))|151.80.7.0/24||inout|864000|csf_autogroup: temp block 151.80.7.0/24" >> "$T"; quiet; cvback 172800
printf '%s|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9\n' "$(date +%s)" >> "$T"; quiet
mcheck "ban altında ihlal: geçici aralık banının içinde sonradan geçici banlanan tekil → olay (geçici aralık banı), csf -r yok (0)" "grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.7.0/24\",\"ck\":\"temp\".*\"n\":1,\"csfr\":0,' \"\$(EVF)\""
# satır pencere boyunca kalır (1.16.61; canlıda 20.38.175.95: lfd'nin geçici banı bitince satır düşüyordu, panel "7 gün sonra düşer" diyordu):
# tam aralık banının içinde lfd'nin geçici banı, sonra o geçici ban biter; karar ban geçmişindeki kayıttan
mk ubexp; printf '%s\n' "151.80.7.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"; quiet; cvback 172800
printf '%s|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9\n' "$(date +%s)" >> "$T"; quiet
sed -i '/|151\.80\.7\.9||/d' "$T"; quiet
mcheck "ban altında ihlal satırı: tekilin geçici banı bittikten sonra da listede (REVIEW_DAYS penceresi, ban geçmişinden)" "! grep -q '|151\.80\.7\.9||' '$T' && rvrow 151.80.7.0/24 | grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.7.0/24\".*\"ips\":\[{\"ip\":\"151.80.7.9\"'"
mcheck "ban altında ihlal: biten geçici ban için ikinci olay yazılmaz (olay yalnız ban anında)" "[ \"\$(uev)\" = 1 ]"
# Sebep: CSF yeniden yüklenmesi. CSF her yüklemede csfpost.sh'ı çalıştırır; ban koruması / kiralık liste aracının --apply'ı zamanı
# csfpost.times'a yazar (dışarıdan yapılan csf -r / csf -ra da). Banın lfd sayım penceresindeki (LF_INTERVAL) yükleme söylenir.
CR4=$(( $(date +%s) - 240 ))
mk cvcsfp; printf '%s\n' "151.80.7.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"; quiet; cvback 172800
echo "$CR4" > "$R/var/lib/csf_autogroup/csfpost.times"; single 151.80.7.9 sshd "$(pdt now)"; quiet
mcheck "ban altında ihlal sebebi: dışarıdan yapılan CSF yüklemesi (csfpost.times, 4 dk önce) olayda zamanı ve sayım penceresiyle; Kontrol satırında da" "grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.7.0/24\".*\"csfr\":1,\"cr_t\":$CR4,\"cr_iv\":60,' \"\$(EVF)\" && rvrow 151.80.7.0/24 | grep -q '\"csfr\":1,\"cr_t\":$CR4,\"cr_iv\":60,'"
mk cvcsfp2; printf '%s\n' "151.80.7.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"; quiet; cvback 172800
echo "$(( $(date +%s) - 7200 ))" > "$R/var/lib/csf_autogroup/csfpost.times"; single 151.80.7.9 sshd "$(pdt now)"; quiet
mcheck "ban altında ihlal sebebi: sayım penceresinden (LF_INTERVAL 3600) eski yükleme sebep sayılmaz (csfr 0)" "grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.7.0/24\".*\"csfr\":0,\"cr_t\":0,' \"\$(EVF)\""
# Sebep: CDN arkasındaki site. Banın sebebi olan ModSecurity satırının sitesi cdn_sites'ta → ban o istekleri kesemez
cvcdn() {
    printf '%s\n' 'CC_DENY_PORTS = "FR"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' "MODSEC_LOG = \"$R/error_log\"" >> "$R/etc/csf/csf.conf"
    printf '%s\n' "#t|$(date +%s)" 'site-c.example|www.site-c.example|192.0.2.80|Cloudflare' > "$R/var/lib/csf_autogroup/cdn_sites"
    quiet; cvback 172800
    printf '%s\n' "[$DTA] [error] [client 151.80.7.1] ModSecurity: Access denied with code 403 (phase 2). Pattern match \"x\" at ARGS. [file \"/etc/x.conf\"] [line \"1\"] [id \"1302\"] [msg \"WP LOGIN\"] [hostname \"www.site-c.example\"] [uri \"/wp-login.php\"] [unique_id \"a\"]" >> "$R/error_log"
    single 151.80.7.1 mod_security "$(pdt now)"; single 151.80.8.1 mod_security "$(pdt now)"; quiet
}
mk cvcdn; cvcdn
mcheck "ban altında ihlal sebebi: hedeflenen site CDN arkasında (cdn_sites) → olayda kaç IP ve site; CDN'siz IP sayılmaz" "grep -q '\"type\":\"under_ban\",\"ck\":\"cc\".*\"n\":2,.*\"cdn\":1,\"cdn_s\":\"www.site-c.example (Cloudflare)\"' \"\$(EVF)\""
mcheck "ban altında ihlal satırı: aynı CDN sebebi Kontrol edilecekler satırında (IP başına)" "rvrow 151.80.7.1 | grep -q '\"cdn\":1,\"cdn_s\":\"www.site-c.example (Cloudflare)\"' && rvrow 151.80.8.1 | grep -q '\"cdn\":0,'"
mkm cvcdnm 1; cvcdn
# 1.19.27 (H52): CDN arkasındaki site artık karar değil; iki IP'nin isteğini kimin getirdiği ölçülemedi (yalnız LiteSpeed'in portsuz ModSecurity
# satırı var, WebShield günlüğü yok) → bildirilir, satırda bakılan kaynaklar
mcheck "ban altında ihlal maili: CDN sebebi satırı gerçeğe göre (site CDN arkasında ama istek ölçülemedi) ve ölçülemeyen IP'ler bakılan kaynaklarla" "mtext | grep -q '1 IP: hedeflediği site CDN arkasında (www.site-c.example (Cloudflare)), ama isteği CDN getirmedi ya da kimin getirdiği ölçülemedi' && mtext | grep -qF 'İsteği kimin getirdiği ölçülemedi: 151.80.7.1, 151.80.8.1 (bakılan: $R/error_log, $R/ws.log (okunamadı))'"
mkm cvcsfm 1; printf '%s\n' "151.80.7.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"; quiet; cvback 172800
echo "$CR4" > "$R/var/lib/csf_autogroup/csfpost.times"; single 151.80.7.9 sshd "$(pdt now)"; quiet
mcheck "ban altında ihlal maili: CSF yeniden yüklenme sebebi saatiyle" "mtext | grep -q \"1 IP: banından önceki 60 dk içinde CSF yeniden yüklendi (en son \$(date -d @$CR4 '+%d.%m %H:%M'))\""
# CDN ARKASINDAN GELEN (H51, 1.19.26): kaydın BÜTÜN yeni IP'leri CDN arkasındaki siteyi hedeflemiş ve hiçbiri CSF yüklenirken banlanmamış →
# sızıntı değil: olay (Geçmiş, tür yine under_ban) ve Kontrol satırı kalır, e-posta / Slack bölümüne girmez, haftalık özetin sayısına girmez.
# Karışık kayıt (cvcdnm: 2 IP'nin biri CDN'li) eskisi gibi bildirilir. Karışık tur: CDN'li kayıt düşer, öteki kayıt bildirilir (konu sayısı 1)
# 1.19.27 (H52): "CDN arkasından gelen" artık ÖLÇÜLÜR — isteği bir aracının getirdiği günlükte görülmeli (via_of). Satırlar GERÇEK örneklerden
# (via-ornek.txt; vl adresi ve zamanı değiştirir): LiteSpeed satırında bağlanan 127.0.0.1 (WebShield), WebShield PEER 65.109.39.175 (aracı)
VO="$H/via-ornek.txt"
vl() {   # ETİKET İSTEMCİ [BAĞLANAN] → via-ornek.txt'teki gerçek satır, şimdiki zamanla; istemci / bağlanan adres verilenle
    # Apache satırının zamanı da O ANIN tarihi (H67, 1.19.28): koşunun başında sabitlenen $DTA, ~70 dk süren tam koşunun sonundaki kökte banın
    # sayım penceresinin (LF_INTERVAL + 2 dk; via_of) dışına düşer (v6cdnc'de görüldü)
    LC_ALL=C awk -F'\t' -v tg="$1" -v c="$2" -v p="${3:-}" -v ls="$(date '+%F %T.000000')" -v ws="$(LC_ALL=C date '+%d/%b/%Y:%H:%M:%S %z')" -v ap="$(LC_ALL=C date '+%a %b %d %H:%M:%S.000000 %Y')" '
        function rep(s, a, b,   i, o) { if (a == "" || b == "") return s; o = ""; while ((i = index(s, a)) > 0) { o = o substr(s, 1, i - 1) b; s = substr(s, i + length(a)) } return o s }
        $1 == tg { s = $4; s = rep(s, $2, c); s = rep(s, $3, p)
            sub(/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]\.[0-9]+/, ls, s)
            sub(/\[[0-9][0-9]\/[A-Z][a-z][a-z]\/[0-9]+:[0-9:]+ [-+][0-9]+\]/, "[" ws "]", s)
            sub(/^\[[A-Z][a-z][a-z] [A-Z][a-z][a-z] [0-9]+ [0-9:.]+ [0-9]+\]/, "[" ap "]", s)
            print s; exit }' "$VO"
}
cvcdn1() {      # cvcdn'in tek IP'lisi: yalnız CDN arkasındaki siteyi hedefleyen 151.80.7.1, isteği QUIC.cloud benzeri aracı getirdi (ölçülen)
    printf '%s\n' 'CC_DENY_PORTS = "FR"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' "MODSEC_LOG = \"$R/error_log\"" >> "$R/etc/csf/csf.conf"
    printf '%s\n' "#t|$(date +%s)" 'site-c.example|www.site-c.example|192.0.2.80|Cloudflare' > "$R/var/lib/csf_autogroup/cdn_sites"
    # aracı izinli servis listesinde (1.19.28, H66: izin listesinde olmayan aracı tanınmaz, kayıt bildirilir)
    printf '%s\n' '65.109.39.0/24 # csf_autogroup: service quiccloud' > "$R/etc/csf/csf_autogroup.services.allow"; printf 'Include %s\n' "$R/etc/csf/csf_autogroup.services.allow" >> "$A"
    [ -n "${1:-}" ] && printf '%s\n' "151.80.50.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"    # karışık tur: ayrıca tam aralık banı
    quiet; cvback 172800
    printf '%s\n' "[$DTA] [error] [client 151.80.7.1] ModSecurity: Access denied with code 403 (phase 2). Pattern match \"x\" at ARGS. [file \"/etc/x.conf\"] [line \"1\"] [id \"1302\"] [msg \"WP LOGIN\"] [hostname \"www.site-c.example\"] [uri \"/wp-login.php\"] [unique_id \"a\"]" >> "$R/error_log"
    vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"
    single 151.80.7.1 mod_security "$(pdt now)"; [ -n "${1:-}" ] && single 151.80.50.9 sshd "$(pdt now)"; quiet
}
mkm ubcdn 1; kok_on && { cvcdn1; run --digest > "$W/out/ubcdn.dg" 2>&1; }
mcheck "CDN arkasından gelen: olay Geçmiş'e yazılır (under_ban, n 1, csfr 0, cdn 1), Kontrol satırı kurulur" "grep -q '\"type\":\"under_ban\",\"ck\":\"cc\".*\"n\":1,\"csfr\":0,.*\"cdn\":1,' \"\$(EVF)\" && rvrow 151.80.7.1 | grep -q '\"type\":\"under_ban\".*\"cdn\":1,'"
mcheck "CDN arkasından gelen: ban altında ihlal e-postası yok, günlükte 'bildirilmez'; haftalık özetin sayısı 0" "! amtext | grep -q 'ihlal edilen servisi kapatırken' && grep -q 'CDN arkasından gelen (Geçmiş.e yazıldı, bildirilmez)' '$R/autogroup.log' && grep -q '· 0 ban altında ihlal kaydı' '$W/out/ubcdn.dg'"
mkm ubcdnk 1; kok_on && cvcdn1 karisik
mcheck "karışık tur: CDN'li kayıt bildirilmez, tam aralık banının kaydı bildirilir (konu 1, aralık 151.80.50.0/24 var, CDN satırı yok); iki olay da yazılır" "[ \"\$(uev)\" = 2 ] && amtext | grep -q '151.80.50.0/24' && ! amtext | grep -q 'hedeflediği site CDN arkasında' && ! amtext | grep -q 'www.site-c.example'"
# haftalık özetin sayısı (M_DG_RV üçüncü sayı) bildirimle aynı kuralla (AWK_UBC ubcdn = ub_cdn): CDN'li kayıt sayılmaz, csf -r sebebi de olan sayılır
mk ubdg; EV="$R/var/lib/csf_autogroup/events.jsonl"
printf '{"t":%s,"type":"under_ban","cidr":"","ck":"cc","cn":"FR","cm":"ports","since":1,"n":1,"csfr":0,"cr_t":0,"cr_iv":60,"cdn":1,"cdn_s":"www.x.example (Cloudflare)","total":1,"ips":[{"ip":"151.80.7.1","n":3}]}\n' $(( NOW - 30 )) >> "$EV"
printf '{"t":%s,"type":"under_ban","cidr":"151.80.50.0/24","ck":"ban","cn":"151.80.50.0/24","cm":"all","since":1,"n":1,"csfr":0,"cr_t":0,"cr_iv":60,"cdn":0,"cdn_s":"","total":1,"ips":[{"ip":"151.80.50.9"}]}\n' $(( NOW - 20 )) >> "$EV"
printf '{"t":%s,"type":"under_ban","cidr":"151.80.60.0/24","ck":"ban","cn":"151.80.60.0/24","cm":"all","since":1,"n":1,"csfr":1,"cr_t":1,"cr_iv":60,"cdn":1,"cdn_s":"www.x.example (Cloudflare)","total":1,"ips":[{"ip":"151.80.60.9"}]}\n' $(( NOW - 10 )) >> "$EV"
kok_on && run --digest > "$W/out/ubdg.txt" 2>&1
mcheck "haftalık özet: ban altında ihlal sayısı CDN arkasından gelen kaydı saymaz (3 kayıt → 2; csf -r sebebi de olan sayılır)" "grep -q '· 2 ban altında ihlal kaydı' '$W/out/ubdg.txt'"
# CSF blok listesi (csf.blocklists; 1.15.113). Biçim WSL gerçek CSF 16.33'ten (2026-11-23): satır "AD|süre|en çok|adres", lfd listeyi
# $CSF_VAR/csf.block.AD'ye satır başına IP / CIDR yazar; satır kaldırılınca dosya kalır. Önce eklenti listeyi hiç bilmiyordu: IP kartı
# listedeki adres için "banlı değil" diyordu, sonradan gelen lfd banı eşiğe sayılıyordu.
bkl() {   # etkin SPAMDROP (151.80.7.0/24) + yorum satırı olmuş ESKI listesinin diskte kalan dosyası (151.80.9.0/24)
    printf '%s\n' '# Spamhaus DROP' 'SPAMDROP|86400|0|http://www.spamhaus.org/drop/drop.txt' '#ESKI|86400|0|http://example.invalid/x.txt' > "$R/etc/csf/csf.blocklists"
    printf '%s\n' 151.80.7.0/24 > "$R/var/lib/csf/csf.block.SPAMDROP"; printf '%s\n' 151.80.9.0/24 > "$R/var/lib/csf/csf.block.ESKI"
}
mk cvbkl; bkl; quiet
mcheck "blok listesi: IP kartı kapsayan banlarda CSF blok listesini adıyla verir; kapatılmış listenin diskte kalan dosyası sayılmaz" "run --lookup 151.80.7.5 --json 2>/dev/null | grep -q '{\"kind\":\"bkl\",\"what\":\"SPAMDROP\"}' && ! run --lookup 151.80.9.5 --json 2>/dev/null | grep -q '\"kind\":\"bkl\"'"
mcheck "blok listesi: düz metin IP kartında satırı (kapalı: her şey)" "run --lookup 151.80.7.5 2>/dev/null | grep -q 'Blok listesi  *SPAMDROP · her şey'"
mcheck "blok listesi: kapsama defterine girer (bk:SPAMDROP, her şey)" "grep -q '^bk:SPAMDROP|all|||[0-9]*\$' \"\$(CVF)\""
mcheck "blok listesi: aralık kartı / ban penceresi (--inside) aralığın tamamı listedeyse adını verir; listeden geniş aralıkta vermez" "run --inside 151.80.7.0/24 --json 2>/dev/null | grep -q '\"bkl\":\"SPAMDROP\"' && run --inside 151.80.0.0/16 --json 2>/dev/null | grep -q '\"bkl\":\"\"'"
run --inside 151.80.7.0/24 --json > "$W/out/bkl-inside.json" 2>/dev/null   # panel denetimi (kapsama-ad.js) bu gerçek çıktıyı çizer
cvback 172800; single 151.80.7.9 sshd "$(pdt now)"; quiet
mcheck "blok listesi: listedeki IP'ye sonradan gelen lfd banı ban altında ihlal (eşiğe sayılmaz), adıyla" "grep -q '\"type\":\"under_ban\",\"ck\":\"bk\",\"cn\":\"SPAMDROP\",\"cm\":\"all\".*\"ips\":\[{\"ip\":\"151.80.7.9\"' \"\$(EVF)\""
# kaynak ayrıntısı: olay kaydında IP'si duran (ban altında ihlal olayı) ama tekil banı kalkmış adres → şu anki durumu blok listesi
sed -i '/^151\.80\.7\.9 /d' "$D"
riskur 16276 151.80.0.0/16   # src_rng: ağ verisinin duyurulan aralık dizini
mcheck "blok listesi: kaynak ayrıntısında (--src-ips) tekil banı kalkmış, listedeki IP'nin şu anki durumu blok listesi" "run --src-ips AS16276 --json 2>/dev/null | grep -q '\[\"151.80.7.9\",[^]]*{\"e\":\"ban\",\"k\":\[[^]]*\"t\":\"bk\",\"a\":\"SPAMDROP\"'"
mkm cvbklm 1; bkl; quiet; cvback 172800; single 151.80.7.9 sshd "$(pdt now)"; quiet
mcheck "blok listesi: ban altında ihlal maili kapsamanın adıyla (panelle aynı)" "mtext | grep -q 'blok listesi SPAMDROP · her şey kapalı'"
# blok listesi aç / kapat (1.15.117; standart: yalnız panel işlemiyle, kapatma yalnız eklentinin açtığına). Açma / kapama biçimi WSL gerçek
# CSF 16.33'te ölçüldü (satır başındaki "#", csf -ra); burada taklit csf çağrıyı kaydeder
mk cvbklo; bkl; quiet
mcheck "blok listesi kartı: bütün listeler (açık / kapalı), açıklama CSF'in yorumundan, yüklü satır; elle açılmış liste eklentinin değil" "run --config get --json 2>/dev/null | grep -q '\"bkl\":\[{\"n\":\"SPAMDROP\",\"on\":true,\"iv\":86400,\"mx\":0,\"url\":\"http://www.spamhaus.org/drop/drop.txt\",\"d\":\"Spamhaus DROP\",\"det\":\"\",\"c\":1,\"t\":[1-9][0-9]*,\"lm\":\"\",\"pt\":[0-9]*,\"ph\":[0-9]*,\"pc\":[0-9]*,\"pp\":[0-9]*,\"p6\":[0-9]*,\"mine\":false,\"pe\":\"\"},{\"n\":\"ESKI\",\"on\":false,[^]]*\"c\":0,\"t\":0,\"lm\":\"\",\"pt\":[0-9]*,\"ph\":[0-9]*,\"pc\":[0-9]*,\"pp\":[0-9]*,\"p6\":[0-9]*,\"mine\":false,\"pe\":\"\"}\],\"bkl_ipset\":\"[0-9]*\",\"bkl_file\":true'"
mcheck "blok listesi: elle açılmış listeyi eklenti kapatmaz (dosya ve CSF'e dokunulmaz)" "run --config blocklist SPAMDROP off --json 2>/dev/null | grep -q '\"ok\":false,\"code\":2' && grep -q '^SPAMDROP|' '$R/etc/csf/csf.blocklists' && ! grep -q 'csf -ra' '$R/csf_calls.log'"
mcheck "blok listesi: aç → satır başındaki # kalkar, eklentinin listesine girer, csf -ra, Geçmiş'e 0 → 1" "run --config blocklist ESKI on --json 2>/dev/null | grep -q '\"ok\":true' && grep -q '^ESKI|86400|0|' '$R/etc/csf/csf.blocklists' && grep -qx ESKI '$R/var/lib/csf_autogroup/bkl.mine' && grep -q 'csf -ra' '$R/csf_calls.log' && grep -q '\"key\":\"CSF_BLOCKLIST:ESKI\",\"from\":\"0\",\"to\":\"1\"' \"\$(EVF)\""
mcheck "blok listesi: eklentinin açtığı kapatılır (# geri gelir, listeden çıkar, Geçmiş'e 1 → 0); ikinci kapatma değişiklik yok" "run --config blocklist ESKI off --json 2>/dev/null | grep -q '\"ok\":true' && grep -q '^#ESKI|' '$R/etc/csf/csf.blocklists' && ! grep -qx ESKI '$R/var/lib/csf_autogroup/bkl.mine' && grep -q '\"key\":\"CSF_BLOCKLIST:ESKI\",\"from\":\"1\",\"to\":\"0\"' \"\$(EVF)\" && run --config blocklist ESKI off --json 2>/dev/null | grep -q '\"ok\":true,\"code\":0'"
mcheck "blok listesi: olmayan liste ve bozuk ad reddedilir, dosya değişmez" "cp '$R/etc/csf/csf.blocklists' '$W/out/bk0'; run --config blocklist YOK on --json 2>/dev/null | grep -q '\"code\":2' && run --config blocklist 'X;id' on --json 2>/dev/null | grep -q '\"code\":2' && cmp -s '$W/out/bk0' '$R/etc/csf/csf.blocklists'"
# blok listesi yoklaması (1.15.123, kullanıcı: "hangi liste gerçekten var kontrol etmedin mi"): kapalı listenin kaynağı indirilip ölçülür
# (adres sayısı, HTTP kodu, özel aralık), açık listede CSF'in dosyası; günde bir; ayrıntı penceresi bk:AD ile ihlal eden IP'leri verir
mk cvbkp
if kok_on && command -v python3 >/dev/null 2>&1; then
    LD="$R/listeler"; mkdir -p "$LD" "$R/app/tools"; : > "$R/ls.hits"; cp "$REPO/tools/fetch-lib.sh" "$REPO/tools/args-lib.sh" "$R/app/tools/"   # yoklama fetch_to ile indirir (1.18.13)
    printf '%s\n' '; Spamhaus DROP List' '151.80.8.0/24 ; SBL1' '203.0.113.0/25 ; SBL2' '; EOF' > "$LD/drop.txt"
    printf '%s\n' '; This list has been merged into https://www.spamhaus.org/drop/drop.txt' '; EOF' > "$LD/bos.txt"
    printf '%s\n' '# bogons' '10.0.0.0/8' '127.0.0.0/8' '198.18.0.0/15' > "$LD/ozel.txt"
    printf '%s\n' '; Spamhaus DROPv6 List' '2001:db8::/32 ; SBL3' '2001:db8:1::/48 ; SBL4' '; EOF' > "$LD/v6.txt"
    python3 "$H/liste-sunucu.py" "$R/ls.port" "$R/ls.hits" "$LD" & LSP=$!
    for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$R/ls.port" ] && break; sleep 0.3; done
    U="http://127.0.0.1:$(cat "$R/ls.port" 2>/dev/null)"
    printf '%s\n' 'SPAMDROP|86400|0|http://www.spamhaus.org/drop/drop.txt' "#DROPT|86400|0|$U/drop.txt" "#BOS|86400|0|$U/bos.txt" \
        "#OZEL|86400|0|$U/ozel.txt" "#YOK|86400|0|$U/yok.txt" "#V6|86400|0|$U/v6.txt" > "$R/etc/csf/csf.blocklists"
    printf '%s\n' 151.80.7.0/24 > "$R/var/lib/csf/csf.block.SPAMDROP"
    single 151.80.8.5 sshd
    bkg() { run --config get --json 2>/dev/null | grep -o "{\"n\":\"$1\"[^}]*}"; }
fi
quiet
mcheck "blok listesi yoklaması: kapalı listenin kaynağı indirilip sayılır (yorum satırları atlanır), açık listede CSF'in dosyası" "bkg DROPT | grep -q '\"ph\":200,\"pc\":2,\"pp\":0' && bkg SPAMDROP | grep -q '\"ph\":200,\"pc\":1,'"
mcheck "blok listesi yoklaması: boş kaynak (DROP'a birleştirilmiş EDROP gibi) 0 adres, açılmayan kaynak HTTP kodu, özel aralık içeren işaretli" "bkg BOS | grep -q '\"ph\":200,\"pc\":0,' && bkg YOK | grep -q '\"ph\":404,\"pc\":0,' && bkg OZEL | grep -q '\"pc\":3,\"pp\":1'"
mcheck "blok listesi yoklaması: IPv6 listesi boş sayılmaz (IPv6 satırları ayrı sayılır); ayrıntısı 'IPv4 yok' der, 'indirilmedi' demez" "bkg V6 | grep -q '\"ph\":200,\"pc\":0,\"pp\":0,\"p6\":2' && run --src-ips bk:V6 --json 2>/dev/null | grep -q '\"error\":\"no_v4\"'"
kok_on && cp "$R/ls.hits" "$R/ls.hits0"; quiet
mcheck "blok listesi yoklaması: günde bir (ikinci turda kaynak yeniden indirilmez)" "cmp -s '$R/ls.hits0' '$R/ls.hits' && [ \"\$(grep -c drop.txt '$R/ls.hits')\" = 1 ]"
mcheck "blok listesi ayrıntısı: bk:AD anahtarı listedeki ihlal eden IP'yi verir (kapalı liste, yoklanan dosyadan)" "run --src-ips bk:DROPT --json 2>/dev/null | grep -q '\"ok\":true,\"n\":1,\"ips\":\[\[\"151.80.8.5\"' && run --src-ips 'bk:X;id' --json 2>/dev/null | grep -q 'bad_key'"
# Etkisini ölç: 127.0.0.0/8 ve sunucunun kendi IP'leri "sunucunun kendisi" (izinli kova); CSF bunları LOCALINPUT'a sokmaz (lo), hiçbir
# ban kesmez — "şu an açık, ban keser" sayılmaz (BOGON'da 127.0.0.1, kullanıcının canlı ekranı)
if kok_on; then
    mkdir -p "$R/domlogs"; echo "DOMLOGS=$R/domlogs" >> "$R/app/config.env"; TL=$(LC_ALL=C date -d '-1 hour' '+%d/%b/%Y:%H:%M:%S %z')
    printf '127.0.0.1 - - [%s] "GET /.git/HEAD HTTP/1.1" 403 10 "-" "curl"\n127.0.0.1 - - [%s] "GET / HTTP/1.1" 403 10 "-" "curl"\n198.18.0.5 - - [%s] "GET / HTTP/1.1" 200 10 "-" "curl"\n' "$TL" "$TL" "$TL" > "$R/domlogs/site.test"
fi
if kok_on; then
    mkdir -p "$R/domlogs"; grep -q '^DOMLOGS=' "$R/app/config.env" || echo "DOMLOGS=$R/domlogs" >> "$R/app/config.env"
    TL=$(LC_ALL=C date -d '-1 hour' '+%d/%b/%Y:%H:%M:%S %z'); TL3=$(LC_ALL=C date -d '-3 hour' '+%d/%b/%Y:%H:%M:%S %z')
    printf '151.80.7.9 - - [%s] "GET / HTTP/1.1" 200 10 "-" "curl"\n151.80.7.10 - - [%s] "GET / HTTP/1.1" 200 10 "-" "curl"\n' "$TL" "$TL3" > "$R/domlogs/site2.test"
    printf 'bk:SPAMDROP|all|||%s\n' "$(( $(date +%s) - 7200 ))" >> "$R/var/lib/csf_autogroup/covers"
fi
mcheck "blok listesi Etkisini ölç: açık listede sızıntı denetimi (açık görüldükten sonraki istek sayılır, öncesi sayılmaz); kapalı listede yok" "run --asn-impact bk:SPAMDROP --json 2>/dev/null | grep -q '\"after\":{\"web\":1,\"since\":[1-9][0-9]*,\"req\":1,\"ips\":1,' && run --asn-impact bk:DROPT --json 2>/dev/null | grep -q '\"after\":{\"web\":0,'"
mcheck "Etkisini ölç: 127.0.0.1 sunucunun kendisi (izinli kovada, açık adreslerde değil); öteki adres açık" "run --asn-impact bk:OZEL --json 2>/dev/null | grep -q '\"asvc\":{\"self\":2}' && run --asn-impact bk:OZEL --json 2>/dev/null | grep -o '\"open\":{[^}]*}' | grep -q '\"req\":1,\"ips\":1,'"
# liste ölçümünde satırın durumu yalnız listeyi söyler: 1.15.128'e kadar "asn:list" de ekleniyordu, panel onu "sağlayıcı banı · yalnız
# port listesi" diye gösteriyordu (sağlayıcı banı yokken)
mcheck "liste Etkisini ölç: satır durumunda sağlayıcı banı belirteci yok (yalnız blok listesi)" "run --asn-impact bk:SPAMDROP --states 151.80.7.9 --json 2>/dev/null | grep -qx '{\"ok\":true,\"st\":{\"151.80.7.9\":{\"e\":\"ban\",\"k\":\[{\"t\":\"bk\",\"a\":\"SPAMDROP\",\"m\":\"all\",\"end\":0}\]}}}'"
# IP / aralık kartında Etkisini ölç (1.15.129, net:CIDR): aynı ölçüm, tek IP ya da aralık; ağ adresi olmayan aralık reddedilir; adresin
# kendi tam banı varsa ban işliyor mu (sızıntı denetimi) aynı hesapla
kok_on && printf '151.80.7.10 # test tekil ban\n' >> "$R/etc/csf/csf.deny"
mcheck "IP / aralık Etkisini ölç: tek IP 1 istek, /24 iki IP'nin 2 isteği, ağ adresi olmayan aralık reddedilir" "run --asn-impact net:151.80.7.9/32 --json 2>/dev/null | grep -q '^{\"ok\":true,\"total\":1,\"ips\":1,' && run --asn-impact net:151.80.7.0/24 --json 2>/dev/null | grep -q '^{\"ok\":true,\"total\":2,\"ips\":2,' && run --asn-impact net:151.80.7.9/24 --json 2>/dev/null | grep -q 'bad_asn'"
mcheck "IP Etkisini ölç: adresin kendi tam banı varsa sızıntı denetimi (ban \"own\"), banı olmayanda yok" "run --asn-impact net:151.80.7.10/32 --json 2>/dev/null | grep -q '\"after\":{\"web\":1,.*\"ban\":\"own\"' && run --asn-impact net:151.80.7.9/32 --json 2>/dev/null | grep -q '\"after\":{\"web\":0,.*\"ban\":\"\"'"
# 1.18.13 (G-C): kaynağı alınamayan yoklamada ÖNCEKİ liste kalır (önce 200 dışındaki her cevapta siliniyordu), durum satırı sebebi taşır
kok_on && { rm -f "$LD/drop.txt" "$R/var/lib/csf_autogroup/bkl/.refreshed"; quiet; }
mcheck "blok listesi yoklaması: kaynak alınamayınca önceki liste kalır, durum satırı HTTP kodunu ve sebebi taşır" "[ \"\$(grep -c . '$R/var/lib/csf_autogroup/bkl/DROPT.txt' 2>/dev/null)\" = 2 ] && bkg DROPT | grep -q '\"ph\":404,\"pc\":2,' && bkg DROPT | grep -q '\"pe\":\"[^\"]' && bkg BOS | grep -q '\"pe\":\"\"}' && grep -q ' http:404\$' '$R/var/lib/csf_autogroup/bkl/DROPT.st'"
kok_on && { kill "$LSP" 2>/dev/null; wait "$LSP" 2>/dev/null; }
# birleşik servis dosyası (1.15.119, SVC_EXPORT): CSF'e giden izinli servis dosyası (services-allow.sh'nin yazdığı biçim: başlık, kaynak
# yorumu, "adres # csf_autogroup: service ad") → tek dosya, yalnız değişince; yeniden yükleme komutu taklit (çağrıyı sayar)
mk cvsvx
if kok_on; then
    SVA="$R/etc/csf/csf_autogroup.services.allow"; XF="$R/opt/csf-autogroup/services-all.txt"
    printf 'Include %s\n' "$SVA" >> "$A"
    sva() { { printf '# güncellendi 2026-11-24 04:00 — elle düzenlemeyin, tools/services-allow.sh yeniden yazar\n'; printf '# google (https://example.invalid/g.json)\n'
              for x in "$@"; do printf '%s # csf_autogroup: service google-common\n' "$x"; done; } > "$SVA"; }
    sva 66.249.64.0/27 203.0.113.10 66.249.64.0/27 192.0.2.8/32 192.0.2.8
    printf '#!/bin/bash\necho "$*" >> "%s"\n' "$R/reload.log" > "$R/reload.sh"; chmod 755 "$R/reload.sh"
    # taklit httpd -t -c: Apache mod_security2'nin lin'de ölçülen reddi ("/32" satırı; burada ayrıca işaret adresi 198.51.100.66);
    # httpd.mode "none" = ModSecurity yüklü değil (her sınama düşer, tek adreslik dosya da)
    printf '%s\n' '#!/bin/bash' 'f=$(printf "%s" "$3" | sed -n "s/.*@ipMatchFromFile \([^\"]*\)\".*/\1/p")' \
        "[ \"\$(cat '$R/httpd.mode' 2>/dev/null)\" = none ] && { echo \"Invalid command 'SecRule'\"; exit 1; }" \
        'l=$(grep -n -m1 -E "/32$|^198\.51\.100\.66$" "$f" | cut -d: -f1)' \
        '[ -n "$l" ] && { echo "AH00526: Syntax error on line 1 of /etc/apache2/conf.d/x.conf:"; echo "Error creating rule: Could not add entry in line $l of file $f to IP list"; exit 1; }' \
        'echo "Syntax OK"' > "$R/httpd.sh"; chmod 755 "$R/httpd.sh"
    printf '%s\n' SVC_ALLOW=1 SVC_EXPORT=1 SVC_EXPORT_RELOAD=1 "SVCX_FILE=$XF" "SVCX_RELOAD_CMD=\"$R/reload.sh --graceful\"" "SVCX_HTTPD=$R/httpd.sh" >> "$R/app/config.env"
    sed -i 's/^ALERT_MAIL=$/ALERT_MAIL=root@test.invalid/' "$R/app/config.env"
    printf '%s\n' "SENDMAIL_BIN=$W/bin/sendmail" "DIGEST=0" "IE_RUN=0" "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"
    rl() { grep -c . "$R/reload.log" 2>/dev/null || echo 0; }
    nm() { grep -c sendmail "$R/mail_calls.log" 2>/dev/null || echo 0; }
    mtn() { awk '/^Content-Type: text\/plain/ { f = 1 } f && /^--/ { exit } f && !/^Content-/ && NF' "$R/mails/$1.eml" | base64 -d 2>/dev/null; }
    nev() { grep -c '"type":"svcx_fail"' "$R/var/lib/csf_autogroup/events.jsonl" 2>/dev/null || echo 0; }
fi
quiet
mcheck "birleşik servis dosyası: CSF'e giden adresler sıralı, tekrarsız, yorumsuz, tek IP /32'siz (Apache ModSecurity /32'yi reddediyor); dizin 0755, dosya 0644; yazılınca web sunucusu bir kez yeniden yüklenir" "[ \"\$(cat '$XF')\" = \"\$(printf '66.249.64.0/27\n192.0.2.8\n203.0.113.10')\" ] && [ \"\$(stat -c %a '$XF')\" = 644 ] && [ \"\$(stat -c %a \"\$(dirname '$XF')\")\" = 755 ] && [ \"\$(rl)\" = 1 ] && grep -q -- '--graceful' '$R/reload.log' && grep -q '^[0-9]* 0 *\$' '$R/var/lib/csf_autogroup/svcx.reload'"
quiet
mcheck "birleşik servis dosyası: liste değişmeyince dosya yazılmaz, yeniden yükleme yok" "[ \"\$(rl)\" = 1 ] && [ \"\$(grep -c 'Birleşik servis dosyası yazıldı' '$R/autogroup.log')\" = 1 ]"
kok_on && sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24; quiet
mcheck "birleşik servis dosyası: liste değişince yeniden yazılır ve yeniden yüklenir" "grep -qx '198.51.100.0/24' '$XF' && [ \"\$(rl)\" = 2 ]"
kok_on && sva 192.0.2.8; quiet
mcheck "birleşik servis dosyası: yeni liste öncekinin yarısından azsa yazılmaz (yarım indirme muafiyeti daraltmasın), günlüğe yazılır" "[ \"\$(grep -c . '$XF')\" = 4 ] && [ \"\$(rl)\" = 2 ] && grep -q 'Birleşik servis dosyası yazılmadı: yeni liste 1 IP / aralık, öncekinin (4)' '$R/autogroup.log'"
mcheck "birleşik servis dosyası: durum çıktısında yol, satır sayısı, son yazım ve son yeniden yükleme (panel)" "run --config get --json 2>/dev/null | grep -q '\"svcx\":{\"f\":\"$XF\",\"n\":4,\"t\":[1-9][0-9]*,\"rt\":[1-9][0-9]*,\"rc\":\"0\",\"ct\":[1-9][0-9]*,\"cr\":0,\"ce\":\"\",\"re\":\"\"}' && [ \"\$(nm)\" = 0 ]"
kok_on && sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24 198.51.100.66; quiet
mcheck "birleşik servis dosyası: Apache yeni listeyi reddederse yazılmaz, önceki dosya kalır, yeniden yükleme yok; sebep günlükte ve durum çıktısında" "[ \"\$(grep -c . '$XF')\" = 4 ] && ! grep -q '198.51.100.66' '$XF' && [ \"\$(rl)\" = 2 ] && grep -q 'Apache yeni listeyi (5 adres) ModSecurity kuralında kabul etmedi.*Could not add entry' '$R/autogroup.log' && ! ls '$XF'.tmp* >/dev/null 2>&1 && run --config get --json 2>/dev/null | grep -q '\"cr\":1,\"ce\":\"Error creating rule: Could not add entry'"
mcheck "birleşik servis dosyası: Apache'nin reddi bildirilir (IE_SVCX e-posta, Apache'nin hata satırıyla) ve Geçmiş'e yazılır" "[ \"\$(nm)\" = 1 ] && mtn 01 | grep -q 'Apache.nin yapılandırma denetiminden geçmediği için yazılmadı' && mtn 01 | grep -q 'Could not add entry' && grep -q '\"type\":\"svcx_fail\",\"k\":\"chk\",\"err\":\"Error creating rule' '$R/var/lib/csf_autogroup/events.jsonl'"
kok_on && cp "$R/var/lib/csf_autogroup/svcx.check" "$R/ck0"; quiet
mcheck "birleşik servis dosyası: reddedilen liste aynen gelince yeniden denenmez, aynı sorun yeniden bildirilmez" "[ \"\$(nm)\" = 1 ] && [ \"\$(nev)\" = 1 ] && cmp -s '$R/ck0' '$R/var/lib/csf_autogroup/svcx.check'"
kok_on && { echo none > "$R/httpd.mode"; sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24 198.51.100.66 198.51.100.67; }; quiet
mcheck "birleşik servis dosyası: Apache denetimi yapılamıyorsa (ModSecurity yüklü değil: tek adreslik dosya da düşer) liste yazılır" "grep -qx '198.51.100.66' '$XF' && [ \"\$(rl)\" = 3 ]"
kok_on && { printf '#!/bin/bash\necho "$*" >> "%s"\necho "Restart failed: httpd did not start"\nexit 3\n' "$R/reload.log" > "$R/reload.sh"; sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24 198.51.100.66 198.51.100.70; }; quiet
mcheck "birleşik servis dosyası: sorun düzelince (Apache denetimi geçti) 'düzeldi' e-postası (sağlık kaydı, 1.16.18) ve Geçmiş'e health_ok" "mtn 02 | grep -q 'Birleşik servis dosyası yeniden sorunsuz yazılıyor (sorun' && grep -q '\"type\":\"health_ok\",\"k\":\"SvcxFail\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mcheck "birleşik servis dosyası: web sunucusu yeniden yüklenemezse bildirilir (çıkış kodu ve son çıktı satırı), Geçmiş'e ve durum çıktısına yazılır" "[ \"\$(rl)\" = 4 ] && [ \"\$(nm)\" = 3 ] && mtn 03 | grep -q 'yeniden yüklenemedi (.*reload.sh --graceful, çıkış 3): Restart failed' && grep -q '\"k\":\"rl\",\"err\":\"Restart failed: httpd did not start\",\"rc\":\"3\"' '$R/var/lib/csf_autogroup/events.jsonl' && run --config get --json 2>/dev/null | grep -q '\"rc\":\"3\".*\"re\":\"Restart failed: httpd did not start\"'"
kok_on && { echo "IE_SVCX=0" >> "$R/app/config.env"; sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24 198.51.100.66 198.51.100.71; }; quiet
mcheck "IE_SVCX=0: birleşik dosya sorunu e-posta göndermez, Geçmiş'e yine yazılır" "[ \"\$(rl)\" = 5 ] && [ \"\$(nm)\" = 3 ] && [ \"\$(nev)\" = 3 ]"
kok_on && { sed -i 's/^SVC_EXPORT=1$/SVC_EXPORT=0/' "$R/app/config.env"; sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24 198.18.0.0/24; }; quiet
mcheck "birleşik servis dosyası: kapalıyken yazılmaz (dosya olduğu gibi kalır)" "! grep -q '198.18.0.0/24' '$XF' && [ \"\$(rl)\" = 5 ]"
# BİRLEŞİK DOSYANIN IPv6 İKİZİ (H10, 1.19.24): services-allow.sh'nin istisnalar düşülmüş IPv6 listesi (services/.export6) → services-all6.txt,
# IPv4 dosyasıyla AYNI gövde (svcx_put): yalnız değişince, yarıdan fazla küçülen liste yazılmaz, Apache reddi (taklit: lin'de / WSL'de ölçülen
# "/128" reddi) hatırlanır ve bildirilir; iki dosya birlikte değişince web sunucusu BİR kez yeniden yüklenir; IPv4 dosyası bayt bayt aynı (IPv6
# satırı girmez); liste boşalırsa dosyaya dokunulmaz (eksik dosya Apache'nin yapılandırmasını kırar: ölçüldü). Eski motorla düşer
mk cvsvx6
if kok_on; then
    SVA="$R/etc/csf/csf_autogroup.services.allow"; XF="$R/opt/csf-autogroup/services-all.txt"; XF6="$R/opt/csf-autogroup/services-all6.txt"; X6="$R/var/lib/csf_autogroup/services/.export6"
    printf 'Include %s\n' "$SVA" >> "$A"; mkdir -p "${X6%/*}"
    { printf '# google (https://example.invalid/g.json)\n'; printf '%s # csf_autogroup: service google-common\n' 66.249.64.0/27 203.0.113.10 2001:4860:4801:10::/64; } > "$SVA"
    printf '%s\n' 2001:4860:4801:10::/64 2001:4860:4801:11::/64 2001:db8::1 > "$X6"
    printf '#!/bin/bash\necho "$*" >> "%s"\n' "$R/reload.log" > "$R/reload.sh"; chmod 755 "$R/reload.sh"
    printf '%s\n' '#!/bin/bash' 'f=$(printf "%s" "$3" | sed -n "s/.*@ipMatchFromFile \([^\"]*\)\".*/\1/p")' \
        'l=$(grep -n -m1 -E "/(32|128)$" "$f" | cut -d: -f1)' \
        '[ -n "$l" ] && { echo "AH00526: Syntax error on line 1 of -c/-C directives:"; echo "Error creating rule: Could not add entry in line $l of file $f to IP list"; exit 1; }' \
        'echo "Syntax OK"' > "$R/httpd.sh"; chmod 755 "$R/httpd.sh"
    printf '%s\n' SVC_ALLOW=1 SVC_EXPORT=1 SVC_EXPORT_RELOAD=1 "SVCX_FILE=$XF" "SVCX_RELOAD_CMD=\"$R/reload.sh --graceful\"" "SVCX_HTTPD=$R/httpd.sh" >> "$R/app/config.env"
    sed -i 's/^ALERT_MAIL=$/ALERT_MAIL=root@test.invalid/' "$R/app/config.env"
    printf '%s\n' "SENDMAIL_BIN=$W/bin/sendmail" "DIGEST=0" "IE_RUN=0" "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"
    rl() { grep -c . "$R/reload.log" 2>/dev/null || echo 0; }
    nm() { grep -c sendmail "$R/mail_calls.log" 2>/dev/null || echo 0; }
    mtn() { awk '/^Content-Type: text\/plain/ { f = 1 } f && /^--/ { exit } f && !/^Content-/ && NF' "$R/mails/$1.eml" | base64 -d 2>/dev/null; }
fi
quiet
mcheck "H10: IPv6 aralıkları ayrı dosyada (services-all6.txt, sıralı, tekrarsız); IPv4 dosyasına IPv6 girmez (önceki biçim); iki dosya birlikte yazılınca web sunucusu bir kez yeniden yüklenir" \
    "[ \"\$(cat '$XF')\" = \"\$(printf '66.249.64.0/27\n203.0.113.10')\" ] && [ \"\$(cat '$XF6')\" = \"\$(printf '2001:4860:4801:10::/64\n2001:4860:4801:11::/64\n2001:db8::1')\" ] && [ \"\$(stat -c %a '$XF6')\" = 644 ] && [ \"\$(rl)\" = 1 ]"
kok_on && printf '%s\n' 2001:4860:4801:10::/64 2001:4860:4801:11::/64 2001:db8::1 2001:db8::2 > "$X6"; quiet
mcheck "H10: yalnız IPv6 listesi değişince IPv6 dosyası yazılır ve web sunucusu yine bir kez yeniden yüklenir; IPv4 dosyası yazılmaz" "grep -qx '2001:db8::2' '$XF6' && [ \"\$(rl)\" = 2 ] && [ \"\$(grep -c 'Birleşik servis dosyası yazıldı: .*services-all.txt)' '$R/autogroup.log')\" = 1 ]"
quiet
mcheck "H10: liste değişmeyince IPv6 dosyası yazılmaz, yeniden yükleme yok" "[ \"\$(rl)\" = 2 ] && [ \"\$(grep -c 'services-all6.txt)' '$R/autogroup.log')\" = 2 ]"
kok_on && printf '%s\n' 2001:db8::1 > "$X6"; quiet
mcheck "H10: yeni IPv6 listesi öncekinin yarısından azsa yazılmaz (IPv4'ün kuralı)" "[ \"\$(grep -c . '$XF6')\" = 4 ] && [ \"\$(rl)\" = 2 ] && grep -q 'yeni liste 1 IP / aralık, öncekinin (4) yarısından az (.*services-all6.txt)' '$R/autogroup.log'"
kok_on && : > "$X6"; quiet
mcheck "H10: IPv6 listesi boşalınca (aracın durum dosyası yok = kaynak arızası sayılır, H50) dosyaya dokunulmaz (silinmez: eksik dosya Apache'nin yapılandırmasını kırar)" "[ \"\$(grep -c . '$XF6')\" = 4 ] && [ \"\$(rl)\" = 2 ]"
kok_on && printf '%s\n' 2001:4860:4801:10::/64 2001:4860:4801:11::/64 2001:db8::1 2001:db8::3/128 > "$X6"; quiet
mcheck "H10: Apache IPv6 listesini reddederse yazılmaz, önceki kalır, svcx6.check; bildirim IPv6 dosyasını adlandırır, olayın sonunda dosya; durum çıktısında svcx6" \
    "! grep -q '2001:db8::3' '$XF6' && [ \"\$(rl)\" = 2 ] && grep -q '^[0-9]* 1 ' '$R/var/lib/csf_autogroup/svcx6.check' && [ \"\$(nm)\" = 1 ] && mtn 01 | grep -q 'services-all6.txt' && grep '\"type\":\"svcx_fail\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"f\":\"[^\"]*services-all6.txt\"}\$' && run --config get --json 2>/dev/null | grep -q '\"svcx6\":{\"f\":\"$XF6\",\"n\":4,\"t\":[1-9][0-9]*,\"ct\":[1-9][0-9]*,\"cr\":1,\"ce\":\"Error creating rule'"
quiet
mcheck "H10: reddedilen IPv6 listesi aynen gelince yeniden denenmez, yeniden bildirilmez" "[ \"\$(nm)\" = 1 ] && [ \"\$(grep -c '\"type\":\"svcx_fail\"' '$R/var/lib/csf_autogroup/events.jsonl')\" = 1 ]"
# H46: dışa aktarım açıkken IPv6 dosyası her zaman vardır — kaynaklarda IPv6 aralığı yoksa BOŞ (olmayan dosyayı okuyan kural Apache
# yapılandırmasını kırar, boş dosya kabul edilir: ölçüldü). Boş dosya için yeniden yükleme yok. Eski motorla düşer
mk cvsvx6e
if kok_on; then
    SVA="$R/etc/csf/csf_autogroup.services.allow"; XF="$R/opt/csf-autogroup/services-all.txt"; XF6="$R/opt/csf-autogroup/services-all6.txt"; X6="$R/var/lib/csf_autogroup/services/.export6"
    printf 'Include %s\n' "$SVA" >> "$A"; mkdir -p "${X6%/*}"; : > "$X6"
    { printf '# google (https://example.invalid/g.json)\n'; printf '%s # csf_autogroup: service google-common\n' 66.249.64.0/27 203.0.113.10; } > "$SVA"
    printf '#!/bin/bash\necho "$*" >> "%s"\n' "$R/reload.log" > "$R/reload.sh"; chmod 755 "$R/reload.sh"
    printf '%s\n' SVC_ALLOW=1 SVC_EXPORT=1 SVC_EXPORT_RELOAD=1 "SVCX_FILE=$XF" "SVCX_RELOAD_CMD=\"$R/reload.sh --graceful\"" "SVCX_HTTPD=/yok/httpd" "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"
    rl() { grep -c . "$R/reload.log" 2>/dev/null || echo 0; }
fi
quiet
mcheck "H46: IPv6 aralığı yokken IPv6 dosyası boş oluşur (644), IPv4 dosyası yazılır, yeniden yükleme yalnız IPv4 dosyası için bir kez" \
    "[ -f '$XF6' ] && [ ! -s '$XF6' ] && [ \"\$(stat -c %a '$XF6')\" = 644 ] && [ \"\$(grep -c . '$XF')\" = 2 ] && [ \"\$(rl)\" = 1 ]"
quiet
mcheck "H46: boş IPv6 dosyası sonraki turda yeniden yazılmaz, yeniden yükleme yok" "[ -f '$XF6' ] && [ ! -s '$XF6' ] && [ \"\$(rl)\" = 1 ]"
# H50 (1.19.25): yarıdan fazla küçülme YALNIZ kaynak arızasında reddedilir — ayar imzası (services/.sig: aracın son başarılı çalışmasının kaynakları
# + istisnaları) son yazımdan beri aynı VE aracın durum dosyasında alınamayan kaynak var. Ayarlar değiştiyse (yönetici kaynağı kaldırdı, istisna
# ekledi) ya da bütün kaynaklar alındıysa (kaynak gerçekten küçüldü: aracın kaynak başına kuralı) yazılır, boş liste de (IPv6: boş dosya).
# Ölçüm asn\h50-olc-11924.out (gerçek araç, HTTPS): indirme arızasında araç önceki listeyi korur. Eski motorla (her yarı küçülmeyi reddeder) düşer
mk cvsvx50
if kok_on; then
    SVA="$R/etc/csf/csf_autogroup.services.allow"; XF="$R/opt/csf-autogroup/services-all.txt"; XF6="$R/opt/csf-autogroup/services-all6.txt"
    SD="$R/var/lib/csf_autogroup/services"; X6="$SD/.export6"
    printf 'Include %s\n' "$SVA" >> "$A"; mkdir -p "$SD"
    sva() { { printf '# google (https://example.invalid/g.json)\n'; for x in "$@"; do printf '%s # csf_autogroup: service google-common\n' "$x"; done; } > "$SVA"; }
    sst() { printf '%s\n' "google-common|4|$NOW|$1|0" > "$SD/status"; printf '%s' "$2" > "$SD/.sig"; }   # aracın durum dosyası (4. alan hata) ve svc_enforce'un imzası
    sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24; printf '%s\n' 2001:4860:4801:10::/64 2001:4860:4801:11::/64 2001:db8::1 > "$X6"; sst "" 111
    printf '#!/bin/bash\necho "$*" >> "%s"\n' "$R/reload.log" > "$R/reload.sh"; chmod 755 "$R/reload.sh"
    printf '%s\n' SVC_ALLOW=1 SVC_EXPORT=1 SVC_EXPORT_RELOAD=1 "SVCX_FILE=$XF" "SVCX_RELOAD_CMD=\"$R/reload.sh --graceful\"" "SVCX_HTTPD=/yok/httpd" "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; : > "$R/lfd.log"
    rl() { grep -c . "$R/reload.log" 2>/dev/null || echo 0; }
fi
quiet
mcheck "H50: ilk yazımda ayar imzası svcx.sig'e (iki dosyanın anahtarıyla) yazılır" "[ \"\$(grep -c . '$XF')\" = 4 ] && [ \"\$(grep -c . '$XF6')\" = 3 ] && grep -qx 'svcx 111' '$R/var/lib/csf_autogroup/svcx.sig' && grep -qx 'svcx6 111' '$R/var/lib/csf_autogroup/svcx.sig'"
kok_on && { sva 192.0.2.8; printf '%s\n' 2001:db8::1 > "$X6"; sst http:404 111; }; quiet
mcheck "H50: ayarlar aynı ve bir kaynak alınamadı: yarıdan fazla küçülen liste yazılmaz (iki dosya), sebep günlükte" "[ \"\$(grep -c . '$XF')\" = 4 ] && [ \"\$(grep -c . '$XF6')\" = 3 ] && [ \"\$(rl)\" = 1 ] && grep -q 'yarısından az (.*services-all.txt): ayarlar değişmedi ve izinli servis kaynaklarından biri alınamadı' '$R/autogroup.log'"
kok_on && sst http:404 222; quiet
mcheck "H50: ayarlar değişti (yönetici kaynağı kaldırdı): kaynak arızası sürse de küçülen liste yazılır, imza yenilenir" "[ \"\$(cat '$XF')\" = 192.0.2.8 ] && [ \"\$(cat '$XF6')\" = 2001:db8::1 ] && [ \"\$(rl)\" = 2 ] && grep -qx 'svcx 222' '$R/var/lib/csf_autogroup/svcx.sig'"
kok_on && { sva 66.249.64.0/27 203.0.113.10 192.0.2.8 198.51.100.0/24; sst "" 222; }; quiet
kok_on && { sva 203.0.113.10; : > "$X6"; sst "" 222; }; quiet
mcheck "H50: ayarlar aynı ama bütün kaynaklar alındı (kaynak gerçekten küçüldü): küçülen liste yazılır; boşalan IPv6 listesi dosyayı boşaltır (silmez)" "[ \"\$(cat '$XF')\" = 203.0.113.10 ] && [ -f '$XF6' ] && [ ! -s '$XF6' ] && [ \"\$(rl)\" = 4 ]"
# AbuseIPDB (1.15.114): yerel taklit uç (abuse-sunucu.py) gerçek API'nin ölçülen cevaplarını verir. Anahtar ayrı dosyada (config.env'de
# değil), standart girdiden; panel / Geçmiş / günlük yalnız son 4 karakteri görür; sonuç IP başına 24 sa önbellekte; tur ve durum sorgu yapmaz.
mk cvab
if kok_on && command -v python3 >/dev/null 2>&1; then
    ABK=TESTANAHTAR0123456789abcdefWXYZ; : > "$R/ab.hits"
    python3 "$H/abuse-sunucu.py" "$R/ab.port" "$R/ab.hits" "$ABK" & ABP=$!
    for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$R/ab.port" ] && break; sleep 0.3; done
    echo "ABUSE_API=http://127.0.0.1:$(cat "$R/ab.port")/check" >> "$R/app/config.env"
    echo "ABUSE_BAPI=http://127.0.0.1:$(cat "$R/ab.port")/check-block" >> "$R/app/config.env"
    abh() { grep -c -v / "$R/ab.hits"; }   # tek IP sorguları
    abb() { grep -c / "$R/ab.hits"; }      # blok sorguları (ağ adresi "/" taşır)
    if [ -n "${AG_ABDUMP:-}" ]; then   # ölçüm: kurallar yazılmadan önce gerçek çıktılar (AG_ABDUMP=dosya)
        { echo "== anahtarsız lookup"; run --lookup 158.101.136.233 --json; echo; echo "hits $(abh)"
          echo "== anahtar kaydı"; printf '%s\n' "$ABK" | run --config abuse-key --json; echo; ls -l "$R/var/lib/csf_autogroup/abuseipdb/"
          echo "== config get abuse"; run --config get --json | grep -o '"abuse":{[^}]*}'
          echo "== lookup 1"; run --lookup 158.101.136.233 --json | grep -o '"abuse":{[^}]*}'; echo "hits $(abh)"
          echo "== lookup 2 (önbellek)"; run --lookup 158.101.136.233 --json | grep -o '"abuse":{[^}]*}'; echo "hits $(abh)"
          echo "== düz metin"; run --lookup 158.101.136.233 | grep AbuseIPDB
          echo "== özel adres"; run --lookup 192.168.1.5 --json | grep -o '"abuse":{[^}]*}'; echo "hits $(abh)"
          echo "== olay"; grep '"type":"config"' "$R/var/lib/csf_autogroup/events.jsonl" | tail -1
          echo "== günlük"; grep ABUSEIPDB "$R/autogroup.log"
          echo "== yanlış anahtar"; printf '%s\n' 'YANLISANAHTAR0123456789xx' | run --config abuse-key --json; echo; run --lookup 158.101.136.234 --json | grep -o '"abuse":{[^}]*}'
          echo "== geçersiz anahtar"; printf '%s\n' 'kötü anahtar!' | run --config abuse-key --json; echo
          echo "== tur + durum"; quiet; run --status --json >/dev/null; echo "hits $(abh)"
          echo "== kaldır"; printf '\n' | run --config abuse-key --json; echo; ls "$R/var/lib/csf_autogroup/abuseipdb/"
        } > "$AG_ABDUMP" 2>&1
    else
        AF="$R/var/lib/csf_autogroup/abuseipdb"
        mcheck "AbuseIPDB: anahtar yokken IP kartında alan yok, sorgu gitmez, hata basılmaz" "[ -z \"\$(run --lookup 158.101.136.233 --json 2>&1 >/dev/null)\" ] && ! run --lookup 158.101.136.233 --json 2>/dev/null | grep -q '\"abuse\"' && [ \"\$(abh)\" = 0 ]"
        mcheck "AbuseIPDB: anahtar yokken aralık kartında alan yok, blok sorgusu nokey" "! run --inside 158.101.136.0/24 --json 2>/dev/null | grep -q '\"abk\"' && run --abuse-block 158.101.136.0/24 2>/dev/null | grep -q '\"error\":\"nokey\"' && [ \"\$(abb)\" = 0 ]"
        printf '%s\n' "$ABK" | run --config abuse-key --json >/dev/null 2>&1
        mcheck "AbuseIPDB: anahtar standart girdiden ayrı dosyaya (0600), config.env'e yazılmaz" "[ \"\$(stat -c %a '$AF/key')\" = 600 ] && grep -q '^$ABK\$' '$AF/key' && ! grep -q '$ABK' '$R/app/config.env'"
        mcheck "AbuseIPDB: ayarlar (--config get), Geçmiş ve günlük anahtarı değil yalnız son 4 karakterini taşır" "run --config get --json 2>/dev/null | grep -q '\"abuse\":{\"set\":true,\"tail\":\"WXYZ\"' && ! run --config get --json 2>/dev/null | grep -q '$ABK' && grep -q '\"changes\":\[{\"key\":\"ABUSEIPDB_KEY\",\"from\":\"\",\"to\":\"…WXYZ\"}\]' \"\$(EVF)\" && ! grep -q '$ABK' \"\$(EVF)\" '$R/autogroup.log'"
        mcheck "AbuseIPDB: IP kartı gerçek cevabın alanlarıyla (puan, bildirim, kişi, son bildirim, kullanım türü, sorgu penceresi)" "run --lookup 158.101.136.233 --json 2>/dev/null | grep -q '\"abuse\":{\"dom\":\"oracleemaildelivery.com\",\"isp\":\"Oracle Public Cloud\",\"l\":\"2026-11-23T17:56:20+00:00\",\"r\":426,\"s\":100,\"t\":[0-9]*,\"tor\":false,\"u\":231,\"ut\":\"Data Center/Web Hosting/Transit\",\"w\":90,\"wl\":false}'"
        run --lookup 158.101.136.233 --json > "$W/out/abuse-lookup.json" 2>/dev/null   # panel denetimi (kapsama-ad.js) bu gerçek çıktıyı çizer
        mcheck "AbuseIPDB: aynı IP önbellekten (iki kart açılışı, bir istek); bugünkü sorgu sayısı 1" "[ \"\$(abh)\" = 1 ] && run --config get --json 2>/dev/null | grep -q '\"today\":1,'"
        mcheck "AbuseIPDB: düz metin IP kartı satırı" "run --lookup 158.101.136.233 2>/dev/null | grep -q '^  AbuseIPDB  *puan 100/100 · 426 rapor (231 kişi, son 90 günde) · son rapor 2026-11-23 · Data Center/Web Hosting/Transit\$'"
        mcheck "AbuseIPDB: özel adres sorulmaz" "! run --lookup 192.168.1.5 --json 2>/dev/null | grep -q '\"abuse\"' && [ \"\$(abh)\" = 1 ]"
        quiet; run --status --json >/dev/null 2>&1
        mcheck "AbuseIPDB: tur ve durum çıktısı (toplu listeler) sorgu yapmaz" "[ \"\$(abh)\" = 1 ] && [ \"\$(abb)\" = 0 ]"
        # aralık (blok) sorgusu 1.15.116: kart açılınca sorulmaz (günde 100), düğme --abuse-block; cevap belgedeki alanlarla (taklit)
        mcheck "AbuseIPDB aralık: kart açılınca sorulmaz, anahtar bilgisi (abk) ve bugünkü blok sayısı var, sonuç yok" "run --inside 158.101.136.0/24 --json 2>/dev/null | grep -q '\"abk\":true,\"abt\":0,' && ! run --inside 158.101.136.0/24 --json 2>/dev/null | grep -q '\"abuse\"' && [ \"\$(abb)\" = 0 ]"
        mcheck "AbuseIPDB aralık: düğme sorusu bildirilen adresler puana göre sıralı, sayı ve en yüksek puanla" "run --abuse-block 158.101.136.0/24 2>/dev/null | grep -q '{\"ok\":true,\"abuse\":{\"d\":30,\"ips\":\[{\"cc\":\"JP\",\"ip\":\"158.101.136.233\",\"l\":\"2026-11-23T17:56:20+00:00\",\"r\":631,\"s\":100},{\"cc\":\"JP\",\"ip\":\"158.101.136.9\",\"l\":\"2026-11-22T10:00:00+00:00\",\"r\":17,\"s\":40},{\"cc\":\"JP\",\"ip\":\"158.101.136.7\",[^]]*\],\"mx\":100,\"n\":3,\"net\":\"158.101.136.0/24\",\"t\":[0-9]*}}' && [ \"\$(abb)\" = 1 ]"
        run --inside 158.101.136.0/24 --json > "$W/out/abuse-inside.json" 2>/dev/null   # panel denetimi (kapsama-ad.js) aralık kartını bu çıktıyla çizer
        mcheck "AbuseIPDB aralık: ikinci soru ve kart önbellekten (istek yok); kart sonucu gösterir; ayarlarda bugün 1 blok" "run --abuse-block 158.101.136.0/24 >/dev/null 2>&1; [ \"\$(abb)\" = 1 ] && grep -q '\"abt\":1,\"abm\":100,\"abc\":24,\"abuse\":{\"d\":30,\"ips\"' '$W/out/abuse-inside.json' && run --config get --json 2>/dev/null | grep -q '\"btoday\":1}' && [ \"\$(abh)\" = 1 ]"
        mcheck "AbuseIPDB aralık: bildirimsiz aralık n 0; ağ adresi olmayan / /16'dan geniş giriş reddedilir (istek yok)" "run --abuse-block 198.51.100.0/24 2>/dev/null | grep -q '\"ips\":\[\],\"mx\":0,\"n\":0,' && run --abuse-block 158.101.136.5/24 2>/dev/null | grep -q '\"error\":\"bad_input\"' && run --abuse-block 158.0.0.0/8 2>/dev/null | grep -q '\"error\":\"bad_input\"' && [ \"\$(abb)\" = 2 ]"
        mcheck "AbuseIPDB aralık: planın sınırını aşan ağ 402 (kod ve AbuseIPDB'nin metni), hata önbellekte" "run --abuse-block 158.101.128.0/20 2>/dev/null | grep -q '\"abuse\":{\"code\":402,\"err\":\"The network parameter' && run --abuse-block 158.101.128.0/20 >/dev/null 2>&1; [ \"\$(abb)\" = 3 ]"
        # 1.15.122 ayarları: rapor penceresi, önbellek süresi, günlük sınırlar, açma / kapama (her biri eski motorla düşer)
        abset() { sed -i '/^ABUSE_\(ON\|CACHE_H\|IP_MAX\|BLK_MAX\|MAX_AGE\)=/d' "$R/app/config.env"; [ $# -gt 0 ] && printf '%s\n' "$@" >> "$R/app/config.env"; true; }
        mcheck "AbuseIPDB: rapor penceresi varsayılan 90 gün (IP), blok sorgusunda 30" "grep -q '^158.101.136.233 ok 90\$' '$R/ab.hits' && grep -q '^158.101.136.0/24 ok 30\$' '$R/ab.hits'"
        abset ABUSE_MAX_AGE=7; run --lookup 158.101.136.240 --json >/dev/null 2>&1; run --abuse-block 158.101.137.0/24 >/dev/null 2>&1
        mcheck "AbuseIPDB: ABUSE_MAX_AGE IP ve blok sorgusuna gider; blok sonucu kaç günlük olduğunu taşır" "grep -q '^158.101.136.240 ok 7\$' '$R/ab.hits' && grep -q '^158.101.137.0/24 ok 7\$' '$R/ab.hits' && run --abuse-block 158.101.137.0/24 2>/dev/null | grep -q '\"d\":7,'"
        abset ABUSE_MAX_AGE=200; run --abuse-block 158.101.139.0/24 >/dev/null 2>&1
        mcheck "AbuseIPDB: blok sorgusunda rapor penceresi en çok 30 gün (ücretsiz plan)" "grep -q '^158.101.139.0/24 ok 30\$' '$R/ab.hits'"
        AH0=$(abh); abset ABUSE_CACHE_H=1; touch -d '-2 hours' "$AF/c/158.101.136.233.json"; run --lookup 158.101.136.233 --json >/dev/null 2>&1
        mcheck "AbuseIPDB: ABUSE_CACHE_H saatten eski sonuç yeniden sorulur" "[ \"\$(abh)\" = \$(( AH0 + 1 )) ]"
        AH0=$(abh); AB0=$(abb); abset ABUSE_IP_MAX=1 ABUSE_BLK_MAX=1
        mcheck "AbuseIPDB: günlük sınır dolunca sorgu gönderilmez, IP kartı ve düz metin sınırı söyler" "run --lookup 158.101.136.241 --json 2>/dev/null | grep -q '\"abuse\":{\"lim\":1,\"n\":[0-9]*,\"t\":' && run --lookup 158.101.136.241 2>/dev/null | grep -q 'AbuseIPDB  *bugünkü sorgu sınırı doldu' && [ \"\$(abh)\" = \"\$AH0\" ] && [ ! -e '$AF/c/158.101.136.241.json' ]"
        mcheck "AbuseIPDB: blok sorgusu da kendi günlük sınırında durur; aralık kartı sınırı ve saklama süresini taşır" "run --abuse-block 158.101.138.0/24 2>/dev/null | grep -q '\"abuse\":{\"lim\":1,' && [ \"\$(abb)\" = \"\$AB0\" ] && run --inside 158.101.138.0/24 --json 2>/dev/null | grep -q '\"abm\":1,\"abc\":24'"
        abset ABUSE_ON=0
        mcheck "AbuseIPDB: ABUSE_ON=0 iken anahtar durur ama sorgu gitmez; IP ve aralık kartında alan yok, düğme abuse_off" "! run --lookup 158.101.136.242 --json 2>/dev/null | grep -q '\"abuse\"' && ! run --inside 158.101.136.0/24 --json 2>/dev/null | grep -q '\"abk\"' && run --abuse-block 158.101.140.0/24 2>/dev/null | grep -q '\"error\":\"abuse_off\"' && [ \"\$(abh)\" = \"\$AH0\" ] && [ \"\$(abb)\" = \"\$AB0\" ] && grep -q '^$ABK\$' '$AF/key'"
        abset
        mcheck "AbuseIPDB: geçersiz anahtar reddedilir (eski anahtar durur)" "printf '%s\n' 'kötü anahtar!' | run --config abuse-key --json 2>/dev/null | grep -q '\"ok\":false,\"code\":2' && grep -q '^$ABK\$' '$AF/key'"
        printf '%s\n' 'YANLISANAHTAR0123456789xx' | run --config abuse-key --json >/dev/null 2>&1
        mcheck "AbuseIPDB: yanlış anahtarda gerçek 401 hatası IP kartında (kod ve AbuseIPDB'nin metni)" "run --lookup 158.101.136.234 --json 2>/dev/null | grep -q '\"abuse\":{\"code\":401,\"err\":\"Authentication failed. Your API key is either missing, incorrect, or revoked.'"
        printf '\n' | run --config abuse-key --json >/dev/null 2>&1
        mcheck "AbuseIPDB: boş girdi anahtarı kaldırır; Geçmiş'e eski son 4 karakter → boş" "[ ! -e '$AF/key' ] && grep '\"key\":\"ABUSEIPDB_KEY\"' \"\$(EVF)\" | tail -1 | grep -q '\"from\":\"…89xx\",\"to\":\"\"'"
    fi
    kill "$ABP" 2>/dev/null; wait "$ABP" 2>/dev/null
fi
mk cvign; ccfr; quiet; cvback 172800; s5; quiet --action ignore 151.80.7.0/24 0; quiet
mcheck "ban altında ihlal: susturulan aralığın IP'leri olaya girmez (5 tekilin 2'si susturulmuş /24'te → 3 IP)" "grep -q '\"type\":\"under_ban\",\"ck\":\"cc\".*\"n\":3,' \"\$(EVF)\""
mcheck "ban altında ihlal satırı: susturulan aralığın IP'lerinin satırı yok, ötekilerin var" "[ -z \"\$(rvrow 151.80.7.1)\" ] && rvrow 151.80.8.1 | grep -q '\"type\":\"under_ban\"'"
mkm cvmail 1; ccfr; quiet; cvback 172800; s5; quiet
mcheck "ban altında ihlal maili: kapsamanın adı ve kapattığı, IP satırları (e-posta sınıfı IE_REVIEW)" "mtext | grep -q 'ülke banı FR · her şey kapalı' && mtext | grep -q '151.80.7.1 '"
mkm cvpmail 1; pline 151.80.0.0/16 '-2 days'; s8; quiet
mcheck "ban altında ihlal maili: kısmi banın kapattığı servis adıyla (panel satırıyla aynı: Web), ham port değil" "mtext | grep -q 'kısmi ban 151.80.0.0/16 · kapalı: Web'"
mkm cvmdry 1; ccfr; quiet; cvback 172800; s5; run --dry-run > "$W/out/cvmdry.txt" 2>&1
mcheck "deneme turu: ban altında ihlal bildirimini gösterir; olay ve işaret yazmaz" "grep -q 'ülke banı FR · her şey kapalı' '$W/out/cvmdry.txt' && grep -q '151.80.7.1 ' '$W/out/cvmdry.txt' && [ \"\$(uev)\" = 0 ] && [ ! -s '$R/var/lib/csf_autogroup/under.seen' ]"
mkm cvmail0 1; echo "IE_REVIEW=0" >> "$R/app/config.env"; ccfr; quiet; cvback 172800; s5; quiet
mcheck "IE_REVIEW=0: ban altında ihlal mail yazmaz, Geçmiş'e yine yazılır" "[ ! -e '$R/mail_calls.log' ] && [ \"\$(uev)\" = 1 ]"
# Düz metin sorgu (1.15.161): ülke / sağlayıcı banı panelin seviye satırıyla aynı sözle — kapsayan adı + kural metni; önce ham
# "CC_DENY FR" / "CC_DENY_PORTS AS16276 · tcp 80,443" basıyordu. Duyurulan aralık "Duyurulan blok" değil (blok = /24).
mk lkcc; printf '%s\n' 'CC_DENY = "FR"' 'CC_DENY_PORTS = "AS16276"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' >> "$R/etc/csf/csf.conf"
mcheck "düz metin sorgu: ülke ve sağlayıcı banı kapsayan adı ve kural metniyle, ham CC_DENY ve 'Duyurulan blok' yok" "run --lookup 151.80.7.5 2>/dev/null > '$W/out/lkcc.txt'; grep -qE 'Ülke +ülke banı FR · her şey kapalı' '$W/out/lkcc.txt' && grep -qE 'Sağlayıcı +sağlayıcı banı AS16276 · kapalı: Web' '$W/out/lkcc.txt' && ! grep -qE 'CC_DENY|Duyurulan blok' '$W/out/lkcc.txt'"
# IPv6 GEÇİCİ BAN (1.15.174): lfd IPV6=1 iken IPv6 adresini de geçici banlar (csf.tempban). Satır geçici listenin tek okuyucusuna (tb_load)
# girince ip2int'in bash aritmetiği düşüyordu: durum çıktısı hiç çıkmıyor (panel açılmıyor), tur geçici blok bölümünü sessizce 0 sayıyordu
# (WSL CSF 16.33'te ölçüldü, 2026-11-29). IPv6 satırı IPv4 tekillerden ÖNCE: eski motor bütün bölümü terk ediyordu
mk ipv6tb; printf '%s|2001:db8:1::1||inout|3600|lfd - (sshd) Failed SSH login from 2001:db8:1::1 (Unknown): 10 in the last 3600 secs\n' "$NOW" >> "$T"
for x in 1 2 3; do printf '%s|151.80.7.%s||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.%s\n' "$NOW" "$x" "$x" >> "$T"; done
mcheck "IPv6 geçici ban: durum çıktısı yine çıkar (geçerli JSON, geçici liste satır sayısına IPv6 satırı da girer)" "run --status --json 2>/dev/null | node -e 'let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{const j=JSON.parse(s);process.exit(j.ok&&j.usage.temp[0]===4?0:1)})'"
quiet
mcheck "IPv6 geçici ban: tur IPv4 geçici tekilleri yine sayar (3 geçici tekil → geçici blok banı)" "grep -q '|151.80.7.0/24|' '$T'"
# AYNI ARALIKTA İKİ BAN (1.15.174): elle geçici /24 (csf.tempban) ve başkasının kalıcı satırı (lfd NETBLOCK, csf.deny) birlikte. Önce
# "Banı kaldır" csf.deny satırını seçiyordu: panelde "geçici · 53 dk kaldı" yazan banın kaldırılması lfd'nin kalıcı satırını silip geçici
# banı bırakıyordu (WSL CSF 16.33'te ölçüldü). Şimdi katman (--layer) verilmeden ikisi de varsa hiçbiri kalkmaz
ub2() { printf '%s\n' "151.80.7.0/24 # lfd: (NETBLOCK) 151.80.7.0/24 (FR/France/-) has had more than 4 blocks in the last 86400 secs - $DT" >> "$D"
        printf '%s|151.80.7.0/24||inout|3600|csf_autogroup: elle geçici /24 ban (root)\n' "$NOW" >> "$T"; }
mk ub2; ub2; quiet --action unban 151.80.7.0/24
mcheck "iki ban, katmansız kaldırma: hiçbiri kalkmaz" "grep -q '^151.80.7.0/24 ' '$D' && grep -q '|151.80.7.0/24|' '$T'"
quiet --action unban 151.80.7.0/24 --layer temp
mcheck "iki ban, --layer temp: yalnız geçici ban kalkar, kalıcı satır durur" "grep -q '^151.80.7.0/24 ' '$D' && ! grep -q '|151.80.7.0/24|' '$T'"
mk ub2p; ub2; quiet --action unban 151.80.7.0/24 --layer perm
mcheck "iki ban, --layer perm: yalnız kalıcı satır kalkar, geçici ban durur" "! grep -q '^151.80.7.0/24 ' '$D' && grep -q '|151.80.7.0/24|' '$T'"
mk ub1; printf '%s|151.80.7.0/24||inout|3600|csf_autogroup: elle geçici /24 ban (root)\n' "$NOW" >> "$T"; quiet --action unban 151.80.7.0/24
mcheck "tek ban (yalnız geçici), katmansız kaldırma: eskisi gibi kalkar" "! grep -q '|151.80.7.0/24|' '$T'"
# KAPSANAN TEKİLLER SİLİNMEZ (1.15.175, kullanıcı kararı 2026-11-29): blok banı tekilleri zaten kapsar; blok kalkınca her biri ayrı ayrı
# banlı kalır. Önce otomatik kalıcı blok banı ve elle aralık banı tekilleri csf.deny'den, kalıcı kapsamdaki geçici tekilleri geçici
# listeden siliyor; geri yükleme bunu telafi ediyordu (lin'de 2 ayda 50 tekil). Kaldırmada --singles içindeki tek IP banlarını da kaldırır
# (sgl_inside: "do not delete" tekil hariç), --restore-plan "in" aynı listeyi verir
mk ksauto; for x in 1 2 3; do single 151.80.7.$x sshd; done; printf '%s|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9\n' "$NOW" >> "$T"; quiet
mcheck "otomatik kalıcı blok banı: tekiller csf.deny'de kalır, kapsamdaki geçici tekil geçici listede kalır" "grep -q '^151.80.7.0/24 ' '$D' && [ \"\$(grep -cE '^151\.80\.7\.[123] ' '$D')\" = 3 ] && grep -q '|151.80.7.9|' '$T' && ! grep -q '\"type\":\"clean_temp\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mk ksman; for x in 1 2; do single 151.80.7.$x sshd; done; printf '%s|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9\n' "$NOW" >> "$T"
printf '151.80.7 %s\n' "$(date +%F)" >> "$C"; quiet --action ban16 151.80
mcheck "elle /16 banı: tekiller, geçici tekil ve izleme satırı yerinde; geri yükleme dosyası yazılmaz" "grep -q '^151.80.0.0/16 ' '$D' && [ \"\$(grep -cE '^151\.80\.7\.[12] ' '$D')\" = 2 ] && grep -q '|151.80.7.9|' '$T' && grep -q '^151.80.7 ' '$C' && [ ! -e '$R/var/lib/csf_autogroup/restore/151.80.0.0_16' ]"
mk ksun; for x in 1 2 3; do single 151.80.7.$x sshd; done; printf '%s\n' "151.80.7.4 # elle: ofis - do not delete - $DT" >> "$D"
printf '%s|151.80.7.9||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.9\n' "$NOW" >> "$T"; quiet --action ban24 151.80.7
RPL=$(run --restore-plan 151.80.7.0/24 2>/dev/null)
mcheck "kaldırma önizlemesi \"in\": içindeki kalıcı ve geçici tekiller, do not delete tekil hariç" "printf '%s' '$RPL' | node -e 'let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{const j=JSON.parse(s),a=j.in.map(x=>x.ip+x.k).sort().join();process.exit(a===\"151.80.7.1p,151.80.7.2p,151.80.7.3p,151.80.7.9t\"?0:1)})'"
quiet --action unban 151.80.7.0/24
mcheck "blok kaldırma (--singles yok): tekiller yerinde kalır" "! grep -q '^151.80.7.0/24 ' '$D' && [ \"\$(grep -cE '^151\.80\.7\.[1234] ' '$D')\" = 4 ] && grep -q '|151.80.7.9|' '$T'"
quiet
mcheck "blok kaldırma (--singles yok): eşiği dolduran tekiller sonraki turda bloğu yeniden banlatır" "grep -q '^151.80.7.0/24 ' '$D'"
quiet --action unban 151.80.7.0/24 --singles
mcheck "blok kaldırma --singles: kalıcı ve geçici tekiller kalkar, do not delete tekil kalır, olay singles sayısını taşır" "! grep -qE '^151\.80\.7\.[123] ' '$D' && grep -q '^151.80.7.4 ' '$D' && ! grep -q '|151.80.7.9|' '$T' && grep -q '\"type\":\"manual_unban\",\"cidr\":\"151.80.7.0/24\".*\"singles\":4' '$R/var/lib/csf_autogroup/events.jsonl'"
# İZİNLİ IP'Lİ BLOK (1.15.176, kullanıcı kararı 2026-11-29; lfd NETBLOCK da böyle): izni ban altında da geçen kayıt (csf.allow tam izin,
# geçici izin, gelişmiş çift satır) bloğun banını ENGELLEMEZ — izinli geçer, kalanı kapanır; izni banla kesilecek kayıt (csf.ignore, tek
# yönlü gelişmiş satır, Imunify, sunucu IP'si) bugünkü gibi atlatır. Gerçek trafikle ölçüldü (WSL CSF 16.33). Aralığın tamamına izin
# veren kayıt da atlatır (ban hiçbir şeyi kesmezdi)
wlb() { for x in 1 2 3; do single 151.80.7.$x sshd; done; }
mk wlpass; printf '151.80.7.50 # ofis\n' >> "$A"; wlb; quiet
mcheck "izinli IP'li blok: csf.allow tam izinli IP varken blok banlanır, olay izinliyi taşır (wlp)" "grep -q '^151.80.7.0/24 ' '$D' && grep '\"type\":\"add24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"wlp\":\"csf.allow: 151.80.7.50 (ofis)\"'"
mk wlpair; printf 'tcp|in|d=22|s=151.80.7.50 # ssh ofis\ntcp|out|s=22|d=151.80.7.50 # ssh ofis\n' >> "$A"; wlb; quiet
mcheck "izinli IP'li blok: gelişmiş çift satır varken blok banlanır" "grep -q '^151.80.7.0/24 ' '$D'"
mk wl1way; printf 'tcp|in|d=22|s=151.80.7.50 # ssh ofis\n' >> "$A"; wlb; quiet
mcheck "izinli IP'li blok: tek yönlü gelişmiş satır varken blok atlanır (izinli de kesilirdi)" "! grep -q '^151.80.7.0/24 ' '$D' && grep -q '\"type\":\"skip_wl\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mk wlign; printf '151.80.7.50 # yoksay\n' >> "$R/etc/csf/csf.ignore"; wlb; quiet
mcheck "izinli IP'li blok: csf.ignore'daki IP varken blok atlanır (csf.ignore güvenlik duvarı izni değil)" "! grep -q '^151.80.7.0/24 ' '$D' && grep -q '\"type\":\"skip_wl\"' '$R/var/lib/csf_autogroup/events.jsonl'"
mk wlwhole; printf '151.80.7.0/24 # musteri ag\n' >> "$A"; quiet --action ban24 151.80.7
mcheck "izinli IP'li blok: aralığın tamamı izinliyken elle ban izin çakışmasıyla durur" "! grep -q '^151.80.7.0/24 ' '$D'"
mk wltemp; printf '151.80.7.50 # ofis\n' >> "$A"; for x in 1 2 3; do printf '%s|151.80.7.%s||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.%s\n' "$NOW" "$x" "$x" >> "$T"; done; quiet
mcheck "izinli IP'li blok: geçici blok banı da konur, olay izinliyi taşır" "grep -q '|151.80.7.0/24|' '$T' && grep '\"type\":\"temp24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"wlp\":'"
mk wlman; printf '151.80.7.50 # ofis\n' >> "$A"
mcheck "izinli IP'li blok: ban penceresi verisi izinliyi wlp'de verir (wl boş), elle ban zorlamasız konur" "run --inside 151.80.7.0/24 --json 2>/dev/null | grep -q '\"wl\":\"\",\"wl_retry\":false,\"wlp\":\"csf.allow: 151.80.7.50 (ofis)\"' && run --action ban24 151.80.7 2>&1 | grep -q 'izinli 1 kayıt geçmeye devam eder' && grep -q '^151.80.7.0/24 ' '$D'"
# YAVAŞ YAYILAN İHLAL (1.15.177, RULE_B24_SLOW_WIN; kullanıcı kararı 2026-11-29): aynı anda olmasa da 72 saatte 3 farklı IP geçici banlanırsa 12 saatlik
# geçici blok banı; kalıcıya almaz; bloğun son kararından önceki banlar sayılmaz. lin'in verisinde "aynı anda" ölçütü bir bloktan her gün
# bir IP gelen saldırıyı kaçırıyordu. Banlar lfd günlüğünde (tw): 60, 40, 20 saat önce, birer saat — hiç çakışmıyor
HS=3600
tw slow1 1800 151.80.7.1:$((60*HS)):$HS 151.80.7.2:$((40*HS)):$HS 151.80.7.3:$((20*HS)):$HS; printf '%s\n' RULE_B24_SLOW_ON=1 RULE_B24_SLOW_WIN=72 >> "$R/app/config.env"
mcheck "yavaş ihlal: IP kartı aynı sayıyı verir (w 3, pencere 72)" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"w\":3,\"wh\":72,'"
quiet
mcheck "yavaş ihlal: 72 saatte çakışmayan 3 geçici ban → geçici blok banı, olay slow taşır" "twban && grep '\"type\":\"temp24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"slow\":72'"
tw slowoff 1800 151.80.7.1:$((60*HS)):$HS 151.80.7.2:$((40*HS)):$HS 151.80.7.3:$((20*HS)):$HS; echo "RULE_B24_SLOW_ON=0" >> "$R/app/config.env"; quiet
mcheck "yavaş ihlal: RULE_B24_SLOW_ON=0 iken banlanmaz" "! twban"
tw slowold 1800 151.80.7.1:$((100*HS)):$HS 151.80.7.2:$((90*HS)):$HS 151.80.7.3:$((80*HS)):$HS; printf '%s\n' RULE_B24_SLOW_ON=1 RULE_B24_SLOW_WIN=72 >> "$R/app/config.env"; quiet
mcheck "yavaş ihlal: pencere dışındaki (80–100 saat önce) banlar sayılmaz" "! twban"
tw slowlb 1800 151.80.7.1:$((60*HS)):$HS 151.80.7.2:$((40*HS)):$HS 151.80.7.3:$((20*HS)):$HS; printf '%s\n' RULE_B24_SLOW_ON=1 RULE_B24_SLOW_WIN=72 >> "$R/app/config.env"
printf '{"t":%s,"type":"manual_unban","cidr":"151.80.7.0/24","by":"root"}\n' "$(( $(date +%s) - 30 * HS ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; quiet
mcheck "yavaş ihlal: bloğun son kararından (30 sa önce elle kaldırma) önceki banlar sayılmaz" "! twban"
tw slowwat 1800 151.80.7.1:$((60*HS)):$HS 151.80.7.2:$((40*HS)):$HS 151.80.7.3:$((20*HS)):$HS; printf '%s\n' RULE_B24_SLOW_ON=1 RULE_B24_SLOW_WIN=72 >> "$R/app/config.env"; printf '151.80.7 %s\n' "$(date -d '-5 days' +%F)" >> "$C"; quiet
mcheck "yavaş ihlal: izlenen blokta da yalnız geçici ban (kalıcıya almaz)" "twban && ! grep -q '^151.80.7.0/24' '$D' && ! grep -q '\"type\":\"promote\"' '$R/var/lib/csf_autogroup/events.jsonl'"
# lfd'NİN AĞ BANI (LF_NETBLOCK, 1.15.178): lfd'nin kendi koyduğu "lfd: (NETBLOCK)" satırı Aktif aralık banlarında lfdnet türüyle, Geçmiş'te
# lfd_netblock olayıyla (yalnız eklenti çalışırken yeni konanlar; ilk tur duranları sessizce işaretler); Ayarlar kapatmayı önerir (--config
# netblock off; açma yalnız eklentinin kapattığını geri alır); kaldırma penceresi lfd'nin bu blok için tuttuğu sayacı söyler (rplan "nb").
# lfd yeniden başlatma köke özel taklit systemctl'e gider: gerçek CSF kurulu test makinesinde lfd'ye dokunulmasın
nbk() { mk "$1"; kok_on || return 0; mkdir -p "$R/bin"; printf '%s\n' '#!/bin/bash' "echo \"\$*\" >> '$R/systemctl.log'" > "$R/bin/systemctl"; chmod +x "$R/bin/systemctl"
    printf '%s\n' 'LF_NETBLOCK = "1"' 'LF_NETBLOCK_COUNT = "4"' 'LF_NETBLOCK_INTERVAL = "86400"' 'LF_NETBLOCK_CLASS = "C"' >> "$R/etc/csf/csf.conf"; }
nbl() { printf '%s\n' "$1 # lfd: (NETBLOCK) $1 (FR/France/-) has had more than 4 blocks in the last 86400 secs - $DT" >> "$D"; }
nbk nbgrp; nbl 151.80.7.0/24; for x in 1 2 3; do single 151.80.7.$x sshd; done
mcheck "lfd ağ banı: Aktif banlar listesinde lfdnet türüyle, eski blok sayılmaz" "run --status --json 2>/dev/null | grep -o '{[^{}]*\"151.80.7.0/24\"[^{}]*}' | grep '\"kind\":\"lfdnet\"' | grep -vq '\"old\":true'"
# STANDART (1.16.57): CSF'te duran HER aralık banı Aktif banlar'da. Eklenti dışı satır (elle ya da başka araçla eklenmiş: "SPAM REQUEST",
# yorumsuz) ext türüyle ve notuyla, "do not delete" işaretiyle; eklenti dışı geçici aralık banı kalan süresiyle, port başına satırları tek
# kayıt. Önce listeye hiç girmiyordu (canlı 104.28.0.0/16: kaldırılacak yer yoktu; sunucu kopyasında 178 aralık satırının 144'ü)
mk extgrp; kok_on && { printf '%s\n' "151.80.0.0/16 # SPAM REQUEST - do not delete" "151.81.3.0/24" "151.82.4.0/24 # Auto-grouped /24: 3 IP - $DT" >> "$D"
    xn=$(date +%s); printf '%s\n' "$xn|151.83.0.0/24||inout|3600|elle geçici aralık" "$xn|151.83.0.0/24|22|in|7200|elle geçici aralık" >> "$T"; dump extgrp; }   # dump: ekran tablosu (render.js) her .status.json için .lookup.json da ister
mcheck "STANDART: CSF'teki her aralık banı Aktif banlar'da (csf.deny + geçici liste = liste)" "node '$REPO/tests/durum-tablosu/aralik-say.js' '$W/out/extgrp.status.json' '$D' '$T'"
mcheck "eklenti dışı satır: ext türü, notu, do not delete işareti; tekil sayısı yok; eski blok sayılmaz" "grep -o '{[^{}]*\"151.80.0.0/16\"[^{}]*}' '$W/out/extgrp.status.json' | grep '\"kind\":\"ext\"' | grep '\"dnd\":true' | grep '\"note\":\"SPAM REQUEST - do not delete\"' | grep '\"n\":0' | grep -vq '\"old\"'"
mcheck "eklenti dışı geçici aralık banı: tek kayıt, ext türü, en geç bitişin kalan süresi" "[ \$(grep -o '\"cidr\":\"151.83.0.0/24\"' '$W/out/extgrp.status.json' | wc -l) = 1 ] && grep -o '{[^{}]*\"151.83.0.0/24\"[^{}]*}' '$W/out/extgrp.status.json' | grep '\"kind\":\"ext\"' | grep -Eq '\"ttl\":7([01][0-9]{2}|200)[,}]'"
nbk nbev; nbl 151.80.7.0/24; quiet
mcheck "lfd ağ banı: ilk tur duranı Geçmiş'e yazmaz (güncelleme anı)" "! grep -q '\"lfd_netblock\"' '$R/var/lib/csf_autogroup/events.jsonl' 2>/dev/null"
nbl 151.80.8.0/24; quiet
mcheck "lfd ağ banı: sonradan konan Geçmiş'e bir kez lfd_netblock olarak" "[ \$(grep -c '\"type\":\"lfd_netblock\",\"cidr\":\"151.80.8.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl') = 1 ] && ! grep -q '\"lfd_netblock\",\"cidr\":\"151.80.7' '$R/var/lib/csf_autogroup/events.jsonl' && quiet && [ \$(grep -c '\"lfd_netblock\"' '$R/var/lib/csf_autogroup/events.jsonl') = 1 ]"
# 1.16.27: lfd'nin yeni ağ banı tur bildirimine de girer (önce yalnız Geçmiş'te); satır = blok, lfd'nin sebebi, IP'ler; ilk tur duranı bildirilmez
allm() { local f; for f in "$R"/mails/*.eml; do [ -e "$f" ] && awk '/^Content-Type: text\/plain/ { f = 1 } f && /^--/ { exit } f && !/^Content-/ && NF' "$f" | base64 -d 2>/dev/null; done; }
mkm nbmail 1; kok_on && printf '%s\n' 'LF_NETBLOCK = "1"' 'LF_NETBLOCK_COUNT = "4"' 'LF_NETBLOCK_INTERVAL = "86400"' 'LF_NETBLOCK_CLASS = "C"' >> "$R/etc/csf/csf.conf"
nbl 151.80.7.0/24; quiet; nbl 151.80.8.0/24; quiet
mcheck "lfd ağ banı: yeni konan tur bildiriminde (blok, lfd'nin sebebi); ilk tur duranı bildirilmez" "allm | grep -q '151.80.8.0/24 -> (NETBLOCK) has had more than 4 blocks' && ! allm | grep -q '151.80.7.0/24 -> '"
# haftalık özet grafikle aynı sınıfla sayar (evcls): lfd'nin ağ banı blok banı, "yeni banlar" listesinde kendi adıyla (önce ikisinde de yoktu)
kok_on && run --digest > "$W/out/nbmail.dg" 2>&1
mcheck "lfd ağ banı: haftalık özette blok banı sayılır ve yeni banlar listesinde" "grep -qE '(^|[^0-9])1 blok / aralık banı' '$W/out/nbmail.dg' && grep -q '151.80.8.0/24' '$W/out/nbmail.dg'"
nbk nboff
mcheck "lfd ağ banı: Ayarlar verisi açık, eklentinin değil" "run --config get --json 2>/dev/null | grep -q '\"netblock\":{\"on\":1,\"cls\":\"C\",\"cnt\":4,\"int\":86400,\"mine\":0'"
mcheck "lfd ağ banı: kapatma csf.conf'u değiştirir, lfd yeniden başlar, ayar geçmişine yazılır" "run --config netblock off >/dev/null 2>&1 && grep -q '^LF_NETBLOCK = \"0\"' '$R/etc/csf/csf.conf' && grep -q 'restart lfd' '$R/systemctl.log' && grep '\"type\":\"config\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q 'CSF_NETBLOCK' && run --config get --json 2>/dev/null | grep -q '\"netblock\":{\"on\":0,[^}]*\"mine\":1'"
mcheck "lfd ağ banı: eklentinin kapattığı geri açılır" "run --config netblock on >/dev/null 2>&1 && grep -q '^LF_NETBLOCK = \"1\"' '$R/etc/csf/csf.conf' && [ ! -e '$R/var/lib/csf_autogroup/netblock.off' ]"
nbk nbhand; sed -i 's/^LF_NETBLOCK = "1"/LF_NETBLOCK = "0"/' "$R/etc/csf/csf.conf"
mcheck "lfd ağ banı: kullanıcının kapattığını eklenti açmaz" "! run --config netblock on >/dev/null 2>&1; grep -q '^LF_NETBLOCK = \"0\"' '$R/etc/csf/csf.conf' && [ ! -s '$R/systemctl.log' ]"
nbk nbplan; quiet --action ban24 151.80.7; for x in 1 2 3; do printf '151.80.7.%s|0|%s|lfd: test\n' "$x" "$(( $(date +%s) - 600 ))" >> "$R/var/lib/csf/csf.tempip"; done
printf '151.80.9.1|0|%s|lfd: test\n151.80.7.4|0|%s|lfd: eski\n' "$(date +%s)" "$(( $(date +%s) - 90000 ))" >> "$R/var/lib/csf/csf.tempip"
mcheck "lfd ağ banı: kaldırma planı lfd'nin bu blok için tuttuğu sayacı verir (pencere içi, yalnız blok)" "run --restore-plan 151.80.7.0/24 2>/dev/null | grep -q '\"nb\":{\"n\":3,\"c\":4,\"h\":24}'"
# lfd'nin banının IP'leri lfd'nin kısa geçici banları: kaldırırken kalıcı tekil diye geri yüklenmez (WSL'de gerçek lfd ile görüldü), olay IP'leri yine taşır
nbl 151.80.6.0/24; printf '{"t":%s,"type":"lfd_netblock","cidr":"151.80.6.0/24","why":"(NETBLOCK)","n":2,"ips":[{"ip":"151.80.6.1","why":"(sshd) Failed SSH login"},{"ip":"151.80.6.2","why":"(sshd) Failed SSH login"}]}\n' "$(date +%s)" >> "$R/var/lib/csf_autogroup/events.jsonl"
mcheck "lfd ağ banı: kaldırmada geri yüklenecek tekil yok, kaldırma kaydı IP'leri taşır" "run --restore-plan 151.80.6.0/24 2>/dev/null | grep -q '\"ips\":\[\]' && run --action unban 151.80.6.0/24 --restore >/dev/null 2>&1 && ! grep -q '^151.80.6.1 ' '$D' && grep '\"type\":\"manual_unban\",\"cidr\":\"151.80.6.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '151.80.6.1'"
# GEÇİCİ BLOK BANI SÜRESİ (RULE_B24_SAME_DUR, 1.15.179; önce kodda sabit 43200): varsayılan "CSF ile aynı" = LF_TRIGGER açıkken LF_TRIGGER_PERM saniyesi
# (csf.conf açıklaması + lfd ~1685, ölçüldü); CSF'te tek süre yoksa (LF_TRIGGER 0 ya da PERM 1 = kalıcı) 12 saat; saat seçilirse o. csf.tempban'ın
# süre alanı, olayın ttl'i ve ayar ekranının verisi (tblk) aynı işlevden (temp_block_sec)
tbk() { mk "$1"; kok_on || return 0; for x in 1 2 3; do printf '%s|151.80.7.%s||in|3600|lfd: (sshd) Failed SSH login from 151.80.7.%s\n' "$NOW" "$x" "$x" >> "$T"; done; }
tbk tbcsf; printf '%s\n' 'LF_TRIGGER = "10"' 'LF_TRIGGER_PERM = "7200"' >> "$R/etc/csf/csf.conf"; quiet
mcheck "geçici blok banı süresi: varsayılan CSF ile aynı (LF_TRIGGER_PERM 7200), olay ve ayar ekranı aynı süreyi söyler" "grep -q '|151.80.7.0/24||in|7200|' '$T' && grep '\"type\":\"temp24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"ttl\":7200' && run --config get --json 2>/dev/null | grep -q '\"tblk\":{\"s\":7200,\"src\":\"csf\"'"
tbk tbperm; printf '%s\n' 'LF_TRIGGER = "10"' 'LF_TRIGGER_PERM = "1"' >> "$R/etc/csf/csf.conf"; quiet
mcheck "geçici blok banı süresi: CSF kalıcı banlıyorsa (PERM 1) eklentinin varsayılanı 12 saat" "grep -q '|151.80.7.0/24||in|43200|' '$T' && run --config get --json 2>/dev/null | grep -q '\"tblk\":{\"s\":43200,\"src\":\"def\"'"
tbk tbset; printf '%s\n' 'LF_TRIGGER = "10"' 'LF_TRIGGER_PERM = "7200"' >> "$R/etc/csf/csf.conf"; echo "RULE_B24_SAME_DUR=6" >> "$R/app/config.env"; quiet
mcheck "geçici blok banı süresi: Ayarlar'da seçilen saat CSF'in süresinden önce gelir (6 sa), mail ve csf yorumu süreyi yazar" "grep -q '|151.80.7.0/24||in|21600|.*(6 sa)' '$T' && run --config get --json 2>/dev/null | grep -q '\"tblk\":{\"s\":21600,\"src\":\"set\"' && grep -q 'OTOMATİK GEÇİCİ BAN (blok): 151.80.7.0/24 (3 geçici tekil ban (aynı anda)) \[6 sa\]' '$R/autogroup.log'"
mcheck "geçici blok banı süresi: geçersiz değer reddedilir" "! run --config set RULE_B24_SAME_DUR=5 >/dev/null 2>&1 && run --config set RULE_B24_SAME_DUR=24 >/dev/null 2>&1 && grep -q '^RULE_B24_SAME_DUR=24' '$R/app/config.env'"
# YAVAŞ YAYILAN İHLALDE KALICIYA ALMA (RULE_B24_SLOW_REP, 1.15.180, kullanıcı kararı 2026-11-29): izlemede N. yavaş geçici banda blok kalıcı +
# silinmez. Zincir olay kaydından (rng_chain; 1.16.8'den beri birimin izlemedeki bütün otomatik geçici banları): ardışık banlar arası izleme süresini aşmaz; kalıcı ban / İzlemeden çıkar sıfırlar, elle kaldırma
# sıfırlamaz. slp KÖK K: blokta K eski yavaş geçici ban (son 5 günden geriye 5'er gün arayla) + izleme kaydı + yeni yavaş tetik (60/40/20 sa önce)
slp() { tw "$1" 1800 151.80.7.1:$((60*HS)):$HS 151.80.7.2:$((40*HS)):$HS 151.80.7.3:$((20*HS)):$HS; kok_on || return 0
    printf '%s\n' RULE_B24_SLOW_ON=1 RULE_B24_SLOW_WIN=72 >> "$R/app/config.env"; printf '151.80.7 %s\n' "$(date -d '-5 days' +%F)" >> "$C"; local i
    for i in $(seq "$2" -1 1); do printf '{"t":%s,"type":"temp24","cidr":"151.80.7.0/24","n":3,"ttl":43200,"slow":72}\n' "$(( $(date +%s) - (5 * i) * 86400 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; done; }
slpn() { grep -c "\"type\":\"$2\",\"cidr\":\"151.80.7.0/24\"" "$R/var/lib/csf_autogroup/events.jsonl" 2>/dev/null; }
slp slowp5 4; quiet
mcheck "yavaş ihlal kalıcıya alma: izlemede 5. yavaş banda kalıcı + silinmez, csf yorumu ve olay kaçıncı olduğunu söyler" "grep -q '^151.80.7.0/24 .*3 gün içinde geçici banlandı (aynı anda değil), izlemede 5. geçici ban.*do not delete' '$D' && grep '\"type\":\"promote\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"lv\":\"b24\",\"path\":\"slow\".*\"slow\":72,\"rk\":5,\"dnd\":true' && [ \$(slpn x temp24) = 4 ]"
slp slowp3 2; run --lookup 151.80.7.9 --json > "$W/out/slowp3.lookup.json" 2>/dev/null; quiet
mcheck "yavaş ihlal kalıcıya alma: 3. yavaş ban yalnız geçici; İzlenenler satırı kuralı ve zinciri verir (blok · dağınık yol, tekrar 5, zincirde 3)" "[ \$(slpn x temp24) = 3 ] && ! grep -q '^151.80.7.0/24 ' '$D' && run --status --json 2>/dev/null | grep -q '\"prefix\":\"151.80.7\"[^}]*\"lv\":\"b24\",\"path\":\"slow\",\"rep\":5,\"dnd\":true,\"auto\":true,\"k\":3'"
slp slowpf 4; printf '{"t":%s,"type":"manual_forget","cidr":"151.80.7.0/24","by":"root"}\n' "$(( $(date +%s) - 4 * 86400 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; quiet
mcheck "yavaş ihlal kalıcıya alma: İzlemeden çıkar zinciri sıfırlar (yalnız geçici)" "! grep -q '^151.80.7.0/24 ' '$D' && [ \$(slpn x temp24) = 5 ]"
slp slowpu 4; printf '{"t":%s,"type":"manual_unban","cidr":"151.80.7.0/24","by":"root"}\n' "$(( $(date +%s) - 4 * 86400 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; quiet
mcheck "yavaş ihlal kalıcıya alma: elle kaldırma zinciri sıfırlamaz (5. banda yine kalıcı)" "grep -q '^151.80.7.0/24 .*izlemede 5. geçici ban' '$D'"
slp slowp0 4; echo "RULE_B24_SLOW_REP=0" >> "$R/app/config.env"; quiet
mcheck "yavaş ihlal kalıcıya alma: 0 = hiç (yalnız geçici)" "! grep -q '^151.80.7.0/24 ' '$D' && [ \$(slpn x temp24) = 5 ]"
slp slowpg 0; for i in 4 3 2 1; do printf '{"t":%s,"type":"temp24","cidr":"151.80.7.0/24","n":3,"ttl":43200,"slow":72}\n' "$(( $(date +%s) - (300 + i) * 86400 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; done; quiet
mcheck "yavaş ihlal kalıcıya alma: izleme süresinden (180 gün) eski zincir sayılmaz" "! grep -q '^151.80.7.0/24 ' '$D' && [ \$(slpn x temp24) = 5 ]"
# YAVAŞ YOLUN EŞİĞİ (RULE_B24_SLOW_N, 1.15.183; önce RULE_B24_SAME_N'e bağlıydı): slp'nin yeni tetiği 72 saatte 3 farklı IP
slp slowsn4 0; echo "RULE_B24_SLOW_N=4" >> "$R/app/config.env"; run --config get --json > "$W/out/slowsn4.cfg.json" 2>/dev/null; quiet
mcheck "yavaş yolun eşiği: 4 IP seçiliyse 3 farklı IP banlatmaz (aynı anda eşiği 3 kalsa da), IP kartı o yolun eşiğini verir" "[ \$(slpn x temp24) = 0 ] && run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"p\":\"slow\",\"n\":[0-9]*,\"t\":4,\"r\":2,\"h\":72'"
slp slowsn3 0; printf '%s\n' "RULE_B24_SAME_N=4" "RULE_B24_SLOW_N=3" >> "$R/app/config.env"; quiet
mcheck "yavaş yolun eşiği: aynı anda eşiği 4 iken yavaş yol kendi eşiğiyle (3) banlatır" "[ \$(slpn x temp24) = 1 ] && grep '\"type\":\"temp24\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"slow\":72'"
# RULE_B24_SLOW_N düz sayı (1.15.187); aynı anda eşiğine bağlı değil.
slp slowunset 0; echo "RULE_B24_SAME_N=4" >> "$R/app/config.env"; quiet
mcheck "yavaş yolun eşiği: yazılmamışsa 3 (aynı anda eşiği 4'e gizlice bağlı değil) — 3 farklı IP banlatır" "[ \$(slpn x temp24) = 1 ]"
# AYNI ANDA YOLUNDA KALICIYA ALMA SAYISI (RULE_B24_SAME_REP, 1.15.183; önce sabit 2) ve SİLİNMEZ İŞARETİ (RULE_B24_SAME_DND; önce her zaman).
# spr KÖK K: izlenen blokta K eski geçici blok banı (olay kaydı) + aynı anda 3 çakışan geçici tekil ban
spr() { tw "$1" 1800 151.80.7.1:1500:600 151.80.7.2:1400:600 151.80.7.3:1300:600; kok_on || return 0
    printf '151.80.7 %s\n' "$(date -d '-5 days' +%F)" >> "$C"; local i
    for i in $(seq "$2" -1 1); do printf '{"t":%s,"type":"temp24","cidr":"151.80.7.0/24","n":3,"ttl":43200}\n' "$(( $(date +%s) - (5 * i) * 86400 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; done; }
spr sprm2 1; quiet
mcheck "kalıcıya alma: varsayılan izlemede 2. kez, csf yorumu ve olay kaçıncı olduğunu ve silinmezi söyler" "grep -q '^151.80.7.0/24 # Auto-grouped from temp /24: 3 geçici tekil ban (aynı anda), izlemede 2. geçici ban - kalıcı ban - do not delete' '$D' && grep '\"type\":\"promote\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"lv\":\"b24\",\"path\":\"same\".*\"rk\":2,\"dnd\":true'"
spr sprm3a 1; echo "RULE_B24_SAME_REP=3" >> "$R/app/config.env"; quiet
mcheck "kalıcıya alma: 3 seçiliyse izlemedeki 2. geçici banda yalnız geçici" "! grep -q '^151.80.7.0/24 ' '$D' && [ \$(slpn x temp24) = 2 ]"
spr sprm3b 2; echo "RULE_B24_SAME_REP=3" >> "$R/app/config.env"; quiet
mcheck "kalıcıya alma: 3 seçiliyse izlemedeki 3. geçici banda kalıcı" "grep -q '^151.80.7.0/24 .*izlemede 3. geçici ban' '$D'"
spr sprm0 3; echo "RULE_B24_SAME_REP=0" >> "$R/app/config.env"; quiet
mcheck "kalıcıya alma: 0 = hiç, izlemede de geçici" "! grep -q '^151.80.7.0/24 ' '$D' && [ \$(slpn x temp24) = 4 ]"
spr sprdnd 1; echo "RULE_B24_SAME_DND=0" >> "$R/app/config.env"; quiet
mcheck "kalıcıya alma: silinmez işareti kapalıysa csf satırında do not delete yok, olay dnd false" "grep -q '^151.80.7.0/24 .*izlemede 2. geçici ban' '$D' && ! grep '^151.80.7.0/24 ' '$D' | grep -qi 'do not delete' && grep '\"type\":\"promote\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"dnd\":false'"
# ── 1.16.0: HER YOLUN KENDİ AYARI (ortak ayar yok) ve yol başına aç / kapa ──────────────────────────────────────────────────────────
# Geçici ban süresi yol başına (RULE_B24_<YOL>_DUR): dağınık yolun süresi değişince aynı anda yolununki değişmez, tersi de
slp yoldurs 0; echo "RULE_B24_SLOW_DUR=6" >> "$R/app/config.env"; quiet
mcheck "yol başına süre: dağınık yolun kendi süresi (6 sa) geçici blok banına ve olaya yazılır" "grep -q '|151.80.7.0/24||in|21600|' '$T' && grep '\"type\":\"temp24\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' | tail -n 1 | grep -q '\"ttl\":21600'"
tbk yoldurm; echo "RULE_B24_SLOW_DUR=6" >> "$R/app/config.env"; run --config get --json > "$W/out/yoldurm.cfg.json" 2>/dev/null; quiet
mcheck "yol başına süre: dağınık yolun süresi aynı anda yolunu değiştirmez (12 sa); ayar okuması iki süreyi ayrı verir" "grep -q '|151.80.7.0/24||in|43200|' '$T' && grep -q '\"tblk\":{\"s\":43200,\"src\":\"def\",\"tp\":\"[^\"]*\",\"ss\":21600,\"ssrc\":\"set\",\"csf\":43200,\"csrc\":\"def\"}' '$W/out/yoldurm.cfg.json'"
# Silinmez işareti yol başına (RULE_B24_<YOL>_DND)
slp yoldnds 4; echo "RULE_B24_SLOW_DND=0" >> "$R/app/config.env"; quiet
mcheck "yol başına silinmez: dağınık yolda kapalıysa o yoldan kalıcıya alınan blok işaret almaz (aynı anda yolunun ayarı açık kalsa da)" "grep -q '^151.80.7.0/24 ' '$D' && ! grep '^151.80.7.0/24 ' '$D' | grep -q 'do not delete' && grep '\"type\":\"promote\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' | grep -q '\"dnd\":false'"
spr yoldndm 1; echo "RULE_B24_SLOW_DND=0" >> "$R/app/config.env"; quiet
mcheck "yol başına silinmez: dağınık yolun ayarı aynı anda yolunu etkilemez (işaret alır)" "grep '^151.80.7.0/24 ' '$D' | grep -q 'do not delete'"
# Yol başına aç / kapa (RULE_B24_<YOL>_ON): devre dışı yol hiç tetiklemez, öteki yollar çalışır
tbk yolsameoff; echo "RULE_B24_SAME_ON=0" >> "$R/app/config.env"; quiet
mcheck "yol anahtarı: aynı anda yolu devre dışıyken aynı anda 3 geçici ban bloğu banlatmaz" "! grep -q '|151.80.7.0/24|' '$T' && [ \$(slpn x temp24) = 0 ]"
slp yolsameoff2 0; echo "RULE_B24_SAME_ON=0" >> "$R/app/config.env"; quiet
mcheck "yol anahtarı: aynı anda yolu devre dışıyken dağınık yol çalışmaya devam eder" "[ \$(slpn x temp24) = 1 ]"
mk yolpermoff; kok_on && { for x in 1 2 3; do single 151.80.7.$x sshd; done; echo "RULE_B24_PERM_ON=0" >> "$R/app/config.env"; }; quiet
mcheck "yol anahtarı: kalıcı tekil yolu devre dışıyken 3 kalıcı tekil bloğu banlatmaz" "! grep -q '^151.80.7.0/24 ' '$D'"
mk yolpermon; kok_on && { for x in 1 2 3; do single 151.80.7.$x sshd; done; }; quiet
mcheck "yol anahtarı: aynı veriyle yol etkinken blok kalıcı banlanır (karşı denetim)" "grep -q '^151.80.7.0/24 ' '$D'"
# İZLEME SÜRESİ BLOK BAŞINA TEK KARAR: bloğu en son geçici banlayan yolun süresi (olay kaydındaki son temp24: "slow" → dağınık, yoksa aynı
# anda); temp24'ü olmayan izleme genel süreyle (WATCH_DAYS). izk KÖK GÜN: üç blok aynı yaşta sayaç satırıyla — .7 son banı dağınık, .8 son
# banı aynı anda, .9 olaysız (kural dışı izleme)
izk() { mk "$1"; kok_on || return 0; local d t; d=$(date -d "-$2 days" +%F); t=$(( $(date +%s) - $2 * 86400 ))
    printf '%s\n' "151.80.7 $d" "151.80.8 $d" "151.80.9 $d" >> "$C"
    printf '%s\n' "{\"t\":$t,\"type\":\"temp24\",\"cidr\":\"151.80.7.0/24\",\"n\":3,\"ttl\":43200,\"slow\":72}" "{\"t\":$t,\"type\":\"temp24\",\"cidr\":\"151.80.8.0/24\",\"n\":3,\"ttl\":43200}" >> "$R/var/lib/csf_autogroup/events.jsonl"; }
izp() { grep -o "\"prefix\":\"151.80.$1\"[^}]*" "$W/out/$2.izst"; }
izk izkisa 40; echo "RULE_B24_SLOW_WATCH=30" >> "$R/app/config.env"; run --status --json > "$W/out/izkisa.izst" 2>/dev/null; quiet
mcheck "izleme süresi: dağınık yolun süresi 30 gün → 40 günlük dağınık blok İzlenenler'de yok; aynı anda ve kural dışı bloklar 180 günle sürer (kalan 140, w 180)" \
    "[ -z \"\$(izp 7 izkisa)\" ] && izp 8 izkisa | grep -q '\"days_left\":140,.*\"w\":180' && izp 9 izkisa | grep -q '\"days_left\":140,.*\"w\":180'"
mcheck "izleme süresi: tur sonu temizlik aynı kararla (süresi dolan dağınık blok silinir, ötekiler kalır)" \
    "! grep -q '^151.80.7 ' '$C' && grep -q '^151.80.8 ' '$C' && grep -q '^151.80.9 ' '$C'"
izk izuzun 200; echo "RULE_B24_SLOW_WATCH=400" >> "$R/app/config.env"; run --status --json > "$W/out/izuzun.izst" 2>/dev/null; quiet
mcheck "izleme süresi: dağınık yolun süresi 400 gün → 200 günlük dağınık blok izleniyor (kalan 200, w 400); 180 günlük yolların blokları düşmüş" \
    "izp 7 izuzun | grep -q '\"days_left\":200,.*\"w\":400' && [ -z \"\$(izp 8 izuzun)\" ] && [ -z \"\$(izp 9 izuzun)\" ]"
mcheck "izleme süresi: uzun süreli blok tur sonunda silinmez (önce genel süreyle silinirdi), olay kaydı da korunur" \
    "grep -q '^151.80.7 ' '$C' && ! grep -q '^151.80.8 ' '$C' && grep -q '\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl'"
izk izgenel 100; printf '%s\n' WATCH_DAYS=90 >> "$R/app/config.env"; run --status --json > "$W/out/izgenel.izst" 2>/dev/null; quiet
mcheck "izleme süresi: genel süre (90 gün) yalnız kural dışı izlemeye; yolların blokları kendi süreleriyle (180) sürer" \
    "[ -z \"\$(izp 9 izgenel)\" ] && izp 7 izgenel | grep -q '\"days_left\":80,.*\"w\":180' && izp 8 izgenel | grep -q '\"days_left\":80,.*\"w\":180'"
# ── 1.16.1: ÜST SEVİYELER (duyurulan aralık, ağ) — aç / kapa, alt birim eşiği, aralık genişliği, otomatik ban ───────────────────────
# rp KÖK: 151.80.0.0/20 duyurulan aralığında 3 blokta 5 kalıcı tekil (varsayılan ayarla: şüpheli aralık bildirimi)
rp() { mk "$1"; kok_on || return 0; local p x; for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for x in 7.1 7.2 8.1 8.2 9.1; do single 151.80.$x sshd "${2:-$DT}"; done; }
evn() { local n; n=$(grep -c "\"type\":\"$1\",\"cidr\":\"$2\"" "$(EVF)" 2>/dev/null); echo "${n:-0}"; }   # olay dosyası yoksa da 0
rp ustoff; echo "RULE_PFX_ALL_ON=0" >> "$R/app/config.env"; quiet
mcheck "üst seviye: duyurulan aralık kuralı devre dışıyken aralık bildirilmez" "[ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
rp ustsub4; echo "RULE_PFX_ALL_SUB=4" >> "$R/app/config.env"; quiet
mcheck "üst seviye: en az 4 ayrı blok isteniyorsa 3 bloktaki 5 tekil bildirilmez (önce kodda sabit 2)" "[ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
rp ustsub3; echo "RULE_PFX_ALL_SUB=3" >> "$R/app/config.env"; quiet
mcheck "üst seviye: en az 3 ayrı blok → 3 bloktaki 5 tekil bildirilir" "[ \$(evn warnpfx 151.80.0.0/20) = 1 ]"
rp ustwide; echo "RULE_PFX_WIDEST=21" >> "$R/app/config.env"; quiet
mcheck "üst seviye: en geniş /21 seçiliyse /20 duyurulan aralık bu seviyede ele alınmaz; blokları ağ seviyesinde sayılır (şüpheli ağ)" "[ \$(evn warnpfx 151.80.0.0/20) = 0 ] && [ \$(evn warn16 151.80.0.0/16) = 1 ]"
# otomatik ban
rp usttemp; echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; quiet
mcheck "otomatik aralık banı: geçici (varsayılan süre 12 sa); olay temp24, seviye pfx, sayılar; bildirim yerine ban" \
    "grep -q '|151.80.0.0/20||in|43200|.*Auto-grouped temp /20: 5 tekil ban (5 kalıcı, 0 geçici), 3 farklı bloktan' '$T' && grep '\"type\":\"temp24\",\"cidr\":\"151.80.0.0/20\"' \"\$(EVF)\" | grep -q '\"n\":5,\"lv\":\"pfx\",\"path\":\"all\",\"perm\":5,\"temp\":0,\"subnets\":3,\"ttl\":43200' && [ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
run --status --json > "$W/out/usttemp.grp" 2>/dev/null
mcheck "otomatik aralık banı: Aktif aralık banları listesinde (geçici, eklentinin banı)" "grep -q '\"cidr\":\"151.80.0.0/20\",\"kind\":\"temp\"' '$W/out/usttemp.grp'"
mcheck "otomatik aralık banı: içindeki tekil banlara dokunulmaz" "[ \$(grep -c '^151\\.80\\.[789]\\.[0-9]* ' '$D') = 5 ]"
quiet
mcheck "otomatik aralık banı: ikinci tur aynı aralığı yeniden banlamaz, bildirmez" "[ \$(evn temp24 151.80.0.0/20) = 1 ] && [ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
rp ustperm; printf '%s\n' RULE_PFX_ALL_ACT=ban RULE_PFX_ALL_BAN=perm >> "$R/app/config.env"; quiet
mcheck "otomatik aralık banı: kalıcı seçiliyse csf.deny'ye yazılır (otomatik yorumuyla), olay add24 seviye pfx" \
    "grep -q '^151.80.0.0/20 # Auto-grouped /20: 5 tekil ban (5 kalıcı, 0 geçici), 3 farklı bloktan - kalıcı ban' '$D' && grep '\"type\":\"add24\",\"cidr\":\"151.80.0.0/20\"' \"\$(EVF)\" | grep -q '\"lv\":\"pfx\"' && ! grep -q '|151.80.0.0/20|' '$T'"
rp ustdur; printf '%s\n' RULE_PFX_ALL_ACT=ban RULE_PFX_ALL_DUR=6 >> "$R/app/config.env"; quiet
mcheck "otomatik aralık banı: seviyenin kendi süresi (6 sa)" "grep -q '|151.80.0.0/20||in|21600|' '$T'"
rp ustign; echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; kok_on && printf '151.80.7.50 # müşteri\n' >> "$R/etc/csf/csf.ignore"; quiet
# 1.16.26 (KARARLAR 6): banlanamadı tek model — üst seviye de bloğun "Atlandı" kaydını kullanır (olay skip_wl, Kontrol edilecekler satırı,
# günde bir); seviye bildirimi yok. Önce neden yalnız seviye bildiriminin metnindeydi (warnpfx + nb)
mcheck "otomatik aralık banı: ban izinli adresi kesecekse (csf.ignore) aralık BANLANMAZ, 'Atlandı' kaydı (olay skip_wl, Kontrol satırı), seviye bildirimi yok" "! grep -q '|151.80.0.0/20|' '$T' && [ \$(evn temp24 151.80.0.0/20) = 0 ] && [ \$(evn skip_wl 151.80.0.0/20) = 1 ] && [ \$(evn warnpfx 151.80.0.0/20) = 0 ] && rvrow '151\\.80\\.0\\.0/20' | grep -q '\"type\":\"skip_wl\"'"
quiet
mcheck "atlanan aralık: aynı gün ikinci turda yeniden bildirilmez (WLSKIP_<CIDR> işareti)" "[ \$(evn skip_wl 151.80.0.0/20) = 1 ] && grep -q '^WLSKIP_151.80.0.0/20 ' '$C'"
# sunucunun kendi adresini (taklit 203.0.113.10) içeren aralık: aynı "Atlandı" kaydı, nedeni sunucu IP'si; olay birim türünü taşır
mk ustself; kok_on && { for p in 112 113 114; do own 203.0.$p 64500 TEST 203.0.112.0/20; done
    for x in 112.1 112.2 113.1 113.2 114.1; do single 203.0.$x sshd; done; echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; }; quiet
mcheck "otomatik aralık banı: sunucunun kendi adresini içeren aralık BANLANMAZ, 'Atlandı' kaydı (neden sunucu IP'si, lv pfx), seviye bildirimi yok" "! grep -q '|203.0.112.0/20|' '$T' && grep '\"type\":\"skip_wl\",\"cidr\":\"203.0.112.0/20\"' \"\$(EVF)\" | grep -q '203.0.113.10.*\"lv\":\"pfx\",\"path\":\"all\"' && [ \$(evn warnpfx 203.0.112.0/20) = 0 ]"
# 1.16.27 (gerçek CSF'te görüldü): bildirim satırı birimin türünü söyler (otomatik ban bildirimleriyle aynı "CIDR (tür) -> …")
mkm ustmail 1; kok_on && { for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for x in 7.1 7.2 8.1 8.2 9.1; do single 151.80.$x sshd; done
    echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; printf '151.80.7.50 # müşteri\n' >> "$R/etc/csf/csf.ignore"; }; quiet
mcheck "atlanan aralık: bildirim satırında birimin türü" "allm | grep -q '^151.80.0.0/20 (aralık) -> 5 tekil ban, banlanmadı'"
# geçici ban bittikten sonra: son karardan (bandan) beri yeni tekil yoksa yeniden banlanmaz; yeni tekil gelince banlanır
rp ustold "$(LC_ALL=C date -d '-2 days' '+%a %b %d %H:%M:%S %Y')"; kok_on && { echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"
    printf '{"t":%s,"type":"temp24","cidr":"151.80.0.0/20","n":5,"lv":"pfx","ttl":43200}\n' "$(( NOW - 86400 ))" >> "$(EVF)"; }; quiet
mcheck "otomatik aralık banı: süresi dolan banın ardından yeni tekil ban yoksa aralık yeniden banlanmaz (duran kalıcı tekiller döngü yapmaz)" "! grep -q '|151.80.0.0/20|' '$T' && [ \$(evn temp24 151.80.0.0/20) = 1 ]"
kok_on && single 151.80.9.2 sshd; quiet
mcheck "otomatik aralık banı: son karardan sonra yeni bir tekil ban gelince yeniden banlanır" "grep -q '|151.80.0.0/20|' '$T' && [ \$(evn temp24 151.80.0.0/20) = 2 ]"
# ağ (/16): aynı sahibin tekilleri 2 duyurulan aralıkta
mk ust16; kok_on && { for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for p in 200 201; do own 151.80.$p 16276 OVH 151.80.192.0/20; done
    for x in 7.1 7.2 8.1 200.1 201.1; do single 151.80.$x sshd; done; echo "RULE_N16_ALL_ACT=ban" >> "$R/app/config.env"; }; quiet
mcheck "otomatik ağ banı: /16 geçici banlanır, olay seviye n16" "grep -q '|151.80.0.0/16||in|43200|' '$T' && grep '\"type\":\"temp24\",\"cidr\":\"151.80.0.0/16\"' \"\$(EVF)\" | grep -q '\"lv\":\"n16\"' && [ \$(evn warn16 151.80.0.0/16) = 0 ]"
# 1.16.51: alt basamak YALNIZ BİLDİRİRKEN üst basamağın otomatik banı yutulmaz — aralık (5 tekil, eşik 4) bildirilir, ağ (7 tekil, 2 alt
# birim; ACT=ban) banlanır. Önce eşiği aşan aralığın tekilleri, aralık yalnız bildirse de ağ sayımından düşülüyordu: ağ 2 tekil sayıp hiç
# banlanmıyordu
mk ustwb; kok_on && { for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for p in 200 201; do own 151.80.$p 16276 OVH 151.80.192.0/20; done
    for x in 7.1 7.2 8.1 8.2 9.1 200.1 201.1; do single 151.80.$x sshd; done; echo "RULE_N16_ALL_ACT=ban" >> "$R/app/config.env"; }; quiet
mcheck "alt basamak yalnız bildirirken üst basamak banlar: aralık bildirilir, ağ (/16) geçici banlanır" \
    "grep -q '\"type\":\"warnpfx\",\"cidr\":\"151.80.0.0/20\"' \"\$(EVF)\" && grep -q '|151.80.0.0/16||in|' '$T'"
# 1.16.52: YALNIZ BİLDİREN BLOK, üstü de yalnız bildirecekse üstte sayılmaz (aralık → ağ ile aynı kural); üst basamak banlayacaksa sayılır.
# Önce yalnız bu turda banlanan bloklar düşülüyordu: blok bildirimindeki 3 IP aralık bildiriminde yeniden çıkıyordu
mk b24w; kok_on && { for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done
    for x in 7.1 7.2 7.3 8.1 9.1; do single 151.80.$x sshd; done; echo "RULE_B24_PERM_ACT=warn" >> "$R/app/config.env"; }; quiet
mcheck "yalnız bildiren blok: blok bildirilir, tekilleri yalnız bildiren aralıkta yeniden sayılmaz (aralık eşiğin altında kalır)" \
    "grep '\"type\":\"warnpfx\",\"cidr\":\"151.80.7.0/24\"' \"\$(EVF)\" | grep -q '\"lv\":\"b24\"' && [ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
mk b24wb; kok_on && { for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done
    for x in 7.1 7.2 7.3 8.1 9.1; do single 151.80.$x sshd; done; printf '%s\n' RULE_B24_PERM_ACT=warn RULE_PFX_ALL_ACT=ban >> "$R/app/config.env"; }; quiet
mcheck "yalnız bildiren blok: aralık banlayacaksa bloğun tekilleri sayılır, aralık geçici banlanır" "grep -q '|151.80.0.0/20||in|' '$T'"
# 1.16.52: TUR csf.deny'yi CSF'in kilidiyle okur — CSF / lfd dosyayı kilit altında boşaltıp yeniden yazarken çalışan tur banları yok görüp
# "otomatik ban eklenti dışında kaldırıldı" (limit_gone) bildirimi çıkarıyor, ban geçmişinde kalıcı banları kapatıyordu (gerçek CSF'te ölçüldü)
mk denyrd; kok_on && { for x in 7.1 7.2 7.3; do single 151.80.$x sshd; done; }; quiet
kok_on && { _k=$(cat "$D"); ( flock -x 9; : > "$D"; sleep 2; printf '%s\n' "$_k" > "$D" ) 9<"$D" & sleep 0.3; quiet; wait; }
mcheck "tur csf.deny'yi CSF kilidiyle okur: kilit altında boşaltılan dosyada blok banı kaldırılmış sayılmaz, ban geçmişi kapanmaz" \
    "grep -q '^151\.80\.7\.0/24' '$D' && [ \$(evn limit_gone 151.80.7.0/24) = 0 ] && ! awk -F'|' '\$1 ~ /^151\.80\.7\./ && \$2 == \"p\" && \$4 > 0 { f = 1 } END { exit !f }' '$R/var/lib/csf_autogroup/banlog'"
# 1.16.41 (bulgu 82): ağ bildiriminin alt birim sayısı kuralınki (2 duyurulan aralık), IP'lerin blok sayısı (4) değil; olay ikisini de taşır
mk ust16w; kok_on && { for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for p in 200 201; do own 151.80.$p 16276 OVH 151.80.192.0/20; done
    for x in 7.1 7.2 8.1 200.1 201.1; do single 151.80.$x sshd; done; }; quiet
mcheck "ağ bildirimi: alt birim sayısı kuralın saydığı (2 farklı alt birim), olay subnets 4 + u 2" \
    "grep -q 'ŞÜPHELİ AĞ: 151.80.0.0/16 - 5 tekil ban (5 kalıcı, 0 geçici), 2 farklı alt birimden' '$R/autogroup.log' && grep '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\"' \"\$(EVF)\" | grep -q '\"subnets\":4,.*\"u\":2'"
# 1.16.41 (bulgu 88): sahip ön sorgusu etkin bütün hücrelerin eşiğine bakar — kalıcı tekil yolu (eşik 3) 3 tekilli ağın sahibini sayımdan
# önce sordurur (151.80.8'in sahibi önbellekte yok); 3 tekil aynı sahipte sayılır, bildirim çıkar. Önce yalnız türü fark etmeden yolunun
# eşikleri (4 / 5) bakılıyordu: 151.80.8 sahipsiz sayılıyordu, sahibin tekili 2 kalıyordu
mk ust16o; kok_on && { own 151.80.7 16276 OVH 151.80.0.0/16; for x in 7.1 7.2 8.1; do single 151.80.$x sshd; done; printf '%s\n' RULE_N16_PERM_ON=1 RULE_N16_PERM_N=3 >> "$R/app/config.env"; }; quiet
mcheck "sahip ön sorgusu: etkin hücrenin eşiği yeter — ağ bildirimi (yol perm) sahibiyle" "grep '\"type\":\"warn16\",\"cidr\":\"151.80.0.0/16\"' \"\$(EVF)\" | grep -q '\"asn\":\"16276\".*\"path\":\"perm\"'"
rp ustdry; echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; run --dry-run > "$W/out/ustdry.dry" 2>&1
mcheck "otomatik aralık banı: deneme turu ne olacağını söyler, hiçbir şey yazmaz" "grep -q 'OTOMATİK GEÇİCİ BAN (aralık): 151.80.0.0/20 (5 tekil ban (5 kalıcı, 0 geçici), 3 farklı bloktan)' '$W/out/ustdry.dry' && ! grep -q '|151.80.0.0/20|' '$T' && [ \$(evn temp24 151.80.0.0/20) = 0 ]"
# ── 1.16.3: ÜST SEVİYELERDE YOL (PERM) ve GENİŞ AĞ (WID) — sayım tek işlevde (net_count), karar tek yerde (lv_pick) ────────────────
# rpm KÖK: 151.80.0.0/20'de 3 blokta 3 kalıcı + 2 geçici tekil
rpm() { mk "$1"; kok_on || return 0; local p x; for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for x in 7.1 8.1 9.1; do single 151.80.$x sshd; done
    for x in 7.2 8.2; do printf '%s|151.80.%s||in|3600|lfd: (sshd) Failed SSH login from 151.80.%s\n' "$NOW" "$x" "$x" >> "$T"; done; }
evl() { grep "\"type\":\"$1\",\"cidr\":\"$2\"" "$(EVF)" 2>/dev/null | tail -n 1; }
rp yolperm; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_PERM_ON=1 >> "$R/app/config.env"; quiet
mcheck "üst seviye yolu: yalnız kalıcı tekil yolu etkinken aralık o yolla bildirilir (olay yol perm)" "evl warnpfx 151.80.0.0/20 | grep -q '\"n\":5,.*\"lv\":\"pfx\",\"path\":\"perm\"'"
rpm yolmix1; quiet
mcheck "üst seviye yolu: 3 kalıcı + 2 geçici — varsayılan (türü fark etmeden, eşik 4) 5 tekille bildirir, olay yol all" "evl warnpfx 151.80.0.0/20 | grep -q '\"n\":5,\"perm\":3,\"temp\":2,.*\"path\":\"all\"'"
rpm yolmix2; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_PERM_ON=1 >> "$R/app/config.env"; quiet
mcheck "üst seviye yolu: kalıcı tekil yolu yalnız kalıcıları sayar (3 < eşik 4) → bildirim yok" "[ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
rpm yolmix3; printf '%s\n' RULE_PFX_PERM_ON=1 RULE_PFX_PERM_N=3 RULE_PFX_PERM_ACT=ban >> "$R/app/config.env"; quiet
mcheck "üst seviye yolu: iki yol da tutuyorsa sonucu ağır olan uygulanır (kalıcı tekil yolu banlar, öteki bildirirdi): ban, olay yol perm, 3 tekil" \
    "grep -q '|151.80.0.0/20|' '$T' && evl temp24 151.80.0.0/20 | grep -q '\"n\":3,\"lv\":\"pfx\",\"path\":\"perm\"' && [ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
# geniş ağ: sahipten bağımsız sabit boyutlu birim; 3 ağda (/16) 4 tekil, hiçbir ağ kendi eşiğini (5) aşmıyor
wd() { mk "$1"; kok_on || return 0; local x; for x in 80.7.1 80.7.2 81.9.1 82.3.1; do single 151.$x sshd; done; }
wd widoff; quiet
mcheck "geniş ağ: varsayılan devre dışı — bildirim yok" "! grep -q '/12\"' \"\$(EVF)\" 2>/dev/null"
wd widwarn; printf '%s\n' RULE_WID_ALL_ON=1 RULE_WID_ALL_N=4 >> "$R/app/config.env"; quiet
mcheck "geniş ağ: etkinken 3 ağdaki 4 tekil /12 olarak bildirilir (olay seviye wid)" "evl warnpfx 151.80.0.0/12 | grep -q '\"n\":4,.*\"lv\":\"wid\",\"path\":\"all\"'"
run --status --json > "$W/out/widwarn.rv" 2>/dev/null
mcheck "geniş ağ: Kontrol edilecekler'de satırı durur (aynı karardan yeniden sınanır)" "grep -o '\"review\":\\[.*' '$W/out/widwarn.rv' | grep -q '\"cidr\":\"151.80.0.0/12\"'"
wd widsub; printf '%s\n' RULE_WID_ALL_ON=1 RULE_WID_ALL_N=4 RULE_WID_ALL_SUB=4 >> "$R/app/config.env"; quiet
mcheck "geniş ağ: en az 4 ayrı ağ isteniyorsa 3 ağdaki tekiller bildirilmez" "! grep -q '/12\"' \"\$(EVF)\" 2>/dev/null"
wd widbits; printf '%s\n' RULE_WID_ALL_ON=1 RULE_WID_ALL_N=4 RULE_WID_BITS=10 >> "$R/app/config.env"; quiet
mcheck "geniş ağ: boyut ayarı (/10) birimi belirler" "[ \$(evn warnpfx 151.64.0.0/10) = 1 ]"
wd widban; printf '%s\n' RULE_WID_ALL_ON=1 RULE_WID_ALL_N=4 RULE_WID_ALL_ACT=ban >> "$R/app/config.env"; quiet
mcheck "geniş ağ: otomatik ban /12'yi geçici banlar (olay seviye wid)" "grep -q '|151.80.0.0/12||in|43200|' '$T' && evl temp24 151.80.0.0/12 | grep -q '\"lv\":\"wid\"'"
# alt seviyede eşiği aşan birimin tekilleri geniş ağda yeniden sayılmaz
mk widexc; kok_on && { for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for x in 80.7.1 80.7.2 80.8.1 80.8.2 80.9.1 81.9.1 82.3.1; do single 151.$x sshd; done
    printf '%s\n' RULE_WID_ALL_ON=1 RULE_WID_ALL_N=4 >> "$R/app/config.env"; }; quiet
mcheck "geniş ağ: duyurulan aralık kendi eşiğini aştıysa tekilleri geniş ağda yeniden sayılmaz (aralık bildirilir; geniş ağda kalan 2 tekil eşiğin altında)" \
    "[ \$(evn warnpfx 151.80.0.0/20) = 1 ] && [ \$(evn warnpfx 151.80.0.0/12) = 0 ]"
# ── 1.16.4: ÜST SEVİYELERDE GEÇİCİ YOLLAR (SAME: şu an geçici banlı tekiller; SLOW: dönem içinde, aynı anda olmasa da) ─────────────────
# rps KÖK: 151.80.0.0/20'de 3 blokta 5 IP, 60 / 50 / 40 / 30 / 20 saat önce birer saatlik geçici ban (hiçbiri şu an banlı değil)
rps() { tw "$1" 1800 151.80.7.1:$((60*HS)):$HS 151.80.7.2:$((50*HS)):$HS 151.80.8.1:$((40*HS)):$HS 151.80.8.2:$((30*HS)):$HS 151.80.9.1:$((20*HS)):$HS; kok_on || return 0
    local p; for p in 7 8 9; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; }
rps uslowoff; quiet
mcheck "üst seviye dağınık yol: varsayılan devre dışı — süresi bitmiş geçici banlar aralığı bildirtmez" "[ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
rps uslow; echo "RULE_PFX_SLOW_ON=1" >> "$R/app/config.env"; quiet
mcheck "üst seviye dağınık yol: etkinken 72 saatte 3 blokta geçici banlanmış 5 farklı IP aralığı bildirir (olay yol slow; IP'lerin sebebi yazılı)" \
    "evl warnpfx 151.80.0.0/20 | grep -q '\"n\":5,.*\"lv\":\"pfx\",\"path\":\"slow\"' && evl warnpfx 151.80.0.0/20 | grep -q '\"ip\":\"151.80.9.1\",[^}]*\"why\":\"[^\"]'"
# 1.16.41 (bulgu 81, 82): bildirim otomatik banla aynı sayım sözünü kullanır (cnt_text) — dağınık yolun dönemi ve kuralın saydığı alt birim
# sayısı; olay "slow" (dönem) ve "u" (alt birim) taşır. Önce her yolda "5 IP (0 kalıcı, 5 geçici), 3 farklı bloktan" yazıyordu
mcheck "bildirim sayım sözü: dağınık yolun bildirimi banla aynı söz (dönemiyle, aynı anda değil) ve alt birim sayısı; olay slow + u" \
    "grep -qE 'ŞÜPHELİ ARALIK: 151.80.0.0/20 - 5 farklı IP [0-9][0-9 a-zü]* içinde geçici banlandı \\(aynı anda değil\\), 3 farklı bloktan - elle' '$R/autogroup.log' && evl warnpfx 151.80.0.0/20 | grep -qE '\"slow\":[0-9]+,\"u\":3'"
rps uslowwin; printf '%s\n' RULE_PFX_SLOW_ON=1 RULE_PFX_SLOW_WIN=24 >> "$R/app/config.env"; quiet
mcheck "üst seviye dağınık yol: dönem 24 saatse yalnız 1 IP sayılır → bildirim yok" "[ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
rps uslowban; printf '%s\n' RULE_PFX_SLOW_ON=1 RULE_PFX_SLOW_ACT=ban RULE_PFX_SLOW_DUR=6 >> "$R/app/config.env"; quiet
mcheck "üst seviye dağınık yol: otomatik ban aralığı hücrenin süresiyle (6 sa) geçici banlar, olay yol slow" \
    "grep -q '|151.80.0.0/20||in|21600|' '$T' && evl temp24 151.80.0.0/20 | grep -q '\"n\":5,\"lv\":\"pfx\",\"path\":\"slow\",\"perm\":0,\"temp\":5,\"subnets\":3'"
# biten banın ardından: son karardan sonra eşik (4) kadar YENİ IP yoksa dönemdeki eski banlar aralığı yeniden banlatmaz
rps uslowold; kok_on && { printf '%s\n' RULE_PFX_SLOW_ON=1 RULE_PFX_SLOW_ACT=ban >> "$R/app/config.env"
    printf '{"t":%s,"type":"temp24","cidr":"151.80.0.0/20","n":5,"lv":"pfx","path":"slow","ttl":43200}\n' "$(( NOW - 45 * HS ))" >> "$(EVF)"; }; quiet
mcheck "üst seviye dağınık yol: son karardan (45 sa önce) sonra 3 yeni IP < eşik 4 → yeniden banlanmaz" "! grep -q '|151.80.0.0/20|' '$T' && [ \$(evn temp24 151.80.0.0/20) = 1 ]"
# 1.16.41 (bulgu 85): üst seviyenin izin denetimi kararı veren yolun IP'lerini sorar (blokta wl_check gibi). Önce aralığın KALICI tekilleri
# soruluyordu; dağınık / aynı anda yolunda kalıcı tekil yoksa uydurma ilk adres (151.80.0.1, FR) — 151.80.8.x'in ülkesi (DE, CC_IGNORE) hiç sorulmuyordu
rps uslowcc; kok_on && { printf '%s\n' RULE_PFX_SLOW_ON=1 RULE_PFX_SLOW_ACT=ban >> "$R/app/config.env"; printf 'CC_IGNORE = "DE"\nCC_LOOKUPS = "1"\n' >> "$R/etc/csf/csf.conf"
    mkdir -p "$R/var/lib/csf/Geo"; printf '151.80.8. DE AS3320\n151.80. FR AS16276\n' > "$R/var/lib/csf/Geo/ccmap"; }; quiet
mcheck "üst seviye izin denetimi: yolun geçici tekili (151.80.8.1) CC_IGNORE'da → aralık banlanmaz, 'Atlandı' kaydı" "! grep -q '|151.80.0.0/20|' '$T' && [ \$(evn skip_wl 151.80.0.0/20) = 1 ]"
rps uslownew; kok_on && { printf '%s\n' RULE_PFX_SLOW_ON=1 RULE_PFX_SLOW_ACT=ban >> "$R/app/config.env"
    printf '{"t":%s,"type":"temp24","cidr":"151.80.0.0/20","n":5,"lv":"pfx","path":"slow","ttl":43200}\n' "$(( NOW - 55 * HS ))" >> "$(EVF)"; }; quiet
mcheck "üst seviye dağınık yol: son karardan (55 sa önce) sonra 4 yeni IP = eşik → yeniden banlanır" "grep -q '|151.80.0.0/20|' '$T' && [ \$(evn temp24 151.80.0.0/20) = 2 ]"
# ağ (/16) kendi dönemiyle sayar: aralık seviyesi 24 saatle tutmaz, ağ 72 saatle iki duyurulan aralıktaki 5 IP'yi sayar
tw uslow16 1800 151.80.7.1:$((60*HS)):$HS 151.80.7.2:$((50*HS)):$HS 151.80.8.1:$((40*HS)):$HS 151.80.200.1:$((30*HS)):$HS 151.80.201.1:$((20*HS)):$HS
kok_on && { for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for p in 200 201; do own 151.80.$p 16276 OVH 151.80.192.0/20; done
    printf '%s\n' RULE_PFX_SLOW_ON=1 RULE_PFX_SLOW_N=2 RULE_PFX_SLOW_WIN=24 RULE_N16_SLOW_ON=1 >> "$R/app/config.env"; }; quiet
mcheck "üst seviye dağınık yol: her seviye kendi dönemiyle sayar — aralık (24 sa) tutmaz, ağ (72 sa) 5 IP'yle bildirilir (olay yol slow)" \
    "[ \$(evn warnpfx 151.80.0.0/20) = 0 ] && [ \$(evn warnpfx 151.80.192.0/20) = 0 ] && evl warn16 151.80.0.0/16 | grep -q '\"n\":5,.*\"path\":\"slow\"'"
# aynı anda geçici yolu: şu an geçici banlı tekiller (kalıcılar sayılmaz)
rpm usame; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_SAME_ON=1 RULE_PFX_SAME_N=2 >> "$R/app/config.env"; quiet
mcheck "üst seviye aynı anda geçici yolu: 3 kalıcı + 2 geçici tekilden yalnız geçiciler sayılır (eşik 2, 2 blok) → bildirim, olay yol same, 2 tekil" \
    "evl warnpfx 151.80.0.0/20 | grep -q '\"n\":2,\"perm\":0,\"temp\":2,.*\"path\":\"same\"'"
rpm usame3; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_SAME_ON=1 RULE_PFX_SAME_N=3 >> "$R/app/config.env"; quiet
mcheck "üst seviye aynı anda geçici yolu: eşik 3 iken 2 geçici tekil yetmez (kalıcılar bu yolda sayılmaz)" "[ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
# 1.16.13: üst seviyede "aynı anda" GERÇEK TEPE SAYIMI (bloktaki temp_peak ile aynı tanım): iki tur arasında art arda açılıp kapanan
# (çakışmayan) geçici banlar aynı anda sayılmaz; çakışanlar sayılır. Önce son turdan beri geçici banlı olmuş bütün tekiller sayılıyordu
tw upeak0 1800 151.80.7.1:1500:300 151.80.8.1:600:300
kok_on && { for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_SAME_ON=1 RULE_PFX_SAME_N=2 >> "$R/app/config.env"
    run --lookup 151.80.7.9 --json > "$W/out/upeak0.lk" 2>/dev/null; }; quiet
mcheck "üst seviye aynı anda yolu tepe sayımı: çakışmayan iki geçici ban (biri bitince öteki başlamış) aynı anda 1 sayılır → eşik 2 tutmaz, bildirim yok" \
    "[ \$(evn warnpfx 151.80.0.0/20) = 0 ]"
mcheck "üst seviye aynı anda yolu tepe sayımı: IP kartının aralık satırı da tepeyi yazar (same 1/2, eşik aşılmıyor)" \
    "grep -q '\"pnet\":{\"p\":\"151.80.0.0/20\",\"pp\":\[{\"p\":\"same\",\"n\":1,\"t\":2,\"r\":1,\"u\":1,\"su\":2}\]}' '$W/out/upeak0.lk'"
tw upeak1 1800 151.80.7.1:1500:600 151.80.8.1:1400:600
kok_on && { for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_SAME_ON=1 RULE_PFX_SAME_N=2 >> "$R/app/config.env"; }; quiet
mcheck "üst seviye aynı anda yolu tepe sayımı: çakışan iki geçici ban (ikisi de bitmiş olsa da aynı anda banlıydı) 2 sayılır → bildirim, olay yol same" \
    "evl warnpfx 151.80.0.0/20 | grep -q '\"n\":2,\"perm\":0,\"temp\":2,.*\"path\":\"same\"'"
tw upeak16 1800 151.80.7.1:1500:300 151.80.200.1:600:300 151.80.201.1:500:300
kok_on && { own 151.80.7 16276 OVH 151.80.0.0/20; for p in 200 201; do own 151.80.$p 16276 OVH 151.80.192.0/20; done
    printf '%s\n' RULE_N16_ALL_ON=0 RULE_N16_SAME_ON=1 RULE_N16_SAME_N=3 >> "$R/app/config.env"; }; quiet
mcheck "üst seviye aynı anda yolu tepe sayımı: ağda (/16) üç geçici bandan aynı anda en çok ikisi banlıydı → eşik 3 tutmaz" "[ \$(evn warn16 151.80.0.0/16) = 0 ]"
# 1.16.13: tanınmayan argümanda tur ÇALIŞMAZ, desteklenen argümanların listesi basılır (önce "lookup 1.2.3.4" ya da "dry-run" gibi
# seçeneksiz bir sözcük yok sayılıp gerçek tur çalışıyordu)
mk argbad; for x in 1 2 3; do single 151.80.7.$x sshd; done
kok_on && { run lookup 151.80.7.1 > "$W/out/argbad.o" 2> "$W/out/argbad.e"; echo $? > "$W/out/argbad.rc"; run --olmayan > /dev/null 2> "$W/out/argbad.e2"; echo $? > "$W/out/argbad.rc2"
    run --states 151.80.7.0/24 > /dev/null 2> "$W/out/argbad.e3"; echo $? > "$W/out/argbad.rc3"; }
mcheck "tanınmayan argüman: tur çalışmaz (çıkış 2, ban yok, tur olayı yok)" "[ \"\$(cat '$W/out/argbad.rc')\" = 2 ] && ! grep -q '^151.80.7.0/24 ' '$D' && ! grep -q '\"type\":\"run\"' \"\$(EVF)\" 2>/dev/null"
mcheck "tanınmayan argüman: hangi argüman olduğu ve desteklenen argümanların listesi basılır (Usage, --lookup, --dry-run)" \
    "grep -q 'unknown argument: lookup' '$W/out/argbad.e' && grep -q '^Usage:' '$W/out/argbad.e' && grep -q -- '--lookup IP' '$W/out/argbad.e' && grep -q -- '--dry-run' '$W/out/argbad.e'"
mcheck "tanınmayan seçenek: aynı liste (çıkış 2)" "[ \"\$(cat '$W/out/argbad.rc2')\" = 2 ] && grep -q 'unknown option: --olmayan' '$W/out/argbad.e2' && grep -q '^Usage:' '$W/out/argbad.e2'"
# 1.16.75: başka kipin yardımcı seçeneği kipi olmadan ("--states …") da tur çalıştırmaz
mcheck "kipsiz yardımcı seçenek (--states): tur çalışmaz (çıkış 2, tur olayı yok, hangi seçenek olduğu yazılır)" "[ \"\$(cat '$W/out/argbad.rc3')\" = 2 ] && grep -q -- '--states cannot be used on its own' '$W/out/argbad.e3' && grep -q '^Usage:' '$W/out/argbad.e3' && ! grep -q '\"type\":\"run\"' \"\$(EVF)\" 2>/dev/null"
# 1.16.14: YENİLENEMEYEN KAYNAK — her kaynakta aynı kural (kullanıcı: "ASN verisini ne sıklıkta güncelleyeceğini ayarlıyoruz ama
# güncellenemeyince uyaramıyor muyuz, ya da sahip bilgisi"). Önce ASN verisinin yenilenememesi yalnız günlüğe yazılıyordu, sahip bilgisi hiç
# sahip bilgisi: DNS aracı cevap vermiyor (taklit dig / host hata döner); listede duran bloğun kaydı 40 günlük (süre 30 + uyarı 3)
okur() { mkm "$1" 1; kok_on || return 0; single 151.80.7.1 sshd; printf '151.80.7|16276|FR|OVH|%s|151.80.0.0/20\n' "$(( NOW - $2 * 86400 ))" >> "$R/var/lib/csf_autogroup/owners"
    mkdir -p "$R/bin"; for x in dig host; do printf '%s\n' '#!/bin/bash' 'exit 1' > "$R/bin/$x"; chmod +x "$R/bin/$x"; done
    printf '%s\n' '#!/bin/bash' 'exit 28' > "$R/bin/curl"; chmod +x "$R/bin/curl"   # 1.16.20: yedek sahip kaynağı (RIPEstat) da cevap vermiyor
    [ -n "${3:-}" ] && echo "151.80.7 $(( NOW - $3 * 86400 ))" > "$R/var/lib/csf_autogroup/owners.stale0"; return 0; }   # 3: ilk başarısız sorgu kaç gün önce
okur ownf 40 4; quiet
mcheck "yenilenemeyen kaynak: sahip bilgisi — 4 gündür sorulduğu hâlde eski kalan blok turun sonundaki ölçümde sayılır (owners.overdue: 1 blok, adresiyle)" \
    "grep -qx '1 151.80.7.0/24' '$R/var/lib/csf_autogroup/owners.overdue'"
quiet; kok_on && run --config get --json > "$W/out/ownf.cfg" 2>/dev/null
mcheck "yenilenemeyen kaynak: sahip bilgisi — sonraki turda Geçmiş olayı ve bildirim (blok sayısı ve örnek adresle)" \
    "grep -q '\"type\":\"own_fail\",\"n\":1,\"names\":\"151.80.7.0/24\"' \"\$(EVF)\" && mtext | grep -q '1 bloğun sahip bilgisi' && mtext | grep -q '151.80.7.0/24'"
mcheck "yenilenemeyen kaynak: sahip bilgisi — panelin Yenileme tablosu aynı ölçümü alır (rf.own.over 1)" "grep -q '\"own\":{\"n\":[0-9]*,\"over\":1,' '$W/out/ownf.cfg'"
okur ownok 40; quiet; quiet
mcheck "yenilenemeyen kaynak: sahip bilgisi eski (40 günlük) ama İLK KEZ sorulup alınamıyor → ölçüm 0, bildirim yok (süre ilk başarısız sorgudan; anı yazılır)" \
    "grep -q '^0 ' '$R/var/lib/csf_autogroup/owners.overdue' && ! grep -q '\"type\":\"own_fail\"' \"\$(EVF)\" 2>/dev/null && grep -q '^151.80.7 [0-9]' '$R/var/lib/csf_autogroup/owners.stale0'"
# 1.16.15: Imunify360 listesi de aynı kuralda (ajan hata dönüyor; alınamadığı ilk an imunify.fail0)
ikur() { mkm "$1" 1; kok_on || return 0; mkdir -p "$R/bin"; printf '%s\n' '#!/bin/bash' 'echo x >> "$0.calls"' 'exit 1' > "$R/bin/imunify360-agent"; chmod +x "$R/bin/imunify360-agent"
    printf '%s\n' "IMUNIFY_BIN=$R/bin/imunify360-agent" >> "$R/app/config.env"
    [ -n "${2:-}" ] && echo $(( NOW - $2 * 86400 )) > "$R/var/lib/csf_autogroup/imunify.fail0"; return 0; }
ikur imuf 4; quiet; kok_on && run --config get --json > "$W/out/imuf.cfg" 2>/dev/null
mcheck "yenilenemeyen kaynak: Imunify360 listesi 4 gündür alınamıyor (uyarı süresi 3) → Geçmiş olayı, bildirim, panel ölçümü" \
    "grep -q '\"type\":\"imu_fail\",\"days\":4' \"\$(EVF)\" && mtext | grep -q '4 gündür alınamıyor' && grep -q '\"imu\":{\"n\":[0-9]*,\"t\":[0-9]*,\"over\":4}' '$W/out/imuf.cfg'"
ikur imuok; quiet; quiet
mcheck "yenilenemeyen kaynak: Imunify360 listesi İLK KEZ alınamıyor → bildirim yok, ilk an yazılır" \
    "! grep -q '\"type\":\"imu_fail\"' \"\$(EVF)\" 2>/dev/null && [ -s '$R/var/lib/csf_autogroup/imunify.fail0' ]"
# 1.18.13 (G-C): alınamayan liste her tur yeniden denenmez (önce her turda iki çağrı, her biri zaman aşımına kadar): iki turda ilk turun
# 2 çağrısı; son denemeden RF_RETRY_SEC geçince yeniden denenir
mcheck "yenilenemeyen kaynak: Imunify360 listesi alınamayınca sonraki turda yeniden denenmez (son deneme anı yazılır)" \
    "[ \"\$(grep -c . '$R/bin/imunify360-agent.calls' 2>/dev/null)\" = 2 ] && [ -s '$R/var/lib/csf_autogroup/imunify.retry' ]"
kok_on && { echo $(( NOW - 3700 )) > "$R/var/lib/csf_autogroup/imunify.retry"; quiet; }
mcheck "yenilenemeyen kaynak: Imunify360 listesi son denemeden bir saat sonra yeniden denenir" \
    "[ \"\$(grep -c . '$R/bin/imunify360-agent.calls' 2>/dev/null)\" = 4 ]"
# 1.16.21: CDN arkasındaki siteler de aynı kuralda (önce taranamadığı hiç bilinmiyordu: araç önkoşul yoksa 0 dönüyordu). Tarama aracı
# taklit: $OUT.ok varsa tarar (#t satırı), yoksa sebebini yazıp 3 döner; her çağrı $OUT.calls'a
ckur() { mkm "$1" 1; kok_on || return 0; mkdir -p "$R/app/tools"
    printf '%s\n' '#!/bin/bash' 'date +%s >> "$OUT.calls"' 'if [ -e "$OUT.ok" ]; then printf "#t|%s\n" "$(date +%s)" > "$OUT"; exit 0; fi' \
        'echo "web günlükleri bulunamadı (DOMLOGS)" >&2; exit 3' > "$R/app/tools/cdn-sites.sh"
    [ -n "${2:-}" ] && echo $(( NOW - $2 * 86400 )) > "$R/var/lib/csf_autogroup/cdn_sites.fail0"; return 0; }
ckur cdnf 4; quiet; kok_on && run --config get --json > "$W/out/cdnf.cfg" 2>/dev/null
mcheck "yenilenemeyen kaynak: CDN arkasındaki siteler 4 gündür taranamıyor (uyarı süresi 3) → Geçmiş olayı, sebepli bildirim, panel ölçümü" \
    "grep -q '\"type\":\"cdn_fail\",\"days\":4,\"err\":\"web günlükleri bulunamadı (DOMLOGS)\"' \"\$(EVF)\" && mtext | grep -q '4 gündür yapılamıyor: web günlükleri bulunamadı' && grep -q '\"cdn\":{\"n\":0,\"t\":0,\"over\":4,\"e\":\"web günlükleri bulunamadı (DOMLOGS)\"}' '$W/out/cdnf.cfg'"
ckur cdnok; quiet
mcheck "yenilenemeyen kaynak: CDN taraması İLK KEZ yapılamıyor → bildirim yok, ilk an ve sebebi yazılır" \
    "! grep -q '\"type\":\"cdn_fail\"' \"\$(EVF)\" 2>/dev/null && [ -s '$R/var/lib/csf_autogroup/cdn_sites.fail0' ] && grep -q DOMLOGS '$R/var/lib/csf_autogroup/cdn_sites.err'"
kok_on && quiet
mcheck "yenilenemeyen kaynak: CDN taraması olmayınca sonraki turda yeniden denenmez (son deneme anı yazılır)" \
    "[ \"\$(grep -c . '$R/var/lib/csf_autogroup/cdn_sites.calls' 2>/dev/null)\" = 1 ] && [ -s '$R/var/lib/csf_autogroup/cdn_sites.retry' ]"
kok_on && { echo $(( NOW - 3700 )) > "$R/var/lib/csf_autogroup/cdn_sites.retry"; echo $(( NOW - 86400 )) > "$R/var/lib/csf_autogroup/cdn_sites.fail0"; echo eski > "$R/var/lib/csf_autogroup/cdn_sites.err"   # kayıt elle: motor yazmasa da silinmesi sınanır
    touch "$R/var/lib/csf_autogroup/cdn_sites.ok"; quiet; }
mcheck "yenilenemeyen kaynak: CDN taraması olunca ilk an ve sebep silinir, tur kaydında iş" \
    "[ ! -e '$R/var/lib/csf_autogroup/cdn_sites.fail0' ] && [ ! -e '$R/var/lib/csf_autogroup/cdn_sites.err' ] && [ ! -e '$R/var/lib/csf_autogroup/cdn_sites.retry' ] && grep -q '\"jobs\":\"[^\"]*cdn' \"\$(EVF)\""
# 1.16.40 (bulgu 4 / 60): CSF blok listesi — lfd indiremezse dosyaya dokunmaz (lfd 16.33 blocklist(), ölçüldü): dosyanın yaşı son başarılı
# indirmeden beri geçen süre; ilk başarısız an = dosya zamanı + listenin süresi. Dosya yoksa ilk görüldüğü an bkl/AD.fail0. Kapalı liste sayılmaz
bkkur() { mkm "$1" 1; kok_on || return 0
    printf '%s\n' 'ESKI|86400|0|http://example.invalid/e.txt' 'YOK|86400|0|http://example.invalid/y.txt' 'TAZE|86400|0|http://example.invalid/t.txt' \
        '#KAPALI|86400|0|http://example.invalid/k.txt' > "$R/etc/csf/csf.blocklists"
    printf '%s\n' 151.80.7.0/24 > "$R/var/lib/csf/csf.block.ESKI"; printf '%s\n' 151.80.8.0/24 > "$R/var/lib/csf/csf.block.TAZE"
    touch -d "@$(( NOW - ${2:-0} * 86400 ))" "$R/var/lib/csf/csf.block.ESKI"
    [ -n "${3:-}" ] && { mkdir -p "$R/var/lib/csf_autogroup/bkl"; echo $(( NOW - $3 * 86400 )) > "$R/var/lib/csf_autogroup/bkl/YOK.fail0"; }; return 0; }
bkkur bkf 6 5; quiet; kok_on && run --config get --json > "$W/out/bkf.cfg" 2>/dev/null
mcheck "yenilenemeyen kaynak: CSF blok listesi 6 gündür yenilenmemiş (süre 1 gün) ve dosyası 5 gündür yok → Geçmiş olayı, sebepli bildirim, panel ölçümü; kapalı liste sayılmaz" \
    "grep -q '\"type\":\"bkl_fail\",\"names\":\"ESKI, YOK\",\"days\":5' \"\$(EVF)\" && mtext | grep -q 'ESKI (6 gün önce indirildi), YOK (dosyası yok ya da boş)' && grep -q '\"bkl\":{\"n\":3,\"t\":[0-9]*,\"over\":5,\"bad\":\"ESKI, YOK\"}' '$W/out/bkf.cfg'"
bkkur bkok 2; quiet
mcheck "yenilenemeyen kaynak: CSF blok listesi süresinden 1 gün sonra ve dosyası İLK KEZ yok → bildirim yok, dosyasızın ilk anı yazılır" \
    "! grep -q '\"type\":\"bkl_fail\"' \"\$(EVF)\" 2>/dev/null && [ -s '$R/var/lib/csf_autogroup/bkl/YOK.fail0' ] && [ ! -e '$R/var/lib/csf_autogroup/bkl/ESKI.fail0' ]"
kok_on && { printf '%s\n' 151.80.9.0/24 > "$R/var/lib/csf/csf.block.YOK"; quiet; }
mcheck "yenilenemeyen kaynak: CSF blok listesinin dosyası gelince ilk anı silinir" "[ ! -e '$R/var/lib/csf_autogroup/bkl/YOK.fail0' ]"
# IPv6 TEK ADRES SORGUSU (V1, 1.19.0): --lookup <IPv6> ayrı yoldan (do_lookup6) cevaplanır, IPv4 okuyucularına girilmez. Satır biçimleri
# gerçek CSF'in yazdığından (WSL CSF 16.33, IPV6=1, 2026-12-20): csf.deny "adres # yorum - tarih" / "önek/64 # …", csf.tempban
# "zaman|adres|port|yön|süre|not", csf.tempallow aynı, csf.allow düz + gelişmiş "tcp|in|d=22|s=adres", csf.ignore düz. Elle yazılmış uzun /
# büyük harfli satır da aynı adrestir. IPv6 satırları dururken IPv4 sorgusu ve durum çıktısı eskisi gibi çalışır
mk v6lk
if kok_on; then
    printf '%s\n' '2001:db8::1 # test tekil - Sun Dec 20 18:13:09 2026' '2001:db8:5::/64 # test onek - Sun Dec 20 18:13:10 2026' '2001:DB8:0:0:0:0:0:99 # elle yazilmis' \
        'tcp|in|d=80,443|s=2001:db8:c::/64 # kismi' >> "$R/etc/csf/csf.deny"
    printf '%s\n' "$NOW|2001:db8:6::7||in|3000|gecici tekil" "$NOW|2001:db8:7::/64|22|in|3000|gecici onek port" "$NOW|2001:db8:7:1::/64|443;udp|in|3000|udp" >> "$R/var/lib/csf/csf.tempban"
    printf '%s\n' "$NOW|2001:db8:9::1||inout|3000|gecici izin" "$(( NOW - 9000 ))|2001:db8:9::2||inout|3000|suresi dolmus izin" >> "$R/var/lib/csf/csf.tempallow"
    printf '%s\n' '2001:db8:8::1 # izin tekil - Sun Dec 20 18:13:11 2026' '2001:db8:8:1::/64 # izin onek' 'tcp|in|d=22|s=2001:db8:a::1 # gelismis v6' >> "$R/etc/csf/csf.allow"
    echo '2001:db8:b::1 # ignore v6' >> "$R/etc/csf/csf.ignore"; single 151.80.9.5 sshd
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"      # CSF'te IPv6 açık: dosya satırları kuraldır (kapalı hâli v6st kökünde)
    v6() { run --lookup "$1" --json 2>/dev/null; }
fi
mcheck "IPv6 sorgu: csf.deny tekili (CSF'in yazımı ve elle yazılmış uzun / büyük harfli satır) → ban, adres tek yazımla" \
    "v6 2001:db8::1 | grep -q '\"ip\":\"2001:db8::1\",\"fam\":6.*\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"ip\",\"a\":\"2001:db8::1\",\"m\":\"all\",\"end\":0}\]}' && v6 2001:0DB8::99 | grep -q '\"ip\":\"2001:db8::99\".*\"deny\":\"2001:DB8:0:0:0:0:0:99 # elle yazilmis\".*{\"t\":\"ip\",\"a\":\"2001:db8::99\",\"m\":\"all\",\"end\":0}'"
mcheck "IPv6 sorgu: kapsayan önek banı → ban; adresin /64 birimi de banlı, /56 ve /48 değil" \
    "v6 2001:db8:5::abcd | grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"cidr\",\"a\":\"2001:db8:5::/64\",\"m\":\"all\",\"end\":0}\]},\"lvs\":{\"2001:db8:5::/64\":{\"e\":\"ban\",\"k\":\[{\"t\":\"cidr\",\"a\":\"2001:db8:5::/64\",\"m\":\"all\",\"end\":0}\]},\"2001:db8:5::/56\":{\"e\":\"none\",\"k\":\[\]},\"2001:db8:5::/48\":{\"e\":\"none\",\"k\":\[\]}}'"
mcheck "IPv6 sorgu: geçici ban (kalan süre metinde), portlu geçici önek banı kısmi (tcp), udp portu ayrı alanda" \
    "v6 2001:db8:6::7 | grep -q '\"temp\":\"2001:db8:6::7 · [0-9]* dk kaldı · gecici tekil\".*\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"temp\",\"a\":\"2001:db8:6::7\",\"m\":\"all\",\"end\":$(( NOW + 3000 ))}\]}' && v6 2001:db8:7::1 | grep -q '\"st\":{\"e\":\"part\",\"k\":\[{\"t\":\"temp\",\"a\":\"2001:db8:7::/64\",\"m\":\"ports\",\"tcp\":\"22\",\"end\":' && v6 2001:db8:7:1::1 | grep -q '{\"t\":\"temp\",\"a\":\"2001:db8:7:1::/64\",\"m\":\"ports\",\"udp\":\"443\",\"end\":'"
mcheck "IPv6 sorgu: gelişmiş csf.deny satırı kısmi ban (kapalı portlarıyla)" \
    "v6 2001:db8:c::5 | grep -q '\"st\":{\"e\":\"part\",\"k\":\[{\"t\":\"port\",\"a\":\"2001:db8:c::/64\",\"m\":\"ports\",\"tcp\":\"80,443\",\"end\":0}\]}'"
mcheck "IPv6 sorgu: csf.allow düz satır ve önek → izinli (kaynağı ve yorumu CSF tarihi olmadan), geçici izin → izinli, süresi dolmuş geçici izin sayılmaz" \
    "v6 2001:db8:8::1 | grep -q '\"wl\":\"csf.allow: 2001:db8:8::1 (izin tekil)\".*\"wfull\":1,\"st\":{\"e\":\"alw\",\"k\":\[\],\"al\":{\"ff\":1,\"src\":\"csf.allow: 2001:db8:8::1\"}}' && v6 2001:db8:8:1::77 | grep -q '\"e\":\"alw\",\"k\":\[\],\"al\":{\"ff\":1,\"src\":\"csf.allow: 2001:db8:8:1::/64\"}' && v6 2001:db8:9::1 | grep -q '\"al\":{\"ff\":1,\"src\":\"csf.tempallow: 2001:db8:9::1\"}' && v6 2001:db8:9::2 | grep -q '\"wl\":\"\".*\"st\":{\"e\":\"none\",\"k\":\[\]}'"
mcheck "IPv6 sorgu: gelişmiş izin satırı tek portluk (tam izin değil), csf.ignore ayrı alanda (izin sayılmaz)" \
    "v6 2001:db8:a::1 | grep -q '\"wl\":\"csf.allow (tcp in 22): 2001:db8:a::1 (gelismis v6)\".*\"wfull\":0,\"st\":{\"e\":\"none\",\"k\":\[\],\"al\":{\"ff\":0,' && v6 2001:db8:b::1 | grep -q '\"lig\":\"csf.ignore: 2001:db8:b::1\".*\"st\":{\"e\":\"none\",\"k\":\[\]}'"
mcheck "IPv6 sorgu: kaydı olmayan adres → none; bozuk adres reddedilir (çıkış 2, IPv6 sözüyle); önekli girdi aralık kartının cevabı (1.19.11, ağ adresiyle); düz metin satırları" \
    "v6 2001:db8:ffff::1 | grep -q '\"deny\":\"\",\"temp\":\"\",\"wl\":\"\".*\"st\":{\"e\":\"none\",\"k\":\[\]}' && run --lookup '2001:db8:::1' --json 2>/dev/null | grep -q '\"ok\":false,\"error\":\"Geçersiz IPv6 adresi' && v6 '2001:db8::1/64' | grep -q '^{\"ok\":true,\"ip\":\"2001:db8::/64\",\"fam\":6,\"bits\":64,' &&run --lookup 2001:db8:5::abcd 2>/dev/null | grep -q '^  csf.deny  *2001:db8:5::/64 # test onek'"
mcheck "IPv6 satırları dururken IPv4 sorgusu ve durum çıktısı eskisi gibi (IPv4 tekili banlı; durum geçerli JSON, IPv6 satırı listelere girmez)" \
    "run --lookup 151.80.9.5 --json 2>/dev/null | grep -q '\"ip\":\"151.80.9.5\".*\"st\":{\"e\":\"ban\"' && run --status --json 2>/dev/null | python3 -c 'import sys, json; d = json.load(sys.stdin); sys.exit(0 if \"2001\" not in json.dumps(d.get(\"groups\", [])) else 1)'"
# İZİNLİ SERVİSİN IPv6 ARALIĞI (H49, 1.19.25): IPv6 adres sorgusu adresin izinli servisin IPv6 aralığında olduğunu söyler ("svc6", nesnenin
# sonunda): liste aracın istisnalar düşülmüş IPv6 listesinden (services/.export6, kapıdan bağımsız), ad kaynağın .txt6'sından; "csf" izin CSF'te
# kural mı (izinli servis dosyasında IPv6 satırı + CSF'te IPV6=1) — ayrı bilgi, kart yanlış güvence vermesin. İstisnadaki adreste alan yok.
# Panelin "İzinli servislerden hariç tut" eylemi SVC_EXCEPT'e IPv6 adresini yazar. Eski motorla (alan yok) düşer
mk v6svc
if kok_on; then
    SD="$R/var/lib/csf_autogroup/services"; SVA="$R/etc/csf/csf_autogroup.services.allow"; mkdir -p "$SD"
    printf '%s\n' "google-common|2|$NOW||0|0|16|2|0|29" > "$SD/status"
    printf '%s\n' 2001:4860:4801:10::/64 2001:4860:4801:20::/64 > "$SD/google-common.txt6"
    printf '%s\n' 2001:4860:4801:10::/64 2001:4860:4801:20::/127 2001:4860:4801:20::4 > "$SD/.export6"   # 20::5 istisnada (aracın except_filter6'sının çıktısı)
    { printf '# google-common (https://example.invalid/g.json)\n'; printf '%s # csf_autogroup: service google-common\n' 2001:4860:4801:10::/64; } > "$SVA"
    printf 'Include %s\n' "$SVA" >> "$A"
    printf '%s\n' SVC_ALLOW=1 SVC_EXPORT=1 "SVC_EXCEPT=2001:4860:4801:20::5" >> "$R/app/config.env"
    v6() { run --lookup "$1" --json 2>/dev/null; }
fi
mcheck "H49: IPv6 adresi izinli servisin IPv6 aralığında: kaynak ve aralık; CSF'te IPv6 kapalıyken izin CSF'te değil (csf 0), düz metin bunu söyler" \
    "v6 2001:4860:4801:10::7 | grep -q ',\"svc6\":{\"n\":\"google-common\",\"r\":\"2001:4860:4801:10::/64\",\"csf\":0,\"x\":1}}\$' && run --lookup 2001:4860:4801:10::7 2>/dev/null | grep -q 'izinli servis .*(2001:4860:4801:10::/64) · izin CSF.e girmiyor'"
mcheck "H49: istisnadaki adres (SVC_EXCEPT) izinli servis sayılmaz; listede olmayan adreste alan yok" \
    "! v6 2001:4860:4801:20::5 | grep -q svc6 && v6 2001:4860:4801:20::4 | grep -q '\"svc6\":{\"n\":\"google-common\",\"r\":\"2001:4860:4801:20::4\"' && ! v6 2001:db8:77::1 | grep -q svc6"
kok_on && echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
mcheck "H49: CSF'te IPv6 açık ve izinli servis dosyasında satır varken izin CSF'te (csf 1); düz metin ham dosya satırını yinelemez" \
    "v6 2001:4860:4801:10::7 | grep -q '\"st\":{\"e\":\"alw\".*,\"svc6\":{\"n\":\"google-common\",\"r\":\"2001:4860:4801:10::/64\",\"csf\":1,\"x\":1}}\$' && run --lookup 2001:4860:4801:10::7 2>/dev/null | grep -q 'izinli servis .*(2001:4860:4801:10::/64)\$' && ! run --lookup 2001:4860:4801:10::7 2>/dev/null | grep -q 'services.allow'"
mcheck "H49: hariç tutma eylemi (panel: SVC_EXCEPT ayarı) IPv6 adresini kabul eder ve yazar" \
    "run --config set 'SVC_EXCEPT=2001:4860:4801:20::5 2001:4860:4801:10::7' >/dev/null 2>&1 && grep -q '^SVC_EXCEPT=.*2001:4860:4801:10::7' '$R/app/config.env'"
# IPv6 WHMCS UCU (V3, 1.19.3): --ip-info <IPv6> aynı sözleşmeyle cevap verir; kaynak IPv6 sorgusunun kaydı. Okunmayan engel türü "gaps"e
# yazılır (complete false → çağıran kendi yoluna düşer). Satır biçimleri v6lk kökündekiyle aynı ölçümden
mk v6ii
if kok_on; then
    printf '%s\n' '2001:db8::1 # test tekil - Sun Dec 20 18:13:09 2026' '2001:db8:1::5 # lfd: (sshd) Failed SSH login from 2001:db8:1::5 (-): 5 in the last 3600 secs - Sun Dec 20 18:13:09 2026' \
        '2001:db8:5::/64 # test onek' 'tcp|in|d=80,443|s=2001:db8:c::/64 # kismi' >> "$R/etc/csf/csf.deny"
    printf '%s\n' "$NOW|2001:db8:6::7||in|3000|lfd - (sshd) Failed SSH login from 2001:db8:6::7 (-): 5 in the last 3600 secs" "$NOW|2001:db8:7::/64|22|in|3000|elle" >> "$R/var/lib/csf/csf.tempban"
    printf '%s\n' "$NOW|2001:db8:9::1||inout|3000|gecici izin" >> "$R/var/lib/csf/csf.tempallow"
    printf '%s\n' '2001:db8:5::50 # ofis v6' >> "$R/etc/csf/csf.allow"
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    i6() { run --ip-info "$1" 2>/dev/null; }
fi
mcheck "ip_info IPv6: csf.deny tekili deny_ip (yorumuyla, kaynak other), lfd'nin yazdığı tekil source lfd; adres tek yazımla" \
    "i6 2001:0DB8::1 | grep -q '^{\"ok\":true,\"v\":1,\"ip\":\"2001:db8::1\",\"blocked\":true,\"allowed\":false,\"by\":\[{\"kind\":\"deny_ip\",\"entry\":\"2001:db8::1\",\"rule\":\"all\",\"until\":0,\"source\":\"other\",\"auto\":false,\"comment\":\"test tekil - Sun Dec 20 18:13:09 2026\"}\]' && i6 2001:db8:1::5 | grep -q '\"kind\":\"deny_ip\",\"entry\":\"2001:db8:1::5\",.*\"source\":\"lfd\",\"auto\":true'"
mcheck "ip_info IPv6: önek banı içindeki izinli adres blocked + allowed (düz izin); kısmi ban partial, kuralı portlarıyla" \
    "i6 2001:db8:5::50 | grep -q '\"blocked\":true,\"allowed\":true,\"allow\":{\"type\":\"plain\",\"src\":\"csf.allow: 2001:db8:5::50\"},\"by\":\[{\"kind\":\"deny_range\",\"entry\":\"2001:db8:5::/64\",\"rule\":\"all\",\"until\":0,\"source\":\"other\",\"auto\":false,\"comment\":\"test onek\"}\]' && i6 2001:db8:c::9 | grep -q '\"by\":\[{\"kind\":\"partial\",\"entry\":\"2001:db8:c::/64\",\"rule\":\"tcp:80,443\",\"until\":0,\"source\":\"other\",\"auto\":false,\"comment\":\"kismi\"}\]'"
mcheck "ip_info IPv6: geçici ban temp_ip (bitişi, lfd'nin yazdığı biçim source lfd), portlu geçici önek temp_range; geçici izin allow temp" \
    "i6 2001:db8:6::7 | grep -q '\"by\":\[{\"kind\":\"temp_ip\",\"entry\":\"2001:db8:6::7\",\"rule\":\"all\",\"until\":$(( NOW + 3000 )),\"source\":\"lfd\",\"auto\":true,\"comment\":\"lfd - (sshd)' && i6 2001:db8:7::1 | grep -q '\"by\":\[{\"kind\":\"temp_range\",\"entry\":\"2001:db8:7::/64\",\"rule\":\"tcp:22\",\"until\":$(( NOW + 3000 )),\"source\":\"other\",\"auto\":false,\"comment\":\"elle\"}\]' && i6 2001:db8:9::1 | grep -q '\"blocked\":false,\"allowed\":true,\"allow\":{\"type\":\"temp\",\"src\":\"csf.tempallow: 2001:db8:9::1\"},\"by\":\[\]'"
mcheck "ip_info IPv6: IPV6 açıkken csf_ipv6_off boşluğu yok; temiz adres boş liste; bozuk adres ve önek bad_ip (çıkış 2); IPv4 cevabı IPv6 satırlarından etkilenmez" \
    "i6 2001:db8:ffff::1 | grep -q '\"blocked\":false,\"allowed\":false,\"by\":\[\],\"complete\":' && ! i6 2001:db8:ffff::1 | grep -q 'csf_ipv6_off' && run --ip-info '2001:db8:::1' 2>/dev/null | grep -q '\"ok\":false,\"error\":\"bad_ip\"' && ! run --ip-info '2001:db8::/64' >/dev/null 2>&1 && run --ip-info 151.80.9.1 2>/dev/null | grep -q '\"blocked\":false,\"allowed\":false,\"by\":\[\]' && ! run --ip-info 151.80.9.1 2>/dev/null | grep -q 'v6_'"
# CSF'te IPV6 kapalı (ölçüldü 2026-12-21, CSF 16.33): csf.deny / csf.allow'daki IPv6 satırı kurala dönüşmez → engel / izin sayılmaz;
# geçici liste sayılır (csf -td kuralı yine koyar). Cevap "tam değil" (csf_ipv6_off): çağıran kendi yoluna düşer
kok_on && echo 'IPV6 = "0"' >> "$R/etc/csf/csf.conf"
mcheck "ip_info IPv6: CSF'te IPV6 kapalıyken dosya satırı engel / izin sayılmaz (csf.deny tekili ve izinli adres boş), geçici ban sayılır; gaps csf_ipv6_off" \
    "i6 2001:db8::1 | grep -q '\"blocked\":false,\"allowed\":false,\"by\":\[\],\"complete\":false,\"gaps\":\[\"csf_ipv6_off\"' && i6 2001:db8:5::50 | grep -q '\"blocked\":false,\"allowed\":false,\"by\":\[\]' && i6 2001:db8:6::7 | grep -q '\"blocked\":true,.*\"kind\":\"temp_ip\",\"entry\":\"2001:db8:6::7\"'"
# IPv6 LİSTESİ (V4, 1.19.4): durum çıktısının "v6" alanı CSF dosyalarındaki bütün IPv6 kayıtlarını verir (nesnenin sonunda; IPv4
# listelerine girmez). Tek okuyucu v6_scan: sorgunun okuduğu satırların aynısı. Satır biçimleri v6lk kökündekiyle aynı ölçümden
mk v6st
if kok_on; then
    printf '%s\n' '2001:db8::1 # test tekil - Sun Dec 20 18:13:09 2026' '2001:db8:5::/64 # test onek' '2001:DB8:0:0:0:0:0:99 # elle yazilmis' \
        'tcp|in|d=80,443|s=2001:db8:c::/64 # kismi' >> "$R/etc/csf/csf.deny"
    printf '%s\n' "$NOW|2001:db8:6::7||in|3000|gecici tekil" "$NOW|2001:db8:7::/64|22|in|3000|gecici onek port" >> "$R/var/lib/csf/csf.tempban"
    printf '%s\n' "$NOW|2001:db8:9::1||inout|3000|gecici izin" "$(( NOW - 9000 ))|2001:db8:9::2||inout|3000|suresi dolmus izin" >> "$R/var/lib/csf/csf.tempallow"
    printf '%s\n' '2001:db8:8::1 # izin tekil - Sun Dec 20 18:13:11 2026' 'tcp|in|d=22|s=2001:db8:a::1 # gelismis v6' "Include $R/etc/csf/altyapi.allow" >> "$R/etc/csf/csf.allow"
    printf '%s\n' '2001:db8:e::1 # altyapi 1' '2001:db8:e:1::/64 # altyapi 2' '151.80.200.1 # altyapi v4' > "$R/etc/csf/altyapi.allow"
    echo '2001:db8:b::1 # ignore v6' >> "$R/etc/csf/csf.ignore"; single 151.80.9.5 sshd
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    run --status --json > "$W/out/v6st.st" 2>/dev/null
    v6() { run --lookup "$1" --json 2>/dev/null; }
fi
mcheck "IPv6 listesi: durum çıktısı geçerli JSON, \"v6\" nesnenin sonunda (CSF ayarı, toplam, satırlar dosya sırasıyla); IPv4 listelerinde IPv6 yok; Include edilen dosyanın satırları listede değil, dosya başına sayıda (sorguda yine izin)" \
    "python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); v = d[\"v6\"]; sys.exit(0 if v[\"csf6\"] == 1 and v[\"n\"] == 10 and len(v[\"rows\"]) == 10 and \"2001\" not in json.dumps(d.get(\"groups\", [])) + json.dumps(d.get(\"allows\", [])) else 1)' '$W/out/v6st.st' && grep -q ',\"v6\":{\"csf6\":1,\"n\":10,\"rows\":\[{\"t\":\"ip\",\"a\":\"2001:db8::1\",\"m\":\"all\",\"end\":0,\"src\":\"\",\"cm\":\"test tekil - Sun Dec 20 18:13:09 2026\",\"k\":\"ext\",\"ts\":$(date -d 'Sun Dec 20 18:13:09 2026' +%s)},{\"t\":\"cidr\",\"a\":\"2001:db8:5::/64\",.*}\],\"inc\":\[{\"f\":\"altyapi.allow\",\"n\":2}\],\"watch\":\[\],\"ign\":\[\],\"rv\":\[\]}}\$' '$W/out/v6st.st' && ! grep -q '2001:db8:e:' '$W/out/v6st.st' && v6 2001:db8:e::1 | grep -q '\"e\":\"alw\"'"
mcheck "IPv6 listesi: elle yazılmış uzun satır tek yazımla, kısmi ban portlarıyla, geçici ban bitişiyle" \
    "grep -q '{\"t\":\"ip\",\"a\":\"2001:db8::99\",\"m\":\"all\",\"end\":0,\"src\":\"\",\"cm\":\"elle yazilmis\",\"k\":\"ext\",\"ts\":0}' '$W/out/v6st.st' && grep -q '{\"t\":\"port\",\"a\":\"2001:db8:c::/64\",\"m\":\"ports\",\"tcp\":\"80,443\",\"end\":0,\"src\":\"\",\"cm\":\"kismi\",\"k\":\"ext\",\"ts\":0}' '$W/out/v6st.st' && grep -q '{\"t\":\"temp\",\"a\":\"2001:db8:6::7\",\"m\":\"all\",\"end\":$(( NOW + 3000 )),\"src\":\"\",\"cm\":\"gecici tekil\",\"k\":\"ext\",\"ts\":$NOW},{\"t\":\"temp\",\"a\":\"2001:db8:7::/64\",\"m\":\"ports\",\"tcp\":\"22\",\"end\":$(( NOW + 3000 )),' '$W/out/v6st.st'"
mcheck "IPv6 listesi: izinler kaynağıyla (düz, gelişmiş tek portluk, geçici; süresi dolmuş geçici izin yok), lfd yoksayması ayrı türde" \
    "grep -q '{\"t\":\"tallow\",\"a\":\"2001:db8:9::1\",\"m\":\"all\",\"end\":$(( NOW + 3000 )),\"src\":\"csf.tempallow\",\"cm\":\"gecici izin\",\"k\":\"ext\",\"ts\":$NOW}' '$W/out/v6st.st' && ! grep -q '2001:db8:9::2' '$W/out/v6st.st' && grep -q '{\"t\":\"allow\",\"a\":\"2001:db8:8::1\",\"m\":\"all\",\"end\":0,\"src\":\"csf.allow\",\"cm\":\"izin tekil\",\"k\":\"ext\",\"ts\":$(date -d 'Sun Dec 20 18:13:11 2026' +%s)},{\"t\":\"allow\",\"a\":\"2001:db8:a::1\",\"m\":\"ports\",\"tcp\":\"22\",\"end\":0,\"src\":\"csf.allow (tcp in 22)\",\"cm\":\"gelismis v6\",\"k\":\"ext\",\"ts\":0},{\"t\":\"lign\",\"a\":\"2001:db8:b::1\",\"m\":\"all\",\"end\":0,\"src\":\"csf.ignore\",\"cm\":\"ignore v6\",\"k\":\"ext\",\"ts\":0}' '$W/out/v6st.st'"
kok_on && { echo 'IPV6 = "0"' >> "$R/etc/csf/csf.conf"; run --status --json > "$W/out/v6st0.st" 2>/dev/null; }
mcheck "IPv6, CSF'te IPV6 kapalı: liste satırları aynı ama csf6 0; sorguda csf.deny / csf.allow satırı durum sayılmaz (satır metni durur), geçici ban sayılır" \
    "grep -q ',\"v6\":{\"csf6\":0,\"n\":10,' '$W/out/v6st0.st' && v6 2001:db8::1 | grep -q '\"deny\":\"2001:db8::1 # test tekil - Sun Dec 20 18:13:09 2026\".*\"st\":{\"e\":\"none\",\"k\":\[\]}.*\"csf6\":0,\"ign6\":null}' && v6 2001:db8:8::1 | grep -q '\"wl\":\"csf.allow: 2001:db8:8::1 (izin tekil)\".*\"wfull\":0,\"st\":{\"e\":\"none\",\"k\":\[\]}' && v6 2001:db8:6::7 | grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"temp\",\"a\":\"2001:db8:6::7\"'"
# IPv6 LİSTESİ SATIRIN SAHİBİ VE ZAMANI (V6b-1, 1.19.8): her satırın SONUNDA "k" (manual: yorumda csf_autogroup:, lfd: "lfd:" / "lfd -"
# ile başlayan yorum, ext: öbürü) ve "ts" (csf.deny / csf.allow satırının CSF tarihi, geçici listede 1. alan, yoksa 0). Panel Aktif banlar /
# Elle izinler listelerine hangi IPv6 satırının gireceğine bununla karar verir. Yorumlar eklentinin ve lfd'nin gerçek yazımıyla
mk v6k
if kok_on; then
    printf '%s\n' '2001:db8:20::1 # csf_autogroup: elle tekil ban (root) - do not delete - Mon Dec 21 10:00:00 2026' \
        '2001:db8:21::1 # lfd: (sshd) Failed SSH login from 2001:db8:21::1 (-): 5 in the last 3600 secs - Mon Dec 21 10:00:01 2026' \
        '2001:db8:25::/64 # elle yazilmis onek' >> "$R/etc/csf/csf.deny"
    printf '%s\n' "$NOW|2001:db8:22::1||inout|3600|csf_autogroup: elle geçici tekil ban (root)" \
        "$(( NOW - 60 ))|2001:db8:23::1||in|3600|lfd - (sshd) Failed SSH login from 2001:db8:23::1 (-): 5 in the last 3600 secs" >> "$R/var/lib/csf/csf.tempban"
    printf '%s\n' '2001:db8:24::1 # csf_autogroup: elle izin (root) - ofis - Mon Dec 21 10:00:02 2026' >> "$R/etc/csf/csf.allow"
    printf '%s\n' "$NOW|2001:db8:26::1||inout|3600|csf_autogroup: elle geçici izin (root) - deneme" >> "$R/var/lib/csf/csf.tempallow"
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    run --status --json > "$W/out/v6k.st" 2>/dev/null
fi
mcheck "IPv6 listesi: satırın sonunda kaydı kim koydu (k: eklenti manual, lfd'nin \"lfd:\" / \"lfd -\" yorumu lfd, öbürü ext) ve zamanı (ts: CSF tarihi, geçici listede başlangıç, yoksa 0)" \
    "grep -q '{\"t\":\"ip\",\"a\":\"2001:db8:20::1\",\"m\":\"all\",\"end\":0,\"src\":\"\",\"cm\":\"csf_autogroup: elle tekil ban (root) - do not delete - Mon Dec 21 10:00:00 2026\",\"k\":\"manual\",\"ts\":$(date -d 'Mon Dec 21 10:00:00 2026' +%s)}' '$W/out/v6k.st' && grep -q '\"a\":\"2001:db8:21::1\",[^}]*\"k\":\"lfd\",\"ts\":$(date -d 'Mon Dec 21 10:00:01 2026' +%s)}' '$W/out/v6k.st' && grep -q '\"a\":\"2001:db8:25::/64\",[^}]*\"cm\":\"elle yazilmis onek\",\"k\":\"ext\",\"ts\":0}' '$W/out/v6k.st' && grep -q '{\"t\":\"temp\",\"a\":\"2001:db8:22::1\",[^}]*\"k\":\"manual\",\"ts\":$NOW}' '$W/out/v6k.st' && grep -q '{\"t\":\"temp\",\"a\":\"2001:db8:23::1\",[^}]*\"k\":\"lfd\",\"ts\":$(( NOW - 60 ))}' '$W/out/v6k.st'"
mcheck "IPv6 listesi: eklentinin izinleri manual (csf.allow düz satırı CSF tarihiyle, geçici izin başlangıcıyla); durum çıktısı geçerli JSON, IPv4 listelerinde IPv6 yok" \
    "grep -q '{\"t\":\"allow\",\"a\":\"2001:db8:24::1\",\"m\":\"all\",\"end\":0,\"src\":\"csf.allow\",[^}]*\"k\":\"manual\",\"ts\":$(date -d 'Mon Dec 21 10:00:02 2026' +%s)}' '$W/out/v6k.st' && grep -q '{\"t\":\"tallow\",\"a\":\"2001:db8:26::1\",[^}]*\"k\":\"manual\",\"ts\":$NOW}' '$W/out/v6k.st' && python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); sys.exit(0 if len(d[\"v6\"][\"rows\"]) == 7 and \"2001\" not in json.dumps(d.get(\"groups\", [])) + json.dumps(d.get(\"allows\", [])) else 1)' '$W/out/v6k.st'"
# IPv6 BAN GEÇMİŞİ (V5, 1.19.6): lfd'nin IPv6 banları ayrı dosyada (banlog6; adres 32 haneli yazımla), IPv4 geçmişine karışmaz; kart
# geçmişi IPv4'ün alan biçimiyle verir. Satırlar gerçek lfd'nin yazdığından (WSL CSF 16.33 + gerçek lfd, IPV6=1, 2026-12-22): günlük
# "(sshd) Failed SSH login from 2001:db8:77::5 (Unknown): 10 in the last 3600 secs - *Blocked in csf* for 43200 secs [LF_TRIGGER]",
# geçici liste "zaman|adres||inout|süre|lfd - (sshd) …", csf.deny "adres # lfd: (sshd) … - tarih"; lfd adresi kısa yazımla yazar.
# Ters DNS adında noktalı dörtlü geçen IPv6 satırı IPv4 banı sayılmaz (önce o dörtlü IPv4 geçmişine yazılıyordu)
mk v6bl; B6="var/lib/csf_autogroup/banlog6"
if kok_on; then
    printf '%s\n' "LFD_LOG=$R/lfd.log" >> "$R/app/config.env"; echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    lts() { LC_ALL=C date -d "$1" '+%b %e %H:%M:%S'; }
    { printf '%s lin lfd[1]: (sshd) Failed SSH login from 2001:db8:77::5 (Unknown): 10 in the last 3600 secs - *Blocked in csf* for 600 secs [LF_TRIGGER]\n' "$(lts '-25 min')"
      printf '%s lin lfd[1]: (sshd) Failed SSH login from 2001:db8:77::6 (Unknown): 10 in the last 3600 secs - *Blocked in csf* for 43200 secs [LF_TRIGGER]\n' "$(lts '-15 min')"
      printf '%s lin lfd[1]: (sshd) Failed SSH login from 2001:db8:78::1 (Unknown): 10 in the last 3600 secs - *Blocked in csf* [LF_TRIGGER]\n' "$(lts '-10 min')"
      printf '%s lin lfd[1]: (sshd) Failed SSH login from 2001:db8:79::9 (US/United States/host-203.0.113.50.example.net): 10 in the last 3600 secs - *Blocked in csf* for 600 secs [LF_TRIGGER]\n' "$(lts '-8 min')"
      printf '%s lin lfd[1]: Failed SSH login from 2001:db8:79::1 - ignored\n' "$(lts '-7 min')"
      printf '%s lin lfd[1]: (sshd) Failed SSH login from 151.80.9.40 (FR/France/-): 10 in the last 3600 secs - *Blocked in csf* for 600 secs [LF_TRIGGER]\n' "$(lts '-6 min')"
    } > "$R/lfd.log"
    printf '%s|2001:db8:77::6||inout|43200|lfd - (sshd) Failed SSH login from 2001:db8:77::6 (Unknown): 10 in the last 3600 secs\n' "$(( $(date +%s) - 899 ))" >> "$R/var/lib/csf/csf.tempban"
    printf '%s\n' "2001:db8:78::1 # lfd: (sshd) Failed SSH login from 2001:db8:78::1 (Unknown): 10 in the last 3600 secs - $(LC_ALL=C date -d '-10 min' '+%a %b %d %H:%M:%S %Y')" \
        '2001:0DB8:0078:0:0:0:0:2 # elle yazilmis' '2001:db8:78:5::/64 # onek tekil degil' >> "$R/etc/csf/csf.deny"
    quiet
    v6() { run --lookup "$1" --json 2>/dev/null; }
fi
mcheck "IPv6 ban geçmişi: lfd günlüğündeki geçici banlar süreleriyle ayrı dosyaya yazılır (adres 32 hane; süren banın süresi geçici listeden)" \
    "awk -F'|' '\$1 == \"20010db8007700000000000000000005\" && \$2 == \"t\" && \$4 - \$3 == 600' '$R/$B6' | grep -q . && awk -F'|' '\$1 == \"20010db8007700000000000000000006\" && \$2 == \"t\" && \$4 - \$3 == 43200' '$R/$B6' | grep -q . && [ -s '$R/$B6.mark' ]"
mcheck "IPv6 ban geçmişi: csf.deny tekili kalıcı ve sürüyor (lfd'nin satırı tek kayıt; elle yazılmış uzun satır aynı yazıma iner), önek ve yoksayılan adres kayıt değil" \
    "[ \$(awk -F'|' '\$1 == \"20010db8007800000000000000000001\" && \$2 == \"p\" && \$4 == 0' '$R/$B6' | grep -c .) = 1 ] && awk -F'|' '\$1 == \"20010db8007800000000000000000002\" && \$2 == \"p\" && \$4 == 0' '$R/$B6' | grep -q . && ! grep -q -e '^20010db800780005' -e '^20010db8007900000000000000000001' '$R/$B6'"
mcheck "IPv6 ban geçmişi: IPv4 geçmişine IPv6 adresi ve ters DNS adındaki noktalı dörtlü girmez; IPv4 banı yerinde, IPv6 banı kendi dosyasında" \
    "grep -q '^151.80.9.40|t|' '$R/$BL' && ! grep -q -e ':' -e '203.0.113.50' <(cut -d'|' -f1 '$R/$BL') && grep -q '^20010db8007900000000000000000009|t|' '$R/$B6' && ! grep -q '^151' '$R/$B6'"
mcheck "IPv6 ban geçmişi: kart geçmişi IPv4'ün alan biçimiyle verir (geçici süresiyle, kalıcı bitiş 0; sebep kısa; elle uzun yazımla sorulan adres de)" \
    "v6 2001:db8:77::5 | grep -q '\"bl\":\[\[\"t\",[0-9]*,[0-9]*,\"(sshd) Failed SSH login\",[0-9]*,0\]\]' && v6 2001:DB8:78:0:0:0:0:1 | grep -q '\"bl\":\[\[\"p\",[0-9]*,0,\"(sshd) Failed SSH login\",0,0\]\]' && v6 2001:db8:ffff::1 | grep -q '\"bl\":\[\]'"
kok_on && { mk6=$(cat "$R/$B6.mark"); : > "$R/var/lib/csf/csf.tempban"; quiet; }
mcheck "IPv6 ban geçmişi: süresi bitmeden listeden kalkan geçici banın bitişi kalktığı turla düzelir; ikinci turda kayıt çoğalmaz" \
    "awk -F'|' -v m=\"\$mk6\" '\$1 == \"20010db8007700000000000000000006\" && \$4 == m' '$R/$B6' | grep -q . && [ \$(grep -c '^20010db8007700000000000000000005|' '$R/$B6') = 1 ]"
# IPv6 ELLE EYLEMLER (V6a, 1.19.7): tek IPv6 adresi için banla (kalıcı / geçici, yalnız "Her şey"), banı kaldır, izin ver, izni kaldır —
# ayrı yoldan (do_action6), IPv4 okuyucuları çalışmaz. CSF komutlarının davranışı gerçek CSF'te gerçek trafikle ölçüldü (WSL CSF 16.33
# IPV6=1, 2026-12-22): IPv4 ile aynı; taklit csf aynı kuralları uygular. Olay "kind":"ip6" (IPv4 ban geçmişine girmez)
mk v6ac; TA6="$R/var/lib/csf/csf.tempallow"
if kok_on; then
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"; single 151.80.9.5 sshd
    printf '%s\n' '2001:db8:5::/64 # onek - Sun Dec 20 18:13:10 2026' '2001:0DB8:0:0:0:0:0:77 # elle yazilmis uzun' >> "$D"
    printf '%s\n' '2001:db8:8:1::/64 # izin onek' >> "$A"
    act6() { run --action "$@" --json 2>/dev/null; }
    v6() { run --lookup "$1" --json 2>/dev/null; }
    quiet --action ban1 2001:db8:1::1; quiet --action ban1 2001:DB8:1:0:0:0:0:2 --ttl 3600
fi
mcheck "IPv6 eylem: kalıcı ban csf.deny'de kendi yorumuyla (do not delete), olay kind=ip6; sorgu adresin kendi banını gösterir" \
    "grep -q '^2001:db8:1::1 # csf_autogroup: elle tekil ban (root) - do not delete' '$D' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"2001:db8:1::1\".*\"kind\":\"ip6\".*\"mode\":\"all\",\"ttl\":0' \"\$(EVF)\" && v6 2001:db8:1::1 | grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"ip\",\"a\":\"2001:db8:1::1\"'"
mcheck "IPv6 eylem: geçici ban iki yönlü ve süreli; uzun / büyük harfli yazılan adres tek yazımla banlanır" \
    "grep -q '|2001:db8:1::2||inout|3600|csf_autogroup: elle geçici tekil ban (root)' '$T' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"2001:db8:1::2\".*\"ttl\":3600' \"\$(EVF)\""
mcheck "IPv6 eylem: banlı adres (kalıcı, geçici), kalıcı önek altındaki adres ve sunucunun kendi adresi banlanmaz (kod 1); önekli, IPv4 gömülü hedef ve servis seçimi reddedilir (kod 2)" \
    "act6 ban1 2001:db8:1::1 | grep -q '\"code\":1' && act6 ban1 2001:db8:1::2 | grep -q '\"code\":1' && act6 ban1 2001:db8:5::9 | grep -q '\"code\":1' && act6 ban1 2001:db8:ff::10 | grep -q '\"code\":1' && act6 ban1 2001:db8:5::/64 | grep -q '\"code\":2' && act6 ban1 ::ffff:203.0.113.9 | grep -q '\"code\":2' && act6 ban1 2001:db8:1::3 --mode svc --svc ssh | grep -q '\"code\":2' && [ \$(grep -c '^2001:db8:1::1 ' '$D') = 1 ] && ! grep -q -e '2001:db8:1::3' -e '2001:db8:5::9' -e '2001:db8:ff::10' '$D' '$T'"
kok_on && quiet --action ban1 2001:db8:1::2 --replace
mcheck "IPv6 eylem: Kalıcıya al — geçici ban kalıcı olur, geçici katman kalkar, olayda promoted" \
    "grep -q '^2001:db8:1::2 # csf_autogroup: elle tekil ban' '$D' && ! grep -q '|2001:db8:1::2|' '$T' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"2001:db8:1::2\".*\"promoted\":1' \"\$(EVF)\""
kok_on && { quiet --action ban1 2001:db8:1::4 --ttl 600; quiet --action unban 2001:db8:1::1; quiet --action unban 2001:db8::77; quiet --action unban 2001:db8:1::4; }
mcheck "IPv6 eylem: Banı kaldır — kalıcı satır (do not delete olan ve elle uzun yazılmış satır) ve geçici ban kalkar; önek satırı ve IPv4 tekili yerinde; olmayan ban kod 1" \
    "! grep -q -i -e '^2001:db8:1::1 ' -e '^2001:0DB8:0:0:0:0:0:77' '$D' && ! grep -q '|2001:db8:1::4|' '$T' && grep -q '^2001:db8:5::/64 ' '$D' && grep -q '^151.80.9.5 ' '$D' && grep -q '\"type\":\"manual_unban\",\"cidr\":\"2001:db8::77\".*\"kind\":\"ip6\".*\"layer\":\"perm\"' \"\$(EVF)\" && grep -q '\"type\":\"manual_unban\",\"cidr\":\"2001:db8:1::4\".*\"layer\":\"temp\"' \"\$(EVF)\" && act6 unban 2001:db8:1::1 | grep -q '\"code\":1'"
kok_on && { quiet --action allow1 2001:db8:2::1 --note ofis; quiet --action allow1 2001:db8:2::2 --ttl 600; }
mcheck "IPv6 eylem: izin — süresiz csf.allow satırı notuyla, süreli geçici izin iki yönlü; sorgu adresin kendi iznini verir (İzni kaldır için)" \
    "grep -q '^2001:db8:2::1 # csf_autogroup: elle izin (root) - ofis' '$A' && grep -q '|2001:db8:2::2||inout|600|csf_autogroup: elle geçici izin (root)' '$TA6' && v6 2001:db8:2::1 | grep -q '\"csf6\":1,\"alw\":{\"k\":\"perm\",\"line\":\"2001:db8:2::1 # ' && v6 2001:db8:2::2 | grep -q '\"alw\":{\"k\":\"temp\",\"left\":[0-9]*}\(,\"b64\":{.*}\)\?\(,\"up6\":\[.*\]\)\?,\"ign6\":null}\$' && grep -q '\"type\":\"manual_allow\",\"cidr\":\"2001:db8:2::1\".*\"note\":\"ofis\".*\"kind\":\"ip6\"' \"\$(EVF)\""
mcheck "IPv6 eylem: izinli adrese (kendi satırı ya da izinli önek) ikinci izin verilmez (kod 1), onaysız ban konmaz (kod 4); önekten gelen izin için sorguda kendi izni yok" \
    "act6 allow1 2001:db8:2::1 | grep -q '\"code\":1' && act6 allow1 2001:db8:8:1::5 | grep -q '\"code\":1' && act6 ban1 2001:db8:2::1 | grep -q '\"code\":4' && act6 ban1 2001:db8:8:1::5 | grep -q '\"code\":4' && ! v6 2001:db8:8:1::5 | grep -q '\"alw\":' && ! grep -q -e '^2001:db8:2::1 ' -e '^2001:db8:8:1::5 ' '$D'"
kok_on && { quiet --action unallow1 2001:db8:2::1; quiet --action unallow1 2001:db8:2::2; }
mcheck "IPv6 eylem: İzni kaldır — kendi satırı ve geçici izni kalkar, izinli önek yerinde; kendi izni olmayan adreste kod 1" \
    "! grep -q '^2001:db8:2::1 ' '$A' && ! grep -q '|2001:db8:2::2|' '$TA6' && grep -q '^2001:db8:8:1::/64 ' '$A' && act6 unallow1 2001:db8:8:1::5 | grep -q '\"code\":1' && grep -q '\"type\":\"manual_unallow\",\"cidr\":\"2001:db8:2::2\".*\"kind\":\"temp\"' \"\$(EVF)\""
kok_on && quiet
mcheck "IPv6 eylem olayları dururken IPv4 eskisi gibi: IPv4 ban geçmişine IPv6 adresi girmez, elle IPv6 banı IPv6 geçmişinde; IPv4 sorgusu ve durum çıktısı geçerli" \
    "! grep -q ':' <(cut -d'|' -f1 '$R/var/lib/csf_autogroup/banlog') && grep -q '^20010db8000100000000000000000002|p|' '$R/var/lib/csf_autogroup/banlog6' && run --lookup 151.80.9.5 --json 2>/dev/null | grep -q '\"ip\":\"151.80.9.5\".*\"st\":{\"e\":\"ban\"' && run --status --json 2>/dev/null | python3 -c 'import sys, json; json.load(sys.stdin)' && run --events latest 0 50 2>/dev/null | python3 -c 'import sys, json; json.load(sys.stdin)'"
kok_on && sed -i 's/^IPV6 = "1"/IPV6 = "0"/' "$R/etc/csf/csf.conf"
mcheck "IPv6 eylem: CSF'te IPV6 kapalıyken ban ve izin konmaz (kod 1, sebebiyle)" \
    "act6 ban1 2001:db8:3::1 | grep -q '\"code\":1,\"message\":\"CSF.te IPv6 kapalı' && act6 allow1 2001:db8:3::1 | grep -q '\"code\":1' && ! grep -q '2001:db8:3::1' '$D' '$A'"
# IPv6 ÖNEK ELLE EYLEMLERİ (V6b-2, 1.19.9): birim (/64 blok, /56 site, /48 ağ) banı ve her genişlikte aralığın kendi banını kaldırma — ayrı
# yoldan (do_action6r). CSF davranışı gerçek CSF'te gerçek trafikle ölçüldü (asn\v6-onek.sh, WSL CSF 16.33 IPV6=1, 2026-12-23): csf -d ağ
# adresi olmayan yazımı olduğu gibi yazar (motor ağ adresine indirir), csf -trd geçici satırı yalnız kendi yazımıyla bulur. Olay "kind":"net6"
mk v6pf; TA6="$R/var/lib/csf/csf.tempallow"
if kok_on; then
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"; single 151.80.9.5 sshd
    printf '%s\n' '2001:db8:c::/48 # elle genis - Sun Dec 20 18:13:10 2026' '2001:DB8:F:0::9/64 # elle yazilmis - do not delete' '2001:db9::/32 # genis elle' >> "$D"
    printf '%s\n' '2001:db8:d::5 # izinli adres' >> "$A"
    printf '%s\n' "$(( NOW - 60 ))|2001:db8:7::7/64||inout|600|elle gecici" >> "$T"
    printf '%s\n' "$(( NOW - 60 ))|2001:db8:e::5||inout|3600|gecici izin" > "$TA6"
    act6() { run --action "$@" --json 2>/dev/null; }
    v6() { run --lookup "$1" --json 2>/dev/null; }
    quiet --action banpfx 2001:db8:a::5/64; quiet --action banpfx 2001:db8:b::/56 --ttl 3600
fi
mcheck "IPv6 önek: kalıcı /64 ağ adresine indirilip kendi yorumuyla (do not delete) yazılır, olay kind=net6; sorgu birimin kendi banını gösterir" \
    "grep -q '^2001:db8:a::/64 # csf_autogroup: elle /64 ban (root) - do not delete' '$D' && ! grep -q '2001:db8:a::5' '$D' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"2001:db8:a::/64\",.*\"kind\":\"net6\".*\"mode\":\"all\",\"ttl\":0' \"\$(EVF)\" && v6 2001:db8:a::9 | grep -q '\"2001:db8:a::/64\":{\"e\":\"ban\",\"k\":\[{\"t\":\"cidr\",\"a\":\"2001:db8:a::/64\"'"
mcheck "IPv6 önek: geçici /56 iki yönlü ve süreli, kendi yorumuyla; olay süresiyle" \
    "grep -q '|2001:db8:b::/56||inout|3600|csf_autogroup: elle geçici /56 ban (root)' '$T' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"2001:db8:b::/56\",.*\"kind\":\"net6\".*\"ttl\":3600' \"\$(EVF)\""
mcheck "IPv6 önek: aynı aralığın kalıcı ya da geçici banı varken, kapsayan kalıcı aralık altında ve sunucunun adresini içeren birimde ban yok (kod 1); /60, servis seçimi, bozuk adres reddedilir (kod 2)" \
    "act6 banpfx 2001:db8:a::/64 | grep -q '\"code\":1' && act6 banpfx 2001:db8:b::/56 --ttl 600 | grep -q '\"code\":1' && act6 banpfx 2001:db8:c:1::/64 | grep -q '\"code\":1,\"message\":\"2001:db8:c:1::/64 zaten kalıcı' && act6 banpfx 2001:db8:ff::/56 | grep -q '\"code\":1,\"message\":\"2001:db8:ff::/56 sunucunun kendi IP.sini (2001:db8:ff::10)' && act6 banpfx 2001:db8:a::/60 | grep -q '\"code\":2' && act6 banpfx 2001:db8:a:1::/64 --mode svc --svc ssh | grep -q '\"code\":2' && act6 banpfx '2001:db8:::/64' | grep -q '\"code\":2' && [ \$(grep -c '^2001:db8:a::/64 ' '$D') = 1 ] && ! grep -q -e '2001:db8:c:1::' -e '2001:db8:ff::' '$D' '$T'"
mcheck "IPv6 önek: içinde izinli adres (csf.allow düz satırı ya da geçici izin) varken onaysız ban yok (kod 4, kaynağıyla); onayla konur, izin yerinde" \
    "act6 banpfx 2001:db8:d::/64 | grep -q '\"code\":4,\"message\":\"2001:db8:d::/64 izin listesiyle çakışıyor (csf.allow: 2001:db8:d::5)' && act6 banpfx 2001:db8:e::/48 --ttl 600 | grep -q '\"code\":4' && act6 banpfx 2001:db8:d::/64 --force | grep -q '\"ok\":true' && grep -q '^2001:db8:d::/64 # csf_autogroup' '$D' && grep -q '^2001:db8:d::5 ' '$A' && grep -q '\"cidr\":\"2001:db8:d::/64\",.*\"wl\":\"csf.allow: 2001:db8:d::5\",\"force\":true' \"\$(EVF)\" && ! grep -q '2001:db8:e::/48' '$T'"
kok_on && quiet --action banpfx 2001:db8:b::/56 --replace
mcheck "IPv6 önek: Kalıcıya al — geçici /56 kalıcı olur, geçici katman kalkar, olayda promoted" \
    "grep -q '^2001:db8:b::/56 # csf_autogroup: elle /56 ban' '$D' && ! grep -q '|2001:db8:b::/56|' '$T' && grep -q '\"type\":\"manual_ban\",\"cidr\":\"2001:db8:b::/56\",.*\"promoted\":1' \"\$(EVF)\""
kok_on && { printf '%s\n' "$(( NOW - 30 ))|2001:db8:a::/64||inout|600|ek gecici" >> "$T"; act6 unban 2001:db8:a::/64 > "$W/out/v6pf.two"; quiet --action unban 2001:db8:a::/64 --layer temp; }
mcheck "IPv6 önek: aynı aralıkta kalıcı ve geçici ban varken katmansız kaldırma yok (kod 1); --layer temp yalnız geçiciyi kaldırır" \
    "grep -q '\"code\":1' '$W/out/v6pf.two' && ! grep -q '|2001:db8:a::/64|' '$T' && grep -q '^2001:db8:a::/64 ' '$D' && grep -q '\"type\":\"manual_unban\",\"cidr\":\"2001:db8:a::/64\",.*\"kind\":\"net6\",\"layer\":\"temp\"' \"\$(EVF)\""
kok_on && { quiet --action unban 2001:db8:a::/64 --layer perm; quiet --action unban 2001:db8:f::/64; quiet --action unban 2001:db9::/32; quiet --action unban 2001:db8:7::/64; }
mcheck "IPv6 önek: Banı kaldır — kendi kalıcı satırı (do not delete), eklenti dışı uzun / ağ adresi olmayan satır, geniş /32 satırı ve ağ adresi olmayan geçici satır kalkar; IPv4 tekili ve öbür aralıklar yerinde" \
    "! grep -q -i -e '^2001:db8:a::/64 ' -e '^2001:DB8:F:0::9/64' -e '^2001:db9::/32' '$D' && ! grep -q '2001:db8:7::7/64' '$T' && grep -q '^151.80.9.5 ' '$D' && grep -q '^2001:db8:c::/48 ' '$D' && grep -q '^2001:db8:b::/56 ' '$D' && grep -q '\"type\":\"manual_unban\",\"cidr\":\"2001:db8:f::/64\",.*\"layer\":\"perm\"' \"\$(EVF)\" && grep -q '\"type\":\"manual_unban\",\"cidr\":\"2001:db8:7::/64\",.*\"layer\":\"temp\"' \"\$(EVF)\""
mcheck "IPv6 önek: olmayan aralık banı kaldırılamaz (kod 1, birebir satır); /128 ve geçersiz hedef reddedilir (kod 2); tek adres yolu öneki ban1'de reddeder" \
    "act6 unban 2001:db8:a::/64 | grep -q '\"code\":1' && act6 unban 2001:db8:c:1::/64 | grep -q '\"code\":1' && act6 unban 2001:db8:a::1/128 | grep -q '\"code\":2' && act6 ban1 2001:db8:a::/64 | grep -q '\"code\":2' && grep -q '^2001:db8:c::/48 ' '$D'"
kok_on && quiet
mcheck "IPv6 önek olayları dururken IPv4 eskisi gibi: IPv4 ban geçmişine IPv6 girmez; durum çıktısı (v6 listesinde aralıklar) ve olay listesi geçerli JSON" \
    "! grep -q ':' <(cut -d'|' -f1 '$R/var/lib/csf_autogroup/banlog') && run --lookup 151.80.9.5 --json 2>/dev/null | grep -q '\"ip\":\"151.80.9.5\".*\"st\":{\"e\":\"ban\"' && run --status --json 2>/dev/null | python3 -c 'import sys, json; d = json.load(sys.stdin); a = [r[\"a\"] for r in d[\"v6\"][\"rows\"]]; sys.exit(0 if \"2001:db8:b::/56\" in a and \"2001:db8:d::/64\" in a else 1)' && run --events latest 0 50 2>/dev/null | python3 -c 'import sys, json; json.load(sys.stdin)'"
kok_on && sed -i 's/^IPV6 = "1"/IPV6 = "0"/' "$R/etc/csf/csf.conf"
mcheck "IPv6 önek: CSF'te IPV6 kapalıyken ban ve kaldırma yok (kod 1, sebebiyle)" \
    "act6 banpfx 2001:db8:3::/64 | grep -q '\"code\":1,\"message\":\"CSF.te IPv6 kapalı' && act6 unban 2001:db8:b::/56 | grep -q '\"code\":1' && grep -q '^2001:db8:b::/56 ' '$D' && ! grep -q '2001:db8:3::' '$D'"
# IPv6 SÜREYİ DEĞİŞTİR (V6b-3, 1.19.10): --action chttl IPv6 adresi / aralığı (geçici ban) ve --layer allow (tek adresin geçici izni).
# IPv4 chttl'in işi: yeni süre şimdiden, port / yön / not aynı; olay manual_change what=ttl, "kind":"ip6" / "net6". CSF davranışı gerçek
# CSF'te gerçek trafikle ölçüldü (asn\v6-ttl.sh, WSL CSF 16.33 IPV6=1, 2026-12-23): satır kendi yazımıyla bulunur (ağ adresi olmayan aralık
# satırı da), elle yazılmış büyük harfli satır hiçbir yazımla bulunmaz (taklit csf de bulmaz) → süre değişmez, yenisi eklenmez
mk v6tt; TA6="$R/var/lib/csf/csf.tempallow"
if kok_on; then
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    printf '%s\n' "$(( NOW - 60 ))|2001:db8:1::5||inout|600|csf_autogroup: elle geçici ban (root)" "$(( NOW - 60 ))|2001:db8:2::5|22|in|600|port satiri" \
        "$(( NOW - 60 ))|2001:db8:2::5|53;udp|in|600|udp satiri" "$(( NOW - 60 ))|2001:db8:3::7/64||inout|600|ag adresi degil" \
        "$(( NOW - 60 ))|2001:DB8:5::5||inout|600|elle buyuk harf" "$(( NOW - 60 ))|151.80.9.7||in|600|ipv4 gecici" >> "$T"
    # süresi dolmuş geçici izin okunmaz (v6_scan; lfd siler): satırın zamanı kökün kurulduğu an (NOW takımın başı, tam koşu ~25 dk sürer)
    printf '%s\n' "$(( $(date +%s) - 60 ))|2001:db8:4::9||inout|3600|csf_autogroup: elle geçici izin (root) - ofis" > "$TA6"
    act6() { run --action "$@" --json 2>/dev/null; }
    act6 chttl 2001:db8:1::5 --ttl 7200 > "$W/out/v6tt.1"; act6 chttl 2001:db8:2::5 --ttl 3600 > "$W/out/v6tt.2"
    act6 chttl 2001:db8:3::/64 --ttl 1800 > "$W/out/v6tt.3"; act6 chttl 2001:db8:4::9 --ttl 86400 --layer allow > "$W/out/v6tt.4"
fi
mcheck "IPv6 süre: tek adresin geçici banı yeni süreyle (şimdiden), yön ve not aynı; olay manual_change what=ttl kind=ip6" \
    "grep -q '\"ok\":true' '$W/out/v6tt.1' && grep -q '|2001:db8:1::5||inout|7200|csf_autogroup: elle geçici ban (root)\$' '$T' && ! grep -q '|2001:db8:1::5||inout|600|' '$T' && [ \$(grep -c '|2001:db8:1::5|' '$T') = 1 ] && grep -q '\"type\":\"manual_change\",\"cidr\":\"2001:db8:1::5\",\"by\":\"root\",\"what\":\"ttl\",\"layer\":\"ban\",\"ttl\":7200,\"kind\":\"ip6\"' \"\$(EVF)\""
mcheck "IPv6 süre: adresin port satırları (TCP 22, UDP 53) ikisi de yeni süreyle, portları ve notlarıyla" \
    "grep -q '\"ok\":true' '$W/out/v6tt.2' && grep -q '|2001:db8:2::5|22|in|3600|port satiri\$' '$T' && grep -q '|2001:db8:2::5|53;udp|in|3600|udp satiri\$' '$T' && [ \$(grep -c '|2001:db8:2::5|' '$T') = 2 ]"
mcheck "IPv6 süre: aralığın geçici banı ağ adresi olmayan kendi yazımıyla bulunur ve öyle kalır; olay aralığın ağ adresiyle, kind=net6" \
    "grep -q '\"ok\":true' '$W/out/v6tt.3' && grep -q '|2001:db8:3::7/64||inout|1800|ag adresi degil\$' '$T' && [ \$(grep -c '|2001:db8:3::' '$T') = 1 ] && grep -q '\"type\":\"manual_change\",\"cidr\":\"2001:db8:3::/64\",.*\"layer\":\"ban\",\"ttl\":1800,\"kind\":\"net6\"' \"\$(EVF)\""
mcheck "IPv6 süre: tek adresin geçici izni (--layer allow) yeni süreyle, yön ve not aynı; olay layer=allow" \
    "grep -q '\"ok\":true' '$W/out/v6tt.4' && grep -q '|2001:db8:4::9||inout|86400|csf_autogroup: elle geçici izin (root) - ofis\$' '$TA6' && [ \$(grep -c '2001:db8:4::9' '$TA6') = 1 ] && grep -q '\"type\":\"manual_change\",\"cidr\":\"2001:db8:4::9\",.*\"layer\":\"allow\",\"ttl\":86400,\"kind\":\"ip6\"' \"\$(EVF)\""
mcheck "IPv6 süre: geçici kaydı olmayan (kod 1), CSF'in bulamadığı elle büyük harfli satır (kod 1, satır olduğu gibi, yenisi eklenmez), süre 0 / aralığın izni / bozuk adres (kod 2); IPv4 satırı yerinde" \
    "act6 chttl 2001:db8:9::1 --ttl 600 | grep -q '\"code\":1,\"message\":\"2001:db8:9::1 için geçici kayıt yok' && act6 chttl 2001:db8:5::5 --ttl 600 | grep -q '\"code\":1,\"message\":\"2001:db8:5::5 süresi değiştirilemedi' && [ \$(grep -ci '|2001:db8:5::5|' '$T') = 1 ] && grep -q '|2001:DB8:5::5||inout|600|elle buyuk harf' '$T' && act6 chttl 2001:db8:1::5 | grep -q '\"code\":2' && act6 chttl 2001:db8:3::/64 --ttl 600 --layer allow | grep -q '\"code\":2' && act6 chttl '2001:db8:::5' --ttl 600 | grep -q '\"code\":2' && grep -q '|151.80.9.7||in|600|ipv4 gecici' '$T'"
kok_on && sed -i 's/^IPV6 = "1"/IPV6 = "0"/' "$R/etc/csf/csf.conf"
mcheck "IPv6 süre: CSF'te IPV6 kapalıyken süre değişmez (kod 1, sebebiyle); IPv4 adresinin süresi IPv4 yoluyla değişir" \
    "act6 chttl 2001:db8:1::5 --ttl 600 | grep -q '\"code\":1,\"message\":\"CSF.te IPv6 kapalı' && grep -q '|2001:db8:1::5||inout|7200|' '$T' && act6 chttl 151.80.9.7 --ttl 900 | grep -q '\"ok\":true' && grep -q '|151.80.9.7||in|900|ipv4 gecici' '$T'"
# IPv6 ARALIK KARTI (V6b-4, 1.19.11): --lookup <IPv6 önek> ayrı yoldan (do_lookup6r) — aralığın kendi satırları (own), onu kapsayan geniş
# satırlar (cov) ve içindekiler (in, en çok V6_IN_MAX, in_n toplam); satırlar durum çıktısının biçimiyle (v6_rowj), durum do_lookup6'nın
# kuralıyla. Satır biçimleri gerçek CSF'in yazdığından (v6lk kökündekiyle aynı ölçüm); gerçek CSF'te ayrıca asn\v6-gercek-aralik.sh
mk v6rg; TA6="$R/var/lib/csf/csf.tempallow"
if kok_on; then
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"; single 151.80.9.5 sshd
    printf '%s\n' '2001:db8:10::/48 # elle ag - Sun Dec 20 18:13:10 2026' '2001:db8:10:5::1 # tekil icerde' '2001:DB8:10:7::/64 # elle buyuk harf' \
        'tcp|in|d=22|s=2001:db8:10:8::/64 # port icerde' '2001:db8::/32 # genis' '2001:db8:11::/48 # komsu' >> "$D"
    for i in $(seq 1 205); do printf '2001:db8:20::%x # cok\n' "$i"; done >> "$D"
    printf '%s\n' "$NOW|2001:db8:10::/48||inout|3000|gecici ayni" "$NOW|2001:db8:10:9::5||in|3000|gecici icerde" >> "$T"
    printf '%s\n' "$NOW|2001:db8:10:a::1||inout|3000|izin icerde" > "$TA6"
    printf '%s\n' '2001:db8:10:b::/64 # izin aralik icerde' '2001:db8:12::/48 # izin aralik' >> "$A"
    echo '2001:db8:10:c::1 # yok say icerde' >> "$R/etc/csf/csf.ignore"
    v6r() { run --lookup "$1" --json 2>/dev/null; }
    v6r 2001:db8:10:0::7/48 > "$W/out/v6rg.48"; v6r 2001:DB8:10:7::/64 > "$W/out/v6rg.64"
fi
mcheck "IPv6 aralık: ağ adresiyle tek yazım; kendi kalıcı ve geçici banı + kapsayan /32 → ban; kendi satırları yorumuyla, kapsayan ayrı" \
    "grep -q '^{\"ok\":true,\"ip\":\"2001:db8:10::/48\",\"fam\":6,\"bits\":48,\"self\":false,\"deny\":\"2001:db8:10::/48 # elle ag - Sun Dec 20 18:13:10 2026\",\"temp\":\"2001:db8:10::/48 · [0-9]* dk kaldı · gecici ayni\"' '$W/out/v6rg.48' && grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"cidr\",\"a\":\"2001:db8:10::/48\",\"m\":\"all\",\"end\":0},{\"t\":\"cidr\",\"a\":\"2001:db8::/32\",\"m\":\"all\",\"end\":0},{\"t\":\"temp\",\"a\":\"2001:db8:10::/48\",\"m\":\"all\",\"end\":$(( NOW + 3000 ))}\]}' '$W/out/v6rg.48' && grep -q '\"own\":\[{\"t\":\"cidr\",\"a\":\"2001:db8:10::/48\",\"m\":\"all\",\"end\":0,\"src\":\"\",\"cm\":\"elle ag - Sun Dec 20 18:13:10 2026\",\"k\":\"ext\",\"ts\":[0-9]*},{\"t\":\"temp\",\"a\":\"2001:db8:10::/48\",.*\"cm\":\"gecici ayni\"' '$W/out/v6rg.48' && grep -q '\"cov\":\[{\"t\":\"cidr\",\"a\":\"2001:db8::/32\",.*\"cm\":\"genis\",\"k\":\"ext\",\"ts\":0}\]' '$W/out/v6rg.48'"
mcheck "IPv6 aralık: içindekiler (tekil, dar aralık — büyük harfli satır tek yazımla —, port satırı, geçici ban, geçici izin, izinli aralık, lfd yoksayması); komşu aralık yok" \
    "python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); L = [(x[\"t\"], x[\"a\"]) for x in d[\"in\"]]; sys.exit(0 if L == [(\"ip\", \"2001:db8:10:5::1\"), (\"cidr\", \"2001:db8:10:7::/64\"), (\"port\", \"2001:db8:10:8::/64\"), (\"temp\", \"2001:db8:10:9::5\"), (\"tallow\", \"2001:db8:10:a::1\"), (\"allow\", \"2001:db8:10:b::/64\"), (\"lign\", \"2001:db8:10:c::1\")] and d[\"in_n\"] == 7 else 1)' '$W/out/v6rg.48' && ! grep -q '2001:db8:11::\|2001:db8:12::\|2001:db8:20::' '$W/out/v6rg.48'"
mcheck "IPv6 aralık: dar aralığın kendi satırı (elle büyük harfli yazım, ham satırı) ve onu kapsayan /48 kalıcı + geçici, /32" \
    "grep -q '^{\"ok\":true,\"ip\":\"2001:db8:10:7::/64\",\"fam\":6,\"bits\":64,\"self\":false,\"deny\":\"2001:DB8:10:7::/64 # elle buyuk harf\"' '$W/out/v6rg.64' && grep -q '\"own\":\[{\"t\":\"cidr\",\"a\":\"2001:db8:10:7::/64\",.*\"cm\":\"elle buyuk harf\"' '$W/out/v6rg.64' && python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); sys.exit(0 if [(x[\"t\"], x[\"a\"]) for x in d[\"cov\"]] == [(\"cidr\", \"2001:db8:10::/48\"), (\"cidr\", \"2001:db8::/32\"), (\"temp\", \"2001:db8:10::/48\")] and d[\"in\"] == [] and d[\"in_n\"] == 0 else 1)' '$W/out/v6rg.64'"
mcheck "IPv6 aralık: içindekiler en çok 200 satır, in_n toplamı söyler; kaydı olmayan aralık banlı değil, listeler boş" \
    "python3 -c 'import sys, json; d = json.load(sys.stdin); sys.exit(0 if len(d[\"in\"]) == 200 and d[\"in_n\"] == 205 and d[\"st\"][\"e\"] == \"ban\" else 1)' < <(v6r 2001:db8:20::/48) && v6r 2001:db9::/48 | grep -q '\"st\":{\"e\":\"none\",\"k\":\[\]},\"own\":\[\],\"cov\":\[\],\"in\":\[\],\"in_n\":0,\"csf6\":1\(,\"up6\":\[.*\]\)\?,\"ign6\":null,\"covers\":\[\]}\$'"
mcheck "IPv6 aralık: izinli aralığın kendi izni → alw (kaynağıyla); sunucunun adresi içerideyse self; bozuk girdi, /0 ve /128 reddedilir (çıkış 2)" \
    "v6r 2001:db8:12::/48 | grep -q '\"wl\":\"csf.allow: 2001:db8:12::/48 (izin aralik)\",\"wfull\":1,.*\"st\":{\"e\":\"alw\",\"k\":\[{\"t\":\"cidr\",\"a\":\"2001:db8::/32\",\"m\":\"all\",\"end\":0}\],\"al\":{\"ff\":1,\"src\":\"csf.allow: 2001:db8:12::/48\"}}' && v6r 2001:db8:ff::/48 | grep -q '\"self\":true,.*\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"cidr\",\"a\":\"2001:db8::/32\",\"m\":\"all\",\"end\":0}\],\"self\":1}' && v6r '2001:db8:::/48' | grep -q '\"ok\":false,\"error\":\"Geçersiz IPv6 adresi' && ! run --lookup 2001:db8::/0 >/dev/null 2>&1 && ! run --lookup 2001:db8::1/128 >/dev/null 2>&1"
mcheck "IPv6 aralık: düz metin (satırlar, kapsayanlar, içindeki kayıt sayısı); IPv4 sorgusu ve durum çıktısı eskisi gibi" \
    "run --lookup 2001:db8:10::/48 2>/dev/null | grep -q '^2001:db8:10::/48\$' && run --lookup 2001:db8:10::/48 2>/dev/null | grep -q '^  İçindeki kayıtlar *7\$' && run --lookup 2001:db8:10::/48 2>/dev/null | grep -q '^  Kapsayan kayıtlar *2001:db8::/32\$' && run --lookup 151.80.9.5 --json 2>/dev/null | grep -q '\"st\":{\"e\":\"ban\"' && run --status --json 2>/dev/null | python3 -c 'import sys, json; json.load(sys.stdin)'"
kok_on && echo 'IPV6 = "0"' >> "$R/etc/csf/csf.conf"
mcheck "IPv6 aralık: CSF'te IPV6 kapalıyken csf.deny / csf.allow satırı ne listede ne durumda (ham satırı deny'de); geçici liste sayılır" \
    "v6r 2001:db8:10::/48 | python3 -c 'import sys, json; d = json.load(sys.stdin); T = [x[\"t\"] for x in d[\"own\"] + d[\"cov\"] + d[\"in\"]]; sys.exit(0 if d[\"csf6\"] == 0 and d[\"deny\"].startswith(\"2001:db8:10::/48 # elle ag\") and T == [\"temp\", \"temp\", \"tallow\", \"lign\"] and d[\"st\"][\"k\"] == [{\"t\": \"temp\", \"a\": \"2001:db8:10::/48\", \"m\": \"all\", \"end\": d[\"own\"][0][\"end\"]}] and d[\"st\"][\"e\"] == \"ban\" else 1)'"
# ETKİNLİK GRAFİĞİ / HAFTALIK ÖZET IPv6 (V6b-4, 1.19.11): IPv6 aralığının elle banı IPv4 kuralıyla blok banı sayılır (sınıf + adres + gün bir
# kez), IPv6 tek adres sayılmaz — grafik, özetin sayısı ve "Yeni banlar" listesi aynı okuyucu (önce olay adresi IPv4 deseniyle okunuyordu)
mk v6gr; EV="$R/var/lib/csf_autogroup/events.jsonl"
printf '{"t":%s,"type":"manual_ban","cidr":"2001:db8:e::/64","by":"root","kind":"net6","mode":"all","ttl":0}\n{"t":%s,"type":"manual_ban","cidr":"2001:db8:e::/64","by":"root","kind":"net6","mode":"all","ttl":0,"promoted":1}\n{"t":%s,"type":"manual_ban","cidr":"2001:db8:d::1","by":"root","kind":"ip6","mode":"all","ttl":0}\n{"t":%s,"type":"manual_ban","cidr":"151.80.9.0/24","by":"root"}\n' $(( NOW - 40 )) $(( NOW - 30 )) $(( NOW - 20 )) $(( NOW - 10 )) >> "$EV"
run --digest > "$W/out/v6gr.txt" 2>&1; run --status --json > "$W/out/v6gr.json" 2>/dev/null
mcheck "Etkinlik grafiği: IPv6 aralığının elle banı blok banı sayılır (aynı gün aynı aralık bir kez), IPv6 tek adres sayılmaz — bugün 2" "grep -qE '\"A\":\[[0-9,]*,2\]' '$W/out/v6gr.json'"
mcheck "haftalık özet: sayı grafikle aynı (2 blok / aralık banı), listede IPv6 aralığı var, IPv6 tek adres yok" "grep -q '2 blok / aralık banı' '$W/out/v6gr.txt' && grep -q '2001:db8:e::/64' '$W/out/v6gr.txt' && ! grep -q '2001:db8:d::1' '$W/out/v6gr.txt'"
# IPv6 OTOMATİK KARAR (V7a, 1.19.12): IPv6 blok (/64), yol "türü fark etmeden" (RULE6_B64_ALL_*). Sayım TEK işlev (v6_b64): ban BAŞLANGICI son
# RULE6_B64_ALL_WIN gün içinde olan farklı adres (ban geçmişi: lfd günlüğü + csf.tempban + csf.deny tek adresleri), bütün portlara izinli adres
# sayılmaz. Kapı: CSF'te IPV6 = "1" ve sunucunun genel IPv6 adresi (taklit ip: 2001:db8:ff::10 scope global). Satır biçimleri gerçek CSF /
# lfd'nin yazdığından (v6bl kökündeki ölçüm); izin kararı gerçek CSF'te gerçek trafikle ölçüldü (asn\v7a-izin.sh, 2026-12-26). Gerçek CSF +
# gerçek lfd ile ayrıca asn\v7a-gercek.sh
v6s() { printf '%s\n' "$1 # lfd: (sshd) Failed SSH login from $1 (Unknown): 10 in the last 3600 secs - ${2:-$DT}" >> "$D"; }   # csf.deny IPv6 tekili (lfd'nin satırı)
v7mk() {     # ad [IE_RUN] → IPv6 açık, e-postası yakalanan kök
    mkm "$1" "${2:-1}"; kok_on || return 0
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    v7j() { run --lookup "$1" --json 2>/dev/null; }
}
DT7=$(LC_ALL=C date -d '-40 days' '+%a %b %d %H:%M:%S %Y'); DTF=$(LC_ALL=C date -d '+2 min' '+%a %b %d %H:%M:%S %Y')
v7mk v7c 1
if kok_on; then
    for x in a b c; do v6s 2001:db8:5:1::$x; done                       # eşik (3) dolu blok
    for x in a b; do v6s 2001:db8:6:1::$x; done                         # eşik altı
    v6s 2001:db8:7:1::a "$DT7"; for x in b c; do v6s 2001:db8:7:1::$x; done   # biri dönem (7 gün) dışında: 2 sayılır
    printf '%s\n' "$NOW|2001:db8:5:1::1||inout|3600|lfd - (sshd) Failed SSH login from 2001:db8:5:1::1 (Unknown): 10 in the last 3600 secs" >> "$T"
    quiet
fi
mcheck "IPv6 karar: eşiği dolu /64 geçici banlanır (iki yönlü, CSF ile aynı süre, Auto-grouped yorumu sayım sözüyle); eşik altı ve dönem dışı adresli birim banlanmaz" \
    "grep -q '|2001:db8:5:1::/64||inout|[0-9]*|Auto-grouped temp /64: 4 tekil ban (3 kalıcı, 1 geçici) (' '$T' && ! grep -q -e '2001:db8:6:1::/64' -e '2001:db8:7:1::/64' '$T' '$D'"
mcheck "IPv6 karar: olay temp24 (cidr kısa yazım, lv b64, path all, sayılar, süre, adresler sebepleriyle), izleme ayrı dosyada (IPv4 sayacında IPv6 yok)" \
    "grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db8:5:1::/64\",\"n\":4,\"lv\":\"b64\",\"path\":\"all\",\"perm\":3,\"temp\":1,\"ttl\":[0-9]*,\"total\":4,\"ips\":\[{\"ip\":\"2001:db8:5:1::' \"\$(EVF)\" && grep -q '^20010db8000500010000000000000000/64 [0-9]* 180\$' '$R/var/lib/csf_autogroup/watch6' && ! grep -q ':' '$C'"
mcheck "IPv6 karar: bildirim geçici ban bölümünde, IPv4 satır biçimiyle (birim adı, sayım sözü, süre, izleme; adresler sebepleriyle)" \
    "mtext | grep -q '^2001:db8:5:1::/64 (IPv6 blok (/64)) -> 4 tekil ban (3 kalıcı, 1 geçici): geçici ban: .*; 180 gün izlenir' && mtext | grep -q '^   - 2001:db8:5:1::a  *-  SSH · (sshd) Failed SSH login'"
mcheck "IPv6 karar: durum çıktısında izlenen blok (v6.watch: kural alanlarıyla), Aktif banlar satırı otomatik (k auto); tur kaydında rng_temp" \
    "run --status --json 2>/dev/null | python3 -c 'import sys, json; d = json.load(sys.stdin); w = d[\"v6\"][\"watch\"]; r = [x for x in d[\"v6\"][\"rows\"] if x[\"a\"] == \"2001:db8:5:1::/64\"]; sys.exit(0 if len(w) == 1 and w[0][\"cidr\"] == \"2001:db8:5:1::/64\" and w[0][\"days_left\"] >= 179 and w[0][\"lv\"] == \"b64\" and w[0][\"auto\"] is True and w[0][\"k\"] == 1 and w[0][\"rep\"] == 2 and r and r[0][\"k\"] == \"auto\" and r[0][\"t\"] == \"temp\" else 1)' && grep -q '\"type\":\"run\".*\"rng_temp\":1' \"\$(EVF)\""
mcheck "IPv6 kart: adresin /64'ü ve /64 aralık kartı kural sayımını turla aynı işlevden verir (sayı / eşik / sonuç; banlı birimde eşik doldu işareti yok) ve izlemeyi" \
    "v7j 2001:db8:5:1::a | grep -q '\"b64\":{\"u\":\"2001:db8:5:1::/64\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":4,\"t\":3,\"r\":2}\],\"win\":7,\"watch\":{\"since\":[0-9]*,\"days_left\":179,\"w\":180,\"lv\":\"b64\",\"path\":\"all\",\"rep\":2,\"dnd\":true,\"auto\":true,\"k\":1}},\"up6\":\[.*\],\"ign6\":null}\$' && v7j 2001:db8:5:1::/64 | grep -q '\"b64\":{\"u\":\"2001:db8:5:1::/64\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":4,' && v7j 2001:db8:6:1::a | grep -q '\"pp\":\[{\"p\":\"all\",\"n\":2,\"t\":3,\"r\":2}\],\"win\":7,\"watch\":null},\"up6\":\[.*\],\"ign6\":null}\$' && ! v7j 2001:db8:5::/48 | grep -q '\"b64\"'"
kok_on && { : > "$T"; quiet; }
mcheck "IPv6 karar: geçici ban kalkınca son karardan beri yeni adres yoksa yeniden banlanmaz (günlükte sebebiyle)" \
    "! grep -q '2001:db8:5:1::/64' '$T' '$D' && [ \$(grep -c '\"type\":\"temp24\",\"cidr\":\"2001:db8:5:1::/64\"' \"\$(EVF)\") = 1 ] && grep -q 'ATLANDI aralık banı: 2001:db8:5:1::/64 son karardan beri yeni tekil ban yok' '$R/autogroup.log'"
kok_on && { v6s 2001:db8:5:1::d "$DTF"; quiet; }
mcheck "IPv6 karar: izlenirken yeni adresle ikinci geçici ban → kalıcıya alınır (do not delete; olay promote rk 2), izleme biter" \
    "grep -q '^2001:db8:5:1::/64 # Auto-grouped from temp /64: 5 tekil ban (4 kalıcı, 1 geçici), izlemede 2. geçici ban - kalıcı ban - do not delete' '$D' && ! grep -q '2001:db8:5:1::/64' '$T' && grep -q '\"type\":\"promote\",\"cidr\":\"2001:db8:5:1::/64\",\"n\":5,\"lv\":\"b64\",\"path\":\"all\",\"perm\":4,\"temp\":1,\"rk\":2,\"dnd\":true' \"\$(EVF)\" && ! grep -q '^20010db800050001' '$R/var/lib/csf_autogroup/watch6'"
v7mk v7w 1
if kok_on; then
    printf '%s\n' "RULE6_B64_ALL_ACT=warn" >> "$R/app/config.env"; for x in a b c; do v6s 2001:db8:5:1::$x; done; quiet; mv "$R/mails" "$R/mails1"; quiet
fi
mcheck "IPv6 karar: Bildir seçiliyken ban yok, olay warnpfx (lv b64) ve kendi bildirim bölümü; ikinci turda yeni adres yoksa yinelenmez" \
    "! grep -q '2001:db8:5:1::/64' '$T' '$D' && [ \$(grep -c '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:5:1::/64\",\"n\":3,\"perm\":3,\"temp\":0,\"total\":3,\"ips\":\[.*\],\"lv\":\"b64\",\"path\":\"all\"}' \"\$(EVF)\") = 1 ] && awk '/^Content-Type: text\/plain/ { f = 1 } f && /^--/ { exit } f && !/^Content-/ && NF' '$R/mails1/01.eml' | base64 -d 2>/dev/null | grep -q 'IPv6 bloklarında (/64)' && grep -q '\"warnb24\":1' \"\$(EVF)\""
# 1.19.15: Bildir seçiliyken sunucunun kendi /64'ü bildirilmez (banlanamaz; önce "Şüpheli IPv6 blok" diye bildiriliyordu), öteki blok yine
v7mk v7ws 1
if kok_on; then
    printf '%s\n' "RULE6_B64_ALL_ACT=warn" >> "$R/app/config.env"; for x in a b c; do v6s 2001:db8:ff::$x; v6s 2001:db8:5:1::$x; done; quiet
fi
mcheck "IPv6 Bildir: sunucunun kendi /64'ü bildirilmez (olay yok, günlükte sebebiyle), öteki eşiği dolu blok bildirilir" \
    "! grep -q '\"cidr\":\"2001:db8:ff::/64\"' \"\$(EVF)\" && grep -q 'ATLANDI şüpheli IPv6 blok (/64): 2001:db8:ff::/64 sunucunun kendi adresini içeriyor (2001:db8:ff::10)' '$R/autogroup.log' && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:5:1::/64\"' \"\$(EVF)\" && ! mtext | grep -q '2001:db8:ff::/64'"
mcheck "IPv6 bildirimi taşıyan e-postanın alt notu blok genişliğini iki aile için yan yana söyler (önce yalnız 'blok = /24' ile başlıyordu)" \
    "mtext | grep -q 'blok = /24, IPv6.da /64 · site = /56' && ! mtext | grep -q 'blok = /24 · aralık'"
# IPv4 KARŞILIĞI (1.19.16, H22): 1.19.15'te ölçüldü — blok yolu "Bildir"deyken sunucunun kendi /24'ü (taklit ip 203.0.113.10) izin notuyla
# bildiriliyordu. Artık IPv6 ile aynı: bildirilmez (olay, Kontrol satırı, e-posta yok), günlükte sebebiyle aynı sözle; öteki blok bildirilir.
# Eski sürümün bıraktığı bildirim kaydı da Kontrol edilecekler'de satır açmaz (aşağıda elle eklenen olay)
mkm b9wself 1; kok_on && { for x in 1 2 3; do single 203.0.113.$x sshd "$DT"; single 198.51.100.$x sshd "$DT"; done; echo "RULE_B24_PERM_ACT=warn" >> "$R/app/config.env"; quiet; }
mcheck "IPv4 Bildir: sunucunun kendi /24'ü bildirilmez (olay ve e-posta yok, günlükte IPv6 ile aynı sözle), öteki eşiği dolu blok bildirilir" \
    "! grep -q '\"cidr\":\"203.0.113.0/24\"' \"\$(EVF)\" && grep -q 'ATLANDI şüpheli blok: 203.0.113.0/24 sunucunun kendi adresini içeriyor (203.0.113.10), bildirilmez' '$R/autogroup.log' && grep -q '\"type\":\"warnpfx\",\"cidr\":\"198.51.100.0/24\"' \"\$(EVF)\" && mtext | grep -q '198.51.100.0/24 -> 3 kalıcı tekil ban' && ! mtext | grep -q '203.0.113'"
mcheck "IPv4 e-postasının alt notu değişmedi (blok = /24, IPv6 sözü yok)" "mtext | grep -q 'tekil = tek IP banı · blok = /24 · aralık' && ! mtext | grep -q 'IPv6'"
mcheck "IPv4: sunucunun kendi /24'ünün eski bildirim kaydı Kontrol edilecekler'de satır açmaz, öteki bloğunki açar" \
    "printf '{\"t\":%s,\"type\":\"warnpfx\",\"cidr\":\"203.0.113.0/24\",\"n\":3,\"perm\":3,\"temp\":0,\"subnets\":1,\"wl\":\"\",\"total\":3,\"ips\":[],\"lv\":\"b24\",\"path\":\"perm\"}\n' \"\$(date +%s)\" >> \"\$(EVF)\" && [ -z \"\$(rvrow 203.0.113.0/24)\" ] && [ -n \"\$(rvrow 198.51.100.0/24)\" ]"
# üst seviyede de (H22): ağ (/16) varsayılan "Bildir"; sunucunun adresi 203.0.113.10 olan /16 bildirilmez, öteki /16 bildirilir. Blok eşiği
# yüksek: tekiller blok seviyesinde tutmasın, ikisi de yalnız ağ seviyesine gelsin. Tekiller sunucunun /24'ünün DIŞINDA (203.0.114 / 115): kendi
# /24'ündeki tekiller ağ sayımına zaten girmiyor (ölçüldü: --lookup net n 3, u 1); ağ yine sunucunun adresini içerir
mkm b9wn16 1; kok_on && { for x in 1 2; do single 203.0.115.$x sshd "$DT"; single 198.51.100.$x sshd "$DT"; done; for x in 1 2 3; do single 203.0.114.$x sshd "$DT"; single 198.51.101.$x sshd "$DT"; done; echo "RULE_B24_PERM_N=10" >> "$R/app/config.env"; quiet; }
mcheck "IPv4 üst seviye (ağ /16, Bildir): sunucunun kendi adresini içeren ağ bildirilmez, günlükte sebebiyle; öteki ağ bildirilir" \
    "! grep -q '\"cidr\":\"203.0.0.0/16\"' \"\$(EVF)\" && grep -q 'ATLANDI şüpheli ağ: 203.0.0.0/16 sunucunun kendi adresini içeriyor (203.0.113.10), bildirilmez' '$R/autogroup.log' && grep -q '\"type\":\"warn16\",\"cidr\":\"198.51.0.0/16\"' \"\$(EVF)\""
v7mk v7s 1
if kok_on; then
    for x in a b c; do v6s 2001:db8:ff::$x; done                                       # sunucunun kendi /64'ü
    for x in a b c; do v6s 2001:db8:8:1::$x; done; echo '2001:db8:8:1::99 # lfd yoksayar' >> "$R/etc/csf/csf.ignore"   # yalnız csf.ignore: ban keser
    for x in a b c; do v6s 2001:db8:9:1::$x; done; echo '2001:db8:9:1::99 # ofis' >> "$A"   # düz izin: ban geçer
    printf '%s\n' "tcp|in|d=22|s=2001:db8:b:1::99 # tek yonlu" >> "$A"; for x in a b c; do v6s 2001:db8:b:1::$x; done   # tek yönlü gelişmiş satır: keser
    echo '2001:db8:a:1::a # izinli' >> "$A"; for x in a b c; do v6s 2001:db8:a:1::$x; done   # izinli adresin banı sayılmaz: 2
    printf '%s\n' "tcp|in|d=22|s=2001:db8:c:1::99 # cift" "tcp|out|s=22|d=2001:db8:c:1::99 # cift" >> "$A"; for x in a b c; do v6s 2001:db8:c:1::$x; done   # gelişmiş çift: geçer
    printf '%s\n' "tcp|in|d=1:65535|s=2001:db8:d:1::a # tam" "tcp|out|d=1:65535|d=2001:db8:d:1::a # tam" >> "$A"; for x in a b c; do v6s 2001:db8:d:1::$x; done   # 1:65535 çifti: sayılmaz, 2
    quiet
fi
mcheck "IPv6 karar: gelişmiş çift satır banı engellemez (wlp); tcp 1:65535 çiftli adresin banı sayılmaz" \
    "grep -q '|2001:db8:c:1::/64||inout|' '$T' && grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db8:c:1::/64\",.*\"wlp\":\"csf.allow (tcp in 22): 2001:db8:c:1::99 (cift) · csf.allow (tcp out 22): 2001:db8:c:1::99 (cift)\"' \"\$(EVF)\" && ! grep -q '2001:db8:d:1::/64' '$T' '$D'"
mcheck "IPv6 karar: sunucunun kendi adresi, yalnız csf.ignore ve tek yönlü gelişmiş satır olan blok banlanmaz, atlandı olarak bildirilir (skip_wl lv b64)" \
    "! grep -q -e '2001:db8:ff::/64' -e '2001:db8:8:1::/64' -e '2001:db8:b:1::/64' '$T' '$D' && grep -q '\"type\":\"skip_wl\",\"cidr\":\"2001:db8:ff::/64\",\"n\":3,\"wl\":\"sunucu IP.si: 2001:db8:ff::10\",\"kind\":\"temp\"' \"\$(EVF)\" && grep -q '\"type\":\"skip_wl\",\"cidr\":\"2001:db8:8:1::/64\",\"n\":3,\"wl\":\"csf.ignore: 2001:db8:8:1::99' \"\$(EVF)\" && grep -q '\"type\":\"skip_wl\",\"cidr\":\"2001:db8:b:1::/64\",.*\"lv\":\"b64\",\"path\":\"all\"' \"\$(EVF)\" && mtext | grep -q '2001:db8:8:1::/64 (IPv6 blok (/64)) -> 3 tekil ban, banlanmadı'"
mcheck "IPv6 karar: düz izinli adres banı engellemez (ban konur, olayda ve bildirimde wlp); izinli adresin banı sayılmaz" \
    "grep -q '|2001:db8:9:1::/64||inout|' '$T' && grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db8:9:1::/64\",.*\"wlp\":\"csf.allow: 2001:db8:9:1::99 (ofis)\"' \"\$(EVF)\" && mtext | grep -q 'İzinli, geçmeye devam eder: csf.allow: 2001:db8:9:1::99' && ! grep -q '2001:db8:a:1::/64' '$T' '$D'"
v7mk v7p 1
if kok_on; then
    printf '%s\n' "RULE6_B64_ALL_BAN=perm" >> "$R/app/config.env"; for x in a b c; do v6s 2001:db8:5:1::$x; done
    echo '2001:db8:6::/48 # elle genis' >> "$D"; for x in a b c; do v6s 2001:db8:6:1::$x; done   # zaten kapsanan: sessiz
    quiet
fi
mcheck "IPv6 karar: kalıcı ban seçiliyken doğrudan csf.deny (do not delete; olay add24 dnd); kapsayan kalıcı banın içindeki blok sessiz" \
    "grep -q '^2001:db8:5:1::/64 # Auto-grouped /64: 3 tekil ban (3 kalıcı, 0 geçici) - kalıcı ban - do not delete' '$D' && grep -q '\"type\":\"add24\",\"cidr\":\"2001:db8:5:1::/64\",.*\"lv\":\"b64\",.*\"dnd\":true' \"\$(EVF)\" && ! grep -q '2001:db8:6:1::/64' '$D' '$T' \"\$(EVF)\" && [ ! -s '$R/var/lib/csf_autogroup/watch6' ]"
v7mk v7d 1
if kok_on; then for x in a b c; do v6s 2001:db8:5:1::$x; done; run --dry-run > "$W/out/v7d.txt" 2>&1; run --dry-run --set RULE6_B64_ALL_N=4 > "$W/out/v7d4.txt" 2>&1; fi
mcheck "IPv6 karar: deneme turu kararı gösterir, hiçbir şey yazmaz (geçici liste, olay, izleme); --set RULE6_* ile eşik denenir" \
    "grep -q '\[dry-run\] csf -td 2001:db8:5:1::/64 [0-9]* -d inout' '$W/out/v7d.txt' && ! grep -q '2001:db8' '$T' && ! grep -q 'temp24' \"\$(EVF)\" 2>/dev/null && [ ! -e '$R/var/lib/csf_autogroup/watch6' ] && ! grep -q 'csf -td 2001:db8:5:1::/64' '$W/out/v7d4.txt'"
v7mk v7g 1
if kok_on; then
    for x in a b c; do v6s 2001:db8:5:1::$x; done; sed -i 's/^IPV6 = "1"/IPV6 = "0"/' "$R/etc/csf/csf.conf"; quiet
    sed -i 's/^IPV6 = "0"/IPV6 = "1"/' "$R/etc/csf/csf.conf"; env SIM_ROOT="$R" PATH="$R/bin:$W/bin:/usr/bin:/bin" AG_BY=root NO_SELF_IP=1 bash "$R/app/csf_autogroup.sh" >/dev/null 2>&1
fi
mcheck "IPv6 kapı: CSF'te IPV6 kapalıyken ya da sunucunun genel IPv6 adresi yokken hiçbir şey olmaz; ayar ekranı kapıyı söyler, kartta sayım yok" \
    "! grep -q '2001:db8' '$T' && ! grep -q '\"lv\":\"b64\"' \"\$(EVF)\" && [ ! -e '$R/var/lib/csf_autogroup/watch6' ] && env SIM_ROOT='$R' PATH='$W/bin:/usr/bin:/bin' NO_SELF_IP=1 bash '$R/app/csf_autogroup.sh' --config get --json 2>/dev/null | grep -q '\"rule6\":{\"on\":0,\"csf6\":1,\"addr\":0,\"lv\":\[\"B64\",\"S56\",\"N48\",\"PFX\"\],\"pt\":\[\"ALL\"\],' && run --config get --json 2>/dev/null | grep -q '\"rule6\":{\"on\":1,\"csf6\":1,\"addr\":1,' && env SIM_ROOT='$R' PATH='$W/bin:/usr/bin:/bin' NO_SELF_IP=1 bash '$R/app/csf_autogroup.sh' --lookup 2001:db8:5:1::a --json 2>/dev/null | grep -qv '\"b64\"'"
v7mk v7f 1
if kok_on; then for x in a b c; do v6s 2001:db8:5:1::$x; done; quiet; run --action forget 2001:db8:5:1::/64 --json > "$W/out/v7f.1" 2>/dev/null; run --action forget 2001:db8:5:1::/64 --json > "$W/out/v7f.2" 2>/dev/null; run --action forget 2001:db8:5:1::/60 --json > "$W/out/v7f.3" 2>/dev/null; fi
mcheck "IPv6 İzlemeden çıkar: izleme satırı silinir, olay manual_forget (kind net6); izlenmeyen blok kod 1, birim olmayan genişlik (/60) kod 2; geçici ban yerinde" \
    "grep -q '\"ok\":true' '$W/out/v7f.1' && [ ! -s '$R/var/lib/csf_autogroup/watch6' ] && grep -q '\"type\":\"manual_forget\",\"cidr\":\"2001:db8:5:1::/64\",\"by\":\"root\",\"kind\":\"net6\"' \"\$(EVF)\" && grep -q '\"code\":1' '$W/out/v7f.2' && grep -q '\"code\":2' '$W/out/v7f.3' && grep -q '|2001:db8:5:1::/64||inout|' '$T'"
# Eklentinin ELLE koyduğu tek adres banı sayılır mı — IPv4'te ÖLÇÜLDÜ (bu kök): csf.deny'deki "csf_autogroup: elle tekil ban" satırları blok
# sayımına girer (parse_deny yoruma bakmaz), blok banlanır. IPv6 aynısını yapar (v6_b64 yoruma bakmaz)
v7mk v7elle 1
if kok_on; then
    for x in 1 2 3; do printf '%s\n' "151.80.7.$x # csf_autogroup: elle tekil ban (root) - do not delete - $DT" >> "$D"; done
    for x in a b c; do printf '%s\n' "2001:db8:5:2::$x # csf_autogroup: elle tekil ban (root) - do not delete - $DT" >> "$D"; done
    quiet
fi
mcheck "elle tek adres banları: IPv4'te blok sayımına girer (ölçüm) ve IPv6'da da /64 sayımına girer (aynı kural)" \
    "grep -q '\"type\":\"add24\",\"cidr\":\"151.80.7.0/24\"' \"\$(EVF)\" && grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db8:5:2::/64\",\"n\":3,' \"\$(EVF)\""
v7mk v7ev 1
if kok_on; then
    for x in 1 2 3 4 5 6; do single 151.80.7.$x sshd; done; for x in a b c; do v6s 2001:db8:5:1::$x; done; quiet
    run --status --json > "$W/out/v7ev.st" 2>/dev/null; run --events latest 0 50 > "$W/out/v7ev.ev" 2>/dev/null; run --lookup 151.80.7.9 --json > "$W/out/v7ev.lk" 2>/dev/null
fi
mcheck "IPv6 otomatik olayları dururken IPv4 eskisi gibi: IPv4 blok banı ve olayı yerinde; durum / olay listesi / IPv4 sorgusu geçerli JSON; IPv4 listelerinde IPv6 yok" \
    "grep -q '\"type\":\"add24\",\"cidr\":\"151.80.7.0/24\"' \"\$(EVF)\" && python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); json.load(open(sys.argv[2])); json.load(open(sys.argv[3])); sys.exit(0 if \"2001\" not in json.dumps(d.get(\"groups\", [])) + json.dumps(d.get(\"pending\", [])) + json.dumps(d.get(\"review\", [])) and d[\"v6\"][\"watch\"][0][\"cidr\"] == \"2001:db8:5:1::/64\" else 1)' '$W/out/v7ev.st' '$W/out/v7ev.ev' '$W/out/v7ev.lk'"
# süre CDN_REFRESH_DAYS (önce sabit 1 gün); "Şimdi yenile" (--refresh cdn) süreyi beklemez; bilinmeyen kaynak hiçbir şey çalıştırmaz
ckur cdnd; if kok_on; then touch "$R/var/lib/csf_autogroup/cdn_sites.ok"; printf '%s\n' "CDN_REFRESH_DAYS=3" "REFRESH_HOUR=off" >> "$R/app/config.env"
    printf '#t|%s\n' $(( NOW - 2 * 86400 )) > "$R/var/lib/csf_autogroup/cdn_sites"; quiet; fi
mcheck "CDN taraması: 2 günlük tarama, süre 3 gün → bu turda taranmaz" "[ ! -e '$R/var/lib/csf_autogroup/cdn_sites.calls' ]"
kok_on && { quiet --refresh cdn; }
mcheck "Şimdi yenile (--refresh cdn): tur çalışır ve süre dolmadan taranır" "[ \$(grep -c . '$R/var/lib/csf_autogroup/cdn_sites.calls' 2>/dev/null) = 1 ] && [ \$(grep -c '\"type\":\"run\"' \"\$(EVF)\") = 2 ]"
kok_on && { run --refresh dns > "$W/out/rfbad.out" 2>&1; echo "rc=$?" >> "$W/out/rfbad.out"; }
mcheck "--refresh bilinmeyen kaynakla tur çalışmaz, desteklenenleri yazar (çıkış 2)" \
    "grep -q 'rc=2' '$W/out/rfbad.out' && grep -q -- '--refresh SOURCE' '$W/out/rfbad.out' && [ \$(grep -c '\"type\":\"run\"' \"\$(EVF)\") = 2 ]"
# ── 1.16.16: DURUM DİZİNİNİN BAKIMI — yalnız büyüyen ya da artık kalan dosyalar turda budanır; deneme turu hiçbir şey silmez ──────
# (kardeş tutarsızlığı taraması, "dosya bakımı" ailesi: netblock.seen, Slack kuyruğu, AbuseIPDB önbelleği, kaldırılan listelerin
# dosyaları, süresi dolmuş susturmalar, yarıda kalmış yazımlar). Eski motorla her kural düşer: dosya budanmadığı için kalır
dpseed() {   # bütün bakım konularına birer eski (silinecek) ve birer taze (kalacak) dosya
    local DS="$R/var/lib/csf_autogroup"
    mkdir -p "$DS/abuseipdb/c" "$DS/cloud" "$DS/services" "$DS/bkl"
    printf '{"ip":"151.80.7.1"}' > "$DS/abuseipdb/c/151.80.7.1.json"; touch -d '5 days ago' "$DS/abuseipdb/c/151.80.7.1.json"   # ABUSE_CACHE_H 24 → 4 gün
    printf '{"ip":"151.80.7.2"}' > "$DS/abuseipdb/c/151.80.7.2.json"
    : > "$DS/abuseipdb/h.eskiXX"; touch -d '2 hours ago' "$DS/abuseipdb/h.eskiXX"; : > "$DS/abuseipdb/h.yeniXX"
    printf '151.80.7.0/24\n' > "$DS/cloud/eskiliste.txt"; date +%s > "$DS/cloud/eskiliste.fail"; printf '151.80.8.0/24\n' > "$DS/cloud/gcp.txt"
    printf '151.80.9.0/24\n' > "$DS/services/eskiservis.txt"; printf '151.80.10.0/24\n' > "$DS/services/google-common.txt"
    printf '%s\n' 'SPAMDROP|86400|0|https://www.spamhaus.org/drop/drop.txt' > "$R/etc/csf/csf.blocklists"
    printf '151.80.11.0/24\n' > "$DS/bkl/SPAMDROP.txt"; printf '151.80.12.0/24\n' > "$DS/bkl/ESKIBL.txt"; echo "$NOW 200 1 0" > "$DS/bkl/ESKIBL.st"
    printf '%s\n' '151.80.13.0/24 2020-01-01 root 1' '151.80.14.0/24 9999-12-31 root 1' > "$DS/ignored"
    : > "$DS/owners.tmp.12345"; touch -d '2 hours ago' "$DS/owners.tmp.12345"; : > "$DS/cloud/gcp.dl.4321"; touch -d '2 hours ago' "$DS/cloud/gcp.dl.4321"
    : > "$DS/counter.tmp.777"
    printf '%s\037%s\n%s\n\036\n' "$(( NOW - 90000 ))" "eski-konu" "eski metin" "$(( NOW - 60 ))" "yeni-konu" "yeni metin" > "$DS/slack_queue"
}
mk dpall; kok_on && { dpseed; quiet; }
DS="$R/var/lib/csf_autogroup"
mcheck "bakım: süresi dolmuş susturma satırı silinir, süren kalır" "! grep -q '^151.80.13.0/24 ' '$DS/ignored' && grep -q '^151.80.14.0/24 9999-12-31 ' '$DS/ignored'"
mcheck "bakım: AbuseIPDB önbelleği ABUSE_CACHE_H × 4'ten eskiyse silinir, taze kalır" "[ ! -e '$DS/abuseipdb/c/151.80.7.1.json' ] && [ -e '$DS/abuseipdb/c/151.80.7.2.json' ]"
mcheck "bakım: kaldırılan kiralık liste / izinli servis / blok listesi dosyaları silinir, tanımlı olanlar kalır" \
    "[ ! -e '$DS/cloud/eskiliste.txt' ] && [ ! -e '$DS/cloud/eskiliste.fail' ] && [ -e '$DS/cloud/gcp.txt' ] && [ ! -e '$DS/services/eskiservis.txt' ] && [ -e '$DS/services/google-common.txt' ] && [ ! -e '$DS/bkl/ESKIBL.txt' ] && [ ! -e '$DS/bkl/ESKIBL.st' ] && [ -e '$DS/bkl/SPAMDROP.txt' ]"
mcheck "bakım: 1 saatten eski yarım yazım (.tmp.PID, .dl.PID, AbuseIPDB h.*) silinir, tazesine dokunulmaz" \
    "[ ! -e '$DS/owners.tmp.12345' ] && [ ! -e '$DS/cloud/gcp.dl.4321' ] && [ ! -e '$DS/abuseipdb/h.eskiXX' ] && [ -e '$DS/counter.tmp.777' ] && [ -e '$DS/abuseipdb/h.yeniXX' ]"
mcheck "bakım: Slack kuyruğunda 24 saattir gönderilemeyen kayıt bırakılır ve günlüğe yazılır (mail kuyruğunun kuralı)" \
    "grep -q 'Slack mesajı 24 saattir gönderilemedi, bırakıldı: eski-konu' '$R/autogroup.log' && ! grep -q 'bırakıldı: yeni-konu' '$R/autogroup.log' && ! grep -q 'eski-konu' '$DS/slack_queue'"
mk dpdry; kok_on && { dpseed; quiet --dry-run; }
DS="$R/var/lib/csf_autogroup"
mcheck "bakım: deneme turu hiçbir şey silmez" \
    "grep -q '^151.80.13.0/24 ' '$DS/ignored' && [ -e '$DS/abuseipdb/c/151.80.7.1.json' ] && [ -e '$DS/cloud/eskiliste.txt' ] && [ -e '$DS/bkl/ESKIBL.txt' ] && [ -e '$DS/owners.tmp.12345' ] && grep -q 'eski-konu' '$DS/slack_queue'"
nbk dpnb; nbl 151.80.7.0/24; quiet; sed -i '/NETBLOCK/d' "$D"; quiet; nbl 151.80.7.0/24; quiet
mcheck "bakım: lfd ağ banı kalkınca işareti düşer; aynı aralık yeniden banlanınca Geçmiş'e yeni lfd_netblock olayı" \
    "[ \$(grep -c '\"type\":\"lfd_netblock\",\"cidr\":\"151.80.7.0/24\"' '$R/var/lib/csf_autogroup/events.jsonl' 2>/dev/null) = 1 ] && grep -qx '151.80.7.0/24' '$R/var/lib/csf_autogroup/netblock.seen'"
# ── 1.16.17: YENİLENEMEYEN LİSTE — TEK ÖLÇÜT (lst_over) VE DENEME TURU ──────────────────────────────────────────────────────────────────
# (kardeş tutarlılık taraması) kiralık listeler ve izinli servisler: uyarı süresini (…_FAIL_DAYS 3) aşan liste sayısı Ayarlar'ın Yenileme
# tablosuna da gelir (rf.cloud.over / rf.svc.over; önce yalnız ASN / sahip / Imunify satırında vardı); yeni hata (1 gün) sayılmaz.
# Deneme turu yenilenemeyen kaynak bildirimlerini de gösterir, ama olay / sayaç / svcx.told yazmaz (önce hiç çağırmıyordu)
lfkur() { mkm "$1" 1; kok_on || return 0; local DS="$R/var/lib/csf_autogroup"; mkdir -p "$DS/cloud" "$DS/services"
    printf '%s\n' "aws|10|$(( NOW - 5 * 86400 ))|http:404|$(( NOW - 5 * 86400 ))" "gcp|5|$(( NOW - 86400 ))|dns|$(( NOW - 86400 ))" "azure|7|$NOW||" > "$DS/cloud/status"
    printf '%s\n' "google|30|$(( NOW - 4 * 86400 ))|http:500|$(( NOW - 4 * 86400 ))" "bing|9|$NOW||" > "$DS/services/status"
    printf '%s\n' CLOUD_BAN=1 CLOUD_SOURCES=aws,gcp,azure SVC_ALLOW=1 SVC_SOURCES=google,bing >> "$R/app/config.env"; }
lfkur lfover; kok_on && run --config get --json > "$W/out/lfover.cfg" 2>/dev/null
mcheck "yenilenemeyen liste: Yenileme tablosu kiralık / izinli servis satırına uyarı süresini aşan liste sayısını alır (rf.cloud.over 1, rf.svc.over 1; 1 günlük hata sayılmaz)" \
    "grep -q '\"cloud\":{\"on\":true,\"n\":3,\"t\":[0-9]*,\"over\":1}' '$W/out/lfover.cfg' && grep -q '\"svc\":{\"on\":true,\"n\":2,\"t\":[0-9]*,\"over\":1}' '$W/out/lfover.cfg'"
lfkur lfdry; kok_on && { printf '%s\n' SVC_EXPORT=1 'SRC_LABELS=cl:hetzner=Hetzner%20Bulut%20%C3%BC' >> "$R/app/config.env"
    printf '%s\n' "x-hetzner|4|$(( NOW - 6 * 86400 ))|conn|$(( NOW - 6 * 86400 ))" >> "$R/var/lib/csf_autogroup/cloud/status"; printf '%s 1 x %s\n' "$(( NOW - 600 ))" 'AH00526: hatalı satır' > "$R/var/lib/csf_autogroup/svcx.check"; }
run --dry-run > "$W/out/lfdry.txt" 2>&1
mcheck "deneme turu: yenilenemeyen kiralık liste / izinli servis / birleşik dosya bildirimlerini gösterir (sebebiyle, panelin adıyla: hazır ad, kutunun başlığı)" \
    "grep -q 'Şu kiralık listeler bildirim süresinden uzun süredir indirilemiyor: AWS (sunucu HTTP 404 döndü), Hetzner Bulut ü (' '$W/out/lfdry.txt' && grep -q 'Şu izinli servis listeleri bildirim süresinden uzun süredir indirilemiyor: Google (' '$W/out/lfdry.txt' && grep -q 'AH00526' '$W/out/lfdry.txt'"
mcheck "deneme turu: yenilenemeyen kaynak bildirimini gösterirken olay, günlük sayaç, svcx.told ve mail yazmaz" \
    "grep -q 'Şu kiralık listeler bildirim süresinden' '$W/out/lfdry.txt' && ! grep -qE '\"type\":\"(cloud|svc|svcx)_fail\"' \"\$(EVF)\" 2>/dev/null && ! grep -qE '^(CLOUD|SVC)_FAIL ' '$R/var/lib/csf_autogroup/counter' 2>/dev/null && [ ! -e '$R/var/lib/csf_autogroup/svcx.told' ] && [ ! -e '$R/mails/01.eml' ]"
# ── 1.16.18: SAĞLIK KAYDI — her arıza tek kayıttan (health_rec): Geçmiş olayı (başladı / düzeldi), e-posta, Slack, panel ("hrec") ─────────
# Önce güvenlik duvarı ve liste doluluğu Geçmiş'e yazılmıyor, "düzeldi" yalnız Slack'e gidiyordu; e-posta / Slack gönderimi, durum dizini,
# tur kilidi, CSF dosyası, DNS ve kurallar yalnız günlükteydi. Slack taklidi: WHM'in adresi + curl (gönderilen mesaj slack/NN.json;
# slack.fail varsa hata döner). Eski motorla her kural düşer (olay türü health_fail / health_ok yok)
hrk() { mkm "$1" 1; kok_on || return 0; mkdir -p "$R/bin"
    printf 'CONTACTSLACK https://hooks.slack.com/services/T0/B0/x\n' > "$R/shadow"
    printf '%s\n' '#!/bin/bash' 'd="$SIM_ROOT/slack"; mkdir -p "$d"; f=""' 'for a in "$@"; do case "$a" in @*) f="${a#@}" ;; esac; done' \
        '[ -e "$SIM_ROOT/slack.fail" ] && { echo "invalid_token"; exit 22; }' 'n=$(ls "$d" | wc -l); cp "$f" "$d/$(printf %02d $((n + 1))).json"; printf ok' > "$R/bin/curl"
    chmod +x "$R/bin/curl"; printf '%s\n' "WWWACCT_SHADOW=$R/shadow" "SLACK_BATCH_MIN=0" "HR_RUN_FILE=$R/run.health" >> "$R/app/config.env"; }
hfe() { cat "$R/var/lib/csf_autogroup/events.jsonl" 2>/dev/null | grep -c "\"type\":\"health_fail\",\"k\":\"$1\""; }   # başladı olayı sayısı
hok() { cat "$R/var/lib/csf_autogroup/events.jsonl" 2>/dev/null | grep -c "\"type\":\"health_ok\",\"k\":\"$1\",\"t0\":[1-9][0-9]*,\"dur\":[0-9]"; }
hmt() { local f; for f in "$R"/mails/*.eml; do [ -e "$f" ] && awk '/^Content-Type: text\/plain/ { f = 1 } f && /^--/ { exit } f && !/^Content-/ && NF' "$f" | base64 -d 2>/dev/null; done; }   # bütün maillerin düz metni
hsl() { cat "$R"/slack/*.json 2>/dev/null | grep -c "$1"; }      # metni içeren Slack mesajı sayısı
hnm() { cat "$R/mail_calls.log" 2>/dev/null | grep -c sendmail; }
# güvenlik duvarı (CSF devre dışı: csf.disable — lfd taklidi makinede gerçek lfd çalışıyorsa geçersiz): artık Geçmiş'e de yazılır;
# düzelince e-posta ve Geçmiş de "düzeldi" der
hrk hrfw; kok_on && { touch "$R/etc/csf/csf.disable"; quiet; quiet; run --status --json > "$W/out/hrfw.st" 2>/dev/null; rm -f "$R/etc/csf/csf.disable"; }
mcheck "sağlık kaydı: güvenlik duvarı sorunu Geçmiş'e yazılır (health_fail, ciddi), e-posta ve Slack gider; ikinci turda yinelenmez" \
    "[ \$(hfe Firewall) = 1 ] && grep -q '\"type\":\"health_fail\",\"k\":\"Firewall\",\"s\":\"bad\".*\"csf\":\"off\"' \"\$(EVF)\" && [ \$(hnm) = 1 ] && hmt | grep -q 'CSF devre dışı (csf.disable)' && [ \$(hsl 'Güvenlik duvarında sorun') = 1 ]"
mcheck "sağlık kaydı: süren arıza durum çıktısında (hrec: panelin sağlık bandı ve Sunucu gereksinimleri kartı aynı kaydı okur)" \
    "grep -q '\"hrec\":\[{\"k\":\"Firewall\",\"s\":\"bad\",\"n\":2,\"t0\":[1-9][0-9]*,\"m\":\"CSF devre dışı' '$W/out/hrfw.st'"
quiet
mcheck "sağlık kaydı: güvenlik duvarı düzelince Geçmiş'e health_ok (süresiyle), 'düzeldi' e-postası ve Slack'i; durum çıktısında arıza kalmaz" \
    "[ \$(hok Firewall) = 1 ] && [ \$(hnm) = 2 ] && hmt | grep -q 'Güvenlik duvarı sorunu düzeldi (sorun' && [ \$(hsl 'Güvenlik duvarı sorunu düzeldi') = 1 ] && run --status --json 2>/dev/null | grep -q '\"hrec\":\[\],\"v6\":{'"
kok_on && run --digest > "$W/out/hrfw.dg" 2>/dev/null
mcheck "sağlık kaydı: haftalık özet haftanın sorun kayıtlarını sayar (süren yoksa '-')" "grep -q 'Sorunlar: bu hafta 1 sorun kaydı · şu an süren: -' '$W/out/hrfw.dg'"
# 1.19.20 (H34): aynı gün "düzeldi"den sonra yeniden başlayan arıza Geçmiş'e yeniden yazılır (önce gün işareti olayı da kısıyordu: Geçmiş
# son durumu "düzeldi" gösteriyordu); e-posta günde bir kalır, süren arızada her turda yeni olay yok. Eski motorla düşer (2. olay yok)
hrk hrre; kok_on && { touch "$R/etc/csf/csf.disable"; quiet; quiet; rm -f "$R/etc/csf/csf.disable"; quiet; touch "$R/etc/csf/csf.disable"; quiet; hfe Firewall > "$W/out/hrre.1"; quiet; rm -f "$R/etc/csf/csf.disable"; }
mcheck "sağlık kaydı: aynı gün düzeldikten sonra yeniden başlayan arıza Geçmiş'e yeniden yazılır (2 arıza + 1 düzeldi olayı), arıza e-postası günde bir" \
    "[ \$(cat '$W/out/hrre.1') = 2 ] && [ \$(hok Firewall) = 1 ] && [ \$(hmt | grep -c 'CSF devre dışı (csf.disable)') = 1 ] && [ \$(hnm) = 2 ]"
mcheck "sağlık kaydı: yeniden başlayan arıza sürerken sonraki turda yeni olay yazılmaz" "[ \$(hfe Firewall) = 2 ]"
# kalıcı liste doluyor
hrk hrlist; kok_on && { sed -i 's/^DENY_IP_LIMIT = .*/DENY_IP_LIMIT = "4"/' "$R/etc/csf/csf.conf"; for x in 1 2 3 4; do single 151.80.$x.9 sshd; done; quiet; }
mcheck "sağlık kaydı: liste doluyor Geçmiş'e yazılır (doluluk yüzdesiyle), e-posta ve Slack gider" \
    "grep -q '\"type\":\"health_fail\",\"k\":\"ListPerm\",\"s\":\"bad\".*\"pct\":100' \"\$(EVF)\" && hmt | grep -q 'csf.deny' && [ \$(hsl 'Kalıcı liste %100 dolu') = 1 ]"
kok_on && { sed -i 's/^DENY_IP_LIMIT = .*/DENY_IP_LIMIT = "100"/' "$R/etc/csf/csf.conf"; quiet; }
mcheck "sağlık kaydı: liste doluluğu düzelince Geçmiş'e health_ok ve 'düzeldi' e-postası" "[ \$(hok ListPerm) = 1 ] && hmt | grep -q 'Kalıcı liste doluluğu eşiğin (%80) altına indi (sorun'"
# 1.16.22 (KARARLAR 4): doluluk eşiği ayar (LIST_WARN_PCT; önce %80 dört yerde sabit). Eşik 50 → %50 dolu liste bildirilir, metin eşiği yazar;
# durum çıktısı eşiği panele verir (Genel bakış kartının rengi motorla aynı eşikten)
hrk hrlw; kok_on && { echo "LIST_WARN_PCT=50" >> "$R/app/config.env"; sed -i 's/^DENY_IP_LIMIT = .*/DENY_IP_LIMIT = "8"/' "$R/etc/csf/csf.conf"; for x in 1 2 3 4; do single 151.80.$x.9 sshd; done; quiet; }
mcheck "doluluk eşiği ayar: LIST_WARN_PCT=50 iken %50 dolu kalıcı liste bildirilir" "[ \$(hfe ListPerm) = 1 ] && hmt | grep -q 'csf.deny'"
kok_on && { sed -i 's/^DENY_IP_LIMIT = .*/DENY_IP_LIMIT = "100"/' "$R/etc/csf/csf.conf"; quiet; }
mcheck "doluluk eşiği ayar: düzelince 'düzeldi' metni ayardaki eşiği yazar (%50)" "hmt | grep -q 'Kalıcı liste doluluğu eşiğin (%50) altına indi' && run --status --json 2>/dev/null | grep -q '\"lwarn\":50}'"
# tekrar sayısı kontrol süresini geçemez (tasarımla: etkin değer küçük olan); haftalık özet saati ayar (önce 09:00 sabit)
mk rpmin; kok_on && printf '%s\n' "REVIEW_DAYS=2" "REPEAT16_MIN=5" >> "$R/app/config.env"
mcheck "tekrar sayısı kontrol süresinden büyükse kontrol süresi kullanılır (repeat_min 2)" "run --status --json 2>/dev/null | grep -q '\"repeat_min\":2,'"
if [ "$((10#$(date +%H)))" -lt 23 ]; then
    mkm dghr 1; kok_on && { printf '%s\n' "DIGEST=1" "DIGEST_DAY=$(date +%u)" "DIGEST_HOUR=$(( 10#$(date +%H) + 1 ))" >> "$R/app/config.env"; quiet; }
    mcheck "haftalık özet saati ayar: saat gelmeden özet gönderilmez (DIGEST_HOUR şimdiki saatten sonra)" "! grep -q '^DIGEST_' '$R/var/lib/csf_autogroup/counter'"
    kok_on && { sed -i "s/^DIGEST_HOUR=.*/DIGEST_HOUR=$((10#$(date +%H)))/" "$R/app/config.env"; quiet; }
    mcheck "haftalık özet saati ayar: saat gelince gönderilir" "grep -q '^DIGEST_' '$R/var/lib/csf_autogroup/counter'"
fi
# e-posta gönderilemiyor (30 dakikadan uzun): Slack'ten bildirilir; e-posta yeniden gidince "düzeldi" ikisinden de
hrk hrmail
if kok_on; then
    printf '%s\n' '#!/bin/bash' 'cat >/dev/null; echo "sendmail: bağlantı reddedildi" >&2; exit 75' > "$R/sm-fail"; chmod +x "$R/sm-fail"
    echo "SENDMAIL_BIN=$R/sm-fail" >> "$R/app/config.env"; for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
    ME="$R/var/lib/csf_autogroup/mail.err"; [ -s "$ME" ] && sed -i "s/^[0-9]*/$(( NOW - 3600 ))/" "$ME"; quiet; quiet
fi
mcheck "sağlık kaydı: e-posta 30 dakikadan uzun süredir gönderilemiyor → Geçmiş olayı ve Slack (son hatayla); ikinci turda yinelenmez" \
    "[ \$(hfe MailFail) = 1 ] && [ \$(hsl 'E-posta bildirimleri gönderilemiyor') = 1 ] && [ \$(hsl 'son hata: sendmail: bağlantı reddedildi') = 1 ]"
kok_on && { echo "SENDMAIL_BIN=$W/bin/sendmail" >> "$R/app/config.env"; quiet; }
mcheck "sağlık kaydı: e-posta yeniden gidince Geçmiş'e health_ok, 'düzeldi' e-postası ve Slack'i; hata kaydı silinir" \
    "[ \$(hok MailFail) = 1 ] && hmt | grep -q 'E-posta bildirimleri yeniden gönderilebiliyor' && [ \$(hsl 'E-posta bildirimleri yeniden gönderilebiliyor') = 1 ] && [ ! -e '$R/var/lib/csf_autogroup/mail.err' ]"
# Slack gönderilemiyor (30 dakikadan uzun): e-postadan bildirilir
hrk hrslack
if kok_on; then
    touch "$R/slack.fail"; for x in 1 2 3; do single 151.80.7.$x sshd; done; quiet
    SE="$R/var/lib/csf_autogroup/slack.err"; [ -s "$SE" ] && sed -i "s/^[0-9]*/$(( $(date +%s) - 3600 ))/" "$SE"; quiet; quiet
fi
mcheck "sağlık kaydı: Slack 30 dakikadan uzun süredir gönderilemiyor → Geçmiş olayı ve e-posta (son hatayla); ikinci turda yinelenmez" \
    "[ \$(hfe SlackFail) = 1 ] && [ \$(hmt | grep -c 'Slack bildirimleri 1 sa[ 0-9a-z]* süredir gönderilemiyor (son hata: invalid_token)') = 1 ]"
kok_on && { rm -f "$R/slack.fail"; quiet; quiet; }
mcheck "sağlık kaydı: Slack yeniden gidince Geçmiş'e health_ok ve 'düzeldi' e-postası" "[ \$(hok SlackFail) = 1 ] && hmt | grep -q 'Slack bildirimleri yeniden gönderilebiliyor'"
# durum dizini: boş alan sınırın altında (sınır büyütülerek); kayıt /run'da tutulur (testte kökün içinde: HR_RUN_FILE)
hrk hrstate; kok_on && { echo "STATE_FREE_MIN_KB=999999999999" >> "$R/app/config.env"; quiet; quiet; run --status --json > "$W/out/hrstate.st" 2>/dev/null; }
mcheck "sağlık kaydı: durum dizininde boş alan çok az → Geçmiş olayı, e-posta, Slack; kayıt dizin dışında (/run); ikinci turda yinelenmez" \
    "[ \$(hfe StateFail) = 1 ] && [ \$(hmt | grep -c 'boş alan çok az') = 1 ] && [ \$(hsl 'Durum dizinine yazılamıyor') = 1 ] && grep -q '^StateFail	' '$R/run.health' && grep -q '\"k\":\"StateFail\",\"s\":\"bad\"' '$W/out/hrstate.st'"
kok_on && { sed -i '/^STATE_FREE_MIN_KB=/d' "$R/app/config.env"; quiet; }
mcheck "sağlık kaydı: durum dizini düzelince health_ok, 'düzeldi' e-postası ve Slack'i" \
    "[ \$(hok StateFail) = 1 ] && hmt | grep -q 'Durum dizinine yeniden yazılabiliyor' && [ \$(hsl 'Durum dizinine yeniden yazılabiliyor') = 1 ]"
# tur kilidi tutuluyor: art arda iki atlamada bildirim (atlayan kopya gönderir), kilit bırakılınca düzeldi
hrk hrlock
if kok_on && command -v flock >/dev/null 2>&1; then
    exec 7>"$C.lock"; flock -n 7; AG_LOCK_WAIT=1 quiet; hfe LockStuck > "$W/out/hrlock.1"; AG_LOCK_WAIT=1 quiet; exec 7>&-
fi
mcheck "sağlık kaydı: tur kilidi tutulduğu için iki tur art arda atlanınca Geçmiş olayı, e-posta ve Slack (ilk atlamada yok)" \
    "[ \"\$(cat '$W/out/hrlock.1')\" = 0 ] && [ \$(hfe LockStuck) = 1 ] && hmt | grep -q 'Tur kilidi tutulduğu için turlar art arda atlanıyor' && [ \$(hsl 'Turlar art arda atlanıyor') = 1 ]"
# 1.16.53: cron turu kilidi kısa süre tutan panel eylemini bekler, atlamaz (canlıda 22:00 turu eylem sürerken "ATLANDI" ile kayboldu)
if kok_on && command -v flock >/dev/null 2>&1; then
    _rn=$(grep -c '"type":"run"' "$(EVF)" 2>/dev/null); ( exec 7>"$C.lock"; flock -n 7; sleep 3 ) & sleep 0.3
    AG_LOCK_WAIT=20 quiet; wait; echo "$_rn" > "$W/out/hrlock.w"
fi
mcheck "cron turu kilidi tutan eylemi bekler: eylem bitince tur çalışır (atlanmaz)" \
    "[ \$(grep -c '\"type\":\"run\"' \"\$(EVF)\") -gt \"\$(cat '$W/out/hrlock.w')\" ]"
quiet
mcheck "sağlık kaydı: kilit bırakılınca tur çalışır, health_ok ve 'Turlar yeniden çalışıyor'" "[ \$(hok LockStuck) = 1 ] && hmt | grep -q 'Turlar yeniden çalışıyor'"
# CSF'in dosyası yok: tur çıkmadan önce kayda yazar (art arda iki turda bildirim)
hrk hrcsf; kok_on && { mv "$D" "$D.yok"; quiet; hfe CsfFile > "$W/out/hrcsf.1"; quiet; }
mcheck "sağlık kaydı: csf.deny yok → iki turda Geçmiş olayı ve e-posta (dosya adıyla; ilk turda yok)" \
    "[ \"\$(cat '$W/out/hrcsf.1')\" = 0 ] && [ \$(hfe CsfFile) = 1 ] && hmt | grep -q 'csf.deny bulunamıyor; turlar çalışmıyor'"
kok_on && { mv "$D.yok" "$D"; quiet; }
mcheck "sağlık kaydı: dosya geri gelince health_ok ve 'CSF dosyaları yeniden bulunuyor'" "[ \$(hok CsfFile) = 1 ] && hmt | grep -q 'CSF dosyaları yeniden bulunuyor'"
# DNS: sahip sorguları (tur sonunda) art arda başarısız; iki turda bildirim
hrk hrdns
if kok_on; then
    for x in dig host; do printf '%s\n' '#!/bin/bash' 'exit 1' > "$R/bin/$x"; chmod +x "$R/bin/$x"; done
    for b in 7 8 9 10; do single 151.80.$b.9 sshd; done; quiet; hfe DnsFail > "$W/out/hrdns.1"; quiet
fi
mcheck "sağlık kaydı: DNS sorguları art arda iki turda başarısız → Geçmiş olayı ve e-posta (tek turluk arıza bildirilmez)" \
    "[ \"\$(cat '$W/out/hrdns.1')\" = 0 ] && [ \$(hfe DnsFail) = 1 ] && hmt | grep -q 'DNS sorgularında art arda hata var'"
kok_on && { rm -f "$R/bin/dig" "$R/bin/host"; quiet; quiet; }
mcheck "sağlık kaydı: DNS düzelince health_ok ve 'DNS sorguları yeniden çalışıyor'" "[ \$(hok DnsFail) = 1 ] && hmt | grep -q 'DNS sorguları yeniden çalışıyor'"
# ters DNS bölgesi bozuk blok (çözücü sağlam, yalnız o adlar SERVFAIL): DNS arızası sayılmaz, csf.rignore denetimi lfd gibi "ad yok" der, blok banlanır
hrk hrdnsn
if kok_on; then
    printf 'googlebot.com\n' > "$R/etc/csf/csf.rignore"
    for b in 1 2 3 4 5; do single 151.80.7.$b sshd; done; DIG_FAIL=ptr DIG_LOG="$R/dig.log" quiet; DIG_FAIL=ptr quiet
fi
mcheck "ters DNS bölgesi bozuk: blok ertelenmez, banlanır" "grep -q '^151\.80\.7\.0/24' '$D' && ! grep -q 'doğrulanamadı' '$R/autogroup.log'"
mcheck "ters DNS bölgesi bozuk: DNS sorguları kapanmaz, iki turda da sağlık kaydı yok, günlük sebebi bir kez söyler" \
    "[ \$(hfe DnsFail) = 0 ] && ! grep -q 'DNS sorguları art arda' '$R/autogroup.log' && grep -q 'in-addr.arpa cevapsız (SERVFAIL); çözücü çalışıyor' '$R/autogroup.log'"
mcheck "ters DNS bölgesi bozuk: çözücü denetimi kök bölgeyle, üç cevapsız adda bir (her adda değil)" \
    "[ \$(grep -c -- '-t NS \.\$' '$R/dig.log') -ge 1 ] && [ \$(grep -c -- '-t NS \.\$' '$R/dig.log') -le 2 ]"
# kural uygulanamıyor: blok sayacının aracı (taklit) kümeyi kuramıyor; iki turda bildirim
hrk hrrules
if kok_on; then
    mkdir -p "$R/app/tools"; printf '%s\n' '#!/bin/bash' 'exit 1' > "$R/bin/ipset"; chmod +x "$R/bin/ipset"
    printf '%s\n' '#!/bin/bash' '[ "$1" = --read ] && exit 0' 'exit 1' > "$R/app/tools/block-hits.sh"; quiet; hfe RulesFail > "$W/out/hrrules.1"; quiet
fi
mcheck "sağlık kaydı: blok sayacı art arda iki turda kurulamıyor → Geçmiş olayı (hangisi) ve e-posta" \
    "[ \"\$(cat '$W/out/hrrules.1')\" = 0 ] && grep -q '\"type\":\"health_fail\",\"k\":\"RulesFail\".*\"what\":\"hits\"' \"\$(EVF)\" && hmt | grep -q 'Şu kurallar güvenlik duvarına uygulanamıyor: blok sayacı (ag_hits)'"
kok_on && { printf '%s\n' '#!/bin/bash' 'exit 0' > "$R/app/tools/block-hits.sh"; quiet; }
mcheck "sağlık kaydı: kural kurulunca health_ok ve 'Kurallar yeniden uygulanabiliyor'" "[ \$(hok RulesFail) = 1 ] && hmt | grep -q 'Kurallar yeniden uygulanabiliyor'"
# Imunify360 kurulu ama kuralları okunamıyor (1.19.15): filtre tablosunda INPUT'tan adı imunify içeren zincire atlama yok (zincirler başka
# adla; nftables'ta imunify tablosu) → sessizce "Imunify kuralı yok" denmez: art arda iki turda sağlık kaydı (ImuRules), gövde nftables
# tablosunu adıyla söyler; WHMCS ucu (ip_info) gaps "imunify_rules" (complete false). Zincir geri gelince health_ok ve gaps'ten düşer
hrk hrimr
if kok_on; then
    sed 's/INPUT_imunify360/i360_giris/g; s/imunify360_/i360_/g' "$REPO/tests/durum-tablosu/imunify-kurallar.txt" > "$R/imr"
    printf '#!/bin/bash\n[ "$1" = -S ] && [ -z "$2" ] && { cat "%s"; exit 0; }\n[ "$1" = -S ] && [ "$2" = LOCALINPUT ] && { echo "-N LOCALINPUT"; exit 0; }\nexit 1\n' "$R/imr" > "$R/bin/iptables"
    # taklit nft: gerçek "nft list tables" biçimi (1.19.16, H19; WSL AlmaLinux 9 nftables 1.0.9, CSF 16.33 iptables-nft üstünde ölçüldü:
    # "table AİLE AD" satırları, CSF'in tabloları ip / ip6 ailesinde) + Imunify'ın inet tablosu
    printf '%s\n' '#!/bin/bash' '[ "$1 $2" = "list tables" ] && { printf "%s\n" "table ip filter" "table ip nat" "table ip raw" "table ip mangle" "table ip6 mangle" "table ip6 filter" "table ip6 nat" "table ip6 raw" "table inet imunify360"; exit 0; }' 'exit 1' > "$R/bin/nft"; chmod +x "$R/bin/iptables" "$R/bin/nft"
    quiet; hfe ImuRules > "$W/out/hrimr.1"; quiet; run --ip-info 151.80.9.1 > "$W/out/hrimr.ii" 2>/dev/null
fi
mcheck "Imunify kurulu ama kuralları okunamıyor: art arda iki turda Geçmiş olayı (ImuRules) ve e-posta; gövde nftables tablosunu adıyla söyler" \
    "[ \"\$(cat '$W/out/hrimr.1')\" = 0 ] && [ \$(hfe ImuRules) = 1 ] && grep -q '\"type\":\"health_fail\",\"k\":\"ImuRules\",\"s\":\"warn\".*\"nft\":\"table inet imunify360\"' \"\$(EVF)\" && hmt | grep -q 'kuralları bu yüzden okunamıyor' && hmt | grep -q 'nft list tables çıktısında imunify geçen satır var (table inet imunify360).*Denetim: iptables -S'"
mcheck "Imunify kuralları okunamıyor: WHMCS ucu (ip_info) gaps imunify_rules, complete false" "grep -q '\"complete\":false,\"gaps\":\[\"imunify_rules\"\]' '$W/out/hrimr.ii'"
kok_on && { cp "$REPO/tests/durum-tablosu/imunify-kurallar.txt" "$R/imr"; quiet; run --ip-info 151.80.9.1 > "$W/out/hrimr.ii2" 2>/dev/null; }
mcheck "Imunify kuralları yeniden okunabilince health_ok ve 'düzeldi' e-postası; ip_info gaps'ten düşer" \
    "[ \$(hok ImuRules) = 1 ] && hmt | grep -q 'Imunify360 kuralları yeniden okunabiliyor' && grep -q '\"complete\":true,\"gaps\":\[\]' '$W/out/hrimr.ii2'"
# kaynak sorunları kendi bildirim sınıfında (IE_SOURCE): yenilenemeyen kaynak düzelince de "düzeldi"
ikur hrimu 4; quiet; kok_on && { rm -f "$R/var/lib/csf_autogroup/imunify.fail0"; quiet; }
mcheck "kaynak sorunu (Imunify360 listesi) düzelince Geçmiş'e health_ok ve 'düzeldi' e-postası" "[ \$(hok ImuFail) = 1 ] && hmt | grep -q 'Imunify360 listesi yeniden alınabiliyor (sorun'"
ikur hrsrc0 4; kok_on && { echo "IE_SOURCE=0" >> "$R/app/config.env"; quiet; }
mcheck "IE_SOURCE=0 (IE_RUN açık): kaynak sorunu e-posta göndermez, Geçmiş'e yine yazılır" "grep -q '\"type\":\"imu_fail\"' \"\$(EVF)\" && [ \$(hnm) = 0 ]"
ikur hrsrc1 4; kok_on && { sed -i 's/^IE_RUN=1$/IE_RUN=0/' "$R/app/config.env"; quiet; run --config get --json > "$W/out/hrsrc1.cfg" 2>/dev/null; }
mcheck "IE_SOURCE ayarsızken IE_RUN'ı devralır (tur bildirimleri kapalı → kaynak sorunu e-postası da yok; ayar ekranında 0)" \
    "grep -q '\"type\":\"imu_fail\"' \"\$(EVF)\" && [ \$(hnm) = 0 ] && grep -q '\"IE_SOURCE\":\"0\"' '$W/out/hrsrc1.cfg'"
# ── 1.16.5: ARALIK BİRİMLERİNDE İZLEME, TEKRAR, SİLİNMEZ İŞARETİ (sayaç anahtarı CIDR; süre hücrenin RULE_.._WATCH'ı) ───────────────
TD=$(date +%F)
uwp() { grep -o '"pending":\[.*' "$W/out/$1.izst" | grep -o '"prefix":""[^}]*"cidr":"151.80.0.0/20"'; }   # İzlenenler'deki aralık satırı
rp uwatch; echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; quiet; run --status --json > "$W/out/uwatch.izst" 2>/dev/null
mcheck "aralık izlemesi: otomatik geçici banlanan aralık izlemeye girer (sayaç satırı CIDR + bugün)" "grep -q '^151.80.0.0/20 $TD\$' '$C'"
mcheck "aralık izlemesi: İzlenenler'de aralık satırı (önek boş, cidr alanı, kalan 180 / süre 180, geçici banın kalan süresi)" \
    "uwp uwatch | grep -q '\"days_left\":180,\"temp_ttl\":[1-9][0-9]*,.*\"w\":180,\"cidr\"' && ! uwp uwatch | grep -q '\"under\"'"
rp uwatchw; printf '%s\n' RULE_PFX_ALL_ACT=ban RULE_PFX_ALL_WATCH=400 >> "$R/app/config.env"; quiet; run --status --json > "$W/out/uwatchw.izst" 2>/dev/null
mcheck "aralık izlemesi: süre hücrenin kendi ayarı (400 gün)" "uwp uwatchw | grep -q '\"days_left\":400,.*\"w\":400'"
# süresi içinde / dışında: 200 gün önce geçici banlanmış aralık — genel süreyle (180) düşer, hücrenin süresi 400 iken izlenir
uwk() { rp "$1"; kok_on || return 0; printf '151.80.0.0/20 %s\n' "$(date -d '-200 days' +%F)" >> "$C"
    printf '{"t":%s,"type":"temp24","cidr":"151.80.0.0/20","n":5,"lv":"pfx","path":"all","ttl":43200}\n' "$(( NOW - 200 * 86400 ))" >> "$(EVF)"; }
uwk uwold; echo "RULE_PFX_ALL_ON=0" >> "$R/app/config.env"; quiet
mcheck "aralık izlemesi: süresi (180 gün) dolan aralığın sayaç satırı tur sonunda silinir" "! grep -q '^151.80.0.0/20 ' '$C'"
uwk uwlong; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_ALL_WATCH=400 >> "$R/app/config.env"; quiet; run --status --json > "$W/out/uwlong.izst" 2>/dev/null
mcheck "aralık izlemesi: hücrenin süresi 400 günse 200 günlük izleme sürer (kalan 200), olay kaydı da saklanır" \
    "grep -q '^151.80.0.0/20 ' '$C' && uwp uwlong | grep -q '\"days_left\":200,.*\"w\":400' && grep -q '\"type\":\"temp24\",\"cidr\":\"151.80.0.0/20\"' \"\$(EVF)\""
# izlemede tekrar: dün geçici banlanmış (ban bitmiş), izlenen aralık + yeni tekiller
urp() { rp "$1"; kok_on || return 0; printf '151.80.0.0/20 %s\n' "$(date -d '-1 day' +%F)" >> "$C"
    printf '{"t":%s,"type":"temp24","cidr":"151.80.0.0/20","n":5,"lv":"pfx","path":"all","ttl":43200}\n' "$(( NOW - 86400 ))" >> "$(EVF)"; echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; }
urp urep0; quiet
mcheck "aralıkta tekrar: varsayılan (hiç) — izlenen aralık yeniden GEÇİCİ banlanır, kalıcıya alınmaz" "grep -q '|151.80.0.0/20|' '$T' && [ \$(evn temp24 151.80.0.0/20) = 2 ] && [ \$(evn promote 151.80.0.0/20) = 0 ]"
urp urep2; echo "RULE_PFX_ALL_REP=2" >> "$R/app/config.env"; quiet
mcheck "aralıkta tekrar: izlemede 2. geçici banda kalıcıya alınır (csf.deny yorumu, olay promote seviye pfx / tekrar 2 / işaretsiz), izleme biter" \
    "grep -q '^151.80.0.0/20 # Auto-grouped from temp /20: 5 tekil ban (5 kalıcı, 0 geçici), 3 farklı bloktan, izlemede 2. geçici ban - kalıcı ban' '$D' && ! grep -q 'do not delete' '$D' && ! grep -q '|151.80.0.0/20|' '$T' && evl promote 151.80.0.0/20 | grep -q '\"lv\":\"pfx\",\"path\":\"all\",.*\"rk\":2,\"dnd\":false' && ! grep -q '^151.80.0.0/20 ' '$C'"
urp urep3; echo "RULE_PFX_ALL_REP=3" >> "$R/app/config.env"; quiet
mcheck "aralıkta tekrar: eşik 3 iken 2. ban geçici kalır" "grep -q '|151.80.0.0/20|' '$T' && [ \$(evn promote 151.80.0.0/20) = 0 ]"
urp urepd; printf '%s\n' RULE_PFX_ALL_REP=2 RULE_PFX_ALL_DND=1 >> "$R/app/config.env"; quiet
mcheck "aralıkta tekrar: silinmez işareti etkinse kalıcıya alınan aralık \"do not delete\" alır (olay dnd true)" \
    "grep -q '^151.80.0.0/20 # Auto-grouped from temp /20: .*kalıcı ban - do not delete' '$D' && evl promote 151.80.0.0/20 | grep -q '\"dnd\":true'"
urp urepf; kok_on && { echo "RULE_PFX_ALL_REP=2" >> "$R/app/config.env"; sed -i '\#^151.80.0.0/20 #d' "$C"
    printf '{"t":%s,"type":"manual_forget","cidr":"151.80.0.0/20","by":"root"}\n' "$(( NOW - 3600 ))" >> "$(EVF)"; }; quiet
mcheck "aralıkta tekrar: İzlemeden çıkar sayımı sıfırlar — sonraki ban yine geçici (ilk ban sayılır)" "grep -q '|151.80.0.0/20|' '$T' && [ \$(evn promote 151.80.0.0/20) = 0 ]"
rp udnd; printf '%s\n' RULE_PFX_ALL_ACT=ban RULE_PFX_ALL_BAN=perm RULE_PFX_ALL_DND=1 >> "$R/app/config.env"; quiet
mcheck "aralıkta silinmez işareti: doğrudan kalıcı banda da (csf.deny yorumu, olay add24 dnd true); varsayılan işaretsiz (ustperm kuralı)" \
    "grep -q '^151.80.0.0/20 # Auto-grouped /20: 5 tekil ban (5 kalıcı, 0 geçici), 3 farklı bloktan - kalıcı ban - do not delete' '$D' && evl add24 151.80.0.0/20 | grep -q '\"dnd\":true'"
# eylemler: hedef aralığın CIDR'i
rp uact; kok_on && printf '151.80.0.0/20 %s\n151.80.7 %s\n' "$(date -d '-3 days' +%F)" "$(date -d '-3 days' +%F)" >> "$C"
mcheck "aralık eylemi: izlemeyi yeniden başlat — aralığın tarihi bugün, blok satırı dokunulmaz, olay kaydı aralığın adresiyle" \
    "run --action rewatch 151.80.0.0/20 2>&1 | grep -q '151.80.0.0/20 izleme süresi yeniden başladı' && grep -q '^151.80.0.0/20 $TD\$' '$C' && grep -q \"^151.80.7 \$(date -d '-3 days' +%F)\$\" '$C' && grep -q '\"type\":\"manual_rewatch\",\"cidr\":\"151.80.0.0/20\"' \"\$(EVF)\""
mcheck "aralık eylemi: izlemeden çıkar — satır silinir, olay kaydı; izlenmeyen aralık için 'izlenmiyor'; geçersiz genişlik reddedilir" \
    "run --action forget 151.80.0.0/20 2>&1 | grep -q 'izlemeden çıkarıldı' && ! grep -q '^151.80.0.0/20 ' '$C' && grep -q '^151.80.7 ' '$C' && grep -q '\"type\":\"manual_forget\",\"cidr\":\"151.80.0.0/20\"' \"\$(EVF)\" && run --action forget 151.80.0.0/20 2>&1 | grep -q 'izlenmiyor' && ! run --action forget 151.80.0.0/28 >/dev/null 2>&1"
# ── 1.16.5: BİRİM TÜRÜ KAPSAMI — aralık, ağ ve geniş ağ blokla aynı yüzeylerde (devir-1.16.5-kapsam.md) ───────────────────────────
urp utur; echo "RULE_PFX_ALL_REP=2" >> "$R/app/config.env"; quiet; run --status --json > "$W/out/utur.izst" 2>/dev/null
mcheck "birim türü: kalıcıya alınan aralık Aktif banlar'da \"kalıcıya alındı\" türüyle (önce \"kalıcı\": grafikte iki kez sayılıyordu)" "grep -q '\"cidr\":\"151.80.0.0/20\",\"kind\":\"promoted\"' '$W/out/utur.izst'"
mcheck "birim türü: uwatch — İzlenenler satırı son geçici banın hücresini taşır (seviye, yol, tekrar ayarı, işaret, otomatik mi, zincirdeki ban sayısı)" \
    "uwp uwatch >/dev/null && grep -o '\"cidr\":\"151.80.0.0/20\"[^}]*' '$W/out/uwatch.izst' | grep -q '\"lv\":\"pfx\",\"path\":\"all\",\"rep\":0,\"dnd\":false,\"auto\":true,\"k\":1'"
rp ulk; echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; quiet; run --lookup 151.80.7.1 --json > "$W/out/ulk.lk" 2>/dev/null; run --lookup 151.80.7.1 > "$W/out/ulk.txt" 2>/dev/null
run --inside 151.80.0.0/16 --json > "$W/out/ulk.in" 2>/dev/null
mcheck "birim türü: IP kartı — IP'yi içine alan izlenen aralık (pendr) ve aralık satırının yolu / sonucu (otomatik geçici ban)" \
    "grep -q '\"pendr\":\\[{\"cidr\":\"151.80.0.0/20\",\"since\":\"$TD\"}\\]' '$W/out/ulk.lk' && grep -o '\"pnet\":{[^]]*' '$W/out/ulk.lk' | grep -q '{\"p\":\"all\",\"n\":[0-9]*,\"t\":4,\"r\":2,'"
# günü stamp_text ile (1.16.72, aile Z: önce ham ISO; durum özetiyle aynı biçim "gg.aa")
mcheck "birim türü: düz metin sorgu izlenen aralığı da yazar (gün durum özetinin biçiminde)" "grep -q 'İzleniyor.*151.80.0.0/20 · $(date -d "$TD" +%d.%m)\$' '$W/out/ulk.txt'"
mcheck "birim türü: geniş aralığın içeriğinde izlenen aralık da listelenir (watched; kendi adresiyle)" "grep -o '\"watched\":\\[[^]]*' '$W/out/ulk.in' | grep -q '\"151.80.0.0/20\"'"
rp ulkoff; printf '%s\n' RULE_PFX_ALL_ON=0 >> "$R/app/config.env"; run --lookup 151.80.7.1 --json > "$W/out/ulkoff.lk" 2>/dev/null
mcheck "birim türü: seviyede etkin yol yoksa kart satırı bunu taşır (on false; sayım gösterilmez)" "grep -q '\"pnet\":{\"p\":\"151.80.0.0/20\",\"pp\":\[\]}' '$W/out/ulkoff.lk'"
rp ulkperm; printf '%s\n' RULE_PFX_ALL_ON=0 RULE_PFX_PERM_ON=1 RULE_PFX_PERM_N=3 RULE_PFX_PERM_ACT=ban RULE_PFX_PERM_BAN=perm >> "$R/app/config.env"; run --lookup 151.80.7.1 --json > "$W/out/ulkperm.lk" 2>/dev/null
mcheck "birim türü: kart satırı etkin yolun sayımı ve eşiğiyle (yalnız kalıcı tekil yolu: eşik 3, sonuç kalıcı ban)" "grep -q '\"pnet\":{\"p\":\"151.80.0.0/20\",\"pp\":\[{\"p\":\"perm\",\"n\":5,\"t\":3,\"r\":3,\"u\":3,\"su\":2,\"hit\":1}\]}' '$W/out/ulkperm.lk'"
# TEK KAYNAK (1.16.12): kartın seviye satırı her seviyede aynı liste (lv_pp); aralık kartı aynı listeyi verir
lvpp() { grep -o "\"$2\":{[^]]*\]" "$W/out/$1" | grep -o '\"pp\":.*'; }
kok_on && { run --inside 151.80.0.0/20 --json > "$W/out/ulkperm.in" 2>/dev/null; run --inside 151.80.7.0/24 --json > "$W/out/ulkperm.in24" 2>/dev/null
    printf '%s\n' RULE_PFX_ALL_ON=1 >> "$R/app/config.env"; run --lookup 151.80.7.1 --json > "$W/out/ulkperm2.lk" 2>/dev/null
    printf '%s\n' LOOKUP=0 >> "$R/app/config.env"; run --lookup 151.80.7.1 --json > "$W/out/ulkperm3.lk" 2>/dev/null; }
mcheck "seviye satırı tek kaynak: aralık kartı (duyurulan aralık) IP kartının o seviye satırıyla aynı listeyi verir (lvp = pnet)" \
    "[ -n \"\$(lvpp ulkperm.lk pnet)\" ] && grep -q '\"lvp\":{\"lv\":\"pfx\",' '$W/out/ulkperm.in' && [ \"\$(lvpp ulkperm.in lvp)\" = \"\$(lvpp ulkperm.lk pnet)\" ]"
mcheck "seviye satırı tek kaynak: sorgu kapalıyken de kart duyurulan aralığı turun kullandığı sahip önbelleğinden verir (pfx; yoksa satır hiç çizilmez)" \
    "grep -q '\"pfx\":\"151.80.0.0/20\"' '$W/out/ulkperm3.lk' && grep -q '\"asn\":\"16276\"' '$W/out/ulkperm3.lk' && grep -q '\"pnet\":{\"p\":\"151.80.0.0/20\"' '$W/out/ulkperm3.lk'"
mcheck "seviye satırı tek kaynak: aralık kartı (blok) IP kartının blok satırıyla aynı listeyi verir (lvp = blk)" \
    "grep -q '\"lvp\":{\"lv\":\"b24\",\"pp\":\[{\"p\":\"perm\",\"n\":2,' '$W/out/ulkperm.in24' && [ \"\$(lvpp ulkperm.in24 lvp)\" = \"\$(grep -o '\"blk\":{[^]]*\]' '$W/out/ulkperm.lk' | grep -o '\"pp\":.*')\" ]"
mcheck "seviye satırı tek kaynak: üst seviyede birden çok etkin yol ayrı ayrı listelenir (türü fark etmeden + kalıcı tekil; her biri kendi eşiği ve sonucuyla)" \
    "grep -q '\"pnet\":{\"p\":\"151.80.0.0/20\",\"pp\":\[{\"p\":\"perm\",\"n\":5,\"t\":3,\"r\":3,\"u\":3,\"su\":2,\"hit\":1},{\"p\":\"all\",\"n\":5,\"t\":4,\"r\":1,\"u\":3,\"su\":2,\"hit\":1}\]}' '$W/out/ulkperm2.lk'"   # 1.16.51: sıra her seviyede PERM SAME SLOW ALL
wd uwid; printf '%s\n' RULE_WID_ALL_ON=1 RULE_WID_ALL_N=4 >> "$R/app/config.env"; run --lookup 151.80.7.1 --json > "$W/out/uwid.lk" 2>/dev/null
mcheck "birim türü: IP kartında geniş ağ satırı (yalnız seviye etkinken; sayım, alt birim = ağ)" "grep -q '\"wnet\":{\"p\":\"151.80.0.0/12\",\"pp\":\[{\"p\":\"all\",\"n\":4,\"t\":4,\"r\":1,\"u\":3,\"su\":2,\"hit\":1}\]}' '$W/out/uwid.lk'"
wd uwidoff; run --lookup 151.80.7.1 --json > "$W/out/uwidoff.lk" 2>/dev/null
mcheck "birim türü: geniş ağ devre dışıyken kartta satırı yok" "! grep -q '\"wnet\"' '$W/out/uwidoff.lk'"
# günlük / bildirim satırı birimin adını taşır (aralık, ağ, geniş ağ)
mk uad16; kok_on && { for p in 7 8; do own 151.80.$p 16276 OVH 151.80.0.0/20; done; for p in 200 201; do own 151.80.$p 16276 OVH 151.80.192.0/20; done
    for x in 7.1 7.2 8.1 200.1 201.1; do single 151.80.$x sshd; done; echo "RULE_N16_ALL_ACT=ban" >> "$R/app/config.env"; }; run --dry-run > "$W/out/uad16.dry" 2>&1
wd uadw; printf '%s\n' RULE_WID_ALL_ON=1 RULE_WID_ALL_N=4 RULE_WID_ALL_ACT=ban RULE_WID_ALL_BAN=perm >> "$R/app/config.env"; run --dry-run > "$W/out/uadw.dry" 2>&1
mcheck "birim türü: otomatik banın satırı birimin adıyla — ağ, geniş ağ (önce hepsi \"aralık banı\")" \
    "grep -q 'OTOMATİK GEÇİCİ BAN (ağ): 151.80.0.0/16' '$W/out/uad16.dry' && grep -q 'OTOMATİK KALICI BAN (geniş ağ): 151.80.0.0/12' '$W/out/uadw.dry' && grep -q 'Bildirim: 0 aralık, 0 ağ, 0 geniş ağ; otomatik ban: 1' '$W/out/uadw.dry'"
# liste sınırı: işaretsiz otomatik kalıcı aralık banı csf.deny'den eklenti dışında silinirse fark edilir (olay, izleme)
rp ulim; printf '%s\n' RULE_PFX_ALL_ACT=ban RULE_PFX_ALL_BAN=perm >> "$R/app/config.env"; quiet; kok_on && sed -i '\#^151.80.0.0/20 #d' "$D"; quiet
mcheck "birim türü: liste sınırı denetimi otomatik aralık banını da görür (olay limit_gone, aralık izlemeye alınır)" "[ \$(evn limit_gone 151.80.0.0/20) = 1 ] && grep -q '^151.80.0.0/20 $TD\$' '$C'"
# eski ban temizliği: işaretsiz otomatik aralık banı da yaşı gelince kalkar; silinmez işaretli kalmaz
uex() { mk "$1"; kok_on || return 0; printf '151.80.0.0/20 # Auto-grouped /20: 5 tekil ban, 3 bloktan - kalıcı ban%s - %s\n' "$2" "$(LC_ALL=C date -d '-400 days' '+%a %b %d %H:%M:%S %Y')" >> "$D"; echo BLOCK_EXPIRE_AUTO=1 >> "$R/app/config.env"; }
uex uexp ""; quiet
mcheck "birim türü: eski ban temizliği işaretsiz otomatik aralık banını da kaldırır (olay expire)" "! grep -q '^151.80.0.0/20 ' '$D' && [ \$(evn expire 151.80.0.0/20) = 1 ]"
uex uexpd " - do not delete"; quiet
mcheck "birim türü: silinmez işaretli otomatik aralık banı eski ban temizliğinde kalır" "grep -q '^151.80.0.0/20 ' '$D'"
ilerle "motor kuralları bitti ($MF ihlal); ekran tablosu (render.js)"
# ── 1.16.8: BLOKTA BAN TÜRÜ, "TÜRÜ FARK ETMEDEN" YOLU, HER SEVİYEDE TEK BAN METNİ ───────────────────────────────────────────────────────────
# kalıcı tekil yolu geçici ban seçiliyken: geçici blok banı + izleme; ban bitince yeni tekil gelmeden yinelenmez; izlemede tekrarında kalıcı
mk b8pt; for x in 1 2 3; do single 151.80.7.$x sshd "$DT"; done; echo "RULE_B24_PERM_BAN=temp" >> "$R/app/config.env"; quiet
mcheck "blokta ban türü: kalıcı tekil yolu geçici seçiliyse blok geçici banlanır ve izlenir (yorum sayılanı söyler; olay seviye b24, yol perm)" \
    "grep -q '|151.80.7.0/24||in|[0-9]*|Auto-grouped temp /24: 3 kalıcı tekil ban (' '$T' && ! grep -q '^151.80.7.0/24 ' '$D' && evl temp24 151.80.7.0/24 | grep -q '\"n\":3,\"lv\":\"b24\",\"path\":\"perm\",\"perm\":3,\"temp\":0' && grep -q '^151.80.7 $TD\$' '$C'"
mcheck "blokta ban türü: İzlenenler satırı bloğun kuralını da taşır (onu banlayan hücre, tekrar ayarı, zincir)" \
    "run --status --json 2>/dev/null | grep -q '\"prefix\":\"151.80.7\"[^}]*\"lv\":\"b24\",\"path\":\"perm\",\"rep\":2,\"dnd\":true,\"auto\":true,\"k\":1'"
kok_on && sed -i '/|151.80.7.0\/24|/d' "$T"; quiet
mcheck "blokta ban türü: geçici ban bitince, yeni tekil ban gelmeden blok yeniden banlanmaz (duran kalıcı tekiller yinelemez)" \
    "! grep -q '|151.80.7.0/24|' '$T' && ! grep -q '^151.80.7.0/24 ' '$D' && [ \$(evn temp24 151.80.7.0/24) = 1 ]"
single 151.80.7.4 sshd "$(pdt '+2 minutes')"; quiet
mcheck "blokta ban türü: yeni tekil gelince izlemedeki 2. otomatik geçici banda kalıcıya alınır (silinmez işaretiyle), izleme biter" \
    "grep -q '^151.80.7.0/24 # Auto-grouped from temp /24: 4 kalıcı tekil ban, izlemede 2. geçici ban - kalıcı ban - do not delete' '$D' && evl promote 151.80.7.0/24 | grep -q '\"lv\":\"b24\",\"path\":\"perm\".*\"rk\":2,\"dnd\":true' && ! grep -q '^151.80.7 ' '$C'"
# geçici yol kalıcı ban seçiliyken: doğrudan kalıcı (işaret hücrenin silinmez ayarından)
tw b8sp 1800 151.80.7.1:1500:600 151.80.7.2:1400:600 151.80.7.3:1300:600; echo "RULE_B24_SAME_BAN=perm" >> "$R/app/config.env"; quiet
mcheck "blokta ban türü: aynı anda yolu kalıcı seçiliyse blok doğrudan kalıcı banlanır (silinmez işaretiyle), geçici ban konmaz" \
    "grep -q '^151.80.7.0/24 # Auto-grouped /24: 3 geçici tekil ban (aynı anda) - kalıcı ban - do not delete' '$D' && ! grep -q '|151.80.7.0/24|' '$T' && evl add24 151.80.7.0/24 | grep -q '\"lv\":\"b24\",\"path\":\"same\".*\"dnd\":true'"
tw b8sp0 1800 151.80.7.1:1500:600 151.80.7.2:1400:600 151.80.7.3:1300:600; printf '%s\n' RULE_B24_SAME_BAN=perm RULE_B24_SAME_DND=0 >> "$R/app/config.env"; quiet
mcheck "blokta ban türü: silinmez işareti kapalıysa doğrudan kalıcı ban işaretsiz (olay dnd false)" \
    "grep -q '^151.80.7.0/24 # Auto-grouped /24: 3 geçici tekil ban (aynı anda) - kalıcı ban' '$D' && ! grep '^151.80.7.0/24 ' '$D' | grep -qi 'do not delete' && evl add24 151.80.7.0/24 | grep -q '\"dnd\":false'"
# türü fark etmeden: kalıcı + geçici tekiller birlikte; varsayılan devre dışı
tw b8all 1800 151.80.7.3:1500:600; for x in 1 2; do single 151.80.7.$x sshd "$DT"; done; echo "RULE_B24_ALL_ON=1" >> "$R/app/config.env"; quiet
mcheck "blokta türü fark etmeden yolu: 2 kalıcı + 1 geçici tekil birlikte eşiği doldurur (geçici blok banı; yorum ve olay dağılımı söyler)" \
    "grep -q '|151.80.7.0/24||in|[0-9]*|Auto-grouped temp /24: 3 tekil ban (2 kalıcı, 1 geçici) (' '$T' && evl temp24 151.80.7.0/24 | grep -q '\"n\":3,\"lv\":\"b24\",\"path\":\"all\",\"perm\":2,\"temp\":1'"
tw b8all0 1800 151.80.7.3:1500:600; for x in 1 2; do single 151.80.7.$x sshd "$DT"; done; quiet
mcheck "blokta türü fark etmeden yolu: varsayılan devre dışı — 2 kalıcı + 1 geçici tekil bloğu banlatmaz" "[ \$(evn temp24 151.80.7.0/24) = 0 ] && ! grep -q '^151.80.7.0/24 ' '$D'"
mcheck "IP kartı blok satırı: yol başına sayı / eşik / sonuç yalnız etkin yollar için (dağınık ve türü fark etmeden yolları devre dışı: listede yok)" \
    "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"pp\":\[{\"p\":\"perm\",\"n\":2,\"t\":3,\"r\":3},{\"p\":\"same\",\"n\":0,\"t\":3,\"r\":2}\]'"
kok_on && printf '%s\n' RULE_B24_SAME_ON=0 RULE_B24_ALL_ON=1 RULE_B24_ALL_BAN=perm >> "$R/app/config.env"
mcheck "IP kartı blok satırı: devre dışı yol listeden çıkar, etkinleşen yol sonucuyla girer (aynı anda yok; türü fark etmeden 2/3, sonucu kalıcı ban)" \
    "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"pp\":\[{\"p\":\"perm\",\"n\":2,\"t\":3,\"r\":3},{\"p\":\"all\",\"n\":2,\"t\":3,\"r\":3}\]'"
# her seviyede aynı metin: blok banının günlük satırı ve bildirimi üst seviyelerle aynı kalıpta (birimin adı + sayılan)
mk b8txt; for x in 1 2 3; do single 151.80.7.$x sshd "$DT"; done; quiet
mcheck "tek ban metni: blok banının günlük satırı ve csf yorumu üst seviyelerle aynı kalıpta (birim adı + sayım sözü); olay seviye b24, yol perm" \
    "grep -q 'OTOMATİK KALICI BAN (blok): 151.80.7.0/24 (3 kalıcı tekil ban)' '$R/autogroup.log' && grep -q '^151.80.7.0/24 # Auto-grouped /24: 3 kalıcı tekil ban - kalıcı ban' '$D' && evl add24 151.80.7.0/24 | grep -q '\"n\":3,\"lv\":\"b24\",\"path\":\"perm\",\"perm\":3,\"temp\":0,\"subnets\":1,\"dnd\":false'"
# ── 1.16.9: BLOKTA "YALNIZ BİLDİR" (RULE_B24_<YOL>_ACT=warn) — blok banlanmaz; bildirim, olay ve Kontrol edilecekler satırı üst seviyelerdeki gibi ──
mkm b9w 1; for x in 1 2 3; do single 151.80.7.$x sshd "$DT"; done; echo "RULE_B24_PERM_ACT=warn" >> "$R/app/config.env"; quiet
mcheck "blokta bildir: eşik aşılınca blok banlanmaz; günlük \"ŞÜPHELİ BLOK\", olay warnpfx seviye b24 / yol perm, IP'leriyle" \
    "! grep -q '^151.80.7.0/24 ' '$D' && ! grep -q '|151.80.7.0/24|' '$T' && grep -q 'ŞÜPHELİ BLOK: 151.80.7.0/24 - 3 kalıcı tekil ban - elle bakılmalı' '$R/autogroup.log' && evl warnpfx 151.80.7.0/24 | grep -q '\"n\":3,\"perm\":3,\"temp\":0,.*\"lv\":\"b24\",\"path\":\"perm\"' && evl warnpfx 151.80.7.0/24 | grep -q '\"ip\":\"151.80.7.2\"'"
mcheck "blokta bildir: bildirim maili \"şüpheli blok\" bölümüyle gider (blok satırı ve IP'ler)" "mtext | grep -q 'tekil ban eşiği aşıldı' && mtext | grep -q '151.80.7.0/24 -> 3 kalıcı tekil ban' && mtext | grep -q '151.80.7.3'"
mcheck "blokta bildir: Kontrol edilecekler satırı bloğun adresiyle (tür warnpfx, seviye b24, 3 IP)" "rvrow 151.80.7.0/24 | grep -q '\"type\":\"warnpfx\"' && rvrow 151.80.7.0/24 | grep -q '\"n\":3'"
quiet
mcheck "blokta bildir: yeni IP gelmeden yinelenmez (ikinci turda olay hâlâ bir tane)" "[ \$(evn warnpfx 151.80.7.0/24) = 1 ]"
mcheck "blokta bildir: IP kartının blok satırı o yolun sonucunu bildirim diye verir (r 1)" "run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"pp\":\[{\"p\":\"perm\",\"n\":3,\"t\":3,\"r\":1,\"hit\":1}'"
kok_on && sed -i '/^151\.80\.7\.3 /d' "$D"
mcheck "blokta bildir: tekil düşüp eşik tutmayınca Kontrol edilecekler satırı kendiliğinden kalkar" "[ -z \"\$(rvrow 151.80.7.0/24)\" ]"
mk b9wb; for x in 1 2 3; do single 151.80.7.$x sshd "$DT"; done; quiet
mcheck "blokta bildir: varsayılan (Otomatik banla) değişmedi — blok banlanır, şüpheli blok olayı yazılmaz" "grep -q '^151.80.7.0/24 ' '$D' && [ \$(evn warnpfx 151.80.7.0/24) = 0 ]"
# ── 1.16.10: satır durumunda izlenen ARALIK — adresi içine alan izlenen aralık (duyurulan aralık / ağ / geniş ağ) "w" + "wc" ile ──
mk b10w; kok_on && printf '151.80.0.0/20 %s\n' "$(date -d '-3 days' +%F)" >> "$C"
mcheck "satır durumu: izlenen aralığın içindeki IP'nin kaydı izlemeyi ve aralığı taşır (w tarih, wc aralık); aralığın dışındaki IP taşımaz" \
    "run --inside 151.80.7.0/24 --states 151.80.7.9,151.80.99.9 --json 2>/dev/null | grep -q '\"151.80.7.9\":{[^}]*\"w\":\"$(date -d '-3 days' +%F)\",\"wc\":\"151.80.0.0/20\"' && ! run --inside 151.80.7.0/24 --states 151.80.7.9,151.80.99.9 --json 2>/dev/null | grep -q '\"151.80.99.9\":{[^}]*\"w\":'"
kok_on && printf '151.80.7 %s\n' "$(date -d '-1 day' +%F)" >> "$C"
mcheck "satır durumu: IP'nin kendi bloğu da izleniyorsa bloğun kaydı önce gelir (wc yok)" \
    "run --inside 151.80.7.0/24 --states 151.80.7.9 --json 2>/dev/null | grep -q '\"151.80.7.9\":{[^}]*\"w\":\"$(date -d '-1 day' +%F)\"' && ! run --inside 151.80.7.0/24 --states 151.80.7.9 --json 2>/dev/null | grep -q '\"151.80.7.9\":{[^}]*\"wc\":'"
# OLAY KAYDINDAKİ IP NESNESİ tek okuyucu (P2 M-C, 1.16.44, AWK_EVO): sebebinde tırnak, } ve | olan tekil. Aralık kartı sebebi bir kez kaçışlı
# yazar (önce çözmeden yeniden JSON'a yazıyordu: \" → \\\"), aynı sebep ikinci tekilin nesnesini kesmez, kaynak ayrıntısı da aynı metni verir
mk evokac
kok_on && { printf '151.80.7.0/24 # elle - %s\n' "$DT" >> "$D"
  printf '{"t":%s,"type":"add24","cidr":"151.80.7.0/24","n":2,"ips":[{"ip":"151.80.7.5","why":"ozel \\"q\\" {b} | x"},{"ip":"151.80.7.6","why":"ikinci"}],"total":2}\n' "$(( $(date +%s) - 3600 ))" > "$R/var/lib/csf_autogroup/events.jsonl"; }
mcheck "olay kaydı tek okuyucu: tırnak / süslü parantez içeren sebep aralık kartında bir kez kaçışlı, sonraki tekil kaybolmaz" \
    "run --inside 151.80.7.0/24 --json 2>/dev/null > '$R/in.json'; grep -qF 'ozel \\\"q\\\" {b}' '$R/in.json' && ! grep -qF '\\\\\\\"q' '$R/in.json' && grep -qF '\"ip\":\"151.80.7.6\"' '$R/in.json'"
# WHMCS ORTAK UCU (1.16.47, --ip-info): IP'yi ne kapatıyor, kim koydu — tek durum kaydından. Otomatik aralık banı içindeki izinli IP:
# blocked + allowed (izin türü düz izin) → WHMCS talep açmaz; lfd'nin tekili source lfd; temiz IP boş liste
mk ipinf
kok_on && { printf '151.80.7.0/24 # Auto-grouped /24: 3 kalıcı tekil ban - kalıcı ban - %s\n' "$DT" >> "$D"; printf '151.80.7.50 # ofis\n' >> "$A"; single 151.80.8.9 sshd; }
mcheck "ip_info: aralık banı içindeki izinli IP blocked + allowed (düz izin), kayıt eklentinin otomatik banı; lfd tekili source lfd; temiz IP boş" \
    "run --ip-info 151.80.7.50 2>/dev/null | grep -q '\"blocked\":true,\"allowed\":true,\"allow\":{\"type\":\"plain\",.*\"by\":\[{\"kind\":\"deny_range\",\"entry\":\"151.80.7.0/24\",\"rule\":\"all\",\"until\":0,\"source\":\"plugin\",\"auto\":true,\"comment\":\"Auto-grouped' && run --ip-info 151.80.8.9 2>/dev/null | grep -q '\"kind\":\"deny_ip\",\"entry\":\"151.80.8.9\",.*\"source\":\"lfd\"' && run --ip-info 151.80.9.1 2>/dev/null | grep -q '\"blocked\":false,\"allowed\":false,\"by\":\[\],\"complete\":true,\"gaps\":\[\]'"
# YARIŞ (1.16.49): lfd geçici listeyi yerinde yeniden yazar (özel kilit + sıfırla + geri yaz; lfd ipunblock ölçüldü). Salt okur kip CSF'in
# kilidine uyup tutarlı kopyayı okur: yazma anında sorulan banlı IP yine banlı. Önce kilitsiz okunuyor, lin'de bir kez "by":[] döndü
kok_on && printf '%s|151.80.10.5||inout|3600|lfd - (pop3d) Failed POP3 login from 151.80.10.5 (-): 10 in the last 3600 secs\n' "$(date +%s)" >> "$T"
mcheck "ip_info: lfd geçici listeyi yazarken (kilitli, o an boş) sorulan IP yine temp_ip" \
    "cp '$T' '$R/tb.dolu'; ( flock -x 9; : > '$T'; sleep 2; cat '$R/tb.dolu' > '$T' ) 9<'$T' & sleep 0.5; o=\$(run --ip-info 151.80.10.5 2>/dev/null); wait; printf '%s' \"\$o\" | grep -q '\"kind\":\"temp_ip\",\"entry\":\"151.80.10.5\"' && printf '%s' \"\$o\" | grep -q '\"locked_read\":true}'"
# KİM KOYDU tek ölçüt (1.16.50): eklentinin satırı (yorumu Auto-grouped ya da csf_autogroup:) kalıcı ve geçici listede durum kaydında
# "own"; lfd geçici banını "lfd - <sebep>" diye yazar (lfd.pl 16.33 ipblock, ölçüldü). Önce geçici listedeki BOŞ OLMAYAN HER YORUM lfd
# sayılıyordu (elle csf -td "(pop3d) …" müşteriye lfd sebebiymiş gibi gidiyordu) ve otomatik aralık banı durum kaydında eklentinin değildi
# (panel kartı sayfa verisiyle çelişkiyi bu işaretle görür)
kok_on && { n0=$(date +%s)
  printf '%s|151.80.10.6||in|3600|(pop3d) Failed POP3 login from 151.80.10.6 (-): 10 in the last 3600 secs\n' "$n0" >> "$T"
  printf '%s|151.80.10.7||inout|3600|csf_autogroup: elle geçici tekil ban (root) - x\n' "$n0" >> "$T"
  printf '%s|151.80.11.0/24||inout|3600|Auto-grouped /24 (temp): 3 tekil\n' "$n0" >> "$T"; }
mcheck "ip_info kaynağı: lfd yalnız 'lfd - ' biçimiyle; başka yorumlu geçici ban other; eklentinin geçici banları plugin (tekil ve otomatik aralık)" \
    "run --ip-info 151.80.10.5 2>/dev/null | grep -q '\"entry\":\"151.80.10.5\",[^}]*\"source\":\"lfd\"' && run --ip-info 151.80.10.6 2>/dev/null | grep -q '\"entry\":\"151.80.10.6\",[^}]*\"source\":\"other\",\"auto\":false' && run --ip-info 151.80.10.7 2>/dev/null | grep -q '\"entry\":\"151.80.10.7\",[^}]*\"source\":\"plugin\",\"auto\":false' && run --ip-info 151.80.11.9 2>/dev/null | grep -q '\"kind\":\"temp_range\",\"entry\":\"151.80.11.0/24\",[^}]*\"source\":\"plugin\",\"auto\":true'"
mcheck "durum kaydı own: eklentinin geçici banı ve otomatik kalıcı aralık banı own, lfd'nin geçici banı değil" \
    "run --lookup 151.80.10.7 --json 2>/dev/null | grep -q '\"t\":\"temp\",\"a\":\"151.80.10.7\",[^}]*\"own\":1' && run --lookup 151.80.7.9 --json 2>/dev/null | grep -q '\"t\":\"cidr\",\"a\":\"151.80.7.0/24\",[^}]*\"own\":1' && ! run --lookup 151.80.10.5 --json 2>/dev/null | grep -q '\"t\":\"temp\",\"a\":\"151.80.10.5\",[^}]*\"own\":1'"
# tamlık: kaydın okumadığı bir kaynak varsa complete false + sebebi (WHMCS o sunucuda kaldırma yapmaz, kendi csf -g yoluna düşer)
kok_on && { printf 'Include /etc/csf/baska.deny\n' >> "$D"; printf 'GLOBAL_DENY = "https://example.invalid/deny.txt"\n' >> "$R/etc/csf/csf.conf"; }
mcheck "ip_info: csf.deny Include ve GLOBAL_DENY okunmaz → complete false, gaps deny_include + global_deny" \
    "run --ip-info 151.80.9.1 2>/dev/null | grep -q '\"complete\":false,\"gaps\":\[\"deny_include\",\"global_deny\"\]'"
# 1.16.51: otomatik kaldırılan (expire) eski blok banı, içindeki eski tekillerle yeniden konmaz — son karar expire ise kalıcı yolda da
# "son karardan beri yeni tekil" aranır; kaldırmadan sonra gelen yeni tekiller eşiği doldurursa yine banlanır
mk expreb; kok_on && { od=$(date -d '-2 days' '+%a %b %e %T %Y'); for x in 7.1 7.2 7.3; do single 151.80.$x sshd "$od"; done
    printf '{"t":%s,"type":"expire","cidr":"151.80.7.0/24"}\n' "$(( $(date +%s) - 86400 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; }; quiet
mcheck "otomatik kaldırılan eski blok, içindeki eski tekillerle yeniden banlanmaz" "! grep -q '^151\.80\.7\.0/24' '$D'"
kok_on && { for x in 7.4 7.5 7.6; do single 151.80.$x sshd; done; }; quiet
mcheck "otomatik kaldırılan blok, kaldırmadan sonra eşik kadar yeni tekil gelince yeniden banlanır" "grep -q '^151\.80\.7\.0/24' '$D'"
# 1.16.51: aynı anda yolu biten geçici blok banını, hâlâ banlı aynı eski tekillerle yeniden koymaz (son karardan beri yeni tekil gerekir)
mk samereb; kok_on && { n0=$(date +%s); for x in 1 2 3; do printf '%s|151.80.7.%s||in|43200|lfd - (sshd) Failed SSH login from 151.80.7.%s\n' "$(( n0 - 5400 ))" "$x" "$x" >> "$T"; done
    printf '{"t":%s,"type":"temp24","cidr":"151.80.7.0/24","n":3}\n' "$(( n0 - 3600 ))" >> "$R/var/lib/csf_autogroup/events.jsonl"; }; quiet
mcheck "aynı anda yolu: biten blok banı, hâlâ banlı eski tekillerle yeniden konmaz" "! grep -q '|151.80.7.0/24|' '$T'"
kok_on && printf '%s|151.80.7.4||in|43200|lfd - (sshd) Failed SSH login from 151.80.7.4\n' "$(date +%s)" >> "$T"; quiet
mcheck "aynı anda yolu: karardan sonra yeni tekil gelince blok yeniden banlanır" "grep -q '|151.80.7.0/24|' '$T'"
# BİRBİRİNİ BOZAN AYARLAR (1.16.51, cfg_cross): kapsayan yolun eşiği öteki açık yolunkinden küçük olamaz (eşit olabilir: eşitlikte
# daha özel yol seçilir), tek alt birimle otomatik üst seviye banı, izlemeden uzun geçici ban, dönemden kısa olay kaydı reddedilir;
# deneme turu da aynı tabloyla. Panel tabloyu --config get'ten alır
mk xcross
mcheck "çapraz kural: ALL eşiği öteki açık yolunkinden küçükse reddedilir, eşitse kabul; SLOW < SAME reddedilir" \
    "! run --config set RULE_B24_PERM_ON=1 RULE_B24_PERM_N=3 RULE_B24_ALL_ON=1 RULE_B24_ALL_N=2 >/dev/null 2>&1 && run --config set RULE_B24_PERM_ON=1 RULE_B24_PERM_N=3 RULE_B24_ALL_ON=1 RULE_B24_ALL_N=3 >/dev/null 2>&1 && ! run --config set RULE_B24_SAME_ON=1 RULE_B24_SLOW_ON=1 RULE_B24_SAME_N=3 RULE_B24_SLOW_N=2 >/dev/null 2>&1 && grep -q '^RULE_B24_ALL_ON=1' '$R/app/config.env' && ! grep -q '^RULE_B24_ALL_N=2' '$R/app/config.env'"
mcheck "çapraz kural: üst seviyede tek alt birimle otomatik ban, izlemeden uzun geçici ban, dönemden kısa olay kaydı reddedilir" \
    "! run --config set RULE_PFX_ALL_ACT=ban RULE_PFX_ALL_SUB=1 >/dev/null 2>&1 && run --config set RULE_PFX_ALL_SUB=1 >/dev/null 2>&1 && ! run --config set RULE_B24_SAME_DUR=168 RULE_B24_SAME_WATCH=7 >/dev/null 2>&1 && ! run --config set EVENTS_DAYS=30 RULE_B24_ALL_ON=1 RULE_B24_ALL_WIN=60 >/dev/null 2>&1 && run --config set EVENTS_DAYS=30 RULE_B24_PERM_WIN=60 >/dev/null 2>&1"
kok_on && printf 'LF_TRIGGER = "10"\nLF_TRIGGER_PERM = "1"\n' >> "$R/etc/csf/csf.conf"
mcheck "ayar ekranı: lfd hatalı girişleri hep kalıcı banlıyorsa söyler (LF_TRIGGER_PERM 1), csf.deny'nin en eski tekili ve sınırı" \
    "run --config get --json 2>/dev/null | grep -q '\"lfd_perm\":1,\"deny_old\":[0-9]*,\"deny_n\":[0-9]*,\"deny_lim\":[0-9]*'"
kok_on && sed -i 's/^LF_TRIGGER_PERM = "1"$/LF_TRIGGER_PERM = "3600"/' "$R/etc/csf/csf.conf"
mcheck "ayar ekranı: lfd geçici banlıyorsa (LF_TRIGGER_PERM 3600) uyarı yok" "run --config get --json 2>/dev/null | grep -q '\"lfd_perm\":0,'"
mcheck "çapraz kural: deneme turu birbirini bozan ayarla koşmaz; ayar ekranı tabloyu verir" \
    "! run --dry-run --set RULE_B24_SAME_ON=1 --set RULE_B24_SLOW_ON=1 --set RULE_B24_SAME_N=3 --set RULE_B24_SLOW_N=2 >/dev/null 2>&1 && run --config get --json 2>/dev/null | grep -q '\"cross\":\[\"ge|RULE_B24_ALL_N|RULE_B24_PERM_N|' && run --config get --json 2>/dev/null | grep -q '\"cross_csf\":[0-9]'"
# IPv6 ÜST SEVİYELER VE SUSTURMA (V7b, 1.19.13): site S56 (/56; alt birim /64), ağ N48 (/48; alt birim /56), duyurulan aralık PFX (ağ verisinin
# ris6 dizinindeki /48'den geniş önek; alt birim /48). Yalnız BİLDİRİR (warnpfx, lv s56 / n48 / pfx6, "u" sonda). Sayım TEK işlev (v6_count):
# B64'le aynı adres kuralı, seviyenin kendi dönemi; alt seviyede eşiği tutan birimin adresleri üstte sayılmaz, banlı blok (/64) adresleri
# sayılır. Susturma ayrı dosyada (ignored6): IPv4'teki gibi bildirimi ve atlandı bildirimini keser, blok banına bakmaz
ris6kur() {  # ÖNEK_HANE(32) UZUNLUK AS — ağ verisinin IPv6 duyurulan aralık dizini (net-data.sh RIS6_W 88: anahtar 32+2, sayı, AS)
    kok_on || return 0
    local d="$R/var/lib/csf_autogroup/net"
    mkdir -p "$d" "$R/app/tools"; cp "$REPO/tools/asn-cidr.pl" "$REPO/tools/net-lookup.pl" "$R/app/tools/"
    printf '%-87s\n' "$(printf '%s%02x 0300 %s' "$1" "$2" "$3")" | LC_ALL=C sort > "$d/ris6.idx"
    printf 'ris6|1|%s||0|0\n' "$(date +%s)" > "$d/status"; date +%s > "$d/.refreshed"
    grep -q '^NET_FILES=' "$R/app/config.env" || echo "NET_FILES=ris6" >> "$R/app/config.env"
}
v7mk v7bs 1
if kok_on; then
    for x in 1 2 3; do v6s 2001:db8:20:$x::a; done                       # bir sitede (/56) üç ayrı blokta (/64) birer adres: site eşiği (3, 2 alt birim)
    for x in a b c; do v6s 2001:db8:21:1::$x; done                       # tek blokta üç adres: blok banı (B64), site alt birim 1 → bildirim yok
    quiet
fi
mcheck "IPv6 site (/56): üç ayrı /64'ten üç adres → bildirim (warnpfx lv s56, u 3 sonda), ban yok; tek bloktaki üç adres siteyi tetiklemez (alt birim 1)" \
    "grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:20::/56\",\"n\":3,\"perm\":3,\"temp\":0,\"total\":3,\"ips\":\[.*\],\"lv\":\"s56\",\"path\":\"all\",\"u\":3}' \"\$(EVF)\" && ! grep -q '2001:db8:20::/' '$T' '$D' && ! grep -q '\"cidr\":\"2001:db8:21::/56\"' \"\$(EVF)\" && grep -q '|2001:db8:21:1::/64||inout|' '$T'"
mcheck "IPv6 site (/56): bildirim kendi bölümünde (birim adı, sayım sözü alt birimle), alt not IPv6 birimlerini söyler; tur kaydında duyurulan aralık sayısına" \
    "mtext | grep -q '^2001:db8:20::/56 (IPv6 site) -> 3 tekil ban (3 kalıcı, 0 geçici), 3 farklı IPv6 bloktan (/64)\$' && mtext | grep -q '^   - 2001:db8:20:1::a  *-  SSH' && mtext | grep -q 'blok = /24, IPv6.da /64 · site = /56 (yalnız IPv6)' && grep -q '\"type\":\"run\".*\"warnpfx\":1,' \"\$(EVF)\""
mcheck "IPv6 site (/56): ağ seviyesi alt seviyenin eşiğini tutan sitenin adreslerini yeniden saymaz (aynı /48'de olay yok)" \
    "! grep -q '\"cidr\":\"2001:db8:20::/48\"' \"\$(EVF)\""
mcheck "IPv6 kart: adres kartında site ve ağ satırının kural sayımı turla aynı işlevden (sayı / eşik / alt birim / bildirim / eşik doldu)" \
    "v7j 2001:db8:20:1::a | grep -q '\"up6\":\[{\"lv\":\"s56\",\"u\":\"2001:db8:20::/56\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":3,\"t\":3,\"r\":1,\"u\":3,\"su\":2,\"hit\":1}\],\"win\":7},{\"lv\":\"n48\",\"u\":\"2001:db8:20::/48\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":0,\"t\":4,\"r\":1,\"u\":0,\"su\":2}\],\"win\":7}\]' && run --lookup 2001:db8:20::/56 --json 2>/dev/null | grep -q '\"up6\":\[{\"lv\":\"s56\",\"u\":\"2001:db8:20::/56\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":3,'"
mcheck "Kontrol edilecekler IPv6: şüpheli site satırı durum çıktısının v6.rv'sinde (olay + düşme anı); IPv4 listesine (review) girmez" \
    "run --status --json 2>/dev/null | python3 -c 'import sys, json; d = json.load(sys.stdin); r = d[\"v6\"][\"rv\"]; c = [x[\"cidr\"] for x in r]; sys.exit(0 if \"2001:db8:20::/56\" in c and all(x[\"drop\"] > x[\"t\"] for x in r) and not any(\":\" in str(x.get(\"cidr\", \"\")) for x in d[\"review\"]) else 1)'"
kok_on && { quiet; v6s 2001:db8:20:4::a "$DTF"; quiet; }
mcheck "IPv6 site (/56): yeni adres yoksa yinelenmez (günlükte sebebiyle), aynı gün yeni adresle de günde bir" \
    "[ \$(grep -c '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:20::/56\"' \"\$(EVF)\") = 1 ] && grep -q 'ATLANDI şüpheli IPv6 site (/56): 2001:db8:20::/56 son bildirimden beri yeni IP yok' '$R/autogroup.log' && grep -q 'ATLANDI şüpheli IPv6 site (/56): 2001:db8:20::/56 bugün zaten bildirildi' '$R/autogroup.log'"
v7mk v7bn 1
if kok_on; then
    for x in 0 1 2 3; do v6s 2001:db8:31:${x}00::a; done                 # dört ayrı sitede (/56) birer adres: ağ eşiği (4, 2 alt birim)
    for x in a b c; do v6s 2001:db8:32:1::$x; done; v6s 2001:db8:32:100::a   # banlanan bloğun adresleri ağ sayımına girer: 4 adres, 2 site
    for x in 1 2 3; do v6s 2001:db8:33:$x::a; done; v6s 2001:db8:33:100::a   # site eşiğini tutan sitenin adresleri ağda sayılmaz: 1 kalır
    quiet
fi
mcheck "IPv6 ağ (/48): dört siteden dört adres → bildirim (lv n48, u 4); banlanan bloğun adresleri sayılır (u 2); siteyi bildirilen adresler ağda yeniden sayılmaz" \
    "grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:31::/48\",\"n\":4,.*\"lv\":\"n48\",\"path\":\"all\",\"u\":4}' \"\$(EVF)\" && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:32::/48\",\"n\":4,.*\"lv\":\"n48\",\"path\":\"all\",\"u\":2}' \"\$(EVF)\" && grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db8:32:1::/64\"' \"\$(EVF)\" && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:33::/56\",.*\"lv\":\"s56\"' \"\$(EVF)\" && ! grep -q '\"cidr\":\"2001:db8:33::/48\"' \"\$(EVF)\" && grep -q '\"type\":\"run\".*\"warn16\":2,' \"\$(EVF)\""
mcheck "IPv6 ağ (/48): /48 aralık kartında kural sayımı (n48)" \
    "run --lookup 2001:db8:31::/48 --json 2>/dev/null | grep -q '\"up6\":\[{\"lv\":\"n48\",\"u\":\"2001:db8:31::/48\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":4,\"t\":4,\"r\":1,\"u\":4,\"su\":2,\"hit\":1}\],\"win\":7}\]'"
v7mk v7bu 1
if kok_on; then printf '%s\n' "RULE6_B64_ALL_N=5" >> "$R/app/config.env"; for x in a b c d; do v6s 2001:db8:22:1::$x; done; quiet; fi
mcheck "IPv6 site / ağ: adresler tek alt birimdeyse (SUB 2 tutmaz) bildirim yok" "! grep -q '\"type\":\"warnpfx\"' \"\$(EVF)\""
v7mk v7bw 1
if kok_on; then printf '%s\n' "RULE6_B64_ALL_ACT=warn" >> "$R/app/config.env"; for x in a b c; do v6s 2001:db8:23:1::$x; done; v6s 2001:db8:23:2::a; quiet; fi
mcheck "IPv6 blok Bildir kipinde: bildirilen bloğun adresleri sitede yeniden sayılmaz (blok bildirimi var, site bildirimi yok)" \
    "grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:23:1::/64\",.*\"lv\":\"b64\"' \"\$(EVF)\" && ! grep -q '\"cidr\":\"2001:db8:23::/56\"' \"\$(EVF)\""
# önek sunucunun adresini (taklit ip 2001:db8:ff::10) içermesin: 2001:db9::/32 (kendi adresini içeren önek v7bps'te)
v7mk v7bp 1
if kok_on; then
    ris6kur 20010db9000000000000000000000000 32 64500
    for x in 41 42 43; do v6s 2001:db9:$x::a; v6s 2001:db9:$x:100::a; done   # üç /48'de ikişer adres (ağ eşiği 4 dolmaz): duyurulan aralık 6 adres, 3 ağ
    quiet
fi
mcheck "IPv6 duyurulan aralık: ağ verisindeki /48'den geniş önekte (2001:db9::/32) üç ağdan altı adres → bildirim (lv pfx6, u 3); önek tek arama yardımcısından" \
    "grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db9::/32\",\"n\":6,.*\"lv\":\"pfx6\",\"path\":\"all\",\"u\":3}' \"\$(EVF)\" && mtext | grep -q '^2001:db9::/32 (IPv6 duyurulan aralık) -> 6 tekil ban (6 kalıcı, 0 geçici), 3 farklı IPv6 ağdan (/48)\$' && grep -q '\"type\":\"run\".*\"warnwid\":1,' \"\$(EVF)\" && run --lookup 2001:db9::/32 --json 2>/dev/null | grep -q '\"up6\":\[{\"lv\":\"pfx6\",\"u\":\"2001:db9::/32\",'"
# sunucunun kendi adresini içeren duyurulan aralık bildirilmez (1.19.16, H22; IPv4 level_warn ve IPv6 blok ile aynı söz): olay yok, deneme turu sebebi yazar
v7mk v7bps 1
if kok_on; then
    ris6kur 20010db8000000000000000000000000 32 64500
    for x in 41 42 43; do v6s 2001:db8:$x::a; v6s 2001:db8:$x:100::a; done
    run --dry-run > "$W/out/v7bps.dr" 2>&1; quiet
fi
mcheck "IPv6 duyurulan aralık sunucunun adresini içeriyorsa bildirilmez (olay yok), deneme turu sebebi aynı sözle yazar" \
    "! grep -q '\"lv\":\"pfx6\"' \"\$(EVF)\" && grep -q 'ATLANDI şüpheli IPv6 duyurulan aralık: 2001:db8::/32 sunucunun kendi adresini içeriyor (2001:db8:ff::10), bildirilmez' '$W/out/v7bps.dr'"
v7mk v7bp0 1
if kok_on; then for x in 41 42 43; do v6s 2001:db8:$x::a; v6s 2001:db8:$x:100::a; done; quiet; run --dry-run > "$W/out/v7bp0.txt" 2>&1; fi
mcheck "IPv6 duyurulan aralık: ağ verisinin IPv6 dizini yoksa seviye sayılmaz, günlüğe bir satır (sessiz turda tur özeti gibi düşer; deneme turu gösterir)" \
    "! grep -q '\"lv\":\"pfx6\"' \"\$(EVF)\" && [ \$(grep -c 'IPv6 duyurulan aralık sayılmadı' '$W/out/v7bp0.txt') = 1 ]"
v7mk v7bi 1
if kok_on; then
    run --action ignore 2001:db8:50::/48 30 --json > "$W/out/v7bi.1" 2>/dev/null; run --action ignore 2001:db8:51:1::a 0 --json > "$W/out/v7bi.2" 2>/dev/null
    run --action ignore 2001:db8:52::/8 30 --json > "$W/out/v7bi.3" 2>/dev/null
    for x in 1 2 3; do v6s 2001:db8:50:$x::a; done                       # susturulan /48'in içindeki site: bildirim yok
    printf '%s\n' "RULE6_B64_ALL_ACT=warn" >> "$R/app/config.env"; for x in a b c; do v6s 2001:db8:50:9::$x; done   # susturulan blok: Bildir de yok
    quiet; run --dry-run > "$W/out/v7bi.dr" 2>&1
    run --status --json > "$W/out/v7bi.st" 2>/dev/null; run --lookup 2001:db8:51:1::a --json > "$W/out/v7bi.lk" 2>/dev/null; run --lookup 2001:db8:51:1::a > "$W/out/v7bi.lt" 2>/dev/null
fi
mcheck "IPv6 susturma: önek ve adres ayrı dosyada (32 hane/bit bitiş kim başlangıç), olay manual_ignore (kind net6 / ip6, süresiz 9999-12-31); /16'dan geniş önek kod 2; IPv4 dosyasına girmez" \
    "grep -q '\"ok\":true' '$W/out/v7bi.1' && grep -q '\"ok\":true' '$W/out/v7bi.2' && grep -q '\"code\":2' '$W/out/v7bi.3' && grep -q '^20010db8005000000000000000000000/48 [0-9-]* root [0-9]*\$' '$R/var/lib/csf_autogroup/ignored6' && grep -q '^20010db800510001000000000000000a/128 9999-12-31 root ' '$R/var/lib/csf_autogroup/ignored6' && [ ! -s '$R/var/lib/csf_autogroup/ignored' ] && grep -q '\"type\":\"manual_ignore\",\"cidr\":\"2001:db8:50::/48\",\"by\":\"root\",\"until\":\"[0-9-]*\",\"kind\":\"net6\"' \"\$(EVF)\" && grep -q '\"type\":\"manual_ignore\",\"cidr\":\"2001:db8:51:1::a\",.*\"kind\":\"ip6\"' \"\$(EVF)\""
mcheck "IPv6 susturma: susturulan önekteki site ve blok bildirilmez (günlükte sebebiyle), Kontrol edilecekler'de yok; durum v6.ign, sorgu ign6 ve düz metin satırı" \
    "! grep -q '\"type\":\"warnpfx\"' \"\$(EVF)\" && grep -q 'ATLANDI şüpheli IPv6 site (/56): 2001:db8:50::/56 susturuldu' '$W/out/v7bi.dr' && grep -q 'ATLANDI şüpheli IPv6 blok (/64): 2001:db8:50:9::/64 susturuldu' '$W/out/v7bi.dr' && python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); g = d[\"v6\"][\"ign\"]; sys.exit(0 if len(g) == 2 and d[\"v6\"][\"rv\"] == [] and {x[\"k\"] for x in g} == {\"ip6\", \"net6\"} else 1)' '$W/out/v7bi.st' && grep -q '\"ign6\":{\"cidr\":\"2001:db8:51:1::a\",\"until\":\"9999-12-31\",\"by\":\"root\",\"since\":[0-9]*}}\$' '$W/out/v7bi.lk' && grep -q 'Susturuldu.*2001:db8:51:1::a' '$W/out/v7bi.lt'"
kok_on && { run --action unignore 2001:db8:50::/48 --json > "$W/out/v7bi.4" 2>/dev/null; run --action unignore 2001:db8:50::/48 --json > "$W/out/v7bi.5" 2>/dev/null; quiet; }
mcheck "IPv6 susturmayı bitir: satır silinir, olay manual_unignore; susturulmamış hedefte kod 1; sonraki turda bildirim gelir" \
    "grep -q '\"ok\":true' '$W/out/v7bi.4' && grep -q '\"code\":1' '$W/out/v7bi.5' && ! grep -q '^20010db80050' '$R/var/lib/csf_autogroup/ignored6' && grep -q '\"type\":\"manual_unignore\",\"cidr\":\"2001:db8:50::/48\",\"by\":\"root\",\"kind\":\"net6\"' \"\$(EVF)\" && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:50::/56\"' \"\$(EVF)\""
v7mk v7bib 1
if kok_on; then run --action ignore 2001:db8:53::/48 30 >/dev/null 2>&1; for x in a b c; do v6s 2001:db8:53:1::$x; done; quiet; fi
mcheck "IPv6 susturma blok banını durdurmaz (IPv4 blok kuralı: susturma yalnız bildirimi keser)" "grep -q '|2001:db8:53:1::/64||inout|' '$T'"
v7mk v7bg 1
if kok_on; then for x in 1 2 3; do v6s 2001:db8:20:$x::a; done; sed -i 's/^IPV6 = "1"/IPV6 = "0"/' "$R/etc/csf/csf.conf"; quiet; fi
mcheck "IPv6 kapı kapalıyken (CSF'te IPV6 = 0) üst seviyeler de çalışmaz" "! grep -q '\"type\":\"warnpfx\"' \"\$(EVF)\" && [ ! -e '$R/var/lib/csf_autogroup/v6.seen' ]"
v7mk v7bd 1
if kok_on; then for x in 1 2 3; do v6s 2001:db8:20:$x::a; done; run --dry-run > "$W/out/v7bd.txt" 2>&1; fi
mcheck "IPv6 üst seviye: deneme turu bildirimi gösterir, hiçbir şey yazmaz (olay, günde bir işareti)" \
    "grep -q 'ŞÜPHELİ IPv6 site (/56): 2001:db8:20::/56' '$W/out/v7bd.txt' && ! grep -q 'warnpfx' \"\$(EVF)\" 2>/dev/null && [ ! -e '$R/var/lib/csf_autogroup/v6.seen' ]"
v7mk v7bf 1
if kok_on; then for x in 1 2 3; do v6s 2001:db8:20:$x::a; done; quiet; echo '2001:db8:20::/56 # elle' >> "$D"; quiet; run --status --json > "$W/out/v7bf.st" 2>/dev/null; fi
mcheck "IPv6 site (/56): Kontrol satırı birim sonradan bütünüyle banlanınca düşer; banlı birim yeniden bildirilmez" \
    "[ \$(grep -c '\"type\":\"warnpfx\"' \"\$(EVF)\") = 1 ] && python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); sys.exit(0 if d[\"v6\"][\"rv\"] == [] else 1)' '$W/out/v7bf.st'"
# ── KİRALIK LİSTE / SAĞLAYICI KURALININ IPv6 İKİZİ (V8a, 1.19.14) ──────────────────────────────────────────────────────────────────────
# Aracın yazdığı .txt6 dosyalarından üyelik (v6_cl_cover): IPv6 adres / aralık kartı, düz metin sorgu, ip_info ve durum çıktısının sayıları.
# İki liste aynı adresi kapsar (oracle her şey, vultr web), sağlayıcı AS64777 hariç kuralıyla; taklit ipset 2001:db8:70::5'i kümede nomatch
# sayar (izinli / sunucunun adresi gibi): kapsama durum kaydında kalır, sorgunun covers'ına girmez (IPv4'ün cloud_has kuralı). Kapı kapalı
# (CSF IPV6=0) kökte aynı dosyalar kural sayılmaz. Gerçek CSF + gerçek trafik: scratchpad asn\v8a-gercek.sh
v8mk() {     # ad IPV6
    mkm "$1" 1; kok_on || return 0
    [ "$2" = 1 ] && echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    local C8="$R/var/lib/csf_autogroup/cloud"; mkdir -p "$C8"
    printf '151.70.1.0/24\n' > "$C8/oracle.txt"; printf '2001:db8:70::/48\n' > "$C8/oracle.txt6"
    printf '45.32.0.0/16\n' > "$C8/vultr.txt"; printf '2001:db8:70::/44\n' > "$C8/vultr.txt6"
    printf '198.18.0.0/16\n' > "$C8/as64777.txt"; printf '2001:db8:9000::/40\n' > "$C8/as64777.txt6"
    printf 'oracle vultr as64777\n' > "$C8/active"; printf '%s\n' "p oracle all - -" "p vultr svc 80,443 443" "p as64777 exc 22 -" > "$C8/ports"
    printf '%s\n' "oracle|1|$NOW||0|0|10|1" "vultr|1|$NOW||0|0|10|1" "as64777|1|$NOW||0|0|10|1" > "$C8/status"
    printf '%s\n' CLOUD_BAN=1 CLOUD_SOURCES=oracle,vultr 'CLOUD_MODES="oracle=all:: vultr=svc:web: as64777=exc:ssh:"' ASN_BAN=1 ASN_LIST=AS64777 >> "$R/app/config.env"
    mkdir -p "$R/bin"; printf '#!/bin/bash\ncase "$*" in "list -n ag_cloud"|"list -n ag6_cloud"|"test ag_cloud"*) exit 0 ;; "-q test ag6_cloud 2001:db8:70::5") exit 1 ;; "-q test ag6_cloud "*) exit 0 ;; esac\nexit 1\n' > "$R/bin/ipset"; chmod +x "$R/bin/ipset"
}
v8mk v8a 1
if kok_on; then
    run --lookup 2001:db8:70::1 --json > "$W/out/v8a.1" 2>/dev/null; run --lookup 2001:db8:71::1 --json > "$W/out/v8a.2" 2>/dev/null
    run --lookup 2001:db8:9000::1 --json > "$W/out/v8a.3" 2>/dev/null; run --lookup 2001:db8:70::5 --json > "$W/out/v8a.4" 2>/dev/null
    run --lookup 2001:db8:70::1 > "$W/out/v8a.t" 2>/dev/null; run --lookup 2001:db8:70::/48 --json > "$W/out/v8a.r" 2>/dev/null; run --lookup 2001:db8:70::/48 > "$W/out/v8a.rt" 2>/dev/null
    run --ip-info 2001:db8:70::1 > "$W/out/v8a.ii" 2>/dev/null; run --status --json > "$W/out/v8a.st" 2>/dev/null
fi
mcheck "IPv6 adresi iki kiralık listede: covers ikisi kendi kuralıyla, durum kaydında cl öğeleri, tam ban (her şey kipi önde)" \
    "grep -q '\"covers\":\[{\"kind\":\"cloud\",\"what\":\"oracle\",\"mode\":\"all\",\"tcp\":\"\",\"udp\":\"\"},{\"kind\":\"cloud\",\"what\":\"vultr\",\"mode\":\"svc\",\"tcp\":\"80,443\",\"udp\":\"443\"}\]' '$W/out/v8a.1' && grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"cl\",\"a\":\"oracle\",\"m\":\"all\",\"end\":0},{\"t\":\"cl\",\"a\":\"vultr\",\"m\":\"ports\",\"tcp\":\"80,443\",\"udp\":\"443\",\"end\":0}\]' '$W/out/v8a.1'"
mcheck "IPv6 birimleri (/64, /56, /48): birimi BÜTÜNÜYLE kapsayan listeler; yalnız geniş listedeki adres kısmi" \
    "python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); L = d[\"lvs\"]; f = lambda u: [k[\"a\"] for k in L[u][\"k\"]]; sys.exit(0 if f(\"2001:db8:70::/64\") == [\"oracle\", \"vultr\"] and f(\"2001:db8:70::/48\") == [\"oracle\", \"vultr\"] and L[\"2001:db8:70::/56\"][\"e\"] == \"ban\" else 1)' '$W/out/v8a.1' && grep -q '\"st\":{\"e\":\"part\",\"k\":\[{\"t\":\"cl\",\"a\":\"vultr\"' '$W/out/v8a.2'"
mcheck "IPv6 sağlayıcı kuralı (hariç kipi): covers ccport + exc, durum kaydında asn öğesi exc: önekli" \
    "grep -q '\"covers\":\[{\"kind\":\"ccport\",\"what\":\"AS64777\",\"tcp\":\"22\",\"udp\":\"\",\"exc\":1}\]' '$W/out/v8a.3' && grep -q '{\"t\":\"asn\",\"a\":\"AS64777\",\"m\":\"ports\",\"tcp\":\"exc:22\",\"udp\":\"exc:\",\"end\":0}' '$W/out/v8a.3'"
mcheck "kümede nomatch adres (izinli / sunucunun adresi): covers boş, kapsama durum kaydında" \
    "grep -q '\"covers\":\[\]' '$W/out/v8a.4' && grep -q '\"t\":\"cl\",\"a\":\"oracle\"' '$W/out/v8a.4'"
mcheck "düz metin sorgu ve aralık kartı: kiralık liste satırları IPv4 sorgusunun sözüyle; aralık kartı covers nesnenin sonunda" \
    "grep -q 'Oracle Cloud · her şey kapalı' '$W/out/v8a.t' && grep -q 'Vultr · kapalı: ' '$W/out/v8a.t' && grep -q '\"covers\":\[{\"kind\":\"cloud\",\"what\":\"oracle\".*}\]}\$' '$W/out/v8a.r' && grep -q '\"st\":{\"e\":\"ban\"' '$W/out/v8a.r' && grep -q 'Oracle Cloud' '$W/out/v8a.rt'"
mcheck "ip_info IPv6: kiralık liste kapatanı by'da (cloud_list, listenin adıyla), blocked" \
    "grep -q '\"blocked\":true' '$W/out/v8a.ii' && grep -q '{\"kind\":\"cloud_list\",\"entry\":\"oracle\",\"rule\":\"all\",\"until\":0,\"source\":\"plugin\",\"auto\":true,\"lists\":\[\"Oracle Cloud\"\]}' '$W/out/v8a.ii'"
mcheck "durum çıktısı: liste ve sağlayıcı nesnelerinin SONUNDA IPv6 sayısı (c6 / n6), kapı g6" \
    "python3 -c 'import sys, json; d = json.load(open(sys.argv[1]))[\"prov\"]; c = {s[\"n\"]: s for s in d[\"cloud\"][\"src\"]}; a = {s[\"a\"]: s for s in d[\"asn\"][\"sets\"]}; sys.exit(0 if c[\"oracle\"][\"c6\"] == 1 and list(c[\"oracle\"])[-3:] == [\"c6\", \"w6\", \"wm6\"] and d[\"cloud\"][\"g6\"] == 1 and list(d[\"cloud\"])[-1] == \"g6\" and a[\"AS64777\"][\"n6\"] == 1 and list(a[\"AS64777\"])[-1] == \"n6\" and [x for x in json.load(open(sys.argv[1]))[\"asn_banned\"] if x[\"asn\"] == \"64777\"][0][\"n6\"] == 1 else 1)' '$W/out/v8a.st'"
v8mk v8k 0
if kok_on; then run --lookup 2001:db8:70::1 --json > "$W/out/v8k.1" 2>/dev/null; run --status --json > "$W/out/v8k.st" 2>/dev/null; fi
mcheck "kapı kapalı (CSF IPV6=0): aynı IPv6 dosyaları kural sayılmaz (covers boş, durum kaydında liste yok), g6 0" \
    "grep -q '\"covers\":\[\]' '$W/out/v8k.1' && ! grep -q '\"t\":\"cl\"' '$W/out/v8k.1' && python3 -c 'import sys, json; sys.exit(0 if json.load(open(sys.argv[1]))[\"prov\"][\"cloud\"][\"g6\"] == 0 else 1)' '$W/out/v8k.st'"
# 1.19.20 (H36): aracın IPv6 arıza kaydı (cloud/.v6fail) varken kümeler dursa da IPv6 kuralı kurulu sayılmaz — ölçüldü (WSL, legacy arka uç,
# IPv6 mangle tablosu yok): araç ag6_cloud kümesini kurar, ip6tables kuralı kurulamaz; kart / ip_info adresi "kiralık liste kapatıyor"
# (blocked) gösteriyordu (scratchpad asn\h36-kart-11920.out). Eski motorla düşer
v8mk v8f 1
if kok_on; then printf '%s %s\n' "$NOW" "IPv6 kuralları yüklenemedi (ip6tables v1.8.10 (legacy): can't initialize ip6tables table \`mangle': Table does not exist (do you need to insmod?))" > "$R/var/lib/csf_autogroup/cloud/.v6fail"
    run --lookup 2001:db8:70::1 --json > "$W/out/v8f.1" 2>/dev/null; run --ip-info 2001:db8:70::1 > "$W/out/v8f.ii" 2>/dev/null; run --status --json > "$W/out/v8f.st" 2>/dev/null; fi
mcheck "IPv6 ikizi kurulamamışken (cloud/.v6fail) küme dursa da IPv6 adresi kiralık listede sayılmaz: covers boş, durum kaydında liste yok, ip_info blocked değil" \
    "grep -q '\"covers\":\[\]' '$W/out/v8f.1' && ! grep -q '\"t\":\"cl\"' '$W/out/v8f.1' && grep -q '\"blocked\":false' '$W/out/v8f.ii' && ! grep -q 'cloud_list' '$W/out/v8f.ii' && python3 -c 'import sys, json; sys.exit(0 if json.load(open(sys.argv[1]))[\"prov\"][\"cloud\"][\"g6\"] == 0 else 1)' '$W/out/v8f.st'"
# arıza bir yenilemede olduysa ve önceki kurulumun zinciri yerindeyse (araç cloud/.v6kept bırakır) kural kesmeyi sürdürür: adres yine listede
if kok_on; then : > "$R/var/lib/csf_autogroup/cloud/.v6kept"; run --lookup 2001:db8:70::1 --json > "$W/out/v8f.2" 2>/dev/null; run --ip-info 2001:db8:70::1 > "$W/out/v8f.i2" 2>/dev/null; run --status --json > "$W/out/v8f.s2" 2>/dev/null; fi
mcheck "IPv6 kuralı yenilenemedi ama önceki kural yerinde (cloud/.v6kept): IPv6 adresi kiralık listede sayılır, ip_info blocked" \
    "! grep -q '\"covers\":\[\]' '$W/out/v8f.2' && grep -q '\"blocked\":true' '$W/out/v8f.i2' && grep -q 'cloud_list' '$W/out/v8f.i2' && python3 -c 'import sys, json; sys.exit(0 if json.load(open(sys.argv[1]))[\"prov\"][\"cloud\"][\"g6\"] == 1 else 1)' '$W/out/v8f.s2'"
# OTOMATİK IPv6 KARARI KAPATAN LİSTEYE BAKAR (1.19.16, H11; IPv4'te cov_decide'ın geniş kapsama kuralı): kuralı "her şey" olan ya da banın servisini
# kapatan listenin içindeki adres hiçbir seviyede sayılmaz; servisi kapatmayan liste sayımı değiştirmez. oracle her şey (2001:db8:70::/48), vultr
# yalnız web (2001:db8:70::/44): 70:1 bloğunun SSH banları oracle'da (sayılmaz), 71:1'inki yalnız vultr'da (web kapalı, SSH açık → sayılır),
# 71:2'nin ModSecurity (web) banları vultr'da (sayılmaz). Kapı kapalı kökte (v8k) liste kural değildir — orada sayım değişmez
v6w() { printf '%s\n' "$1 # lfd: (mod_security) mod_security (id:1234) triggered by $1 (Unknown): 5 in the last 3600 secs - ${2:-$DT}" >> "$D"; }
v8mk v8h 1
if kok_on; then
    for x in a b c; do v6s 2001:db8:70:1::$x; v6s 2001:db8:71:1::$x; v6w 2001:db8:71:2::$x; done; quiet
    run --lookup 2001:db8:70:1::a --json > "$W/out/v8h.1" 2>/dev/null; run --lookup 2001:db8:71:2::a --json > "$W/out/v8h.2" 2>/dev/null
fi
mcheck "IPv6 karar kapatan listeye bakar: 'her şey' listesindeki ve banın servisini (web) kapatan listedeki adresler sayılmaz, servisi kapatmayan listede sayılır; kart aynı sayım" \
    "! grep -q -e '2001:db8:70:1::/64' -e '2001:db8:71:2::/64' '$T' '$D' && grep -q '|2001:db8:71:1::/64||inout|' '$T' && grep -q '\"b64\":{\"u\":\"2001:db8:70:1::/64\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":0,' '$W/out/v8h.1' && grep -q '\"b64\":{\"u\":\"2001:db8:71:2::/64\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":0,' '$W/out/v8h.2'"
# KONTROL EDİLECEKLER'İN IPv6 SATIRI BUGÜNKÜ SAYIMLA YENİDEN SINANIR (1.19.16, H15; IPv4'te lv_pick_cidr): şüpheli blok ve atlanan blok satırı,
# birim bugün eşiği tutmuyorsa (burada eşik yükseltildi) düşer
v7mk v7rv 1
if kok_on; then
    printf '%s\n' "RULE6_B64_ALL_ACT=warn" >> "$R/app/config.env"; for x in a b c; do v6s 2001:db8:5:1::$x; done; quiet
    run --status --json > "$W/out/v7rv.1" 2>/dev/null; printf '%s\n' "RULE6_B64_ALL_N=10" >> "$R/app/config.env"; run --status --json > "$W/out/v7rv.2" 2>/dev/null
fi
mcheck "Kontrol edilecekler IPv6 şüpheli blok satırı: eşik tutarken durur, eşik artık tutmayınca düşer (olay kayıtta kalır)" \
    "python3 -c 'import sys, json; f = lambda p: [x[\"cidr\"] for x in json.load(open(p))[\"v6\"][\"rv\"]]; sys.exit(0 if f(sys.argv[1]) == [\"2001:db8:5:1::/64\"] and f(sys.argv[2]) == [] else 1)' '$W/out/v7rv.1' '$W/out/v7rv.2' && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:5:1::/64\"' \"\$(EVF)\""
v7mk v7rk 1
if kok_on; then
    for x in a b c; do v6s 2001:db8:8:1::$x; done; echo '2001:db8:8:1::99 # lfd yoksayar' >> "$R/etc/csf/csf.ignore"; quiet
    run --status --json > "$W/out/v7rk.1" 2>/dev/null; printf '%s\n' "RULE6_B64_ALL_N=10" >> "$R/app/config.env"; run --status --json > "$W/out/v7rk.2" 2>/dev/null
fi
mcheck "Kontrol edilecekler IPv6 atlanan blok satırı: eşik tutarken durur, eşik artık tutmayınca düşer" \
    "python3 -c 'import sys, json; f = lambda p: [(x[\"type\"], x[\"cidr\"]) for x in json.load(open(p))[\"v6\"][\"rv\"]]; sys.exit(0 if f(sys.argv[1]) == [(\"skip_wl\", \"2001:db8:8:1::/64\")] and f(sys.argv[2]) == [] else 1)' '$W/out/v7rk.1' '$W/out/v7rk.2'"
# IPv6 ÜST SEVİYELERDE BAN (V7c, 1.19.17; H17): site / ağ / duyurulan aralık IPv4 üst seviyeleriyle aynı alanlarla (ACT, BAN, DUR, WATCH, REP,
# DND) ve bloğun kararıyla (tek değerlendirici v6_unit). Varsayılan ACT warn = 1.19.13 davranışı (yukarıdaki v7b* kökleri). Ban komutu
# 1.19.9'da gerçek CSF'te ölçülen yol (csf -d / -td <önek>); olay türleri aynı (temp24 / add24 / promote / warnpfx / skip_wl, lv s56 / n48 /
# pfx6, "u" sonda). Gerçek CSF + gerçek trafik: scratchpad asn\v17-gercek.sh
v7mk v7cs 1
if kok_on; then
    printf '%s\n' "RULE6_S56_ALL_ACT=ban" >> "$R/app/config.env"
    for x in 1 2 3; do v6s 2001:db8:20:$x::a; done; quiet
    run --lookup 2001:db8:20:1::a --json > "$W/out/v7cs.lk" 2>/dev/null; run --status --json > "$W/out/v7cs.st" 2>/dev/null
fi
mcheck "IPv6 site (/56) ban kipinde: üç bloktan üç adres → site geçici banlanır (iki yönlü, Auto-grouped yorumu alt birimle), olay temp24 lv s56 (u sonda), izleme watch6'da" \
    "grep -q '|2001:db8:20::/56||inout|[0-9]*|Auto-grouped temp /56: 3 tekil ban (3 kalıcı, 0 geçici), 3 farklı IPv6 bloktan (/64) (' '$T' && grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db8:20::/56\",\"n\":3,\"lv\":\"s56\",\"path\":\"all\",\"perm\":3,\"temp\":0,\"ttl\":[0-9]*,\"total\":3,\"ips\":\[.*\],\"u\":3}' \"\$(EVF)\" && grep -q '^20010db8002000000000000000000000/56 [0-9]* 180\$' '$R/var/lib/csf_autogroup/watch6' && ! grep -q '\"type\":\"warnpfx\"' \"\$(EVF)\""
mcheck "IPv6 site ban: bildirim geçici ban bölümünde (birim adı, sayım sözü alt birimle, izleme); tur kaydında rng_temp" \
    "mtext | grep -q '^2001:db8:20::/56 (IPv6 site (/56)) -> 3 tekil ban (3 kalıcı, 0 geçici), 3 farklı IPv6 bloktan (/64): geçici ban: .*; 180 gün izlenir' && mtext | grep -q '^   - 2001:db8:20:1::a  *-  SSH' && grep -q '\"type\":\"run\".*\"rng_temp\":1' \"\$(EVF)\""
mcheck "IPv6 site ban: İzlenenler (v6.watch) satırı site seviyesinin kuralıyla; kartın site satırı sonucu turla aynı (r 2) ve izlemeyi taşır" \
    "python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); w = [x for x in d[\"v6\"][\"watch\"] if x[\"cidr\"] == \"2001:db8:20::/56\"]; sys.exit(0 if w and w[0][\"lv\"] == \"s56\" and w[0][\"auto\"] is True and w[0][\"rep\"] == 0 and w[0][\"k\"] == 1 and w[0][\"w\"] == 180 else 1)' '$W/out/v7cs.st' && grep -q '{\"lv\":\"s56\",\"u\":\"2001:db8:20::/56\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":3,\"t\":3,\"r\":2,\"u\":3,\"su\":2}\],\"win\":7,\"watch\":{\"since\":[0-9]*,\"days_left\":179,\"w\":180,\"lv\":\"s56\",\"path\":\"all\",\"rep\":0,\"dnd\":false,\"auto\":true,\"k\":1}}' '$W/out/v7cs.lk'"
kok_on && quiet
mcheck "IPv6 site ban: geçici ban sürerken birim yeniden banlanmaz (tek olay)" "[ \$(grep -c '\"type\":\"temp24\",\"cidr\":\"2001:db8:20::/56\"' \"\$(EVF)\") = 1 ]"
v7mk v7cr 1
if kok_on; then
    printf '%s\n' "RULE6_S56_ALL_ACT=ban" "RULE6_S56_ALL_REP=2" >> "$R/app/config.env"
    for x in 1 2 3; do v6s 2001:db8:20:$x::a; done; quiet; : > "$T"; quiet
    # yeni adresin ban anı son karardan SONRA olmalı: DTF koşunun başında sabitlenir (tam koşuda bu kök yarım saat sonra çalışır, DTF geçmişte kalır)
    cp "$R/autogroup.log" "$W/out/v7cr.log1"; v6s 2001:db8:20:4::a "$(LC_ALL=C date -d '+2 min' '+%a %b %d %H:%M:%S %Y')"; quiet
fi
mcheck "IPv6 site: geçici ban kalkınca son karardan beri yeni adres yoksa yeniden banlanmaz (günlükte sebebiyle)" \
    "grep -q 'ATLANDI aralık banı: 2001:db8:20::/56 son karardan beri yeni tekil ban yok' '$W/out/v7cr.log1'"
mcheck "IPv6 site: izlenirken yeni adresle ikinci geçici ban → kalıcıya alınır (REP 2; DND kapalı: işaret yok), olay promote rk 2 lv s56, izleme biter" \
    "grep -q '^2001:db8:20::/56 # Auto-grouped from temp /56: 4 tekil ban (4 kalıcı, 0 geçici), 4 farklı IPv6 bloktan (/64), izlemede 2. geçici ban - kalıcı ban' '$D' && ! grep -q '^2001:db8:20::/56 .*do not delete' '$D' && ! grep -q '2001:db8:20::/56' '$T' && grep -q '\"type\":\"promote\",\"cidr\":\"2001:db8:20::/56\",\"n\":4,\"lv\":\"s56\",\"path\":\"all\",\"perm\":4,\"temp\":0,\"rk\":2,\"dnd\":false,.*\"u\":4}' \"\$(EVF)\" && ! grep -q '^20010db80020' '$R/var/lib/csf_autogroup/watch6'"
v7mk v7cp 1
if kok_on; then
    printf '%s\n' "RULE6_N48_ALL_ACT=ban" "RULE6_N48_ALL_BAN=perm" "RULE6_N48_ALL_DND=1" >> "$R/app/config.env"
    for x in 0 1 2 3; do v6s 2001:db8:31:${x}00::a; done; quiet
fi
mcheck "IPv6 ağ (/48) kalıcı ban kipinde: doğrudan csf.deny (do not delete), olay add24 lv n48 dnd (u sonda), izleme yok; bildirim kalıcı ban bölümünde" \
    "grep -q '^2001:db8:31::/48 # Auto-grouped /48: 4 tekil ban (4 kalıcı, 0 geçici), 4 farklı IPv6 siteden (/56) - kalıcı ban - do not delete' '$D' && grep -q '\"type\":\"add24\",\"cidr\":\"2001:db8:31::/48\",\"n\":4,\"lv\":\"n48\",\"path\":\"all\",\"perm\":4,\"temp\":0,\"dnd\":true,.*\"u\":4}' \"\$(EVF)\" && ! grep -q '/48' '$R/var/lib/csf_autogroup/watch6' 2>/dev/null && mtext | grep -q '^2001:db8:31::/48 (IPv6 ağ (/48)) -> 4 tekil ban (4 kalıcı, 0 geçici), 4 farklı IPv6 siteden (/56): kalıcı ban \[do not delete\]'"
v7mk v7cw 1
if kok_on; then
    printf '%s\n' "RULE6_S56_ALL_ACT=ban" >> "$R/app/config.env"
    for x in 1 2 3; do v6s 2001:db8:40:$x::a; done; echo '2001:db8:40:9::99 # lfd yoksayar' >> "$R/etc/csf/csf.ignore"   # yalnız csf.ignore: ban keser
    for x in 1 2 3; do v6s 2001:db8:41:$x::a; done; echo '2001:db8:41:9::99 # ofis' >> "$A"                              # düz izin: ban geçer
    for x in 1 2 3; do v6s 2001:db8:ff:$x::a; done                                                                        # sunucunun adresinin sitesi
    quiet; run --status --json > "$W/out/v7cw.st" 2>/dev/null; run --lookup 2001:db8:ff:1::a --json > "$W/out/v7cw.lk" 2>/dev/null
fi
mcheck "IPv6 site ban: yalnız csf.ignore olan site banlanmaz, atlandı (skip_wl lv s56); düz izinli site banlanır (wlp); Kontrol'de atlanan site satırı" \
    "! grep -q '2001:db8:40::/56' '$T' '$D' && grep -q '\"type\":\"skip_wl\",\"cidr\":\"2001:db8:40::/56\",\"n\":3,\"wl\":\"csf.ignore: 2001:db8:40:9::99[^\"]*\",\"kind\":\"temp\",.*\"lv\":\"s56\",\"path\":\"all\",\"u\":3}' \"\$(EVF)\" && grep -q '|2001:db8:41::/56||inout|' '$T' && grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db8:41::/56\",.*\"wlp\":\"csf.allow: 2001:db8:41:9::99 (ofis)\"' \"\$(EVF)\" && python3 -c 'import sys, json; r = json.load(open(sys.argv[1]))[\"v6\"][\"rv\"]; sys.exit(0 if (\"skip_wl\", \"2001:db8:40::/56\") in [(x[\"type\"], x[\"cidr\"]) for x in r] else 1)' '$W/out/v7cw.st'"
mcheck "IPv6 site ban kipinde: sunucunun adresini içeren site banlanmaz, atlandı (skip_wl lv s56, sebep sunucu IP'si; IPv4 range_auto ve IPv6 blok gibi); kartın site satırı self taşır (H25)" \
    "! grep -q '2001:db8:ff::/56' '$T' '$D' && grep -q '\"type\":\"skip_wl\",\"cidr\":\"2001:db8:ff::/56\",\"n\":3,\"wl\":\"sunucu IP.si: 2001:db8:ff::10\",\"kind\":\"temp\",.*\"lv\":\"s56\",\"path\":\"all\",\"u\":3,\"self\":\"2001:db8:ff::10\"}' \"\$(EVF)\" && mtext | grep -q '2001:db8:ff::/56 (IPv6 site (/56)) -> 3 tekil ban, banlanmadı: sunucunun kendi adresini içeriyor (2001:db8:ff::10)' && ! grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:ff::/56\"' \"\$(EVF)\" && grep -q '{\"lv\":\"s56\",\"u\":\"2001:db8:ff::/56\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":3,\"t\":3,\"r\":2,\"u\":3,\"su\":2,\"hit\":1,\"self\":1}\]' '$W/out/v7cw.lk'"
kok_on && quiet
mcheck "IPv6 site ban kipinde: sunucunun adresini içeren sitenin atlandı kaydı aynı gün yinelenmez (WLSKIP işareti, günlükte sebebiyle)" \
    "[ \$(grep -c '\"type\":\"skip_wl\",\"cidr\":\"2001:db8:ff::/56\"' \"\$(EVF)\") = 1 ] && grep -q 'ATLANDI 2001:db8:ff::/56: sunucunun kendi adresini içeriyor (2001:db8:ff::10), bugün zaten bildirildi' '$R/autogroup.log'"
v7mk v7cx 1
if kok_on; then
    ris6kur 20010db9000000000000000000000000 32 64500; printf '%s\n' "RULE6_PFX_ALL_ACT=ban" >> "$R/app/config.env"
    for x in 41 42 43; do v6s 2001:db9:$x::a; v6s 2001:db9:$x:100::a; done; quiet
fi
mcheck "IPv6 duyurulan aralık /32, ban seçili ama en geniş boyut /40: banlanmaz, bildirilir; olay ve bildirim sebebi söyler (nb wide, nbw /40)" \
    "! grep -q '2001:db9::/32' '$T' '$D' && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db9::/32\",\"n\":6,.*\"lv\":\"pfx6\",\"path\":\"all\",\"u\":3,\"nb\":\"wide\",\"nbw\":\"/40\"}' \"\$(EVF)\" && mtext | grep -q 'Otomatik ban konmadı: aralık otomatik ban için en geniş boyuttan (/40) geniş; yalnız bildirilir'"
v7mk v7cx2 1
if kok_on; then
    ris6kur 20010db9000000000000000000000000 32 64500; printf '%s\n' "RULE6_PFX_ALL_ACT=ban" "RULE6_PFX_WIDEST=32" >> "$R/app/config.env"
    for x in 41 42 43; do v6s 2001:db9:$x::a; v6s 2001:db9:$x:100::a; done; quiet
fi
mcheck "IPv6 duyurulan aralık /32, en geniş boyut /32: aralık geçici banlanır (temp24 lv pfx6, u 3), bildirim yok" \
    "grep -q '|2001:db9::/32||inout|[0-9]*|Auto-grouped temp /32: 6 tekil ban (6 kalıcı, 0 geçici), 3 farklı IPv6 ağdan (/48) (' '$T' && grep -q '\"type\":\"temp24\",\"cidr\":\"2001:db9::/32\",.*\"lv\":\"pfx6\",.*\"u\":3}' \"\$(EVF)\" && ! grep -q '\"type\":\"warnpfx\"' \"\$(EVF)\""
# csf komutu başarısız (1.19.17): IPv6 birimi banlanamazsa bildirime düşer, sebebi söyler (IPv4 RA_NOBAN=fail, M_NB_FAIL; günde bir).
# Taklit csf IPv6 aralığına satır yazmaz (gerçek CSF'te "csf -d" başarısızken de 0 döner: motor dosyadan doğrular)
v7mk v7cn 1
if kok_on; then
    printf '#!/bin/bash\ncase "$1:$2" in -d:*:*/*|-td:*:*/*) echo "csf: failed (stub)"; exit 0 ;; esac\nexec "%s" "$@"\n' "$W/bin/csf" > "$R/csfx"; chmod +x "$R/csfx"
    printf '%s\n' "CSF_BIN=$R/csfx" "RULE6_S56_ALL_ACT=ban" >> "$R/app/config.env"
    for x in a b c; do v6s 2001:db8:5:1::$x; done                   # blok (/64): varsayılan geçici ban
    for x in 1 2 3; do v6s 2001:db8:50:$x::a; done                  # site (/56): ban kipinde, her blokta bir adres
    quiet; quiet
fi
mcheck "IPv6 csf komutu başarısız: blok ve site banlanamaz, bildirilir (warnpfx nb fail; lv b64 / s56), günde bir; izlemeye alınmaz; e-posta sebebi söyler" \
    "! grep -q -e '2001:db8:5:1::/64' -e '2001:db8:50::/56' '$T' '$D' && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:5:1::/64\",.*\"lv\":\"b64\",\"path\":\"all\",\"nb\":\"fail\"}' \"\$(EVF)\" && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:50::/56\",.*\"lv\":\"s56\",\"path\":\"all\",\"u\":3,\"nb\":\"fail\"}' \"\$(EVF)\" && [ \$(grep -c '\"type\":\"warnpfx\"' \"\$(EVF)\") = 2 ] && ! grep -q -e '^20010db8000500010' -e '^20010db80050' '$R/var/lib/csf_autogroup/watch6' 2>/dev/null && [ \$(allm | grep -c 'Otomatik ban konmadı: csf komutu başarısız oldu') = 2 ] && grep -q 'HATA: 2001:db8:50::/56 banlanamadı (csf); bildirildi' '$R/autogroup.log'"
v7mk v7cf 1
if kok_on; then
    printf '%s\n' "RULE6_S56_ALL_ACT=ban" >> "$R/app/config.env"; for x in 1 2 3; do v6s 2001:db8:20:$x::a; done; quiet
    run --action rewatch 2001:db8:20::/56 --json > "$W/out/v7cf.1" 2>/dev/null; run --action forget 2001:db8:20::/56 --json > "$W/out/v7cf.2" 2>/dev/null
    run --action rewatch 2001:db8:20::/56 --json > "$W/out/v7cf.3" 2>/dev/null; run --action forget 2001:db8:20::/60 --json > "$W/out/v7cf.4" 2>/dev/null
fi
mcheck "IPv6 site: İzlemeyi yeniden başlat (olay manual_rewatch kind net6) ve İzlemeden çıkar (watch6 satırı silinir); izlenmeyen kod 1, birim olmayan genişlik kod 2; geçici ban yerinde" \
    "grep -q '\"ok\":true' '$W/out/v7cf.1' && grep -q '\"type\":\"manual_rewatch\",\"cidr\":\"2001:db8:20::/56\",\"by\":\"root\",\"kind\":\"net6\"' \"\$(EVF)\" && grep -q '\"ok\":true' '$W/out/v7cf.2' && ! grep -q '^20010db80020' '$R/var/lib/csf_autogroup/watch6' && grep -q '\"type\":\"manual_forget\",\"cidr\":\"2001:db8:20::/56\"' \"\$(EVF)\" && grep -q '\"code\":1' '$W/out/v7cf.3' && grep -q '\"code\":2' '$W/out/v7cf.4' && grep -q '|2001:db8:20::/56||inout|' '$T'"
# IPv4 KARTI (H25, 1.19.17): sunucunun adresini içeren birimin kural sayımı satırı "self" taşır (tur o birimi bildirmez, banlamaz: self_overlap)
mkm h25 1; kok_on && { for x in 1 2 3; do single 203.0.113.$x sshd "$DT"; single 198.51.100.$x sshd "$DT"; done; echo "RULE_B24_PERM_ACT=warn" >> "$R/app/config.env"; quiet
    run --lookup 203.0.113.1 --json > "$W/out/h25.1" 2>/dev/null; run --lookup 198.51.100.1 --json > "$W/out/h25.2" 2>/dev/null; }
mcheck "IPv4 kartı: sunucunun adresini içeren blokta kural sayımı satırı self taşır (bildirilmez / banlanmaz), öteki blokta taşımaz" \
    "python3 -c 'import sys, json; a = json.load(open(sys.argv[1]))[\"blk\"][\"pp\"]; b = json.load(open(sys.argv[2]))[\"blk\"][\"pp\"]; sys.exit(0 if a and all(x.get(\"self\") == 1 for x in a) and b and not any(\"self\" in x for x in b) else 1)' '$W/out/h25.1' '$W/out/h25.2'"
# CSF ARTIĞI IPv6 KURALI (H16, 1.19.17): ip6tables DENYIN / DENYOUT'ta csf.deny / csf.tempban'da karşılığı olmayan adres / önek. Taklit
# ip6tables gerçek CSF'in yazdığı satırları basar (biçim asn\v16-olc-11917.sh ile WSL CSF 16.33'te ölçüldü). Eklenti yalnız GÖSTERİR: kuralı
# silmez. Kapı kapalıyken (CSF IPV6 = 0; asıl o durumda oluşur) de okunur. Gerçek CSF + gerçek trafik: scratchpad asn\v17-gercek.sh
v6smk() {    # ad IPV6(0|1) → taklit ip6tables kökün ip6s dosyasını basar
    mkm "$1" 1; kok_on || return 0
    echo "IPV6 = \"$2\"" >> "$R/etc/csf/csf.conf"
    mkdir -p "$R/bin"; printf '#!/bin/bash\ncase " $* " in *" -S "*) cat "%s" 2>/dev/null; exit 0 ;; esac\nexit 1\n' "$R/ip6s" > "$R/bin/ip6tables"; chmod +x "$R/bin/ip6tables"
}
v6smk v6sa 0
if kok_on; then
    # gerçek biçim (ölçüldü): CSF'in kendi küme satırı, IPV6=0 iken konup csf -ra'dan sonra kalan tek adres (iki yönlü) ve aralık (gelen), csf.deny'de
    # satırı olan aralık (artık değil)
    printf '%s\n' '-N DENYIN' '-A DENYIN -m set --match-set chain_6_DENY src -j DROP' '-A DENYIN -s 2001:db8:af::7/128 ! -i lo -j DROP' \
        '-A DENYIN -s 2001:db8:af:1::/64 ! -i lo -j DROP' '-A DENYIN -s 2001:db8:af:2::/64 ! -i lo -j DROP' '-N DENYOUT' \
        '-A DENYOUT -m set --match-set chain_6_DENY dst -j LOGDROPOUT' '-A DENYOUT -d 2001:db8:af::7/128 ! -o lo -j LOGDROPOUT' > "$R/ip6s"
    printf '%s\n' '2001:db8:af:2::/64 # elle - do not delete' >> "$D"         # csf.deny'de karşılığı olan kural artık değil
    quiet; run --lookup 2001:db8:af::7 --json > "$W/out/v6sa.lk" 2>/dev/null; run --lookup 2001:db8:af:1::/64 --json > "$W/out/v6sa.rg" 2>/dev/null
    run --ip-info 2001:db8:af::7 > "$W/out/v6sa.ii" 2>/dev/null; run --status --json > "$W/out/v6sa.st" 2>/dev/null; run --lookup 2001:db8:af::7 > "$W/out/v6sa.lt" 2>/dev/null
    cp "$R/ip6s" "$W/out/v6sa.ip6s"
fi
mcheck "CSF artığı IPv6 kuralı: listede karşılığı olmayan adres ve önek dosyada (zincirleriyle), karşılığı olan kural yok; kapı kapalıyken de" \
    "grep -q '^20010db800af00000000000000000007/128	DENYIN,DENYOUT	' '$R/var/lib/csf_autogroup/v6stray' && grep -q '^20010db800af00010000000000000000/64	DENYIN	' '$R/var/lib/csf_autogroup/v6stray' && ! grep -q '20010db800af0002' '$R/var/lib/csf_autogroup/v6stray'"
mcheck "CSF artığı kural: sağlık kaydı (health_fail V6Stray, uyarı), e-posta gövdesinde adresler ve temizleyen komut; eklenti kurala dokunmaz" \
    "grep -q '\"type\":\"health_fail\",\"k\":\"V6Stray\",\"s\":\"warn\"' \"\$(EVF)\" && hmt | grep -q 'ip6tables -D DENYIN ' && hmt | grep -q '2001:db8:af::7 (DENYIN,DENYOUT)' && cmp -s '$R/ip6s' '$W/out/v6sa.ip6s'"
mcheck "CSF artığı kural: adres kartı durumu ban (stray), stray alanı komutla (nesnenin sonunda); aralık kartı kapsayanı ban sayar; düz metin satırı; ip_info gaps v6_stray; durum v6.stray sonda" \
    "grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"stray\",\"a\":\"2001:db8:af::7\",\"m\":\"all\",\"end\":0}\]' '$W/out/v6sa.lk' && grep -q '\"stray\":\[{\"a\":\"2001:db8:af::7\",\"ch\":\"DENYIN,DENYOUT\",\"cmd\":\"ip6tables -D DENYIN .*; ip6tables -D DENYOUT .*\"}\]}\$' '$W/out/v6sa.lk' && grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"stray\",\"a\":\"2001:db8:af:1::/64\"' '$W/out/v6sa.rg' && grep -q 'CSF artığı kural' '$W/out/v6sa.lt' && grep -q '\"v6_stray\"' '$W/out/v6sa.ii' && python3 -c 'import sys, json; v = json.load(open(sys.argv[1]))[\"v6\"]; sys.exit(0 if list(v)[-1] == \"stray\" and len(v[\"stray\"]) == 2 else 1)' '$W/out/v6sa.st'"
kok_on && { printf '%s\n' '-N DENYIN' '-N DENYOUT' > "$R/ip6s"; quiet; }
mcheck "CSF artığı kural kalkınca: dosya silinir, sağlık kaydı düzeldi (health_ok V6Stray)" \
    "[ ! -e '$R/var/lib/csf_autogroup/v6stray' ] && grep -q '\"type\":\"health_ok\",\"k\":\"V6Stray\"' \"\$(EVF)\""
# tek okumada görülen kural artık sayılmaz (1.19.17): CSF banı yazarken (kural konmuş, satır henüz yok) okunan an. Taklit ip6tables ilk
# çağrıda kuralı basar, sonra basmaz; aday çıkınca ikinci okuma yapılır, yalnız iki okumada da artık olan kalır
v6smk v6sc 0
if kok_on; then
    printf '%s\n' '-N DENYIN' '-A DENYIN -s 2001:db8:af::8/128 ! -i lo -j DROP' '-N DENYOUT' > "$R/ip6s1"; printf '%s\n' '-N DENYIN' '-N DENYOUT' > "$R/ip6s"
    printf '#!/bin/bash\ncase "$*" in "-w -S") n=$(cat "%s/ip6n" 2>/dev/null || echo 0); echo $((n + 1)) > "%s/ip6n"\n  if [ "$n" = 0 ]; then cat "%s/ip6s1"; else cat "%s/ip6s"; fi; exit 0 ;; *" -S"*) cat "%s/ip6s"; exit 0 ;; esac\nexit 1\n' "$R" "$R" "$R" "$R" "$R" > "$R/bin/ip6tables"
    quiet
fi
mcheck "CSF artığı kural: tek okumada görülüp ikincide olmayan kural artık sayılmaz (dosya ve olay yok); ikinci okuma yapıldı" \
    "[ ! -e '$R/var/lib/csf_autogroup/v6stray' ] && ! grep -q 'V6Stray' \"\$(EVF)\" && [ \"\$(cat '$R/ip6n')\" = 2 ]"
# csf.deny'nin Include ettiği dosyadaki IPv6 satırı listede sayılır: ÖLÇÜLDÜ (asn\v17-inc-olc.sh) LF_IPSET = "0" iken CSF onları ayrı
# DENYIN / DENYOUT kuralı yapar (biçim ölçülenle aynı); GLOBAL_DENY'nin GDENYIN zinciri okunmaz
v6smk v6sd 0
if kok_on; then
    printf '%s\n' "Include $R/etc/csf/inc.deny" >> "$D"
    printf '%s\n' '2001:db8:ae:1:9::5 # include tek' 'tcp|in|d=22|s=2001:db8:ae:3::/64 # include gelişmiş' "Include $R/etc/csf/inc2.deny" > "$R/etc/csf/inc.deny"
    printf '%s\n' '2001:db8:ae:2::/64 # iç içe include' > "$R/etc/csf/inc2.deny"
    printf '%s\n' '-N DENYIN' '-A DENYIN -s 2001:db8:ae:1:9::5/128 ! -i lo -j DROP' '-A DENYIN -s 2001:db8:ae:2::/64 ! -i lo -j DROP' \
        '-A DENYIN -s 2001:db8:ae:3::/64 -p tcp -m tcp --dport 22 -j DROP' '-A DENYIN -s 2001:db8:ae:4::/64 ! -i lo -j DROP' '-N DENYOUT' \
        '-A DENYOUT -d 2001:db8:ae:1:9::5/128 ! -o lo -j LOGDROPOUT' '-N GDENYIN' '-A GDENYIN -s 2001:db8:ae:5::/64 ! -i lo -j DROP' > "$R/ip6s"
    quiet
fi
mcheck "CSF artığı kural: csf.deny'nin Include ettiği dosyalardaki (iç içe, gelişmiş satır dahil) IPv6 banı artık değil; karşılıksız kural artık; GDENYIN okunmaz" \
    "[ \"\$(cut -f1 '$R/var/lib/csf_autogroup/v6stray' 2>/dev/null | tr '\n' ' ')\" = '20010db800ae00040000000000000000/64 ' ]"
# ip6tables yoksa (ikili yok) okuma yok, kayıt yok; artık kural olmayan sunucuda dosya ve olay yok
mkm v6sb 1; kok_on && quiet
mcheck "ip6tables ikilisi yokken artık kural okunmaz (dosya ve olay yok)" "[ ! -e '$R/var/lib/csf_autogroup/v6stray' ] && ! grep -q 'V6Stray' \"\$(EVF)\""
# ── 1.19.18 ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# H28: csf.deny'nin Include ettiği dosyadaki IPv6 banları (CSF onları banlar: ölçüldü, LF_IPSET = 1 chain_6_DENY, 0 ayrı kural) IPv6
# satırlarının tek okuyucusunda (v6_scan; yürüyüş v6_deny_inc). Kart, aralık kartı, durum çıktısının v6 satırları ve ip_info gösterir;
# kaynağı satırda (src / inc / file). Eklenti o dosyayı düzenlemez: Banı kaldır ve yeniden Banla reddedilir, dosya değişmez. Eski motorla düşer
v6smk v6inc 1
if kok_on; then
    printf '%s\n' "Include $R/etc/csf/inc6.deny" >> "$D"
    printf '%s\n' '2001:db8:e1::5 # include tek - Sun Dec 20 18:13:09 2026' '2001:db8:e2::/64 # include onek' 'tcp|in|d=22|s=2001:db8:e3::7 # include gelismis' > "$R/etc/csf/inc6.deny"
    printf '%s\n' '-N DENYIN' '-A DENYIN -s 2001:db8:e1::5/128 ! -i lo -j DROP' '-A DENYIN -s 2001:db8:e2::/64 ! -i lo -j DROP' '-A DENYIN -s 2001:db8:e3::7/128 -p tcp -m tcp --dport 22 -j DROP' '-N DENYOUT' > "$R/ip6s"
    cp "$R/etc/csf/inc6.deny" "$W/out/v6inc.inc0"; cp "$D" "$W/out/v6inc.deny0"
    quiet
    run --lookup 2001:db8:e1::5 --json > "$W/out/v6inc.lk" 2>/dev/null; run --lookup 2001:db8:e2::/64 --json > "$W/out/v6inc.rg" 2>/dev/null
    run --lookup 2001:db8:e2::9 --json > "$W/out/v6inc.lk2" 2>/dev/null; run --ip-info 2001:db8:e1::5 > "$W/out/v6inc.ii" 2>/dev/null
    run --status --json > "$W/out/v6inc.st" 2>/dev/null; run --lookup 2001:db8:e1::5 > "$W/out/v6inc.lt" 2>/dev/null
    run --action unban 2001:db8:e1::5 --json > "$W/out/v6inc.ub1" 2>/dev/null; run --action unban 2001:db8:e2::/64 --json > "$W/out/v6inc.ub2" 2>/dev/null
    run --action ban1 2001:db8:e1::5 --json > "$W/out/v6inc.b1" 2>/dev/null; run --action banpfx 2001:db8:e2::/64 --json > "$W/out/v6inc.b2" 2>/dev/null
fi
mcheck "IPv6 Include (H28): adres kartı durumu ban, öğede inc (dosyanın yolu, nesnenin sonunda), ham satır dosyanın adıyla; düz metin sorgu satırı" \
    "grep -q '\"st\":{\"e\":\"ban\",\"k\":\[{\"t\":\"ip\",\"a\":\"2001:db8:e1::5\",\"m\":\"all\",\"end\":0,\"inc\":\"$R/etc/csf/inc6.deny\"}\]' '$W/out/v6inc.lk' && grep -q '\"deny\":\"$R/etc/csf/inc6.deny: 2001:db8:e1::5 # include tek' '$W/out/v6inc.lk' && grep -q 'inc6.deny: 2001:db8:e1::5 # include tek' '$W/out/v6inc.lt'"
mcheck "IPv6 Include (H28): aralık kartında kendi satırı (src dosyanın yolu), içindeki adresin /64 birimi Include'daki banla tam banlı; durum çıktısının v6 satırlarında da" \
    "python3 -c 'import sys, json; r = json.load(open(sys.argv[1])); a = json.load(open(sys.argv[2])); s = json.load(open(sys.argv[3]))[\"v6\"][\"rows\"]; f = sys.argv[4]; sys.exit(0 if r[\"st\"][\"e\"] == \"ban\" and [x[\"src\"] for x in r[\"own\"]] == [f] and a[\"lvs\"][\"2001:db8:e2::/64\"][\"e\"] == \"ban\" and any(x[\"a\"] == \"2001:db8:e2::/64\" and x[\"t\"] == \"cidr\" and x[\"src\"] == f for x in s) and any(x[\"a\"] == \"2001:db8:e3::7\" and x[\"t\"] == \"port\" and x[\"src\"] == f for x in s) else 1)' '$W/out/v6inc.rg' '$W/out/v6inc.lk2' '$W/out/v6inc.st' '$R/etc/csf/inc6.deny'"
mcheck "IPv6 Include (H28): ip_info satırı deny_ip, kaynağı file (satırın sonunda); IPv6'da deny_include boşluğu yok (okunuyor); Include'daki kural artık sayılmaz" \
    "grep -q '\"by\":\[{\"kind\":\"deny_ip\",\"entry\":\"2001:db8:e1::5\",\"rule\":\"all\",\"until\":0,\"source\":\"other\",\"auto\":false,\"comment\":\"include tek - Sun Dec 20 18:13:09 2026\",\"file\":\"$R/etc/csf/inc6.deny\"}\]' '$W/out/v6inc.ii' && ! grep -q 'deny_include' '$W/out/v6inc.ii' && [ ! -s '$R/var/lib/csf_autogroup/v6stray' ]"
mcheck "IPv6 Include (H28): Banı kaldır ve Banla reddedilir (kod 1, sebebi dosyanın adıyla), Include dosyası ve csf.deny değişmez" \
    "( for o in ub1 ub2 b1 b2; do grep -q '\"code\":1,\"message\":\"[^\"]*Include ettiği dosyada banlı ($R/etc/csf/inc6.deny)' '$W/out/v6inc.'\$o || exit 1; done ) && cmp -s '$R/etc/csf/inc6.deny' '$W/out/v6inc.inc0' && cmp -s '$D' '$W/out/v6inc.deny0'"
# H29: sunucunun kendi adresini içeren birim atlanınca sebep "izin listesinde: sunucu IP'si" DEĞİL "sunucunun kendi adresini içeriyor" —
# e-posta / Slack satırı, günlük, olay ("self" sonda; "wl" eski biçimiyle kalır: dış sözleşme / eski kayıtlar), Kontrol satırı. IPv4 blok ve
# aralık (IPv6 sitesi yukarıda v7cw). Eski motorla düşer
mkm h29s 1; kok_on && { for p in 112 113 114; do own 203.0.$p 64500 TEST 203.0.112.0/20; done
    for x in 1 2 3 4 5 6; do single 203.0.113.$x sshd; done; for x in 112.1 112.2 114.1; do single 203.0.$x sshd; done
    echo "RULE_PFX_ALL_ACT=ban" >> "$R/app/config.env"; quiet; run --status --json > "$W/out/h29s.st" 2>/dev/null; }
mcheck "H29 IPv4: blok ve aralık sunucunun adresini içerdiği için atlanır; olayda self (sonda), e-postada ve günlükte 'sunucunun kendi adresini içeriyor', 'izin listesinde: sunucu IP' yok" \
    "grep '\"type\":\"skip_wl\",\"cidr\":\"203.0.113.0/24\"' \"\$(EVF)\" | grep -q ',\"self\":\"203.0.113.10\"}\$' && grep '\"type\":\"skip_wl\",\"cidr\":\"203.0.112.0/20\"' \"\$(EVF)\" | grep -q ',\"self\":\"203.0.113.10\"}\$' && mtext | grep -q '203.0.113.0/24 .* -> 6 tekil ban, banlanmadı: sunucunun kendi adresini içeriyor (203.0.113.10)' && ! mtext | grep -q 'izin listesinde: sunucu IP' && grep -q 'ATLANDI 203.0.113.0/24: sunucunun kendi adresini içeriyor (203.0.113.10)' '$R/autogroup.log' && python3 -c 'import sys, json; r = [x for x in json.load(open(sys.argv[1]))[\"review\"] if x[\"type\"] == \"skip_wl\" and x[\"cidr\"] == \"203.0.113.0/24\"]; sys.exit(0 if r and r[0].get(\"self\") == \"203.0.113.10\" else 1)' '$W/out/h29s.st'"
# H30: eklentinin csf komutu başarısız olup kural takımını boşaltırsa (ÖLÇÜLDÜ: csf.tempban'a yazamayan csf -td çıkış 1, iptables + ip6tables
# zincirlerinin hepsi silinir) tur AYNI turda Firewall sağlık kaydını yazar (önceden de: güvenlik duvarı denetimi turun sonunda) ve gövdede
# nedeni (komut + CSF'in hatası, yeniden yükleme komutu); elle eylemin cevabı da söyler. Taklit csf: -td'de boş kural takımı işareti +
# gerçek CSF'in hata satırı; taklit iptables işaret varken LOCALINPUT yok. Eski motorla düşer
hrk fw30
if kok_on; then
    echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"
    # gerçek CSF'in ölçülen davranışı (asn\v18-h30-olc*.sh): yazamayan csf -td çıkış 1 + hata satırı, kural takımı boş; sonra csf.error dururken
    # -r dışındaki komut "unresolved error" deyip ÇIKIŞ 0 ile döner
    printf '%s\n' '#!/bin/bash' 'E="Error: Error: Can'"'"'t append out file: Read-only file system, at line 4794"' \
        'if [ -e "$SIM_ROOT/fw_empty" ] && [ "$1" != -r ]; then printf "%s\n" "You have an unresolved error when starting csf:" "$E" "" "You need to restart csf successfully to remove this warning, or delete /etc/csf/csf.error"; exit 0; fi' \
        'case "$1" in -td) touch "$SIM_ROOT/fw_empty"; echo "$E"; exit 1 ;; esac' "exec \"$W/bin/csf\" \"\$@\"" > "$R/csfx"; chmod +x "$R/csfx"
    for b in iptables iptables-legacy; do printf '#!/bin/bash\n[ -e "$SIM_ROOT/fw_empty" ] && exit 1\nexec "%s" "$@"\n' "$W/bin/iptables" > "$R/bin/$b"; chmod +x "$R/bin/$b"; done
    printf '%s\n' "CSF_BIN=$R/csfx" >> "$R/app/config.env"
    for x in a b c; do v6s 2001:db8:5:1::$x; done; quiet
    run --action ban1 2001:db8:7::9 --ttl 600 --json > "$W/out/fw30.b6" 2>/dev/null       # CSF'in hata kapısı açıkken (çıkış 0)
    rm -f "$R/fw_empty"; run --action ban1 151.80.7.60 --ttl 600 --json > "$W/out/fw30.b1" 2>/dev/null
fi
mcheck "H30: tur csf -td başarısız olup kural takımını boşaltınca aynı turda Firewall sağlık kaydı (norules), gövde ve Slack nedeni ve yeniden yükleme yolunu (csf -r, csf -ra) söyler, günlükte SORUN satırı" \
    "[ \$(hfe Firewall) = 1 ] && grep -q '\"type\":\"health_fail\",\"k\":\"Firewall\",\"s\":\"bad\".*\"csf\":\"norules\"' \"\$(EVF)\" && hmt | grep -q 'eklentinin csf -td 2001:db8:5:1::/64 komutu başarısız oldu ve CSF.in kuralları yüklü değil (Error: Error: Can.t append out file' && hmt | grep -q 'csf -r, ardından csf -ra (lfd)' && [ \$(hsl 'csf -td 2001:db8:5:1::/64 komutu') -ge 1 ] && grep -q 'SORUN: csf -td 2001:db8:5:1::/64 başarısız oldu, CSF kuralları yüklü değil' '$R/autogroup.log'"
mcheck "H30: elle geçici banın csf -td'si başarısız ve kurallar boşken eylemin cevabı söyler (kod 1, komut, CSF'in hatası, csf -r / -ra) — çıkış 1'de de, CSF'in hata kapısının çıkış 0'ında da" \
    "( for o in 'b1|151.80.7.60' 'b6|2001:db8:7::9'; do grep -q '\"ok\":false,\"code\":1,\"message\":\"[^\"]* csf -td '\"\${o#*|}\"' komutu başarısız oldu ve CSF.in kuralları yüklü değil (Error: Error: Can.t append out file: Read-only file system, at line 4794): güvenlik duvarında şu an kural yok. Yeniden yüklemek için: csf -r, ardından csf -ra (lfd)\"' '$W/out/fw30.'\"\${o%%|*}\" || exit 1; done )"
# H32 (1.19.19): turun sonunda ARKADA yazılan karar dosyası (karar_bg; panel durum isteğinde onu okur) Kontrol edilecekler'in atlanan blok
# satırını OLAYDAN kurar (sebep: "self" / "wl"). Çocuk süreç turun geçici kökünü (TMPDIR) devralıyordu; tur çıkarken kök silinince çocukta
# tac boş döndü, olay kaydı okunmadı, satır sayaçtaki WLSKIP işaretinden sebepsiz ("hist") kuruldu (ölçüldü asn\h32-olc*.sh). Bu takım
# AG_KARAR=0 ile koştuğu için karar dosyasını hiç okumuyordu — burada turun kendi yazdığı dosya okunur. Olay kaydında karşılığı olmayan
# işaretten kurulan satır da sunucunun adresini söyler (öteki blokta "self" yok). Eski motorla ikisi de düşer
mk h32; kok_on && { for x in 1 2 3 4 5 6; do single 203.0.113.$x sshd; done; quiet
    for i in $(seq 1 90); do [ -s "$R/var/lib/csf_autogroup/karar.json" ] && ! pgrep -f "$R/app/csf_autogroup.sh --status" >/dev/null && break; sleep 1; done
    head -n 1 "$R/var/lib/csf_autogroup/karar.json" > "$W/out/h32.kr" 2>/dev/null; }
mcheck "H32: turun arkada yazdığı karar dosyasında sunucunun bloğunun atlandı satırı olaydan (self, n, ips; hist değil)" \
    "python3 -c 'import sys, json; d = json.loads(\"{\" + open(sys.argv[1]).read().strip() + \"}\"); r = [x for x in d[\"review\"] if x[\"type\"] == \"skip_wl\" and x[\"cidr\"] == \"203.0.113.0/24\"]; sys.exit(0 if len(r) == 1 and r[0].get(\"self\") == \"203.0.113.10\" and not r[0].get(\"hist\") and r[0].get(\"n\") == 6 and len(r[0].get(\"ips\", [])) == 6 else 1)' '$W/out/h32.kr'"
mk h32h; kok_on && { printf '%s\n' "WLSKIP_203.0.113 $(date +%F)" "WLSKIP_151.80.9 $(date +%F)" >> "$C"; run --status --json > "$W/out/h32h.st" 2>/dev/null; }
mcheck "H32: olay kaydında karşılığı olmayan atlandı işaretinden kurulan satır sunucunun bloğunda self taşır, öteki blokta taşımaz" \
    "python3 -c 'import sys, json; r = {x[\"cidr\"]: x for x in json.load(open(sys.argv[1]))[\"review\"] if x[\"type\"] == \"skip_wl\"}; a = r.get(\"203.0.113.0/24\", {}); b = r.get(\"151.80.9.0/24\", {}); sys.exit(0 if a.get(\"hist\") and a.get(\"self\") == \"203.0.113.10\" and b.get(\"hist\") and \"self\" not in b else 1)' '$W/out/h32h.st'"
# H33 (1.19.19): IPv6 kapısı açıkken (CSF IPV6 = "1" + sunucunun genel IPv6 adresi; taklit ip 2001:db8:ff::10 verir) güvenlik duvarı denetimi
# ip6tables'ın LOCALINPUT'una da bakar. ÖLÇÜLDÜ (asn\v19-h33.sh, WSL CSF 16.33): IPV6=1'de CSF ip6tables'ta da LOCALINPUT kurar; yalnız
# ip6tables takımı boşken eski motor "ok" der. Durum adı aynı (norules; dış sözleşme), boş takım "fam"da (durum çıktısının health'i, olayın
# sonu), söz takımı anar; ip_info boşluğu adresin ailesine göre. Kapı kapalıyken (IPV6 = "0") birebir eski davranış. Eski motorla ilk ikisi düşer
h33k() {   # ad IPV6(0|1) LOCALINPUT(var|yok)
    hrk "$1"; kok_on || return 0
    echo "IPV6 = \"$2\"" >> "$R/etc/csf/csf.conf"
    if [ "$3" = var ]; then printf '#!/bin/bash\ncase " $* " in *" -S LOCALINPUT "*) echo "-N LOCALINPUT"; exit 0 ;; *" -S "*) exit 0 ;; esac\nexit 1\n' > "$R/bin/ip6tables"
    else printf '#!/bin/bash\ncase " $* " in *" -S LOCALINPUT "*) echo "ip6tables: No chain/target/match by that name." >&2; exit 1 ;; *" -S "*) exit 0 ;; esac\nexit 1\n' > "$R/bin/ip6tables"; fi
    chmod +x "$R/bin/ip6tables"; quiet
    run --status --json > "$W/out/$1.st" 2>/dev/null; run --ip-info 151.80.7.9 > "$W/out/$1.i4" 2>/dev/null; run --ip-info 2001:db8:7::9 > "$W/out/$1.i6" 2>/dev/null
}
h33k h33a 1 yok
mcheck "H33: IPv6 kapısı açık, YALNIZ ip6tables takımı boş → norules (fam 6); sağlık kaydı, e-posta ve Slack sözü IPv6 takımını anar; günlükte SORUN" \
    "grep -q '\"health\":{\"csf\":\"norules\",\"lfd\":\"[a-z]*\",\"lfd_age\":-\\?[0-9]*,\"fam\":\"6\"}' '$W/out/h33a.st' && [ \$(hfe Firewall) = 1 ] && grep -q '\"type\":\"health_fail\",\"k\":\"Firewall\",.*\"csf\":\"norules\",\"lfd\":\"[a-z]*\",\"fam\":\"6\"}' \"\$(EVF)\" && hmt | grep -q 'CSF.in IPv6 kuralları (ip6tables) yüklü değil: IPv6 banları uygulanmıyor' && [ \$(hsl 'IPv6 kuralları (ip6tables)') -ge 1 ] && grep -q 'SORUN: CSF.in IPv6 kuralları (ip6tables) yüklü değil' '$R/autogroup.log'"
mcheck "H33: yalnız IPv6 takımı boşken ip_info boşluğu adresin ailesine göre (IPv4 adresinde fw_norules yok, IPv6 adresinde var)" \
    "! grep -q 'fw_norules' '$W/out/h33a.i4' && grep -q '\"gaps\":\[[^]]*\"fw_norules\"' '$W/out/h33a.i6'"
h33k h33b 1 var
mcheck "H33: IPv6 kapısı açık, iki takım da yüklü → ok, fam yok, norules kaydı yok" \
    "grep -q '\"health\":{\"csf\":\"ok\",\"lfd\":\"[a-z]*\",\"lfd_age\":-\\?[0-9]*}' '$W/out/h33b.st' && ! grep -q '\"k\":\"Firewall\".*\"csf\":\"norules\"' \"\$(EVF)\" && ! grep -q 'fw_norules' '$W/out/h33b.i4' '$W/out/h33b.i6'"
h33k h33c 0 yok
mcheck "H33: kapı kapalı (CSF IPV6 = 0) → ip6tables takımı denetlenmez, eski davranış (ok, fam yok, norules kaydı yok)" \
    "grep -q '\"health\":{\"csf\":\"ok\",\"lfd\":\"[a-z]*\",\"lfd_age\":-\\?[0-9]*}' '$W/out/h33c.st' && ! grep -q '\"k\":\"Firewall\".*\"csf\":\"norules\"' \"\$(EVF)\""
# H24 (1.19.19): kiralık liste / sağlayıcı kuralının IPv6 ikizi kurulamayınca araç IPv4 kuralını kurup başarılı döner ve arızayı sebebiyle
# cloud/.v6fail'e yazar (aracın davranışı tests/senaryo/v6-kural.sh 6. bölüm; gerçek legacy hatası scratchpad asn\legacy-11916.out). Motor
# bunu kendi sağlık kaydıyla söyler (Rules6Fail, art arda iki turda; gövdede ip6tables'ın hatası); dosya kalkınca "düzeldi". Kapı kapalıyken
# kayıt yok. Eski motorla ilk kural düşer
h24r() { hrk "$1"; kok_on || return 0; echo "IPV6 = \"$2\"" >> "$R/etc/csf/csf.conf"; mkdir -p "$R/var/lib/csf_autogroup/cloud"
    printf '%s %s\n' "$(date +%s)" "IPv6 kuralları yüklenemedi (ip6tables v1.8.10 (legacy): can't initialize ip6tables table \`mangle': Table does not exist (do you need to insmod?))" > "$R/var/lib/csf_autogroup/cloud/.v6fail"
    quiet; hfe Rules6Fail > "$W/out/$1.1"; quiet; }
h24r h24a 1
kok_on && { rm -f "$R/var/lib/csf_autogroup/cloud/.v6fail"; quiet; }
mcheck "H24: IPv6 ikizi kurulamıyor (cloud/.v6fail) → art arda iki turda sağlık kaydı Rules6Fail (uyarı), gövdede ip6tables'ın hatası; dosya kalkınca düzeldi" \
    "[ \"\$(cat '$W/out/h24a.1')\" = 0 ] && [ \$(hfe Rules6Fail) = 1 ] && grep -q '\"type\":\"health_fail\",\"k\":\"Rules6Fail\",\"s\":\"warn\"' \"\$(EVF)\" && hmt | grep -q 'IPv6 ikizi (ip6tables mangle) kurulamıyor: kiralık liste ve sağlayıcı kuralı (AG_CLOUD) .* sebep: IPv6 kuralları yüklenemedi (ip6tables v1.8.10 (legacy): can.t initialize ip6tables table .mangle.: Table does not exist' && [ \$(hok Rules6Fail) = 1 ]"
h24r h24b 0
mcheck "H24: kapı kapalıyken (CSF IPV6 = 0) eski .v6fail sağlık kaydı açmaz" "[ \$(hfe Rules6Fail) = 0 ]"
# V8b (1.19.23): ban korumasının ve blok sayacının IPv6 ikizi kurulamazsa da aynı kayıt (Rules6Fail; araçlar durum dizininde .guard.v6fail /
# .hits.v6fail bırakır — tests/senaryo/v6-koruma.sh). Gövdede her kuralın adı ve KENDİ sebebi (RulesFail'in IPv4 kalıbı). Eski motor yalnız
# cloud/.v6fail'i okuyordu: kayıt açılmaz (düşer)
h23r() { hrk "$1"; kok_on || return 0; echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"; local d="$R/var/lib/csf_autogroup"; mkdir -p "$d"
    printf '%s %s\n' "$(date +%s)" "IPv6 izin kümesi kurulamadı" > "$d/.guard.v6fail"; printf '%s %s\n' "$(date +%s)" "IPv6 kümesi kurulamadı" > "$d/.hits.v6fail"
    quiet; quiet; }
h23r v8bh
mcheck "V8b: ban korumasının ve sayacın IPv6 ikizi kurulamıyor → tek Rules6Fail kaydı, gövdede iki kural kendi adı ve sebebiyle" \
    "[ \$(hfe Rules6Fail) = 1 ] && hmt | grep -q 'ban koruması (AG_GUARD) — sebep: IPv6 izin kümesi kurulamadı; blok sayacı (ag6_hits) — sebep: IPv6 kümesi kurulamadı'"
# V8b: IPv6 blok sayacı (ag6_hits). Tur sayaçları okur (araç --read6, motorun tek yazımıyla) ve AYRI dosyaya yazar (block_hits6; IPv4 dosyasına
# IPv6 girmez); durum çıktısının IPv6 ban satırı son denemeyi "hit" alanında taşır (nesnenin SONUNDA; panelin IPv4 satırındaki ipucu). Taklit
# ipset kümeyi sayaçlarıyla verir; eski motorla iki kural düşer
v8bt() { mkm "$1" 1; kok_on || return 0; echo 'IPV6 = "1"' >> "$R/etc/csf/csf.conf"; mkdir -p "$R/bin"; cp -r "$REPO/tools" "$R/app/"   # sayaç aracı kökte
    printf '%s\n' "2001:db8:a::/64 # Auto-grouped IPv6 /64 - $(LC_ALL=C date -d '2 days ago' '+%a %b %e %H:%M:%S %Y')" "2001:db8:b::/64 # Auto-grouped IPv6 /64 (deneme yok)" >> "$R/etc/csf/csf.deny"
    printf '%s\n' '#!/bin/bash' 'case "$1 $2 $3" in "list -n ag6_hits") exit 0 ;; "list -n "*) exit 1 ;; esac' \
        '[ "$1 $2" = "list ag6_hits" ] && { printf "%s\n" "Name: ag6_hits" "Members:" "2001:db8:a::/64 packets 5 bytes 400" "2001:db8:b::/64 packets 0 bytes 0"; exit 0; }' \
        '[ "$1" = restore ] && cat > /dev/null' 'exit 0' > "$R/bin/ipset"; chmod +x "$R/bin/ipset"
    quiet; run --status --json > "$W/out/$1.st" 2>/dev/null; }
v8bt v8bt
mcheck "V8b: tur IPv6 sayacını okur → block_hits6 (paket gören aralık, tek yazımla); IPv4 dosyasına IPv6 girmez" \
    "grep -qE '^2001:db8:a::/64 [0-9]{10}\$' '$R/var/lib/csf_autogroup/block_hits6' && ! grep -q 2001:db8:b '$R/var/lib/csf_autogroup/block_hits6' && ! grep -q : '$R/var/lib/csf_autogroup/block_hits' 2>/dev/null"
mcheck "V8b: durum çıktısının IPv6 ban satırında son deneme (\"hit\", nesnenin sonunda); denenmeyen satırda yok" \
    "python3 -c 'import sys, json; r = {x[\"a\"]: x for x in json.load(open(sys.argv[1]))[\"v6\"][\"rows\"]}; a = r[\"2001:db8:a::/64\"]; sys.exit(0 if a.get(\"hit\", 0) > 1700000000 and list(a)[-1] == \"hit\" and \"hit\" not in r[\"2001:db8:b::/64\"] else 1)' '$W/out/v8bt.st'"
# ESKİ IPv6 BANLARI (H42, 1.19.24): eklentinin otomatik IPv6 aralık banları IPv4'ün ayarları ve kuralıyla eskir (blk_age tek çekirdek; son deneme
# IPv6 sayacından, block_hits6). Satırlar: a eski otomatik → kalkar, f eski "from temp" → kalkar, b eski ama 5 gün önce denendi → kalır (günlük),
# c eski "do not delete" → kalır, d eski elle ban → kalır, e yeni otomatik → kalır; aynı turda IPv4'ün eski bloğu da kalkar. Olay expire, kind
# net6 SONDA; e-posta aynı bölüm. Durum çıktısının IPv6 satırında "old" (nesnenin sonunda) yalnız a ve f. IPV6 = "0" ve BLOCK_EXPIRE_AUTO=0
# iken dokunulmaz; elle "--action expire" ikisini birlikte kaldırır. Eski motorla düşer
h42k() {   # ad IPV6 OTO
    mkm "$1" 1; kok_on || return 0; echo "IPV6 = \"$2\"" >> "$R/etc/csf/csf.conf"; [ "$3" = 1 ] && echo BLOCK_EXPIRE_AUTO=1 >> "$R/app/config.env"
    local od; od=$(LC_ALL=C date -d '-400 days' '+%a %b %d %H:%M:%S %Y')
    printf '%s\n' "2001:db8:a::/64 # Auto-grouped /64: 3 tekil ban - kalıcı ban - $od" "2001:db8:b::/64 # Auto-grouped /64: 3 tekil ban - kalıcı ban - $od" \
        "2001:db8:c::/48 # Auto-grouped /48: 4 tekil ban - kalıcı ban - do not delete - $od" "2001:db8:d::/64 # csf_autogroup: elle /64 ban (root) - $od" \
        "2001:db8:e::/56 # Auto-grouped /56: 4 tekil ban - kalıcı ban - $DT" "2001:db8:f::/64 # Auto-grouped from temp /64: 3 tekil ban, izlemede 2. geçici ban - kalıcı ban - $od" \
        "151.80.8.0/24 # Auto-grouped /24: 3 kalıcı tekil nedeniyle kalıcı banlandı - $od" >> "$D"
    printf '2001:db8:b::/64 %s\n' "$(( NOW - 5 * 86400 ))" > "$R/var/lib/csf_autogroup/block_hits6"
    run --status --json > "$W/out/$1.st" 2>/dev/null
}
h42k h42a 1 1; quiet
mcheck "H42: durum çıktısında IPv6 satırının \"old\"u (nesnenin sonunda) yalnız eski otomatik ve kalıcıya alınmış aralıkta; denenen, silinmez, elle ve yeni satırda yok" \
    "python3 -c 'import sys, json; r = {x[\"a\"]: x for x in json.load(open(sys.argv[1]))[\"v6\"][\"rows\"]}; o = sorted(a for a, x in r.items() if x.get(\"old\")); sys.exit(0 if o == [\"2001:db8:a::/64\", \"2001:db8:f::/64\"] and list(r[\"2001:db8:a::/64\"])[-1] == \"old\" else 1)' '$W/out/h42a.st'"
mcheck "H42: tur (BLOCK_EXPIRE_AUTO=1) eski otomatik IPv6 aralık banlarını kaldırır, denenen / silinmez / elle / yeni olanlar kalır; IPv4'ün eski bloğu da kalkar" \
    "! grep -q '^2001:db8:a::/64 ' '$D' && ! grep -q '^2001:db8:f::/64 ' '$D' && grep -q '^2001:db8:b::/64 ' '$D' && grep -q '^2001:db8:c::/48 ' '$D' && grep -q '^2001:db8:d::/64 ' '$D' && grep -q '^2001:db8:e::/56 ' '$D' && ! grep -q '^151.80.8.0/24 ' '$D'"
mcheck "H42: olay expire (yaşıyla), kind net6 nesnenin sonunda; e-posta eski banlar bölümünde IPv6 satırı; günlükte 'hâlâ deneniyor'" \
    "grep '\"type\":\"expire\",\"cidr\":\"2001:db8:a::/64\"' \"\$(EVF)\" | grep -q '\"age\":400,.*,\"kind\":\"net6\"}\$' && [ \$(evn expire 2001:db8:f::/64) = 1 ] && [ \$(evn expire 151.80.8.0/24) = 1 ] && ! grep '\"type\":\"expire\",\"cidr\":\"151.80.8.0/24\"' \"\$(EVF)\" | grep -q net6 && mtext | grep -q '2001:db8:a::/64 -> 400 gün önce eklenmişti' && grep -q 'Eski blok kaldırılmadı: 2001:db8:b::/64 hâlâ deneniyor, son deneme 5 gün önce' '$R/autogroup.log'"
h42k h42b 0 1; quiet
mcheck "H42: CSF'te IPV6 = 0 iken IPv6 satırına dokunulmaz (IPv4'ün eski bloğu kalkar)" "grep -q '^2001:db8:a::/64 ' '$D' && grep -q '^2001:db8:f::/64 ' '$D' && ! grep -q '^151.80.8.0/24 ' '$D' && [ \$(evn expire 2001:db8:a::/64) = 0 ]"
h42k h42c 1 0; quiet
mcheck "H42: BLOCK_EXPIRE_AUTO=0 iken tur kaldırmaz; elle '--action expire GÜN' IPv4 ve IPv6'yı birlikte kaldırır" \
    "grep -q '^2001:db8:a::/64 ' '$D' && run --action expire 365 2>/dev/null | grep -q '3 eski blok banı kaldırıldı' && ! grep -q '^2001:db8:a::/64 ' '$D' && ! grep -q '^2001:db8:f::/64 ' '$D' && ! grep -q '^151.80.8.0/24 ' '$D' && grep -q '^2001:db8:b::/64 ' '$D'"
# IPv6 KAPSAMA DEFTERİ VE BAN ALTINDA İHLAL (H23, 1.19.21): IPv4'ün kuralı (cov_decide) IPv6'da — defter ayrı dosyada (covers6), karar tek
# işlevde (v6_count'un c6d'si). Kapsamalar: oracle "her şey" (2001:db8:70::/48), vultr yalnız web (/44), elle IPv6 aralık banı 2001:db8:60::/48.
# İlk tur defteri kurar (başlangıç o an), sonra başlangıçlar 3 gün geri alınır: kapsamadan SONRA banlanan adres ban altında ihlal (olay
# under_ban, Kontrol satırı, bildirim), ÖNCE banlanan sessiz, servisi kapatmayan listedeki adres normal sayılır. Gerçek CSF + trafik: asn\v21-gercek.sh
v6ubk() {   # kök: v8mk + elle aralık banı; ilk tur (defter), başlangıçlar 3 gün geri
    v8mk "$1" "$2"; kok_on || return 0
    echo "2001:db8:60::/48 # elle aralik - $DT" >> "$D"; quiet
    [ -s "$R/var/lib/csf_autogroup/covers6" ] && cp "$R/var/lib/csf_autogroup/covers6" "$W/out/$1.c0"
    [ -s "$R/var/lib/csf_autogroup/covers6" ] && awk -F'|' -v b="$(( NOW - 3 * 86400 ))" 'BEGIN { OFS = "|" } { $NF = b; print }' "$R/var/lib/csf_autogroup/covers6" > "$R/c6.tmp" && mv "$R/c6.tmp" "$R/var/lib/csf_autogroup/covers6"
    rm -rf "$R/mails"
}
D5=$(LC_ALL=C date -d '-5 days' '+%a %b %d %H:%M:%S %Y')
mt1() { awk '/^Content-Type: text\/plain/ { f = 1 } f && /^--/ { exit } f && !/^Content-/ && NF' "$R/mails1/01.eml" | base64 -d 2>/dev/null; }   # 2. turun e-postası
v6ubk v6ub 1
if kok_on; then
    for x in a b c; do v6s 2001:db8:70:1::$x; done; run --action ignore 2001:db8:70:1::c 30 >/dev/null 2>&1   # oracle (her şey); ::c susturuldu
    v6s 2001:db8:60:1::a                                              # elle aralık banının içinde
    v6s 2001:db8:71:1::a                                              # yalnız vultr (web kapalı): SSH banı açık servis, sayılır
    v6s 2001:db8:70:3::a "$D5"                                        # kapsamadan önce (5 gün önce; başlangıç 3 gün önce): sessiz
    run --dry-run > "$W/out/v6ub.dr" 2>&1; grep -c '"type":"under_ban"' "$(EVF)" > "$W/out/v6ub.n0"; [ -e "$R/var/lib/csf_autogroup/under6.seen" ] && echo seen >> "$W/out/v6ub.n0"
    quiet; run --status --json > "$W/out/v6ub.st" 2>/dev/null
    run --lookup 2001:db8:71:1::a --json > "$W/out/v6ub.l1" 2>/dev/null; run --lookup 2001:db8:70:1::a --json > "$W/out/v6ub.l2" 2>/dev/null
    mv "$R/mails" "$R/mails1" 2>/dev/null; quiet
fi
mcheck "IPv6 kapsama defteri: ayrı dosya (covers6), aralık banı ve yüklü liste kuralları anahtarıyla (32 hane / bit; kip ve portlar), ilk görülen o anla; IPv4 defterine girmez" \
    "grep -q '^ban:20010db8006000000000000000000000/48|[0-9]*\$' '$W/out/v6ub.c0' && grep -q '^cl:oracle|all|' '$W/out/v6ub.c0' && grep -q '^cl:vultr|svc|80,443|443|[0-9]*\$' '$W/out/v6ub.c0' && grep -q '^asn:AS64777|exc|22||[0-9]*\$' '$W/out/v6ub.c0' && ! grep -q '2001:db8\|20010db8' '$R/var/lib/csf_autogroup/covers'"
mcheck "IPv6 ban altında ihlal: kapsamadan sonra banlanan adres olay under_ban (aralıkta cidr aralık + kind net6, listede adressiz + kind ip6, alanlar IPv4'ünkiler); önce banlanan, açık servis ve susturulan adres yok" \
    "grep -q '\"type\":\"under_ban\",\"cidr\":\"2001:db8:60::/48\",\"ck\":\"ban\",\"cn\":\"2001:db8:60::/48\",\"cm\":\"all\",\"tcp\":\"\",\"udp\":\"\",\"since\":[0-9]*,\"n\":1,\"csfr\":0,.*\"ips\":\[{\"ip\":\"2001:db8:60:1::a\".*\"kind\":\"net6\",\"via\":0,\"via_s\":\"\",\"vx\":0,\"vq\":\"\",\"vu\":0,\"vu_s\":\"\"}\$' \"\$(EVF)\" && grep -q '\"type\":\"under_ban\",\"ck\":\"cl\",\"cn\":\"oracle\",\"cm\":\"all\",.*\"n\":2,.*\"ips\":\[{\"ip\":\"2001:db8:70:1::a\".*{\"ip\":\"2001:db8:70:1::b\".*\"kind\":\"ip6\",\"via\":0,\"via_s\":\"\",\"vx\":0,\"vq\":\"\",\"vu\":0,\"vu_s\":\"\"}\$' \"\$(EVF)\" && ! grep '\"type\":\"under_ban\"' \"\$(EVF)\" | grep -q -e '70:1::c' -e '71:1::a' -e '70:3::a' && [ \$(grep -c '\"type\":\"under_ban\"' \"\$(EVF)\") = 2 ]"
mcheck "IPv6 ban altında ihlal: bildirim IPv4'ün bölümünde ve sözüyle (kapsamanın adı ve kuralı, yürürlük başlangıcı, adresler sebepleriyle)" \
    "mt1 | grep -q 'kiralık liste Oracle Cloud · her şey kapalı · .* tarihinden beri yürürlükte -> 2 yeni IP' && mt1 | grep -q 'aralık banı 2001:db8:60::/48 · .* tarihinden beri yürürlükte -> 1 yeni IP' && mt1 | grep -q '^   - 2001:db8:70:1::a  *-  SSH' && mt1 | grep -q 'IPv6.da /64' && [ ! -e '$R/mails/01.eml' ]"
mcheck "IPv6 Kontrol edilecekler: aralık başına (aralık banı) ve adres başına (liste) under_ban satırı, IPv4 satırının alanları + drop, sonda kind; susturulan adres yok" \
    "python3 -c 'import sys, json; R = {x[\"cidr\"]: x for x in json.load(open(sys.argv[1]))[\"v6\"][\"rv\"] if x[\"type\"] == \"under_ban\"}; a = R.get(\"2001:db8:60::/48\"); b = R.get(\"2001:db8:70:1::a\"); sys.exit(0 if sorted(R) == [\"2001:db8:60::/48\", \"2001:db8:70:1::a\", \"2001:db8:70:1::b\"] and a[\"ck\"] == \"ban\" and a[\"n\"] == 1 and a[\"ips\"][0][\"svc\"] == \"ssh\" and a[\"drop\"] > a[\"last\"] and list(a)[-7:] == [\"kind\", \"via\", \"via_s\", \"vx\", \"vq\", \"vu\", \"vu_s\"] and a[\"kind\"] == \"net6\" and b[\"ck\"] == \"cl\" and b[\"cn\"] == \"oracle\" and b[\"kind\"] == \"ip6\" and \"cr_iv\" in b else 1)' '$W/out/v6ub.st'"
mcheck "IPv6 sayım aynı karardan: kapatan listedeki adres sayılmaz, servisi kapatmayan listedeki (açık servis) sayılır" \
    "grep -q '\"b64\":{\"u\":\"2001:db8:71:1::/64\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":1,' '$W/out/v6ub.l1' && grep -q '\"b64\":{\"u\":\"2001:db8:70:1::/64\",\"on\":1,\"pp\":\[{\"p\":\"all\",\"n\":0,' '$W/out/v6ub.l2'"
mcheck "IPv6 ban altında ihlal: deneme turu gösterir, olay ve işaret yazmaz; sonraki turda yeni adres yoksa yinelenmez (under6.seen)" \
    "grep -q 'Ban altında ihlal (Geçmiş.e yazıldı): kiralık liste Oracle Cloud' '$W/out/v6ub.dr' && [ \"\$(cat '$W/out/v6ub.n0')\" = 0 ] && [ \$(grep -c '\"type\":\"under_ban\"' \"\$(EVF)\") = 2 ] && grep -qF '20010db800700001000000000000000a 20010db800700001000000000000000b	cl:oracle|all||' '$R/var/lib/csf_autogroup/under6.seen'"
v6ubk v6ubf 1
if kok_on; then
    printf '%s %s\n' "$NOW" "IPv6 kuralları yüklenemedi" > "$R/var/lib/csf_autogroup/cloud/.v6fail"
    for x in a b; do v6s 2001:db8:70:1::$x; done; quiet
fi
mcheck "IPv6 liste kuralı kurulamamışken (.v6fail) liste kapsama sayılmaz: listedeki adres için olay yok, defterde liste anahtarı yok" \
    "! grep -q '\"type\":\"under_ban\"' \"\$(EVF)\" && ! grep -q '^cl:' '$R/var/lib/csf_autogroup/covers6' && grep -q '^ban:' '$R/var/lib/csf_autogroup/covers6'"
v6ubk v6ubg 0
if kok_on; then for x in a b; do v6s 2001:db8:70:1::$x; v6s 2001:db8:60:1::$x; done; quiet; fi
mcheck "IPv6 kapı kapalıyken (CSF IPV6 = 0) defter tutulmaz, ban altında ihlal yok" \
    "[ ! -e '$R/var/lib/csf_autogroup/covers6' ] && ! grep -q '\"type\":\"under_ban\"' \"\$(EVF)\" && [ ! -e '$W/out/v6ubg.c0' ]"
# DUYURULAN IPv6 ARALIĞI GERÇEK ris6 VERİSİYLE (H14, 1.19.21): ris6-kesit.idx gerçek dizinden alınmış satırlar (2026-12-30, asn\h14-kesit.sh;
# Meta 2a03:2880::/32 ve içinde duyurulan 2a03:2880::/36 ile /48'ler, Google / Hetzner /32, AWS 2600:1f18::/33 içindeki /35–/37). Birim =
# /48'i bütünüyle içeren EN DAR duyurulan önek; kendisi /48 duyurulan adres (f007) duyurulan aralık birimine girmez. Aralık kartı aralığın
# kendisi duyurulmuşsa onu birim sayar (önce ilk /48'ünün önekine bakıyordu: /32'nin kartında satır yoktu, ölçüldü asn\h14-olc.out)
v7mk v6px 1
if kok_on; then
    ris6kur 2a032880000000000000000000000000 32 32934; cp "$REPO/tests/durum-tablosu/ris6-kesit.idx" "$R/var/lib/csf_autogroup/net/ris6.idx"
    printf '%s\n' RULE6_PFX_ALL_ON=1 >> "$R/app/config.env"; run --lookup 2a03:2880::/32 --json > "$W/out/v6px.0" 2>/dev/null   # bansız aralığın kartı
    for x in 1 2 3 4 5; do v6s 2a03:2880:f10$x::a; done; v6s 2a03:2880:f007::a; v6s 2a03:2880:1:1::a     # 5 ayrı /48 → /32; f007 kendi /48'i; 1:1 /36'da
    quiet; run --lookup 2a03:2880::/32 --json > "$W/out/v6px.32" 2>/dev/null; run --lookup 2a03:2880::/36 --json > "$W/out/v6px.36" 2>/dev/null
fi
mcheck "duyurulan IPv6 aralığı (gerçek ris6 kesiti): en dar önek — 5 ayrı /48'teki adres /32'de sayılır, kendisi /48 duyurulan ve /36'daki adres /32'ye girmez; bildirim warnpfx lv pfx6" \
    "grep -q '\"type\":\"warnpfx\",\"cidr\":\"2a03:2880::/32\",\"n\":5,.*\"lv\":\"pfx6\"' \"\$(EVF)\" && ! grep '\"cidr\":\"2a03:2880::/32\"' \"\$(EVF)\" | grep -q -e 'f007::a' -e '2a03:2880:1:1::a'"
mcheck "duyurulan IPv6 aralığının kartı aralığın kendisini birim sayar (içinde daha dar duyuru olsa da; bansız aralıkta da): /32 ve /36 kartında kendi satırı" \
    "python3 -c 'import sys, json; f = lambda p: [x for x in json.load(open(p)).get(\"up6\", []) if x[\"lv\"] == \"pfx6\"]; a = f(sys.argv[1]); b = f(sys.argv[2]); z = f(sys.argv[3]); sys.exit(0 if a and a[0][\"u\"] == \"2a03:2880::/32\" and a[0][\"pp\"][0][\"n\"] == 5 and b and b[0][\"u\"] == \"2a03:2880::/36\" and z and z[0][\"u\"] == \"2a03:2880::/32\" and z[0][\"pp\"][0][\"n\"] == 0 else 1)' '$W/out/v6px.32' '$W/out/v6px.36' '$W/out/v6px.0'"
# IPv6 ADRES KARTINDA DUYURULAN ARALIK (H37, 1.19.22): IPv4 adres kartının "Duyurulan aralık" satırı IPv6'da — /48'i bütünüyle içeren en dar
# duyurulan önek /48'den genişse lvs'te dördüncü birim (sonda, kaydının sonunda "lv":"pfx6"), seviye açıksa kural sayımı up6'da (turla aynı
# sayım, v6_count). Kendisi /48 duyurulan adreste ve ağ verisi yokken satır yok; düz metin sorgu IPv4'ün yerinde ve etiketiyle yazar
v7mk v6pa 1
if kok_on; then
    ris6kur 2a032880000000000000000000000000 32 32934; cp "$REPO/tests/durum-tablosu/ris6-kesit.idx" "$R/var/lib/csf_autogroup/net/ris6.idx"
    for x in 1 2 3 4 5; do v6s 2a03:2880:f10$x::a; done; quiet
    run --lookup 2a03:2880:f101::a --json > "$W/out/v6pa.1" 2>/dev/null; run --lookup 2a03:2880:1:1::a --json > "$W/out/v6pa.2" 2>/dev/null
    run --lookup 2a03:2880:f007::a --json > "$W/out/v6pa.3" 2>/dev/null; run --lookup 2a03:2880:f101::a > "$W/out/v6pa.t" 2>/dev/null
    run --ip-info 2a03:2880:f101::a > "$W/out/v6pa.ii" 2>/dev/null
    printf '%s\n' RULE6_PFX_ALL_ON=0 >> "$R/app/config.env"; run --lookup 2a03:2880:f101::a --json > "$W/out/v6pa.4" 2>/dev/null
fi
mcheck "IPv6 adres kartı · duyurulan aralık birimi: lvs'te /64 /56 /48'den sonra en dar duyurulan önek (kaydının sonunda lv pfx6); /36 içindeki adreste /36; kendisi /48 duyurulan adreste yok" \
    "python3 -c 'import sys, json; L = lambda p: json.load(open(p))[\"lvs\"]; a = L(sys.argv[1]); b = L(sys.argv[2]); c = L(sys.argv[3]); k = list(a); sys.exit(0 if k == [\"2a03:2880:f101::/64\", \"2a03:2880:f101::/56\", \"2a03:2880:f101::/48\", \"2a03:2880::/32\"] and list(a[k[3]])[-1] == \"lv\" and a[k[3]][\"lv\"] == \"pfx6\" and a[k[3]][\"e\"] == \"none\" and list(b)[3] == \"2a03:2880::/36\" and len(c) == 3 and all(\"lv\" not in v for v in c.values()) else 1)' '$W/out/v6pa.1' '$W/out/v6pa.2' '$W/out/v6pa.3'"
mcheck "IPv6 adres kartı · duyurulan aralığın kural sayımı turla aynı sayımdan (up6 pfx6: 5 / 5, alt birim 5, bildirir); seviye kapalıyken satır kalır, sayım yok" \
    "python3 -c 'import sys, json; f = lambda p: [x for x in json.load(open(p)).get(\"up6\", []) if x[\"lv\"] == \"pfx6\"]; a = f(sys.argv[1]); d = json.load(open(sys.argv[2])); sys.exit(0 if a and a[0][\"u\"] == \"2a03:2880::/32\" and a[0][\"pp\"][0][\"n\"] == 5 and a[0][\"pp\"][0][\"t\"] == 5 and a[0][\"pp\"][0][\"u\"] == 5 and a[0][\"pp\"][0][\"r\"] == 1 and not [x for x in d.get(\"up6\", []) if x[\"lv\"] == \"pfx6\"] and \"2a03:2880::/32\" in d[\"lvs\"] else 1)' '$W/out/v6pa.1' '$W/out/v6pa.4'"
mcheck "IPv6 düz metin sorgu: duyurulan aralık satırı IPv4 sorgusunun yerinde ve etiketiyle (adresten hemen sonra); ip_info değişmez (birim alanı yok)" \
    "sed -n 2p '$W/out/v6pa.t' | grep -qE '^  Duyurulan aralık +2a03:2880::/32\$' && ! grep -q '2a03:2880::/32' '$W/out/v6pa.ii'"
v7mk v6pb 1
if kok_on; then v6s 2a03:2880:f101::a; quiet; run --lookup 2a03:2880:f101::a --json > "$W/out/v6pb.1" 2>/dev/null; run --lookup 2a03:2880:f101::a > "$W/out/v6pb.t" 2>/dev/null; fi
mcheck "IPv6 adres kartı · ağ verisinin IPv6 dizini yokken duyurulan aralık satırı yok (yalnız /64 /56 /48), düz metinde de" \
    "python3 -c 'import sys, json; sys.exit(0 if len(json.load(open(sys.argv[1]))[\"lvs\"]) == 3 else 1)' '$W/out/v6pb.1' && ! grep -q 'Duyurulan aralık' '$W/out/v6pb.t'"
# BLOKTAN DAR IPv6 ARALIK BANI SAYIMDAN DÜŞÜRÜR (H38, 1.19.22): /80 bütün-port aralık banının altındaki adres hiçbir seviyede sayılmaz (IPv4'te
# kapsama altındaki tekil eşiğe sayılmaz; karar c6d'den, ol 2). /64 aralık banının adresleri bugünkü gibi üst seviyede sayılır (banlı alt birim)
v7mk v6nr 1
if kok_on; then
    printf '%s\n' "2001:db8:80:1::/80 # elle dar aralik - $DT" "2001:db8:81:1::/64 # elle blok - $DT" >> "$D"
    for x in a b c; do v6s 2001:db8:80:1::$x; done; v6s 2001:db8:80:1:1::a       # üçü /80'in altında, biri aynı /64'te /80'in dışında
    for x in a b; do v6s 2001:db8:80:2::$x; done                                  # aynı sitede (/56) başka blok
    for x in a b c; do v6s 2001:db8:81:1::$x; done; for x in a b; do v6s 2001:db8:81:2::$x; done   # banlı /64'ün adresleri + aynı sitede başka blok
    quiet; run --lookup 2001:db8:80:1:1::a --json > "$W/out/v6nr.1" 2>/dev/null; run --lookup 2001:db8:81:2::a --json > "$W/out/v6nr.2" 2>/dev/null
fi
mcheck "IPv6 /80 aralık banının altındaki adres blok sayımına girmez (blok 1 / 3: banlanmaz), sitede de sayılmaz (3: kendi bloğunun dışı + öteki blok)" \
    "python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); s = [x for x in d.get(\"up6\", []) if x[\"lv\"] == \"s56\"]; sys.exit(0 if d[\"b64\"][\"pp\"][0][\"n\"] == 1 and s and s[0][\"pp\"][0][\"n\"] == 3 else 1)' '$W/out/v6nr.1' && ! grep -q '\"cidr\":\"2001:db8:80:1::/64\"' \"\$(EVF)\""
mcheck "IPv6 /64 aralık banı sayımı değiştirmez: banlı bloğun 3 adresi sitede sayılır (5, alt birim 2), banlı blok kendisi tutmaz" \
    "python3 -c 'import sys, json; d = json.load(open(sys.argv[1])); s = [x for x in d.get(\"up6\", []) if x[\"lv\"] == \"s56\"]; sys.exit(0 if s and s[0][\"pp\"][0][\"n\"] == 5 and s[0][\"pp\"][0][\"u\"] == 2 else 1)' '$W/out/v6nr.2' && grep -q '\"type\":\"warnpfx\",\"cidr\":\"2001:db8:81::/56\",\"n\":5,' \"\$(EVF)\""
# IPv6 BAN ALTINDA İHLALDE CDN SEBEBİ (H39, 1.19.22): Apache 2.4 hata günlüğünün gerçek biçimi "[client ADRES:port]" (ölçüldü httpd 2.4.62,
# asn\h39-olc2-11922.out: "[client ::1:60094]"). Port lfd'nin kuralıyla atılır (LF_APACHE_ERRPORT; lfd günlüğündeki "Set to [N]", yoksa 2);
# ModSecurity satırının sitesi cdn_sites'ta → olay, Kontrol satırı ve e-posta IPv4'ün sözüyle. Günlükte "Set to [1]" iken port atılmaz (lfd de atmaz)
v6cdn() {
    v6ubk "$1" 1; kok_on || return 0
    printf '%s\n' "MODSEC_LOG = \"$R/error_log\"" >> "$R/etc/csf/csf.conf"
    printf '%s\n' "#t|$NOW" 'site6.example|www.site6.example|192.0.2.81|Cloudflare' > "$R/var/lib/csf_autogroup/cdn_sites"
    [ -n "${2:-}" ] && echo "$(LC_ALL=C date '+%b %e %H:%M:%S') h lfd[1]: LF_APACHE_ERRPORT: Set to [$2]" >> "$R/lfd.log"
    local a
    local pt=51234; [ "${3:-}" = only ] && pt=0      # only (H52): mod_remoteip biçimi (port 0 = aracı üzerinden; WSL httpd ölçümü via-ornek.txt AP_RIP0)
    # günlük ve ban satırı O ANIN tarihiyle (1.19.27): tam koşu ~70 dk sürer, koşunun başında sabitlenen $DTA / $DT ile satır banın sayım
    # penceresinin (LF_INTERVAL + 2 dk; via_of) dışına düşüyordu — kök süzgeçli koşuda geçip tam koşuda düştü
    local ta tn; ta=$(LC_ALL=C date '+%a %b %d %H:%M:%S.000000 %Y'); tn=$(LC_ALL=C date '+%a %b %d %H:%M:%S %Y')
    for a in 2001:db8:60:1::b 2a03:2880::5; do
        printf '%s\n' "[$ta] [:error] [pid 3:tid 4] [client $a:$pt] ModSecurity: Access denied with code 403 (phase 2). Pattern match \"x\" at ARGS. [file \"/etc/x.conf\"] [line \"1\"] [id \"1234\"] [hostname \"www.site6.example\"] [uri \"/wp-login.php\"] [unique_id \"a\"]" >> "$R/error_log"
    done
    printf '%s\n' "2001:db8:60:1::b # lfd: (mod_security) mod_security (id:1234) triggered by 2001:db8:60:1::b (Unknown): 1 in the last 3600 secs - $tn" >> "$D"
    [ "${3:-}" = only ] || printf '%s\n' "2001:db8:60:1::c # lfd: (sshd) Failed SSH login from 2001:db8:60:1::c (Unknown): 10 in the last 3600 secs - $tn" >> "$D"   # only: yalnız CDN'li adres (H51)
    rm -f "$R/var/lib/csf_autogroup/denemeler"     # ilk turun (günlük yokken) kurduğu önbellek 10 dk geçerli: bu tur yeniden kursun
    quiet; run --status --json > "$W/out/$1.st" 2>/dev/null; run --inside 2.0.0.0/8 --json > "$W/out/$1.in" 2>/dev/null
}
v6cdn v6cdn
mcheck "IPv6 ban altında ihlal sebebi: hedeflenen site CDN arkasında (Apache [client ADRES:port], port lfd'nin kuralıyla atılır) → olayda kaç adres ve site; CDN'siz adres sayılmaz" \
    "grep -q '\"type\":\"under_ban\",\"cidr\":\"2001:db8:60::/48\".*\"n\":2,.*\"cdn\":1,\"cdn_s\":\"www.site6.example (Cloudflare)\",.*\"kind\":\"net6\"' \"\$(EVF)\""
mcheck "IPv6 ban altında ihlal satırı (Kontrol edilecekler) ve e-postası aynı CDN sebebiyle (IPv4'ün sözü)" \
    "python3 -c 'import sys, json; R = [x for x in json.load(open(sys.argv[1]))[\"v6\"][\"rv\"] if x[\"type\"] == \"under_ban\" and x[\"cidr\"] == \"2001:db8:60::/48\"]; sys.exit(0 if R and R[0][\"cdn\"] == 1 and R[0][\"cdn_s\"] == \"www.site6.example (Cloudflare)\" else 1)' '$W/out/v6cdn.st' && mtext | grep -q '1 IP: hedeflediği site CDN arkasında (www.site6.example (Cloudflare)), ama isteği CDN getirmedi'"
mcheck "IPv4 aralık penceresinin günlük denemeleri IPv6 anahtarını saymaz (H40: \"2a03:…\" 2.0.0.0/8'e sayılıyordu)" \
    "grep -q '\"tries\":{}' '$W/out/v6cdn.in' && grep -qP '^2a03:2880::5\t' '$R/var/lib/csf_autogroup/denemeler'"
v6cdn v6cdn1 1
mcheck "IPv6 CDN sebebi: lfd günlüğünde LF_APACHE_ERRPORT 1 iken port atılmaz (lfd de atmaz): CDN sebebi yok" \
    "grep -q '\"type\":\"under_ban\",\"cidr\":\"2001:db8:60::/48\".*\"cdn\":0,\"cdn_s\":\"\",' \"\$(EVF)\""
# CDN ARKASINDAN GELEN — IPv6 ikizi (H51, 1.19.26; ölçüye bağlandı H52 1.19.27): kaydın bütün yeni adreslerinin isteğini bir aracı getirmiş
# (Apache "[client ADRES:0]", mod_remoteip), csf -r yok → olay (Geçmiş) ve Kontrol satırı var, e-posta bölümü yok (IPv4'ün kuralı ub_cdn)
v6cdn v6cdnc "" only
mcheck "IPv6 CDN arkasından gelen: olay ve Kontrol satırı var (n 1, cdn 1, csfr 0, via 1 — alanlar kind'dan SONRA), ban altında ihlal e-postası yok, günlükte bildirilmez sözü" \
    "grep -q '\"type\":\"under_ban\",\"cidr\":\"2001:db8:60::/48\".*\"n\":1,\"csfr\":0,.*\"cdn\":1,.*\"kind\":\"net6\",\"via\":1,\"via_s\":\"?\",\"vx\":0,' \"\$(EVF)\" && python3 -c 'import sys, json; R = [x for x in json.load(open(sys.argv[1]))[\"v6\"][\"rv\"] if x[\"type\"] == \"under_ban\" and x[\"cidr\"] == \"2001:db8:60::/48\"]; sys.exit(0 if R and R[0][\"cdn\"] == 1 and R[0][\"n\"] == 1 and R[0][\"csfr\"] == 0 and R[0][\"via\"] == 1 and list(R[0])[-1] == \"vu_s\" else 1)' '$W/out/v6cdnc.st' && ! amtext | grep -q 'ihlal edilen servisi kapatırken' && grep -q 'CDN arkasından gelen (Geçmiş.e yazıldı, bildirilmez)' '$R/autogroup.log'"
# İSTEĞİ KİM GETİRDİ (H52, 1.19.27): her kaynak biçimi GERÇEK satırla (via-ornek.txt). Kök: FR ülke banı Web'i kapatırken 151.80.7.1 ModSecurity'den
# banlandı (ban altında ihlal); isteği kimin getirdiği hata günlüğünden (LiteSpeed / Apache) ve WebShield günlüğünden. Doğrudan → bildirilir;
# aracı üzerinden → CDN arkasından gelen (bildirilmez, aracı adıyla: izinli servis listesinde QUIC.cloud); ölçülemedi → bildirilir, bakılan
# kaynaklarla; karışık kayıtta bildirim yalnız aracı üzerinden gelmeyen IP'lerle. Kök sonu: olay alanları via / via_s / vx / vq SONDA
h52k() {   # AD [sl] → FR ülke banı (Web) + cdn_sites (bilgi) + QUIC.cloud benzeri izinli servis (65.109.39.0/24); sl: Slack taklidi de
    if [ "${2:-}" = sl ]; then hrk "$1"; else mkm "$1" 1; fi; kok_on || return 0
    printf '%s\n' 'CC_DENY_PORTS = "FR"' 'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' "MODSEC_LOG = \"$R/error_log\"" >> "$R/etc/csf/csf.conf"
    printf '%s\n' "#t|$(date +%s)" 'site-c.example|www.site-c.example|192.0.2.80|Cloudflare' > "$R/var/lib/csf_autogroup/cdn_sites"
    printf '%s\n' '65.109.39.0/24 # csf_autogroup: service quiccloud' > "$R/etc/csf/csf_autogroup.services.allow"; printf 'Include %s\n' "$R/etc/csf/csf_autogroup.services.allow" >> "$A"
    quiet; cvback 172800; : > "$R/error_log"
}
h52m() { local x=151.80.7.1; [ "${2:-}" = 8 ] && x=151.80.8.1; vl LS_MODSEC "$x" >> "$R/error_log"; single "$x" mod_security "$(pdt now)"   # [_ 8]: ban (ModSecurity, LiteSpeed'in portsuz satırı)
    rm -f "$R/var/lib/csf_autogroup/denemeler"; }    # ilk turun (günlük yokken) kurduğu deneme önbelleği 10 dk geçerli: bu tur yeniden kursun (CDN bilgisi)
h52e() { grep '"type":"under_ban"' "$(EVF)" | tail -n 1; }
h52k h52lsd; kok_on && { vl LS_DIRECT 151.80.7.1 >> "$R/error_log"; h52m; quiet; }
mcheck "H52 LiteSpeed doğrudan satırı ([İSTEMCİ:port#site]): gerçek ban altında ihlal — bildirilir (CDN satırı 'ama isteği CDN getirmedi'), olayda via 0 / vx 0 SONDA" \
    "h52e | grep -q '\"cdn\":1,.*\"via\":0,\"via_s\":\"\",\"vx\":0,\"vq\":\"\",\"vu\":0,\"vu_s\":\"\"}\$' && mtext | grep -q '151.80.7.1' && mtext | grep -q 'ama isteği CDN getirmedi' && ! mtext | grep -q 'ölçülemedi:' && ! grep -q 'CDN arkasından gelen (Geçmiş' '$R/autogroup.log'"
h52k h52lsv; kok_on && { vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"; h52m; quiet; run --digest > "$W/out/h52lsv.dg" 2>&1; }
mcheck "H52 LiteSpeed aracı satırı (bağlanan 127.0.0.1 = WebShield) + WebShield PEER: aracı üzerinden — olay via 1, aracı izinli servisin adıyla (QUIC.cloud), bildirim yok, özet 0" \
    "h52e | grep -q '\"via\":1,\"via_s\":\"QUIC.cloud (65.109.39.175)\",\"vx\":0,' && ! amtext | grep -q 'ihlal edilen servisi kapatırken' && grep -q 'CDN arkasından gelen (Geçmiş.e yazıldı, bildirilmez)' '$R/autogroup.log' && grep -q '· 0 ban altında ihlal kaydı' '$W/out/h52lsv.dg'"
mcheck "H52 Kontrol edilecekler satırı aynı alanlarla (via / via_s SONDA)" "rvrow 151.80.7.1 | grep -q '\"type\":\"under_ban\".*\"via\":1,\"via_s\":\"QUIC.cloud (65.109.39.175)\",\"vx\":0,\"vq\":\"\"'"
h52k h52lsl; kok_on && { vl LS_VIA 151.80.7.1 >> "$R/error_log"; h52m; quiet; }
mcheck "H52 yalnız yerel vekil (LiteSpeed bağlanan 127.0.0.1) + WebShield günlüğü yok: karar vermez → ölçülemedi, bildirilir (bakılan kaynaklar, okunamayan işaretli)" \
    "h52e | grep -q '\"via\":0,\"via_s\":\"\",\"vx\":1,\"vq\":\"$R/error_log, $R/ws.log (-)\",\"vu\":0,\"vu_s\":\"\"}\$' && mtext | grep -qF 'İsteği kimin getirdiği ölçülemedi: 151.80.7.1 (bakılan: $R/error_log, $R/ws.log (okunamadı))'"
h52k h52ap0; kok_on && { vl AP_RIP0 151.80.7.1 >> "$R/error_log"; single 151.80.7.1 mod_security "$(pdt now)"; quiet; }
mcheck "H52 Apache port 0 ([client ADRES:0], mod_remoteip): aracı üzerinden, aracının adresi yazılmamış ('?') → bildirilmez" \
    "h52e | grep -q '\"via\":1,\"via_s\":\"?\",\"vx\":0,' && [ ! -e '$R/mails/01.eml' ]"
h52k h52apd; kok_on && { vl AP_DIRECT 151.80.7.1 >> "$R/error_log"; single 151.80.7.1 mod_security "$(pdt now)"; quiet; }
mcheck "H52 Apache gerçek port ([client ADRES:port]): doğrudan → bildirilir" "h52e | grep -q '\"via\":0,\"via_s\":\"\",\"vx\":0,' && mtext | grep -q '151.80.7.1'"
h52k h52old; kok_on && { vl AP_DIRECT 151.80.7.1 | sed -E "s/^\[[^]]+\]/[$(LC_ALL=C date -d '-3 hours' '+%a %b %d %H:%M:%S.000000 %Y')]/" >> "$R/error_log"; h52m; quiet; }
mcheck "H52 pencere: banın sayım penceresinden (LF_INTERVAL + 2 dk) eski doğrudan satır sayılmaz → ölçülemedi" "h52e | grep -q '\"via\":0,\"via_s\":\"\",\"vx\":1,'"
mkm h52ssh 1; kok_on && { printf '%s\n' "151.80.7.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"; quiet; cvback 172800; single 151.80.7.1 sshd "$(pdt now)"; quiet; }
mcheck "H52 web sınıfı olmayan ban (SSH) için soru sorulmaz: via 0 / vx 0, bildirilir (bugünkü gibi)" "h52e | grep -q '\"via\":0,\"via_s\":\"\",\"vx\":0,\"vq\":\"\",\"vu\":0,\"vu_s\":\"\"}\$' && mtext | grep -q '151.80.7.1' && ! mtext | grep -q 'ölçülemedi'"
h52k h52mix sl; kok_on && { vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"; h52m; h52m _ 8; quiet; }
mcheck "H52 karışık kayıt: olay iki IP'yi taşır (n 2, via 1, vx 1); e-posta ve Slack yalnız aracı üzerinden gelmeyen IP'yi sayar ve listeler, aracı üzerinden gelen tek satırda" \
    "h52e | grep -q '\"n\":2,.*\"via\":1,\"via_s\":\"QUIC.cloud (65.109.39.175)\",\"vx\":1,' && hmt | grep -q '151.80.8.1' && ! hmt | grep -q '151.80.7.1' && hmt | grep -qF \"Ayrıca 1 IP'nin isteğini bir aracı sunucu getirdi (QUIC.cloud (65.109.39.175))\" && [ \$(hsl '151.80.8.1') -ge 1 ] && [ \$(hsl '151.80.7.1') = 0 ] && [ \$(hsl 'aracı sunucu getirdi') -ge 1 ]"
h52k h52slv sl; kok_on && { vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"; h52m; quiet; }
mcheck "H58 Slack yolu: bütün IP'leri aracı üzerinden gelen kayıt Slack'e de gitmez (e-posta yok, Slack kuyruğu / mesajı yok); olay yazılır" \
    "[ \$(uev) = 1 ] && ! amtext | grep -q 'ihlal edilen servisi kapatırken' && [ \$(hsl 'ban altında ihlal') = 0 ] && [ \$(hsl '151.80.7.1') = 0 ] && ! grep -q '151.80.7.1' '$R/var/lib/csf_autogroup/slack_queue' 2>/dev/null"
# aralık banı kapsamasında aynı karar (H60 görmesi bu kökle: aralık kartının sorusu): tam /24 banının içinde aracı üzerinden gelen tekil
mkm h52rng 1; kok_on && { printf '%s\n' "MODSEC_LOG = \"$R/error_log\"" >> "$R/etc/csf/csf.conf"; printf '%s\n' '65.109.39.0/24 # csf_autogroup: service quiccloud' > "$R/etc/csf/csf_autogroup.services.allow"
    printf 'Include %s\n' "$R/etc/csf/csf_autogroup.services.allow" >> "$A"; printf '%s\n' "151.80.7.0/24 # Manually denied - $(pdt '-3 days')" >> "$D"; quiet; cvback 172800
    vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"; h52m; quiet; }
mcheck "H52 aralık banında aynı karar: /24 banının içinde aracı üzerinden gelen tekil → aralığın satırı CDN arkasından gelen (via 1), bildirim yok" \
    "rvrow 151.80.7.0/24 | grep -q '\"type\":\"under_ban\",\"cidr\":\"151.80.7.0/24\",\"ck\":\"ban\".*\"via\":1,\"via_s\":\"QUIC.cloud (65.109.39.175)\"' && ! amtext | grep -q 'ihlal edilen servisi kapatırken'"
# TANINMAYAN ARACI (H66, 1.19.28): aracı ancak izin listesindeyse (izinli servis, csf.allow …) ya da "?" (Apache port 0) ise sessiz sayılır. Saldırgan
# doğrudan bağlanıp istemci adresi başlığına başka adres yazarsa LiteSpeed "[SALDIRGAN:port>SAHTE#…]" yazar (via-ornek.txt LS_VIA, bağlanan
# 203.0.113.50): kayıt ban altında ihlal olarak bildirilir, olayın sonunda vu / vu_s. H64: aracının adı çakışan BÜTÜN izin kayıtlarından (elle
# csf.allow satırı önce gelse de). H68: aynı servisin iki adresi adıyla bir kez. H65: "ölçülemedi" önbelleği kaynak imzasıyla
h66e() { grep '"type":"under_ban"' "$(EVF)" | tail -n 1; }
h52k h66u; kok_on && { vl LS_VIA 151.80.7.1 203.0.113.50 >> "$R/error_log"; h52m; quiet; run --digest > "$W/out/h66u.dg" 2>&1; }
mcheck "H66 tanınmayan aracı (bağlanan adres izin listesinde değil): bildirilir, olayın sonunda vu 1 / vu_s adres, via 0; günlükte ban altında ihlal, özet sayar" \
    "h66e | grep -q '\"via\":0,\"via_s\":\"\",\"vx\":0,\"vq\":\"\",\"vu\":1,\"vu_s\":\"203.0.113.50\"}\$' && mtext | grep -q '151.80.7.1' && mtext | grep -qF \"1 IP'nin isteğini izin listesinde olmayan bir adres getirdi (203.0.113.50)\" && grep -q 'Ban altında ihlal (Geçmiş.e yazıldı)' '$R/autogroup.log' && ! grep -q 'CDN arkasından gelen (Geçmiş' '$R/autogroup.log' && grep -q '· 1 ban altında ihlal kaydı' '$W/out/h66u.dg'"
mcheck "H66 Kontrol edilecekler satırı aynı alanlarla (vu / vu_s SONDA; panelin rozeti ban altında ihlal: via < n)" "rvrow 151.80.7.1 | grep -q '\"type\":\"under_ban\".*\"via\":0,\"via_s\":\"\",\"vx\":0,\"vq\":\"\",\"vu\":1,\"vu_s\":\"203.0.113.50\"'"
h52k h66mix sl; kok_on && { vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"; vl LS_VIA 151.80.8.1 203.0.113.50 >> "$R/error_log"; h52m; h52m _ 8; quiet; }
mcheck "H66 karışık kayıt: tanınan aracıyla gelen sessiz (via 1, QUIC.cloud), tanınmayanla gelen bildirilir (vu 1); e-posta ve Slack yalnız 151.80.8.1'i listeler, iki açıklama satırı" \
    "h66e | grep -q '\"n\":2,.*\"via\":1,\"via_s\":\"QUIC.cloud (65.109.39.175)\",\"vx\":0,\"vq\":\"\",\"vu\":1,\"vu_s\":\"203.0.113.50\"}\$' && hmt | grep -q '151.80.8.1' && ! hmt | grep -q '151.80.7.1' && hmt | grep -qF 'izin listesinde olmayan bir adres getirdi (203.0.113.50)' && hmt | grep -qF \"Ayrıca 1 IP'nin isteğini bir aracı sunucu getirdi (QUIC.cloud (65.109.39.175))\" && [ \$(hsl 'izin listesinde olmayan') -ge 1 ]"
h52k h66man; kok_on && { printf '%s\n' '203.0.113.50 # ofis vekili' >> "$A"; vl LS_VIA 151.80.7.1 203.0.113.50 >> "$R/error_log"; h52m; quiet; }
mcheck "H66 aracı elle csf.allow'da: tanınır (ad yok, yalnız adres) → CDN arkasından gelen, bildirilmez" \
    "h66e | grep -q '\"via\":1,\"via_s\":\"203.0.113.50\",\"vx\":0,\"vq\":\"\",\"vu\":0,\"vu_s\":\"\"}\$' && [ ! -e '$R/mails/01.eml' ] && grep -q 'CDN arkasından gelen (Geçmiş.e yazıldı, bildirilmez)' '$R/autogroup.log'"
h52k h64; kok_on && { sed -i '1i 65.109.39.175 # elle eklenen QUIC.cloud adresi' "$A"; vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"; h52m; quiet; }
mcheck "H64 aracı hem elle csf.allow'da (önce) hem izinli servis listesinde: ad bütün çakışan kayıtlardan bulunur (QUIC.cloud)" \
    "h66e | grep -q '\"via\":1,\"via_s\":\"QUIC.cloud (65.109.39.175)\",'"
# (ülke banında Kontrol satırı IP başına: iki adres aynı IP'nin iki isteğinde — WebShield iki ayrı PEER; olay iki IP'li kayıtta da aynı yazım)
h52k h68; kok_on && { vl LS_VIA 151.80.7.1 >> "$R/error_log"; vl WS 151.80.7.1 >> "$R/ws.log"; vl WS 151.80.7.1 65.109.39.176 >> "$R/ws.log"
    vl LS_VIA 151.80.8.1 >> "$R/error_log"; vl WS 151.80.8.1 65.109.39.176 >> "$R/ws.log"; h52m; h52m _ 8; quiet; }
mcheck "H68 aynı izinli servisin iki adresi adıyla bir kez: QUIC.cloud (65.109.39.175, 65.109.39.176) — olay ve Kontrol satırı" \
    "h66e | grep -q '\"n\":2,.*\"via\":2,\"via_s\":\"QUIC.cloud (65.109.39.175, 65.109.39.176)\",' && rvrow 151.80.7.1 | grep -q '\"via_s\":\"QUIC.cloud (65.109.39.175, 65.109.39.176)\"'"
# H65: ban 10 dk önce (önbelleğe girer: pencere kapandı), WebShield günlüğü yok → ölçülemedi, imzalı saklanır; imzası silinen (eski biçim) satır
# durum isteğinde yeniden sorulur ve imzayla yazılır; günlük okunur olunca (imza değişir) aynı ban için yeniden sorulur → aracı üzerinden
h65w() { vl WS 151.80.7.1 | sed -E "s#\[[0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9:]{8} [-+][0-9]{4}\]#[$(LC_ALL=C date -d '-10 minutes' '+%d/%b/%Y:%H:%M:%S %z')]#"; }
h52k h65; if kok_on; then vl LS_MODSEC 151.80.7.1 >> "$R/error_log"; single 151.80.7.1 mod_security "$(pdt '-10 minutes')"; quiet
    VF="$R/var/lib/csf_autogroup/via"; cp "$VF" "$W/out/h65.v1" 2>/dev/null
    sed -i -E 's/^([^|]*\|[^|]*\|unk\|[^|]*)\|.*$/\1/' "$VF" 2>/dev/null; run --status --json > /dev/null 2>&1; cp "$VF" "$W/out/h65.v2" 2>/dev/null
    h65w > "$R/ws.log"; run --status --json > "$W/out/h65.st" 2>/dev/null; cp "$VF" "$W/out/h65.v3" 2>/dev/null; fi
mcheck "H65 ölçülemedi sonucu kaynak imzasıyla saklanır; imzasız eski satır yeniden sorulup imzalanır; kaynak okunur olunca aynı ban yeniden ölçülür (aracı üzerinden)" \
    "grep -q '^151.80.7.1|[0-9]*|unk||.*ws.log (-)\$' '$W/out/h65.v1' && grep -q '^151.80.7.1|[0-9]*|unk||.*ws.log (-)\$' '$W/out/h65.v2' && grep -q '^151.80.7.1|[0-9]*|via|65.109.39.175|\$' '$W/out/h65.v3' && grep -o '\"review\":.*' '$W/out/h65.st' | grep -q '\"via\":1,\"via_s\":\"QUIC.cloud (65.109.39.175)\"'"
# IPv6 ikizi: Apache "[client ADRES:0] [peer BAĞLANAN:port]" (via-ornek.txt AP_ELF_RIP0 biçimi); bağlanan izin listesinde değil → bildirilir;
# bağlanan IPv6 adresi csf.allow'da → tanınır (v6_alw_has)
v6vu() {    # AD BAĞLANAN [izin] → 2001:db8:60:1::b ModSecurity'den banlandı, isteği BAĞLANAN getirdi
    v6ubk "$1" 1; kok_on || return 0
    printf '%s\n' "MODSEC_LOG = \"$R/error_log\"" >> "$R/etc/csf/csf.conf"
    [ -n "${3:-}" ] && printf '%s\n' "$2 # vekil" >> "$A"
    local ta tn; ta=$(LC_ALL=C date '+%a %b %d %H:%M:%S.000000 %Y'); tn=$(LC_ALL=C date '+%a %b %d %H:%M:%S %Y')
    printf '%s\n' "[$ta] [-:error] [pid 3] [client 2001:db8:60:1::b:0] [peer $2:41558] [client 2001:db8:60:1::b] ModSecurity: Access denied with code 403 (phase 1). String match \"x\" at REQUEST_URI. [file \"/etc/x.conf\"] [line \"1\"] [id \"990052\"] [hostname \"www.site6.example\"] [uri \"/x\"] [unique_id \"a\"]" >> "$R/error_log"
    printf '%s\n' "2001:db8:60:1::b # lfd: (mod_security) mod_security (id:990052) triggered by 2001:db8:60:1::b (Unknown): 1 in the last 3600 secs - $tn" >> "$D"
    quiet; run --status --json > "$W/out/$1.st" 2>/dev/null
}
v6vu v6vu 203.0.113.50
mcheck "H66 IPv6 ikizi: bağlanan izin listesinde değil → olayın sonunda vu 1 / vu_s (kind'dan sonra), e-postada açıklama satırı, Kontrol satırı aynı" \
    "grep -q '\"type\":\"under_ban\",\"cidr\":\"2001:db8:60::/48\".*\"kind\":\"net6\",\"via\":0,\"via_s\":\"\",\"vx\":0,\"vq\":\"\",\"vu\":1,\"vu_s\":\"203.0.113.50\"}\$' \"\$(EVF)\" && amtext | grep -qF 'izin listesinde olmayan bir adres getirdi (203.0.113.50)' && python3 -c 'import sys, json; R = [x for x in json.load(open(sys.argv[1]))[\"v6\"][\"rv\"] if x[\"type\"] == \"under_ban\" and x[\"cidr\"] == \"2001:db8:60::/48\"]; sys.exit(0 if R and R[0][\"vu\"] == 1 and R[0][\"vu_s\"] == \"203.0.113.50\" and list(R[0])[-1] == \"vu_s\" else 1)' '$W/out/v6vu.st'"
v6vu v6vk 2001:db8:ff0::7 izin
mcheck "H66 IPv6 aracı csf.allow'da (IPv6 izin satırı): tanınır → CDN arkasından gelen (via 1, vu 0), bildirilmez" \
    "grep -q '\"type\":\"under_ban\",\"cidr\":\"2001:db8:60::/48\".*\"kind\":\"net6\",\"via\":1,\"via_s\":\"2001:db8:ff0::7\",\"vx\":0,\"vq\":\"\",\"vu\":0,\"vu_s\":\"\"}\$' \"\$(EVF)\" && ! amtext | grep -q 'ihlal edilen servisi kapatırken'"
if [ -n "${AG_KOK:-}" ]; then            # süzgeçli koşu: ekran tablosu ve K7 bütün kökleri ister; yalnız süzgeçteki köklerin işleri
    RC=0
    { [ -s "$W/out/bkl-inside.json" ] || [ -s "$W/out/abuse-lookup.json" ]; } && { node "$(wp "$H/kapsama-ad.js")" "$(wp "${AG_JS:-$REPO/whm/assets/ag.js}")" "$(wp "$W/out/bkl-inside.json")" "$(wp "$W/out/abuse-lookup.json")" "$(wp "$W/out/abuse-inside.json")" || RC=1; }
    printf '\nMotor kuralları (süzgeç %s; %s kural süzgeç dışı, atlandı)\n%s' "$AG_KOK" "$SKIPN" "$ML"
    [ "$MF" -gt 0 ] && { echo "$MF motor kuralı ihlali"; exit 1; }
    exit $RC
fi
node "$(wp "$H/render.js")" "$(wp "$REPO/whm/assets/ag.js")" "$(wp "$W/out")" "$@"; RC=$?
ilerle "ekran tablosu bitti (çıkış $RC); K7 durum çıktıları"
# K7 bütün köklerde: liste satırı menüsü = Geçmiş menüsü (menu-esit.js). Yalnız listede satır doğurabilecek kökler (~4 dk)
mkdir -p "$W/k7"
# kökler bağımsız (her biri kendi durum dizini; --status yazmaz): işlemci sayısı kadar paralel. Ölçüldü (2026-12-03): sırayla 315 kök
# ~1,4 sn'den 446 sn, durum tablosunun %28'i
for R in "$W"/roots/*; do
    grep -q -E 'warn|skip_wl|allow_|part_open|add24|temp24|manual_ban' "$R/var/lib/csf_autogroup/events.jsonl" 2>/dev/null || [ -s "$R/etc/csf/csf.deny" ] || continue
    printf '%s\n' "$R"
done > "$W/k7.list"
ilerle "K7 $(grep -c . "$W/k7.list") kök, $(nproc) paralel"
W="$W" xargs -a "$W/k7.list" -d '\n' -P "$(nproc)" -I{} bash -c 'r="$1"; env SIM_ROOT="$r" PATH="$r/bin:$W/bin:/usr/bin:/bin" AG_BY=root bash "$r/app/csf_autogroup.sh" --status --json > "$W/k7/${r##*/}.json" 2>/dev/null' _ {}
ilerle "K7 karşılaştırma (menu-esit.js)"
node "$(wp "$H/menu-esit.js")" "$(wp "${AG_JS:-$REPO/whm/assets/ag.js}")" "$(wp "$W/k7")" || RC=1   # AG_JS: kuralı eski panelle sınamak için
ilerle "kapsama adları (kapsama-ad.js)"
node "$(wp "$H/kapsama-ad.js")" "$(wp "${AG_JS:-$REPO/whm/assets/ag.js}")" "$(wp "$W/out/bkl-inside.json")" "$(wp "$W/out/abuse-lookup.json")" "$(wp "$W/out/abuse-inside.json")" || RC=1
printf '\nMotor kuralları\n%s' "$ML"
[ "$MF" -gt 0 ] && { echo "$MF motor kuralı ihlali"; exit 1; }
exit $RC
