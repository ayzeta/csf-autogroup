#!/bin/bash
# Motorun küçük yardımcıları, motordan çıkarılarak tek başına sınanır.
#   bash tests/senaryo/birim.sh
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
eval "$(awk '/^port_in\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
F=0; N=0
t() { N=$((N + 1)); if port_in "$1" "$2"; then r=1; else r=0; fi
      if [ "$r" = "$3" ]; then echo "  ✓ port_in $1 «$2» → $r"; else F=$((F + 1)); echo "  ✗ port_in $1 «$2» → $r (beklenen $3)"; fi; }
t 443 ",80,443," 1
t 22 ",80,443," 0
t 1500 ",80,1000:2000," 1
t 2001 ",80,1000:2000," 0
t 30000_35000 ",80,30000:40000," 1
t 30000_35000 ",80,31000:40000," 0
t 30000:35000 ",30000:35000," 1
t abc ",80," 0
# cron ortamı (PATH=/usr/bin:/bin): motor başında /usr/sbin eklenmeli (ipset, iptables orada)
N=$((N + 1)); P=$(env -i PATH=/usr/bin:/bin bash -c "$(sed -n '1,/^VERSION=/p' "$REPO/csf_autogroup.sh")"$'\n''echo "$PATH"')
case ":$P:" in *:/usr/sbin:*) echo "  ✓ cron PATH'inde /usr/sbin eklenir";; *) F=$((F + 1)); echo "  ✗ cron PATH'inde /usr/sbin yok: $P";; esac
# Türkçe modda harf sınıfı: tr_TR'de büyük I küçülünce ı olur (sunucuda ölçüldü) → motorun ayarıyla (tr_ctype) awk tolower, bash ${c,,},
# grep -i ve sebep sınıflaması İngilizce kuralla çalışmalı. Sınamak için tr_TR yerel ayarı kurulu olmalı (AlmaLinux: glibc-langpack-tr)
if locale -a 2>/dev/null | grep -qix 'tr_TR.utf8'; then
    eval "$(awk '/^tr_ctype\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
    AWK_CLS=$(awk "/^AWK_CLS='/{f=1} f{print} f && /^}'\$/{exit}" "$REPO/csf_autogroup.sh" | sed "1s/^AWK_CLS='//; \$s/'\$//")
    trk() { ( unset LC_ALL; export LANG=tr_TR.UTF-8 LC_COLLATE=C; [ "$1" = motor ] && tr_ctype
              c=IT; printf '%s|%s|%s|%s' "$(echo 'IMAP IT' | awk '{ print tolower($0) }')" "${c,,}" "$(echo 'IMAP' | grep -ci imap)" \
                  "$(awk -v r='Failed IMAP login from 1.2.3.4 - ignored' "$AWK_CLS"' BEGIN { print cls(r) }')" ); }
    N=$((N + 1)); r=$(trk motor); d=$(trk duz)
    if [ "$r" = "imap it|it|1|mread" ]; then echo "  ✓ Türkçe modda harf çevirisi İngilizce kuralla: $r (düz tr_TR: $d)"
    else F=$((F + 1)); echo "  ✗ Türkçe modda harf çevirisi: $r (beklenen imap it|it|1|mread; düz tr_TR: $d)"; fi
    N=$((N + 1)); [ "$d" != "$r" ] && echo "  ✓ sınama duyarlı: düz tr_TR farklı sonuç verir" || { F=$((F + 1)); echo "  ✗ düz tr_TR de aynı sonucu verdi: sınama hatayı yakalamaz"; }
else
    echo "  ⚠ tr_TR.utf8 yerel ayarı kurulu değil: Türkçe mod harf çevirisi sınanmadı (dnf install glibc-langpack-tr)"
fi
# kaynak süzgeci (tools/src-filter.pl) ve sayfadaki bağlantı (cloud-ban.sh link_re): örnekler sağlayıcıların GERÇEK dosyalarından
# kesildi (tests/senaryo/ornek; 2026-11-05, satır biçimi korunarak). Tam dosyalarda genel süzgeç eski ada bağlı awk ile aynı aralıkları
# verdi (AWS 1904, Azure 2598).
O="$H/ornek"; SF="$REPO/tools/src-filter.pl"
# metinleri Türkçe sınanır (1.16.36'dan beri araç metni MSG_LANG'la: dil sabitlenir, yoksa kopyadaki config.env'e göre değişirdi)
MSG_LANG=tr; UA=test; . "$REPO/tools/fetch-lib.sh"     # indirme kitaplığı (1.15.134: kiralık listeler ve izinli servisler ortak; önce cloud-ban.sh'tan kesiliyordu)
sz() { local exp="$1" lab="$2"; shift 2; N=$((N + 1)); local r; r=$("$@" | ipv4_list 10 | paste -sd' ' -)
       if [ "$r" = "$exp" ]; then echo "  ✓ süzgeç: $lab → $r"; else FAILS=$((FAILS + 1)); echo "  ✗ süzgeç: $lab → «$r» (beklenen «$exp»)"; fi; }
FAILS=0
# sınırdan geniş aralık alınmaz ve SAYILIR (1.16.45; önce sessizce düşüyordu): /8 ve iki kez yazılmış /9 → 2 farklı aralık; /33 geçersiz
N=$((N + 1)); WF=$(mktemp); r=$(printf '1.0.0.0/8 2.0.0.0/9 2.0.0.0/9 3.0.0.0/24 4.0.0.0/33\n' | IPV4_WIDE_F="$WF" ipv4_list 10 | paste -sd' ' -); w=$(cat "$WF" 2>/dev/null); rm -f "$WF"
if [ "$r" = "3.0.0.0/24" ] && [ "$w" = 2 ]; then echo "  ✓ ipv4_list: /10'dan geniş 2 farklı aralık alınmadı ve sayıldı"; else FAILS=$((FAILS + 1)); echo "  ✗ ipv4_list geniş aralık sayımı: «$r» sayı «$w» (beklenen 3.0.0.0/24, 2)"; fi
sz "23.254.120.0/21 3.5.140.0/22" "AWS j:service=EC2 (AMAZON kaydı alınmaz)" perl "$SF" 'j:service=EC2' < "$O/aws-ip-ranges.json"
sz "23.254.120.0/21 3.4.12.4/32 3.5.140.0/22" "AWS süzgeçsiz: dosyadaki her aralık" cat "$O/aws-ip-ranges.json"
sz "4.144.0.0/14 4.148.0.0/15 4.150.0.0/18" "Azure j:name=AzureCloud (AzureCloud.westus bloğu alınmaz)" perl "$SF" 'j:name=AzureCloud' < "$O/azure-servicetags.json"
sz "24.144.64.0/22 24.144.68.0/22 24.144.80.0/20" "DigitalOcean CSV t:,US, (kodlu; NL satırları alınmaz)" perl "$SF" 't:%2CUS%2C' < "$O/digitalocean-geo.csv"
sz "" "JSON olmayan dosyada JSON süzgeci: boş (liste korunur)" perl "$SF" 'j:service=EC2' < "$O/digitalocean-geo.csv"
N=$((N + 1)); link_re "download.microsoft.com/*ServiceTags_Public_*.json"; L=$(grep -oE "$REPLY" "$O/microsoft-indirme-sayfasi.html" | head -n 1)
case "$L" in https://download.microsoft.com/download/*/ServiceTags_Public_*.json) echo "  ✓ sayfadaki bağlantı: Microsoft sayfasından $L";; *) FAILS=$((FAILS + 1)); echo "  ✗ sayfadaki bağlantı bulunamadı: «$L»";; esac
N=$((N + 1)); if link_re 'a]b'; then FAILS=$((FAILS + 1)); echo "  ✗ hatalı bağlantı deseni kabul edildi"; else echo "  ✓ hatalı bağlantı deseni reddedilir"; fi
# koşul üst nesnede de sağlanabilir: Oracle'da "region" bölge nesnesinde, "tags" aralık nesnesinde (gerçek Oracle dosyasından kesildi)
sz "79.76.96.0/19 89.168.64.0/18" "Oracle j:region=eu-frankfurt-1&tags=OCI (OSN ve öteki bölge alınmaz)" perl "$SF" 'j:region=eu-frankfurt-1&tags=OCI' < "$O/oracle-ip-ranges.json"
sz "139.177.96.0/21 40.233.0.0/19 79.76.96.0/19 89.168.64.0/18" "Oracle j:tags=OCI (dizi içinde değer)" perl "$SF" 'j:tags=OCI' < "$O/oracle-ip-ranges.json"
# sayfadaki bağlantı göreli de olabilir: Cloudflare sayfası "/ips-v4/#" yazıyor, Microsoft mutlak adres (iki gerçek sayfa, ağsız)
for pl in "cloudflare-ips-sayfasi.html|https://www.cloudflare.com/ips/|www.cloudflare.com/ips-v4|https://www.cloudflare.com/ips-v4" \
          "microsoft-indirme-sayfasi.html|https://www.microsoft.com/en-us/download/details.aspx?id=56519|download.microsoft.com/*ServiceTags_Public_*.json|https://download.microsoft.com/download/"; do
    IFS='|' read -r pf pu pd pe < <(printf '%s\n' "$pl"); N=$((N + 1))
    curl() { cat "$O/$pf"; }; page_link "$pu" "$pd"; unset -f curl
    case "$REPLY" in "$pe"*) echo "  ✓ sayfadaki bağlantı ($pf): $REPLY";; *) FAILS=$((FAILS + 1)); echo "  ✗ sayfadaki bağlantı ($pf): «$REPLY» (beklenen $pe…)";; esac
done
# motorun hazır listeler için ürettiği satır: varsayılan süzgeç ve desen (değiştirilmiş adres yazılınca süzgeç korunur)
for f in cloud_urls cloud_flt cloud_link cloud_srcline cloud_srclist cloud_probe; do eval "$(awk "/^$f\\(\\) \\{/{f=1} f{print} f && /^}\$/{exit}" "$REPO/csf_autogroup.sh")"; done
N=$((N + 1)); CLOUD_SOURCES=aws,azure,gcp; CLOUD_URLS="aws|https://ornek.com/a.json"; CLOUD_EXTRA=""; cloud_srclist
EXP=$'aws|https://ornek.com/a.json|j:service=EC2\nazure|https://www.microsoft.com/en-us/download/details.aspx?id=56519|j:name=AzureCloud|download.microsoft.com/*ServiceTags_Public_*.json\ngcp|https://www.gstatic.com/ipranges/cloud.json\n'
if [ "$REPLY" = "$EXP" ]; then echo "  ✓ motor: hazır AWS / Azure satırı varsayılan süzgeç ve desenle"; else FAILS=$((FAILS + 1)); echo "  ✗ motor satırları: $(printf '%s' "$REPLY" | tr '\n' ' ')"; fi
# seçili OLMAYAN hazır liste de (panelin "N ihlal eden IP bu listede" sayısı için indirilir) aynı satırla indirilir: süzgeç ve desen
# dahil. Araç yerine SRC'yi dosyaya yazan taklit konur.
N=$((N + 1)); PD=$(mktemp -d); mkdir -p "$PD/tools"; printf 'printf "%%s" "$SRC" > "%s/src"\n' "$PD" > "$PD/tools/cloud-ban.sh"
SELF_DIR="$PD" CLOUD_DIR="$PD/c" LOG_FILE=/dev/null CLOUD_CATALOG="aws azure gcp" CLOUD_ACTIVE="gcp" cloud_probe
CLOUD_SOURCES=aws,azure; cloud_srclist
if [ -s "$PD/src" ] && [ "$(cat "$PD/src")" = "$(printf '%s' "$REPLY")" ]; then echo "  ✓ motor: seçili olmayan liste de aynı satırla indirilir (süzgeç, desen)"; else FAILS=$((FAILS + 1)); echo "  ✗ seçili olmayan liste satırları: $(tr '\n' ' ' < "$PD/src" 2>/dev/null)"; fi
rm -rf "$PD"
F=$((F + FAILS))
if command -v node >/dev/null 2>&1; then
    N=$((N + 1)); r=$(node "$H/ayar-deseni.js" "$REPO/whm/assets/ag.js" 2>&1 | tail -n 1)
    case "$r" in *" 0 beklenmeyen") echo "  ✓ panelin ayar doğrulaması (süzgeçli satırlar): $r";; *) F=$((F + 1)); echo "  ✗ panelin ayar doğrulaması: $r";; esac
fi
# liste yenileme zamanı (due_at): REFRESH_HOUR saatse son yenilemenin gününden GÜN takvim günü geçince o saatten sonraki ilk turda;
# saat kaçtıysa (bir gün daha geçti) beklemez; "off" tam GÜN×24 saat. Saat taklidi: date'e -d verilmezse ŞİMDİ'nin anı kullanılır
eval "$(awk '/^due_at\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
date() { case " $* " in *" -d "*) command date "$@" ;; *) command date -d "@$SIMDI" "$@" ;; esac; }
dz() { # TZ ŞİMDİ SON GÜN SAAT BEKLENEN AÇIKLAMA
    N=$((N + 1)); local r; r=$(export TZ="$1"; SIMDI=$(command date -d "$2" +%s); REFRESH_HOUR="$5"
        due_at "$(command date -d "$3" +%s)" "$4" && echo 1 || echo 0)
    if [ "$r" = "$6" ]; then echo "  ✓ yenileme zamanı: $7 → $r"; else F=$((F + 1)); echo "  ✗ yenileme zamanı: $7 → $r (beklenen $6)"; fi; }
dz UTC "2026-11-08 03:59" "2026-11-07 02:00" 1 4 0 "dün 02:00, saat 4, şimdi 03:59: beklenir"
dz UTC "2026-11-08 04:00" "2026-11-07 02:00" 1 4 1 "dün 02:00, saat 4, şimdi 04:00: yenilenir"
dz UTC "2026-11-08 23:50" "2026-11-08 01:00" 1 4 0 "bugün 01:00 yenilendi: ertesi güne kadar yok"
dz UTC "2026-11-08 02:00" "2026-11-06 05:00" 1 4 1 "iki gün önce: saat kaçmış, beklemeden yenilenir"
dz UTC "2026-11-08 04:10" "2026-11-05 04:30" 3 4 1 "3 günde bir: 3. gün saat 4'ten sonra"
dz UTC "2026-11-07 10:00" "2026-11-05 04:30" 3 4 0 "3 günde bir: 2. gün yenilenmez"
dz UTC "2026-11-08 00:30" "2026-11-07 23:30" 1 0 1 "saat 0: gece yarısından sonraki ilk tur"
dz UTC "2026-11-08 02:00:36" "2026-11-07 02:00:37" 1 off 0 "saat yok: 24 saat dolmadan yenilenmez"
dz UTC "2026-11-08 02:00:37" "2026-11-07 02:00:37" 1 off 1 "saat yok: tam 24 saatte yenilenir"
dz Europe/Berlin "2026-10-26 04:00" "2026-10-25 05:00" 1 4 1 "yaz saati bitiminden sonraki gün (25 saatlik gece yarısı farkı)"
dz Europe/Berlin "2026-03-30 04:00" "2026-03-29 05:00" 1 4 1 "yaz saati başlangıcından sonraki gün (23 saatlik fark)"
unset -f date
# Tur süresi ipucunun "yenilendi" işareti (rf_mark): aracın GERÇEK durum dosyasından. cloud-ban.sh yalnız indirir (NOAPPLY): bir liste
# yerel dosyadan iner, öbürü bağlantı reddiyle düşer → "1/2". Durum dosyası bu turda yazılmadıysa (araç zaman aşımında öldürüldü)
# eski başarılı satırlar sayılmaz → "0/2"; dosya yoksa "0/0". Önce çağrılmış olması yetiyordu: başarısız indirme de "yenilendi" yazacaktı
eval "$(awk '/^rf_mark\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
TD=$(mktemp -d); printf '203.0.113.0/24\n198.51.100.0/24\n' > "$TD/liste.txt"
rfm() { N=$((N + 1)); RF_JOBS=""; rf_mark cloud "$2"; if [ "$RF_JOBS" = "$3" ]; then echo "  ✓ yenileme işareti: $1 → $RF_JOBS"; else F=$((F + 1)); echo "  ✗ yenileme işareti: $1 → $RF_JOBS (beklenen $3)"; fi; }
RUN_T0=$(date +%s)
SRC="iyi|file://$TD/liste.txt"$'\n'"kotu|https://127.0.0.1:9/yok" CACHE="$TD/c" LOG_FILE=/dev/null NOAPPLY=1 bash "$REPO/tools/cloud-ban.sh" >/dev/null 2>&1
rfm "biri indi, biri bağlantı reddi" "$TD/c/status" "cloud:1/2"
RUN_T0=$(( $(date +%s) + 60 )); rfm "durum dosyası bu turda yazılmadı (zaman aşımı)" "$TD/c/status" "cloud:0/2"
rfm "durum dosyası yok" "$TD/c/yok" "cloud:0/0"
# zaman aşımı (st_fail_mark): araç GERÇEKTEN öldürülür (yanıt vermeyen adres, timeout 2) → durum dosyası yazılmaz; önceki başarılı
# satırlar "timeout" hatası ve ilk hata zamanı alır (bildirim ve panel aynı dosyayı okur), daha önce düşen listenin ilk hata zamanı korunur
eval "$(awk '/^st_fail_mark\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
k0=$(cut -d'|' -f5 < <(grep '^kotu|' "$TD/c/status")); sleep 1; T1=$(date +%s)
SRC="iyi|https://10.255.255.1/x"$'\n'"kotu|https://10.255.255.1/y" CACHE="$TD/c" LOG_FILE=/dev/null NOAPPLY=1 timeout 2 bash "$REPO/tools/cloud-ban.sh" >/dev/null 2>&1
N=$((N + 1)); m=$(stat -c %Y "$TD/c/status")
if [ "$m" -lt "$T1" ]; then echo "  ✓ zaman aşımı: araç öldürüldü, durum dosyası yazılmadı"; else F=$((F + 1)); echo "  ✗ zaman aşımı sınanamadı: araç durum dosyasını yazdı (adres yanıt verdi?)"; fi
st_fail_mark "$TD/c/status" "$T1"; RUN_T0=$T1
N=$((N + 1)); i=$(grep '^iyi|' "$TD/c/status"); k=$(grep '^kotu|' "$TD/c/status")
if [ "$(cut -d'|' -f4 <<< "$i")" = timeout ] && [ "$(cut -d'|' -f5 <<< "$i")" -ge "$T1" ] && [ -s "$TD/c/iyi.fail" ] && [ "$(cut -d'|' -f5 <<< "$k")" = "$k0" ] && [ "$k0" -gt 0 ]; then
    echo "  ✓ zaman aşımı: listelere hata ve ilk hata zamanı yazıldı, önceki ilk hata korundu"
else F=$((F + 1)); echo "  ✗ zaman aşımı işareti: iyi=«$i» kotu=«$k» (önceki ilk hata $k0)"; fi
rfm "zaman aşımından sonra" "$TD/c/status" "cloud:0/2"
rm -rf "$TD"
# Yarıda kesilen indirme (1.15.112): gerçek HTTP bağlantısıyla (kesik-sunucu.py). Önceki liste 10 önek; kesik yanıt 8, yarım JSON 7 önek
# taşıyor — ikisi de önceki listenin yarısından büyük, eski "curl | ayrıştırıcı" boru hattı bunları eksik liste olarak kabul ediyordu.
# Şimdi curl'ün çıkış kodu ve JSON bütünlüğü denetlenir: önceki liste korunur, günlükte sebep yazar. Tam yanıt kabul edilir.
if command -v python3 >/dev/null 2>&1; then
    TD=$(mktemp -d); mkdir -p "$TD/c"; python3 "$H/kesik-sunucu.py" "$TD/port" & KP=$!
    for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$TD/port" ] && break; sleep 0.3; done; KS="http://127.0.0.1:$(cat "$TD/port" 2>/dev/null)"
    kes() {   # AD YOL BEKLENEN_SATIR GÜNLÜK_DESENİ
        N=$((N + 1)); for i in $(seq 0 9); do echo "198.51.$((100 + i)).0/24"; done > "$TD/c/g.txt"; : > "$TD/log"
        MSG_LANG=tr SRC="g|$KS/$2" CACHE="$TD/c" LOG_FILE="$TD/log" NOAPPLY=1 bash "$REPO/tools/cloud-ban.sh" >/dev/null 2>&1
        local n; n=$(grep -c . "$TD/c/g.txt")
        if [ "$n" = "$3" ] && { if [ "$4" = - ]; then ! grep -q korunuyor "$TD/log"; else grep -q "$4" "$TD/log"; fi; }; then echo "  ✓ indirme: $1 → liste $n satır"
        else F=$((F + 1)); echo "  ✗ indirme: $1 → liste $n satır (beklenen $3), günlük: $(tr '\n' ' ' < "$TD/log" | cut -c1-160)"; fi
    }
    kes "bağlantı yarıda kesildi (8/12 önek): önceki liste korunur" kesik.json 10 "eksik aktarım"
    kes "yarım JSON (7/12 önek, curl başarılı): önceki liste korunur" yarim.json 10 "yarım ya da bozuk JSON"
    kes "tam yanıt kabul edilir" tam.json 12 -
    # 1.15.133: indirilemeyen listenin SEBEBİ durum dosyasının hata alanında (önce hep "fetch"; panel "indirilemiyor" deyip nedenini
    # söyleyemiyordu — canlıda Apple). Kod → metin motorda fe_text, panelde feText (aynı eşleme)
    kod() {   # AD YOL SÜZGEÇ BEKLENEN_KOD
        N=$((N + 1)); for i in $(seq 0 9); do echo "198.51.$((100 + i)).0/24"; done > "$TD/c/g.txt"; : > "$TD/log"
        SRC="g|$KS/$2${3:+|$3}" CACHE="$TD/c" LOG_FILE="$TD/log" NOAPPLY=1 bash "$REPO/tools/cloud-ban.sh" >/dev/null 2>&1
        local e; e=$(grep '^g|' "$TD/c/status" 2>/dev/null | cut -d'|' -f4)
        if [ "$e" = "$4" ]; then echo "  ✓ indirilemedi sebebi: $1 → «${e:-boş}»"
        else F=$((F + 1)); echo "  ✗ indirilemedi sebebi: $1 → «$e» (beklenen «$4»)"; fi
    }
    kod "sunucu 404 döndü" yok.json "" "http:404"
    kod "bağlantı yarıda kesildi" kesik.json "" "partial"
    kod "yarım JSON" yarim.json "" "badjson"
    kod "süzgeç hiçbir aralık seçmedi" tam.json "j:yok=yok" "noflt"
    kod "tam yanıt: hata yok" tam.json "" ""
    N=$((N + 1))
    if ! fetch_to "$TD/y" "$KS/yavas.json" 1 test && [ "$FETCH_ERR" = "süre aşımı (1 sn)" ] && [ "$FETCH_CODE" = "timeout:1" ] && [ ! -s "$TD/y" ]; then echo "  ✓ indirme: süre aşımı → reddedildi, dosya boş ($FETCH_ERR, $FETCH_CODE)"
    else F=$((F + 1)); echo "  ✗ indirme: süre aşımı → FETCH_ERR «${FETCH_ERR:-}» FETCH_CODE «${FETCH_CODE:-}», dosya $(wc -c < "$TD/y" 2>/dev/null) bayt"; fi
    # motorun metni (bildirim ve günlük): kod → cümle; bilinmeyen / eski "fetch" kaydı "kaydedilmemiş"
    eval "$(awk '/^m\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
    eval "$(awk '/^fe_text\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
    eval "$(grep -m1 '^  M_FE_HTTP=' "$REPO/csf_autogroup.sh")"; eval "$(grep -m1 '^  M_FE_SHRINK=' "$REPO/csf_autogroup.sh")"
    eval "$(grep -m1 '^  M_FE_OLD=' "$REPO/csf_autogroup.sh")"; eval "$(grep -m1 '^  M_FE_EMPTY=' "$REPO/csf_autogroup.sh")"
    for x in "http:403|sunucu HTTP 403 döndü" "shrink:3:40|yalnız 3 IP / aralık geldi, öncekinin (40) yarısından az" "fetch|$M_FE_OLD" "timeout|$M_FE_TOOLTO"; do
        N=$((N + 1)); fe_text "${x%%|*}"
        if [ "$REPLY" = "${x#*|}" ]; then echo "  ✓ fe_text ${x%%|*} → $REPLY"; else F=$((F + 1)); echo "  ✗ fe_text ${x%%|*} → «$REPLY» (beklenen «${x#*|}»)"; fi
    done
    # iki araç da aynı kitaplığı okur (kendi kopyası yok): curl'ü doğrudan çağırmaz, ipv4_list / fetch_to / list_accept tanımlamaz
    N=$((N + 1)); kx=""
    for tf in services-allow.sh cloud-ban.sh; do
        grep -q 'fetch-lib.sh' "$REPO/tools/$tf" || kx+=" $tf: kitaplığı okumuyor"
        grep -qE '^(ipv4_list|link_re|page_link|fetch_to|list_accept)\(\)' "$REPO/tools/$tf" && kx+=" $tf: kopya işlev"
        grep -nE '^[^#]*curl ' "$REPO/tools/$tf" | grep -v 'page_link\|fetch_to' | grep -q . && kx+=" $tf: doğrudan curl"
    done
    if [ -z "$kx" ]; then echo "  ✓ kiralık listeler ve izinli servisler tek indirme kitaplığını kullanır (tools/fetch-lib.sh)"
    else F=$((F + 1)); echo "  ✗ indirme kitaplığı:$kx"; fi
    # gerçekten küçülen liste (1.15.134): aynı küçük sayı üst üste 3 kez gelirse kabul edilir — izinli serviste vardı, kiralık listede
    # yoktu (küçülen kiralık liste hiç güncellenmiyordu). Gerçek araçla, file:// kaynak
    N=$((N + 1)); for i in $(seq 0 9); do echo "198.51.$((100 + i)).0/24"; done > "$TD/c/g.txt"; rm -f "$TD/c/g.shrink" "$TD/c/g.src"   # kaynak tanımı özeti (H50): önceki sınamaların adresi "değişti" sayılmasın
    printf '203.0.113.0/24\n203.0.114.0/24\n' > "$TD/kucuk.txt"; kr=""
    for k in 1 2 3; do SRC="g|file://$TD/kucuk.txt" CACHE="$TD/c" LOG_FILE="$TD/log" NOAPPLY=1 bash "$REPO/tools/cloud-ban.sh" >/dev/null 2>&1; kr+="$(grep -c . "$TD/c/g.txt") "; done
    if [ "$kr" = "10 10 2 " ]; then echo "  ✓ kiralık liste gerçekten küçülünce 3. üst üste aynı indirmede kabul edilir (satır: $kr)"
    else F=$((F + 1)); echo "  ✗ kiralık liste küçülme kuralı: satır sayıları $kr (beklenen 10 10 2)"; fi
    # H50 (1.19.25): yönetici kaynağın ADRESİNİ (tanımını) değiştirdiyse küçülme ilk seferde kabul (önce iki kez reddediliyordu; ölçüm
    # asn\h50-olc-11924.out); aynı tanımla yarıdan fazla küçülme yine reddedilir. Gerçek araçla, file:// kaynak. Eski araçla "10 10 10 10"
    for i in $(seq 0 9); do echo "198.51.$((100 + i)).0/24"; done > "$TD/buyuk.txt"; kr=""
    for x in buyuk kucuk buyuk buyuk2; do
        [ "$x" = buyuk2 ] && { printf '203.0.113.0/24\n' > "$TD/buyuk.txt"; x=buyuk; }
        SRC="g|file://$TD/$x.txt" CACHE="$TD/c" LOG_FILE="$TD/log" NOAPPLY=1 bash "$REPO/tools/cloud-ban.sh" >/dev/null 2>&1; kr+="$(grep -c . "$TD/c/g.txt") "
    done
    N=$((N + 1))
    if [ "$kr" = "10 2 10 10 " ]; then echo "  ✓ kaynağın adresi değişince küçülme ilk seferde kabul, aynı adreste yarı küçülme reddedilir (satır: $kr)"
    else F=$((F + 1)); echo "  ✗ kaynak tanımı değişince küçülme: satır sayıları $kr (beklenen 10 2 10 10)"; fi
    N=$((N + 1)); kx=""
    for tf in services-allow.sh cloud-ban.sh; do grep -qE 'list_accept46 "\$CACHE" .*"\$s"; then' "$REPO/tools/$tf" || kx+=" $tf"; done
    if [ -z "$kx" ]; then echo "  ✓ iki araç kabul kuralına kaynak satırını (tanımı) verir"; else F=$((F + 1)); echo "  ✗ kaynak tanımını vermeyen araç:$kx"; fi
    kill "$KP" 2>/dev/null; wait "$KP" 2>/dev/null; rm -rf "$TD"
else echo "  - indirme denetimi atlandı (python3 yok)"; fi
# tek tırnaklı programın (awk …) içindeki yorumda kesme işareti tırnağı kapatır; bash -n yakalamaz (dört kez oldu)
for f in "$REPO/csf_autogroup.sh" "$REPO"/tools/*.sh; do
    N=$((N + 1)); k=$(awk -f "$(dirname "$0")/tirnak.awk" "$f" | head -n 1)
    if [ -z "$k" ]; then echo "  ✓ tırnak içi yorumda kesme işareti yok: $(basename "$f")"; else F=$((F + 1)); echo "  ✗ $(basename "$f") $k"; fi
done
# süre yazımı (dur_text): panelin dur() işleviyle aynı biçim — gün / gün+sa / sa / sa+dk / dk / sn ("5400 sn" değil)
eval "$(awk '/^m\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
eval "$(awk '/^dur_text\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
eval "$(grep -m1 '^  M_DUR_D=' "$REPO/csf_autogroup.sh")"
for x in "604800|7 gün" "90000|1 gün 1 sa" "21600|6 sa" "5400|1 sa 30 dk" "900|15 dk" "40|40 sn"; do
    N=$((N + 1)); r=$(dur_text "${x%%|*}")
    if [ "$r" = "${x#*|}" ]; then echo "  ✓ süre ${x%%|*} sn → $r"; else F=$((F + 1)); echo "  ✗ süre ${x%%|*} sn → $r (beklenen ${x#*|})"; fi
done
# Cymru origin cevabında en dar önek (cymru_line): gerçek cevap (2026-11-11, 45.168.98.3.origin.asn.cymru.com), iki satır, sıra
# sorgudan sorguya değişiyor; ilk satırı almak aynı IP için bazen /10 bazen /15 veriyordu
eval "$(awk '/^cymru_line\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
L15='"16509 | 3.98.0.0/15 | US | arin | 2017-12-20"'; L10='"16509 | 3.64.0.0/10 | US | arin | 2017-12-20"'
for x in "$L15"$'\n'"$L10" "$L10"$'\n'"$L15" "$L10"; do
    N=$((N + 1)); cymru_line "$x"; w=$([ "$x" = "$L10" ] && echo "$L10" || echo "$L15")
    if [ "$REPLY" = "$w" ]; then echo "  ✓ cymru_line: $(printf '%s' "$x" | grep -o '/[0-9]*' | tr '\n' ' ')→ $(grep -o '[0-9.]*/[0-9]*' <<< "$REPLY")"
    else F=$((F + 1)); echo "  ✗ cymru_line: $(printf '%s' "$x" | tr '\n' ' ') → $REPLY (beklenen $w)"; fi
done
# cron dakika alanı → tur aralığı (saniye): */N, tek dakika, * (her dakika), dakika listesi (en kısa ara); okunamayan 0.
# 1.15.93 öncesi "*" ve "0,30" yanlış okunuyordu (0 → "turlar zamanlanmamış", 3600 → gecikme eşiği yanlış).
eval "$(awk '/^cron_interval\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
while read -r c w; do
    [ -n "$c" ] || continue
    N=$((N + 1)); g=$(cron_interval "$c")
    if [ "$g" = "$w" ]; then echo "  ✓ cron_interval $c → $g"; else F=$((F + 1)); echo "  ✗ cron_interval $c → $g (beklenen $w)"; fi
done <<< '*/15 900
7 3600
* 60
0,30 1800
0,15,30,45 900
5,50 900
08,09 60
0-30/5 0
@hourly 0'
# mangle PREROUTING sırası (sondaki boşluklu iptables çıktısı, önce ekle sonra sil): ayrı betik, taklit iptables
N=$((N + 1)); if ms=$(bash "$H/mangle-sira.sh" 2>&1); then echo "  ✓ ${ms##*$'\n'}"; else F=$((F + 1)); printf '%s\n' "$ms" | grep '✗'; fi
# ban-guard: CSF'in porta bağlı banlarının hepsi (TCP ve UDP, kısmi ban ve CC_DENY_PORTS) kopyalanır (ayrı betik, taklit iptables)
N=$((N + 1)); if ms=$(timeout 60 bash "$H/guard-kural.sh" 2>&1); then echo "  ✓ ${ms##*$'\n'}"; else F=$((F + 1)); printf '%s\n' "$ms" | grep '✗'; fi
N=$((N + 1)); if ms=$(timeout 120 bash "$H/v6-kural.sh" 2>&1); then echo "  ✓ ${ms##*$'\n'}"; else F=$((F + 1)); printf '%s\n' "$ms" | grep '✗'; fi
# ban korumasının ve blok sayacının IPv6 ikizi (V8b; ayrı betik, taklit ipset / iptables / ip6tables)
N=$((N + 1)); if ms=$(timeout 120 bash "$H/v6-koruma.sh" 2>&1); then echo "  ✓ ${ms##*$'\n'}"; else F=$((F + 1)); printf '%s\n' "$ms" | grep '✗'; fi
# posta portları: ss -ltnp tek çağrı + kısa süreli dosya (ayrı betik, taklit ss)
N=$((N + 1)); if ms=$(bash "$H/mail-ss.sh" 2>&1); then echo "  ✓ ${ms##*$'\n'}"; else F=$((F + 1)); printf '%s\n' "$ms" | grep '✗'; fi
# Etkisini ölç web dışı servisler: sunucuda ölçülen posta / FTP / cPanel ve gerçek OpenSSH satırlarıyla (ayrı betik)
N=$((N + 1)); if ms=$(bash "$H/svc-etki.sh" 2>&1); then echo "  ✓ ${ms##*$'\n'}"; else F=$((F + 1)); printf '%s\n' "$ms" | grep '✗'; fi
# short_reason: geri yüklenen tekilin notu sebep sınırına girmez, tam kalır (1.15.149; canlıda "- 172.94.9.0/..." diye kesiliyordu)
eval "$(awk '/^short_reason\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
eval "$(grep -E '^RE_(DATE|DCUT)=' "$REPO/csf_autogroup.sh")"   # csf.deny tarih tek tanımı (1.15.173; short_reason tarihi onunla ayırır)
m() { local f="$1"; shift; printf "$f" "$@"; }; modsec_msg() { REPLY=""; }
sr() { N=$((N + 1)); short_reason "$1" "${3:-}"; if [ "$REPLY" = "$2" ]; then echo "  ✓ short_reason → $REPLY"; else F=$((F + 1)); echo "  ✗ short_reason → «$REPLY» (beklenen «$2»)"; fi; }
sr "# lfd: Tekrar ban (PERMBLOCK): son 72 saat içinde en az 4 geçici ban aldı, kalıcıya alındı - 172.94.9.0/24 kaldırılınca geri yüklendi - Thu Nov 27 10:00:00 2026" \
   "Tekrar ban (PERMBLOCK): son 3 gün içinde en az 4 geçici ban aldı, kalıcıya alındı - 172.94.9.0/24 kaldırılınca geri yüklendi"
sr "# lfd: (sshd) Failed SSH login from 1.2.3.4 (CN/China/-): 5 in the last 3600 secs - restored when 1.2.3.0/24 was removed - Thu Nov 27 10:00:00 2026" \
   "(sshd) Failed SSH login - restored when 1.2.3.0/24 was removed" "1.2.3.4"
sr "# lfd: (sshd) Failed SSH login from 1.2.3.4 (CN/China/-): 5 in the last 3600 secs - Thu Nov 27 10:00:00 2026" "(sshd) Failed SSH login" "1.2.3.4"
# sebep kesilmez (1.15.150; önce 100 karakterde "...")
sr "# lfd: Elle eklenen uzun sebep: bu araliktan gelen yedek dosyasi taramalari ve eski kurulum dosyasi istekleri birkac gun boyunca surdu - Thu Nov 27 10:00:00 2026" "Elle eklenen uzun sebep: bu araliktan gelen yedek dosyasi taramalari ve eski kurulum dosyasi istekleri birkac gun boyunca surdu"
# SAHİP ADI: motorun name_short / own_clean'i ile panelin shortName'i aynı ham adlarda aynı sonuç (1.15.150; ham adlar canlı sahip
# haritasından: CSF'in ASN verisinde tanıtıcı tiresiz gelir — "M247 M247 Europe SRL", "TELLCOM-AS Superonline …")
eval "$(awk '/^name_short\(\) \{/{f=1} f{print} f && /^}$/{f=0}' "$REPO/csf_autogroup.sh")"
eval "$(awk '/^own_clean\(\) \{/{f=1} f{print} f && /^}$/{f=0}' "$REPO/csf_autogroup.sh")"
NS_IN=$(mktemp); NS_JS=$(mktemp)
printf '%s\n' 'AS28126 - BRISANET SERVICOS DE TELECOMUNICACOES S.A' 'AS47007 AS4-COLOAM - Colocation America Corporation, US' 'GOOGLE - Google LLC, US' \
  'Clouvider Clouvider Limited' 'M247 M247 Europe SRL' 'SolidCore SolidCore Hosting LTD' 'TELLCOM-AS Superonline Iletisim Hizmetleri A.S.' \
  'CHERRYSERVERS3-AS UAB "Cherry Servers"' 'Drei-K-Tech-GmbH 3xK Tech GmbH' 'SECFIREWALLAS F.N.S. HOLDINGS LIMITED' 'CONTABO' \
  'GSLNETWORKS-AS-AP - GSL Networks Pty LTD' 'TTNet Turk Telekomunikasyon Anonim Sirketi' 'wczapkowicz-as Wojciech Czapkowicz' 'CHINANET Guangdong province network' > "$NS_IN"
ns() { N=$((N + 1)); name_short "$1"; if [ "$REPLY" = "$2" ]; then echo "  ✓ name_short → $REPLY"; else F=$((F + 1)); echo "  ✗ name_short «$1» → «$REPLY» (beklenen «$2»)"; fi; }
ns 'M247 M247 Europe SRL' 'M247 Europe SRL'
ns 'TELLCOM-AS Superonline Iletisim Hizmetleri A.S.' 'Superonline Iletisim Hizmetleri A.S.'
ns 'Drei-K-Tech-GmbH 3xK Tech GmbH' 'Drei-K-Tech-GmbH 3xK Tech GmbH'
ns 'wczapkowicz-as Wojciech Czapkowicz' 'Wojciech Czapkowicz'
N=$((N + 1)); own_clean 'AS9009 M247 M247 Europe SRL, RO'
if [ "$REPLY" = 'AS9009 M247 Europe SRL, RO' ]; then echo "  ✓ own_clean → $REPLY"; else F=$((F + 1)); echo "  ✗ own_clean → «$REPLY»"; fi
if command -v node >/dev/null 2>&1; then
    N=$((N + 1))
    node -e "var s=require('fs').readFileSync(process.argv[1],'utf8'); var m=/  function shortName\(n\) \{[^]*?; \}\n/.exec(s); eval(m[0].replace(/^  function shortName/, 'global.shortName = function')); require('fs').readFileSync(process.argv[2],'utf8').split('\n').filter(Boolean).forEach(function (l) { console.log(shortName(l)); });" "$REPO/whm/assets/ag.js" "$NS_IN" > "$NS_JS" 2>&1
    nb=0; i=0
    while IFS= read -r l; do i=$((i + 1)); name_short "$l"; [ "$REPLY" = "$(sed -n "${i}p" "$NS_JS")" ] || { nb=$((nb + 1)); echo "    fark: «$l» motor «$REPLY» panel «$(sed -n "${i}p" "$NS_JS")»"; }; done < "$NS_IN"
    if [ "$nb" = 0 ] && [ "$i" -gt 0 ]; then echo "  ✓ sahip adı: motor ve panel aynı kural ($i ham ad)"; else F=$((F + 1)); echo "  ✗ sahip adı: motor ile panel farklı ($nb / $i)"; fi
fi
rm -f "$NS_IN" "$NS_JS"
# TANINMAYAN ARGÜMAN (1.16.13): hiçbir komut tanımadığı argümanı yok sayıp asıl işini yapmaz — çıkış 2, argümanın adı ve desteklenenler.
# Araçlar zararsız ortamla çağrılır (geçici dizinler, NOAPPLY): kural eski kodla koşulursa da sunucuya dokunmaz
UD=$(mktemp -d)
ua() { N=$((N + 1)); local o rc; o=$(env CACHE="$UD/c" OUT="$UD/o" ALLOW="$UD/a" LOG_FILE=/dev/null NOAPPLY=1 SRC="" DOMLOGS="$UD/yok" SIM_ROOT="$UD" "$@" 2>&1 </dev/null); rc=$?
    if [ "$rc" = 2 ] && grep -qE "(bilinmeyen argüman|unknown argument): olmayan" <<< "$o" && grep -qiE "^(kullanım|usage):" <<< "$o"; then echo "  ✓ tanınmayan argüman: $1 … çalışmaz, desteklenenleri yazar"
    else F=$((F + 1)); echo "  ✗ tanınmayan argüman: $* → çıkış $rc: $(head -n 2 <<< "$o" | tr "\n" " " | cut -c1-160)"; fi; }
for x in tools/cloud-ban.sh tools/services-allow.sh tools/cdn-sites.sh update.sh install.sh csf_autogroup.sh; do ua bash "$REPO/$x" olmayan; done
N=$((N + 1)); o=$(env SIM_ROOT="$UD" bash "$REPO/csf_autogroup.sh" lookup 1.2.3.4 2>&1 </dev/null)
# dil kopyanın config.env'inden (aynı kopyada önce koşan arayüz testi MSG_LANG=tr yazar): iki dil de kabul; dile göre sınama tests/komut-satiri
if grep -qE "(did you mean|doğru yazım): .* --lookup 1.2.3.4" <<< "$o"; then echo "  ✓ tanınmayan argüman: kısa komutun sözcüğü motora yazılınca doğru yazım önerilir (--lookup 1.2.3.4)"
else F=$((F + 1)); echo "  ✗ tanınmayan argüman: doğru yazım önerilmedi: $(head -n 2 <<< "$o" | tr "\n" " ")"; fi
rm -rf "$UD"
# num (1.16.40): JSON sayısı başta sıfırsız; curl'ün "000" kodu ayar JSON'unu bozuyordu
eval "$(awk '/^num\(\) \{/{f=1} f{print; exit}' "$REPO/csf_autogroup.sh")"
for c in "000 0" "007 7" "200 200" "0 0" "x 0" "12345678901 12345678901"; do N=$((N + 1)); set -- $c; g=$(num "$1"); w=$2
    if [ "$g" = "$w" ]; then echo "  ✓ num «$1» → $g"; else F=$((F + 1)); echo "  ✗ num «$1» → $g (beklenen $w)"; fi; done
# kaynak adları (1.16.40, bulgu 31): kutunun başlığı (SRC_LABELS, URL kodlu) önce, hazır listenin adı, alt liste "Ad · parça"; panelin clName / svName'i
for fn in src_lbl cl_one cloud_label sv_one svc_label; do eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) \\{" {p=1} p{print} p && /^}$|esac; }$/{exit}' "$REPO/csf_autogroup.sh")"; done
SVC_CATALOG="google bing microsoft365"; SRC_LABELS="cl:hetzner=Hetzner%20Bulut%20%C3%BC svc:odeme=%C3%96deme%20sa%C4%9Flay%C4%B1c%C4%B1 cl:aws--eu=Avrupa"
# hazır kaynağın alt listesi panelin adıyla (H53, 1.19.26: motorun TR sözlüğündeki M_SVS_* satırları; önce "Google · common")
eval "$(grep -m2 '^  M_SVS_' "$REPO/csf_autogroup.sh")"
for c in "cloud_label|aws|AWS" "cloud_label|x-hetzner|Hetzner Bulut ü" "cloud_label|x-aws--eu|AWS · Avrupa" "cloud_label|x-aws--us-east-2|AWS · us-east-2" \
    "cloud_label|x-yok|yok" "svc_label|google-common|Googlebot" "svc_label|google-user-google|Kullanıcı istekleri (Google)" "svc_label|openai-gptbot|GPTBot" \
    "svc_label|microsoft365|Microsoft 365" "svc_label|extra-odeme|Ödeme sağlayıcı" \
    "svc_label|extra-odeme--yeni|Ödeme sağlayıcı · yeni" "svc_label|extra-baska|baska" "svc_label|google-yeni|Google · yeni"; do
    IFS='|' read -r f a w <<< "$c"; N=$((N + 1)); "$f" "$a"
    if [ "$REPLY" = "$w" ]; then echo "  ✓ $f $a → $REPLY"; else F=$((F + 1)); echo "  ✗ $f $a → «$REPLY» (beklenen «$w»)"; fi; done
# acct_files (1.16.64): çağıranın IFS'i ne olursa olsun aynı günlük listeye bir kez girer (POP3D_LOG = IMAPD_LOG; önce iki kez
# okunuyor, posta okuma denemeleri iki katı sayılıyordu)
AD=$(mktemp -d); echo x > "$AD/maillog"; echo y > "$AD/exim_mainlog"; REVIEW_DAYS=7
conf_val() { case "$1" in SMTPAUTH_LOG) echo "$AD/exim_mainlog" ;; POP3D_LOG|IMAPD_LOG) echo "$AD/maillog" ;; esac; }
eval "$(awk '/^acct_files\(\) *\{/ { f = 1 } f { print } f && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"
for c in "bosluk: " "satir:"$'\n' "virgul:," "boru:|"; do N=$((N + 1)); OI="$IFS"; IFS="${c#*:}"; acct_files; g=${#ACCT_FL[@]}; IFS="$OI"
    if [ "$g" = 2 ]; then echo "  ✓ acct_files IFS ${c%%:*} → 2 günlük"; else F=$((F + 1)); echo "  ✗ acct_files IFS ${c%%:*} → $g günlük (beklenen 2: aynı dosya iki kez)"; fi; done
unset -f conf_val; rm -rf "$AD"
# acct_text SINIR (1.16.66): satırda servis başına ilk SINIR kayıt + "ve N tane daha"; sınırsız çağrıda (IP kartı) hepsi, toplam
# önbellek sınırından büyükse yine ek; çağıranın IFS'inden bağımsız
for fn in m acct_text; do eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) *\\{" { p = 1 } p { print } p && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"; done
acct_need() { :; }
M_ACCT_mail="hesap: %s"; M_ACCT_ssh="ssh: %s"; M_ACCT_web="hedef: %s"; M_ACCT_N="hg"; M_ACCT_NW="eng"; M_ACCT_MORE="ve %s tane daha"
declare -A ACCTM=([1.1.1.1]="[x]") ACCTT=([1.1.1.1]="mail:a@x (5), b@x (4), c@x (3), d@x (2), e@x (1)"$'\036'"ssh:root (2)") ACCTN=([1.1.1.1]="mail=37,web:1302=9")
declare -A ACCTW=([1.1.1.1]="1302:s.example /a (4)"$'\036'"1302:s.example /b (3)"$'\036'"1302:s.example /c (2)"$'\036'"1302:s.example /d (1)"$'\036'"1302:s.example /e (1)")
for c in "3|hesap: a@x (5 hg), b@x (4 hg), c@x (3 hg), ve 34 tane daha · ssh: root (2 hg) · hedef: s.example: /a (4 eng), /b (3 eng), /c (2 eng); ve 6 tane daha" \
         "|hesap: a@x (5 hg), b@x (4 hg), c@x (3 hg), d@x (2 hg), e@x (1 hg), ve 32 tane daha · ssh: root (2 hg) · hedef: s.example: /a (4 eng), /b (3 eng), /c (2 eng), /d (1 eng), /e (1 eng); ve 4 tane daha"; do
    N=$((N + 1)); OI="$IFS"; IFS=','; acct_text 1.1.1.1 "" "${c%%|*}"; IFS="$OI"
    if [ "$REPLY" = "${c#*|}" ]; then echo "  ✓ acct_text sınır «${c%%|*}»"; else F=$((F + 1)); echo "  ✗ acct_text sınır «${c%%|*}» → «$REPLY»"; fi; done
# web hedefi sırası (1.16.74): sebepte kural numarası yokken bütün kurallar arasında çoktan aza (panelin acctParts sırası); önbellek
# sırası kural numarasına göre olduğu için eski kod küçük numaralı kuralın hedeflerini öne alıyordu. Eşitlikte önbellek sırası
ACCTT=([1.1.1.1]=""); ACCTN=([1.1.1.1]="")
ACCTW=([1.1.1.1]="1302:s.example /a (2)"$'\036'"1302:s.example /b (1)"$'\036'"2008:t.example /z (9)"$'\036'"2008:s.example /y (2)")
N=$((N + 1)); acct_text 1.1.1.1 "" 3; W="hedef: t.example: /z (9 eng); s.example: /a (2 eng), /y (2 eng); ve 1 tane daha"
if [ "$REPLY" = "$W" ]; then echo "  ✓ acct_text web hedefi çoktan aza"; else F=$((F + 1)); echo "  ✗ acct_text web hedefi sırası → «$REPLY»"; fi
N=$((N + 1)); acct_text 1.1.1.1 "ModSecurity 1302" 3; W="hedef: s.example: /a (2 eng), /b (1 eng)"
if [ "$REPLY" = "$W" ]; then echo "  ✓ acct_text web hedefi kural süzgeciyle"; else F=$((F + 1)); echo "  ✗ acct_text kural süzgeci → «$REPLY»"; fi
# xports_names (1.16.74): kısmi banın ek portları panelin svcNames sözüyle (TCP "port …", UDP "UDP …", aralık tire); çağıranın IFS'inden bağımsız
eval "$(awk '/^xports_names\(\) *\{/ { p = 1 } p { print } p && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"
for c in "8080,443/udp|port 8080, UDP 443" "443/udp|UDP 443" "8080,5000_5010|port 8080, 5000–5010" "|"; do
    N=$((N + 1)); OI="$IFS"; IFS=','; xports_names "${c%%|*}"; IFS="$OI"
    if [ "$REPLY" = "${c#*|}" ]; then echo "  ✓ xports_names «${c%%|*}»"; else F=$((F + 1)); echo "  ✗ xports_names «${c%%|*}» → «$REPLY»"; fi; done
# wl_short (1.16.67): izin kaydının okunur biçimi, panelin wlShort işleviyle aynı kural (Include yolu yok, izinli servis görünen adıyla,
# birden çok kayıt ayrı ayrı); bildirimler ve düz metin sorgu bundan. Çağıranın IFS'inden bağımsız
for fn in wl_short stamp_text; do eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) *\\{" { p = 1 } p { print } p && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"; done
M_WL_SVC="izinli servis %s (%s)"; M_WL_SVC0="izinli servis listesi (%s)"
# IPv6 izin satırı (H54, 1.19.26): v6_scan'in biçimi "csf_autogroup.services.allow: aralık (csf_autogroup: service AD)" servisin adıyla
for c in "csf.allow → csf_autogroup.services.allow (google-common): 66.249.64.0/19|izinli servis Googlebot (66.249.64.0/19)" \
         "csf_autogroup.services.allow: 2001:4860:4801:11::/64 (csf_autogroup: service google-common)|izinli servis Googlebot (2001:4860:4801:11::/64)" \
         "csf_autogroup.services.allow: 2001:db8::/48|izinli servis listesi (2001:db8::/48)" \
         "csf.allow → /etc/csf/cpanel.allow: 1.2.3.4 (ofis)|csf.allow: 1.2.3.4 (ofis)" \
         "csf.allow: 1.2.3.4 (tcp in d=22)|csf.allow: 1.2.3.4 (tcp in d=22)" \
         "csf.allow: 1.2.3.4 · csf.allow → csf_autogroup.services.allow (extra-odeme): 5.6.7.0/24|csf.allow: 1.2.3.4 · izinli servis Ödeme sağlayıcı (5.6.7.0/24)" \
         "csf.ignore: 9.9.9.9|csf.ignore: 9.9.9.9"; do
    N=$((N + 1)); OI="$IFS"; IFS=','; wl_short "${c%%|*}"; IFS="$OI"
    if [ "$REPLY" = "${c#*|}" ]; then echo "  ✓ wl_short «${c%%|*}»"; else F=$((F + 1)); echo "  ✗ wl_short «${c%%|*}» → «$REPLY» (beklenen «${c#*|}»)"; fi; done
# CDN arkasından gelen (H51, 1.19.26): bildirimin kararı (ub_cdn) ile haftalık özetin sayısı (AWK_UBC ubcdn) aynı alanlardan aynı sonucu verir
eval "$(awk '/^ub_cdn\(\) *\{/ { print; exit }' "$REPO/csf_autogroup.sh")"
eval "$(awk '/^AWK_UBC=/ { p = 1 } p { print } p && /\}'"'"'$/ { exit }' "$REPO/csf_autogroup.sh")"
# 1.19.27 (H52): karar "via" (isteği bir aracı getirdi, ölçülen) alanından; cdn (hedef site CDN arkasında) yalnız bilgi. "via" alanı olmayan
# eski kayıtta 1.19.26 kuralı (cdn). Sütunlar: n via csfr cdn beklenen
for c in "2 2 0 0 1" "3 2 0 3 0" "2 2 1 0 0" "1 0 0 1 0" "1 1 0 0 1" "0 0 0 0 0"; do set -- $c; N=$((N + 1))
    b=0; ub_cdn "$1" "$2" "$3" && b=1
    a=$(printf '{"t":1,"type":"under_ban","cidr":"","ck":"cl","cn":"gcp","since":1,"n":%s,"csfr":%s,"cr_t":0,"cdn":%s,"cdn_s":"x","ips":[{"ip":"1.2.3.4","n":9}],"via":%s,"via_s":"y","vx":0,"vq":""}\n' "$1" "$3" "$4" "$2" | awk "$AWK_UBC"' { print ubcdn($0) ? 1 : 0 }')
    if [ "$b" = "$5" ] && [ "$a" = "$5" ]; then echo "  ✓ ub_cdn / ubcdn n=$1 via=$2 csfr=$3 cdn=$4 → $5"; else F=$((F + 1)); echo "  ✗ ub_cdn n=$1 via=$2 csfr=$3 cdn=$4 → bash $b awk $a (beklenen $5)"; fi; done
for c in "2 2 0 1" "3 2 0 0" "2 2 1 0"; do set -- $c; N=$((N + 1))     # eski kayıt (via yok): cdn kuralı
    a=$(printf '{"t":1,"type":"under_ban","cidr":"","ck":"cl","cn":"gcp","since":1,"n":%s,"csfr":%s,"cr_t":0,"cdn":%s,"cdn_s":"x","ips":[{"ip":"1.2.3.4","n":9}]}\n' "$1" "$3" "$2" | awk "$AWK_UBC"' { print ubcdn($0) ? 1 : 0 }')
    if [ "$a" = "$4" ]; then echo "  ✓ ubcdn eski kayıt n=$1 cdn=$2 csfr=$3 → $4"; else F=$((F + 1)); echo "  ✗ ubcdn eski kayıt n=$1 cdn=$2 csfr=$3 → $a (beklenen $4)"; fi; done
# İSTEĞİ KİM GETİRDİ (H52, 1.19.27): AWK_VIA GERÇEK satırlarla (tests/durum-tablosu/via-ornek.txt: lin LiteSpeed + WebShield, WSL Apache +
# mod_security; satırlar olduğu gibi). Çıktı "adres|doğrudan|aracı adressiz|yerel vekil|aracılar". Beklenen: 34.88.137.180 LiteSpeed satırında
# bağlanan 127.0.0.1 (yerel vekil, karar vermez) + WebShield PEER 65.109.39.175 (aracı); 43.242.116.138 LiteSpeed doğrudan; 127.0.0.2 Apache
# gerçek port (doğrudan; "[peer]" aynı adres); 203.0.113.9 ve 198.51.100.7 Apache port 0 (mod_remoteip: aracı, adresi yazılmaz; ELF satırında
# peer 127.0.0.1 yerel). Pencere dışındaki satır sayılmaz (ikinci sorgu: pencere 1 sn). Zaman dilimi satırın kendisinden (WebShield +0300)
eval "$(awk '/^AWK_VIA=/ { p = 1 } p { print } p && /\}'"'"'$/ { exit }' "$REPO/csf_autogroup.sh")"
VO="$REPO/tests/durum-tablosu/via-ornek.txt"
vt() { TZ=Europe/Istanbul date -d "$1" +%s; }
V1=$(vt '2027-01-01 12:39:04'); V2=$(vt '2027-01-01 15:41:50'); V3=$(vt '2027-01-01 17:59:00')
vq=" 34.88.137.180,$((V1 - 60)),$((V1 + 60)) 43.242.116.138,$((V2 - 60)),$((V2 + 60)) 127.0.0.2,$((V3 - 60)),$((V3 + 60)) 203.0.113.9,$((V3 - 60)),$((V3 + 60)) 198.51.100.7,$((V3 - 60)),$((V3 + 60)) 9.9.9.9,$((V3 - 60)),$((V3 + 60))"
N=$((N + 1)); r=$(grep -v '^#' "$VO" | cut -f4- | TZ=Europe/Istanbul LC_ALL=C awk -v q="$vq" -v ep=2 -v lz=+0300 "$AWK_A6$AWK_VIA" | LC_ALL=C sort | tr '\n' ' ')
w="127.0.0.2|1|0|0| 198.51.100.7|0|1|0| 203.0.113.9|0|1|1| 34.88.137.180|0|0|1|65.109.39.175 43.242.116.138|1|0|0| "
if [ "$r" = "$w" ]; then echo "  ✓ AWK_VIA gerçek satırlar: $r"; else F=$((F + 1)); echo "  ✗ AWK_VIA gerçek satırlar → «$r» (beklenen «$w»)"; fi
N=$((N + 1)); r=$(grep -v '^#' "$VO" | cut -f4- | TZ=Europe/Istanbul LC_ALL=C awk -v q=" 34.88.137.180,$((V1 + 5)),$((V1 + 6))" -v ep=2 -v lz=+0300 "$AWK_A6$AWK_VIA")
if [ -z "$r" ]; then echo "  ✓ AWK_VIA pencere dışındaki satırı saymaz"; else F=$((F + 1)); echo "  ✗ AWK_VIA pencere dışı → «$r»"; fi
N=$((N + 1)); r=$(grep -v '^#' "$VO" | cut -f4- | TZ=UTC LC_ALL=C awk -v q="$vq" -v ep=2 -v lz=+0000 "$AWK_A6$AWK_VIA" | grep '^34\.88')
if [ "$r" = "34.88.137.180|0|0|0|65.109.39.175" ]; then echo "  ✓ AWK_VIA WebShield satırının zaman dilimi satırdan (+0300: UTC sunucuda da pencerede), LiteSpeed satırı yerel saat (kayar)"
else F=$((F + 1)); echo "  ✗ AWK_VIA zaman dilimi → «$r»"; fi
# stamp_text (1.16.67): bildirim ve düz metin çıktının gün + saati tek işlevden, panelin stamp biçimi (TR "05.10 14:20", EN "Oct 5, 14:20");
# başka yıldan kayıtta yıl da; "day" ile yalnız gün. Önce altı yerde elle "%d.%m %H:%M" (EN e-postada da)
YS=$(date '+%Y'); TS1=$(date -d "$YS-10-05 14:20" '+%s'); TS0=$(date -d "2020-10-05 14:20" '+%s')
for c in "tr|@$TS1||05.10 14:20" "en|@$TS1||Oct 5, 14:20" "tr|@$TS0||05.10.2020 14:20" "en|@$TS0||Oct 5, 2020, 14:20" "tr|@$TS1|day|05.10" "en|@$TS1|day|Oct 5" "en|$YS-10-05|day|Oct 5"; do
    N=$((N + 1)); w="${c##*|}"; r="${c%|*}"; d="${r##*|}"; r="${r%|*}"; MSG_LANG="${r%%|*}" stamp_text "${r#*|}" $d
    if [ "$REPLY" = "$w" ]; then echo "  ✓ stamp_text ${c%|*} → $REPLY"; else F=$((F + 1)); echo "  ✗ stamp_text ${c%|*} → «$REPLY» (beklenen «$w»)"; fi; done
# owner_many (1.16.68): /24'ten geniş aralığın sahip satırı ve olayın owner / asn / cc alanı IP'lerin ÇOĞUNLUĞUNDAN (panelin wideOwner kuralı):
# tek sağlayıcıysa o; birden çoksa hepsi IP sayısıyla, çoktan aza; ülke yalnız o sağlayıcının sayılan IP'leri tek ülkedeyse. Önce ilk IP'nin
# bloğundan geliyordu. Çağıranın IFS'inden bağımsız; sahibi bilinmeyen IP sayılmaz
for fn in owner_many own_clean name_short; do eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) *\\{" { p = 1 } p { print } p && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"; done
eval "$(grep -m1 '^IPV4_RE=' "$REPO/csf_autogroup.sh")"; NL=$'\n'; M_OWNER="   Sahip: %s"; M_OWN_N="%s IP"
declare -A OWN_A=() OWN_C=() OWN_L=()
OWN_A[10.1.1]=64501; OWN_C[10.1.1]=US; OWN_L[10.1.1]="AS64501 BIR-AS - Bir Ltd, US"
OWN_A[10.1.2]=64502; OWN_C[10.1.2]=BR; OWN_L[10.1.2]="AS64502 Iki A.S., BR"
OWN_A[10.1.3]=64502; OWN_C[10.1.3]=IN; OWN_L[10.1.3]="AS64502 Iki A.S., BR"
OWN_A[10.1.4]=64502; OWN_C[10.1.4]=BR; OWN_L[10.1.4]="AS64502 Iki A.S., BR"
for c in "10.1.1.5 10.1.2.5 10.1.2.6 10.1.4.9|   Sahip: AS64502 Iki A.S. (3 IP) · AS64501 Bir Ltd (1 IP)|64502|BR" \
         "10.1.1.5 10.1.2.5 10.1.3.6 10.1.4.9|   Sahip: AS64502 Iki A.S. (3 IP) · AS64501 Bir Ltd (1 IP)|64502|" \
         "10.1.1.5 10.1.1.6 10.1.9.9|   Sahip: AS64501 Bir Ltd, US|64501|US" \
         "10.1.1.5 10.1.2.5|   Sahip: AS64501 Bir Ltd (1 IP) · AS64502 Iki A.S. (1 IP)|64501|US" \
         "10.1.9.9|||"; do
    N=$((N + 1)); r="${c#*|}"; w="${r%%|*}"; r="${r#*|}"; OI="$IFS"; IFS=','; owner_many "${c%%|*}"; IFS="$OI"
    if [ "${REPLY%$NL}" = "$w" ] && [ "$OWN_ASN|$OWN_CC" = "$r" ]; then echo "  ✓ owner_many «${c%%|*}» → ${w:-boş}"
    else F=$((F + 1)); echo "  ✗ owner_many «${c%%|*}» → «${REPLY%$NL}» $OWN_ASN|$OWN_CC (beklenen «$w» $r)"; fi; done
# owner_rng (1.16.69): IP listesi olmayan geniş aralığın (açık servis bildirimi) sahip satırı sahip önbelleğindeki bloklardan; tekse o,
# birden çoksa "en az N sağlayıcı (adlar)" — panelin IP'siz wideOwner kuralı. Önce aralığın ilk bloğunun sahibiydi
for fn in owner_rng cidr_range ip2int; do eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) *\\{" { p = 1 } p { print } p && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"; done
M_OWN_MIX="en az %s sağlayıcı (%s)"
for c in "10.1.0.0/16|   Sahip: en az 2 sağlayıcı (AS64501 Bir Ltd, AS64502 Iki A.S.)" "10.1.1.0/25|   Sahip: AS64501 Bir Ltd, US" "10.1.2.0/23|   Sahip: AS64502 Iki A.S., BR" "10.9.0.0/16|"; do
    N=$((N + 1)); OI="$IFS"; IFS=','; owner_rng "${c%%|*}"; IFS="$OI"
    if [ "${REPLY%$NL}" = "${c#*|}" ]; then echo "  ✓ owner_rng ${c%%|*} → ${REPLY%$NL}"; else F=$((F + 1)); echo "  ✗ owner_rng ${c%%|*} → «${REPLY%$NL}» (beklenen «${c#*|}»)"; fi; done
# why_cut (1.16.70, aile B): awk yollarının ban sebebi kesicisi bash short_reason ile aynı metni verir (sağlayıcı banları, kaynak ayrıntısı
# ve "en sık sebep" önce üç ayrı kesiciydi: biri adresten sonrasını bırakıyor, biri 100 / 120 / 140 karakterde kesiyordu). PERMBLOCK ve
# ModSecurity çevirisi panelin whyText'inde olduğu için o iki satırda ham kalır (ayrı beklenti)
eval "$(awk '/^AWK_DEP=/{f=1} f{print} f && /^.$/ && !/^AWK/{exit}' "$REPO/csf_autogroup.sh")"
wc() { LC_ALL=C awk -v x="$1" -v ip="$2" "$AWK_DEP"'BEGIN { print why_cut(x, ip) }'; }
while IFS='|' read -r wl wi; do
    [ -n "$wl" ] || continue
    N=$((N + 1)); short_reason "$wl" "$wi"; a="$REPLY"; b=$(wc "$wl" "$wi")
    if [ "$a" = "$b" ]; then echo "  ✓ why_cut = short_reason → $b"; else F=$((F + 1)); echo "  ✗ why_cut «$b» ≠ short_reason «$a» ($wl)"; fi
done < "$H/ornek/sebep-ornek.txt"
N=$((N + 1)); b=$(wc "# lfd: (PERMBLOCK) 198.51.100.7 (US/United States/-) has had more than 3 temp blocks in the last 86400 secs - Sat Sep 26 12:00:00 2026" 198.51.100.7)
if [ "$b" = "(PERMBLOCK) 198.51.100.7 (US/United States/-) has had more than 3 temp blocks in the last 86400 secs" ]; then echo "  ✓ why_cut PERMBLOCK satırını kesmez (sayılar panele gider)"; else F=$((F + 1)); echo "  ✗ why_cut PERMBLOCK → «$b»"; fi
N=$((N + 1)); b=$(wc "lfd - (mod_security) mod_security (id:2008) triggered by 198.51.100.7 (SG/Singapore/-): 10 in the last 3600 secs" 198.51.100.7)
if [ "$b" = "(mod_security) mod_security (id:2008) triggered" ]; then echo "  ✓ why_cut ModSecurity satırı (numara panelde mesaja çevrilir)"; else F=$((F + 1)); echo "  ✗ why_cut ModSecurity → «$b»"; fi
# izin satırının yorumu (1.16.75): wl_load'ın çözdüğü yorum wl_line yoluna da aynen gider. Önce wl_line yorumu ikinci kez çözüyor,
# panelden verilen iznin ("csf_autogroup: elle izin (kim) - not") notunu siliyordu; düz satırda (awk yolu) not korunuyordu
eval "$(awk '/^AWK_SCM=/{f=1} f{print} f && /\}.$/{exit}' "$REPO/csf_autogroup.sh")"
for fn in wl_add wl_line wl_load; do eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) *\\{" { p = 1 } p { print } p && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"; done
pa() { :; }; pc() { :; }
WLF=$(mktemp); WL_LO=(); WL_HI=(); WL_TXT=(); WL_CM=()
printf '%s\n' '192.0.2.1 # csf_autogroup: elle izin (root) - ofis - Sat Nov  1 12:00:00 2026' \
              '192.0.2.2,192.0.2.3 # csf_autogroup: elle izin (root) - iki ofis - Sat Nov  1 12:00:00 2026' \
              '192.0.2.4,192.0.2.5 # depo' '192.0.2.6,192.0.2.7 # csf_autogroup: service x' > "$WLF"
wl_load "$WLF" "csf.allow"; rm -f "$WLF"
N=$((N + 1)); b=$(IFS='|'; echo "${WL_CM[*]}")
if [ "$b" = "ofis|iki ofis|iki ofis|depo|depo||" ]; then echo "  ✓ izin satırı yorumu iki okuma yolunda aynı (elle izin notu korunur)"; else F=$((F + 1)); echo "  ✗ izin satırı yorumu → «$b»"; fi
# IPv6 satırı IPv4 izin tablosuna girmez (1.19.5): önce bash yoluna düşüyor, içine IPv4 gömülü yazım (::ffff:a.b.c.d) IPv4 izni
# sanılıyordu. Gelişmiş satırdaki IPv6 adresi de girmez; aynı dosyadaki IPv4 satırları ve Include etkilenmez
WLF=$(mktemp); WL_LO=(); WL_HI=(); WL_TXT=(); WL_CM=(); WL_FILES=()
printf '%s\n' '2001:db8::1 # tekil' '2001:db8:5::/64 # aralik' '::ffff:203.0.113.9 # gomulu' '64:ff9b::198.51.100.7/96' \
              'tcp|in|d=22|s=2001:db8::9' '192.0.2.9 # dort' 'tcp|in|d=22|s=192.0.2.10' '::1' > "$WLF"
wl_load "$WLF" "csf.allow"; rm -f "$WLF"
N=$((N + 1)); b=$(IFS='|'; echo "${WL_TXT[*]}")
if [ "$b" = "csf.allow: 192.0.2.9|csf.allow (tcp in d=22): 192.0.2.10" ]; then echo "  ✓ izin okuyucusu IPv6 satırını IPv4 tablosuna almaz (gömülü IPv4 yazımı dahil)"; else F=$((F + 1)); echo "  ✗ izin okuyucusu IPv6 satırı → «$b»"; fi
AC="$REPO/tools/asn-cidr.pl"
N=$((N + 1)); perl "$AC" >/dev/null 2>&1; r1=$?; perl "$AC" /yok/dizin /tmp AS1 >/dev/null 2>&1; r2=$?; perl "$AC" /yok/dizin /tmp 1 >/dev/null 2>&1; r3=$?
if [ "$r1 $r2 $r3" = "2 2 3" ]; then echo "  ✓ asn-cidr: kullanım hatası 2 (argümansız, geçersiz ASN), okunamayan dizin 3"; else F=$((F + 1)); echo "  ✗ asn-cidr çıkış kodları → $r1 $r2 $r3 (beklenen 2 2 3)"; fi
# Sağlayıcı listesi yerel ağ verisinin dizininden (asn-cidr.pl; 1.18.9): adres EN DAR önekin sağlayıcısına yazılır — geniş öneki
# duyuranın listesine içindeki başka sağlayıcının dar öneki girmez; çok kaynaklı önek her kaynağının listesinde; ASN verisi yokken
# IPv6 dosyası yazılmaz (eldeki kalır). Dizin satırı net-data.sh'ın biçimi: "adres+uzunluk (onaltılık) eş AS[,AS…]", 47 karakter
RD=$(mktemp -d); mkdir -p "$RD/l"
ridx() { printf '%-47s\n' "$(printf '%02x%02x%02x%02x%02x' $1 $2 $3 $4 $5) $(printf '%04d' "$6") $7"; }
{ ridx 198 18 0 0 15 300 64500; ridx 198 18 5 0 24 200 64501; ridx 198 19 0 0 24 150 64500,64502; ridx 203 0 113 0 24 90 64503; } | LC_ALL=C sort > "$RD/ris.idx"
echo keep > "$RD/l/as64500.txt6"
ro=$(perl "$AC" "$RD/ris.idx" "$RD/l" 64500 64501 64502 64999 2>&1); rrc=$?
rn() { awk -F/ '{ s += 2 ^ (32 - $2) } END { printf "%.0f", s }' "$1"; }
N=$((N + 1)); if [ "$rrc" = 0 ] && [ "$(rn "$RD/l/as64500.txt")" = 130816 ] && ! grep -qx '198.18.5.0/24' "$RD/l/as64500.txt" && [ "$(cat "$RD/l/as64501.txt")" = 198.18.5.0/24 ]; then
    echo "  ✓ asn-cidr: adres en dar önekin sağlayıcısına (geniş önekten başka sağlayıcının dar öneki çıkar)"; else F=$((F + 1)); echo "  ✗ asn-cidr en dar önek → rc $rrc «$ro» $(rn "$RD/l/as64500.txt")"; fi
N=$((N + 1)); if [ "$(cat "$RD/l/as64502.txt")" = 198.19.0.0/24 ] && grep -qx '198.19.0.0/24' <(perl "$AC" "$RD/ris.idx" "$RD/l" 64500 >/dev/null 2>&1; awk '$0 == "198.19.0.0/24"' "$RD/l/as64502.txt") && [ -e "$RD/l/as64999.txt" ] && [ ! -s "$RD/l/as64999.txt" ]; then
    echo "  ✓ asn-cidr: çok kaynaklı önek her kaynağının listesinde; dizinde olmayan sağlayıcının listesi boş yazılır"; else F=$((F + 1)); echo "  ✗ asn-cidr çok kaynak"; fi
N=$((N + 1)); if [ ! -e "$RD/l/as64500.txt6" ] && [ ! -e "$RD/l/as64501.txt6" ] && [[ "$ro" == *$'64500\t'*$'\t-1\t'* ]]; then
    echo "  ✓ asn-cidr: IPv6 dizini yokken IPv6 dosyası yazılmaz, eldeki silinir (eski veriden kalma liste yaşamaz)"; else F=$((F + 1)); echo "  ✗ asn-cidr IPv6 «$ro»"; fi
N=$((N + 1)); : > "$RD/bos.idx"; perl "$AC" "$RD/bos.idx" "$RD/l" 64500 >/dev/null 2>&1; r1=$?; perl "$AC" "$RD/yok.idx" "$RD/l" 64500 >/dev/null 2>&1; r2=$?
if [ "$r1 $r2" = "3 3" ] && [ "$(rn "$RD/l/as64500.txt")" = 130816 ]; then echo "  ✓ asn-cidr: boş ya da okunamayan dizin 3 döner, eldeki liste değişmez"; else F=$((F + 1)); echo "  ✗ asn-cidr boş dizin → $r1 $r2"; fi
# Sağlayıcı profili aracı (tools/asn-profile.sh) aralıkları panelin Etkisini ölç'üyle aynı sırada alır: uygulanan liste → ağ verisi
# (en dar önek; 1.18.12: eski ASN tablosu kalktı). İkisi de yoksa veri olmadığını söyler
mkdir -p "$RD/st/net" "$RD/st/asn" "$RD/st/cloud" "$RD/dl"; cp "$RD/ris.idx" "$RD/st/net/ris.idx"
pd=$(LC_ALL=C date -d '1 hour ago' '+%d/%b/%Y:%H:%M:%S %z')
printf '%s - - [%s] "GET /a HTTP/1.1" 200 10 "-" "ua"\n' 198.18.5.9 "$pd" 198.18.1.1 "$pd" > "$RD/dl/site.test"
pa=$(STATE_DIR="$RD/st" DIRS="$RD/dl" MSG_LANG=en bash "$REPO/tools/asn-profile.sh" 64501 2>&1 | head -n 1)
pb=$(STATE_DIR="$RD/st" DIRS="$RD/dl" MSG_LANG=en bash "$REPO/tools/asn-profile.sh" 64999 2>&1 | head -n 1)
N=$((N + 1)); if [[ "$pa" == "AS64501 "*": 1 requests, 1 IPs"* ]] && [[ "$pb" == "AS64999 "*": 0 requests, 0 IPs"* ]]; then echo "  ✓ asn-profile: aralıklar ağ verisinden (en dar önek); dizinde olmayan sağlayıcının isteği yok"; else F=$((F + 1)); echo "  ✗ asn-profile ağ verisi → «$pa» «$pb»"; fi
echo 198.18.1.0/24 > "$RD/st/cloud/as64501.txt"
pa=$(STATE_DIR="$RD/st" DIRS="$RD/dl" MSG_LANG=en bash "$REPO/tools/asn-profile.sh" 64501 2>&1 | grep -c '198\.18\.1\.1')
rm -f "$RD/st/net/ris.idx" "$RD/st/cloud/as64501.txt"
pb=$(STATE_DIR="$RD/st" DIRS="$RD/dl" MSG_LANG=en bash "$REPO/tools/asn-profile.sh" 64999 2>&1 | head -n 1)
N=$((N + 1)); if [ "$pa" -ge 1 ] && [[ "$pb" == "no data for the provider"* ]]; then echo "  ✓ asn-profile: banlı sağlayıcıda uygulanan liste önce; ikisi de yokken veri olmadığını söyler"; else F=$((F + 1)); echo "  ✗ asn-profile sıra → $pa «$pb»"; fi
rm -rf "$RD"
# sağlayıcı listeleri (kiralık liste aracının "ad|asn:NNN" kaynağı için): hazır iki liste (gerçek veriden kesilmiş 110 ve 70 aralık)
AD=$(mktemp -d); AS=$(mktemp -d); mkdir -p "$AD/lists"; cp "$O/ip2asn-as24940.txt" "$AD/lists/as24940.txt"; cp "$O/ip2asn-as209854.txt" "$AD/lists/as209854.txt"
# kiralık liste aracında sağlayıcı kaynağı ("ad|asn:NNN"): liste indirilmez, ağ verisinden üretilmiş dosyadan alınır; verisi olmayan
# sağlayıcıda "nodata" ve önceki liste korunur (NOAPPLY=1: yalnız liste adımı, güvenlik duvarına dokunulmaz)
CB="$REPO/tools/cloud-ban.sh"; CC=$(mktemp -d)
cb() { SRC="$1" NOAPPLY=1 CACHE="$CC" ASN_DIR="$AD" LOG_FILE="$AS/log" MSG_LANG=tr SIM_ROOT=1 bash "$CB" >/dev/null 2>&1; }
cb "as24940|asn:24940"$'\n'"as209854|asn:209854"
N=$((N + 1)); if cmp -s <(LC_ALL=C sort "$CC/as24940.txt") <(LC_ALL=C sort -u "$O/ip2asn-as24940.txt") && [ "$(cut -d'|' -f1,2,4 "$CC/status" | paste -sd' ' -)" = "as24940|110| as209854|70|" ]; then echo "  ✓ cloud-ban: sağlayıcı kaynağı (asn:NNN) listeyi üretilmiş dosyadan alır (110 ve 70 aralık)"; else F=$((F + 1)); echo "  ✗ cloud-ban asn kaynağı → «$(cat "$CC/status" 2>/dev/null | paste -sd' ' -)»"; fi
cb "as24940|asn:24940"$'\n'"as64500|asn:64500"; rm -f "$AD/lists/as24940.txt"; cb "as24940|asn:24940"
N=$((N + 1)); if [ "$(grep -c . "$CC/as24940.txt")" = 110 ] && [ "$(cut -d'|' -f1,2,4 "$CC/status")" = "as24940|110|nodata" ] && [ ! -s "$CC/as64500.txt" ]; then echo "  ✓ cloud-ban: verisi olmayan sağlayıcı nodata, önceki liste korunur"; else F=$((F + 1)); echo "  ✗ cloud-ban asn nodata → «$(cat "$CC/status" 2>/dev/null | paste -sd' ' -)»"; fi
rm -rf "$AD" "$AS" "$CC"
# YEREL AĞ VERİSİ (1.18.0; tools/net-data.sh kurar, tools/net-lookup.pl arar). Örnekler gerçek dosyaların biçiminde (ris: "AS<TAB>önek<TAB>eş",
# % başlık satırları; nro: ilk satırda kayıt sayısı, summary satırları; names: "ASN AD, ÜLKE"). ris örneğinde: iç içe iki önek (en dar kazanır),
# eşiğin altında görülen dar önek (alınmaz, adres kapsayan aralığa düşer), çok kaynaklı önek (en çok görülen AS başta), AS kümesi satırı
# (alınmaz), onaltılık anahtarı sayıya benzeyen iki önek (126.40.0.0/16 "7e28000010", 126.149.0.0/16 "7e95000010": ayrı kayıt kalmalı)
NT="$REPO/tools/net-data.sh"; NL="$REPO/tools/net-lookup.pl"; ND=$(mktemp -d); NS=$(mktemp -d)
nd() { local r="$1" n="$2" a="$3"; shift 3
       DIR="$ND" LOG_FILE="$NS/log" MSG_LANG=tr SIM_ROOT=1 NET_MIN_RIS=1 NET_MIN_RIS6=1 NET_MIN_NRO=1 NET_MIN_NAMES=1 NET_RIS_PEERS="${NRP:-10}" \
           NET_RIS6_URL="file://$O/ris6-ornek.txt" NET_RIS_URL="file://$r" NET_NRO_URL="file://$n" NET_NAMES_URL="file://$a" bash "$NT" --fetch "$@" >/dev/null 2>&1; echo $?; }
nst() { awk -F'|' -v k="$1" '$1 == k { print $2 "|" $4 }' "$ND/status" 2>/dev/null; }
gzip -c "$O/ris-ornek.txt" > "$NS/ris.gz"; head -c 60 "$NS/ris.gz" > "$NS/ris-yarim.gz"; head -n 8 "$O/nro-ornek.txt" > "$NS/nro-yarim.txt"
N=$((N + 1)); r=$(nd "$NS/ris.gz" "$O/nro-ornek.txt" "$O/asn-ornek.txt")
if [ "$r" = 0 ] && [ "$(nst ris)|$(nst nro)|$(nst names)" = "9||3||4|" ] && [ ! -e "$ND/ris.fail" ] && ! ls "$ND" | grep -qE '^(dl|new|hdr)\.|tmp'; then
    echo "  ✓ net-data: üç dosya indi, doğrulandı, dizin kuruldu (ris 9 önek: eşik altı ve AS kümesi alınmadı; nro 3 ipv4; names 4), geçici dosya kalmadı"
else F=$((F + 1)); echo "  ✗ net-data --fetch → rc $r durum «$(cat "$ND/status" 2>/dev/null | paste -sd' ' -)» $(ls "$ND" | paste -sd' ' -)"; fi
# IPv6 dizini (1.18.11): ris6 — varsayılan yol (::/0), eşiğin altında görülen ve AS kümesi satırı alınmaz; çok kaynaklı önek tek satır.
# Sağlayıcı listesinin IPv6 ikizi ondan, en dar önek kuralıyla: geniş öneki duyuranın listesine içindeki başka sağlayıcının dar öneki girmez
N=$((N + 1)); R6L=$(mktemp -d); perl "$REPO/tools/asn-cidr.pl" "$ND/ris.idx" "$R6L" 64500 64501 64502 16276 > "$R6L/out" 2>&1; r=$?
if [ "$(nst ris6)" = "10|" ] && grep -q '^20010db8000a0\{20\}30 150 64500,64502 *$' "$ND/ris6.idx" && ! grep -q '^0\{32\}' "$ND/ris6.idx" && [ "$r" = 0 ] \
    && [ "$(cat "$R6L/as64501.txt6")" = "2001:db8:5::/48" ] && ! grep -qx '2001:db8:5::/48' "$R6L/as64500.txt6" && ! grep -qx '2001:db8::/32' "$R6L/as64500.txt6" \
    && grep -qx '2001:db8:8::/45' "$R6L/as64500.txt6" && [ "$(cat "$R6L/as64502.txt6")" = "2001:db8:a::/48" ] && [ "$(cat "$R6L/as16276.txt6")" = "2001:41d0::/32" ]; then
    echo "  ✓ net-data ris6 + asn-cidr: IPv6 dizini (10 önek; varsayılan yol, eşik altı, AS kümesi alınmadı), IPv6 liste en dar önek kuralıyla"
else F=$((F + 1)); echo "  ✗ ris6 → durum «$(nst ris6)» rc $r 64500: $(paste -sd' ' "$R6L/as64500.txt6" 2>/dev/null | cut -c1-200) | 64501: $(cat "$R6L/as64501.txt6" 2>/dev/null) | $(grep -c . "$ND/ris6.idx" 2>/dev/null) satır"; fi
rm -rf "$R6L"
NQ=$(printf '%s\n' 151.80.7.9 151.80.9.1 192.0.2.5 126.40.1.1 126.149.5.5 8.8.8.8 198.51.100.1 AS15169 AS99999 | perl "$NL" "$ND" | paste -sd'#' -)
NB='16276|151.80.7.0/24|120|ripencc|FR|2011-10-19|a|OVH, FR#16276|151.80.0.0/16|300|ripencc|FR|2011-10-19|a|OVH, FR#64500,64501|192.0.2.0/24|250|||||'
NB+='#2497|126.40.0.0/16|300|apnic|JP|2005-01-01|a|IIJ Internet Initiative Japan Inc., JP#2497|126.149.0.0/16|280|apnic|JP|2005-01-01|a|IIJ Internet Initiative Japan Inc., JP'
NB+='#15169|8.8.8.0/24|350|arin|US|1992-12-01|a|GOOGLE - Google LLC, US#|||||||#GOOGLE - Google LLC, US#'
N=$((N + 1)); if [ "$NQ" = "$NB" ]; then echo "  ✓ net-lookup: en dar önek, eşik altı önek atlanır, çok kaynaklı önekte AS'ler sırayla, 126.40 / 126.149 ayrı, tahsis ve AS adı"
else F=$((F + 1)); echo "  ✗ net-lookup → «$NQ»"; echo "      beklenen «$NB»"; fi
cp "$ND/nro.idx" "$NS/nro.onceki"; cp "$ND/ris.idx" "$NS/ris.onceki"
N=$((N + 1)); r=$(nd "$NS/ris.gz" "$NS/nro-yarim.txt" "$O/asn-ornek.txt" nro)
if [ "$r" = 1 ] && cmp -s "$ND/nro.idx" "$NS/nro.onceki" && [ "$(nst nro)" = "3|badfmt" ] && [ -s "$ND/nro.fail" ]; then echo "  ✓ net-data: yarım NRO dosyası (başlıktaki kayıt sayısı tutmuyor) kabul edilmez, önceki dizin yerinde, ilk hata anı yazıldı"
else F=$((F + 1)); echo "  ✗ net-data yarım NRO → rc $r durum «$(nst nro)»"; fi
N=$((N + 1)); r=$(nd "$NS/ris-yarim.gz" "$O/nro-ornek.txt" "$O/asn-ornek.txt" ris)
if [ "$r" = 1 ] && cmp -s "$ND/ris.idx" "$NS/ris.onceki" && [ "$(nst ris)" = "9|badgz" ]; then echo "  ✓ net-data: bozuk sıkıştırılmış dosya kabul edilmez (badgz), önceki dizin yerinde"
else F=$((F + 1)); echo "  ✗ net-data bozuk gz → rc $r durum «$(nst ris)»"; fi
# eşik ayardan (NET_RIS_PEERS): 200'de 120 eşte görülen 151.80.7.0/24 alınmaz, adres /16'ya düşer; başarılı indirme ilk hata anını siler
N=$((N + 1)); r=$(NRP=200 nd "$NS/ris.gz" "$O/nro-ornek.txt" "$O/asn-ornek.txt" ris nro)
q=$(printf '151.80.7.9\n' | perl "$NL" "$ND" | cut -d'|' -f2)
if [ "$r" = 0 ] && [ "$q" = 151.80.0.0/16 ] && [ "$(nst ris)" = "8|" ] && [ ! -e "$ND/nro.fail" ]; then echo "  ✓ net-data: duyuru eşiği ayardan (200 eş: dar önek alınmadı), başarıda ilk hata anı silinir"
else F=$((F + 1)); echo "  ✗ net-data eşik 200 → rc $r önek «$q» durum «$(nst ris)»"; fi
N=$((N + 1)); DIR="$ND" SIM_ROOT=1 bash "$NT" --fetch xyz >/dev/null 2>&1; r1=$?; DIR="$ND" SIM_ROOT=1 bash "$NT" >/dev/null 2>&1; r2=$?
if [ "$r1 $r2" = "2 2" ]; then echo "  ✓ net-data: bilinmeyen dosya 2, argümansız 2"; else F=$((F + 1)); echo "  ✗ net-data çıkış kodları → $r1 $r2 (beklenen 2 2)"; fi
# GERÇEK DOSYALARDAN KESİT (2026-12-16 indirmeleri; satırlar aynen, yalnız NRO başlığındaki kayıt sayısı kesite göre): beklenen cevaplar o gün
# canlı kaynaklarla (RIPEstat, Team Cymru) birebir aynı çıkanlar. 35.208.0.0/15 iki AS'den duyuruluyor (175 ve 152 eş: çok görülen başta);
# 78.165.184.0/21 yalnız 8 eşte (eşik 10: alınmaz, adres /17'ye düşer); 126.40 / 126.149 onaltılık anahtarı sayıya benzeyen iki önek
N=$((N + 1)); r=$(nd "$O/ris-gercek.txt" "$O/nro-gercek.txt" "$O/asn-gercek.txt")
NQ=$(printf '%s\n' 8.8.8.8 18.221.124.238 176.88.124.10 35.208.19.1 78.165.188.215 126.40.80.74 126.149.53.45 AS34984 | perl "$NL" "$ND" | paste -sd'#' -)
NB='15169|8.8.8.0/24|363|arin|US|2023-12-28|a|GOOGLE - Google LLC, US#16509|18.220.0.0/14|328|arin|US|2019-10-07|a|AMAZON-02 - Amazon.com, Inc., US'
NB+='#34984|176.88.120.0/21|327|ripencc|TR|2011-07-04|a|TELLCOM-AS Superonline Iletisim Hizmetleri A.S., TR#43515,15169|35.208.0.0/15|175|||||YOUTUBE Google Ireland Limited, IE'
NB+='#9121|78.165.128.0/17|330|ripencc|TR|2007-05-01|a|TTNet Turk Telekomunikasyon Anonim Sirketi, TR#17676|126.40.0.0/16|328|||||#17676|126.149.0.0/16|327|||||'     # kesitteki 126.0.0.0 tahsisi /11 (126.31'e kadar): bu ikisi kapsam dışı, AS adı da kesitte yok
NB+='#TELLCOM-AS Superonline Iletisim Hizmetleri A.S., TR'
if [ "$r" = 0 ] && [ "$NQ" = "$NB" ]; then echo "  ✓ net-data + net-lookup: gerçek dosya kesitinde cevaplar canlı kaynaklarla ölçülenle aynı (çok kaynaklı önek, az görülen dar önek, tahsis, ad)"
else F=$((F + 1)); echo "  ✗ gerçek kesit → rc $r «$NQ»"; echo "      beklenen «$NB»"; fi
rm -rf "$ND" "$NS"
# AÇILIŞ (1.18.5): dış programın işini kabukta gören üç işlev eski yolla AYNI sonucu verir (dirname programı, port listesinin dört
# programlık borusu, csf.conf'un satır satır okunması)
eval "$(awk '/^dirname\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
for c in /var/lib/x/counter /counter counter a/b a//b /a/b/ / "" ./x ../x/y /a/b// "a b/c d" //a a/; do N=$((N + 1)); g=$(dirname "$c"); b=$(command dirname -- "$c")
    if [ "$g" = "$b" ]; then echo "  ✓ dirname «$c» → $g"; else F=$((F + 1)); echo "  ✗ dirname «$c» → «$g» (program: «$b»)"; fi; done
eval "$(awk '/^uniq_ports_r\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"; declare -A UPQ_M=()
upo() { tr ',' '\n' <<< "$1" | awk '($1 ~ /^[0-9]+$/ && $1 >= 1 && $1 <= 65535) || $1 ~ /^[0-9]+_[0-9]+$/' | LC_ALL=C sort -t_ -k1,1n -k2,2n -u | paste -sd, -; }
for c in "443,80,80,30000_35000" "" "80" "0,65536,70000,22" "30000_35000,30000,30000_31000,21" "8080,x,443/udp,53" "5,3_9,3,3_4,3" "443,443,443" "2083,2082,80,443,21,22,25,465,587,110,143,993,995"; do
    N=$((N + 1)); uniq_ports_r "$c"; g="$REPLY"; b=$(upo "$c"); uniq_ports_r "$c"
    if [ "$g" = "$b" ] && [ "$REPLY" = "$b" ]; then echo "  ✓ uniq_ports «$c» → $g"; else F=$((F + 1)); echo "  ✗ uniq_ports «$c» → «$g» / hatıradan «$REPLY» (boru: «$b»)"; fi; done
eval "$(awk '/^conf_load\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
CSF_CONF=$(mktemp); declare -A CONFV=() CONFO=()
printf '%s\n' '# TESTING = "9"' 'TESTING = "0"' '  LF_SSHD="5"  # not' $'CC_DENY = "CN, RU"\r' 'EMPTY = ""' 'X=a=b' $'\tTAB_KEY\t=\t"t 1"' 'LF_SSHD = "7"' 'no assignment here' 'BAD-KEY = "1"' '=novalue' > "$CSF_CONF"; printf 'LAST = "son"' >> "$CSF_CONF"
while IFS= read -r line || [ -n "$line" ]; do     # 1.18.4'e kadarki okuyucu
    [[ "$line" =~ ^[[:space:]]*([A-Za-z0-9_]+)[[:space:]]*=(.*)$ ]] || continue
    v="${BASH_REMATCH[2]}"; v="${v//[[:space:]\"]/}"; v="${v//$'\r'/}"; CONFO[${BASH_REMATCH[1]}]="$v"
done < "$CSF_CONF"
conf_load; N=$((N + 1)); g=""; b=""
for k in $(printf '%s\n' "${!CONFV[@]}" | LC_ALL=C sort); do g+="$k=${CONFV[$k]};"; done; for k in $(printf '%s\n' "${!CONFO[@]}" | LC_ALL=C sort); do b+="$k=${CONFO[$k]};"; done
if [ "$g" = "$b" ] && [ "${CONFV[LF_SSHD]}" = 7 ] && [ "${CONFV[LAST]}" = son ] && [ "$CONF_OK" = 1 ]; then echo "  ✓ conf_load: eski okuyucuyla aynı (${#CONFV[@]} ayar; son satır geçerli, CR, sekme, satır sonu olmayan son satır)"
else F=$((F + 1)); echo "  ✗ conf_load «$g»"; echo "      eski «$b»"; fi
rm -f "$CSF_CONF"
# 1.18.6: N gün önceki takvim günü date programı çalıştırmadan — "date -d 'N days ago'" ile aynı gün
eval "$(awk '/^days_ago\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
for c in 0 1 7 30 31 90 180 365 730; do N=$((N + 1)); days_ago "$c"; g="$REPLY"; b=$(date -d "$c days ago" +%Y-%m-%d)
    if [ "$g" = "$b" ]; then echo "  ✓ days_ago $c → $g"; else F=$((F + 1)); echo "  ✗ days_ago $c → «$g» (date: «$b»)"; fi; done
N=$((N + 1)); g=$(IFS=,; days_ago 30; echo "$REPLY"); b=$(date -d "30 days ago" +%Y-%m-%d)
if [ "$g" = "$b" ]; then echo "  ✓ days_ago çağıranın IFS'inden bağımsız"; else F=$((F + 1)); echo "  ✗ days_ago IFS=, altında «$g» (date: «$b»)"; fi
# 1.18.6: kilitli kopya tek programla — içerik ve değişme zamanı kaynağınki; hedef bağ ise kaynağın üstüne yazılmaz; kaynak yoksa hedef yok
eval "$(awk '/^snap_copy\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO/csf_autogroup.sh")"
SD=$(mktemp -d); SNAP_BUSY=""; printf 'bir\niki\n' > "$SD/k"; touch -d '2026-01-02 03:04:05' "$SD/k"; printf 'baska\n' > "$SD/o"; ln -s "$SD/o" "$SD/h"
snap_copy "$SD/k" "$SD/h"; snap_copy "$SD/yok" "$SD/h2"; : > "$SD/h3"; snap_copy "$SD/k" "$SD/h3"; N=$((N + 1))
if cmp -s "$SD/k" "$SD/h" && [ ! -L "$SD/h" ] && [ "$(cat "$SD/o")" = baska ] && [ "$(stat -c %Y "$SD/h")" = "$(stat -c %Y "$SD/k")" ] && [ ! -e "$SD/h2" ] &&
   cmp -s "$SD/k" "$SD/h3" && [ "$(stat -c %Y "$SD/h3")" = "$(stat -c %Y "$SD/k")" ] && [ -z "$SNAP_BUSY" ]; then echo "  ✓ snap_copy: içerik + zaman kaynağınki, bağın hedefi ezilmez, olmayan kaynak hedef açmaz"
else F=$((F + 1)); echo "  ✗ snap_copy: $(ls -l "$SD" | tr '\n' ';') busy=«$SNAP_BUSY»"; fi
rm -rf "$SD"
# IPv6 ADRES KATMANI (C2a, 1.19.0): adres 32 haneli onaltılık dizgi (ip6_hex), aralık iki dizgi (cidr6_range), yazım tek biçim (ip6_text,
# RFC 5952), birim (ip6_unit). awk ikizi (AWK_A6: a6hex / a6span) aynı girdide aynı sonucu verir. Beklenenler elle hesaplandı
for fn in ip6_hex cidr6_range ip6_text ip6_unit; do eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\) *\\{" { p = 1 } p { print } p && /^\}/ { exit }' "$REPO/csf_autogroup.sh")"; done
eval "$(awk '/^AWK_A6=/ { p = 1 } p { print } p && /^}.$/ { exit }' "$REPO/csf_autogroup.sh")"
for c in "2001:db8::1|20010db8000000000000000000000001" "::|00000000000000000000000000000000" "::1|00000000000000000000000000000001" \
         "FE80::A:B|fe8000000000000000000000000a000b" "2001:0db8:0000:0000:0000:ff00:0042:8329|20010db8000000000000ff0000428329" \
         "::ffff:192.0.2.128|00000000000000000000ffffc0000280" "1:2:3:4:5:6:7:8|00010002000300040005000600070008" "1::|00010000000000000000000000000000" \
         "1:2:3:4:5:6:7::|00010002000300040005000600070000" \
         "1.2.3.4|" "2001:db8|" "2001:db8:::1|" "1::2::3|" "12345::1|" "g::1|" "1:2:3:4:5:6:7:8:9|" "1:2:3:4:5:6:7:8::|" ":1::2|" "1::2:|" "::ffff:1.2.3.256|" "fe80::1%eth0|" "|"; do
    N=$((N + 1)); in="${c%%|*}"; w="${c#*|}"
    ip6_hex "$in"; rc=$?; g="$REPLY"; ag=$(printf '%s\n' "$in" | awk "$AWK_A6"'{ print a6hex($0) }')
    if [ "$g" = "$w" ] && [ "$ag" = "$w" ] && { { [ -n "$w" ] && [ "$rc" = 0 ]; } || { [ -z "$w" ] && [ "$rc" != 0 ]; }; }; then echo "  ✓ ip6_hex «$in» → ${w:-geçersiz} (bash = awk)"
    else F=$((F + 1)); echo "  ✗ ip6_hex «$in» → bash «$g» (rc $rc) awk «$ag» (beklenen «$w»)"; fi; done
for c in "2001:db8::1/64|20010db8000000000000000000000000|20010db800000000ffffffffffffffff" "2001:db8:abcd:12ff::/56|20010db8abcd12000000000000000000|20010db8abcd12ffffffffffffffffff" \
         "2001:db8::/33|20010db8000000000000000000000000|20010db87fffffffffffffffffffffff" "2001:db8:8000::/33|20010db8800000000000000000000000|20010db8ffffffffffffffffffffffff" \
         "::1|00000000000000000000000000000001|00000000000000000000000000000001" "2001:db8::5/127|20010db8000000000000000000000004|20010db8000000000000000000000005" \
         "ffff::/1|80000000000000000000000000000000|ffffffffffffffffffffffffffffffff" "2001:db8::/0||" "2001:db8::/129||" "2001:db8::/x||" "1.2.3.0/24||"; do
    N=$((N + 1)); in="${c%%|*}"; r="${c#*|}"; wl="${r%%|*}"; wh="${r#*|}"; R6_LO=""; R6_HI=""
    cidr6_range "$in"; rc=$?; [ "$rc" = 0 ] || { R6_LO=""; R6_HI=""; }
    ag=""; [ -n "$wl" ] && ag=$(printf '%s\n' "$in" | awk "$AWK_A6"'{ n = split($0, q, "/"); a6span(a6hex(q[1]), (n > 1 ? q[2] + 0 : 128)); print A6LO "|" A6HI }')
    if [ "$R6_LO|$R6_HI" = "$wl|$wh" ] && { [ -z "$wl" ] || [ "$ag" = "$wl|$wh" ]; }; then echo "  ✓ cidr6_range «$in» → ${wl:-geçersiz}${wl:+ … $wh} (bash = awk)"
    else F=$((F + 1)); echo "  ✗ cidr6_range «$in» → «$R6_LO|$R6_HI» awk «$ag» (beklenen «$wl|$wh»)"; fi; done
for c in "20010db8000000000000000000000001||2001:db8::1" "00000000000000000000000000000000||::" "00000000000000000000000000000001||::1" \
         "20010db8000000010000000000000000|64|2001:db8:0:1::/64" "20010000000000010000000000000001||2001:0:0:1::1" "20010db8000100020003000400050006||2001:db8:1:2:3:4:5:6" \
         "fe800000000000000000000000000000|10|fe80::/10" "00010000000000000001000000000001||1::1:0:0:1" "20010db8000000000001000000000001||2001:db8::1:0:0:1"; do
    N=$((N + 1)); IFS='|' read -r in b w <<< "$c"; ip6_text "$in" $b; g="$REPLY"; ip6_hex "${g%%/*}"
    if [ "$g" = "$w" ] && [ "$REPLY" = "$in" ]; then echo "  ✓ ip6_text $in${b:+ /$b} → $w (geri açılınca aynı adres)"
    else F=$((F + 1)); echo "  ✗ ip6_text $in → «$g» (beklenen «$w»; geri açılan «$REPLY»)"; fi; done
N=$((N + 1)); ip6_unit "2001:DB8:1:2:aaaa:bbbb:cccc:dddd" 64; u64="$REPLY"; ip6_unit "2001:db8:1:2ff::9/128" 56; u56="$REPLY"; ip6_unit "2001:db8:1:2::9" 48; u48="$REPLY"; ip6_unit "bozuk" 64; urc=$?
if [ "$u64|$u56|$u48|$urc" = "2001:db8:1:2::/64|2001:db8:1:200::/56|2001:db8:1::/48|1" ]; then echo "  ✓ ip6_unit: /64 blok, /56 site, /48 ağ (yazım tek biçim); geçersiz adres 1"
else F=$((F + 1)); echo "  ✗ ip6_unit: «$u64|$u56|$u48|$urc»"; fi
# dizgi karşılaştırması: aralık içinde / dışında (bash ve awk aynı karar); çağıranın IFS'i ne olursa olsun ip6_hex aynı sonucu verir
N=$((N + 1)); cidr6_range "2001:db8:1:2::/64"; ip6_hex "2001:db8:1:2:ffff::1"; hi="$REPLY"; ip6_hex "2001:db8:1:3::1"; ho="$REPLY"
k1=0; [[ ! "$hi" < "$R6_LO" && ! "$hi" > "$R6_HI" ]] && k1=1; k2=0; [[ ! "$ho" < "$R6_LO" && ! "$ho" > "$R6_HI" ]] && k2=1
ka=$(printf '%s\n%s\n' "$hi" "$ho" | awk -v lo="$R6_LO" -v hi="$R6_HI" '{ printf "%d", (($0 "" >= lo "") && ($0 "" <= hi "")) }')
OI="$IFS"; IFS=','; ip6_hex "2001:db8::1"; gi="$REPLY"; IFS="$OI"
if [ "$k1$k2" = 10 ] && [ "$ka" = 10 ] && [ "$gi" = 20010db8000000000000000000000001 ]; then echo "  ✓ IPv6 aralık sınaması dizgi karşılaştırmasıyla (içinde / dışında; bash = awk), IFS'ten bağımsız"
else F=$((F + 1)); echo "  ✗ IPv6 aralık sınaması: bash $k1$k2 awk $ka IFS «$gi»"; fi
echo "Birim: $N durum, $F beklenmeyen"; [ "$F" -eq 0 ]
