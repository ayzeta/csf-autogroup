#!/bin/bash
# ÖLÇEKLENME BEKÇİSİ (1.16.54). Durum çıktısı (panelin açılışı), IP sorgusu (IP kartı) ve deneme turu, aynı biçimdeki verinin 1 ve 3
# katında koşulur; her adımın süresi karşılaştırılır. Veri 3 katına çıkınca doğrusal iş ~3 kat sürer; iç içe tarama (her öğe için bütün
# listeyi bash döngüsünde dolaşmak) ~9 kat. Sınır: toplam en çok SINIR_TOP kat, 150 ms'yi aşan her adım en çok SINIR_ADIM kat.
# Sebep: 1.16.53'e kadar tel_ok / cov_decide her IP için bütün aralık banlarını, bölge eşlemesi her IP için bütün ülke / sağlayıcı
# aralıklarını tarıyordu; canlıda dağınık yollar açılınca panel 15 sn'de açılır oldu, tur 2 sn'den 10 sn'ye çıktı. Hiçbir test görmedi:
# testlerin verisi küçüktü ve süre bakılmıyordu.
#
# Veri lin'in ölçülen boyutlarına göre (2026-12-06 kopyası: 136 kalıcı tekil, 178 aralık banı, 36 geçici satır, 1.214 sahip bloğu,
# 3.256 olay) ve satır biçimleri gerçek dosyalardan (csf.deny, csf.tempban, lfd.log, sahip önbelleği, olay kaydı). Kurallar lin'inki:
# blokta dört yol, duyurulan aralık ve ağda dört yol (dağınık dahil) açık. CSF ve ipset taklittir; sisteme bir şey yazılmaz.
#
#   bash tests/olcek/calistir.sh          # iki ölçek, karşılaştırma; ihlal varsa çıkış 1
#   KAT=4 bash tests/olcek/calistir.sh    # büyük ölçeğin katı (varsayılan 3)
set -u
export NET_RIS_URL="file:///yok/ris" NET_RIS6_URL="file:///yok/ris6" NET_NRO_URL="file:///yok/nro" NET_NAMES_URL="file:///yok/names"   # ağ verisi (tools/net-data.sh) testte internetten indirilmez; indiren kök kendi örneğini verir
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
KAT=${KAT:-3}; SINIR_TOP=${SINIR_TOP:-$(( KAT * 3 / 2 ))}; SINIR_ADIM=${SINIR_ADIM:-$(( KAT * 2 ))}
B="$(mktemp -d)"; trap 'rm -rf "$B"' EXIT
mkdir -p "$B/bin"
printf '#!/bin/bash\nexit 0\n' > "$B/bin/csf"; cp "$B/bin/csf" "$B/bin/iptables"; cp "$B/bin/csf" "$B/bin/imunify360-agent"
printf '#!/bin/bash\necho ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1"\n' > "$B/bin/dig"
printf '#!/bin/bash\necho 1234\nexit 0\n' > "$B/bin/pgrep"
printf '#!/bin/bash\n[ "$1" = -l ] && echo "*/15 * * * * /app/csf_autogroup.sh >/dev/null 2>&1"\nexit 0\n' > "$B/bin/crontab"
tr -d '\r' < "$REPO/tests/hiz/bin/ipset" > "$B/bin/ipset"
chmod +x "$B"/bin/*

kur() {      # KÖK ÇARPAN → kökü kurar
    local R="$1" F="$2" A="$1/var/lib/csf_autogroup" NOW; NOW=$(date +%s)
    mkdir -p "$R/app/tools" "$R/etc/csf" "$R/var/lib/csf/zone" "$A" "$R/var/log"
    cp "${MOTOR:-$REPO/csf_autogroup.sh}" "$R/app/csf_autogroup.sh"; cp "$REPO"/tools/*.sh "$R/app/tools/"   # MOTOR: eski motorla düşürme
    printf '%s\n' 'DENY_IP_LIMIT = "5000"' 'DENY_TEMP_IP_LIMIT = "1000"' 'CC_DENY = ""' 'CC_DENY_PORTS = "AS64500,AS64501,AS64502"' \
        'CC_DENY_PORTS_TCP = "80,443"' 'CC_DENY_PORTS_UDP = "443"' 'LF_IPSET = "1"' 'LF_INTERVAL = "3600"' 'LF_TRIGGER = "10"' \
        'LF_TRIGGER_PERM = "43200"' > "$R/etc/csf/csf.conf"
    : > "$R/etc/csf/csf.ignore"; : > "$R/etc/csf/csf.rignore"
    printf '%s\n' "MSG_LANG=tr" "ALERT_MAIL=" "LOOKUP=0" "DENY_FILE=$R/etc/csf/csf.deny" "CSF_CONF=$R/etc/csf/csf.conf" "CSF_BIN=$B/bin/csf" \
        "CSF_VAR=$R/var/lib/csf" "LOG_FILE=$R/autogroup.log" "SAYAC_FILE=$A/counter" "LFD_LOG=$R/var/log/lfd.log" \
        "IMUNIFY_BIN=$B/bin/imunify360-agent" "SVC_ALLOW=0" "CLOUD_BAN=0" "ENABLED=1" \
        RULE_B24_ALL_ON=1 RULE_B24_SLOW_REP=5 \
        RULE_PFX_ALL_N=5 RULE_PFX_ALL_SUB=3 RULE_N16_ALL_SUB=3 \
        RULE_PFX_PERM_ON=1 RULE_PFX_PERM_N=5 RULE_PFX_PERM_SUB=3 RULE_N16_PERM_ON=1 RULE_N16_PERM_SUB=3 \
        RULE_PFX_SAME_ON=1 RULE_PFX_SAME_N=5 RULE_PFX_SAME_SUB=3 RULE_PFX_SLOW_ON=1 RULE_PFX_SLOW_N=5 RULE_PFX_SLOW_SUB=3 \
        RULE_N16_SAME_ON=1 RULE_N16_SAME_SUB=3 RULE_N16_SLOW_ON=1 RULE_N16_SLOW_SUB=3 > "$R/app/config.env"
    # Satır biçimleri gerçek dosyalardan (yukarıdaki kopya). Adresler: blok b → "60+b/250 . b%250 . b*7%250"; duyurulan aralık bloğun
    # /20'si; her sağlayıcı 50 blokluk ASN. Geçici banlar son 72 saate, kalıcı tekiller son 30 güne yayılır
    LC_ALL=C awk -v now="$NOW" -v F="$F" -v D="$R/etc/csf/csf.deny" -v T="$R/var/lib/csf/csf.tempban" -v L="$R/var/log/lfd.log" \
        -v O="$A/owners" -v E="$A/events.jsonl" -v W="$R/etc/csf/csf.allow" -v Z="$R/var/lib/csf/zone" '
      function blk(i) { return (60 + int(i / 250)) "." (i % 250) "." (i * 7 % 250) }
      function pfx(i,  q) { split(blk(i), q, "."); return q[1] "." q[2] "." (q[3] - q[3] % 16) ".0/20" }
      function dd(s) { return strftime("%a %b %d %H:%M:%S %Y", now - s) }
      function dl(s) { return strftime("%b %e %H:%M:%S", now - s) }
      BEGIN { srand(7); NB = 1200 * F
        for (i = 0; i < NB; i++) printf "%s|%d|US|AS%d - Provider %d|%d|%s|csf|csf\n", blk(i), 64500 + int(i / 50), 64500 + int(i / 50), i, now, pfx(i) > O
        for (k = 0; k < 140 * F; k++) { b = int(rand() * NB); ip = blk(b) "." (k % 250 + 1)
            printf "%s # lfd: (sshd) Failed SSH login from %s (US/United States/-): 5 in the last 3600 secs - %s\n", ip, ip, dd(int(rand() * 30 * 86400)) > D }
        for (k = 0; k < 170 * F; k++) printf "%s.0/24 # Auto-grouped from temp /24: 4 geçici tekil, 2. kez grup saldırısı nedeniyle kalıcı banlandı - do not delete - %s\n", blk(int(rand() * NB)), dd(int(rand() * 90 * 86400)) > D
        for (k = 0; k < 8 * F; k++) printf "%d.%d.0.0/22 # elle - DO NOT DELETE\n", 30 + k % 20, k > D
        for (k = 0; k < 30 * F; k++) { b = int(rand() * NB); ip = blk(b) "." (k % 250 + 1)
            printf "%d|%s||inout|43200|lfd - (mod_security) mod_security (id:2008) triggered by %s (SG/Singapore/-): 10 in the last 3600 secs\n", now - int(rand() * 40000), ip, ip > T }
        for (k = 0; k < 3 * F; k++) printf "%d|%s.0/24||in|43200|Auto-grouped temp /24: 3 farklı IP 3 gün içinde geçici banlandı (aynı anda değil) (12 sa)\n", now - 3000, blk(int(rand() * NB)) > T
        # lfd günlüğü: son 72 saatte geçici banlar (dağınık yolların penceresi); aynı /20 içinde kümelenir ki aralık sayımları çalışsın
        for (k = 0; k < 250 * F; k++) { b = int(rand() * NB / 4) * 4 + k % 4; ip = blk(b) "." (k % 200 + 20)
            printf "%s lin lfd[1]: (mod_security) mod_security (id:2008) triggered by %s (RU/Russia/-): 10 in the last 3600 secs - *Blocked in csf* for 43200 secs [LF_TRIGGER]\n", dl(int(rand() * 72 * 3600)), ip > L }
        for (k = 0; k < 300 * F; k++) { b = int(rand() * NB)
            printf "{\"t\":%d,\"type\":\"temp24\",\"cidr\":\"%s.0/24\",\"n\":3,\"ttl\":43200,\"owner\":\"AS%d Provider\",\"asn\":\"%d\",\"cc\":\"US\",\"ips\":[{\"ip\":\"%s.9\",\"host\":\"\",\"why\":\"lfd - (sshd) Failed SSH login\"}]}\n", now - int(rand() * 90 * 86400), blk(b), 64500 + int(b / 50), 64500 + int(b / 50), blk(b) > E }
        for (k = 0; k < 100 * F; k++) printf "%d.%d.%d.%d # izin %d\n", 150 + k % 50, int(k / 50) % 250, k % 250, k % 200 + 1, k > W
        for (a = 0; a < 3; a++) for (k = 0; k < 400 * F; k++) printf "%d.%d.%d.0/24\n", 100 + a, int(k / 250) % 250, k % 250 > (Z "/as" (64500 + a) ".zone")
      }'
    sort -t'|' -k1,1 -u -o "$R/var/lib/csf/csf.tempban" "$R/var/lib/csf/csf.tempban"
    sort -o "$R/var/log/lfd.log" "$R/var/log/lfd.log"     # günlük zamana göre değil ama satır sırası okuyucuyu etkilemez (zaman satırdan okunur)
    date +%s > "$A/temp.since" 2>/dev/null
}
kos() {      # KÖK → stdout "toplam_ms" ve her adım "ETİKET<TAB>ms" (durum + IP sorgusu + deneme turu)
    local R="$1" s e ip
    ip=$(awk -F'|' 'NR == 1 { print $2 }' "$R/var/lib/csf/csf.tempban")
    # ölçek hesabın kendisini ölçer: karar dosyası okunmaz (1.16.55; dosyalı yol aşağıda ayrıca sınanır)
    st() { env SIM_ROOT="$R" PATH="$B/bin:/usr/bin:/bin" AG_BY=root AG_KARAR=0 "$@"; }
    st bash "$R/app/csf_autogroup.sh" --status --json > /dev/null 2>&1      # önbellekler
    : > "$B/prof"
    s=$(date +%s%N)
    st env AG_PROF=1 bash "$R/app/csf_autogroup.sh" --status --json 2>> "$B/prof" > "$B/st.json"
    st env AG_PROF=1 bash "$R/app/csf_autogroup.sh" --lookup "$ip" --json 2>> "$B/prof" > "$B/lk.json"
    st env AG_PROF=1 bash "$R/app/csf_autogroup.sh" --dry-run > /dev/null 2>> "$B/prof"
    e=$(date +%s%N)
    grep -q '"ok":true' "$B/st.json" || { echo "BOZUK durum çıktısı ($R)" >&2; head -c 300 "$B/st.json" >&2; return 1; }
    echo "TOPLAM	$(( (e - s) / 1000000 ))"
    grep '^PROF ' "$B/prof" | grep ' ms ' | sed -E 's/^PROF +([0-9]+) ms +(.*)$/\2\t\1/; s/ \([0-9]+ kez\)//' | awk -F'\t' '{ a[$1] += $2 } END { for (k in a) print k "\t" a[k] }'
}
kur "$B/k1" 1; kur "$B/k$KAT" "$KAT"
# Her ölçek en az iki kez koşulur, adım başına en küçük süre alınır (ölçüm gürültüsü). Sınır aşılırsa iki tur daha (en çok TUR=4): makine
# başka işle yüklüyken tek adım 6–8 kat ölçülüyordu (2026-12-10: yük ortalaması 3–4,5 / 4 çekirdek; üç koşuda her seferinde BAŞKA adımlar
# düştü, 6 katlık veride ise en yüksek oran 7,3 — yani doğrusal; iç içe tarama 6 katta ~36 kat verir). Gerçek iç içe tarama her turda
# sınırı aşar; gürültü en küçük süre alındıkça söner
degerle() {
awk -F'\t' -v kat="$KAT" -v st="$SINIR_TOP" -v sa="$SINIR_ADIM" '
    FILENAME ~ /\/a[0-9]$/ { if (!($1 in A) || $2 < A[$1]) A[$1] = $2; next }
    { if (!($1 in B) || $2 < B[$1]) B[$1] = $2 }
    END { bad = 0
        printf "Ölçek: 1 kat %d ms, %d kat %d ms (%.1f kat; sınır %d)\n", A["TOPLAM"], kat, B["TOPLAM"], B["TOPLAM"] / A["TOPLAM"], st
        if (B["TOPLAM"] > st * A["TOPLAM"]) bad = 1
        for (k in B) { if (k == "TOPLAM" || B[k] < 150) continue
            r = (A[k] > 20 ? B[k] / A[k] : B[k] / 20)
            if (r > sa) { printf "  ✗ %-48s %5d ms → %5d ms (%.1f kat; sınır %d)\n", k, A[k], B[k], r, sa; bad = 1 }
            else printf "    %-48s %5d ms → %5d ms (%.1f kat)\n", k, A[k], B[k], r }
        exit bad }' "$B"/a[0-9] "$B"/b[0-9]
}
TUR=${TUR:-4}; rc=1
for r in $(seq 1 "$TUR"); do
    kos "$B/k1" > "$B/a$r" || exit 1; kos "$B/k$KAT" > "$B/b$r" || exit 1
    [ "$r" -ge 2 ] || continue
    degerle > "$B/sonuc"; rc=$?
    [ "$rc" = 0 ] && break
    [ "$r" -lt "$TUR" ] && echo "  ($r. turda sınır aşıldı, yük ortalaması $(cut -d' ' -f1 /proc/loadavg 2>/dev/null): bir tur daha ölçülüyor)"
done
cat "$B/sonuc"
[ "$rc" = 0 ] && echo "Ölçek: geçti" || echo "Ölçek: BAŞARISIZ (iç içe tarama: büyük listeyi her öğe için yeniden dolaşan döngü)"

# ── KARAR TURDA (1.16.55): karar turda hesaplanır, durum isteği dosyadan okur. Bekçiler (büyük kökte):
#   1) dosyadan okuyan çıktı = hesaplayan çıktı;  2) okurken karar adımları çalışmaz (AG_PROF işaretleri);
#   3) dosya değiştiren komut dosyayı siler;  4) tur bitince dosya arkada yeniden yazılır
R="$B/k$KAT"; KF="$R/var/lib/csf_autogroup/karar.json"; kk=0
ks() { env SIM_ROOT="$R" PATH="$B/bin:/usr/bin:/bin" AG_BY=root "$@"; }
kok() { [ "$1" = 0 ] && echo "  ✓ $2" || { echo "  ✗ $2${3:+ → $3}"; kk=1; }; }
ks env AG_KARAR=0 bash "$R/app/csf_autogroup.sh" --status --json > "$B/kh.json" 2>/dev/null
rm -f "$KF"; ks bash "$R/app/csf_autogroup.sh" --status --json > /dev/null 2>&1
[ -s "$KF" ]; kok $? "dosyasız durum isteği karar dosyasını yazar"
s0=$(date +%s%N); ks env AG_PROF=1 bash "$R/app/csf_autogroup.sh" --status --json > "$B/kd.json" 2> "$B/kprof"; s1=$(date +%s%N)
d=$(node "$H/karar-esit.js" "$B/kh.json" "$B/kd.json" 2>&1); kok $? "dosyadan okuyan durum çıktısı hesaplayanla aynı" "$d"
x=$(grep -E '^PROF .* ms +(review_|rv_aa|pending|prov_|asn_top|daily|· · (nc|te|nsl) ·|bl_load|· asn ·)' "$B/kprof" | grep -vE ' 0 ms ' | head -n 5 | tr '\n' ';')
[ -z "$x" ]; kok $? "dosyadan okurken karar adımları çalışmaz" "$x"
echo "    dosyadan okuyan durum $(( (s1 - s0) / 1000000 )) ms"
ks bash "$R/app/csf_autogroup.sh" --action unignore 192.0.2.1 > /dev/null 2>&1
[ ! -e "$KF" ]; kok $? "dosya değiştiren komut (elle işlem) karar dosyasını siler"
ks bash "$R/app/csf_autogroup.sh" --status --json > /dev/null 2>&1
ks bash "$R/app/csf_autogroup.sh" > /dev/null 2>&1
w=0; while [ ! -s "$KF" ] && [ "$w" -lt 120 ]; do sleep 1; w=$((w + 1)); done
[ -s "$KF" ]; kok $? "tur karar dosyasını siler, bitince arkada yeniden yazar" "${w} sn"
[ "$kk" = 0 ] && echo "Karar dosyası: geçti" || { echo "Karar dosyası: BAŞARISIZ"; rc=1; }
exit "$rc"
