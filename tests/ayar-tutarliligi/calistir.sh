#!/bin/bash
# Ayar tutarlılığı: panelin gönderebileceği her ayar değeri hem panelin sunucu tarafı doğrulamasından (whm/api.php,
# config_set'teki anahtar listesi ve desenler) hem motorun doğrulamasından (cfg_check) geçiyor mu.
# Örnek değerler motorun kendisinden üretilir: kaynak katalogları, varsayılan liste adresleri, port ve liste biçimleri.
# Yeni bir kaynak ya da anahtar eklendiğinde test kendiliğinden kapsar. Sunucuda değil, geliştirme makinesinde çalışır:
# bash, php ve (taklit CSF için) tests/durum-tablosu/bin gerekir. Hiçbir şey sisteme yazılmaz.
#
#   bash tests/ayar-tutarliligi/calistir.sh
set -u
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin"; cp "$REPO"/tests/durum-tablosu/bin/* "$W/bin/"; chmod +x "$W"/bin/*
ENG="$REPO/csf_autogroup.sh"; API="$REPO/whm/api.php"

# ── örnek değerler: "ANAHTAR<TAB>DEĞER" ──
cat_of() { sed -n "s/^$1=\"\\([^\"]*\\)\".*/\\1/p" "$ENG" | head -n 1; }
SVC=$(cat_of SVC_CATALOG); CLD=$(cat_of CLOUD_CATALOG)
{
    printf 'SVC_SOURCES\t%s\n' "${SVC// /,}"
    for x in $SVC; do printf 'SVC_SOURCES\t%s\n' "$x"; done
    printf 'CLOUD_SOURCES\t%s\n' "${CLD// /,}"
    for x in $CLD; do printf 'CLOUD_SOURCES\t%s\n' "$x"; done
    # varsayılan adresler: panelin "Adres" düzenleyicisi bunları (ya da değiştirilmiş hâllerini) gönderir
    grep -oE '[a-z0-9-]+\|https://[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^ "]*' "$ENG" | sort -u | while IFS= read -r e; do   # yardım metinlerindeki "https://…" yer tutucusu değil, gerçek adresler
        case "${e%%|*}" in extra-*|x-*) continue ;; esac
        printf 'SVC_URLS\t%s\n' "$e"
    done | awk -F'\t' -v svc=" $SVC " '{ n = $2; sub(/\|.*/, "", n); b = n; sub(/-.*/, "", b); if (index(svc, " " b " ")) print }'
    sed -n 's/^ *\([a-z]*\)) *REPLY="\(https:[^"]*\)".*/\1|\2/p' "$ENG" | awk -F'|' -v c=" $CLD " 'index(c, " " $1 " ") { print "CLOUD_URLS\t" $0 }'
    printf 'SVC_EXTRA\t%s\n' 'odeme|https://ornek.com/ips.txt?a=1&b=2 ofis|203.0.113.10 ag|203.0.113.0/24'
    printf 'CLOUD_EXTRA\t%s\n' 'hetzner|https://ornek.com/liste.txt ovh-2|https://ornek.com/a.json?x=1' 'aws2--eu-north-1|https://ornek.com/eu.txt'
    # isteğe bağlı süzgeç ("j:alan=değer&…", "t:metin", "-") ve sayfadaki bağlantı deseni
    printf 'CLOUD_EXTRA\t%s\n' 'aws2--eu|https://ip-ranges.amazonaws.com/ip-ranges.json|j:service=EC2&region=eu-north-1' 'az|https://www.microsoft.com/en-us/download/details.aspx?id=56519|j:name=AzureCloud|download.microsoft.com/*ServiceTags_Public_*.json' 'do|https://digitalocean.com/geo/google.csv|t:%2CUS%2C'
    printf 'SVC_EXTRA\t%s\n' 'gh|https://api.github.com/meta|j:x=y|-' 'ofis|203.0.113.10'
    printf 'CLOUD_URLS\t%s\n' 'aws|https://ip-ranges.amazonaws.com/ip-ranges.json|j:service=EC2&region=eu-north-1' 'azure|https://www.microsoft.com/en-us/download/details.aspx?id=56519|-|-'
    printf 'SVC_URLS\t%s\n' 'bing|https://www.bing.com/toolbox/bingbot.json|j:x=y'
    printf 'SRC_LABELS\t%s\n' 'svc:odeme=%C3%96deme%20servisleri svc:odeme:d=webhook%20adresleri svc:yz--arama-botu=Arama%20botu cl:aws2=AWS%20b%C3%B6lgeleri' ''
    # alt liste kapatma: hazır kaynakların bütün alt liste adları (tek tek ve hepsi birden), boş değer
    SUB=$(grep -oE '[a-z0-9-]+\|(https://[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\$[A-Z]+/)' "$ENG" | sed 's/|.*//' | awk -v svc=" $SVC " '{ b = $0; sub(/-.*/, "", b) } index(svc, " " b " ") && $0 ~ /-/' | sort -u)
    for x in $SUB; do printf 'SVC_SKIP\t%s\n' "$x"; done
    printf 'SVC_SKIP\t%s\n' "$(echo $SUB | tr ' ' ',')" ''
    printf 'SVC_EXCEPT\t%s\n' '74.7.241.35' '74.7.241.35 74.7.243.0/24' '203.0.113.0/8 198.51.100.7/32' '' '2001:db8::1 2001:db8:5::/48 74.7.241.35' '2001:db8:0:0:0:0:0:9/128'   # IPv6 (H10, 1.19.24)
    OSC=$(cat_of OWN_SRC_CATALOG); printf 'OWNER_SOURCES\t%s\n' "${OSC// /,}" '' 'ripestat,cymru'; for x in $OSC; do printf 'OWNER_SOURCES\t%s\n' "$x"; done
    printf 'CYMRU_DNS\t%s\n' '' 1.1.1.1 '2606:4700:4700::1111'
    # yerel ağ verisi (1.18.0): dosyalar (katalog, tek tek, boş = hiçbiri), yenileme / bildirim süresi, duyuru eşiği
    NC=$(cat_of NET_CATALOG); printf 'NET_FILES\t%s\n' "${NC// /,}" '' 'names,ris'; for x in $NC; do printf 'NET_FILES\t%s\n' "$x"; done
    printf 'NET_REFRESH_DAYS\t%s\n' 1 7 30; printf 'NET_FAIL_DAYS\t%s\n' 1 3 30; printf 'NET_RIS_PEERS\t%s\n' 1 10 100
    printf 'ASN_LIST\t%s\n' 'AS396982,AS14061,AS8075'
    for k in CLOUD_TCP; do printf '%s\t%s\n' "$k" '80,443' "$k" '22,80,443,465,587' "$k" '30000:35000,8080' "$k" ''; done
    for k in CLOUD_UDP; do printf '%s\t%s\n' "$k" '443' "$k" ''; done
    # kiralık liste başına kip (svc / all / exc; servisler; portlar tire aralıklı)
    printf 'CLOUD_MODES\t%s\n' 'aws=exc:web:' 'azure=svc:web,ssh:8080,30000-35000 gcp=all::' 'x-kendi--alt=svc::2222' 'oracle=exc::' 'aws=svc::443/udp' 'aws=exc:web:53/udp,30000-30100/udp' ''
    for k in ASN_BAN SVC_ALLOW CLOUD_BAN ENABLED LOOKUP DIGEST BLOCK_EXPIRE_AUTO SVC_EXPORT SVC_EXPORT_RELOAD IC_FIREWALL IC_LISTFULL IC_RUN IC_DIGEST IE_FIREWALL IE_LISTFULL IE_RUN IE_DIGEST IC_REVIEW IE_REVIEW IC_SVCX IE_SVCX IC_SOURCE IE_SOURCE ABUSE_ON; do printf '%s\t0\n%s\t1\n' "$k" "$k"; done
    printf 'MSG_LANG\t%s\n' tr en
    printf 'NOTIFY\t%s\n' all email slack
    printf 'ALERT_MAIL\t%s\n' whm root root@localhost 'admin+csf@ornek.com.tr'
    printf 'DIGEST_DAY\t%s\n' 1 7
    printf 'RULE_B24_PERM_N\t3\nRULE_B24_PERM_DNDN\t5\nRULE_N16_ALL_N\t5\nRULE_PFX_ALL_N\t4\nRULE_PFX_ALL_N\t500\nRULE_B24_SAME_N\t3\n'
    printf '%s\t%s\n' RULE_B24_PERM_ON 1 RULE_B24_PERM_ON 0 RULE_B24_SAME_ON 0 RULE_B24_SLOW_ON 0 RULE_B24_SLOW_DND 0 RULE_B24_SLOW_DUR csf RULE_B24_SLOW_DUR 168 \
        RULE_B24_SAME_WATCH 7 RULE_B24_SAME_WATCH 730 RULE_B24_SLOW_WATCH 30 RULE_B24_PERM_WIN 30 RULE_B24_PERM_WIN 365 RULE_B24_ALL_WIN 60 RULE_PFX_PERM_WIN 90 RULE_PFX_ALL_WIN 30 RULE_N16_PERM_WIN 365 RULE_N16_ALL_WIN 45 RULE_WID_PERM_WIN 30 RULE_WID_ALL_WIN 120 \
        RULE_PFX_ALL_ON 0 RULE_PFX_ALL_SUB 1 RULE_PFX_ALL_SUB 50 RULE_PFX_ALL_ACT ban RULE_PFX_ALL_ACT warn RULE_PFX_ALL_BAN perm RULE_PFX_ALL_DUR 72 RULE_PFX_WIDEST 17 RULE_PFX_WIDEST 23 \
        RULE_N16_ALL_ON 0 RULE_N16_ALL_SUB 3 RULE_N16_ALL_ACT ban RULE_N16_ALL_BAN temp RULE_N16_ALL_DUR csf \
        RULE_PFX_PERM_ON 1 RULE_PFX_PERM_N 3 RULE_PFX_PERM_SUB 2 RULE_PFX_PERM_ACT ban RULE_PFX_PERM_BAN perm RULE_PFX_PERM_DUR 24 \
        RULE_N16_PERM_ON 1 RULE_N16_PERM_N 500 RULE_N16_PERM_SUB 1 RULE_N16_PERM_ACT warn RULE_N16_PERM_BAN temp RULE_N16_PERM_DUR csf \
        RULE_WID_ALL_ON 1 RULE_WID_ALL_N 20 RULE_WID_ALL_SUB 2 RULE_WID_ALL_ACT ban RULE_WID_ALL_BAN temp RULE_WID_ALL_DUR 168 \
        RULE_WID_PERM_ON 1 RULE_WID_PERM_N 2 RULE_WID_PERM_SUB 50 RULE_WID_PERM_ACT warn RULE_WID_PERM_BAN perm RULE_WID_PERM_DUR 1 RULE_WID_BITS 8 RULE_WID_BITS 15 \
        RULE_PFX_SAME_ON 1 RULE_PFX_SAME_N 2 RULE_PFX_SAME_SUB 1 RULE_PFX_SAME_ACT ban RULE_PFX_SAME_BAN perm RULE_PFX_SAME_DUR 3 \
        RULE_PFX_SLOW_ON 1 RULE_PFX_SLOW_N 500 RULE_PFX_SLOW_SUB 50 RULE_PFX_SLOW_WIN 1 RULE_PFX_SLOW_WIN 720 RULE_PFX_SLOW_ACT ban RULE_PFX_SLOW_BAN temp RULE_PFX_SLOW_DUR 48 \
        RULE_N16_SAME_ON 1 RULE_N16_SAME_N 6 RULE_N16_SAME_SUB 3 RULE_N16_SAME_ACT warn RULE_N16_SAME_BAN perm RULE_N16_SAME_DUR 12 \
        RULE_N16_SLOW_ON 1 RULE_N16_SLOW_N 7 RULE_N16_SLOW_SUB 2 RULE_N16_SLOW_WIN 168 RULE_N16_SLOW_ACT ban RULE_N16_SLOW_BAN perm RULE_N16_SLOW_DUR csf \
        RULE_WID_SAME_ON 1 RULE_WID_SAME_N 30 RULE_WID_SAME_SUB 4 RULE_WID_SAME_ACT ban RULE_WID_SAME_BAN temp RULE_WID_SAME_DUR 2 \
        RULE_WID_SLOW_ON 1 RULE_WID_SLOW_N 40 RULE_WID_SLOW_SUB 5 RULE_WID_SLOW_WIN 24 RULE_WID_SLOW_ACT warn RULE_WID_SLOW_BAN temp RULE_WID_SLOW_DUR 6 \
        RULE_PFX_ALL_WATCH 7 RULE_PFX_ALL_REP 0 RULE_PFX_ALL_DND 1 \
        RULE_PFX_PERM_WATCH 730 RULE_PFX_PERM_REP 2 RULE_PFX_PERM_DND 0 \
        RULE_PFX_SAME_WATCH 30 RULE_PFX_SAME_REP 3 RULE_PFX_SAME_DND 1 \
        RULE_PFX_SLOW_WATCH 365 RULE_PFX_SLOW_REP 4 RULE_PFX_SLOW_DND 0 \
        RULE_N16_ALL_WATCH 90 RULE_N16_ALL_REP 5 RULE_N16_ALL_DND 1 \
        RULE_N16_PERM_WATCH 180 RULE_N16_PERM_REP 6 RULE_N16_PERM_DND 0 \
        RULE_N16_SAME_WATCH 400 RULE_N16_SAME_REP 8 RULE_N16_SAME_DND 1 \
        RULE_N16_SLOW_WATCH 60 RULE_N16_SLOW_REP 10 RULE_N16_SLOW_DND 0 \
        RULE_WID_ALL_WATCH 7 RULE_WID_ALL_REP 2 RULE_WID_ALL_DND 1 \
        RULE_WID_PERM_WATCH 200 RULE_WID_PERM_REP 0 RULE_WID_PERM_DND 1 \
        RULE_WID_SAME_WATCH 730 RULE_WID_SAME_REP 3 RULE_WID_SAME_DND 0 \
        RULE_WID_SLOW_WATCH 45 RULE_WID_SLOW_REP 10 RULE_WID_SLOW_DND 0
    printf 'RULE_B24_SLOW_WIN\t%s\n' 1 72 720
    printf 'RULE_B24_SLOW_REP\t%s\n' 0 2 5 10
    printf 'RULE_B24_SLOW_N\t%s\n' 2 3 10 50
    printf 'RULE_B24_SAME_REP\t%s\n' 0 2 3 10
    printf 'RULE_B24_SAME_DND\t%s\n' 1 0
    printf 'RULE_B24_SAME_DUR\t%s\n' csf 1 12 168
    # 1.16.8: blokta her yolun ban türü, kalıcı tekil yolunun geçici ban ayarları, türü fark etmeden yolu
    printf '%s\t%s\n' RULE_B24_PERM_BAN temp RULE_B24_PERM_BAN perm RULE_B24_PERM_DUR 6 RULE_B24_PERM_WATCH 30 RULE_B24_PERM_REP 3 RULE_B24_PERM_DND 0 \
        RULE_B24_SAME_BAN perm RULE_B24_SLOW_BAN perm RULE_B24_ALL_ON 1 RULE_B24_ALL_ON 0 RULE_B24_ALL_N 2 RULE_B24_ALL_N 50 RULE_B24_ALL_BAN perm \
        RULE_B24_ALL_DUR csf RULE_B24_ALL_DUR 168 RULE_B24_ALL_WATCH 730 RULE_B24_ALL_REP 0 RULE_B24_ALL_REP 10 RULE_B24_ALL_DND 0 \
        RULE_B24_PERM_ACT warn RULE_B24_PERM_ACT ban RULE_B24_SAME_ACT warn RULE_B24_SLOW_ACT warn RULE_B24_ALL_ACT warn
    # 1.19.12 (V7a): IPv6 kuralları ayrı aile (RULE6_*), değerler ve uçlar
    printf '%s\t%s\n' RULE6_B64_ALL_ON 1 RULE6_B64_ALL_ON 0 RULE6_B64_ALL_N 2 RULE6_B64_ALL_N 3 RULE6_B64_ALL_N 50 RULE6_B64_ALL_WIN 1 RULE6_B64_ALL_WIN 7 RULE6_B64_ALL_WIN 365 \
        RULE6_B64_ALL_ACT warn RULE6_B64_ALL_ACT ban RULE6_B64_ALL_BAN temp RULE6_B64_ALL_BAN perm RULE6_B64_ALL_DUR csf RULE6_B64_ALL_DUR 1 RULE6_B64_ALL_DUR 168 \
        RULE6_B64_ALL_WATCH 7 RULE6_B64_ALL_WATCH 180 RULE6_B64_ALL_WATCH 730 RULE6_B64_ALL_REP 0 RULE6_B64_ALL_REP 2 RULE6_B64_ALL_REP 10 RULE6_B64_ALL_DND 0 RULE6_B64_ALL_DND 1
    # 1.19.13 (V7b): IPv6 üst seviyeleri (yalnız bildirir: ON / N / SUB / WIN)
    for L in S56 N48 PFX; do
        printf '%s\t%s\n' "RULE6_${L}_ALL_ON" 1 "RULE6_${L}_ALL_ON" 0 "RULE6_${L}_ALL_N" 2 "RULE6_${L}_ALL_N" 50 "RULE6_${L}_ALL_SUB" 2 "RULE6_${L}_ALL_SUB" 20 \
            "RULE6_${L}_ALL_WIN" 1 "RULE6_${L}_ALL_WIN" 7 "RULE6_${L}_ALL_WIN" 365
        # 1.19.17 (V7c): üst seviyelerde de ban alanları
        printf '%s\t%s\n' "RULE6_${L}_ALL_ACT" warn "RULE6_${L}_ALL_ACT" ban "RULE6_${L}_ALL_BAN" temp "RULE6_${L}_ALL_BAN" perm "RULE6_${L}_ALL_DUR" csf "RULE6_${L}_ALL_DUR" 168 \
            "RULE6_${L}_ALL_WATCH" 7 "RULE6_${L}_ALL_WATCH" 730 "RULE6_${L}_ALL_REP" 0 "RULE6_${L}_ALL_REP" 10 "RULE6_${L}_ALL_DND" 0 "RULE6_${L}_ALL_DND" 1
    done
    printf '%s\t%s\n' RULE6_PFX_WIDEST 16 RULE6_PFX_WIDEST 40 RULE6_PFX_WIDEST 47
    printf 'LOOKUP_TIMEOUT\t3\nWATCH_DAYS\t180\nREVIEW_DAYS\t7\nLOG_KEEP_DAYS\t30\nLOG_ROTATE_MB\t10\nLOG_ROTATE_KEEP\t4\nBLOCK_EXPIRE_DAYS\t365\n'
    # yenileme ve süre ayarları (varsayılanlar ve uçlar)
    printf 'CLOUD_REFRESH_DAYS\t%s\n' 1 30; printf 'CLOUD_FAIL_DAYS\t%s\n' 3 30; printf 'SVC_REFRESH_DAYS\t%s\n' 1 7; printf 'SVC_FAIL_DAYS\t%s\n' 1 3
    printf 'REFRESH_HOUR\t%s\n' off 0 4 23;printf 'OWNER_TTL_DAYS\t%s\n' 1 30 180; printf 'IMUNIFY_FAIL_DAYS\t%s\n' 1 3 30; printf 'BKL_FAIL_DAYS\t%s\n' 1 3 30; printf 'CDN_REFRESH_DAYS\t%s\n' 1 7 30; printf 'DIGEST_HOUR\t%s\n' 0 9 23; printf 'SLACK_BATCH_MIN\t%s\n' 0 60 1440; printf 'LIST_WARN_PCT\t%s\n' 50 80 95; printf 'BACKFILL_MAX\t%s\n' 10 50 500; printf 'IMUNIFY_BACKFILL\t%s\n' 0 200 1000; printf 'REPEAT16_MIN\t%s\n' 2 3 30;printf 'CDN_FAIL_DAYS\t%s\n' 1 3 30;printf 'OWNER_FAIL_DAYS\t%s\n' 1 3 30; printf 'ABUSE_CACHE_H\t%s\n' 1 24 168; printf 'ABUSE_IP_MAX\t%s\n' 1 1000 100000; printf 'ABUSE_BLK_MAX\t%s\n' 1 100 10000; printf 'ABUSE_MAX_AGE\t%s\n' 1 90 365; printf 'IMUNIFY_REFRESH_MIN\t%s\n' 10 60 1440; printf 'BLOCK_ACTIVE_DAYS\t%s\n' 1 30 365
    printf 'LOG_KEEP_DAYS\t%s\n' 1 365; printf 'EVENTS_DAYS\t%s\n' 30 180 730; printf 'RUN_DAYS\t%s\n' 31 365; printf 'RULE_B24_PERM_WIN\t%s\n' 30 90 365; printf 'BANLOG_DAYS\t%s\n' 30 90 730
    # uzun ama geçerli değerler (1.15.134): motorun kabul ettiği en uzun biçimlere yakın; api.php'nin ön kapısı bunları reddetmemeli
    # (CLOUD_EXTRA 6000, SVC_URLS 6000, CLOUD_URLS 3000 karakterle kesiyordu)
    printf 'CLOUD_EXTRA\t'; for i in $(seq 1 50); do printf '%sliste-%02d|https://ornek.com/%s/ips.json|j:service=EC2&region=eu-north-1|-' "$([ "$i" -gt 1 ] && echo ' ')" "$i" "$(printf 'a%.0s' $(seq 1 120))"; done; echo
    grep -oE '[a-z0-9-]+\|https://[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^ "]*' "$ENG" | sort -u | awk -F'|' -v svc=" $SVC " '{ b = $1; sub(/-.*/, "", b) } index(svc, " " b " ") && !S[$1]++' |
        paste -sd' ' - | sed 's/^/SVC_URLS\t/'
} > "$W/values.tsv"

# ── panel: api.php'deki anahtar listesi ve desenler (php ile, dosya çalıştırılmadan okunur) ──
wp() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf "%s" "$1"; fi; }   # Windows php Git Bash yolunu okuyamaz
php "$(wp "$H/api_check.php")" "$(wp "$API")" "$(wp "$W/values.tsv")" > "$W/panel.out"

# ── motor: --config set her değeri kabul ediyor mu (taklit kökte; CRON_MIN crontab yazdığı için ayrı değil) ──
R="$W/root"; mkdir -p "$R/app" "$R/etc/csf" "$R/var/lib/csf" "$R/var/lib/csf_autogroup"
: > "$R/etc/csf/csf.deny"; printf '127.0.0.1\n' > "$R/etc/csf/csf.allow"; : > "$R/var/lib/csf_autogroup/counter"
printf 'DENY_IP_LIMIT = "200"\nDENY_TEMP_IP_LIMIT = "100"\n' > "$R/etc/csf/csf.conf"
cp "$ENG" "$R/app/csf_autogroup.sh"
printf '%s\n' "MSG_LANG=tr" "DENY_FILE=$R/etc/csf/csf.deny" "CSF_CONF=$R/etc/csf/csf.conf" "CSF_BIN=$W/bin/csf" "CSF_VAR=$R/var/lib/csf" \
    "LOG_FILE=$R/log" "SAYAC_FILE=$R/var/lib/csf_autogroup/counter" > "$R/app/config.env"
: > "$W/engine.out"
# her değer VARSAYILAN ayarlardan sınanır (1.16.51): çapraz kural tablosu (cfg_cross) birbirini bozan birikimi reddeder; değerler üst üste
# kaydedilince önceki örnek değerler sonrakiyle çakışıyordu (değerin kendisi geçerliyken)
cp "$R/app/config.env" "$W/config.env.0"
# değer geçerli ama varsayılan öteki ayarla birleşince birbirini bozuyorsa (ör. dağınık eşiği 2, aynı anda 3) ret çapraz kuraldandır:
# değerin kendisi kabul edilmiş sayılır (kural ayrıca durum tablosu xcross kökünde sınanır). Tanıma: motorun sebep metinleri
XR=$(sed -n 's/^  M_CFG_XR_[a-z0-9]*="\([^"]*\)".*/\1/p' "$ENG" | head -n 40)
while IFS=$'\t' read -r key val; do
    [ -n "$key" ] || continue
    cp "$W/config.env.0" "$R/app/config.env"
    out=$(env SIM_ROOT="$R" PATH="$W/bin:/usr/bin:/bin" AG_BY=test bash "$R/app/csf_autogroup.sh" --config set "$key=$val" --json 2>&1)
    [[ "$out" == *'"ok":true'* ]] && continue
    xr=0; while IFS= read -r x; do [ -n "$x" ] && [[ "$out" == *"${x:0:40}"* ]] && { xr=1; break; }; done <<< "$XR"
    [ "$xr" = 1 ] || printf 'MOTOR\t%s\t%s\t%s\n' "$key" "$val" "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)" >> "$W/engine.out"
done < "$W/values.tsv"
# motor bilinmeyen kaynak adını ve aynı kaynağın iki adresini reddeder (SVC_URLS / CLOUD_URLS; 1.15.134'e kadar yorum söylüyordu, kod yapmıyordu)
for bad in 'SVC_URLS=yok-boyle|https://ornek.com/a.json' 'CLOUD_URLS=yok|https://ornek.com/a.json' 'CLOUD_URLS=aws|https://ornek.com/a.json aws|https://ornek.com/b.json'; do
    out=$(env SIM_ROOT="$R" PATH="$W/bin:/usr/bin:/bin" AG_BY=test bash "$R/app/csf_autogroup.sh" --config set "$bad" --json 2>&1)
    [[ "$out" == *'"ok":true'* ]] && printf 'MOTOR\t%s\t-\tgeçersiz değer kabul edildi\n' "$bad" >> "$W/engine.out"
done
# yazılabilir mi: --config set yalnız CFG_KEYS'tekileri yazar, öteki anahtar için "Değişiklik yok" (ok) der. CLOUD_MODES bir kez
# yalnız PROV_KEYS'e eklenmişti: panel kaydı motor tarafından sessizce atılıyordu (2026-11-06). Her anahtar ayar listesinde olmalı
cl=$(env SIM_ROOT="$R" PATH="$W/bin:/usr/bin:/bin" AG_BY=test bash "$R/app/csf_autogroup.sh" --config get 2>/dev/null | awk '{ print $1 }')
for key in $(cut -f1 "$W/values.tsv" | sort -u); do
    printf '%s\n' "$cl" | grep -qx "$key" || printf 'MOTOR\t%s\t-\tayar listesinde (CFG_KEYS) yok: --config set bu anahtarı yazmaz\n' "$key" >> "$W/engine.out"
done
# Tek ayar şeması (T-1, 1.15.172): her ayarın anahtarı, denetimi, varsayılanı ve bayrakları motorun CFG_SCHEMA dizisinde. Önce aynı bilgi
# altı yerde elle yazılıydı (motor CFG_KEYS / PROV_KEYS / CFG_TRY_KEYS, cfg_check dalları, dosya başı varsayılanları, --config get'in
# varsayılan listesi; api.php anahtar ve deneme listeleri; panel RANGES ve TRY_KEYS) ve bu test kopyaları birbiriyle karşılaştırıyordu.
# Şimdi kopya YASAK: sema_check.php kopyaların yokluğunu, şemadan türeyenlerin (JSON şeması, varsayılanlar) doğruluğunu, panelin sayı
# kutularının şemada aralığı olduğunu, her ayarın bir örnek değerle sınandığını ve belgelerdeki varsayılanları denetler
env SIM_ROOT="$R" PATH="$W/bin:/usr/bin:/bin" AG_BY=test bash "$R/app/csf_autogroup.sh" --config get --json > "$W/get.json" 2>/dev/null
php "$(wp "$H/sema_check.php")" "$(wp "$ENG")" "$(wp "$API")" "$(wp "$REPO/whm/assets/ag.js")" "$(wp "$REPO/config.env.example")" \
    "$(wp "$REPO/README.md")" "$(wp "$W/get.json")" "$(wp "$W/values.tsv")" >> "$W/engine.out"
# ALERT_MAIL (1.15.134): kurulum betiği, panel ve motor aynı deseni ve 254 karakter sınırını kullanır (install.sh "a@.." kabul ediyordu)
me=$(grep -A6 '^        ALERT_MAIL)' "$ENG" | grep -oE '=~ \^[^ ]+\$ \]\]' | head -n 1 | sed 's/^=~ //; s/ ]]$//')
mi=$(grep -E '^ *ALERT_MAIL\)' "$REPO/install.sh" | grep -oE '=~ \^[^ ]+\$ \]\]' | head -n 1 | sed 's/^=~ //; s/ ]]$//')
mp=$(grep -F "String(cv('ALERT_MAIL')) !== 'whm'" "$REPO/whm/assets/ag.js" | grep -oE '!/\^[^/]+\$/' | head -n 1 | sed 's/^!\///; s/\/$//')
if [ -z "$me" ] || [ "$me" != "$mi" ] || [ "$me" != "$mp" ]; then printf 'ALERT_MAIL\t-\t-\tdesen farklı: motor «%s» kurulum «%s» panel «%s»\n' "$me" "$mi" "$mp" >> "$W/engine.out"; fi
grep -E '^ *ALERT_MAIL\)' "$REPO/install.sh" | grep -q -- '-le 254' && grep -F "String(cv('ALERT_MAIL')).length > 254" "$REPO/whm/assets/ag.js" | grep -q . ||
    printf 'ALERT_MAIL\t-\t-\t254 karakter sınırı kurulumda ya da panelde yok\n' >> "$W/engine.out"
# BİRBİRİNİ BOZAN AYARLAR TABLOSU (1.16.51, cfg_cross): tablodaki her anahtar (A, sayı değilse B, koşullar) şemada; her sebebin motorda
# iki dilde (M_CFG_XR_*) ve panelde iki dilde (xr_*) metni var. Yeni ayar tabloya satır eklediğinde metni ya da anahtarı eksikse düşer
grep -o '"cross":\[[^]]*\]' "$W/get.json" | grep -o '"[a-z]*|[^"]*"' | tr -d '"' > "$W/cross.txt"
[ -s "$W/cross.txt" ] || printf 'CFG_CROSS\t-\t-\tayar ekranı çapraz kural tablosunu vermiyor\n' >> "$W/engine.out"
sk=$(grep -o '"schema":{.*' "$W/get.json")
while IFS='|' read -r ty a b co sb; do
    for k in "$a" "$b" $(printf '%s' "$co" | tr ',' '\n' | sed 's/!\{0,1\}=.*//'); do
        [[ "$k" =~ ^[0-9]+$ ]] && continue
        printf '%s' "$sk" | grep -q "\"$k\":{" || printf 'CFG_CROSS\t%s\t-\tçapraz kuraldaki anahtar şemada yok\n' "$k" >> "$W/engine.out"
    done
    x="${sb#*:}"
    [ "$(grep -c "^  M_CFG_XR_$x=" "$ENG")" = 2 ] || printf 'CFG_CROSS\t%s\t-\tsebep metni motorda iki dilde yok (M_CFG_XR_%s)\n' "$a" "$x" >> "$W/engine.out"
    [ "$(grep -o "xr_$x: '" "$REPO/whm/assets/ag.js" | wc -l)" = 2 ] || printf 'CFG_CROSS\t%s\t-\tsebep metni panelde iki dilde yok (xr_%s)\n' "$a" "$x" >> "$W/engine.out"
done < "$W/cross.txt"
n=$(grep -c . "$W/values.tsv"); bad=$(cat "$W/panel.out" "$W/engine.out" | grep -c .)
if [ "$bad" -eq 0 ]; then echo "Ayar tutarlılığı: $n değerin hepsi panelden ve motordan geçiyor"; exit 0; fi
echo "Ayar tutarlılığı: $n değerden $bad tanesi reddedildi"; cat "$W/panel.out" "$W/engine.out" | sed 's/^/  ✗ /'
exit 1
