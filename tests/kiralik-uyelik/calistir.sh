#!/bin/bash
# Kiralık liste ÜYELİĞİ tek yoldan mı (S3): bir adres / aralık birden çok listedeyse (iç içe iki liste, kiralık liste + başka liste)
# motorun bütün cevapları aynı listeleri söylemeli ve listelerin SIRASI cevabı değiştirmemeli.
#   · IP sorgusunun durum kaydı ("st": kapsayan her liste) = aynı sorgunun kapsama listesi ("covers": kind cloud)
#   · tek ad gereken yerde (aralık kartının "cloud" alanı, kapsama listesinin ilk satırı) en çok kapatan liste
# Eski üç yol tek liste döndürüyordu: biri etkin sıradaki ilk listeyi, öteki en geniş aralığın listesini.
#
#   bash tests/kiralik-uyelik/calistir.sh        (AG_ENGINE=dosya: başka motorla, ör. eski sürümle düşürmek için)
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
M="$(mktemp -d)"; trap 'rm -rf "$M"' EXIT
mkdir -p "$M/app" "$M/state/cloud" "$M/etc" "$M/var"
cp "${AG_ENGINE:-$REPO/csf_autogroup.sh}" "$M/app/csf_autogroup.sh"
: > "$M/deny"; : > "$M/etc/csf.conf"; : > "$M/lfd.log"; : > "$M/state/counter"; : > "$M/var/csf.tempban"; : > "$M/var/csf.tempallow"
echo "198.18.0.0/16" > "$M/state/cloud/aws.txt"                             # geniş liste: yalnız TCP 443
printf '%s\n' "198.18.5.0/24" "198.19.0.0/24" > "$M/state/cloud/gcp.txt"    # içindeki dar liste: her şey
N=0; F=0
chk() { N=$((N + 1)); if [ "$2" = 0 ]; then echo "  ✓ $1"; else F=$((F + 1)); echo "  ✗ $1"; fi; }
run() { env SIM_ROOT="$M" PATH="/usr/bin:/bin" AG_BY=root bash "$M/app/csf_autogroup.sh" "$@" 2>/dev/null; }
names() { grep -o "$1" | sed 's/.*"\([^"]*\)"$/\1/' | sort | paste -sd, -; }     # desenle eşleşen adlar, sıralı
for ord in "aws,gcp" "gcp,aws"; do
    printf '%s\n' "MSG_LANG=tr" "ALERT_MAIL=" "DENY_FILE=$M/deny" "CSF_CONF=$M/etc/csf.conf" "CSF_BIN=/bin/true" "CSF_VAR=$M/var" \
        "LOG_FILE=$M/log" "SAYAC_FILE=$M/state/counter" "IMUNIFY_BIN=$M/yok" "LFD_LOG=$M/lfd.log" "LOOKUP=0" \
        "CLOUD_BAN=1" "CLOUD_SOURCES=\"$ord\"" "CLOUD_MODES=\"aws=svc::443 gcp=all\"" > "$M/app/config.env"
    rm -f "$M/state/cloud.merged" "$M/state/cloud.bysrc" "$M/state/cloud.sig" "$M/state/karar.json"
    for ip in 198.18.5.5 198.18.9.9 198.19.0.9 203.0.113.9; do
        j=$(run --lookup "$ip" --json)
        st=$(grep -o '"st":{"e":"[a-z]*","k":\[[^]]*\]' <<< "$j" | names '"t":"cl","a":"[^"]*"')
        cv=$(grep -o '"covers":\[[^]]*\]' <<< "$j" | names '"kind":"cloud","what":"[^"]*"')
        chk "sıra $ord · $ip: durum kaydının listeleri = kapsama listesi (${st:--} = ${cv:--})" "$([ -n "$j" ] && [ "$st" = "$cv" ]; echo $?)"
    done
    j=$(run --lookup 198.18.5.5 --json)
    chk "sıra $ord · iki listedeki adres: iki liste de söylenir (aws,gcp)" "$([ "$(grep -o '"covers":\[[^]]*\]' <<< "$j" | names '"kind":"cloud","what":"[^"]*"')" = "aws,gcp" ]; echo $?)"
    chk "sıra $ord · kapsama listesinin ilk satırı en çok kapatan liste (gcp: her şey)" "$(grep -q '"covers":\[{"kind":"cloud","what":"gcp","mode":"all"' <<< "$j"; echo $?)"
    j=$(run --inside 198.18.5.0/24 --json)
    chk "sıra $ord · iki listedeki aralık: tek ad en çok kapatan liste (gcp)" "$(grep -q '"cloud":"gcp","cloud_mode":"all"' <<< "$j"; echo $?)"
    j=$(run --inside 198.18.9.0/24 --json)
    chk "sıra $ord · yalnız geniş listedeki aralık: aws, kapalı TCP 443" "$(grep -q '"cloud":"aws","cloud_mode":"svc","cloud_tcp":"443"' <<< "$j"; echo $?)"
done
[ "$F" = 0 ] && echo "GEÇTİ: kiralık liste üyeliği ($N kural)" || { echo "DÜŞTÜ: kiralık liste üyeliği $F/$N"; exit 1; }
