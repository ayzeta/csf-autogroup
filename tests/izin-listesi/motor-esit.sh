#!/bin/bash
# İzin listesinin İKİ okuyucusu aynı dosyalarda aynı sınıfı veriyor mu (S1): motor (wl_load / wl_line; IP kartının "wl", "wfull"
# alanları) ↔ tools/allow-list.sh (ag_allow_entries; kiralık liste ve ban koruması bununla muaf tutar). İkisi ayrılırsa panel
# "izinli" derken mangle kuralı adresi keser (ya da tersi).
#
#   bash tests/izin-listesi/motor-esit.sh CSF_DIR CSF_VAR IP…      → satır: IP <TAB> araç sınıfı <TAB> motor sınıfı <TAB> motor etiketi
#
# Sınıf: F = bütün portlara izin, P = yalnız belirli portlara, - = izin yok.
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
CSF_DIR="$1"; CSF_VAR="$2"; shift 2
M="$(mktemp -d)"; trap 'rm -rf "$M"' EXIT
mkdir -p "$M/app" "$M/state"
cp "${AG_ENGINE:-$REPO/csf_autogroup.sh}" "$M/app/csf_autogroup.sh"
[ -r "$CSF_DIR/csf.conf" ] || : > "$CSF_DIR/csf.conf"
: > "$M/deny"; : > "$M/lfd.log"; : > "$M/state/counter"
printf '%s\n' "MSG_LANG=tr" "ALERT_MAIL=" "DENY_FILE=$M/deny" "CSF_CONF=$CSF_DIR/csf.conf" "CSF_BIN=/bin/true" "CSF_VAR=$CSF_VAR" \
    "LOG_FILE=$M/log" "SAYAC_FILE=$M/state/counter" "IMUNIFY_BIN=$M/yok" "LFD_LOG=$M/lfd.log" "LOOKUP=0" > "$M/app/config.env"
. "$REPO/tools/allow-list.sh"
ag_allow_entries > "$M/arac"
for ip in "$@"; do
    a=$(awk -v ip="$ip" '
        function n(x,  p) { split(x, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        function in_net(c,  q, m, sz) { m = split(c, q, "/"); sz = (m == 2) ? 2 ^ (32 - q[2]) : 1; return (n(ip) >= int(n(q[1]) / sz) * sz && n(ip) < int(n(q[1]) / sz) * sz + sz) }
        $1 == "F" && in_net($2) { f = 1 }
        $1 == "P" && in_net($3) { p = p " " $2 ":" $4 }
        END { print f ? "F" : (p != "" ? "P" p : "-") }' "$M/arac")
    j=$(env SIM_ROOT="$M" PATH="/usr/bin:/bin" AG_BY=root bash "$M/app/csf_autogroup.sh" --lookup "$ip" --json 2>/dev/null)
    wl=$(printf '%s' "$j" | sed -n 's/.*"wl":"\([^"]*\)".*/\1/p')
    wf=$(printf '%s' "$j" | sed -n 's/.*"wfull":\([01]\).*/\1/p')
    fin=0; [[ "$j" == *'"wfin":1'* ]] && fin=1
    # motorun sınıfı: gelen bağlantıya izin yalnız düz kayıt ya da "(tcp|udp in d=PORT)" etiketi; dışarı (out) ve kaynak portlu
    # (in s=) kayıt gelen servise izin değil (araç da almaz)
    if [ -z "$j" ]; then m="?"
    elif [ -z "$wl" ]; then m="-"
    elif [[ "$wl" =~ \((tcp|udp)\ in\ d=([^\)]*)\) ]]; then
        pr="${BASH_REMATCH[1]}"; m="P"; for p in ${BASH_REMATCH[2]//,/ }; do m+=" $pr:${p//_/:}"; done
        [ "$wf$fin" = 11 ] && m="Fin$m"
    elif [[ "$wl" == *' out '* || "$wl" == *' in s='* ]]; then m="-"
    elif [ "$wf" = 1 ]; then m="F"
    else m="P?"; fi
    # karşılaştırma: araç F ⇔ motor F (portsuz tek yönlü geçici izin motorda "gelen bütün portlar" = Fin); araç P ⇔ motorun
    # gösterdiği kaydın her portu aracın listesinde (motor en iyi tek kaydı gösterir); bütün portlar (1:65535) motorda Fin
    v="≠"
    case "$a" in
        F)  [ "$m" = F ] && v="="; [[ "$m" == "FinP tcp:1:65535" ]] && v="=" ;;
        -)  [ "$m" = - ] && v="=" ;;
        P*) if [[ "$m" == P\ * || "$m" == FinP\ * ]]; then
                v="="; for p in ${m#*P }; do [[ " ${a#P } " == *" $p "* ]] || v="≠"; done
                if [[ " ${a#P } " == *" tcp:1:65535 "* ]]; then [[ "$m" == FinP* ]] || v="≠"; else [[ "$m" == FinP* ]] && v="≠"; fi
            fi ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$v" "$ip" "$a" "$m" "$wl"
done
