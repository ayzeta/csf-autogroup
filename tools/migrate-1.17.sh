#!/bin/bash
# ════════════════════════════════════════════════════════
# CSF Auto-Group — one-time migration to the 1.17 provider-ban settings.
#   bash tools/migrate-1.17.sh /path/to/config.env
# Since 1.17 every banned provider has a rule of its own, kept in CLOUD_MODES under the name
# "as<number>" (the same form the rented-server lists use); ASN_LIST holds every banned provider.
# The shared settings ASN_ALL / ASN_MODE / ASN_TCP / ASN_UDP are no longer read. This rewrites an
# existing config.env:
#   ASN_MODE=all                 every provider in ASN_LIST   → as<N>=all::
#   ASN_MODE=web (or not set)    every provider in ASN_LIST   → as<N>=svc:web:
#   ASN_MODE=ports               every provider in ASN_LIST   → as<N>=svc::<ASN_TCP>,<ASN_UDP>/udp
#   ASN_ALL                      providers not in ASN_LIST    → as<N>=all::, and they join ASN_LIST
# Safe to run again: with none of the four old settings left it changes nothing. A backup is kept
# next to the file as config.env.pre-1.17 (written once). Called from install.sh; removed in a
# later release.
# ════════════════════════════════════════════════════════
set -u
. "$(cd "$(dirname "$0")" && pwd)/args-lib.sh" || exit 1   # dil (tx / txf), ortak argüman kuralı
ag_args "$(tx "kullanım: $0 CONFIG_ENV_YOLU   (eski sağlayıcı banı ayarlarını sağlayıcı başına kurala çevirir; çevrilecek bir şey yoksa dokunmaz)" "usage: $0 PATH_TO_CONFIG_ENV   (converts the old provider-ban settings to one rule per provider; changes nothing when there is nothing to convert)")" '[^-].*' "$@"
CFG="${1:-}"
[ -n "$CFG" ] && [ -f "$CFG" ] || exit 0                     # config.env yok: çevrilecek bir şey yok

OLD_RE='^[[:space:]]*(export[[:space:]]+)?(ASN_ALL|ASN_MODE|ASN_TCP|ASN_UDP)='
grep -qE "$OLD_RE" "$CFG" || exit 0

# AD → son atamanın değeri (tırnaksız); satır yoksa çıkış 1
val() {
    local l
    l=$(grep -E "^[[:space:]]*(export[[:space:]]+)?$1=" "$CFG" | tail -n 1) || return 1
    [ -n "$l" ] || return 1
    l="${l#*=}"; l="${l%$'\r'}"
    case "$l" in \"*\") l="${l#\"}"; l="${l%\"}" ;; \'*\') l="${l#\'}"; l="${l%\'}" ;; esac
    printf '%s' "$l"
}
# "as1, AS2" → "AS1 AS2" (yalnız geçerli kodlar, tekrarsız, sırası korunur)
codes() {
    local x o=" "
    for x in $(printf '%s' "$1" | tr ',[:lower:]' ' [:upper:]'); do
        [[ "$x" =~ ^AS[0-9]{1,10}$ ]] || continue
        case "$o" in *" $x "*) ;; *) o+="$x " ;; esac
    done
    printf '%s' "$o"
}
# CSF port listesi ("80,443,30000:35000") + son ek → CLOUD_MODES port alanı ("80,443,30000-35000"); geçersiz giriş atlanır
ports() {
    local x o=""
    for x in $(printf '%s' "$1" | tr ',' ' '); do
        [[ "$x" =~ ^[0-9]{1,5}(:[0-9]{1,5})?$ ]] || continue
        o+="${o:+,}${x/:/-}$2"
    done
    printf '%s' "$o"
}

mode=$(val ASN_MODE) || mode=web
tcp=$(val ASN_TCP) || tcp="80,443"                 # motorun eski varsayılanları (satır yoksa)
udp=$(val ASN_UDP) || udp="443"
list=$(codes "$(val ASN_LIST || true)")
all=$(codes "$(val ASN_ALL || true)")
modes=$(val CLOUD_MODES || true)

case "$mode" in
    all) rule="all::" ;;
    ports) pp="$(ports "$tcp" "")"; pu="$(ports "$udp" "/udp")"; pp="$pp${pp:+${pu:+,}}$pu"
           rule="svc::$pp"; [ -n "$pp" ] || rule="" ;;      # boş port listesi: kural hiçbir şey kapatmıyordu
    *) rule="svc:web:" ;;
esac

newlist=""; add=""; dropped=""
has_mode() { case " $modes $add " in *" $1="*) return 0 ;; esac; return 1; }
for x in $list; do
    n="as${x#AS}"
    if [ -z "$rule" ]; then dropped+="${dropped:+,}$x"; continue; fi
    newlist+="${newlist:+,}$x"
    has_mode "$n" || add+="${add:+ }$n=$rule"
done
for x in $all; do
    case " $list " in *" $x "*) continue ;; esac        # ASN_LIST'te de olan: ortak kuralla banlıydı (eski motorun kuralı)
    n="as${x#AS}"; newlist+="${newlist:+,}$x"
    has_mode "$n" || add+="${add:+ }$n=all::"
done
newmodes="$modes${modes:+${add:+ }}$add"

[ -e "$CFG.pre-1.17" ] || cp -p "$CFG" "$CFG.pre-1.17"
tmp=$(mktemp "$(dirname "$CFG")/.config.env.XXXXXX") || exit 1
awk -v nl="$newlist" -v nm="$newmodes" '
    { k = $0; sub(/^[ \t]*(export[ \t]+)?/, "", k); if (k !~ /^[A-Z][A-Z0-9_]*=/) { print; next }; sub(/=.*/, "", k) }
    k == "ASN_ALL" || k == "ASN_MODE" || k == "ASN_TCP" || k == "ASN_UDP" { next }
    k == "ASN_LIST" { if (!dl) { print "ASN_LIST=" nl; dl = 1 }; next }
    k == "CLOUD_MODES" { if (!dm) { print "CLOUD_MODES=\"" nm "\""; dm = 1 }; next }
    { print }
    END { if (!dl && nl != "") print "ASN_LIST=" nl; if (!dm && nm != "") print "CLOUD_MODES=\"" nm "\"" }' "$CFG" > "$tmp" || {
        rm -f "$tmp"; txf "migrate-1.17: %s yeniden yazılamadı\n" "migrate-1.17: could not rewrite %s\n" "$CFG"; exit 1; }
chmod --reference="$CFG" "$tmp" 2>/dev/null; chown --reference="$CFG" "$tmp" 2>/dev/null
mv "$tmp" "$CFG"
n=0; for x in $add; do n=$((n + 1)); done
txf "migrate-1.17: config.env: %s sağlayıcı kendi kuralına çevrildi (yedek: %s)\n" "migrate-1.17: config.env: %s provider(s) converted to a rule of their own (backup: %s)\n" "$n" "$CFG.pre-1.17"
[ -z "$dropped" ] || txf "migrate-1.17: port listesi boş olduğu için listeden çıkarıldı (hiçbir şey kapatmıyordu): %s\n" "migrate-1.17: removed from the list because the port list was empty (it closed nothing): %s\n" "$dropped"
exit 0
