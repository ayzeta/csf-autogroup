#!/bin/bash
# KOMUT SATIRI (1.16.35, KARARLAR 8 — bulgular 62, 105, 107, 113, 114, 134; dil 1.16.36, KARARLAR 9 — bulgu 118): motor, kısa komut,
# araçlar, kurulum ve güncelleme aynı kurallarla.
#   bash tests/komut-satiri/calistir.sh
# 1) Motorun yardımı (dosya başındaki Usage ve Türkçe Kullanım) koddan eksik değil: ayrıştırıcının her --seçeneği, do_action'ın her
#    eylemi ve --config'in her alt komutu İKİ blokta da geçer; iki blok aynı seçenekleri anar.
# 2) Kısa komut motorun her kipini bilir ve seçenekleri geçirir: "csf-autogroup WORD …" → "csf_autogroup.sh --WORD …"
#    (önce status --json sessizce metin veriyordu, dry-run --set yok sayılıyordu, events / action / config hiç yoktu).
# 3) Her araç (tools/*.sh, kitaplıklar hariç): --help → kullanım stdout, çıkış 0; bilinmeyen argüman → hiçbir iş yapmadan stderr'e
#    "bilinmeyen argüman" + kullanım, çıkış 2 (gerçekten çalıştırılarak; araçlar argümanı ilk iş olarak denetler).
# 4) Motor: bilinmeyen seçenek ve seçeneksiz sözcük çıkış 2 (tur çalışmaz); elle başlatılan tur kilide takılınca 3.
# 5) Dil: motorun yardımı ve argüman hataları, kısa komut, her araç, install.sh ve update.sh MSG_LANG diliyle konuşur (İngilizce
#    çıktıda Türkçe harf yok); makinenin günlükte saydığı araç satırını motor iki dilde de tanır.
# Dil kuralları config.env'siz bir kopyada (motor config.env'i ortamdan SONRA okur: depoda dosya varsa dil ondan gelirdi)
set -u
cd "$(dirname "$0")/../.." || exit 2
F=0; N=0; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
ok() { N=$((N + 1)); if eval "$2" >/dev/null 2>&1; then echo "  ✓ $1"; else F=$((F + 1)); echo "  ✗ $1${3:+ → $3}"; fi; }
E="$W/eng"; mkdir -p "$E/tools"; cp csf_autogroup.sh install.sh update.sh "$E/"; cp tools/*.sh "$E/tools/"
[ -n "${AG_SH:-}" ] && cp "$AG_SH" "$E/csf_autogroup.sh"   # AG_SH: eski motorla sınama
SH="$E/csf_autogroup.sh"
TRH='[çğıöşüÇĞİÖŞÜ]'

# 1) yardım ↔ kod (iki blok)
USG=$(sed -n '/^# Usage:/,/^# =====/p' "$SH")
KUL=$(sed -n '/^# Kullanım:/,/^# =====/p' "$SH")
OPTS=$(awk '/^while \[ \$# -gt 0 \]; do$/ { f = 1 } f && /^done$/ { exit } f' "$SH" | grep -oE '^        (-[a-z]\|)?--[a-z-]+\)' | grep -oE -- '--[a-z-]+' | sort -u)
ACTS=$(awk '/^do_action\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SH" | grep -oE '^        [a-z0-9|]+\)' | tr -d ' )' | tr '|' '\n' | sort -u)
CSUB=$(awk '/^do_config\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SH" | grep -oE '^        [a-z-]+\)' | tr -d ' )' | sort -u)
NO=$(echo $OPTS | wc -w); NA2=$(echo $ACTS | wc -w); NC=$(echo $CSUB | wc -w)
for b in USG:Usage KUL:Kullanım; do
    v="${b%%:*}"; nm="${b#*:}"; txt="${!v}"
    OX=$(for o in $OPTS; do grep -qF -- "$o" <<< "$txt" || echo "$o"; done | tr '\n' ' ')
    ok "yardım ($nm) ayrıştırıcının her seçeneğini anar ($NO seçenek)" "[ $NO -ge 30 ] && [ -z '$OX' ]" "eksik: $OX"
    AX=$(for a in $ACTS; do grep -qE "(^|[ |])$a([ |]|$)" <<< "$txt" || echo "$a"; done | tr '\n' ' ')
    ok "yardım ($nm) do_action'ın her eylemini anar ($NA2 eylem)" "[ $NA2 -ge 12 ] && [ -z '$AX' ]" "eksik: $AX"
    CX=$(for a in $CSUB; do grep -qE "(^|[ |])$a([ |]|$)" <<< "$txt" || echo "$a"; done | tr '\n' ' ')
    ok "yardım ($nm) --config'in her alt komutunu anar ($NC alt komut)" "[ $NC -ge 6 ] && [ -z '$CX' ]" "eksik: $CX"
done
OU=$(grep -oE -- '--[a-z][a-z-]+' <<< "$USG" | sort -u | tr '\n' ' '); OK2=$(grep -oE -- '--[a-z][a-z-]+' <<< "$KUL" | sort -u | tr '\n' ' ')
ok "iki yardım bloğu aynı seçenekleri anar" "[ '$OU' = '$OK2' ]" "Usage: $OU · Kullanım: $OK2"
ok "yardımda çıkış kodu tablosu (0 1 2 3 4 10), iki dilde" "sed -n '/^# Exit codes/,/^# =====/p' '$SH' | grep -q '3 busy' && sed -n '/^# Exit codes/,/^# =====/p' '$SH' | grep -q '10 update' && sed -n '/^# Çıkış kodları/,/^# =====/p' '$SH' | grep -q '3 meşgul' && sed -n '/^# Çıkış kodları/,/^# =====/p' '$SH' | grep -q '10 güncelleme'"

# 2) kısa komut
K=$(bash tests/komut-satiri/kisa-kur.sh "$W/k") || { echo "  ✗ kısa komut kurulamadı"; exit 1; }
for x in "status --json|ARGS:--status --json " "dry-run --set RULE_B24_PERM_N=4|ARGS:--dry-run --set RULE_B24_PERM_N=4 " "lookup 1.2.3.4 --json|ARGS:--lookup 1.2.3.4 --json " \
         "action ban1 1.2.3.4 --ttl 3600|ARGS:--action ban1 1.2.3.4 --ttl 3600 " "config get --json|ARGS:--config get --json " "events latest|ARGS:--events latest " \
         "digest --send|ARGS:--digest --send " "inside 1.2.3.0/24|ARGS:--inside 1.2.3.0/24 " "run|ARGS: MANUAL:1" "--status|ARGS:--status " \
         "update|update.sh:" "check|update.sh:--check" "reinstall|install.sh:--yes"; do
    c="${x%%|*}"; e="${x#*|}"
    ok "kısa komut: csf-autogroup $c → $e" "bash '$K' $c | grep -qF -- '$e'"
done
ok "kısa komut: bilinmeyen sözcük motorun hatası, çıkış 2 (tur çalışmaz)" "bash '$K' yok-boyle 2>&1 | grep -q 'unknown option: --yok-boyle'; [ \"\${PIPESTATUS[0]}\" = 2 ]"
ok "kısa komut: help / -h / argümansız kullanım + motorun Usage bölümü, çıkış 0" "for a in help -h --help ''; do MSG_LANG=en bash '$K' \$a | grep -q '^Usage: csf-autogroup' || exit 1; MSG_LANG=en bash '$K' \$a | grep -q 'csf_autogroup.sh --status' || exit 1; done"

# 3) araçlar (Türkçe metinlerle; İngilizcesi 5. bölümde)
for t in "$E"/tools/*.sh; do
    case "$t" in *-lib.sh|*/allow-list.sh) continue ;; esac   # kitaplıklar (başka araç okur, kendi başına çalışmaz)
    b=$(basename "$t")
    ok "$b --help: kullanım stdout, çıkış 0" "o=\$(MSG_LANG=tr bash '$t' --help 2>/dev/null) && grep -qi 'kullanım' <<< \"\$o\""
    ok "$b bilinmeyen argüman: stderr + kullanım, stdout boş, çıkış 2" "o=\$(MSG_LANG=tr bash '$t' --yok-boyle 2>'$W/e'); r=\$?; [ \$r = 2 ] && [ -z \"\$o\" ] && grep -q 'bilinmeyen argüman: --yok-boyle' '$W/e' && grep -qi 'kullanım' '$W/e'"
done
NT=$(ls tools/*.sh | grep -cvE -- '-lib\.sh$|/allow-list\.sh$')
NA=$(grep -lE '^ag_args ' tools/*.sh | wc -l)
ok "her araç ortak kuralı kullanır (tools/args-lib.sh ag_args: $NA / $NT)" "[ '$NA' = '$NT' ]"

# 4) motor
ok "motor: bilinmeyen seçenek çıkış 2" "MSG_LANG=en bash '$SH' --yok-boyle >/dev/null 2>&1; [ \$? = 2 ]"
ok "motor: seçeneksiz sözcük çıkış 2, doğru yazımı söyler" "o=\$(MSG_LANG=en bash '$SH' status 2>&1); r=\$?; [ \$r = 2 ] && grep -q 'did you mean' <<< \"\$o\""
# 1.16.53: cron turu kilidi bekler (LK_W); elle başlatılan beklemez (LK_W=0) ve meşgulse 3 döner
ok "motor: elle başlatılan tur kilide takılınca beklemeden 3 (cron'da bekler, alamazsa 0)" "grep -qE '\[ \"\\\$\{AG_MANUAL:-\}\" = 1 \]; \} && LK_W=0' '$SH' && grep -qE 'take_lock \"\\\$LK_W\" \|\| \{.*\[ \"\\\$LK_W\" = 0 \] && exit 3; exit 0; \}' '$SH'"

# 5) dil
ok "motor --help: İngilizcede İngilizce blok (Türkçe harf yok)" "o=\$(MSG_LANG=en bash '$SH' --help); grep -q '^Usage:' <<< \"\$o\" && ! grep -q '^Kullanım:' <<< \"\$o\" && ! grep -q '$TRH' <<< \"\$o\""
ok "motor --help: Türkçede Türkçe blok" "o=\$(MSG_LANG=tr bash '$SH' --help); grep -q '^Kullanım:' <<< \"\$o\" && ! grep -q '^Usage:' <<< \"\$o\" && grep -q '^Çıkış kodları' <<< \"\$o\""
ok "motor: bilinmeyen seçenek iki dilde (+ o dilin argüman listesi)" "MSG_LANG=tr bash '$SH' --yok 2>&1 | grep -q 'bilinmeyen seçenek: --yok' && MSG_LANG=tr bash '$SH' --yok 2>&1 | grep -q '^Kullanım:' && MSG_LANG=en bash '$SH' --yok 2>&1 | grep -q 'unknown option: --yok' && MSG_LANG=en bash '$SH' --yok 2>&1 | grep -q '^Usage:'"
ok "motor: seçeneksiz sözcük Türkçede doğru yazımı söyler" "MSG_LANG=tr bash '$SH' status 2>&1 | grep -q 'doğru yazım: .* --status'"
ok "kısa komut: Türkçede Türkçe yardım + motorun Kullanım bölümü" "o=\$(MSG_LANG=tr bash '$K' help); grep -q '^Kullanım: csf-autogroup' <<< \"\$o\" && grep -q '^Kullanım:\$' <<< \"\$o\""
ok "kısa komut: İngilizce yardımda Türkçe harf yok" "! MSG_LANG=en bash '$K' help | grep -q '$TRH'"
for t in "$E"/tools/*.sh; do
    case "$t" in *-lib.sh|*/allow-list.sh) continue ;; esac
    b=$(basename "$t")
    ok "$b İngilizce: usage + unknown argument, Türkçe harf yok" "o=\$(MSG_LANG=en bash '$t' --help) && grep -qi '^usage' <<< \"\$o\" && ! grep -q '$TRH' <<< \"\$o\" && MSG_LANG=en bash '$t' --yok 2>&1 | grep -q 'unknown argument: --yok' && ! MSG_LANG=en bash '$t' --yok 2>&1 | grep -q '$TRH'"
done
# install.sh dili kayıtlı cevaptan (.install.conf), update.sh config.env'den; bilinmeyen argüman hiçbir iş yapmadan çıkış 2
ok "install.sh bilinmeyen argüman: İngilizce (kayıtsız), çıkış 2" "o=\$(bash '$E/install.sh' --yok 2>&1); r=\$?; [ \$r = 2 ] && grep -q 'unknown argument: --yok' <<< \"\$o\" && grep -q '^Usage: bash install.sh' <<< \"\$o\""
ok "install.sh bilinmeyen argüman: kayıtlı dil Türkçeyse Türkçe" "printf 'MSG_LANG=\"tr\"; ALERT_MAIL=\"whm\"; CRON_MIN=\"*/10\"\n' > '$E/.install.conf'; o=\$(bash '$E/install.sh' --yok 2>&1); r=\$?; rm -f '$E/.install.conf'; [ \$r = 2 ] && grep -q 'bilinmeyen argüman: --yok' <<< \"\$o\" && grep -q '^Kullanım: bash install.sh' <<< \"\$o\""
ok "update.sh bilinmeyen argüman iki dilde, çıkış 2" "o=\$(MSG_LANG=tr bash '$E/update.sh' --yok 2>&1); [ \$? = 2 ] && grep -q 'bilinmeyen argüman: --yok' <<< \"\$o\" && o=\$(MSG_LANG=en bash '$E/update.sh' --yok 2>&1); [ \$? = 2 ] && grep -q 'unknown argument: --yok' <<< \"\$o\" && ! grep -q '$TRH' <<< \"\$o\""
# motorun günlükte saydığı araç satırı (services-allow'un csf -r'si, tur kaydının csfr_t'si): aracın iki dildeki metni de desene uyar
RE=$(grep -oE "grep -cE '[^']*services-allow: csf -r[^']*'" "$SH" | sed -E "s/^grep -cE '//; s/'\$//")
PAIR=$(grep -oE 'tx "csf -r [^"]*" "csf -r [^"]*"' tools/services-allow.sh | head -n 1)
T1=$(sed -E 's/^tx "([^"]*)".*/\1/' <<< "$PAIR"); T2=$(sed -E 's/.*" "([^"]*)"$/\1/' <<< "$PAIR")
ok "motor services-allow'un csf -r satırını iki dilde sayar" "[ -n '$RE' ] && [ -n '$T1' ] && [ -n '$T2' ] && grep -qE '$RE' <<< 'services-allow: $T1' && grep -qE '$RE' <<< 'services-allow: $T2'" "desen «$RE», metinler «$T1» / «$T2»"

# 6) kip kapıları (1.16.39; bulgular 104, 108, 111, 116): kendi durum dizini ve boş CSF dosyalarıyla (gerçek CSF'e dokunulmaz)
X="$W/x"; mkdir -p "$X/st" "$X/csf"; : > "$X/csf/csf.deny"; : > "$X/csf/csf.allow"; : > "$X/csf/csf.conf"
XE="SAYAC_FILE=$X/st/counter LOG_FILE=$X/st/log DENY_FILE=$X/csf/csf.deny CSF_CONF=$X/csf/csf.conf CSF_DIR=$X/csf CSF_VAR=$X/csf CSF_BIN=/bin/false MSG_LANG=en"
ok "motor: --dry-run ile yazan kip reddedilir, çıkış 2, config.env yazılmaz" "o=\$(env $XE bash '$SH' --dry-run --config set RULE_B24_PERM_N=4 2>&1); r=\$?; [ \$r = 2 ] && grep -q 'not run in a dry run' <<< \"\$o\" && ! grep -q RULE_B24_PERM_N '$E/config.env' 2>/dev/null"
ok "motor: --dry-run ile config get çalışır (salt okuma)" "env $XE bash '$SH' --dry-run --config get --json | grep -q '\"ok\":true'"
ok "motor: deneme kapısı yazan her kipi kapsar (config set/…, prov, digest --send)" "grep -qE '^if \[ \"\\\$DRY\" = 1 \] && \{ \[ \"\\\$MODE\" = prov \] \|\| \{ \[ \"\\\$MODE\" = config \] && \[ \"\\\$\{ARGS\[0\]:-get\}\" != get \]; \} \|\| \{ \[ \"\\\$MODE\" = digest \] && \[ \"\\\$SEND\" = 1 \]; \}; \}' '$SH'"
# --config'in yazan her dalı turla aynı kilidi alır (get ve deneme gönderimleri hariç)
LX=$(awk '/^do_config\(\) \{/ { f = 1 } f && /^\}/ { exit } f && /^        [a-z-]+\)/ { b = $1; sub(/\)$/, "", b) } f && b && /take_lock/ { L[b] = 1 } END { for (x in L) print x }' "$SH" | sort | tr '\n' ' ')
ok "motor: --config'in yazan her dalı kilit alır (set, abuse-key, blocklist, netblock)" "[ '$LX' = 'abuse-key blocklist netblock set ' ]" "kilitli dallar: $LX"
ok "motor: geçersiz susturma süresi reddedilir, çıkış 2 (sessizce 30 gün olmaz)" "o=\$(env $XE bash '$SH' --action ignore 203.0.113.0/24 abc 2>&1); r=\$?; [ \$r = 2 ] && grep -q 'Invalid number of days' <<< \"\$o\" && ! grep -q 203.0.113 '$X/st/ignored' 2>/dev/null"
ok "cdn-sites.sh: sayı olmayan --if-older reddedilir, çıkış 2" "OUT='$X/cdn' MSG_LANG=en bash '$E/tools/cdn-sites.sh' --if-older x >/dev/null 2>'$W/e'; [ \$? = 2 ] && grep -q 'invalid number of days' '$W/e' && [ ! -e '$X/cdn' ]"
# root olmayan kullanıcı: motor ve araçlar ilk iş olarak söyler, çıkış 1 (önce hata ortalarda dosya izni olarak çıkıyordu)
if command -v setpriv >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
    chmod 755 "$W" "$E" "$E/tools"; chmod 644 "$SH" "$E"/tools/*.sh
    ok "motor: root olmayan kullanıcıda 'run as root', çıkış 1" "o=\$(env MSG_LANG=en setpriv --reuid=65534 --regid=65534 --clear-groups bash '$SH' --status 2>&1); r=\$?; [ \$r = 1 ] && grep -q 'run as root' <<< \"\$o\""
    ok "araç: root olmayan kullanıcıda 'run as root', çıkış 1 (--help yine çalışır)" "o=\$(env MSG_LANG=en setpriv --reuid=65534 --regid=65534 --clear-groups bash '$E/tools/block-hits.sh' --check 2>&1); r=\$?; [ \$r = 1 ] && grep -q 'run as root' <<< \"\$o\" && env MSG_LANG=en setpriv --reuid=65534 --regid=65534 --clear-groups bash '$E/tools/block-hits.sh' --help | grep -qi usage"
fi

[ $F -eq 0 ] && echo "GEÇTİ: komut satırı ($N kural)" || echo "DÜŞTÜ: komut satırı — $F / $N kural"
exit $F
