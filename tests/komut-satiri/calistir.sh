#!/bin/bash
# KOMUT SATIRI (1.16.35, KARARLAR 8 — bulgular 62, 105, 107, 113, 114, 134): motor, kısa komut ve araçlar aynı kurallarla.
#   bash tests/komut-satiri/calistir.sh
# 1) Motorun yardımı (dosya başındaki Usage) koddan eksik değil: ayrıştırıcının her --seçeneği, do_action'ın her eylemi ve --config'in
#    her alt komutu yardımda geçer (önce rewatch, expire, test-slack, abuse-key, blocklist, netblock yoktu).
# 2) Kısa komut motorun her kipini bilir ve seçenekleri geçirir: "csf-autogroup WORD …" → "csf_autogroup.sh --WORD …"
#    (önce status --json sessizce metin veriyordu, dry-run --set yok sayılıyordu, events / action / config hiç yoktu).
# 3) Her araç (tools/*.sh, kitaplıklar hariç): --help → kullanım stdout, çıkış 0; bilinmeyen argüman → hiçbir iş yapmadan stderr'e
#    "bilinmeyen argüman" + kullanım, çıkış 2 (gerçekten çalıştırılarak; araçlar argümanı ilk iş olarak denetler).
# 4) Motor: bilinmeyen seçenek ve seçeneksiz sözcük çıkış 2 (tur çalışmaz); elle başlatılan tur kilide takılınca 3.
set -u
cd "$(dirname "$0")/../.." || exit 2
F=0; N=0; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
ok() { N=$((N + 1)); if eval "$2" >/dev/null 2>&1; then echo "  ✓ $1"; else F=$((F + 1)); echo "  ✗ $1${3:+ → $3}"; fi; }
SH=${AG_SH:-csf_autogroup.sh}

# 1) yardım ↔ kod
USG=$(sed -n '/^# Usage:/,/^# =====/p' "$SH")
OPTS=$(awk '/^while \[ \$# -gt 0 \]; do$/ { f = 1 } f && /^done$/ { exit } f' "$SH" | grep -oE '^        (-[a-z]\|)?--[a-z-]+\)' | grep -oE -- '--[a-z-]+' | sort -u)
OX=$(for o in $OPTS; do grep -qF -- "$o" <<< "$USG" || echo "$o"; done | tr '\n' ' ')
NO=$(echo $OPTS | wc -w)
ok "yardım ayrıştırıcının her seçeneğini anar ($NO seçenek)" "[ $NO -ge 30 ] && [ -z '$OX' ]" "eksik: $OX"
ACTS=$(awk '/^do_action\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SH" | grep -oE '^        [a-z0-9|]+\)' | tr -d ' )' | tr '|' '\n' | sort -u)
AX=$(for a in $ACTS; do grep -qE "(^|[ |])$a([ |]|$)" <<< "$USG" || echo "$a"; done | tr '\n' ' ')
NA2=$(echo $ACTS | wc -w)
ok "yardım do_action'ın her eylemini anar ($NA2 eylem)" "[ $NA2 -ge 12 ] && [ -z '$AX' ]" "eksik: $AX"
CSUB=$(awk '/^do_config\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SH" | grep -oE '^        [a-z-]+\)' | tr -d ' )' | sort -u)
CX=$(for a in $CSUB; do grep -qE "(^|[ |])$a([ |]|$)" <<< "$USG" || echo "$a"; done | tr '\n' ' ')
NC=$(echo $CSUB | wc -w)
ok "yardım --config'in her alt komutunu anar ($NC alt komut)" "[ $NC -ge 6 ] && [ -z '$CX' ]" "eksik: $CX"
ok "yardımda çıkış kodu tablosu (0 1 2 3 4 10)" "grep -q '^# Exit codes' '$SH' && sed -n '/^# Exit codes/,/^# =====/p' '$SH' | grep -q '3 busy' && sed -n '/^# Exit codes/,/^# =====/p' '$SH' | grep -q '10 update'"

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
ok "kısa komut: help / -h / argümansız kullanım + motorun Usage bölümü, çıkış 0" "for a in help -h --help ''; do bash '$K' \$a | grep -q '^Usage: csf-autogroup' || exit 1; bash '$K' \$a | grep -q 'csf_autogroup.sh --status' || exit 1; done"

# 3) araçlar
for t in tools/*.sh; do
    case "$t" in *-lib.sh|*/allow-list.sh) continue ;; esac   # kitaplıklar (başka araç okur, kendi başına çalışmaz)
    b=$(basename "$t")
    ok "$b --help: kullanım stdout, çıkış 0" "o=\$(bash '$t' --help 2>/dev/null) && grep -qi 'kullanım' <<< \"\$o\""
    ok "$b bilinmeyen argüman: stderr + kullanım, stdout boş, çıkış 2" "o=\$(bash '$t' --yok-boyle 2>'$W/e'); r=\$?; [ \$r = 2 ] && [ -z \"\$o\" ] && grep -q 'bilinmeyen argüman: --yok-boyle' '$W/e' && grep -qi 'kullanım' '$W/e'"
done
NT=$(ls tools/*.sh | grep -cvE -- '-lib\.sh$|/allow-list\.sh$')
NA=$(grep -lE '^ag_args ' tools/*.sh | wc -l)
ok "her araç ortak kuralı kullanır (tools/args-lib.sh ag_args: $NA / $NT)" "[ '$NA' = '$NT' ]"

# 4) motor
ok "motor: bilinmeyen seçenek çıkış 2" "bash '$SH' --yok-boyle >/dev/null 2>&1; [ \$? = 2 ]"
ok "motor: seçeneksiz sözcük çıkış 2, doğru yazımı söyler" "o=\$(bash '$SH' status 2>&1); r=\$?; [ \$r = 2 ] && grep -q 'did you mean' <<< \"\$o\""
ok "motor: elle başlatılan tur kilide takılınca 3 (cron'da 0)" "grep -qE 'take_lock \|\| \{.*\[ \"\\\$\{AG_MANUAL:-\}\" = 1 \]; \} && exit 3; exit 0; \}' '$SH'"

[ $F -eq 0 ] && echo "GEÇTİ: komut satırı ($N kural)" || echo "DÜŞTÜ: komut satırı — $F / $N kural"
exit $F
