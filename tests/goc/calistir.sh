#!/bin/bash
# 1.16 tek seferlik çevirme (tools/migrate-1.16.sh): eski kural ayarı adları → RULE_…  (config.env + olay kaydındaki ayar kayıtları).
# Fikstür biçimleri sunucu kopyasından (2026-11-25) ölçüldü: config.env "AD=değer" / "AD=\"değer\"" satırları; olay kaydı
# {"t":…,"type":"config","by":"root","changes":[{"key":"AD","from":"…","to":"…"}]}. Çevirme adımı silinince bu test de silinir.
#   bash tests/goc/calistir.sh
cd "$(dirname "$0")/../.." || exit 1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
F=0; ok() { echo "GEÇTİ: $1"; }; bad() { echo "DÜŞTÜ: $1"; F=$((F + 1)); }
chk() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

mkdir -p "$T/var"
cat_cfg() { printf '%s\n' 'MSG_LANG=tr' 'ALERT_MAIL=root' '# eşikler' 'THRESHOLD_24=4' 'THRESHOLD_24_PERMANENT=6' 'THRESHOLD_16=7' 'THRESHOLD_TEMP_24=5' \
    'THRESHOLD_TEMP_16=9' 'SAYAC_RETENTION_DAYS="120"' 'LOG_ROTATE_MB=1' 'ICONTACT=x' 'TEMP_BLOCK_H=6' 'TEMP_PERM_DND=0' 'TEMP_SLOW_H=0' \
    'TEMP_SLOW_N=same' 'TEMP_SLOW_PERM=4' 'TEMP_PROMOTE_N=3' 'PERM_WINDOW_DAYS=60' 'THRESHOLD_PFX=8' "SAYAC_FILE=$T/var/counter" 'CLOUD_TCP=80,443'; }
cat_cfg > "$T/config.env"
printf '%s\n' \
  '{"t":1795500000,"type":"run","d":3}' \
  '{"t":1795500648,"type":"config","by":"root","changes":[{"key":"THRESHOLD_24","from":"3","to":"4"},{"key":"SVC_EXPORT","from":"0","to":"1"}]}' \
  '{"t":1795500700,"type":"config","by":"root","changes":[{"key":"TEMP_BLOCK_H","from":"csf","to":"6"},{"key":"SAYAC_RETENTION_DAYS","from":"180","to":"120"}]}' \
  '{"t":1795500800,"type":"temp24","cidr":"198.51.100.0/24","n":3,"note":"THRESHOLD_24 yazan başka tür satır"}' \
  '{"t":1795500900,"type":"config","by":"root","changes":[{"key":"TEMP_SLOW_H","from":"72","to":"0"}]}' > "$T/var/events.jsonl"
cp "$T/var/events.jsonl" "$T/ev.once"

out=$(bash tools/migrate-1.16.sh "$T/config.env" 2>&1); rc=$?
g() { grep -qxF "$1" "$T/config.env"; }
chk "çevirme hatasız biter, iki dosyayı da bildirir" '[ $rc = 0 ] && grep -q "config.env: " <<< "$out" && grep -q "event log: 3 " <<< "$out"'
chk "bire bir adlar değeriyle taşınır" 'g RULE_B24_PERM_N=4 && g RULE_B24_PERM_DNDN=6 && g RULE_N16_ALL_N=7 && g RULE_B24_SAME_N=5 && g RULE_B24_SLOW_REP=4 && g RULE_B24_SAME_REP=3 && g RULE_B24_PERM_WIN=60 && g RULE_PFX_ALL_N=8'
chk "tek ayar her yolun kendi ayarına aynı değerle çoğalır (süre, silinmez, izleme; tırnak korunur)" \
    'g RULE_B24_SAME_DUR=6 && g RULE_B24_SLOW_DUR=6 && g RULE_B24_SAME_DND=0 && g RULE_B24_SLOW_DND=0 && g "WATCH_DAYS=\"120\"" && g "RULE_B24_SAME_WATCH=\"120\"" && g "RULE_B24_SLOW_WATCH=\"120\""'
chk "dağınık yol: dönem 0 → devre dışı anahtarı (dönem satırı yazılmaz), eşik same → o anki aynı anda eşiği" \
    'g RULE_B24_SLOW_ON=0 && ! grep -q "^RULE_B24_SLOW_WIN=" "$T/config.env" && g RULE_B24_SLOW_N=5'
chk "okunmayan satırlar silinir, öteki satırlar ve yorumlar aynen kalır" \
    '! grep -qE "^(THRESHOLD_TEMP_16|ICONTACT)=" "$T/config.env" && g MSG_LANG=tr && g "# eşikler" && g LOG_ROTATE_MB=1 && g CLOUD_TCP=80,443'
chk "config.env'de eski ad kalmaz" '! grep -qE "^(THRESHOLD_|TEMP_|PERM_WINDOW_DAYS|SAYAC_RETENTION_DAYS)" "$T/config.env"'
chk "yedekler bir kez alınır" '[ -f "$T/config.env.pre-1.16" ] && grep -qx "THRESHOLD_24=4" "$T/config.env.pre-1.16" && cmp -s "$T/ev.once" "$T/var/events.jsonl.pre-1.16"'
E="$T/var/events.jsonl"
chk "olay kaydı: ayar kaydındaki ad taşınır, öteki değişiklik aynı kalır" \
    'grep -qF "{\"key\":\"RULE_B24_PERM_N\",\"from\":\"3\",\"to\":\"4\"},{\"key\":\"SVC_EXPORT\",\"from\":\"0\",\"to\":\"1\"}" "$E"'
chk "olay kaydı: tek ayarın değişikliği her yolun ayarı için aynı değerlerle yazılır" \
    'grep -qF "{\"key\":\"RULE_B24_SAME_DUR\",\"from\":\"csf\",\"to\":\"6\"},{\"key\":\"RULE_B24_SLOW_DUR\",\"from\":\"csf\",\"to\":\"6\"},{\"key\":\"WATCH_DAYS\",\"from\":\"180\",\"to\":\"120\"},{\"key\":\"RULE_B24_SAME_WATCH\",\"from\":\"180\",\"to\":\"120\"},{\"key\":\"RULE_B24_SLOW_WATCH\",\"from\":\"180\",\"to\":\"120\"}" "$E"'
chk "olay kaydı: ayar olayı olmayan satırlar bayt bayt aynı (içinde eski ad geçse de), satır sayısı aynı" \
    '[ "$(wc -l < "$E")" = 5 ] && [ "$(sed -n 1p "$E")" = "$(sed -n 1p "$T/ev.once")" ] && [ "$(sed -n 4p "$E")" = "$(sed -n 4p "$T/ev.once")" ]'
chk "olay kaydı: her satır geçerli JSON" 'command -v php >/dev/null 2>&1 && php -r '"'"'foreach (file($argv[1]) as $l) if (json_decode($l) === null) exit(1);'"'"' "$E"'
cp "$T/config.env" "$T/c2"; cp "$E" "$T/e2"
out2=$(bash tools/migrate-1.16.sh "$T/config.env" 2>&1)
chk "ikinci çalıştırma hiçbir şey değiştirmez, bir şey bildirmez" '[ -z "$out2" ] && cmp -s "$T/c2" "$T/config.env" && cmp -s "$T/e2" "$E"'
# çevrilmiş dosyayla motor: eski ad tanınmaz, yeni değerler okunur (ayar okuması)
if command -v flock >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
    mkdir -p "$T/app"; cp csf_autogroup.sh "$T/app/"; cp -r tools "$T/app/"; cp "$T/config.env" "$T/app/config.env"
    j=$(bash "$T/app/csf_autogroup.sh" --config get --json 2>/dev/null)
    chk "çevrilmiş config.env'i motor okur (eşik 4, dağınık yol devre dışı, izleme 120)" \
        'grep -q "\"RULE_B24_PERM_N\":\"4\"" <<< "$j" && grep -q "\"RULE_B24_SLOW_ON\":\"0\"" <<< "$j" && grep -q "\"RULE_B24_SLOW_WATCH\":\"120\"" <<< "$j" && ! grep -q "THRESHOLD_24" <<< "$j"'
fi
[ "$F" = 0 ] && echo "GEÇTİ: 1.16 çevirme" || { echo "DÜŞTÜ: $F kural"; exit 1; }
