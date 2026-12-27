#!/bin/bash
# api.php tempban_check ucu: dışarıdan (WHMCS CSF Self-Service Unblock) çağrılan, GET ve CSRF anahtarsız TEK okuma ucu.
# Satır biçimi WSL'deki gerçek CSF 16.33'ün csf -td çıktısından (2026-11-19):
#   1795053487|198.51.100.77||in|300|olcum tek / …|198.51.100.78|22|in|300|… / …|198.51.99.0/24||in|300|…
# Uç php-cli ile CGI ortamı kurularak çağrılır (WHM eklentileri de CLI SAPI ile çalışır). ag_guard root ister: root olarak koşulur.
#   bash tests/api-uc/calistir.sh [api.php]      (verilirse o dosyayla: eski sürümle düşürme)
set -u
cd "$(dirname "$0")/../.." || exit 2
API="${1:-whm/api.php}"
PHP="$(command -v php || true)"
[ -n "$PHP" ] || { echo "api-uc: php yok, atlandı"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "api-uc: root gerekir (ag_guard), atlandı"; exit 0; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cp whm/lib.php "$W/lib.php"; cp "$API" "$W/api.php"
PASS=0; FAIL=0
ok() { if eval "$2"; then PASS=$((PASS + 1)); echo "  ✓ $1"; else FAIL=$((FAIL + 1)); echo "  ✗ $1"; echo "      → $(printf '%s' "$OUT" | tr '\n' ' ' | cut -c1-300)"; fi; }
call() {   # METHOD QUERY [CSF_VAR] → OUT (başlıklar + gövde), BODY (gövde)
    OUT=$(cd "$W" && env -i PATH="$PATH" REMOTE_USER=root REQUEST_METHOD="$1" QUERY_STRING="$2" AG_CSF_VAR="${3:-$W/csf}" \
        CONTENT_LENGTH=0 "$PHP" -d display_errors=0 api.php 2>/dev/null)
    BODY=$(printf '%s' "$OUT" | awk 'f { print } /^\r?$/ { f = 1 }')
}
mkdir -p "$W/csf"
N=$(date +%s)
printf '%s\n' "$((N - 60))|198.51.100.77||in|300|olcum tek" "$((N - 50))|198.51.100.78|22|in|300|olcum port" \
    "$((N - 40))|198.51.99.0/24||in|600|olcum aralik" "$((N - 900))|198.51.100.79|443|in|300|suresi gecmis" \
    "$((N - 30))|198.51.100.80|80|in|300|iki port" "$((N - 20))|198.51.100.80|443|in|900|iki port" > "$W/csf/csf.tempban"

echo "tempban_check ucu ($API)"
call GET "a=tempban_check&ip=198.51.100.77"
ok "Content-Type application/json, gövde yalnız JSON (WHM başlığı yok)" "printf '%s' \"\$OUT\" | grep -qi '^Content-Type: application/json' && printf '%s' \"\$BODY\" | grep -q '^{.*}\$'"
ok "tek IP satırı: banlı, until = zaman + süre, portsuz" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true,\"blocked\":true,\"until\":$((N + 240)),\"ports\":\"\"'"
call GET "a=tempban_check&ip=198.51.100.78"
ok "port sınırlı satır da banlı, ports 22" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true,\"until\":$((N + 250)),\"ports\":\"22\"'"
call GET "a=tempban_check&ip=198.51.99.5"
ok "IP'yi kapsayan aralık satırı banlı sayılır (rows adresi aralık)" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true,\"until\":$((N + 560)),.*\"addr\":\"198.51.99.0/24\"'"
call GET "a=tempban_check&ip=198.51.100.79"
ok "süresi geçmiş görünen satır dosyada durdukça banlı (lfd satırı kuralıyla birlikte siler)" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true,\"until\":$((N - 600)),'"
call GET "a=tempban_check&ip=198.51.100.80"
ok "iki satır: until en geç biteni, ports ikisi" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true,\"until\":$((N + 880)),\"ports\":\"80,443\"'"
call GET "a=tempban_check&ip=198.51.100.81"
ok "listede olmayan IP: banlı değil, until null" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true,\"blocked\":false,\"until\":null,'"
call GET "a=tempban_check&ip=198.51.100.7"
ok "önek eşleşmesi değil tam adres (198.51.100.7 ≠ .77/.78/.79)" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":false'"
call GET "a=tempban_check&ip=198.51.100.300"
ok "geçersiz IP: ok false, bad_ip" "printf '%s' \"\$BODY\" | grep -q '\"ok\":false,\"error\":\"bad_ip\"'"
call GET "a=tempban_check&ip=198.51.100.77" "$W/yok"
ok "csf.tempban yoksa ban yok (ok true, blocked false)" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true,\"blocked\":false'"
mkdir -p "$W/bozuk/csf.tempban"
call GET "a=tempban_check&ip=198.51.100.77" "$W/bozuk"
ok "csf.tempban okunamıyorsa ok false (çağıran 'ban yok' saymaz)" "printf '%s' \"\$BODY\" | grep -q '\"ok\":false,\"error\":\"unreadable\"'"
# bekçi: uç yalnız okur — durum dizini oluşmaz / değişmez (ag_bootstrap çağrılmaz), motor çağrılmaz
ST=/var/cpanel/csf_autogroup; S0=$(ls -la --time-style=+%s "$ST" 2>/dev/null | md5sum)
call GET "a=tempban_check&ip=198.51.100.77"
ok "uç durum dizinine dokunmaz (ag_bootstrap çağrılmaz)" "[ \"\$(ls -la --time-style=+%s '$ST' 2>/dev/null | md5sum)\" = '$S0' ]"
FN=$(awk '/^function ag_tempban_check/ { f = 1 } f { print } f && /^}/ { exit }' "$W/api.php")
ok "uç gövdesinde yazma / yazma kilidi / motor çağrısı yok (ag_run, file_put_contents, LOCK_EX, exec, shell_exec, unlink)" "[ -n \"\$FN\" ] && ! printf '%s' \"\$FN\" | grep -qE \"ag_run|file_put_contents|LOCK_EX|fopen\\([^)]*'[wax+]|exec\\(|shell_exec|proc_open|unlink|rename|ag_bootstrap\""
# 1.16.49: csf / lfd csf.tempban'ı yerinde yeniden yazar (LOCK_EX + sıfırla + geri yaz): uç onların kilidine uyar (LOCK_SH). Kilitli ve
# o an boş dosya (lfd'nin yazdığı an) ile kilit kalkınca dolu dosya: kilitsiz okuyan "ban yok" derdi
ok "tempban_check okumada paylaşımlı kilit alır (LOCK_SH)" "printf '%s' \"\$FN\" | grep -q 'flock(\$fh, LOCK_SH)'"
cp "$W/csf/csf.tempban" "$W/tb.dolu"
( flock -x 9; : > "$W/csf/csf.tempban"; sleep 2; cat "$W/tb.dolu" > "$W/csf/csf.tempban" ) 9<"$W/csf/csf.tempban" &
sleep 0.5
call GET "a=tempban_check&ip=198.51.100.77"
wait
ok "lfd dosyayı yazarken (kilitli, boş) sorulan banlı IP yine banlı görünür; yetenek işareti locked_read true (WHMCS eski sürümü bununla ayırır)" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true' && printf '%s' \"\$BODY\" | grep -q '\"locked_read\":true'"
# IPv6 (1.19.3): aynı cevap alanları. Satır biçimi gerçek CSF'in yazdığı (WSL CSF 16.33, IPV6=1, 2026-12-20): "zaman|adres|port|yön|süre|not",
# adres yerinde IPv6. Elle yazılmış uzun / büyük harfli satır aynı adrestir; önek her genişlikte (bayt sınırında olmayan /61 dahil)
printf '%s\n' "$((N - 60))|2001:db8:6::7||in|300|v6 tek" "$((N - 50))|2001:db8:7::/64|22|in|300|v6 onek port" \
    "$((N - 40))|2001:DB8:0:0:0:0:0:99||in|300|v6 uzun yazim" "$((N - 30))|2001:db8:e:8::/61||in|600|v6 61" >> "$W/csf/csf.tempban"
call GET "a=tempban_check&ip=2001:db8:6::7"
ok "IPv6 tek adres satırı: banlı, until = zaman + süre, portsuz, rows adresi dosyadaki gibi" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true,\"blocked\":true,\"until\":$((N + 240)),\"ports\":\"\",\"rows\":\\[{\"addr\":\"2001:db8:6::7\",\"start\":$((N - 60)),\"until\":$((N + 240)),\"ports\":\"\",\"dir\":\"in\"}\\]'"
call GET "a=tempban_check&ip=2001:0db8:0006:0000:0000:0000:0000:0007"
ok "IPv6: sorgunun uzun yazımı aynı adres" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true,\"until\":$((N + 240))'"
call GET "a=tempban_check&ip=2001:db8::99"
ok "IPv6: dosyadaki uzun / büyük harfli satır kısa yazılan adresle eşleşir" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true,.*\"addr\":\"2001:DB8:0:0:0:0:0:99\"'"
call GET "a=tempban_check&ip=2001:db8:7::abcd"
ok "IPv6: kapsayan önek satırı (port sınırlı) banlı sayılır, ports 22" "printf '%s' \"\$BODY\" | grep -q '\"blocked\":true,\"until\":$((N + 250)),\"ports\":\"22\",.*\"addr\":\"2001:db8:7::/64\"'"
call GET "a=tempban_check&ip=2001:db8:e:f::1"
B61="$BODY"; call GET "a=tempban_check&ip=2001:db8:e:10::1"
ok "IPv6: bayt sınırında olmayan önek (/61) içindeki adres banlı, hemen dışındaki değil" "printf '%s' \"\$B61\" | grep -q '\"blocked\":true' && printf '%s' \"\$BODY\" | grep -q '\"ok\":true,\"blocked\":false'"
call GET "a=tempban_check&ip=2001:db8:6::8"
ok "IPv6: kaydı olmayan adres ban yok; IPv4 sorgusu IPv6 satırlarını saymaz" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true,\"blocked\":false,\"until\":null' && { call GET 'a=tempban_check&ip=198.51.100.77'; printf '%s' \"\$BODY\" | grep -q '\"rows\":\\[{\"addr\":\"198.51.100.77\"[^]]*\\]'; }"
call GET "a=tempban_check&ip=2001:db8:::1"
B1="$BODY"; call GET "a=tempban_check&ip=2001:db8:7::/64"
ok "IPv6: bozuk adres ve önekli girdi bad_ip" "printf '%s' \"\$B1\" | grep -q '\"ok\":false,\"error\":\"bad_ip\"' && printf '%s' \"\$BODY\" | grep -q '\"ok\":false,\"error\":\"bad_ip\"'"
call GET "a=ip_info&ip=2001:db8:::1"
ok "ip_info: bozuk IPv6 400 bad_ip; geçerli IPv6 motora gider (motor yoksa 500, bad_ip değil)" "printf '%s' \"\$OUT\" | grep -qE '^Status: 400' && { call GET 'a=ip_info&ip=2001:db8::1'; printf '%s' \"\$OUT\" | grep -qE '^Status: 500' && ! printf '%s' \"\$BODY\" | grep -q 'bad_ip'; }"
# ip_info (1.16.47, WHMCS ortak ucu): GET, CSRF'siz, salt okur; motoru çağırır. Geçersiz IP 400; motor bulunamazsa / yanıt vermezse
# ok:false + 500 (çağıran bugünkü yoluna düşer, "engel yok" saymaz)
call GET "a=ip_info&ip=198.51.100.300"
ok "ip_info: geçersiz IP 400, ok false bad_ip" "printf '%s' \"\$OUT\" | grep -qE '^Status: 400' && printf '%s' \"\$BODY\" | grep -q '\"ok\":false,\"error\":\"bad_ip\"'"
call GET "a=ip_info&ip=198.51.100.77"
ok "ip_info: motor yoksa ok false ve 500 (blocked alanı yok: çağıran 'engel yok' saymaz)" "printf '%s' \"\$OUT\" | grep -qE '^Status: 500' && printf '%s' \"\$BODY\" | grep -q '\"ok\":false' && ! printf '%s' \"\$BODY\" | grep -q '\"blocked\"'"
call POST "a=ip_info&ip=198.51.100.77"
ok "ip_info: POST ile istisna değil (CSRF denetimine düşer)" "! printf '%s' \"\$BODY\" | grep -q '\"bad_ip\"\\|\"blocked\"'"
# istisna yalnız bu uç ve yalnız GET: başka eylem GET'le CSRF denetimine düşer, bu uç POST'la da öyle
call GET "a=status"
ok "başka eylem GET ile reddedilir (POST only)" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"POST only\"'"
call POST "a=tempban_check&ip=198.51.100.77"
ok "tempban_check POST'la ve anahtarsız gelirse CSRF denetimi reddeder" "printf '%s' \"\$BODY\" | grep -q '\"ok\":false,\"error\":\"session\"'"
OUT=$(cd "$W" && env -i PATH="$PATH" REQUEST_METHOD=GET QUERY_STRING="a=tempban_check&ip=198.51.100.77" AG_CSF_VAR="$W/csf" "$PHP" api.php 2>/dev/null)
ok "WHM oturumu yoksa (REMOTE_USER boş) reddedilir" "printf '%s' \"\$OUT\" | grep -q 'only be opened from WHM'"

# abuse_key (1.15.114): AbuseIPDB anahtarı POST + CSRF ile; api.php motoru STANDART GİRDİYLE çağırır (anahtar komut satırında olmaz),
# motor ayrı dosyaya yazar. Geçici depo kopyası (version.json → repo) ve kendi durum dizini; CSF'e dokunulmaz.
if [ -f csf_autogroup.sh ] && grep -q "case 'abuse_key'" "$W/api.php"; then
    mkdir -p "$W/repo" "$W/st" "$W/csfx"; cp csf_autogroup.sh "$W/repo/"; chown root:root "$W/repo/csf_autogroup.sh"
    : > "$W/csfx/csf.deny"; : > "$W/csfx/csf.allow"; : > "$W/csfx/csf.conf"   # motor açılışta csf.deny ister
    printf '%s\n' "MSG_LANG=tr" "SAYAC_FILE=$W/st/counter" "LOG_FILE=$W/st/log" "CSF_DIR=$W/csfx" "CSF_VAR=$W/csfx" "DENY_FILE=$W/csfx/csf.deny" > "$W/repo/config.env"
    printf '{"version":"t","commit":"","repo":"%s","installed":""}\n' "$W/repo" > "$W/version.json"
    TOK=$(cd "$W" && env -i PATH="$PATH" REMOTE_USER=root "$PHP" -r 'require "lib.php"; ag_bootstrap(); echo ag_csrf_token();' 2>/dev/null)
    post() {   # GÖVDE → OUT / BODY
        OUT=$(cd "$W" && printf '%s' "$1" | env -i PATH="$PATH" REMOTE_USER=root REQUEST_METHOD=POST CONTENT_TYPE=application/x-www-form-urlencoded \
            CONTENT_LENGTH=${#1} "$PHP" -d display_errors=0 api.php 2>/dev/null)
        BODY=$(printf '%s' "$OUT" | awk 'f { print } /^\r?$/ { f = 1 }')
    }
    post "a=abuse_key&key=APIANAHTAR0123456789abcdQRST&csrf=$TOK"
    ok "abuse_key: anahtar POST ile kaydedilir, motor dosyaya yazar (0600)" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true' && grep -q '^APIANAHTAR0123456789abcdQRST\$' '$W/st/abuseipdb/key' && [ \"\$(stat -c %a '$W/st/abuseipdb/key')\" = 600 ]"
    ok "abuse_key: anahtar config.env'e yazılmaz" "! grep -q APIANAHTAR '$W/repo/config.env'"
    ok "abuse_key: api.php motoru anahtarı komut satırında vermez (standart girdi)" "grep -q \"ag_run(\['--config', 'abuse-key', '--json'\], 20, \\\$k)\" '$W/api.php'"
    post "a=abuse_key&key=k%C3%B6t%C3%BC%20anahtar&csrf=$TOK"
    ok "abuse_key: harf ve rakam dışı anahtar reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"ok\":false' && grep -q '^APIANAHTAR' '$W/st/abuseipdb/key'"
    post "a=abuse_key&key=&csrf=$TOK"
    ok "abuse_key: boş anahtar kaldırır" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true' && [ ! -e '$W/st/abuseipdb/key' ]"
    post "a=abuse_key&key=APIANAHTAR0123456789abcdQRST"
    ok "abuse_key: CSRF anahtarı olmadan reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"session\"' && [ ! -e '$W/st/abuseipdb/key' ]"
    # abuse_block (1.15.116): aralık kartı düğmesi; /16–/31 dışı ve bozuk giriş motora gitmeden reddedilir, geçerli giriş motora
    # gider (anahtar yok → motorun "nokey" cevabı); CSRF'siz istek reddedilir
    post "a=abuse_block&cidr=158.101.136.0/24&csrf=$TOK"
    ok "abuse_block: geçerli aralık motora gider (anahtarsız: nokey)" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"nokey\"'"
    post "a=abuse_block&cidr=158.0.0.0/8&csrf=$TOK"
    ok "abuse_block: /16'dan geniş aralık reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_input\"'"
    post "a=abuse_block&cidr=158.101.136.0%2F24%3Bid&csrf=$TOK"
    ok "abuse_block: bozuk giriş reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_input\"'"
    post "a=abuse_block&cidr=158.101.136.0/24"
    ok "abuse_block: CSRF anahtarı olmadan reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"session\"'"
    # bkl (1.15.117): CSF blok listesi aç / kapat; bozuk ad ve işlem motora gitmeden reddedilir, CSRF'siz istek reddedilir
    post "a=bkl&n=SPAM%3Bid&w=on&csrf=$TOK"
    ok "bkl: bozuk liste adı reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_input\"'"
    post "a=bkl&n=SPAMDROP&w=sil&csrf=$TOK"
    ok "bkl: on / off dışı işlem reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_input\"'"
    post "a=bkl&n=SPAMDROP&w=on"
    ok "bkl: CSRF anahtarı olmadan reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"session\"'"
    # dry_run (1.16.39, bulgu 103): sayı olmayan kural değeri motora gider (motorun cfg_check'i karar verir); önce sessizce atlanıyor,
    # deneme kayıtlı değerle koşuyordu. Ön kapıdan geçmeyen değer motora gitmeden reddedilir
    post "a=dry_run&set%5BRULE_B24_PERM_ACT%5D=bogus&csrf=$TOK"
    ok "dry_run: sayı olmayan kural değeri motora gider (geçersizse motor reddeder, deneme kayıtlı değerle koşmaz)" "printf '%s' \"\$BODY\" | grep -q '\"ok\":false' && printf '%s' \"\$BODY\" | grep -q 'RULE_B24_PERM_ACT'"
    post "a=dry_run&set%5BRULE_B24_PERM_ACT%5D=warn%3Bid&csrf=$TOK"
    ok "dry_run: ön kapıdan geçmeyen değer reddedilir (bad_value)" "printf '%s' \"\$BODY\" | grep -q 'bad_value: RULE_B24_PERM_ACT'"
    # run_now refresh (1.16.21, "Şimdi yenile"): yalnız motorun --refresh kaynakları; bozuk değer tur başlatılmadan reddedilir
    post "a=run_now&refresh=xyz&csrf=$TOK"
    ok "run_now: bilinmeyen yenileme kaynağı reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_value\"'"
    post "a=run_now&refresh=cloud%3Bid&csrf=$TOK"
    ok "run_now: bozuk yenileme kaynağı reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_value\"'"
    ok "run_now: kaynak listesi motorun --refresh listesiyle aynı" "[ \"\$(grep -o \"RF_FORCE\\\" =~ ^([a-z|]*)\" csf_autogroup.sh | sed 's/.*(//')\" = \"\$(grep -o \"preg_match('/^([a-z|]*)\" '$W/api.php' | grep -m1 cloud | sed 's/.*(//')\" ]"
    # src_ips (1.16.31): izinli servis kutusunun anahtarı (svc:a+b) ucu geçer; yolu karıştıran anahtar reddedilir
    post "a=src_ips&asn=svc%3Agoogle%2Bbing&csrf=$TOK"
    ok "src_ips: izinli servis kutusu anahtarı (svc:) uçtan geçer" "! printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_asn\"'"
    post "a=src_ips&asn=svc%3A..%2Fx&csrf=$TOK"
    ok "src_ips: bozuk svc: anahtarı reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_asn\"'"
    # 1.16.34: ülke banı anahtarı (cc:XX, büyük harf iki harf) geçer, başka biçim reddedilir
    post "a=asn_impact&asn=cc%3AFR&csrf=$TOK"
    ok "asn_impact: ülke anahtarı (cc:FR) uçtan geçer" "! printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_asn\"'"
    post "a=src_ips&asn=cc%3Afra&csrf=$TOK"
    ok "src_ips: bozuk cc: anahtarı reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_asn\"'"
    # events q (1.15.165, Geçmiş araması): tırnak, ters bölü, baştaki "-" (motor seçeneği sanılmasın) ve 64 karakterden uzunu motora
    # gitmeden reddedilir; geçerli arama (boşluk, Türkçe harf, aralık) motora gider
    post "a=events&m=latest&t=0&n=10&q=a%22b&csrf=$TOK"
    ok "events: tırnaklı arama reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_input\"'"
    post "a=events&m=latest&t=0&n=10&q=--status&csrf=$TOK"
    ok "events: '-' ile başlayan arama reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_input\"'"
    post "a=events&m=latest&t=0&n=10&q=$(printf 'x%.0s' $(seq 65))&csrf=$TOK"
    ok "events: 64 karakterden uzun arama reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"bad_input\"'"
    post "a=events&m=latest&t=0&n=10&q=T%C3%BCrk%20Telekom&csrf=$TOK"
    ok "events: boşluklu / Türkçe harfli arama motora gider" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true'"
    # IPv6 susturma (1.19.13, V7b): sustur / susturmayı bitir IPv6 adresi ve öneki (/16–/127) kabul eder, motorun ayrı dosyasına yazar
    # (ignored6); /16'dan geniş önek motora gitmeden reddedilir
    post "a=action&name=ignore&target=2001:db8:50::/48&confirm=2001:db8:50::/48&days=30&csrf=$TOK"
    ok "action ignore: IPv6 öneki motora gider, ayrı dosyaya yazılır" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true' && grep -q '^20010db8005000000000000000000000/48 ' '$W/st/ignored6' && [ ! -s '$W/st/ignored' ]"
    post "a=action&name=ignore&target=2001:db8:51::a&confirm=2001:db8:51::a&days=0&csrf=$TOK"
    ok "action ignore: IPv6 adresi (süresiz)" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true' && grep -q '^20010db800510000000000000000000a/128 9999-12-31 ' '$W/st/ignored6'"
    post "a=action&name=unignore&target=2001:db8:50::/48&confirm=2001:db8:50::/48&csrf=$TOK"
    ok "action unignore: IPv6 öneki" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true' && ! grep -q '^20010db80050' '$W/st/ignored6'"
    post "a=action&name=ignore&target=2001:db8::/8&confirm=2001:db8::/8&days=30&csrf=$TOK"
    ok "action ignore: /16'dan geniş IPv6 öneki reddedilir (motora gitmez)" "printf '%s' \"\$BODY\" | grep -q '\"bad_target\"'"
    # runstate (1.15.156): motorun tur işaretini (PID başlangıç) okur; kilit almaz, motoru çağırmaz. PID yaşamıyorsa ya da süreç
    # csf_autogroup değilse çalışmıyor. Yaşayan "csf_autogroup" süreci: exec -a ile adlandırılmış sleep
    rpost() {
        OUT=$(cd "$W" && printf '%s' "$1" | env -i PATH="$PATH" REMOTE_USER=root REQUEST_METHOD=POST CONTENT_TYPE=application/x-www-form-urlencoded \
            CONTENT_LENGTH=${#1} AG_RUN_MARK="$W/run.mark" "$PHP" -d display_errors=0 api.php 2>/dev/null)
        BODY=$(printf '%s' "$OUT" | awk 'f { print } /^\r?$/ { f = 1 }')
    }
    rm -f "$W/run.mark"; rpost "a=runstate&csrf=$TOK"
    ok "runstate: işaret yoksa çalışmıyor" "printf '%s' \"\$BODY\" | grep -q '\"ok\":true,\"running\":false'"
    bash -c 'exec -a /root/csf-autogroup/csf_autogroup.sh sleep 20' & RSP=$!; sleep 0.3
    printf '%s 1700000000\n' "$RSP" > "$W/run.mark"; rpost "a=runstate&csrf=$TOK"
    ok "runstate: işaretin süreci yaşıyorsa çalışıyor (başlangıçla)" "printf '%s' \"\$BODY\" | grep -q '\"running\":true,\"since\":1700000000'"
    kill "$RSP" 2>/dev/null; wait "$RSP" 2>/dev/null; rpost "a=runstate&csrf=$TOK"
    ok "runstate: tur yarıda öldüyse (PID yok) çalışmıyor" "printf '%s' \"\$BODY\" | grep -q '\"running\":false'"
    printf '%s 1700000000\n' "$$" > "$W/run.mark"; rpost "a=runstate&csrf=$TOK"
    ok "runstate: PID başka bir sürece geçtiyse çalışmıyor" "printf '%s' \"\$BODY\" | grep -q '\"running\":false'"
    rpost "a=runstate"
    ok "runstate: CSRF anahtarı olmadan reddedilir" "printf '%s' \"\$BODY\" | grep -q '\"error\":\"session\"'"
    rm -f "$W/run.mark"
fi


# her preg_match ifadesi derlenir (derlenmeyen ifade ucun her isteğini sessizce reddeder; 1.15.140 states ucu)
OUT=$("$PHP" tests/api-uc/re-derle.php "$W/api.php" "$W/lib.php" 2>&1)
ok "api.php / lib.php: her preg_match ifadesi PHP'de derlenir" "[ -z \"\$OUT\" ]"

echo "api-uc: $PASS geçti, $FAIL düştü"
[ "$FAIL" = 0 ]
