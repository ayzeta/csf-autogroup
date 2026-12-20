#!/bin/bash
# Arayüz testi: WHM eklentisi (index.php, api.php, ag.js) gerçek motor ve gerçek CSF dosyalarıyla, WHM olmadan PHP'nin
# yerleşik sunucusunda açılır; başsız Chromium (Playwright) sekmeleri gezer, IP kartlarını ve menüleri açar, Yoksay
# akışını uçtan uca çalıştırır. Denetlenenler: JS hatası yok; 1280 ve 390 px'te yatay taşma yok; kesilen rozet yok;
# her Kontrol edilecekler satırının menüsünde Yoksay var; Yoksay → Yoksayılanlar → Yoksaymayı kaldır çalışıyor.
#
#   bash tests/arayuz/calistir.sh            (root; kurulu CSF ya da tests/senaryo/kur-bulut.sh; php, node, playwright)
#   GORUNTU=1 … → ekran görüntüleri tests/arayuz/cikti/ altına
#
# Sunucuda ÇALIŞTIRMAYIN: Yoksay akışı gerçek yoksayma dosyasına yazar (sonra geri alınır) ve eklentinin durum dizinini
# kullanır. Test makinesi ya da kapsayıcı içindir. Playwright: npm i playwright && npx playwright install chromium.
set -u
export NET_RIS_URL="file:///yok/ris" NET_RIS6_URL="file:///yok/ris6" NET_NRO_URL="file:///yok/nro" NET_NAMES_URL="file:///yok/names"   # ağ verisi (tools/net-data.sh) testte internetten indirilmez; indiren kök kendi örneğini verir
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "arayüz testi: root gerekir (api.php motoru root ister)"; exit 2; }
for b in php node; do command -v "$b" >/dev/null 2>&1 || { echo "arayüz testi: $b yok"; exit 2; }; done
[ -x /usr/sbin/csf ] || { echo "arayüz testi: kurulu CSF gerekir (tests/senaryo/kur-bulut.sh)"; exit 2; }
# playwright: yerel node_modules, NODE_PATH, npm'in genel dizini ya da /opt/node-tools (bulut oturumu) sırasıyla denenir
for p in "${NODE_PATH:-}" "$(npm root -g 2>/dev/null)" /opt/node-tools/node_modules; do
    [ -n "$p" ] && NODE_PATH="$p" node -e "require('playwright')" 2>/dev/null && { export NODE_PATH="$p"; break; }
done
node -e "require('playwright')" 2>/dev/null || { echo "arayüz testi: playwright modülü yok (npm i playwright && npx playwright install chromium)"; exit 2; }
W="$(mktemp -d)"; PORT="${PORT:-8098}"
# Tur süresi grafiği: motorun olay kaydına iki tur satırı (biri yenileme + csf -r ile); motor durum çıktısında listeyi kurar, panel
# ipucunu çizer. Test makinesinde tur kaydı yoktu: 1.15.64'teki awk hatası (gawk'ın RT değişkeni) bu testte görünmedi. Sonda silinir
EVF=/var/lib/csf_autogroup/events.jsonl; mkdir -p /var/lib/csf_autogroup; NOWT=$(date +%s)
printf '{"t":%s,"type":"run","dur":3,"arayuz_testi":1}\n{"t":%s,"type":"run","dur":35,"jobs":"svc:14/14,cloud:7/8","csfr":1,"csfr_ms":4200,"lfdr":0,"csfr_t":0,"arayuz_testi":1}\n' \
    $((NOWT - 120)) $((NOWT - 60)) >> "$EVF"
# Geçmiş araması (1.15.165): kutu liste bir sayfadan (20) uzunsa görünür → 21 susturma kaldırma olayı (192.0.2.100–120) ve onları
# içeren /24'ün ban kaldırması; motor "192.0.2.110" için ikisini bulmalı (IP kesişmesi). Sonda silinir (arayuz_testi)
for i in $(seq 100 120); do printf '{"t":%s,"type":"manual_unignore","cidr":"192.0.2.%s","by":"root","arayuz_testi":1}\n' $((NOWT - 3000 + i)) "$i"; done >> "$EVF"
printf '{"t":%s,"type":"manual_unban","cidr":"192.0.2.0/24","by":"root","arayuz_testi":1}\n' $((NOWT - 4000)) >> "$EVF"
# susturulmuş bir IP (sahibi tarayici.js enjekte eder): Susturulanlar satırı iki satırlı (adres + sahip) her ekranda denetlensin.
# Önce test başında susturma yoktu; masaüstünde satırın kenara yapışması (1.15.87, kullanıcı ekranı) testte hiç çizilmedi. Sonda silinir
IGF=/var/lib/csf_autogroup/ignored
# önceki koşunun yarıda kalan susturmaları (Sustur akışı testin enjekte ettiği satırları susturur, kaldırma adımına gelmeden düşerse
# kalır): sonraki koşuda o satırlar enjekte edilmez, onlara bağlı kurallar zincirleme düşüyordu (2026-11-24, 198.51.100.200). Yalnız
# testin belgeleme adresleri (198.51.100.0/24, 198.18.0.0/15, 192.0.2.0/24) silinir
[ -f "$IGF" ] && sed -i -E '/^(198\.51\.100\.|198\.1[89]\.|192\.0\.2\.)/d' "$IGF"
# aynı sebeple yarıda kalan koşunun geçici izni / geçici banı (izin akışı 1 saatlik izin verir, kaldırma adımına gelmeden düşerse kalır:
# sonraki koşularda o adresin kartında "IP'yi banla" ve "İzin ver…" çizilmez — 2026-12-16, 198.51.100.77, üç koşu zincirleme düştü) ve
# önceki koşuların aynı adresli elle eylem olayları (Geçmiş'te birikip satırları uzatıyordu). Yalnız testin belgeleme adresleri
for KIP in $(grep -o -h -E '\|(198\.51\.100|192\.0\.2)\.[0-9]+(/[0-9]+)?\|' /var/lib/csf/csf.tempallow /var/lib/csf/csf.tempban 2>/dev/null | tr -d '|' | sort -u); do csf -tr "$KIP" >/dev/null 2>&1; done
[ -f "$EVF" ] && sed -i -E '/"arayuz_testi":1/!{/"type":"manual_[a-z]+","cidr":"(198\.51\.100|192\.0\.2)\./d}' "$EVF"     # bu koşunun yukarıda eklediği satırlar kalır
printf '192.0.2.77 9999-12-31 root %s\n' "$((NOWT - 86400))" >> "$IGF"
# karar dosyası (1.16.55): olay kaydına ve susturma dosyasına motoru çağırmadan yazıldı; önceki bir turun karar.json'u bunları görmez
# (gerçekte bu dosyalara yalnız motor yazar ve dosyayı başta siler). Silinince ilk durum isteği kararı yeniden hesaplar
rm -f /var/lib/csf_autogroup/karar.json
# testin ban / izin akışları ban korumasını kurar (csfpost satırı + AG_GUARD zinciri + ag_allow kümesi; satır BU kopyanın yolunu yazar).
# Koşudan önce kurulu değilse sonda kaldırılır: yoksa kalıntı sonraki gerçek CSF koşusunun "koruma yokken" senaryosunu düşürüyordu ve
# csfpost silinmiş bir kopyayı gösteriyordu (2026-12-20, WSL: 80 kural + /root/hs-snap yolu)
GUARD0=$(grep -c "csf_autogroup" /etc/csf/csfpost.sh 2>/dev/null); GUARD0=${GUARD0:-0}
cleanup() { [ -n "${PHPPID:-}" ] && kill "$PHPPID" 2>/dev/null; rm -rf "$W"; [ "$GUARD0" = 0 ] && for T in ban-guard block-hits; do STATE=/var/lib/csf_autogroup/guard.sum LOG_FILE=/dev/null bash "$REPO/tools/$T.sh" --remove >/dev/null 2>&1; done; sed -i '/"arayuz_testi":1/d' "$EVF"; sed -i '/^192\.0\.2\.77 /d' "$IGF"; rm -f /var/lib/csf_autogroup/karar.json; }
trap cleanup EXIT
# panelin kopyası: shebang satırları kalkar (cPanel'in PHP yolu), version.json install.sh'nin yazdığı biçimde
mkdir -p "$W/panel" && cp -a "$REPO/whm/." "$W/panel/" && sed -i '1{/^#!/d}' "$W/panel/index.php" "$W/panel/api.php"
printf '{"version":"%s","commit":"%s","repo":"%s","installed":"%s"}\n' "$(sed -n 's/^VERSION="\([^"]*\)".*/\1/p' "$REPO/csf_autogroup.sh")" \
    "$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null)" "$REPO" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$W/panel/version.json"
[ -f "$REPO/config.env" ] || { cp "$REPO/config.env.example" "$REPO/config.env"; sed -i 's/^MSG_LANG=.*/MSG_LANG=tr/' "$REPO/config.env"; }
mkdir -p /var/cpanel/csf_autogroup
# port başka bir sunucuda açıksa test o sunucuyu sınar (2026-12-03: elle açılmış bir deneme paneli 8098'de kalmıştı; test kendi panelini
# kuramadı, başka verinin 23 "hatasını" raporladı) — açıkça durur
if curl -s --noproxy '*' -o /dev/null --max-time 2 "http://127.0.0.1:$PORT/"; then echo "port $PORT dolu (başka bir sunucu açık): PORT=… ile başka port ver ya da onu kapat" >&2; exit 2; fi
( cd "$W/panel" && REMOTE_USER=root exec php -S "127.0.0.1:$PORT" -t "$W/panel" >"$W/php.log" 2>&1 ) &
PHPPID=$!
for i in $(seq 1 30); do curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$PORT/index.php" && break; sleep 0.5; done
OUT=""; [ "${GORUNTU:-0}" = 1 ] && { OUT="$H/cikti"; mkdir -p "$OUT"; }
node "$H/tarayici.js" "http://127.0.0.1:$PORT/index.php" "$OUT"; RC=$?
[ "$RC" = 0 ] || { echo "--- php.log"; tail -5 "$W/php.log"; }
exit $RC
