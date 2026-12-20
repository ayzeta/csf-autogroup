#!/bin/bash
# Terim tutarlılığı: her kavramın panelde, mailde ve günlükte tek adı olsun. Aşağıdaki eski / eş anlamlı adlar
# (soldaki) kullanıcıya görünen metinlerde geçerse hata verir; sağdaki kullanılacak ad. Yeni bir kavram adı
# değiştiğinde eskisini buraya ekleyin. Kod yorumları değil, metin sözlükleri (DICT, M_*) taranır.
#
#   bash tests/metin/calistir.sh
set -u
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
JS="$REPO/whm/assets/ag.js"; SH="${AG_SH:-$REPO/csf_autogroup.sh}"   # AG_SH: eski motorla sınama
YASAK=(
  "Dikkat edilecekler|Kontrol edilecekler"
  "Bulut listeleri|Kiralık listeler"
  "Bulut listesi|kiralık liste"
  "bulut listesi|kiralık liste"
  # 2026-11-28 terim kararları (kullanıcı): tek ad "kiralık liste" (kutunun açıklamasındaki "kiralık sunucular (EC2)" listenin
  # içeriği, kalır); katman / ayar anahtarı "Etkin / Devre dışı" ("kapalı" yalnız kuralın kestiği port: "kapalı: Web");
  # kalıcıya alma tek ad; elle süreli ban / izin "geçici" (CSF'te ikisi de csf -td / -ta)
  "Kiralık sunucular|Kiralık listeler"
  "kiralık sunucu liste|kiralık liste"
  "Kiralık sunucu liste|Kiralık liste"
  "kiralık sunucu banı|kiralık listeler"
  "Kiralık sunucu banı|Kiralık listeler"
  "Rented servers|Rented-server lists"
  "on: 'Açık'|on: 'Etkin'"
  "off: 'Kapalı'|off: 'Devre dışı'"
  "Kapalıyken|Devre dışıyken"
  "Kapalıysa|Devre dışıysa"
  "Açıksa|Etkinse"
  "açıksa|etkinse"
  "Tekrar geldi, kalıcı|Kalıcıya alındı"
  "tekrar geldi, kalıcı|kalıcıya alındı"
  "Came back, permanent|Made permanent"
  "Kalıcı yap|Kalıcıya al"
  "Süreli|Geçici"
  "süreli|geçici"
  "timed allow|temporary allow"
  "timed ban|temporary ban"
  # izin kaydının etiketi tek ("İzin kaydı" / "Allow entry"; önce panelde "İzin:", "izin listesi:", mailde "kayıt:")
  "'İzin: {|'İzin kaydı: {"
  "izin listesi: {0}|izin kaydı: {0}"
  "M_AV_SRC=\"kayıt:|M_AV_SRC=\"izin kaydı:"
  "'Allowed by: {|'Allow entry: {"
  "2. kez geldi|2. kez, kalıcıya alındı"
  "came back|made permanent"
  "Diğer bloklar|Elle eklenenler"
  "grup banı|blok banı"
  "cloud list|rented-server list"
  "Other blocks|Added by hand"
  "To review|Needs review"
  "Review list|Needs review"
  # 1.15.185 (kullanıcı: "kalıcı tekil 90 gün yavaş yayılan ihlalden daha yavaş gibi"): "yavaş" yalnız aynı anda yoluna göreydi
  "yavaş yayılan|dağınık geçici ban"
  "Yavaş yayılan|Dağınık geçici ban"
  "yavaş ban|dağınık ban"
  "yavaş yol|dağınık yol"
  "slowly spread|spread-out temp ban"
  "Slowly spread|Spread-out temp ban"
  "slow ban|spread-out ban"
  "slow way|spread-out way"
  "review list|Needs review"
  "use Ignore (|use Mute ("
  "için Yoksay (|için Sustur ("
  "Aktif blok ban|Aktif ban"
  "Active block ban|Active ban"
  "Aktif aralık ban|Aktif ban"
  "Active range ban|Active ban"
  "saldırgan|ihlal eden IP"
  "Saldırgan|İhlal eden IP"
  "saldır|ihlal"
  "Saldır|İhlal"
  "attacker|offending IP"
  "Attacker|Offending IP"
  "attack|violation"
  "Attack|Violation"
  # 1.16.37 terim kararları (KARARLAR 10, bulgular 123–136): bildirim kanalı "e-posta" (önce aynı kartta "mail" ve "E-posta");
  # haber verme "bildir / bildirim" ("uyar" yalnız günlüğün UYARI: önekinde: önem düzeyi); sınama "deneme" (önce test / kuru çalıştırma);
  # otomatik banın e-posta konusu panelin adıyla; IP'nin kayıt kurumu (RIR) "Kayıt kurumu"; turun parçası "adım"; EN Imunify360 listesi
  # "Imunify360 block list" (CSF blocklists'ten ayrı); eylem metinleri aynı fiilden
  "maili|e-postası / e-postayı"
  "mailde|e-postada"
  "Mailde|Bildirimlerde"
  "mailler|e-postalar"
  "Mail gönder|E-posta gönder"
  "Mail ayar|E-posta ayar"
  "mail komutu|sendmail"
  "uyarı süresi|bildirim süresi"
  "Uyarı maili|Bildirim e-postası"
  "uyarıları bu adrese|bildirimleri bu adrese"
  "son uyarıdan|son bildirimden"
  "lamazsa uyar|lamazsa bildir"
  "lemezse uyar|lemezse bildir"
  "uyarı verileceği|bildirim yapılacağı"
  "Doluluk uyarısı|Doluluk bildirimi"
  "Banlar, uyarılar|Banlar, bildirimler"
  "kuru çalıştır|deneme turu"
  "KURU ÇALIŞTIRMA|DENEME TURU"
  "M_MAILRNG_SUBJ=\"%s otomatik|M_MAILRNG_SUBJ=\"%s blok / aralık banı"
  "M_MAILRNGT_SUBJ=\"%s otomatik|M_MAILRNGT_SUBJ=\"%s geçici blok / aralık banı"
  "turu bitti|adımı bitti"
  "(ASN banı:|sağlayıcı banı:"
  "ASN banı eski|sağlayıcı banı eski"
  "Kaynak adresleri'nden|listenin kutusundan"
  "Adres düğmesinden|listenin kutusundan"
  "büyük olasılıkla|(ölçülen sebep ya da \"kayıtta yok\")"
  "most likely|(measured cause or \"the record does not say\")"
  "son bildirim %s|son rapor %s"
  "bildirim (%s kişi|rapor (%s kişi"
  "{0} bildirim (|{0} rapor ("
  "deny usage|list: (Permanent list / Temp list)"
  "Susturma kalktı|Susturma bitti"
  "İzin ekleniyor|İzin veriliyor"
  "warning period|notification period"
  "Alert email|Notification email"
  "alert email|notification email"
  "alert address|notification address"
  "Warn if|Notify if"
  "warn if|notify if"
  "test mail |test email "
  "the mails|the emails"
  "mail command|sendmail"
  "blacklist|Imunify360 block list"
  "Imunify block list|Imunify360 block list"
  "automatic permanent ban(s)|block / range bans"
)
# kullanıcıya görünen metinler: ag.js sözlüğündeki 'anahtar: "metin"' değerleri ve motorun M_* değişkenleri
texts() {
  grep -oE "[a-z_0-9]+: '([^'\\\\]|\\\\.)*'" "$JS"
  grep -E '^ *var TERMS = ' "$JS" | grep -oE "'([^'\\\\]|\\\\.)*'" | sed 's/^/TERMS: /'   # Terimler sayfası ayrı dizi (2026-11-28'e kadar taranmıyordu: eski adlar orada kalmıştı)
  grep -oE 'M_[A-Z0-9_]+="[^"]*"' "$SH"   # satırdaki bütün tanımlar (önce yalnız satır başındaki: aynı satırdaki sonrakiler denetim dışıydı)
  # araçların, kurulumun ve güncellemenin iki dilli metinleri (tx / txf; 1.16.39, bulgu 119: eski terimler araç çıktısında kalmıştı)
  local R="${AG_REPO:-$REPO}"
  grep -ohE "txf? \"([^\"\\\\]|\\\\.)*\" \"([^\"\\\\]|\\\\.)*\"|txf? '[^']*' '[^']*'" "$R"/tools/*.sh "$R"/install.sh "$R"/update.sh 2>/dev/null | sed 's/^/ARAÇ: /'
}
bad=0
for e in "${YASAK[@]}"; do
  old="${e%%|*}"; new="${e#*|}"
  # yalnız metnin DEĞERİ taranır: anahtar adı (svc_mailin) kullanıcıya görünmez
  hits=$(texts | awk -v o="$old" '{ v = $0; sub(/^[^:=]*[:=] */, "", v); if (index(v, o)) print }')
  [ -z "$hits" ] && continue
  bad=$((bad + 1)); echo "  ✗ «$old» yerine «$new»:"; printf '%s\n' "$hits" | cut -c1-140 | sed 's/^/      /'
done
# sayı kuralı (kullanıcı kararı 2026-11-28): ban sayan "N tekil ban" / "N single bans", adres sayan "N IP"; çıplak "N tekil" /
# "N singles" yok. csf.deny'ye yazılan yorumlar (M_C24*, M_TC24*) sunucudaki eski satırlarla aynı kalsın diye dışarıda
hits=$(texts | grep -vE '^M_T?C24' | grep -E "(%s|\{[0-9]\}) ((kalıcı|geçici) )?tekil($|[^ b]| [^b])|(%s|\{[0-9]\}) ((permanent|temp) )?singles?([^ ]| [^b]|$)")
if [ -n "$hits" ]; then bad=$((bad + 1)); echo "  ✗ sayı + «tekil / single» «ban» olmadan (ban sayısı «N tekil ban», adres sayısı «N IP»):"; printf '%s\n' "$hits" | cut -c1-140 | sed 's/^/      /'; fi
# AYAR OLAN DEĞER METİNDE SABİT YAZILMAZ (1.16.2): üst seviye kurallarının alt birim eşiği (RULE_*_SUB), duyurulan aralığın genişliği
# (RULE_PFX_WIDEST) ve otomatik ban (RULE_*_ACT) 1.16.1'de ayar oldu; panel ve mail metinleri "/17–/23", "en az 2 farklı blok",
# "kendiliğinden banlanmaz" diye sabit söylemeye devam ediyordu (canlıda görüldü). Değer metne ayardan / motorun alanından gelir
hits=$(texts | grep -E "/17 ?[–-] ?/?23|en az 2 (farklı|ayrı) (blok|alt birim|aralık)|at least 2 (distinct|separate) (blocks|sub-units|ranges)|kendiliğinden banlanmaz|never banned automatically|not banned automatically")
if [ -n "$hits" ]; then bad=$((bad + 1)); echo "  ✗ ayar olan değer metinde sabit (alt birim eşiği, duyurulan aralık genişliği, otomatik ban):"; printf '%s\n' "$hits" | cut -c1-160 | sed 's/^/      /'; fi
# KALKAN KAYNAĞIN ADI CANLI METİNDE KALMAZ (1.18.16): eski ASN tablosu 1.18.12'de kalktı, sağlayıcı verisi ağ verisinden; "ASN verisi /
# ASN data" yalnız Geçmiş'teki eski kayıtların adlarında kalır (geo_fail / ripe_fail olayı, eski ayar adları, eski tur işi). Canlı
# metinlerde 7 yerde kalmıştı (denetim kökünde ağ verisi yokken alınan görüntüde görüldü)
hits=$(texts | sed -e "s/«ASN verisi yenilenemiyor»//g" -e "s/«ASN data not refreshing»//g" | grep -E "ASN verisi|ASN data" | grep -vE "^[ \t]*(hr_geofail|ev_geo_fail|evh_geo_fail|ev_ripe_fail|evh_ripe_fail|rj_geo|rj_ripe|m_rf_geo|k_GEO_[A-Z_]*|k_ASN_RIPE[A-Z_]*)[:=]")
if [ -n "$hits" ]; then bad=$((bad + 1)); echo "  ✗ kalkan kaynağın adı («ASN verisi / ASN data») canlı metinde; sağlayıcı verisi «ağ verisi / network data»:"; printf '%s\n' "$hits" | cut -c1-160 | sed 's/^/      /'; fi
# tek terim "izin listesi" / "allow list" (kullanıcı kararı 2026-11-12; önce aynı pencerede "izin listesinde … IP kartı → Beyaz liste"
# yazıyordu). "beyaz liste" / "whitelist" yalnız Imunify360'ın kendi listesini anlatan metinde (ürünün adı) kalır.
hits=$(texts | grep -iE "beyaz list|white-?list" | grep -v "Imunify")
if [ -n "$hits" ]; then bad=$((bad + 1)); echo "  ✗ «beyaz liste / whitelist» yerine «izin listesi / allow list» (Imunify360'ın listesi dışında):"; printf '%s\n' "$hits" | cut -c1-140 | sed 's/^/      /'; fi
# Etkisini ölç bütün servisleri ölçer (1.16.59): ölçümün tamamını anlatan tanıtım, alt not ve bekleme metni yalnız web demez
# (1.16.60, canlıda kart "sitelere gelen istekler" diyordu). "Web" bölümünün kendi metinleri (im_lead*, im_aft_*) sitelere der.
hits=$(grep -oE "[ ,{](im_n_h_ip|im_n_h_rg|pv_imp_h|pv_imp_hb|pv_imp_hn|pv_imp_wait|sd_w_h): '([^'\\\\]|\\\\.)*'" "$JS" | grep -v "SSH")
if [ -n "$hits" ]; then bad=$((bad + 1)); echo "  ✗ Etkisini ölç'ün tamamını anlatan metin yalnız web diyor:"; printf '%s\n' "$hits" | cut -c1-140 | sed 's/^/      /'; fi
# Türkçe panel metinlerinde CSF'in İngilizce terimi tek başına geçmez: "do not delete" yalnız "silinmez" açıklamasıyla
tr_end=$(grep -n "^    en: {" "$JS" | head -n 1 | cut -d: -f1)
hits=$(head -n "${tr_end:-1}" "$JS" | grep -oE "[a-z_0-9]+: '([^'\\\\]|\\\\.)*'" | grep -i "do not delete" | grep -vi "silinmez")
if [ -n "$hits" ]; then bad=$((bad + 1)); echo "  ✗ «do not delete» Türkçe metinde «silinmez» açıklaması olmadan:"; printf '%s\n' "$hits" | cut -c1-140 | sed 's/^/      /'; fi
# eklentinin susturma işlemi "yoksay / ignore" demez: o sözcük yalnız CSF / lfd anlamında (csf.ignore, IGNORE_ALLOW, lfd durumları)
SUS='s_review_h|s_ignored|s_ignored_h|ev_manual_ignore|ev_manual_unignore|st_ign|st_ign_f|w_ignore|w_unignore|ignore|unignore|ign_who|ign_forever_l|m_ignore_t|m_ignore_b|m_ignchg_t|m_ignchg_b|l_ign|ic_review_w|col_until|col_by'
hits=$( { grep -oE "(^|[^a-z_0-9])($SUS): '([^'\\\\]|\\\\.)*'" "$JS"; grep -oE '^ *(M_IGN16|M_A_IGNORED|M_A_IGNORED_F|M_A_UNIGNORED|M_A_NOTIGN|M_S_IGNORED|M_L_IGN)="[^"]*"' "$SH"; } |
  sed "s/^[^:=]*[:=] *//" | grep -iE "oksay|ignor")
if [ -n "$hits" ]; then bad=$((bad + 1)); echo "  ✗ eklentinin susturma metninde «yoksay / ignore» (CSF'in anlamıyla karışır):"; printf '%s\n' "$hits" | cut -c1-140 | sed 's/^/      /'; fi
# motor metinleri: tanımlı her M_* bir yerde kullanılır (ölü metin kalmaz) ve TR / EN kümeleri aynıdır. Dolaylı kullanım
# ("M_SVCN_$k", "M_STEP_${x}" …) önekleriyle sayılır. 1.15.71'de 6 ölü metin vardı (eski geçici /16 akışı, M_SVC_APPLIED).
dyn=$(grep -oE 'M_[A-Z0-9_]*_\$\{?[a-zA-Z_]' "$SH" | sed -E 's/\$.*$//' | sort -u | paste -sd'|' -)
defs=$(grep -oE '(^|; *| )M_[A-Z0-9_]+=' "$SH" | grep -oE 'M_[A-Z0-9_]+' | sort | uniq -c)
dead=$(printf '%s\n' "$defs" | while read -r n k; do
    [ -n "$k" ] || continue
    if [ -n "$dyn" ] && [[ "$k" =~ ^($dyn) ]]; then continue; fi
    t=$(grep -oE "\b$k\b" "$SH" | wc -l); [ "$t" -gt "$n" ] || echo "$k"
done)
if [ -n "$dead" ]; then bad=$((bad + 1)); echo "  ✗ kullanılmayan motor metni:"; printf '%s\n' "$dead" | sed 's/^/      /'; fi
odd=$(printf '%s\n' "$defs" | awk '$1 % 2 { print $2 }')
if [ -n "$odd" ]; then bad=$((bad + 1)); echo "  ✗ TR ve EN'de sayısı eşit olmayan motor metni:"; printf '%s\n' "$odd" | sed 's/^/      /'; fi
wp() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
node "$(wp "$H/sozluk.js")" "$(wp "$JS")" || bad=$((bad + 1))     # her durum rozeti Terimler'de açıklanmış mı
node "$(wp "$H/olu.js")" "$(wp "$JS")" "$(wp "$REPO")" || bad=$((bad + 1))   # sözlükte kullanılmayan anahtar yok
node "$(wp "$H/yol.js")" "$(wp "$JS")" "$(wp "$SH")" || bad=$((bad + 1))     # "Ayarlar → …" yolları ayar ekranında var
node "$(wp "$H/yer.js")" "$(wp "$JS")" "$(wp "$SH")" || bad=$((bad + 1))     # TR ↔ EN yer tutucuları, port sınırı metinleri
node "$(wp "$H/motor-sozluk.js")" "$(wp "$JS")" "$(wp "$SH")" || bad=$((bad + 1))   # motor ↔ panel: aynı söz iki dilde de aynı (S5)
node "$(wp "$H/devrik.js")" "$(wp "$JS")" "$(wp "$SH")" || bad=$((bad + 1))  # Türkçe cümle yüklemle biter ("… daha önce." yok)
node "$(wp "$H/gecmis.js")" "$(wp "$JS")" "$(wp "$SH")" || bad=$((bad + 1))  # ayar geçmişinin sabit anahtarları panelde adıyla
node "$(wp "$H/siz.js")" "$(wp "$JS")" "$(wp "$SH")" || bad=$((bad + 1))     # hitap / iyelik dili yok ("sizin izinleriniz", "banlarsanız", "your")
node "$(wp "$H/durum-dosya.js")" "$(wp "${AG_REPO:-$REPO}")" || bad=$((bad + 1))   # durum dizininin her dosyası README'de (yedeklenir mi, kaldırılır mı)
node "$(wp "$H/sure.js")" "$(wp "$JS")" "$(wp "$SH")" || bad=$((bad + 1))      # hesaplanan süre dur / dur_text ile ("{0} saat" yok)
node "$(wp "$H/arac-dil.js")" "$(wp "${AG_REPO:-$REPO}")" || bad=$((bad + 1))  # araç / kurulum metni MSG_LANG'a uyar (tx / txf; AG_REPO: eski kopyayla sınama)
if [ "$bad" -eq 0 ]; then echo "Terim tutarlılığı: eski ad kalmadı"; exit 0; fi
echo "Terim tutarlılığı: $bad sorun"; exit 1
