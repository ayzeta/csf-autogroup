#!/bin/bash
# Tek kaynak bekçisi: aynı ekran öğesi tek çiziciden çıkar (standartlaştırma, 1.15.83).
# Bir kopya kalıbı tek çizicinin dışında yazılırsa düşer: o yer ortak bileşenden kopmuş, öbür ekranlardan ayrı görünebilir.
#   - durum rengi sınıfı (ag-pill-ban, -temp, -skip …) yalnız ST_CLS'te      → statePill / stAttr
#   - class="ag-pill" yalnız stAttr'da                                       → statePill / stAttr
#   - class="ag-cidr" (adres bağlantısı) yalnız cidrLink'te                  → cidrLink
#   - class="ag-ctag" (kapsayan ban etiketi) yalnız coverTag'de             → coverTag
#   - class="ag-count" (kart sayı rozeti), class="ag-pager" (sayfa çubuğu)   → countBadge, pagerHtml (1.15.85: üçü num()'suzdu)
#   - öğe eylemi düğmesi (data-act="unban|promote|chg|ban16…") elle yazılmaz → MI.* + miBtn (objItems / selfItems; 1.15.95:
#     aralık kartı ve IP kartı kendi düğmelerini kuruyordu, aynı geçici blok üç ekranda üç ayrı eylem sunuyordu)
# Kullanım: calistir.sh [ag.js yolu]  (eski kodla sınamak için başka dosya verilebilir)
set -u
D=$(cd "$(dirname "$0")/../.." && pwd)
J=${1:-$D/whm/assets/ag.js}
F=0
kural() {   # ad, desen, izinli satır deseni
  local out
  out=$(awk -v P="$2" -v A="$3" '
    /var ST_CLS = \{/ { inst = 1 }
    inst { if (/\};/) inst = 0; next }
    $0 ~ A { next }
    $0 ~ P { printf "  %d: %s\n", NR, substr($0, 1, 150) }' "$J")
  if [ -n "$out" ]; then echo "DÜŞTÜ: $1"; echo "$out" | head -8; F=$((F + 1)); else echo "GEÇTİ: $1"; fi
}
kural "durum rengi sınıfı yalnız ST_CLS'te" "ag-pill-(ban|temp|prom|part|skip|dw|leak|n|ok|bad|acc|warn|info)[^a-z-]" "^  function stAttr"
kural "rozet (class=\"ag-pill\") yalnız stAttr'da" "class=\"ag-pill[ \"]" "^  function stAttr"
# ihlal edilen servisler motorun tek cevabı (sorgu "att", aralık "attacks": ban sebepleri; günlükteki denemeler ayrı alanda "try" /
# "tries", 1.16.63). Ban
# penceresi ban geçmişini kendi sınıflamaz (önce yalnız ban geçmişine bakıyor, kartın gösterdiği denemeleri görmüyordu)
kural "ban penceresinin ihlal servisleri panelde sınıflanmaz (motorun att / attacks alanı)" "[.]bl [|][|] [[][]][)][.]forEach[(]function [(]x[)] [{] var k = svcOfReason" "^\$"   # köşeli sınıflarla: awk -v ters bölüleri yiyor, eski desen (\.bl \|\| \[\]…) geçersizdi ve kural hiç çalışmıyordu (1.16.63'te fark edildi)
kural "adres bağlantısı yalnız cidrLink'te" "class=\"ag-cidr\"" "^  function cidrLink"
kural "değiştirilebilen durum yalnız stLink'te (durumun kendisi tıklanır; ayrı \"Ne kapatılsın\" / \"Değiştir\" yok)" "class=\"ag-stlink\"" "^  function stLink"
kural "kaynak ayrıntısı düğmesi yalnız detBtn'de (sağlayıcı, kiralık liste, blok listesi aynı düğme)" "data-act=\"srcinfo\" data-v=\"[^\"]*\" aria-expanded" "^  function detBtn"
kural "AS rozeti yalnız asnB'de (sağlayıcı kartını açar; 1.15.131'de Kapsanan banlar listesi bgp.he.net'e gidiyordu)" "class=\"ag-asn[ \"]" "^  function asnB"
kural "kapsayan ban etiketi yalnız coverTag'de" "class=\"ag-ctag" "^  function coverTag"
kural "kart sayı rozeti yalnız countBadge'de (sayı num() ile)" "class=\"ag-count" "^  function countBadge"
kural "sağlayıcı satırı yalnız asnRow'da (1.15.87: Banlı sağlayıcılar kendi kopyasıydı)" "class=\"ag-asn-r\"" "^    return '<div class=\"ag-asn-r\">"
kural "izlenen birimin adresi yalnız pCidr'de (birim blok ya da aralık olabilir; 1.16.5'ten önce on yer öneke '.0/24' ekliyordu: aralık satırı çizilemezdi)" "\.prefix \+ '\.0/24'" "^  function pCidr"
kural "sayfa çubuğu yalnız pagerHtml'de (sayılar num() ile)" "class=\"ag-pager" "^    return '<div class=\"ag-pager\">"
# liste düzeni tek bileşen (1.15.164, kullanıcı kararı 2026-11-28): her liste ltPage'in sayfa çubuğuyla ('lpage'; Geçmiş 'evpage',
# eski kayıtları sunucudan yükler), arama kutusu ltSearch, sıralama başlığı ltTh. Önce "Daha fazla / Hepsini göster / Daralt" (lim,
# limFoot) dokuz listede, sayfa çubuğu dört listede, arama ve sıralama yalnız Aktif aralık banlarında kendi kopyasıyla
kural "liste sayfası yalnız ltPage'den (pagerHtml 'lpage'; Geçmiş 'evpage')" "pagerHtml[(]'" "pagerHtml[(]'(lpage|evpage)'|function pagerHtml"
kural "\"Daha fazla / Hepsini göster\" kısaltması yok (lim / limFoot)" "(limFoot|[^a-zA-Z_.]lim)[(]|data-act=\"lim" 'BU_DESEN_HICBIR_SATIRA_UYMAZ'
kural "liste arama kutusu yalnız ltSearch'te" "type=\"search\"" "class=\"ag-input ag-gq ag-lq\" type=\"search\" data-l="
# ortak arama kutusunun kimliği yok, odak data-l ile bulunur: FKEYS'te değilse sayfanın kendi yenilemesi (dakikalık durum yoklaması)
# yazarken odağı düşürür (1.15.164 gerilemesi; eski #ag-gq'nin kimliği vardı)
if grep -q "function ltSearch" "$J" && ! grep -E "var FKEYS = \[" "$J" | grep -q "'data-l'"; then echo "DÜŞTÜ: liste arama kutusu (data-l) yeniden çizimde odağını korumuyor (FKEYS)"; F=$((F + 1)); else echo "GEÇTİ: liste arama kutusu yeniden çizimde odağını korur (FKEYS data-l)"; fi
# Faz B (2026-11-28): "Şu an" alanı tek bileşen (nowChip) — Geçmiş satırı ve Kontrol edilecekler sütunu aynı işlev; eski açıklama
# sonundaki "şu an banlı" notu (stateNote) yok
kural "\"Şu an\" alanı yalnız nowChip'te" "class=\"ag-now\"" "return '<span class=\"ag-now\"><span class=\"ag-now-l\">"
kural "eski \"şu an\" notu (stateNote) yok" "stateNote[(]" 'BU_DESEN_HICBIR_SATIRA_UYMAZ'
# Faz B kart bölüm sırası tek kaynak: IP kartı ve aralık kartı gövdesi drSecs ile (Şu an → Açık bulgular → Kapsayanlar ve kurallar →
# Geçmiş / Aralığın içi → Etkisini ölç → Kim); önce IP kartı "Bu IP · Üst seviyeler · Kim", aralık kartı başlıksızdı
# BAN KURALLARI AÇIKLAMASI (1.16.51; kullanıcı: "panele bakan anlamıyor neyin ne olduğunu"): her yolun ne saydığı sütun başlığında
# (rp_h_<YOL>, iki dilde) ve devre dışı yol da cümlesini "etkin olsaydı" ile verir (önce yalnız "X devre dışı." — masaüstünde o da yoktu)
yb=0; for P in PERM SAME SLOW ALL; do [ "$(grep -o "rp_h_$P: '" "$J" | wc -l)" = 2 ] || { echo "DÜŞTÜ: rp_h_$P iki dilde yok"; yb=1; }; done
grep -q "esc(t('rp_h_' + P))" "$J" || { echo "DÜŞTÜ: kural tablosunun sütun başlığı yolun açıklamasını (rp_h_) yazmıyor"; yb=1; }
awk '/^  function rSentence\(/ { f = 1 } f && /sm_if/ { ok = 1 } f && /^  }/ { exit } END { exit !ok }' "$J" || { echo "DÜŞTÜ: devre dışı yolun cümlesi ne yapacağını söylemiyor (sm_if)"; yb=1; }
awk '/^  function rSum\(/ { f = 1 } f && /ag-ld-sp/ && /rp_/ { ok = 1 } f && /^  }/ { exit } END { exit !ok }' "$J" || { echo "DÜŞTÜ: özet cümleleri hangi yola ait olduklarını (yolun adı) söylemiyor"; yb=1; }
# BİRBİRİNİ BOZAN AYARLAR tek tablo (1.16.51): panel motorun tablosunu (CFG.cross) denetler; motorda tablo (CFG_CROSS) ve kayıtta çağrı
awk '/^  function cfgErrors\(/ { f = 1 } f && /CFG\.cross/ { ok = 1 } f && /^  }/ { exit } END { exit !ok }' "$J" || { echo "DÜŞTÜ: panel birbirini bozan ayarları motorun tablosundan (CFG.cross) denetlemiyor"; yb=1; }
{ grep -q '^cfg_cross_init$' "$D/csf_autogroup.sh" && [ "$(grep -c 'cfg_cross || {' "$D/csf_autogroup.sh")" -ge 2 ] && grep -qF 'cross\":[' "$D/csf_autogroup.sh"; } || { echo "DÜŞTÜ: motor çapraz kural tablosunu kayıtta / deneme turunda uygulamıyor ya da panele vermiyor"; yb=1; }
# CSF'e bağlı sınırlar ve tur aralığı (1.16.51): kural notları motorun lfd_perm / deny_old bilgisini, süre seçimi tur aralığını kullanır
awk '/^  function ldNotes\(/ { f = 1 } f && /CFG\.lfd_perm/ { a = 1 } f && /CFG\.deny_old/ { b = 1 } f && /^  }/ { exit } END { exit !(a && b) }' "$J" || { echo "DÜŞTÜ: kural notları CSF'e bağlı sınırları (lfd_perm, deny_old) söylemiyor"; yb=1; }
grep -q "u\[3\] === 'turn'" "$J" && grep -q "SLACK_BATCH_MIN: \[60, \[[^]]*\], 'slack_b0', 'turn'\]" "$J" || { echo "DÜŞTÜ: yalnız turda işlenen sürelerin seçenekleri tur aralığını söylemiyor"; yb=1; }
if [ "$yb" = 0 ]; then echo "GEÇTİ: kural yollarının açıklaması başlıkta, özet cümleleri yolun adıyla, devre dışı yol cümlesiyle"; else F=$((F + 1)); fi
nds=$(grep -c "var bh = drSecs(" "$J")   # 1.16.50: gövde değiştiyse yazılır (body._h); IP kartı, aralık kartı ve IPv6 kartı (1.19.1) drSecs'ten
if [ "$nds" != 3 ]; then echo "DÜŞTÜ: IP kartı, aralık kartı ve IPv6 kartı bölümleri drSecs'ten değil ($nds / 3)"; F=$((F + 1)); else echo "GEÇTİ: IP kartı ve aralık kartı bölüm sırası tek kaynaktan (drSecs)"; fi
# sağlayıcı kartı da aynı sırada (1.15.171; önce "İhlal eden IP'ler ve etkisi" başlığının altında ölçüm tablonun dibindeydi)
if awk '/^  function asnCardBody/ { f = 1 } f && /return drSecs[(]/ { ok = 1 } f && /^  }/ { exit } END { exit !ok }' "$J"; then echo "GEÇTİ: sağlayıcı kartı bölümleri drSecs'ten"; else echo "DÜŞTÜ: sağlayıcı kartı bölümleri drSecs'ten değil"; F=$((F + 1)); fi
kural "AbuseIPDB site bağlantısı yalnız abLink'te" "abuseipdb[.]com/check" "href=\"https://www[.]abuseipdb[.]com/' [+] [(]b === 32"
kural "sıralama başlığı yalnız ltTh'de" "data-act=\"[a-z]*sort\"" "data-act=\"lsort\" data-k=\"' [+] esc[(]id[)]"
kural "öğe eylemi düğmesi elle yazılmaz (MI.* + miBtn: menü, aralık kartı, IP kartı aynı öğeler)" 'data-(act|dr)="(unban|unignore|promote|forget|rewatch|chg|ban|ban16|ban24|banpfx|banforce)"' 'BU_DESEN_HICBIR_SATIRA_UYMAZ'
# susturulan öğenin eylemleri (1.16.17): Süreyi değiştir / Susturmayı bitir yalnız MI.ignchg / MI.unignore'da (actsIgn); önce Susturulanlar
# listesi kendi öğelerini, IP kartı kendi düğmesini yazıyordu, Geçmiş ve aralık kartında hiç yoktu
kural "susturma eylemleri yalnız MI'de (Süreyi değiştir data-chg, Susturmayı bitir)" "data-chg=\"1\"|act: 'unignore'" "^    (ignchg|unignore): function"
kural "kapsayan banın adı covName'den: ham CSF ayar adı (CC_DENY …) cümleye eklenmez" "'[ (]*CC_DENY(_PORTS)? '" 'BU_DESEN_HICBIR_SATIRA_UYMAZ'
kural "olay rozetinin adı evName'den (elle ban: türü yazıda da; renk tek başına okunmuyordu)" 'statePill[(]evSt[(]e[)], t[(]' 'BU_DESEN_HICBIR_SATIRA_UYMAZ'
# 1.19.15: elle banın türü olayın alanlarından (mode / ttl), olay renginden değil (elle ban renksiz: geçici ban da "Elle ban" yazıyordu)
kural "elle banın türü olay renginden okunmaz (evSt → ev_manual_ban_*)" "evSt[(]e[)]; return t[(]st === 'part' [?] 'ev_manual_ban_p'" 'BU_DESEN_HICBIR_SATIRA_UYMAZ'
# 1.19.15: kapsayan tam ban (adresin / birimin banını gereksiz kılan) tek ölçüt fullCovK — IPv4 kartı, IPv6 adres kartı, IPv6 birim satırı ve
# IPv6 menüsü. Önce IPv6 adresi yalnız cidr / asn'e, birim her "ban" durumuna (kiralık liste dahil) bakıyordu
kural "kapsayan tam ban ölçütü yalnız fullCovK'de (IPv6 kopyaları yok)" "k[.]t === 'cidr' [|][|] k[.]t === 'asn'[)] && k[.]m === 'all'|s[.]e === 'ban' [|][|] s[.]e === 'alw' [|][|]|nw[.]e === 'ban' [|][|] nw[.]e === 'alw'" 'BU_DESEN_HICBIR_SATIRA_UYMAZ'
nfc=$(grep -cE 'fullCovK[()]' "$J"); if [ "$nfc" -ge 5 ]; then echo "GEÇTİ: fullCovK IPv4 kartında ve IPv6 adres / birim / menüde ($nfc yer)"; else echo "DÜŞTÜ: fullCovK yeterli yerde değil ($nfc / 5: tanım, coverBits, u6Items, IPv6 adres kartı, v6Items)"; F=$((F + 1)); fi
# uygulama adımı (prov_apply) bitince ayarlar yeniden okunur (1.15.121): kayıttan hemen sonraki okuma uygulamanın yazdıklarını görmüyordu,
# Ayarlar kartı (birleşik dosyanın son yazımı) sayfa yenilenene kadar eski kalıyordu. Her prov_apply cevabının başarı ve hata işleyicisi CFG'yi boşaltır.
out=$(awk '/api\(.prov_apply.\)\.then\(/ { s = $0; for (i = 1; i <= 8 && (getline l) > 0; i++) s = s "\n" l; n = gsub(/CFG = null/, "&", s); if (n < 2) printf "  %d: %s\n", NR, substr($0, 1, 120) }' "$J")
if [ -n "$out" ]; then echo "DÜŞTÜ: prov_apply bitince ayarlar yeniden okunmuyor (CFG = null başarıda ve hatada)"; echo "$out" | head -4; F=$((F + 1)); else echo "GEÇTİ: prov_apply bitince ayarlar yeniden okunur"; fi
# indirilen liste dosyaları (izinli servisler, kiralık listeler) doğrudan "> dosya" ile yazılmaz: geçici dosya + mv (1.15.111; başka
# okuyucu — csfpost.sh'taki --apply ya da dışarıdan okuyan araç — "> dosya" önce boşalttığı için yazma anında boş / yarım dosya görebilir; TOOLS=dizin ile eski araçlarla sınanır)
out=$(grep -nE "> \"\\\$old\"([^.]|\$)" "${TOOLS:-$D/tools}/services-allow.sh" "${TOOLS:-$D/tools}/cloud-ban.sh" 2>/dev/null)
if [ -n "$out" ]; then echo "DÜŞTÜ: liste dosyası doğrudan yazılıyor (geçici dosya + mv olmalı)"; echo "$out" | head -4; F=$((F + 1)); else echo "GEÇTİ: liste dosyaları geçici dosya + mv ile yazılır"; fi
# grafik sınıfı panelde de (Geçmiş süzgeci, 1.15.131): evCls motorun AWK_EVC evcls'iyle aynı türleri aynı sınıfa koyar (sayı grafiktekiyle aynı)
SHF="${AG_SH:-$D/csf_autogroup.sh}"
a=$(grep -m1 "^AWK_EVC=" "$SHF" | grep -oE '"[a-z0-9_]+"\) *\?|"[a-z0-9_]+" *\?|== "[a-z0-9_]+"|"[A-Z][0-9]?"' | tr -d ' ?=)' | tr '\n' ' ')
j=$(awk '/^  function evCls\(e\)/ { p = 1 } p { print } p && /^  }/ { exit }' "$J" | grep -oE "=== '[a-z0-9_]+'|'[A-Z][0-9]?'" | sed "s/=== //" | tr -d "'" | tr '\n' ' ')
a=$(printf '%s' "$a" | tr -d '"')
if [ -z "$j" ] || [ "$a" != "$j" ]; then echo "DÜŞTÜ: evCls (panel) motorun AWK_EVC sınıflandırmasından farklı"; echo "  motor: $a"; echo "  panel: $j"; F=$((F + 1)); else echo "GEÇTİ: grafik sınıfı panelde ve motorda aynı"; fi
# liste indirilemedi sebebi (1.15.133): motorun her M_FE_* metninin panelde fe_* karşılığı var, panel kutusu ve uyarı bandı kodu feText'ten
# çevirir (önce yalnız "indirilemiyor" yazıyordu, sebep hiçbir yerde görünmüyordu)
m=$(grep -oE 'M_FE_[A-Z]+=' "$SHF" | sort -u | sed 's/M_FE_//; s/=//' | tr 'A-Z' 'a-z' | tr '\n' ' ')
miss=""; for k in $m; do grep -q "fe_$k: '" "$J" || miss+=" fe_$k"; done
nf=$(grep -c "feText(c.fail.e)\|feText(x.e)" "$J")
if [ -z "$m" ] || [ -n "$miss" ] || [ "$nf" -lt 2 ]; then echo "DÜŞTÜ: indirilemedi sebebi panelde yok (eksik:${miss:- -}, feText kullanımı $nf)"; F=$((F + 1)); else echo "GEÇTİ: indirilemedi sebebi motorda ve panelde aynı kodlar"; fi
# banı koyduran olay türleri (1.15.134): motorun EV_BAN_TYPES'ı ile panelin BAN_TYPES'ı aynı küme; panelde banın IP'leri (OWNERS.ev)
# yalnız BAN_IPS_TYPES'tan (önce aralığın IP taşıyan son kaydından: ban altında ihlal kaydı banın IP'leri sanılıyordu)
# T-3 (1.15.160): olay türü kümeleri TEK TANIM motorda (EV_BAN / IPS / WARN / NEW_TYPES), durum çıktısı "evtypes"; panelde tür listesi
# yazılmaz (evIn). Motorda uyarı türleri yalnız EV_WARN_TYPES tanımında.
mb=$(grep -m1 '^EV_BAN_TYPES=' "$SHF" | sed 's/^EV_BAN_TYPES="//; s/".*//' | tr '|' '\n' | sort | tr '\n' ' ')
pl=$(grep -cE "var (BAN_TYPES|BAN_IPS_TYPES|NEW_TYPES) = \[|'manual_unban', 'expire', 'limit_gone'|(BAN_TYPES|BAN_IPS_TYPES|NEW_TYPES)\.indexOf" "$J")
ow=$(grep -c "evIn('ips', e.type)) o.ev = e" "$J")
ej=$(grep -c '"evtypes":{"ban":"%s","ips":"%s","warn":"%s","new":"%s","health":"%s","fail":"%s"}' "$SHF")   # health: sağlık kaydı (1.16.18), fail: arıza başlangıcı (1.16.27)
mw=$(grep -v '^EV_WARN_TYPES=' "$SHF" | grep -v '^\s*#' | grep -c 'warnpfx|warn16|warn16t|skip_wl')
if [ -z "$mb" ] || [ "$pl" != 0 ] || [ "$ow" != 1 ] || [ "$ej" != 1 ] || [ "$mw" != 0 ]; then echo "DÜŞTÜ: olay türü kümeleri tek tanımda değil (panelde liste $pl, OWNERS.ev süzgeci $ow, durum evtypes $ej, motorda uyarı kopyası $mw)"; F=$((F + 1)); else echo "GEÇTİ: olay türü kümeleri motorda tek tanım, panel evtypes'tan ($mb)"; fi
# "servis kapalı mı" kararının UDP portları (1.15.134): yalnız svcLiveUdp'de (motorun svc_uports'u); başka yerde web için sabit UDP 443
# yazılmaz (aralık kartı QUIC'e bakmadan istiyordu) ve SSH portu sabit '22' değil, sunucudan (svcTcp)
out=$(grep -nE "=== 'web' \? \[443\]|k === 'ssh' \? String\(d\.ssh \|\| '22'\)|d\.ssh\)\.split\(','\)\.join\(', '\) : '22'" "$J")
lv=$(grep -c "function svcLiveUdp(k)" "$J")
if [ -n "$out" ] || [ "$lv" != 1 ]; then echo "DÜŞTÜ: servis portu kuralı kopyası (UDP 443 sabit ya da SSH '22'):"; echo "$out" | head -4; F=$((F + 1)); else echo "GEÇTİ: servis kapalı mı UDP kuralı tek yerde (svcLiveUdp), SSH portu sunucudan"; fi
# kartın altındaki düğme listeyi değiştirince (sayfa çubuğu, "Daha az") kart başı görünür olur (1.15.133: Aktif aralık banları, İzlenenler,
# sağlayıcı listesi sayfası kullanıcıyı sayfanın altında boşlukta bırakıyordu). pagerHtml'e verilen her eylem ve limless cardTop çağırır
acts=$(grep -oE "pagerHtml\('[a-z]+'" "$J" | sed "s/pagerHtml('//; s/'//" | sort -u)
miss=""; for a in $acts; do awk -v a="$a" '$0 ~ "^    " a ": function" { p = 1 } p { print; if (/^    [a-z0-9_]+: function/ && $0 !~ "^    " a ":") exit; if (++n > 12) exit }' "$J" | grep -q 'cardTop(el)' || miss+=" $a"; done
if [ -n "$miss" ]; then echo "DÜŞTÜ: listeyi değiştiren düğme kart başını göstermiyor (cardTop yok):$miss"; F=$((F + 1)); else echo "GEÇTİ: sayfa / kısaltma eylemleri kart başına döner ($(echo $acts))"; fi
# TEK DURUM (1.15.136): bir adresin şu anki durumu motorda yalnız obj_state'te (AWK_ST). Etkisini ölç'ün eski kendi hesabı (ipst),
# kaynak ayrıntısının izin / aralık / blok listesi hesabı geri gelmez; panelde IP kartının hükmü, kapsayan ban düzeyi ve izin kararı
# yalnız kayıttan (d.st), Etkisini ölç rozetleri stToks'tan
sx=$(grep -cE "function ipst\(|st = \"alw\"|\"deny24:\" : \"temp24:\"" "$SHF")
pv=$(awk '/^  function verdict\(d, mb\)/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -c "st.e === 'alw'")
pc=$(awk '/^  function coverBits\(d\)/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -c "(d.covers")
pa=$(grep -c "function fullAllow(d) { return d.st ? " "$J")
pi=$(awk '/^  function impState\(st\)/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -c "stToks(st)")
# 1.15.143: IP'nin kendi banı (ipOwnBan) ve IP kartının seviye satırları (lvBanOf, motor lookup "lvs") da kayıttan
po=$(awk '/^  function ipOwnBan\(ip, d\)/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -c "if (d.st)")
pl=$(awk '/^  function lvBanOf\(d, ip, cidr, bits\)/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -c "recCov(rec, cidr)")
if [ "$sx" != 0 ] || [ "$pv" != 1 ] || [ "$pc" != 0 ] || [ "$pa" != 1 ] || [ "$pi" != 1 ] || [ "$po" != 1 ] || [ "$pl" != 1 ]; then
    echo "DÜŞTÜ: şu anki durum tek kayıttan değil (motorda eski hesap $sx; hüküm kayıttan $pv; mb covers'tan $pc; izin kayıttan $pa; Etkisini ölç $pi; kendi banı $po; seviye satırı $pl)"; F=$((F + 1))
else echo "GEÇTİ: şu anki durum tek kayıttan (motor obj_state; IP kartı hükmü, kapsayan ban, izin, kendi banı, seviye satırları, Etkisini ölç)"; fi
# DÜŞME TARİHİ (P15, 1.15.143): Kontrol edilecekler satırının listeden düşme tarihi motorun "drop" alanı; panel tarih hesaplamaz
rd=$(awk '/^  function rvDrop\(e\)/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -cE "86400|review_days")
if [ "$rd" != 0 ]; then echo "DÜŞTÜ: düşme tarihini panel hesaplıyor (rvDrop'ta $rd satır gün hesabı)"; F=$((F + 1)); else echo "GEÇTİ: düşme tarihi motordan (rvDrop yalnız metni seçer)"; fi
# GEREKSİZ BAN (1.15.144): "bu ban zaten başka engelin içinde mi" tek işlev (grpCov). Satır etiketi ülke banını görürken Gereksizleşen
# banlar kartı ve toplu kaldırma yalnız g.pcov / g.under'a bakıyordu
gp=$(grep -c "g\.pcov || g\.under\|g\.under || g\.pcov" "$J"); gu=$(grep -c "filter(grpCov)" "$J")
if [ "$gp" != 0 ] || [ "$gu" != 2 ]; then echo "DÜŞTÜ: gereksiz ban kararı tek yerde değil (kendi denetimi $gp yer, grpCov süzgeci $gu)"; F=$((F + 1)); else echo "GEÇTİ: gereksiz ban kararı tek işlevden (grpCov)"; fi
# GÖRSEL DİL (P4, 1.15.145): renk yalnız durum çipi + önem işareti. Geçmiş rozet tablosunda (EV_ST) durum renkleri (perm / temp / prom /
# part / allow) yok — işlem olayları renksiz, tespit olayları önemle (warn / leak); izinli yeşil (ag-pill-ok), pembe "skip" rozet sınıfı yok;
# kırmızı (ban sınıfları) yalnız perm / temp / prom / part adlarında. Önce allow pembe (izinli de bulgu da), ban olayları kırmızı, part mavi
ev=$(awk '/^  var EV_ST = \{/ { p = 1 } p { print } p && /^  \};/ { exit }' "$J" | grep -cE "'(perm|temp|prom|part|allow)'")
sc=$(grep -c "allow: 'ag-pill-ok'" "$J"); sk=$(grep -c "ag-pill-skip" "$J" "${J%.js}.css" | awk -F: '{ s += $NF } END { print s }')
rd=$(grep -oE "[a-z]+: 'ag-pill-(ban|temp|prom|part)'" "$J" | cut -d: -f1 | sort -u | tr '\n' ' ')
# mail / Slack: aynı dil — engel olmayan şeye kırmızı, işleme mor / mavi / turkuaz / pembe, "tamam"a yeşil yok (önce sorun kırmızı, kalıcıya alma
# mor, elle ban kırmızı rozet)
ml=$(grep -cE '#(b91c1c|dc2626|7c3aed|0d9488|2563eb|db2777|047857)' "$SHF")
# 1.15.146: Geçmiş "şu an" notu satırın DURUM ÇİPİ (rengi tek durum kaydından, noteSt); tamam / açık / ölçüm renksiz (yeşil yalnız izinli)
# 1.15.149: SAĞLIK göstergesi (koruma bandının noktası ve CSF / lfd / Cron çipleri) önem ölçeğinin "iyi" ucu: yeşil ZORUNLU. 1.15.146'da
# renksiz (gri) yapılmıştı, çalışan koruma "durmuş" diye okundu (kullanıcı). Sağlayıcılar'daki katmanın "Açık" rozeti de aynı sınıf (gri
# "Açık" kapalıyla karışıyordu) → yeşil. "Bakılacak bir şey yok" çubuğu (okbar) bilgi: renksiz kalır
# Yeşil = izinli ya da iyi. Değişim oku (▲ / ▼) ve ban özetindeki "Açık kalır" bilgi: yeşil / amber değil (azalan ban "iyi" değil)
# 1.15.171: çip nowHtml'de (sağlayıcının "şu an"ı da aynı bileşen); nesnenin rengi yine noteSt'ten
ns=$(( $(grep -c "return nowHtml(noteSt(c), txt, c, sub)" "$J") * $(grep -c "addrPill(st, txt, t('st_tip')" "$J") )); okc=$(grep -cE '^\.ag-okbar .*--ag-ok\b|^\.ag-kpi-d\.(up|dn)[^}]*color: (#|var\(--ag-(ok|warn)\))|^\.ag-sum-k\.ok \{[^}]*--ag-ok\b' "${J%.js}.css")
hg=$(grep -cE '^\.ag-pulse i \{.*background: var\(--ag-ok\).*animation: ag-pulse|^\.st-bad \.ag-pulse \{.*\.ag-pulse i \{.*animation: none|^\.ag-hc\.ok \{.*color: var\(--ag-ok\)|^\.ag-st\.on \{ color: var\(--ag-ok\)' "${J%.js}.css")
[ "$ns" = 1 ] && [ "$okc" = 0 ] && [ "$hg" = 4 ] || ml=$((ml + 1000))
if [ "$ev" != 0 ] || [ "$sc" != 1 ] || [ "$sk" != 0 ] || [ "$rd" != "part perm prom temp " ] || [ "$ml" != 0 ]; then
    echo "DÜŞTÜ: görsel dil standardı bozuk (Geçmiş rozetinde durum rengi $ev; izinli yeşil $sc; pembe sınıf $sk; kırmızı adlar: $rd; mailde eski renk $ml satır)"; F=$((F + 1))
else echo "GEÇTİ: görsel dil — renk yalnız durum çipi ve önem işareti"; fi
# Engelli rozeti DOLU (1.15.149): kalıcı / kalıcıya alındı / süreli rozetin zemini kırmızı (soluk pembe zemin kısmi banın çerçevesinden
# ayırt edilmiyordu, canlıda "elle" tam ban çerçeveli göründü); kısmi şeffaf
fl=$(grep -cE '^\.ag-pill-(ban|prom|temp) \{ background: var\(--ag-d-(ban|prom|temp-t)\); color: #fff' "${J%.js}.css")
if [ "$fl" != 3 ]; then echo "DÜŞTÜ: engelli rozeti dolu değil ($fl / 3)"; F=$((F + 1)); else echo "GEÇTİ: engelli rozeti dolu kırmızı, kısmi çerçeveli"; fi
# SAHİP ADI tek kısaltma kuralı (1.15.149): "tanıtıcı - Ad, ÜLKE" kısaltması yalnız shortName'de; Geçmiş sahibi listelerle aynı kaynaktan
# (ownerOf). Önce 4 kopya vardı; biri "AS28126 - BRISANET"i "- BRISANET" yaptı, Geçmiş olaydaki eski metni ham basıyordu
sn=$(grep -c "replace(/^\[^ \]+ - /" "$J"); so=$(grep -c "var oc = /^\\\\d/.test(e.cidr || '') && !/:/.test(e.cidr) ? ownerOf(" "$J")   # IPv6 öğesinin sahibi yok (1.19.12)
if [ "$sn" != 0 ] || [ "$so" != 1 ]; then echo "DÜŞTÜ: sahip adı kısaltması tek işlevde değil (kopya $sn, Geçmiş sahip haritasından $so)"; F=$((F + 1)); else echo "GEÇTİ: sahip adı tek kısaltma kuralından, Geçmiş listelerle aynı kaynaktan"; fi
# Geçmiş: geniş kapsamanın ban altında ihlali (aralıksız, tek IP) satırın adresi olarak çizilir (1.15.149; önce adressiz ve menüsüzdü)
ua=$(grep -c "if (!e.cidr && e.type === 'under_ban' && e.ips && e.ips.length === 1" "$J")
if [ "$ua" != 1 ]; then echo "DÜŞTÜ: aralıksız ban altında ihlal satırı adressiz"; F=$((F + 1)); else echo "GEÇTİ: aralıksız ban altında ihlal satırı IP'siyle"; fi
# Açılır bölüm işareti (1.15.149): panelin her <details> sınıfı ▸ / ▾ işaret kuralında (ag-im-more kendi işaretini çizer). Önce summary block
# olunca tarayıcı üçgeni kayboluyordu, açılır bölüm düz başlık gibi duruyordu
dm=""; for c in $(grep -oE '<details class="ag-[a-z0-9-]+' "$J" | sed 's/.*class="//' | sort -u); do
    [ "$c" = ag-im-more ] && continue; grep -qF ".$c[open] > summary::before" "${J%.js}.css" || dm+="$c "; done
if [ -n "$dm" ]; then echo "DÜŞTÜ: açılır bölüm işaretsiz: $dm"; F=$((F + 1)); else echo "GEÇTİ: her açılır bölümde ▸ / ▾ işareti"; fi
# İzin / yoksayma ayrımı (1.15.149): kartlar "İzin listesi" satırına yalnız izin kaydı yazar; lfd'nin yoksayma kaynakları (wlKind) ayrı satırda,
# doğrulanamayan ters DNS / ülke (wl_retry) not olarak. Önce aralık kartı d.wl'yi süzmeden basıyordu (canlıda 103.47.145.0/24 "İzin listesi:
# csf.rignore"); sonuç cümlesi kaynak adını ilk ":"de kesiyordu ("csf.allow (tcp in d=1")
w1=$(grep -c "fact(t('l_wl'), d.wl ? addrHtml(d.wl, cidr)" "$J"); w2=$(grep -c "String(d.wl || '').replace(/:\.\*\$/, '')" "$J"); w3=$(grep -c "wlKind(d.wl)" "$J")
if [ "$w1" != 0 ] || [ "$w2" != 0 ] || [ "$w3" -lt 3 ]; then echo "DÜŞTÜ: izin / yoksayma ayrımı (ham satır $w1, ilk ':'de kesme $w2, wlKind $w3)"; F=$((F + 1)); else echo "GEÇTİ: kartlarda izin listesi yalnız izin kaydı; yoksayma ve doğrulanamayan ayrı"; fi
# Veri metni kesilmez (1.15.150, kullanıcı: "hiç kesmeyelim uzun yazsın"; "Google …" yanında boşluk varken kesiliyordu): CSS'te "…" ile
# kesen tek kural uygulama başlığı (.ag-title h1); panel kodunda metni "…" ile kısaltan yer yok
el=$(grep -c "text-overflow: *ellipsis" "${J%.js}.css"); eh=$(grep -c "^  \.ag-title h1 {.*text-overflow: ellipsis" "${J%.js}.css"); ej=$(grep -cE "slice\(0, ?[0-9]+\) ?\+ ?'…'|\.slice\(0, ?[0-9]+\) \+ '\.\.\.'" "$J")
if [ "$el" != 1 ] || [ "$eh" != 1 ] || [ "$ej" != 0 ]; then echo "DÜŞTÜ: veri metni kesiliyor (CSS ellipsis $el, başlık $eh, JS kesme $ej)"; F=$((F + 1)); else echo "GEÇTİ: veri metni kesilmez, sığmazsa alt satıra geçer"; fi
# KART TUTARLILIĞI (1.15.150, canlı göz denetimi): (1) kart başlığında ve Ülke satırında ülke adıyla ("MY" ne?); (2) sahip kartta bir kez
# (başlık; Kim → Sahip yalnız başlıkta yoksa); (3) kendi tam banıyla kapalı izlenen blokta "Kalıcı yap / İzlemeyi yeniden başlat" yok;
# (4) AbuseIPDB bildirim sayısı tek metinden (sıfırda "son 90 günde bildirim yok"); (5) izlenen ama banlı olmayan blokta "Kalıcı yap"
# değil "Bloğu kalıcı banla"; (6) elle ban ihlal sayılmaz ("yukarıdaki ihlallerin hepsi kesiliyor" demez)
# 1.16.19: üç kartın başlığı tek kurucudan (drSub; alanların kardeşliği kardes.js'te). Sahip satırı (Kim → Sahip) yalnız karışık sahipli
# aralığın dökümü; tek sahip ve "sağlayıcı yok" başlıkta
k1=$(grep -cE "drSub\('(ip|rg|asn)', " "$J"); [ "$(grep -c "ownerHtml(o, null, false, false, true)" "$J")" = 1 ] || k1=x; k1b=$(grep -c "t('lv_cc'), ccTag(" "$J")
k2=$(grep -c "fact(t('l_owner'), mixH)" "$J"); k2b=$(grep -c "fact(t('l_owner')" "$J")
k3=$(grep -c "if (watchHeld(k)) return \[MI.forget(k)\];" "$J")   # k = izleme anahtarı (blok öneki ya da aralığın CIDR adresi; 1.16.5)
k4=$(grep -c "t('ab_rep'\|t('ab_rep_w'" "$J"); k4b=$(grep -c "abRep(a)" "$J")
k5=$(grep -c "label: tempAt(cid) ? t('promote') : t('ban24_perm')" "$J")   # 1.16.23: her genişlikte (cid = blokta a.b.c.0/24, ötekilerde CIDR)
k6=$(grep -c "Object.keys(A).filter(function (k) { return !manualOnly(k); })" "$J"); grep -q "return /^csf_autogroup:/.test(x.why || ''); }));" "$J" || k6=x
# (7) sağlayıcı kartı: başlık öteki kartlar gibi (ülke adıyla), servis dağılımı bir kez, kuralın kesmediği servis notu yalnız ihlal varken ya da banlıyken
k7=$(grep -c "k = t('asc_kind'); o = { me: 1, cc: ai.cc, name: ai.name }" "$J"); k7b=$(grep -c "(top.svc ? '<div>' + esc(t('p_svc'" "$J")
k7c=$(grep -c "known.length && (open2.length || ctx.banned)" "$J")
# (8) geçici banın kalan süresi "Kendi banı" satırında (yalnız açılır CSF satırının içindeydi)
[ "$(grep -c "statePill('temp', t('l_temp')) + (d.tleft > 0 ?" "$J")" = 1 ] || k7c=x
# 1.15.152: blokları birden çok sağlayıcıya ait aralıkta başlık tek sağlayıcı yazmaz (oa yok), Sahip satırı sağlayıcıları sayar
[ "$(grep -c "oa = mixH ? null :" "$J")" = 1 ] || k2b=x
if [ "$k1" != 5 ] || [ "$k1b" != 2 ] || [ "$k2" != 1 ] || [ "$k2b" != 1 ] || [ "$k3" != 1 ] || [ "$k4" != 1 ] || [ "$k4b" -lt 2 ] || [ "$k5" != 1 ] || [ "$k6" != 1 ] || [ "$k7" != 1 ] || [ "$k7b" != 0 ] || [ "$k7c" != 1 ]; then
    echo "DÜŞTÜ: kart tutarlılığı (başlık ülke adı $k1, Ülke satırı $k1b, sahip tekrarı $k2/$k2b, banlı izleme $k3, AbuseIPDB metni $k4/$k4b, Kalıcı yap adı $k5, elle ban ihlal $k6, sağlayıcı kartı $k7/$k7b/$k7c)"; F=$((F + 1))
else echo "GEÇTİ: kart tutarlılığı (ülke adıyla, sahip bir kez, banlı blokta izleme, AbuseIPDB sıfır bildirim, ban eylemi adı, elle ban ihlal değil)"; fi
# SERVİS ↔ PORT HARİTASI (T-2, 1.15.148): panel portları motordan okur (durum JSON svcp / svcpu); kendi tablosu (SVC_TCP / SVC_UDP) yok.
# Motorda kısmi banın UDP portları yalnız svc_wudp'de (part_ports'ta sabit 443 / 53 yok)
pt=$(grep -cE "SVC_TCP|SVC_UDP" "$J"); pu=$(awk '/^part_ports\(\) \{/ { p = 1 } p { print } p && /^\}/ { exit }' "$SHF" | grep -cE '"(443|53)"|,\}443|,\}53')
if [ "$pt" != 0 ] || [ "$pu" != 0 ]; then echo "DÜŞTÜ: servis-port haritası tek tanımda değil (panel tablosu $pt satır; part_ports sabit UDP $pu)"; F=$((F + 1))
else echo "GEÇTİ: servis-port haritası motordan (svc_ports / svc_wudp → svcp / svcpu)"; fi
# S4 (1.17.11): panelin port YAZAN iki işlevi (çipin altındaki port metni svcPorts; "servis kapalı mı" kararının UDP portları
# svcLiveUdp) kendi içinde port sayısı taşımaz — hepsi durum JSON'undan (svcp, svclu = motorun svc_ports / svc_uports). Önce web, FTP,
# cPanel, DNS portları svcPorts'ta sabit metindi; svcLiveUdp 53 ve 443'ü kendisi yazıyordu
sp=$(awk '/^  function svcPorts\(/ { p = 1 } p { print } p && /^  }/ { exit }' "$J" | grep -v '^ *//' | grep -cE "[^0-9a-zA-Z_][0-9]{2,5}[^0-9]")
sl=$(grep -E "^  function svcLiveUdp\(" "$J" | grep -cE "\[[0-9]+\]|[^0-9a-zA-Z_][0-9]{2,5}[^0-9]")
sm=$(grep -c '"svclu":{' "$SHF")
if [ "$sp" != 0 ] || [ "$sl" != 0 ] || [ "$sm" -lt 1 ]; then echo "DÜŞTÜ: panelde sabit servis portu (svcPorts $sp satır, svcLiveUdp $sl; motorda svclu $sm)"; F=$((F + 1))
else echo "GEÇTİ: panelin port metni ve UDP kuralı motordan (svcPorts / svcLiveUdp sabit port taşımaz; svclu = svc_uports)"; fi
# İZLEME SINIRI (M-K, 1.15.143): "blok izleniyor mu" tek ölçüt (watch_cut). Sınırı kendisi hesaplayan yer (WATCH_DAYS days ago)
# ya da İzlenenler listesinin eski gün hesabı (ret - age >= 0; yaz saati geçişinde IP kartından bir gün ayrışıyordu) geri gelmez
# 1.18.6: sınır date programı olmadan hesaplanır (days_ago "$WATCH_DAYS"); eski yazım (date -d "… days ago") da geri gelmez
wc=$(grep -c 'days_ago "\$WATCH_DAYS"' "$SHF"); wa=$(( $(grep -c 'ret - age >= 0' "$SHF") + $(grep -c 'WATCH_DAYS days ago' "$SHF") ))
if [ "$wc" != 1 ] || [ "$wa" != 0 ]; then echo "DÜŞTÜ: izleme sınırı tek yerde değil (sınırı hesaplayan $wc yer, eski gün hesabı $wa)"; F=$((F + 1))
else echo "GEÇTİ: izleme sınırı tek ölçüt (watch_cut)"; fi
# SÜRÜM ŞERİDİ (1.15.152): sayfa eski dosyalarla açıkken (yüklenen sürüm BOOT.version ≠ sunucunun S.version) başlığın üstünde "yenile"
# şeridi; önce başlık yeni sürümü yazıp ekran eski CSS / JS ile çalışıyordu
if [ "$(grep -c "BOOT.version !== S.version" "$J")" != 1 ] || [ "$(grep -c "return verStale() + '<div class=\"ag-head\">" "$J")" != 1 ]; then echo "DÜŞTÜ: eski dosyalarla açık sayfa için sürüm şeridi yok"; F=$((F + 1))
else echo "GEÇTİ: eski dosyalarla açık sayfa sürüm şeridiyle yenilenmeyi ister"; fi
# TUR ANI (1.15.154): sunucu saati farkı isteğin gönderildiği ana göre (cevap anına göre ~10 sn kayıyordu) ve tur anı yoklaması yoldaki
# isteği beklemez; ikisi yokken 6 sn'lik tur panelde hiç "çalışıyor" görünmedi (canlı ölçüm 2026-11-27 20:00). 1.15.156: "çalışıyor"
# hafif runstate ucundan (motorun tur işareti; durum çıktısı turdan uzun sürer). Davranış testi tests/saat (gerçek nextLeft ile tik).
if [ "$(grep -c "CLOCK = d.now - sent;" "$J")" != 1 ] || [ "$(grep -c "CLOCK = d.now - Date.now()" "$J")" != 0 ] || [ "$(grep -c "if (REF_P) refreshNow(); else refresh();" "$J")" != 1 ] || [ "$(grep -c "api('runstate')" "$J")" != 1 ]; then echo "DÜŞTÜ: tur anı yoklaması saat kaymasına ya da yoldaki isteğe takılıyor"; F=$((F + 1))
else echo "GEÇTİ: tur anı yoklaması doğru saatte, yoldaki isteği beklemeden"; fi
# KURAL METNİ (P4, 1.15.157): bir banın / listenin neyi kapattığı panelde ruleText, motorda (mail, Slack, düz metin sorgu) rule_text —
# aynı sözler: "kapalı: Web" · "her şey kapalı" · "her şey kapalı, açık: SSH". Önce ~20 biçim vardı ("kısmi · Web", "Kapalı: Web",
# "yalnız Web kapalı", "sağlayıcı banı: port listesi (Web)", "kısmi aralık banı · TCP 22", "her şey, açık kalan: …"). Sözlükte (Terimler
# dahil) kısa kural kalıbı yalnız rule_* anahtarlarında (kural-metni.js); t('rule_…') yalnız ruleText'te; motorda M_RULE_* yalnız rule_text'te
# ve "kapalı: %s" yalnız M_RULE_SVC'de.
E="$D/csf_autogroup.sh"
rt=$(grep -cE "t\('rule_(svc|all|exc|none)'" "$J"); rtl=$(grep -nE "t\('rule_(svc|all|exc|none)'" "$J" | grep -vc "function ruleText\|return mode === 'all' || (mode === 'exc' && !list)")
km=$(command -v node >/dev/null 2>&1 && node "$D/tests/tek-kaynak/kural-metni.js" "$J" >/dev/null 2>&1; echo $?)
mr=$(grep -v '^\s*M_\|^\s*#' "$E" | grep -o 'M_RULE_[A-Z]*' | wc -l); mrl=$(awk '/^rule_text\(\) \{/ { f = 1 } f && /^\}/ { f = 0 } !f && !/^[[:space:]]*M_/ && !/^[[:space:]]*#/' "$E" | grep -c 'M_RULE_SVC\|M_RULE_EXC\|M_RULE_NONE')
mk=$(grep -E '^\s*M_\w+=' "$E" | grep -v 'M_RULE_SVC=' | grep -cE '(kapalı|[Cc]losed|[Bb]locked): %s|açık kalan: %s|left open: %s')
if [ "$rt" -lt 1 ] || [ "$rtl" != 0 ] || [ "$km" != 0 ] || [ "$mr" -lt 1 ] || [ "$mrl" != 0 ] || [ "$mk" != 0 ]; then
  echo "DÜŞTÜ: kural metni tek kaynaktan değil (ruleText dışı t('rule_') $rtl; sözlükte eski kalıp: $([ "$km" = 0 ] && echo yok || echo var); motorda rule_text dışı M_RULE $mrl; eski kalıplı ileti $mk)"
  [ "$km" != 0 ] && node "$D/tests/tek-kaynak/kural-metni.js" "$J" | sed 's/^/    /' | head -n 20
  F=$((F + 1))
else echo "GEÇTİ: kural metni panelde ruleText, mail / Slack'te rule_text — aynı sözler, Terimler dahil"; fi
# DURUM ADI (P4, 1.15.159): aynı kapatan kaydı için tablo hücresi (stText) = rozet (impState); ikisi de keyTok → tokText (durum-adi.js)
if command -v node >/dev/null 2>&1; then
  da=$(node "$D/tests/tek-kaynak/durum-adi.js" "$J" 2>&1); [ $? = 0 ] && echo "$da" | tail -n 1 || { echo "$da" | grep -E '✗|DÜŞTÜ' | head -n 15; F=$((F + 1)); }
  # AYNI ARALIKTA İKİ BAN (1.15.174): Şu an kalıcı satırı seçer, aralık kartı iki banı da yazar (iki-ban.js)
  ib=$(node "$D/tests/tek-kaynak/iki-ban.js" "$J" 2>&1); [ $? = 0 ] && echo "$ib" | tail -n 1 || { echo "$ib" | grep -E '✗|DÜŞTÜ' | head -n 15; F=$((F + 1)); }
  # BİRİM TÜRÜ (1.16.5): blok / duyurulan aralık / ağ / geniş ağ × rozet adı, ipucu, ban türü ipucu, menü etiketi, izleme kuralı (birim-turu.js)
  bt=$(node "$D/tests/tek-kaynak/birim-turu.js" "$J" 2>&1); [ $? = 0 ] && echo "$bt" | tail -n 1 || { echo "$bt" | grep -E '✗|DÜŞTÜ' | head -n 15; F=$((F + 1)); }
  # KARDEŞ TUTARLILIĞI (1.16.17): Banı değiştir her aralık genişliğinde, susturma eylemleri tek kaynak, Ayarlar bölümleri çizilen
  # ayarlardan, uyarı süresi ölçütü tek işlev (kardes.js)
  kd=$(node "$D/tests/tek-kaynak/kardes.js" "$J" 2>&1); [ $? = 0 ] && echo "$kd" | tail -n 1 || { echo "$kd" | grep -E '✗|DÜŞTÜ' | head -n 15; F=$((F + 1)); }
fi
# TUR İŞLERİNİN ADI (1.16.17): motorun turun kaydına yazdığı her iş (RF_JOBS: rf_mark TÜR ya da RF_JOBS+="…TÜR") panelde rj_<TÜR> ile
# adlanır (TR ve EN); Tur süresi ipucu işi sözlükten tanır, elle liste tutmaz. Önce liste beş işti, blok listesi yoklaması ("bkl") atılıyordu
rjm=""; for k in $(grep -oE 'rf_mark [a-z]+|RF_JOBS\+="\$\{RF_JOBS:\+,\}[a-z]+' "$SHF" | grep -oE '[a-z]+$' | sort -u); do
    [ "$(grep -cE "(^|[ ,{])rj_$k: '" "$J")" -ge 2 ] || rjm+=" $k"; done
rjl=$(grep -cE "\[('[a-z]+', )+'imu'\]\.indexOf\(k\)" "$J")
if [ -z "$rjm" ] && [ "$rjl" = 0 ]; then echo "GEÇTİ: tur işlerinin adı — motorun her işi panel sözlüğünde (TR + EN), elle iş listesi yok"
else echo "DÜŞTÜ: tur işlerinin adı — sözlükte (TR + EN) olmayan iş:${rjm:- yok}; elle iş listesi $rjl (0 olmalı)"; F=$((F + 1)); fi
# AYAR TABLOSUNUN "ŞU AN" SÜTUNU (1.16.17): kayıt satırları aynı alanları taşır (sayı · en eskisi …): ban geçmişinin en eskisi motorda
# (bl_oldest) vardı, panel göstermiyordu. Kiralık / izinli servis satırı uyarı süresini aşan listeyi söyler (motor rf.*.over; ASN, sahip,
# Imunify satırları gibi)
so=$(grep -c "EV.bl_oldest" "$J"); sb=$(grep -cE "stb_bl_now: '[^']*(en eskisi|oldest) \{1\}" "$J"); sl=$(grep -cE "stb_lst_over" "$J"); sw=$(grep -c "warn: lstBad(RF\.\(cloud\|svc\))" "$J")
if [ "$so" -ge 1 ] && [ "$sb" = 2 ] && [ "$sl" -ge 3 ] && [ "$sw" = 2 ]; then echo "GEÇTİ: ayar tablosunun Şu an sütunu — ban geçmişinin en eskisi, kiralık / izinli servis satırında uyarı süresini aşan liste"
else echo "DÜŞTÜ: ayar tablosunun Şu an sütunu — EV.bl_oldest $so (≥1), stb_bl_now en eskisiyle $sb (2), stb_lst_over $sl (≥3), lstBad uyarısı $sw (2)"; F=$((F + 1)); fi
# UYARI SÜRESİ ÖLÇÜTÜ TEK İŞLEV (1.16.17): listenin "uyarı süresinden uzun süredir indirilemiyor" kararı panelde yalnız failOld'da (şerit ve
# Sağlayıcılar katman kartı); önce katman kartı kiralık listede her hatayı sayıyor, izinli serviste kendi kopyasını yazıyordu
fo=$(grep -cE 'filter\(function \(x\) \{ return x\.e( &&[^}]*86400)?; \}\)' "$J"); fu=$(grep -cE 'filter\(failOld\(' "$J")
if [ "$fo" = 0 ] && [ "$fu" -ge 4 ]; then echo "GEÇTİ: uyarı süresi ölçütü tek işlev (failOld, $fu kullanım)"
else echo "DÜŞTÜ: uyarı süresi ölçütü — kendi ölçütüyle süzen $fo yer (0 olmalı), failOld kullanımı $fu (≥4)"; F=$((F + 1)); fi
# motor: otomatik aralık banının günlük / bildirim satırları birimin adını parametre alır ("(%s)": aralık, ağ, geniş ağ — unit_word); birim
# adı yalnız unit_word'den (M_LV_* başka yerde okunmaz). Önce hepsi "aralık banı" yazıyordu
E=${ENGINE:-$D/csf_autogroup.sh}
bu=$(grep -cE '^  M_RNG_(OK|TOK|POK|B|TB|PB)="[^"]*\(%s\)' "$E"); bw=$(grep -E 'M_LV_(BLK|PFX|NET|WID)' "$E" | grep -vE '^  M_LV_|^unit_word\(\)|REPLY="\$M_LV_' | grep -c .)
if [ "$bu" = 12 ] && [ "$bw" = 0 ]; then echo "GEÇTİ: motor birim adı — otomatik ban satırları birimin adıyla, ad yalnız unit_word'den"
else echo "DÜŞTÜ: motor birim adı — birim adlı satır $bu / 12, unit_word dışında M_LV_ okuyan $bw satır"; grep -nE 'M_LV_(BLK|PFX|NET|WID)' "$E" | grep -vE ':  M_LV_|unit_word\(\)|REPLY="\$M_LV_' | head -n 5 | cut -c1-160; F=$((F + 1)); fi
# csf.deny SATIR TARİHİ tek tanım (P2 M-A, 1.15.173): " - Sat Sep 26 12:00:00 2026" kalıbı motorda yalnız RE_DATE (bash) ve AWK_DEP'te
# (deny_t / deny_cut). Önce altı kopya vardı (parse_deny ld, ban geçmişi, datekey, iki de(), bash'te dört re_d / sed / glob); satır
# sonunda boşluk ya da CR olunca ya da haftanın günü yazılmamışsa biri tarih görüyor öteki görmüyordu. Apache error_log'un
# "[Tue Oct 20 … 2026]" biçimi (AWK_DK, köşeli parantezle başlar) ayrı biçim, sayılmaz
dd=$(grep -nE '\[A-Z\]\[a-z\](\[a-z\]|\{2\}) +\[A-Z\]\[a-z\](\[a-z\]|\{2\})' "$SHF" | grep -vE "^[0-9]+:(RE_DATE='|    if \(!match\(x, /- \[A-Z\]|function deny_cut\(x\) \{)" | grep -vF '/^\[[A-Z]')
dk=$(grep -cE 'function (ld|de|datekey)\(' "$SHF")
if [ -n "$dd" ] || [ "$dk" != 0 ]; then echo "DÜŞTÜ: csf.deny tarih kalıbı tek tanımın dışında (eski çözücü işlevi $dk):"; echo "$dd" | cut -c1-150 | head -6; F=$((F + 1))
else echo "GEÇTİ: csf.deny satır tarihi tek tanımdan (RE_DATE / AWK_DEP deny_t, deny_cut)"; fi
# ve tek tanım kenar satırlarda bash ile awk'ta aynı tarihi verir (sonda boşluk, CR, tek haneli gün; haftanın günü yoksa ikisi de yok)
if grep -q "^AWK_DEP='" "$SHF"; then
  eval "$(grep -E "^RE_DATE='" "$SHF")"; eval "$(awk "/^AWK_DEP='/ { p = 1 } p { print } p && /^'\$/ { exit }" "$SHF")"
  bad=""; for l in "1.2.3.4 # lfd: x - Sat Sep 26 12:00:00 2026" "1.2.3.5 # lfd: x - Sat Sep 26 12:00:00 2026  " $'1.2.3.6 # lfd: x - Sat Sep 26 12:00:00 2026\r' \
                  "1.2.3.7 # x - Sun Sep  6 09:05:01 2026" "1.2.3.8 # lfd: x - Sep 26 12:00:00 2026"; do
    b=0; [[ "$l" =~ $RE_DATE ]] && b=$(LC_ALL=C TZ=UTC date -d "${BASH_REMATCH[1]}" +%s)
    a=$(printf '%s\n' "$l" | LC_ALL=C TZ=UTC awk "$AWK_DEP"'{ print deny_t($0) "|" deny_cut($0) }')
    c=$(printf '%s' "${a#*|}" | tr -d '\r'); [ "${a%%|*}" = "$b" ] && { [ "$b" = 0 ] || [[ "$c" == *" x" ]]; } || bad+=" ${l%% *}(bash $b, awk ${a%%|*}, '$c')"
  done
  if [ -n "$bad" ]; then echo "DÜŞTÜ: csf.deny tarih tanımı kenar satırda ayrışıyor:$bad"; F=$((F + 1)); else echo "GEÇTİ: csf.deny tarih tanımı kenar satırlarda bash ve awk'ta aynı"; fi
fi
# OTOMATİK BAN TEK İŞLEVDEN (1.16.7): turun kendiliğinden koyduğu her ban — blok (/24) dahil — lv_unit → lv_pick → range_auto akışından
# geçer; tur bölümünde "önek.0/24"e doğrudan csf -d / -td yazan döngü kalmaz. Önce blok iki ayrı döngüde (kalıcı tekiller, geçici yollar)
# kendi kararını, korumalarını ve kalıcıya alma kuralını ayrıca yazıyordu; üst seviyelere gelen her ayar blokta yeniden kodlanıyordu
bd=$(grep -cE 'csf_run -t?d "\$\{prefix\}\.0/24"' "$SHF"); bl=$(grep -cE '^for prefix in .*lv_unit B24 ' "$SHF")
# IPv6 otomatik banı kendi yolunda (v6_auto, V7a 1.19.12; 1.19.17'den beri her seviye tek değerlendiricide v6_unit; IPv4 işlevlerine IPv6
# verilmez): ban komutları orada sayılır
br=$(awk '/^(range_auto|ra_b24|v6_unit)\(\) \{/ { f = 1 } f && /csf_run -t?d "\$c"/ { n++ } f && /^\}/ { f = 0 } END { print n + 0 }' "$SHF")
bo=$(grep -cE 'csf_run -t?d "\$c"' "$SHF")
if [ "$bd" = 0 ] && [ "$bl" = 1 ] && [ "$br" -ge 3 ] && [ "$br" = "$bo" ]; then echo "GEÇTİ: otomatik ban tek işlevden — blok dahil her seviye lv_unit → range_auto ($br ban komutu, hepsi orada)"
else echo "DÜŞTÜ: otomatik ban tek işlevden — tur bölümünde bloğa doğrudan ban $bd satır, blok adımı $bl (1 olmalı), range_auto içindeki ban komutu $br / dosyadaki $bo"
    grep -nE 'csf_run -t?d "\$\{prefix\}\.0/24"' "$SHF" | head -n 4 | cut -c1-150; F=$((F + 1)); fi
# KARTIN SEVİYE SATIRI — TEK KAYNAK (1.16.12). Motor: birimin yol listesi yalnız lv_pp'den (bloğun ayrı b24_card'ı, üst seviyelerin tek
# yollu lv_card özeti yok); IP kartı ve aralık kartı aynı işlevi çağırır. Panel: sayım cümlesi yalnız lvPaths'te (yol sözleri lv_c_* başka
# yerde okunmaz; tek yollu lv_pnet / lv_net / lv_wnet cümleleri ve lvCnt yok)
kd=$(grep -cE '^lv_pp\(\) \{' "$SHF"); ke=$(grep -cE '(^| )(b24_card|lv_card)( |\(\))' "$SHF"); kc=$(grep -cE '(^|[ ;{(])lv_pp (B24|N16|PFX|WID) ' "$SHF")
ki=$(awk '/^do_inside\(\) \{/ { f = 1 } f && /lv_pp (B24|N16|PFX|WID) / { n++ } f && /^\}/ { f = 0 } END { print n + 0 }' "$SHF")
# 1.16.62: sayım cümle değil tablo (lvPaths HTML döndürür; yol adları lvt_p_*). Eski cümle anahtarları (lv_c_perm / r1 / su_ …) hiç kalmaz
kp=$(grep -cE "lv_c_(perm|temp|slow|all|r[123]|su_)" "$J"); kl=$(grep -cE "perm: 'lvt_p_perm', same: 'lvt_p_same', slow: 'lvt_p_slow', all: 'lvt_p_all'" "$J")
ko=$(grep -cE "lvCnt\(|(^|[ ,{])lv_(pnet|net|wnet): '|lv_for_" "$J"); ku=$(grep -cE 'lvPaths\(' "$J")
if [ "$kd" = 1 ] && [ "$ke" = 0 ] && [ "$kc" -ge 7 ] && [ "$ki" = 4 ] && [ "$kl" = 1 ] && [ "$kp" = 0 ] && [ "$ko" = 0 ] && [ "$ku" -ge 4 ]; then
    echo "GEÇTİ: kartın seviye satırı tek kaynak — motor lv_pp ($kc çağrı, $ki'ü aralık kartında), panel lvPaths ($ku kullanım)"
else echo "DÜŞTÜ: kartın seviye satırı tek kaynak — lv_pp tanımı $kd (1), eski işlev $ke (0), çağrı $kc (≥7), aralık kartında $ki (4), yol sözü tablosu $kl (1) / okuma $kp (1), eski cümle $ko (0), lvPaths $ku (≥4)"
    F=$((F + 1)); fi
# GENİŞ AĞIN ADI (1.16.12): aralık ban eyleminin adı birimin türünden — MI.banpfx her çağrıda seviyeyi alır (tek parametreli çağrı
# geniş ağa "Duyurulan aralığı banla" diyordu) ve aralık kartının başlığı geniş ağ birimini ayırır (widLv)
gw=$(grep -cE 'MI\.banpfx\([^,()]*\)' "$J"); gk=$(grep -cE "if \(widLv\(c\)\) return t\('rg_kw'" "$J")   # kart başlığının türü (rgKind, 1.16.19)
if [ "$gw" = 0 ] && [ "$gk" = 1 ]; then echo "GEÇTİ: geniş ağın adı birim türünden (ban eylemi ve kart başlığı)"
else echo "DÜŞTÜ: geniş ağın adı — seviyesiz MI.banpfx çağrısı $gw (0 olmalı), kart başlığında widLv $gk (1 olmalı)"; F=$((F + 1)); fi
# AYAR TABLOSU (1.16.14): aynı türden ayar birden çok nesnede yineleniyorsa TEK bileşenle çizilir (setTable; satır = nesne, sütun = ayar).
# Kaynakların yenileme / uyarı süreleri ve kayıtların saklama süreleri tek tek alan (field) olarak yazılmaz
ta=$(grep -cE "field\('(CLOUD|SVC|GEO)_(REFRESH|FAIL)_DAYS'|field\('(OWNER_TTL_DAYS|EVENTS_DAYS|RUN_DAYS|BANLOG_DAYS)'" "$J"); tb=$(grep -cE 'function setTable\(' "$J"); tc=$(grep -cE 'setTable\(\[' "$J")
if [ "$ta" = 0 ] && [ "$tb" = 1 ] && [ "$tc" -ge 2 ]; then echo "GEÇTİ: ayar tablosu — yinelenen süre ayarları tek bileşenle ($tc tablo)"
else echo "DÜŞTÜ: ayar tablosu — tek tek alan olarak yazılan süre ayarı $ta (0 olmalı), setTable tanımı $tb (1), tablo $tc (≥2)"; F=$((F + 1)); fi
# OTOMATİK BANIN METNİ, ZİNCİR SAYIMI VE İZLEME KURALI — HER SEVİYEDE TEK (1.16.8). Motor: bloğun ayrı mesaj aileleri (M_C24_PERM / DND,
# M_TC24*, M_OK24*, M_B24*, M_TOK24*, M_TB24*) ve ayrı zincir sayımı (slow_count) yok; ban metni sayım sözünden (M_CNT_*) kurulur ve o
# sözler yalnız cnt_text'te okunur (1.16.41'den beri bildirim de aynı işlevden; önce range_auto'nun içindeydi). Panel: bloğa özel izleme kuralı işlevi (watchRule) ve sabit blok cümleleri (sm_perm / sm_temp /
# sm_slow) yok — izleme kuralı her birimde watchRuleR, kural cümlesi her seviyede rSentence'ın ortak gövdesi
mo=$(grep -cE '^  M_(C24_(PERM|DND)|TC24[A-Z_]*|OK24[A-Z_]*|B24[A-Z_]*|TOK24[A-Z_]*|TB24[A-Z_]*)=' "$SHF"); ms=$(grep -cE '(^| )(slow_count|ra_b24)( |\(\))' "$SHF")
mc=$(grep -nE '\$M_CNT_' "$SHF" | wc -l); mr=$(awk '/^cnt_text\(\) \{/ { f = 1 } f && /\$M_CNT_/ { n++ } f && /^\}/ { f = 0 } END { print n + 0 }' "$SHF")
pw=$(grep -cE 'function watchRule\(\)|watchRule\(\)[^R]' "$J"); ps=$(grep -cE "(^|[ ,{])sm_(perm|temp|slow): '" "$J")
if [ "$mo" = 0 ] && [ "$ms" = 0 ] && [ "$mc" -ge 4 ] && [ "$mc" = "$mr" ] && [ "$pw" = 0 ] && [ "$ps" = 0 ]; then
    echo "GEÇTİ: otomatik banın metni, zincir sayımı ve izleme kuralı her seviyede tek (sayım sözü $mc yerde, hepsi cnt_text'te)"
else echo "DÜŞTÜ: tek ban metni / tek zincir / tek izleme kuralı — bloğun eski mesaj ailesi $mo satır, slow_count / ra_b24 $ms, M_CNT_ okuyan $mc (cnt_text içinde $mr), panelde watchRule $pw, sabit blok cümlesi $ps"; F=$((F + 1)); fi
# SAĞLIK KAYDI (1.16.18): eklentinin bildirdiği her arıza tek işlevden (health_rec) geçer. Motor: Slack'in başla / düzeldi takibi (ic_track)
# ve kırmızı kartlı e-posta parçası (mail_add … bad) health_rec dışında çağrılmaz (birleşik dosyanın sorun başına bir kez bildirimi ve
# eklenti dışında kalkan blokların tek seferlik bildirimi hariç — durum değil, olay). Panel: tablodaki her arızanın adı (hr_<anahtar>) TR ve
# EN sözlükte; olay türleri (health_fail / health_ok) adlı, ipuçlu, simgeli; Terimler'de madde. Önce güvenlik duvarı ve liste doluluğu
# Geçmiş'e yazılmıyor, "düzeldi" yalnız Slack'e gidiyordu; gönderim / dizin / kilit / DNS / kural arızaları yalnız günlükteydi
hi=$(awk '/^health_rec\(\) \{/ { f = 1 } f && /^\}/ { f = 0; next } !f && /^[^#]*[^_a-z]ic_track [A-Z"$]/ { print NR ": " substr($0, 1, 120) }' "$SHF")
hm=$(awk '/^health_rec\(\) \{/ { f = 1 } /^svcx_health\(\) \{/ { g = 1 } /^limit_watch\(\) \{/ { g = 1 } f && /^\}/ { f = 0; next } g && /^\}/ { g = 0; next }
    !f && !g && /^[^#]*mail_add .*" bad( |$)/ { print NR ": " substr($0, 1, 120) }' "$SHF")
hk=$(awk '/^declare -A HR_DEF=\(/ { f = 1; next } f && /^\)/ { exit } f && match($0, /\[[A-Za-z]+\]/) { print tolower(substr($0, RSTART + 1, RLENGTH - 2)) }' "$SHF")
hx=""; for k in $hk; do [ "$(grep -o "hr_$k: '" "$J" | wc -l)" = 2 ] || hx+=" hr_$k"; done
for k in ev_health_fail evh_health_fail ev_health_ok evh_health_ok e_health ic_source ic_source_w k_IE_SOURCE k_IC_SOURCE; do [ "$(grep -o "[ {]$k: '" "$J" | wc -l)" = 2 ] || hx+=" $k"; done
hc=$(grep -c "health_fail: 'alert', health_ok: 'check'" "$J"); ht=$(grep -o "\['Sorun başladı / sorun düzeldi'\|\['Problem started / problem resolved'" "$J" | wc -l)
hv=$(grep -cF 'EV_HEALTH_TYPES="$EV_FAIL_TYPES|health_ok"' "$SHF"); grep -q '^EV_FAIL_TYPES="health_fail|' "$SHF" || hv=0; hp=$(grep -c "evIn('health', e.type)" "$J")
if [ -z "$hi" ] && [ -z "$hm" ] && [ "$(echo $hk | wc -w)" -ge 16 ] && [ -z "$hx" ] && [ "$hc" = 1 ] && [ "$ht" = 2 ] && [ "$hv" = 1 ] && [ "$hp" = 1 ]; then
    echo "GEÇTİ: sağlık kaydı tek işlev (health_rec), $(echo $hk | wc -w) arızanın adı TR + EN, olay türleri, simge, Terimler, süzgeç"
else echo "DÜŞTÜ: sağlık kaydı — health_rec dışında ic_track: ${hi:-yok}; dışında kırmızı mail_add: ${hm:-yok}; tablo $(echo $hk | wc -w) arıza (≥16); eksik metin:${hx:- yok}; simge $hc (1), Terimler $ht (2), EV_HEALTH_TYPES $hv (1), süzgeç $hp (1)"; F=$((F + 1)); fi
# sahip kaynakları (1.16.20): Team Cymru ve RIPEstat yalnız kendi own_q_ / own_n_ / rs_get işlevlerinde sorulur; sahip sorgusu own_q'dan
osx=$(awk '/^(own_q_cymru|own_n_cymru|rs_get)\(\) \{/ { f = 1 } f && /^\}/ { f = 0; next } f { next } /^[^#]*(origin\.asn\.cymru\.com|\.asn\.cymru\.com"|stat\.ripe\.net)/ { print NR ": " substr($0, 1, 110) }' "$SHF")
osn=$(for x in $(sed -n 's/^OWN_SRC_CATALOG="\([^"]*\)".*/\1/p' "$SHF"); do grep -q "^own_q_$x() {" "$SHF" && grep -q "^own_n_$x() {" "$SHF" && [ "$(grep -o "src_$x: '" "$J" | wc -l)" = 2 ] || echo "$x"; done)
if [ -z "$osx" ] && [ -z "$osn" ]; then echo "GEÇTİ: sahip kaynakları tek yerde sorulur; her katalog kaynağının own_q_ / own_n_ işlevi ve TR + EN adı var"
else echo "DÜŞTÜ: sahip kaynakları — işlevleri dışında sorgu: ${osx:-yok}; eksik işlev / ad: ${osn:-yok}"; F=$((F + 1)); fi
# 1.16.44 (P2 M-C): olay kaydındaki IP nesnesi ve sebebi tek okuyucudan (AWK_EVO: ev_obj / ev_why). Önce yedi kopya: dördü } içeren
# sebepte nesneyi kesiyor, kimi kaçışı çözüyor kimi çözmüyordu
evx=$(awk '/^AWK_EVO=/ { f = 1 } f && /^'"'"'$/ { f = 0; next } f { next } /^[^#]*("why":"\(\[\^"|\\\{"ip":"\[0-9)/ { print NR ": " substr($0, 1, 100) }' "$SHF")
if [ -z "$evx" ] && grep -q '^AWK_EVO=' "$SHF"; then echo "GEÇTİ: olay kaydının IP nesnesi ve sebebi tek okuyucudan (AWK_EVO)"
else echo "DÜŞTÜ: olay kaydı okuyucusu AWK_EVO dışında: ${evx:-AWK_EVO yok}"; F=$((F + 1)); fi
# 1.16.44 (P2 M-L): lfd günlük satırının zamanı, mesajı ve engellenen adresi tek tanımdan (AWK_LFD: lfd_t / lfd_msg / lfd_ip). Önce iki
# okuyucu: biri ağ banı (NETBLOCK) satırının ağ adresini tek IP sayıyordu, öteki atlıyordu. lfd'nin "lfd[PID]: " önekini awk'ta yalnız
# AWK_LFD ayrıştırır (sed ile blok listesi mesajını kesen satır hariç)
lfa=$(grep -n '^AWK_LFD=' "$SHF" | cut -d: -f1); lfb=$(awk -v a="${lfa:-0}" 'NR > a && /^'"'"'$/ { print NR; exit }' "$SHF")
lfx=$(grep -n -F -e 'lfd(\[' -e 'lfd\[[0-9]' "$SHF" | grep -v 'sed ' | grep -v '^[0-9]*:[[:space:]]*#' | awk -F: -v a="${lfa:-0}" -v b="${lfb:-0}" '$1 < a || $1 > b' | cut -c1-110)
if [ -z "$lfx" ] && grep -q '^AWK_LFD=' "$SHF"; then echo "GEÇTİ: lfd günlük satırı tek tanımdan (AWK_LFD)"
else echo "DÜŞTÜ: lfd satırı AWK_LFD dışında ayrıştırılıyor: ${lfx:-AWK_LFD yok}"; F=$((F + 1)); fi
# 1.16.24: Sağlayıcılar sekmesine taslakla gitme yalnız provGo'da (kartlardan ekleme / kaldırma / kural değiştirme aynı yol); banlı sağlayıcı
# kartında kaldır ve kural değiştir; banlı rozetin ipucu "bütün ağı" demez
pg=$(grep -c "UI.tab = 'prov'; history.replaceState(null, '', '#prov')" "$J"); pk=$(grep -c "act: 'asnop'" "$J"); pb=$(grep -c "asc_ban_h: '[^']*bütün ağı" "$J")
if [ "$pg" = 1 ] && grep -q "^  function provGo(op) {" "$J" && [ "$pk" -ge 1 ] && [ "$pb" = 0 ]; then echo "GEÇTİ: Sağlayıcılar sekmesine geçiş tek yol (provGo), banlı kartta kaldır / kural değiştir"
else echo "DÜŞTÜ: sağlayıcı kartı eylemleri — sekmeye elle geçiş $pg (1 olmalı), asnop düğmesi $pk, 'bütün ağı' ipucu $pb"; F=$((F + 1)); fi
# 1.16.27: "yeni" sayılan her olay türü (EV_NEW_TYPES) son ziyaret şeridinde bir sayaca girer: SN haritasında ya da arıza kümesinde
# (EV_FAIL_TYPES, panel evIn('fail')). Önce lfd_netblock "yeni" noktası alıyor ama şeritte sayılmıyordu
enf=$(sed -n 's/^EV_FAIL_TYPES="\([^"]*\)".*/\1/p' "$SHF")
enw=$(sed -n 's/^EV_WARN_TYPES="\([^"]*\)".*/\1/p' "$SHF")
enn=$(sed -n 's/^EV_NEW_TYPES="\([^"]*\)".*/\1/p' "$SHF" | sed "s/\$EV_WARN_TYPES/$enw/; s/\$EV_FAIL_TYPES/$enf/")
sn=$(grep -m1 '    var SN = {' "$J")
snx=$(for x in ${enn//|/ }; do case "|$enf|" in *"|$x|"*) grep -q "evIn('fail', e.type)" <<< "$(awk '/^  function sinceBar\(\)/ { p = 1 } p { print } p && /^  }/ { exit }' "$J")" || echo "$x" ;; *) grep -q "[ {]$x: '" <<< "$sn" || echo "$x" ;; esac; done)
if [ -n "$enn" ] && [ -n "$sn" ] && [ -z "$snx" ]; then echo "GEÇTİ: 'yeni' sayılan her olay türü son ziyaret şeridinde sayılır"
else echo "DÜŞTÜ: son ziyaret şeridinde sayılmayan 'yeni' tür: ${snx:-?} (EV_NEW_TYPES ${enn:-yok})"; F=$((F + 1)); fi
# 1.16.32: kaynak anahtarı türleri tek yerde — src_rng'nin tanıdığı her önek (cl:, svc:, bk:) ayrıntı (do_src_ips), ölçüm (do_asn_impact)
# ve api.php deseninde de; önce svc: yalnız ayrıntıda vardı, ölçüm "geçerli bir AS numarası değil" diyordu (canlıda görüldü)
SR=$(awk '/^src_rng\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SHF" | grep -oE '^        [a-z]+:\*\)' | grep -oE '[a-z]+' | grep -v '^net$' | sort -u)
SRX=$(for p in $SR; do
    awk '/^do_src_ips\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SHF" | grep -E '=~ \^\(' | grep -qE "(^|[(|])$p(:|[|)])" || echo "do_src_ips:$p"
    awk '/^do_asn_impact\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SHF" | grep -E 'bad_asn' | grep -qE "(^|[(|])$p(:|[|)])" || echo "do_asn_impact:$p"
    grep -E "case 'src_ips':" -A8 "$D/whm/api.php" | grep -qE "(^|[(|])$p(:|[|)])" || echo "api.php:$p"
done)
if [ -n "$SR" ] && [ -z "$SRX" ]; then echo "GEÇTİ: kaynak anahtarı türleri ($(echo $SR)) ayrıntıda, ölçümde ve api.php'de"
else echo "DÜŞTÜ: kaynak anahtarı türü eksik: ${SRX:-src_rng okunamadı}"; F=$((F + 1)); fi
# 1.16.39 (bulgu 77): csf -r eşleştirmesinin penceresi zamanla, işaretlerin saklamasıyla (csfr_trim) aynı sınır; satır sayısıyla kesilmez
# (son 400 tur kaydı 15 dk'lık turlarda ~4 gündü, Kontrol edilecekler 7 gün)
CWB=$(awk '/^csfr_wins\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SHF")
if grep -q 'REVIEW_DAYS + 1) \* 86400' <<< "$CWB" && ! grep -qE 'tail -n [0-9]' <<< "$CWB" && grep -q 'REVIEW_DAYS + 1) \* 86400' <<< "$(awk '/^csfr_trim\(\) \{/ { f = 1 } f && /^\}/ { exit } f' "$SHF")"
then echo "GEÇTİ: csf -r eşleştirmesi Kontrol edilecekler penceresinin tamamına bakar (csfr_trim ile aynı sınır)"
else echo "DÜŞTÜ: csfr_wins satır sayısıyla kesiyor ya da penceresi csfr_trim'den farklı"; F=$((F + 1)); fi
# 1.16.53 (canlıda deneme turu ham çıktısı: "mail.err: Böyle bir dosya ya da dizin yok"): yönlendirme soldan sağa işler — "< DOSYA 2>/dev/null"
# dosya yokken < hatasını 2> kurulmadan basar. Susturulacak okuma "2>/dev/null < DOSYA" yazılır. Motor + araçlar + kurulum (yorumlar hariç)
RDR=$(grep -nE '(^|[^<0-9])< *("[^"]*"|[^ <(&"][^ ]*) +2>/dev/null' "$SHF" "${TOOLS:-$D/tools}"/*.sh "$D/install.sh" "$D/update.sh" 2>/dev/null | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#')
if [ -z "$RDR" ]; then echo "GEÇTİ: susturulan okumalar 2>/dev/null'u yönlendirmeden önce kurar (dosya yokken hata basılmaz)"
else echo "DÜŞTÜ: \"< DOSYA 2>/dev/null\" sırası (dosya yokken hata basılır):"; echo "$RDR" | cut -c1-160; F=$((F + 1)); fi
# 1.16.54 (canlıda panel 15 sn, tur 2 → 10 sn; kullanıcı: "bash taramaları, döngüler… bir süre sonra sayfa açılmaz hâle geliyor"): büyük
# aralık / izin tablolarını baştan sona dolaşan döngü HER ÖĞE İÇİN çağrılan işlevde olmaz — iç içe tarama veri büyüdükçe katlanır.
# Öğe başına soru kovalı yardımcıdan sorulur (perm_covers, wl_cands, tel_cov, cov_rng, under_prep, geo_ips_load). Tam tarama yalnız
# aşağıdaki işlevlerde (gerekçesiyle); yeni bir yer eklenecekse önce ölçülür (tests/olcek), sonra buraya gerekçesiyle yazılır.
declare -A TARAMA_IZIN=(
  [perm_covers]="kovayı kurar (DC_GEN değişince bir kez)"      [wl_cands]="kovayı kurar (WL_GEN değişince bir kez)"
  [tel_cov]="toplu: bütün adaylar tek awk geçişinde"           [cov_rng]="toplu: bütün adaylar tek awk geçişinde"
  [under_prep]="toplu: bütün aralıklar tek awk geçişinde"       [wide_load]="tablo kurucu (süreçte bir kez)"
  [cov_keys]="tablo kurucu (turda bir kez)"                     [net_count]="sayım başına bir kez"
  [temp_elig]="süreçte bir kez (tpk_load)"                      [tel_ok]="temp_elig'in içindeki bir kezlik döngüler (iç işlev adı)"
  [do_status]="istek başına bir kez"                            [do_lookup]="istek başına bir kez"
  [do_action]="eylem başına bir kez"                            [do_asn_impact]="istek başına bir kez"
  [inside_scan]="aralık kartı başına bir kez"                   [read_temp_groups]="süreçte bir kez"
  [listed_prefixes]="süreçte bir kez"                           [deny_prefixes]="süreçte bir kez"
  [bf_order]="süreçte bir kez"                                  [asn_top]="süreçte bir kez"
  [self_asns]="süreçte bir kez"                                 [cloud_enforce]="turda bir kez"
  [lock_stuck]="kilit takılınca bir kez"                        [tb_lines]="geçici listeyi bir kez döker"
  [tb_cover]="istek başına bir kez (IP kartı)"                  [sgl_inside]="eylem başına bir kez"
  [lv_unit]="turun sonundaki bir kezlik döngü (üst düzey kod, işlev adı yanlış atanır)"
  [cov_decide]="yalnız cov_rng hazırlamadıysa (tek IP sorusu)"   [under_of]="yalnız under_prep hazırlamadıysa"
  [ign_covers]="susturulanlar (birkaç satır)"                   [rig_match]="csf.rignore desenleri (birkaç satır)"
  [rig_pat]="csf.rignore desenleri (birkaç satır)"              [part_covers]="eklentinin kısmi banları (birkaç satır)"
  [level_warn]="eklentinin kısmi banları (birkaç satır), bildirim başına"
)
TRM=$(awk '/^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { f = $1; sub(/\(\).*/, "", f) }
    /^[^#]*for [a-z0-9_]+ in "\$\{(!(DC_LO|DC_TXT|WL_LO|WL_TXT|WD_LO|PCV_LO|PCV_C|TB_A|IGN_C)|TB_RI|RIGNORE)\[@\]\}"/ { print f "\t" NR }' "$SHF")
TRB=""
for tf in perm_covers:DCB wl_cands:WLB; do      # izinli kurucular gerçekten kovayı sorar (tam taramaya geri dönülmesin)
    grep -q "${tf#*:}\[\$(( \$1 >> 24 ))\]" <<< "$(awk -v n="${tf%%:*}" '$0 ~ "^" n "\\(\\) *\\{" { f = 1 } f && /^\}/ { exit } f' "$SHF")" || TRB+="  ${tf%%:*}: kovasını (${tf#*:}) sormuyor"$'\n'
done
while IFS=$'\t' read -r tf tn; do [ -n "$tf" ] && [ -z "${TARAMA_IZIN[$tf]+x}" ] && TRB+="  $tn: $tf"$'\n'; done <<< "$TRM"
if [ -z "$TRB" ]; then echo "GEÇTİ: büyük tabloları tam dolaşan döngüler yalnız bir kezlik / toplu işlevlerde (öğe başına soru kovalı yardımcıdan)"
else echo "DÜŞTÜ: öğe başına çağrılabilecek işlevde büyük tablonun tam taraması (kovalı yardımcıyı kullan ya da ölçüp izin listesine gerekçesiyle ekle):"; printf '%s' "$TRB"; F=$((F + 1)); fi
# SAYFA BOYU TEK TANIM (1.16.57): her liste boyunu yerinden alır (ltPage / ltGo'ya rol: full | main | side | card; PG_DEF), bakan kişinin
# seçimi pgSize'dan. Önce her liste kendi sayısını taşıyordu (3, 5, 10, 12, 20; yan yana iki kart 5 ve 10 satır). Geçmiş'in ayrı
# sayfalayıcısı da pgSize'dan okur; sayfa çubuğu boy seçimini taşır (pagerHtml'in size parametresi)
pgb=$(grep -nE "ltPage\([^;]*, *[0-9]+\)|ltGo\([^;]*, *[0-9]+\);|var EVP = [0-9]|\bPAGE\b" "$J" | cut -c1-150)
pgc=$(grep -c "function pgSize(id, role)" "$J"); pgr=$(grep -cE "ltPage\([^;]*, *(pv \? 'main' : 'side'|'(full|main|side|card)')\)" "$J"); pgt=$(grep -cE "ltPage\(" "$J")
if [ -z "$pgb" ] && [ "$pgc" = 1 ] && [ "$pgr" = $((pgt - 1)) ] && grep -q "EVP = pgSize(pk, 'full')" "$J"; then echo "GEÇTİ: sayfa boyu tek tanımdan (listenin yeri + tarayıcıda hatırlanan seçim)"
else echo "DÜŞTÜ: sayfa boyu elle yazılmış ya da rol verilmemiş (pgSize $pgc, rol verilen ltPage $pgr / $((pgt - 1)))"; [ -n "$pgb" ] && printf '%s\n' "$pgb" | head -6; F=$((F + 1)); fi
# ORTAK awk PARÇALARI GENEL DİZİYE YAZMAZ (1.16.63; awk-genel.js başındaki açıklama)
node "$(dirname "$0")/awk-genel.js" "$SHF" || F=$((F + 1))
# SAĞLAYICININ ÜLKESİ TEK KURAL (1.16.64; canlıda AS31898 üç yerde üç ülkeyle): sağlayıcı satırı ve kartı ülkeyi asnCc'den alır (bilinen
# blokları ayrı ülkelerdeyse ülke yok); motorun satırdaki "cc" alanı ya da asnInfo'nun ilk bloğu doğrudan yazılmaz
ccb=$(grep -nE "ownerHtml\(\{ asn: a\.asn, cc: a\.cc|cc: i\.cc \|\| top\.cc" "$J" | cut -c1-150)
# (1.16.65: aralığın sağlayıcı listesi rgOwners ve satırın IP'lerinden kurulan wideOwner da aynı kural — canlıda 129.121.0.0/16 satırı
# ülkesiz, kartı ve ban penceresi "IN" yazıyordu)
ccb="$ccb$(grep -nE "add\(\{ asn: o\[0\], cc: o\[1\]" "$J" | cut -c1-150)"
if [ -z "$ccb" ] && [ "$(grep -c "function asnCc(asn, fb)" "$J")" = 1 ] && grep -q "e.multi = 1" "$J" && grep -q "C\[a\].mx || asnInfo(a).multi" "$J"; then echo "GEÇTİ: sağlayıcının ülkesi tek kuraldan (asnCc)"
else echo "DÜŞTÜ: sağlayıcı satırında ülke asnCc'den gelmiyor"; [ -n "$ccb" ] && printf '%s\n' "$ccb"; F=$((F + 1)); fi
# DENEME KAYDI SATIR SINIRI TEK SAYI (1.16.66): bildirim / olay satırı (motor ACCT_ROW) ve panelin IP tabloları (AC_ROW) servis başına
# aynı sayıda kayıt gösterir, fazlası "ve N tane daha"; iki bildirim çağıranı ve tablo hücresi sınırı geçirir
ar_m=$(sed -n 's/^ACCT_ROW=\([0-9]*\).*/\1/p' "$E" | head -n 1); ar_p=$(sed -n 's/^  var AC_ROW = \([0-9]*\);.*/\1/p' "$J" | head -n 1)
if [ -n "$ar_m" ] && [ "$ar_m" = "$ar_p" ] && [ "$(grep -c 'acct_text "[^"]*" "[^"]*" "\$ACCT_ROW"' "$E")" = 2 ] && [ "$(grep -c 'acctParts([^;]*, AC_ROW)' "$J")" = 2 ] \
    && grep -q "M_ACCT_MORE=" "$E" && grep -q "ac_more:" "$J"; then echo "GEÇTİ: deneme kaydı satır sınırı tek sayı (ACCT_ROW = AC_ROW = $ar_m)"
else echo "DÜŞTÜ: deneme kaydı satır sınırı motor ($ar_m) ve panelde ($ar_p) aynı değil ya da bir çağıran sınırı geçirmiyor"; F=$((F + 1)); fi
# ARALIK KARTININ IP TABLOSU durum adını ortak sözlükten alır (kalıcı banlı / geçici banlı; kendi "Kalıcı" sözü yok)
if ! grep -q "rg_st_perm" "$J" && grep -q "statePill('perm', t('im_st_deny'), '', 'ag-pill-xs')" "$J"; then echo "GEÇTİ: aralık kartı IP tablosunun durum adı ortak sözden"
else echo "DÜŞTÜ: aralık kartı IP tablosu kendi durum sözünü yazıyor (rg_st_perm)"; F=$((F + 1)); fi
# ŞU ANKİ DURUM (1.16.73): (1) kalan süre tek saatle ve çizim anında (endLeft / leftNow; tarayıcının saatiyle ya da durum verisinin
# alındığı andaki sayıyla yazılmaz); (2) aynı durumun tek sözü (kalıcı banlı / geçici banlı / banlı değil birer anahtar); (3) kaynak
# ayrıntısında tek durum kaydı varken panelin kendi hesabı onun yerine geçmez
if ! grep -qE "end - Date\.now|keyTok\([a-z]+, |dur\((g\.ttl|d\.tleft|[a-z]\.left \|\| 0|d\.alw\.left \|\| 0)\)" "$J" && grep -q "function endLeft(end)" "$J" && grep -q "function leftNow(sec, at)" "$J"; then
    echo "GEÇTİ: kalan süre tek saatle, çizim anında hesaplanıyor"
else echo "DÜŞTÜ: kalan süre tarayıcının saatiyle ya da anlık görüntüdeki sayıyla yazılıyor"; F=$((F + 1)); fi
if ! grep -qE "[ ,](lv_temp|lv_perm|im_st_none|rg_st_none): '" "$J"; then echo "GEÇTİ: kalıcı banlı / geçici banlı / banlı değil birer sözlük anahtarı"
else echo "DÜŞTÜ: aynı durumun ikinci sözlük anahtarı var (lv_temp, lv_perm, im_st_none, rg_st_none)"; F=$((F + 1)); fi
if ! grep -q "stText(st) || (ctx.banned" "$J"; then echo "GEÇTİ: kaynak ayrıntısında durum kaydı varken panelin kendi hesabı kullanılmıyor"
else echo "DÜŞTÜ: kaynak ayrıntısı durum kaydı boş dönünce kendi hesabına düşüyor (srcState)"; F=$((F + 1)); fi
# DENEMELER (1.16.74, aile N): (1) tek IP'nin ban penceresindeki deneme servisleri aralık penceresinin kuralıyla (izinli IP sayılmaz);
# (2) kaynak ayrıntısı kendi IP'lerinin denemelerini cevabında taşır, panel önce onu okur (durum haritası yalnız ana listelerin IP'leri)
if grep -qE 'trw=\$\(printf .* \| wl_ff_ips\)' "$E" && grep -qE 'if \[ -z "\$trw" \] && \[ -z "\$\{INEFF\[\$ip\]\+x\}" \]; then for trk in' "$E"; then
    echo "GEÇTİ: tek IP'nin deneme servisleri izinli IP'de sayılmıyor (aralık penceresiyle aynı kural)"
else echo "DÜŞTÜ: tek IP'nin deneme servisleri izin denetimsiz (aralık penceresi izinliyi hariç tutuyor)"; F=$((F + 1)); fi
if grep -q "printf '%s,\"accts\":{%s}}" "$E" && grep -q "(D.accts || {})\[r\[0\]\] || (S.accts || {})\[r\[0\]\]" "$J"; then
    echo "GEÇTİ: kaynak ayrıntısı denemeleri kendi cevabından okuyor"
else echo "DÜŞTÜ: kaynak ayrıntısı denemeleri yalnız durum haritasından okuyor (ayrıntıdaki IP başka listede değilse görünmez)"; F=$((F + 1)); fi
# KURAL VE PORT SÖZÜ (1.16.74, aile K): (1) Kontrol satırının kalıcı / geçici dağılımı Geçmiş'in kuralından (mixTxt + pathTxt);
# (2) kendi kısmi banının ek portları tek okuyucudan (partX: kart satırı ve sonuç cümlesi); (3) bildirimde ek port panelin sözüyle
# (xports_names: "UDP 443", ham "port 443/udp" değil); (4) Etkisini ölç port dökümü "port N" (öteki yerlerin sözü)
if grep -q "\[mixTxt(e), pathTxt(e)\]" "$J" && ! grep -q "t('r_perm'" "$J"; then echo "GEÇTİ: Kontrol satırının dağılımı Geçmiş'in kuralıyla (mixTxt + pathTxt)"
else echo "DÜŞTÜ: Kontrol satırı kalıcı / geçici dağılımını kendi kuralıyla yazıyor"; F=$((F + 1)); fi
if ! grep -q "svcNames(c.svc, '')" "$J" && [ "$(grep -c ';ports=(\[0-9a-z' "$J")" = 1 ]; then echo "GEÇTİ: kısmi banın ek portları tek okuyucudan (partX)"
else echo "DÜŞTÜ: kısmi banın ek portları bir yerde düşüyor ya da ikinci kez ayrıştırılıyor"; F=$((F + 1)); fi
if ! grep -q 'port \${PB_X' "$E" && grep -q '^xports_names() {' "$E"; then echo "GEÇTİ: bildirimde ek port panelin sözüyle (xports_names)"
else echo "DÜŞTÜ: bildirim ek portu ham yazıyor (port 443/udp)"; F=$((F + 1)); fi
if ! grep -q "im_pt: 'TCP" "$J"; then echo "GEÇTİ: Etkisini ölç port dökümü öteki yerlerin sözüyle"
else echo "DÜŞTÜ: Etkisini ölç port dökümü 'TCP N' diyor (öteki yerler 'port N')"; F=$((F + 1)); fi
# İZİN KAYITLARI (1.16.75, aile İ kalanı): (1) IP sorgusunun lfd yoksayma kaynakları tek okuyucudan (lfdIgn: izin kaydı + ters DNS
# + lfd listeleri); kart satırı, sonuç cümlesi ve ban penceresi aynı liste — önce ikisi yalnız csf.ignore / GLOBAL_IGNORE desenine
# bakıyordu; (2) motorda CC_IGNORE / relay kaynağı tek işlev (lfd_ign_list: Kontrol satırı ve sorgu); (3) izin satırının yorumu yalnız
# wl_load'da çözülür (wl_line ikinci kez çözüp elle izin notunu siliyordu)
if ! grep -q '(csf\\\.ignore|GLOBAL_IGNORE)' "$J" && [ "$(grep -c 'd\.rig[^a-z]' "$J")" = 1 ] && grep -q '^  function lfdIgn(d)' "$J" && grep -q "wlLfd = lfdIgn(d)" "$J"; then echo "GEÇTİ: lfd yoksayma kaynakları tek okuyucudan (lfdIgn)"
else echo "DÜŞTÜ: lfd yoksayma kaynağı bir yerde kendi deseniyle aranıyor (lfdIgn değil)"; F=$((F + 1)); fi
if [ "$(grep -c 'REPLY="RELAYHOSTS: ' "$E")" = 1 ] && [ "$(grep -c 'REPLY="CC_IGNORE: ' "$E")" = 1 ] && grep -q 'lfd_ign_list "\$ip" && lig=' "$E"; then echo "GEÇTİ: lfd yoksayma listeleri motorda tek işlev (lfd_ign_list; sorgu da verir)"
else echo "DÜŞTÜ: CC_IGNORE / relay kaynağı tek işlevde değil ya da sorgu vermiyor (lig)"; F=$((F + 1)); fi
if ! grep -q 'cm="\${line#\*#}"' "$E" && grep -q 'printf "wl_line %s %d %s %s\\n"' "$E"; then echo "GEÇTİ: izin satırının yorumu tek yerde çözülür (wl_load → wl_line)"
else echo "DÜŞTÜ: wl_line yorumu ikinci kez çözüyor (elle izin notu silinir)"; F=$((F + 1)); fi
# BAN PENCERESİ: her şey kipinde öneri çıkmasa da ihlal görülen servisler yazılır (1.16.64; canlıda 3 serviste ihlalli ağda pencere boştu)
if grep -q "M.mode === 'all' && !h.length" "$J" && [ "$(grep -c "h_att_all: '" "$J")" = 2 ] && [ "$(grep -c "h_try_all: '" "$J")" = 2 ]; then echo "GEÇTİ: ban penceresi her şey kipinde ihlal bilgisini yazar"
else echo "DÜŞTÜ: ban penceresinin her şey kipinde ihlal bilgisi yok (h_att_all / h_try_all)"; F=$((F + 1)); fi
# İZİN KAYDI METNİ TEK BİÇİM (1.16.67, tutarlılık tablosu aile İ): gösterilen her yerde okunur biçim — panelde wlShort, motorda wl_short
# (Include yolu yok, izinli servis görünen adıyla). IP kartı (İzin listesi bölümü, blok "atlandı" satırı, sonuç cümlesi), bildirimler
# (ihlal, atlandı, not, izinli geçer) ve düz metin sorgu ham kaydı basmaz
wlb=$(grep -nE "addrHtml\(x, ip\)[^;]*\.join\('<br>'\)" "$J" | grep "wlKind(d.wl) === 'alw'" | cut -c1-140)
wlb="$wlb$(grep -nE "num\(b\.ts\), sk\.wl|t\('v_wl_svc', wsv," "$J" | cut -c1-140)"
wlm=$(grep -nE 'M_WL_B" "\$disp" "\$2" "\$WL_HIT"|M_WL_NOTE" "\$WL_HIT"|M_WLP" "\$wlp"|lk_row "\$M_L_WL" "\$wl"' "$E" | cut -c1-140)
if [ -z "$wlb$wlm" ] && [ "$(grep -c '^wl_short() {' "$E")" = 1 ] && [ "$(grep -c 'wl_short "' "$E")" -ge 5 ] && grep -qE "function wlShort\(wl(, sv)?\)" "$J" \
    && [ "$(grep -c "M_WL_SVC=" "$E")" = 2 ]; then echo "GEÇTİ: izin kaydı metni tek biçim (wlShort / wl_short)"
else echo "DÜŞTÜ: izin kaydı bir yerde ham basılıyor (wlShort / wl_short'tan geçmiyor)"; printf '%s\n' "$wlb" "$wlm" | grep .; F=$((F + 1)); fi
# IPv6 İZİN SATIRI (H54, 1.19.26): v6_scan'in izinli servis satırı ("csf_autogroup.services.allow: aralık (csf_autogroup: service AD)") da
# servisin adıyla — wlShort ve wl_short IPv6 biçimini tanır; birim satırı durum kaydının al.svc'iyle, aralık kartı tablosu v6Src'le (ham r.src yok)
if grep -q 'services\\.allow: (\[0-9a-fA-F' "$J" && grep -q 'services\\.allow:\\ (\[0-9A-Fa-f' "$E" && grep -q "wlShort(s.al.src, s.al.svc)" "$J" \
    && ! grep -q "esc(r.src) + '</div>' : '') + (r.t === 'tallow'" "$J" && grep -q 'ASV\[j\]:+,\\"svc\\"' "$E"; then echo "GEÇTİ: IPv6 izin satırı servisin adıyla (wlShort / wl_short / v6Src)"
else echo "DÜŞTÜ: IPv6 izinli servis satırı ham dosya adıyla (wlShort / wl_short IPv6 biçimi, al.svc, v6Src)"; F=$((F + 1)); fi
# BİLDİRİM VE DÜZ METİN TARİHİ TEK İŞLEV (1.16.67, aile Z): gün + saat stamp_text'ten (panelin stamp biçimi, dile göre); elle date biçimi yok
dtb=$(grep -nE "date [^|;]*'\+%d\.%m|'\+%Y-%m-%d %H:%M'" "$E" | grep -v '^[0-9]*:stamp_text\|^[0-9]*: *#' | cut -c1-140)
if [ -z "$dtb" ] && [ "$(grep -c '^stamp_text() {' "$E")" = 1 ]; then echo "GEÇTİ: bildirim tarihi tek işlevden (stamp_text)"
else echo "DÜŞTÜ: motor bir yerde tarihi elle biçimliyor (stamp_text dışında)"; printf '%s\n' "$dtb"; F=$((F + 1)); fi
# İZİNLİ / YOKSAYILAN IP SATIRINDA DENENENLER (1.16.67, aile N): Kontrol edilecekler'in tek IP'lik her satırı günlükteki denemeleri yazar
# (önce yalnız sunucu IP'si satırı; e-postada her türde vardı)
if grep -q "var acS = !grp ? acctParts((S.accts || {})\[e.cidr\], x.why, AC_ROW)" "$J"; then echo "GEÇTİ: izinli IP satırı denenenleri yazar"
else echo "DÜŞTÜ: Kontrol edilecekler'in izinli IP satırı denenenleri yalnız sunucu IP'sinde yazıyor"; F=$((F + 1)); fi
# SAHİP AİLESİ (1.16.68, aile S) — beş kural:
# 1) motor: birimin sahip + IP satırları tek kurucudan (unit_lines); geniş aralıkta çoğunluk kuralı (owner_many = panelin wideOwner'ı).
#    Önce satır ve olayın sahibi aralıktaki ilk IP'nin bloğundan geliyordu
sb=$(grep -nE '^[^#]*owner_line "\$\{?(ips|4)' "$D/csf_autogroup.sh" | cut -c1-150)
if [ -z "$sb" ] && [ "$(grep -c '^owner_many() \|^unit_lines() ' "$D/csf_autogroup.sh")" = 2 ] && [ "$(grep -c '^[^#]*unit_lines "\$' "$D/csf_autogroup.sh")" -ge 3 ]; then echo "GEÇTİ: birimin sahip satırı tek kurucudan (unit_lines)"
else echo "DÜŞTÜ: bildirim birimin sahibini ilk IP'den alıyor (unit_lines yerine owner_line)"; [ -n "$sb" ] && printf '%s\n' "$sb"; F=$((F + 1)); fi
# 2) panel: sıralama ve arama, hücrenin gösterdiği sahiple (ownKey / ownHay satırın IP'lerini alır; IP'siz çağrı yok)
sb=$(grep -nE 'own(Key|Hay)\([^(),]*(\([^()]*\))?[^(),]*\)' "$J" | grep -v 'function own\|g\.ip + ./32\|g\.cidr + ./32' | cut -c1-170)
if [ -z "$sb" ] && grep -q "function ownKey(c, ips)" "$J" && grep -q "function ownHay(cidr, ips)" "$J"; then echo "GEÇTİ: sahip sıralaması / araması hücrenin sahibiyle"
else echo "DÜŞTÜ: sahip sıralaması / araması satırın IP'leri olmadan soruyor"; [ -n "$sb" ] && printf '%s\n' "$sb"; F=$((F + 1)); fi
# 3) panel: sağlayıcı satırında ülke asnInfo'nun ilk bloğundan doğrudan yazılmaz (asnCc)
sb=$(grep -nE 'cc: asnInfo\([^)]*\)\.cc' "$J" | cut -c1-150)
if [ -z "$sb" ]; then echo "GEÇTİ: sağlayıcı satırının ülkesi asnCc'den"; else echo "DÜŞTÜ: sağlayıcı satırında ülke asnInfo'dan doğrudan"; printf '%s\n' "$sb"; F=$((F + 1)); fi
# 4) panel: IP'nin sağlayıcısı tek öncelikten (ipOwner): kart başlığı, Sağlayıcı satırı, sağlayıcı eylemleri
if [ "$(grep -c "function ipOwner(ip, d)" "$J")" = 1 ] && grep -q "o = ipOwner(c, d);" "$J" && grep -q "var po = ipOwner(ip, d);" "$J" && ! grep -q "asnItems(d\.asn" "$J"; then echo "GEÇTİ: IP kartında sağlayıcı tek öncelikten (ipOwner)"
else echo "DÜŞTÜ: IP kartının başlığı ve Sağlayıcı satırı ayrı öncelikle"; F=$((F + 1)); fi
# 5) panel: Etkisini ölç geçmişi geniş aralık olayının IP'sini olayın (çoğunluk) sağlayıcısına saymaz
if grep -q "i.asn || e.asn || ''" "$J"; then echo "DÜŞTÜ: ölçüm geçmişi IP'yi olayın sağlayıcısına sayıyor"; F=$((F + 1)); else echo "GEÇTİ: ölçüm geçmişi IP'yi kendi sağlayıcısına sayar"; fi
# (1.16.69) açık servis bildirimi geniş aralıkta sahibi ilk bloktan almaz (owner_rng); Kontrol satırı olayın sahip metnini düz yazmaz;
# Geçmiş'in grup başlığı ilk olayın sahibini yazmaz
if grep -q 'owner_rng "\$c"; \[ -n "\$REPLY" \] && PO_MAIL' "$D/csf_autogroup.sh" && grep -q "var otx = ownOfText(e.owner || '')" "$J" && grep -q "(owner && !noOwn ?" "$J"; then echo "GEÇTİ: açık servis bildirimi, Kontrol satırı ve grup başlığı sahibi tek kuraldan"
else echo "DÜŞTÜ: açık servis bildirimi / Kontrol satırı / grup başlığı sahibi eski yoldan"; F=$((F + 1)); fi
# BAN SEBEBİ + İHLAL EDİLEN SERVİSLER (1.16.70, aile B + V) — altı kural:
# 1) motor: awk yollarında sebep tek kesiciden (why_cut = short_reason kuralı; birim testi ikisini karşılaştırır). Önce sağlayıcı banları,
#    kaynak ayrıntısı ve "en sık sebep" üç ayrı kesiciydi (100 / 140 / 120 karakter, biri adresten sonrasını bırakıyordu)
ME="$D/csf_autogroup.sh"
sb=$(grep -nE 'lfd\(:\| -\)|substr\(r, 1, 100\)|substr\(W\[a\], 1, 120\)|substr\(x, 1, 140\)' "$ME" | cut -c1-150)
if [ -z "$sb" ] && [ "$(grep -c 'why_cut(' "$ME")" -ge 4 ]; then echo "GEÇTİ: awk yollarında ban sebebi tek kesiciden (why_cut)"
else echo "DÜŞTÜ: awk yolunda ban sebebini elle kesen kopya"; [ -n "$sb" ] && printf '%s\n' "$sb"; F=$((F + 1)); fi
# 2) panel: sebep metni her yerde whyText'ten (sağlayıcı banları dökümü, eklenti dışı satır notu, port satırı); üçüncü ayrıştırıcı yok
if grep -q "esc(whyText(x\[5\]))" "$J" && [ "$(grep -c 'whyText(g\.note)' "$J")" = 2 ] && grep -q "return { why: whyText(why), dt: dt };" "$J" && ! grep -q "esc(x\[5\] || '')" "$J"; then echo "GEÇTİ: panelde sebep metni whyText'ten"
else echo "DÜŞTÜ: panelde ham sebep / not basan yer ya da ayrı port satırı ayrıştırıcısı"; F=$((F + 1)); fi
# 3) tekrar ban cümlesi motorda (M_PERMB) ve panelde (why_pb_n) aynı söz, iki dilde
pe=$(grep -o 'M_PERMB="[^"]*"' "$ME" | sed -e 's/^M_PERMB="//' -e 's/"$//' | sort)
pj=$(grep -o "why_pb_n: '[^']*'" "$J" | sed -e "s/^why_pb_n: '//" -e "s/'\$//" -e 's/{0}/%s/' -e 's/{1}/%s/' | sort)
if [ -n "$pe" ] && [ "$pe" = "$pj" ]; then echo "GEÇTİ: tekrar ban cümlesi motorda ve panelde aynı"
else echo "DÜŞTÜ: tekrar ban cümlesi motorda ve panelde farklı"; printf '%s\n--\n%s\n' "$pe" "$pj"; F=$((F + 1)); fi
# 4) motor: bildirim satırının servisi panelin ipWhyCell kuralıyla (sebepsiz → sebebi kayıtlı değil, elle ban → elle ban); adlar aynı
me=$(grep -o 'M_SVCN_manual="[^"]*"' "$ME" | sed -e 's/^M_SVCN_manual="//' -e 's/"$//' | sort)
mj=$(grep -o "svc_manual: '[^']*'" "$J" | sed -e "s/^svc_manual: '//" -e "s/'\$//" | sort)
if grep -q '\[ -n "\$why" \] || sv=norec' "$ME" && grep -q 'sv=manual' "$ME" && [ -n "$me" ] && [ "$me" = "$mj" ]; then echo "GEÇTİ: bildirim satırında sebepsiz ban ve elle ban panelin adıyla"
else echo "DÜŞTÜ: bildirim satırı sebepsiz banı / elle banı 'diğer' yazıyor ya da adı panelinkinden farklı"; F=$((F + 1)); fi
# 5) motor: açık servis sayımı (attack_json) tekrar banı önceki banının servisine sayar (aralık kartıyla aynı); tek eşleme dosyası (perm_svm)
if grep -q 'if (k == "repeat" && (\$1 in PC)) k = PC\[\$1\]; if (index(skip' "$ME" && grep -q '^perm_svm() ' "$ME"; then echo "GEÇTİ: açık servis sayımı tekrar banı önceki servisine sayar"
else echo "DÜŞTÜ: açık servis sayımı tekrar banı 'tekrar banlanan' sayıyor"; F=$((F + 1)); fi
# 6) panel: IP'nin servisi motorun yazdığı alandan önce (x.svc), sınıflandırıcı yalnız yedek (tek istisna ipWhyCell'in s0'ı: tekrar ban sözü)
sb=$(grep -n 'svcOfReason(' "$J" | grep -v 'svc || svcOfReason(\|function svcOfReason\|var s0 = svcOfReason(' | cut -c1-150)
if [ -z "$sb" ] && grep -q "if (e.why && !noOwn) d.push(t('own_why'" "$J"; then echo "GEÇTİ: panel servisi motorun alanından alır; grup başlığı ilk olayın sebebini yazmaz"
else echo "DÜŞTÜ: panel servisi yalnız sebep metninden sınıflıyor ya da grup başlığı ilk olayın sebebini yazıyor"; [ -n "$sb" ] && printf '%s\n' "$sb"; F=$((F + 1)); fi
# ZAMANLAR (1.16.72, aile Z) — iki kural:
# 1) panel: an = stamp / stampKey, gün = dayStr; görünen metinde elle kurulan tarih yok. Önce IP kartı susturma bitişini ham ISO, düşme
#    gününü yılsız, Etkisini ölç saatlerini elle "gg.aa ss:dd" (İngilizce panelde de), ban geçmişini "5 Ara 14:20", ASN verisi süresini
#    elle "N gün / days" yazıyordu; ban altında ihlalin başlangıcı panelde gün, e-postada gün + saatti
zb=$(grep -nE "fmtD\(e\.drop|esc\(d\.ign\) \+|\(LANG === 'tr' \? ' gün' : ' days'\)|k\.slice\(6, 8\) \+ '\.' \+ k\.slice\(4, 6\) \+ ' '|rg_last_ban', dayStr|ub_n', ubCover\(u\), dayStr" "$J" | cut -c1-150)
if [ -z "$zb" ] && grep -q 'function impTk(k) { return stampKey(k); }' "$J" && grep -q "function tm(x) { return x ? stamp(x) : t('bl_nod'); }" "$J" && grep -q 'esc(ignTxt(d.ign))' "$J"; then
    echo "GEÇTİ: panelde an stamp / stampKey, gün dayStr (elle kurulan tarih yok)"
else echo "DÜŞTÜ: panelde elle kurulan ya da ham tarih"; [ -n "$zb" ] && printf '%s\n' "$zb"; F=$((F + 1)); fi
# 2) motor: düz metin sorgunun izleme ve susturma satırı günü stamp_text ile yazar (ham ISO değil)
if [ "$(grep -c 'lk_day "\$\(pend\|lkd\|ign\)"' "$ME")" = 3 ] && ! grep -q 'lk_row "\$M_L_IGN" "\$ign"' "$ME"; then echo "GEÇTİ: düz metin sorguda izleme / susturma günü stamp_text ile"
else echo "DÜŞTÜ: düz metin sorgu izleme / susturma gününü ham ISO yazıyor"; F=$((F + 1)); fi
# SAĞLAYICI BANI EKLENTİNİN KURALINDA (1.17.1; canlıda görülen üç kusur) — üç kural:
# 1) turun kendi yazdığı olay "kim" taşımaz: AG_BY her zaman dolu olduğu için "${AG_BY:-cron}" yedeği ölüydü, zamanlanmış turun
#    taşıma olayı "root tarafından" görünüyordu. Alan yalnız panel işlemi başlattıysa (EVBY)
if ! grep -q 'AG_BY:-cron' "$ME" && grep -q '^AG_BY_ENV="\${AG_BY:+1}"' "$ME" && [ "$(grep -c 'ev provider .*\${EVBY:+"\$EVBY"}' "$ME")" = 4 ]; then echo "GEÇTİ: turun sağlayıcı olayı kim alanını yalnız panel işleminde taşır"
else echo "DÜŞTÜ: turun sağlayıcı olayı her zaman 'root' yazıyor (ölü yedek) ya da kim alanı elle"; F=$((F + 1)); fi
# 2) kiralık listelerin aralık sayısı sağlayıcıların adreslerini içermez (ag_cloud birleşim kümesi: sağlayıcı varken liste dosyalarından)
if grep -q 'if \[ "\$cn" -gt 0 \] && \[ -n "\${ASN_ACTIVE:-}" \]; then' "$ME"; then echo "GEÇTİ: kiralık liste sayısı sağlayıcı adreslerini saymaz"
else echo "DÜŞTÜ: kiralık liste sayısı birleşim kümesinden (sağlayıcı adresleri de sayılıyor)"; F=$((F + 1)); fi
# 3) sağlayıcının kaynağı yerel ağ verisiyse kart öyle söyler (asrc=local, iki dilde src_local); eski kaynak adları (asn, csf) sağlayıcıya yazılmaz
if grep -q 'RES_ASRC=local' "$ME" && ! grep -q 'RES_ASRC=\(asn\|csf\)' "$ME" && [ "$(grep -o "src_local: '" "$J" | wc -l)" = 2 ]; then echo "GEÇTİ: veri kaynağı yerel ağ verisini adıyla söyler"
else echo "DÜŞTÜ: sağlayıcının kaynağı yerel ağ verisi değil ya da kart adını söylemiyor"; F=$((F + 1)); fi
# 4) aracın durum dosyasını (cloud/status) kiralık liste diye okuyan her yer cl_st üzerinden (sağlayıcı satırı ayıklanır). Dosyaya doğrudan
#    dokunabilenler: cl_st, varlık denetimi ([ -r … ]) ve st_fail_mark (zaman aşımında bütün satırları işaretler)
cs=$(grep -n 'CLOUD_DIR/status' "$ME" | grep -v '^[0-9]*:cl_st() \|st_fail_mark "\$CLOUD_DIR/status"\|\[ -r "\$CLOUD_DIR/status" \]; then$\|local st="\$CLOUD_DIR/status"' | cut -c1-150)
if [ -z "$cs" ] && grep -q '^cl_st() ' "$ME" && [ "$(grep -c '<(cl_st)' "$ME")" -ge 5 ]; then echo "GEÇTİ: kiralık liste durumu tek okuyucudan (sağlayıcı satırı kiralık liste sayılmaz)"
else echo "DÜŞTÜ: aracın durum dosyası doğrudan okunuyor (sağlayıcı listesi kiralık liste sayılır)"; [ -n "$cs" ] && printf '%s\n' "$cs"; F=$((F + 1)); fi
# 1.17.3 — iki kural:
# 1) metindeki sağlayıcı kodu bölünmez; boşluksuz kod listesi ("AS1,AS2,…": taşıma olayı) boşlukla ayrılır. Canlıda sağlayıcı kartının
#    Geçmiş'inde satır "AS1322 / 03" diye kodun ortasından bölünüyordu
CSSF="$(dirname "$J")/ag.css"
if grep -q "replace(/\\\\b(AS\\\\d{3,}),(?=AS\\\\d{3,}\\\\b)/g, '\$1, ')" "$J" && grep -q '^\.ag-asn-x { white-space: nowrap;' "$CSSF"; then echo "GEÇTİ: metindeki sağlayıcı kodu bölünmez, kod listesi boşlukla ayrılır"
else echo "DÜŞTÜ: metindeki sağlayıcı kodu satır sonunda bölünebiliyor (boşluksuz liste ya da nowrap yok)"; F=$((F + 1)); fi
# 2) sızıntı raporu kümenin üyelerini (kiralık liste / sağlayıcı) küme kaydının 5. alanından okur; aracın yazdığı kayıt o alanı taşır
TLD="${TOOLS:-$D/tools}"
if grep -q 'printf .%s %s %s %s %s\\n. "\$S" "\$pk"' "$TLD/cloud-ban.sh" && grep -q 'while read -r gs gk gt gu gm; do' "$TLD/ban-leak.sh" && grep -q '(\$2 in GM) ? GM\[\$2\] : L_CLD' "$TLD/ban-leak.sh"; then echo "GEÇTİ: sızıntı raporu sağlayıcı kümesini adıyla söyler"
else echo "DÜŞTÜ: sızıntı raporu sağlayıcı kümesini kiralık liste diye etiketliyor"; F=$((F + 1)); fi
# YOLLAR TEK TANIM (S6, 1.17.13): araçların ve motoru çalıştırmadan dosya okuyan uçların (api.php) yolu motorun config.env'inden.
#  a) araçlarda sabit yol varsayılanı yok ("${AD:-/var/…}"): hepsi ag_path'ten (args-lib.sh); istisna asn-profile.sh'ın web günlüğü dizinleri
#  b) ag_path'in varsayılanları motorun varsayılanlarıyla aynı
#  c) api.php yolu ag_path ile okur, varsayılanı motorunkiyle aynı
#  d) ag_path: config.env'deki değer okunur; göreli / bozuk değer varsayılana düşer
ya=$(grep -nE ':-/(var|etc|run|opt)/' "$TLD"/*.sh | grep -v 'asn-profile.sh:.*DIRS=' | wc -l)
yb=0; for k in DENY_FILE CSF_CONF CSF_VAR LOG_FILE SAYAC_FILE LFD_LOG; do
    m=$(sed -n "s|^$k=\"\${$k:-\([^}\"]*\)}\".*|\1|p" "$SHF" | head -n 1)
    a=$(sed -n "s|^ *$k) *def=\([^ ;]*\) ;;.*|\1|p" "$TLD/args-lib.sh" | head -n 1)
    [ -n "$m" ] && [ "$m" = "$a" ] || { yb=$((yb + 1)); echo "  $k: motor «$m» ↔ araç «$a»"; }
done
API="$D/whm/api.php"
yc=0; grep -q "ag_path('CSF_VAR', '$(sed -n 's|^CSF_VAR="${CSF_VAR:-\([^}"]*\)}".*|\1|p' "$SHF" | head -n 1)'" "$API" || yc=1
grep -q "ag_path('RUN_MARK', '$(sed -n 's|^RUN_MARK="${RUN_MARK:-\([^}"]*\)}".*|\1|p' "$SHF" | head -n 1)'" "$API" || yc=$((yc + 1))
[ "$(grep -cE "\?: '/(var|run|etc)/" "$API")" = 0 ] || yc=$((yc + 1))
yt=$(mktemp); printf '%s\n' 'SAYAC_FILE="/srv/ag/counter"   # taşındı' 'CSF_VAR=goreli/yol' 'export LOG_FILE=/srv/ag/log' > "$yt"
yd=$(CONFIG_ENV="$yt" bash -c ". '$TLD/args-lib.sh'; printf '%s|%s|%s|%s' \"\$(ag_path SAYAC_FILE)\" \"\$(ag_path CSF_VAR)\" \"\$(ag_path LOG_FILE)\" \"\$(ag_path LFD_LOG)\"" 2>/dev/null); rm -f "$yt"
if [ "$ya" != 0 ] || [ "$yb" != 0 ] || [ "$yc" != 0 ] || [ "$yd" != "/srv/ag/counter|/var/lib/csf|/srv/ag/log|/var/log/lfd.log" ]; then
    echo "DÜŞTÜ: yol varsayılanları tek tanımda değil (araçta sabit yol $ya satır; motor ↔ ag_path farkı $yb; api.php $yc; ag_path okuması «$yd»)"; F=$((F + 1))
else echo "GEÇTİ: yollar tek tanım (araçlar ve api.php motorun config.env'inden; varsayılanlar motorla aynı)"; fi
# KARAR SABİTLERİ (S7, 1.17.14): ayar olmayan ama kararı belirleyen süre motorda adıyla ve tek yerde. 12 saat (43200 sn) TEMP_BLOCK_DEF'in
# değeri; çıplak 43200 yalnız o tanımda ve gün yuvarlamasında ("+ 43200 ) / 86400") kalır. (1.18.12'ye kadar ikinci sabit GEO_RETRY_SEC idi:
# eski ASN verisinin yeniden deneme arası; o veriyle birlikte kalktı.)
kd=$(grep -cE "^TEMP_BLOCK_DEF=43200 " "$SHF")
kb=$(grep -E "[^0-9]43200([^0-9]|$)" "$SHF" | grep -vE "^TEMP_BLOCK_DEF=43200 |\+ 43200 \) / 86400" | wc -l)
if [ "$kd" != 1 ] || [ "$kb" != 0 ]; then
    echo "DÜŞTÜ: karar sabitleri (tanım $kd/1, çıplak 43200 $kb satır)"; F=$((F + 1))
else echo "GEÇTİ: karar sabitleri adıyla ve tek yerde (TEMP_BLOCK_DEF)"; fi
# DIŞ KAYNAK STANDARDI (G-C, 1.18.13):
#  a) yeniden deneme tek sabit (RF_RETRY_SEC) ve tek kural (rf_retry_due / rf_retry_wait); Imunify360 listesi ve CDN taraması da ona bağlı
#     (önce alınamayınca HER TUR yeniden deneniyordu)
#  b) motorda çıplak curl yalnız canlı sorgularda (Slack gönderimi, RIPEstat, AbuseIPDB); veri indiren her yer fetch_to (tools/fetch-lib.sh)
#  c) araçlarda sabit adlı geçici dosya yok (ad.tmp.$$ + mv; csfpost düzenlemesinin .ag.tmp'si yerinde yeniden yazım, ayrı)
ga=$(grep -cE "^RF_RETRY_SEC=[0-9]+ " "$SHF"); gb=$(grep -cE '^rf_retry_(due|wait)\(\).*RF_RETRY_SEC' "$SHF")
gc=$(grep -cE 'rf_retry_wait "\$(IMUNIFY_FILE|CDN_FILE)"' "$SHF")
gd=$(grep -nE '(^|[^a-zA-Z_."])curl +-|"\$CURL_BIN" +-' "$SHF" | grep -vE '^[0-9]+:slack_send\(\)|-K - |stat\.ripe\.net|\$ABUSE_B?API' | wc -l)
ge=$(grep -c 'fetch_to "\$tmp" "\$u"' "$SHF")
gf=$(grep -nE '\.tmp"' "$TLD"/*.sh | grep -v '\.ag\.tmp"' | wc -l)
if [ "$ga" != 1 ] || [ "$gb" != 2 ] || [ "$gc" != 2 ] || [ "$gd" != 0 ] || [ "$ge" != 1 ] || [ "$gf" != 0 ]; then
    echo "DÜŞTÜ: dış kaynak standardı (sabit $ga/1, kural $gb/2, Imunify + CDN beklemesi $gc/2, motorda çıplak curl $gd satır, blok listesi yoklaması fetch_to $ge/1, araçta sabit geçici ad $gf satır)"; F=$((F + 1))
else echo "GEÇTİ: dış kaynak standardı (tek yeniden deneme kuralı; indirme fetch_to; geçici dosya ad.tmp.PID)"; fi
#  d) (1.18.14) "alınamayan kaynak: ilk hatadan beri ne kadar oldu, uyarı süresini aştı mı" TEK işlevde (st_over); kaynakların …_over
#     işlevleri satırları src_st'den alıp ona sorar — ilk hata dosyasını (….fail0) kendisi okuyup süre hesaplayan …_over yok
gg=$(grep -cE '^st_over\(\)|^src_st\(\)' "$SHF")
gh=$(grep -cE '^(lst|net|imu|cdn|bkl)_over\(\)' "$SHF")
gi=$(awk '/^(lst|net|imu|cdn|bkl)_over\(\)/ { if (/; }$/) { if (/st_over /) k++; next } on = 1; ok = 0 } on && /st_over / { ok = 1 } on && /^}|^    REPLY=.*; }$/ { if (ok) k++; on = 0 } END { print k + 0 }' "$SHF")
gj=$(grep -E '^[a-z]+_over\(\)' "$SHF" | grep -cE 'fail0|date \+%s\) - ')
if [ "$gg" != 2 ] || [ "$gh" != 5 ] || [ "$gi" != 5 ] || [ "$gj" != 0 ]; then
    echo "DÜŞTÜ: kaynak sağlığı tek ölçüm (çekirdek $gg/2, …_over $gh/5, st_over'a soran $gi/5, kendi hesaplayan $gj)"; F=$((F + 1))
else echo "GEÇTİ: kaynak sağlığı tek ölçüm (st_over; satırlar src_st'den)"; fi
#  e) (1.18.16) ağ verisinin dosya seçimi ve duyuru eşiği "Sahip sorgusu" anahtarına BAĞLI ÇİZİLMEZ: ağ verisi sağlayıcı banının da
#     kaynağıdır (1.18.9); sahip sorgusu devre dışıyken alan soluk görünüyordu (denetim kökünde LOOKUP=0 ile alınan görüntüde görüldü)
gk=$(grep -c "ag-bagli.*osTable(errs) + '</div>' + netFilesField(errs) + field('NET_RIS_PEERS', errs)" "$J")
if [ "$gk" != 1 ]; then echo "DÜŞTÜ: ağ verisi alanları sahip sorgusu anahtarına bağlı çiziliyor (ag-bagli içinde)"; F=$((F + 1))
else echo "GEÇTİ: ağ verisi alanları sahip sorgusu anahtarından bağımsız"; fi
# IPv6 YENİ YOL (V1, 1.19.0; devir-ipv6-tasarim.md madde 9): IPv6 sorgusu ayrı işlevde (do_lookup6); IPv4 temel işlevleri (ip2int,
# cidr_range) ve IPv4 okuyucuları (parse_deny, tb_load, tb_cover, perm_covers, obj_state) o işlevden ÇAĞRILMAZ — onlara IPv6 adresi
# verilirse aritmetik hata ya da yanlış eşleşme olur (1.15.174 hatası). do_lookup IPv6'yı ilk satırında ayırır.
va=$(awk '/^do_lookup6\(\) \{/ { p = 1 } p { print } p && /^}/ { exit }' "$SHF")
vb=$(printf '%s\n' "$va" | grep -cE '(^|[^a-z_0-9])(ip2int|cidr_range|parse_deny|tb_load|tb_cover|perm_covers|obj_state1?|wl_overlap)( |$)')
vc=$(awk '/^do_lookup\(\) \{/ { p = 1; n = 0 } p { n++; if (/\*:\*.*do_lookup6 "\$ip"; return/) { print n; exit } if (/IPV4_RE/) { print "0"; exit } }' "$SHF")
if [ -z "$va" ] || [ "$vb" != 0 ] || [ "${vc:-0}" = 0 ]; then
    echo "DÜŞTÜ: IPv6 sorgusu ayrı yol değil (do_lookup6 $([ -n "$va" ] && echo var || echo yok), içinde IPv4 işlevi $vb satır, do_lookup kapısı IPv4 denetiminden önce: ${vc:-yok})"; F=$((F + 1))
else echo "GEÇTİ: IPv6 sorgusu ayrı yolda (IPv4 okuyucularına girmez; kapı do_lookup'ın başında)"; fi
# IPv6 KARTI AYRI YOL (V2, 1.19.1): panelin IPv6 kartı kendi işlevinde (openDrawer6); IPv4 kartının adres hesapları (pfxOf, p16, ipNum,
# bitsOf, coverBits, ipCardBtns, itemState, lvBanOf, ipOwner) o işlevden ÇAĞRILMAZ — IPv6 adresiyle yanlış sonuç verirler. openDrawer
# IPv6'yı IPv4 biçim denetiminden önce ayırır; kapatanın sözü ayrı sözlükten değil IPv4'ün tek kaynağından (tokText6 → keyTok / tokText).
wa=$(awk '/^  function openDrawer6\(ip\) \{/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J")
# 1.19.11 (V6b-4): cidrLink IPv6 aralığını da bağlantı yapar (aralık kartı) — yasak listeden çıktı. IPv6 ARALIK KARTI da ayrı yolda
# (openRange6): IPv4 aralık kartının hesaplarına (openRange, inside sorgusu, sahip haritası) girmez; openDrawer IPv6 aralığını IPv4'ün
# "/32 = tek IP" kısaltmasından ve RANGE_RE'den önce ayırır; bölümler drSecs, eylemler u6Items (MI), durum sözü tokText6
wa2=$(awk '/^  function openRange6\(c\) \{/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J"; awk '/^  function v6Cell\(r\) \{/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J")
wb=$(printf '%s\n%s\n' "$wa" "$wa2" | grep -cE '(^|[^A-Za-z_0-9])(pfxOf|p16|ipNum|bitsOf|coverBits|ipCardBtns|itemState|lvBanOf|ipOwner|openRange|ownerOf|rgOwners|objItems|rangeCtx)\(|api\(.inside')
wr=$(printf '%s\n' "$wa2" | grep -cE "drSecs\(\{|u6Items\(a, st, d\)|tokText6\(r\)|nowChip\(a, null, st\)")
ws=$(awk '/^  function openDrawer\(ip\) \{/ { p = 1; n = 0 } p { n++; if (/openRange6\(ip\); return;/) { print "6"; exit } if (/RANGE_RE\.test\(ip\)|replace\(\/\\\/32\$\/, ..\)/) { print "0"; exit } }' "$J")
wc=$(grep -c "if (/:/.test(ip) && IP6_RE.test(ip)) { openDrawer6(ip); return; }" "$J")
wd=$(awk '/^  function tokText6\(k\) \{/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -c 'tokText(keyTok(')
if [ -z "$wa" ] || [ -z "$wa2" ] || [ "$wb" != 0 ] || [ "$wc" != 1 ] || [ "$wd" != 1 ] || [ "$wr" -lt 4 ] || [ "$ws" != 6 ]; then
    echo "DÜŞTÜ: IPv6 kartı ayrı yol değil (openDrawer6 $([ -n "$wa" ] && echo var || echo yok), openRange6 $([ -n "$wa2" ] && echo var || echo yok), içinde IPv4 hesabı $wb satır, openDrawer kapısı $wc, tokText6 tek kaynaktan $wd, aralık kartı ortak bileşenlerle $wr / 4, aralık kapısı IPv4'ten önce ${ws:-yok})"; F=$((F + 1))
else echo "GEÇTİ: IPv6 kartları ayrı yolda (adres ve aralık; IPv4 adres hesaplarına girmez; kapatanın sözü, bölümler ve eylemler tek kaynaktan)"; fi
# BAN GEÇMİŞİ BİRLEŞTİRMESİ TEK TANIM (V5, 1.19.6): IPv4 (bl_load) ve IPv6 (bl6_load) ban geçmişi kaynak satırlarını aynı awk programıyla
# (AWK_BLM) birleştirir; lfd günlük satırının adresi tek tanımdan (AWK_LFD: lfd_ip / lfd_ip6), aileyi bl_lfd_parse seçer. IPv6 geçmişi
# IPv4 görünümüne (BLV) yazmaz, kendi dosyasını (banlog6) kullanır.
ba=$(grep -c '"\$AWK_BLM"' "$SHF"); bb=$(grep -c "^AWK_BLM='" "$SHF"); bc=$(grep -c 'function better(a, b)' "$SHF")
bd=$(awk '/^bl6_load\(\) \{/ { p = 1 } p { print } p && /^}$/ { exit }' "$SHF" | grep -cE 'BLV=|"\$BANLOG_FILE"|lfd_ip\(')
be=$(grep -c 'function lfd_ip6(' "$SHF")
if [ "$ba" != 2 ] || [ "$bb" != 1 ] || [ "$bc" != 1 ] || [ "$bd" != 0 ] || [ "$be" != 1 ]; then
    echo "DÜŞTÜ: ban geçmişi birleştirmesi tek tanım değil (AWK_BLM kullanımı $ba / 2, tanımı $bb, birleştirme gövdesi $bc, IPv6 yolunda IPv4 görünümü $bd satır, lfd_ip6 $be)"; F=$((F + 1))
else echo "GEÇTİ: ban geçmişi birleştirmesi tek tanım (IPv4 ve IPv6 aynı kural; IPv6 kendi dosyasında)"; fi
# KİRALIK LİSTE / SAĞLAYICI KURALININ IPv6 İKİZİ (V8a, 1.19.14): (a) listelerin IPv6 dosyası (.txt6) motorda yalnız v6_cl_files'ta bulunur (1.19.16; önce v6_cl_cover'da; üyelik v6_cl_cover, sayım v6_count ondan)
# (üyelik; adres kartı, aralık kartı, ip_info ve düz metin sorgu aynı okuyucudan) — prov_json ve do_status yalnız satır sayar, asn_lists yalnız yeniliğine
# bakar; (b) IPv4 üyelik yolu (cloud_cover, cloud_prefill, cloud_has, cloud_ranges) IPv6 sorgusundan çağrılmaz; (c) araçlarda IPv6 kapısı
# tek tanım: csf.conf'un IPV6 satırını yalnız ag_v6_gate okur, kuralı kuran / dosyaya yazan her yer ona sorar; (d) araçların a6hex / a6span'ı
# motorun AWK_A6'sıyla harfi harfine aynı (araç motoru çağırmaz: ikiz kopya, burada eşitlenir)
TD8="${TOOLS:-$D/tools}"
# v6_svc_of (H49, 1.19.25): İZİNLİ SERVİSİN (services/, kiralık liste değil) .txt6 / .export6 tek okuyucusu — ayrı aile; kendi kuralı aşağıda
va=$(awk '/^[a-z_0-9]+\(\) *\{/ { fn = $1 } /txt6/ && !/^[[:space:]]*#/ && fn != "v6_cl_files()" && fn != "prov_json()" && fn != "asn_lists()" && fn != "do_status()" && fn != "v6_svc_of()" { print FNR ": " fn }' "$SHF" | tr '\n' ' ')
# izinli servisin IPv6 listesi (services/.export6): motorda yalnız birleşik dosya (svc_export) ve adres sorgusu (v6_svc_of) okur (H49)
vsx=$(awk '/^[a-z_0-9]+\(\) *\{/ { fn = $1 } /\.export6/ && !/^[[:space:]]*#/ && fn != "svc_export()" && fn != "v6_svc_of()" && fn != "svc_enforce()" { print FNR ": " fn }' "$SHF" | tr '\n' ' ')
if [ -n "$vsx" ]; then echo "DÜŞTÜ: izinli servisin IPv6 listesini (.export6) svc_export / v6_svc_of / svc_enforce dışında okuyan: $vsx"; F=$((F + 1))
else echo "GEÇTİ: izinli servisin IPv6 listesi (.export6) tek okuyucuyla (birleşik dosya svc_export, adres sorgusu v6_svc_of)"; fi
vb=$(awk '/^do_lookup6r?\(\) \{/ { p = 1 } p && /cloud_(cover|prefill|has|ranges)/ && !/^[[:space:]]*#/ { n++ } p && /^}$/ { p = 0 } END { print n + 0 }' "$SHF")
vc=$(grep -c 'v6_cl_cover "' "$SHF")
vd=$(for f in "$TD8"/*.sh; do awk -v F="${f##*/}" '/^[a-z_0-9]+\(\) *\{/ { fn = $1 } /IPV6/ && !/IPV6_WIDE/ && !/^[[:space:]]*#/ && fn != "ag_v6_gate()" { print F ":" FNR } /^}$/ { fn = "" }' "$f"; done | tr '\n' ' ')
ve=$(awk '/^ag_v6_gate\(\) \{/ { p = 1 } p && /IPV6/ { n++ } p && /^}$/ { p = 0 } END { print n + 0 }' "$TD8/allow-list.sh")
vf=$(grep -cE '\bag_v6_gate\b' "$TD8/cloud-ban.sh" "$TD8/services-allow.sh" | awk -F: '{ s += $2 } END { print s + 0 }')
# BAN KORUMASININ, SAYACIN VE SIZINTI RAPORUNUN IPv6 İKİZİ (V8b, 1.19.23): (a) üç araç da kapıya ag_v6_gate ile sorar (csf.conf'u kendisi
# okumaz: yukarıdaki vd kuralı); (b) IPv6 adres katmanı araçlarda yalnız allow-list.sh'ın A6_AWK'ında (a6hex / a6span / a6text / a6net başka
# araçta TANIMLANMAZ); (c) motorda sayacın IPv6 okuması tek yol: araç --read6 yalnız hits_capture'da, block_hits6 yalnız HITS6_FILE'da, HIT6
# yalnız hits6_load'da dolar ve yalnız v6_rowj, eski ban kararı (blk_old6) ve eski IPv6 banlarının günlük satırı (expire_blocks6; H42,
# 1.19.24) okur; IPv4 HIT dizisi IPv6 işlevlerinde (v6_*) okunmaz; (d) IPv6 arıza kayıtlarını
# (.guard.v6fail / .hits.v6fail) motorda yalnız sağlık kaydı (Rules6Fail) okur
vh=$(grep -lE '\bag_v6_gate\b' "$TD8/ban-guard.sh" "$TD8/block-hits.sh" "$TD8/ban-leak.sh" 2>/dev/null | grep -c .)
vi=$(grep -lE '^function a6(hex|span|text|net)\(|function a6(hex|span|text|net)\(' "$TD8"/*.sh "$TD8"/*.pl 2>/dev/null | grep -v '/allow-list.sh$' | tr '\n' ' ')
vj=$(grep -- '--read6' "$SHF" | grep -vc '^[[:space:]]*#'); vjf=$(awk '/^[a-z_0-9]+\(\) *\{/ { fn = $1 } /--read6/ && !/^[[:space:]]*#/ { print fn }' "$SHF" | sort -u | tr '\n' ' ')
vk=$(grep 'block_hits6' "$SHF" | grep -vc '^[[:space:]]*#'); vkd=$(grep -c '^HITS6_FILE="$(dirname "$SAYAC_FILE")/block_hits6"' "$SHF")
vl=$(awk '/^[a-z_0-9]+\(\) *\{/ { fn = $1 } /HIT6\[/ && !/^[[:space:]]*#/ && fn != "hits6_load()" && fn != "hits_capture()" && fn != "v6_rowj()" && fn != "blk_old6()" && fn != "expire_blocks6()" { print FNR }' "$SHF" | tr '\n' ' ')
vm=$(awk '/^v6_[a-z_0-9]*\(\) *\{/ { p = 1 } /^[a-z_0-9]+\(\) *\{/ && !/^v6_/ { p = 0 } p && /(\$\{|[^A-Za-z0-9_])HIT\[\$/ { print FNR }' "$SHF" | tr '\n' ' ')
vn=$(grep -nE 'GUARD6_FAIL|HITS6_FAIL' "$SHF" | grep -v '^[0-9]*:[[:space:]]*#' | grep -vE 'GUARD6_FAIL="|guard\) hf=|\*\) hf=' | cut -d: -f1 | tr '\n' ' ')
if [ "$vh" != 3 ] || [ -n "$vi" ] || [ "$vj" != 1 ] || [ "$vjf" != "hits_capture() " ] || [ "$vk" != 1 ] || [ "$vkd" != 1 ] || [ -n "$vl" ] || [ -n "$vm" ] || [ -n "$vn" ]; then
    echo "DÜŞTÜ: koruma / sayaç / sızıntı IPv6 ikizi tek kaynak değil (kapıya soran araç $vh / 3; A6_AWK dışında adres işlevi: ${vi:-yok}; --read6 $vj yer (${vjf:-yok}); block_hits6 $vk / tanım $vkd; HIT6 başka yerde: ${vl:-yok}; IPv6 işlevinde IPv4 HIT: ${vm:-yok}; arıza kaydı başka yerde: ${vn:-yok})"; F=$((F + 1))
else echo "GEÇTİ: ban korumasının, sayacın ve sızıntı raporunun IPv6 ikizi tek kaynak (kapı ag_v6_gate, adres katmanı A6_AWK, sayaç okuması hits_capture → block_hits6 → v6_rowj, arıza kaydı yalnız Rules6Fail)"; fi
fx() { awk -v n="$2" -v q="'" '$0 ~ "^function " n "[(]" { p = 1 } p && /^}/ { sub(q "$", ""); print; exit } p { print }' "$1"; }   # son işlevin kapanışı programın tırnağıyla biter
vg=0; for fnm in a6hex a6span; do a1=$(fx "$SHF" "$fnm"); a2=$(fx "$TD8/allow-list.sh" "$fnm"); [ -n "$a1" ] && [ "$a1" = "$a2" ] || vg=$((vg + 1)); done
if [ -n "$va" ] || [ "$vb" != 0 ] || [ "$vc" -lt 2 ] || [ -n "$vd" ] || [ "$ve" -lt 1 ] || [ "$vf" -lt 3 ] || [ "$vg" != 0 ]; then
    echo "DÜŞTÜ: kiralık liste IPv6 ikizi tek kaynak değil (.txt6'yı v6_cl_files dışında okuyan: ${va:-yok}; IPv6 sorgusunda IPv4 üyelik yolu $vb satır; v6_cl_cover çağrısı $vc / 2; araçlarda kapı dışında IPV6 okuyan: ${vd:-yok}; kapı tanımı $ve; kapıya soran $vf / 3; motordan ayrışan adres işlevi $vg)"; F=$((F + 1))
else echo "GEÇTİ: kiralık liste IPv6 ikizi tek kaynak (üyelik tek okuyucu, IPv4 yoluna girmez; araçlarda kapı tek tanım; adres katmanı motorla aynı)"; fi
# IPv6 SATIRLARI TEK OKUYUCU (V4, 1.19.4): CSF dosyalarındaki IPv6 satırını ayrıştıran awk programı yalnız v6_scan'de; adres sorgusu
# (do_lookup6) ve durum çıktısının listesi (v6_json) onu çağırır — ikisi ayrı okursa liste ile kart aynı satıra ayrı karar verir. Panelin
# IPv6 satırlarının durum sözü IPv4'ün tek kaynağından (v6RowState → tokText), sayfanın IPv4 hesaplarına (ipNum, ownerOf, itemState) girmez.
# 1.19.8 (V6b-1): IPv6 satırları Aktif banlar / Elle izinler listelerine AYRI çiziciyle girer (g6All / a6All → g6Row / a6Row); S.groups ve
# S.allows dizilerine KARIŞTIRILMAZ (onları okuyan IPv4 hesapları IPv6 adresini bilmez), satırın durum sözü v6RowState'ten, eylemleri MI'den.
# Ayrı "IPv6 kayıtları" kartı (v6Card) yok
xa=$(grep -c 'function adv(tok,   nf, f, i, kv, v, pf)' "$SHF")
xb=$(awk '/^do_lookup6\(\) \{/ { p = 1 } p && /done < <\(v6_scan "\$h" "\$now"( "\$px")?\)/ { n++ } p && /^}/ { exit } END { print n + 0 }' "$SHF")   # "$px": duyurulan aralık birimi (H37)
xc=$(awk '/^v6_json\(\) \{/ { p = 1 } p && /done < <\(v6_scan "" "\$now"\)/ { n++ } p && /^}/ { exit } END { print n + 0 }' "$SHF")
xd=$(awk '/^  function v6RowState\(g, csf6\) \{/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J" | grep -c 'tokText(keyTok(o))')
xf=$(for fn in 'g6G(r)' 'g6All()' 'a6All()' 'g6Items(r)' 'g6Addr(r)' 'g6Row(g)' 'a6Row(r)' 'g6Hay(g)' 'v6Now(c)' 'v6Items(c)'; do
    awk -v h="  function $fn {" 'index($0, h) == 1 { p = 1 } p { n += gsub(/[{]/, "{"); n -= gsub(/[}]/, "}"); print; if (n <= 0) exit }' "$J"; done)
# 1.19.12 (V7a): kindTip birim türünü IPv6 blok (b64) olarak tanır (uLv adreste ":" ve /64) — otomatik IPv6 satırının ipucu ondan; yasak listeden çıktı
xe=$(printf '%s\n' "$xf" | grep -cE '(^|[^A-Za-z_0-9])(ipNum|ownerOf|ownHay|itemState|objItems|objActs|nowFetch|pfxOf|p16|bitsOf|evIps|grpRule|grpCov)\(')
xg=$(printf '%s\n' "$xf" | grep -c '^  function ')
xh=$(grep -cE 'S\.(groups|allows)(\.push\(|\.unshift\(|\.splice\(| *= *[^=]*(g6|a6|v6))|(S\.groups|S\.allows|\(S\.allows \|\| \[\]\))\.concat\(' "$J")
xi=$(printf '%s\n' "$xf" | grep -c "v6RowState(r, g6On())")
xj=$(grep -cE 'function v6Card\(|ag-v6-card' "$J" "$(dirname "$J")/ag.css" | awk -F: '{ s += $2 } END { print s + 0 }')
xk=$(grep -c "if (g.v6) return g6Row(g);" "$J"); xl=$(grep -c "if (g.v6) return a6Row(g.v6);" "$J")
if [ "$xa" != 1 ] || [ "$xb" != 1 ] || [ "$xc" != 1 ] || [ "$xd" != 1 ] || [ "$xe" != 0 ] || [ "$xg" != 10 ] || [ "$xh" != 0 ] || [ "$xi" != 1 ] || [ "$xj" != 0 ] || [ "$xk" != 1 ] || [ "$xl" != 1 ]; then
    echo "DÜŞTÜ: IPv6 satırları tek okuyucudan / ayrı çiziciden değil (awk programı $xa yerde, do_lookup6 çağrısı $xb, v6_json çağrısı $xc, durum sözü tek kaynaktan $xd, IPv6 çizicilerinde IPv4 hesabı $xe satır, çizici $xg / 10, S.groups / S.allows'a IPv6 karıştıran $xh yer, liste satırında v6RowState $xi, eski kart $xj, liste kapısı $xk / $xl)"; F=$((F + 1))
else echo "GEÇTİ: IPv6 satırları tek okuyucudan ve ayrı çiziciyle ana listelerde (S.groups / S.allows'a karışmaz; durum sözü tek kaynaktan; ayrı kart yok)"; fi
# csf.deny'nin INCLUDE YÜRÜYÜŞÜ TEK İŞLEV (H28, 1.19.18): IPv6 satırlarının tek okuyucusu (v6_scan) Include edilen dosyaları v6_deny_inc ile
# okur; artık kural kararı (v6_stray_pass) ayrı bir Include okuması yapmaz (1.19.17'de ikinci yürüyüş vardı, kart Include'u hiç görmüyordu)
ia=$(awk '/^v6_scan\(\) \{/ { p = 1 } p && /v6_deny_inc/ { n++ } p && /^}/ { exit } END { print n + 0 }' "$SHF")
ib=$(awk '/^v6_stray_pass\(\) \{/ { p = 1 } p && /V6DI|"Include"/ { n++ } p && /^}/ { exit } END { print n + 0 }' "$SHF")
ic=$(grep -c '^v6_deny_inc() {' "$SHF")
if [ "$ia" -ge 1 ] && [ "$ib" = 0 ] && [ "$ic" = 1 ]; then echo "GEÇTİ: csf.deny Include yürüyüşü tek işlev (v6_scan → v6_deny_inc; artık kural kararı ayrıca okumaz)"
else echo "DÜŞTÜ: csf.deny Include yürüyüşü tek değil (v6_scan çağrısı $ia, v6_stray_pass'te ayrı okuma $ib, tanım $ic)"; F=$((F + 1)); fi
# ATLANAN BİRİMİN SEBEBİ TEK SÖZ (H29, 1.19.18): izin kaydı ya da sunucunun kendi adresi — bildirim satırı wl_skip_txt, günlük satırı
# wl_skip_log (IPv4 wl_report ve IPv6 v6_unit ikisi de); panelde skWhy / skSelf. Önce iki yer M_WL_B'yi ayrı yazıyor, sunucunun adresini
# "izin listesinde: sunucu IP'si" diyordu
ja=$(grep -c '"\$M_WL_B"' "$SHF"); jb=$(grep -c '"\$M_WL_BS"' "$SHF")
jc=$(( $(grep -cE 'm "\$M_WL_SKIPD?S?"' "$SHF") - $(awk '/^wl_skip_log\(\) \{/ { p = 1 } p && /m "\$M_WL_SKIPD?S?"/ { n++ } p && /^}/ { exit } END { print n + 0 }' "$SHF") ))   # wl_skip_log dışında
jd=$(grep -c "t('wl', wlShort(e.wl)" "$J"); je=$(grep -cE '^  function (skWhy|skSelf)\(' "$J")
if [ "$ja" = 1 ] && [ "$jb" = 1 ] && [ "$jc" = 0 ] && [ "$jd" = 0 ] && [ "$je" = 2 ]; then echo "GEÇTİ: atlanan birimin sebebi tek söz (motor wl_skip_txt / wl_skip_log, panel skWhy)"
else echo "DÜŞTÜ: atlanan birimin sebebi tek söz değil (M_WL_B $ja / 1, M_WL_BS $jb / 1, doğrudan günlük kalıbı $jc, panelde elle izin sözü $jd, skWhy / skSelf $je / 2)"; F=$((F + 1)); fi
# IPv6 EYLEMLERİ AYRI YOL (V6a, 1.19.7): IPv6 adresinin elle eylemleri (ban1, unban, allow1, unallow1) kendi işlevinde (do_action6);
# do_action hedefte ":" görünce IPv4 okuyucusu (parse_deny) çalışmadan oraya gider. İşlev IPv4 temel işlevlerini ve okuyucularını
# çağırmaz; adresin durumunu IPv6 satırlarının tek okuyucusundan (v6_own → v6_scan) alır; olay "kind":"ip6" yazar (IPv4 ban geçmişi
# okuyucusu yalnız "kind":"ip" satırını alır). Panelde düğmeler IPv4 kartının tek kararından (ipOwnBan, ipCanBan, alwBtn).
# 1.19.9 (V6b-2): IPv6 ÖNEĞİNİN eylemleri (banpfx; aralığın unban'ı) do_action6'nın başından kendi işlevine (do_action6r) gider; aynı
# kurallar (IPv4 işlevi yok, durum v6_rng → v6_scan tek okuyucudan, olay "kind":"net6"); do_action kapısı banpfx'i de IPv6 yoluna verir.
# Panelde IPv6 kartının birim düğmeleri MI öğelerinden (u6Items → MI.ban6 / unban6 / promote6, miBtn); elle düğme yok
# 1.19.10 (V6b-3): SÜREYİ DEĞİŞTİR (chttl) de IPv6 yolunda — do_action kapısı chttl'i verir, adres ve aralık tek işleve (v6_chttl) gider;
# satırları v6_tlines → v6_scan tek okuyucudan seçilir, işlevler IPv4 okuyucularını çağırmaz. Panelde süre öğesi her yerde MI.chttl /
# MI.chttla (Aktif banlar g6Items, Elle izinler a6Row, IPv6 kartı); Geçmiş'in IPv6 satırı durumu ve eylemleri S.v6'dan (v6Now / v6Items)
ya=$(awk '/^do_action6\(\) \{/ { p = 1 } p { print } p && /^}$/ { exit }' "$SHF")
yr=$(awk '/^do_action6r\(\) \{/ { p = 1 } p { print } p && /^}$/ { exit }' "$SHF")
yt=$(awk '/^v6_chttl\(\) \{/ { p = 1 } p { print } p && /^}$/ { exit }' "$SHF"; awk '/^v6_tlines\(\) \{/ { p = 1 } p { print } p && /^}$/ { exit }' "$SHF")
yb=$(printf '%s\n%s\n%s\n' "$ya" "$yr" "$yt" | grep -cE '(^|[^a-z_0-9])(ip2int|cidr_range|parse_deny|tb_load|tb_present|deny_has|perm_covers|obj_state1?|wl_overlap|self_overlap|load_whitelist|cloud_enforce|guard_update)( |$|;)')
yc=$(awk '/^do_action\(\) \{/ { p = 1; n = 0 } p { n++; if (/\*:\*.*banpfx\|chttl\|forget(\|rewatch)?(\|ignore\|unignore)?\) (V6_DAYS="\$days"; )?do_action6 "\$name" "\$t"; return/) { print n; exit } if (/parse_deny "\$DENY_FILE" 1/) { print "0"; exit } }' "$SHF")
yd=$(awk '/^v6_own\(\) \{/ { p = 1 } p && /done < <\(v6_scan "\$h" "\$now"\)/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
yd2=$(awk '/^v6_rng\(\) \{/ { p = 1 } p && /done < <\(v6_scan "" "\$now"\)/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
yd3=$(awk '/^v6_tlines\(\) \{/ { p = 1 } p && /done < <\(v6_scan "" "\$now"\)/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
yg=$(printf '%s\n' "$ya" | grep -c 'banpfx:\*|unban:\*/\*|chttl:\*/\*|forget:\*|rewatch:\*) do_action6r "\$name" "\$2"; return')   # forget: 1.19.12 (V7a); rewatch 1.19.17 (V7c)
yj=$(printf '%s\n%s\n' "$ya" "$yr" | grep -cE '\{ v6_chttl "\$t" "\$(h|lo)" "\$(h|hi)" (ip6|net6); return; \}')
ye=$(printf '%s\n%s\n%s\n' "$ya" "$yr" "$yt" | grep -c 'kind=\\"ip\\"'); yh=$(printf '%s\n' "$yr" | grep -c 'kind=\\"net6\\"')
yf=$(printf '%s\n' "$wa" | grep -cE "ipOwnBan\(a, d\)|ipCanBan\(a, d, |alwBtn\(d, true\)")
wu=$(awk '/^  function u6Items\(u, s, d\) \{/ { p = 1 } p { print } p && /^  }$/ { exit }' "$J")
yi=$(printf '%s\n%s\n' "$wa" "$wu" | grep -cE "MI\.ban6\(u\)|MI\.unban6\(u, |MI\.promote6\(u\)|u6Items\(u, s, d\)(\.concat\([^)]*\[MI\.forget\(u\)\][^)]*\)|\.concat\(w6Of\(d, u\) \? \[MI\.forget\(u\), MI\.rewatch\(u\)\] : \[\]\))?\.map\(function \(x\) \{ return miBtn\(x\)")
yk=$({ printf '%s\n%s\n' "$wa" "$wu" | grep -cE "MI\.chttl\(u\)|miBtn\(MI\.chttl\(a\)\)"; grep -cE "MI\.chttl\(r\.a\)|r\.t === 'tallow' \? \[MI\.chttla\(r\.a\)\]" "$J"; } | awk '{ s += $1 } END { print s + 0 }')
yl=$(grep -cE "nowChip\((e|x)\.cidr, null, v6Now\((e|x)\.cidr\)\)|mi(tems)? = (v6 \? |x6 \? )v6Items\((e|x)\.cidr\)" "$J")
if [ -z "$ya" ] || [ -z "$yr" ] || [ -z "$yt" ] || [ "$yb" != 0 ] || [ "${yc:-0}" = 0 ] || [ "$yd" != 1 ] || [ "$yd2" != 1 ] || [ "$yd3" != 1 ] || [ "$yg" != 1 ] || [ "$yj" != 2 ] || [ "$ye" != 0 ] || [ "$yh" -lt 2 ] || [ "$yf" -lt 3 ] || [ "$yi" -lt 3 ] || [ "$yk" -lt 5 ] || [ "$yl" -lt 3 ]; then
    echo "DÜŞTÜ: IPv6 eylemleri ayrı yol değil (do_action6 $([ -n "$ya" ] && echo var || echo yok), do_action6r $([ -n "$yr" ] && echo var || echo yok), v6_chttl / v6_tlines $([ -n "$yt" ] && echo var || echo yok), içinde IPv4 işlevi $yb satır, do_action kapısı parse_deny'den önce (banpfx ve chttl dahil): ${yc:-yok}, v6_own tek okuyucudan $yd, v6_rng tek okuyucudan $yd2, v6_tlines tek okuyucudan $yd3, önek kapısı $yg, süre kapısı $yj / 2, IPv4 olay türü $ye, net6 olayı $yh / 2, kart kararı tek kaynaktan $yf / 3, birim düğmeleri MI'den $yi / 3 satır, süre öğesi MI'den $yk / 5, Geçmiş IPv6 satırı S.v6'dan $yl / 3)"; F=$((F + 1))
else echo "GEÇTİ: IPv6 eylemleri ayrı yolda (adres ve önek, süreyi değiştir dahil; IPv4 okuyucularına girmez; durum tek okuyucudan; kart kararı, birim düğmeleri ve süre öğesi tek kaynaktan; Geçmiş IPv6 satırı S.v6'dan)"; fi
# IPv6 SAYIMI TEK İŞLEV (V7a, 1.19.12; V7b 1.19.13 bütün seviyeler: v6_count): IPv6 blok (/64), site (/56), ağ (/48) ve duyurulan aralığın
# sayımı yalnız v6_count'ta (tek awk geçişi); tur (v6_auto) ve kart (v6_card) onu
# çağırır, adres sorgusu ve aralık kartı v6_card'ı — ikisi ayrı sayarsa kartın "3 / 3"ü turun kararından ayrışır. Karar IPv4'ün sayım ve
# karar işlevlerine (net_count, b24_hit, lv_pick, range_auto, level_warn …) ve IPv4 temel işlevlerine girmez; hücrenin sonucu (cell_res),
# sayım sözü (cnt_text) ve geçici ban süresi (temp_block_sec) IPv4'ün TEK yerlerinden. Sunucunun IPv6 adresleri tek okuyucudan (srv6_load)
sa=$(grep -c '^v6_count() {' "$SHF"); sb=$(grep -c 'function full(h,' "$SHF")
sc=$(awk '/^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { fn = $1; sub(/\(.*/, "", fn) } !/^[[:space:]]*#/ && /(^|[^a-z_0-9])v6_(b64|count) "/ { print fn }' "$SHF" | sort | paste -sd' ' -)
sd=$(awk '/^(v6_auto|v6_unit|v6_note)\(\) \{/ { p = 1 } p { print } p && /^}$/ { p = 0 }' "$SHF")      # tur: birimleri toplayan v6_auto + tek değerlendirici v6_unit (V7c)
se=$(printf '%s\n' "$sd" | grep -cE '(^|[^a-z_0-9])(net_count|b24_hit|lv_pick|lv_unit|range_auto|level_warn|wl_cut|wl_range16|wl_check|self_overlap|perm_covers|tb_present|ip2int|cidr_range|parse_deny|cnt_add|cnt_watched|watch_mark|rng_chain)( |$|;)')
sf=$(printf '%s\n' "$sd" | grep -cE 'v6_res "\$L" "\$key"|cnt_text "\$\{lw\^\^\}" ALL|temp_block_sec V6')
sg=$(awk '/^v6_cell\(\) \{/ { p = 1 } p && /cell_res V6C X/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
sh=$(grep -c 'ip -6 -o addr show' "$SHF"); si=$(grep -cE '^ +v6_card "\$h"; o\+=|\[ "\$bits" (=|-le) 64 \] && v6_card "\$lo"' "$SHF")
if [ "$sa" != 1 ] || [ "$sb" != 1 ] || [ "$sc" != "v6_auto v6_card v6_rv v6_ub_events" ] || [ -z "$sd" ] || [ "$se" != 0 ] || [ "$sf" -lt 3 ] || [ "$sg" != 1 ] || [ "$sh" != 1 ] || [ "$si" != 2 ]; then
    echo "DÜŞTÜ: IPv6 sayımı tek işlev değil (v6_count tanımı $sa, sayım programı $sb, çağıranlar «$sc» (v6_auto v6_card v6_rv v6_ub_events olmalı: tur, kart, Kontrol satırının yeniden sınanması 1.19.16, ban altında ihlal olayı 1.19.21), turda IPv4 karar / sayım işlevi $se satır, ortak söz / sonuç / süre $sf / 3, v6_cell → cell_res $sg, sunucu adresi okuyucusu $sh / 1, kartlar v6_card'dan $si / 2)"; F=$((F + 1))
else echo "GEÇTİ: IPv6 sayımı tek işlev (v6_count, bütün seviyeler: tur ve kart; karar IPv4 işlevlerine girmez, sonuç / söz / süre IPv4'ün tek yerlerinden; sunucu adresi tek okuyucudan)"; fi
# IPv6 KAPSAMA KARARI TEK İŞLEV (H23, 1.19.21): "önce / açık / ban altında" kararı yalnız v6_count'un awk'ındaki c6d'de (IPv4'ün cov_decide kuralı);
# sayımın kapatan liste süzgeci (clx) kendi liste döngüsünü yazmaz, c6d'ye sorar. Defter (covers6) yalnız v6_cov_load'da okunur, yalnız v6_cov_keep'te
# yazılır; listelerin anahtarı ve kapattığı servisler tek yerde (v6_cov_lists). IPv6 yolu IPv4'ün karar / defter işlevlerine (cov_decide, cov_prep,
# cov_load, sgl_elig, under_events) girmez; olay türü IPv4'ünkü (under_ban; yeni tür yok). Panel: IPv6 Kontrol satırı ve kartlar IPv4'ün ban altında
# ihlal bileşenlerinden (ubNote, rvStates, rvCard)
ca1=$(grep -c 'function c6d(' "$SHF"); ca2=$(grep -c 'QCS\[QIX\[i\]\]' "$SHF")
# 1.19.22 (H38): sayım süzgeci listelerle birlikte bloktan dar aralık banlarını da c6d'den alır (ol 2) — kendi aralık döngüsünü yazmaz
ca3=$(awk '/^v6_count\(\) \{/ { p = 1 } p && /function clx\(/ { q = 1 } q && /d = c6d\(h, r, 0, 2\)/ { n++; q = 0 } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
ca4=$(grep -c '< "\$COVERS6_FILE"' "$SHF"); ca5=$(awk '/^v6_cov_load\(\) \{/ { p = 1 } p && /< "\$COVERS6_FILE"/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
ca6=$(grep -c '> "\$COVERS6_FILE\.tmp\.\$\$"' "$SHF"); ca7=$(grep -cE '^ +if \[\[ "\$x" =~ \^as\(\[0-9\]\+\)\$ \]\]; then +# sağlayıcı' "$SHF")
ca8=$(awk '/^(v6_ub_rows|v6_ub_events|v6_ub_group|v6_cov_keep|v6_cov_keys|v6_cov_lists)\(\) \{/ { p = 1 } p && /(^|[^a-z_0-9])(cov_decide|cov_prep|cov_load|cov_keep|cov_keys|sgl_elig|under_events|cloud_has|cloud_cover)( |$|;)/ { n++ } p && /^}$/ { p = 0 } END { print n + 0 }' "$SHF")
ca9=$(grep -c 'ev under_ban "\$d"' "$SHF"); ca10=$(grep -cE 'under_ban6|"under6"' "$SHF")
ca11=$(awk '/^  function r6Row\(e\) \{/ { p = 1 } p && /ubNote\(e\)/ { a++ } p && /rvStates\(e, evPill\(e\)\)/ { b++ } p && /^  \}$/ { exit } END { print (a > 0 && b > 0) ? 1 : 0 }' "$J")
ca12=$(awk '/^  function rv6Fact\(a\) \{/ { p = 1 } p && /rvCard\(row\)/ { n++ } p && /^  \}$/ { exit } END { print n + 0 }' "$J")
if [ "$ca1" = 1 ] && [ "$ca2" = 1 ] && [ "$ca3" = 1 ] && [ "$ca4" = 1 ] && [ "$ca5" = 1 ] && [ "$ca6" = 1 ] && [ "$ca7" = 1 ] && [ "$ca8" = 0 ] && [ "$ca9" = 2 ] && [ "$ca10" = 0 ] && [ "$ca11" = 1 ] && [ "$ca12" = 1 ]; then
    echo "GEÇTİ: IPv6 kapsama kararı tek işlev (c6d; sayımın liste süzgeci ona sorar, defter tek okuyucu / tek yazıcı, IPv4 karar işlevlerine girmez, olay türü IPv4'ünkü, panel IPv4 bileşenleriyle)"
else echo "DÜŞTÜ: IPv6 kapsama kararı tek işlev değil (c6d tanımı $ca1/1, liste servis okuması $ca2/1, clx → c6d $ca3/1, covers6 okuyan $ca4/1 (v6_cov_load'da $ca5/1), yazan $ca6/1, liste anahtarı $ca7/1, IPv6 yolunda IPv4 karar işlevi $ca8/0, under_ban olayı $ca9/2 (IPv4 + IPv6), yeni olay türü $ca10/0, r6Row IPv4 bileşenleri $ca11/1, kart rvCard $ca12/1)"; F=$((F + 1)); fi
# 1.19.22 (H37 + H39): (a) IPv6 adres kartının duyurulan aralığı tek önek sorusundan (do_lookup6 v6_pfx_load'u çağırır; net_q / v6_pfx_q'ya kendisi
# sormaz), kural sayımı v6_card'ın tek yolundan (v6_card adres kartında PFX'i atlamaz), panelde aynı birim satırı çizicisi (d.lvs; ayrı satır kurucu
# yok, adı lv pfx6'dan). (b) CDN sebebi tek çekirdek: cdn_match (denemeler önbelleği ↔ cdn_sites) bir kez tanımlı; IPv4 cdn_hit ve IPv6 cdn_hit6
# ona sorar, ACCTW yalnız cdn_match'te okunur; IPv6 ban altında ihlal yolu (v6_ub_rows, v6_ub_events) cdn_hit6'ya sorar, "cdn":0 sabiti yazmaz
cb1=$(awk '/^do_lookup6\(\) \{/ { p = 1 } p && /v6_pfx_load "\$\{h:0:12\}"/ { a++ } p && /(net_q|v6_pfx_q) / { b++ } p && /^}$/ { exit } END { print (a == 1 && b == 0) ? 1 : 0 }' "$SHF")
cb2=$(awk '/^v6_card\(\) \{/ { p = 1 } p && /PFX:\) continue/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
cb3=$(grep -c "s.lv === 'pfx6' ? t('lv_pfx')" "$J")
cb4=$(grep -c '^cdn_match() {' "$SHF"); cb5=$(awk '/^cdn_hit6?\(\) \{/ { p = 1 } p && /cdn_match "/ { n++ } p && /^}$/ { p = 0 } END { print n + 0 }' "$SHF")
cb6b=$(awk '/^cdn_match\(\) \{/ { p = 1 } p && /ACCTW\[\$1\]/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
# 1.19.27 (H52): kaydın IP başına sebepleri tek toplayıcıda (ua_add: csfr_hit, cdn_hit / cdn_hit6, via_of); IPv6 yolları ona "6" ile sorar
cb7=$(awk '/^(v6_ub_rows|v6_ub_events)\(\) \{/ { p = 1 } p && /ua_add 6 "\$h"/ { a++ } p && /(cdn=0|"cdn":0|cdn_hit "|cdn_hit6 ")/ { b++ } p && /^}$/ { p = 0 } END { print (a == 2 && b == 0) ? 1 : 0 }' "$SHF")
if [ "$cb1" = 1 ] && [ "$cb2" = 0 ] && [ "$cb3" = 1 ] && [ "$cb4" = 1 ] && [ "$cb5" = 2 ] && [ "$cb6b" -ge 1 ] && [ "$cb7" = 1 ]; then
    echo "GEÇTİ: IPv6 adres kartının duyurulan aralığı tek önek sorusundan ve tek sayımdan; IPv6 CDN sebebi IPv4'ün çekirdeğinden (cdn_match)"
else echo "DÜŞTÜ: IPv6 duyurulan aralık / CDN sebebi tek kaynak değil (do_lookup6 v6_pfx_load $cb1/1, v6_card adres kartında PFX atlıyor $cb2/0, panel satır adı lv pfx6 $cb3/1, cdn_match tanımı $cb4/1, cdn_hit / cdn_hit6 → cdn_match $cb5/2, cdn_match ACCTW okur $cb6b/1+, IPv6 olay / satır ua_add 6'dan $cb7/1)"; F=$((F + 1)); fi
# İSTEĞİ KİM GETİRDİ TEK İŞLEV (H52, 1.19.27): soru (via_of) ve günlük okuması (via_load, AWK_VIA) bir kez tanımlı; via_of'a yalnız kaydın toplayıcısı
# (ua_add) sorar; dört yol (IPv4 olayı ve Kontrol satırı, IPv6 satırı ve olayı) ua_add'den sayar — kendisi csfr_hit / cdn_hit çağırmaz; bildirim
# bölümü tek kurucudan (ub_mail; M_UNDER_L yalnız orada); WebShield günlüğü ve "PEER:" alanı yalnız kaynak kataloğunda (via_srcs, AWK_VIA); panelin
# kararı ubCdn'de "via" alanından (eski kayıt cdn). Eski motorda via_of / ua_add yok: düşer
cv1=$(grep -cE '^(via_of|via_load|via_want|ua_add|ub_mail)\(\) \{' "$SHF"); cv2=$(grep -c "^AWK_VIA='" "$SHF")
cv3=$(grep -v '^ *#' "$SHF" | grep -cE '(^|[^_a-z])via_of "')
cv3b=$(awk '/^ua_add\(\) \{/ { p = 1 } p && /via_of "/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
cv4=$(grep -cE 'ua_add [46] "\$(ip|uip|h)"' "$SHF")
cv5=$(awk '/^(under_events|v6_ub_rows|v6_ub_events)\(\) \{/ { p = 1 } p && /(csfr_hit|cdn_hit6?) "/ { n++ } p && /^}$/ { p = 0 } END { print n + 0 }' "$SHF")
cv6=$(grep -c '"\$M_UNDER_L"' "$SHF"); cv7=$(grep -cE '^ *ip6?_lines "\$UA_M" [^;]*; ub_mail ' "$SHF")
cv8=$(grep -v '^ *#' "$SHF" | grep -c 'WEBSHIELD_LOG'); cv9=$(grep -c 'PEER:' "$SHF")
cv10=$(grep -c 'function ubCdn(u) { if (!u) return false; var v = u.via != null ? +u.via : +u.cdn;' "$J")
if [ "$cv1" = 5 ] && [ "$cv2" = 1 ] && [ "$cv3" = 1 ] && [ "$cv3b" = 1 ] && [ "$cv4" = 4 ] && [ "$cv5" = 0 ] && [ "$cv6" = 1 ] && [ "$cv7" = 2 ] && [ "$cv8" = 2 ] && [ "$cv9" -ge 1 ] && [ "$cv10" = 1 ]; then
    echo "GEÇTİ: isteği kim getirdi tek işlev (via_of / via_load; dört yol ua_add'den, bildirim ub_mail'den, WebShield yalnız kaynak kataloğunda, panel ubCdn via alanından)"
else echo "DÜŞTÜ: isteği kim getirdi tek işlev değil (tanımlar $cv1/5, AWK_VIA $cv2/1, via_of çağrısı $cv3/1 (ua_add'de $cv3b/1), ua_add çağıran yol $cv4/4, yollarda doğrudan csfr_hit / cdn_hit $cv5/0, M_UNDER_L $cv6/1, ub_mail çağrısı $cv7/2, WEBSHIELD_LOG $cv8/2, PEER $cv9/1+, panel ubCdn via $cv10/1)"; F=$((F + 1)); fi
# TANINAN ARACI TEK KARAR (H66 + H64 + H68, 1.19.28): aracının tanınıp tanınmadığı (VIA_NK) ve adı yalnız via_name'de (izin listesinin okuyucuları:
# wl_overlap, wl_svc_of, v6_svc_of, v6_alw_has), via_of VIA_NK'yı okur; izinli servis kaydının adı "services.allow (AD)" yalnız wl_svc_of'ta
# ve gösterimde (wl_short) okunur — ilk çakışan kaydın metnine bakan ikinci yer yok; aracıların yazımı (UA_VS / UA_US) yalnız via_join'den;
# panel tanınmayan aracıyı ub_vu satırıyla gösterir, ubCdn kuralı değişmez (via alanı yalnız tanınan). Eski motorda via_join / VIA_NK yok: düşer
cw1=$(awk '/^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { fn = $1; sub(/\(.*/, "", fn) } !/^[[:space:]]*#/ && /VIA_NK=/ { print fn }' "$SHF" | sort -u | paste -sd' ' -)
cw2=$(awk '/^via_of\(\) \{/ { p = 1 } p && /VIA_NK/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
cw3=$(awk '/^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { fn = $1; sub(/\(.*/, "", fn) } !/^[[:space:]]*#/ && /services\\\.allow\\ \\\(/ { print fn }' "$SHF" | sort -u | paste -sd' ' -)
cw4=$(grep -c '^via_join() {' "$SHF"); cw5=$(grep -v '^ *#' "$SHF" | grep -oE 'UA_(VS|US)="[^"]*"' | LC_ALL=C sort -u | paste -sd' ' -)
cw6=$(awk '/^via_name\(\) \{/ { p = 1 } p && /wl_overlap "/ { a++ } p && /wl_svc_of "/ { b++ } p && /v6_svc_of "/ { c++ } p && /v6_alw_has "/ { d++ } p && /^}$/ { exit } END { print (a && b && c && d) ? 1 : 0 }' "$SHF")
cw7=$(awk '/^  function ubCause\(u\) \{/ { p = 1 } p && /ub_vu/ { n++ } p && /^  \}$/ { exit } END { print n + 0 }' "$J")
if [ "$cw1" = via_name ] && [ "$cw2" -ge 1 ] && [ "$cw3" = "wl_short wl_svc_of" ] && [ "$cw4" = 1 ] && [ "$cw5" = 'UA_US="" UA_US="$REPLY" UA_VS="" UA_VS="$REPLY"' ] && [ "$cw6" = 1 ] && [ "$cw7" = 1 ]; then
    echo "GEÇTİ: tanınan aracı tek karar (via_name; ad bütün çakışan kayıtlardan wl_svc_of, yazım via_join, panel ub_vu)"
else echo "DÜŞTÜ: tanınan aracı tek karar değil (VIA_NK yazan «$cw1» (via_name olmalı), via_of VIA_NK okur $cw2/1+, services.allow adını okuyan «$cw3» (wl_short wl_svc_of olmalı), via_join $cw4/1, UA_VS / UA_US yazımı «$cw5», via_name okuyucuları $cw6/1, panel ub_vu $cw7/1)"; F=$((F + 1)); fi
# CSF ARTIĞI IPv6 KURALI TEK OKUYUCU (H16, 1.19.17): ip6tables kural dökümü motorda yalnız v6_stray_pass'de okunur (turda v6_stray_scan'den; aday varsa ikinci kez), sonuç
# dosyası (v6stray) yalnız v6_stray_scan'de yazılır ve v6_stray_load'da okunur; kart, durum, ip_info ve sağlık kaydı o dosyadan. Eklenti
# CSF'in kuralını SİLMEZ: motorda "ip6tables -D" yalnız kullanıcıya verilen komut metninde (v6_stray_cmd) geçer. Panel S.v6.stray'i yalnız
# v6Now okur (sayfanın IPv6 durumu tek işlevden)
s1=$(grep -c 'ip6tables -w -S' "$SHF"); s2=$(awk '/^v6_stray_pass\(\) \{/ { p = 1 } p && /ip6tables -w -S/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
s3=$(awk '/^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { fn = $1; sub(/\(.*/, "", fn) } !/^[[:space:]]*#/ && /\/v6stray"/ { print fn }' "$SHF" | sort -u | paste -sd' ' -)
s4=$(grep -nE '^[^#]*ip6tables -D' "$SHF" | grep -v 'ip6tables -D \$r' | grep -c .); s5=$(grep -c 'S\.v6\.stray' "$J")
if [ "$s1" = 1 ] && [ "$s2" = 1 ] && [ "$s3" = "v6_stray_load v6_stray_scan" ] && [ "$s4" = 0 ] && [ "$s5" = 1 ]; then
    echo "GEÇTİ: CSF artığı IPv6 kuralı tek okuyucu (v6_stray_pass → v6_stray_scan → v6stray → v6_stray_load; eklenti kuralı silmez; panelde v6Now)"
else echo "DÜŞTÜ: CSF artığı IPv6 kuralı tek okuyucu değil (ip6tables -S okuyan $s1/1, v6_stray_pass'de $s2/1, dosyayı kullanan «$s3» (v6_stray_load v6_stray_scan olmalı), komut metni dışında ip6tables -D $s4/0, panelde S.v6.stray okuyan $s5/1)"; F=$((F + 1)); fi
# ÜST SEVİYELER AYRI YOLDA (V7b, 1.19.13): IPv6 site / ağ / duyurulan aralığın bildirimi (v6_up) IPv4'ün bildirim ve karar işlevlerine
# (level_warn, range_auto, lv_pick, net_count …) girmez; sayım sözü IPv4'ün tek yerinden (cnt_text), önek tek arama yardımcısından (net_q →
# tools/net-lookup.pl "6:"); sayımın hiyerarşisi (alt seviyede tutan birimin adresleri) v6_count'un içinde (EX)
uu=$(awk '/^(v6_unit|v6_note)\(\) \{/ { p = 1 } p { print } p && /^}$/ { p = 0 }' "$SHF")      # 1.19.17 (V7c): üst seviyeler blokla aynı değerlendiricide (v6_up kalktı)
ua1=$(printf '%s\n' "$uu" | grep -cE '(^|[^a-z_0-9])(level_warn|range_auto|lv_pick|lv_unit|net_count|pfx_hit|net_hit16|wid_hit|ign_covers|ign_until)( |$|;)')
ua2=$(printf '%s\n' "$uu" | grep -c 'cnt_text "\${lw^^}" ALL'); ua3=$(grep -c "net_q \"6:" "$SHF"); ua4=$(grep -c '\^6:(\[0-9a-f\]{32})' "$D/tools/net-lookup.pl")
ua5=$(awk '/^v6_count\(\) \{/ { p = 1 } p && /EX\[A\[i\]\] = 1/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
if [ -z "$uu" ] || [ "$ua1" != 0 ] || [ "$ua2" != 1 ] || [ "$ua3" != 1 ] || [ "$ua4" != 1 ] || [ "$ua5" != 2 ]; then
    echo "DÜŞTÜ: IPv6 üst seviyeleri ayrı yolda değil (v6_unit $([ -n "$uu" ] && echo var || echo yok), IPv4 işlevi $ua1, ortak söz $ua2/1, önek sorusu $ua3/1, yardımcıda IPv6 sorusu $ua4/1, hiyerarşi sayımda $ua5/2: blok bildirimi + üst seviye)"; F=$((F + 1))
else echo "GEÇTİ: IPv6 üst seviyeleri ayrı yolda (blokla aynı değerlendirici v6_unit; söz cnt_text'ten, önek tek arama yardımcısından, hiyerarşi v6_count'ta)"; fi
# IPv6 SUSTURMA TEK OKUYUCU (V7b, 1.19.13): ignored6 dosyasını yalnız ign6_load okur (yazanlar v6_ign ve tur budaması); IPv4'ün ign_* işlevleri
# IPv6'yı bilmez, IPv6 yolları (v6_auto, v6_up, v6_rv, kartlar) IPv4'ün ign_covers'ını çağırmaz. Panel: S.v6.ign'ı yalnız ig6Of ve i6All okur
ia=$(grep -c '< "\$IGNORE6_FILE"' "$SHF"); ib=$(awk '/^ign6_load\(\) \{/ { p = 1 } p && /< "\$IGNORE6_FILE"/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
ic=$(awk '/^(ign_load|ign_covers|ign_until|ign_since)\(\) \{/ { p = 1 } p && /IGNORE6|ign6|IGN6/ { n++ } p && /^}$/ { p = 0 } END { print n + 0 }' "$SHF")
id=$(awk '/^(v6_auto|v6_unit|v6_rv|v6_ignj|v6_ign_row|do_lookup6|do_lookup6r)\(\) \{/ { p = 1 } p && /(^|[^a-z_0-9])ign_(covers|until|load)( |$|;)/ { n++ } p && /^}$/ { p = 0 } END { print n + 0 }' "$SHF")
ie=$(grep -cE '\(S\.v6 \|\| \{\}\)\.ign\b|S\.v6\.ign\b' "$J"); ig=$(grep -cE '^  function (ig6Of|i6All)\(' "$J")
if [ "$ia" != 1 ] || [ "$ib" != 1 ] || [ "$ic" != 0 ] || [ "$id" != 0 ] || [ "$ie" != 2 ] || [ "$ig" != 2 ]; then
    echo "DÜŞTÜ: IPv6 susturma tek okuyucuda değil (dosyayı okuyan $ia/1, ign6_load'da $ib/1, IPv4 ign_* içinde IPv6 $ic, IPv6 yolunda IPv4 ign_* $id, panelde S.v6.ign okuyan $ie/2, ig6Of / i6All $ig/2)"; F=$((F + 1))
else echo "GEÇTİ: IPv6 susturma tek okuyucuda (ign6_load; IPv4 ign_* IPv6 bilmez; panel ig6Of / i6All)"; fi
# BİRİM ADI b64 TEK TANIM (V7a, 1.19.12): IPv6 bloğun adı motorda yalnız unit_word'de (M_LV_B64), panelde yalnız uW'de (u_b64 → t('u_' + lv));
# türü motorda unit_lv, panelde uLv bulur (adreste ":" ve /64). Metne elle "IPv6 blok (/64)" yazılırsa iki yer ayrışır
ua=$(grep -v '^[[:space:]]*M_' "$SHF" | grep -v '^[[:space:]]*#' | grep -c 'M_LV_B64'); ub=$(awk '/^unit_word\(\) \{/ { p = 1 } p && /M_LV_B64/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
uc=$(awk '/^unit_lv\(\) \{/ { p = 1 } p && /b64/ { n++ } p && /^}$/ { exit } END { print n + 0 }' "$SHF")
ud=$(grep -c "t('u_b64'" "$J"); ue=$(awk '/^  function uLv\(c, lv\) \{/ { p = 1 } p && /b64/ { n++ } p && /^  }$/ { exit } END { print n + 0 }' "$J")
uf=$(sed 's#[[:space:]]//.*##' "$J" | grep -v "u_b64: '\|rl_B64: '\|rl_h_B64\|sm_u_B64\|'IPv6 blok (/64)'\|'IPv6 block (/64)'" | grep -cE "IPv6 blo(k|ck) \(/64\)")
if [ "$ua" != 1 ] || [ "$ub" != 1 ] || [ "$uc" -lt 1 ] || [ "$ud" != 0 ] || [ "$ue" -lt 1 ] || [ "$uf" != 0 ]; then
    echo "DÜŞTÜ: IPv6 bloğun adı tek tanımda değil (motor M_LV_B64 unit_word dışında $ua / 1 yer, unit_word'de $ub, unit_lv b64 $uc, panelde elle t('u_b64') $ud, uLv b64 $ue, metne elle yazılmış ad $uf)"; F=$((F + 1))
else echo "GEÇTİ: IPv6 bloğun adı tek tanımda (motor unit_word / unit_lv, panel uW / uLv)"; fi
# OLAY KAYDI KOPYALARI (S10, 1.17.15): "birimin son kararı" olay kümesi tek tanımda (EV_DECIDE_TYPES; iki yerde elle yazılıydı) ve
# JSON parçasından IP çekme deseni tek işlevde (json_ips; altı yerde aynı grep | cut)
oe=$(grep -cF 'temp24|add24|promote|manual_ban|manual_unban|expire|limit_gone' "$SHF")
oi=$(grep -cF "grep -oE '\"ip\":\"[0-9.]+\"'" "$SHF")
ou=$(grep -c 'json_ips <<< ' "$SHF")
if [ "$oe" != 1 ] || [ "$oi" != 1 ] || [ "$ou" -lt 6 ]; then
    echo "DÜŞTÜ: olay kaydı kopyaları (son karar kümesi $oe yerde, IP deseni $oi yerde, json_ips çağrısı $ou)"; F=$((F + 1))
else echo "GEÇTİ: olay kaydında son karar kümesi ve IP deseni tek tanımda (EV_DECIDE_TYPES, json_ips)"; fi
# ÖZET KUTUSUNDA OK = AYNI SAYININ DEĞİŞİMİ (D3, 1.17.16): ok (delta) yalnız yanındaki sayının kendi değişimini gösterir. "Kontrol
# edilecek" kutusunun büyük sayısı listedeki satır, dönemde işaretlenen ise ayrı ölçü → ok değil, adıyla yazılır (k_rv_win)
rd=$(grep -c 'delta(rDelta' "$J"); rw=$(grep -c "t('k_rv_win', winLbl(), num(rwn\[0\]))" "$J")
if [ "$rd" != 0 ] || [ "$rw" != 1 ]; then
    echo "DÜŞTÜ: özet kutusunda ok başka ölçüyü gösteriyor (Kontrol edilecek: ok $rd, adıyla yazım $rw/1)"; F=$((F + 1))
else echo "GEÇTİ: Kontrol edilecek kutusunda dönemde işaretlenen sayı adıyla yazılır, ok yok"; fi
# AYNI SAYI BİR KEZ (D2, 1.17.17): Etkisini ölç servis ayrıntısının başlığı, üstteki servis tablosunun "Gelen" sayısını yinelemez
sn=$(grep -c "t('im_sv_n'" "$J")
if [ "$sn" != 1 ]; then
    echo "DÜŞTÜ: servis sayısı (im_sv_n) $sn yerde yazılıyor (yalnız servis tablosunda olmalı)"; F=$((F + 1))
else echo "GEÇTİ: Etkisini ölç servis sayısı yalnız servis tablosunda"; fi
# ZİNCİR TEK İŞLEMDE (S11, 1.17.16): mangle zincirini kuran araçlar kuralı tek tek eklemez (boşaltma ile son kural arasında zincir hiçbir
# şeyi kesmez) → ag_rule kuyruğu + ag_chain_load. WEB GÜNLÜĞÜ LİSTESİ TEKİL: günlük ağacını tarayan her yer dosyayı aygıt:inode ile
# tekilleştirir (cPanel aynı dosyayı iki yoldan gösterir; her istek iki kez sayılıyordu)
TD="${TOOLS:-$D/tools}"
# IPv6 ikizleri de (V8a kiralık liste, V8b ban koruması): ip6tables'a tek tek "-A" yazılmaz, XT_IPT=ip6tables ag_chain_load
za=$(grep -cE '(M|I6) -A "\$(CHAIN|X)"' "$TD/cloud-ban.sh" "$TD/ban-guard.sh" | awk -F: '{ s += $2 } END { print s + 0 }')
zl=$(grep -c 'ag_chain_load ' "$TD/cloud-ban.sh" "$TD/ban-guard.sh" | awk -F: '$2 >= 1 { s++ } END { print s + 0 }')
z6=$(grep -c 'XT_IPT=ip6tables ag_chain_load ' "$TD/cloud-ban.sh" "$TD/ban-guard.sh" | awk -F: '$2 >= 1 { s++ } END { print s + 0 }')
gf=$(grep -hE 'find -L "\$(dir|DIR)" -type f -mmin' "$SHF" "$TD"/*.sh | grep -c .); gu=$(grep -hE 'find -L "\$(dir|DIR)" -type f -mmin' "$SHF" "$TD"/*.sh | grep -c "%D:%i")
if [ "$za" != 0 ] || [ "$zl" != 2 ] || [ "$z6" != 2 ] || [ "$gf" -lt 3 ] || [ "$gf" != "$gu" ]; then
    echo "DÜŞTÜ: zincir tek işlemde / günlük listesi tekil (tek tek eklenen kural $za, ag_chain_load kullanan araç $zl/2, IPv6'da $z6/2, günlük taraması $gf, tekil olan $gu)"; F=$((F + 1))
else echo "GEÇTİ: mangle zinciri tek işlemde yüklenir (2 araç, IPv4 ve IPv6), web günlüğü listesi aygıt:inode ile tekil ($gf yer)"; fi
# YEREL AĞ VERİSİ (1.18.0): (1) arama yardımcısı tools/net-lookup.pl yalnız net_q'da açılır (süreç başına tek yardımcı; ikinci bir okuyucu
# dizinin biçimini ayrıca bilmek zorunda kalırdı). (2) OWN_SRC_CATALOG'daki her sahip kaynağının motorda own_q_<ad> / own_n_<ad> işlevi,
# panelde iki dilde src_<ad>, os_<ad>_d ve stb_how_<ad> metni var (Sahip sorgusu tablosu satırı bunlardan çizer). (3) ağ verisinin dosya
# listesi motorda (NET_CATALOG) ve panelde (NET_CAT) aynı
nlk=$(awk '/^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { fn = $1; sub(/\(.*/, "", fn) } !/^[[:space:]]*#/ && /perl[^#]*net-lookup\.pl/ && fn != "net_q" { print NR ": " fn }' "$ME")
nlq=$(awk '/^net_q\(\) *\{/ { f = 1 } f && /perl[^#]*net-lookup\.pl/ { n++ } f && /^\}/ { f = 0 } END { print n + 0 }' "$ME")
if [ -z "$nlk" ] && [ "$nlq" = 1 ]; then echo "GEÇTİ: ağ verisinin arama yardımcısı yalnız net_q'da açılır"
else echo "DÜŞTÜ: net-lookup.pl net_q dışında çağrılıyor ya da net_q'da yok (net_q'da $nlq)"; [ -n "$nlk" ] && printf '%s\n' "$nlk"; F=$((F + 1)); fi
osc=$(sed -n 's/^OWN_SRC_CATALOG="\([^"]*\)".*/\1/p' "$ME" | head -n 1); oeks=""
for s in $osc; do
    grep -q "^own_q_$s() " "$ME" || oeks+=" own_q_$s"; grep -q "^own_n_$s() " "$ME" || oeks+=" own_n_$s"
    for k in "src_$s" "os_${s}_d" "stb_how_$s"; do [ "$(grep -o "[ {]$k: '" "$J" | grep -c .)" -ge 2 ] || oeks+=" $k"; done
done
if [ -n "$osc" ] && [ -z "$oeks" ]; then echo "GEÇTİ: her sahip kaynağının sorgu işlevleri ve panel metinleri var ($osc)"
else echo "DÜŞTÜ: sahip kaynağı eksik:${oeks:- katalog okunamadı}"; F=$((F + 1)); fi
nce=$(sed -n 's/^NET_CATALOG="\([^"]*\)".*/\1/p' "$ME" | head -n 1); ncp=$(grep -o "var NET_CAT = \[[^]]*\]" "$J" | grep -o "'[a-z0-9]*'" | tr -d "'" | paste -sd' ' -)
if [ -n "$nce" ] && [ "$nce" = "$ncp" ]; then echo "GEÇTİ: ağ verisinin dosya listesi motorda ve panelde aynı ($nce)"
else echo "DÜŞTÜ: ağ verisinin dosya listesi motor «$nce» ↔ panel «$ncp»"; F=$((F + 1)); fi
# ANA SÜREÇTEN UZUN YAŞAYAN ARKA PLAN İŞİ (H32, 1.19.19): kilit tanımlayıcısını bırakıp (9>&-) arkaya atılan iş turun geçici kökünü (TMPDIR)
# kullanmaz — tur çıkarken kökü siler, çocukta tac / mktemp / sort sessizce boş döner (karar dosyası olay kaydını okuyamadı). Her böyle satır
# TMPDIR'ı turun önceki değerine (TMP_ORIG) çevirir
bgl=$(grep -nE '9>&-[^#]*&[[:space:]]*(\)|#|$)' "$ME" | grep -v '^[0-9]*:[[:space:]]*#')
bgn=$(printf '%s\n' "$bgl" | grep -c .); bgk=$(printf '%s\n' "$bgl" | grep -v 'TMPDIR="${TMP_ORIG' | grep -c .)
if [ "$bgn" -ge 2 ] && [ "$bgk" = 0 ]; then echo "GEÇTİ: arka plan işleri turun geçici kökünü kullanmaz ($bgn iş, TMPDIR=TMP_ORIG)"
else echo "DÜŞTÜ: arka plan işi turun geçici kökünü devralıyor ($bgk / $bgn)"; printf '%s\n' "$bgl" | grep -v 'TMPDIR="${TMP_ORIG' | cut -c1-150; F=$((F + 1)); fi
# "ESKİ BAN" KARARI TEK ÇEKİRDEK (H42, 1.19.24): BLOCK_EXPIRE_DAYS / BLOCK_ACTIVE_DAYS aritmetiği yalnız blk_age'de; IPv4 (blk_old) ve IPv6
# (blk_old6) ona sorar — ikinci bir "eski mi" hesabı IPv6'yı (ya da IPv4'ü) öbüründen ayırırdı. IPv6 ban satırını csf.deny'den silen yol tek
# (v6_deny_rm: Banı kaldır ve eski IPv6 banları); do_action6r kendi file_rewrite'ını yazmaz
oka=$(awk '/^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { fn = $1; sub(/\(.*/, "", fn) } !/^[[:space:]]*#/ && /(BLOCK_EXPIRE_DAYS[[:space:]]*\)\)|BLOCK_ACTIVE_DAYS \* 86400)/ { if (fn == "blk_age") n++; else print NR ": " fn } END { print "n=" n + 0 }' "$ME")
okb=$(awk '/^blk_old6?\(\) *\{/ { f = $1 } f && /blk_age / { c[f] = 1 } /^\}/ { f = "" } END { print (("blk_old()" in c) && ("blk_old6()" in c)) ? 1 : 0 }' "$ME")
okc=$(awk '/^do_action6r\(\) *\{/ { f = 1 } f && /file_rewrite "\$DENY_FILE"/ { n++ } f && /^\}/ { f = 0 } END { print n + 0 }' "$ME")
if [ "$oka" = "n=2" ] && [ "$okb" = 1 ] && [ "$okc" = 0 ] && grep -q '^v6_deny_rm() ' "$ME"; then echo "GEÇTİ: eski ban kararı tek çekirdekte (blk_age; IPv4 ve IPv6), IPv6 ban satırını silen yol tek (v6_deny_rm)"
else echo "DÜŞTÜ: eski ban kararı / IPv6 silme yolu tek değil (blk_age dışı: ${oka%n=*}; çekirdek ${oka##*n=}/2, blk_old+blk_old6 → blk_age $okb, do_action6r'de file_rewrite $okc)"; F=$((F + 1)); fi
[ $F -eq 0 ] && echo "GEÇTİ: tek kaynak ($J)" || echo "DÜŞTÜ: $F kural"
exit $F
