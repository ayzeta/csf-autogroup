#!/bin/bash
# DIŞ SÖZLEŞMELER — eklentiyi DIŞARIDAN kullananların dayandığı her şey tek yerde ve bekçi altında. Buradaki bir kural düşüyorsa
# değişiklik eklentinin içinde doğru olsa da başka bir yazılımı bozar: önce o yazılımla birlikte ele alınır.
#   bash tests/sozlesme/calistir.sh
#
# 1) WHMCS "CSF Self-Service Unblock" eklentisi (ayrı depo: csf-selfunblock). Kaynağından ölçüldü (2026-12-02, sürüm 1.0.0):
#    a) WhmClient::agTempDenies → <WHM>/cgi/csf_autogroup/api.php?a=tempban_check&ip=IP (GET, CSRF anahtarsız); cevapta yalnız
#       "ok":true, "rows" dizisi, her satırda "addr" (tek IP ya da aralık; tek IP eşleşmesini çağıran yapar) ve "until" okunur.
#       Davranış kuralları tests/api-uc'ta; burada uç, yolu ve alan adları.
#    b) GrepParser `csf -g IP` çıktısını okur ve eklentinin çekirdek nesnelerini ADIYLA tanır: ipset ag_hits eylemsiz sayaçtır
#       (engel sayılmaz), ag_cloud / ag_cl<N> kiralık liste kümeleri ve mangle zinciri AG_GUARD engeldir. Tanımadığı tek satır
#       "kontrol edilemedi" verir (hiçbir şey kaldırılmaz) → ad değişikliği ya da yeni bir çekirdek nesnesi o eklentiyi durdurur.
#    c) Aralık banı (eklentinin otomatik blok / aralık / ağ banları dahil) o eklentide "destek" sonucudur: tek IP satırı değildir.
#       Eklenti tek IP'yi KENDİLİĞİNDEN banlamaz (yalnız panelden elle): müşterinin kaldırdığı geçici banı geri koyan bir yol yok.
# 2) Kısa komut /usr/sbin/csf-autogroup: yöneticinin betiklerinde ve belgelerde geçen sözcükler.
# 3) Birleşik izinli servis dosyası (/opt/csf-autogroup/services-all.txt): başka yazılımlar (ModSecurity kuralı, PHP) okur; satırlar
#    yalın adres ya da CIDR, tek adres "/32"siz (Apache @ipMatchFromFile "/32"yi reddeder).
set -u
cd "$(dirname "$0")/../.." || exit 2
F=0; N=0
ok() { N=$((N + 1)); if eval "$2"; then echo "  ✓ $1"; else F=$((F + 1)); echo "  ✗ $1"; fi; }
A=whm/api.php
echo "dış sözleşmeler"
# 1a
ok "WHMCS: tempban_check ucu var, GET istisnası yalnız onun (CSRF denetiminden önce ayrılır)" "grep -q \"function ag_tempban_check\" $A && grep -qE \"'tempban_check'\" $A"
FN=$(awk '/^function ag_tempban_check/ { f = 1 } f { print } f && /^}/ { exit }' "$A")
ok "WHMCS: cevap alanları ok / rows / addr / until (o eklentinin okuduğu adlar)" "printf '%s' \"\$FN\" | grep -q \"'ok' => true\" && printf '%s' \"\$FN\" | grep -q \"'rows' =>\" && printf '%s' \"\$FN\" | grep -q \"'addr' =>\" && printf '%s' \"\$FN\" | grep -q \"'until' =>\""
ok "WHMCS: uç adresi <WHM>/cgi/csf_autogroup/api.php (kurulum dizini)" "grep -q '^CGI=/usr/local/cpanel/whostmgr/docroot/cgi/csf_autogroup\$' install.sh"
# 1b
ok "WHMCS: eylemsiz sayaç kümesi ag_hits (kuralında hedef yok: -j geçmez)" "grep -qE '^SET=ag_hits( |\$)' tools/block-hits.sh && grep -q '^RULE=(PREROUTING ! -i lo -m set --match-set \"\$SET\" src)\$' tools/block-hits.sh"
ok "WHMCS: koruma zinciri AG_GUARD" "grep -qE '^CHAIN=AG_GUARD( |\$)' tools/ban-guard.sh"
ok "WHMCS: kiralık liste kümeleri ag_cloud ve ag_cl<N>" "grep -qE '^SET=ag_cloud( |\$)' tools/cloud-ban.sh && grep -q 'ag_cl\$((g' tools/cloud-ban.sh"
# çekirdeğe yeni bir küme / zincir adı eklendiyse burada görünür: araçlardaki her ag_ / AG_ adı ya bilinen bir çekirdek nesnesi ya da
# bir işlev adı (ag_cloud_nomatch: ban-leak.sh'ın rapor etiketi, çekirdekte yok)
BILINEN='^(ag_hits|ag_cloud|ag_cl[0-9]*|ag_allow|AG_GUARD|AG_CLOUD|AG_CLX[0-9]*|ag_cloud_nomatch)$'
ISLEV=$(grep -hoE '^(ag_[a-z0-9_]+)\(\)' tools/*.sh | tr -d '()' | sort -u)
TUM=$(grep -hoE '\b(ag_[a-z0-9_]+|AG_[A-Z0-9_]+)\b' tools/*.sh | sort -u)
YENI=$(printf '%s\n' "$TUM" | grep -vE "$BILINEN" | grep -vxF "$ISLEV" | tr '\n' ' ')
ok "WHMCS: araçlarda $(printf '%s\n' "$TUM" | grep -c .) ag_ / AG_ adı; bilinen çekirdek nesneleri ve işlevler dışında yenisi yok (${YENI:-yok})" "[ \"\$(printf '%s\n' \"\$TUM\" | grep -c .)\" -ge 8 ] && [ -z \"\$YENI\" ]"
# 1c: csf'e ban komutu veren yalnız iki işlev — otomatik aralık banı (range_auto: hedef hep birim, \"\$c\") ve panelin elle eylemleri (do_action)
BANF=$(awk '/^[a-z_0-9]+\(\) *\{/ { fn = $1 } /csf_run -t?d / { print fn }' csf_autogroup.sh | sort -u | tr '\n' ' ')
RA=$(awk '/^range_auto\(\) \{/ { f = 1 } f && /csf_run -t?d / { n++; if ($0 !~ /csf_run -t?d "\$c" /) b++ } f && /^\}/ { f = 0 } END { print n + 0 ":" b + 0 }' csf_autogroup.sh)
ok "WHMCS: ban komutu yalnız range_auto ve do_action'da ($BANF); otomatik banın hedefi hep birim (${RA%:*} komut, tek IP ${RA#*:})" "[ \"\$BANF\" = 'do_action() range_auto() ' ] && [ \"\${RA%:*}\" -ge 3 ] && [ \"\${RA#*:}\" = 0 ]"
# o eklentinin deposu yanımızdaysa (geliştirme makinesi) gerçek karşılaştırma: onun örneklerindeki her ag_ / AG_ adı bizim adlarımızdan,
# istek adresi ve okuduğu alanlar bizimkilerle aynı
SU="${AG_SELFUNBLOCK:-}"; [ -n "$SU" ] || for d in ../csf-selfunblock ../../../../csf-selfunblock /mnt/d/Projeler/csf-selfunblock; do [ -d "$d/modules/addons/csf_selfunblock" ] && { SU="$d"; break; }; done
if [ -n "$SU" ] && [ -d "$SU/modules/addons/csf_selfunblock" ]; then
    L="$SU/modules/addons/csf_selfunblock/lib"
    YAB=$(grep -rhoE '\b(ag_[a-z0-9]+|AG_[A-Z]+[A-Z0-9]*)\b' "$SU/tests/fixtures" 2>/dev/null | sort -u | grep -vE '^(ag_hits|ag_cloud|ag_cl[0-9]+|AG_GUARD|AG_CLOUD|AG_CLX[0-9]+)$' | tr '\n' ' ')
    ok "WHMCS deposu: örnek csf -g çıktılarındaki eklenti nesneleri bizim adlarımız (${YAB:-hepsi})" "[ -z \"\$YAB\" ]"
    ok "WHMCS deposu: istek adresi ve eylem adı bizimkiyle aynı" "grep -q \"/cgi/csf_autogroup/api.php\" \"$L/WhmClient.php\" && grep -q \"'a' => 'tempban_check'\" \"$L/WhmClient.php\""
    ok "WHMCS deposu: okuduğu alanlar (ok, rows, addr, until) cevabımızda var" "grep -q \"\\\$j\\['ok'\\]\" \"$L/WhmClient.php\" && grep -q \"\\\$r\\['addr'\\]\" \"$L/WhmClient.php\" && grep -q \"\\\$r\\['until'\\]\" \"$L/WhmClient.php\""
    ok "WHMCS deposu: sayaç kümesini adıyla yok sayıyor (ag_hits)" "grep -q \"'ag_hits'\" \"$L/GrepParser.php\""
else echo "  · WHMCS deposu yanımızda değil: çapraz karşılaştırma atlandı (yerel kurallar koştu)"; fi
# 2
# 1.16.35: kısa komut install.sh'ın yazım bloğundan kurulup taklit motorla ÇALIŞTIRILIR (önce install.sh'ta sözcüğün geçtiğine
# bakılıyordu; dry-run / status / lookup artık genel geçişle "--WORD" olarak motora gider). Belgelerde geçen her sözcük aynı işe gider
KT=$(mktemp -d); K=$(bash tests/komut-satiri/kisa-kur.sh "$KT")
for x in "update|update.sh:" "check|update.sh:--check" "reinstall|install.sh:--yes" "run|ARGS: MANUAL:1" "dry-run|ARGS:--dry-run" \
         "status|ARGS:--status" "lookup 1.2.3.4|ARGS:--lookup 1.2.3.4" "version|CSF Auto-Group 9.9.9"; do
    ok "kısa komut: csf-autogroup ${x%%|*}" "[ -n '$K' ] && bash '$K' ${x%%|*} 2>/dev/null | grep -qF -- '${x#*|}'"
done
ok "kısa komut: log günlüğü izler (tail -f)" "grep -qE \"echo '  log\\)\" install.sh"
rm -rf "$KT"
# 3
ok "birleşik servis dosyası: varsayılan yol /opt/csf-autogroup/services-all.txt" "grep -q 'SVCX_FILE=\"\${SVCX_FILE:-/opt/csf-autogroup/services-all.txt}\"' csf_autogroup.sh"
ok "birleşik servis dosyası: tek adres /32'siz yazılır" "awk '/^svc_export\\(\\) \\{/ { f = 1 } f { print } f && /^\\}/ { exit }' csf_autogroup.sh | grep -q '/32'"
echo "Dış sözleşmeler: $N kural, $F düştü"; [ "$F" -eq 0 ]
