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
# 1d (1.16.47): ip_info ucu — "bu IP'yi ne kapatıyor, kim koydu" (WHMCS oturumuyla birlikte tasarlandı, kullanıcı onayı 2026-12-05).
# O eklenti yalnız talep açarken ve CSF çıktısında hem izin hem engel izi görünce sorar; uç zorunlu değildir. Alan adları ve tür kümesi
# SÖZLEŞMEDİR: değişirse o eklentinin notu ve kararı bozulur
ok "WHMCS: ip_info ucu GET, CSRF denetiminden önce ayrılır, motorun --ip-info kipini çağırır" "grep -qE \"'ip_info'\" $A && grep -q \"ag_run_json(\\['--ip-info', \\\$ip\\]\" $A && [ \"\$(grep -n \"'ip_info'\" $A | head -1 | cut -d: -f1)\" -lt \"\$(grep -n '^ag_csrf_check();' $A | cut -d: -f1)\" ]"
IIF=$(awk '/^do_ip_info\(\) \{/ { f = 1 } f { print } f && /^\}/ { exit }' csf_autogroup.sh)
ok "WHMCS: ip_info cevap alanları ok / v / ip / blocked / allowed / allow{type,src} / by[kind, entry, rule, until, source, auto, comment, lists] / complete / gaps / locked_read" "( for x in ok v ip blocked allowed allow type src by kind entry rule until source auto comment lists complete gaps locked_read; do printf '%s' \"\$IIF\" | grep -q \"\\\\\\\\\\\"\$x\\\\\\\\\\\":\" || exit 1; done )"
ok "WHMCS: ip_info tür kümesi sabit (13 tür; yeni tür o eklentide düz metin görünür, ad değişikliği bozar)" "[ \"\$(sed -n 's/^IPINFO_KINDS=\"\\(.*\\)\"\$/\\1/p' csf_autogroup.sh)\" = 'deny_ip deny_range partial temp_ip temp_range cc cc_ports asn asn_ports cloud_list blocklist i360_black i360_gray' ] && ( for k in \$(sed -n 's/^IPINFO_KINDS=\"\\(.*\\)\"\$/\\1/p' csf_autogroup.sh); do printf '%s' \"\$IIF\" | grep -q \"\$k\" || exit 1; done )"
# 1e (1.19.3): iki uç IPv6 adresini de kabul eder; cevap AYNI alanlarla. ip_info'nun IPv6 yolu ayrı çıktı kurmaz (do_ip_info'nun tek
# çıktı satırı), tempban_check tek işlevdedir; IPv6'da okunmayan engel türü "gaps"e yazılır (complete false)
ok "WHMCS: IPv6 adresi iki uçta da kabul edilir (ag_ip6_bin), ip_info IPv6 cevabı aynı işlevin tek çıktı satırından" "printf '%s' \"\$FN\" | grep -q 'ag_ip6_bin(\$ip)' && grep -q \"ag_valid(AG_RE_IP, \\\$ip) && ag_ip6_bin(\\\$ip) === null\" $A && printf '%s' \"\$IIF\" | grep -q 'do_lookup6' && [ \"\$(printf '%s' \"\$IIF\" | grep -c 'echo \"{\\\\\"ok\\\\\":true')\" = 1 ]"
ok "WHMCS: ip_info IPv6'da okunmayanlar gaps'te (csf_ipv6_off, v6_geo, v6_blocklist, v6_imunify)" "( for g in csf_ipv6_off v6_geo v6_blocklist v6_imunify; do printf '%s' \"\$IIF\" | grep -q \"\$g\" || exit 1; done )"
# 1.19.15: gaps'e yeni ad imunify_rules (Imunify360 kurulu ama güvenlik duvarı kuralları okunamıyor; IPv4). Yeni ad sözleşmeyi bozmaz (o eklenti
# complete false'ta kendi csf -g yoluna düşer, adı yalnız gösterir); var olan adlar değişmedi. Bütün gaps adları burada listelidir
# 1.19.17: gaps'e yeni ad v6_stray (IPv6 adresi CSF'in artık ip6tables kuralıyla kesik, hiçbir CSF listesinde yok; by'a yazılmaz: kaldırma
# yolu csf -dr / -tr değil) — yalnız adresi kapsayan artık kural varken
ok "WHMCS: ip_info gaps adları (deny_include, global_deny, fw_*, csf_ipv6_off, v6_geo, v6_blocklist, v6_imunify, imunify_rules, v6_stray, csf_busy) ve yenisi v6_stray yalnız adresi kapsayan artık kural varken" "( for g in deny_include global_deny fw_ csf_ipv6_off v6_geo v6_blocklist v6_imunify imunify_rules v6_stray csf_busy; do printf '%s' \"\$IIF\" | grep -q \"\$g\" || exit 1; done ) && printf '%s' \"\$IIF\" | grep -q 'imu_unread && gaps+=.*imunify_rules' && printf '%s' \"\$IIF\" | grep -q 'L6_STRAY:-0}\" -gt 0 \] && gaps+=.*v6_stray'"
# 1.19.18 (H27, bizim taraf): CSF artığı IPv6 kuralıyla kesik adreste ip_info "complete" HER ZAMAN false (gaps doluyken true yazılmaz),
# gaps'te v6_stray, by'a kendi türüyle satır YAZILMAZ (tür kümesi sabit). ÖLÇÜLDÜ (scratchpad asn\h27-olc.php, o eklentinin kaynağı salt
# okunur, 2026-12-29): complete false → o eklenti csf -g yoluna düşer (GrepParser.php fromAgInfo, satır 231), csf -g artık kuralı göstermez
# (gerçek CSF çıktısı wsl6-off-none: "No matches") → parse() "not_blocked": müşteriye "banlı değil" denir. by'a "stray" satırı yazmak tek
# başına bunu DEĞİŞTİRMİYOR (complete false iken by okunmaz); complete true yazmak "okunmayan engel var ama kayıt tam" demek olur ve izinli
# adreste (allowed true) Imunify gibi okunmayan engeli gözden kaçırır (ölçümün 5. satırı "not_blocked") → yapılmadı. Düzeltme o eklentide:
# gaps'te v6_stray görülünce B yoluna düşmeden "destek" (csf-selfunblock oturumuna iletilecek)
H27=1
printf '%s' "$IIF" | grep -qF '\"complete\":$([ -z "$gaps" ] && echo true || echo false)' || H27=0
printf '%s' "$IIF" | grep -qF 'gaps+="${gaps:+,}\"v6_stray\""' || H27=0
printf '%s' "$IIF" | grep -qE 'kind=["\\]*stray' && H27=0
ok "WHMCS (H27): ip_info complete yalnız gaps boşken true, v6_stray gaps'te, by'a stray türü yazılmaz" '[ "$H27" = 1 ]'
# 1b
ok "WHMCS: eylemsiz sayaç kümesi ag_hits (kuralında hedef yok: -j geçmez)" "grep -qE '^SET=ag_hits( |\$)' tools/block-hits.sh && grep -q '^RULE=(PREROUTING ! -i lo -m set --match-set \"\$SET\" src)\$' tools/block-hits.sh"
ok "WHMCS: koruma zinciri AG_GUARD" "grep -qE '^CHAIN=AG_GUARD( |\$)' tools/ban-guard.sh"
ok "WHMCS: kiralık liste kümeleri ag_cloud ve ag_cl<N>" "grep -qE '^SET=ag_cloud( |\$)' tools/cloud-ban.sh && grep -q 'ag_cl\$((g' tools/cloud-ban.sh"
# çekirdeğe yeni bir küme / zincir adı eklendiyse burada görünür: araçlardaki her ag_ / AG_ adı ya bilinen bir çekirdek nesnesi ya da
# bir işlev adı (ag_cloud_nomatch: ban-leak.sh'ın rapor etiketi, çekirdekte yok)
# 1.19.14 (V8a): kiralık liste / sağlayıcı kuralının IPv6 ikizi — kümeler ag6_cloud (birleşim) ve ag6_cl<N> (grup), zincirler IPv4'teki adlar
# (AG_CLOUD, AG_CLX<N>; ip6tables mangle). csf -g IPv6 adresinde "IPSET: Set:ag6_cloud Match:<adres>" yazar (ölçüldü, WSL CSF 16.33): o
# eklentinin GrepParser'ı bu adı tanımaz (engel sayar) — IPv6 müşterisini kabul etmeye başlamadan önce orası güncellenir. Tarayıcı "ag6_"
# önekini de görür (önce yalnız "ag_" arıyordu: IPv6 küme adı yeni ad sayılmadan geçerdi)
ok "WHMCS: IPv6 kiralık liste kümeleri ag6_cloud ve ag6_cl<N>, zincir adları IPv4'tekiyle aynı" "grep -qE '^SET6=ag6_cloud( |\$)' tools/cloud-ban.sh && grep -q 'ag6_cl\$((g' tools/cloud-ban.sh && ! grep -qE 'AG6_|AG_CL6' tools/cloud-ban.sh"
# 1.19.23 (V8b): ban korumasının ve blok sayacının IPv6 ikizi — SABİT LİSTE (ad değişirse bu kural düşer; o eklentinin oturumuna yazılır):
# sayaç kümesi ag6_hits (ip6tables mangle PREROUTING'in başında EYLEMSİZ kural; csf -g "IPSET: Set:ag6_hits Match:<adres>" yazar, ölçüldü
# scratchpad asn\h9b-csfg-11923.out — o eklentinin GrepParser'ı eylemsiz sayacı TAM AD eşleşmesiyle yalnız ag_hits için atlar: ag6_hits'i
# engel sayar, YOL-HARITASI H9b), koruma zinciri IPv4'teki ad AG_GUARD (ip6tables mangle), izin kümesi ag6_allow (koruma zincirinde RETURN).
# IPv4 adları DEĞİŞMEDİ: ag_hits, ag_allow, AG_GUARD, ag_cloud
ok "WHMCS (V8b): IPv6 ikizlerinin adları sabit listede — sayaç ag6_hits (eylemsiz kural), koruma zinciri AG_GUARD, izin kümesi ag6_allow" "grep -qE '^SET6=ag6_hits( |\$)' tools/block-hits.sh && grep -q '^RULE6=(PREROUTING ! -i lo -m set --match-set \"\$SET6\" src)\$' tools/block-hits.sh && grep -qE '^ASET6=ag6_allow( |\$)' tools/ban-guard.sh && ! grep -qE 'AG6_|AG_GUARD6' tools/ban-guard.sh tools/block-hits.sh"
ok "WHMCS (V8b): IPv4 adları değişmedi (ag_hits, ag_allow, AG_GUARD, ag_cloud)" "grep -qE '^SET=ag_hits MARK=' tools/block-hits.sh && grep -qE '^CHAIN=AG_GUARD MARK=.* ASET=ag_allow\$' tools/ban-guard.sh && grep -qE '^SET=ag_cloud CHAIN=AG_CLOUD ' tools/cloud-ban.sh"
BILINEN='^(ag_hits|ag_cloud|ag_cl[0-9]*|ag6_cloud|ag6_cl[0-9]*|ag6_hits|ag6_allow|ag_allow|AG_GUARD|AG_CLOUD|AG_CLX[0-9]*|ag_cloud_nomatch|ag6_cloud_nomatch)$'
ISLEV=$(grep -hoE '^(ag6?_[a-z0-9_]+)\(\)' tools/*.sh | tr -d '()' | sort -u)
TUM=$(grep -hoE '\b(ag6?_[a-z0-9_]+|AG_[A-Z0-9_]+)\b' tools/*.sh | sort -u)
YENI=$(printf '%s\n' "$TUM" | grep -vE "$BILINEN" | grep -vxF "$ISLEV" | tr '\n' ' ')
ok "WHMCS: araçlarda $(printf '%s\n' "$TUM" | grep -c .) ag_ / AG_ adı; bilinen çekirdek nesneleri ve işlevler dışında yenisi yok (${YENI:-yok})" "[ \"\$(printf '%s\n' \"\$TUM\" | grep -c .)\" -ge 8 ] && [ -z \"\$YENI\" ]"
# 1c: csf'e ban komutu veren yalnız iki işlev — otomatik aralık banı (range_auto: hedef hep birim, \"\$c\") ve panelin elle eylemleri (do_action; IPv6 adresi için do_action6, 1.19.7; IPv6 öneki için do_action6r, 1.19.9)
BANF=$(awk '/^[a-z_0-9]+\(\) *\{/ { fn = $1 } /csf_run -t?d / { print fn }' csf_autogroup.sh | sort -u | tr '\n' ' ')
# 1.19.12 (V7a): IPv6 blok (/64) otomatik banı kendi işlevinde (v6_auto) — hedefi yine hep birim ("$c" = /64), CSF'in kendi kümesine
# (chain_6_DENY / ip6tables) girer: yeni küme / zincir adı yok
RA=$(awk '/^(range_auto|v6_unit)\(\) \{/ { f = 1 } f && /csf_run -t?d / { n++; if ($0 !~ /csf_run -t?d "\$c" /) b++ } f && /^\}/ { f = 0 } END { print n + 0 ":" b + 0 }' csf_autogroup.sh)
ok "WHMCS: ban komutu yalnız range_auto / v6_unit (1.19.17: bütün IPv6 seviyeleri) ve elle eylemlerde ($BANF); otomatik banın hedefi hep birim (${RA%:*} komut, tek IP ${RA#*:})" "[ \"\$BANF\" = 'do_action() do_action6() do_action6r() range_auto() v6_unit() ' ] && [ \"\${RA%:*}\" -ge 6 ] && [ \"\${RA#*:}\" = 0 ]"
# o eklentinin deposu yanımızdaysa (geliştirme makinesi) gerçek karşılaştırma: onun örneklerindeki her ag_ / AG_ adı bizim adlarımızdan,
# istek adresi ve okuduğu alanlar bizimkilerle aynı
SU="${AG_SELFUNBLOCK:-}"; [ -n "$SU" ] || for d in ../csf-selfunblock ../../../../csf-selfunblock /mnt/d/Projeler/csf-selfunblock; do [ -d "$d/modules/addons/csf_selfunblock" ] && { SU="$d"; break; }; done
if [ -n "$SU" ] && [ -d "$SU/modules/addons/csf_selfunblock" ]; then
    L="$SU/modules/addons/csf_selfunblock/lib"
    # ag_allow: ban korumasının izin kümesi, bizim ad — H45 iletiminden sonra o deponun örneklerine girdi (2026-12-30)
    YAB=$(grep -rhoE '\b(ag_[a-z0-9]+|AG_[A-Z]+[A-Z0-9]*)\b' "$SU/tests/fixtures" 2>/dev/null | sort -u | grep -vE '^(ag_hits|ag_allow|ag_cloud|ag_cl[0-9]+|AG_GUARD|AG_CLOUD|AG_CLX[0-9]+)$' | tr '\n' ' ')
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
# 4) SERVER STATUS MONITOR (ayrı depo: server-status-monitor, src/collector.sh ~1247-1324; o oturumun bildirdiği liste, 2026-12-05).
#    Kurulu mu + betik yolu: root crontab'ında "csf_autogroup.sh" ile BİTEN alan; config.env betiğin dizininde. Tur: betiğin ARGÜMANSIZ
#    çağrısı. Olay kaydı: EVENTS_FILE, yoksa SAYAC_FILE'ın dizini + /events.jsonl. Son '"type":"run"' satırı ^{"t":N, ile başlar; okunan
#    alanlar t, added, temp_added, promoted, rng_added, rng_temp, rng_promoted (tırnaksız tam sayı). Güvenlik duvarı durum adları ortak.
ok "monitör: crontab satırının alanı csf_autogroup.sh ile biter (install.sh CRON_LINE, SCRIPT=…/csf_autogroup.sh)" "grep -q '^SCRIPT=\"\$SRC/csf_autogroup.sh\"\$' install.sh && grep -q '^CRON_LINE=\"\$CRON_MIN \* \* \* \* \$SCRIPT >/dev/null 2>&1\"\$' install.sh"
ok "monitör: argümansız çağrı turdur (varsayılan kip run)" "grep -q '^MODE=run;' csf_autogroup.sh"
ok "monitör: olay kaydı SAYAC_FILE'ın dizininde events.jsonl" "grep -q '^EVENTS_FILE=\"\${EVENTS_FILE:-\$(dirname \"\$SAYAC_FILE\")/events.jsonl}\"' csf_autogroup.sh"
ok "monitör: olay satırı \"t\" ile başlar (ev yazıcısı)" "awk '/^ev\\(\\) \\{/ { f = 1 } f && /line=\"\\{\\\\\"t\\\\\":\\\$ts,\\\\\"type\\\\\"/ { ok = 1 } f && /^\\}/ { exit } END { exit !ok }' csf_autogroup.sh"
RUNL=$(awk '/^ev run "" "v=/ { f = 1 } f { print } f && !/\\$/ { exit }' csf_autogroup.sh)
ok "monitör: tur satırında added / temp_added / promoted / rng_added / rng_temp / rng_promoted tırnaksız sayı" "( for x in added temp_added promoted rng_added rng_temp rng_promoted; do printf '%s' \"\$RUNL\" | grep -qE \"\\\"\$x=\\\\\\\$\" || exit 1; done )"
ok "monitör: güvenlik duvarı durum adları (ok missing off testing norules unknown)" "( for x in ok missing off testing norules unknown; do grep -qE \"H_CSF=\$x\\b\" csf_autogroup.sh || exit 1; done )"
echo "Dış sözleşmeler: $N kural, $F düştü"; [ "$F" -eq 0 ]
