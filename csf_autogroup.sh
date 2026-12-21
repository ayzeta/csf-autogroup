#!/bin/bash
# ============================================================================
# CSF Auto-Group — consolidate attacker IPs into subnet bans for ConfigServer
# Security & Firewall (CSF), keeping csf.deny from overflowing its line limit.
#
# Rules — level x path, every cell has its own settings (RULE_<LEVEL>_<PATH>_<FIELD>, see CFG_SCHEMA below):
#   levels  B24 block (/24) · PFX announced range (/17-/23) · N16 network (/16) · WID wide network (/8-/15)
#   paths   PERM permanent single bans · SAME temp single bans at the same time · SLOW spread-out temp bans ·
#           ALL single bans of either kind
#   Defaults: a block is banned permanently at 3 permanent singles (marked "do not delete" at 5), temp-banned
#   at 3 temp singles (at the same time, or 3 different IPs within 72 hours) and then watched; a watched block
#   that reaches the threshold again is made permanent. Announced ranges and networks only warn (once per day,
#   on a new IP); each level can be switched to automatic bans. Wide networks are off.
#   One evaluator for every level: count per path -> one decision per unit (heaviest outcome) -> one ban
#   routine (lv_unit -> lv_pick -> range_auto). The single bans a range ban covers are left in place.
#   A range is not banned when the ban would cut off an address CSF allows (csf.ignore, one-way port rules,
#   server IPs, CC_IGNORE/CC_ALLOW, csf.rignore, Imunify360's whitelist): it is reported instead. Allows
#   that keep working under a ban (csf.allow, temp allows, paired port rules) do not stop the ban.
#   Alert emails show who owns each block (ASN / org / country) and each IP's
#   hostname + ban reason (PTR; owner sources Team Cymru / RIPEstat; set LOOKUP=0 to disable).
#   Emails when the deny list reaches LIST_WARN_PCT (default 80%) of its limit.
#
# Usage:
#   csf_autogroup.sh                      normal run (what cron does)
#   csf_autogroup.sh --dry-run            show what a run WOULD do; changes nothing
#   csf_autogroup.sh --refresh SOURCE     normal run that refreshes SOURCE now (cloud svc net own imu cdn bkl)
#   csf_autogroup.sh --status [--json]    groups, watched blocks, items to review
#   csf_autogroup.sh --lookup IP [--json] who is this IP? (owner, hostname, lists); with --json --fast only the verdict fields;
#                                         an IPv6 address: its state in the CSF files only (deny, temporary, allow, ignore)
#   csf_autogroup.sh --events latest|after|before [T] [N] [Q]   event log page as JSON (History tab; Q: search)
#   csf_autogroup.sh --inside A.B.0.0/16|A.B.C.0/24 [--json]  what a manual ban would cover
#   csf_autogroup.sh --action ban16|ban24 TARGET           manual ban; bans and watches inside stay as they are
#   csf_autogroup.sh --action banpfx A.B.C.D/N …             same for an announced prefix, /8–/23 except /16 (all ban16 options)
#   csf_autogroup.sh --action unban CIDR [--singles]         lift a ban; --singles also lifts the single-IP bans inside
#     unban … --restore   bans added before 1.15.175 removed what they covered: bring those back
#     unban … --layer perm|temp   when the range has both a csf.deny line and a temp ban, which one to lift (without it: neither)
#     ban16|ban24 … --mode svc --svc web,ssh,ftp,cp,smtp,mread,dns [--ports 8080,…]       block only these (inbound)
#     ban16|ban24 … --mode exc --svc web,ssh,ftp,cp,smtp,mread,dns,mout,wout [--ports …]  full ban, these stay open
#     ban16|ban24 … --replace   change the mode of an existing CSF Auto-Group ban
#     ban16|ban24|banpfx … --ttl SECONDS   temporary ban (everything)
#   csf_autogroup.sh --action ban1 IP [--mode svc|exc --svc …] [--ttl SECONDS]   ban one IP (--replace: make its temp ban permanent)
#   csf_autogroup.sh --action allow1 IP [--ttl SECONDS] [--note TEXT]        allow one IP (csf.allow / temporary)
#   csf_autogroup.sh --action unallow1 IP                    remove that allow (its own csf.allow line or temporary allow)
#   csf_autogroup.sh --action chttl IP|CIDR --ttl SECONDS [--layer allow]   new duration for a temporary ban (or temporary allow)
#   csf_autogroup.sh --action NAME TARGET [DAYS] [--force] [--json]
#        ban16 A.B | ban24 A.B.C | unban CIDR
#        forget KEY | rewatch KEY                    stop / restart watching a block (A.B.C) or a watched range (CIDR)
#        expire DAYS                                 lift automatic block bans older than DAYS (must equal BLOCK_EXPIRE_DAYS)
#        ignore CIDR [DAYS] | unignore CIDR          mute / unmute an IP or range on the review list
#   csf_autogroup.sh --config get|test-mail|test-slack [--json]
#   csf_autogroup.sh --config set KEY=VALUE ... [--json]   validated, config.env + cron
#   csf_autogroup.sh --config abuse-key           AbuseIPDB key from standard input (an empty line removes it)
#   csf_autogroup.sh --config blocklist NAME on|off   turn one CSF blocklist on or off (csf.blocklists, then csf -ra)
#   csf_autogroup.sh --config netblock off|on     turn lfd's network ban (LF_NETBLOCK) off, or back on
#   csf_autogroup.sh --dry-run --set RULE_B24_PERM_N=4 ...    try settings without saving
#   csf_autogroup.sh --digest [--send]    weekly summary: print it (or email it now)
#   csf_autogroup.sh --version | --help
#   Used by the WHM plugin and the tools:
#     --asn-impact KEY [--states IP,…]  --src-ips KEY  --obj-state  --restore-plan CIDR  --abuse-block CIDR
#     --ip-info IP   what blocks this IP and by whom (JSON; read by the WHMCS self-unblock addon)
#     --prov-apply  --busy  --logrotate  --keep (ignored, kept for old callers)
#
# Exit codes (the engine, the short command and the tools):
#   0 done · 1 failed · 2 wrong usage or input · 3 busy (another run holds the lock; a cron run that is skipped exits 0)
#   4 needs confirmation (--force) · 10 update available (update.sh --check)
#
# Config : optional config.env in the same dir (see config.env.example).
# Cron   : e.g.  */10 * * * * /path/csf_autogroup.sh >/dev/null 2>&1
#
# ⚠️  This script MODIFIES your firewall (auto-bans /24 subnets). Whitelist your
#     own IPs in csf.allow, start with high thresholds, and watch the log.
# ============================================================================
# ===== TR
# ============================================================================
# CSF Auto-Group — ihlal eden IP'leri ConfigServer Security & Firewall (CSF) için aralık
# banlarında toplar; csf.deny satır sınırına dayanmaz.
#
# Kurallar — seviye x yol, her hücrenin kendi ayarları (RULE_<SEVİYE>_<YOL>_<ALAN>, aşağıda CFG_SCHEMA):
#   seviyeler  B24 blok (/24) · PFX duyurulan aralık (/17-/23) · N16 ağ (/16) · WID geniş ağ (/8-/15)
#   yollar     PERM kalıcı tekil banlar · SAME aynı anda geçici tekil banlar · SLOW dağınık geçici banlar ·
#              ALL türü fark etmeden tekil banlar
#   Varsayılanlar: blok 3 kalıcı tekil banda kalıcı banlanır (5'te "do not delete" — silinmez — işaretlenir), 3 geçici
#   tekil banda (aynı anda ya da 72 saatte 3 farklı IP) geçici banlanır ve izlenir; izlenen blok eşiğe yeniden ulaşınca
#   kalıcıya alınır. Duyurulan aralık ve ağ yalnız bildirilir (günde bir, yeni IP gelince); her seviye otomatik bana
#   çevrilebilir. Geniş ağ devre dışı.
#   Her seviye için tek değerlendirici: yol başına sayım -> birim başına tek karar (en ağır sonuç) -> tek ban yordamı
#   (lv_unit -> lv_pick -> range_auto). Aralık banının kapsadığı tekil banlar yerinde kalır.
#   Ban CSF'in izin verdiği bir adresi keserse aralık banlanmaz, bildirilir (csf.ignore, tek yönlü port kuralları,
#   sunucu IP'leri, CC_IGNORE/CC_ALLOW, csf.rignore, Imunify360'ın beyaz listesi). Ban altında da çalışan izinler
#   (csf.allow, geçici izinler, çift port kuralları) banı durdurmaz.
#   Bildirim e-postaları her bloğun sahibini (ASN / kuruluş / ülke), her IP'nin adını ve ban sebebini gösterir
#   (PTR; sahip kaynakları Team Cymru / RIPEstat; kapatmak için LOOKUP=0).
#   Ban listesi sınırının LIST_WARN_PCT'sine (varsayılan %80) ulaşınca e-posta gönderilir.
#
# Kullanım:
#   csf_autogroup.sh                      normal tur (cron'un yaptığı)
#   csf_autogroup.sh --dry-run            turun NE YAPACAĞINI gösterir; hiçbir şeyi değiştirmez
#   csf_autogroup.sh --refresh KAYNAK     KAYNAK'ı hemen yenileyen normal tur (cloud svc net own imu cdn bkl)
#   csf_autogroup.sh --status [--json]    gruplar, izlenen bloklar, kontrol edilecekler
#   csf_autogroup.sh --lookup IP [--json] bu IP kim? (sahip, ad, listeler); --json --fast ile yalnız karar alanları;
#                                         IPv6 adresi: yalnız CSF dosyalarındaki durumu (csf.deny, geçici liste, izin, yoksayma)
#   csf_autogroup.sh --events latest|after|before [T] [N] [Q]   olay kaydından bir sayfa JSON (Geçmiş sekmesi; Q: arama)
#   csf_autogroup.sh --inside A.B.0.0/16|A.B.C.0/24 [--json]  elle banın neyi kapsayacağı
#   csf_autogroup.sh --action ban16|ban24 HEDEF            elle ban; içindeki banlar ve izlemeler olduğu gibi kalır
#   csf_autogroup.sh --action banpfx A.B.C.D/N …             duyurulan aralık için aynısı, /16 dışında /8–/23 (ban16'nın bütün seçenekleri)
#   csf_autogroup.sh --action unban CIDR [--singles]         banı kaldırır; --singles içindeki tek IP banlarını da kaldırır
#     unban … --restore   1.15.175'ten önce konan banlar kapsadıklarını siliyordu: onları geri getirir
#     unban … --layer perm|temp   aralıkta hem csf.deny satırı hem geçici ban varsa hangisi kalksın (verilmezse hiçbiri)
#     ban16|ban24 … --mode svc --svc web,ssh,ftp,cp,smtp,mread,dns [--ports 8080,…]       yalnız bunları kapatır (gelen)
#     ban16|ban24 … --mode exc --svc web,ssh,ftp,cp,smtp,mread,dns,mout,wout [--ports …]  tam ban, bunlar açık kalır
#     ban16|ban24 … --replace   CSF Auto-Group'un var olan banının kipini değiştirir
#     ban16|ban24|banpfx … --ttl SANİYE   geçici ban (her şey)
#   csf_autogroup.sh --action ban1 IP [--mode svc|exc --svc …] [--ttl SANİYE]   tek IP banı (--replace: geçici banı kalıcıya alır)
#   csf_autogroup.sh --action allow1 IP [--ttl SANİYE] [--note METİN]        tek IP'ye izin (csf.allow / geçici)
#   csf_autogroup.sh --action unallow1 IP                    o izni kaldırır (kendi csf.allow satırı ya da geçici izin)
#   csf_autogroup.sh --action chttl IP|CIDR --ttl SANİYE [--layer allow]   geçici banın (ya da geçici iznin) yeni süresi
#   csf_autogroup.sh --action AD HEDEF [GÜN] [--force] [--json]
#        ban16 A.B | ban24 A.B.C | unban CIDR
#        forget ANAHTAR | rewatch ANAHTAR            bir bloğun (A.B.C) ya da izlenen aralığın (CIDR) izlenmesini bitirir / yeniden başlatır
#        expire GÜN                                  GÜN'den eski otomatik blok banlarını kaldırır (BLOCK_EXPIRE_DAYS'e eşit olmalı)
#        ignore CIDR [GÜN] | unignore CIDR           kontrol listesinde bir IP'yi ya da aralığı susturur / susturmayı bitirir
#   csf_autogroup.sh --config get|test-mail|test-slack [--json]
#   csf_autogroup.sh --config set ANAHTAR=DEĞER ... [--json]   denetlenir, config.env + cron
#   csf_autogroup.sh --config abuse-key           AbuseIPDB anahtarı standart girdiden (boş satır anahtarı siler)
#   csf_autogroup.sh --config blocklist AD on|off   tek bir CSF blok listesini etkinleştirir / devre dışı bırakır (csf.blocklists, sonra csf -ra)
#   csf_autogroup.sh --config netblock off|on     lfd'nin ağ banını (LF_NETBLOCK) devre dışı bırakır ya da yeniden etkinleştirir
#   csf_autogroup.sh --dry-run --set RULE_B24_PERM_N=4 ...    ayarları kaydetmeden dener
#   csf_autogroup.sh --digest [--send]    haftalık özet: yazar (ya da hemen e-postayla gönderir)
#   csf_autogroup.sh --version | --help
#   WHM eklentisi ve araçlar kullanır:
#     --asn-impact ANAHTAR [--states IP,…]  --src-ips ANAHTAR  --obj-state  --restore-plan CIDR  --abuse-block CIDR
#     --ip-info IP   bu IP'yi ne kapatıyor, kim koydu (JSON; WHMCS kendi kendine ban kaldırma eklentisi okur)
#     --prov-apply  --busy  --logrotate  --keep (yok sayılır, eski çağıranlar için duruyor)
#
# Çıkış kodları (motor, kısa komut ve araçlar):
#   0 bitti · 1 başarısız · 2 yanlış kullanım ya da girdi · 3 meşgul (kilidi başka tur tutuyor; atlanan cron turu 0 ile çıkar)
#   4 onay gerekir (--force) · 10 güncelleme var (update.sh --check)
#
# Ayar : aynı dizinde isteğe bağlı config.env (bkz. config.env.example).
# Cron : ör.  */10 * * * * /yol/csf_autogroup.sh >/dev/null 2>&1
#
# ⚠️  Bu betik güvenlik duvarını DEĞİŞTİRİR (/24 aralıklarını kendiliğinden banlar). Yöneticilerin IP'leri
#     csf.allow'a yazılmalı, yüksek eşiklerle başlanmalı ve günlük izlenmeli.
# ============================================================================
# ===== TR SON
set -o pipefail
# cron'un PATH'i /usr/bin:/bin (cronie; ölçüldü): ipset ve iptables /usr/sbin'de, "command -v" bulamıyordu → cron turlarında
# kiralık sunucu listesi, sayaç ve koruma kurallarının bakımı sessizce atlanıyordu (yalnız panelden / kabuktan turlarda çalışıyordu)
# (taklit köklerde — SIM_ROOT — testler ipset / iptables'ı bilerek PATH dışında tutar: dokunulmaz)
if [ -z "${SIM_ROOT:-}" ]; then case ":$PATH:" in *:/usr/sbin:*) ;; *) PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/sbin:/sbin" ;; esac; export PATH; fi
# Bash 5.2+: ${x//a/b} içinde "&" eşleşen parça sayılıyor (patsub_replacement); "&lt;" gibi kaçışlar bozulmasın
shopt -u patsub_replacement 2>/dev/null || true
# Günlükte tek bir NUL baytı (logrotate copytruncate, çökme sonrası dosya) GNU grep'i "binary file matches" deyip eşleşen
# satırları yazmamaya iter: o noktadan sonraki bütün lfd / posta / site günlüğü kayıtları sessizce kayboluyordu (ölçüldü: WSL'de
# lfd.log'da 20.783 NUL satırı, motor son banları görmüyordu). Betikteki her grep metin olarak okur (-a metin dosyasında etkisiz)
grep() { command grep -a "$@"; }
# sort bayt sırasıyla: Türkçe modda LC_CTYPE C.utf8 (tr_ctype), İngilizcede çoğu sunucuda en_US.UTF-8; UTF-8 harf ayarında GNU sort
# aynı satırları ~13 kat yavaş sıralıyor (ölçüldü: 200.000 satır -k1,1 -k2,2n 3,2 sn ↔ 0,23 sn, çıktı aynı). Sıralanan her şey IP,
# sayı, anahtar; Türkçe modda sıralama kuralı zaten C idi (LC_COLLATE=C)
sort() { LC_ALL=C command sort "$@"; }
# dirname kabuğun içinde (1.18.5): durum dizini her yerde $(dirname "$SAYAC_FILE") diye yazılır; dış program olarak her soruda 38 kez
# çalışıyordu (ölçüldü: yalnız açılıştaki yol tanımları 74 ms). Tek argümanlı çağrı burada çözülür (GNU dirname ile aynı sonuç:
# sondaki bölüler atılır, bölü yoksa ".", kök "/"); seçenekli ya da çok argümanlı çağrı asıl programa gider
dirname() {
    if [ $# -ne 1 ] || [[ "$1" == -* ]]; then command dirname "$@"; return; fi
    local p="$1"
    while [[ "$p" == ?*/ ]]; do p="${p%/}"; done
    if [[ "$p" != */* ]]; then echo .; return; fi
    p="${p%/*}"
    while [[ "$p" == ?*/ ]]; do p="${p%/}"; done
    printf '%s\n' "${p:-/}"
}

VERSION="1.19.1" # sürüm — başlangıç log satırında görünür
# ── KARAR SABİTLERİ (ayar olmayan, ama bir kararı belirleyen sayılar): adıyla ve TEK yerde. Kodun içinde çıplak sayı yazılmaz
# (bekçi tests/tek-kaynak "karar sabitleri"); değeri metinde anılan sabit o metinle birlikte denetlenir.
TEMP_BLOCK_DEF=43200   # CSF'te tek bir geçici ban süresi yokken geçici blok banının süresi (12 saat; 1.15.179 öncesinde her durumda bu)
RF_RETRY_SEC=3600      # alınamayan dış kaynak (liste, ağ verisi, Imunify360 listesi, CDN taraması) bu kadar saniye sonra yeniden denenir (rf_retry_due)
OWN_SLOW_SEC=600       # sorulamayan sahip kaynağı (zaman aşımı, SERVFAIL, HTTP hatası) bu kadar saniye sıranın SONUNA alınır (os_seq)
ACCT_ROW=3          # satırda (bildirim, olay; panelin IP tabloları AC_ROW) servis başına gösterilen deneme kaydı; fazlası "ve N tane daha"

SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
[ -f "$SELF_DIR/config.env" ] && . "$SELF_DIR/config.env"

# ── Ayar şeması (T-1, 1.15.172): panelden ve --config set ile değişen her ayarın TEK tanımı ───────────────────
# Satır: ANAHTAR|denetim|varsayılan|bayraklar. Ayar listesi (CFG_KEYS, sırası --config get'in sırası), sağlayıcı ayarları (PROV_KEYS),
# "Kaydetmeden önce dene" anahtarları (CFG_TRY_KEYS), cfg_check'in sayı sınırları ve seçenekleri, dosya başı varsayılanları ve panelin
# aldığı şema (--config get --json: defaults, schema) buradan üretilir; başka yerde elle yazılmaz (tests/ayar-tutarliligi denetler).
#   denetim:   EN-AZ-EN-ÇOK (tam sayı aralığı) · o:a,b,c (seçeneklerden biri) · f (özel biçim: cfg_check'te kendi dalı)
#   bayraklar: t = deneme turunda --set ile denenebilir · p = sağlayıcı / kaynak ayarı (biri kaydedilince hepsi yazılır, "auto" biter)
#              k = boş kaydedilen boş kalır (varsayılana dönmez) · n = varsayılanı panele verilmez ("auto": CSF'teki elle kurulumu devralır)
#              c = değeri config.env'de değil (CRON_MIN: crontab satırı)
CFG_SCHEMA=(
    'MSG_LANG|o:tr,en|en|'                                                                 # en | tr
    'ALERT_MAIL|f|whm|'                                                                    # whm = WHM'deki iletişim adresi; ya da bir e-posta adresi
    # Bildirim kanalları: all = WHM'de tanımlı kanalların hepsi (e-posta: bizim HTML mailimiz, adres WHM'den ·
    # Slack: WHM'deki Slack adresi) · email = yalnız e-posta · slack = yalnız Slack. IC_* = Slack'e gidecek olaylar.
    'NOTIFY|o:all,email,slack|all|'
    'DIGEST|o:0,1|1|'                                                                      # 1 = haftalık özet maili
    'DIGEST_DAY|o:1,2,3,4,5,6,7|1|'                                                        # 1 = pazartesi … 7 = pazar (DIGEST_HOUR'dan sonraki ilk tur)
    'DIGEST_HOUR|0-23|9|'                                                                  # haftalık özet bu saatten sonraki ilk turda (sunucunun saati)
    'SLACK_BATCH_MIN|0-1440|60|'                                                           # tur bildirimleri Slack'e en fazla bu kadar dakikada bir (toplanarak); acil olanlar hemen
    'LIST_WARN_PCT|50-95|80|'                                                              # CSF'in kalıcı / geçici listesi bu kadar dolunca (yüzde) bildirilir
    'IC_FIREWALL|o:0,1|1|'
    'IC_LISTFULL|o:0,1|1|'
    'IC_RUN|o:0,1|1|'
    'IC_DIGEST|o:0,1|1|'
    # IE_* = e-postaya gidecek olaylar (Slack'teki IC_* ile aynı dört sınıf): güvenlik duvarı sorunu, liste doluyor, tur bildirimleri, haftalık özet
    'IE_FIREWALL|o:0,1|1|'
    'IE_LISTFULL|o:0,1|1|'
    'IE_RUN|o:0,1|1|'
    'IE_DIGEST|o:0,1|1|'
    'IC_REVIEW|o:0,1|1|'
    'IE_REVIEW|o:0,1|1|'
    'IC_SVCX|o:0,1|1|'
    'IE_SVCX|o:0,1|1|'
    # 1.16.18: kaynak sorunları (kiralık liste, izinli servis, ASN verisi, sahip bilgisi, Imunify360 listesi) kendi sınıfında; önce tur
    # bildirimlerinin (IE_RUN / IC_RUN) içindeydi. config.env'de yoksa ilk değeri IE_RUN / IC_RUN'ınki (şemanın altında): tur bildirimlerini
    # kapatmış sunucuda kaynak sorunları da eskisi gibi sessiz kalır. Birleşik servis dosyası kendi sınıfında kalır (IE_SVCX / IC_SVCX)
    'IC_SOURCE|o:0,1|1|'
    'IE_SOURCE|o:0,1|1|'
    # ── KURAL AYARLARI (1.16.0, genel kural modeli — tasarım: devir-kural-modeli.md). Ad kalıbı RULE_<SEVİYE>_<YOL>_<ALAN>:
    #   seviye  B24 blok (/24) · PFX duyurulan aralık · N16 ağ (/16)
    #   yol     PERM kalıcı tekil banlar · SAME aynı anda geçici banlar · SLOW dağınık geçici banlar · ALL tekil banlar (türü fark etmeden)
    #   alan    ON etkin · N eşik (farklı IP) · WIN sayılan dönem (PERM gün, SLOW saat) · DUR geçici blok banının süresi (csf = CSF ile
    #           aynı: LF_TRIGGER açıkken LF_TRIGGER_PERM, yoksa 12 saat — temp_block_sec; ya da saat) · WATCH izleme süresi (gün) ·
    #           REP izlemede kaçıncı geçici blok banında kalıcı (0 = hiç) · DND kalıcıya alınınca silinmez işareti · DNDN kalıcı
    #           banlanırken bu kadar kalıcı tekil varsa silinmez
    # Her yolun her ayarı KENDİ anahtarı (ortak ayar yok); tek ortak şey bir bloğun izlemesinin tek olması: süre, bloğu en son geçici
    # banlayan yolunki (watch_days). Eski adlar (THRESHOLD_*, TEMP_*, PERM_WINDOW_DAYS, SAYAC_RETENTION_DAYS) kalktı; 1.16.0'ın tek
    # seferlik çevirme adımı kurulu sunucuda bittiği için 1.16.1'de silindi. Varsayılanlar 1.15.187'nin davranışı.
    'RULE_B24_PERM_ON|o:1,0|1|t'
    'RULE_B24_PERM_N|2-50|3|t'
    # kalıcı tekil dönemi (gün): csf.deny'deki tarihinden bu kadar eski kalıcı tekil eşiklere ve sağlayıcı sıralamasına sayılmaz (CSF'te
    # banlı kalır); tarihsiz satır sayılır. Ban geçmişinin saklaması en az bu kadar (BANLOG_DAYS)
    'RULE_B24_PERM_WIN|30-365|30|t'
    'RULE_B24_PERM_DNDN|2-100|5|t'
    # 1.16.8: blokta da her yolun sonucu seçilir (BAN temp | perm; varsayılan eski davranış: kalıcı tekil yolu kalıcı, geçici yollar geçici)
    # ve dördüncü yol ALL (kalıcı, dönem içi + şu an geçici tekiller birlikte; varsayılan devre dışı). Kalıcı tekil yolunda geçici ban
    # seçilirse süre, izleme, tekrar ve işaret öteki yollardaki gibi; kalıcı ban seçiliyken işareti RULE_B24_PERM_DNDN belirler
    # 1.16.9: blokta da eşik aşılınca ne olacağı seçilir (ACT warn = yalnız bildir: blok Kontrol edilecekler'e ve bildirime düşer, banlanmaz ·
    # ban = otomatik banla, varsayılan). Böylece her hücre her seviyede aynı alanları taşır
    'RULE_B24_PERM_ACT|o:warn,ban|ban|t'
    'RULE_B24_SAME_ACT|o:warn,ban|ban|t'
    'RULE_B24_SLOW_ACT|o:warn,ban|ban|t'
    'RULE_B24_ALL_ACT|o:warn,ban|ban|t'
    'RULE_B24_PERM_BAN|o:temp,perm|perm|t'
    'RULE_B24_PERM_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_B24_PERM_WATCH|7-730|180|t'
    'RULE_B24_PERM_REP|o:0,2,3,4,5,6,8,10|2|t'
    'RULE_B24_PERM_DND|o:1,0|1|t'
    'RULE_B24_SAME_ON|o:1,0|1|t'
    'RULE_B24_SAME_N|2-50|3|t'
    'RULE_B24_SAME_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_B24_SAME_WATCH|7-730|180|t'
    'RULE_B24_SAME_REP|o:0,2,3,4,5,6,8,10|2|t'
    'RULE_B24_SAME_DND|o:1,0|1|t'
    'RULE_B24_SAME_BAN|o:temp,perm|temp|t'
    # dağınık geçici banlar (1.15.177): aynı anda olmasa da WIN saatte N farklı IP geçici banlanırsa geçici blok banı; izlemede REP.
    # dağınık banda kalıcı (1.15.180). lin'in 38 günlük verisinde 72 sa · 3 IP: 7 yeni blok
    'RULE_B24_SLOW_ON|o:1,0|1|t'
    'RULE_B24_SLOW_N|2-50|3|t'
    'RULE_B24_SLOW_WIN|1-720|72|t'
    'RULE_B24_SLOW_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_B24_SLOW_WATCH|7-730|180|t'
    'RULE_B24_SLOW_REP|o:0,2,3,4,5,6,8,10|5|t'
    'RULE_B24_SLOW_DND|o:1,0|1|t'
    'RULE_B24_SLOW_BAN|o:temp,perm|temp|t'
    'RULE_B24_ALL_ON|o:1,0|0|t'
    'RULE_B24_ALL_N|2-50|3|t'
    'RULE_B24_ALL_WIN|30-365|30|t'
    'RULE_B24_ALL_BAN|o:temp,perm|temp|t'
    'RULE_B24_ALL_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_B24_ALL_WATCH|7-730|180|t'
    'RULE_B24_ALL_REP|o:0,2,3,4,5,6,8,10|2|t'
    'RULE_B24_ALL_DND|o:1,0|1|t'
    # ÜST SEVİYELER (1.16.1): duyurulan aralık (PFX) ve ağ (N16, /16), yol ALL = kalıcı (dönem içi) + şu an geçici tekiller birlikte.
    # ON devre dışıysa o seviye ne bildirir ne banlar (tekilleri üst seviyede sayılır) · N eşik · SUB en az kaç ayrı alt birimden (PFX: blok;
    # N16: duyurulan aralık, yoksa blok) · ACT warn = yalnız bildir, ban = otomatik banla (banlanamıyorsa bildirir) · BAN temp | perm ·
    # DUR geçici banın süresi. Varsayılan 1.16.0'ın davranışı: bildir. Otomatik ban elle aralık banının korumalarıyla (range_auto)
    'RULE_PFX_ALL_ON|o:1,0|1|t'
    'RULE_PFX_ALL_N|2-500|4|t'
    'RULE_PFX_ALL_WIN|30-365|30|t'
    'RULE_PFX_ALL_SUB|1-50|2|t'
    'RULE_PFX_ALL_ACT|o:warn,ban|warn|t'
    'RULE_PFX_ALL_BAN|o:temp,perm|temp|t'
    'RULE_PFX_ALL_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    # duyurulan aralığın en geniş boyutu (önek uzunluğu, /17 = 32.768 adres … /23 = 512): daha geniş duyurulmuş aralık bu seviyede ele
    # alınmaz (blokları ağ seviyesinde sayılır). Önce kodda sabit /17
    'RULE_PFX_WIDEST|17-23|17|t'
    'RULE_N16_ALL_ON|o:1,0|1|t'
    'RULE_N16_ALL_N|2-500|5|t'
    'RULE_N16_ALL_WIN|30-365|30|t'
    'RULE_N16_ALL_SUB|1-50|2|t'
    'RULE_N16_ALL_ACT|o:warn,ban|warn|t'
    'RULE_N16_ALL_BAN|o:temp,perm|temp|t'
    'RULE_N16_ALL_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    # 1.16.3: üst seviyelerde yol başına hücre — PERM (yalnız kalıcı tekil banlar) ALL ile aynı alanlarla; varsayılan devre dışı.
    # Geniş ağ (WID): /16'dan geniş, sahipten bağımsız sabit boyutlu birim (RULE_WID_BITS; alt birim = ağ /16); bütün hücreleri
    # varsayılan devre dışı. Senaryo: sağlayıcının tek bölgesi; aynı bölgeyi paylaşan birden çok AS (sağlayıcı banı yerine)
    'RULE_PFX_PERM_ON|o:1,0|0|t'
    'RULE_PFX_PERM_N|2-500|4|t'
    'RULE_PFX_PERM_WIN|30-365|30|t'
    'RULE_PFX_PERM_SUB|1-50|2|t'
    'RULE_PFX_PERM_ACT|o:warn,ban|warn|t'
    'RULE_PFX_PERM_BAN|o:temp,perm|temp|t'
    'RULE_PFX_PERM_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_N16_PERM_ON|o:1,0|0|t'
    'RULE_N16_PERM_N|2-500|5|t'
    'RULE_N16_PERM_WIN|30-365|30|t'
    'RULE_N16_PERM_SUB|1-50|2|t'
    'RULE_N16_PERM_ACT|o:warn,ban|warn|t'
    'RULE_N16_PERM_BAN|o:temp,perm|temp|t'
    'RULE_N16_PERM_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_WID_ALL_ON|o:1,0|0|t'
    'RULE_WID_ALL_N|2-500|20|t'
    'RULE_WID_ALL_WIN|30-365|30|t'
    'RULE_WID_ALL_SUB|1-50|2|t'
    'RULE_WID_ALL_ACT|o:warn,ban|warn|t'
    'RULE_WID_ALL_BAN|o:temp,perm|temp|t'
    'RULE_WID_ALL_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_WID_PERM_ON|o:1,0|0|t'
    'RULE_WID_PERM_N|2-500|20|t'
    'RULE_WID_PERM_WIN|30-365|30|t'
    'RULE_WID_PERM_SUB|1-50|2|t'
    'RULE_WID_PERM_ACT|o:warn,ban|warn|t'
    'RULE_WID_PERM_BAN|o:temp,perm|temp|t'
    'RULE_WID_PERM_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_WID_BITS|8-15|12|t'
    # 1.16.4: üst seviyelerde geçici yollar — SAME (şu an geçici banlı tekiller: ALL yolunun geçici kısmı) ve SLOW (aynı anda olmasa da
    # WIN saat içinde geçici banlanmış farklı IP'ler); varsayılan devre dışı
    'RULE_PFX_SAME_ON|o:1,0|0|t'
    'RULE_PFX_SAME_N|2-500|4|t'
    'RULE_PFX_SAME_SUB|1-50|2|t'
    'RULE_PFX_SAME_ACT|o:warn,ban|warn|t'
    'RULE_PFX_SAME_BAN|o:temp,perm|temp|t'
    'RULE_PFX_SAME_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_PFX_SLOW_ON|o:1,0|0|t'
    'RULE_PFX_SLOW_N|2-500|4|t'
    'RULE_PFX_SLOW_SUB|1-50|2|t'
    'RULE_PFX_SLOW_WIN|1-720|72|t'
    'RULE_PFX_SLOW_ACT|o:warn,ban|warn|t'
    'RULE_PFX_SLOW_BAN|o:temp,perm|temp|t'
    'RULE_PFX_SLOW_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_N16_SAME_ON|o:1,0|0|t'
    'RULE_N16_SAME_N|2-500|5|t'
    'RULE_N16_SAME_SUB|1-50|2|t'
    'RULE_N16_SAME_ACT|o:warn,ban|warn|t'
    'RULE_N16_SAME_BAN|o:temp,perm|temp|t'
    'RULE_N16_SAME_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_N16_SLOW_ON|o:1,0|0|t'
    'RULE_N16_SLOW_N|2-500|5|t'
    'RULE_N16_SLOW_SUB|1-50|2|t'
    'RULE_N16_SLOW_WIN|1-720|72|t'
    'RULE_N16_SLOW_ACT|o:warn,ban|warn|t'
    'RULE_N16_SLOW_BAN|o:temp,perm|temp|t'
    'RULE_N16_SLOW_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_WID_SAME_ON|o:1,0|0|t'
    'RULE_WID_SAME_N|2-500|20|t'
    'RULE_WID_SAME_SUB|1-50|2|t'
    'RULE_WID_SAME_ACT|o:warn,ban|warn|t'
    'RULE_WID_SAME_BAN|o:temp,perm|temp|t'
    'RULE_WID_SAME_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    'RULE_WID_SLOW_ON|o:1,0|0|t'
    'RULE_WID_SLOW_N|2-500|20|t'
    'RULE_WID_SLOW_SUB|1-50|2|t'
    'RULE_WID_SLOW_WIN|1-720|72|t'
    'RULE_WID_SLOW_ACT|o:warn,ban|warn|t'
    'RULE_WID_SLOW_BAN|o:temp,perm|temp|t'
    'RULE_WID_SLOW_DUR|o:csf,1,2,3,6,12,24,48,72,168|csf|t'
    # 1.16.5: üst seviyelerde de izleme (otomatik GEÇİCİ banlanan birim izlenir), izlemede kaçıncı geçici banda kalıcı (0 = hiç) ve
    # kalıcı banlanan birime silinmez işareti. Varsayılanlar 1.16.4 davranışını korur (kalıcıya alma yok, işaret yok)
    'RULE_PFX_ALL_WATCH|7-730|180|t'
    'RULE_PFX_ALL_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_PFX_ALL_DND|o:1,0|0|t'
    'RULE_PFX_PERM_WATCH|7-730|180|t'
    'RULE_PFX_PERM_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_PFX_PERM_DND|o:1,0|0|t'
    'RULE_PFX_SAME_WATCH|7-730|180|t'
    'RULE_PFX_SAME_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_PFX_SAME_DND|o:1,0|0|t'
    'RULE_PFX_SLOW_WATCH|7-730|180|t'
    'RULE_PFX_SLOW_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_PFX_SLOW_DND|o:1,0|0|t'
    'RULE_N16_ALL_WATCH|7-730|180|t'
    'RULE_N16_ALL_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_N16_ALL_DND|o:1,0|0|t'
    'RULE_N16_PERM_WATCH|7-730|180|t'
    'RULE_N16_PERM_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_N16_PERM_DND|o:1,0|0|t'
    'RULE_N16_SAME_WATCH|7-730|180|t'
    'RULE_N16_SAME_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_N16_SAME_DND|o:1,0|0|t'
    'RULE_N16_SLOW_WATCH|7-730|180|t'
    'RULE_N16_SLOW_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_N16_SLOW_DND|o:1,0|0|t'
    'RULE_WID_ALL_WATCH|7-730|180|t'
    'RULE_WID_ALL_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_WID_ALL_DND|o:1,0|0|t'
    'RULE_WID_PERM_WATCH|7-730|180|t'
    'RULE_WID_PERM_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_WID_PERM_DND|o:1,0|0|t'
    'RULE_WID_SAME_WATCH|7-730|180|t'
    'RULE_WID_SAME_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_WID_SAME_DND|o:1,0|0|t'
    'RULE_WID_SLOW_WATCH|7-730|180|t'
    'RULE_WID_SLOW_REP|o:0,2,3,4,5,6,8,10|0|t'
    'RULE_WID_SLOW_DND|o:1,0|0|t'
    # genel izleme süresi: kural dışı izlemeler (kalıcı banı eklenti dışında kalkan blok, "İzlemeyi yeniden başlat"); sayaçtaki öteki
    # günlük işaretlerin saklaması da bu
    'WATCH_DAYS|7-730|180|t'
    'LOOKUP|o:0,1|1|t'                                                                    # 1 = hostname/owner lookups in emails
    'LOOKUP_TIMEOUT|1-10|2|t'                                                              # seconds per DNS query
    'BACKFILL_MAX|10-500|50|'                                                              # her turda en çok bu kadar /24'ün sahibi sorulur (listelerdekiler önce)
    'IMUNIFY_BACKFILL|0-1000|200|'                                                         # Imunify360 listesindeki adreslerin blokları için turda ayrıca bu kadar
    'OWNER_SOURCES|f|local,ripestat,cymru|kt'                                                    # sahip kaynakları, denenme sırasıyla (virgüllü; yazılmayan kapalı): local ripestat cymru. local = yerel ağ verisi (1.18.0; ağa çıkmaz). Varsayılan sıra ölçümle
    # (2026-12-16, aynı 20 adres, 5 sn sınır): RIPEstat 20/20 cevap, en uzun 748 ms; Team Cymru 18/20, 8 sorgu 2 sn'yi aştı (lin'de her IP kartı 2 sn bekliyordu)
    'CYMRU_DNS|f||t'                                                                       # Team Cymru sorgularının çözücüsü (boş = sunucunun /etc/resolv.conf'u; IPv4 / IPv6 adres)
    'REPEAT16_MIN|2-30|3|t'                                                                # şüpheli ağ kontrol süresi içinde bu kadar ayrı günde işaretlenirse "tekrar ediyor"
    'REVIEW_DAYS|1-90|7|t'                                                                 # "kontrol edilecekler" kaç gün geriye bakar
    'LOG_KEEP_DAYS|1-365|30|'                                                              # yalnız logrotate yoksa (yedek yöntem): bu kadar günden eski satırlar silinir
    # Olay kaydının saklama süresi (gün): banlar, uyarılar, elle işlemler ve ayar değişiklikleri EVENTS_DAYS, tur kayıtları RUN_DAYS.
    # Önce satır sayısıyla tutuluyordu (5000 olay, 1000 tur): tur sıklığı değişince kapsadığı süre de değişiyordu (30 dakikada
    # 1000 tur ~21 gün, 15 dakikada ~10 gün) ve 30 günlük karşılaştırma ile haftalık özetin tur sayımı eksik kalıyordu.
    # RUN_DAYS en az 31: 30 günlük grafik ve haftalık özetin tur sayımı tur kayıtlarından okunur (özet kartları 7 gün önceyle karşılaştırır).
    'EVENTS_DAYS|30-730|180|'
    'RUN_DAYS|31-365|31|'
    # Ban geçmişi (banlog): lfd'nin ve CSF listelerinin tekil banları, ban bitince de (geçici banın süresi dolsa, CSF eski kalıcıyı
    # silse de) sebebiyle durur. Saklama BANLOG_DAYS, en az RULE_B24_PERM_WIN (sağlayıcı sıralaması o pencereyi buradan okur).
    'BANLOG_DAYS|30-730|90|'
    'LOG_ROTATE_MB|1-100|1|'                                                               # logrotate: günlük bu boyutu geçince döndürülür
    'LOG_ROTATE_KEEP|1-52|5|'                                                              # logrotate: saklanan sıkıştırılmış arşiv sayısı
    'BLOCK_EXPIRE_DAYS|30-3650|365|'                                                       # bu süreden eski blok banları "eski" sayılır
    'BLOCK_EXPIRE_AUTO|o:0,1|0|'                                                           # 1 = eski blok banları her turda kaldırılır
    'CRON_MIN|o:*/5,*/10,*/15,*/30,0|*/10|c'
    # Sağlayıcı (ASN) banı ve izinli servisler — istenen durum burada; motor her turda CSF'te kurar ve onarır.
    # "auto": ayar hiç kaydedilmemişse CSF'teki mevcut duruma göre (elle kurulmuş olanı devralır).
    'SVC_ALLOW|o:0,1|auto|pn'                                                              # 1 = yayımlanmış servis adresleri csf.allow'a yazılır (Include)
    'SVC_SOURCES|f|google|pk'                                                              # virgüllü: google bing apple duckduckgo openai anthropic stripe mollie uptimerobot pingdom statuscake monitoring360 shortpixel microsoft365 quiccloud
    'SVC_EXTRA|f||p'                                                                       # boşlukla ayrılmış "ad|https://liste" ya da "ad|1.2.3.0/24"
    'SVC_URLS|f||p'                                                                        # hazır kaynakların değiştirilmiş adresleri: "google-common|https://… bing|https://…"
    'SVC_SKIP|f||p'                                                                        # seçili kaynakların alınmayan alt listeleri (virgüllü): ör. "openai-user,openai-gptbot"
    'SVC_EXCEPT|f||p'                                                                      # izinli servis listelerinde olsa da izinli sayılmayan adresler (boşlukla; IP ya da CIDR)
    'ASN_BAN|o:0,1|auto|pn'                                                                # 1 = ASN_LIST'teki sağlayıcılar banlanır
    'ASN_LIST|f||p'                                                                        # banlanan sağlayıcılar, virgüllü: AS396982,AS14061. Her birinin kuralı CLOUD_MODES'ta "as<N>=…" (kaydı yoksa web)
    # Bulut listeleriyle ban: bulut firmalarının kiraladığı sunucuların yayımlanmış adresleri, yalnız seçilen portlar (tools/cloud-ban.sh)
    'CLOUD_BAN|o:0,1|0|p'                                                                  # 1 = açık
    'CLOUD_SOURCES|f|gcp|pk'                                                               # virgüllü: gcp aws azure oracle digitalocean linode vultr
    'CLOUD_TCP|f|80,443|pk'
    'CLOUD_UDP|f|443|pk'
    # liste başına ne kapatılsın (panel yazar): "ad=kip:servisler:portlar", boşlukla. kip svc = seçilen servisler ve portlar kapalı,
    # all = her yeni bağlantı kapalı, exc = seçilenler dışında her şey kapalı. Ad CLOUD_ACTIVE'deki gibi (kendi listeleri x- önekli).
    # Ayarı olmayan liste CLOUD_TCP / CLOUD_UDP ile (eski ortak port listesi; geçiş bunun üstünden kendiliğinden olur)
    'CLOUD_MODES|f||p'
    'CLOUD_URLS|f||p'                                                                      # değiştirilmiş kaynak adresleri: "gcp|https://… aws|https://…"
    'CLOUD_EXTRA|f||p'                                                                     # kendi listeleriniz: "ad|https://liste" (düz IP listesi ya da JSON), boşlukla
    'SRC_LABELS|f||'                                                                       # kendi kutu ve kaynaklarınızın görünen başlıkları (panel yazar): "tür:ad=başlık", "tür:kutu:d=açıklama", başlık kodlu (%20)
    'ENABLED|o:0,1|1|p'                                                                    # 0 = duraklatıldı: tur ban koymaz, sağlayıcı / bulut banını CSF'ten kaldırır
    'CLOUD_REFRESH_DAYS|1-30|1|'                                                           # kiralık sunucu listeleri bu kadar günde bir yeniden indirilir
    'CLOUD_FAIL_DAYS|1-30|3|'                                                              # bir kiralık sunucu listesi bu kadar gün indirilemezse bildirilir
    'SVC_REFRESH_DAYS|1-30|1|'                                                             # izinli servis listeleri bu kadar günde bir yeniden indirilir
    'SVC_FAIL_DAYS|1-30|3|'                                                                # bir izinli servis listesi bu kadar gün indirilemezse bildirilir
    'REFRESH_HOUR|o:off,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23|4|'  # izinli servis / kiralık liste / CDN site yenilemesi bu saatten sonraki ilk turda (0–23; off = saat yok, son yenilemeden tam süre sonra). Yenileme turu ~30 sn sürebilir: belli saatte olsun, sebebi bilinsin
    'OWNER_TTL_DAYS|1-180|30|'
    # Yerel ağ verisi (1.18.0; tools/net-data.sh): sahip sorgusunun "local" kaynağı ve kartın kayıt kurumu / tahsis tarihi bu dosyalardan
    'NET_REFRESH_DAYS|1-30|1|'                                                             # ağ verisinin dosyaları bu kadar günde bir yeniden indirilir (yenileme saatinde)
    'NET_FAIL_DAYS|1-30|3|'                                                                # bir dosya bu kadar gündür indirilemiyorsa bildirilir
    'NET_RIS_PEERS|1-100|10|'                                                              # bir önek en az bu kadar gözlem noktasında (RIS eşi) görülüyorsa duyurulmuş sayılır
    'NET_FILES|f|ris,ris6,nro,names|k'                                                          # indirilen dosyalar (virgüllü; boş = hiçbiri): ris duyurulan aralıklar, nro tahsis kayıtları, names AS adları
    'OWNER_FAIL_DAYS|1-30|3|'                                                             # sahip bilgisi yenileme süresi dolduktan sonra bu kadar gün yenilenemezse bildirilir
    'CDN_REFRESH_DAYS|1-30|1|'                                                             # CDN arkasındaki siteler bu kadar günde bir taranır
    'CDN_FAIL_DAYS|1-30|3|'                                                                # CDN arkasındaki siteler bu kadar gündür taranamıyorsa bildirilir
    'BKL_FAIL_DAYS|1-30|3|'                                                                # etkin CSF blok listesi (lfd indirir) bu kadar gündür yenilenmemişse ya da dosyası yoksa bildirilir
    'IMUNIFY_FAIL_DAYS|1-30|3|'                                                            # Imunify360 listesi bu kadar gündür alınamıyorsa bildirilir
    'IMUNIFY_REFRESH_MIN|10-1440|60|'                                                      # liste en çok bu kadar dakikada bir yeniden alınır (Ayarlar → Sorgular)
    'BLOCK_ACTIVE_DAYS|1-365|30|'                                                          # bu süre içinde denenen (sayacına paket gelen) blok "eski" sayılmaz, kaldırılmaz
    # Birleşik servis dosyası (1.15.119): izinli servislerin CSF'e giden son adresleri (hariç tutulanlar dışında) tek dosyada, satır başına bir
    # IPv4 / CIDR — ModSecurity (@ipMatchFromFile tek dosya alır) ve CageFS içindeki PHP okusun diye /opt altında (0755 dizin, 0644 dosya).
    # Yalnız değişince yazılır; SVC_EXPORT_RELOAD=1 ise yazılınca web sunucusu yumuşak yeniden yüklenir (ModSecurity listeyi açılışta okur;
    # lin'de LiteSpeed altında restartsrv_httpd --graceful'ın @ipMatchFromFile'ı yeniden okuttuğu ölçüldü, 2026-11-24). Varsayılan kapalı.
    'SVC_EXPORT|o:0,1|0|'
    'SVC_EXPORT_RELOAD|o:0,1|0|'
    # AbuseIPDB (anahtar ayrı dosyada): kullanılsın mı, sonuç kaç saat saklanır, günlük sorgu sınırları (ücretsiz plan 1.000 IP / 100 blok),
    # raporların kaç günlüğü sayılır (blok sorgusunda ücretsiz plan en çok 30)
    'ABUSE_ON|o:0,1|1|'
    'ABUSE_CACHE_H|1-168|24|'
    'ABUSE_IP_MAX|1-100000|1000|'
    'ABUSE_BLK_MAX|1-10000|100|'
    'ABUSE_MAX_AGE|1-365|90|'
)
# Kural modelinin sırası — TEK TANIM (panel --config get "rule" alanından okur; bir hücrede hangi alanın olduğu şemadaki anahtarlardan):
# seviyeler aşağıdan yukarı, yollar, alanlar (Ban kuralları tablosunun satır sırası)
RULE_LV="B24 PFX N16 WID"; RULE_PT="PERM SAME SLOW ALL"; RULE_FD="ON N SUB WIN ACT BAN DUR WATCH REP DND DNDN"
SVC_SOURCES_SET="${SVC_SOURCES+x}"      # izinli servis kaynakları hiç kaydedilmiş mi (varsayılan uygulanmadan önce; "auto" kararı)
[ -n "${IE_SOURCE+x}" ] || [ -z "${IE_RUN:-}" ] || IE_SOURCE="$IE_RUN"     # kaynak sorunlarının sınıfı (1.16.18) eski ayarı devralır
[ -n "${IC_SOURCE+x}" ] || [ -z "${IC_RUN:-}" ] || IC_SOURCE="$IC_RUN"
CFG_KEYS="" PROV_KEYS="" CFG_TRY_KEYS=""; declare -A CFG_RULE=() CFG_DEF=() CFG_FL=()
for _l in "${CFG_SCHEMA[@]}"; do
    _k="${_l%%|*}"; _l="${_l#*|}"; _r="${_l%%|*}"; _l="${_l#*|}"; _d="${_l%%|*}"; _f="${_l#*|}"
    CFG_KEYS+="${CFG_KEYS:+ }$_k"; CFG_RULE[$_k]="$_r"; CFG_DEF[$_k]="$_d"; CFG_FL[$_k]="$_f"
    [[ "$_f" == *p* ]] && PROV_KEYS+="${PROV_KEYS:+ }$_k"
    [[ "$_f" == *t* ]] && CFG_TRY_KEYS+="${CFG_TRY_KEYS:+ }$_k"
    [[ "$_f" == *c* ]] && continue
    if [[ "$_f" == *k* ]]; then [ -n "${!_k+x}" ] || printf -v "$_k" '%s' "$_d"
    else [ -n "${!_k}" ] || printf -v "$_k" '%s' "$_d"; fi
done
unset _l _k _r _d _f
# Dil (KARARLAR 9, 1.16.36): araçlar dili ortamdan alır (csfpost.sh yolunda motorun ortamı yok: deponun config.env'i); motorun argüman
# hataları ve --help aynı tx / txf ile (tools/args-lib.sh, tek kaynak). Araç dizini yoksa (eski kopya) İngilizce yedek
export MSG_LANG
. "$SELF_DIR/tools/args-lib.sh" 2>/dev/null || { MSG_TR=0; tx() { printf '%s' "$2"; }; txf() { local f="$2"; shift 2; printf -- "$f" "$@"; }; }

# ── Config (overridable via config.env) ─────────────────────────────────────
WWWACCT_SHADOW="${WWWACCT_SHADOW:-/etc/wwwacct.conf.shadow}"   # WHM'in Slack adresi burada (CONTACTSLACK); eklentide saklanmaz
WWWACCT_CONF="${WWWACCT_CONF:-/etc/wwwacct.conf}"
DENY_FILE="${DENY_FILE:-/etc/csf/csf.deny}"
CSF_CONF="${CSF_CONF:-/etc/csf/csf.conf}"
CSF_BIN="${CSF_BIN:-/sbin/csf}"
CSF_DIR="${CSF_DIR:-$(dirname "$CSF_CONF")}"     # csf.allow / csf.ignore / csf.rignore
CSF_POST="$CSF_DIR/csfpost.sh"; [ "$CSF_DIR" = /etc/csf ] && [ -e /usr/local/csf/bin/csfpost.sh ] && CSF_POST=/usr/local/csf/bin/csfpost.sh   # CSF bunu çalıştırır (araçlarla aynı seçim)
CSF_VAR="${CSF_VAR:-/var/lib/csf}"               # csf.tempban / csf.tempallow / csf.g*
LOG_FILE="${LOG_FILE:-/var/log/csf_autogroup.log}"
LFD_LOG="${LFD_LOG:-/var/log/lfd.log}"           # lfd'nin günlüğü: PERMBLOCK alan IP'nin önceki geçici ban sebebi buradan
LOGROTATE_CONF="${LOGROTATE_CONF:-/etc/logrotate.d/csf_autogroup}"   # varsa günlüğü logrotate döndürür (install.sh yazar)
SAYAC_FILE="${SAYAC_FILE:-/var/lib/csf_autogroup/counter}"
LOCK_FILE="${LOCK_FILE:-${SAYAC_FILE}.lock}"
# İzleme sınırı TEK ÖLÇÜT (1.15.143): sayaç satırının tarihi bu günden eski değilse blok izleniyor. Durum (İzlenenler), IP kartı, aralık
# kartı (--inside), tek durum kaydı (obj_state w), özet, tur temizliği ve eylemler aynı sınırı kullanır. Önce İzlenenler listesi
# saniyeden gün sayıyordu (yaz saati geçişinde bir gün ayrışabiliyordu)
EVENTS_FILE="${EVENTS_FILE:-$(dirname "$SAYAC_FILE")/events.jsonl}"   # WHM eklentisi / --status okur
# İZLEME SÜRESİ BİRİM BAŞINA, TEK KARAR (1.16.0; 1.16.5'te her seviye). İzlenen birim = eklentinin otomatik GEÇİCİ banladığı blok (/24)
# ya da aralık (duyurulan aralık, ağ, geniş ağ). Sayaç satırı "ANAHTAR tarih": blokta "a.b.c" (eski biçim), aralıkta CIDR'in kendisi
# ("151.80.0.0/20"). Her hücrenin kendi izleme süresi var (RULE_<SEVİYE>_<YOL>_WATCH); kural dışı izlemeler (kalıcı banı eklenti dışında
# kalkan blok, elle yeniden başlatma) genel süreyle (WATCH_DAYS). Birim başına TEK izleme ve tek kalan süre: birimi EN SON geçici
# banlayan hücrenin süresi — olay kaydındaki son temp24 (blokta "slow" alanı varsa dağınık, yoksa aynı anda; aralıkta "lv" + "path");
# hiç temp24'ü yoksa genel. İzlenen birimlerin olay kaydı süreden bağımsız saklanır (1.15.24).
# WMAP = " anahtar=gün anahtar=gün " (bütün süreler genel süreye eşitse kayıt okunmaz, harita boş); WCD[gün] = o sürenin sınır tarihi.
# Okuyucular: bash'te watch_cut ANAHTAR / watch_days ANAHTAR / cnt_watched ANAHTAR; awk'ta AWK_WV (-v) + AWK_WF (wcutof / wdaysof).
# Başka yerde süre karşılaştırılmaz. Önce yalnız blok için iki liste (WSL / WSM) ve üç sabit tarih vardı
declare -A WCD=()
watch_tab() {    # → REPLY = "b24:same=180 b24:slow=180 pfx:all=180 …" (hücre → izleme günü; awk okuyucuları için)
    local IFS=$' \t\n'      # seviye / yol listesi kelimelere bölünür: çağıranın IFS'inden bağımsız
    local L P k o=""
    for L in $RULE_LV; do for P in $RULE_PT; do k="RULE_${L}_${P}_WATCH"; [ -n "${!k:-}" ] && o+="${L,,}:${P,,}=${!k} "; done; done
    REPLY="$o"
}
# N gün önceki TAKVİM GÜNÜ, date programı çalıştırmadan (1.18.6): bugünün öğlesinden N×86400 sn geri — yaz saati kayması (en çok 1 sa)
# günü değiştirmez; "date -d 'N days ago'" ile aynı gün (o, hedef günde saat yoksa — yaz saatine geçiş boşluğu — hata verirdi)
days_ago() {     # GÜN → REPLY = YYYY-AA-GG
    local t h m s IFS=$' \t\n'; printf -v t '%(%s %H %M %S)T' -1; read -r t h m s <<< "$t"
    printf -v REPLY '%(%Y-%m-%d)T' "$(( t - (10#$h * 3600 + 10#$m * 60 + 10#$s) + 12 * 3600 - ${1:-0} * 86400 ))"
}
watch_init() {   # ayarlar yüklenince ve deneme turu (--set) ayarları değiştirince
    local IFS=$' \t\n'      # seviye / yol listesi kelimelere bölünür: çağıranın IFS'inden bağımsız
    local L P k d need=0 tab
    WMAP=" "; WCD=(); days_ago "$WATCH_DAYS"; WCD[$WATCH_DAYS]=$REPLY
    for L in $RULE_LV; do for P in $RULE_PT; do
        k="RULE_${L}_${P}_WATCH"; d="${!k:-}"; [[ "$d" =~ ^[0-9]+$ ]] || continue
        [ -n "${WCD[$d]+x}" ] || { days_ago "$d"; WCD[$d]=$REPLY; }
        [ "$d" != "$WATCH_DAYS" ] && need=1
    done; done
    if [ "$need" = 1 ] && [ -r "$EVENTS_FILE" ]; then
        watch_tab; tab="$REPLY"
        # çıktı yalnız rakam, nokta, bölü ve eşittir taşır (desen sınırlı): eval güvenli
        eval "$(grep -aF '"type":"temp24"' "$EVENTS_FILE" 2>/dev/null | LC_ALL=C awk -v tab="$tab" '
            BEGIN { n = split(tab, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, "="); W[b[1]] = b[2] } }
            match($0, /"cidr":"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+"/) {
                c = substr($0, RSTART + 8, RLENGTH - 9); lv = ""; pt = "all"
                if (match($0, /"lv":"[a-z0-9]+"/)) lv = substr($0, RSTART + 6, RLENGTH - 7)
                if (match($0, /"path":"[a-z]+"/)) pt = substr($0, RSTART + 8, RLENGTH - 9)
                if (lv == "") { if (c !~ /\.0\/24$/) next; lv = "b24"; pt = ($0 ~ /"slow":/) ? "slow" : "same" }
                if (lv == "b24") sub(/\.0\/24$/, "", c)        # bloğun izleme anahtarı önek (a.b.c)
                if ((lv ":" pt) in W) L[c] = W[lv ":" pt]; else delete L[c] }
            END { s = " "; for (c in L) s = s c "=" L[c] " "; printf "WMAP=\"%s\"\n", s }')"
    fi
    TSH_EFF="$RULE_B24_SLOW_WIN"; [ "$RULE_B24_SLOW_ON" = 0 ] && TSH_EFF=0   # dağınık yolun ETKİN dönemi (saat; 0 = devre dışı) — tek okuma
}
watch_init
watch_days() {   # [ANAHTAR] → REPLY = o birimin izleme süresi (gün)
    local x="${WMAP#* ${1:-_}=}"
    if [ -n "${1:-}" ] && [ "$x" != "$WMAP" ]; then REPLY="${x%% *}"; else REPLY="$WATCH_DAYS"; fi
}
watch_cut() {    # [ANAHTAR] → izleme sınırı (tarih): satırın tarihi bundan eski değilse birim izleniyor
    local d; watch_days "${1:-}"; d=$REPLY; [ -n "${WCD[$d]+x}" ] || { days_ago "$d"; WCD[$d]=$REPLY; }; echo "${WCD[$d]}"
}
watch_mark() {   # ANAHTAR GÜN: bu turda geçici banlanan birimin izleme süresi (son ban kazanır)
    local pre post
    if [[ "$WMAP" == *" $1="* ]]; then pre="${WMAP%% $1=*}"; post="${WMAP#* $1=}"; WMAP="$pre ${post#* }"; fi
    WMAP+="$1=$2 "; [ -n "${WCD[$2]+x}" ] || { days_ago "$2"; WCD[$2]=$REPLY; }
}
cnt_watched() {  # ANAHTAR → 0 = birim şu an izleniyor (sayaç satırı süresi içinde)
    awk -v p="$1" -v d="$(watch_cut "$1")" '$1 == p && $2 >= d { f = 1 } END { exit !f }' "$SAYAC_FILE" 2>/dev/null
}
# awk okuyucuları için: değişkenler (her çağrıda güncel harita) ve işlevler
awk_wv() { local d o=" "; for d in "${!WCD[@]}"; do o+="$d=${WCD[$d]} "; done; AWK_WV=(-v "wmap=$WMAP" -v "wcds=$o" -v "wd=$WATCH_DAYS"); }
AWK_WF='function wdaysof(p,   i, s) { i = index(wmap, " " p "="); if (!i) return wd; s = substr(wmap, i + length(p) + 2); sub(/ .*/, "", s); return s + 0 }
function wcutof(p,   d, i, s) { d = wdaysof(p); i = index(wcds, " " d "="); if (!i) return ""; s = substr(wcds, i + length(d) + 2); sub(/ .*/, "", s); return s }
'
IGNORE_FILE="${IGNORE_FILE:-$(dirname "$SAYAC_FILE")/ignored}"       # "yoksay" denen /16 ve /24'ler
BANLOG_FILE="${BANLOG_FILE:-$(dirname "$SAYAC_FILE")/banlog}"
PLUGIN_DIR="${PLUGIN_DIR:-/usr/local/cpanel/whostmgr/docroot/cgi/csf_autogroup}"   # eklenti kurulu mu?
CDN_FILE="${CDN_FILE:-$(dirname "$SAYAC_FILE")/cdn_sites}"          # CDN arkasındaki siteler (tools/cdn-sites.sh, günde bir)
NET_DIR="${NET_DIR:-$(dirname "$SAYAC_FILE")/net}"                  # yerel ağ verisi dizinleri (tools/net-data.sh; 1.18.0)
OWNERS_FILE="${OWNERS_FILE:-$(dirname "$SAYAC_FILE")/owners}"      # /24 → ASN önbelleği (30 gün)
IMUNIFY_BIN="${IMUNIFY_BIN:-$(command -v imunify360-agent 2>/dev/null)}"   # yoksa Imunify kısmı atlanır
RESTORE_DIR="${RESTORE_DIR:-$(dirname "$SAYAC_FILE")/restore}"   # elle banın kaldırdığı kalıcı satırlar (ban kaldırılırken geri yüklenebilir)
LOGHIST_FILE="${LOGHIST_FILE:-$(dirname "$SAYAC_FILE")/loghist.v3.jsonl}"   # günlükten çıkarılan, olay kaydından önceki işler
IMUNIFY_FILE="${IMUNIFY_FILE:-$(dirname "$SAYAC_FILE")/imunify}"         # yerel kara liste önbelleği
IMUNIFY_WL_FILE="${IMUNIFY_WL_FILE:-$(dirname "$SAYAC_FILE")/imunify_white}"  # yerel beyaz liste önbelleği
IC_STATE_FILE="${IC_STATE_FILE:-$(dirname "$SAYAC_FILE")/slack_state}"   # Slack'e bildirilmiş, süren sorunlar
SLACK_QUEUE="${SLACK_QUEUE:-$(dirname "$SAYAC_FILE")/slack_queue}"   # Slack'e gitmeyi bekleyen tur bildirimleri
SLACK_LAST="${SLACK_LAST:-$(dirname "$SAYAC_FILE")/slack_last}"      # son toplu tur bildiriminin zamanı
HR_FILE="${HR_FILE:-$(dirname "$SAYAC_FILE")/health}"     # sağlık kaydı (1.16.18): süren arızalar, "ANAHTAR tur başlangıç sorun gün konu"
MAIL_ERR="$(dirname "$SAYAC_FILE")/mail.err"              # e-posta gönderilemiyor: "ilk başarısızlık<TAB>son hata" (başarılı gönderimde silinir)
SLACK_ERR="$(dirname "$SAYAC_FILE")/slack.err"            # Slack gönderilemiyor: aynı biçim
DNS_END="$(dirname "$SAYAC_FILE")/dns.end"                # turun sonundaki DNS durumu (sahip sorguları kilit bırakıldıktan sonra): "kapalı ertelenen durum"
STATE_FREE_MIN_KB="${STATE_FREE_MIN_KB:-10240}"           # durum dizininde bundan az boş alan (KB) sorun sayılır
MODSEC_DB="${MODSEC_DB:-/var/cpanel/modsec/modsec.sqlite}"      # cPanel'in ModSecurity eşleşme kaydı (kural mesajları)
MODSEC_CACHE="${MODSEC_CACHE:-$(dirname "$SAYAC_FILE")/modsec_msgs}"   # kural no → mesaj önbelleği
SVCX_FILE="${SVCX_FILE:-/opt/csf-autogroup/services-all.txt}"
SVCX_RELOAD_CMD="${SVCX_RELOAD_CMD:-/scripts/restartsrv_httpd --graceful}"
SVCX_HTTPD="${SVCX_HTTPD:-/usr/sbin/httpd}"   # birleşik dosyanın Apache denetimi (httpd -t -c); yoksa denetim yapılmaz
CLOUD_ACTIVE="${CLOUD_SOURCES//,/ }"; for _x in $CLOUD_EXTRA; do CLOUD_ACTIVE+=" x-${_x%%|*}"; done   # etkin listelerin adları (ek listeler x- önekli)
# Kapsama kararları (uyarı gizleme, gereksizleşen ban, sıralama, IP kartı, ban penceresi) için: liste gerçekten etkin mi.
# Ayar açık ama duraklatılmış (ENABLED=0) ya da ipset varken ag_cloud kümesi yüklü değilse kapalı sayılır — liste dosyaları
# diskte kalsa da. Uygulama (cloud_enforce) ve ayar gösterimi CLOUD_BAN'a bakmaya devam eder.
cloud_on_calc() {
    CLOUD_ON=0
    if [ "$CLOUD_BAN" = 1 ] && [ "$ENABLED" != 0 ]; then
        CLOUD_ON=1
        command -v ipset >/dev/null 2>&1 && ! ag_cloud_set && CLOUD_ON=0
    fi
}
# ag_cloud kümesi yüklü mü: salt okur kiplerde süreç başına BİR KEZ sorulur (1.18.6; önce aynı soruda iki ipset çağrısı). Kümeyi
# değiştirebilen kiplerde (tur, eylemler, ayar kaydı) her seferinde yeniden sorulur
AGC_SET=""
ag_cloud_set() {
    case "${AGC_SET:-}:${MODE:-}" in 1:ipinfo|1:objstate|1:status|1:lookup|1:inside|1:srcips|1:events|1:rplan) return 0 ;;
        0:ipinfo|0:objstate|0:status|0:lookup|0:inside|0:srcips|0:events|0:rplan) return 1 ;; esac
    if ipset list -n ag_cloud >/dev/null 2>&1; then AGC_SET=1; return 0; fi
    AGC_SET=0; return 1
}
cloud_on_calc   # tur, liste uygulandıktan sonra yeniden hesaplar (ilk açılışta küme turun içinde kurulur)
printf -v TODAY '%(%Y-%m-%d)T' -1
NL=$'\n'

# dosya başındaki yardım: İngilizce blok (satır 2'den ilk "# =====" satırına) ve Türkçe blok ("# ===== TR" … "# ===== TR SON"); MSG_LANG seçer.
# usage_list yalnız "Usage:" / "Kullanım:" bölümü (bilinmeyen argümanda basılan liste). İki blok aynı komutları anar (tests/komut-satiri)
help_text() {
    if [ "$MSG_TR" = 1 ]; then sed -n '/^# ===== TR$/,/^# ===== TR SON$/p' "$0" | sed '1d; $d; s/^# \{0,1\}//'
    else sed -n '2,/^# =====/p' "$0" | sed 's/^# \{0,1\}//'; fi
}
usage_list() {
    if [ "$MSG_TR" = 1 ]; then sed -n '/^# Kullanım:/,/^# =====/p' "$0"; else sed -n '/^# Usage:/,/^# =====/p' "$0"; fi | sed '$d; s/^# \{0,1\}//'
}
# ── Command line ────────────────────────────────────────────────────────────
MODE=run; JSON=0; FORCE=0; DRY=0; ACT=""; ARGS=(); SETS=(); SEND=0; RESTORE=0; SINGLES=0; BMODE=all; BSVC=""; BPORTS=""; REPLACE=0; BTTL=0; BNOTE=""; IMP_STATES=""; BLAYER=""; RF_FORCE=""; LK_FAST=0
_mo=""   # başka bir kipin yardımcı seçeneği (tek başına verilirse tur çalışmaz; aşağıda)
while [ $# -gt 0 ]; do
    case "$1" in --states|--mode|--svc|--ports|--replace|--layer|--ttl|--note|--set|--send|--restore|--singles) _mo="${_mo:-$1}" ;; esac
    case "$1" in
        --dry-run) MODE=run; DRY=1 ;;
        --refresh) RF_FORCE="${2:-}"; shift   # panelin "Şimdi yenile"si: normal tur, bu kaynağın yenileme zamanı gelmiş sayılır
                   [[ "$RF_FORCE" =~ ^(cloud|svc|net|own|imu|cdn|bkl)$ ]] || { txf "%s için bilinmeyen kaynak: %s\n" "unknown source for %s: %s\n" --refresh "$RF_FORCE" >&2; usage_list >&2; exit 2; } ;;
        --status)  MODE=status ;;
        --lookup)  MODE=lookup ;;
        --events)  MODE=events ;;
        --inside)  MODE=inside ;;
        --asn-impact) MODE=asnimpact ;;
        --src-ips) MODE=srcips ;;
        --obj-state) MODE=objstate ;;   # tek durum kaydı (sınama ve araçlar): anahtarlar argüman ya da stdin
        --ip-info) MODE=ipinfo ;;       # WHMCS ortak ucu (1.16.47): tek IP'yi ne kapatıyor — tek durum kaydından
        --restore-plan) MODE=rplan ;;   # kaldırma penceresi: otomatik blok banı kalkınca geri yüklenecek tekiller (restore_plan)
        --abuse-block) MODE=abuseblk ;;   # aralık kartındaki düğme: AbuseIPDB blok sorgusu (/16–/31; kart açılınca sorulmaz)
        --prov-apply) MODE=prov ;;
        --keep)    ;;                            # 1.15.175 öncesi "kapsananları kaldırma"; artık içindekilere hiç dokunulmuyor (eski çağrılar bozulmasın)
        --restore) RESTORE=1 ;;
        --singles) SINGLES=1 ;;                  # kaldırma: aralığın içindeki tek IP banları da kalkar (sgl_lift)
        --mode)    BMODE="${2:-}"; shift ;;      # elle ban: all | svc (yalnız seçilen servisler) | exc (her şey, seçilenler hariç)
        --svc)     BSVC="${2:-}"; shift ;;
        --ports)   BPORTS="${2:-}"; shift ;;
        --replace) REPLACE=1 ;;
        --layer)   BLAYER="${2:-}"; shift ;;  # kaldırma: aynı aralıkta kalıcı (csf.deny) ve geçici (csf.tempban) ban birlikteyse hangisi
          # eklentinin kendi banının kipini değiştir
        --ttl)     BTTL="${2:-0}"; shift ;;  # elle ban (tek IP, aralık) ve izin: süre (saniye; 0 = kalıcı)
        --note)    BNOTE="${2:-}"; shift ;;  # elle izin: csf.allow satırının notu
        --states)  IMP_STATES="${2:-}"; shift ;;  # Etkisini ölç: günlük okumadan yalnız bu IP'lerin şu anki durumu (eylemden sonra ekran)
        --action)  MODE=action; ACT="${2:-}"; shift ;;
        --config)  MODE=config ;;
        --set)     SETS+=("${2:-}"); shift ;;
        --digest)  MODE=digest ;;
        --busy)    MODE=busy ;;
        --logrotate) MODE=logrotate ;;
        --send)    SEND=1 ;;
        --json)    JSON=1 ;;
        --fast)    LK_FAST=1 ;;              # --lookup --json: kartın ilk aşaması (yalnız karar alanları; cevapta "part":"fast")
        --force)   FORCE=1 ;;
        --version) echo "$VERSION"; exit 0 ;;
        -h|--help) help_text; exit 0 ;;
        -*)        txf "bilinmeyen seçenek: %s\n" "unknown option: %s\n" "$1" >&2; usage_list >&2; exit 2 ;;
        *)         ARGS+=("$1") ;;
    esac
    shift
done
# Tur argüman almaz: seçeneksiz bir sözcük ("lookup 1.2.3.4", "dry-run", "status" — kısa komutun alt komutları motora yazılınca) eskiden
# sessizce yok sayılıyor, GERÇEK TUR çalışıyordu. Tanınmayan argümanda tur çalışmaz; desteklenen argümanların listesi basılır
if [ "$MODE" = run ] && [ "${#ARGS[@]}" -gt 0 ]; then
    txf "bilinmeyen argüman: %s\n" "unknown argument: %s\n" "${ARGS[0]}" >&2
    # kısa komutun sözcüğü motora yazıldıysa doğru yazımı da söyle ("lookup 1.2.3.4" → "--lookup 1.2.3.4")
    case "${ARGS[0]}" in
        dry-run|status|lookup|events|inside|config|digest|version|help|action) _dm="--${ARGS[*]}"; txf "doğru yazım: %s %s\n" "did you mean: %s %s\n" "$0" "$_dm" >&2 ;;
        run) txf "normal tur argüman almaz: %s\n" "a normal run takes no argument: %s\n" "$0" >&2 ;;
    esac
    usage_list >&2; exit 2
fi
# Aynı sınıf (1.16.75): başka bir kipin yardımcı seçeneği kipi olmadan verilince ("--states 1.2.3.0/24", "--ttl 3600") kip tur kalıyor,
# GERÇEK TUR çalışıyordu (sınama kökünde ölçüldü). Kipsiz yardımcı seçenekte tur çalışmaz. Deneme turu (--dry-run) hariç: panelin
# "Kaydetmeden önce dene"si --dry-run --set K=V ile gelir ve hiçbir şeyi değiştirmez
if [ "$MODE" = run ] && [ "$DRY" != 1 ] && [ -n "$_mo" ]; then
    txf "%s tek başına kullanılmaz (bir komutun seçeneğidir)\n" "%s cannot be used on its own (it is an option of another command)\n" "$_mo" >&2
    usage_list >&2; exit 2
fi
# Root denetimi (1.16.39): root olmayan kullanıcıda ilk hata dosya izni olarak ortalarda çıkıyor, araçların iptables / ipset hataları
# 2>/dev/null ile yutuluyordu. install.sh / update.sh'taki tek satırın aynısı; --help ve --version yukarıda çıktı. Taklit kökte (SIM_ROOT) atlanır
if [ -z "${SIM_ROOT:-}" ] && [ "$EUID" != 0 ]; then tx "HATA: root olarak çalıştırın (CSF ve iptables gerekir)." "ERROR: run as root (needs CSF and iptables)." >&2; echo >&2; exit 1; fi
# İşlemi kimin yaptığı: WHM eklentisi AG_BY ile WHM kullanıcısını geçirir.
AG_BY_ENV="${AG_BY:+1}"     # 1: işlemi bir kişi başlattı (panel AG_BY verdi); boş: zamanlanmış tur — turun kendi yazdığı olay "kim" taşımaz
AG_BY="${AG_BY:-root}"; [[ "$AG_BY" =~ ^[A-Za-z0-9._-]{1,32}$ ]] || AG_BY="root"
EVBY=""; [ -n "$AG_BY_ENV" ] && EVBY="by=\"$AG_BY\""     # olay alanı ya da boş: ev'e ${EVBY:+"$EVBY"} ile verilir

# Tur işareti (panelin "tur çalışıyor" göstergesi; api.php runstate okur). 1.15.156 işareti tur kilidinden sonra yazıyordu: kilide kadar
# betiğin yüklenmesi ve ayarlar sunucuda ~5–9 sn sürdü, mavi tikten o kadar geç yandı (kullanıcı gördü). Şimdi tur kipi anlaşılır
# anlaşılmaz yazılır. Canlı bir işaret varsa (önceki tur sürüyor) yenisi yazılmaz; kilidi alamayan tur yalnız kendi işaretini siler,
# kilit bırakılırken işaret silinir. Satır "PID başlangıç"; tur yarıda ölürse okuyucu PID'in yaşamadığını görür. /run tmpfs.
RUN_MARK="${RUN_MARK:-/run/csf_autogroup.running}"; RUN_MARK_OWN=0
run_mark_set() {
    local p="" x=""
    read -r p x 2>/dev/null < "$RUN_MARK"
    [ -n "$p" ] && [ "$p" != "$$" ] && tr '\0' ' ' 2>/dev/null < "/proc/$p/cmdline" | grep -q csf_autogroup && return 1
    { printf '%s %s\n' "$$" "$(date +%s)" > "$RUN_MARK.$$" && mv -f "$RUN_MARK.$$" "$RUN_MARK"; } 2>/dev/null && { RUN_MARK_OWN=1; return 0; }
    rm -f "$RUN_MARK.$$" 2>/dev/null; return 1
}
[ "$MODE" = run ] && run_mark_set

# ── Messages (printf templates; %s placeholders) ────────────────────────────
tr_ctype() {     # Türkçe modda harf sınıfı (LC_CTYPE) Türkçe değil: tr_TR'de büyük I küçülünce noktasız ı olur (sunucuda ölçüldü:
    # awk tolower("IMAP") = "ımap", bash ${c,,} "IT" = "ıt"). Sebep sınıflaması ("Failed IMAP login", "[LF_DISTATTACK]"), ülke
    # bölge dosyası (zone/it.zone), cc_ kümeleri ve grep -i bozuluyordu. Tarih ve metin Türkçe kalır (LC_TIME, LC_MESSAGES).
    local l=$'\n'"$(locale -a 2>/dev/null)"$'\n'
    case "$l" in
        *$'\n'C.utf8$'\n'*) export LC_CTYPE=C.utf8 ;;
        *$'\n'C.UTF-8$'\n'*) export LC_CTYPE=C.UTF-8 ;;
        *$'\n'en_US.utf8$'\n'*) export LC_CTYPE=en_US.utf8 ;;
        *) export LC_CTYPE=C ;;
    esac
}
if [ "$MSG_LANG" = "tr" ]; then
  # Türkçe tarih/metin; ama sıralama kuralı C: tr_TR'de "i" [a-z] aralığına girmiyor (ı/i ayrı harf),
  # e-posta, alan adı ve tarih denetimleri "gmail" gibi değerleri reddediyordu (sunucuda doğrulandı).
  unset LC_ALL; export LANG=tr_TR.UTF-8 LC_COLLATE=C
  tr_ctype
  M_START="--- Başladı ---"
  M_END_T="--- Bitti (toplam %s sn) ---"
  M_CFG_ROTFAIL="UYARI: logrotate ayarı yazılamadı (/etc/logrotate.d)"
  M_QUIET="Tur: değişiklik yok · kalıcı %s/%s · geçici %s/%s · %s sn"
  M_STEP_OWN="Sahip sorgusu: %s blok, %s sn"
  M_STEP_IM="Imunify listesi yenilendi: %s IP, %s sn"
  M_STEP_IMFRESH="Imunify listesi güncel (%s önce alındı, %s arayla yenilenir)"
  M_STEP_IMFAIL="Imunify listesi alınamadı (%s sn); önceki liste kullanılıyor"
  M_STEP_IMOWN="Imunify IP'lerinin sahip sorgusu: %s blok, %s sn"
  M_ERR_NOFILE="HATA: %s bulunamadı, çıkılıyor."
  M_LOCKED="ATLANDI: önceki çalışma hâlâ sürüyor"
  M_PERM_USAGE="Kalıcı liste: %s / %s satır (%%%s)"
  M_PERM_WARN="UYARI: Kalıcı liste doluluğu eşiği (%%%s) geçti!"
  M_PERM_FULL="Kalıcı liste: %s / %s satır (%%%s) — dolmak üzere"
  M_TEMP_USAGE="Geçici liste: %s / %s satır (%%%s)"
  M_TEMP_WARN="UYARI: Geçici liste doluluğu eşiği (%%%s) geçti!"
  M_TEMP_FULL="Geçici liste: %s / %s satır (%%%s) — dolmak üzere"
  M_NOLIMIT="ATLANDI: %s sınırı bulunamadı ya da sıfır, doluluk denetimi atlandı"
  M_TMIN_LEFT="%s kaldı"; M_TMIN_GONE="süresi doldu, lfd kaldırıyor"
  M_MAILQ_FAIL="E-posta gönderilemedi (%s); kuyruğa alındı, sonraki turlar 24 saate kadar yeniden dener"; M_MAILQ_SENT="Bekleyen e-posta gönderildi: %s"; M_MAILQ_DROP="E-posta 24 saattir gönderilemedi, bırakıldı: %s"
  M_24_DONE="Blok adımı bitti. %s yeni blok banı."
  M_OWNER="   Sahip: %s"
  M_OWN_N="%s IP"
  M_OWN_MIX="en az %s sağlayıcı (%s)"
  M_WARN16="ŞÜPHELİ AĞ: %s.0.0/16 - %s - elle bakılmalı"
  M_WARN16_B="%s.0.0/16 -> %s"
  M_SKIP16="ATLANDI şüpheli %s: %s bugün zaten bildirildi"
  M_16_DONE="Üst seviye adımı bitti. Bildirim: %s aralık, %s ağ, %s geniş ağ; otomatik ban: %s."
  M_LV_PFX="aralık"
  M_LV_NET="ağ"
  M_LV_WID="geniş ağ"
  M_LV_BLK="blok"
  M_CNT_PERM="%s kalıcı tekil ban"
  M_CNT_SAME="%s geçici tekil ban (aynı anda)"
  M_CNT_SLOW="%s farklı IP %s içinde geçici banlandı (aynı anda değil)"
  M_CNT_ALL="%s tekil ban (%s kalıcı, %s geçici)"
  M_CNT_SUB_PFX=", %s farklı bloktan"
  M_CNT_SUB_N16=", %s farklı alt birimden (duyurulan aralık ya da blok)"
  M_CNT_SUB_WID=", %s farklı ağdan (/16)"
  M_RNG_C="Auto-grouped /%s: %s - kalıcı ban"
  M_RNG_TC="Auto-grouped temp /%s: %s (%s)"
  M_RNG_PC="Auto-grouped from temp /%s: %s, izlemede %s. geçici ban - kalıcı ban%s"
  M_RNG_OK="OTOMATİK KALICI BAN (%s): %s (%s)"
  M_RNG_TOK="OTOMATİK GEÇİCİ BAN (%s): %s (%s) [%s]"
  M_RNG_POK="KALICIYA ALINDI (%s): %s (%s; izlemede %s. kez)%s"
  M_RNG_B="%s (%s) -> %s: kalıcı ban"
  M_RNG_TB="%s (%s) -> %s: geçici ban: %s; %s gün izlenir"
  M_RNG_PB="%s (%s) -> %s, izlemede %s. kez: kalıcıya alındı%s"
  M_MAILRNG_SUBJ="%s blok / aralık banı"
  M_MAILRNG_BODY="Aşağıdaki birimler (blok, duyurulan aralık, ağ ya da geniş ağ; türü satırında) Ban kuralları ayarıyla kalıcı banlandı; içlerindeki tekil banlar yerinde kalır:"
  M_MAILRNGT_SUBJ="%s geçici blok / aralık banı"
  M_MAILRNGT_BODY="Aşağıdaki birimler (blok, duyurulan aralık, ağ ya da geniş ağ; türü satırında) Ban kuralları ayarıyla geçici banlandı ve izlemeye alındı; içlerindeki tekil banlar yerinde kalır:"
  M_MAILRNGP_SUBJ="%s birim kalıcıya alındı"
  M_MAILRNGP_BODY="Aşağıdaki birimler (blok, duyurulan aralık, ağ ya da geniş ağ; türü satırında) izleniyordu ve Ban kurallarındaki tekrar sayısına ulaştı; kalıcı banlandı:"
  M_WARNWID="ŞÜPHELİ GENİŞ AĞ: %s - %s - elle bakılmalı"
  M_MAILWID_SUBJ="%s şüpheli geniş ağ"
  M_MAILWID_BODY="Aşağıdaki geniş ağlarda (boyutu Ban kuralları'nda seçilir) birçok ağdan tekil ban birikti. Geniş ağ banlanmadı; elle bakılması önerilir:"
  M_WARNPFX="ŞÜPHELİ ARALIK: %s - %s - elle bakılmalı"
  M_WARNB24="ŞÜPHELİ BLOK: %s - %s - elle bakılmalı"
  M_WARNB24_B="%s -> %s"
  M_MAILB24W_SUBJ="%s şüpheli blok"
  M_MAILB24W_BODY="Aşağıdaki bloklarda (/24) tekil ban eşiği aşıldı. Ban kuralları'nda o yol için \"Bildir\" seçili olduğundan (ya da ban konamadığından) blok banlanmadı; elle bakılması önerilir:"
  M_WARNPFX_B="%s -> %s"
  M_MAILPFX_SUBJ="%s şüpheli aralık"
  M_RNG_FAIL="HATA: %s banlanamadı (csf); bildirildi"
  M_NB_FAIL="   Otomatik ban konmadı: csf komutu başarısız oldu (eklenti günlüğünde ayrıntısı)."
  M_RNG_RETRY="ATLANDI aralık banı: %s izin denetimi doğrulanamadı; sonraki turda yeniden denenir"
  M_RNG_OLD="ATLANDI aralık banı: %s son karardan beri yeni tekil ban yok"
  M_MAILPFX_BODY="Aşağıdaki duyurulan aralıklarda birçok bloktan tekil ban birikti. Duyurulan aralık, sahibinin internete tek parça duyurduğu ağdır; bloktan (/24) geniş, ağdan (/16) dar olanlar bu seviyede ele alınır.\nAralık banlanmadı; elle bakılması önerilir (panelde: Duyurulan aralığı banla):"
  M_AVIOL="İzinli IP'den ihlal (Geçmiş'e yazıldı): %s → %s, son 24 saatte %s kez"
  M_POPEN="Açık servis (Geçmiş'e yazıldı): %s kısmi banından sonra açık kalan servislere %s IP ihlal etti"
  M_AVIOL_SUBJ="%s izinli IP'den ihlal"; M_AVIOL_BODY="lfd'nin ban eşiğine ulaşan ama banlanmayan ya da banı işlemeyen IP'ler (izinli, yoksayılan ya da sunucunun kendi adresi); IP başına günde bir kez:"
  M_AV_N="%s kez"; M_AV_SRC="izin kaydı: %s"; M_AV_LAST="son: %s (%s)"; M_WL_SVC="izinli servis %s (%s)"
  # günlüklerde denenenler (acct_text; panelde ac_*)
  M_ACCT_mail="denenen posta hesapları: %s"; M_ACCT_ssh="denenen SSH kullanıcıları: %s"; M_ACCT_ftp="denenen FTP hesapları: %s"
  M_ACCT_cp="denenen cPanel/WHM girişleri: %s"; M_ACCT_htp="denenen web şifresi kullanıcıları: %s"; M_ACCT_web="hedef: %s"; M_ACCT_N="hatalı giriş"; M_ACCT_NW="engellendi"; M_ACCT_MORE="ve %s tane daha"
  M_PERMB="Tekrar ban (PERMBLOCK): son %s içinde en az %s geçici ban aldı, kalıcıya alındı"; M_PB_SVC="önceki ban: %s"; M_SVCN_manual="elle ban"
  # servis adları panelle aynı (ag.js svc_*)
  M_SVCN_web="Web"; M_SVCN_ssh="SSH"; M_SVCN_ftp="FTP"; M_SVCN_cp="cPanel · WHM · Webmail"; M_SVCN_min="Gelen posta"; M_SVCN_mout="Giden posta"; M_SVCN_wout="Giden web"
  M_SVCN_smtp="Posta gönderme (SMTP)"; M_SVCN_mread="Posta okuma (IMAP/POP)"; M_SVCN_sync="E-posta istemcisi"; M_SVCN_dns="DNS"; M_SVCN_scan="port taraması"; M_SVCN_repeat="tekrar banlanan"; M_SVCN_other="diğer"; M_SVCN_norec="sebebi kayıtlı değil"
  M_AVK_b="ban işlemiyor"; M_AVK_i="lfd yoksaydı"; M_AVK_y="yoksayılıyor"; M_AVK_s="sunucu IP'si"
  M_POPEN_SUBJ="%s açık servis"; M_POPEN_BODY="Kısmi banın açık bıraktığı servislere eşik kadar ihlal geldi; ban değiştirilip onlar da kapatılabilir:"; M_POPEN_L="%s · açık servislere bandan sonra %s IP ihlal etti"
  M_UNDER="Ban altında ihlal (Geçmiş'e yazıldı): %s altında %s yeni IP"
  M_LFDNB_SUBJ="%s lfd ağ banı"; M_LFDNB_BODY="lfd, CSF'in LF_NETBLOCK ayarıyla aşağıdaki blokları kendisi kalıcı banladı (eklentinin kararı değil; Ayarlar → Ban kuralları'nda kapatılması önerilir):"
  M_LFDNB_L="%s -> %s"
  M_UNDER_SUBJ="%s ban altında ihlal"; M_UNDER_BODY="Bir ban ihlal edilen servisi kapatırken lfd'nin sonradan banladığı IP'ler (eşiklere sayılmaz); ban başına günde bir kez, yalnız yeni IP'ler:"
  M_UNDER_L="%s · %s tarihinden beri yürürlükte -> %s yeni IP"; M_UNDER_CSFR="   %s IP: banından önceki %s dk içinde CSF yeniden yüklendi (en son %s); yüklenirken güvenlik duvarı birkaç saniye açık kalır%s"
  M_UNDER_CSFR_CL="; kiralık liste kuralı yalnız yeni bağlantıyı keser, o arada açılan bağlantı sürer"
  M_UNDER_CDN="   %s IP: hedeflediği site CDN arkasında: %s; güvenlik duvarı ziyaretçiyi değil CDN'i görür, ban bu istekleri kesemez"
  M_CDN_OTHER="başka adres"
  M_UK_ban="aralık banı %s"; M_UK_temp="geçici aralık banı %s"; M_UK_part="kısmi ban %s"; M_UK_asn="sağlayıcı banı %s"; M_UK_cc="ülke banı %s"; M_UK_cl="kiralık liste %s"; M_UK_bk="blok listesi %s"
  M_DG_RV="Son 7 günün kontrol kayıtları: %s izinli IP'den ihlal kaydı · %s açık servis kaydı · %s ban altında ihlal kaydı"
  M_MAIL16_BODY="Aşağıdaki ağlarda (/16) birçok alt birimden tekil ban birikti. Ağ banlanmadı;\nelle bakılması önerilir:"
  M_MAIL16_SUBJ="%s şüpheli ağ"
  M_T24_DONE="Geçici blok adımı bitti. %s yeni geçici blok banı, %s kalıcıya alındı."
  M_WL_LOADED="İzin listesi yüklendi: %s IP / aralık, %s rignore alan adı"
  M_WL_SELF="sunucu IP'si"; M_FOREVER="süresiz"
  M_A_SELF="%s sunucunun kendi IP'sini (%s) içeriyor; banlanamaz"
  M_WL_SKIP="ATLANDI %s: izin listesiyle çakışıyor (%s)"
  M_WL_SKIPD="ATLANDI %s: izin listesinde (%s), bugün zaten bildirildi"
  M_WL_RETRY="ATLANDI %s: izin listesi (%s) DNS hatası nedeniyle doğrulanamadı, sonraki turda tekrar denenecek"
  M_WL_B="%s -> %s tekil ban, banlanmadı, izin listesinde: %s"
  M_WL_NOTE="   Not: içinde izin listesinde kayıt var (%s)"
  M_MAILWL_BODY="Aşağıdaki birimler (blok, aralık, ağ) ban eşiğine ulaştı ama CSF izin listeleriyle ya da sunucunun kendi adresiyle çakıştığı için banlanmadı.\nTekil banlar yerinde duruyor:"
  M_MAILWL_SUBJ="%s birim atlandı (izin listesi)"
  M_CC_NOLOOKUP="UYARI: csf.rignore tanımlı ama DNS sorgusu yapılamıyor (LOOKUP=0 ya da dig/host yok); ters DNS denetimi atlandı"
  M_LOOKUP_OFF="UYARI: DNS sorguları art arda başarısız oldu (%s), bu turda devre dışı bırakıldı"
  M_DNS_NAMEFAIL="DNS: %s cevapsız (%s); çözücü çalışıyor, sorun bu adın bölgesinde. Böyle adlar kayıtsız sayılır (lfd ile aynı), DNS arızası sayılmaz"
  M_OSRC_OFF="UYARI: %s sorguları art arda başarısız oldu (%s); bu turda sorulmuyor, sıradaki sahip kaynağı deneniyor; sahip ve ülke CSF verisinden, önbellekteki aralıklar korunuyor"
  M_OS_OK="çalışıyor"; M_OS_FAIL="hata: %s"; M_OS_NEVER="henüz sorulmadı"; M_OS_NONE="hiçbir sahip kaynağı açık değil"; M_OS_NODNS="dig / host yok ya da DNS sorguları kapandı"; M_OS_NOCURL="curl yok"; M_OS_LOCAL="Yerel ağ verisi"; M_OS_NONET="ağ verisi henüz indirilmedi ya da perl yok"
  M_CFG_IPADDR="boş ya da bir IPv4 / IPv6 adres"
  M_CLEANCNT="Sayaç temizliği yapıldı (%s günden eski kayıtlar silindi)"
  M_LOGTRIM="Günlükten %s günden eski satırlar silindi (%s satır)"
  M_MAIL_PERMFULL_SUBJ="kalıcı liste %%%s dolu"
  M_MAIL_PERMFULL_BODY="CSF'in kalıcı ban listesi (csf.deny) dolmak üzere. Dolunca CSF en eski banları kendisi siler; silinmez (do not delete) işareti olmayan blok banları da gidebilir. Eski banlar kaldırılmalı ya da DENY_IP_LIMIT yükseltilmeli."
  M_MAIL_TEMPFULL_SUBJ="geçici liste %%%s dolu"
  M_MAIL_TEMPFULL_BODY="CSF'in geçici ban listesi dolmak üzere. Sınır aşılınca lfd, sınırın üstündeki kadar en eski geçici banı süresi dolmadan kaldırır. Geçici banların süresi dolana kadar beklenmeli ya da DENY_TEMP_IP_LIMIT yükseltilmeli."
  M_MAIL_DETAIL="Detay için: tail -100 %s"
  M_SUBJ_PREFIX="CSF Auto-Group: "
  M_EXP_SUBJ="%s eski blok banı kaldırıldı"
  M_EXP_BODY="Aşağıdaki blok banları %s günden eski olduğu için kaldırıldı (Ayarlar → Ban kuralları → Eski banlar):"
  M_EXP_LINE="%s -> %s gün önce eklenmişti"
  M_EXP_LOG="ESKİ BLOK KALDIRILDI: %s (%s gün)"
  M_EXP_FAIL="HATA eski blok kaldırılamadı: %s"
  M_EXP_ACTIVE="Eski blok kaldırılmadı: %s hâlâ deneniyor, son deneme %s gün önce geldi"
  M_A_EXPIRED="%s eski blok banı kaldırıldı"
  M_A_EXPNONE="Kaldırılacak eski blok banı yok"
  M_DG_UPD="Yeni sürüm var: v%s → v%s. Eklentideki Güncelle düğmesiyle ya da update.sh ile kurulabilir."
  M_H_LFD="lfd çalışmıyor: yeni ban gelmez"
  M_H_CSF_OFF="CSF devre dışı (csf.disable)"
  M_H_CSF_TEST="CSF test modunda (TESTING = 1)"
  M_H_CSF_RULES="CSF kuralları yüklü değil"
  M_H_CSF_MISSING="CSF bulunamadı (kaldırılmış ya da kurulu değil): banlar uygulanmıyor"
  M_H_BODY="Güvenlik duvarında sorun var; CSF Auto-Group bu durumda işini yapamaz. Günde bir kez bildirilir:"
  M_H_LOG="SORUN: %s"
  M_H_CSF_UNKNOWN="iptables bulunamadı: CSF kuralları denetlenemiyor"
  # sağlık kaydı (1.16.18): arızanın konusu, metni ve düzeldi konusu (health_rec)
  M_HR_OK_BODY="%s (sorun %s sürdü)."
  M_HR_MAIL_SUBJ="E-posta bildirimleri gönderilemiyor"; M_HR_MAIL_BODY="Bildirim e-postaları %s süredir gönderilemiyor (son hata: %s). Bekleyen e-postalar 24 saate kadar yeniden denenir; denetlenecek: bildirim adresi ve sunucunun posta gönderimi."; M_HR_MAIL_OK="E-posta bildirimleri yeniden gönderilebiliyor"
  M_HR_SLACK_SUBJ="Slack bildirimleri gönderilemiyor"; M_HR_SLACK_BODY="Slack bildirimleri %s süredir gönderilemiyor (son hata: %s). Bekleyen mesajlar 24 saate kadar yeniden denenir; denetlenecek: WHM → Contact Manager'daki Slack adresi."; M_HR_SLACK_OK="Slack bildirimleri yeniden gönderilebiliyor"
  M_HR_STATE_SUBJ="Durum dizinine yazılamıyor"; M_HR_STATE_W="%s dizinine yazılamıyor"; M_HR_STATE_F="%s dizininde boş alan çok az (%s MB)"; M_HR_STATE_BODY="%s. Eklenti olay kaydını, sayaçları ve bildirim kuyruklarını tutamayabilir; denetlenecek: disk ve dizin izinleri."; M_HR_STATE_OK="Durum dizinine yeniden yazılabiliyor"
  M_HR_LOCK_SUBJ="Turlar art arda atlanıyor"; M_HR_LOCK_BODY="Tur kilidi tutulduğu için turlar art arda atlanıyor (%s). Kilidi tutan süreç: ps aux | grep csf_autogroup"; M_HR_LOCK_PID="süren tur: PID %s, %s önce başladı"; M_HR_LOCK_NOPID="tur işareti yok"; M_HR_LOCK_OK="Turlar yeniden çalışıyor"
  M_HR_CSF_SUBJ="CSF dosyası bulunamıyor"; M_HR_CSF_BODY="%s bulunamıyor; turlar çalışmıyor. Denetlenecek: CSF'in kurulu olup olmadığı ve dosyanın yeri."; M_HR_CSF_OK="CSF dosyaları yeniden bulunuyor"
  M_HR_DNS_SUBJ="DNS sorguları başarısız"; M_HR_DNS_BODY="DNS sorgularında art arda hata var (%s): sahip bilgisi ve izin listesindeki ad kayıtları doğrulanamıyor; izin denetimi doğrulanamadığı için %s ban ertelendi. Denetlenecek: sunucunun DNS çözücüsü (/etc/resolv.conf)."; M_HR_DNS_OK="DNS sorguları yeniden çalışıyor"
  M_HR_RULES_SUBJ="Kurallar uygulanamıyor"; M_HR_RULES_BODY="Şu kurallar güvenlik duvarına uygulanamıyor: %s. Sebep günlükteki araç satırlarında (%s); ipset ve iptables gerekir."; M_HR_R_guard="ban koruması (AG_GUARD)"; M_HR_R_cloud="kiralık liste kuralı (AG_CLOUD)"; M_HR_R_hits="blok sayacı (ag_hits)"; M_HR_RULES_OK="Kurallar yeniden uygulanabiliyor"
  M_DG_HR="Sorunlar: bu hafta %s sorun kaydı · şu an süren: %s"
  M_PANEL_GEN="Panel: %s → Eklentiler → CSF Auto-Group"
  M_DRY_ON="DENEME TURU — hiçbir şey değiştirilmeyecek, e-posta gönderilmeyecek"
  M_DRY_MAIL="[gönderilmeyecek e-posta] Kime: %s — Konu: %s"
  M_IGN16="ATLANDI şüpheli %s: %s susturuldu (%s tarihine kadar)"
  M_BUSY="Başka bir çalışma sürüyor, biraz sonra yeniden denenebilir"
  M_BAD_TARGET="Geçersiz hedef: %s"; M_BAD_DAYS="Geçersiz gün sayısı: %s (0–365; 0 = süresiz)"
  M_BAD_IP="Geçersiz IPv4 adresi: %s"; M_BAD_IP6="Geçersiz IPv6 adresi: %s"
  M_A_UNKNOWN="Bilinmeyen işlem: %s"
  M_A_LOG="ELLE (%s): %s"
  M_A_EXISTS="%s zaten kalıcı bir blok kapsamında"
  M_A_WL="%s izin listesiyle çakışıyor (%s). Yine de banlamak için ayrıca onay gerekiyor"
  M_A_BANNED="%s kalıcı banlandı (do not delete)"
  M_A_BANFAIL="%s eklenemedi: %s"
  M_A_COMMENT="csf_autogroup: elle /%s ban (%s) - do not delete"
  M_A1_COMMENT="csf_autogroup: elle tekil ban (%s) - do not delete"
  M_A1_TCOMMENT="csf_autogroup: elle geçici tekil ban (%s)"
  M_A1_BANNED="%s kalıcı banlandı"
  M_A1_TBANNED="%s geçici banlandı (%s)"
  M_A1_EXISTS="%s zaten banlı (önce mevcut ban kaldırılmalı)"
  M_A1_TSVC="geçici ban yalnız \"Her şey\" ile konabilir"
  M_AR_TCOMMENT="csf_autogroup: elle geçici /%s ban (%s)"
  M_AR_TBANNED="%s geçici banlandı (%s); içindeki banlar yerinde kaldı"
  M_AR_TEXISTS="%s zaten geçici banlı (önce mevcut ban kaldırılmalı)"
  M_A_TPROM="%s; geçici ban kalıcıya alındı"
  M_TT_NONE="%s için geçici kayıt yok"; M_TT_FAIL="%s süresi değiştirilemedi: %s"; M_TT_OK="%s: yeni süre %s (şimdiden)"
  M_AL_COMMENT="csf_autogroup: elle izin (%s)%s"
  M_AL_TCOMMENT="csf_autogroup: elle geçici izin (%s)%s"
  M_AL_DONE="%s için izin verildi (csf.allow)"
  M_AL_TDONE="%s için geçici izin verildi (%s)"
  M_AL_UNDENY="%s; CSF kalıcı tekil banını csf.deny'den kaldırdı"
  M_AL_EXISTS="%s zaten bütün portlara izinli: %s"
  M_AL_BADNOTE="not en çok 60 karakter olabilir ve # | \\ \" ' \` \$ ; < > içeremez"
  M_AL_FAIL="%s izne eklenemedi: %s"
  M_UA_DONE="%s izin listesinden çıkarıldı (csf.allow)"
  M_UA_TDONE="%s geçici izni kaldırıldı"
  M_UA_NONE="%s için csf.allow'da kendi satırı ya da geçici izin yok (Include edilen dosyadaki izin o dosyadan kaldırılır)"
  M_UA_FAIL="%s izinden çıkarılamadı: %s"
  M_DUR_D="%s gün"; M_DUR_DH="%s gün %s sa"; M_DUR_H="%s sa"; M_DUR_HM="%s sa %s dk"; M_DUR_M="%s dk"; M_DUR_S="%s sn"
  M_IN_COVER="Zaten kapsanıyor: %s"
  M_IN_SUM="İçinde: %s blok / aralık banı, %s tekil ban (%s do not delete), %s geçici ban, %s izlenen blok / aralık, %s başka aralık"
  M_IN_WL="İzin listesi çakışması: %s"
  M_L_PORT="Port sınırlı"; M_L_CC="Ülke"; M_L_ASN="Sağlayıcı"
  M_A_FORGOT="%s izlemeden çıkarıldı"; M_A_REWATCHED="%s izleme süresi yeniden başladı"
  M_A_NOREC="%s izlenmiyor"
  M_A_UNBANNED="%s banı kaldırıldı"
  M_A_RESTORED="%s · %s kayıt geri yüklendi"
  M_A_SGLOUT="%s · içindeki %s tekil ban da kaldırıldı"
  M_WLP="   İzinli, geçmeye devam eder: %s"; M_A_WLP="%s · içindeki izinli %s kayıt geçmeye devam eder"
  M_RESTORED_NOTE="%s kaldırılınca geri yüklendi"
  M_A_PCOMMENT="elle /%s kısmi ban (%s)"
  M_A_PBANNED="%s: kısmi ban · %s"
  M_A_PREMOVED="%s kısmi banı kaldırıldı"
  M_A_EXC="%s · seçilen servisler için %s izin satırı eklendi"
  M_A_NOSVC="En az bir servis seçilmeli"
  M_A_BADPORTS="Geçersiz port: %s (tek port ya da 30000-35000 gibi aralık, virgülle)"
  M_A_CHANGED="%s: ban değiştirildi"
  M_A_NODRY="Elle işlemler deneme turunda (--dry-run) yapılmaz"
  M_CFG_SVCX="ad|https://adres ya da ad|IP biçiminde, en çok 50 kayıt"
  M_CFG_CLX="ad|https://adres biçiminde (ad: küçük harf, rakam, tire; en çok 60 karakter), en çok 50 kayıt"
  M_CFG_SVCU="kaynak|https://adres biçiminde"
  M_SVC_FAIL_SUBJ="izinli servis listesi indirilemiyor (%s)"
  M_SVC_FAIL_BODY="Şu izinli servis listeleri bildirim süresinden uzun süredir indirilemiyor: %s. Eski listeler kullanılıyor; adres Sağlayıcılar → İzinli servisler'de listenin kutusundan düzeltilebilir."
  M_SVC_FAIL_OK="İzinli servis listeleri yeniden indirilebiliyor"
  # liste indirilemedi sebebi (durum dosyasının hata kodu → fe_text; panelde fe_* aynı metinler)
  M_FE_HTTP="sunucu HTTP %s döndü"; M_FE_TIMEOUT="%s sn içinde inmedi (süre aşımı)"; M_FE_PARTIAL="aktarım yarıda kesildi"
  M_FE_DNS="adres çözülemedi (DNS)"; M_FE_CONN="sunucuya bağlanılamadı"; M_FE_TLS="TLS / sertifika hatası (curl %s)"; M_FE_CURL="curl hatası %s"
  M_FE_BADJSON="gelen JSON yarım ya da bozuk"; M_FE_NOLINK="sayfada liste bağlantısı bulunamadı"
  M_FE_EMPTY="indi ama içinde kullanılabilir IPv4 aralığı yok"; M_FE_NOFLT="indi ama süzgeç hiçbir aralık seçmedi"
  M_FE_SHRINK="yalnız %s IP / aralık geldi, öncekinin (%s) yarısından az"; M_FE_TOOLTO="indirme aracı süresinde bitmedi"
  M_FE_OLD="sebebi kaydedilmemiş (eski sürüm; sonraki denemede yazılır)"
  M_FE_NOAPP="indirme aracı çalışamadı (curl, gzip, awk ya da sort eksik, ya da dizin açılamıyor)"; M_FE_BADGZ="sıkıştırılmış dosya yarım ya da bozuk"; M_FE_BADFMT="dosya beklenen biçimde değil ya da eksik"; M_FE_SHORT="dosya beklenenden kısa (%s kayıt)"
  M_OWN_SYNC="sahip önbelleği: %s bloğun sağlayıcı / ülke bilgisi CSF verisinden yeniden yazıldı"
  M_SVCX_BAD_SUBJ="birleşik servis dosyası Apache denetiminden geçmedi"
  M_SVCX_BAD_BODY="Yeni izinli servis listesi Apache'nin yapılandırma denetiminden geçmediği için yazılmadı; önceki dosya korunuyor (%s). Apache'nin hatası: %s"
  M_SVCX_RLF_SUBJ="web sunucusu yeniden yüklenemedi"
  M_SVCX_RLF_BODY="Birleşik servis dosyası değişti ama web sunucusu yeniden yüklenemedi (%s, çıkış %s): %s. ModSecurity dosyayı yalnız web sunucusu başlarken okuduğu için yeni liste o zamana kadar kullanılmaz."
  M_SVCX_OK="Birleşik servis dosyası yeniden sorunsuz yazılıyor"
  M_CFG_ASN="AS ile başlayan numaralar, virgülle (en çok 50)"
  M_CFG_PORTS="virgüllü portlar ya da aralıklar (30000:35000), en çok 50"
  M_CFG_CLM="ad=kip:servisler:portlar (kip svc, all ya da exc; svc'de servis ya da port; portlar virgüllü, aralık tireyle: 8080,30000-35000,443/udp, en çok 50), en çok 100 liste"
  M_ASN_APPLIED="Sağlayıcı banı uygulandı (eklentinin kuralı): %s"
  M_ASN_REMOVED="Sağlayıcı banı kaldırıldı: %s"
  M_ASN_NOIPSET="Sağlayıcı banı uygulanamıyor: sunucuda ipset yok (eklentinin kuralı adres kümesiyle çalışır). CSF'in ayarında duran sağlayıcı kodlarına dokunulmadı"
  M_ASN_NODATA="Sağlayıcı listeleri kurulamıyor: ağ verisinin duyurulan aralıkları sunucuda yok (Ayarlar → Kaynaklar ve yenileme → Ağ verisi: \"Duyurulan aralıklar\" seçili olmalı ve indirilmiş olmalı). Önceden kurulmuş listeler kullanılıyor, yeni sağlayıcının kuralı kurulamaz"
  M_ASN_TAKEN="CSF'in ayarındaki sağlayıcı kodları eklentinin listesine alındı: %s"
  M_ASN_MOVED="Sağlayıcı banı eklentinin kuralına taşındı; kodlar CSF'in ayarından (CC_DENY / CC_DENY_PORTS) silindi: %s"
  M_ASN_LISTFAIL="Sağlayıcı listeleri ağ verisinden üretilemedi (tools/asn-cidr.pl çıkış kodu %s; perl gerekir): önceki listeler kullanılıyor"
  M_ASN_SELF="Sağlayıcı banı uygulanmadı: %s bu sunucunun kendi sağlayıcısı"
  M_C24_CLOSED="%s.0/24 banlanmadı: %s tekil banın yalnız %s tanesi açık bir servise; ötekilerin servisi zaten kapalı (sağlayıcı banı, kiralık liste, ülke ya da kısmi ban)"
  M_ASN_NOSELF="Sağlayıcı banı uygulanmadı: %s — sunucunun kendi sağlayıcısı öğrenilemedi (DNS cevabı ve ağ verisi yok); kendi sağlayıcısını banlamamak için yeni sağlayıcı eklenmiyor"
  M_SVC_REMOVED="İzinli servisler devre dışı bırakıldı; csf.allow'daki Include satırı ve liste kaldırıldı"
  M_PAUSED="CSF Auto-Group duraklatıldı: yeni ban ve bildirim yok; sağlayıcı banı, kiralık listeler, blok sayacı ve ban koruması kaldırıldı (Ayarlar → Genel'den açılır)"
  M_CLOUD_REMOVED="Kiralık liste ve sağlayıcı kuralı kalmadı; kural, adres kümesi ve csfpost.sh satırı kaldırıldı"
  M_CLOUD_FAIL_SUBJ="kiralık liste indirilemiyor (%s)"
  M_CLOUD_FAIL_BODY="Şu kiralık listeler bildirim süresinden uzun süredir indirilemiyor: %s. Eski listeler kullanılıyor; adres Sağlayıcılar → Kiralık listeler'de listenin kutusundan düzeltilebilir."
  M_CLOUD_FAIL_OK="Kiralık listeler yeniden indirilebiliyor"
  M_NET_FAIL_SUBJ="Ağ verisi indirilemiyor (%s gündür)"
  M_NET_FAIL_BODY="Yerel sahip verisinin dosyaları %s gündür indirilemiyor: %s. Sahip sorgusu eldeki veriyle çalışıyor (veri hiç yoksa sıradaki sahip kaynağına sorulur); yeni duyurulan aralıklar ve tahsisler görünmeyebilir. Sunucunun ris.ripe.net ve ftp.ripe.net adreslerine erişebildiği denetlenmeli; sebep günlükteki net-data satırlarında."
  M_NET_FAIL_OK="Ağ verisi yeniden indirilebiliyor"
  M_NET_F_RIS="Duyurulan aralıklar"; M_NET_F_RIS6="Duyurulan aralıklar (IPv6)"; M_NET_F_NRO="Tahsis kayıtları"; M_NET_F_NAMES="AS adları"
  M_OWN_FAIL_SUBJ="sahip bilgisi yenilenemiyor (%s blok)"
  M_OWN_FAIL_BODY="%s bloğun sahip bilgisi (sağlayıcı, ülke, duyurulan aralık) yenileme süresi (%s gün) dolduğu hâlde bildirim süresinden uzun süredir yenilenemiyor; eski bilgi kullanılıyor. Sahip kaynaklarının durumu: %s (Ayarlar → Kaynaklar ve yenileme → Sahip sorgusu). Örnek bloklar: %s"
  M_OWN_FAIL_OK="Sahip bilgisi yeniden alınabiliyor"
  M_IMU_FAIL_SUBJ="Imunify360 listesi alınamıyor (%s gündür)"
  M_IMU_FAIL_BODY="Imunify360'ın listeleri (imunify360-agent ip-list) %s gündür alınamıyor; son alınan liste kullanılıyor. Imunify360 izin listesi ban kararlarında okunur: eski listeyle yeni izinli adresler görülmez. imunify360-agent'ın çalıştığı denetlenmeli (imunify360-agent ip-list local list --purpose white)."
  M_IMU_FAIL_OK="Imunify360 listesi yeniden alınabiliyor"
  M_BKL_FAIL_SUBJ="CSF blok listesi indirilemiyor: %s"
  M_BKL_FAIL_BODY="Şu etkin CSF blok listelerini lfd bildirim süresinden uzun süredir yenileyemiyor: %s. Listeleri lfd indirir (csf.blocklists'teki süre dolunca; indiremezse 5 dakikada bir yeniden dener). Eski liste koruma vermeye devam eder ama yeni adresleri içermez; dosyası yoksa ya da boşsa liste hiçbir adresi kesmiyor. Sebep lfd günlüğünde: grep blocklist /var/log/lfd.log"
  M_BKL_FAIL_OK="CSF blok listeleri yeniden indirilebiliyor"
  M_BKL_R_OLD="%s gün önce indirildi"; M_BKL_R_NONE="dosyası yok ya da boş"
  M_CDN_FAIL_SUBJ="CDN arkasındaki siteler taranamıyor (%s gündür)"
  M_CDN_FAIL_BODY="CDN arkasındaki sitelerin taraması (tools/cdn-sites.sh) %s gündür yapılamıyor: %s. Son tarama kullanılıyor: yeni ya da CDN'e taşınan sitenin istekleri Etkisini ölç'te ve ban altında ihlal kararında CDN'den gelen istek olarak ayrılamaz."
  M_CDN_FAIL_OK="CDN arkasındaki siteler yeniden taranabiliyor"; M_CDN_TO="tarama süresinde bitmedi"
  M_DG_CLOUD="Kiralık listeler: %s"
  M_RULE_SVC="kapalı: %s"; M_RULE_ALL="her şey kapalı"; M_RULE_EXC="her şey kapalı, açık: %s"; M_RULE_NONE="hiçbir şey kapatılmıyor"
  M_ORPHANS="Banı CSF ekranından kaldırılmış %s eski kayıt temizlendi (kurtarma kopyası / izin satırı)"
  M_LIM_GONE="Otomatik ban eklenti dışında kaldırıldı (CSF liste sınırı ya da elle), izlemeye alındı: %s"
  M_LIM_SUBJ="%s otomatik ban eklenti dışında kalktı"
  M_LIM_BODY="Bu blok ve aralık banları csf.deny'den eklenti dışında kalktı: CSF'in liste sınırı (DENY_IP_LIMIT = %s; işaretsiz en eski satırlar silinir) ya da elle kaldırma. Birimler izlemeye alındı; izleme süresinde Ban kurallarındaki koşullara yeniden ulaşırlarsa yeniden banlanırlar."
  M_A_TIME="Elle işlem süresi (%s): %s sn"
  M_PART_NOTE="   Not: bu ağda kısmi ban var (%s · %s); diğer portlardan gelenler sürebilir"
  M_SAME16="ATLANDI şüpheli %s: %s son bildirimden beri yeni IP yok"
  M_FIX_UDP="%s: kısmi ban/istisnaya eksik UDP 443 satırı eklendi (HTTP/3)"
  M_A_UNBANFAIL="%s kaldırılamadı: %s"
  M_A_NOTFOUND="%s ne csf.deny'de ne geçici listede birebir bulunamadı"
  M_A_TWO="%s için iki ban var (csf.deny'de kalıcı satır ve geçici liste); hiçbiri kaldırılmadı: hangisinin kalkacağı seçilmeli (--layer perm ya da temp)"
  M_A_IGNORED="%s %s tarihine kadar susturuldu"; M_A_IGNORED_F="%s elle kaldırılana kadar susturuldu"
  M_A_UNIGNORED="%s için susturma bitti"
  M_A_NOTIGN="%s susturulanlar listesinde değil"
  M_S_TITLE="CSF Auto-Group %s — durum"
  M_S_LAST="Son tur"; M_S_NEVER="henüz yok"; M_S_RUNNING="şu an çalışıyor"
  M_S_USAGE="Doluluk"; M_S_PERM="kalıcı"; M_S_TEMP="geçici"
  M_S_REVIEW="Kontrol edilecekler (%s gün)"; M_S_PENDING="İzlenenler"
  M_S_GROUPS="Aktif banlar"; M_S_IGNORED="Susturulanlar"; M_S_RECENT="Son işlemler"
  M_S_NONE="yok"; M_S_DAYSLEFT="%s gün kaldı"; M_S_TTL="geçici ban · %s kaldı"
  M_L_HOST="Hostname"; M_L_FWD="ad bu IP'ye geri çözülüyor (doğrulandı)"; M_L_NOFWD="ad bu IP'ye geri çözülmüyor (doğrulanamadı)"
  M_L_OWNER="Sahip"; M_L_PREFIX="Duyurulan aralık"; M_L_REG="Kayıt kurumu"; M_L_DENY="csf.deny"
  M_L_TEMP="Geçici liste"; M_L_WL="İzin listesi"; M_L_CLOUD="Kiralık liste"; M_L_BKL="Blok listesi"; M_AB_LINE="puan %s/100 · %s · son rapor %s · %s"; M_AB_REP="%s rapor (%s kişi%s)"; M_AB_WIN=", son %s günde"; M_AB_NONE="rapor yok"; M_AB_NONE_W="son %s günde rapor yok"; M_AB_LIM="bugünkü sorgu sınırı doldu (%s/%s)"; M_AB_ERR="sorgulanamadı (HTTP %s): %s"; M_AB_BAD="AbuseIPDB anahtarı yalnız harf ve rakam olmalı (20–200 karakter)"; M_L_PENDING="İzleniyor"; M_L_IGN="Susturuldu"; M_L_ACCT="Denemeler"
  M_BKL_BAD="Liste adı ya da işlem geçersiz (beklenen: AD on|off)"; M_BKL_NONE="%s listesi csf.blocklists dosyasında yok"; M_BKL_NOTMINE="%s listesini eklenti etkinleştirmedi; elle etkinleştirilen listeyi eklenti devre dışı bırakmaz (csf.blocklists dosyasından kaldırılır)"; M_BKL_ON="%s blok listesi etkinleştirildi; csf ve lfd yeniden başladı, lfd listeyi indiriyor"; M_BKL_OFF="%s blok listesi devre dışı bırakıldı; csf ve lfd yeniden başladı"
  M_NB_BAD="İşlem geçersiz (beklenen: on ya da off; csf.conf'ta LF_NETBLOCK satırı olmalı)"; M_NB_NOTMINE="lfd'nin ağ banını (LF_NETBLOCK) eklenti kapatmadı; eklenti yalnız kendi kapattığını geri açar"
  M_NB_OFF="lfd'nin ağ banı (LF_NETBLOCK) devre dışı bırakıldı; lfd yeniden başladı"; M_NB_ON="lfd'nin ağ banı (LF_NETBLOCK) yeniden etkinleştirildi; lfd yeniden başladı"
  M_SVCX_WROTE="Birleşik servis dosyası yazıldı: %s IP / aralık (%s)"; M_SVCX_SHRINK="Birleşik servis dosyası yazılmadı: yeni liste %s IP / aralık, öncekinin (%s) yarısından az (%s)"; M_SVCX_FAIL="Birleşik servis dosyası yazılamadı (%s)"; M_SVCX_RELOAD="Web sunucusu yeniden yüklendi: %s"; M_SVCX_RELOADF="Web sunucusu yeniden yüklenemedi: %s (çıkış %s): %s"; M_SVCX_BAD="Birleşik servis dosyası yazılmadı: Apache yeni listeyi (%s adres) ModSecurity kuralında kabul etmedi, önceki dosya korunuyor (%s): %s"
  M_H_NOREASON="geçici ban (günlükte sebep yok)"
  M_CFG_BAD="Geçersiz değer: %s = %s (%s olmalı)"
  M_CFG_RANGE="%s–%s arası bir tam sayı"
  M_CFG_EMAIL="geçerli bir e-posta adresi"
  M_CFG_ONEOF="şunlardan biri: %s"
  M_CFG_UNKNOWN="Bu ayar buradan değiştirilemez: %s"
  M_CFG_RULE="do not delete eşiği (%s), /24 ban eşiğinden (%s) küçük olamaz"
  M_CFG_X_GE="%s en az %s olmalı (%s)."
  M_CFG_X_GT="%s, %s değerinden büyük olmalı (%s)."
  M_CFG_X_LE="%s en çok %s olabilir (%s)."
  M_CFG_X_DUR="%s (%s), izleme süresinden (%s = %s) kısa olmalı."
  M_CFG_XR_all="Küçük olursa türü fark etmeden yolu hep önce davranır, öteki yolun kuralı bu birimlerde hiç işlemez."
  M_CFG_XR_slow="Küçük olursa dağınık yol hep önce davranır, aynı anda yolunun kuralı hiç işlemez."
  M_CFG_XR_rep="İkinci ban ancak birincisi bitince gelir; izleme süresi dolmuşsa kalıcıya alma hiç işlemez."
  M_CFG_XR_sub1="Tek alt birimle otomatik ban, tek bloğa sığan ihlallerde bütün birimi banlar."
  M_CFG_XR_subw="Bu genişlikteki birimde daha fazla alt birim yok; kural hiç tutmaz."
  M_CFG_XR_evwin="Yeni tekil denetimi olay kaydına bakar; kayıt dönemden kısa tutulursa aynı eski tekiller birimi yeniden banlatır."
  M_CFG_SAVED="Ayarlar kaydedildi (%s değişiklik)"
  M_CFG_NOCHANGE="Değişiklik yok"
  M_CFG_LOG="AYAR (%s): %s: %s → %s"
  M_CFG_WFAIL="config.env yazılamadı"
  M_CFG_CRONFAIL="crontab güncellenemedi"
  M_DRY_OVR="Denenen ayarlar (kaydedilmedi): %s"
  M_DRY_NOSET="--set yalnızca --dry-run ile kullanılabilir"
  M_TM_SUBJ="CSF Auto-Group deneme e-postası"
  M_TM_BODY="Bu bir deneme e-postasıdır. %s sunucusundaki CSF Auto-Group bildirimleri bu adrese gelecek.\nBu denemeyi WHM'de %s kullanıcısı gönderdi."
  M_TM_SENT="Deneme e-postası %s adresine gönderildi (sendmail kabul etti)"
  M_TM_FAIL="sendmail hata verdi: %s"
  M_DG_SUBJ="CSF Auto-Group haftalık özet (%s)"
  M_DG_HEAD="Son 7 gün: %s – %s"
  M_DG_COUNTS="%s blok / aralık banı · %s geçici blok / aralık banı · %s kalıcıya alındı · %s şüpheli birim · %s atlandı (izin listesi) · %s elle işlem · %s ayar değişikliği"
  M_DG_USAGE="Kalıcı liste: %s / %s satır (%%%s) · 7 gün önce: %s"
  M_DG_TUSAGE="Geçici liste: %s / %s satır"
  M_DG_NEW="Yeni blok ve aralık banları:"
  M_DG_TOP="En çok engellenen sağlayıcılar (ASN; blok banları ve tekil banlara göre):"
  M_DG_TOPL="   %-9s %-44s %s"
  M_DG_PG="%s blok"; M_DG_PB="+%s blok CSF Auto-Group dışından"; M_DG_PT="%s tekil ban"
  M_DG_EXP="14 gün içinde izlemesi bitecek bloklar ve aralıklar (o zamana kadar Ban kurallarındaki tekrar koşuluna ulaşırlarsa kalıcı olurlar):"
  M_DG_EXPL="   %-18s %s gün"
  M_DG_RUNS="Tur sağlığı: son 7 günde %s tur çalıştı (%s çalıştığı için beklenen ~%s)"
  M_DG_RUNS0="Tur sağlığı: son 7 günde %s tur çalıştı"; M_IV="%s arayla"
  M_DG_IM="En çok engellenen sağlayıcılar · Imunify360 (sunucunun kendi kara listesi, %s IP):"
  M_DG_IML="   %-9s %-44s %s IP%s"
  M_DG_NONE="   yok"
  M_DG_SENT="Haftalık özet gönderildi: %s"
  M_IC_NOSLACK="WHM'de Slack adresi tanımlı değil"; M_IC_FAIL="Slack bildirimi gönderilemedi: %s"; M_IC_SENT="Slack bildirimi gönderildi"
  M_IC_FW="Güvenlik duvarında sorun: %s"; M_IC_FW_OK="Güvenlik duvarı sorunu düzeldi"
  M_IC_PERM="Kalıcı liste %%%s dolu"; M_IC_PERM_OK="Kalıcı liste doluluğu eşiğin (%%%s) altına indi"
  M_IC_TEMP="Geçici liste %%%s dolu"; M_IC_TEMP_OK="Geçici liste doluluğu eşiğin (%%%s) altına indi"
  M_IC_TEST_S="Deneme bildirimi"; M_IC_TEST_B="Bu bir deneme bildirimidir. %s sunucusundaki CSF Auto-Group bildirimleri WHM'de tanımlı Slack kanalına bu şekilde gelecek.\nBu denemeyi WHM'de %s kullanıcısı gönderdi."
  M_H_IP="IP"; M_H_HOST="Hostname"; M_H_WHY="Sebep"; M_H_MORE="ve %s IP daha"
  M_H_PANEL="Paneli aç"; M_H_PANELP="WHM → Eklentiler → CSF Auto-Group"
  M_H_PERM="Kalıcı liste"; M_H_TEMP="Geçici liste"; M_H_LINES="%s / %s satır · %%%s"; M_H_AGO="7 gün önce %s"
  M_H_WEEK="Haftalık özet"; M_H_NONE="Bu hafta yok."
  M_H_CNT="blok / aralık banı|geçici blok / aralık banı|kalıcıya alındı|şüpheli birim|atlandı|elle işlem|ayar değişikliği"
  M_H_NEWT="Yeni blok ve aralık banları"; M_H_BLOCK="Blok / aralık"; M_H_OWNER="Sahip"; M_H_STATE="Durum"
  M_H_K_add24="kalıcı"; M_H_K_promote="tekrar gelen"; M_H_K_manual_ban="elle"; M_H_K_lfd_netblock="lfd ağ banı"
  M_H_TOPT="En çok engellenen sağlayıcılar"; M_H_TOPS="csf.deny'deki blok banlarına ve tekil banlara göre · banlı sağlayıcılar hariç"
  M_H_PBT="Banlı sağlayıcılar"; M_H_PBS="Bu sağlayıcılar CSF'te banlı; sıralamalarda gösterilmez"; M_H_PBK="Kural"; M_H_PBR="Aralık"
  M_H_PBNL="CSF henüz yüklemedi"
  M_H_SVC="İzinli servisler: csf.allow'da %s IP / aralık · son indirme %s"; M_H_SVCF="bildirim süresinden uzun süredir indirilemiyor: %s"
  M_DG_PBH="Banlı sağlayıcılar (sıralamalarda gösterilmez):"; M_DG_PBL="   %-9s %-44s %s"
  M_H_PROV="Sağlayıcı"; M_H_BLK="Blok"; M_H_SGL="Tekil"; M_H_OTH="CSF Auto-Group dışı"; M_H_OTHV="+%s blok"
  M_H_IMT="En çok engellenen sağlayıcılar · Imunify360"; M_H_IMS="Sunucunun kendi kara listesi · %s IP"; M_H_IPS="IP"; M_H_RSN="Sebep"
  M_H_EXPT="İzlemesi bitecek bloklar ve aralıklar"; M_H_EXPS="14 gün içinde; o zamana kadar Ban kurallarındaki tekrar koşuluna ulaşırlarsa kalıcı olurlar"; M_H_DAYS="%s gün"; M_H_NONE_S="Yok"
  M_H_RUNS="Tur sağlığı"; M_H_RUNSS="son 7 gün"; M_H_RUNSV="%s tur · beklenen ~%s"
  M_H_GLOSS="tekil = tek IP banı · blok = /24 · aralık = duyurulan aralık, ağ (/16) ya da geniş ağ · do not delete = CSF liste dolsa da silmez"
  M_SQ_SUBJ="%s tur bildirimi (son %s dk)"; M_SQ_DROP="Slack mesajı 24 saattir gönderilemedi, bırakıldı: %s"
  M_H_TMT="Deneme e-postası"; M_H_TMS="E-posta ayarları çalışıyor"; M_H_RSUM="%s IP · %s"
else
  M_START="--- Started ---"
  M_END_T="--- Done (%s s total) ---"
  M_CFG_ROTFAIL="WARNING: could not write the logrotate config (/etc/logrotate.d)"
  M_QUIET="Run: no changes · permanent %s/%s · temp %s/%s · %s s"
  M_STEP_OWN="Owner lookups: %s blocks, %s s"
  M_STEP_IM="Imunify list refreshed: %s IPs, %s s"
  M_STEP_IMFRESH="Imunify list is current (fetched %s ago, refreshed every %s)"
  M_STEP_IMFAIL="Could not fetch the Imunify list (%s s); keeping the previous one"
  M_STEP_IMOWN="Owner lookups for Imunify IPs: %s blocks, %s s"
  M_ERR_NOFILE="ERROR: %s not found, exiting."
  M_LOCKED="SKIPPED: previous run still in progress"
  M_PERM_USAGE="Permanent list: %s / %s lines (%s%%)"
  M_PERM_WARN="WARNING: the permanent list is over %s%% full!"
  M_PERM_FULL="Permanent list: %s / %s lines (%s%%) — almost full"
  M_TEMP_USAGE="Temp list: %s / %s lines (%s%%)"
  M_TEMP_WARN="WARNING: the temp list is over %s%% full!"
  M_TEMP_FULL="Temp list: %s / %s lines (%s%%) — almost full"
  M_NOLIMIT="SKIPPED: %s limit missing/zero, usage check skipped"
  M_TMIN_LEFT="%s left"; M_TMIN_GONE="expired, lfd is removing it"
  M_MAILQ_FAIL="Email could not be sent (%s); queued, the next runs retry for up to 24 hours"; M_MAILQ_SENT="Queued email sent: %s"; M_MAILQ_DROP="Email could not be sent for 24 hours, dropped: %s"
  M_24_DONE="Block pass done. %s new block ban(s)."
  M_OWNER="   Owner: %s"
  M_OWN_N="%s IPs"
  M_OWN_MIX="at least %s providers (%s)"
  M_WARN16="SUSPICIOUS NETWORK: %s.0.0/16 - %s - review manually"
  M_WARN16_B="%s.0.0/16 -> %s"
  M_SKIP16="SKIPPED suspicious %s: %s already reported today"
  M_16_DONE="Upper-level pass done. Reports: %s range, %s network, %s wide network; automatic bans: %s."
  M_LV_PFX="range"
  M_LV_NET="network"
  M_LV_WID="wide network"
  M_LV_BLK="block"
  M_CNT_PERM="%s permanent single bans"
  M_CNT_SAME="%s temp single bans (at the same time)"
  M_CNT_SLOW="%s different IPs temp-banned within %s (not at the same time)"
  M_CNT_ALL="%s single bans (%s permanent, %s temp)"
  M_CNT_SUB_PFX=" across %s distinct blocks"
  M_CNT_SUB_N16=" across %s distinct sub-units (announced range or block)"
  M_CNT_SUB_WID=" across %s distinct networks (/16)"
  M_RNG_C="Auto-grouped /%s: %s -> permanent ban"
  M_RNG_TC="Auto-grouped temp /%s: %s (%s)"
  M_RNG_PC="Auto-grouped from temp /%s: %s, temp ban no. %s while watched -> permanent ban%s"
  M_RNG_OK="AUTOMATIC PERMANENT BAN (%s): %s (%s)"
  M_RNG_TOK="AUTOMATIC TEMP BAN (%s): %s (%s) [%s]"
  M_RNG_POK="MADE PERMANENT (%s): %s (%s; %s times while watched)%s"
  M_RNG_B="%s (%s) -> %s: permanent ban"
  M_RNG_TB="%s (%s) -> %s: temp ban: %s; watched for %s days"
  M_RNG_PB="%s (%s) -> %s, %s times while watched: made permanent%s"
  M_MAILRNG_SUBJ="%s block / range bans"
  M_MAILRNG_BODY="The following units (block, announced range, network or wide network; the kind is on each line) were banned permanently by the Ban rules settings; the single bans inside them stay:"
  M_MAILRNGT_SUBJ="%s temp block / range bans"
  M_MAILRNGT_BODY="The following units (block, announced range, network or wide network; the kind is on each line) were temp-banned by the Ban rules settings and are now watched; the single bans inside them stay:"
  M_MAILRNGP_SUBJ="%s unit(s) made permanent"
  M_MAILRNGP_BODY="The following units (block, announced range, network or wide network; the kind is on each line) were being watched and reached the repeat count of the Ban rules, so they are now permanently banned:"
  M_WARNWID="SUSPICIOUS WIDE NETWORK: %s - %s - review manually"
  M_MAILWID_SUBJ="%s suspicious wide network(s)"
  M_MAILWID_BODY="Single bans have piled up across several networks of the following wide networks (their size is chosen in Ban rules). The wide network was not banned; manual review recommended:"
  M_WARNPFX="SUSPICIOUS RANGE: %s - %s - review manually"
  M_WARNB24="SUSPICIOUS BLOCK: %s - %s - review manually"
  M_WARNB24_B="%s -> %s"
  M_MAILB24W_SUBJ="%s suspicious block(s)"
  M_MAILB24W_BODY="In the following blocks (/24) the single-ban threshold was reached. Because that path is set to \"Report\" under Ban rules (or the ban could not be placed), the block was not banned; a manual review is recommended:"
  M_WARNPFX_B="%s -> %s"
  M_MAILPFX_SUBJ="%s suspicious range(s)"
  M_RNG_FAIL="ERROR: %s could not be banned (csf); reported instead"
  M_NB_FAIL="   No automatic ban: the csf command failed (details in the plugin log)."
  M_RNG_RETRY="SKIPPED range ban: the allow check for %s could not be verified; tried again next run"
  M_RNG_OLD="SKIPPED range ban: %s has no new single ban since its last decision"
  M_MAILPFX_BODY="Single bans have piled up across several blocks of the following announced ranges. An announced range is a network its owner announces on the internet as one piece; those wider than a block (/24) and narrower than a network (/16) are handled at this level.\nThe range was not banned; manual review recommended (in the panel: Ban announced range):"
  M_AVIOL="Violation from allowed IP (recorded in History): %s → %s, %s times in the last 24 hours"
  M_POPEN="Open service (recorded in History): after the partial ban on %s, %s IPs hit the services it leaves open"
  M_AVIOL_SUBJ="%s violations from allowed IPs"; M_AVIOL_BODY="IPs that reached lfd's ban threshold but were not banned or whose ban does not work (allowed, ignored or the server's own address); once per IP per day:"
  M_AV_N="%s times"; M_AV_SRC="allow entry: %s"; M_AV_LAST="last: %s (%s)"; M_WL_SVC="the allowed service %s (%s)"
  M_ACCT_mail="mail accounts tried: %s"; M_ACCT_ssh="SSH users tried: %s"; M_ACCT_ftp="FTP accounts tried: %s"
  M_ACCT_cp="cPanel/WHM logins tried: %s"; M_ACCT_htp="web password users tried: %s"; M_ACCT_web="targets: %s"; M_ACCT_N="failed"; M_ACCT_NW="blocked"; M_ACCT_MORE="and %s more"
  M_PERMB="Repeat ban (PERMBLOCK): in the last %s, at least %s temp bans, made permanent"; M_PB_SVC="earlier ban: %s"; M_SVCN_manual="manual ban"
  M_SVCN_web="Web"; M_SVCN_ssh="SSH"; M_SVCN_ftp="FTP"; M_SVCN_cp="cPanel · WHM · Webmail"; M_SVCN_min="Incoming mail"; M_SVCN_mout="Outgoing mail"; M_SVCN_wout="Outgoing web"
  M_SVCN_smtp="Mail sending (SMTP)"; M_SVCN_mread="Mail reading (IMAP/POP)"; M_SVCN_sync="Mail client"; M_SVCN_dns="DNS"; M_SVCN_scan="port scan"; M_SVCN_repeat="banned repeatedly"; M_SVCN_other="other"; M_SVCN_norec="reason not recorded"
  M_AVK_b="ban not working"; M_AVK_i="ignored by lfd"; M_AVK_y="ignored"; M_AVK_s="server IP"
  M_POPEN_SUBJ="%s open services"; M_POPEN_BODY="The services a partial ban leaves open took violations up to the threshold; change the ban to close them too:"; M_POPEN_L="%s · %s IPs hit the open services since the ban"
  M_UNDER="Violation under a ban (recorded in History): under %s, %s new IPs"
  M_LFDNB_SUBJ="%s lfd network ban(s)"; M_LFDNB_BODY="lfd banned the following blocks permanently on its own through CSF's LF_NETBLOCK setting (not the plugin's decision; turning it off under Settings → Ban rules is recommended):"
  M_LFDNB_L="%s -> %s"
  M_UNDER_SUBJ="%s violations under a ban"; M_UNDER_BODY="IPs lfd banned later although a ban already closed the service they hit (not counted towards thresholds); once per ban per day, new IPs only:"
  M_UNDER_L="%s · in force since %s -> %s new IPs"; M_UNDER_CSFR="   %s IPs: CSF was reloaded in the %s min before their ban (last at %s); the firewall is open for a few seconds while it reloads%s"
  M_UNDER_CSFR_CL="; the rented-server rule cuts new connections only, so a connection opened meanwhile stays up"
  M_UNDER_CDN="   %s IPs: the site they hit is behind a CDN: %s; the firewall sees the CDN, not the visitor, so the ban cannot cut these requests"
  M_CDN_OTHER="another address"
  M_UK_ban="range ban %s"; M_UK_temp="temporary range ban %s"; M_UK_part="partial ban %s"; M_UK_asn="provider ban %s"; M_UK_cc="country ban %s"; M_UK_cl="rented-server list %s"; M_UK_bk="blocklist %s"
  M_DG_RV="Review records of the last 7 days: %s allowed-IP violation records · %s open-service records · %s violation-under-a-ban records"
  M_MAIL16_BODY="Single bans have piled up across several sub-units of the following networks (/16). The network was not banned;\nmanual review recommended:"
  M_MAIL16_SUBJ="%s suspicious network(s)"
  M_T24_DONE="Temp block pass done. %s new temp block ban(s), %s made permanent."
  M_WL_LOADED="Allow list loaded: %s IPs / ranges, %s rignore domains"
  M_WL_SELF="server IP"; M_FOREVER="indefinitely"
  M_A_SELF="%s contains this server's own IP (%s); it can't be banned"
  M_WL_SKIP="SKIPPED %s: overlaps a allow list entry (%s)"
  M_WL_SKIPD="SKIPPED %s: allowed (%s), already reported today"
  M_WL_RETRY="SKIPPED %s: allow list (%s) could not be verified (DNS failure), will retry next run"
  M_WL_B="%s -> %s single bans, not banned, allowed: %s"
  M_WL_NOTE="   Note: contains a allow list entry (%s)"
  M_MAILWL_BODY="The following units (block, range, network) reached the ban threshold but were NOT banned because they overlap a CSF allow list or this server's own address.\nThe single bans stay in place:"
  M_MAILWL_SUBJ="%s unit(s) skipped (allow list)"
  M_CC_NOLOOKUP="WARNING: csf.rignore is set but DNS lookups are unavailable (LOOKUP=0 or no dig/host); the reverse DNS check was skipped"
  M_LOOKUP_OFF="WARNING: DNS lookups failed repeatedly (%s), disabled for this run"
  M_DNS_NAMEFAIL="DNS: no answer for %s (%s); the resolver works, the fault is in that name's zone. Such names count as having no record (as lfd does), not as a DNS failure"
  M_OSRC_OFF="WARNING: %s lookups failed repeatedly (%s); not asked this run, the next owner source is tried; provider and country come from CSF data, cached ranges are kept"
  M_OS_OK="working"; M_OS_FAIL="error: %s"; M_OS_NEVER="not asked yet"; M_OS_NONE="no owner source is enabled"; M_OS_NODNS="no dig / host, or DNS lookups were turned off"; M_OS_NOCURL="no curl"; M_OS_LOCAL="Local network data"; M_OS_NONET="the network data has not been downloaded yet, or perl is missing"
  M_CFG_IPADDR="empty or one IPv4 / IPv6 address"
  M_CLEANCNT="Counter cleaned (records older than %s days removed)"
  M_LOGTRIM="Log lines older than %s days removed (%s lines)"
  M_MAIL_PERMFULL_SUBJ="permanent list %s%% full"
  M_MAIL_PERMFULL_BODY="CSF's permanent ban list (csf.deny) is almost full. When it is full, CSF removes the oldest bans itself; block bans without do not delete can go too. Remove old bans or raise DENY_IP_LIMIT."
  M_MAIL_TEMPFULL_SUBJ="temp list %s%% full"
  M_MAIL_TEMPFULL_BODY="CSF's temp ban list is almost full. Once it goes over the limit, lfd removes as many of the oldest temp bans as are over it, before they expire. Wait for temp bans to expire or raise DENY_TEMP_IP_LIMIT."
  M_MAIL_DETAIL="Details: tail -100 %s"
  M_SUBJ_PREFIX="CSF Auto-Group: "
  M_EXP_SUBJ="%s old block ban(s) removed"
  M_EXP_BODY="The following block bans were removed because they are older than %s days (Settings → Ban rules → Old bans):"
  M_EXP_LINE="%s -> added %s days ago"
  M_EXP_LOG="OLD BLOCK REMOVED: %s (%s days)"
  M_EXP_FAIL="ERROR could not remove old block: %s"
  M_EXP_ACTIVE="Old block kept: %s is still being tried (last attempt %s days ago)"
  M_A_EXPIRED="%s old block ban(s) removed"
  M_A_EXPNONE="No old block bans to remove"
  M_DG_UPD="A new version is available: v%s → v%s. Install it with the Update button in the plugin or update.sh."
  M_H_LFD="lfd is not running: no new bans will arrive"
  M_H_CSF_OFF="CSF is disabled (csf.disable)"
  M_H_CSF_TEST="CSF is in testing mode (TESTING = 1)"
  M_H_CSF_RULES="CSF rules are not loaded"
  M_H_CSF_MISSING="CSF not found (removed or not installed): no bans are applied"
  M_H_BODY="There is a problem with the firewall; CSF Auto-Group can't do its job like this. Reported once a day:"
  M_H_LOG="PROBLEM: %s"
  M_H_CSF_UNKNOWN="iptables not found: CSF rules cannot be checked"
  M_HR_OK_BODY="%s (the problem lasted %s)."
  M_HR_MAIL_SUBJ="Email notifications cannot be sent"; M_HR_MAIL_BODY="Notification emails have not been sent for %s (last error: %s). Queued emails are retried for up to 24 hours; check the notification address and the server's mail delivery."; M_HR_MAIL_OK="Email notifications are sent again"
  M_HR_SLACK_SUBJ="Slack notifications cannot be sent"; M_HR_SLACK_BODY="Slack notifications have not been sent for %s (last error: %s). Queued messages are retried for up to 24 hours; check the Slack address in WHM → Contact Manager."; M_HR_SLACK_OK="Slack notifications are sent again"
  M_HR_STATE_SUBJ="State directory not writable"; M_HR_STATE_W="%s cannot be written"; M_HR_STATE_F="%s has very little free space (%s MB)"; M_HR_STATE_BODY="%s. The plugin may not be able to keep its event log, counters and notification queues; check the disk and the directory permissions."; M_HR_STATE_OK="The state directory can be written again"
  M_HR_LOCK_SUBJ="Runs are skipped one after another"; M_HR_LOCK_BODY="Runs are skipped one after another because the run lock is held (%s). Check the process holding it: ps aux | grep csf_autogroup"; M_HR_LOCK_PID="current run: PID %s, started %s ago"; M_HR_LOCK_NOPID="no run marker"; M_HR_LOCK_OK="Runs work again"
  M_HR_CSF_SUBJ="A CSF file is missing"; M_HR_CSF_BODY="%s is missing; runs do not work. Check that CSF is installed and where the file is."; M_HR_CSF_OK="The CSF files are found again"
  M_HR_DNS_SUBJ="DNS lookups failing"; M_HR_DNS_BODY="DNS lookups keep failing (%s): owner data and the host names in the allow list cannot be verified; %s bans were postponed because the allow check could not be verified. Check the server's DNS resolver (/etc/resolv.conf)."; M_HR_DNS_OK="DNS lookups work again"
  M_HR_RULES_SUBJ="Rules cannot be applied"; M_HR_RULES_BODY="These rules cannot be applied to the firewall: %s. The reason is in the tool lines of the log (%s); ipset and iptables are needed."; M_HR_R_guard="ban guard (AG_GUARD)"; M_HR_R_cloud="rented-server list rule (AG_CLOUD)"; M_HR_R_hits="block counter (ag_hits)"; M_HR_RULES_OK="Rules are applied again"
  M_DG_HR="Problems: %s problem records this week · ongoing now: %s"
  M_PANEL_GEN="Panel: %s → Plugins → CSF Auto-Group"
  M_DRY_ON="DRY RUN — nothing will be changed, no email will be sent"
  M_DRY_MAIL="[email not sent] To: %s — Subject: %s"
  M_IGN16="SKIPPED suspicious %s: %s is muted (until %s)"
  M_BUSY="Another run is in progress, try again in a moment"
  M_BAD_TARGET="Invalid target: %s"; M_BAD_DAYS="Invalid number of days: %s (0–365; 0 = no end)"
  M_BAD_IP="Invalid IPv4 address: %s"; M_BAD_IP6="Invalid IPv6 address: %s"
  M_A_UNKNOWN="Unknown action: %s"
  M_A_LOG="MANUAL (%s): %s"
  M_A_EXISTS="%s is already covered by a permanent block"
  M_A_WL="%s overlaps a allow list entry (%s). Banning it anyway needs an extra confirmation"
  M_A_BANNED="%s permanently banned (do not delete)"
  M_A_BANFAIL="%s could not be added: %s"
  M_A_COMMENT="csf_autogroup: manual /%s ban (%s) - do not delete"
  M_A1_COMMENT="csf_autogroup: manual single ban (%s) - do not delete"
  M_A1_TCOMMENT="csf_autogroup: manual temporary single ban (%s)"
  M_A1_BANNED="%s permanently banned"
  M_A1_TBANNED="%s temporarily banned (%s)"
  M_A1_EXISTS="%s is already banned (remove the current ban first)"
  M_A1_TSVC="a temporary ban can only block \"Everything\""
  M_AR_TCOMMENT="csf_autogroup: manual temporary /%s ban (%s)"
  M_AR_TBANNED="%s temporarily banned (%s); the bans inside were left in place"
  M_AR_TEXISTS="%s already has a temporary ban (remove it first)"
  M_A_TPROM="%s; the temporary ban was made permanent"
  M_TT_NONE="%s has no temporary entry"; M_TT_FAIL="could not change the duration of %s: %s"; M_TT_OK="%s: new duration %s (from now)"
  M_AL_COMMENT="csf_autogroup: manual allow (%s)%s"
  M_AL_TCOMMENT="csf_autogroup: manual temporary allow (%s)%s"
  M_AL_DONE="%s allowed (csf.allow)"
  M_AL_TDONE="%s temporarily allowed (%s)"
  M_AL_UNDENY="%s; CSF removed its permanent single ban from csf.deny"
  M_AL_EXISTS="%s is already allowed on every port: %s"
  M_AL_BADNOTE="the note can have at most 60 characters and can not contain # | \\ \" ' \` \$ ; < >"
  M_AL_FAIL="could not allow %s: %s"
  M_UA_DONE="%s removed from the allow list (csf.allow)"
  M_UA_TDONE="temporary allow of %s removed"
  M_UA_NONE="%s has no line of its own in csf.allow and no temporary allow (an allow from an included file is removed in that file)"
  M_UA_FAIL="could not remove the allow of %s: %s"
  M_DUR_D="%s d"; M_DUR_DH="%s d %s h"; M_DUR_H="%s h"; M_DUR_HM="%s h %s min"; M_DUR_M="%s min"; M_DUR_S="%s s"
  M_IN_COVER="Already covered: %s"
  M_IN_SUM="Inside: %s block / range bans, %s single bans (%s do not delete), %s temp bans, %s watched blocks / ranges, %s other ranges"
  M_IN_WL="Allow list overlap: %s"
  M_L_PORT="Port-limited"; M_L_CC="Country"; M_L_ASN="Provider"
  M_A_FORGOT="%s is no longer watched"; M_A_REWATCHED="%s watch period restarted"
  M_A_NOREC="%s is not watched"
  M_A_UNBANNED="ban on %s removed"
  M_A_RESTORED="%s · %s entries restored"
  M_A_SGLOUT="%s · the %s single bans inside were lifted too"
  M_WLP="   Allowed, still let through: %s"; M_A_WLP="%s · %s allowed entries inside are still let through"
  M_RESTORED_NOTE="restored when %s was removed"
  M_A_PCOMMENT="manual /%s partial ban (%s)"
  M_A_PBANNED="%s: partial ban · %s"
  M_A_PREMOVED="%s partial ban removed"
  M_A_EXC="%s · %s allow lines added for the selected services"
  M_A_NOSVC="Pick at least one service"
  M_A_BADPORTS="Invalid port: %s (single ports or ranges like 30000-35000, comma separated)"
  M_A_CHANGED="%s: ban changed"
  M_A_NODRY="Manual actions are not run in a dry run (--dry-run)"
  M_CFG_SVCX="name|https://url or name|IP, at most 50 entries"
  M_CFG_CLX="name|https://url (name: lowercase letters, digits, dash; at most 60 characters), at most 50 entries"
  M_CFG_SVCU="source|https://url"
  M_SVC_FAIL_SUBJ="allowed service list can't be downloaded (%s)"
  M_SVC_FAIL_BODY="These allowed service lists haven't downloaded for longer than the notification period: %s. The old lists are still used; fix the address in the list's box under Providers → Allowed services."
  M_SVC_FAIL_OK="Allowed service lists download again"
  M_FE_HTTP="the server returned HTTP %s"; M_FE_TIMEOUT="did not download within %s s (timeout)"; M_FE_PARTIAL="the transfer was cut off"
  M_FE_DNS="the address did not resolve (DNS)"; M_FE_CONN="could not connect to the server"; M_FE_TLS="TLS / certificate error (curl %s)"; M_FE_CURL="curl error %s"
  M_FE_BADJSON="the JSON received is cut off or broken"; M_FE_NOLINK="no list link found on the page"
  M_FE_EMPTY="downloaded, but it holds no usable IPv4 range"; M_FE_NOFLT="downloaded, but the filter picked no range"
  M_FE_SHRINK="only %s IPs / ranges came, less than half of the previous %s"; M_FE_TOOLTO="the download tool did not finish in time"
  M_FE_OLD="reason not recorded (older version; written on the next try)"
  M_FE_NOAPP="the download tool could not run (curl, gzip, awk or sort is missing, or the directory cannot be created)"; M_FE_BADGZ="the compressed file is incomplete or damaged"; M_FE_BADFMT="the file is not in the expected format or is incomplete"; M_FE_SHORT="the file is shorter than expected (%s records)"
  M_OWN_SYNC="owner cache: provider / country of %s blocks rewritten from CSF's data"
  M_SVCX_BAD_SUBJ="combined services file failed the Apache test"
  M_SVCX_BAD_BODY="The new allowed services list was not written because it failed Apache's configuration test; the previous file is kept (%s). Apache's error: %s"
  M_SVCX_RLF_SUBJ="web server could not be reloaded"
  M_SVCX_RLF_BODY="The combined services file changed but the web server could not be reloaded (%s, exit %s): %s. ModSecurity reads the file only when the web server starts, so the new list is not used until then."
  M_SVCX_OK="The combined services file is written without problems again"
  M_CFG_ASN="numbers starting with AS, comma separated (at most 50)"
  M_CFG_PORTS="comma separated ports or ranges (30000:35000), at most 50"
  M_CFG_CLM="name=mode:services:ports (mode svc, all or exc; svc needs a service or a port; ports comma separated, ranges with a dash: 8080,30000-35000,443/udp, at most 50), at most 100 lists"
  M_ASN_APPLIED="Provider ban applied (the plugin's own rule): %s"
  M_ASN_REMOVED="Provider ban removed: %s"
  M_ASN_NOIPSET="The provider ban cannot be applied: ipset is not installed on this server (the plugin's rule works with an address set). Provider codes in the CSF settings were left untouched"
  M_ASN_NODATA="Provider lists cannot be built: the announced ranges of the network data are not on the server (Settings → Sources and refresh → Network data: \"Announced ranges\" must be selected and downloaded). Lists built earlier stay in use; the rule of a new provider cannot be set up"
  M_ASN_TAKEN="Provider codes in the CSF settings were taken into the plugin's list: %s"
  M_ASN_MOVED="Provider ban moved to the plugin's own rule; the codes were removed from the CSF settings (CC_DENY / CC_DENY_PORTS): %s"
  M_ASN_LISTFAIL="Provider lists could not be built from the network data (tools/asn-cidr.pl exit code %s; needs perl): the previous lists are in use"
  M_ASN_SELF="Provider ban not applied: %s is this server's own provider"
  M_C24_CLOSED="%s.0/24 not banned: of %s single bans only %s hit an open service; the others' service is already closed (provider ban, rented-server list, country or partial ban)"
  M_ASN_NOSELF="Provider ban not applied: %s — this server's own provider is unknown (no DNS answer, no network data); no new provider is added so the server's own isn't banned"
  M_SVC_REMOVED="Allowed services turned off; the Include line in csf.allow and the list were removed"
  M_PAUSED="CSF Auto-Group is paused: no new bans or notifications; the provider ban, the rented-server ban, the block counter and the ban guard are removed (turn it back on in Settings → General)"
  M_CLOUD_REMOVED="No rented-server list or provider rule is left; the rule, the address set and the csfpost.sh line were removed"
  M_CLOUD_FAIL_SUBJ="rented-server list can't be downloaded (%s)"
  M_CLOUD_FAIL_BODY="These rented-server lists haven't downloaded for longer than the notification period: %s. The old lists are still used; fix the address in the list's box under Providers → Rented-server lists."
  M_CLOUD_FAIL_OK="Rented-server lists download again"
  M_NET_FAIL_SUBJ="Network data not downloading (%s days)"
  M_NET_FAIL_BODY="The files of the local owner data have not been downloaded for %s days: %s. The owner lookup works with the data at hand (with no data at all, the next owner source is asked); newly announced ranges and allocations may be missing. Check that the server can reach ris.ripe.net and ftp.ripe.net; the reason is in the net-data lines of the log."
  M_NET_FAIL_OK="Network data downloads again"
  M_NET_F_RIS="Announced ranges"; M_NET_F_RIS6="Announced ranges (IPv6)"; M_NET_F_NRO="Allocation records"; M_NET_F_NAMES="AS names"
  M_OWN_FAIL_SUBJ="owner data can't be refreshed (%s blocks)"
  M_OWN_FAIL_BODY="The owner data (provider, country, announced range) of %s blocks is past its refresh time (%s days) and has not refreshed for longer than the notification period; the old data is used. Owner sources: %s (Settings → Sources and refresh → Owner lookups). Example blocks: %s"
  M_OWN_FAIL_OK="Owner data refreshes again"
  M_IMU_FAIL_SUBJ="Imunify360 list can't be fetched (%s days)"
  M_IMU_FAIL_BODY="Imunify360's lists (imunify360-agent ip-list) have not been fetched for %s days; the last fetched list is used. The Imunify360 allow list is read for ban decisions: newly allowed addresses are not seen with an old list. Check that imunify360-agent works (imunify360-agent ip-list local list --purpose white)."
  M_IMU_FAIL_OK="Imunify360 list is fetched again"
  M_BKL_FAIL_SUBJ="CSF blocklist can't be downloaded: %s"
  M_BKL_FAIL_BODY="lfd has not refreshed these enabled CSF blocklists for longer than the notification period: %s. lfd downloads the lists (when the time set in csf.blocklists is up; if it fails it tries again every 5 minutes). An old list still protects but lacks new addresses; a list with no file or an empty file blocks nothing. The reason is in lfd's log: grep blocklist /var/log/lfd.log"
  M_BKL_FAIL_OK="CSF blocklists download again"
  M_BKL_R_OLD="downloaded %s days ago"; M_BKL_R_NONE="no file or empty file"
  M_CDN_FAIL_SUBJ="Sites behind a CDN can't be scanned (%s days)"
  M_CDN_FAIL_BODY="The scan of sites behind a CDN (tools/cdn-sites.sh) has not run for %s days: %s. The last scan is used: requests to a new site, or to one moved behind a CDN, cannot be told apart as coming from the CDN in Measure impact and in violations under a ban."
  M_CDN_FAIL_OK="Sites behind a CDN are scanned again"; M_CDN_TO="the scan did not finish in time"
  M_DG_CLOUD="Rented-server lists: %s"
  M_RULE_SVC="closed: %s"; M_RULE_ALL="everything closed"; M_RULE_EXC="everything closed, open: %s"; M_RULE_NONE="nothing closed"
  M_ORPHANS="Cleaned up %s leftover entries of bans removed outside the plugin (restore copies / allow lines)"
  M_LIM_GONE="Automatic ban removed outside the plugin (CSF list limit or by hand), now watched: %s"
  M_LIM_SUBJ="%s automatic ban(s) removed outside the plugin"
  M_LIM_BODY="These block and range bans left csf.deny without the plugin: CSF's list limit (DENY_IP_LIMIT = %s; the oldest unmarked lines are deleted) or a manual removal. The units are now watched; if they meet the conditions of the Ban rules again within the watch period, they are banned again."
  M_A_TIME="Manual action time (%s): %s s"
  M_PART_NOTE="   Note: this network has a partial ban (%s · %s); traffic to other ports can continue"
  M_SAME16="SKIPPED suspicious %s: %s no new IPs since the last notification"
  M_FIX_UDP="%s: added the missing UDP 443 line to the partial ban/exception (HTTP/3)"
  M_A_UNBANFAIL="%s could not be removed: %s"
  M_A_NOTFOUND="%s is not in csf.deny or the temp list (exact match)"
  M_A_TWO="%s has two bans (a permanent line in csf.deny and the temp list); neither was removed: choose which one to lift (--layer perm or temp)"
  M_A_IGNORED="%s is muted until %s"; M_A_IGNORED_F="%s is muted until unmuted by hand"
  M_A_UNIGNORED="%s unmuted"
  M_A_NOTIGN="%s is not on the muted list"
  M_S_TITLE="CSF Auto-Group %s — status"
  M_S_LAST="Last run"; M_S_NEVER="none yet"; M_S_RUNNING="running now"
  M_S_USAGE="Usage"; M_S_PERM="permanent"; M_S_TEMP="temp"
  M_S_REVIEW="Needs review (%s days)"; M_S_PENDING="Watched"
  M_S_GROUPS="Active bans"; M_S_IGNORED="Muted"; M_S_RECENT="Recent actions"
  M_S_NONE="none"; M_S_DAYSLEFT="%s days left"; M_S_TTL="temp ban · %s left"
  M_L_HOST="Hostname"; M_L_FWD="the name resolves back to this IP (confirmed)"; M_L_NOFWD="the name does not resolve back to this IP (not confirmed)"
  M_L_OWNER="Owner"; M_L_PREFIX="Announced range"; M_L_REG="Registry"; M_L_DENY="csf.deny"
  M_L_TEMP="Temp list"; M_L_WL="Allow list"; M_L_CLOUD="Rented-server list"; M_L_BKL="Blocklist"; M_AB_LINE="score %s/100 · %s · last report %s · %s"; M_AB_REP="%s reports (%s users%s)"; M_AB_WIN=", last %s days"; M_AB_NONE="no reports"; M_AB_NONE_W="no reports in the last %s days"; M_AB_LIM="daily query limit reached (%s/%s)"; M_AB_ERR="could not query (HTTP %s): %s"; M_AB_BAD="The AbuseIPDB key must be letters and digits only (20–200 characters)"; M_L_PENDING="Watched"; M_L_IGN="Muted"; M_L_ACCT="Attempts"
  M_BKL_BAD="Invalid list name or action (expected: NAME on|off)"; M_BKL_NONE="List %s is not in csf.blocklists"; M_BKL_NOTMINE="List %s was not turned on by the plugin; the plugin does not turn off a list turned on by hand (turn it off in csf.blocklists)"; M_BKL_ON="Blocklist %s turned on; csf and lfd restarted, lfd is downloading the list"; M_BKL_OFF="Blocklist %s turned off; csf and lfd restarted"
  M_NB_BAD="Invalid action (expected: on or off; csf.conf must have an LF_NETBLOCK line)"; M_NB_NOTMINE="lfd's network ban (LF_NETBLOCK) was not turned off by the plugin; the plugin only turns back on what it turned off"
  M_NB_OFF="lfd's network ban (LF_NETBLOCK) turned off; lfd restarted"; M_NB_ON="lfd's network ban (LF_NETBLOCK) turned back on; lfd restarted"
  M_SVCX_WROTE="Combined services file written: %s IPs / ranges (%s)"; M_SVCX_SHRINK="Combined services file not written: the new list has %s IPs / ranges, less than half of the previous %s (%s)"; M_SVCX_FAIL="Combined services file could not be written (%s)"; M_SVCX_RELOAD="Web server reloaded: %s"; M_SVCX_RELOADF="Web server reload failed: %s (exit %s): %s"; M_SVCX_BAD="Combined services file not written: Apache did not accept the new list (%s addresses) in a ModSecurity rule, the previous file is kept (%s): %s"
  M_H_NOREASON="temp ban (no reason in the log)"
  M_CFG_BAD="Invalid value: %s = %s (must be %s)"
  M_CFG_RANGE="a whole number from %s to %s"
  M_CFG_EMAIL="a valid email address"
  M_CFG_ONEOF="one of: %s"
  M_CFG_UNKNOWN="This setting can't be changed here: %s"
  M_CFG_RULE="the do not delete threshold (%s) can't be lower than the /24 ban threshold (%s)"
  M_CFG_X_GE="%s must be at least %s (%s)."
  M_CFG_X_GT="%s must be greater than %s (%s)."
  M_CFG_X_LE="%s can be at most %s (%s)."
  M_CFG_X_DUR="%s (%s) must be shorter than the watch period (%s = %s)."
  M_CFG_XR_all="If lower, the any-kind path always acts first and the other path's rule never applies to these units."
  M_CFG_XR_slow="If lower, the spread-out path always acts first and the same-time path's rule never applies."
  M_CFG_XR_rep="A second ban only comes after the first one ends; if the watch has expired by then, making it permanent never happens."
  M_CFG_XR_sub1="With a single sub-unit, an automatic ban bans the whole unit for violations that fit in one block."
  M_CFG_XR_subw="A unit this wide has no more sub-units; the rule can never match."
  M_CFG_XR_evwin="The new-single check reads the event log; if the log is kept shorter than the period, the same old single bans ban the unit again."
  M_CFG_SAVED="Settings saved (%s changes)"
  M_CFG_NOCHANGE="Nothing changed"
  M_CFG_LOG="SETTING (%s): %s: %s → %s"
  M_CFG_WFAIL="config.env could not be written"
  M_CFG_CRONFAIL="crontab could not be updated"
  M_DRY_OVR="Trying settings (not saved): %s"
  M_DRY_NOSET="--set only works together with --dry-run"
  M_TM_SUBJ="CSF Auto-Group test email"
  M_TM_BODY="This is a test email. CSF Auto-Group notifications from %s will arrive at this address.\nThis test was sent by the WHM user %s."
  M_TM_SENT="Test email handed to sendmail for %s"
  M_TM_FAIL="sendmail failed: %s"
  M_DG_SUBJ="CSF Auto-Group weekly summary (%s)"
  M_DG_HEAD="Last 7 days: %s – %s"
  M_DG_COUNTS="%s block / range bans · %s temp block / range bans · %s made permanent · %s suspicious units · %s skipped (allow list) · %s manual actions · %s settings changes"
  M_DG_USAGE="Permanent list: %s / %s lines (%s%%) · 7 days ago: %s"
  M_DG_TUSAGE="Temp list: %s / %s lines"
  M_DG_NEW="New block and range bans:"
  M_DG_TOP="Most blocked providers (ASN; by block bans and single bans):"
  M_DG_TOPL="   %-9s %-44s %s"
  M_DG_PG="%s blocks"; M_DG_PB="+%s blocks not from CSF Auto-Group"; M_DG_PT="%s single bans"
  M_DG_EXP="Watched blocks and ranges expiring within 14 days (they become permanent if they meet the repeat condition of the Ban rules before then):"
  M_DG_EXPL="   %-18s %s days"
  M_DG_RUNS="Run health: %s runs in the last 7 days (about %s expected, running %s)"
  M_DG_RUNS0="Run health: %s runs in the last 7 days"; M_IV="every %s"
  M_DG_IM="Most blocked providers · Imunify360 (this server's block list, %s IPs):"
  M_DG_IML="   %-9s %-44s %s IPs%s"
  M_DG_NONE="   none"
  M_DG_SENT="Weekly summary sent: %s"
  M_IC_NOSLACK="No Slack address is set in WHM"; M_IC_FAIL="Slack notification failed: %s"; M_IC_SENT="Slack notification sent"
  M_IC_FW="Firewall problem: %s"; M_IC_FW_OK="Firewall problem resolved"
  M_IC_PERM="Permanent list %s%% full"; M_IC_PERM_OK="Permanent list usage is back under %s%%"
  M_IC_TEMP="Temp list %s%% full"; M_IC_TEMP_OK="Temp list usage is back under %s%%"
  M_IC_TEST_S="Test notification"; M_IC_TEST_B="This is a test notification. CSF Auto-Group notifications from %s will reach the Slack channel set in WHM like this.\nThis test was sent by the WHM user %s."
  M_H_IP="IP"; M_H_HOST="Hostname"; M_H_WHY="Reason"; M_H_MORE="and %s more IPs"
  M_H_PANEL="Open the panel"; M_H_PANELP="WHM → Plugins → CSF Auto-Group"
  M_H_PERM="Permanent list"; M_H_TEMP="Temp list"; M_H_LINES="%s / %s lines · %s%%"; M_H_AGO="7 days ago %s"
  M_H_WEEK="Weekly summary"; M_H_NONE="None this week."
  M_H_CNT="block / range bans|temp block / range bans|made permanent|suspicious units|skipped|manual actions|settings changes"
  M_H_NEWT="New block and range bans"; M_H_BLOCK="Block / range"; M_H_OWNER="Owner"; M_H_STATE="State"
  M_H_K_add24="permanent"; M_H_K_promote="repeat offender"; M_H_K_manual_ban="manual"; M_H_K_lfd_netblock="lfd network ban"
  M_H_TOPT="Most blocked providers"; M_H_TOPS="by block bans and single bans in csf.deny · banned providers left out"
  M_H_PBT="Banned providers"; M_H_PBS="These providers are banned in CSF; the rankings leave them out"; M_H_PBK="Rule"; M_H_PBR="Ranges"
  M_H_PBNL="not loaded by CSF yet"
  M_H_SVC="Allowed services: %s IPs / ranges in csf.allow · last download %s"; M_H_SVCF="Not downloaded for longer than the notification period: %s"
  M_DG_PBH="Banned providers (left out of the rankings):"; M_DG_PBL="   %-9s %-44s %s"
  M_H_PROV="Provider"; M_H_BLK="Blocks"; M_H_SGL="Singles"; M_H_OTH="Not from CSF Auto-Group"; M_H_OTHV="+%s blocks"
  M_H_IMT="Most blocked providers · Imunify360"; M_H_IMS="Imunify360 block list on this server · %s IPs"; M_H_IPS="IPs"; M_H_RSN="Reason"
  M_H_EXPT="Watched blocks and ranges expiring"; M_H_EXPS="within 14 days; they become permanent if they meet the repeat condition of the Ban rules before then"; M_H_DAYS="%s days"; M_H_NONE_S="None"
  M_H_RUNS="Run health"; M_H_RUNSS="last 7 days"; M_H_RUNSV="%s runs · ~%s expected"
  M_H_GLOSS="single = one-IP ban · block = /24 · range = announced range, network (/16) or wide network · do not delete = CSF keeps it even when the list is full"
  M_SQ_SUBJ="%s run notices (last %s min)"; M_SQ_DROP="Slack message could not be sent for 24 hours, dropped: %s"
  M_H_TMT="Test email"; M_H_TMS="Email settings work"; M_H_RSUM="%s IPs · %s"
fi
# "--": "--- Bitti …" gibi şablonlar seçenek sanılmasın. İngilizce "(s)" çoğulu metindeki ilk sayıya göre
# çözülür: "1 block ban(s)" → "1 block ban", "3 block ban(s)" → "3 block bans".
m() {
    local f="$1" r; shift; printf -v r -- "$f" "$@"
    if [[ "$r" == *"(s)"* ]]; then
        if [[ "$r" =~ ^[^0-9]*1([^0-9]|$) ]]; then r="${r//(s)/}"; else r="${r//(s)/s}"; fi
    fi
    printf '%s' "$r"
}
fe_text() {      # KOD → REPLY = liste indirilemedi sebebi (tools/cloud-ban.sh fetch_to ve iki aracın FETCH_CODE'u; panel feText aynı eşleme)
    local c="$1" a b; a=$(cut -d: -f2 <<< "$c:"); b=$(cut -d: -f3 <<< "$c::")
    case "${c%%:*}" in
        http) REPLY=$(m "$M_FE_HTTP" "$a") ;; timeout) if [ -n "$a" ]; then REPLY=$(m "$M_FE_TIMEOUT" "$a"); else REPLY="$M_FE_TOOLTO"; fi ;;
        partial) REPLY="$M_FE_PARTIAL" ;; dns) REPLY="$M_FE_DNS" ;; conn) REPLY="$M_FE_CONN" ;; tls) REPLY=$(m "$M_FE_TLS" "$a") ;;
        curl) REPLY=$(m "$M_FE_CURL" "$a") ;; badjson) REPLY="$M_FE_BADJSON" ;; nolink) REPLY="$M_FE_NOLINK" ;; empty) REPLY="$M_FE_EMPTY" ;;
        noflt) REPLY="$M_FE_NOFLT" ;; shrink) REPLY=$(m "$M_FE_SHRINK" "$a" "$b") ;;
        badgz) REPLY="$M_FE_BADGZ" ;; badfmt) REPLY="$M_FE_BADFMT" ;; noapp) REPLY="$M_FE_NOAPP" ;; short) REPLY=$(m "$M_FE_SHORT" "$a") ;;     # ağ verisi (net-data.sh)
        *) REPLY="$M_FE_OLD" ;;
    esac
}

# LOG_MODE: tee = ekrana + dosyaya (normal çalışma) · file = yalnız dosyaya (--action, çıktı JSON'a
# karışmasın) · quiet = hiçbir yere (--status/--lookup salt okur) · kuru çalıştırmada yalnız ekrana.
LOG_MODE=tee
log() {
    local line
    printf -v line '[%(%Y-%m-%d %H:%M:%S)T] %s' -1 "$1"
    if [ "$DRY" = 1 ]; then echo "$line"; return; fi
    log_flush
    case "$LOG_MODE" in
        quiet) ;;
        file)  echo "$line" >> "$LOG_FILE" ;;
        *)     printf '%s\n' "$line"; printf '%s\n' "$line" >> "$LOG_FILE" ;;
    esac
}
# Rutin satırlar (başladı, doluluk, "turu bitti: 0", adım süreleri): ekrana her zaman yazılır; dosyaya
# yalnız turda bir şey olduysa. Hiçbir şey olmayan tur dosyaya tek özet satırı bırakır — yoksa günlük
# her turda ~11 satır büyür ve gerçek işler logrotate arşivlerinden çabuk düşerdi.
RUN_MODE=0; EVENTFUL=0; RBUF=()
log_flush() {    # biriken rutin satırları dosyaya yaz; bundan sonra tur "olaylı" sayılır
    [ "$RUN_MODE" = 1 ] && [ "$EVENTFUL" = 0 ] || return 0
    EVENTFUL=1
    [ "$DRY" = 1 ] || [ ${#RBUF[@]} -eq 0 ] || printf '%s\n' "${RBUF[@]}" >> "$LOG_FILE"
    RBUF=()
}
logr() {
    if [ "$RUN_MODE" != 1 ] || [ "$DRY" = 1 ] || [ "$LOG_MODE" != tee ] || [ "$EVENTFUL" = 1 ]; then log "$1"; return; fi
    local line
    printf -v line '[%(%Y-%m-%d %H:%M:%S)T] %s' -1 "$1"
    printf '%s\n' "$line"; RBUF+=("$line")
}
# Kilit (fd 9) alt süreçlere geçmesin: arka planda teslimat yapan bir MTA kilidi tutup sonraki turları engellemesin.
mail() {
    if [ "$DRY" = 1 ]; then          # kuru çalıştırma: mail gönderme, ne gideceğini göster
        local subj="" to="" a
        while [ $# -gt 0 ]; do a="$1"; shift; if [ "$a" = "-s" ]; then subj="$1"; shift; else to="$a"; fi; done
        echo; m "$M_DRY_MAIL" "$to" "$subj"; echo; sed 's/^/    │ /'; echo
        return 0
    fi
    command mail "$@" 9>&-
}

# ── Settings: validation (panel + --config set + --dry-run --set) ──────────
# Paneldeki her alanın tek kuralı burada; eklenti ayrıca kontrol etse de karar burada verilir.
OWN_SRC_CATALOG="local ripestat cymru"     # sahip kaynakları (own_q_<ad>, own_n_<ad>; panelde src_<ad>). local = yerel ağ verisi (tools/net-data.sh)
NET_CATALOG="ris ris6 nro names"                # ağ verisinin dosyaları (tools/net-data.sh; panelde net_f_<ad>, motorda net_fname)
SVC_CATALOG="google bing apple duckduckgo openai anthropic stripe mollie uptimerobot pingdom statuscake monitoring360 shortpixel microsoft365 quiccloud"
CLOUD_CATALOG="gcp aws azure oracle digitalocean linode vultr"
logrotate_write() { # [MB] [ARŞİV] → /etc/logrotate.d/csf_autogroup (geçici dosya + mv)
    local mb="${1:-$LOG_ROTATE_MB}" keep="${2:-$LOG_ROTATE_KEEP}" tmp
    [ -d "$(dirname "$LOGROTATE_CONF")" ] && command -v logrotate >/dev/null 2>&1 || return 1
    [[ "$LOG_FILE" =~ ^/[A-Za-z0-9._/-]+$ && "$mb" =~ ^[0-9]+$ && "$keep" =~ ^[0-9]+$ ]] || return 1
    tmp="$LOGROTATE_CONF.new.$$"
    printf '%s {\n    size %sM\n    rotate %s\n    compress\n    delaycompress\n    missingok\n    notifempty\n    create 0600 root root\n}\n' \
        "$LOG_FILE" "$mb" "$keep" > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$LOGROTATE_CONF" || { rm -f "$tmp"; return 1; }
}
cfg_check() {    # KEY VALUE → 0 geçerli (CFG_VAL = normalleştirilmiş değer), 1 değil (CFG_ERR)
    local k="$1" v="$2" lo="" hi="" opts=""
    CFG_ERR=""; CFG_VAL="$v"
    [ -n "${CFG_RULE[$k]+x}" ] || { CFG_ERR=$(m "$M_CFG_UNKNOWN" "$k"); return 1; }
    case "${CFG_RULE[$k]}" in       # şemadaki denetim (CFG_SCHEMA): o:seçenekler, EN-AZ-EN-ÇOK; f = aşağıdaki özel dal
        o:*) opts="${CFG_RULE[$k]#o:}"; opts="${opts//,/ }" ;;
        [0-9]*-[0-9]*) lo="${CFG_RULE[$k]%-*}"; hi="${CFG_RULE[$k]#*-}" ;;
    esac
    if [ "${CFG_RULE[$k]}" = f ]; then
    case "$k" in
        ALERT_MAIL)
            # Yerel adresler de geçerli: "root", "root@localhost" (cPanel root'un postasını
            # sunucunun iletişim adresine yönlendirir; script'in varsayılanı da budur).
            # "whm": WHM'deki iletişim adresi (her gönderimde okunur)
            [ "$v" = whm ] && return 0
            [[ "$v" =~ ^[A-Za-z0-9._%+-]+(@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?$ ]] && [ ${#v} -le 254 ] && return 0
            CFG_ERR=$(m "$M_CFG_BAD" "$k" "$v" "$M_CFG_EMAIL"); return 1 ;;
        CLOUD_SOURCES)
            local x; CFG_VAL=""
            for x in ${v//,/ }; do
                case " $CLOUD_CATALOG " in *" $x "*) ;; *) CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$(m "$M_CFG_ONEOF" "${CLOUD_CATALOG// /, }")"); return 1 ;; esac
                case ",$CFG_VAL," in *",$x,"*) ;; *) CFG_VAL+="${CFG_VAL:+,}$x" ;; esac
            done
            return 0 ;;
        OWNER_SOURCES)            # sıra anlamlı (ilk sorulan önce); boş = hiçbiri (sahip yalnız CSF verisinden)
            local x; CFG_VAL=""
            for x in ${v//,/ }; do
                case " $OWN_SRC_CATALOG " in *" $x "*) ;; *) CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$(m "$M_CFG_ONEOF" "${OWN_SRC_CATALOG// /, }")"); return 1 ;; esac
                case ",$CFG_VAL," in *",$x,"*) ;; *) CFG_VAL+="${CFG_VAL:+,}$x" ;; esac
            done
            return 0 ;;
        NET_FILES)                # ağ verisinin dosyaları (tools/net-data.sh); yinelenen atılır, boş = hiçbiri
            local x; CFG_VAL=""
            for x in ${v//,/ }; do
                case " $NET_CATALOG " in *" $x "*) ;; *) CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$(m "$M_CFG_ONEOF" "${NET_CATALOG// /, }")"); return 1 ;; esac
                case ",$CFG_VAL," in *",$x,"*) ;; *) CFG_VAL+="${CFG_VAL:+,}$x" ;; esac
            done
            return 0 ;;
        CYMRU_DNS)                # boş ya da tek IPv4 / IPv6 adres (dig @adres, host … adres)
            [ -z "$v" ] && return 0
            if [[ "$v" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then local o; for o in ${v//./ }; do [ "$o" -le 255 ] || { CFG_ERR=$(m "$M_CFG_BAD" "$k" "$v" "$M_CFG_IPADDR"); return 1; }; done; return 0; fi
            [[ "$v" =~ ^[0-9A-Fa-f:]{2,39}$ ]] && [[ "$v" == *:*:* ]] && return 0
            CFG_ERR=$(m "$M_CFG_BAD" "$k" "$v" "$M_CFG_IPADDR"); return 1 ;;
        SVC_SOURCES)
            local x; CFG_VAL=""
            for x in ${v//,/ }; do
                case " $SVC_CATALOG " in *" $x "*) ;; *) CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$(m "$M_CFG_ONEOF" "${SVC_CATALOG// /, }")"); return 1 ;; esac
                case ",$CFG_VAL," in *",$x,"*) ;; *) CFG_VAL+="${CFG_VAL:+,}$x" ;; esac
            done
            return 0 ;;
        SVC_EXCEPT)               # IPv4 adres ya da /8–/32 aralık, boşlukla
            local x re='^[0-9]{1,3}(\.[0-9]{1,3}){3}(/([89]|[12][0-9]|3[0-2]))?$'; CFG_VAL=""
            for x in ${v//,/ }; do
                [[ "$x" =~ $re ]] || { CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "IPv4 / CIDR"); return 1; }
                case " $CFG_VAL " in *" $x "*) ;; *) CFG_VAL+="${CFG_VAL:+ }$x" ;; esac
            done
            return 0 ;;
        SVC_SKIP)                 # alt liste adları hazır kaynakların listelerinden olmalı
            local x e all=" "; CFG_VAL=""
            for x in $SVC_CATALOG; do svc_urls "$x"; for e in $REPLY; do all+="${e%%|*} "; done; done
            for x in ${v//,/ }; do
                case "$all" in *" $x "*) ;; *) CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$(m "$M_CFG_ONEOF" "$(echo $all | tr ' ' ',' | sed 's/,/, /g')")"); return 1 ;; esac
                case ",$CFG_VAL," in *",$x,"*) ;; *) CFG_VAL+="${CFG_VAL:+,}$x" ;; esac
            done
            return 0 ;;
        SVC_URLS|CLOUD_URLS)      # yalnız https adresi; ad hazır kaynaklardan biri olmalı, her kaynak bir kez
            # (1.15.134: yorum bunu söylüyordu ama denetlenmiyordu; sayı sınırı da yoktu — PHP'nin uzunluk sınırı motordan dardı)
            local x u e all=" " re='^[a-z0-9-]{1,40}[|]https://[A-Za-z0-9._~:/?#@=%+&-]{4,255}([|](-|[jt]:[A-Za-z0-9%._~=\&:-]{1,600})([|](-|[A-Za-z0-9._~/*:-]{3,300}))?)?$'; CFG_VAL=""
            if [ "$k" = SVC_URLS ]; then for u in $SVC_CATALOG; do svc_urls "$u"; for e in $REPLY; do all+="${e%%|*} "; done; done
            else all+="$CLOUD_CATALOG "; fi
            for x in $v; do
                [[ "$x" =~ $re ]] || { CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$M_CFG_SVCU"); return 1; }
                case "$all" in *" ${x%%|*} "*) ;; *) CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$(m "$M_CFG_ONEOF" "$(echo $all | tr ' ' ',' | sed 's/,/, /g')")"); return 1 ;; esac
                case " $CFG_VAL " in *" ${x%%|*}|"*) CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$M_CFG_SVCU"); return 1 ;; esac
                CFG_VAL+="${CFG_VAL:+ }$x"
            done
            return 0 ;;
        SRC_LABELS)               # panelin başlık sözlüğü: listeleri etkilemez, yalnız biçimi denetlenir
            local x n=0 re='^(cl|svc):[A-Za-z0-9._-]{1,60}(:d)?=[A-Za-z0-9%._~-]{1,1100}$'; CFG_VAL=""
            for x in $v; do
                n=$((n + 1))
                if [ "$n" -gt 300 ] || ! [[ "$x" =~ $re ]]; then CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "tür:ad=başlık"); return 1; fi
                CFG_VAL+="${CFG_VAL:+ }$x"
            done
            return 0 ;;
        CLOUD_MODES)              # "ad=svc|all|exc:servisler:portlar"; svc kipinde servis ya da port gerekir
            local x n=0 sv='(web|ssh|ftp|cp|smtp|mread|min|sync|dns)' re pp; CFG_VAL=""
            re="^[a-z0-9-]{1,66}=(svc|all|exc):($sv(,$sv){0,8})?:([0-9]{1,5}(-[0-9]{1,5})?(/(tcp|udp))?(,[0-9]{1,5}(-[0-9]{1,5})?(/(tcp|udp))?){0,49})?\$"   # 50 giriş: araç port başına bir kural kurar (multiport yok), eski sağlayıcı port listesinin sınırı da 50 idi
            for x in $v; do
                n=$((n + 1)); pp="${x##*:}"
                if [ "$n" -gt 100 ] || ! [[ "$x" =~ $re ]] || [[ "$x" =~ =svc::$ ]] || ! split_ports "$pp"; then
                    CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$M_CFG_CLM"); return 1
                fi
                CFG_VAL+="${CFG_VAL:+ }$x"
            done
            return 0 ;;
        CLOUD_EXTRA)
            local x n=0 re='^[a-z0-9-]{1,60}[|]https://[A-Za-z0-9._~:/?#@=%+&-]{4,255}([|](-|[jt]:[A-Za-z0-9%._~=\&:-]{1,600})([|](-|[A-Za-z0-9._~/*:-]{3,300}))?)?$'; CFG_VAL=""
            for x in $v; do
                n=$((n + 1))
                if [ "$n" -gt 50 ] || ! [[ "$x" =~ $re ]]; then CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$M_CFG_CLX"); return 1; fi
                CFG_VAL+="${CFG_VAL:+ }$x"
            done
            return 0 ;;
        SVC_EXTRA)
            local x n=0 re='^[A-Za-z0-9._-]{1,60}[|](https://[A-Za-z0-9._~:/?#@=%+&-]{4,255}([|](-|[jt]:[A-Za-z0-9%._~=\&:-]{1,600})([|](-|[A-Za-z0-9._~/*:-]{3,300}))?)?|[0-9]{1,3}([.][0-9]{1,3}){3}(/[0-9]{1,2})?)$'; CFG_VAL=""
            for x in $v; do
                n=$((n + 1))
                if [ "$n" -gt 50 ] || ! [[ "$x" =~ $re ]]; then
                    CFG_ERR=$(m "$M_CFG_BAD" "$k" "$x" "$M_CFG_SVCX"); return 1
                fi
                CFG_VAL+="${CFG_VAL:+ }$x"
            done
            return 0 ;;
        ASN_LIST)
            v=$(printf '%s' "$v" | tr '[:lower:]' '[:upper:]' | tr -d ' ')
            [[ "$v" =~ ^(AS[0-9]{1,10}(,AS[0-9]{1,10}){0,49})?$ ]] && { CFG_VAL="$v"; return 0; }
            CFG_ERR=$(m "$M_CFG_BAD" "$k" "$v" "$M_CFG_ASN"); return 1 ;;
        CLOUD_TCP|CLOUD_UDP)
            [[ "$v" =~ ^([0-9]{1,5}(:[0-9]{1,5})?(,[0-9]{1,5}(:[0-9]{1,5})?){0,49})?$ ]] && return 0
            CFG_ERR=$(m "$M_CFG_BAD" "$k" "$v" "$M_CFG_PORTS"); return 1 ;;
        *) CFG_ERR=$(m "$M_CFG_UNKNOWN" "$k"); return 1 ;;     # şemada f ama burada dalı yok
    esac
    fi
    if [ -n "$opts" ]; then
        case " $opts " in *" $v "*) return 0 ;; esac
        CFG_ERR=$(m "$M_CFG_BAD" "$k" "$v" "$(m "$M_CFG_ONEOF" "${opts// /, }")"); return 1
    fi
    if [[ "$v" =~ ^[0-9]{1,6}$ ]] && (( 10#$v >= lo && 10#$v <= hi )); then CFG_VAL=$((10#$v)); return 0; fi
    CFG_ERR=$(m "$M_CFG_BAD" "$k" "$v" "$(m "$M_CFG_RANGE" "$lo" "$hi")"); return 1
}
cfg_rules() {    # T24 T24P → çapraz kural
    CFG_ERR=""
    if [ "$2" -lt "$1" ]; then CFG_ERR=$(m "$M_CFG_RULE" "$2" "$1"); return 1; fi
    return 0
}
# ── AYARLARIN BİRBİRİNİ BOZMAMASI — TEK TABLO (1.16.51; kullanıcı: "kullanıcı bozamasın, tasarım engellesin") ──────────────────────
# Bir ayar başka bir ayarın kuralını boşa çıkarıyorsa kaydedilmez. Tablo motorda; panel aynı tabloyu --config get --json "cross" ile alır
# ve aynı biçimde denetler (iki yerde ayrı yazılmaz). Satır "TÜR|A|B|KOŞULLAR|SEBEP"; KOŞULLAR "K=V" ya da "K!=V" (virgüllü, hepsi
# sağlanmalı; şemada olmayan koşul anahtarı yok sayılır). Türler:
#   ge   A ≥ B (B ayar adı ya da sayı)        gt  A > B
#   subw A ≤ 2^(TABAN − B)  (B: aralığın / geniş ağın genişliği; TABAN SEBEP'in önündeki sayı: "24:subw")
#   durw A (geçici ban süresi, saat; "csf" = CSF'in süresi) < B gün × 24
# Neden: lv_pick aynı turda eşiği aşan yollardan daha ağır sonucu, eşitlikte sıradaki ilk yolu seçer; ALL yolu öteki yolların saydığını
# da sayar, SLOW yolu eşzamanlı geçicileri de. Eşiği daha küçük olan kapsayan yol hep önce tutar, birim banlanınca yeni tekil gelmez,
# daha özel yolun kuralı (kalıcı ban, silinmez, izlemede kalıcıya alma) hiç işlemez (2026-12-05 envanteri, kod okuyarak doğrulandı)
CFG_CROSS=()
cfg_cross_init() {
    local L P W
    for L in $RULE_LV; do
        for P in PERM SAME SLOW; do CFG_CROSS+=("ge|RULE_${L}_ALL_N|RULE_${L}_${P}_N|RULE_${L}_ALL_ON=1,RULE_${L}_${P}_ON=1|all"); done
        CFG_CROSS+=("ge|RULE_${L}_SLOW_N|RULE_${L}_SAME_N|RULE_${L}_SLOW_ON=1,RULE_${L}_SAME_ON=1|slow")
        for P in $RULE_PT; do
            # otomatik geçici banın süresi izleme süresinden kısa olmalı: ikinci ban ancak birincisi bitince gelir (rng_chain, cnt_watched)
            CFG_CROSS+=("durw|RULE_${L}_${P}_DUR|RULE_${L}_${P}_WATCH|RULE_${L}_${P}_ON=1,RULE_${L}_${P}_ACT=ban,RULE_${L}_${P}_BAN=temp,RULE_${L}_${P}_REP!=0|rep")
            [ "$L" = B24 ] && continue
            # üst seviyede tek alt birim (SUB 1) + otomatik ban: tek bloğa sığan saldırı bütün aralığı / ağı banlatır
            CFG_CROSS+=("ge|RULE_${L}_${P}_SUB|2|RULE_${L}_${P}_ON=1,RULE_${L}_${P}_ACT=ban|sub1")
        done
    done
    for P in $RULE_PT; do
        CFG_CROSS+=("subw|RULE_PFX_${P}_SUB|RULE_PFX_WIDEST|RULE_PFX_${P}_ON=1|24:subw")
        CFG_CROSS+=("subw|RULE_WID_${P}_SUB|RULE_WID_BITS|RULE_WID_${P}_ON=1|16:subw")
    done
    # "son karardan beri yeni tekil" denetimi birimin olaylarına bakar: olay kaydı dönemden kısa tutulursa eski tekiller yeniden banlatır
    for L in $RULE_LV; do for W in PERM ALL; do CFG_CROSS+=("ge|EVENTS_DAYS|RULE_${L}_${W}_WIN|RULE_${L}_${W}_ON=1,RULE_${L}_${W}_ACT=ban,RULE_${L}_${W}_BAN=temp|evwin"); done; done
}
cfg_cross_init
declare -A CX_NEW=()
cx_val() { if [ -n "${CX_NEW[$1]+x}" ]; then REPLY="${CX_NEW[$1]}"; elif [[ "$1" =~ ^[0-9]+$ ]]; then REPLY="$1"; else REPLY="${!1:-}"; fi; }
cfg_cross() {    # → 0 = tablo sağlanıyor; değilse CFG_ERR ilk ihlal (CX_NEW: kaydedilecek yeni değerler, öteki anahtarlar şimdiki değerle)
    local r ty a b co sb c k v ok a1 b1 h IFS=$' \t\n'
    CFG_ERR=""
    for r in "${CFG_CROSS[@]}"; do
        IFS='|' read -r ty a b co sb <<< "$r"
        [ -n "${CFG_RULE[$a]+x}" ] || continue
        ok=1
        for c in ${co//,/ }; do
            if [[ "$c" == *'!='* ]]; then k="${c%%!=*}"; v="${c#*!=}"; [ -n "${CFG_RULE[$k]+x}" ] || continue; cx_val "$k"; [ "$REPLY" != "$v" ] || { ok=0; break; }
            else k="${c%%=*}"; v="${c#*=}"; [ -n "${CFG_RULE[$k]+x}" ] || continue; cx_val "$k"; [ "$REPLY" = "$v" ] || { ok=0; break; }; fi
        done
        [ "$ok" = 1 ] || continue
        cx_val "$a"; a1="$REPLY"; cx_val "$b"; b1="$REPLY"
        case "$ty" in
            ge)   [[ "$a1" =~ ^[0-9]+$ && "$b1" =~ ^[0-9]+$ ]] && [ "$a1" -lt "$b1" ] && { cx_why "$sb"; CFG_ERR=$(m "$M_CFG_X_GE" "$a" "$b1" "$b")" $REPLY"; return 1; } ;;
            gt)   [[ "$a1" =~ ^[0-9]+$ && "$b1" =~ ^[0-9]+$ ]] && [ "$a1" -le "$b1" ] && { cx_why "$sb"; CFG_ERR=$(m "$M_CFG_X_GT" "$a" "$b1" "$b")" $REPLY"; return 1; } ;;
            subw) h=$(( 1 << (${sb%%:*} - b1) ))
                  [[ "$a1" =~ ^[0-9]+$ ]] && [ "$a1" -gt "$h" ] && { cx_why "$sb"; CFG_ERR=$(m "$M_CFG_X_LE" "$a" "$h" "$b=$b1")" $REPLY"; return 1; } ;;
            durw) if [[ "$a1" =~ ^[0-9]+$ ]] && [ "$a1" -gt 0 ]; then h=$(( a1 * 3600 )); else tb_csf_sec; h="$REPLY"; fi
                  [[ "$b1" =~ ^[0-9]+$ ]] && [ "$h" -ge $(( b1 * 86400 )) ] && { cx_why "$sb"; CFG_ERR=$(m "$M_CFG_X_DUR" "$a" "$(dur_text "$h")" "$b" "$(dur_text $(( b1 * 86400 )))")" $REPLY"; return 1; } ;;
        esac
    done
    return 0
}
cx_why() { local w="M_CFG_XR_${1#*:}"; REPLY="${!w:-}"; }
if [ ${#SETS[@]} -gt 0 ]; then
    if [ "$MODE" != run ] || [ "$DRY" != 1 ]; then echo "$M_DRY_NOSET" >&2; exit 2; fi
    for kv in "${SETS[@]}"; do
        k="${kv%%=*}"; v="${kv#*=}"
        case " $CFG_TRY_KEYS " in *" $k "*) ;; *) m "$M_CFG_UNKNOWN" "$k" >&2; echo >&2; exit 2 ;; esac
        cfg_check "$k" "$v" || { echo "$CFG_ERR" >&2; exit 2; }
        printf -v "$k" '%s' "$CFG_VAL"
    done
    watch_init
    cfg_rules "$RULE_B24_PERM_N" "$RULE_B24_PERM_DNDN" || { echo "$CFG_ERR" >&2; exit 2; }
    cfg_cross || { echo "$CFG_ERR" >&2; exit 2; }   # deneme turu da birbirini bozan ayarlarla koşmaz (kaydetmeyle aynı tablo)
fi

# ── Panel link in emails ────────────────────────────────────────────────────
# Düz WHM adresi + yol tarifi. WHM adresindeki oturum parçası (cpsess…) maile konamaz
# (birkaç saatte geçersizleşir); cPanel'in goto_uri parametresi de 2FA'lı form girişinde
# dikkate alınmadı — sunucuda iki yoldan (/?goto_uri= ve /login/?goto_uri=) denendi (2026-09-26).
panel_auto() { local h; h=$(hostname -f 2>/dev/null || hostname 2>/dev/null); [ -n "$h" ] && echo "https://$h:2087"; }
PANEL_FOOT=""
panel_init() {   # yalnız eklenti kuruluysa: maillerin sonuna eklenecek satır (bir kez)
    local base
    [ -d "$PLUGIN_DIR" ] || return
    base="$(panel_auto)"      # sunucu adından otomatik: https://$(hostname -f):2087
    [ -n "$base" ] && { PANEL_FOOT="$(m "$M_PANEL_GEN" "$base/")$NL"; PANEL_BASE="$base/"; }
}

# ── IPv4 / CIDR helpers ─────────────────────────────────────────────────────
# Sonuçlar REPLY / R_LO / R_HI ile döner (alt kabuk yok → önbellekler korunur).
IPV4_RE='^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'
CIDR4_RE='^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/[0-9]{1,2})?$'
ip2int() { local IFS=.; set -- $1; REPLY=$(( (10#$1 << 24) + (10#$2 << 16) + (10#$3 << 8) + 10#$4 )); }
cidr_range() {   # "a.b.c.d[/n]" → R_LO..R_HI; geçersizse 1 döner (/0 da reddedilir)
    local ip="${1%%/*}" bits=32 o
    [[ "$1" == */* ]] && bits="${1#*/}"
    [[ "$ip" =~ $IPV4_RE && "$bits" =~ ^[0-9]+$ ]] || return 1
    (( bits >= 1 && bits <= 32 )) || return 1
    for o in ${ip//./ }; do (( 10#$o <= 255 )) || return 1; done
    ip2int "$ip"
    local size=$(( 1 << (32 - bits) ))
    R_LO=$(( REPLY - REPLY % size )); R_HI=$(( R_LO + size - 1 ))
}
# ── IPv6 adres katmanı (C2a, 1.19.0; tasarım devir-ipv6-tasarim.md madde 3) ───
# IPv6 adres 128 bit: bash aritmetiği (64 bit) ve awk sayısı (53 bit) tutamaz. Tek temsil 32 HANELİ KÜÇÜK HARF ONALTILIK DİZGİ (ağ
# verisinin ris6 dizinindeki biçim); karşılaştırma DİZGİ olarak ("[[ a < b ]]", awk'ta a "" < b ""). Aralık = [alt, üst] iki dizgi.
# IPv4 yolları tamsayıda kalır (ip2int / cidr_range değişmez); aileye bakan yer addr_fam ile ayrılır. Bu işlevlerin awk ikizi AWK_A6
# (a6hex / a6span): ikisi aynı girdide aynı sonucu verir (bekçi tests/senaryo/birim.sh "IPv6 adres katmanı").
addr_fam() { case "$1" in *:*) REPLY=6 ;; *) REPLY=4 ;; esac; }     # yalnız aile ayrımı; doğrulamayı ip6_hex / cidr_range yapar
ip6_hex() {      # ADRES → REPLY = 32 hane; geçersizse 1. "::" kısaltması, büyük harf ve gömülü IPv4 kuyruğu (::ffff:1.2.3.4) açılır;
    # bölge eki (%eth0), köşeli ayraç ve önek uzunluğu burada kabul edilmez (çağıran ayırır)
    local a="${1,,}" l r t g o="" n i IFS=:; local -a L=() R=()
    REPLY=""
    [[ "$a" =~ ^[0-9a-f:.]+$ && "$a" == *:* ]] || return 1
    if [[ "$a" == *.* ]]; then
        t="${a##*:}"; [[ "$t" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
        (( 10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255 && 10#${BASH_REMATCH[4]} <= 255 )) || return 1
        printf -v t '%x:%x' $(( 10#${BASH_REMATCH[1]} * 256 + 10#${BASH_REMATCH[2]} )) $(( 10#${BASH_REMATCH[3]} * 256 + 10#${BASH_REMATCH[4]} ))
        a="${a%:*}:$t"
    fi
    case "$a" in *::*::*|*:::*) return 1 ;; esac
    if [[ "$a" == *::* ]]; then
        l="${a%%::*}"; r="${a#*::}"
        [[ "$l" != :* && "$l" != *: && "$r" != :* && "$r" != *: ]] || return 1
        L=($l); R=($r); n=$(( 8 - ${#L[@]} - ${#R[@]} )); (( n >= 1 )) || return 1
    else
        [[ "$a" != :* && "$a" != *: ]] || return 1
        L=($a); n=0; (( ${#L[@]} == 8 )) || return 1
    fi
    for g in "${L[@]}"; do [[ "$g" =~ ^[0-9a-f]{1,4}$ ]] || return 1; printf -v t '%04x' "0x$g"; o+="$t"; done
    for (( i = 0; i < n; i++ )); do o+="0000"; done
    for g in "${R[@]}"; do [[ "$g" =~ ^[0-9a-f]{1,4}$ ]] || return 1; printf -v t '%04x' "0x$g"; o+="$t"; done
    REPLY="$o"
}
cidr6_range() {  # "adres[/n]" → R6_LO, R6_HI (32 hane), R6_BITS; geçersizse 1 (/0 reddedilir, önek yoksa /128)
    local a="${1%%/*}" b=128 h f p v m k z
    [[ "$1" == */* ]] && b="${1#*/}"
    [[ "$b" =~ ^[0-9]{1,3}$ ]] || return 1; b=$(( 10#$b )); (( b >= 1 && b <= 128 )) || return 1
    ip6_hex "$a" || return 1; h="$REPLY"
    f=$(( b / 4 )); p=$(( b % 4 )); R6_LO="${h:0:f}"; R6_HI="$R6_LO"
    if (( p )); then
        v=$(( 16#${h:f:1} )); m=$(( (0xF << (4 - p)) & 0xF ))
        printf -v k '%x' $(( v & m )); R6_LO+="$k"; printf -v k '%x' $(( (v & m) | (0xF >> p) )); R6_HI+="$k"; f=$(( f + 1 ))
    fi
    printf -v z '%*s' $(( 32 - f )) ''; R6_LO+="${z// /0}"; R6_HI+="${z// /f}"; R6_BITS=$b
}
ip6_text() {     # 32 HANE [BIT] → REPLY = yazım (RFC 5952: baştaki sıfırlar atılır, en uzun sıfır dizisi — en az iki grup, eşitlikte ilki —
    # "::" olur, küçük harf) + "/BIT". Dosyalara ve ekrana giden her IPv6 adresi bu yazımla: aynı adres tek biçimde (anahtar olarak da)
    local h="$1" i g o="" bs=-1 bl=0 cs=-1 cl=0; local -a G=()
    for (( i = 0; i < 8; i++ )); do
        printf -v g '%x' "0x${h:i*4:4}"; G[i]=$g
        if [ "$g" = 0 ]; then (( cs >= 0 )) || cs=$i; cl=$(( i - cs + 1 )); if (( cl > bl )); then bs=$cs; bl=$cl; fi; else cs=-1; fi
    done
    (( bl >= 2 )) || bs=-1
    for (( i = 0; i < 8; i++ )); do
        if (( i == bs )); then o+="::"; i=$(( bs + bl - 1 )); continue; fi
        [[ -z "$o" || "$o" == *:: ]] || o+=":"; o+="${G[i]}"
    done
    REPLY="$o${2:+/$2}"
}
ip6_unit() {     # ADRES BIT → REPLY = adresin o genişlikteki biriminin yazımı ("2001:db8:1:2::/64"); geçersizse 1
    cidr6_range "${1%%/*}/$2" || return 1; ip6_text "$R6_LO" "$2"
}
# awk ikizi: a6hex(s) → 32 hane ya da "" (geçersiz); a6span(h, bit) → A6LO / A6HI. Aralık sınaması: (h "" >= A6LO "") && (h "" <= A6HI "")
# — dizgi karşılaştırması ZORUNLU (onaltılık anahtar sayı sanılır: "7e28000010" tuzağı, ağ verisi dizininde ölçülmüştü)
AWK_A6='
function a6hex(s,   i, t, g, k, nl, nr, m, o, L, R, P) {
    s = tolower(s); if (s !~ /^[0-9a-f:.]+$/ || index(s, ":") == 0) return ""
    if (index(s, ".")) {
        t = s; sub(/^.*:/, "", t); if (split(t, P, ".") != 4) return ""
        for (i = 1; i <= 4; i++) if (P[i] !~ /^[0-9]+$/ || length(P[i]) > 3 || P[i] + 0 > 255) return ""
        sub(/[0-9.]+$/, "", s); s = s sprintf("%x:%x", P[1] * 256 + P[2], P[3] * 256 + P[4])
    }
    if (s ~ /:::/) return ""
    k = s; if (gsub(/::/, "", k) > 1) return ""
    i = index(s, "::")
    if (i) {
        t = substr(s, 1, i - 1); g = substr(s, i + 2)
        if (t ~ /^:/ || t ~ /:$/ || g ~ /^:/ || g ~ /:$/) return ""
        nl = (t == "" ? 0 : split(t, L, ":")); nr = (g == "" ? 0 : split(g, R, ":")); m = 8 - nl - nr; if (m < 1) return ""
    } else {
        if (s ~ /^:/ || s ~ /:$/) return ""
        nl = split(s, L, ":"); nr = 0; m = 0; if (nl != 8) return ""
    }
    o = ""
    for (i = 1; i <= nl; i++) { if (L[i] !~ /^[0-9a-f]+$/ || length(L[i]) > 4) return ""; o = o substr("0000" L[i], length(L[i]) + 1) }
    for (i = 1; i <= m; i++) o = o "0000"
    for (i = 1; i <= nr; i++) { if (R[i] !~ /^[0-9a-f]+$/ || length(R[i]) > 4) return ""; o = o substr("0000" R[i], length(R[i]) + 1) }
    return o
}
function a6span(h, b,   f, p, v, d, lo, hi) {
    f = int(b / 4); p = b % 4; lo = substr(h, 1, f); hi = lo
    if (p) { d = 2 ^ (4 - p); v = int((index("0123456789abcdef", substr(h, f + 1, 1)) - 1) / d) * d
        lo = lo substr("0123456789abcdef", v + 1, 1); hi = hi substr("0123456789abcdef", v + d, 1) }
    while (length(lo) < 32) { lo = lo "0"; hi = hi "f" }
    A6LO = lo; A6HI = hi
}'
# Satır başına sabitlenmiş arama: "1.2.3.0/24" artık "21.2.3.0/24" satırını bulmaz.
# CSF dosyasını CSF'in kilidiyle okur (1.16.52): CSF / lfd csf.deny ve csf.tempban'ı kilit altında boşaltıp yeniden yazar; kilitsiz okuyan
# o anda satırı yok görür (eylem "tutmadı" sayılır, ban kaldırılmış sanılır). Kilit 5 sn'de alınamazsa kilitsiz okunur
csf_cat() { if command -v flock >/dev/null 2>&1; then flock -s -w 5 "$1" cat "$1" 2>/dev/null || cat "$1" 2>/dev/null; else cat "$1" 2>/dev/null; fi; }
deny_has() { csf_cat "$DENY_FILE" | grep -E "^${1//./\\.}([[:space:]]|$)" >/dev/null; }
# perm_covers LO HI → csf.deny içindeki bir CIDR bu aralığın tamamını kapsıyor mu? Aralık banları ilk sekizliğe göre kovalanır (1.16.54):
# kapsayan aralık LO'yu içerir, yalnız LO'nun /8 kovası dolaşılır. Önce her çağrı bütün aralık banlarını dolaşıyordu; tur ve durum bunu
# her blok / IP için çağırıyor (ölçek bekçisinde katlanarak büyüyordu). Kova csf.deny yeniden okununca ya da ban eklenince baştan (DC_GEN)
DC_GEN=0; declare -A DCB=(); DCB_K=""
perm_covers() {
    local i o IFS=$' \t\n'
    if [ "$DCB_K" != "$DC_GEN:${#DC_LO[@]}" ]; then
        DCB=(); DCB_K="$DC_GEN:${#DC_LO[@]}"
        for i in "${!DC_LO[@]}"; do for (( o = DC_LO[i] >> 24; o <= DC_HI[i] >> 24; o++ )); do DCB[$o]+=" $i"; done; done
    fi
    for i in ${DCB[$(( $1 >> 24 ))]}; do (( DC_LO[i] <= $1 && DC_HI[i] >= $2 )) && return 0; done
    return 1
}
# CSF gelişmiş satırı: "tcp|in|d=22,80|s=1.2.3.0/24" (yorum hariç) → ADV_PROTO ADV_DIR ADV_PORTS ADV_CIDR
adv_parse() {
    local s="${1%%#*}" k v f=()
    s="${s//[[:space:]]/}"
    [[ "$s" == *"|"* ]] || return 1
    ADV_PROTO=""; ADV_DIR=""; ADV_PORTS=""; ADV_CIDR=""; ADV_PT=""
    IFS='|' read -ra f <<< "$s"
    ADV_PROTO="${f[0]}"; ADV_DIR="${f[1]}"
    # CSF'in okuma sırası (csf.pl linefilter, 16.33): yön alanından sonraki ilk s= / d= alanı PORT, sonraki s= / d= alanı adres.
    # İlk alan adresse ("tcp|in|s=IP") port doğrulaması düşer ve CSF satırı hiç yüklemez (ölçüldü: kural kurulmuyor).
    local pf=0
    for k in "${f[@]:2}"; do
        [[ "$k" == [sd]=* ]] || continue
        v="${k#*=}"
        if [ "$pf" = 0 ]; then [[ "$v" =~ $CIDR4_RE ]] && return 1; ADV_PORTS="$v"; ADV_PT="${k:0:1}"; pf=1
        elif [[ "$v" =~ $CIDR4_RE ]]; then ADV_CIDR="$v"; break; fi
    done
    [[ "$ADV_PROTO" =~ ^[a-z]+$ ]] || ADV_PROTO="?"
    [[ "$ADV_DIR" =~ ^[a-z]+$ ]] || ADV_DIR="?"
    [[ "$ADV_PORTS" =~ ^[0-9,:_-]*$ ]] || ADV_PORTS=""
    [ -n "$ADV_CIDR" ]
}
# /8'den geniş aralık (0.0.0.0/0 gibi): gelişmiş satırda "herkes" demek — sunucu geneli port kuralı,
# belirli bir IP'ye ya da müşteriye ait değil
adv_wide() { [[ "$1" == */* ]] && [ "${1#*/}" -lt 8 ]; }
# csf.deny'deki /23 ve daha geniş aralıklar (bir blok ya da ağın üstündeki ban): tablolar "… içinde" der
wide_load() {
    local i
    WD_LO=(); WD_HI=(); WD_TXT=()
    for i in "${!DC_TXT[@]}"; do
        [ "${DC_TXT[i]#*/}" -le 23 ] || continue
        WD_LO+=("${DC_LO[i]}"); WD_HI+=("${DC_HI[i]}"); WD_TXT+=("${DC_TXT[i]}")
    done
}
under_of() {     # LO HI KENDİSİ → REPLY = kapsayan daha geniş aralık (yoksa boş)
    local i
    if [ -n "${UNDER_M[$3]+x}" ] && [ "$UNDER_S" = "${#WD_LO[@]}" ]; then REPLY="${UNDER_M[$3]}"; [ -n "$REPLY" ]; return; fi   # under_prep
    REPLY=""
    for i in "${!WD_LO[@]}"; do
        [ "${WD_TXT[i]}" = "$3" ] && continue
        (( WD_LO[i] <= $1 && WD_HI[i] >= $2 )) && { REPLY="${WD_TXT[i]}"; return 0; }
    done
    return 1
}
# under_prep CIDR… → UNDER_M[cidr] = under_of'un cevabı, hepsi tek awk geçişinde (1.16.54): durum çıktısı her ban satırı için bütün geniş
# banları bash döngüsünde tarıyordu (ölçek bekçisinde 4,3 kat). Sıra ve kural under_of'unkiyle aynı: WD sırasıyla ilk kapsayan, kendisi hariç
declare -A UNDER_M=(); UNDER_S=""
under_prep() {
    local IFS=$' \t\n' c i a; [ "$UNDER_S" = "${#WD_LO[@]}" ] || { UNDER_M=(); UNDER_S="${#WD_LO[@]}"; }
    [ $# -gt 0 ] || return 0
    while read -r c a; do [ -n "$c" ] && UNDER_M[$c]="${a#-}"; done < <(
        { for i in "${!WD_LO[@]}"; do echo "W ${WD_LO[i]} ${WD_HI[i]} ${WD_TXT[i]}"; done; printf 'C %s\n' "$@"; } | LC_ALL=C awk '
            $1 == "W" { n++; L[n] = $2 + 0; H[n] = $3 + 0; X[n] = $4; next }
            $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ { c = $2; b = 32; ip = c; j = index(c, "/"); if (j) { b = substr(c, j + 1) + 0; ip = substr(c, 1, j - 1) }
                if (b < 1 || b > 32) next
                split(ip, o, "."); v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; z = 2 ^ (32 - b); lo = v - v % z; hi = lo + z - 1; r = "-"
                for (k = 1; k <= n; k++) if (X[k] != c && L[k] <= lo && H[k] >= hi) { r = X[k]; break }
                print c, r }')
}
temp_covers() {  # LO HI → aktif bir geçici CIDR ban bu aralığı kapsıyor mu?
    local i
    for i in "${!TC_LO[@]}"; do (( TC_LO[i] <= $1 && TC_HI[i] >= $2 )) && return 0; done
    return 1
}
perm_added()   { [ "$DRY" = 1 ] || deny_has "$1"; }                   # csf -d gerçekten yazdı mı?
cnt_add()        { [ "$DRY" = 1 ] || echo "$1" >> "$SAYAC_FILE"; }      # sayaç: kuru çalıştırmada yazılmaz
cnt_del_prefix() { [ "$DRY" = 1 ] || sed -i "\\#^${1//./\\.} #d" "$SAYAC_FILE"; }   # anahtar blok öneki (a.b.c) ya da CIDR
temp_added() {   # CIDR → csf -td gerçekten tuttu mu? Sayaç kaydı buna bağlı, kaybolmasın diye iki yoldan bakılır.
    [ "$DRY" = 1 ] && return 0
    # Önce kanıt: kayıt CSF'in geçici listesindeyse tuttu. Sonra csf'in kendi ret satırları ("deny failed: …", "failed: …");
    # çıktıdaki her "failed" değil — perl'ün yerel ayar uyarısı ("Setting locale failed") da geçer (ölçüldü) ve banı
    # başarısız saydırıyordu.
    tb_present "$1" && return 0
    [[ "$CSF_OUT" =~ (^|$'\n')(deny\ )?failed: ]] && return 1
    [[ "$CSF_OUT" =~ (not\ a\ valid|servers\ addresses) ]] && return 1
    [[ "$CSF_OUT" == *blocked* ]] && return 0      # "... blocked on port" / "already temporarily blocked"
    # dosya okunamıyorsa CSF'in kendi listesine sorulur (önce "tuttu" sayılıyordu: izleme kaydı yanlış yazılabilirdi)
    [ ! -r "$CSF_VAR/csf.tempban" ] && "$CSF_BIN" -t 2>/dev/null 9>&- | grep -qF " $1 "
}
LFD_RN=0; RF_JOBS=""   # turun kaydı (run olayı): lfd yeniden başlatma sayısı, yapılan yenileme işleri (svc, cloud, cdn, bkl, geo, imu)
lfd_restart() {  # lfd'yi yeniden başlat; ASN setlerini lfd doldurur (kilit ona geçmesin). Tur süresini uzatır: sayılır
    LFD_RN=$(( LFD_RN + 1 ))
    systemctl restart lfd 2>/dev/null 9>&- || service lfd restart >/dev/null 2>&1 9>&-
}
csf_run() {      # csf'i çalıştır, çıktıyı log'a yaz, CSF_OUT'ta sakla (csf hata durumunda da 0 döner)
    if [ "$DRY" = 1 ]; then
        case "$1" in -d|-dr|-td|-tr) echo "      [dry-run] csf $*"; CSF_OUT=""; return 0 ;; esac
    fi
    local c0; c0=$(date +%s%N)
    [ "$1" = -r ] && hits_capture       # yükleme banlı blok sayaçlarını siler: önce okunur
    CSF_OUT=$("$CSF_BIN" "$@" 2>&1 9>&-)
    tb_reset                        # geçici liste değişmiş olabilir: sonraki okuyucu dosyayı yeniden okur
    CSF_TN[$1]=$(( ${CSF_TN[$1]:-0} + 1 )); CSF_TMS[$1]=$(( ${CSF_TMS[$1]:-0} + ($(date +%s%N) - c0) / 1000000 ))
    log_flush                       # csf çıktısı dosyaya doğrudan yazılıyor: önce bağlam satırları
    [ -n "$CSF_OUT" ] && printf '%s\n' "$CSF_OUT" >> "$LOG_FILE"
}

# ── Event log (JSON lines) — WHM eklentisi ve --status buradan okur ─────────
jstr() {         # dizgi → REPLY = JSON dizgisi (tırnaklı, kaçışlı)
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//[[:cntrl:]]/ }"
    REPLY="\"$s\""
}
# Banı koyduran olay türleri — TEK TANIM (1.15.134). Banın IP'leri ve sebebi yalnız bu türlerden okunur: aynı aralığa sonradan
# yazılan ban altında ihlal / açık servis kaydının IP'leri banın IP'leri değildir. Önce dört yerde dört ayrı liste vardı ve
# ev_ips_of türe hiç bakmıyordu: ihlal kaydından sonra "kaldır + geri yükle" ihlal eden IP'leri csf.deny'ye yazabiliyordu
EV_BAN_TYPES="add24|promote|temp24|manual_ban|manual_change|lfd_netblock"   # lfd_netblock: lfd'nin ağ banı (1.15.178)
# Öteki olay türü kümeleri de burada — TEK TANIM (T-3, 1.15.160); panel durum çıktısındaki "evtypes"tan okur (önce panelde ayrı
# BAN_TYPES / BAN_IPS_TYPES / NEW_TYPES dizileri, motorda uyarı türleri üç yerde elle yazılıydı):
#   EV_IPS_TYPES  banın IP'lerini taşıyanlar (koyan + kaldıran: kaldırma kaydı banın IP'lerini kopyalar)
#   EV_WARN_TYPES Kontrol edilecekler'e satır açan tespit uyarıları
#   EV_NEW_TYPES  panelin "yeni" noktası (son ziyaretten beri gelen ban / tespit)
EV_IPS_TYPES="$EV_BAN_TYPES|manual_unban|expire|limit_gone"
EV_WARN_TYPES="warnpfx|warn16|warn16t|skip_wl"
#   EV_FAIL_TYPES  arıza başladı (health_fail ya da kaynağın kendi türü); 1.16.27'den beri "yeni" sayılır (önce Geçmiş'te dikkat işaretli
#                  olduğu hâlde ne yeni noktası ne son ziyaret şeridinde sayısı vardı)
EV_FAIL_TYPES="health_fail|cloud_fail|svc_fail|geo_fail|ripe_fail|net_fail|own_fail|imu_fail|cdn_fail|bkl_fail|svcx_fail"
EV_NEW_TYPES="add24|promote|temp24|$EV_WARN_TYPES|manual_ban|limit_gone|allow_viol|part_open|under_ban|lfd_netblock|$EV_FAIL_TYPES"
#   EV_HEALTH_TYPES sağlık kaydının olayları (1.16.18, health_rec): arıza başladı (EV_FAIL_TYPES), düzeldi (health_ok)
EV_HEALTH_TYPES="$EV_FAIL_TYPES|health_ok"
# Birimin SON KARARI sayılan olaylar (ban, kaldırma, bitiş): "son karardan beri yeni tekil" denetimi ve dağınık yolun sayımı aynı
# kümeyi kullanır (önce iki yerde elle yazılıydı; S10, 1.17.15)
EV_DECIDE_TYPES="temp24|add24|promote|manual_ban|manual_unban|expire|limit_gone"
json_ips() {     # stdin: JSON parçası (olay satırı, IP nesneleri dizisi) → stdout: "ip" alanlarının değerleri, satır satır (TEK desen)
    grep -oE '"ip":"[0-9.]+"' | cut -d'"' -f4
}
ev_ips_of() {    # CIDR → REPLY = olay kaydında o aralığın banını koyduran son kaydın IP listesi (JSON dizisi "[…]", yoksa boş). Ban kaldırılırken
    # kaldırma olayına kopyalanır: asıl ban kaydı, ban artık durmadığı için saklama süresinde silinir; "neden banlanmıştı"
    # sorusunun cevabı kaldırma kaydında kalsın. JSON dizgileri içindeki köşeli parantez ve kaçışlar sayılmaz.
    REPLY=""
    [ -r "$EVENTS_FILE" ] || return 0
    REPLY=$(grep -F "\"cidr\":\"$1\"" "$EVENTS_FILE" 2>/dev/null | grep -E "\"type\":\"($EV_BAN_TYPES)\"" | grep -F '"ips":[{' | tail -n 1 | awk '{
        i = index($0, "\"ips\":["); if (!i) exit
        s = substr($0, i); d = 0; q = 0; e = 0
        for (j = 7; j <= length(s); j++) { c = substr(s, j, 1)
            if (q) { if (e) e = 0; else if (c == "\\") e = 1; else if (c == "\"") q = 0; continue }
            if (c == "\"") q = 1; else if (c == "[") d++; else if (c == "]") { d--; if (d == 0) { print substr(s, 7, j - 6); exit } } } }')
}
ev() {           # TYPE CIDR [anahtar=HAZIR_JSON ...]
    [ "$DRY" = 1 ] && return 0
    local line kv ts
    printf -v ts '%(%s)T' -1
    line="{\"t\":$ts,\"type\":\"$1\""
    if [ -n "$2" ]; then jstr "$2"; line+=",\"cidr\":$REPLY"; fi
    shift 2
    for kv in "$@"; do line+=",\"${kv%%=*}\":${kv#*=}"; done
    printf '%s}\n' "$line" >> "$EVENTS_FILE" 2>/dev/null
}
# ── İzinli IP'den ihlal: Geçmiş'e kalıcı kayıt ───────────────────────────────────────────────────────
# Kontrol edilecekler'deki izinli / yoksayılan / sunucunun kendi IP'si satırları her turda lfd günlüğünden yeniden
# hesaplanır ve kontrol süresi (REVIEW_DAYS) bitince kaybolur. Burada her IP için günde bir olay (allow_viol) yazılır:
# hangi servise, son 24 saatte kaç kez, tür (b ban işlemiyor / i lfd yoksaydı / y yoksayılıyor / s sunucu IP'si),
# izin ya da yoksayma kaynağı, lfd'nin son sebebi. Deneme turu yazmaz. Gün damgası allowviol.seen dosyasında.
allow_viol_events() {
    [ -n "$LFD_LOG" ] || return 0     # deneme turu da hesaplar ve bildirimi gösterir; olay ve gün işareti yazmaz
    local seenf="$(dirname "$SAYAC_FILE")/allowviol.seen" i ip k src kind sj rj kt
    local -a new=(); local -A SEEN=(); local -A CLSM=(); AV_MAIL=()
    [ -r "$seenf" ] && while read -r ip k; do [ "$k" = "$TODAY" ] && SEEN[$ip]=1; done < "$seenf"
    allow_atk_load $(( $(date +%s) - 86400 ))          # son 24 saat: olay günde bir, sayı o güne ait
    cls_map < <(for i in "${!AA_IP[@]}"; do printf 'av%s|%s\n' "$i" "${AA_R[i]}"; done)
    for i in "${!AA_IP[@]}"; do
        ip="${AA_IP[i]}"; [ -n "${SEEN[$ip]}" ] && continue
        # panelde yoksaydığınız IP (ya da onu içine alan aralık): Kontrol edilecekler'de görünmez, olay ve bildirim de yazılmaz
        ign_covers "$ip" && continue
        if [ "${AA_F[i]:-0}" = 2 ]; then kind=s; elif [ "${AA_K[i]}" = b ]; then kind=b; elif [ "${AA_F[i]:-0}" = 1 ]; then kind=i; else kind=y; fi
        wl_label "${AA_W[i]}"; src="$REPLY"; [ -n "$src" ] || src="${AA_S[i]}"   # izin kaydı yorumuyla (panelle aynı)
        jstr "$src"; sj="$REPLY"; jstr "${AA_R[i]}"; rj="$REPLY"
        ev allow_viol "$ip" "svc=\"${CLSM[av$i]:-other}\"" "n=${AA_N[i]}" "kind=\"$kind\"" "src=$sj" "why=$rj"
        log "$(m "$M_AVIOL" "$ip" "${CLSM[av$i]:-other}" "${AA_N[i]}")"
        # mail ve Slack satırı panelin satırıyla aynı bilgiler: IP, hostname, sahibi (IP / Hostname / Sebep tablosu), servis,
        # kaç kez, durum, izin ya da yoksayma kaydı (yorumuyla), lfd'nin son kaydı ve zamanı, sunucu IP'sinde denenen hesaplar
        kt="M_AVK_$kind"; local avh="-" avo="" avw acc
        ptr_lookup "$ip"; [ -n "$REPLY" ] && avh="${REPLY%.}"
        owner_lookup "$ip"; avo="$OWN_LONG"
        local avs="$src"; [ "$kind" = s ] && avs=""; [ -n "$avs" ] && { wl_short "$avs"; avs="$REPLY"; }; svc_names "${CLSM[av$i]:-other}"     # sunucu IP'sinde tür kaynağı zaten söylüyor (panelle aynı)
        avw="$REPLY · $(m "$M_AV_N" "${AA_N[i]}") · ${!kt}${avs:+ · $(m "$M_AV_SRC" "$avs")}"
        [ -n "${AA_R[i]}" ] && avw+=" · $(m "$M_AV_LAST" "${AA_R[i]}" "$(stamp_text "@${AA_T[i]:-0}"; printf '%s' "$REPLY")")"
        acct_text "$ip" "${AA_R[i]}" "$ACCT_ROW"; [ -n "$REPLY" ] && avw+=" · $REPLY"   # günlüklerde neyi denediği (posta, SSH, FTP, cPanel, web)
        avw=$(tr -s ' ' <<< "${avw//$'\t'/ }")      # tabloda alan ayıracı iki boşluk: alan içinde çift boşluk kalmasın
        AV_MAIL+=("   - $ip  $avh  ${avo:+[$avo]  }$avw")   # mail (IE_REVIEW) ve Slack (IC_REVIEW)
        new+=("$ip")
    done
    [ "$DRY" = 1 ] || { for ip in "${!SEEN[@]}"; do printf '%s %s\n' "$ip" "$TODAY"; done; for ip in "${new[@]}"; do printf '%s %s\n' "$ip" "$TODAY"; done; } > "$seenf" 2>/dev/null
}
pb_load() {      # eklentinin kısmi banları (csf.deny gelişmiş satırları; bölünmüş olanlar tek kayıt) → PB_P TCP portları, PB_U UDP portları
    # (1.15.134: önce ikisi tek listedeydi; sağlayıcı banı kapsaması UDP portunu TCP listesinde arıyordu), PB_S servis,
    local pl   # PB_X ek portlar, PB_D tarih (RE_DATE)
    declare -gA PB_P=() PB_U=() PB_S=() PB_D=() PB_X=()
    while IFS= read -r pl; do
        adv_parse "$pl" || continue
        PB_P[$ADV_CIDR]+=""                                           # anahtar her kısmi banda (yalnız UDP kapatan ban da listede)
        if [ "$ADV_PROTO" = udp ]; then PB_U[$ADV_CIDR]+="${PB_U[$ADV_CIDR]:+,}$ADV_PORTS"
        else PB_P[$ADV_CIDR]+="${PB_P[$ADV_CIDR]:+,}$ADV_PORTS"; fi
        [[ "$pl" =~ $RE_SV ]] && PB_S[$ADV_CIDR]="${BASH_REMATCH[1]}"
        [[ "$pl" =~ $RE_PO ]] && PB_X[$ADV_CIDR]="${BASH_REMATCH[1]}"
        [[ "$pl" =~ $RE_DATE ]] && PB_D[$ADV_CIDR]="${BASH_REMATCH[1]}"
    done < <(grep -F '# csf_autogroup:' "$DENY_FILE" 2>/dev/null | grep -F '|')
}
# Açık servis: kısmi ban yalnız seçilen servisleri kapatıyor, bandan sonra açık kalan servislere blok (/24) ya da ağ eşiği kadar
# ihlal geldi. Kontrol edilecekler'deki satır (part_open) da her turda yeniden hesaplanır; burada aralık başına günde bir olay.
part_open_events() {
    # deneme turu da hesaplar ve bildirimi gösterir; olay (ev) ve gün işareti yazılmaz
    local seenf="$(dirname "$SAYAC_FILE")/partopen.seen" c k pa aan aat ps
    local -a new=(); local -A SEEN=(); PO_MAIL=()
    [ -r "$seenf" ] && while read -r c k; do [ "$k" = "$TODAY" ] && SEEN[$c]=1; done < "$seenf"
    pb_load
    for c in "${!PB_P[@]}"; do
        [ -n "${SEEN[$c]}" ] && continue
        pa=0; [ -n "${PB_D[$c]}" ] && pa=$(LC_ALL=C date -d "${PB_D[$c]}" +%s 2>/dev/null || echo 0)
        { [ "$pa" -gt 0 ] && cidr_range "$c"; } || continue
        # Kontrol edilecekler satırıyla aynı pencere: kısmi bandan sonra ve son REVIEW_DAYS içinde konan tekiller
        local rvw=$(( $(date +%s) - REVIEW_DAYS * 86400 )); [ "$pa" -lt "$rvw" ] && pa=$rvw
        # tekiller doğrudan csf.deny'den (turda SINGLE_NOTE yok; parse_deny turun blok sayaçlarını ikinci kez artırırdı)
        attack_json "$R_LO" "$R_HI" "$pa" "${PB_S[$c]}" < <(
            awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print $1 "|" substr($0, length($1) + 1) }' "$DENY_FILE" 2>/dev/null
            bl_tlines)
        ps="$REPLY"; aan=$(grep -oE ':[0-9]+' <<< "$ps" | tr -d ':' | awk '{ s += $1 } END { print s + 0 }')
        part_thr "$c"; [ "$aan" -ge "$REPLY" ] || continue
        ign_covers "$c" && continue
        ev part_open "$c" "svc=\"${PB_S[$c]}\"" "extra=\"${PB_X[$c]}\"" "since=$ps" "n=$aan"
        log "$(m "$M_POPEN" "$c" "$aan")"; new+=("$c")
        # panelin satırıyla aynı: aralık, kapalı servisler, açık servislere ihlal (servis başına), sahibi
        local pos="" pk pn pcl
        while IFS=: read -r pk pn; do [ -n "$pk" ] || continue; svc_names "$pk"; pos+="${pos:+, }$REPLY $pn"; done < <(grep -oE '"[a-z0-9_]+":[0-9]+' <<< "$ps" | tr -d '"')
        svc_names "${PB_S[$c]}"; pcl="$REPLY"; xports_names "${PB_X[$c]}"; rule_text svc "$pcl${REPLY:+${pcl:+, }$REPLY}"; pcl="$REPLY"
        PO_MAIL+=("$c -> $(m "$M_POPEN_L" "$pcl" "$aan")${pos:+ ($pos)}")
        if [ "${c##*/}" -lt 24 ] 2>/dev/null && [[ "$c" == */* ]]; then owner_rng "$c"; [ -n "$REPLY" ] && PO_MAIL+=("${REPLY%$NL}")
        else owner_lookup "${c%/*}"; [ -n "$OWN_LONG" ] && PO_MAIL+=("$(m "$M_OWNER" "$OWN_LONG")"); fi
    done
    [ "$DRY" = 1 ] || { for c in "${!SEEN[@]}"; do printf '%s %s\n' "$c" "$TODAY"; done; for c in "${new[@]}"; do printf '%s %s\n' "$c" "$TODAY"; done; } > "$seenf" 2>/dev/null
}
# ── Ban altında ihlal: Geçmiş'e kalıcı kayıt ─────────────────────────────────────────────────────────────────────────────
# Kapsama (aralık banı, kısmi ban, sağlayıcı / ülke banı, kiralık liste) bir servisi kapatırken lfd o servise ihlalden yeni bir tekil
# banladıysa (cov_decide "under"; sgl_elig → SGL_U) tekil eşiklere sayılmaz, burada ayrı olay olur (under_ban): kapsama başına günde
# bir, yalnız daha önce bildirilmemiş IP'lerle (yeni IP yoksa yinelenmez). İşaret dosyası under.seen: "gün<TAB>IP'ler<TAB>anahtar".
# Banın anında csf -r çalışıyorsa söylenir: yükleme sırasında güvenlik duvarı kısa süre açık kalır (ölçüldü, CSF 16.33: ~2,7 sn).
# Kaynak tur kayıtları (run olayının csfr / csfr_t alanları: turun kendi yüklemeleri ve izinli servis aracınınki) ve süren tur.
under_events() {
    UB_MAIL=(); UB_N=0
    sgl_elig
    local seenf="$(dirname "$SAYAC_FILE")/under.seen" ip key t0 d s x nw kd nm cnt cr crt cd cds q tb b desc
    csfr_trim
    local -A UK=() UT=() SD=() SI=()
    for ip in "${!SGL_U[@]}"; do t0="${SGL_U[$ip]%%|*}"; key="${SGL_U[$ip]#*|}"; UK[$key]+=" $ip"; UT[$key]="$t0"; done
    [ -r "$seenf" ] && while IFS=$'\t' read -r d s x; do [ -n "$x" ] && { SD[$x]="$d"; SI[$x]="$s"; }; done < "$seenf"
    [ "${#UK[@]}" -gt 0 ] && csfr_wins
    while IFS= read -r key; do
        [ -n "$key" ] || continue
        kd="${key%%:*}"; nm="${key#*:}"; nm="${nm%%|*}"
        case "$kd" in ban|temp|part) ign_covers "$nm" && continue ;; esac     # susturulan aralık: olay ve bildirim yok
        nw=""; cnt=0; cr=0; crt=0; cd=0; cds=""
        for ip in $(printf '%s\n' ${UK[$key]} | sort -V); do
            [[ " ${SI[$key]} " == *" $ip "* ]] && continue
            ign_covers "$ip" && continue
            nw+=" $ip"; cnt=$((cnt + 1))
            if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then tb="${SGL_T[$ip]:-0}"; q="${SINGLE_NOTE[$ip]}"; else tb="${TEL_T[$ip]:-0}"; q="${TEL_NOTE[$ip]}"; fi
            csfr_hit "$tb" && { cr=$((cr + 1)); [ "$REPLY" -gt "$crt" ] && crt=$REPLY; }
            cdn_hit "$ip" "$q" && { cd=$((cd + 1)); [[ ", $cds, " == *", $REPLY, "* ]] || cds+="${cds:+, }$REPLY"; }
        done
        [ "$cnt" -gt 0 ] || continue
        [ "${SD[$key]}" = "$TODAY" ] && continue                             # kapsama başına günde bir: kalanlar yarın
        t0="${UT[$key]}"; cov_text "$key"; desc="$REPLY"
        ip_lines "$nw" mix 1; x="$REPLY"
        cov_parts "$key"; jstr "$nm"; b="$REPLY"
        case "$kd" in ban|temp|part) d="$nm" ;; *) d="" ;; esac
        # alanlar Kontrol edilecekler satırıyla aynı: ck tür, cn ad, cm kip, tcp / udp kapattığı portlar, since kapsamanın başlangıcı
        # sebepler (ikisi de ölçülen olay; mail, Slack ve panel aynı alanlardan): csfr / cr_t / cr_iv — banın sayım penceresinde CSF
        # yeniden yüklendi (kaç IP, en son yükleme, pencere dk); cdn / cdn_s — hedeflenen site CDN arkasında (kaç IP, "site (kim)")
        jstr "$cds"
        ev under_ban "$d" "ck=\"$kd\"" "cn=$b" "cm=\"$CVM\"" "tcp=\"$CVT\"" "udp=\"$CVU\"" "since=$t0" "n=$cnt" "csfr=$cr" "cr_t=$crt" "cr_iv=$(( CW_IV / 60 ))" "cdn=$cd" "cdn_s=$REPLY" "total=$IPS_TOTAL" "ips=$IPS_J"
        log "$(m "$M_UNDER" "$desc" "$cnt")"
        UB_MAIL+=("$(m "$M_UNDER_L" "$desc" "$(stamp_text "@$t0"; printf '%s' "$REPLY")" "$cnt")")
        [ "$cr" -gt 0 ] && UB_MAIL+=("$(m "$M_UNDER_CSFR" "$cr" "$(( CW_IV / 60 ))" "$(stamp_text "@$crt"; printf '%s' "$REPLY")" "$([ "$kd" = cl ] && printf '%s' "$M_UNDER_CSFR_CL")")")
        [ "$cd" -gt 0 ] && UB_MAIL+=("$(m "$M_UNDER_CDN" "$cd" "${cds//(other)/($M_CDN_OTHER)}")")
        UB_MAIL+=("${x%$NL}"); UB_N=$((UB_N + cnt))
        SD[$key]="$TODAY"; SI[$key]+="$nw"
    done < <(printf '%s\n' "${!UK[@]}" | sort)
    # işaretler yalnız yürürlükteki kapsamalar için tutulur (kapsama kalkınca defterle birlikte düşer)
    [ "$DRY" = 1 ] && return 0          # deneme turu hesaplar ve bildirimi gösterir; olay (ev) ve işaret yazılmaz
    cov_load
    for key in "${!SD[@]}"; do [ -n "${COV_T[$key]+x}" ] && printf '%s\t%s\t%s\n' "${SD[$key]}" "${SI[$key]# }" "$key"; done > "$seenf" 2>/dev/null
    return 0
}
# ── HTML mail ───────────────────────────────────────────────────────────────
# Bütün mailler HTML + düz metin (multipart/alternative, UTF-8) olarak sendmail'e verilir; HTML
# göstermeyen istemci düz metni gösterir. sendmail ya da base64 yoksa eskisi gibi "mail" ile
# yalnız düz metin gider. Masaüstü Outlook HTML'i Word motoruyla çizer: div boşluklarını ve
# yuvarlak köşeleri yok sayar. Bu yüzden boşluklar hep tablo hücresinde, düğme ve çubuklar tabloyla.
# Başlıktaki ikon maile gömülü PNG (cid:), dışarıdan resim indirilmez.
SENDMAIL_BIN="${SENDMAIL_BIN:-/usr/sbin/sendmail}"
MAIL_ICON="${MAIL_ICON:-$SELF_DIR/whm/assets/mail-icon.png}"
PANEL_BASE=""
H_FONT="-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
H_MONO="Consolas,Menlo,monospace"
H_TH="color:#5f6776;font-size:11px;text-transform:uppercase;letter-spacing:.04em"
H_SP="<tr><td height=\"12\" style=\"height:12px;font-size:0;line-height:0;\">&nbsp;</td></tr>"
h_esc() { local s="$1"; s="${s//&/&amp;}"; s="${s//</&lt;}"; s="${s//>/&gt;}"; s="${s//\"/&quot;}"; REPLY="$s"; }
h_box() {        # STİL İÇERİK → REPLY = tam genişlikte tek hücre (boşluk Outlook'ta da çalışsın diye td'de)
    REPLY="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr><td style=\"font-family:$H_FONT;$1\">$2</td></tr></table>"
}
h_card() {       # BAŞLIK İÇ_HTML [bad|warn] [ALT_BAŞLIK] → REPLY = kart
    local bd="#e6e8ef" tc="#111827" t out pb=10px
    case "$3" in bad) bd="#fdba74"; tc="#c2410c" ;; warn) bd="#fde68a"; tc="#b45309" ;; esac   # ciddi / dikkat (panelin önem renkleri)
    [ -n "$4" ] && pb=2px
    h_esc "$1"; h_box "padding:14px 18px $pb;font-size:14px;font-weight:700;color:$tc;" "$REPLY"; out="$REPLY"
    if [ -n "$4" ]; then h_esc "$4"; h_box "padding:0 18px 10px;font-size:12px;color:#5f6776;" "$REPLY"; out+="$REPLY"; fi
    out+="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr><td height=\"1\" style=\"height:1px;border-top:1px solid #eef0f3;font-size:0;line-height:0;\">&nbsp;</td></tr></table>"
    REPLY="<tr><td bgcolor=\"#ffffff\" style=\"background:#ffffff;border:1px solid $bd;border-radius:12px;\">$out$2</td></tr>$H_SP"
}
h_bar() {        # YÜZDE RENK → REPLY = 8 px yüksekliğinde doluluk çubuğu (iki hücre)
    local pc="$1" c=""
    [ "$pc" -gt 100 ] && pc=100
    [ "$pc" -gt 0 ] && c+="<td width=\"$pc%\" bgcolor=\"$2\" style=\"background:$2;height:8px;font-size:0;line-height:0;\">&nbsp;</td>"
    [ "$pc" -lt 100 ] && c+="<td bgcolor=\"#f3f4f6\" style=\"background:#f3f4f6;height:8px;font-size:0;line-height:0;\">&nbsp;</td>"
    REPLY="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr>$c</tr></table>"
}
h_usage() {      # KALICI_DOLU KALICI_SINIR GEÇİCİ_DOLU GEÇİCİ_SINIR [7_GÜN_ÖNCE] → REPLY = doluluk kartı
    local out="" i used lim lab pc col note pt
    for i in 1 2; do
        if [ "$i" = 1 ]; then used=$(num "$1"); lim=$(num "$2"); lab="$M_H_PERM"; col="#4338ca"; note="${5:+ · $(m "$M_H_AGO" "$5")}"
        else used=$(num "$3"); lim=$(num "$4"); lab="$M_H_TEMP"; col="#b45309"; note=""; fi
        [ "$lim" -gt 0 ] || continue
        pt=0; [ -n "$out" ] && pt=14px
        pc=$(( used * 100 / lim )); [ "$pc" -ge "$LIST_WARN_PCT" ] && col="#c2410c"   # liste doluyor: ciddi (kırmızı yalnız engel)
        [ "$pc" -lt 1 ] && [ "$used" -gt 0 ] && pc=1
        out+="<tr><td style=\"font-family:$H_FONT;font-size:13px;font-weight:600;padding:$pt 0 6px;\">$lab</td><td align=\"right\" style=\"font-family:$H_FONT;font-size:13px;color:#4b5563;padding:$pt 0 6px;\">$(m "$M_H_LINES" "$used" "$lim" "$(( used * 100 / lim ))")<span style=\"color:#5f6776;\">$note</span></td></tr>"
        h_bar "$pc" "$col"; out+="<tr><td colspan=\"2\">$REPLY</td></tr>"
    done
    REPLY=""
    [ -n "$out" ] && REPLY="<tr><td bgcolor=\"#ffffff\" style=\"background:#ffffff;border:1px solid #e6e8ef;border-radius:12px;padding:16px 18px;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\">$out</table></td></tr>$H_SP"
}
h_doc() {        # BAŞLIK ALT_BAŞLIK GÖVDE(kart satırları) → REPLY = tam belge
    local t s foot="" ic
    h_esc "$1"; t="$REPLY"; h_esc "$2"; s="$REPLY"
    if [ -r "$MAIL_ICON" ]; then ic="<img src=\"cid:agicon\" width=\"40\" height=\"40\" alt=\"\" style=\"display:block;border:0;width:40px;height:40px;\">"
    else ic="<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\"><tr><td width=\"40\" height=\"40\" bgcolor=\"#4338ca\" style=\"background:#4338ca;border-radius:11px;font-size:0;\">&nbsp;</td></tr></table>"; fi
    if [ -n "$PANEL_BASE" ]; then
        h_esc "$PANEL_BASE"
        foot="<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" align=\"center\"><tr><td bgcolor=\"#4338ca\" style=\"background:#4338ca;border-radius:9px;padding:10px 20px;\"><a href=\"$REPLY\" style=\"font-family:$H_FONT;color:#ffffff;text-decoration:none;font-size:13px;font-weight:600;\">$M_H_PANEL</a></td></tr></table>"
        h_box "padding:10px 0 0;font-size:12px;color:#5f6776;text-align:center;" "$M_H_PANELP · v$VERSION"; foot+="$REPLY"
        h_esc "$M_H_GLOSS"; h_box "padding:6px 0 0;font-size:11px;color:#9aa1ad;text-align:center;" "$REPLY"; foot+="$REPLY"
    else
        h_box "font-size:12px;color:#5f6776;text-align:center;" "CSF Auto-Group v$VERSION"; foot="$REPLY"
        h_esc "$M_H_GLOSS"; h_box "padding:6px 0 0;font-size:11px;color:#9aa1ad;text-align:center;" "$REPLY"; foot+="$REPLY"
    fi
    REPLY="<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>$t</title><style>td,div,span,a,b{font-family:$H_FONT;}</style></head>"
    REPLY+="<body style=\"margin:0;padding:0;background:#f4f5f9;font-family:$H_FONT;color:#111827;\" bgcolor=\"#f4f5f9\">"
    REPLY+="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" bgcolor=\"#f4f5f9\" style=\"background:#f4f5f9;\"><tr><td align=\"center\" style=\"padding:24px 12px;\">"
    REPLY+="<table role=\"presentation\" width=\"640\" cellpadding=\"0\" cellspacing=\"0\" style=\"max-width:640px;width:100%;\">"
    REPLY+="<tr><td style=\"padding:0 4px 16px;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr>"
    REPLY+="<td width=\"40\" valign=\"middle\">$ic</td>"
    REPLY+="<td valign=\"middle\" style=\"padding-left:12px;font-family:$H_FONT;\"><div style=\"font-size:18px;font-weight:700;color:#111827;\">$t</div><div style=\"font-size:13px;color:#5f6776;\">$s</div></td></tr></table></td></tr>"
    REPLY+="$3<tr><td align=\"center\" style=\"padding:8px 4px 4px;\">$foot</td></tr></table></td></tr></table></body></html>"
}
h_text() {       # BÖLÜM_METNİ → REPLY = kartın içi. Uyarı mailinin metin biçimini okur:
    # giriş paragrafı · "BLOK -> açıklama" başlıkları · "   Sahibi:/Not:" satırları · "   - IP  host  [sahip]  sebep"
    REPLY=$(printf '%s\n' "$1" | awk -v hi="$M_H_IP" -v hh="$M_H_HOST" -v hw="$M_H_WHY" \
                                     -v more="$M_H_MORE" -v mono="$H_MONO" -v ff="$H_FONT" '
        function esc(s) { gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s); gsub(/"/, "\\&quot;", s); return s }
        function box(st, c) { return "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr><td style=\"font-family:" ff ";" st "\">" c "</td></tr></table>" }
        function closet() { if (tb) { o = o "</table>"; tb = 0 } }
        function closeb() { closet(); if (inb) { o = o box("height:10px;font-size:0;line-height:0;", "&nbsp;"); inb = 0 } }
        function opent() { if (!tb) { o = o "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr><td width=\"130\" style=\"font-family:" ff ";padding:8px 8px 4px 18px;color:#5f6776;font-size:11px;text-transform:uppercase;letter-spacing:.04em;\">" hi "</td><td width=\"30%\" style=\"font-family:" ff ";padding:8px 8px 4px;color:#5f6776;font-size:11px;text-transform:uppercase;letter-spacing:.04em;\">" hh "</td><td style=\"font-family:" ff ";padding:8px 18px 4px 8px;color:#5f6776;font-size:11px;text-transform:uppercase;letter-spacing:.04em;\">" hw "</td></tr>"; tb = 1; zr = 0 } }
        BEGIN { intro = 1; o = ""; ip = "" }
        {
            l = $0; sub(/\r$/, "", l)
            if (l ~ /^[ \t]*$/) { if (intro && ip != "") { o = o box("padding:12px 18px 4px;font-size:13px;color:#4b5563;line-height:1.5;", ip); ip = "" } intro = 0; closeb(); next }
            if (intro) { ip = ip (ip != "" ? "<br>" : "") esc(l); next }
            if (l ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+ -> /) {
                closeb(); inb = 1; i = index(l, " -> ")
                o = o box("padding:10px 18px 0;", "<span style=\"font-family:" mono ";font-size:14px;font-weight:700;color:#111827;\">" esc(substr(l, 1, i - 1)) "</span> <span style=\"font-size:13px;color:#4b5563;\">" esc(substr(l, i + 4)) "</span>")
                next }
            if (l ~ /^   - /) {
                inb = 1; opent(); s = substr(l, 6); n = split(s, f, /  +/)
                own = ""; why = ""
                for (k = 3; k <= n; k++) {
                    if (f[k] ~ /^\[/) own = f[k]
                    else why = why (why != "" ? "  " : "") f[k] }
                h = (f[2] == "-" || f[2] == "") ? "<span style=\"color:#9aa1ad;\">—</span>" : esc(f[2])
                if (own != "") h = h "<br><span style=\"font-size:11.5px;color:#5f6776;\">" esc(substr(own, 2, length(own) - 2)) "</span>"
                w = esc(why)
                bg = (zr % 2) ? " bgcolor=\"#f7f8fa\"" : ""
                o = o "<tr><td valign=\"top\"" bg " style=\"padding:6px 8px 6px 18px;font-family:" mono ";font-size:12.5px;color:#4338ca;white-space:nowrap;\">" esc(f[1]) "</td><td valign=\"top\"" bg " style=\"padding:6px 8px;font-family:" ff ";font-size:12.5px;color:#4b5563;word-break:break-all;\">" h "</td><td valign=\"top\"" bg " style=\"padding:6px 18px 6px 8px;font-family:" ff ";font-size:12.5px;color:#111827;\">" w "</td></tr>"
                zr++; next }
            if (l ~ /^   \(\+[0-9]+\)/) { inb = 1; opent(); m2 = l; gsub(/[^0-9]/, "", m2); o = o "<tr><td colspan=\"3\" style=\"padding:6px 18px;font-family:" ff ";color:#5f6776;font-size:12px;\">" sprintf(more, m2) "</td></tr>"; next }
            if (l ~ /^  - /) { closet(); o = o box("padding:4px 18px;font-size:13px;", "&#8226; " esc(substr(l, 5))); next }
            if (l ~ /^   /) { closet(); sub(/^ +/, "", l); o = o box("padding:3px 18px 0;font-size:12.5px;color:#5f6776;", esc(l)); next }
            closeb(); o = o box("padding:8px 18px;font-size:13px;", esc(l))
        }
        END { if (intro && ip != "") o = o box("padding:12px 18px 12px;font-size:13px;color:#4b5563;line-height:1.5;", ip); closeb(); print o box("height:8px;font-size:0;line-height:0;", "&nbsp;") }')
}
h_subj() {       # KONU → REPLY = RFC 2047 kodlu konu (kelime sınırında ~40 baytlık parçalar, katlanmış)
    local LC_ALL=C IFS=$' \t\n' w chunk="" out="" words
    read -ra words <<< "$1"
    for w in "${words[@]}"; do
        if [ -n "$chunk" ] && [ $(( ${#chunk} + ${#w} + 1 )) -gt 40 ]; then
            out+="${out:+$NL }=?UTF-8?B?$(printf '%s' "$chunk" | base64 -w0)?="; chunk=" $w"
        else chunk+="${chunk:+ }$w"; fi
    done
    [ -n "$chunk" ] && out+="${out:+$NL }=?UTF-8?B?$(printf '%s' "$chunk" | base64 -w0)?="
    REPLY="$out"
}
# ── Slack (WHM'de tanımlı adres) ────────────────────────────────────────────
# Adres her gönderimde WHM'in dosyasından okunur, eklentide saklanmaz. cPanel'in kendi gönderici altyapısı
# (iContact) "e-posta hariç" seçeneği sunmadığı için kullanılmaz: e-posta zaten bizim HTML mailimizden gidiyor,
# iContact aynı olayı WHM'in e-posta kanalına da gönderip çift mail üretirdi (sunucuda iContact.pm ile doğrulandı).
slack_url() {    # → REPLY = WHM'deki Slack adresi (yalnız https://hooks.slack.com/ ile başlıyorsa), yoksa boş
    REPLY=$(awk '$1 == "CONTACTSLACK" { print $2; exit }' "$WWWACCT_SHADOW" 2>/dev/null)
    [[ "$REPLY" =~ ^https://hooks\.slack\.com/[A-Za-z0-9/_-]+$ ]] || REPLY=""
}
slack_esc() {    # METİN → REPLY: Slack biçimi için & < > kaçışlanır, JSON için \ " ve satır sonu \n olur
    local t="$1"
    t="${t//&/&amp;}"; t="${t//</&lt;}"; t="${t//>/&gt;}"
    t="${t//\\/\\\\}"; t="${t//\"/\\\"}"; t="${t//$'\r'/}"; t="${t//$'\t'/  }"; t="${t//$'\n'/\\n}"; t="${t//[[:cntrl:]]/ }"
    REPLY="$t"
}
slack_send() {   # KONU METİN [RENK] → 0 gönderildi. Adres komut satırına yazılmaz (ps'te görünmesin): curl -K - ile stdin'den
    # WHM'in kendi Slack mesajları gibi: solda renkli çizgili kart (attachment); bildirimde "fallback" görünür
    local url tmp rc col="${3:-#4338ca}" ttl body fb
    slack_url; url="$REPLY"
    [ -n "$url" ] || { IC_OUT="$M_IC_NOSLACK"; return 1; }
    command -v curl >/dev/null 2>&1 || { IC_OUT="curl yok"; return 1; }
    tmp=$(mktemp) || return 1; chmod 600 "$tmp"
    slack_esc "*[$(hostname 2>/dev/null || echo "$HOSTNAME")] $1*"; ttl="$REPLY"
    slack_esc "$2"; body="$REPLY"
    slack_esc "[$(hostname 2>/dev/null || echo "$HOSTNAME")] $1"; fb="$REPLY"
    [[ "$col" =~ ^#[0-9a-fA-F]{6}$ ]] || col="#4338ca"
    printf '{"attachments":[{"color":"%s","fallback":"%s","text":"%s\\n%s","mrkdwn_in":["text"]}]}' "$col" "$fb" "$ttl" "$body" > "$tmp"
    IC_OUT=$(printf 'url = "%s"\n' "$url" | curl -sS -m 20 -X POST -H 'Content-Type: application/json' --data-binary "@$tmp" -K - 2>&1 9>&-); rc=$?
    rm -f "$tmp"
    [ "$rc" = 0 ] && [ "$IC_OUT" = ok ] && return 0
    [ "$rc" = 0 ] && rc=1
    return $rc
}
ic_send() {      # OLAY KONU METİN → 0 gönderildi (IC_OUT = çıktı). Olay adı şimdilik yalnız günlük için.
    local subj="[CSF Auto-Group] $2" txt="$3" rc
    if [ "$DRY" = 1 ]; then echo "      [dry-run] Slack: $subj"; return 0; fi
    subj="${subj//[$'\r\n\f']/ }"
    (( ${#txt} > 3500 )) && txt="${txt:0:3500} …"
    # renk (panelin görsel dili): sağlık sorunu ve dolan kalıcı liste ciddi (koyu turuncu), geçici liste dikkat (amber), düzeldi ve
    # öteki bildirimler renksiz (gri)
    local col="#9aa1ad"
    case "$1" in *Resolved) col="#9aa1ad" ;; ListTemp) col="#b45309" ;; Firewall|ListPerm|MailFail|StateFail|LockStuck|CsfFile|RulesFail) col="#c2410c" ;; esac
    slack_send "$subj" "$txt" "$col"; rc=$?
    [ "$rc" = 0 ] || log "$(m "$M_IC_FAIL" "${IC_OUT%%$NL*}")"
    # sağlık kaydının "Slack gönderilemiyor" ölçümü (SlackFail): elle deneme (Test) sayılmaz
    if [ "$1" != Test ]; then if [ "$rc" = 0 ]; then rm -f "$SLACK_ERR" 2>/dev/null; else hr_err "$SLACK_ERR" "${IC_OUT%%$NL*}"; fi; fi
    return $rc
}
slack_on() { [ "$NOTIFY" != email ]; }   # Slack kanalı seçili mi (all | slack)
# Tur bildirimleri kuyruğa yazılır, SLACK_BATCH_MIN dakikada en fazla bir mesajda toplanıp gönderilir (kanal
# kalabalıklaşmasın). Kayıt ayırıcı \036; gönderim başarısızsa kuyruk kalır, sonraki turlar 24 saate kadar yeniden dener (mail
# kuyruğuyla aynı kural: mail_q_retry). Kaydın ilk satırı "zaman\037konu" (1.16.16; önce zamansızdı, kuyruk sınırsız büyüyordu)
slack_queue_add() { [ "$DRY" = 1 ] && return 0; printf '%s\037%s\n%s\n\036\n' "$(date +%s)" "$1" "$2" >> "$SLACK_QUEUE" 2>/dev/null; }
slack_queue_prune() { # tur: 24 saatten eski kayıtlar bırakılır (günlüğe yazılır); zamansız eski kayıt şimdiki zamanla işaretlenir
    [ "$DRY" = 1 ] && return 0
    [ -s "$SLACK_QUEUE" ] || return 0
    local now tmp="$SLACK_QUEUE.tmp.$$" s
    now=$(date +%s); : > "$tmp" 2>/dev/null || return 0
    while IFS= read -r s; do [ -n "$s" ] && log "$(m "$M_SQ_DROP" "$s")"; done < <(awk -v now="$now" -v q="$tmp" '
        BEGIN { RS = "\036\n" }
        NF { r = $0; if (r !~ /^[0-9]+\037/) r = now "\037" r
             t = r; sub(/\037.*/, "", t)
             if (now - t > 86400) { h = r; i = index(h, "\n"); if (i) h = substr(h, 1, i - 1); sub(/^[0-9]+\037/, "", h); print h; next }
             printf "%s\036\n", r > q }' "$SLACK_QUEUE")
    if cmp -s "$tmp" "$SLACK_QUEUE"; then rm -f "$tmp"; else mv -f "$tmp" "$SLACK_QUEUE"; fi
}
slack_queue_flush() {
    [ "$DRY" = 1 ] && return 0
    [ -s "$SLACK_QUEUE" ] || return 0
    local now last n subj txt
    now=$(date +%s); last=$(cat "$SLACK_LAST" 2>/dev/null); [[ "$last" =~ ^[0-9]+$ ]] || last=0
    [ $(( now - last )) -ge $(( $(num "$SLACK_BATCH_MIN") * 60 )) ] || return 0
    n=$(grep -c $'^\036$' "$SLACK_QUEUE")
    subj=$(awk 'BEGIN { RS = "\036\n" } NF { split($0, a, "\n"); h = a[1]; sub(/^[0-9]+\037/, "", h); s = s (s != "" ? " · " : "") h } END { print s }' "$SLACK_QUEUE")
    txt=$(awk 'BEGIN { RS = "\036\n" } NF { i = index($0, "\n"); t = t (t != "" ? "\n\n" : "") substr($0, i + 1) } END { printf "%s", t }' "$SLACK_QUEUE")
    [ "$n" -gt 1 ] && subj="$(m "$M_SQ_SUBJ" "$n" "$SLACK_BATCH_MIN"): $subj"
    (( ${#subj} > 180 )) && subj="${subj:0:177}..."
    if ic_send Run "$subj" "$txt"; then : > "$SLACK_QUEUE"; echo "$now" > "$SLACK_LAST"; fi
}
mail_on()  { [ "$NOTIFY" != slack ]; }   # e-posta kanalı seçili mi (all | email)
mail_cat() { mail_on && [ "${!1}" = 1 ]; }   # e-posta açık ve bu olay sınıfı e-postaya seçili (IE_FIREWALL / IE_LISTFULL / IE_RUN / IE_DIGEST)
ic_track() {     # AYAR DURUM_ANAHTARI SORUN(1|0) KONU METİN DÜZELDİ_KONUSU — başlayınca bir kez, düzelince bir kez
    slack_on && [ "${!1}" = 1 ] && [ "$DRY" != 1 ] || return 0
    slack_url; [ -n "$REPLY" ] || return 0
    local had=0 tmp="$IC_STATE_FILE.tmp.$$"
    grep -qx "$2" "$IC_STATE_FILE" 2>/dev/null && had=1
    if [ "$3" = 1 ] && [ "$had" = 0 ]; then ic_send "$2" "$4" "$5" || return 0
    elif [ "$3" = 0 ] && [ "$had" = 1 ]; then ic_send "${2}Resolved" "$6" "$6" || return 0
    else return 0; fi
    # durum ancak gönderim başarılıysa değişir: başarısızsa sonraki turda yeniden denenir
    { grep -vx "$2" "$IC_STATE_FILE" 2>/dev/null; if [ "$3" = 1 ]; then echo "$2"; fi; true; } > "$tmp" && mv -f "$tmp" "$IC_STATE_FILE"
    rm -f "$tmp"
}
# ── SAĞLIK KAYDI — TEK KAYIT (1.16.18) ─────────────────────────────────────────────────────────────────────────────────────────
# Eklentinin bildirdiği HER arıza (güvenlik duvarı, liste doluluğu, yenilenemeyen kaynak, e-posta / Slack gönderimi, durum dizini, tur
# kilidi, CSF dosyası, DNS, kuralların uygulanması) health_rec'ten geçer ve aynı yüzeylere düşer: Geçmiş olayı (başlayınca; sürerken günde
# bir), e-posta (sürerken günde bir), Slack (başlayınca bir kez), panel (durum çıktısının "hrec"i: sağlık bandı ve Sunucu gereksinimleri
# kartı) ve "düzeldi" (Slack, e-posta ve Geçmiş'te health_ok). Önce her arıza kendi yolunu kuruyordu: güvenlik duvarı ve liste doluluğu
# Geçmiş'e yazılmıyor, "düzeldi" yalnız Slack'e gidiyor; gönderim, dizin, kilit, DNS ve kural arızaları yalnız günlükte kalıyordu.
# Tablo: ANAHTAR → "SINIF OLAY TUR ACİL GÜN KANAL SAKLAMA ÖNEM"
#   SINIF   IE_ / IC_ soneki (e-posta / Slack olay sınıfı)    OLAY   başlayınca yazılan Geçmiş türü (health_fail ya da kaynağın eski türü)
#   TUR     art arda kaç turda sürerse sorun sayılır (tek turluk geçici arıza bildirilmez)    ACİL   1 = e-posta konusu "!!!" ile
#   GÜN     sayaç dosyasındaki günde-bir işareti (eski sürümlerle aynı ad; "-": başlangıcı çağıran kendisi bildirir — birleşik dosya)
#   KANAL   başlangıç bildirimi: ms ikisi, m yalnız e-posta (Slack bozukken), s yalnız Slack (e-posta bozukken); "düzeldi" ikisine
#   SAKLAMA d durum dizini, r /run (durum dizinine yazılamıyorken de tutulsun)    ÖNEM   bad | warn (panel bandının rengi)
# Yeni bir arıza eklenince: bu tabloya bir satır, ölçümü, metinleri (M_HR_*) ve panelde hr_<anahtar> adı (tests/tek-kaynak denetler)
declare -A HR_DEF=(
    [Firewall]="FIREWALL health_fail 1 1 HEALTH ms d bad"
    [ListPerm]="LISTFULL health_fail 1 1 LIMIT_PERM ms d bad"
    [ListTemp]="LISTFULL health_fail 1 1 LIMIT_TEMP ms d warn"
    [CloudFail]="SOURCE cloud_fail 1 0 CLOUD_FAIL ms d warn"
    [SvcFail]="SOURCE svc_fail 1 0 SVC_FAIL ms d warn"
    [NetFail]="SOURCE net_fail 1 0 NET_FAIL ms d warn"
    [OwnFail]="SOURCE own_fail 1 0 OWN_FAIL ms d warn"
    [ImuFail]="SOURCE imu_fail 1 0 IMU_FAIL ms d warn"
    [CdnFail]="SOURCE cdn_fail 1 0 CDN_FAIL ms d warn"
    [BklFail]="SOURCE bkl_fail 1 0 BKL_FAIL ms d warn"
    [SvcxFail]="SVCX svcx_fail 1 0 - ms d warn"
    [MailFail]="FIREWALL health_fail 1 0 MAIL_FAIL s d bad"
    [SlackFail]="FIREWALL health_fail 1 0 SLACK_FAIL m d warn"
    [StateFail]="FIREWALL health_fail 1 1 STATE_FAIL ms r bad"
    [LockStuck]="FIREWALL health_fail 2 1 LOCK_STUCK ms d bad"
    [CsfFile]="FIREWALL health_fail 2 1 CSF_FILE ms d bad"
    [DnsFail]="FIREWALL health_fail 2 0 DNS_FAIL ms d warn"
    [RulesFail]="FIREWALL health_fail 2 1 RULES_FAIL ms d bad"
)
HR_SEND_MIN=1800      # e-posta / Slack: ilk başarısız gönderimden bu kadar saniye sonra hâlâ gidemiyorsa sorun (kuyruk 24 saat yeniden dener)
HR_RUNF=""; RULES_BAD=""; DNS_RETRY=0; LOOK_ERR=""
hr_file() {      # SAKLAMA(d|r) → REPLY = kaydın dosyası (r: /run altında, durum dizini başına ayrı — test kökleri karışmasın)
    if [ "$1" = r ]; then
        [ -n "$HR_RUNF" ] || HR_RUNF="${HR_RUN_FILE:-${RUN_MARK%.running}.health.$(printf '%s' "$(dirname "$SAYAC_FILE")" | cksum | cut -d' ' -f1)}"
        REPLY="$HR_RUNF"
    else REPLY="$HR_FILE"; fi
}
hr_err() {       # DOSYA HATA → gönderim hatası: ilk başarısızlık anı korunur, son hata yazılır
    [ "$DRY" = 1 ] && return 0
    local t0="" x; IFS=$'\t' read -r t0 x 2>/dev/null < "$1"
    [[ "$t0" =~ ^[0-9]+$ ]] || printf -v t0 '%(%s)T' -1
    x="${2//[$'\t\r\n']/ }"; printf '%s\t%s\n' "$t0" "${x:-?}" > "$1" 2>/dev/null
}
hr_age() {       # DOSYA → REPLY = ilk başarısızlıktan beri geçen saniye, HR_ERR = son hata (dosya yoksa 1 döner)
    REPLY=""; HR_ERR=""; local t0="" e=""
    IFS=$'\t' read -r t0 e 2>/dev/null < "$1"; [[ "$t0" =~ ^[0-9]+$ ]] || return 1
    REPLY=$(( $(date +%s) - t0 )); HR_ERR="$e"
}
# health_rec ANAHTAR SORUN(0|1) KONU GÖVDE DÜZELDİ [olay alanı …] — Slack'e başka metin gidecekse çağıran HR_IS (konu) / HR_IB (metin)
# verir; HR_NOLOG=1 gövdeyi günlüğe yazmaz (çağıran kendisi yazar). → HR_SENT=1: bugünün başlangıç bildirimi bu çağrıda yapıldı.
# Deneme turu gösterir (e-posta parçası), kaydı / olayı / işareti yazmaz.
health_rec() {
    local K="$1" bad="$2" subj="$3" body="$4" okm="$5"; shift 5
    local IFS=$' \t\n' cls ev nmin urg dk ch st sev      # tablo satırı kelimelere bölünür: çağıranın IFS'inden bağımsız
    read -r cls ev nmin urg dk ch st sev <<< "${HR_DEF[$K]}"
    local f ol="" n=0 t0=0 a=0 day="" ns=0 nt0=0 na=0 nday now nl js IC_STATE_FILE="$IC_STATE_FILE"
    HR_SENT=0
    hr_file "$st"; f="$REPLY"
    [ "$st" = r ] && IC_STATE_FILE="$f.ic"        # Slack'in "bildirildi" durumu da aynı yerde (durum dizinine yazılamıyorken)
    printf -v now '%(%s)T' -1
    ol=$(grep -m1 "^$K"$'\t' "$f" 2>/dev/null)
    [ -n "$ol" ] && IFS=$'\t' read -r _ n t0 a day _ <<< "$ol"
    n=$(num "$n"); t0=$(num "$t0"); [ "$a" = 1 ] || a=0
    if [ "$bad" = 1 ]; then
        ns=$(( n + 1 )); nt0=$t0; [ "$nt0" -gt 0 ] || nt0=$now
        if [ "$a" = 1 ] || [ "$ns" -ge "$nmin" ]; then na=1; fi
    fi
    nday="${day:--}"      # boş alan yazılmaz: sekme IFS boşluğu sayıldığı için ardışık sekmeler okurken birleşir
    # başlangıç (sürerken günde bir): e-posta, Geçmiş olayı, günlük — sayaçtaki işaret eski sürümlerin günde-bir işaretiyle aynı ad
    if [ "$na" = 1 ] && [ "$dk" != - ] && [ "$day" != "$TODAY" ] && ! grep -qF "$dk $TODAY" "$SAYAC_FILE" 2>/dev/null; then
        if [[ "$ch" == *m* ]]; then [ "$urg" = 1 ] && MAIL_URGENT=1; mail_add "$subj" "$body" bad "IE_$cls" ic; fi
        cnt_add "$dk $TODAY"; nday="$TODAY"; HR_SENT=1
        if [ "$ev" = health_fail ]; then jstr "$subj"; js="$REPLY"; jstr "$body"; ev health_fail "" "k=\"$K\"" "s=\"$sev\"" "m=$js" "b=$REPLY" "$@"
        else ev "$ev" "" "$@"; fi
        [ "${HR_NOLOG:-0}" = 1 ] || log "$body"
    fi
    # Slack: başlayınca bir kez, düzelince bir kez (ic_track kendi durumunu tutar; gönderilemezse sonraki turda yeniden dener)
    [[ "$ch" == *s* ]] && ic_track "IC_$cls" "$K" "$na" "${HR_IS:-$subj}" "${HR_IB:-$body}" "$okm"
    # düzeldi: e-posta (aynı sınıf, kırmızı kart değil) ve Geçmiş olayı (ne kadar sürdüğüyle)
    if [ "$bad" != 1 ] && [ "$a" = 1 ]; then
        local d=0; [ "$t0" -gt 0 ] && d=$(( now - t0 ))
        mail_add "$okm" "$(m "$M_HR_OK_BODY" "$okm" "$(dur_text "$d")")" "" "IE_$cls" ic
        ev health_ok "" "k=\"$K\"" "t0=$t0" "dur=$d"; log "$okm"
    fi
    [ "$DRY" = 1 ] && return 0
    nl=""; [ "$bad" = 1 ] && nl="$K"$'\t'"$ns"$'\t'"$nt0"$'\t'"$na"$'\t'"$nday"$'\t'"${subj//[$'\t\r\n']/ }"
    [ "$nl" = "$ol" ] && return 0
    { grep -v "^$K"$'\t' "$f" 2>/dev/null; [ -n "$nl" ] && printf '%s\n' "$nl"; true; } > "$f.tmp.$$" 2>/dev/null && mv -f "$f.tmp.$$" "$f" 2>/dev/null
    rm -f "$f.tmp.$$" 2>/dev/null; return 0
}
hr_json() {      # → REPLY = süren arızalar (sorun sayılanlar) JSON dizisi: [{"k","s","n","t0","m"}…] — panelin tek kaynağı
    local IFS=$' \t\n' f k n t0 a day s o="" sev x
    hr_file r
    for f in "$HR_FILE" "$REPLY"; do
        [ -r "$f" ] || continue
        while IFS=$'\t' read -r k n t0 a day s; do
            [ "$a" = 1 ] && [ -n "${HR_DEF[$k]+x}" ] || continue
            read -r _ _ _ _ _ _ _ sev <<< "${HR_DEF[$k]}"; jstr "$s"
            o+="${o:+,}{\"k\":\"$k\",\"s\":\"$sev\",\"n\":$(num "$n"),\"t0\":$(num "$t0"),\"m\":$REPLY}"
        done < "$f"
    done
    REPLY="[$o]"
}
mail_to() {      # → REPLY = uyarı maillerinin adresi (ALERT_MAIL=whm: WHM → Basic WebHost Manager Setup'taki iletişim adresi)
    REPLY="$ALERT_MAIL"
    if [ "$ALERT_MAIL" = whm ]; then
        REPLY=$(awk '$1 == "CONTACTEMAIL" { $1 = ""; print; exit }' "$WWWACCT_CONF" 2>/dev/null)
        REPLY="${REPLY//[[:space:]]/}"
        [[ "$REPLY" =~ ^[A-Za-z0-9._%+@,-]+$ ]] || REPLY="root@localhost"
    fi
}
send_mail() {    # KONU DÜZ_METİN [HTML] → çıkış kodu; SM_OUT = komutun çıktısı
    local b r rc icon=0
    mail_to; SM_TO="$REPLY"
    # kuru çalıştırma: gönderme, düz metni göster (mail() sarmalayıcısı)
    if [ "$DRY" = 1 ]; then printf '%s\n' "$2" | mail -s "$1" "$SM_TO"; SM_OUT=""; return 0; fi
    if [ -n "$3" ] && [ -x "$SENDMAIL_BIN" ] && command -v base64 >/dev/null 2>&1; then
        b="=_csfag_a_$(date +%s)_$$"; r="=_csfag_r_$(date +%s)_$$"; h_subj "$1"
        [[ "$3" == *cid:agicon* ]] && [ -r "$MAIL_ICON" ] && icon=1
        # yapı: multipart/related [ multipart/alternative (metin, HTML) + ikon ] — ikon yoksa yalnız alternative
        SM_OUT=$( { printf 'To: %s\nSubject: %s\nMIME-Version: 1.0\nX-Mailer: CSF Auto-Group %s\n' "$SM_TO" "$REPLY" "$VERSION"
                    if [ "$icon" = 1 ]; then
                        printf 'Content-Type: multipart/related; type="multipart/alternative"; boundary="%s"\n\n--%s\n' "$r" "$r"
                    fi
                    printf 'Content-Type: multipart/alternative; boundary="%s"\n\n' "$b"
                    printf -- '--%s\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n' "$b"
                    printf '%s\n' "$2" | base64
                    printf -- '--%s\nContent-Type: text/html; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n' "$b"
                    printf '%s\n' "$3" | base64
                    printf -- '--%s--\n' "$b"
                    if [ "$icon" = 1 ]; then
                        printf -- '\n--%s\nContent-Type: image/png; name="csf-autogroup.png"\nContent-Transfer-Encoding: base64\nContent-ID: <agicon>\nContent-Disposition: inline; filename="csf-autogroup.png"\n\n' "$r"
                        base64 < "$MAIL_ICON"
                        printf -- '--%s--\n' "$r"
                    fi; } | "$SENDMAIL_BIN" -t -i 2>&1 9>&-); rc=$?
    else
        SM_OUT=$(printf '%s\n' "$2" | mail -s "$1" "$SM_TO" 2>&1); rc=$?
    fi
    return $rc
}
# Gönderilemeyen mail kuyruğu: send_mail başarısız olursa mail (konu, düz metin, HTML) kuyruğa yazılır, sonraki turlar 24 saate kadar
# yeniden dener. Önce çıkış koduna bakılmıyordu: bildirimin günlük işareti (şüpheli ağ, liste doluluğu, sağlık…) yazılmış olduğundan
# o gün bir daha denenmiyor, bildirim iz bırakmadan kayboluyordu. İşaretler bilerek kalır (her turda aynı olayı yeniden yazmasın).
MAILQ_DIR="$(dirname "$SAYAC_FILE")/mailq"
mail_send_q() {  # KONU DÜZ_METİN [HTML] → gönder; olmazsa kuyruğa. Sonuç sağlık kaydının ölçümü (MAIL_ERR; MailFail)
    if send_mail "$@"; then [ "$DRY" = 1 ] || rm -f "$MAIL_ERR" 2>/dev/null; return 0; fi
    local q; q="$MAILQ_DIR/$(date +%s)-$$-$RANDOM"
    { mkdir -p "$MAILQ_DIR" && printf '%s' "$1" > "$q.s" && printf '%s' "$2" > "$q.t" && printf '%s' "${3:-}" > "$q.h"; } 2>/dev/null
    log "$(m "$M_MAILQ_FAIL" "${SM_OUT%%$NL*}")"
    hr_err "$MAIL_ERR" "${SM_OUT%%$NL*}"
    return 1
}
mail_q_retry() { # kuyruktaki mailler: gönderilen silinir, 24 saatten eskisi bırakılır (günlüğe yazılır)
    [ "$DRY" = 1 ] && return 0
    [ -d "$MAILQ_DIR" ] || return 0
    local f q s ts now; now=$(date +%s)
    for f in "$MAILQ_DIR"/*.s; do
        [ -e "$f" ] || continue
        q="${f%.s}"; s=$(cat "$f"); ts="${q##*/}"; ts="${ts%%-*}"
        if ! [[ "$ts" =~ ^[0-9]+$ ]] || [ $(( now - ts )) -gt 86400 ]; then
            log "$(m "$M_MAILQ_DROP" "$s")"; rm -f "$q".[sth]; continue
        fi
        if send_mail "$s" "$(cat "$q.t")" "$(cat "$q.h")"; then logr "$(m "$M_MAILQ_SENT" "$s")"; rm -f "$q".[sth] "$MAIL_ERR"
        else hr_err "$MAIL_ERR" "${SM_OUT%%$NL*}"; fi
    done
}
# Tek mail: tur içindeki tüm bildirimler (blok banları, şüpheli ağlar, atlamalar, limit, sağlık) tek
# mailde bölüm bölüm gider; konu satırı bölümlerin özetidir.
MAIL_PARTS=(); MAIL_BODY=""; MAIL_URGENT=0; MAIL_TEXTS=(); MAIL_TONES=(); MAIL_CATS=(); MAIL_IC=()
mail_add() {     # KONU-PARÇASI GÖVDE [bad] [SINIF] [ic] (bad: HTML'de kırmızı kart; SINIF: IE_RUN varsayılan, IE_FIREWALL, IE_LISTFULL;
    # ic: Slack'e ic_track ile ayrıca gidiyor, tur özetine girmez). Önce Slack'te "bad" olan her parça atlanıyordu; ic_track'i olmayan
    # (liste sınırının sildiği bloklar) Slack'e hiç gitmiyordu
    MAIL_PARTS+=("$1"); MAIL_TEXTS+=("$2"); MAIL_TONES+=("${3:-}"); MAIL_CATS+=("${4:-IE_RUN}"); MAIL_IC+=("${5:-}")
    MAIL_BODY+="${MAIL_BODY:+$NL────────────────────────────────────────$NL$NL}$2$NL"
}
mail_flush() {
    [ ${#MAIL_PARTS[@]} -gt 0 ] || return 0
    local subj="" i txt html="" hs body="" urg=0
    # e-postaya yalnız sınıfı e-postaya seçili parçalar (IE_*); hiçbiri seçili değilse mail gitmez, Slack kuyruğu yine dolar
    local -a MI=()
    for i in "${!MAIL_PARTS[@]}"; do
        mail_cat "${MAIL_CATS[i]:-IE_RUN}" || continue
        MI+=("$i"); subj+="${subj:+ · }${MAIL_PARTS[i]}"; body+="${body:+$NL────────────────────────────────────────$NL$NL}${MAIL_TEXTS[i]}$NL"
        [ "${MAIL_TONES[i]}" = bad ] && [ "$MAIL_URGENT" = 1 ] && urg=1
    done
    txt=$( printf '%s\n' "$body"
           [ -n "$doluluk_satiri" ] && printf '%s\n' "$doluluk_satiri"
           [ -n "$temp_doluluk_satiri" ] && printf '%s\n' "$temp_doluluk_satiri"
           printf '\n%s%s\n%s\n' "$PANEL_FOOT" "$(m "$M_MAIL_DETAIL" "$LOG_FILE")" "$M_H_GLOSS" )
    # HTML: her bölüm bir kart, altta liste doluluğu
    for i in "${MI[@]}"; do
        h_text "${MAIL_TEXTS[i]}"; h_card "${MAIL_PARTS[i]}" "$REPLY" "${MAIL_TONES[i]}"; html+="$REPLY"
    done
    h_usage "${current_count:-0}" "${limit:-0}" "${temp_current:-0}" "${temp_limit:-0}"; html+="$REPLY"
    printf -v hs '%s · %(%d.%m.%Y %H:%M)T' "$(hostname 2>/dev/null || echo "$HOSTNAME")" -1
    h_doc "CSF Auto-Group" "$hs" "$html"
    [ ${#MI[@]} -gt 0 ] && mail_send_q "$([ "$urg" = 1 ] && printf '!!! ')$M_SUBJ_PREFIX$subj" "$txt" "$REPLY"
    if slack_on; then     # tur bildirimleri (kırmızı kartlar ic_track ile ayrı gider): parçanın sınıfı Slack'e seçiliyse (IC_*)
        local rs="" rt="" icv
        for i in "${!MAIL_PARTS[@]}"; do
            [ "${MAIL_IC[i]}" = ic ] && continue       # ic_track ile ayrıca gidiyor
            icv="IC_${MAIL_CATS[i]#IE_}"; [ "${!icv:-1}" = 1 ] || continue
            rs+="${rs:+ · }${MAIL_PARTS[i]}"; rt+="${rt:+$NL$NL}${MAIL_TEXTS[i]}"
        done
        [ -n "$rs" ] && slack_queue_add "$rs" "$rt"
    fi
    MAIL_PARTS=(); MAIL_BODY=""; MAIL_URGENT=0; MAIL_TEXTS=(); MAIL_TONES=(); MAIL_CATS=(); MAIL_IC=()
}
perm_remove() {  # CIDR → csf.deny'den kaldır ("do not delete" ise önce işaret silinir); 0 = kaldırıldı
    local line; line=$(deny_line "$1"); [ -n "$line" ] || return 1
    [ "$DRY" = 1 ] && { echo "      [dry-run] csf -dr $1"; return 0; }
    if is_dnd "$line"; then strip_dnd "$1" || return 1; fi
    csf_run -dr "$1"
    ! deny_has "$1"
}
HITS_FILE="$(dirname "$SAYAC_FILE")/block_hits"   # "CIDR EPOCH": banlı bloğa en son paket gelen tur
declare -A HIT=()
hits_load() {    # → HIT[CIDR] = en son deneme (epoch)
    local c e
    HIT=()
    [ -r "$HITS_FILE" ] || return 0
    while read -r c e; do [[ "$e" =~ ^[0-9]+$ ]] && HIT[$c]="$e"; done < "$HITS_FILE"
}
hits_capture() { # sayaçları oku → paket gelen bloğa bugünün tarihi (küme kurulmaz). CSF her yüklemede kümeyi siler (ölçüldü):
    # eklentinin kendi csf -r'lerinden önce de çağrılır, aradaki denemeler kaybolmasın
    local tool="$SELF_DIR/tools/block-hits.sh" now c p tmp
    [ "$DRY" = 1 ] && return 0
    [ -r "$tool" ] && command -v ipset >/dev/null 2>&1 && ipset list -n ag_hits >/dev/null 2>&1 || return 0
    now=$(date +%s); hits_load
    while read -r c p; do [ -n "$c" ] && HIT[$c]="$now"; done < <(DENY="$DENY_FILE" LOG_FILE="$LOG_FILE" bash "$tool" --read 2>/dev/null)
    tmp="$HITS_FILE.tmp.$$"
    for c in "${!HIT[@]}"; do (( now - HIT[$c] < (BLOCK_ACTIVE_DAYS + 30) * 86400 )) && echo "$c ${HIT[$c]}"; done | sort > "$tmp" && mv -f "$tmp" "$HITS_FILE"
}
hits_update() {  # sayaçları oku; sonra küme/kural/csfpost satırı güncellenir (sayaçlar sıfırlanır)
    local tool="$SELF_DIR/tools/block-hits.sh"
    [ -r "$tool" ] && command -v ipset >/dev/null 2>&1 || return 0
    hits_capture
    # kurulamazsa sağlık kaydına (RulesFail): önce sonuç atılıyordu, sayaç günlerce sessizce eksik kalabiliyordu
    DENY="$DENY_FILE" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 60 bash "$tool" --sync >/dev/null 2>&1 9>&- || RULES_BAD+=" hits"
}
hits_remove() {  # duraklatma: sayan kural, küme ve csfpost satırı kaldırılır (kayıtlı tarihler kalır)
    local tool="$SELF_DIR/tools/block-hits.sh"
    [ -r "$tool" ] && command -v ipset >/dev/null 2>&1 || return 0
    ipset list -n ag_hits >/dev/null 2>&1 || grep -qF "# csf_autogroup hits" "$CSF_POST" 2>/dev/null || return 0
    DENY="$DENY_FILE" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 60 bash "$tool" --remove >/dev/null 2>&1 9>&-
}
# Ban koruması (tools/ban-guard.sh): Imunify360'ın yönlendirdiği (DNAT) bağlantılarda CSF'in banları INPUT'un başında
# uygulanır; yoksa gri / splash listesindeki banlı adres CSF'i atlayıp sitelere ulaşabiliyordu. Her turda denetlenir.
guard_update() {
    local tool="$SELF_DIR/tools/ban-guard.sh" rc
    [ -r "$tool" ] && command -v iptables >/dev/null 2>&1 || return 0
    iptables -L LOCALINPUT -n >/dev/null 2>&1 || return 0                        # CSF yüklü değil
    STATE="$(dirname "$SAYAC_FILE")/guard.sum" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 30 bash "$tool" --check >/dev/null 2>&1 9>&-; rc=$?
    [ "$rc" = 0 ] && return 0
    STATE="$(dirname "$SAYAC_FILE")/guard.sum" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 60 bash "$tool" --sync >/dev/null 2>&1 9>&-
    # onarımdan sonra yeniden denetlenir: hâlâ yerinde değilse sağlık kaydına (RulesFail)
    STATE="$(dirname "$SAYAC_FILE")/guard.sum" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 30 bash "$tool" --check >/dev/null 2>&1 9>&- || RULES_BAD+=" guard"
}
guard_remove() { # duraklatma: kural ve csfpost satırı kaldırılır
    local tool="$SELF_DIR/tools/ban-guard.sh"
    [ -r "$tool" ] || return 0
    iptables -t mangle -L AG_GUARD -n >/dev/null 2>&1 || iptables -L AG_GUARD -n >/dev/null 2>&1 || grep -qF "# csf_autogroup guard" "$CSF_POST" 2>/dev/null || return 0
    STATE="$(dirname "$SAYAC_FILE")/guard.sum" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 60 bash "$tool" --remove >/dev/null 2>&1 9>&-
}
blk_old() {      # CIDR EKLENME_EPOCH NOW → 0 = eski (kaldırılabilir), 2 = son BLOCK_ACTIVE_DAYS içinde denendi (HIT), 1 = değil.
    # Yalnız otomatik eklenmiş, "do not delete" olmayan /24 banı için çağrılır. expire_blocks ve durum çıktısının "old" alanı ikisi de
    # bunu kullanır (panel önce aynı kuralı "30 gün" sabitiyle yeniden hesaplıyordu; ayar farklıysa sayı tutmuyordu)
    [ -n "${HIT[$1]}" ] && (( $3 - HIT[$1] < BLOCK_ACTIVE_DAYS * 86400 )) && return 2
    [[ "${2:-0}" =~ ^[0-9]+$ ]] && [ "$2" -gt 86400 ] || return 1
    (( ($3 - $2) / 86400 >= BLOCK_EXPIRE_DAYS ))
}
expire_blocks() { # KİM → BLOCK_EXPIRE_DAYS'ten eski blok banlarını kaldır (yalnız otomatik eklenenler) → EXP_N, EXP_BODY
    local line tok ds ep age now list=() rc
    EXP_N=0; EXP_BODY=""
    now=$(date +%s); hits_load
    while IFS= read -r line; do
        tok="${line%%[[:space:]]*}"
        [[ "$tok" =~ $CIDR4_RE && "$tok" == */* ]] || continue     # otomatik blok ve aralık banları (1.16.5; önce yalnız /24)
        [[ "$line" == *Auto-grouped* ]] || continue          # elle eklenenlere (csf_autogroup:) dokunulmaz
        is_dnd "$line" && continue                           # do not delete (tekrar gelip kalıcıya alınan / elle işaretlenen) korunur
        ep=0; [[ "$line" =~ $RE_DATE ]] && { ds="${BASH_REMATCH[1]}"; ep=$(LC_ALL=C date -d "$ds" +%s 2>/dev/null) || ep=0; }
        blk_old "$tok" "$ep" "$now"; rc=$?
        [ "$rc" = 2 ] && { logr "$(m "$M_EXP_ACTIVE" "$tok" "$(( (now - HIT[$tok]) / 86400 ))")"; continue; }   # hâlâ deneniyor
        [ "$rc" = 0 ] && list+=("$tok $(( (now - ep) / 86400 ))")
    done < "$DENY_FILE"
    for line in "${list[@]}"; do
        tok="${line% *}"; age="${line#* }"
        if perm_remove "$tok"; then
            log "$(m "$M_EXP_LOG" "$tok" "$age")"
            EXP_N=$((EXP_N + 1)); EXP_BODY+="$(m "$M_EXP_LINE" "$tok" "$age")$NL"
            jstr "$1"; local eby="$REPLY"; ev_ips_of "$tok"
            ev expire "$tok" "age=$age" "by=$eby" ${REPLY:+"ips=$REPLY"}
        else
            log "$(m "$M_EXP_FAIL" "$tok")"
        fi
    done
}
# Güvenlik duvarının durumu. systemd'nin "csf" servisine bakılmaz: kurallar yüklüyken bile "failed"
# görünebiliyor (sunucuda görüldü). → H_CSF: ok|missing|off|testing|norules|unknown, H_LFD: ok|down,
# H_LFDAGE: lfd kaç saniyedir çalışıyor (-1 bilinmiyor). lfd yeni başlamışken ülke/ASN kümeleri boştur, dolması sürer;
# panel o arada "boş" yerine "yükleniyor" der.
health_check() {
    local pid="" ipt
    H_CSF=ok; H_LFD=down; H_LFDAGE=-1
    if [ ! -x "$CSF_BIN" ] && ! command -v csf >/dev/null 2>&1; then H_CSF=missing     # CSF kaldırılmış / hiç kurulmamış
    elif [ -f "${CSF_CONF%/*}/csf.disable" ]; then H_CSF=off
    elif [ "$(conf_val TESTING)" = 1 ]; then H_CSF=testing
    else
        ipt=$(command -v iptables 2>/dev/null)
        if [ -z "$ipt" ]; then H_CSF=unknown
        elif ! { "$ipt" -S LOCALINPUT >/dev/null 2>&1 || { command -v iptables-legacy >/dev/null 2>&1 && iptables-legacy -S LOCALINPUT >/dev/null 2>&1; }; }; then H_CSF=norules
        fi
    fi
    [ -r /var/run/lfd.pid ] && read -r pid 2>/dev/null < /var/run/lfd.pid
    # komut satırının başı (ilk NUL'a kadar) kabuğun kendi okumasıyla: "lfd" ile başlıyor mu
    local cl=""; [[ "$pid" =~ ^[0-9]+$ ]] && [ -r "/proc/$pid/cmdline" ] && { IFS= read -r -d '' cl || true; } 2>/dev/null < "/proc/$pid/cmdline"
    if [[ "$cl" == lfd* ]]; then H_LFD=ok
    elif command -v pgrep >/dev/null 2>&1 && pgrep -f '^lfd' >/dev/null 2>&1; then H_LFD=ok; pid=$(pgrep -of '^lfd' 2>/dev/null)
    fi
    if [ "$H_LFD" = ok ] && [[ "$pid" =~ ^[0-9]+$ ]]; then
        H_LFDAGE=$(ps -o etimes= -p "$pid" 2>/dev/null); H_LFDAGE=${H_LFDAGE//[ $'\n']/}
        [[ "$H_LFDAGE" =~ ^[0-9]+$ ]] || H_LFDAGE=-1
    fi
}
owner_kv() {     # son owner_lookup sonucunu ev() argümanlarına çevirir → OKV dizisi
    OKV=()
    jstr "$OWN_LONG"; OKV+=("owner=$REPLY")
    jstr "$OWN_ASN";  OKV+=("asn=$REPLY")
    jstr "$OWN_CC";   OKV+=("cc=$REPLY")
}
# JSON sayısı: başta sıfır olmaz (1.16.40: curl bağlantı kurulamayınca HTTP kodunu "000" verir; blok listesi yoklamasının "ph":000'ı
# bütün ayar JSON'unu bozuyor, Ayarlar sekmesi açılmıyordu). 10# taban: baştaki sıfır sekizlik sayılmaz
num() { [[ "$1" =~ ^[0-9]{1,18}$ ]] && echo "$(( 10#$1 ))" || echo 0; }

# ── DNS lookups (PTR + Team Cymru ASN) ──────────────────────────────────────
DIG_BIN=$(command -v dig 2>/dev/null); HOST_BIN=$(command -v host 2>/dev/null); CURL_BIN=$(command -v curl 2>/dev/null)
LOOK_OK=0; [ "$LOOKUP" = "1" ] && [ -n "$DIG_BIN$HOST_BIN" ] && LOOK_OK=1
LOOK_INIT="$LOOK_OK"   # 0 = kullanıcı kapattı / araç yok; 1 iken LOOK_OK=0 = bu turda arıza
LOOK_FAILS=0; DNS_ST=""
declare -A OS_OK=() OS_FAILS=() OS_ERR=() OS_LE=() OS_T=() OS_TF=()   # sahip kaynağı başına: bu turda kapandı mı, art arda hata, süren hata,
                                                                    # son hata, son cevap ve son hata anı (os_save kalıcı yazar)
declare -A PTR_OF OWN_L OWN_S OWN_A OWN_C ASNAME
# "Kayıt yok" (NXDOMAIN, kayıtsız NOERROR → 0 döner) ile "sorulamadı" (zaman aşımı, SERVFAIL, REFUSED → 1 döner)
# ayrımı önemli: beyaz liste kontrolü sorulamadıysa o tur banlanmaz; sorulamayan sahip / aralık önbellekteki bilgiyi silmez.
# DNS cevabının durum kodu okunur: "dig +short" SERVFAIL'de de 0 döner ve hiçbir şey yazmaz — "kayıt yok" sanılıyordu, sunucunun
# DNS'i Team Cymru'ya SERVFAIL verdiğinde (ölçüldü 2026-11-26: çözücü SERVFAIL, 1.1.1.1 / 8.8.8.8 cevaplıyor) bilinen duyurulan
# aralıklar boşla eziliyordu. Team Cymru arızası ayrı sayılır: kendi sorguları kapanır, ters DNS (PTR) ve öteki sorgular sürer.
# ÇÖZÜCÜ ARIZASI ↔ ADIN ARIZASI (lin, ölçüldü 2026-12-19): 34.34.247.x ters DNS bölgesi HER çözücüde SERVFAIL (sunucunun çözücüsü,
# 1.1.1.1, 8.8.8.8), aynı çözücüler başka her adı cevaplıyor. Bloğun üç IP'si aynı bozuk bölgeden sorulunca "DNS sorguları başarısız"
# sayılıyor, sorgular o tur kapanıyor, o blok ve aynı turdaki öteki bloklar HİÇ banlanamıyordu. Cevapsız kalan sorguda çözücü kök
# bölgeyle denetlenir (dns_alive: ". NS", her özyineli çözücü cevaplar): cevap veriyorsa arıza ADINDIR (DNS_NAME=1), DNS arızası sayılmaz.
DNS_NAME=0; DNS_CTL=0; DNS_NAME_LOG=0
dns_raw() {      # TYPE NAME [ÇÖZÜCÜ] → DNS_OUT (cevap verisi, satır satır), DNS_ST; çıkış 0 = cevap (NOERROR / NXDOMAIN)
    local out
    if [ -n "$DIG_BIN" ]; then
        out=$("$DIG_BIN" +noall +comments +answer +time="$LOOKUP_TIMEOUT" +tries=1 ${3:+"@$3"} -t "$1" "$2" 2>/dev/null)
        DNS_ST=$(printf '%s\n' "$out" | sed -n 's/^;;.*status: \([A-Z]*\).*/\1/p' | head -n 1)
        [ -z "$DNS_ST" ] && DNS_ST=TIMEOUT
        # cevap bölümü "ad TTL sınıf TÜR veri": yalnız sorulan türdeki satırların verisi (CNAME zinciri atlanır)
        DNS_OUT=$(printf '%s\n' "$out" | awk -v t="$1" '!/^;/ && NF >= 5 && $4 == t { $1 = $2 = $3 = $4 = ""; sub(/^ +/, ""); print }')
    else
        out=$("$HOST_BIN" -W "$LOOKUP_TIMEOUT" -t "$1" "$2" ${3:+"$3"} 2>/dev/null)                # host: NXDOMAIN'de de 1 döner
        DNS_ST=NOERROR
        [ -z "$out" ] && DNS_ST=TIMEOUT
        [[ "$out" == *"timed out"* || "$out" == *"no servers could be reached"* ]] && DNS_ST=TIMEOUT
        [[ "$out" == *"(NXDOMAIN)"* ]] && DNS_ST=NXDOMAIN
        [[ "$out" =~ \(([A-Z]+)\)$ ]] && [ "${BASH_REMATCH[1]}" != NXDOMAIN ] && [[ "$out" == *"not found"* ]] && DNS_ST="${BASH_REMATCH[1]}"
        DNS_OUT=$(printf '%s\n' "$out" | sed -n -e 's/.* descriptive text //p' -e 's/.* domain name pointer //p' -e 's/.* has address //p')
    fi
    case "$DNS_ST" in NOERROR|NXDOMAIN) return 0 ;; esac
    return 1
}
dns_alive() {    # sunucunun çözücüsü cevap veriyor mu (kök bölgenin ad sunucuları). DNS_CTL=1 iken yeniden sorulmaz;
    local st="$DNS_ST" o="$DNS_OUT" rc=0             # art arda üç cevapsız addan sonra dns_q yeniden sordurur (çözücü tur içinde düşmüş olabilir)
    if [ "$DNS_CTL" != 1 ]; then
        if dns_raw NS . && [ "$DNS_ST" = NOERROR ]; then DNS_CTL=1; else rc=1; fi
    fi
    DNS_ST="$st"; DNS_OUT="$o"
    return $rc
}
dns_q() {        # TYPE NAME → REPLY (satır satır, tırnaksız, sondaki nokta atılmış); DNS_ST = durum (NOERROR, NXDOMAIN, SERVFAIL, TIMEOUT…)
    local out rc cy=0 srv=""                         # çıkış 1 ve DNS_NAME=1: çözücü çalışıyor, bu ad cevapsız (bölgesi bozuk)
    REPLY=""; DNS_ST=""; DNS_NAME=0
    [ "$LOOK_OK" = 1 ] || return 1
    # Team Cymru sorguları seçilen çözücüye (CYMRU_DNS; boşsa sunucunun kendi çözücüsü): ölçüldü 2026-12-02, barındırma firmasının
    # çözücüsü origin.asn.cymru.com'a SERVFAIL, 1.1.1.1 doğru cevap veriyordu; sunucunun çözücüsüne dokunulmadan yalnız bu sorgular
    [[ "$2" == *.cymru.com ]] && { cy=1; [ "${OS_OK[cymru]:-1}" = 1 ] || return 1; srv="$CYMRU_DNS"; }
    dns_raw "$1" "$2" "$srv"; rc=$?; out="$DNS_OUT"
    if [ "$rc" -ne 0 ]; then
        [ "$cy" = 1 ] && os_fail cymru "$DNS_ST"
        # Cymru dışı ad cevapsız: çözücü kök bölgeyi cevaplıyorsa arıza bu adın (ters DNS bölgesi bozuk), DNS'in değil
        if [ "$cy" = 0 ] && dns_alive; then
            DNS_NAME=1; LOOK_FAILS=$((LOOK_FAILS + 1))
            [ "$DNS_NAME_LOG" = 0 ] && { DNS_NAME_LOG=1; log "$(m "$M_DNS_NAMEFAIL" "$2" "$DNS_ST")"; }
            [ "$LOOK_FAILS" -ge 3 ] && { LOOK_FAILS=0; DNS_CTL=0; }      # art arda üç cevapsız ad: sıradaki arızada çözücü yeniden denetlenir
            return 1
        fi
        # DNS'in kendisi: Cymru dışı sorgu ya da Cymru sorgusu sunucunun çözücüsüne gidip HİÇ cevap alamadıysa (zaman aşımı: çözücü
        # erişilemiyor). Çözücü cevap verip Cymru'ya SERVFAIL dönüyorsa (lin, ölçüldü 2026-12-02) sorun yalnız o kaynakta: DNS sayılmaz
        if [ "$cy" = 0 ] || { [ -z "$srv" ] && [ "$DNS_ST" = TIMEOUT ]; }; then
            LOOK_FAILS=$((LOOK_FAILS + 1))
            [ "$LOOK_FAILS" -ge 3 ] && [ "$LOOK_OK" = 1 ] && { LOOK_OK=0; LOOK_ERR="$DNS_ST"; log "$(m "$M_LOOKUP_OFF" "$DNS_ST")"; }
        fi
        return 1
    fi
    if [ "$cy" = 1 ]; then os_good cymru; [ -n "$srv" ] || LOOK_FAILS=0; else LOOK_FAILS=0; fi
    REPLY=$(printf '%s\n' "$out" | grep -v '^;' | tr -d '"' | sed -e 's/\.$//' -e '/^$/d')
    return 0
}
ptr_lookup() {   # IP → REPLY = hostname ya da boş; PTR_UNK=1 ise sorulamadı
    local a b c d
    PTR_UNK=0
    if [ -z "${PTR_OF[$1]+x}" ]; then
        IFS=. read -r a b c d <<< "$1"
        # ad cevapsız ama çözücü çalışıyor (DNS_NAME): ters DNS adı YOK sayılır. lfd de öyle (ölçüldü lfd 16.33 ignoreip ~7836:
        # gethostbyaddr boş dönerse csf.rignore eşleşmez, IP banlanır) ve bu IP'yi zaten o karara göre banlamış.
        if dns_q PTR "$d.$c.$b.$a.in-addr.arpa"; then PTR_OF[$1]="${REPLY%%$NL*}"
        elif [ "$DNS_NAME" = 1 ]; then PTR_OF[$1]=""
        else PTR_UNK=1; REPLY=""; return; fi
    fi
    REPLY="${PTR_OF[$1]}"
}
cymru_line() {   # Cymru origin cevabı (çok satır olabilir) → REPLY = en dar önekli satır
    # Ölçüldü (2026-11-11, 45.168.98.3.origin.asn.cymru.com): iki satır "3.98.0.0/15" ve onu kapsayan "3.64.0.0/10", sıra sorgudan sorguya
    # değişiyor. Önce ilk satır alınıyordu: aynı IP için sahip önbelleği /10, IP sorgusu /15 dedi (liste menüsü ile IP kartı farklı aralık
    # önerdi). Trafik en özgül duyuruya göre yönlenir: en dar önek. Sahip önbelleği, IP sorgusu ve mail satırı bunu kullanır.
    local l b best="" bb=-1
    while IFS= read -r l; do
        [[ "$l" =~ \|[[:space:]]*[0-9.]+/([0-9]{1,2})[[:space:]]*\| ]] || { [ -z "$best" ] && best="$l"; continue; }
        b=${BASH_REMATCH[1]}; (( b > bb )) && { bb=$b; best="$l"; }
    done <<< "$1"
    REPLY="$best"
}
# SAHİP KAYNAKLARI (1.16.20; kullanıcı: "hangi servisi isterse öncelikli, diğerini yedek; istediğini açıp kapatabilsin"). Duyurulan
# aralık ve (CSF verisi yoksa) sağlayıcı OWNER_SOURCES'taki kaynaklardan SIRAYLA sorulur: kaynak SORULAMAZSA (zaman aşımı, SERVFAIL, HTTP
# hatası) sıradaki denenir; "kayıt yok" da cevaptır, sonrakine geçilmez. YENİ KAYNAK = OWN_SRC_CATALOG'a ad + own_q_<ad> (IP → Cymru
# biçiminde satır; sorulamazsa os_fail ile 1) + own_n_<ad> (ASN → ad) + os_usable'da gereksinimi + panelde src_<ad> adı; ayar, Ayarlar
# kartı, durum kaydı (os_save / os_json / os_text) ve IP kartının "Veri kaynağı" satırı kendiliğinden kapsar.
# Ölçüldü (2026-12-02): RIPEstat network-info {"status":"ok",…,"data":{"asns":["24940"],"prefix":"195.201.0.0/16"}}, özel adreste
# {"asns":[],"prefix":""}; as-overview data.holder "HETZNER-AS Hetzner Online GmbH" (name_short "Hetzner Online GmbH" yapar).
own_src_name() { case "$1" in local) REPLY="$M_OS_LOCAL" ;; cymru) REPLY="Team Cymru" ;; ripestat) REPLY="RIPEstat" ;; *) REPLY="$1" ;; esac; }
os_fail() {      # KAYNAK HATA → art arda üçüncü hatada kaynak bu tur kapanır (günlükte sebebiyle)
    local n; printf -v n '%(%s)T' -1
    OS_FAILS[$1]=$(( ${OS_FAILS[$1]:-0} + 1 )); OS_ERR[$1]="$2"; OS_LE[$1]="$2"; OS_TF[$1]=$n
    if [ "${OS_FAILS[$1]}" -ge 3 ] && [ "${OS_OK[$1]:-1}" = 1 ]; then OS_OK[$1]=0; own_src_name "$1"; log "$(m "$M_OSRC_OFF" "$REPLY" "$2")"; fi
    return 0
}
os_good() { local n; printf -v n '%(%s)T' -1; OS_FAILS[$1]=0; OS_ERR[$1]=""; OS_T[$1]=$n; }
os_usable() {    # KAYNAK → 0 bu turda sorulabilir (REPLY = sorulamıyorsa sebebi)
    REPLY=""
    [ "$LOOKUP" = 1 ] || return 1
    case "$1" in
        cymru) [ "$LOOK_OK" = 1 ] || { REPLY="${LOOK_ERR:-$M_OS_NODNS}"; return 1; } ;;
        ripestat) [ -n "$CURL_BIN" ] || { REPLY="$M_OS_NOCURL"; return 1; } ;;
        local) [ -s "$NET_DIR/ris.idx" ] && net_can || { REPLY="$M_OS_NONET"; return 1; } ;;
        *) return 1 ;;
    esac
    [ "${OS_OK[$1]:-1}" = 1 ] || { REPLY="${OS_ERR[$1]:-?}"; return 1; }
}
own_can() { local s IFS=$' \t\n'; for s in ${OWNER_SOURCES//,/ }; do os_usable "$s" && return 0; done; return 1; }   # sahip sorulabilir mi
# YEREL AĞ VERİSİ (1.18.0). tools/net-data.sh üç dizin kurar (ris.idx: adres → AS + duyurulan aralık; nro.idx: adres → kayıt kurumu,
# ülke, tahsis tarihi; names.idx: AS → ad); tools/net-lookup.pl dizinde ikili arama yapar. TEK ARAMA YARDIMCISI: süreç başına bir kez
# açılır (adlı boru çifti; CSF verisinin yardımcısı coproc — bash aynı anda tek coproc tutar), satır satır sorulur. Ölçüldü 2026-12-16:
# tek adres süreç açılışıyla ~40 ms, aynı süreçte adres başına ~6 ms; canlı kaynaklarla 20/20 aynı cevap.
NLK_ST=""
net_can() { [ -r "$SELF_DIR/tools/net-lookup.pl" ] && command -v perl >/dev/null 2>&1; }
net_q() {        # SORU (a.b.c.d | ASnnn) → REPLY = yardımcının cevap satırı ("AS[,AS]|ÖNEK|EŞ|KURUM|ÜLKE|TARİH|DURUM|AD" ya da ad); sorulamazsa 1
    REPLY=""
    if [ -z "$NLK_ST" ]; then
        NLK_ST=0; net_can || return 1
        { [ -s "$NET_DIR/ris.idx" ] || [ -s "$NET_DIR/nro.idx" ] || [ -s "$NET_DIR/names.idx" ]; } || return 1
        local d; d=$(tmp_dir 2>/dev/null) || return 1
        mkfifo "$d/i" "$d/o" 2>/dev/null || return 1
        perl "$SELF_DIR/tools/net-lookup.pl" "$NET_DIR" < "$d/i" > "$d/o" 2>/dev/null &
        { exec {NLK_W}> "$d/i" {NLK_R}< "$d/o"; } 2>/dev/null || return 1
        NLK_ST=1
    fi
    [ "$NLK_ST" = 1 ] || return 1
    { printf '%s\n' "$1" >&"$NLK_W"; } 2>/dev/null || { NLK_ST=0; return 1; }
    IFS= read -r -t 10 REPLY <&"$NLK_R" || { NLK_ST=0; REPLY=""; return 1; }
}
own_q_local() {  # Cymru biçiminde satır: "AS | ÖNEK | ÜLKE | KURUM | TARİH" (çok kaynaklı önekte en çok görülen AS); duyurusu olmayan adreste
    # AS ve önek boş, kurum bilgisi yine gelir. Dizin okunamazsa 1 (sıradaki kaynak denenir)
    local as pfx c reg cc d x
    net_q "$1" || { os_fail local NODATA; return 1; }
    IFS='|' read -r as pfx c reg cc d x <<< "$REPLY"
    os_good local; as="${as%%,*}"
    REPLY=""; [ -n "$as$pfx$reg" ] && REPLY="$as | $pfx | $cc | $reg | $d"
    return 0
}
own_n_local() { net_q "AS$1" || return 1; [ -n "$REPLY" ]; }       # "GOOGLE - Google LLC, US"
own_q_cymru() {  # "60729 | 185.220.101.0/24 | DE | ripencc | 2017-09-12" (çok satırda en dar önek: cymru_line)
    local a b c d; IFS=. read -r a b c d <<< "$1"
    dns_q TXT "$d.$c.$b.$a.origin.asn.cymru.com" || return 1
    cymru_line "$REPLY"
}
own_n_cymru() {  # "60729 | DE | ripencc | 2015-05-12 | ARTIKEL10, DE"
    dns_q TXT "AS$1.asn.cymru.com" || return 1
    REPLY=$(printf '%s' "${REPLY%%$NL*}" | cut -d'|' -f5- | sed 's/^ *//')
}
rs_get() {       # VERİ KAYNAK → REPLY = RIPEstat cevabı; indirilemez ya da "status":"ok" değilse 1 (os_fail)
    local out rc code
    out=$("$CURL_BIN" -s -m $(( LOOKUP_TIMEOUT + 3 )) -A csf-autogroup -w '\n%{http_code}' "https://stat.ripe.net/data/$1/data.json?resource=$2" 2>/dev/null); rc=$?
    code="${out##*$'\n'}"; out="${out%$'\n'*}"
    if [ "$rc" -ne 0 ]; then case "$rc" in 28) os_fail ripestat TIMEOUT ;; 6|7) os_fail ripestat CONNECT ;; *) os_fail ripestat "curl $rc" ;; esac; return 1; fi
    [ "$code" = 200 ] || { os_fail ripestat "HTTP $code"; return 1; }
    [[ "$out" =~ \"status\"[[:space:]]*:[[:space:]]*\"ok\" ]] || { os_fail ripestat BADJSON; return 1; }
    os_good ripestat; REPLY="$out"
}
own_q_ripestat() {
    rs_get network-info "$1" || return 1
    local asn="" pfx=""
    [[ "$REPLY" =~ \"asns\"[[:space:]]*:[[:space:]]*\[[[:space:]]*\"?([0-9]+) ]] && asn="${BASH_REMATCH[1]}"
    [[ "$REPLY" =~ \"prefix\"[[:space:]]*:[[:space:]]*\"([0-9.]+/[0-9]{1,2})\" ]] && pfx="${BASH_REMATCH[1]}"
    REPLY=""; [ -n "$asn$pfx" ] && REPLY="$asn | $pfx |  |  | "
    return 0
}
own_n_ripestat() {
    rs_get as-overview "AS$1" || return 1
    if [[ "$REPLY" =~ \"holder\"[[:space:]]*:[[:space:]]*\"([^\"]*)\" ]]; then REPLY="${BASH_REMATCH[1]}"; else REPLY=""; fi
}
# SORULAMAYAN KAYNAK SONA (1.17.18). lin'de ölçüldü (2026-12-16, AG_PROF --lookup): ilk kaynak her IP kartında zaman aşımına kadar
# bekletiyordu (2040 ms), sıradaki 100 ms'de cevap veriyordu; "art arda 3 hatada kapat" kuralı süreç içi, her panel isteği yeni süreç.
# Hatıra dosyada ($OWNERS_FILE.slow, satır "ad zaman hata"): sorulamayan kaynak OWN_SLOW_SEC boyunca sıranın sonuna alınır — öncekiler
# cevap verirse hiç sorulmaz (sebebi yine OQ_ERR'de: kart aynı sözü yazar), vermezse yine denenir. Cevap verince kayıt silinir
declare -A OSD=() OSD_E=(); OSD_LD=""
osd_load() {
    [ -n "$OSD_LD" ] && return 0; OSD_LD=1
    local s t e n; printf -v n '%(%s)T' -1
    [ -r "$OWNERS_FILE.slow" ] && while read -r s t e; do
        [[ "$t" =~ ^[0-9]+$ ]] && [ "$t" -le "$n" ] && [ $(( n - t )) -lt "$OWN_SLOW_SEC" ] && { OSD[$s]=$t; OSD_E[$s]="$e"; }
    done 2>/dev/null < "$OWNERS_FILE.slow"
    return 0
}
osd_save() {     # deneme turu yazmaz
    [ "$DRY" = 1 ] && return 0
    local s o=""; for s in "${!OSD[@]}"; do o+="$s ${OSD[$s]} ${OSD_E[$s]}"$'\n'; done
    printf '%s' "$o" > "$OWNERS_FILE.slow.tmp.$$" 2>/dev/null && mv -f "$OWNERS_FILE.slow.tmp.$$" "$OWNERS_FILE.slow" 2>/dev/null
    return 0
}
osd_mark() {     # KAYNAK 1|0 → sorulamadı (ilk kez: kaydet) | cevap verdi (kayıt varsa sil)
    local n
    if [ "$2" = 1 ]; then [ -n "${OSD[$1]}" ] && return 0; printf -v n '%(%s)T' -1; OSD[$1]=$n; OSD_E[$1]="${OS_ERR[$1]:-?}"; osd_save
    else [ -n "${OSD[$1]}" ] || return 0; unset "OSD[$1]" "OSD_E[$1]"; osd_save; fi
    return 0
}
os_seq() {       # → OS_SEQ = kaynaklar OWNER_SOURCES sırasıyla, yakında sorulamayanlar sonda
    local s late="" IFS=$' \t\n'; osd_load; OS_SEQ=""
    for s in ${OWNER_SOURCES//,/ }; do if [ -n "${OSD[$s]}" ]; then late+=" $s"; else OS_SEQ+=" $s"; fi; done
    OS_SEQ+="$late"
}
own_q() {        # IP → REPLY = "ASN | ÖNEK | CC | KAYIT | TARİH" (boş = kayıt yok), OQ_SRC = cevap veren kaynak, OQ_ERR = sorulamayanlar
    # OWNER_SOURCES sırasıyla ("Team Cymru: SERVFAIL; RIPEstat: TIMEOUT"; cevap veren kaynaktan SONRAKİLER yazılmaz). Hiçbiri cevap vermediyse 1
    local s x got="" IFS=$' \t\n'; local -A er=(); OQ_SRC=""; OQ_ERR=""; os_seq
    for s in $OS_SEQ; do
        if os_usable "$s"; then
            if "own_q_$s" "$1"; then got="$REPLY"; OQ_SRC="$s"; osd_mark "$s" 0; pa "own · $s (cevap)"; break; fi
            er[$s]="${OS_ERR[$s]:-?}"; osd_mark "$s" 1; pa "own · $s (sorulamadı)"
        else er[$s]="$REPLY"; fi
    done
    for s in ${OWNER_SOURCES//,/ }; do
        [ "$s" = "$OQ_SRC" ] && break
        x="${er[$s]-}"; [ -z "${er[$s]+x}" ] && [ -n "${OSD[$s]}" ] && x="${OSD_E[$s]:-?}"     # sona alındığı için sorulmayan: son hatası
        [ -n "${er[$s]+x}${OSD[$s]}" ] && { own_src_name "$s"; OQ_ERR+="${OQ_ERR:+; }$REPLY: $x"; }
    done
    REPLY="$got"; [ -n "$OQ_SRC" ]
}
own_name_q() {   # ASN → REPLY = sağlayıcının adı (kaynaklar sırayla, sorulamayan sonda; ilk cevap veren)
    local s IFS=$' \t\n'; os_seq
    for s in $OS_SEQ; do os_usable "$s" && "own_n_$s" "$1" && [ -n "$REPLY" ] && return 0; done
    REPLY=""; return 1
}
declare -A OSL_O=() OSL_F=() OSL_E=()
os_load() {      # kalıcı kaynak durumu ($OWNERS_FILE.src, satır "ad|son cevap|son hata|hata") → OSL_*
    local f="$OWNERS_FILE.src" s ok fl er; OSL_O=(); OSL_F=(); OSL_E=()
    [ -r "$f" ] && while IFS='|' read -r s ok fl er; do [ -n "$s" ] && { OSL_O[$s]=$(num "$ok"); OSL_F[$s]=$(num "$fl"); OSL_E[$s]="$er"; }; done < "$f"
    return 0
}
os_save() {      # bu turun sonuçları kalıcı duruma (tur sonunda; deneme turu yazmaz)
    [ "$DRY" = 1 ] && return 0
    local s out="" IFS=$' \t\n'; os_load
    for s in $OWN_SRC_CATALOG; do
        [ -n "${OS_T[$s]}" ] && OSL_O[$s]=${OS_T[$s]}
        [ -n "${OS_TF[$s]}" ] && { OSL_F[$s]=${OS_TF[$s]}; OSL_E[$s]="${OS_LE[$s]}"; }
        out+="$s|${OSL_O[$s]:-0}|${OSL_F[$s]:-0}|${OSL_E[$s]}"$'\n'
    done
    printf '%s' "$out" > "$OWNERS_FILE.src.tmp.$$" 2>/dev/null && mv -f "$OWNERS_FILE.src.tmp.$$" "$OWNERS_FILE.src" 2>/dev/null
    return 0
}
os_order() {     # → REPLY = kaynaklar: açıklar OWNER_SOURCES sırasıyla, sonra kapalılar
    local s IFS=$' \t\n'; REPLY=""
    for s in ${OWNER_SOURCES//,/ } $OWN_SRC_CATALOG; do [[ " $REPLY " == *" $s "* ]] || REPLY+="${REPLY:+ }$s"; done
}
os_json() {      # → stdout: [{"k","on","ok","f","e"}] (config get rf.own.src; panelin Sahip sorgusu tablosu)
    local s o="" on e IFS=$' \t\n'; os_load; os_order
    for s in $REPLY; do
        on=false; [[ ",$OWNER_SOURCES," == *",$s,"* ]] && on=true
        jstr "${OSL_E[$s]}"; e="$REPLY"
        o+="${o:+,}{\"k\":\"$s\",\"on\":$on,\"ok\":${OSL_O[$s]:-0},\"f\":${OSL_F[$s]:-0},\"e\":$e}"
    done
    printf '[%s]' "$o"
}
os_text() {      # → REPLY = açık kaynakların durumu, sırayla ("Team Cymru: hata: SERVFAIL; RIPEstat: çalışıyor"); mail / Slack
    local s t="" x IFS=$' \t\n'; os_load
    for s in ${OWNER_SOURCES//,/ }; do
        if [ "${OSL_F[$s]:-0}" -gt "${OSL_O[$s]:-0}" ]; then x=$(m "$M_OS_FAIL" "${OSL_E[$s]:-?}")
        elif [ "${OSL_O[$s]:-0}" -gt 0 ]; then x="$M_OS_OK"; else x="$M_OS_NEVER"; fi
        own_src_name "$s"; t+="${t:+; }$REPLY: $x"
    done
    REPLY="${t:-$M_OS_NONE}"
}
# ÜLKE CSF'in kendi verisinden (1.15.134; 1.18.12'de sağlayıcı kısmı kalktı: sağlayıcı yerel ağ verisinden, owner_resolve). Ülke CSF'in
# iplookup'ından (CC_DENY / CC_IGNORE'un ülke verisi): ekranda görünen ülke, CSF'in ban / izin kararında kullandığıyla aynıdır (Cymru
# tahsis ülkesini verir, CSF IP konumunu; sunucu kopyasında 1.104 bloğun 637'sinde farklıydı). CC_LOOKUPS kapalıysa ülke sahip kaynağından.
# Okuma: CSF'in perl'ü ile bir kez açılan yardımcı süreç. Cevap biçimi "|ÜLKE|" (ilk ve son alan eski sağlayıcı / ad alanlarının yeri: boş)
CSO_ST=""
CSO_PERL='$| = 1; my $L = eval { require ConfigServer::LookUpIP; 1 } ? 1 : 0;
    while (my $ip = <STDIN>) { chomp $ip; my $cc = "";
        if ($L) { my @r = eval { ConfigServer::LookUpIP::iplookup($ip, 1) }; $cc = $r[0] // "" } $cc = "" unless $cc =~ /^[A-Z]{2}$/;
        print "|$cc|\n" }'
csf_own_q() {    # IP → CSO_C (ülke; bilinmiyorsa boş). CSO_A / CSO_N hep boş (eski sağlayıcı alanları; okuyucular boşu "yok" sayar)
    CSO_A=""; CSO_C=""; CSO_N=""
    if [ -z "$CSO_ST" ]; then
        CSO_ST=0; local p lk
        lk=$(conf_val CC_LOOKUPS | tr -d ' '); [ "$lk" = 0 ] && lk=""
        [ -n "$lk" ] || return 0
        p=$(sed -n '1s/^#![[:space:]]*\([^[:space:]]*\).*/\1/p' "$CSF_BIN" 2>/dev/null); [[ "$p" == *perl* ]] || p=perl
        coproc CSOP { exec "$p" -I"$CSF_LIB" -e "$CSO_PERL" 2>/dev/null; }
        CSO_ST=1
    fi
    [ "$CSO_ST" = 1 ] || return 0
    { printf '%s\n' "$1" >&"${CSOP[1]}"; } 2>/dev/null || { CSO_ST=0; return 0; }
    # ayraç "|" (adda temizlenir): sekme IFS boşluğu sayılır, ardışık iki sekme birleşir → ASN boşken ülke ASN yerine geçiyordu ("ASUS")
    IFS='|' read -r -t 10 CSO_A CSO_C CSO_N <&"${CSOP[0]}" || { CSO_ST=0; CSO_A=""; CSO_C=""; CSO_N=""; }
    [[ "$CSO_A" =~ ^[0-9]+$ ]] || CSO_A=""; [[ "$CSO_C" =~ ^[A-Z]{2}$ ]] || CSO_C=""
}
owner_resolve() { # IP → RES_ASN, RES_NAME, RES_CC, RES_PFX, RES_REG, RES_ALLOC, RES_ASRC / RES_CSRC (csf | sahip kaynağı | ""), RES_DNS (bir
    # sahip kaynağı cevap verdi mi), RES_PSRC (cevap veren kaynak), RES_SERR (sorulamayan kaynaklar ve sebepleri). Sahibin TEK çözücüsü:
    # tur önbelleği (owner_lookup) ve IP kartı (do_lookup) bunu çağırır
    local a b c d txt casn="" ccc="" cname=""
    RES_ASN=""; RES_NAME=""; RES_CC=""; RES_PFX=""; RES_REG=""; RES_ALLOC=""; RES_ASRC=""; RES_CSRC=""; RES_DNS=0; RES_SERR=""; RES_PSRC=""
    pa "own · önce"; csf_own_q "$1"; pa "own · ASN / ülke verisi (perl)"
    if ! own_q "$1"; then
        [ "$LOOKUP" = 1 ] && RES_SERR="$OQ_ERR"   # hiçbir kaynak sorulamadı (SERVFAIL, zaman aşımı, HTTP hatası): aralık bilinmiyor
    else
        RES_DNS=1; RES_PSRC="$OQ_SRC"; RES_SERR="$OQ_ERR"     # önceki kaynaklar sorulamadıysa sebepleri: kart "RIPEstat (Team Cymru: SERVFAIL)"
        txt="$REPLY"      # "60729 | 185.220.101.0/24 | DE | ripencc | 2017-09-12" (Cymru: çok satırda en dar önek)
        casn=$(printf '%s' "$txt" | cut -d'|' -f1 | awk '{print $1}')
        RES_PFX=$(printf '%s' "$txt" | cut -d'|' -f2 | tr -d ' '); [[ "$RES_PFX" =~ ^[0-9.]+/[0-9]{1,2}$ ]] || RES_PFX=""
        ccc=$(printf '%s' "$txt" | cut -d'|' -f3 | tr -d ' ')
        RES_REG=$(printf '%s' "$txt" | cut -d'|' -f4 | tr -d ' ')
        RES_ALLOC=$(printf '%s' "$txt" | cut -d'|' -f5 | tr -d ' ')
    fi
    # KAYIT KURUMU ve TAHSİS TARİHİ yerel veriden: aralığı hangi kaynak verirse versin (RIPEstat vermez) kartın satırı çizilir; yerel
    # kaynak kapalı olsa da nro dizini varsa okunur
    local nreg="" ncc="" nd="" nx
    if [ -z "$RES_REG" ] && [ -s "$NET_DIR/nro.idx" ] && net_q "$1"; then
        IFS='|' read -r nx nx nx nreg ncc nd nx <<< "$REPLY"
        RES_REG="$nreg"; [ -n "$RES_ALLOC" ] || RES_ALLOC="$nd"; [ -n "$ccc" ] || { ccc="$ncc"; [ -n "$RES_PSRC" ] || RES_PSRC=local; }
    fi
    # listeler ağ verisinden kuruluyorsa sağlayıcı da ondan (banın listesiyle aynı kural: en dar duyurulan aralık); sahip kaynaklarının
    # sırasından bağımsız, ağ gerekmez
    local las=""
    asn_ris && ris_as "$1" && las="$REPLY"
    if [ -n "$las" ]; then
        RES_ASN="$las"; RES_ASRC=local
        if [ -z "${ASNAME[$las]+x}" ]; then
            if net_q "AS$las" && [ -n "$REPLY" ]; then ASNAME[$las]="$REPLY"; else own_name_q "$las" && ASNAME[$las]="$REPLY"; fi
        fi
        RES_NAME="${ASNAME[$las]:-}"
    elif [[ "$casn" =~ ^[0-9]+$ ]]; then
        RES_ASN="$casn"; RES_ASRC="$RES_PSRC"
        if [ -z "${ASNAME[$casn]+x}" ]; then
            own_name_q "$casn" && ASNAME[$casn]="$REPLY"
        fi
        RES_NAME="${ASNAME[$casn]}"
    fi
    if [ -n "$CSO_C" ]; then RES_CC="$CSO_C"; RES_CSRC=csf; elif [ -n "$ccc" ]; then RES_CC="$ccc"; RES_CSRC="$RES_PSRC"; fi
}
# SAHİP ADI tek kısaltma kuralı (panelin shortName'i ile aynı; 1.15.150): "tanıtıcı - Ad, ÜLKE" → "Ad"; CSF'in ASN verisinde tanıtıcı
# tiresiz gelir: adın başında yinelenen ("M247 M247 Europe SRL") ve -AS ile biten ("TELLCOM-AS Superonline …") tanıtıcı atılır
name_short() {   # AD → REPLY
    local n="$1" w r
    [[ "$n" =~ ^(AS[0-9]+[[:space:]]+)?([^ ]+[[:space:]]+)?-[[:space:]]+(.*)$ ]] && n="${BASH_REMATCH[3]}"
    [[ "$n" =~ ^AS[0-9]+[[:space:]]+(.*)$ ]] && n="${BASH_REMATCH[1]}"
    [[ "$n" =~ ^(.*),[[:space:]]*[A-Z]{2}$ ]] && n="${BASH_REMATCH[1]}"
    if [[ "$n" == *" "* ]]; then w="${n%% *}"; r="${n#* }"; [[ "${r,,}" == "${w,,}"* ]] && n="$r"; fi
    [[ "$n" =~ ^[A-Za-z0-9]+(-[A-Za-z0-9]+)*-[Aa][Ss][0-9]*(-[A-Za-z]{2})?[[:space:]]+([^[:space:]].*)$ ]] && n="${BASH_REMATCH[3]}"
    REPLY="$n"
}
own_clean() {    # "AS123 tanıtıcı - Ad, CC" → REPLY "AS123 Ad, CC" (mail, Slack, olay kaydının owner alanı; panel aynı kuralla kısaltır)
    local s="$1" a n cc=""
    [[ "$s" =~ ^(AS[0-9]+)\ (.+)$ ]] || { REPLY="$s"; return 0; }
    a="${BASH_REMATCH[1]}"; n="${BASH_REMATCH[2]}"
    [[ "$n" =~ ^(.*)(,[[:space:]]*[A-Z]{2})$ ]] && { n="${BASH_REMATCH[1]}"; cc="${BASH_REMATCH[2]}"; }
    name_short "$n"; REPLY="$a $REPLY$cc"
}
owner_lookup() { # IP → OWN_LONG ("AS60729 ARTIKEL10, DE"), OWN_SHORT ("AS60729 DE"), OWN_ASN, OWN_CC; OWN_UNK=1 ise sorulamadı
    local p="${1%.*}" a b c d txt asn cc name
    OWN_UNK=0
    # süresi geçmiş kayıt yalnız tur tazelerken (OWN_REFRESH=1, backfill_owners) yeniden sorulur; panel istekleri eskisini gösterir
    if [ -z "${OWN_L[$p]+x}" ] || { [ "${OWN_REFRESH:-0}" = 1 ] && [ -n "${OWN_OLD[$p]+x}" ]; }; then
        owner_resolve "$1"
        if [ "$RES_DNS" = 0 ] && [ -z "$RES_ASN" ]; then
            OWN_UNK=1
            # sorulamadı: eski kayıt varsa o kalır (silinmez, "—" olmaz)
            [ -n "${OWN_L[$p]+x}" ] && { own_clean "${OWN_L[$p]}"; OWN_LONG="$REPLY"; OWN_SHORT="${OWN_S[$p]}"; OWN_ASN="${OWN_A[$p]}"; OWN_CC="${OWN_C[$p]}"; return; }
            OWN_LONG=""; OWN_SHORT=""; OWN_ASN=""; OWN_CC=""; return
        fi
        # Cymru cevap vermediyse duyurulan aralık bilinmiyor: eski kaydınki kalır (yalnız CSF verisi tazelendi), kayıt eskimiş kalır
        if [ "$RES_DNS" = 1 ]; then unset 'OWN_OLD[$p]'; OWN_P[$p]="$RES_PFX"; fi
        OWN_A[$p]=""; OWN_C[$p]=""; OWN_L[$p]=""; OWN_S[$p]=""; OWN_AS[$p]="$RES_ASRC"; OWN_CS[$p]="$RES_CSRC"
        own_set "$p" "$RES_ASN" "$RES_CC" "$RES_NAME"
        OWN_NEW[$p]=1
    fi
    own_clean "${OWN_L[$p]}"; OWN_LONG="$REPLY"; OWN_SHORT="${OWN_S[$p]}"; OWN_ASN="${OWN_A[$p]}"; OWN_CC="${OWN_C[$p]}"
}
# Önbellek satırı: "a.b.c|ASN|CC|KURUM|zaman". Sorgulanıp bilgi çıkmayan blok da (boş ASN) saklanır,
# her turda boşuna yeniden sorulmasın. OWNER_TTL_DAYS'ten eski kayıt da okunur ve gösterilir (OWN_OLD); tur onu yeniden sorar,
# sorgu başarısızsa eski bilgi kalır. Önce eski kayıt hiç okunmuyor ve dosyadan siliniyordu: aynı günlerde sorulmuş binlerce blok
# aynı günlerde "—" oluyor, tur 50'şer yenileyene kadar listelerde kimi satırın sahibi var kiminin yok görünüyordu.
declare -A OWN_N OWN_T OWN_NEW OWN_P OWN_OLD OWN_AS OWN_CS OWN_KEEP_T   # OWN_P: /24'ün sahibinin duyurduğu aralık (Team Cymru); OWN_AS / OWN_CS: ASN ve ülkenin kaynağı (csf|cymru)
own_set() {      # BLOK ASN ÜLKE AD → OWN_A/C/N/L/S (önbellek satırının gösterim alanları; owners_load'un awk'ı ile aynı biçim)
    local p="$1" asn="$2" cc="$3" name="$4"
    [[ "$asn" =~ ^[0-9]+$ ]] || return 0
    OWN_A[$p]="$asn"; OWN_C[$p]="$cc"; OWN_N[$p]="$name"
    OWN_L[$p]="AS$asn ${name:-?}"; [ -z "$name" ] && [ -n "$cc" ] && OWN_L[$p]="AS$asn, $cc"
    OWN_S[$p]="AS$asn${cc:+ $cc}"
}
owners_csf_sync() { # tur: kaynak alanı olmayan (1.15.134 öncesi, Team Cymru'dan yazılmış) kayıtların ASN / ad / ülkesi CSF verisinden yeniden
    # (DNS sorgusu yok; duyurulan aralık ve zaman korunur). Bir kez: sonra her kayıt kaynağıyla yazılır
    local p n=0
    for p in "${!OWN_T[@]}"; do
        [ -n "${OWN_AS[$p]}" ] && continue
        csf_own_q "$p.1"; [ "$CSO_ST" = 1 ] || return 0
        [ -n "$CSO_A$CSO_C" ] || { OWN_AS[$p]=cymru; OWN_CS[$p]=cymru; continue; }
        local a="${OWN_A[$p]}" c="${OWN_C[$p]}" nm="${OWN_N[$p]}" as=cymru cs=cymru
        [ -n "$CSO_A" ] && { a="$CSO_A"; nm="$CSO_N"; as=csf; }
        [ -n "$CSO_C" ] && { c="$CSO_C"; cs=csf; }
        OWN_AS[$p]="$as"; OWN_CS[$p]="$cs"; own_set "$p" "$a" "$c" "$nm"; OWN_NEW[$p]=1; OWN_KEEP_T[$p]=1; n=$((n + 1))
    done
    [ "$n" -gt 0 ] && log "$(m "$M_OWN_SYNC" "$n")"
    return 0
}
owners_load() {  # sahip önbelleği → OWN_A/C/N/T/P/L/S (geçerli ve süresi dolmamış satırlar). Satırlar awk'ta süzülüp atamaya çevrilir,
    # tek eval ile yüklenir: banlı tekillerin her /24'ü bir satır, binlerce satırda satır başına bash read + düzenli ifade durum
    # çıktısını ~1 sn uzatıyordu. Değerler çift tırnak içinde, \ " $ ` kaçışlı.
    [ -r "$OWNERS_FILE" ] || return 0
    # süreç başına bir kez (dosya değişmediyse): IP sorgusu iki ayrı yerden çağırıyordu, her biri bütün dosyayı yeniden yükledi
    # (lin kopyasında ölçüldü: 2 çağrı, awk 237 + eval 504 ms)
    local osg; osg=$(stat -c '%Y.%s' "$OWNERS_FILE" 2>/dev/null)
    [ -n "$osg" ] && [ "$osg" = "${OWN_LDS:-}" ] && return 0
    OWN_LDS="$osg"
    local min=$(( $(date +%s) - OWNER_TTL_DAYS * 86400 )) ows
    # 1.15.91 kesimi: bu andan (2026-11-11 15:46 UTC) önce yazılan kayıtların duyurulan aralığı Cymru cevabının ilk satırından (çok satırda
    # rastgele; artık cymru_line en darı seçer) — bir kez eskimiş sayılır, tur her seferinde BACKFILL_MAX kadarını yeniler (877 blok ≈ 18 tur).
    # Sabit an: ilk okumada yazılan bir kesim, yükseltmeden sonra doğru yazılmış kayıtları da eskitiyordu (durum tablosu hiyerarşi düştü)
    [ "$min" -lt 1794412000 ] && min=1794412000
    pa "own_önce"
    ows="$(LC_ALL=C awk -F'|' -v min="$min" '
        function q(x) { gsub(/[\\"$`]/, "\\\\&", x); return "\"" x "\"" }
        $1 ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?$/ && $5 ~ /^[0-9]+$/ {
            k = $1; l = ""; o = ""
            if ($5 + 0 < min + 0) printf "OWN_OLD[%s]=1;", k        # süresi geçmiş: gösterilir, tur yeniden sorar (backfill_owners)
            if ($2 != "") { l = "AS" $2 " " ($4 != "" ? $4 : "?"); if ($4 == "" && $3 != "") l = "AS" $2 ", " $3; o = "AS" $2 ($3 != "" ? " " $3 : "") }
            printf "OWN_A[%s]=%s;OWN_C[%s]=%s;OWN_N[%s]=%s;OWN_T[%s]=%s;OWN_P[%s]=%s;OWN_L[%s]=%s;OWN_S[%s]=%s;OWN_AS[%s]=%s;OWN_CS[%s]=%s\n", k, q($2), k, q($3), k, q($4), k, q($5), k, q($6), k, q(l), k, q(o), k, q($7), k, q($8) }' "$OWNERS_FILE")"
    pa "own_awk"; [ -n "${AG_PROF:-}" ] && pc "own_satır" "$(wc -l < "$OWNERS_FILE")"
    eval "$ows"
    pa "own_eval"
}
owners_save() {  # yalnız yeni sorgu olduysa; atomik
    local p now tmp
    [ "$DRY" = 1 ] && return 0
    [ ${#OWN_NEW[@]} -gt 0 ] || return 0
    now=$(date +%s); tmp="$OWNERS_FILE.tmp.$$"
    for p in "${!OWN_A[@]}"; do
        [ -n "${OWN_NEW[$p]+x}" ] && [ -z "${OWN_KEEP_T[$p]+x}" ] && OWN_T[$p]="$now"
        [ -n "${OWN_T[$p]}" ] || continue
        # süresi geçmiş ve tazelenmemiş kayıt gösterim için kalır; yenileme süresinin 4 katından eskisi (artık hiçbir listede değil) atılır
        [ -n "${OWN_OLD[$p]+x}" ] && [ "${OWN_T[$p]}" -lt $(( now - OWNER_TTL_DAYS * 4 * 86400 )) ] && continue
        printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "$p" "${OWN_A[$p]}" "${OWN_C[$p]}" "${OWN_N[$p]//|/ }" "${OWN_T[$p]}" "${OWN_P[$p]}" "${OWN_AS[$p]}" "${OWN_CS[$p]}"
    done > "$tmp" && mv -f "$tmp" "$OWNERS_FILE"
}
deny_prefixes() {   # csf.deny'deki grupların ve tekillerin /24 önekleri (tekrarsız) → stdout
    local i c
    for c in "${!SINGLE_NOTE[@]}"; do echo "${c%.*}"; done
    for i in "${!DC_TXT[@]}"; do c="${DC_TXT[i]%/*}"; echo "${c%.*}"; done
}
# Etkinlik sayımının tek sınıflandırıcısı (awk): olay türü + adres → A blok banı, P kalıcıya alındı, T geçici blok banı, W1 / W2 şüpheli
# aralık / ağ, S atlandı; öteki olaylar "". Elle ban yalnız aralıksa blok banıdır (tek IP banı değil). Panelin Etkinlik grafiği (durum
# çıktısı "daily") ve haftalık özet aynı işlevi ve aynı tekilleştirmeyi (sınıf + adres + gün) kullanır: önce özet ham olay sayıyordu,
# aynı hafta için mail ile grafik farklı sayı veriyordu.
AWK_EVC='function evcls(ty, c) { return (ty == "add24" || ty == "lfd_netblock" || (ty == "manual_ban" && index(c, "/"))) ? "A" : ty == "promote" ? "P" : ty == "temp24" ? "T" : (ty == "warn16" || ty == "warnpfx") ? "W1" : ty == "warn16t" ? "W2" : ty == "skip_wl" ? "S" : "" }'
listed_prefixes() { # tekil ve csf.deny aralıkları dışında listelerde görünen satırların /24 önekleri → stdout: kısmi banlar (elle /32
    # dahil; csf.deny gelişmiş satırları), geçici aralık banları (csf.tempban), susturulanlar. Sahip sorgusu (backfill_owners) ve durum
    # çıktısının sahip haritası aynı listeyi kullanır: önce ikisi de bunları atlıyordu, Aktif aralık banları / Susturulanlar'da "—"
    local c i
    pb_load; for c in "${!PB_P[@]}"; do c="${c%/*}"; echo "${c%.*}"; done
    tb_load; for i in "${TB_RI[@]}"; do c="${TB_A[i]%/*}"; echo "${c%.*}"; done
    ign_load; for i in "${!IGN_C[@]}"; do c="${IGN_C[i]%/*}"; echo "${c%.*}"; done
    # Geçmiş'teki olayların adresleri: listede artık durmayan adresin olayında sahip görünmüyordu (aynı ekranda listedekinin
    # olayında görünürken)
    # olay kaydından önceki işler de (günlükten çıkarılan kayıtlar, LOGHIST_FILE) Geçmiş'te aynı listede durur
    local f
    for f in "$EVENTS_FILE" "$LOGHIST_FILE"; do
        [ -r "$f" ] && grep -ho '"cidr":"[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.' "$f" 2>/dev/null | sed 's/^"cidr":"//; s/\.$//'
    done
    return 0
}
pending_prefixes() { # sayaçta izlenen /24 önekleri → stdout
    [ -r "$SAYAC_FILE" ] && awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ { print $1 }' "$SAYAC_FILE"
    return 0
}
bf_order() {     # → stdout: sahibi sorulacak bloklar (a.b.c), öncelik sırasıyla — sorgu (backfill_owners) ve ölçüm (own_measure) aynı liste
    local i c
    { for c in "${AGG[@]}"; do c="${c%/*}"; echo "${c%.*}"; done
      listed_prefixes
      pending_prefixes
      for i in "${!DC_TXT[@]}"; do c="${DC_TXT[i]%/*}"; echo "${c%.*}"; done
      for c in "${!SINGLE_NOTE[@]}"; do echo "${c%.*}"; done; } | awk '!seen[$0]++'
}
# ölçüm (own_health okur): sorulacaklar listesinde olup uyarı süresinden uzun süredir sorulduğu hâlde eski kalan bloklar → owners.overdue ("sayı
# örnek,…"). Sorgu hiç çalışamadıysa da (DNS aracı cevap vermiyor: asıl bildirilecek durum) yapılır; bütçe dolduysa (sırası gelmeyen
# bloklar var: "alınamadı" değil "henüz sorulmadı") yapılmaz
own_measure() {
    [ "$DRY" != 1 ] && [ "$LOOKUP" != 0 ] || return 0
    [ "${BF_N:-0}" -lt "$BACKFILL_MAX" ] || return 0
    # blok başına İLK "sorulduğu hâlde eski kaldı" anı (owners.stale0: "a.b.c zaman"): uyarı süresi kaydın yaşından değil oradan sayılır —
    # önbellekte eski kalmış bir blok listeye yeni girdiği turda "yenilenemiyor" sayılmasın. Tazelenen ya da listeden çıkan blok düşer
    local now f0="$OWNERS_FILE.stale0" on=0 ox="" p t0 out="" IFS=$' \t\n'; local -A S0=(); now=$(date +%s)
    [ -r "$f0" ] && while read -r p t0; do [[ "$t0" =~ ^[0-9]+$ ]] && S0[$p]=$t0; done < "$f0"
    for p in $(bf_order); do
        [ -n "${OWN_OLD[$p]+x}" ] || continue
        t0=${S0[$p]:-$now}; out+="$p $t0"$'\n'
        [ $(( now - t0 )) -gt $(( OWNER_FAIL_DAYS * 86400 )) ] || continue
        on=$((on + 1)); [ "$on" -le 5 ] && ox+="${ox:+,}$p.0/24"
    done
    printf '%s' "$out" > "$f0" 2>/dev/null
    echo "$on $ox" > "$OWNERS_FILE.overdue" 2>/dev/null
}
backfill_owners() { # sahibi bilinmeyen blokları bu turda sorgula (en fazla BACKFILL_MAX)
    local p n=0
    BF_N=0
    own_can || return 0
    local i c order
    # Önce CSF Auto-Group'un kendi grupları (tabloda görünenler), sonra csf.deny'deki diğer
    # bloklar, en son tekiller. csf.deny'de başka kaynaklı çok sayıda CIDR olabiliyor (sunucuda
    # ölçüldü: 31 grup varken bir ASN'de 36 blok) — onlar grupların önüne geçmesin.
    # tablodaki kısmi banlar (elle /32 dahil; csf.deny gelişmiş satırları) ve geçici aralık banları da: önce sorgulanmıyorlardı,
    # Aktif aralık banları'nda sahipleri "—" kalıyordu (IP kartı aynı adresin sahibini gösterirken)
    order=$(bf_order)
    # IP kartının taze sorgusu sahibin değiştiğini gördüyse (owners.stale): o bloklar eskimiş sayılır ve en önce sorulur
    local stale=""
    if [ -s "$OWNERS_FILE.stale" ]; then
        stale=$(awk '/^[0-9]+\.[0-9]+\.[0-9]+$/ && !s[$0]++' "$OWNERS_FILE.stale")
        for p in $stale; do [ -n "${OWN_L[$p]+x}" ] && OWN_OLD[$p]=1; done
        [ "$DRY" = 1 ] || : > "$OWNERS_FILE.stale"
        order=$(printf '%s\n%s\n' "$stale" "$order" | awk 'NF && !s[$0]++')
    fi
    # "Şimdi yenile": bilinen bloklar da eskimiş sayılır (sıra listelerdekiler önce; tur başına BACKFILL_MAX)
    rf_forced own && for p in $order; do [ -n "${OWN_L[$p]+x}" ] && OWN_OLD[$p]=1; done
    # sıra: sahibinin değiştiği görülenler, hiç bilinmeyenler, süresi geçmiş olanlar (gösterilmeye devam ederler; burada tazelenir)
    local OWN_REFRESH=1 p2
    for p2 in st new old; do
        for p in $order; do
            case "$p2" in
                st)  case "$NL$stale$NL" in *"$NL$p$NL"*) ;; *) continue ;; esac; [ -n "${OWN_OLD[$p]+x}" ] || continue ;;
                new) [ -n "${OWN_L[$p]+x}" ] && continue ;;
                old) [ -n "${OWN_OLD[$p]+x}" ] || continue ;;
            esac
            [ "$n" -ge "$BACKFILL_MAX" ] && break 2
            owner_lookup "$p.1"; n=$((n + 1))
            own_can || break 2
        done
    done
    BF_N=$n
}
resolve_a() {    # HOSTNAME → REPLY = IPv4 adresleri (satır satır)
    if [ "$LOOK_OK" = 1 ]; then
        dns_q A "$1" || { [ "$DNS_NAME" = 1 ] || return 1; REPLY=""; return 0; }      # ad cevapsız, çözücü sağlam: adres yok (lfd: gethostbyname boş)
        REPLY=$(printf '%s\n' "$REPLY" | grep -E "$IPV4_RE")
    elif command -v getent >/dev/null 2>&1; then
        REPLY=$(timeout 3 getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}' | sort -u)
    else REPLY=""; fi
    return 0
}
short_reason() { # "# lfd: (sshd) Failed SSH login from IP (CC/..): 5 in ... - Sat Sep 26 ..." → "(sshd) Failed SSH login"
    local r="$1" w
    r="${r#"${r%%[![:space:]]*}"}"; r="${r#\#}"; r="${r#"${r%%[![:space:]]*}"}"; r="${r#lfd: }"; r="${r#lfd - }"
    [[ "$r" =~ $RE_DCUT ]] && r="${BASH_REMATCH[1]}"
    # geri yüklenen tekilin notu ("… - 172.94.9.0/24 kaldırılınca geri yüklendi", iki dilde) ayrılır: 100 karakter sınırı yalnız sebebe
    # uygulanır, not sonda tam kalır (1.15.149; sınır adresin ortasına denk geliyordu: "- 172.94.9.0/...")
    local rn=""
    if [[ "$r" =~ ^(.*)\ -\ ([0-9.]+/[0-9]+\ kaldırılınca\ geri\ yüklendi|restored\ when\ [0-9.]+/[0-9]+\ was\ removed)$ ]]; then
        r="${BASH_REMATCH[1]}"; rn="${BASH_REMATCH[2]}"
    fi
    # "(PERMBLOCK) IP (CC/…) has had more than 3 temp blocks in the last 86400 secs": IP'den kesilince yalnız "(PERMBLOCK)"
    # kalıyordu; neden kalıcıya alındığı (LF_PERMBLOCK_COUNT / _INTERVAL) okunur metne çevrilir ("PERMBLOCK" sözcüğü kalır:
    # panel servisi ondan tanır)
    if [[ "$r" =~ \(PERMBLOCK\).*more\ than\ ([0-9]+)\ temp\ blocks\ in\ the\ last\ ([0-9]+)\ secs ]]; then
        local pn=$(( BASH_REMATCH[1] + 1 )) ps="${BASH_REMATCH[2]}"
        w=$(dur_text "$ps")     # süre her yerde tek biçimde (1.16.43; önce yalnız burada "24 saat / 5 dakika")
        REPLY=$(m "$M_PERMB" "$w" "$pn")${rn:+ - $rn}; return 0
    fi
    # kayda eski sürümün cümlesiyle geçmiş tekrar ban ("son 72 saat içinde", "in the last 72 hour(s)"; 1.16.43 öncesi): süre bugünkü
    # biçime çevrilir (1.16.71; aynı cümle bir satırda "3 gün", ötekinde "72 saat" yazıyordu). Panelin whyText işlevi aynısını yapar
    if [[ "$r" =~ ^(.*\(PERMBLOCK\):[^0-9]*)([0-9]+)\ (saat|dakika|saniye|hour\(s\)|minute\(s\)|second\(s\))(.*)$ ]]; then
        local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}" om=1
        case "$o3" in saat|hour*) om=3600 ;; dakika|minute*) om=60 ;; esac
        w=$(dur_text $(( 10#$o2 * om )))
        REPLY="$o1$w$o4${rn:+ - $rn}"; return 0
    fi
    [[ "$r" == *"$2"* ]] && [ -n "${r%%"$2"*}" ] && r="${r%%"$2"*}"
    r="${r%"${r##*[![:space:]]}"}"
    for w in " from" " by" " for" ":" " -"; do [[ "$r" == *"$w" ]] && r="${r%"$w"}"; done
    r="${r%"${r##*[![:space:]]}"}"
    # "(mod_security) mod_security (id:1302) triggered" → "ModSecurity 1302: WP LOGIN VIEW RATE LIMIT: …"
    if [[ "$r" =~ mod_security\ \(id:([0-9]+)\) ]]; then
        w="${BASH_REMATCH[1]}"; modsec_msg "$w"
        r="ModSecurity $w${REPLY:+: $REPLY}"
    fi
    # sebep kesilmez (1.15.150, kullanıcı: "hiç kesmeyelim"; önce 100 karakterde "..." — panel, mail ve Slack aynı metni gösteriyor)
    REPLY="$r${rn:+ - $rn}"
}
ip_line() {      # IP NOTE WITH_OWNER(0|1) → REPLY = "   - IP  hostname  [ASN CC]  sebep"
    local host="-" why out
    ptr_lookup "$1"; [ -n "$REPLY" ] && host="$REPLY"
    short_reason "$2" "$1"; why="$REPLY"
    printf -v out '   - %-15s  %s' "$1" "$host"
    # Aynı satırın JSON hâli (olay kaydı için) → IPJ
    local jh="" jw
    [ "$host" != "-" ] && jh="$host"
    jstr "$jh"; jh="$REPLY"; jstr "$why"; jw="$REPLY"
    IPJ="{\"ip\":\"$1\",\"host\":$jh,\"why\":$jw"
    # owner_lookup DNS sorgusu yapar ve REPLY'yi ezer → satır "out" içinde toplanır
    if [ "$3" = 1 ]; then
        owner_lookup "$1"; [ -n "$OWN_SHORT" ] && out+="  [$OWN_SHORT]"
        local q="${1%.*}" a b c d
        if [ "$OWN_UNK" = 0 ] && [ -n "$OWN_ASN" ] && [ -z "${OWN_P[$q]}" ]; then
            if own_q "$1"; then
                OWN_P[$q]=$(printf '%s' "$REPLY" | cut -d'|' -f2 | tr -d ' '); [[ "${OWN_P[$q]}" =~ ^[0-9.]+/[0-9]{1,2}$ ]] || OWN_P[$q]=""
                OWN_NEW[$q]=1
            fi
        fi
        jstr "$OWN_LONG"; IPJ+=",\"owner\":$REPLY,\"asn\":\"$OWN_ASN\",\"cc\":\"$OWN_CC\",\"pfx\":\"${OWN_P[$q]}\""
    fi
    # Satır panelin IP tablosuyla aynı sırada (ipWhyCell): servis · sebep · denenen hesaplar. Servis motorun tek sınıflandırıcısından
    # (AWK_CLS; panelin svcOfReason'ı ile aynı kurallar, tests/senaryo/siniflama.sh). Önce mailde servis adı yoktu.
    local sv svt
    sv=$(LC_ALL=C awk -v r="$why" "$AWK_CLS"' BEGIN { print cls(r) }')
    # panelin ipWhyCell kurali (1.16.70): sebebi olmayan satir "diger" degil "sebebi kayitli degil"; eklentinin elle tekil bani
    # ("csf_autogroup: elle …") "diger" degil "elle ban". Once bildirimde ikisi de "diger" yaziyordu
    [ -n "$why" ] || sv=norec
    [[ "$why" == csf_autogroup:* ]] && [ "${sv:-other}" = other ] && sv=manual
    svc_names "${sv:-other}"; svt="$REPLY"
    # PERMBLOCK: önceki geçici banın servisi (lfd günlüğünden, biliniyorsa) servisin yanında (panel: "tekrar banlanan · önceki ban: SSH")
    if [[ "$why" == *PERMBLOCK* ]] && [ -n "${PERM_CLS[$1]+x}" ] && [ -n "${PERM_CLS[$1]}" ]; then
        svc_names "${PERM_CLS[$1]}"; svt+=" · $(m "$M_PB_SVC" "$REPLY")"
        IPJ+=",\"svc\":\"${PERM_CLS[$1]}\""      # panel aynı bilgiyi gösterir (önce yalnız mail metnindeydi)
    fi
    # tekrar banda sebep "Tekrar ban (PERMBLOCK): …" diye başlar, servis adı zaten "tekrar banlanan": yalnız devamı yazılır (panelin
    # ipWhyCell'i ile aynı; olay kaydındaki metin değişmez — panel tekrar banı o sözcükle tanır)
    local wd="$why"; [ "$sv" = repeat ] && [[ "$wd" =~ ^(Tekrar\ ban|Repeat\ ban)\ \(PERMBLOCK\)[[:space:]]*[:–-]?[[:space:]]*(.*)$ ]] && wd="${BASH_REMATCH[2]}"
    # eklentinin kendi yorumu panelin whyText'i gibi gosterilir: "csf_autogroup: " on eki ve " - do not delete" eki yazilmaz
    if [[ "$wd" == csf_autogroup:* ]]; then wd="${wd#csf_autogroup:}"; wd="${wd#"${wd%%[![:space:]]*}"}"; wd="${wd% - do not delete}"; wd="${wd% - DO NOT DELETE}"; fi
    [ -n "$wd" ] && why="$svt · $wd" || why="$svt"
    acct_text "$1" "$why" "$ACCT_ROW"; [ -n "$REPLY" ] && why+="${why:+ · }$REPLY"
    [ -n "${ACCTM[$1]}" ] && IPJ+=",\"acct\":${ACCTM[$1]}"
    IPJ+="}"
    [ -n "$why" ] && out+="  $why"
    REPLY="$out"
}
ip_lines() {     # "IP IP ..." KIND(perm|temp|mix) WITH_OWNER → REPLY; tekrarsız, sıralı, ilk 40, fazlası "(+N)"
    # Olay kaydına (IPS_J) 256 IP'ye kadar yazılır: banın / uyarının dayandığı IP'ler sonradan kartta tek tek görünsün (tekiller
    # blok banı konunca csf.deny'den silinir, başka kaynağı kalmaz). 40'tan sonrakilerde sahip sorgusu yok: IP ve sebep.
    local all ip n=0 total out="" note js="" jw
    all=$(printf '%s\n' $1 | grep -E "$IPV4_RE" | sort -Vu)
    total=$(printf '%s\n' "$all" | grep -c .)
    for ip in $all; do
        [ "$n" -ge 256 ] && break; n=$((n + 1))
        case "$2" in temp) note="${TNOTE[$ip]:-${TEL_NOTE[$ip]}}" ;; mix) note="${SINGLE_NOTE[$ip]:-${TNOTE[$ip]:-${TEL_NOTE[$ip]}}}" ;; *) note="${SINGLE_NOTE[$ip]}" ;; esac
        if [ "$n" -le 40 ]; then ip_line "$ip" "$note" "$3"; out+="$REPLY$NL"; js+="${js:+,}$IPJ"
        else short_reason "$note" "$ip"; jstr "$REPLY"; jw="$REPLY"; js+="${js:+,}{\"ip\":\"$ip\",\"why\":$jw}"; fi
    done
    [ "$total" -gt 40 ] && out+="   (+$((total - 40)))$NL"
    IPS_J="[$js]"; IPS_TOTAL="$total"   # olay kaydı için: 256 IP'ye kadar JSON + toplam
    REPLY="$out"
}
owner_line() {   # "IP IP ..." → REPLY = ilk IP'nin /24'ü için "   Sahibi: ..." satırı (bilgi yoksa boş)
    local first
    read -r first _ <<< "$1"
    owner_lookup "$first"; REPLY=""
    [ -n "$OWN_LONG" ] && REPLY="$(m "$M_OWNER" "$OWN_LONG")$NL"
}
owner_many() {   # "IP IP ..." → REPLY = sahip satırı; OWN_LONG / OWN_ASN / OWN_CC = en çok IP'si olan sağlayıcı (owner_kv için)
    # /24'TEN GENİŞ ARALIĞIN SAHİBİ, panelin wideOwner kuralıyla AYNI (1.16.68): her IP kendi bloğunun sahibiyle sayılır; tek sağlayıcıysa
    # o, birden çoksa hepsi IP sayısıyla (çoktan aza, eşitlikte küçük AS önce); ülke yalnız o sağlayıcının sayılan IP'leri tek ülkedeyse.
    # Önce satır ve olayın owner / asn alanı aralıktaki İLK IP'nin bloğundan geliyordu (panel çoğunluğu yazıyordu). Sorgu yapmaz: sahip
    # önbelleğinde olanlar sayılır (ip_lines ilk 40 IP'yi sorar; önce o çağrılır)
    local IFS=$' \t\n' ip p a k best="" txt="" nk=0 nm
    local -A N=() C=() P=()
    for ip in $(printf '%s\n' $1 | grep -E "$IPV4_RE" | sort -Vu); do
        p="${ip%.*}"; a="${OWN_A[$p]:-}"; [ -n "$a" ] || continue
        if [ -z "${N[$a]+x}" ]; then N[$a]=0; C[$a]="${OWN_C[$p]:-}"; P[$a]="$p"; nk=$((nk + 1)); fi
        N[$a]=$(( ${N[$a]} + 1 )); [ "${C[$a]}" = "${OWN_C[$p]:-}" ] || C[$a]=""
    done
    REPLY=""; OWN_LONG=""; OWN_SHORT=""; OWN_ASN=""; OWN_CC=""
    [ "$nk" -gt 0 ] || return 0
    for a in $(for k in "${!N[@]}"; do printf '%s %s\n' "${N[$k]}" "$k"; done | sort -k1,1nr -k2,2n | awk '{ print $2 }'); do
        [ -n "$best" ] || best="$a"
        [ "$nk" -gt 1 ] || break
        own_clean "${OWN_L[${P[$a]}]}"; nm="$REPLY"
        if [[ "$nm" =~ ^(.*),[[:space:]]*[A-Z]{2}$ ]]; then nm="${BASH_REMATCH[1]}"; fi
        txt+="${txt:+ · }$nm ($(m "$M_OWN_N" "${N[$a]}"))"
    done
    own_clean "${OWN_L[${P[$best]}]}"; OWN_LONG="$REPLY"; OWN_ASN="$best"; OWN_CC="${C[$best]}"; OWN_SHORT="AS$best${OWN_CC:+ $OWN_CC}"
    [ "$nk" -gt 1 ] || txt="$OWN_LONG"
    REPLY="$(m "$M_OWNER" "$txt")$NL"
}
owner_rng() {    # CIDR → REPLY = sahip satırı; IP listesi OLMAYAN geniş aralık için (açık servis bildirimi). Panelin aynı durumdaki kuralı
    # (wideOwner, IP'siz): sahip önbelleğinde aralığın içindeki blokların sağlayıcıları — tekse o, birden çoksa "en az N sağlayıcı (adlar)".
    # Önce aralığın ilk bloğunun sahibi yazılıyordu. Sorgu yapmaz. Aralık başına günde bir bildirimde çağrılır (öğe döngüsünde değil)
    local IFS=$' \t\n' p a v n=0 txt="" nm one=""
    local -A S=()
    REPLY=""; cidr_range "$1" || return 0
    for p in "${!OWN_A[@]}"; do
        a="${OWN_A[$p]}"; [[ "$a" =~ ^[0-9]+$ ]] && [[ "$p" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || continue
        v=$(( (BASH_REMATCH[1] << 24) + (BASH_REMATCH[2] << 16) + (BASH_REMATCH[3] << 8) ))
        [ "$v" -ge "$R_LO" ] && [ "$v" -le "$R_HI" ] || continue
        [ -n "${S[$a]+x}" ] || { S[$a]="$p"; n=$((n + 1)); }
    done
    [ "$n" -gt 0 ] || { REPLY=""; return 0; }
    for a in $(printf '%s\n' "${!S[@]}" | sort -n); do
        own_clean "${OWN_L[${S[$a]}]}"; nm="$REPLY"; one="$nm"
        if [[ "$nm" =~ ^(.*),[[:space:]]*[A-Z]{2}$ ]]; then nm="${BASH_REMATCH[1]}"; fi
        txt+="${txt:+, }$nm"
    done
    if [ "$n" = 1 ]; then REPLY="$(m "$M_OWNER" "$one")$NL"; else REPLY="$(m "$M_OWNER" "$(m "$M_OWN_MIX" "$n" "$txt")")$NL"; fi
}
unit_lines() {   # CIDR "IP IP ..." KIND → REPLY = UL_OWN (sahip satırı) + UL_IPS (IP satırları); OWN_* (owner_kv), IPS_J, IPS_TOTAL kurulur
    # BİRİMİN SAHİP + IP SATIRLARI TEK KURUCU: blokta (/24 ve dar) bloğun sahibi + sahipsiz IP satırları; geniş aralıkta IP satırları
    # sahipleriyle + çoğunluk kuralı (owner_many). Otomatik ban, bildirim, atlandı ve lfd ağ banı bildirimi bunu çağırır
    local b="${1#*/}"
    if [[ "$b" =~ ^[0-9]+$ ]] && [ "$b" -lt 24 ]; then ip_lines "$2" "$3" 1; UL_IPS="$REPLY"; owner_many "$2"; UL_OWN="$REPLY"
    else owner_line "$2"; UL_OWN="$REPLY"; ip_lines "$2" "$3" 0; UL_IPS="$REPLY"; fi
    REPLY="$UL_OWN$UL_IPS"
}

# ── CSF whitelists ──────────────────────────────────────────────────────────
# lfd'nin "banlama" dediği her şey + güvenlik duvarının izin verdiği her şey.
# Bir /24 bunlardan biriyle çakışıyorsa banlanmaz, maille bildirilir.
WL_LOADED=0; WL_LO=(); WL_HI=(); WL_TXT=(); WL_CM=(); RIGNORE=(); CC_LIST=""; CC_WARNED=0
# ── ModSecurity kural mesajı ────────────────────────────────────────────────
# lfd sebebi yalnız "mod_security (id:1302) triggered" diyor. Mesaj cPanel'in eşleşme kaydında
# (WHM → ModSecurity Araçları → Uyuşanlar Listesi ile aynı kaynak; Imunify kuralları dahil).
# Salt okunur sorgu, sonuç 7 gün önbellekte ("NO|zaman|mesaj"); bulunamayan tur içinde bir kez sorulur.
declare -A MS_MSG=() MS_DONE=(); MS_LOADED=0
modsec_file_msg() { # KURAL_NO → REPLY; yedek yol: ModSecurity günlüğünde kuralın satırı → mesaj ya da kural dosyası
    local id="$1" log line f
    REPLY=""
    log=$(conf_val MODSEC_LOG); [ -r "$log" ] || return
    line=$(grep -m1 -F "[id \"$id\"]" "$log" 2>/dev/null)
    [ -n "$line" ] || return
    # Apache biçimi mesajı satırda taşır: [msg "..."]
    if [[ "$line" =~ \[msg\ \"([^\"]*)\"\] ]]; then REPLY="${BASH_REMATCH[1]}"; return; fi
    # LiteSpeed biçimi yalnız yeri verir: ... rule [id "1302"] at [/etc/.../modsec2.user.conf:88] triggered!
    f=$(printf '%s\n' "$line" | sed -n 's/.*\] at \[\(\/[^]]*\):[0-9]*\].*/\1/p')
    [ -r "$f" ] || { [[ "$line" =~ \[file\ \"([^\"]*)\"\] ]] && f="${BASH_REMATCH[1]}"; }
    [ -r "$f" ] || return
    # Kural dosyası: ters bölüyle süren satırlar birleştirilir, id'yi içeren kuralın msg:'...' alanı alınır
    REPLY=$(awk -v id="$id" -v q="'" '
        { l = $0; sub(/\r$/, "", l); buf = (buf == "" ? l : buf " " l)
          if (l ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, "", buf); next }
          if (buf ~ ("id:[ \t]*" id "([^0-9]|$)")) {
              if (match(buf, "msg:" q "[^" q "]*" q)) print substr(buf, RSTART + 5, RLENGTH - 6)
              else if (match(buf, /msg:"[^"]*"/)) print substr(buf, RSTART + 5, RLENGTH - 6)
              exit }
          buf = "" }' "$f" 2>/dev/null)
}
modsec_msg() {   # KURAL_NO → REPLY = mesaj (yoksa boş)
    local id="$1" now t m line
    REPLY=""
    [[ "$id" =~ ^[0-9]{1,12}$ ]] || return
    now=$(date +%s)
    if [ "$MS_LOADED" = 0 ]; then
        MS_LOADED=1
        if [ -r "$MODSEC_CACHE" ]; then
            # bulunan mesaj 7 gün, bulunamayan 1 gün geçerli (günlük her turda baştan taranmasın)
            while IFS='|' read -r line t m; do
                [[ "$line" =~ ^[0-9]+$ && "$t" =~ ^[0-9]+$ ]] || continue
                if [ -n "$m" ]; then [ $(( now - t )) -lt 604800 ] || continue
                else [ $(( now - t )) -lt 86400 ] || continue; fi
                MS_MSG[$line]="$m"; MS_DONE[$line]=1
            done < "$MODSEC_CACHE"
        fi
    fi
    if [ -z "${MS_DONE[$id]}" ]; then
        MS_DONE[$id]=1; m=""
        if [ -r "$MODSEC_DB" ] && command -v sqlite3 >/dev/null 2>&1; then
            m=$(timeout 10 sqlite3 -readonly "$MODSEC_DB" "SELECT meta_msg FROM hits WHERE meta_id=$id AND meta_msg IS NOT NULL AND meta_msg <> '' ORDER BY id DESC LIMIT 1;" 2>/dev/null 9>&- | awk 'NR == 1')
        fi
        [ -z "$m" ] && { modsec_file_msg "$id"; m="$REPLY"; }
        m="${m%%||*}"; m="${m//|//}"; m="${m%"${m##*[![:space:]]}"}"
        MS_MSG[$id]="$m"
        { [ -r "$MODSEC_CACHE" ] && grep -v "^$id|" "$MODSEC_CACHE" | tail -n 499; printf '%s|%s|%s\n' "$id" "$now" "$m"; } > "$MODSEC_CACHE.tmp.$$" 2>/dev/null \
            && mv -f "$MODSEC_CACHE.tmp.$$" "$MODSEC_CACHE"
        rm -f "$MODSEC_CACHE.tmp.$$"
    fi
    REPLY="${MS_MSG[$id]}"
}
declare -A CONFV=(); CONF_OK=0
conf_load() {    # csf.conf → CONFV (aynı kural: son satır geçerli, değerden boşluk, tırnak ve CR atılır); dosya yoksa eski yol
    local line v
    CONFV=(); CONF_OK=0
    [ -r "$CSF_CONF" ] || return 0
    # atama satırlarını tek awk ayıklar (1.18.5): dosyanın çoğu açıklama; bütün satırları kabukta düzenli ifadeyle dolaşmak her soruda
    # ~140 ms tutuyordu (ölçüldü). Çıktı "AD<TAB>değer" (değerde boşluk, sekme, tırnak, CR yok); kural aynı
    while IFS=$'\t' read -r line v; do
        [ -n "$line" ] && CONFV[$line]="$v"
    done < <(LC_ALL=C awk '{ sub(/\r$/, "") } match($0, /^[ \t\r\f\v]*[A-Za-z0-9_]+[ \t\r\f\v]*=/) { k = substr($0, 1, RLENGTH - 1); gsub(/[ \t\r\f\v]/, "", k); v = substr($0, RLENGTH + 1); gsub(/[ \t\r\f\v"]/, "", v); print k "\t" v }' "$CSF_CONF" 2>/dev/null)
    CONF_OK=1
}
conf_val() {
    if [ "$CONF_OK" = 1 ]; then printf '%s\n' "${CONFV[$1]}"; return; fi
    grep -E "^[[:space:]]*$1[[:space:]]*=" "$CSF_CONF" | tail -1 | cut -d= -f2- | tr -d ' "\r'
}
# lfd'nin HATALI GİRİŞ banları hep kalıcı mı (ölçüldü, lfd 16.33 ~1685: LF_TRIGGER > 0 iken her hatalı giriş LF_TRIGGER_PERM'e bakar — 1
# kalıcı, > 1 o kadar saniye geçici; LF_TRIGGER 0 iken her servisin kendi LF_*_PERM'i). 0 = hep kalıcı: kuralların geçici tekil sayan
# yolları (aynı anda, dağınık) hatalı girişlerden hiçbir şey saymaz — Ayarlar → Ban kuralları bunu söyler (açık kalan yol boşa durmasın)
lfd_login_perm() {
    local lt k v any=0
    lt=$(conf_val LF_TRIGGER)
    if [[ "$lt" =~ ^[0-9]+$ ]] && [ "$lt" -gt 0 ]; then [ "$(conf_val LF_TRIGGER_PERM)" = 1 ]; return; fi
    for k in $(grep -oE '^[[:space:]]*LF_[A-Z0-9_]+_PERM' "$CSF_CONF" 2>/dev/null | tr -d ' \t' | sort -u); do
        v=$(conf_val "${k%_PERM}"); [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -gt 0 ] || continue
        any=1; [ "$(conf_val "$k")" = 1 ] || return 1
    done
    [ "$any" = 1 ]
}
wl_add() {       # CIDR LABEL [YORUM] — yorum: dosyadaki satırın # sonrası (kullanıcının kendi notu), panelde kaynağın yanında
    cidr_range "$1" || return
    WL_LO+=("$R_LO"); WL_HI+=("$R_HI"); WL_TXT+=("$2"); WL_CM+=("${3:-}")
}
# İzin satırı yorumu ekranda (IP kartı, Kontrol edilecekler, mail): CSF'in sona eklediği tarih (" - Sat Nov  1 12:00:00 2026") atılır,
# 80 karakteri aşan yorum sözcük sınırında "…" ile kısalır. Önce yorum 80. karakterde kesiliyordu, tarih yarım kalıyordu ("… - S").
AWK_SCM='function scm(x,  y) {
    sub(/[ \t]*-[ \t]*(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]+ [0-9:]+ [0-9]+[ \t]*$/, "", x)
    gsub(/^[ \t]+|[ \t]+$/, "", x)
    if (length(x) <= 80) return x
    y = substr(x, 1, 79); if (match(y, / [^ ]*$/) && RSTART > 40) y = substr(y, 1, RSTART - 1)
    sub(/[ ,;:(-]+$/, "", y); return y "…" }'
wl_load() {      # FILE LABEL [DEPTH] — IP, CIDR, gelişmiş satır (tcp|in|d=22|s=IP), Include
    # Dosya awk'ta bir kez okunur ve atama betiğine çevrilir, bash onu tek eval ile çalıştırır. Düz "IP[/n] [# yorum]" satırları
    # (izinli servis listelerinde binlerce) doğrudan WL_* ataması olur; Include, gelişmiş satır, hostname ve birden çok IP'li
    # satırlar sırası korunarak wl_line'a gider. Satır başına bash döngüsü 4.000 satırlık listede ~0,7 sn sürüyordu (her durum
    # yenilemesinde). Kurallar wl_line ile aynı: yorum (80 karakter, eklentinin / CSF'in işaretleri değil), servis adı, aralık
    # hizalama, geçersiz IP / maske atlanır. Değerler kaçışlı ("\ $ `).
    local file="$1" label="$2" depth="${3:-0}" wls
    WL_FILES+=("$file")          # okunan (ve Include ile gelen) her dosya: saklanan izin satırlarının imzası bunlardan (st_alw_*)
    [ -r "$file" ] || return
    pa "wl_önce"
    wls="$(awk -v lab="$label" -v dep="$depth" "$AWK_DEP"'
        function q(x) { gsub(/[\\"$`]/, "\\\\&", x); return "\"" x "\"" }
        '"$AWK_SCM"'
        { l = $0; sub(/\r$/, "", l)
          if (index(l, "csf_autogroup: exception")) next
          svn = ""; if (match(l, /csf_autogroup: service [A-Za-z0-9_-]+/)) svn = substr(l, RSTART + 23, RLENGTH - 23)
          cm = ""; k = index(l, "#")
          if (k) { cm = substr(l, k + 1); gsub(/^[ \t]+|[ \t]+$/, "", cm)
                   # panelden verilen izin ("csf_autogroup: elle izin (kim) - not - <CSF tarihi>"): yorum yalnız kullanıcının notu
                   if (cm ~ /^csf_autogroup: (elle izin|manual allow) \(/) { cm = deny_cut(cm); if (!sub(/^[^)]*\) - /, "", cm)) cm = "" }
                   else if (cm ~ /csf_autogroup:/ || cm ~ /^do not delete/) cm = ""
                   cm = scm(cm); r = substr(l, 1, k - 1) } else r = l
          sub(/^[ \t]+/, "", r); if (r == "") next
          tok = r; sub(/[ \t].*$/, "", tok)
          if (tok ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/) {
              ip = tok; bits = 32; k = index(tok, "/"); if (k) { bits = substr(tok, k + 1) + 0; ip = substr(tok, 1, k - 1) }
              if (bits < 1 || bits > 32) next
              split(ip, o, "."); if (o[1] + 0 > 255 || o[2] + 0 > 255 || o[3] + 0 > 255 || o[4] + 0 > 255) next
              v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; size = 2 ^ (32 - bits); lo = v - v % size
              printf "WL_LO+=(%.0f);WL_HI+=(%.0f);WL_TXT+=(%s);WL_CM+=(%s)\n", lo, lo + size - 1, q(lab (svn != "" ? " (" svn ")" : "") ": " tok), q(cm)
              next }
          # gelişmiş satır (tcp|in|d=22|s=IP): adv_parse + adv_wide + wl_add ile aynı kurallar (sunucuda 196 satır bash yolunda
          # ~0,6 sn ölçüldü). CSF sırası: ilk s= / d= alanı port (adresse satır reddedilir), sonraki s= / d= adres; protokol
          # ve yön küçük harf değilse "?"
          if (index(tok, "|")) {
              nf = split(tok, f, "|"); pr = f[1]; dr = f[2]; ports = ""; cid = ""; pf = 0; bad = 0
              for (i = 3; i <= nf; i++) { kv = f[i]; if (kv !~ /^[sd]=/) continue; v = substr(kv, 3)
                  isip = (v ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/)
                  if (!pf) { if (isip) { bad = 1; break }; ports = v; pt = substr(kv, 1, 1); pf = 1 }
                  else if (isip) { cid = v; break } }
              if (bad || !pf) next
              if (pr !~ /^[a-z]+$/) pr = "?"; if (dr !~ /^[a-z]+$/) dr = "?"; if (ports !~ /^[0-9,:_-]*$/) ports = ""
              if (cid == "") next
              ip = cid; bits = 32; k = index(cid, "/"); if (k) { bits = substr(cid, k + 1) + 0; ip = substr(cid, 1, k - 1) }
              if (k && bits < 8) next                          # adv_wide: herkese açan geniş satır beyaz liste değil
              if (bits < 1 || bits > 32) next
              split(ip, o, "."); if (o[1] + 0 > 255 || o[2] + 0 > 255 || o[3] + 0 > 255 || o[4] + 0 > 255) next
              v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; size = 2 ^ (32 - bits); lo = v - v % size
              printf "WL_LO+=(%.0f);WL_HI+=(%.0f);WL_TXT+=(%s);WL_CM+=(%s)\n", lo, lo + size - 1, q(lab " (" pr " " dr " " pt "=" ports "): " cid), q(cm)
              next }
          printf "wl_line %s %d %s %s\n", q(lab), dep, q($0), q(cm) }' "$file")"
    pa "wl_awk ${file##*/}"; [ -n "${AG_PROF:-}" ] && pc "wl_satır ${file##*/}" "$(wc -l < "$file")"
    eval "$wls"
    pa "wl_eval ${file##*/}"
}
wl_line() {      # ETİKET DERİNLİK SATIR YORUM →wl_load'ın awk'ta doğrudan çözmediği satır: Include, gelişmiş satır, hostname, çok IP
    local label="$1" depth="$2" line="$3" tok rest mt ip
    pc "wl_line (karmaşık satır)"; pa "wl_line · öncesi (eval)"
    line="${line%$'\r'}"
    # eklentinin kendi port istisnası (banlı aralıkta seçilen servisler açık) korunan kayıt değil. Yalnız o atlanır:
    # izinli servisler ("# csf_autogroup: service google-common", csf_autogroup.services.allow Include'u) CSF'te gerçek
    # izindir — önce "csf_autogroup" geçen her satır atlanıyor, Googlebot vb. beyaz liste sayılmıyordu.
    [[ "$line" == *"csf_autogroup: exception"* ]] && return
    local svn=""; [[ "$line" =~ csf_autogroup:\ service\ ([A-Za-z0-9_-]+) ]] && svn=" (${BASH_REMATCH[1]})"
    # satır yorumu (kullanıcının "# ofis" gibi notu) kaynağın yanında gösterilir; eklentinin ve CSF'in kendi işaretleri değil.
    # Yorumu wl_load çözer ve 4. parametreyle verir (tek kural: elle izin notu korunur, tarih eki atılır, 80 karakter) — önce
    # burada ikinci kez çözülüyordu ve elle izin notunu siliyordu (1.16.75)
    local cm="${4:-}"
    line="${line%%#*}"; line="${line#"${line%%[![:space:]]*}"}"
    [ -z "$line" ] && return
    if [[ "$line" =~ ^Include[[:space:]]+([^[:space:]]+) ]]; then
        # Include edilen dosyanın adı etikete eklenir: kayıt ana dosyada görünmez (ör. "csf.allow → imunify360.txt")
        [ "$depth" -lt 5 ] && wl_load "${BASH_REMATCH[1]}" "$label → ${BASH_REMATCH[1]##*/}" $((depth + 1)); return
    fi
    tok="${line%%[[:space:]]*}"; rest="$tok"; mt=0
    # Gelişmiş satır yalnız bir portu açar (tcp|in|d=2083|s=IP): tek IP / dar aralık bilinen bir müşteri
    # sayılır (blok banı onu da keserdi), "herkese" açan geniş satır (s=0.0.0.0/0) ise beyaz liste değildir
    if [[ "$tok" == *"|"* ]]; then
        pa "wl_line · yorum+servis ayrıştırma"
        adv_parse "$tok" || return
        pa "wl_line · adv_parse"
        adv_wide "$ADV_CIDR" && return
        wl_add "$ADV_CIDR" "$label ($ADV_PROTO $ADV_DIR $ADV_PT=$ADV_PORTS): $ADV_CIDR" "$cm"
        pa "wl_line · adv_wide+wl_add"
        return
    fi
    while [[ "$rest" =~ ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/[0-9]{1,2})?) ]]; do
        ip="${BASH_REMATCH[1]}"          # wl_add içindeki regex BASH_REMATCH'i ezer
        rest="${rest#*"$ip"}"
        wl_add "$ip" "$label$svn: $ip" "$cm"; mt=1
    done
    # csf.allow'da hostname olabilir → çöz
    if [ "$mt" = 0 ] && [[ "$label" == csf.allow* ]] && [[ "$tok" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] && [[ "$tok" =~ [A-Za-z] ]]; then
        resolve_a "$tok"
        for ip in $REPLY; do wl_add "$ip" "$label: $tok ($ip)" "$cm"; done
    fi
}
rig_match() {    # HOST(küçük harf) IP → 0: bir csf.rignore kaydıyla eşleşti ve ileri yönde doğrulandı (REPLY = kayıt),
    # 1: eşleşmedi, 2: eşleşti ama ileri sorgu cevapsız. lfd ile aynı eşleme (lfd.pl ignoreip): noktalı kayıt SONA bağlı
    # düzenli ifade (".googlebot.com" da ".*\.googlebot\.com$" da çalışır), noktasız kayıt tam eşitlik.
    local host="$1" ip="$2" d re unk=0
    for d in "${RIGNORE[@]}"; do
        d=$(printf '%s' "$d" | LC_ALL=C tr '[:upper:]' '[:lower:]')
        re="${d}\$"
        if [ "$host" = "$d" ] || { [[ "$d" == *.* ]] && [[ "$host" =~ $re ]]; }; then
            resolve_a "$host" || { unk=1; continue; }
            if printf '%s\n' "$REPLY" | grep -qxF "$ip"; then REPLY="$d"; return 0; fi
        fi
    done
    REPLY=""; [ "$unk" = 1 ] && return 2; return 1
}
rignore_load() { # FILE [DEPTH]
    local line depth="${2:-0}"
    [ -r "$1" ] || return
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"; line="${line%%#*}"; line="${line#"${line%%[![:space:]]*}"}"; line="${line%%[[:space:]]*}"
        [ -z "$line" ] && continue
        if [ "$line" = "Include" ]; then continue; fi
        [[ "$line" =~ ^[.A-Za-z0-9_] ]] && RIGNORE+=("$line")
    done < "$1"
    while IFS= read -r line; do
        [ "$depth" -lt 5 ] && rignore_load "$line" $((depth + 1))
    done < <(sed -n 's/^Include[[:space:]]\+\([^[:space:]]*\).*/\1/p' "$1")
}
# İzin listesinin KÜÇÜK girdileri (csf.rignore adları, CC_IGNORE / CC_ALLOW kodları): büyük liste yüklenmeden de okunur (kartın hızlı
# aşaması izin kararını saklanan satırlardan alır: wl_saved). Süreç başına bir kez; liste sıfırlanınca (WL_SMALL=0) yeniden
WL_SMALL=0
wl_small() {
    [ "$WL_SMALL" = 1 ] && return 0
    WL_SMALL=1; RIGNORE=()
    rignore_load "$CSF_DIR/csf.rignore"
    CC_LIST=$( { conf_val CC_IGNORE | sed 's/^/CC_IGNORE=/'; conf_val CC_ALLOW | sed 's/^/CC_ALLOW=/'; } | grep -v '=$' | LC_ALL=C tr '[:lower:]' '[:upper:]')
}
# SAKLANAN İZİN SATIRLARINDAN TEK ADRESİN KARARI (1.18.8): kartın hızlı aşaması bütün izin listesini (csf.allow ve Include'ları, izinli
# servisler: binlerce kayıt, dosya başına awk + eval) yalnız TEK adresin iznini bulmak için yüklüyordu (ölçüldü: hızlı sorgunun dörtte
# biri). Durum kaydının sakladığı satırlar (st.alw "lo hi ff metin", st.alc yorumlar; kayıt sırası izin listesinin sırası, imzalı)
# aynı kararı tek geçişte verir: wl_best (ilk çakışan; bütün portlara izin veren önce), self_overlap, wl_pair_txt — üçünün kuralı.
# Saklanan yoksa ya da liste zaten yüklüyse 1 döner, çağıran eski yoldan gider (çıktı aynı: asn/es-fast.sh)
ST_ALW_OKV=""
st_alw_ok1() { [ -n "$ST_ALW_OKV" ] || { if st_alw_ok "$1"; then ST_ALW_OKV=1; else ST_ALW_OKV=0; fi; }; [ "$ST_ALW_OKV" = 1 ]; }
WS_OK=0
wl_saved() {     # N → 0: WS_HIT (kayıt, yorumuyla; yoksa boş), WS_FF, WS_SELF (sunucunun kendi adresi), WS_PAIR (çift satır 1/0)
    local d out; d="$(dirname "$SAYAC_FILE")"
    WS_OK=0
    [ "$LK_FAST" = 1 ] && [ "$WL_LOADED" != 1 ] && st_alw_ok1 "$d" && [ -r "$d/st.alc" ] || return 1
    out=$(awk -v n="$1" -v cf="$d/st.alc" -v self="$M_WL_SELF: " '
        { split($0, x, " "); lo = x[1] + 0; hi = x[2] + 0; t = $0; sub(/^[^ ]+ [^ ]+ [^ ]+ /, "", t); T[NR] = t
          if ((getline c < cf) <= 0) c = ""
          if (lo <= n + 0 && hi >= n + 0) {
              if (!b) { b = NR; bf = x[3] + 0; bc = c }
              if (!f1 && x[3] + 0 == 1) { f1 = NR; f1c = c }
              if (sf == "" && index(t, self) == 1) sf = substr(t, length(self) + 1) } }
        END {
            if (f1) { b = f1; bf = 1; bc = f1c }
            hit = b ? T[b] (bc != "" ? " (" bc ")" : "") : ""; pr = 0
            if (b && match(hit, /\((tcp|udp) (in|out) ([sd])=([^)]*)\): ([0-9.\/]+)/, m)) {
                od = (m[2] == "in" ? "out" : "in"); ot = (m[3] == "d" ? "s" : "d")
                suf = "(" m[1] " " od " " ot "=" m[4] "): " m[5]; ls = length(suf)
                all = (m[4] ~ /^[01][:_]65535$/)
                for (i = 1; i <= NR && !pr; i++) {
                    if (length(T[i]) >= ls && substr(T[i], length(T[i]) - ls + 1) == suf) pr = 1
                    else if (all && match(T[i], "\\(" m[1] " " od " [sd]=[01][:_]65535\\): (.*)$", mm) && mm[1] == m[5]) pr = 1 } }
            printf "ok\n%s\n%d\n%s\n%d\n", hit, bf + 0, sf, pr }' "$d/st.alw" 2>/dev/null) || return 1
    local l1; { IFS= read -r l1; IFS= read -r WS_HIT; IFS= read -r WS_FF; IFS= read -r WS_SELF; IFS= read -r WS_PAIR; } <<< "$out"
    [ "$l1" = ok ] || return 1
    wl_small; WS_OK=1
}
load_whitelist() {
    local ip
    WL_LOADED=1; WL_GEN=$(( ${WL_GEN:-0} + 1 ))     # WL_GEN: izin listesi kovaları (wl_cands) yeniden kurulsun
    WL_FILES=()
    wl_load "$CSF_DIR/csf.allow"      "csf.allow"
    wl_load "$CSF_DIR/csf.ignore"     "csf.ignore"
    wl_load "$CSF_VAR/csf.gallow"     "GLOBAL_ALLOW"
    wl_load "$CSF_VAR/csf.gignore"    "GLOBAL_IGNORE"
    wl_load "$CSF_VAR/csf.tempdyn"    "DYNDNS"
    wl_load "$CSF_VAR/csf.tempgdyn"   "GLOBAL_DYNDNS"
    # CSF'in geçici izinleri (csf -ta): satır "zaman|ip|port|yön|süre|not" (port boş = bütün portlar, "22,53;udp" = o portlar).
    # Önce wl_load ile okunuyordu: satır gelişmiş izin satırı sanılıp atlanıyordu, geçici izin hiçbir ekranda izin sayılmıyordu
    # (kiralık liste ve ban koruması allow-list.sh ile doğru okuyor). Süresi dolmuş satır sayılmaz; tek portluk izin tam izin değil.
    if [ -r "$CSF_VAR/csf.tempallow" ]; then
        eval "$(awk -F'|' -v now="$(date +%s)" '
            function q(x) { gsub(/[\\"$`]/, "\\\\&", x); return "\"" x "\"" }
            '"$AWK_SCM"'
            $1 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ && $2 ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/ {
                if ($1 + $5 <= now + 0) next
                ip = $2; bits = 32; k = index(ip, "/"); if (k) { bits = substr(ip, k + 1) + 0; ip = substr(ip, 1, k - 1) }
                if (bits < 1 || bits > 32) next
                split(ip, o, "."); if (o[1] + 0 > 255 || o[2] + 0 > 255 || o[3] + 0 > 255 || o[4] + 0 > 255) next
                v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; size = 2 ^ (32 - bits); lo = v - v % size
                cm = $6; for (j = 7; j <= NF; j++) cm = cm "|" $j
                if (cm ~ /^csf_autogroup: /) { if (!sub(/^[^)]*\) - /, "", cm)) cm = "" }   # eklentinin izni: yalnız kullanıcının notu
                cm = scm(cm)
                # portsuz izin yönüne göre (csf.pl dotempallow, ölçüldü 2026-11-10): "in" yalnız ALLOWIN -s, "out" yalnız ALLOWOUT -d,
                # "inout" ikisi. Tek yönlü olan, gelişmiş satırın tek yönlüsü gibi okunur (wl_full_idx: in = yalnız gelen yönü kesen bana
                # karşı, out tek başına izin değil; ikisi birlikte tam izin). Önce yönüne bakılmadan tam izin sayılıyordu.
                if (($3 == "" || $3 == "*") && ($4 == "in" || $4 == "out")) lab = "csf.tempallow (tcp " $4 " d=1:65535): " $2
                else if ($3 == "" || $3 == "*") lab = "csf.tempallow: " $2
                else {
                    # port alani: virgulle ayrilan her parcanin KENDI protokolu ("22,53;udp" = 22 tcp + 53 udp; csf.pl dotempallow:
                    # split /,/ sonra split /;/, protokol yoksa tcp; olculdu CSF 16.33). Once ilk ";" butun listeye uygulaniyordu
                    # (22 de udp okunuyordu); tools/allow-list.sh dogru okuyordu, iki okuyucu ayrisiyordu (tests/izin-listesi)
                    nt = split($3, pp, ","); tl = ""; ul = ""
                    for (x = 1; x <= nt; x++) {
                        nq = split(pp[x], pq, ";"); if (pq[1] !~ /^[0-9:_*-]+$/) continue
                        if (nq < 2 || pq[2] == "" || pq[2] == "tcp") tl = tl (tl == "" ? "" : ",") pq[1]
                        else if (pq[2] == "udp") ul = ul (ul == "" ? "" : ",") pq[1] }
                    dn = ($4 == "out" ? "out" : "in")
                    if (tl != "") printf "WL_LO+=(%.0f);WL_HI+=(%.0f);WL_TXT+=(%s);WL_CM+=(%s)\n", lo, lo + size - 1, q("csf.tempallow (tcp " dn " d=" tl "): " $2), q(cm)
                    if (ul != "") printf "WL_LO+=(%.0f);WL_HI+=(%.0f);WL_TXT+=(%s);WL_CM+=(%s)\n", lo, lo + size - 1, q("csf.tempallow (udp " dn " d=" ul "): " $2), q(cm)
                    if (tl != "" || ul != "") next
                    lab = "csf.tempallow (? " dn " d=): " $2 }
                printf "WL_LO+=(%.0f);WL_HI+=(%.0f);WL_TXT+=(%s);WL_CM+=(%s)\n", lo, lo + size - 1, q(lab), q(cm) }' "$CSF_VAR/csf.tempallow")"
    fi
    # Imunify360'ın yerel beyaz listesi (elle eklenenler ve Imunify'ın doğruladığı arama motoru botları).
    # Önbellekten okunur (imunify_refresh, IMUNIFY_REFRESH_MIN dakikada bir); süresi dolan kayıt sayılmaz.
    pa "wl_dosyalar"
    # Satırlar awk'ta süzülüp atamaya çevrilir, tek eval (arama motoru botlarıyla binlerce satır; satır başına bash read +
    # cidr_range yavaştı). Kurallar wl_add ile aynı: geçersiz IP / maske atlanır, aralık hizalanır.
    if [ -r "$IMUNIFY_WL_FILE" ]; then
        eval "$(LC_ALL=C awk -F'|' -v now="$(date +%s)" '
            function q(x) { gsub(/[\\"$`]/, "\\\\&", x); return "\"" x "\"" }
            $1 ~ /^[0-9]/ {
                if ($2 ~ /^[0-9]+$/ && $2 + 0 > 0 && $2 + 0 <= now + 0) next
                ip = $1; bits = 32; k = index(ip, "/"); if (k) { bits = substr(ip, k + 1); ip = substr(ip, 1, k - 1) }
                if (ip !~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?$/ || bits !~ /^[0-9]+$/) next
                bits += 0; if (bits < 1 || bits > 32) next
                split(ip, o, "."); if (o[1] + 0 > 255 || o[2] + 0 > 255 || o[3] + 0 > 255 || o[4] + 0 > 255) next
                v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; size = 2 ^ (32 - bits); lo = v - v % size
                cm = $3; for (j = 4; j <= NF; j++) cm = cm "|" $j
                printf "WL_LO+=(%.0f);WL_HI+=(%.0f);WL_TXT+=(%s);WL_CM+=(\"\")\n", lo, lo + size - 1, q("Imunify: " $1 (cm != "" ? " (" cm ")" : "")) }' "$IMUNIFY_WL_FILE")"
    fi
    pa "wl_imunify"
    # Sunucunun kendi IP'leri: CSF yalnızca IP'nin kendisini korur, içinde bulunduğu /24'ü değil.
    for ip in $( { ip -4 -o addr show 2>/dev/null | awk '{print $4}'; hostname -I 2>/dev/null | tr ' ' '\n'; } | sed 's#/.*##' | grep -E "$IPV4_RE" | sort -u); do
        case "$ip" in 127.*) continue;; esac
        wl_add "$ip" "$M_WL_SELF: $ip"
    done
    pa "wl_self"
    wl_small
    pa "wl_rignore + cclist"; pc "wl_kayıt (toplam)" "${#WL_LO[@]}"
    [ -n "$WL_LOGGED" ] || logr "$(m "$M_WL_LOADED" "${#WL_LO[@]}" "${#RIGNORE[@]}")"; WL_LOGGED=1   # ineff_load ikinci kez yükletebilir
}
# wl_cands LO HI → WLCA = aralıkla çakışabilecek izin kayıtlarının indisleri, okuma sırasıyla (1.16.54). Kayıtlar ilk sekizliğe göre
# kovalanır; aralık tek /8 içindeyse yalnız o kova, değilse bütün kayıtlar. Önce her aralık / IP kararı bütün izin listesini dolaşıyordu
# (lin'de 3.253 kayıt; izinli servis listesi büyüdükçe kararlar yavaşlıyordu). Kayıt sırası korunur: "ilk çakışan" kuralı aynı kalır
declare -A WLB=(); WLB_K=""; WLCA=()
wl_cands() {
    local i o IFS=$' \t\n'
    if [ "$WLB_K" != "${WL_GEN:-0}:${#WL_LO[@]}" ]; then
        WLB=(); WLB_K="${WL_GEN:-0}:${#WL_LO[@]}"
        for i in "${!WL_LO[@]}"; do for (( o = WL_LO[i] >> 24; o <= WL_HI[i] >> 24; o++ )); do WLB[$o]+=" $i"; done; done
    fi
    if (( $1 >> 24 == $2 >> 24 )); then WLCA=(${WLB[$(( $1 >> 24 ))]}); else WLCA=("${!WL_LO[@]}"); fi   # dizi: çağıranın IFS'inden bağımsız
}
wl_overlap() {   # LO HI → WL_HIT = çakışan beyaz liste kaydı, satır yorumuyla ("csf.allow: IP (ofis)"); WL_HIT_CM yorum
    # Yorum her yerde aynı biçimde: panel, IP kartı, mail, olay ve ban penceresi (önce yalnız IP kartı ve satırlar gösteriyordu)
    local i
    WL_HIT=""; WL_HIT_CM=""
    [ "$WL_LOADED" = 1 ] || load_whitelist
    wl_cands "$1" "$2"
    for i in "${WLCA[@]}"; do
        (( WL_LO[i] <= $2 && WL_HI[i] >= $1 )) && { WL_HIT="${WL_TXT[i]}${WL_CM[i]:+ (${WL_CM[i]})}"; WL_HIT_CM="${WL_CM[i]}"; return 0; }
    done
    return 1
}
wl_pair_txt() {  # İZİN_METNİ → 0 = gelişmiş satırın karşı yön satırı da var (çift: aynı protokol, adres ve port; port alanı karşı türde:
    # gelen d=P ↔ giden s=P, gelen s=P ↔ giden d=P; bütün portlarda tür fark etmez). Ban altında yalnız çift satır trafiği geçirir,
    # tek yönlü satırın açtığı bağlantının cevabı öbür yönde düşer (ölçüldü, CSF 16.33). IP kartı ve aralık banı kararı aynı işlev
    local re='\((tcp|udp) (in|out) ([sd])=([^)]*)\): ([0-9./]+)' wpr wod wot wpp wcd wi
    [[ "$1" =~ $re ]] || return 1
    wpr="${BASH_REMATCH[1]}"; wpp="${BASH_REMATCH[4]}"; wcd="${BASH_REMATCH[5]}"
    [ "${BASH_REMATCH[2]}" = in ] && wod=out || wod=in
    [ "${BASH_REMATCH[3]}" = d ] && wot=s || wot=d
    [ "$WL_LOADED" = 1 ] || load_whitelist
    local R_LO R_HI; WLCA=(); cidr_range "$wcd" && wl_cands "$R_LO" "$R_HI"   # çift satır aynı adreste: yalnız o adresin kovası (1.16.54)
    for wi in "${WLCA[@]}"; do
        [[ "${WL_TXT[wi]}" == *"($wpr $wod $wot=$wpp): $wcd" ]] && return 0
        [[ "$wpp" =~ ^[01][:_]65535$ ]] && [[ "${WL_TXT[wi]}" =~ \($wpr\ $wod\ [sd]=[01][:_]65535\):\ (.*)$ ]] && [ "${BASH_REMATCH[1]}" = "$wcd" ] && return 0
    done
    return 1
}
# Aralık banı izinli adresi KESER mi — TEK KARAR (1.15.176, kullanıcı kararı 2026-11-29: izinli IP geçsin, bloğun kalanı banlansın; lfd
# NETBLOCK da böyle). Gerçek trafikle ölçüldü (banlı /24, kalıcı ve geçici aralık banı aynı): csf.allow düz izin, geçici izin (csf -ta),
# gelişmiş çift satır GEÇER; csf.ignore (yalnız lfd yoksayması), tek yönlü gelişmiş satır (tek port ya da 1:65535) KESİLİR; Imunify360
# izin listesi CSF banını aşmaz (RETURN, lin'de ölçüldü). GLOBAL_ALLOW / dyndns zincirleri ALLOWIN ile birlikte DENYIN'den önce (ölçüldü).
wl_cut() {       # LO HI → 0 = çakışan izinlerden en az biri banla kesilir (WL_HIT o kayıt; ban konmaz, bugünkü "atlandı"), 1 = hiçbiri
    # kesilmez; WL_PASS = geçen kayıtlar ("csf.allow: IP (yorum)" · ile), WL_PASS_N sayısı (ban konur, izinliler geçmeye devam eder)
    local i
    WL_HIT=""; WL_HIT_CM=""; WL_PASS=""; WL_PASS_N=0
    [ "$WL_LOADED" = 1 ] || load_whitelist
    wl_cands "$1" "$2"
    for i in "${WLCA[@]}"; do
        (( WL_LO[i] <= $2 && WL_HI[i] >= $1 )) || continue
        wl_full_idx "$i"
        # aralığın tamamına izin veren kayıt: ban hiçbir adresi kesmez, yalnız anlamsız satır olurdu → bugünkü gibi atlanır
        if [ "$REPLY" = 1 ] && (( WL_LO[i] <= $1 && WL_HI[i] >= $2 )); then
            WL_HIT="${WL_TXT[i]}${WL_CM[i]:+ (${WL_CM[i]})}"; WL_HIT_CM="${WL_CM[i]}"; return 0
        fi
        if [ "$REPLY" = 1 ] || { [ "$REPLY" = 0 ] && wl_pair_txt "${WL_TXT[i]}"; }; then
            WL_PASS_N=$((WL_PASS_N + 1))
            [ "$WL_PASS_N" -le 10 ] && WL_PASS+="${WL_PASS:+ · }${WL_TXT[i]}${WL_CM[i]:+ (${WL_CM[i]})}"
            continue
        fi
        WL_HIT="${WL_TXT[i]}${WL_CM[i]:+ (${WL_CM[i]})}"; WL_HIT_CM="${WL_CM[i]}"; return 0
    done
    return 1
}
wl_best() {      # LO HI → WL_HIT gibi, ama çakışan kayıtlardan bütün portlara izin vereni önce: aynı IP için hem tek portluk hem
    # tam izin satırı varsa ilk bulunan (tek portluk) "ban işler" dedirtiyordu, oysa tam izin yüzünden ban işlemez (IP kartı)
    local i b=-1
    WL_HIT=""; WL_HIT_CM=""
    [ "$WL_LOADED" = 1 ] || load_whitelist
    wl_cands "$1" "$2"
    for i in "${WLCA[@]}"; do
        (( WL_LO[i] <= $2 && WL_HI[i] >= $1 )) || continue
        [ "$b" -lt 0 ] && b=$i
        wl_full_idx "$i"; [ "$REPLY" = 1 ] && { b=$i; break; }
    done
    WL_BEST_FF=0
    [ "$b" -ge 0 ] || return 1
    WL_HIT="${WL_TXT[b]}${WL_CM[b]:+ (${WL_CM[b]})}"; WL_HIT_CM="${WL_CM[b]}"
    wl_full_idx "$b"; WL_BEST_FF=$REPLY     # 1 bütün portlara izin, 2 sunucunun kendi IP'si, 3 yalnız gelen yönü kesen bana karşı, 0 değil
}
wl_label() {     # İZİN_KAYDI_İNDİSİ → REPLY = "kaynak: kayıt (yorum)"; indis yoksa boş
    REPLY=""; [ -n "$1" ] && [ "$1" -ge 0 ] 2>/dev/null || return 0
    REPLY="${WL_TXT[$1]}${WL_CM[$1]:+ (${WL_CM[$1]})}"
}
wl_short() {     # İZİN_KAYDI_METNİ → REPLY = okunur biçim; panelin wlShort işleviyle AYNI kural (bildirim ve düz metin sorgu bundan):
    # Include yolu ("csf.allow → dosya") atılır, izinli servis kaydı görünen adıyla ("izinli servis Google · common (66.249.64.0/19)").
    # Kayıttaki (olay, durum çıktısı) metin değişmez; yalnız gösterim. Birden çok kayıt " · " ile ayrılır
    local s="$1" x pre rest out="" a b; local IFS=$' \t\n'
    while [ -n "$s" ]; do
        if [[ "$s" == *" · "* ]]; then x="${s%%" · "*}"; s="${s#*" · "}"; else x="$s"; s=""; fi
        if [[ "$x" =~ services\.allow\ \(([^\)]+)\):\ ([0-9./]+) ]]; then
            a="${BASH_REMATCH[1]}"; b="${BASH_REMATCH[2]}"; svc_label "$a"; x=$(m "$M_WL_SVC" "$REPLY" "$b")
        elif [[ "$x" == *" → "* ]]; then
            pre="${x%%" → "*}"; rest="${x#*" → "}"; x="$pre${rest#"${rest%%:*}"}"
        fi
        out+="${out:+ · }$x"
    done
    REPLY="$out"
}
stamp_text() {   # date -d ARGÜMANI [day] → gün ve saat, panelin stamp işleviyle aynı biçim: TR "05.10 14:20", EN "Oct 5, 14:20"; başka yıldan
    # kayıtta yıl da. "day" verilirse yalnız gün. Bildirimlerde ve düz metin çıktıda tarih buradan (önce her yerde elle "%d.%m %H:%M")
    local y f
    y=$(date -d "$1" '+%Y' 2>/dev/null) || { REPLY=""; return 0; }
    if [ "${MSG_LANG:-en}" = tr ]; then
        f='%d.%m'; [ "$y" = "$(date '+%Y')" ] || f='%d.%m.%Y'; [ "${2:-}" = day ] || f+=' %H:%M'
    else
        f='%b %-d'; [ "$y" = "$(date '+%Y')" ] || f='%b %-d, %Y'; [ "${2:-}" = day ] || f+=', %H:%M'
    fi
    REPLY=$(LC_ALL=C date -d "$1" "+$f" 2>/dev/null)
}
self_overlap() { # LO HI → aralıkta sunucunun kendi IP'si var mı (SELF_HIT); "yine de banla" ile de geçilmez
    local i
    SELF_HIT=""
    [ "$WL_LOADED" = 1 ] || load_whitelist
    wl_cands "$1" "$2"
    for i in "${WLCA[@]}"; do
        [[ "${WL_TXT[i]}" == "$M_WL_SELF: "* ]] || continue
        (( WL_LO[i] <= $2 && WL_HI[i] >= $1 )) && { SELF_HIT="${WL_TXT[i]#*: }"; return 0; }
    done
    return 1
}
wl_range16() {   # A.B LO HI [IP'ler] → /16 için /24 ile aynı beyaz liste kontrolleri: aralık çakışması, sonra içinde tekil banı
    # olan bloklarla CC_IGNORE / CC_ALLOW (sahip önbellekten, ucuz) ve csf.rignore (her IP bir ters DNS sorgusu).
    # Sorgular sınırlı: en çok 30 blok, rignore için toplam 30 IP örneği — yüzlerce tekilli bir /16'da pencere
    # ve ban dakikalarca beklemesin (otomatik /24 banındaki sorgu sayısıyla aynı düzey). IP'ler verilirse (otomatik aralık banı: kararı
    # veren yolun saydıkları) sorulan örnekler onlardır; verilmezse aralıktaki kalıcı tekiller (elle ban penceresi). Önce otomatik banda
    # da kalıcı tekiller soruluyordu: aynı anda / dağınık yolun geçici tekillerinin ters DNS'i ve ülkesi hiç denetlenmiyordu (blokta
    # wl_check yolun IP'lerini sorar)
    local p n=0 q=30 ips wp wpn ip; local -A G=()
    for ip in ${4:-}; do G[${ip%.*}]+="${G[${ip%.*}]:+ }$ip"; done
    WL_HIT=""; WL_RETRY=0
    wl_cut "$2" "$3" && return 0                 # izinliyi kesen kayıt (aralık banı kararı, 1.15.176); geçenler WL_PASS'ta
    wp="$WL_PASS"; wpn=$WL_PASS_N                # aşağıdaki blok sorguları (wl_check) ezmesin
    # bloklar aralığın sayısal sınırlarıyla seçilir (önek metniyle değil): /16'dan geniş duyurulan aralıkta (1.15.88, /8'e kadar) öteki
    # ağlardaki bloklar da sorulur — önce yalnız ilk /16'nın ("A.B.") blokları sorulurdu, /12 banı öteki 15 ağdaki CC_IGNORE / rignore
    # kayıtlarını görmezdi
    for p in $(if [ -n "${4:-}" ]; then printf '%s\n' "${!G[@]}"; else printf '%s\n' "${!ips24[@]}"; fi | sort -V); do
        [[ "$p" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        ip2int "$p.0"; (( REPLY >= $2 && REPLY <= $3 )) || continue     # yalnız aralığın içindeki bloklar
        n=$((n + 1)); [ "$n" -le 30 ] || break
        ips=$(printf '%s\n' ${G[$p]:-${ips24[$p]}} | head -n "$(( q > 3 ? 3 : (q > 0 ? q : 1) ))" | paste -sd' ' -)
        q=$(( q - $(wc -w <<< "$ips") ))
        wl_check "$p" "$ips" && return 0
    done
    if [ "$n" = 0 ]; then local fp="$(( $2 >> 24 )).$(( ($2 >> 16) & 255 )).$(( ($2 >> 8) & 255 ))"; wl_check "$fp" "$fp.1" && return 0; fi
    WL_PASS="$wp"; WL_PASS_N=$wpn
    return 1
}
wl_check() {     # PREFIX24 "IP IP ..." → 0 = banlama (WL_HIT dolu; WL_RETRY=1 ise doğrulanamadı, sonraki tur)
    local lo hi ip host d re entry name vals v first unk=0
    WL_RETRY=0
    read -r first _ <<< "$2"
    ip2int "$1.0"; lo=$REPLY; hi=$((lo + 255))
    wl_cut "$lo" "$hi" && return 0       # izinliyi kesen kayıt; izni geçenler (WL_PASS) banı engellemez (1.15.176)
    # CC_ALLOW: güvenlik duvarının izin kümesi CSF'in bölge dosyalarından kurulur; aralığa değen kod varsa ban o adreslerde işlemez
    # (wl_overlap gibi herhangi bir çakışma). CC_IGNORE: lfd'nin kendi kararı (csf_cc_ignore), tekil başına. İkisi de DNS istemez.
    if [ -n "$CC_LIST" ]; then
        vals=$(grep '^CC_ALLOW=' <<< "$CC_LIST" | cut -d= -f2-)
        if [ -n "$vals" ]; then GEO_ANY=1 csf_geo_cover "$lo" "$hi" ${vals//,/ }; [ -n "$REPLY" ] && { WL_HIT="CC_ALLOW: ${REPLY%% *}"; return 0; }; fi
        if grep -q '^CC_IGNORE=' <<< "$CC_LIST"; then
            csf_cc_ignore $2
            if [ "$CCI_OK" = 0 ]; then WL_HIT="CC_IGNORE"; WL_RETRY=1; return 0; fi
            for ip in $2; do [ -n "${CCI_HIT[$ip]:-}" ] && { WL_HIT="CC_IGNORE: ${CCI_HIT[$ip]}"; return 0; }; done
        fi
    fi
    if [ "${#RIGNORE[@]}" -gt 0 ] && [ "$LOOK_INIT" != 1 ]; then
        # Kullanıcı sorguları kapattı (LOOKUP=0) ya da dig/host yok: uyar, IP tabanlı kontrolle yetin.
        [ "$CC_WARNED" = 0 ] && { log "$M_CC_NOLOOKUP"; CC_WARNED=1; }
        return 1
    fi
    # csf.rignore: tekillerin ters DNS'i listedeki bir alan adıyla bitiyor ve ileri yönde doğrulanıyorsa
    if [ "${#RIGNORE[@]}" -gt 0 ]; then
        for ip in $2; do
            ptr_lookup "$ip"
            [ "$PTR_UNK" = 1 ] && { unk=1; continue; }
            host=$(printf '%s' "$REPLY" | LC_ALL=C tr '[:upper:]' '[:lower:]')
            [ -z "$host" ] && continue
            rig_match "$host" "$ip"; case $? in
                0) WL_HIT="csf.rignore: $REPLY ($ip = $host)"; return 0 ;;
                2) unk=1 ;;
            esac
        done
        if [ "$unk" = 1 ]; then WL_HIT="csf.rignore"; WL_RETRY=1; return 0; fi
    fi
    return 1
}
wl_skip() {      # CIDR COUNT İŞARET "IPS" KIND [SEVİYE YOL] — doğrulanamadıysa yalnız log, yoksa rapor (işaret blokta önek, üst seviyede CIDR)
    if [ "$WL_RETRY" = 1 ]; then log "$(m "$M_WL_RETRY" "$1" "$WL_HIT")"; DNS_RETRY=$((DNS_RETRY + 1)); return; fi   # sayı: sağlık kaydı (DnsFail)
    wl_report "$@"
}
wl_skip_body=""; wl_skipped=0
wl_report() {    # CIDR COUNT İŞARET "IPS" KIND [SEVİYE YOL] — günde bir kez maile ekle
    # panelde yoksayılan aralık: Kontrol edilecekler'de olduğu gibi olay ve bildirim de yok (yalnız günlükte)
    if ign_covers "$1"; then logr "$(m "$M_WL_SKIPD" "$1" "$WL_HIT")"; return; fi
    if grep -qF "WLSKIP_$3 $TODAY" "$SAYAC_FILE"; then logr "$(m "$M_WL_SKIPD" "$1" "$WL_HIT")"; return; fi
    log "$(m "$M_WL_SKIP" "$1" "$WL_HIT")"
    cnt_add "WLSKIP_$3 $TODAY"
    local disp="$1"; [ -n "${6:-}" ] && { unit_word "$6"; disp="$1 ($REPLY)"; }
    wl_short "$WL_HIT"; wl_skip_body+="$(m "$M_WL_B" "$disp" "$2" "$REPLY")$NL"
    unit_lines "$1" "$4" "$5"; wl_skip_body+="$REPLY"
    wl_skipped=$((wl_skipped + 1))
    owner_kv; jstr "$WL_HIT"     # OWN_* yukarıdaki unit_lines'tan
    local lvkv=(); [ -n "${6:-}" ] && lvkv=("lv=\"${6,,}\"" "path=\"${7,,}\"")   # birim türü ve yol (1.16.26; eski kayıtta yok: panel genişlikten)
    ev skip_wl "$1" "n=$2" "wl=$REPLY" "kind=\"$5\"" "${OKV[@]}" "total=$IPS_TOTAL" "ips=$IPS_J" "${lvkv[@]}"
}

# ── Read csf.deny: singles (grouping) + CIDRs (coverage) ────────────────────
# Tekiller yalnızca ana dosyadan gruplanır (csf -dr Include dosyalarına dokunmaz);
# kapsama kontrolü Include dosyalarındaki CIDR'leri de görür. Aynı IP'nin tekrar
# eden satırları (LF_REPEATBLOCK) tek IP sayılır.
declare -A DENY_IP SINGLE_NOTE SGL_T SGL_OLDP count24 ips24 ipsold24 OLD_SGL DLINE IN_TNOTE IN_TEND   # SGL_T: kalıcı tekilin ban anı (satır tarihi, epoch); DLINE: ana csf.deny'de adres → satır (bir okumada); IN_TEND geçici banın bitişi
DC_LO=(); DC_HI=(); DC_TXT=(); AGG=(); MANB=(); DC_GEN=$(( DC_GEN + 1 ))   # MANB: elle konan tam banlar · AGG: CSF Auto-Group'un kendi eklediği bloklar (diğer CIDR'ler değil)
parse_deny() {   # FILE MAIN(1|0) [DEPTH]
    # csf.deny awk'ta bir kez okunur ve atama betiğine çevrilir, bash onu tek eval ile çalıştırır: satır başına bash düzenli
    # ifadeleri 3.000 satırlık listede ~0,8 sn sürüyordu (durum çıktısının her yenilemesinde). Kurallar önceki döngüyle aynı:
    # ilk sütun IP ya da CIDR (CIDR4_RE), ana dosyada ilk görülen satır DLINE'a ve tekil notu SINGLE_NOTE'a, geçersiz aralık
    # DC_*'a girmez, Include satırı yerinde (sıra korunur) özyinelemeli okunur (en çok 5 düzey). Değerler kaçışlı ("\ $ `).
    local depth="${3:-0}"
    [ -r "$1" ] || return
    if [ "$2" = 1 ] && [ "$depth" = 0 ]; then
        # ana okuma ikinci kez yapılırsa önceki sonuç silinir, üst üste eklenmez (count24 ikiye katlanır, 2 IP "4 tekil"
        # sayılıp /24 banlanırdı — 2026-10-23'te yarıda kalan durum çıktısının ardından çalışan turda oldu)
        if [ -n "${PD_DONE:-}" ]; then
            DENY_IP=(); SINGLE_NOTE=(); count24=(); ips24=(); ipsold24=(); OLD_SGL=(); SGL_OLDP=(); DLINE=(); DC_LO=(); DC_HI=(); DC_TXT=(); DC_GEN=$(( DC_GEN + 1 )); AGG=(); MANB=(); SGL_T=()
        fi
        PD_DONE=1
    fi
    # kalıcı tekil penceresi: satırın sonundaki tarih (lfd, csf -d ve eklenti "- Sat Sep 26 12:00:00 2026" yazar) RULE_B24_PERM_WIN'ten
    # eskiyse tekil blok sayımına (count24) girmez, OLD_SGL / ipsold24'e yazılır (CSF'te banlı kalır; blok banlanınca o da silinir).
    # Tarihsiz satır sayılır.
    win_max; local wmx=$REPLY
    eval "$(LC_ALL=C awk -v main="$2" -v dep="$depth" -v cut="$(( $(date +%s) - RULE_B24_PERM_WIN * 86400 ))" -v cutx="$(( $(date +%s) - wmx * 86400 ))" "$AWK_DEP"'
        function q(x) { gsub(/[\\"$`]/, "\\\\&", x); return "\"" x "\"" }
        { l = $0; sub(/\r$/, "", l)
          if (l ~ /^Include[ \t]+[^ \t]/) {
              if (dep < 5) { f = l; sub(/^Include[ \t]+/, "", f); sub(/[ \t].*$/, "", f); printf "parse_deny %s 0 %d\n", q(f), dep + 1 }
              next }
          tok = l; sub(/[ \t].*$/, "", tok)
          if (tok !~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/) next
          if (main == 1 && !(tok in DL)) { DL[tok] = 1; printf "DLINE[%s]=%s\n", tok, q(l) }
          k = index(tok, "/")
          if (k) {
              ip = substr(tok, 1, k - 1); bits = substr(tok, k + 1) + 0; split(ip, o, ".")
              if (bits >= 1 && bits <= 32 && o[1] + 0 <= 255 && o[2] + 0 <= 255 && o[3] + 0 <= 255 && o[4] + 0 <= 255) {
                  v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; size = 2 ^ (32 - bits); lo = v - v % size
                  printf "DC_LO+=(%.0f);DC_HI+=(%.0f);DC_TXT+=(%s)\n", lo, lo + size - 1, tok }
              if (main == 1) { if (index(l, "Auto-grouped")) printf "AGG+=(%s)\n", tok; else if (index(l, "csf_autogroup:")) printf "AGG+=(%s);MANB+=(%s)\n", tok, tok }
          } else {
              printf "DENY_IP[%s]=1\n", tok
              if (main == 1 && !(tok in SN)) {
                  SN[tok] = 1; printf "SINGLE_NOTE[%s]=%s\n", tok, q(substr(l, length(tok) + 1))
                  p = tok; sub(/\.[0-9]+$/, "", p); e = deny_t(l); printf "SGL_T[%s]=%d\n", tok, e   # ban anı (tarihsiz satır 0): cov_decide
                  if (e > 0 && e < cut + 0) { printf "SGL_OLDP[%s]=1;ipsold24[%s]+=\" %s\"\n", tok, p, tok; if (e < cutx + 0) printf "OLD_SGL[%s]=%d\n", tok, e }
                  else { C[p]++; IPS[p] = IPS[p] " " tok; if (!(p in PO)) { PO[p] = ++np; PL[np] = p } } }
          } }
        END { for (i = 1; i <= np; i++) { p = PL[i]; printf "count24[%s]=$(( ${count24[%s]:-0} + %d ));ips24[%s]+=%s\n", p, p, C[p], p, q(IPS[p]) } }' "$1")"
    # ban geçmişi ana süreçte bir kez (alt kabuktaki okuyucular — bl_tlines, temp_window — önbelleği görsün, her biri yeniden okumasın)
    # PD_HAM=1 (1.16.55): durum isteği karar dosyasını okurken — ban geçmişi ve etkisiz banlar yalnız karar hesabında gerekir
    [ "$2" = 1 ] && [ "$depth" = 0 ] && [ "${PD_HAM:-0}" != 1 ] && { prof deny_read; ineff_load; bl_load; prof bl_load; }
}
wl_full_idx() {  # İZİN_İNDİSİ → REPLY = 1 bütün portlara izin (csf.allow ve Include'ları, GLOBAL_ALLOW, geçici izin, dyndns),
    # 2 sunucunun kendi IP'si, 3 yalnız gelen yönü kesen bana karşı tam izin, 0 değil. allow_atk_load ve ineff_load aynı ölçüt.
    # Gelişmiş satır (ölçüldü, CSF 16.33): ban DENYIN'e, iki yönlüyse DENYOUT'a da girer; kurulmuş bağlantıların kabulü bunlardan
    # sonra gelir. Tek yönlü satırın açtığı bağlantının cevabı öbür yönde banla düşer: yalnız "tcp|in|d=1:65535|s=IP" yalnız gelen
    # yönü kesen banı (LF_BLOCKINONLY=1 kalıcı ban, "in" geçici ban) aşar (3); karşı yön satırıyla (tcp out 1:65535) her banı (1).
    # Dışarı satırı tek başına, portsuz satır (CSF kural kurmaz) ve tek portluk satır tam izin değildir.
    local pre='\((tcp|udp) (in|out) [sd]=([^)]*)\): ([0-9./]+)' c i
    REPLY=0
    case "${WL_TXT[$1]}" in csf.allow*|GLOBAL_ALLOW*|csf.tempallow*|DYNDNS*|GLOBAL_DYNDNS*) REPLY=1 ;; "$M_WL_SELF: "*) REPLY=2 ;; esac
    if [[ "${WL_TXT[$1]}" =~ $pre ]]; then
        REPLY=0; c="${BASH_REMATCH[4]}"     # adres önce alınır: aşağıdaki [[ =~ ]] BASH_REMATCH'i ezer (önce c boş kalıyor, 1:65535
        # giriş+çıkış çifti bu yolda hiç tam izin sayılmıyordu; wl_ff_lines'ın awk kopyası doğruydu)
        if [ "${BASH_REMATCH[1]}" = tcp ] && [ "${BASH_REMATCH[2]}" = in ] && [[ "${BASH_REMATCH[3]}" =~ ^[01][:_]65535$ ]]; then
            local R_LO R_HI; WLCA=(); cidr_range "$c" && wl_cands "$R_LO" "$R_HI"   # karşı yön satırı aynı adreste: yalnız o adresin kovası (1.16.54; cidr_range REPLY'yi ezer: önce)
            REPLY=3
            for i in "${WLCA[@]}"; do [[ "${WL_TXT[i]}" =~ \(tcp\ out\ [sd]=[01][:_]65535\):\ (.*)$ ]] && [ "${BASH_REMATCH[1]}" = "$c" ] && { REPLY=1; break; }; done
        fi
    fi
    return 0
}
wl_ff_lines() {  # → stdout "W lo hi indis ff" (her beyaz liste kaydı; ff wl_full_idx ile aynı ölçüt), tek awk geçişi: izinli servislerle
    # binlerce kayıt olur, kayıt başına bash'te wl_full_idx çağırmak durum çıktısını saniyelerce uzatıyordu (ölçüldü 4.300 kayıt)
    [ "${#WL_LO[@]}" -gt 0 ] || return 0
    paste <(printf '%s\n' "${WL_LO[@]}") <(printf '%s\n' "${WL_HI[@]}") <(printf '%s\n' "${WL_TXT[@]//$'\t'/ }") |
        LC_ALL=C awk -F'\t' -v self="$M_WL_SELF: " '{
            t = $3; ff = 0
            if (t ~ /^(csf\.allow|GLOBAL_ALLOW|csf\.tempallow|DYNDNS|GLOBAL_DYNDNS)/) ff = 1
            else if (index(t, self) == 1) ff = 2
            if (match(t, /\((tcp|udp) (in|out) [^)]*\): /)) { p = substr(t, RSTART + 1, RLENGTH - 4); c = substr(t, RSTART + RLENGTH); ff = 0
                if (p ~ /^tcp in [sd]=[01][:_]65535$/) { ff = 3; C[NR] = c } else if (p ~ /^tcp out [sd]=[01][:_]65535$/) O[c] = 1 }
            L[NR] = $1; H[NR] = $2; F[NR] = ff }
            END { for (i = 1; i <= NR; i++) print "W", L[i], H[i], i - 1, (F[i] == 3 && (C[i] in O) ? 1 : F[i]) }'
}
wl_ff_ips() {    # stdin IP'ler → stdout bütün portlara izinli olanlar (ff 1; wl_ff_lines ile aynı ölçüt), tek awk geçişi
    [ "$WL_LOADED" = 1 ] || load_whitelist
    { wl_ff_lines; sed 's/^/I /'; } | LC_ALL=C awk '$1 == "W" && $5 == 1 { n++; L[n] = $2; H[n] = $3; next }
        $1 == "I" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { split($2, p, "."); v = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]
            for (i = 1; i <= n; i++) if (v >= L[i] && v <= H[i]) { print $2; break } }'
}
ineff_load() {   # → INEFF[IP] = izin kaydı ("csf.allow: IP (yorum)"), INEFF_S = " IP IP … ": banı İŞLEMEYEN tekil ve geçici IP banları.
    # CSF izinleri banlardan önce uygular (LOCALINPUT: ALLOWIN → DENYIN); csf -td izin denetlemez (ölçüldü 16.33), lfd izinli IP'ye
    # de geçici ban yazar. Bütün portlara izin verilen IP'nin banı hiçbir sayıma girmez: blok eşiği, şüpheli ağ, Kontrol edilecekler,
    # Ayarlar → Eşikler etkisi, IP kartının eşiğe uzaklığı, açık servis ihlalleri. (Önce sayılıyordu: 4 tekil + izinli bir IP şüpheli
    # ağ uyarısı doğuruyordu.) Kendi satırı Kontrol edilecekler'de "İzinli · Ban işlemiyor"; CSF satırlarının dökümü (ban penceresi
    # "İçinde şu an") gerçek satırları göstermeyi sürdürür.
    declare -gA INEFF=(); INEFF_S=" "
    local i ip p x out was="$WL_LOADED" rst=0
    [ "$WL_LOADED" = 1 ] || load_whitelist; prof wl_load
    # liste burada yüklendiyse iş bitince bırakılır: tur sonra izinleri değiştirebilir (izinli servisler, sağlayıcı istisnası),
    # sonraki kararlar (blok banı beyaz liste denetimi) güncel listeyi yeniden okusun
    [ "$was" = 1 ] || [ "${INEFF_RESET:-0}" != 1 ] || rst=1    # yalnız tur (izinleri sonradan değiştirebilir); panel bırakmaz
    while IFS='|' read -r ip i; do
        wl_label "$i"; INEFF[$ip]="$REPLY"; INEFF_S+="$ip "
        # blok eşiği sayımından çıkar (tekil satırı yerinde kalır); kalıcı tekil penceresinden eski tekil (OLD_SGL) zaten sayılmamıştı
        # (önce o da düşülüyordu: blok bir eksik sayılıyordu)
        if [ -n "${SINGLE_NOTE[$ip]+x}" ] && [ -z "${SGL_OLDP[$ip]+x}" ]; then      # blok sayımına girmişse (SGL_OLDP: blok döneminden eski)
            p="${ip%.*}"; count24[$p]=$(( ${count24[$p]:-1} - 1 )); out=""
            for x in ${ips24[$p]}; do [ "$x" = "$ip" ] || out+=" $x"; done; ips24[$p]="$out"
        fi
    done < <({
        wl_ff_lines | awk '$5 >= 1 { print $1, $2, $3, $4, $5 }'
        echo "#--"
        local bio=0; [ "$(conf_val LF_BLOCKINONLY)" = 1 ] && bio=1
        for ip in "${!SINGLE_NOTE[@]}"; do echo "$ip $(( 1 - bio ))"; done     # kalıcı tekil: giden yönü de keser (LF_BLOCKINONLY=0)
        tb_lines | awk -F'|' '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print $1, (index($5, "out") ? 1 : 0) }'
    } | awk '
        # izin aralıkları /16 kovalarına (256 kovadan geniş olanlar ayrı listede): her IP yalnız kendi kovasıyla karşılaştırılır.
        # Önce her IP bütün aralıklarla karşılaştırılıyordu (3.000 tekil × 4.300 izinli servis aralığı ≈ 5 sn). En küçük indisli
        # eşleşme seçilir: etiket, kayıtları sırayla tarayan sürümle aynı. Yalnız gelen yönde tam izin (ff 3) yalnız adresin bütün
        # banları gelen yönü kesiyorsa sayılır (bir banı giden yönü de kesiyorsa cevaplar düşer, ban işler; ölçüldü).
        function v4(x,  p) { split(x, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        !S && $0 == "#--" { S = 1; next }
        !S { lo = $2 + 0; hi = $3 + 0; a = int(lo / 65536); b = int(hi / 65536)
             if (b - a > 256) { nw++; XL[nw] = lo; XH[nw] = hi; XI[nw] = $4 + 0; XF[nw] = $5 + 0 }
             else for (k = a; k <= b; k++) { c = ++BN[k]; BL[k, c] = lo; BH[k, c] = hi; BI[k, c] = $4 + 0; BF[k, c] = $5 + 0 }
             next }
        { if (!($1 in Q)) { Q[$1] = 1; ord[++nq] = $1 }; if ($2 + 0) OUT[$1] = 1 }
        END { for (j = 1; j <= nq; j++) { ip = ord[j]; v = v4(ip); k = int(v / 65536); h = -1; h3 = -1
                for (i = 1; i <= BN[k]; i++) if (v >= BL[k, i] && v <= BH[k, i]) {
                    if (BF[k, i] == 3) { if (h3 < 0 || BI[k, i] < h3) h3 = BI[k, i] } else if (h < 0 || BI[k, i] < h) h = BI[k, i] }
                for (i = 1; i <= nw; i++) if (v >= XL[i] && v <= XH[i]) {
                    if (XF[i] == 3) { if (h3 < 0 || XI[i] < h3) h3 = XI[i] } else if (h < 0 || XI[i] < h) h = XI[i] }
                if (h < 0 && !(ip in OUT)) h = h3
                if (h >= 0) print ip "|" h } }')
    if [ "$rst" = 1 ]; then
        WL_LOADED=0; WL_LO=(); WL_HI=(); WL_TXT=(); WL_CM=(); RIGNORE=(); CC_LIST=""; WL_SMALL=0
    fi
}
# CSF'in DENY_IP_LIMIT için saydığı satırlar (csf.pl, csf -d): boş, yorum ve Include satırları ile içinde
# "do not delete" geçenler sayılmaz, gerisi (IP, CIDR ve gelişmiş satırlar) sayılır; Include edilen dosyalar sayılmaz
deny_count() {
    awk '{ l = $0; sub(/\r$/, "", l) }
         l == "" || l ~ /^[ \t]*#/ || index(l, "Include") || tolower(l) ~ /do not delete/ { next }
         { n++ } END { print n + 0 }' "$DENY_FILE" 2>/dev/null || echo 0
}
deny_line() {    # CIDR/IP → csf.deny satırı (CSF kilidiyle: csf_cat; ilk satır, boru erken kırılmaz)
    local o; o=$(csf_cat "$DENY_FILE" | grep -E "^${1//./\\.}([[:space:]]|$)") || return 1
    printf '%s\n' "${o%%$'\n'*}"
}
is_dnd()    { [[ "$1" =~ [Dd][Oo][[:space:]]+[Nn][Oo][Tt][[:space:]]+[Dd][Ee][Ll][Ee][Tt][Ee] ]]; }

# Tek seferde tek yazan: cron turu, elle çalıştırma ve eklentinin butonları aynı kilidi alır.
take_lock() {    # [BEKLE_SN] → kilit; verilmezse beklemez (eylemler ve elle tur hemen "meşgul" der)
    command -v flock >/dev/null 2>&1 || return 0
    exec 9>"$LOCK_FILE"
    if [[ "${1:-0}" =~ ^[1-9][0-9]*$ ]]; then flock -w "$1" 9; else flock -n 9; fi
}
lock_busy() {    # başka biri kilidi tutuyor mu? (salt okunur modlar için)
    command -v flock >/dev/null 2>&1 || return 1
    [ -e "$LOCK_FILE" ] || return 1
    ! flock -n "$LOCK_FILE" true 2>/dev/null
}

# ── Ignore list ("yoksay"): "CIDR YYYY-MM-DD KİM" satırları ──────────────────
IGN_FOREVER="9999-12-31"   # süresiz yoksayma: dosyada bu tarih durur (tarih karşılaştırması aynı kalır), panelde "süresiz" yazar
ign_txt() {      # BİTİŞ → REPLY = "2026-11-12 tarihine kadar" metinlerinde kullanılacak tarih ya da "süresiz"
    if [ "$1" = "$IGN_FOREVER" ]; then REPLY="$M_FOREVER"; else REPLY="$1"; fi
}
svc_names() {    # "web,ssh" → REPLY = "Web, SSH" (panelin servis adlarıyla; bilinmeyen anahtar olduğu gibi)
    local k v out=""
    for k in ${1//,/ }; do v="M_SVCN_$k"; out+="${out:+, }${!v:-$k}"; done
    REPLY="$out"
}
xports_names() { # "8080,443/udp,5000_5010" → REPLY = "port 8080, 5000–5010, UDP 443" (kısmi banın ek portları; panelin svcNames kuralı).
    # Önce açık servis bildirimi ek portu ham yazıyordu ("port 443/udp"); panel "UDP 443" diyordu
    local IFS=$' \t\n' x tp="" up=""
    for x in ${1//,/ }; do
        if [[ "$x" == */udp ]]; then x="${x%/udp}"; up+="${up:+, }${x//_/–}"; else x="${x%/tcp}"; tp+="${tp:+, }${x//_/–}"; fi
    done
    REPLY="${tp:+port $tp}"; [ -n "$up" ] && REPLY+="${REPLY:+, }UDP $up"
    return 0
}
IGN_LD=""        # yoksayma dosyası bellekte: süreç başına bir kez okunur, Yoksay / Yoksaymayı kaldır yazınca sıfırlanır
ign_load() {     # → IGN_C / IGN_U / IGN_B / IGN_S (satırlar sırayla), IGN_OK[hedef] = süresi dolmamış ilk satırın indisi
    # ign_until her çağrıda dosyayı baştan okuyordu; durum çıktısı onu her /24 için çağırıyor (binlerce dosya açma)
    [ -n "$IGN_LD" ] && return 0
    IGN_LD=1; IGN_C=(); IGN_U=(); IGN_B=(); IGN_S=(); declare -gA IGN_OK=()
    [ -r "$IGNORE_FILE" ] || return 0
    local c u b s i=0
    while IFS=' ' read -r c u b s _; do        # durum çıktısı IFS=, ile çağırır
        [ -n "$c" ] || continue
        IGN_C[i]="$c"; IGN_U[i]="$u"; IGN_B[i]="$b"; IGN_S[i]="$s"
        [[ ! "$u" < "$TODAY" ]] && [ -z "${IGN_OK[$c]+x}" ] && IGN_OK[$c]=$i
        i=$((i + 1))
    done < "$IGNORE_FILE"
}
ign_covers() {   # IP|CIDR → 0 = hedefin kendisi ya da onu bütünüyle içine alan bir aralık susturulmuş, süresi dolmamış (IGN_HIT = kayıt).
    # Tur bildirimi, Kontrol edilecekler satırları (tek IP, /24, /16, izin aralığı grupları) ve IP kartı aynı ölçütü kullanır: önce
    # Kontrol edilecekler yalnız birebir kayda bakıyordu (/24 susturulunca mail gelmiyor, IP'ler listede tek tek görünüyordu)
    local i c lo hi
    IGN_HIT=""
    ign_load
    if [[ "$1" == */* ]]; then cidr_range "$1" || return 1; lo=$R_LO; hi=$R_HI; else ip2int "$1"; lo=$REPLY; hi=$REPLY; fi
    for i in "${!IGN_C[@]}"; do
        c="${IGN_C[i]}"; [[ "${IGN_U[i]}" < "$TODAY" ]] && continue
        if [[ "$c" == */* ]]; then cidr_range "$c" && (( R_LO <= lo && R_HI >= hi )) || continue
        else [ "$c" = "$1" ] || continue; fi
        IGN_HIT="$c"; return 0
    done
    return 1
}
ign_until() {    # CIDR → 0 = süresi dolmamış bir yoksayma var (IGN_UNTIL; IGN_UNTIL_TXT panel/mail metni için;
    # IGN_BY yoksayan, IGN_T yoksayma zamanı — satırın 4. alanı, eski satırda boş: ign_since doldurur)
    local i
    IGN_UNTIL=""; IGN_UNTIL_TXT=""; IGN_BY=""; IGN_T=""
    ign_load
    [ -n "${IGN_OK[$1]+x}" ] || return 1
    i="${IGN_OK[$1]}"
    IGN_UNTIL="${IGN_U[i]}"; ign_txt "$IGN_UNTIL"; IGN_UNTIL_TXT="$REPLY"; IGN_BY="${IGN_B[i]}"; [[ "${IGN_S[i]}" =~ ^[0-9]+$ ]] && IGN_T="${IGN_S[i]}"
    return 0
}
ign_since() {    # CIDR → IGN_T boşsa (1.15.3 öncesi satır) olay kaydındaki son "yoksayıldı" olayının zamanı
    [ -n "$IGN_T" ] && return 0
    IGN_T=$(grep -F "\"type\":\"manual_ignore\",\"cidr\":\"$1\"" "$EVENTS_FILE" 2>/dev/null | tail -n 1 | grep -oE '^\{"t":[0-9]+' | grep -oE '[0-9]+$')
}

# ── Ban geçmişi (banlog) ───────────────────────────────────────────────────────
# Tekil banların (tek IP) kaydı: satır "ip|k|başlangıç|bitiş|sebep|asıl bitiş" (k: t geçici, p kalıcı; bitiş 0 = kalıcı ve hâlâ
# csf.deny'de; başlangıç 0 = tarihi bilinmiyor; asıl bitiş: geçicide lfd'nin verdiği süreyle bitiş, erken kaldırılınca bitişten büyük;
# 7. alan "e": olay kaydından — o anda banlıydı, başlangıcı ve süresi bilinmez; başlangıç = bitiş = kaydın anı).
# Olay kaydındaki IP'li kayıtlar (şüpheli ağ, geçici / kalıcı blok banı, elle ban) lfd günlüğü dönmüş olsa da geçmişi taşır: IP başına
# en son kayıt, aynı anı kapsayan gerçek bir kayıt yoksa eklenir. Eşik ve açık servis sayımı bunları okumaz (gerçek süre gerekir). Kaynaklar: lfd günlüğü ("*Blocked in csf* for N secs" geçici, süresiz satır kalıcı; lfd.pl),
# geçici liste (csf.tempban; elle csf -td günlüğe girmez) ve csf.deny (tarih satırın sonunda). Bilgi lfd günlüğü dönünce ya da CSF
# satırı silince kaybolmasın diye tutulur: geçici eşik, PERMBLOCK'un önceki servisi, sağlayıcı sıralaması, IP / aralık kartı.
# Tek yazan tur (bl_update, ana kilit altında); öteki herkes bl_load'un aynı birleşik görünümünü (BLV) okur. Dosya yoksa lfd
# günlüğünün bütün arşivlerinden yeniden kurulur. Süresi dolmadan listeden kalkan ban (elle csf -tr / csf -dr, CSF'in liste
# sınırı) son güncellemenin anında bitmiş sayılır (o arada ne zaman kalktığı bilinmez; eşik onu fazladan saymaz).
BL_FILE_MARK="$BANLOG_FILE.mark"
bl_lfd_parse() { # stdin lfd günlük satırları → "L|ip|k|başlangıç|bitiş|sebep" (SINCE'ten eski satırlar atlanır)
    LC_ALL=C awk -v since="${1:-0}" "$AWK_LFD"'
        index($0, "*Blocked in csf*") {
            e = lfd_t($0); if (e <= 0 || e < since + 0) next
            k = "p"; d = 0; if (match($0, /\*Blocked in csf\* for [0-9]+ secs/)) { k = "t"; d = substr($0, RSTART + 21) + 0 }   # "*Blocked in csf* for " 21 karakter
            # kalıcı banda tetik etiketi saklanır ([LF_SSHD] gibi): PERMBLOCK satırı servisi başka yerde söylemez
            g = ""; if (k == "p") { t = $0; while (match(t, /\[[A-Z_]+\]/)) { g = substr(t, RSTART, RLENGTH); t = substr(t, RSTART + RLENGTH) } }
            # sebep: "… lfd[PID]: " sonrası (satır başındaki saatin iki noktası ayırıcı sanılmasın)
            r = lfd_msg($0); if (r == "") next; sub(/ - \*Blocked in csf\*.*/, "", r)
            ip = lfd_ip(r); if (ip == "") next          # engellenen adres; aralık banı (NETBLOCK, CT_SUBNET) tekil değil
            gsub(/\|/, " ", r); print "L|" ip "|" k "|" e "|" (k == "t" ? e + d : 0) "|lfd: " r (g != "" ? " " g : "") }'
}
bl_load() {      # → BLV (birleşik ban geçmişi, satırlar "ip|k|başlangıç|bitiş|sebep"), BL_NOW. Süreçte bir kez.
    [ -n "${BL_OK:-}" ] && return 0; BL_OK=1
    local now mark f files=() keep tbok=0
    now=$(date +%s); BL_NOW=$now
    mark=$(cat "$BL_FILE_MARK" 2>/dev/null); [[ "$mark" =~ ^[0-9]+$ ]] && [ -r "$BANLOG_FILE" ] || mark=""
    win_max; keep=$BANLOG_DAYS; [ "$keep" -lt "$REPLY" ] 2>/dev/null && keep=$REPLY
    if [ -n "$LFD_LOG" ]; then
        # son güncellemeden sonra değişmiş günlük dosyaları; ilk kurulumda bütün arşivler (geçmiş hemen görünsün)
        if [ -n "$mark" ]; then
            while IFS= read -r f; do [ -r "$f" ] && files+=("$f"); done < <(find "$(dirname "$LFD_LOG")" -maxdepth 1 -name "$(basename "$LFD_LOG")*" -newermt "@$(( mark - 300 ))" 2>/dev/null | sort)
        else
            while IFS= read -r f; do [ -r "$f" ] && files+=("$f"); done < <(ls -1tr "$LFD_LOG"* 2>/dev/null)
        fi
    fi
    [ -r "$CSF_VAR/csf.tempban" ] && tbok=1
    BLV=$( {
        [ -n "$mark" ] && awk -F'|' 'NF >= 5 { print "B|" $0 }' "$BANLOG_FILE"
        [ "${#files[@]}" -gt 0 ] && zcat -f "${files[@]}" 2>/dev/null | bl_lfd_parse "$([ -n "$mark" ] && echo $(( mark - 300 )) || echo 0)"
        [ "$tbok" = 1 ] && tb_lines | awk -F'|' '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $2 + 0 > 0 { print "T|" $1 "|t|" $2 "|" $3 "|" $6 }'
        [ -r "$EVENTS_FILE" ] && grep -E '"type":"(warn16|warn16t|temp24|add24|promote|manual_ban)"' "$EVENTS_FILE" 2>/dev/null | grep -F '"ips":[{' | LC_ALL=C awk "$AWK_EVO"'
            { t = 0; if (match($0, /"t":[0-9]+/)) t = substr($0, RSTART + 4, RLENGTH - 4) + 0; if (!t) next
              ty = ""; if (match($0, /"type":"[a-z0-9_]+"/)) ty = substr($0, RSTART + 8, RLENGTH - 9)
              k = (ty == "add24" || ty == "promote") ? "p" : "t"          # blok banına giren kalıcı tekiller o an silindi; ötekiler geçici ya da karışık
              EVR = $0; sub(/^.*"ips":\[/, "", EVR)
              while (ev_obj()) { ip = EVIP; w = ev_why(EVO); gsub(/\|/, " ", w); print "V|" ip "|" k "|" t "|" t "|" w } }'
        # eklentinin kendi tek IP banı ve kaldırması (olay kaydında anı ve süresi kesin): iki tur arasında konup kaldırılan ban
        # geçici listede de günlükte de görünmüyordu (elle csf -td günlüğe girmez), geçmişten tamamen kayboluyordu
        [ -r "$EVENTS_FILE" ] && grep -E '"type":"manual_(un)?ban","cidr":"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"' "$EVENTS_FILE" 2>/dev/null | LC_ALL=C awk \
            -v rt="$(m "$M_A1_TCOMMENT" '%s')" -v rp="$(m "${M_A1_COMMENT% - do not delete}" '%s')" '
            { t = 0; if (match($0, /"t":[0-9]+/)) t = substr($0, RSTART + 4, RLENGTH - 4) + 0; if (!t) next
              match($0, /"cidr":"[0-9.]+"/); ip = substr($0, RSTART + 8, RLENGTH - 9)
              if (index($0, "\"type\":\"manual_unban\"")) { print "U|" ip "|" t; next }
              if (!index($0, "\"kind\":\"ip\"") || index($0, "\"mode\":\"svc\"")) next      # kısmi (/32 servis) banı tekil ban değil
              by = ""; if (match($0, /"by":"[^"]*"/)) by = substr($0, RSTART + 6, RLENGTH - 7)
              d = 0; if (match($0, /"ttl":[0-9]+/)) d = substr($0, RSTART + 6, RLENGTH - 6) + 0
              r = (d > 0 ? rt : rp); sub(/%s/, by, r); gsub(/\|/, " ", r)
              print "M|" ip "|" (d > 0 ? "t" : "p") "|" t "|" (d > 0 ? t + d : 0) "|" r }'
        [ -r "$DENY_FILE" ] && LC_ALL=C awk "$AWK_DEP"'
            $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && !S[$1]++ { c = $0; sub(/^[^#]*#[ \t]*/, "", c); if (c == $0) c = ""
                e = deny_t(c); c = deny_cut(c)
                gsub(/\|/, " ", c); print "D|" $1 "|p|" (e > 0 ? e : 0) "|0|" c }' "$DENY_FILE"
      } | LC_ALL=C awk -F'|' -v now="$now" -v mark="${mark:-0}" -v cut=$(( now - keep * 86400 )) -v tbok="$tbok" '
        ($1 == "V" || ($1 == "B" && $8 == "e")) { if ($4 + 0 >= VT[$2] + 0) { VT[$2] = $4 + 0; VK[$2] = $3; VR[$2] = $6 }; next }   # olay kaydından: IP başına en son
        $1 == "U" { UB[$2] = UB[$2] " " $3; next }                                       # panelden kaldırma anları
        function unb(ip, s, e,   n, P, i, u, b) {   # s sonrası (e öncesi; e 0 = süren) ilk kaldırma anı, yoksa 0
            b = 0; n = split(UB[ip], P, " ")
            for (i = 1; i <= n; i++) { u = P[i] + 0; if (u >= s && (e == 0 || u < e) && (b == 0 || u < b)) b = u }
            return b }
        { ip = $2; k = $3; s = $4 + 0; e = $5 + 0; r = $6; ne = ($7 != "" ? $7 + 0 : e)
          if ($1 == "T") TB[ip] = 1; if ($1 == "D") DN[ip] = 1
          K = ip "|" k; n = ++N[K]; S[K, n] = s; E[K, n] = e; R[K, n] = r; F[K, n] = $1; X[K, n] = ne }
        function better(a, b) { return (a == "T" || a == "D") ? 1 : (b == "T" || b == "D") ? 0 : (a == "L") }   # sebep önceliği
        END {
            for (K in N) { split(K, q, "|"); ip = q[1]; k = q[2]; m = N[K]
                # başlangıca göre sırala (küçük listeler: ekleme sıralaması)
                for (i = 2; i <= m; i++) { ts = S[K, i]; te = E[K, i]; tr = R[K, i]; tf = F[K, i]; tx = X[K, i]
                    for (j = i - 1; j >= 1 && S[K, j] > ts; j--) { S[K, j + 1] = S[K, j]; E[K, j + 1] = E[K, j]; R[K, j + 1] = R[K, j]; F[K, j + 1] = F[K, j]; X[K, j + 1] = X[K, j] }
                    S[K, j + 1] = ts; E[K, j + 1] = te; R[K, j + 1] = tr; F[K, j + 1] = tf; X[K, j + 1] = tx }
                c = 0
                for (i = 1; i <= m; i++) {
                    s = S[K, i]; e = E[K, i]; r = R[K, i]; f = F[K, i]; ne = X[K, i]
                    # aynı ban mı: aynı türde 15 sn içinde başlamış (geçici listenin ve günlüğün saati aynı saniyede yazılır; lfd aynı IP adresini dakikalar içinde yeniden banlayabilir); kalıcıda tarihsiz csf.deny satırı açık kalıcı kayda bağlanır
                    same = c && ((s - OS[c] <= 15 && s - OS[c] >= -15 && !(s == 0 || OS[c] == 0)) || (k == "p" && (s == 0 || OS[c] == 0) && OE[c] == 0))
                    if (same) {
                        if (OS[c] == 0 || (s > 0 && s < OS[c])) OS[c] = s
                        # geçici listedeki satır CSF in kendi kaydı: başlangıç da bitiş de ondan (lfd günlüğü bir saniye sonra yazabilir;
                        # başlangıç günlükten, bitiş listeden alınınca süre 7201 sn çıkıyordu)
                        if (k == "t") { if (f == "T") { OS[c] = s; OE[c] = e; OT[c] = 1 } else if (!OT[c] && e > OE[c]) OE[c] = e; if (ne > OX[c]) OX[c] = ne }
                        if (match(r, /\[[A-Z_]+\]$/)) OG[c] = substr(r, RSTART, RLENGTH)      # lfd satırının tetik etiketi
                        if (r != "" && (OR[c] == "" || better(f, OF[c]))) { OR[c] = r; OF[c] = f }
                        if (f == "T" || f == "D") OT[c] = 1
                        continue }
                    c++; OS[c] = s; OE[c] = e; OR[c] = r; OF[c] = f; OT[c] = (f == "T" || f == "D"); OG[c] = ""; OX[c] = ne
                    if (match(r, /\[[A-Z_]+\]$/)) OG[c] = substr(r, RSTART, RLENGTH) }
                for (i = 1; i <= c; i++) { s = OS[i]; e = OE[i]
                    # şu an listede değil ve panelden kaldırıldı: bitiş = kaldırma anı (asıl bitişten ve aynı adresin sonraki banından önce)
                    if (s > 0 && ((k == "t" && !OT[i]) || (k == "p" && !(ip in DN)))) {
                        hi = (k == "t" ? (OX[i] > e ? OX[i] : e) : 0); if (i < c && OS[i + 1] > 0 && (hi == 0 || OS[i + 1] < hi)) hi = OS[i + 1]
                        u = unb(ip, s, hi); if (u) { e = u; OE[i] = u; if (k == "t") OT[i] = 1 } }
                    if (k == "t") {
                        # süresi bitmemiş ama geçici listede yok: elle kaldırıldı, kalıcıya alındı ya da aralık banı temizledi
                        # (ilk kurulumda — işaret yok — ne zaman kalktığı bilinmez: başladığı anda bitmiş sayılır, eşik onu saymaz)
                        if (e > now && tbok == 1 && !OT[i]) e = (mark > s ? mark : s)
                    } else {
                        if (e == 0 && !(ip in DN)) e = (mark > s ? mark : now)      # csf.deny içinde yok: kalkmış (işaret yoksa bu tur)
                        if (e == 0 && (ip in DN) && !OT[i] && i < c) e = (mark > s ? mark : now)   # aynı IP daha yeni kalıcı kayıtla sürüyor
                    }
                    if (e > 0 && e < cut) continue
                    r = OR[i]; if (k == "p" && OG[i] != "" && !index(r, OG[i])) r = r " " OG[i]
                    x = (k == "t" && OX[i] > e ? OX[i] : e)
                    CV[ip] = CV[ip] " " (s > 0 ? s : 0) ":" (e == 0 ? now : (x > e ? x : e))    # bu adresin gerçek kayıtlarının aralıkları
                    print ip "|" k "|" s "|" e "|" r "|" x } }
            # olay kaydından gelen: aynı anı (1 dk payla) kapsayan gerçek kayıt yoksa ve saklama içindeyse
            for (ip in VT) { t = VT[ip]; if (t < cut) continue; n = split(CV[ip], P, " "); hit = 0
                for (i = 1; i <= n; i++) { split(P[i], z, ":"); if (t >= z[1] - 60 && t <= z[2] + 60) { hit = 1; break } }
                if (!hit) print ip "|" VK[ip] "|" t "|" t "|" VR[ip] "|" t "|e" }
        }' | sort -t'|' -k3,3n )
}
bl_update() {    # tur: birleşik görünümü dosyaya yazar (DRY yazmaz); servis önbelleği ban geçmişinden (perm_cls_load) okunur
    [ "$DRY" = 1 ] && return 0
    bl_load
    { printf '%s\n' "$BLV" > "$BANLOG_FILE.tmp.$$" && mv -f "$BANLOG_FILE.tmp.$$" "$BANLOG_FILE" && echo "$BL_NOW" > "$BL_FILE_MARK"; } 2>/dev/null ||
        rm -f "$BANLOG_FILE.tmp.$$"
    return 0
}
blk_svc_map() {  # DOSYA → "CIDR servis": olay kaydında aralık banının dayandığı IP'lerin sebeplerinden en sık servis (son olay)
    # csf.deny'deki blok satırının yorumu sebep taşımıyor; Etkisini ölç blok banının servisini "diğer" sayıyordu, hemen altında
    # aynı sağlayıcının ihlalleri "hepsi web" diyordu
    [ -r "$EVENTS_FILE" ] || { : > "$1"; return 0; }
    grep -E "\"type\":\"($EV_BAN_TYPES)\"" "$EVENTS_FILE" 2>/dev/null | awk "$AWK_CLS$AWK_EVO"'
        match($0, /"cidr":"[0-9.]+\/[0-9]+"/) { c = substr($0, RSTART + 8, RLENGTH - 9); delete N; b = ""; m = 0; EVR = $0
            while (ev_obj()) { k = cls(ev_why(EVO)); if (k != "other" && k != "repeat") { N[k]++; if (N[k] > m) { m = N[k]; b = k } } }
            if (b != "") S[c] = b }
        END { for (c in S) print c, S[c] }' > "$1"
}
bl_svc_map() {   # DOSYA → "IP servis": her IP'nin ban geçmişindeki son geçici banının servisi (PERMBLOCK'un önceki servisi; perm_cls_load
    # ile aynı kural), geçmişte olmayanlar için eski önbellek (perm_cls)
    bl_load
    { printf '%s\n' "$BLV" | awk -F'|' "$AWK_CLS"'$2 == "t" { c = cls($5); if (c != "repeat" && c != "other" && c != "scan" && $3 + 0 >= T[$1] + 0) { T[$1] = $3; L[$1] = c } }
          $2 == "p" && index($5, "PERMBLOCK") { t = $5; g = ""; while (match(t, /\[LF_[A-Z_]+\]/)) { g = substr(t, RSTART, RLENGTH); t = substr(t, RSTART + RLENGTH) }
              if (g != "") { c = cls(g); if (c != "repeat" && c != "other") G[$1] = c } }
          END { for (i in L) print i, L[i]; for (i in G) if (!(i in L)) print i, G[i] }'
      [ -r "$PERM_CACHE" ] && sed 's/^/O /' "$PERM_CACHE"; } | awk '$1 == "O" { if (!($2 in S)) print $2, $3; next } { S[$1] = 1; print }' > "$1"
}
PSVM_F=""
perm_svm() {     # → REPLY = "IP servis" dosyasi (bl_svc_map), surec basina bir kez kurulur; kurulamazsa bos
    if [ -n "$PSVM_F" ] && [ -r "$PSVM_F" ]; then REPLY="$PSVM_F"; return 0; fi
    local d; d=$(tmp_dir) || { REPLY=""; return 1; }
    tmp_reg "$d"; PSVM_F="$d/svm"; bl_svc_map "$PSVM_F"; REPLY="$PSVM_F"
}
bl_tlines() {    # [SINCE] → stdout "ip|sebep|e:başlangıç": ban geçmişindeki geçici banlar (bitişi SINCE'ten sonra olanlar); csf.tempban'ın
    # "ip|not|e:zaman" biçimi (attack_json, allow_atk_load aynı ayrıştırıcıyı kullanır)
    bl_load
    printf '%s\n' "$BLV" | awk -F'|' -v s="${1:-0}" '$2 == "t" && $7 != "e" && $4 + 0 > s + 0 { print $1 "|" $5 "|e:" $3 }'
}

# ── Geçici eşiğin penceresi: son turdan bu yana geçici banlı tekiller ─────────
# Tur yalnız o an geçici listede duranı görür; iki tur arasında açılıp kapanan ya da kısa süre çakışan banlar kaçardı (lfd'nin
# süresi LF_TRIGGER_PERM / LF_*_PERM / CT_BLOCK_TIME / PS_BLOCK_TIME …, sunucudan sunucuya değişir). Kaynak ban geçmişi: her ban
# lfd'nin günlüğe yazdığı kendi süresiyle (erken kaldırılan, kaldırıldığı turla). Pencere TEMP_SINCE (son turun başı) → şimdi;
# ilk turda şimdi (geriye taranmaz).
TEMP_SINCE_FILE="$(dirname "$SAYAC_FILE")/temp.since"
temp_t0() {      # → REPLY = pencerenin başı: son turun başı; yoksa (ilk tur) şimdi; en çok 24 saat geri (tur uzun süre çalışmadıysa
    # eski günlük toplu ban açmasın)
    local now; now=$(date +%s); REPLY=$(cat "$TEMP_SINCE_FILE" 2>/dev/null)
    [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -le "$now" ] || REPLY=$now
    [ "$REPLY" -lt $(( now - 86400 )) ] && REPLY=$(( now - 86400 ))
    return 0
}
temp_window() {  # T0 → stdout "ip|başlangıç|bitiş|sebep": T0'dan sonra herhangi bir an geçici banlı olmuş tek IP'ler (ban geçmişinden)
    bl_load
    printf '%s\n' "$BLV" | awk -F'|' -v t0="$1" '$2 == "t" && $7 != "e" && $4 + 0 > t0 + 0 { print $1 "|" $3 "|" $4 "|" $5 }'
}
temp_peak() {    # stdin "ip|başlangıç|bitiş|…" → stdout "önek|en çok|IP'ler": pencerede (t0 → şimdi) her blokta aynı anda geçici banlı en
    # çok tekil ve o andaki IP'ler. Aday anlar: her banın başlangıcı (t0'dan önce başlamışsa t0); o an başlamış ve bitmemiş banlar sayılır.
    awk -F'|' -v t0="$1" '{ p = $1; sub(/\.[0-9]+$/, "", p); n = ++N[p]; I[p, n] = $1; S[p, n] = $2 + 0; E[p, n] = $3 + 0 }
        END { for (p in N) { best = 0; bl = ""
                for (i = 1; i <= N[p]; i++) { m = S[p, i] < t0 ? t0 : S[p, i]; c = 0; delete U; l = ""
                    for (j = 1; j <= N[p]; j++) if (S[p, j] <= m && m < E[p, j] && !U[I[p, j]]++) { c++; l = l " " I[p, j] }
                    if (c > best) { best = c; bl = l } }
                if (best) print p "|" best "|" bl } }'
}
# ── Geçici tekillerin eşik sayımı: TEK HESAP (tur, durum, IP kartı, ağ sayımı) ─────────────────────────────────────────
# Aday: şu an geçici listede duran tek IP'ler (tb_load) ve son turdan bu yana geçici banlı olmuşlar (temp_window). Sayılmaz: kalıcı
# listede (DENY_IP) ya da kalıcı aralık banının içinde (perm_covers), geçici aralık banının içinde, izinli (INEFF: ban işlemiyor).
# Blok sayısı: pencerede aynı anda geçici banlı en çok tekil (temp_peak); şu an duranlar "şimdi" anında da sayılır.
# Önce tur bunu kendi döngüsünde, panel tpk_load'da (şu an duranları "şimdi"de saymadan), IP kartının ağ satırı da anlık sayıyla
# (izinlileri de sayarak) ayrı ayrı yapıyordu.
declare -A TPK_N=() TPK_I=() TEL_OK=() TEL_NOTE=() TEL_T=() TSL_N=() TSL_I=() TEL_IV=()
# tel_cov IP… → TCV[ip] = 1: kalıcı aralık banının (csf.deny CIDR) ya da geçici aralık banının (TEL_RLO / TEL_RHI) içinde, 0: değil.
# Tek awk geçişi (1.16.54): tel_ok önce her IP için bütün aralıkları bash döngüsünde tarıyordu; dağınık yollar açıkken 72 saatlik
# pencerenin her IP'si iki kez (geçici eşik + üst seviyelerin dağınık listesi) — canlıda durum ve IP kartında ~3 sn. Aralık sayısı
# değişince (yeni ban, yeniden okuma) önbellek baştan
declare -A TCV=(); TCV_SIG=""
tel_cov() {
    local IFS=$' \t\n' ip i sig="$DC_GEN:${#DC_LO[@]}:${#TEL_RLO[@]}"; local -a w=()
    [ "$sig" = "$TCV_SIG" ] || { TCV=(); TCV_SIG="$sig"; }
    for ip in "$@"; do [ -n "$ip" ] && [ -z "${TCV[$ip]+x}" ] && w+=("$ip"); done
    [ "${#w[@]}" -gt 0 ] || return 0
    while read -r ip i; do [ -n "$ip" ] && TCV[$ip]=$i; done < <(
        { for i in "${!DC_LO[@]}"; do echo "R ${DC_LO[i]} ${DC_HI[i]}"; done
          for i in "${!TEL_RLO[@]}"; do echo "R ${TEL_RLO[i]} ${TEL_RHI[i]}"; done
          printf 'I %s\n' "${w[@]}"; } | LC_ALL=C awk '$1 == "R" { n++; L[n] = $2 + 0; H[n] = $3 + 0
                for (u = int(L[n] / 16777216); u <= int(H[n] / 16777216); u++) Q[u] = Q[u] " " n; next }   # /8 kovaları
            { split($2, o, "."); v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; c = 0; m = split(Q[o[1] + 0], q, " ")
              for (y = 1; y <= m; y++) { k = q[y] + 0; if (L[k] <= v && H[k] >= v) { c = 1; break } }
              print $2, c }')
}
TEL_IPS=()
temp_elig() {    # T0 NOW → TEL_IPS (sayılan tekiller: önce şu an duranlar dosya sırasıyla, sonra pencereden gelenler), TEL_OK[ip]=1|0,
    # TEL_NOTE[ip] (ban sebebi), TEL_T[ip] (ban anı), TPK_N[önek] / TPK_I[önek] (blok başına en çok aynı anda banlı ve o IP'ler).
    # parse_deny'den sonra.
    local t0="$1" now="$2" twl ip n x tr ts cur=()
    TEL_RLO=(); TEL_RHI=(); TCV=(); TCV_SIG=""
    TEL_IPS=(); TEL_OK=(); TEL_NOTE=(); TEL_T=(); TPK_N=(); TPK_I=()
    tb_load
    for x in "${TB_RI[@]}"; do cidr_range "${TB_A[x]}" && { TEL_RLO+=("$R_LO"); TEL_RHI+=("$R_HI"); }; done
    tel_ok() {   # IP → 0 = sayılır (geçici aralık banı sınırları TEL_RLO / TEL_RHI: genel — nc_slow_list de çağırır; önce yerel dizilerdi)
        [ -n "${DENY_IP[$1]+x}" ] || [ -n "${INEFF[$1]+x}" ] && return 1
        [ -n "${TCV[$1]+x}" ] || tel_cov "$1"
        [ "${TCV[$1]}" = 0 ]
    }
    tel_cov $(for x in "${!TB_A[@]}"; do [[ "${TB_A[x]}" == */* ]] || echo "${TB_A[x]}"; done)
    for x in "${!TB_A[@]}"; do
        ip="${TB_A[x]}"; [[ "$ip" == */* ]] && continue; [ -n "${TEL_OK[$ip]+x}" ] && continue
        TEL_NOTE[$ip]="${TB_C[x]}"; TEL_T[$ip]="${TB_T[x]}"
        if tel_ok "$ip"; then TEL_OK[$ip]=1; TEL_IPS+=("$ip"); cur+=("$ip"); else TEL_OK[$ip]=0; fi
    done
    pa "· te · şu an duranlar"; twl=$(temp_window "$t0"); tel_cov $(printf '%s\n' "$twl" | cut -d'|' -f1); pa "· te · pencere okuma"
    while IFS='|' read -r ip ts _ tr; do
        [ -n "$ip" ] && [ -z "${TEL_OK[$ip]+x}" ] || continue
        [ -n "${TEL_NOTE[$ip]+x}" ] || TEL_NOTE[$ip]="$tr"
        TEL_T[$ip]="$ts"
        if tel_ok "$ip"; then TEL_OK[$ip]=1; TEL_IPS+=("$ip"); else TEL_OK[$ip]=0; fi
    done <<< "$twl"
    # bütün portlara izinli IP'nin banı işlemez, sayılmaz: geçici listede ya da csf.deny'de duranlar INEFF'te; yalnız günlük penceresinden
    # gelenler (liste satırı kalkmış) burada, tek awk geçişiyle. Önce sayılıyordu; izin çakışması bloğu zaten atlattığı için görünmüyordu
    # (1.15.176'dan beri izni geçen izinli bloğu atlatmıyor: izinli IP'nin banı eşiği doldurmamalı)
    pa "· te · pencere süzgeci"
    if [ "${#TEL_IPS[@]}" -gt 0 ]; then
        local -A WFF=(); local keep=()
        while read -r ip; do [ -n "$ip" ] && WFF[$ip]=1; done < <(printf '%s\n' "${TEL_IPS[@]}" | wl_ff_ips)
        if [ "${#WFF[@]}" -gt 0 ]; then
            for ip in "${TEL_IPS[@]}"; do if [ -n "${WFF[$ip]}" ]; then TEL_OK[$ip]=0; else keep+=("$ip"); fi; done
            TEL_IPS=("${keep[@]}")
        fi
    fi
    # YAVAŞ YAYILAN İHLAL (RULE_B24_SLOW_WIN, 1.15.177): aynı anda olmasa da son RULE_B24_SLOW_WIN saatte blokta geçici banlanmış farklı IP'ler → TSL_N /
    # TSL_I. Süzgeçler aynı (tel_ok + bütün portlara izin). Bloğun son kararından (eklentinin bloğa banı, elle ban / kaldırma, eski blok ya
    # da liste sınırıyla kalkma) önce başlayan banlar sayılmaz: ban bitince aynı eski banlar bloğu yeniden banlatmasın. lin'in 38 günlük
    # verisinde "aynı anda" ölçütü bir bloktan her gün bir IP gelen saldırıyı kaçırıyordu (160.79.106.0/24: 33 günde 19 IP)
    pa "· te · izin süzgeci"; TSL_N=(); TSL_I=()
    if [[ "${TSH_EFF:-0}" =~ ^[0-9]+$ ]] && [ "${TSH_EFF:-0}" -gt 0 ]; then
        local sw sc=() ts2; local -A SOK=() LB=()
        sw=$(temp_window $(( now - RULE_B24_SLOW_WIN * 3600 ))); tel_cov $(printf '%s\n' "$sw" | cut -d'|' -f1)
        while IFS='|' read -r ip ts2 _ tr; do
            [ -n "$ip" ] && [ -z "${SOK[$ip]+x}" ] || continue
            if [ -n "${TEL_OK[$ip]+x}" ]; then SOK[$ip]=${TEL_OK[$ip]}; continue; fi
            [ -n "${TEL_NOTE[$ip]+x}" ] || TEL_NOTE[$ip]="$tr"
            if tel_ok "$ip"; then SOK[$ip]=1; sc+=("$ip"); else SOK[$ip]=0; fi
        done <<< "$sw"
        if [ "${#sc[@]}" -gt 0 ]; then while read -r ip; do [ -n "$ip" ] && SOK[$ip]=0; done < <(printf '%s\n' "${sc[@]}" | wl_ff_ips); fi
        pa "· te · dağınık pencere"
        [ -r "$EVENTS_FILE" ] && while read -r x ts2; do [ -n "$x" ] && LB[$x]=$ts2; done < <(
            grep -E "\"type\":\"($EV_DECIDE_TYPES)\"" "$EVENTS_FILE" 2>/dev/null | LC_ALL=C awk '
                match($0, /"cidr":"[0-9]+\.[0-9]+\.[0-9]+\.0\/24"/) { c = substr($0, RSTART + 8, RLENGTH - 9); sub(/\.0\/24$/, "", c)
                    if (match($0, /"t":[0-9]+/)) T[c] = substr($0, RSTART + 4, RLENGTH - 4) }
                END { for (c in T) print c, T[c] }')
        while IFS='|' read -r ip ts2 _; do
            [ -n "$ip" ] && [ "${SOK[$ip]}" = 1 ] || continue
            x="${ip%.*}"; [ -n "${LB[$x]}" ] && [ "${ts2:-0}" -le "${LB[$x]}" ] && continue
            case "${TSL_I[$x]} " in *" $ip "*) continue ;; esac
            TSL_N[$x]=$(( ${TSL_N[$x]:-0} + 1 )); TSL_I[$x]+=" $ip"
        done <<< "$sw"
    fi
    pa "· te · dağınık sayım"; local ok=" "; for ip in "${TEL_IPS[@]}"; do ok+="$ip "; done
    # tepe sayımının girdisi (sayılan tekillerin ban aralıkları) saklanır: üst seviyelerin "aynı anda" yolu aynı tanımla sayar (peak_set)
    local pkin; pkin=$({ printf '%s\n' "$twl"; for ip in "${cur[@]}"; do printf '%s|%s|%s|\n' "$ip" "$now" "$((now + 1))"; done; } |
        awk -F'|' -v ok="$ok" 'NF >= 3 && index(ok, " " $1 " ")')
    TEL_IV=(); TEL_T0="$t0"; TEL_NOW="$now"
    while IFS='|' read -r ip ts x _; do [ -n "$ip" ] && TEL_IV[$ip]+=" ${ts:-0}:${x:-0}"; done <<< "$pkin"
    while IFS='|' read -r x n ip; do TPK_N[$x]=$n; TPK_I[$x]="$ip"; done < <(printf '%s\n' "$pkin" | temp_peak "$t0")

    pa "· te · tepe"
}
# AYNI ANDA GEÇİCİ BANLI EN ÇOK TEKİL — her birim için tek tanım (temp_peak'in bloğa yaptığı hesap, verilen IP kümesine):
# peak_set IP… → REPLY = " ip ip " (o andaki IP'ler), PK_N = sayı. Aday anlar her ban aralığının başı (pencereden önce başladıysa
# pencerenin başı); o an başlamış ve bitmemiş banlar sayılır. Hepsi şu an banlıysa (olağan durum) tepe hepsidir: döngüye girilmez
peak_set() {
    local IFS=$' \t\n' ip iv m c l best=0 bl=" " jp jv hit t0="${TEL_T0:-0}" now="${TEL_NOW:-0}"
    c=0; for ip in "$@"; do hit=0; for iv in ${TEL_IV[$ip]:-0:9999999999}; do [ "${iv%%:*}" -le "$now" ] && [ "$now" -lt "${iv##*:}" ] && { hit=1; break; }; done
        [ "$hit" = 1 ] && c=$((c + 1)); done
    if [ "$c" = "$#" ]; then PK_N=$#; REPLY=" $* "; return 0; fi
    for ip in "$@"; do for iv in ${TEL_IV[$ip]:-0:9999999999}; do
        m=${iv%%:*}; [ "$m" -lt "$t0" ] && m=$t0; c=0; l=" "
        for jp in "$@"; do
            [[ "$l" == *" $jp "* ]] && continue; hit=0
            for jv in ${TEL_IV[$jp]:-0:9999999999}; do [ "${jv%%:*}" -le "$m" ] && [ "$m" -lt "${jv##*:}" ] && { hit=1; break; }; done
            [ "$hit" = 1 ] && { c=$((c + 1)); l+="$jp "; }
        done
        [ "$c" -gt "$best" ] && { best=$c; bl="$l"; }
    done; done
    PK_N=$best; REPLY="$bl"
}
tpk_load() {     # panel için: temp_elig son turun başından (turla aynı pencere) bir kez
    [ -n "${TPK_OK:-}" ] && return 0; TPK_OK=1
    temp_t0; temp_elig "$REPLY" "$(date +%s)"
}
# ── Kapsama defteri + tek karar ─────────────────────────────────────────────────────────────────────────────────────────
# Kapsama = bir tekili de içine alan daha geniş ban: tam aralık banı (csf.deny CIDR), geçici aralık banı, eklentinin kısmi banı,
# sağlayıcı / ülke banı (CC_DENY, CC_DENY_PORTS), kiralık liste. Defter (covers; satır "anahtar|başlangıç") her kapsamayı motorun ilk
# gördüğü anla tutar; anahtar kapsamayı ve kapattığı portları taşır (kural değişirse başlangıç yenilenir): ban:CIDR, temp:CIDR,
# part:CIDR|tcp|udp, asn:ASn|all|| ya da asn:ASn|ports|tcp|udp, cc:XX|… (aynı biçim), cl:AD|kip|tcp|udp. Güncellemeden önce de duran
# kapsamanın başlangıcı güncelleme anıdır (geriye dönük iddia yok); kapsama kalkınca satırı silinir. Kısmi banın başlangıcı
# eklentinin kendi csf.deny satırındaki tarihtir (tarihsiz satırda defter).
# Karar tekil başına, tek yerde (cov_decide); eşikler (sgl_elig → net_count, open_count), Kontrol edilecekler ve olaylar aynı
# kararı okur. Önce "zaten kapalı" mantığı beş ayrı yerdeydi, kapsamanın başlangıcı beş ayrı kaynaktan okunuyordu (ülke banında hiç).
COVERS_FILE="$(dirname "$SAYAC_FILE")/covers"
declare -A COV_T=() COV_K=() COV_G=()
COV_LD=""; COV_PAY=""; COV_CCD=",,"; COV_CCP=",,"; COV_TCP=",,"; COV_UDP=",,"
cov_load() {     # → COV_T[anahtar] = başlangıç (epoch); süreç başına bir kez
    [ -n "$COV_LD" ] && return 0; COV_LD=1; COV_T=()
    local l
    [ -r "$COVERS_FILE" ] || return 0
    while IFS= read -r l; do [[ "$l" == *"|"* && "${l##*|}" =~ ^[0-9]+$ ]] && COV_T[${l%|*}]="${l##*|}"; done < "$COVERS_FILE"
    return 0
}
cov_conf() {     # → COV_PAY sayım payı, COV_CCD / COV_CCP CSF'te banlı kodlar (",FR,AS123,"), COV_TCP / COV_UDP port listesi; bir kez
    # Pay: lfd bir IP'yi LF_INTERVAL saniyelik penceredeki denemelerinden banlar (lfd.pl; boşsa 3600, 60'tan küçükse lfd 300 alır —
    # ölçüldü, CSF 16.33). Kapsama başladıktan sonra bu pencere içinde gelen ban, kapsamadan önceki denemelere de dayanır: "önce".
    [ -n "$COV_PAY" ] && return 0
    COV_PAY=$(conf_val LF_INTERVAL); [[ "$COV_PAY" =~ ^[0-9]+$ ]] || COV_PAY=3600; [ "$COV_PAY" -lt 60 ] && COV_PAY=300
    geo_codes; COV_CCD=",${GC_D// /,},"; COV_CCP=",${GC_P// /,},"     # ülke kodları CSF'in ayarından, sağlayıcılar eklentinin kuralından
    COV_TCP=",$(conf_val CC_DENY_PORTS_TCP | tr -d ' '),"; COV_UDP=",$(conf_val CC_DENY_PORTS_UDP | tr -d ' '),"
    return 0
}
cov_gkey() {     # KOD (FR | AS123) → 0: banlı; REPLY = defter anahtarı, CG_ALL = 1 her şey | 0 yalnız bazı portlar, CG_AS = sağlayıcının
    # liste adı ("as123"; ülkede boş). Ülkenin port listesi CSF'in ortak listesi (COV_TCP / COV_UDP); sağlayıcının kendi kuralı (cl_pol):
    # asn:AS1|all|| · asn:AS1|ports|kapanan tcp|udp · asn:AS1|exc|açık kalan tcp|udp. Servis sorusu: cov_gsvc
    local t=cc a b; CG_AS=""
    if [[ "$1" =~ ^AS([0-9]+)$ ]]; then
        [[ "$COV_CCD$COV_CCP" == *",$1,"* ]] || return 1
        CG_AS="as${BASH_REMATCH[1]}"; cl_pol "$CG_AS"
        case "$CP_K" in
            all) CG_ALL=1; REPLY="asn:$1|all||" ;;
            exc) CG_ALL=0; REPLY="asn:$1|exc|$CP_T|$CP_U" ;;
            svc) CG_ALL=0; REPLY="asn:$1|ports|$CP_T|$CP_U" ;;
            *) return 1 ;;
        esac
        return 0
    fi
    if [[ "$COV_CCD" == *",$1,"* ]]; then CG_ALL=1; REPLY="$t:$1|all||"; return 0; fi
    [[ "$COV_CCP" == *",$1,"* ]] || return 1
    CG_ALL=0; a="${COV_TCP#,}"; b="${COV_UDP#,}"; REPLY="$t:$1|ports|${a%,}|${b%,}"
}
cov_gsvc() {     # SERVİS → 0: son cov_gkey'in kapsaması o servisi kapatıyor
    [ "$CG_ALL" = 1 ] && return 0
    if [ -n "$CG_AS" ]; then cl_svc_closed "$CG_AS" "$1"; else pc_ports "$1" "$COV_TCP" "$COV_UDP"; fi
}
cov_keys() {     # → stdout: şu an yürürlükteki kapsamaların defter anahtarları (satır başına bir). Ülke / sağlayıcı kodu yalnız CSF'te
    # verisi varsa (bölge dosyası / ASN verisi; verisi olmayan kodun kümesi boştur, kapatmaz), kiralık liste dosyası varsa.
    local i c x IFS=$' \t\n'
    cov_conf; pcv_load; tb_load
    for i in "${!DC_TXT[@]}"; do echo "ban:${DC_TXT[i]}"; done
    for i in "${TB_RI[@]}"; do echo "temp:${TB_A[i]}"; done
    for i in "${!PCV_C[@]}"; do echo "part:${PCV_C[i]}|${PCV_P[i]}|${PCV_U[i]}"; done
    geo_ips_load
    for c in $GEO_HAS; do cov_gkey "$c" && echo "$REPLY"; done
    if [ "$CLOUD_ON" = 1 ]; then
        for x in $CLOUD_ACTIVE; do [ -r "$CLOUD_DIR/$x.txt" ] || continue; cl_pol "$x"; [ "$CP_K" = none ] || echo "cl:$x|$CP_K|$CP_T|$CP_U"; done
    fi
    bkl_load; for x in $BKL_NAMES; do echo "bk:$x|all||"; done        # CSF blok listesi: her şeyi kapatır (gelen)
    return 0
}
cov_keep() {     # tur: defter bakımı — yürürlükteki her kapsama defterde durur; yeni görülenin başlangıcı şimdi (ilk kurulumda hepsinin),
    # kalkanın satırı silinir. Deneme turu yazmaz.
    [ "$DRY" = 1 ] && return 0
    local k now out=""; local -A nw=()
    printf -v now '%(%s)T' -1
    COV_LD=""; cov_load
    while IFS= read -r k; do
        [ -n "$k" ] && [ -z "${nw[$k]+x}" ] || continue
        nw[$k]="${COV_T[$k]:-$now}"; out+="$k|${nw[$k]}"$'\n'
    done < <(cov_keys)
    { printf '%s' "$out" > "$COVERS_FILE.tmp.$$" && mv -f "$COVERS_FILE.tmp.$$" "$COVERS_FILE"; } 2>/dev/null || rm -f "$COVERS_FILE.tmp.$$"
    COV_T=(); for k in "${!nw[@]}"; do COV_T[$k]="${nw[$k]}"; done
    return 0
}
# cov_rng IP… → COV_RD[ip] / COV_RT[ip]: IP'yi içine alan kalıcı (DC_*) ve geçici (TB_RI) aralık banlarının sıra numaraları, okuma sırasıyla
# ("3 17"; yoksa boş). Tek awk geçişi (1.16.54): cov_decide önce her IP için bütün aralık banlarını bash döngüsünde tarıyordu (geçici
# aralıkta her satır için cidr_range) — dağınık yolların 72 saatlik listesinde canlıda saniyeler. Aday listesi geniş tutulur (geçersiz
# satır da aday olur); cov_decide her adayı eskisi gibi doğrular. Aralık sayısı değişince baştan
declare -A COV_RD=() COV_RT=(); COV_RS=""
cov_rng() {
    local IFS=$' \t\n' ip i a b sig; tb_load
    sig="$DC_GEN:${#DC_LO[@]}:${TB_GEN:-0}"; [ "$sig" = "$COV_RS" ] || { COV_RD=(); COV_RT=(); COV_RS="$sig"; }
    [ $# -gt 0 ] || return 0
    while read -r ip a b; do
        [ -n "$ip" ] || continue; [ "$a" = - ] && a=""; [ "$b" = - ] && b=""; COV_RD[$ip]="${a//,/ }"; COV_RT[$ip]="${b//,/ }"
    done < <(
        { for i in "${!DC_LO[@]}"; do echo "D $i ${DC_LO[i]} ${DC_HI[i]}"; done
          for i in "${TB_RI[@]}"; do echo "T $i ${TB_A[i]}"; done
          printf 'I %s\n' "$@"; } | LC_ALL=C awk '
            function v(s,  o) { split(s, o, "."); return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
            function kv(  o) { for (o = int(L[n] / 16777216); o <= int(H[n] / 16777216); o++) Q[o] = Q[o] " " n }   # /8 kovaları
            $1 == "D" { n++; K[n] = "D"; X[n] = $2; L[n] = $3 + 0; H[n] = $4 + 0; kv(); next }
            $1 == "T" { c = $3; b = 32; j = index(c, "/"); if (j) { b = substr(c, j + 1) + 0; c = substr(c, 1, j - 1) }
                if (b < 1 || b > 32) next
                lo = v(c); z = 2 ^ (32 - b); lo = lo - lo % z; n++; K[n] = "T"; X[n] = $2; L[n] = lo; H[n] = lo + z - 1; kv(); next }
            $1 == "I" { x = v($2); d = ""; t = ""; m = split(Q[int(x / 16777216)], q, " ")
                for (y = 1; y <= m; y++) { k = q[y] + 0; if (L[k] <= x && H[k] >= x) { if (K[k] == "D") d = d "," X[k]; else t = t "," X[k] } }
                print $2, (d == "" ? "-" : substr(d, 2)), (t == "" ? "-" : substr(t, 2)) }')
}
cov_prep() {     # NOT_DİZİSİ_ADI IP… → kararın toplu hazırlığı (IP başına süreç açılmaz): COV_K[ip] servis (sebebin sınıfı), COV_G[ip]
    # CSF verisinde IP'yi kapsayan banlı kodlar (" FR AS123 "), kiralık liste (CLOUD_MEMO), PERMBLOCK'un önceki servisi (PERM_CLS)
    local -n CPN="$1"; shift
    local ip k IFS=$' \t\n'; local -a want=() rep=()
    for ip in "$@"; do [ -n "${COV_K[$ip]+x}" ] || want+=("$ip"); done
    [ "${#want[@]}" -gt 0 ] || return 0
    pa "cp · öncesi"; cov_conf; pa "cp · cov_conf"; cov_load; pa "cp · cov_load"; pcv_load; pa "cp · pcv_load"
    cov_rng "${want[@]}"; pa "cp · aralıklar"
    while IFS='|' read -r ip k; do
        [ -n "$ip" ] || continue
        COV_K[$ip]="$k"; [ "$k" = repeat ] && [ -z "${PERM_CLS[$ip]+x}" ] && rep+=("$ip")
    done < <(for ip in "${want[@]}"; do printf '%s|%s\n' "$ip" "${CPN[$ip]//|/ }"; done |
        LC_ALL=C awk -F'|' "$AWK_CLS"' { print $1 "|" cls(substr($0, length($1) + 2)) }')
    pa "cp · sınıf"; [ "${#rep[@]}" -gt 0 ] && perm_cls_load "${rep[@]}"; pa "cp · perm_cls_load"
    if [ "$COV_CCD$COV_CCP" != ",,,," ]; then geo_ips_load "${want[@]}"; for ip in "${want[@]}"; do COV_G[$ip]="${GEOI[$ip]:-}"; done
    else for ip in "${want[@]}"; do COV_G[$ip]=""; done; fi
    pa "cp · geo_ips_load"; cloud_prefill "${want[@]}"; pa "cp · cloud_prefill"; bkl_prefill "${want[@]}"; pa "cp · bkl_prefill"
    return 0
}
# cov_decide IP SEBEP [T] → REPLY = none | once | open | under; COV_KEY = kararı veren kapsamanın defter anahtarı, COV_T0 = başlangıcı.
#   none   IP'yi kapsayan (ve servisini kapatan) bir şey yok: eşiklere sayılır
#   once   kapsamadan önce banlanmış (T ≤ başlangıç + pay; tarihsiz ban da): sayılmaz, sessiz
#   open   kapsama (kısmi ban) IP'nin ihlal ettiği servisi kapatmıyor ve ban kapsamadan sonra: eşiklere sayılır
#   under  kapsama servisi kapatıyor, ban yine de sonra geldi: sayılmaz, "ban altında ihlal" olayı
# Aralık kapsamaları (tam / geçici / kısmi ban): kapsamadan önceki tekil, servisine bakılmadan "önce" (o banla ele alınmıştır). Tam ve
# geçici ban her şeyi kapatır ("open" olmaz). Geniş kapsamalar (sağlayıcı / ülke banı, kiralık liste): servisi kapatmıyorsa yok
# sayılır. Servis: sebebin sınıfı; PERMBLOCK'ta önceki geçici banın servisi, o da bilinmiyorsa geniş kapsamalar sayılmadan geçilir.
# Ban anı T verilmezse: kalıcı tekilde csf.deny satırının tarihi (SGL_T), geçicide ban geçmişindeki başlangıç (TEL_T).
# Defterde kaydı olmayan kapsama (tur henüz görmedi): başlangıç şimdi.
cov_decide() {
    local ip="$1" t="${3:-}" n k i w x st now key und="" ut=0 opn="" ot=0 IFS=$' \t\n'
    COV_KEY=""; COV_T0=0
    if [ -z "${COV_K[$ip]+x}" ]; then local -A cd1=(); cd1[$ip]="$2"; cov_prep cd1 "$ip"; fi
    if [ -z "$t" ]; then if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then t="${SGL_T[$ip]:-0}"; else t="${TEL_T[$ip]:-0}"; fi; fi
    [[ "$t" =~ ^[0-9]+$ ]] || t=0
    printf -v now '%(%s)T' -1
    k="${COV_K[$ip]}"; if [ "$k" = repeat ]; then perm_cls "$ip"; k="$REPLY"; fi
    ip2int "$ip"; n=$REPLY
    local dl tl; tb_load
    if [ -n "${COV_RD[$ip]+x}" ] && [ "$COV_RS" = "$DC_GEN:${#DC_LO[@]}:${TB_GEN:-0}" ]; then dl="${COV_RD[$ip]}"; tl="${COV_RT[$ip]}"   # cov_rng adayları
    else dl="${!DC_LO[*]}"; tl="${TB_RI[*]}"; fi
    # 1) tam aralık banı, 2) geçici aralık banı: her şeyi kapatır
    for i in $dl; do
        (( DC_LO[i] <= n && DC_HI[i] >= n )) || continue
        key="ban:${DC_TXT[i]}"; st="${COV_T[$key]:-$now}"
        if [ "$t" -le $(( st + COV_PAY )) ]; then COV_KEY="$key"; COV_T0=$st; REPLY=once; return 0; fi
        [ -n "$und" ] || { und="$key"; ut=$st; }
    done
    for i in $tl; do
        cidr_range "${TB_A[i]}" && (( R_LO <= n && R_HI >= n )) || continue
        key="temp:${TB_A[i]}"; st="${COV_T[$key]:-$now}"
        if [ "$t" -le $(( st + COV_PAY )) ]; then COV_KEY="$key"; COV_T0=$st; REPLY=once; return 0; fi
        [ -n "$und" ] || { und="$key"; ut=$st; }
    done
    # 3) eklentinin kısmi banı: servisi kapatıyorsa zamanla once / under; kapatmıyorsa bandan önce once, sonra open
    for i in "${!PCV_LO[@]}"; do
        (( PCV_LO[i] <= n && PCV_HI[i] >= n )) || continue
        key="part:${PCV_C[i]}|${PCV_P[i]}|${PCV_U[i]}"; st="${PCV_T[i]}"; [ "$st" -gt 0 ] || st="${COV_T[$key]:-$now}"
        if [ -n "$k" ] && pc_ports "$k" "${PCV_P[i]}" "${PCV_U[i]}"; then
            if [ "$t" -le $(( st + COV_PAY )) ]; then COV_KEY="$key"; COV_T0=$st; REPLY=once; return 0; fi
            [ -n "$und" ] || { und="$key"; ut=$st; }
        else
            if [ "$t" -le "$st" ]; then COV_KEY="$key"; COV_T0=$st; REPLY=once; return 0; fi
            [ -n "$opn" ] || { opn="$key"; ot=$st; }
        fi
    done
    # 4) sağlayıcı / ülke banı (CSF'in kendi verisi), 5) kiralık liste: yalnız servisi kapatıyorsa
    if [ -n "$k" ]; then
        for w in ${COV_G[$ip]}; do
            cov_gkey "$w" || continue; key="$REPLY"
            cov_gsvc "$k" || continue
            st="${COV_T[$key]:-$now}"
            if [ "$t" -le $(( st + COV_PAY )) ]; then COV_KEY="$key"; COV_T0=$st; REPLY=once; return 0; fi
            [ -n "$und" ] || { und="$key"; ut=$st; }
        done
        if cloud_has "$ip"; then
            if cl_any_closed "$CLOUD_ALL" "$k"; then       # kapsayan listelerden HERHANGİ biri servisi kapatıyorsa
                x="$REPLY"; cl_pol "$x"; key="cl:$x|$CP_K|$CP_T|$CP_U"; st="${COV_T[$key]:-$now}"
                if [ "$t" -le $(( st + COV_PAY )) ]; then COV_KEY="$key"; COV_T0=$st; REPLY=once; return 0; fi
                [ -n "$und" ] || { und="$key"; ut=$st; }
            fi
        fi
        # 6) CSF blok listesi: gelen trafiğin her portunu kapatır (giden servisleri kapatmaz)
        case "$k" in mout|wout) ;; *)
            if bkl_has "$ip"; then
                key="bk:$REPLY|all||"; st="${COV_T[$key]:-$now}"
                if [ "$t" -le $(( st + COV_PAY )) ]; then COV_KEY="$key"; COV_T0=$st; REPLY=once; return 0; fi
                [ -n "$und" ] || { und="$key"; ut=$st; }
            fi ;;
        esac
    fi
    if [ -n "$und" ]; then COV_KEY="$und"; COV_T0=$ut; REPLY=under
    elif [ -n "$opn" ]; then COV_KEY="$opn"; COV_T0=$ot; REPLY=open
    else REPLY=none; fi
    return 0
}
ports_names() {  # TCP UDP (virgüllü port listeleri) → REPLY = servis adlarıyla ("Web, SSH, port 8080, UDP 53"); panelin portsName'i ile aynı
    # kural: bir servis bütün TCP portları (web ve DNS için UDP 443 / 53 de) listedeyse adıyla, kalan portlar "port …" / "UDP …"
    local t=",$1," u=",$2," k q ok out="" T U
    for k in web ssh ftp cp smtp mread dns; do
        svc_ports "$k" || continue; T="$REPLY"; [ -n "$T" ] || continue
        case "$k" in web) U=443 ;; dns) U=53 ;; *) U="" ;; esac
        ok=1; for q in ${T//,/ }; do [[ "$t" == *",$q,"* ]] || { ok=0; break; }; done
        [ "$ok" = 1 ] && for q in ${U//,/ }; do [[ "$u" == *",$q,"* ]] || { ok=0; break; }; done
        [ "$ok" = 1 ] || continue
        svc_names "$k"; out+="${out:+, }$REPLY"
        for q in ${T//,/ }; do t="${t//,$q,/,}"; done; for q in ${U//,/ }; do u="${u//,$q,/,}"; done
    done
    t="${t#,}"; t="${t%,}"; u="${u#,}"; u="${u%,}"; t="${t//:/-}"; u="${u//:/-}"
    [ -n "$t" ] && out+="${out:+, }port ${t//,/, }"
    [ -n "$u" ] && out+="${out:+, }UDP ${u//,/, }"
    REPLY="$out"
}
lk_row() {       # ETİKET DEĞER → düz metin sorgu satırı "  Etiket            değer"; dolgu harf sayısına göre (printf %-18s bayt
    # sayar: Türkçe harfli etiketlerde değer sütunu kayıyordu)
    local l="$1" p; p=$(( 18 - ${#l} )); [ "$p" -lt 0 ] && p=0
    printf '  %s%*s %s\n' "$l" "$p" '' "$2"
}
rule_text() {    # KİP LİSTE → REPLY = kural metni, panelin ruleText'i ile aynı sözler: "kapalı: Web" · "her şey kapalı" · "her şey kapalı,
    # açık: SSH" (P4, 1.15.157). Kip all | exc | svc / ports; liste görünen adlar (ports_names / svc_names). Mail, Slack ve düz metin sorgu bundan.
    case "$1" in
        all) REPLY="$M_RULE_ALL" ;;
        exc) if [ -n "$2" ]; then REPLY=$(m "$M_RULE_EXC" "$2"); else REPLY="$M_RULE_ALL"; fi ;;
        *)   if [ -n "$2" ]; then REPLY=$(m "$M_RULE_SVC" "$2"); else REPLY="$M_RULE_NONE"; fi ;;
    esac
}
cov_text() {     # ANAHTAR → REPLY = iletilerde kapsamanın adı ve kapattığı: "ülke banı FR · her şey kapalı", "kısmi ban 1.2.3.0/24 · kapalı: Web"
    local nm v p=""
    cov_parts "$1"; nm="$CVN"
    [ "$CVK" = cl ] && { cloud_label "$nm"; nm="$REPLY"; }
    case "$CVK" in ban|temp) ;; *)
        ports_names "$CVT" "$CVU"; p="$REPLY"       # panelin satırıyla aynı ad ("Web", "SSH, port 8080"): önce mail ham port yazıyordu
        rule_text "$CVM" "$p"; p="$REPLY" ;;
    esac
    v="M_UK_$CVK"; REPLY="$(m "${!v}" "$nm")${p:+ · $p}"
}
cov_parts() {    # ANAHTAR → CVK tür (ban|temp|part|asn|cc|cl|bk), CVN ad (CIDR, AS123, FR, liste adı), CVM kip (all | ports | svc | exc; ban /
    # temp'te all), CVT / CVU kapattığı TCP / UDP portları (exc'te açık kalanlar). Olay, Kontrol edilecekler satırı ve mail aynı alanları okur.
    local r="${1#*:}"
    CVK="${1%%:*}"; IFS='|' read -r CVN CVM CVT CVU <<< "$r"
    case "$CVK" in
        ban|temp) CVM=all; CVT=""; CVU="" ;;
        part) CVU="${CVT#,}"; CVU="${CVU%,}"; CVT="${CVM#,}"; CVT="${CVT%,}"; CVM=ports ;;     # part:CIDR|,tcp,|,udp,
    esac
}
# CSF yeniden yüklenmesi ban altında ihlalin sebebi mi: yükleme sırasında güvenlik duvarı kısa süre açık kalır (ölçüldü, CSF 16.33:
# csf -r ~2,7 sn, csf -ra ~4 sn) ve yalnız yeni bağlantıya bakan kural (kiralık liste, ban koruması) o arada açılmış bağlantıyı sonradan
# kesmez (sunucuda ölçüldü 2026-11-17: Oracle adresi csf -ra sırasında bağlandı, aynı bağlantıdan 4,5 dk istek geldi, sonra lfd banladı).
# Kaynaklar: (1) CSFR_TIMES — CSF her yüklemede csfpost.sh'ı çalıştırır, ban koruması ve kiralık liste aracının oradaki --apply'ı
# zamanı yazar: dışarıdan yapılan csf -r / csf -ra da görünür (lfd.log yalnız -ra'yı yazar, ölçüldü); (2) tur kayıtları (run olayının
# csfr / csfr_t alanları; bu işaretten önceki sürümlerin kayıtları), turun içindeyken süren tur da.
# Eşleşme: yükleme, banın lfd sayım penceresinde (LF_INTERVAL; lfd banı o penceredeki denemelerden verir) ya da bandan sonraki 1 dk içinde.
CSFR_TIMES="${CSFR_TIMES:-$(dirname "$SAYAC_FILE")/csfpost.times}"
CW_LO=(); CW_HI=(); CW_OK=""; CW_IV=3600
csfr_wins() {    # → CW_LO / CW_HI (yükleme pencereleri), CW_IV (lfd sayım penceresi, sn)
    [ -n "$CW_OK" ] && return 0; CW_OK=1; CW_LO=(); CW_HI=()
    local a b now; printf -v now '%(%s)T' -1
    CW_IV=$(conf_val LF_INTERVAL); [[ "$CW_IV" =~ ^[0-9]+$ ]] || CW_IV=3600; [ "$CW_IV" -lt 60 ] && CW_IV=300
    # pencere: kararın sorulduğu bütün banlar (Kontrol edilecekler, REVIEW_DAYS) + 1 gün — csfr_trim'in sınırıyla aynı (1.16.39; önce son
    # 400 tur kaydı ve son 1000 işaretti: 15 dk'lık turlarda ~4 gün, 7 günlük listenin eski banları yüklemeyle eşleşemiyordu)
    local cut=$(( now - (REVIEW_DAYS + 1) * 86400 ))
    while read -r a b; do CW_LO+=("$a"); CW_HI+=("$b"); done < <(grep -F '"type":"run"' "$EVENTS_FILE" 2>/dev/null | awk -v cut="$cut" '
        function f(k,  v) { v = 0; if (match($0, "\"" k "\":[0-9]+")) v = substr($0, RSTART + length(k) + 3, RLENGTH - length(k) - 3) + 0; return v }
        { t = f("t"); if (t >= cut && f("csfr") + f("csfr_t") > 0) print t - f("dur"), t }')
    # csfpost.sh yüklemenin sonunda çalışır: güvenlik duvarı ondan önceki birkaç saniye açıktı (10 sn pay)
    [ -r "$CSFR_TIMES" ] && while read -r a; do [[ "$a" =~ ^[0-9]+$ ]] && [ "$a" -ge "$cut" ] && { CW_LO+=("$(( a - 10 ))"); CW_HI+=("$a"); }; done < "$CSFR_TIMES"
    [ "${RUN_MODE:-0}" = 1 ] && [ "${CSF_TN[-r]:-0}" -gt 0 ] && { CW_LO+=("${RUN_T0:-$now}"); CW_HI+=("$now"); }
    return 0
}
csfr_hit() {     # BAN_EPOCH → 0 ve REPLY = banın sayım penceresindeki (ya da 1 dk sonrasındaki) en son yüklemenin zamanı
    local i r=0 lo=$(( $1 - CW_IV )) hi=$(( $1 + 60 ))
    [ "$1" -gt 0 ] || return 1
    for i in "${!CW_LO[@]}"; do
        [ "${CW_HI[i]}" -ge "$lo" ] && [ "${CW_LO[i]}" -le "$hi" ] && [ "${CW_HI[i]}" -gt "$r" ] && r=${CW_HI[i]}
    done
    REPLY=$r; [ "$r" -gt 0 ]
}
csfr_trim() {    # tur: yükleme işaretlerinden yalnız Kontrol edilecekler penceresi (+1 gün) kalır
    [ -s "$CSFR_TIMES" ] && [ "$DRY" != 1 ] || return 0
    local cut; cut=$(( $(date +%s) - (REVIEW_DAYS + 1) * 86400 ))
    awk -v c="$cut" '$1 + 0 >= c' "$CSFR_TIMES" > "$CSFR_TIMES.tmp" 2>/dev/null && cat "$CSFR_TIMES.tmp" > "$CSFR_TIMES"; rm -f "$CSFR_TIMES.tmp"
}
# CDN arkasındaki site: banın sebebi olan web isteklerinin (ModSecurity "Access denied" satırlarındaki ad, acct_all) hedeflediği site
# CDN_FILE'da (tools/cdn-sites.sh) ise güvenlik duvarı ziyaretçiyi değil CDN'i görür: ban o istekleri kesemez.
CDN_OK=""; declare -A CDN_M=()
cdn_hit() {      # IP SEBEP → 0 ve REPLY = "site (kim)" (ilk eşleşen; yalnız CDN olduğu yanıt başlığından anlaşılan siteler — "other" sitenin
    # web'inin başka sunucuda olduğunu söyler, CDN değil: oraya gelen istek doğrudan gelir, Etkisini ölç'le aynı ayrım)
    local p h s rid="" k; REPLY=""
    if [ -z "$CDN_OK" ]; then
        CDN_OK=1
        [ -r "$CDN_FILE" ] && while IFS='|' read -r s h _ k; do
            [ "$s" = "#t" ] || [ -z "$s" ] && continue
            [ -n "$k" ] && [ "$k" != other ] || continue
            CDN_M[$s]="$k"; CDN_M[$h]="$k"
        done < "$CDN_FILE"
    fi
    [ "${#CDN_M[@]}" -gt 0 ] || return 1
    acct_need "$1"; [ -n "${ACCTW[$1]}" ] || return 1
    [[ "$2" =~ (id:|ModSecurity\ )([0-9]+) ]] && rid="${BASH_REMATCH[2]}"
    local -a PA=(); IFS=$'\036' read -r -a PA <<< "${ACCTW[$1]}"
    for p in "${PA[@]}"; do
        [ -n "$p" ] || continue; [ -n "$rid" ] && [ "${p%%:*}" != "$rid" ] && continue
        h="${p#*:}"; h="${h%% *}"; [[ "$h" == */* ]] && continue; h="${h,,}"
        for s in "$h" "${h#www.}"; do
            [ -n "${CDN_M[$s]}" ] || continue
            REPLY="$s (${CDN_M[$s]})"; return 0      # kim ham ("other" gösterimde çevrilir: mail M_CDN_OTHER, panel im_cdn_other)
        done
    done
    return 1
}
# ── Ağ (/16) sayımı: TEK HESAP (tur uyarısı, Kontrol edilecekler, IP kartı) ─────────────────────────────────────────────
# Sayılan tekiller: kalıcı tekiller (izinli — ban işlemeyen — ve kalıcı tekil penceresinden eski olanlar hariç) ve geçici eşiğin
# saydığı tekiller (temp_elig). Kendi bloğu eşiği aşmış (blok banına giden) tekil ağda sayılmaz: blok ile ele alınır. Her IP bir kez
# (iki listede birden varsa kalıcı). Önce bu sayım dört yerde ayrı yapılıyordu: Kontrol edilecekler'in sayaçtan gelen eski
# satırları eski ve eşiği aşmış tekilleri de sayıyor, süresi dolmuş geçici satırları alıyordu; IP kartı geçicide anlık sayıya ve
# izinlileri de sayan blok sayısına bakıyordu.
declare -A SGL_E=() SGL_U=()
SGL_ORD=()
sgl_elig() {     # → SGL_E[ip] = sebep, SGL_ORD (sıra: kalıcılar, sonra geçiciler): eşiklerin saydığı tekiller — kalıcı tekiller (izinli
    # — ban işlemeyen — ve kalıcı tekil penceresinden eski olanlar hariç) ve geçici eşiğin saydıkları (temp_elig). Her IP bir kez.
    # Kapsama kararı (cov_decide) burada: "önce" (kapsamadan önce banlanmış) ve "ban altında" (kapsama servisini kapatırken sonradan
    # banlanmış) tekil sayılmaz; ban altındakiler SGL_U[ip] = "başlangıç|kapsama anahtarı" (ayrı olay: under_events).
    [ -n "${SGL_OK:-}" ] && return 0; SGL_OK=1
    pa "sg · öncesi"; tpk_load; pa "sg · tpk_load"
    SGL_E=(); SGL_ORD=(); SGL_U=()
    local ip; local -A sn=(); local -a sl=() sx=()
    for ip in "${!SINGLE_NOTE[@]}" "${TEL_IPS[@]}"; do
        [ -n "${sn[$ip]+x}" ] && continue
        [ -n "${INEFF[$ip]+x}" ] && continue        # izinli IP'nin banı işlemiyor
        [ -n "${OLD_SGL[$ip]+x}" ] && continue      # kalıcı tekil penceresinden (RULE_B24_PERM_WIN) eski
        if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then sn[$ip]="${SINGLE_NOTE[$ip]}"; else sn[$ip]="${TEL_NOTE[$ip]}"; fi
        sl+=("$ip")
    done
    # geçici eşiğin aralık banı içinde kaldığı için saymadığı geçici tekiller: sayılmaz, ama ban altında ihlal olabilir
    for ip in "${!TEL_OK[@]}"; do
        [ "${TEL_OK[$ip]}" = 0 ] && [ -z "${sn[$ip]+x}" ] && [ -z "${INEFF[$ip]+x}" ] && [ -z "${DENY_IP[$ip]+x}" ] || continue
        sn[$ip]="${TEL_NOTE[$ip]}"; sx+=("$ip")
    done
    pa "sg · liste"; cov_prep sn "${sl[@]}" "${sx[@]}"; pa "sg · cov_prep"
    for ip in "${sl[@]}"; do
        cov_decide "$ip" "${sn[$ip]}"
        case "$REPLY" in once) continue ;; under) SGL_U[$ip]="$COV_T0|$COV_KEY"; continue ;; esac
        SGL_E[$ip]="${sn[$ip]}"; SGL_ORD+=("$ip")
    done
    for ip in "${sx[@]}"; do cov_decide "$ip" "${sn[$ip]}"; [ "$REPLY" = under ] && SGL_U[$ip]="$COV_T0|$COV_KEY"; done
    pa "sg · cov_decide"; pc "sg tekil" "${#sl[@]}"
    return 0
}
NC_DONE=""
declare -A TURN_B24=()   # bu turda banlanan bloklar (add24, promote, temp24): ağ sayımı onların tekillerini saymaz
# ÜST SEVİYE SAYIMI — TEK HESAP (tur, Kontrol edilecekler, IP kartı). 1.16.3: yol başına (RULE_UP_PT). Her yol kendi tekil listesiyle
# AYNI geçişlerden geçer; diziler yol etiketiyle anahtarlanır (ALL etiketsiz: "151.80.0.0/20", öteki yollar "PERM:151.80.0.0/20").
#   ALL  = eşiklerin saydığı bütün tekiller (kalıcı, dönem içi + şu an geçici): SGL_ORD        PERM = onların kalıcı olanları
#   SAME = onların geçici olanları (şu an geçici banlı; son turdan beri açılıp kapananlar dahil)   PERM + SAME = ALL
#   SLOW = aynı anda olmasa da hücrenin WIN saati içinde geçici banlanmış farklı IP'ler (nc_slow_list; her seviye kendi dönemiyle)
# Seviyeler aşağıdan yukarı: duyurulan aralık (NP_*), ağ /16 sahip başına (NO_*), geniş ağ (NW_*; boyut RULE_WID_BITS). Alt seviyede
# HERHANGİ bir yolla eşiği aşmış birimin tekilleri üst seviyede yeniden sayılmaz (o birim kendi seviyesinde ele alınır; kural 5'in genel
# hâli). Banlı bloklar (kalıcı / geçici /24, bu turda banlananlar) alt birim sayılır, tekilleri sayılmaz: dağılımı gösterirler.
#   NP_N / NP_P / NP_T / NP_IPS / NP_SUB [etiket + aralık]        NP_SUB = farklı blok
#   NO_N / … / NO_U / NO_SUB [etiket + "A.B|ASN"], NO_KEYS[etiket + A.B] = o ağın sahip anahtarları; NO_U = farklı alt birim (duyurulan
#     aralık, yoksa blok) — farklı sahiplerin banları birbirine eklenmez
#   NW_N / NW_IPS / NW_SUB [etiket + geniş ağ]                     NW_SUB = farklı ağ (/16)
#   NC_* [A.B] = /16'nın ham sayımı (yalnız ALL; sahip sorgusu ön hazırlığı)
# BİRİM TÜRÜ — TEK TANIM (1.16.5). Bir birim: b24 blok (/24) · pfx duyurulan aralık (/17 … /23) · n16 ağ (/16) · wid geniş ağ (/8 … /15).
# Olayda "lv" alanı türü taşır; alan yoksa (elle ban, eski kayıt, sayaç satırı) genişlikten bulunur. Metinlerde birimin adı unit_word'den
# gelir: "blok" sözcüğü yalnız blok için yazılır. Önce metinler ve okuyucular bloku sabit varsayıyordu (aralık kalıcıya alınınca "izlenen
# blok", grafikte "blok banı", liste sınırı denetimi yalnız /24 …)
unit_lv() {      # CIDR [LV] → REPLY = b24 | pfx | n16 | wid
    case "${2:-}" in b24|pfx|n16|wid) REPLY="$2"; return 0 ;; esac
    case "${1#*/}" in 24) REPLY=b24 ;; 16) REPLY=n16 ;; 8|9|1[0-5]) REPLY=wid ;; *) REPLY=pfx ;; esac
}
unit_word() {    # LV (b24|pfx|n16|wid; büyük harfle de) → REPLY = birimin adı (günlük ve bildirim dilinde)
    case "${1,,}" in b24) REPLY="$M_LV_BLK" ;; n16) REPLY="$M_LV_NET" ;; wid) REPLY="$M_LV_WID" ;; *) REPLY="$M_LV_PFX" ;; esac
}
watch_key() {    # CIDR → REPLY = izleme (sayaç) anahtarı: blokta "a.b.c", öteki birimlerde CIDR'in kendisi
    if [[ "$1" == *.0/24 ]]; then REPLY="${1%.0/24}"; else REPLY="$1"; fi
}
watch_over() {   # IP → stdout "CIDR tarih": IP'yi içine alan, süresi içinde izlenen ARALIKLAR (blok ayrı: a.b.c anahtarı)
    local k d; ip2int "$1"; local n=$REPLY
    [ -r "$SAYAC_FILE" ] || return 0
    while read -r k d; do
        [[ "$k" == */* && "$d" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue
        cidr_range "$k" 2>/dev/null || continue; (( R_LO <= n && R_HI >= n )) || continue
        [[ "$d" < "$(watch_cut "$k")" ]] || echo "$k $d"
    done < "$SAYAC_FILE"
}
# üst seviyelerde sayılan yollar (her birinin hücreleri: RULE_<SEVİYE>_<YOL>_*). 1.16.51: sıra bloktaki gibi, kapsayan ALL sonda —
# eşitlikte (aynı turda aynı ağırlıkta sonuç) daha özel yol seçilir; önce ALL başta olduğundan eşit eşikte öteki yolların kuralı hiç
# işlemiyordu. Çapraz kural (cfg_cross "all") ALL'ın eşiğinin ötekilerden küçük olmasını engeller
RULE_UP_PT="PERM SAME SLOW ALL"
nc_on() {        # YOL → 0 = o yol bir üst seviyede etkin (ALL her zaman sayılır: IP kartı ve Kontrol edilecekler sayıları)
    [ "$1" = ALL ] && return 0
    local L k; for L in PFX N16 WID; do k="RULE_${L}_$1_ON"; [ "${!k:-0}" != 0 ] && return 0; done; return 1
}
net_count() {
    local IFS=$' \t\n'      # seviye / yol listesi kelimelere bölünür: çağıranın IFS'inden bağımsız
    [ -n "$NC_DONE" ] && return 0; NC_DONE=1
    pa "nc · öncesi"; sgl_elig; pa "nc · sgl_elig"
    declare -gA NC_N=() NC_P=() NC_T=() NC_IPS=() NC_SUB=(); NC_N=(); NC_P=(); NC_T=(); NC_IPS=(); NC_SUB=()
    declare -gA NP_N=() NP_P=() NP_T=() NP_IPS=() NP_SUB=() NO_N=() NO_P=() NO_T=() NO_IPS=() NO_U=() NO_SUB=() NO_KEYS=() NW_N=() NW_IPS=() NW_SUB=()
    NP_N=(); NP_P=(); NP_T=(); NP_IPS=(); NP_SUB=(); NO_N=(); NO_P=(); NO_T=(); NO_IPS=(); NO_U=(); NO_SUB=(); NO_KEYS=(); NW_N=(); NW_IPS=(); NW_SUB=()
    declare -gA NCX=() NCXK=() NCPB=() NCOU=() NCOS=() NCWS=(); NCX=(); NCXK=(); NCPB=(); NCOU=(); NCOS=(); NCWS=(); NCBB=()
    local P T ip b i a1 a2; local -a lst=()
    # banlı bloklar: kalıcı /24, geçici /24, bu turda banlananlar
    for b in $( { for i in "${!DC_TXT[@]}"; do [[ "${DC_TXT[i]}" == */24 ]] && echo "${DC_TXT[i]%.0/24}"; done
                  tb_load; for i in "${TB_RI[@]}"; do [[ "${TB_A[i]}" == */24 ]] && echo "${TB_A[i]%.0/24}"; done
                  for i in "${!TURN_B24[@]}"; do echo "$i"; done; } | awk '!s[$0]++'); do NCBB+=("$b"); done
    # yalnız bildiren bloklar (1.16.52): blokta en ağır tutan yolun sonucu "bildir" ise tekilleri, sonucu da "bildir" olan üst hücrenin
    # sayımına girmez (aralık → ağ ile aynı kural: alt basamak üstün sonucu kadar ağır bir kararla ele aldıysa sayılmaz). Önce yalnız bu turda
    # banlanan bloklar düşülüyordu: aynı IP'ler hem blok hem aralık bildiriminde çıkıyordu. Blokta bildir seçili yol yoksa hiç bakılmaz
    declare -gA NCW24=(); NCW24=()
    for P in $RULE_B24_PT; do a1="RULE_B24_${P}_ON"; a2="RULE_B24_${P}_ACT"; [ "${!a1:-0}" != 0 ] && [ "${!a2:-ban}" = warn ] && { a1=w; break; }; done
    if [ "$a1" = w ]; then
        tpk_load; b24_ta
        for b in $(printf '%s\n' "${!count24[@]}" "${!ipsold24[@]}" "${!temp_count24[@]}" "${!TSL_N[@]}" "${!TA24[@]}" | awk 'NF && !s[$0]++'); do
            [ -n "${TURN_B24[$b]+x}" ] && continue
            lv_pick B24 "$b" && [ "$LV_R" = 1 ] && NCW24[$b]=1
        done
    fi
    # yolun tekil listesi: ALL / PERM / SAME sayılan tekillerden (her seviyede aynı liste); SLOW her seviyenin kendi dönemiyle
    nc_list() {      # YOL [SEVİYE] → lst
        local ip k; lst=()
        case "$1" in
            ALL|PERM)   # kalıcı tekiller hücrenin kendi döneminden (RULE_<SEVİYE>_<YOL>_WIN; tarihsiz satır sayılır); geçici tekiller ALL'da hep
                local wk="RULE_${2:-PFX}_$1_WIN" wc; wc=$(( $(date +%s) - ${!wk:-$RULE_B24_PERM_WIN} * 86400 ))
                for ip in "${SGL_ORD[@]}"; do
                    if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then [ "${SGL_T[$ip]:-0}" -gt 0 ] && [ "${SGL_T[$ip]}" -lt "$wc" ] && continue
                    else [ "$1" = PERM ] && continue; fi
                    lst+=("$ip")
                done ;;
            SAME) for ip in "${SGL_ORD[@]}"; do [ -n "${SINGLE_NOTE[$ip]+x}" ] || lst+=("$ip"); done ;;
            SLOW) k="RULE_$2_SLOW_WIN"; nc_slow_list "${!k}"; lst=("${NSL[@]}") ;;
        esac
    }
    lvl_on() { local k="RULE_$1_$2_ON"; [ "${!k:-0}" != 0 ]; }      # SEVİYE YOL → hücre etkin mi
    # 1. geçiş (her yol): /16'nın ham listesi ve duyurulan aralık basamağı; ardından banlı blokların alt birim sayımı
    for P in $RULE_UP_PT; do
        nc_on "$P" || continue; T=""; [ "$P" = ALL ] || T="$P:"
        if [ "$P" = SLOW ]; then lvl_on PFX SLOW || continue; fi
        nc_list "$P" PFX; nc_p1 "$T" "${lst[@]}"; nc_bb1 "$T"
    done
    pa "nc · 1. geçiş"
    # 2. geçiş (her yol): /16 basamağı, sahip başına; herhangi bir yolla eşiği aşan duyurulan aralığın tekilleri ve banlı blokları sayılmaz
    for P in $RULE_UP_PT; do
        nc_on "$P" || continue; T=""; [ "$P" = ALL ] || T="$P:"
        if [ "$P" = SLOW ]; then lvl_on N16 SLOW || continue; nc_list SLOW N16; nc_fill "$T" "${lst[@]}"
        elif [ "$P" != SAME ]; then a1="RULE_PFX_${P}_WIN"; a2="RULE_N16_${P}_WIN"; [ "${!a1}" = "${!a2}" ] || { nc_list "$P" N16; nc_fill "$T" "${lst[@]}"; }; fi
        nc_p2 "$T"
    done
    pa "nc · 2. geçiş"
    # 3. geçiş: geniş ağ (yalnız hücresi etkin yollar); alt seviyelerde eşiği aşan birimlerin tekilleri sayılmaz
    for P in $RULE_UP_PT; do
        lvl_on WID "$P" || continue; T=""; [ "$P" = ALL ] || T="$P:"
        if [ "$P" = SLOW ]; then nc_list SLOW WID; nc_fill "$T" "${lst[@]}"
        elif [ "$P" != SAME ]; then a1="RULE_N16_${P}_WIN"; a2="RULE_WID_${P}_WIN"; [ "${!a1}" = "${!a2}" ] || { nc_list "$P" WID; nc_fill "$T" "${lst[@]}"; }; fi
        nc_p3 "$T"
    done
    pa "nc · 3. geçiş"
}
nc_slow_list() { # SAAT → NSL = o süre içinde geçici banlanmış, eşiklerin sayabileceği farklı IP'ler (aynı anda olmasalar da). Süzgeçler geçici
    # eşiğinkilerle aynı: tel_ok (kalıcı listede, kalıcı / geçici aralık banının içinde, ban işlemeyen değil), bütün portlara izinli değil,
    # kapsama kararı (cov_decide: kapsamadan önce banlanmış ya da kapalı servise gelmiş tekil sayılmaz). TEL_NOTE / TEL_T eksikse doldurur
    local sw ip ts tr; local -A S=() sn=() mine=(); local -a c=() k=()
    NSL=(); [[ "${1:-0}" =~ ^[0-9]+$ ]] && [ "${1:-0}" -gt 0 ] || return 0
    # aynı süre için bir kez (1.16.53): seviyeler (aralık, ağ, geniş ağ) çoğunlukla aynı dönemle sayar; her çağrı lfd günlüğünü okuyup her
    # IP'yi süzüyordu (canlıda iki seviyede dağınık yol açıkken durum çıktısına ~1,6 sn). Sayım baştan kurulunca (net_reset) silinir
    if [ -n "${NSL_M[$1]+x}" ]; then NSL=(${NSL_M[$1]}); return 0; fi
    pa "· nsl · öncesi"; sw=$(temp_window $(( $(date +%s) - $1 * 3600 ))); tel_cov $(printf '%s\n' "$sw" | cut -d'|' -f1); pa "· nsl · pencere"
    while IFS='|' read -r ip ts _ tr; do
        [ -n "$ip" ] || continue
        if [ -z "${TEL_T[$ip]+x}" ]; then TEL_T[$ip]="${ts:-0}"; mine[$ip]=1
        elif [ -n "${mine[$ip]+x}" ] && [ "${ts:-0}" -gt "${TEL_T[$ip]}" ]; then TEL_T[$ip]="$ts"; fi   # aynı IP'nin birden çok banı: en yenisi
        [ -z "${S[$ip]+x}" ] || continue
        [ -n "${TEL_NOTE[$ip]+x}" ] || TEL_NOTE[$ip]="$tr"
        if [ -n "${TEL_OK[$ip]+x}" ]; then S[$ip]=${TEL_OK[$ip]}; elif tel_ok "$ip"; then S[$ip]=1; else S[$ip]=0; fi
        [ "${S[$ip]}" = 1 ] && [ -z "${INEFF[$ip]+x}" ] && { c+=("$ip"); sn[$ip]="${TEL_NOTE[$ip]}"; }
    done <<< "$sw"
    pa "· nsl · süzme"; [ -n "${AG_PROF:-}" ] && { pc "nsl satır" "$(printf '%s\n' "$sw" | grep -c .)"; pc "nsl aday" "${#c[@]}"; }
    [ "${#c[@]}" -gt 0 ] || return 0
    while read -r ip; do [ -n "$ip" ] && S[$ip]=0; done < <(printf '%s\n' "${c[@]}" | wl_ff_ips); pa "· nsl · izin"
    for ip in "${c[@]}"; do [ "${S[$ip]}" = 1 ] && k+=("$ip"); done
    [ "${#k[@]}" -gt 0 ] || return 0
    cov_prep sn "${k[@]}"
    for ip in "${k[@]}"; do cov_decide "$ip" "${sn[$ip]}"; case "$REPLY" in once|under) continue ;; esac; NSL+=("$ip"); done
    NSL_M[$1]="${NSL[*]}"
}
declare -A NSL_M=()
nc_fill() {      # ETİKET IP… → yolun /16 başına listesini (NCX) baştan kurar: dağınık yolda her seviye kendi dönemiyle sayar
    local T="$1" ip p24 p16; shift
    for p16 in ${NCXK[k$T]}; do unset "NCX[$T$p16]"; done; NCXK[k$T]=""
    for ip in "$@"; do
        p24="${ip%.*}"; p16="${p24%.*}"; [ -n "${TURN_B24[$p24]+x}" ] && continue
        [ -n "${NCX[$T$p16]+x}" ] || NCXK[k$T]+=" $p16"
        NCX[$T$p16]+=" $ip"
    done
}
nc_p1() {        # ETİKET IP… → NCX (yolun /16 başına listesi), NP_* (duyurulan aralık); etiketsiz (ALL) ayrıca NC_*
    local T="$1" ip p24 p16 pf pr ur; shift
    pa "· nc · liste"; pc "nc_p1 IP ${T:-ALL}" $#
    up_res PFX "$T"; ur=$REPLY
    # "aynı anda" yolu: birimin sayısı o birimde AYNI ANDA geçici banlı en çok tekil (peak_set; bloktaki temp_peak ile aynı tanım). Ham
    # liste (NCX) bütün geçici tekilleri taşır: her üst birim kendi tepesini kendi kümesinden hesaplar. Önce üst seviyeler son turdan
    # beri geçici banlı olmuş bütün tekilleri sayıyordu (iki tur arasında art arda açılıp kapanan banlar "aynı anda" sayılıyordu)
    local -A PKG=() PK=()
    if [ "$T" = "SAME:" ]; then
        for ip in "$@"; do p24="${ip%.*}"; [ -n "${TURN_B24[$p24]+x}" ] && continue; [ -n "${NCW24[$p24]+x}" ] && [ "$ur" -le 1 ] && continue
            net_unit "$p24"; [ -n "$NU_PF" ] && PKG[$NU_PF]+=" $ip"; done
        for pf in "${!PKG[@]}"; do peak_set ${PKG[$pf]}; for ip in $REPLY; do PK[$ip]=1; done; done
    fi
    for ip in "$@"; do
        p24="${ip%.*}"; p16="${p24%.*}"
        # blokla ele alınan tekiller sayılmaz: bu turda banlanan blok (IP'yi zaten kapatan aralık banının tekilleri sgl_elig'de düştü:
        # cov_decide). Önce blok eşiğini aşmış her bloğun tekilleri düşülüyordu — ban konmasa da (izin listesi atlaması, servisi kapalı
        # tekiller, csf -d başarısız): o IP'ler ne blok banına ne ağ uyarısına giriyordu
        [ -n "${TURN_B24[$p24]+x}" ] && continue
        [ -n "${NCX[$T$p16]+x}" ] || NCXK[k$T]+=" $p16"
        NCX[$T$p16]+=" $ip"
        if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then pr=P; else pr=T; fi
        if [ -z "$T" ]; then
            NC_N[$p16]=$(( ${NC_N[$p16]:-0} + 1 )); NC_IPS[$p16]+=" $ip"
            if [ "$pr" = P ]; then NC_P[$p16]=$(( ${NC_P[$p16]:-0} + 1 )); else NC_T[$p16]=$(( ${NC_T[$p16]:-0} + 1 )); fi
            [ -n "${NCPB[sb $p24]}" ] || { NCPB[sb $p24]=1; NC_SUB[$p16]=$(( ${NC_SUB[$p16]:-0} + 1 )); }
        fi
        net_unit "$p24"; pf="$NU_PF"
        [ "$T" = "SAME:" ] && [ -z "${PK[$ip]+x}" ] && pf=""
        [ -n "${NCW24[$p24]+x}" ] && [ "$ur" -le 1 ] && pf=""     # yalnız bildiren blok, aralık da yalnız bildirecekse (net_count)
        if [ -n "$pf" ]; then
            NP_N[$T$pf]=$(( ${NP_N[$T$pf]:-0} + 1 )); NP_IPS[$T$pf]+=" $ip"
            if [ "$pr" = P ]; then NP_P[$T$pf]=$(( ${NP_P[$T$pf]:-0} + 1 )); else NP_T[$T$pf]=$(( ${NP_T[$T$pf]:-0} + 1 )); fi
            [ -n "${NCPB[$T$pf $p24]}" ] || { NCPB[$T$pf $p24]=1; NP_SUB[$T$pf]=$(( ${NP_SUB[$T$pf]:-0} + 1 )); }
        fi
    done
}
nc_bb1() {       # ETİKET → banlı bloklar duyurulan aralıkta alt birim sayılır (o aralıkta sayılan tekil varsa)
    local T="$1" b pf
    for b in "${NCBB[@]}"; do
        net_unit "$b"; pf="$NU_PF"
        [ -n "$pf" ] && [ -n "${NP_N[$T$pf]+x}" ] && { [ -n "${NCPB[$T$pf $b]}" ] || { NCPB[$T$pf $b]=1; NP_SUB[$T$pf]=$(( ${NP_SUB[$T$pf]:-0} + 1 )); }; }
    done
}
nc_p2() {        # ETİKET → NO_* (ağ, sahip başına). Önce tek bir dar aralıktaki tekiller başka aralıktaki tek bir blokla birlikte /16
    # uyarısını da doğuruyordu (aynı IP'ler iki bildirimde): eşiği aşan aralığın tekilleri burada sayılmaz
    local T="$1" p16 ip p24 u pf k b ur
    up_res N16 "$T"; ur=$REPLY   # alt basamak (aralık) bu hücrenin sonucu kadar ağır bir kararla ele aldıysa sayılmaz (pfx_anyhit)
    local -A PKG=() PK=()        # "aynı anda" yolu: sahibin ağdaki tekillerinden yalnız tepe anındakiler (nc_p1'deki açıklama)
    if [ "$T" = "SAME:" ]; then
        for p16 in ${NCXK[k$T]}; do for ip in ${NCX[$T$p16]}; do
            p24="${ip%.*}"; net_unit "$p24"; pf="$NU_PF"; [ -n "$pf" ] && pfx_anyhit "$pf" "$ur" && continue; [ -n "${NCW24[$p24]+x}" ] && [ "$ur" -le 1 ] && continue
            PKG[$T$p16|${OWN_A[$p24]}]+=" $ip"
        done; done
        for k in "${!PKG[@]}"; do peak_set ${PKG[$k]}; for ip in $REPLY; do PK[$ip]=1; done; done
    fi
    for p16 in ${NCXK[k$T]}; do
        for ip in ${NCX[$T$p16]}; do
            p24="${ip%.*}"; net_unit "$p24"; u="$REPLY"; pf="$NU_PF"
            [ -n "$pf" ] && pfx_anyhit "$pf" "$ur" && continue; [ -n "${NCW24[$p24]+x}" ] && [ "$ur" -le 1 ] && continue
            [ "$T" = "SAME:" ] && [ -z "${PK[$ip]+x}" ] && continue
            k="$T$p16|${OWN_A[$p24]}"
            [ -n "${NO_N[$k]+x}" ] || NO_KEYS[$T$p16]+=" $k"
            NO_N[$k]=$(( ${NO_N[$k]:-0} + 1 )); NO_IPS[$k]+=" $ip"
            if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then NO_P[$k]=$(( ${NO_P[$k]:-0} + 1 )); else NO_T[$k]=$(( ${NO_T[$k]:-0} + 1 )); fi
            [ -n "${NCOU[$k $u]}" ] || { NCOU[$k $u]=1; NO_U[$k]=$(( ${NO_U[$k]:-0} + 1 )); }
            [ -n "${NCOS[$k $p24]}" ] || { NCOS[$k $p24]=1; NO_SUB[$k]=$(( ${NO_SUB[$k]:-0} + 1 )); }
        done
    done
    for b in "${NCBB[@]}"; do
        p16="${b%.*}"; k="$T$p16|${OWN_A[$b]}"
        [ -n "${NO_N[$k]+x}" ] || continue                 # o sahibin bu /16'da (sayılan) tekili yok: basamak yok
        net_unit "$b"; u="$REPLY"; pf="$NU_PF"
        [ -n "$pf" ] && pfx_anyhit "$pf" "$ur" && continue
        [ -n "${NCOU[$k $u]}" ] || { NCOU[$k $u]=1; NO_U[$k]=$(( ${NO_U[$k]:-0} + 1 )); }
        [ -n "${NCOS[$k $b]}" ] || { NCOS[$k $b]=1; NO_SUB[$k]=$(( ${NO_SUB[$k]:-0} + 1 )); }
    done
}
nc_p3() {        # ETİKET → NW_* (geniş ağ, sahipten bağımsız); alt birim = ağ (/16)
    local IFS=$' \t\n'      # seviye / yol listesi kelimelere bölünür: çağıranın IFS'inden bağımsız
    local T="$1" p16 ip p24 pf w P T2 ur
    up_res WID "$T"; ur=$REPLY   # alt basamaklar (aralık, ağ) bu hücrenin sonucu kadar ağır bir kararla ele aldıysa sayılmaz
    local -A PKG=() PK=()        # "aynı anda" yolu: geniş ağın tekillerinden yalnız tepe anındakiler (nc_p1'deki açıklama)
    if [ "$T" = "SAME:" ]; then
        for p16 in ${NCXK[k$T]}; do for ip in ${NCX[$T$p16]}; do
            p24="${ip%.*}"; net_unit "$p24"; pf="$NU_PF"; [ -n "$pf" ] && pfx_anyhit "$pf" "$ur" && continue; [ -n "${NCW24[$p24]+x}" ] && [ "$ur" -le 1 ] && continue
            for P in $RULE_UP_PT; do T2=""; [ "$P" = ALL ] || T2="$P:"; net_hit_k "$T2$p16|${OWN_A[$p24]}" "$P" && { cell_res N16 "$P"; [ "$REPLY" -ge "$ur" ]; } && continue 2; done
            wid_unit "$ip"; PKG[$REPLY]+=" $ip"
        done; done
        for w in "${!PKG[@]}"; do peak_set ${PKG[$w]}; for ip in $REPLY; do PK[$ip]=1; done; done
    fi
    for p16 in ${NCXK[k$T]}; do
        for ip in ${NCX[$T$p16]}; do
            p24="${ip%.*}"; net_unit "$p24"; pf="$NU_PF"
            [ -n "$pf" ] && pfx_anyhit "$pf" "$ur" && continue; [ -n "${NCW24[$p24]+x}" ] && [ "$ur" -le 1 ] && continue
            for P in $RULE_UP_PT; do T2=""; [ "$P" = ALL ] || T2="$P:"; net_hit_k "$T2$p16|${OWN_A[$p24]}" "$P" && { cell_res N16 "$P"; [ "$REPLY" -ge "$ur" ]; } && continue 2; done
            [ "$T" = "SAME:" ] && [ -z "${PK[$ip]+x}" ] && continue
            wid_unit "$ip"; w="$REPLY"
            NW_N[$T$w]=$(( ${NW_N[$T$w]:-0} + 1 )); NW_IPS[$T$w]+=" $ip"
            [ -n "${NCWS[$T$w $p16]}" ] || { NCWS[$T$w $p16]=1; NW_SUB[$T$w]=$(( ${NW_SUB[$T$w]:-0} + 1 )); }
        done
    done
}
net_unit() {     # A.B.C → REPLY = alt birim (duyurulan aralık, en geniş RULE_PFX_WIDEST … /23, ya da blok A.B.C.0/24), NU_PF = duyurulan aralık ya da ""
    local pf="${OWN_P[$1]}"
    if [[ "$pf" =~ ^([0-9]+\.[0-9]+)\.[0-9]+\.[0-9]+/([0-9]+)$ ]] && [ "${BASH_REMATCH[1]}" = "${1%.*}" ] &&
       [ "${BASH_REMATCH[2]}" -ge "${RULE_PFX_WIDEST:-17}" ] && [ "${BASH_REMATCH[2]}" -le 23 ]; then NU_PF="$pf"; REPLY="$pf"
    else NU_PF=""; REPLY="$1.0/24"; fi
}
wid_unit() {     # IP → REPLY = içinde olduğu geniş ağ (RULE_WID_BITS, ağ adresiyle: "45.128.0.0/12")
    local n b="${RULE_WID_BITS:-12}"; ip2int "$1"; n=$(( REPLY & ( (0xFFFFFFFF << (32 - b)) & 0xFFFFFFFF ) ))
    REPLY="$(( n >> 24 & 255 )).$(( n >> 16 & 255 )).$(( n >> 8 & 255 )).$(( n & 255 ))/$b"
}
# Eşik kararları (net_count'tan sonra). Hücre = RULE_<SEVİYE>_<YOL>_ON / _N / _SUB. YOL verilmezse ALL
pfx_hit() {      # DUYURULAN_ARALIK [YOL] → 0 = o yolla eşiği aşıyor
    local P="${2:-ALL}" T="" a b c; [ "$P" = ALL ] || T="$P:"; a="RULE_PFX_${P}_ON"; b="RULE_PFX_${P}_N"; c="RULE_PFX_${P}_SUB"
    [ "${!a:-0}" != 0 ] && [ "${NP_N[$T$1]:-0}" -ge "${!b}" ] && [ "${NP_SUB[$T$1]:-0}" -ge "${!c}" ]
}
pfx_anyhit() {   # DUYURULAN_ARALIK [EN_AZ_SONUÇ] → 0 = herhangi bir yolla eşiği aşıyor (sonucu en az o kadar ağır olan yolla: 1 bildir,
    # 2 geçici ban, 3 kalıcı ban — cell_res). Üst seviyenin sayımı bunu "alt basamak ele aldı" diye kullanır: alt basamak yalnız bildirirken
    # üst basamak banlayacaksa IP'ler üstte sayılmaya devam eder (1.16.51; önce yalnız bildiren aralık ağın otomatik banını yutuyordu)
    local IFS=$' \t\n'      # seviye / yol listesi kelimelere bölünür: çağıranın IFS'inden bağımsız
    local P; for P in $RULE_UP_PT; do pfx_hit "$1" "$P" || continue; cell_res PFX "$P"; [ "$REPLY" -ge "${2:-1}" ] && return 0; done; return 1
}
up_res() {       # SEVİYE ETİKET(""|"PERM:"…) → REPLY = o hücrenin eşik aşılınca sonucu (cell_res); üst seviyenin sayımında alt basamakla karşılaştırılır
    local P="${2%:}"; [ -n "$P" ] || P=ALL; cell_res "$1" "$P"
}
net_hit_k() {    # SAHİP_ANAHTARI (etiketli "A.B|ASN") YOL → 0 = o sahibin tekilleri o yolla ağ eşiğini aşıyor
    local a="RULE_N16_$2_ON" b="RULE_N16_$2_N" c="RULE_N16_$2_SUB"
    [ "${!a:-0}" != 0 ] && [ "${NO_N[$1]:-0}" -ge "${!b}" ] && [ "${NO_U[$1]:-0}" -ge "${!c}" ]
}
net_hit16() {    # A.B [YOL] → 0 = şüpheli ağ: aynı sahibin eşik kadar tekili, yeterli alt birimden. NH_K = tutan sahip anahtarı (en çok
    # tekili olan); tutmuyorsa NH_K en çok tekili olan sahip (IP kartı sayacı için)
    local P="${2:-ALL}" T="" k best="" bn=-1 hit=""; [ "$P" = ALL ] || T="$P:"
    for k in ${NO_KEYS[$T$1]}; do
        if net_hit_k "$k" "$P"; then { [ -z "$hit" ] || [ "${NO_N[$k]}" -gt "${NO_N[$hit]}" ]; } && hit="$k"; fi
        [ "${NO_N[$k]}" -gt "$bn" ] && { bn="${NO_N[$k]}"; best="$k"; }
    done
    NH_K="${hit:-$best}"; [ -n "$hit" ]
}
wid_on() {       # → 0 = geniş ağ seviyesinde etkin yol var
    local P k IFS=$' \t\n'       # çağıran IFS'i değiştirmiş olabilir (durum çıktısı): yol listesi bölünmeden tek ad oluyordu
    for P in $RULE_UP_PT; do k="RULE_WID_${P}_ON"; [ "${!k:-0}" != 0 ] && return 0; done; return 1
}
wid_hit() {      # GENİŞ_AĞ [YOL] → 0 = o yolla eşiği aşıyor
    local P="${2:-ALL}" T="" a b c; [ "$P" = ALL ] || T="$P:"; a="RULE_WID_${P}_ON"; b="RULE_WID_${P}_N"; c="RULE_WID_${P}_SUB"
    [ "${!a:-0}" != 0 ] && [ "${NW_N[$T$1]:-0}" -ge "${!b}" ] && [ "${NW_SUB[$T$1]:-0}" -ge "${!c}" ]
}
# Bir birimin kararı — TEK YER (tur ve Kontrol edilecekler): eşiği aşan yollar içinden sonucu en ağır olan seçilir (kalıcı ban > geçici
# ban > bildir; eşitse RULE_UP_PT sırası). lv_pick SEVİYE(PFX|N16|WID) BİRİM(aralık | A.B | geniş ağ) → 0 = bir yol tutuyor:
# LV_P = yol, LV_R = 1 bildir / 2 geçici ban / 3 kalıcı ban, LV_IPS = o yolun saydığı IP'ler, LV_U = o yolun saydığı farklı alt birim
# (kartın lv_pp u'su ile aynı dizi; blokta boş)
lv_pick() {
    local IFS=$' \t\n'      # seviye / yol listesi kelimelere bölünür: çağıranın IFS'inden bağımsız
    local L="$1" u="$2" P T r a b ips su pts="$RULE_UP_PT"; LV_P=""; LV_R=0; LV_IPS=""; LV_U=""
    [ "$L" = B24 ] && pts="$RULE_B24_PT"
    for P in $pts; do
        T=""; [ "$P" = ALL ] || T="$P:"
        case "$L" in
            B24) b24_hit "$u" "$P" || continue; ips="$BH_IPS"; su="" ;;
            PFX) pfx_hit "$u" "$P" || continue; ips="${NP_IPS[$T$u]}"; su="${NP_SUB[$T$u]:-0}" ;;
            N16) net_hit16 "$u" "$P" || continue; ips="${NO_IPS[$NH_K]}"; su="${NO_U[$NH_K]:-0}" ;;
            WID) wid_hit "$u" "$P" || continue; ips="${NW_IPS[$T$u]}"; su="${NW_SUB[$T$u]:-0}" ;;
        esac
        cell_res "$L" "$P"; r=$REPLY
        [ "$r" -gt "$LV_R" ] && { LV_R=$r; LV_P="$P"; LV_IPS="$ips"; LV_U="$su"; }
        [ "$LV_R" -ge 3 ] && break       # kalıcı bandan ağır sonuç yok: kalan yollar sonucu değiştirmez
    done
    [ -n "$LV_P" ]
}
# SAYIM SÖZÜ — TEK YER (otomatik ban ve bildirim; günlük, bildirim, csf yorumu): yolun ne saydığı, üst seviyelerde kuralın saydığı farklı
# alt birim sayısıyla (blok / alt birim / ağ). cnt_text SEVİYE YOL N KALICI GEÇİCİ ALT_BİRİM → REPLY; CNT_KV = olayın ek alanı (dağınık
# yolda "slow" = dönem, üst seviyede "u" = alt birim sayısı). Önce bildirim her yolda "N IP (x kalıcı, y geçici), z farklı bloktan" diyordu:
# dağınık yolun dönemi yoktu, z kuralın saydığı alt birim değil IP'lerin /24 sayısıydı
cnt_text() {
    local wk; CNT_KV=(); CNT_U=()
    case "$2" in
        PERM) REPLY=$(m "$M_CNT_PERM" "$3") ;;
        SAME) REPLY=$(m "$M_CNT_SAME" "$3") ;;
        SLOW) wk="RULE_$1_SLOW_WIN"; REPLY=$(m "$M_CNT_SLOW" "$3" "$(dur_text $(( ${!wk:-0} * 3600 )))"); CNT_KV+=("slow=${!wk}") ;;
        *)    REPLY=$(m "$M_CNT_ALL" "$3" "$4" "$5") ;;
    esac
    local L="$1"
    if [ "$L" != B24 ] && [ -n "${6:-}" ]; then wk="M_CNT_SUB_$L"; REPLY+=$(m "${!wk}" "$6"); CNT_U=("u=$6"); fi
}
# Hücrenin sonucu — TEK YER: cell_res SEVİYE YOL → REPLY = 1 bildir / 2 geçici ban / 3 kalıcı ban; CELL_BAN = temp | perm (ban türü).
# Blokta (B24) ACT / BAN ayarı olmayan hücrenin sonucu yolundan gelir: kalıcı tekil yolu kalıcı, geçici yollar geçici ban
cell_res() {
    local ak="RULE_$1_$2_ACT" bk="RULE_$1_$2_BAN" a b
    a="${!ak:-}"; b="${!bk:-}"
    if [ "$1" = B24 ]; then [ -n "$a" ] || a=ban; [ -n "$b" ] || { b=temp; [ "$2" = PERM ] && b=perm; }; fi
    CELL_BAN="${b:-temp}"; REPLY=1; [ "$a" = ban ] && { REPLY=2; [ "$b" = perm ] && REPLY=3; }
}
# BLOK (/24) SAYIMI — yol başına sayı ve IP'ler, turun okuduğu tek hesaplardan: kalıcı tekiller (count24 / ips24: parse_deny; dönem
# içi, ban işlemeyen hariç), aynı anda geçici banlı en çok tekil (temp_count24 / temp_ips24: temp_elig → temp_peak), dağınık geçici
# banlar (TSL_N / TSL_I: temp_elig). Eşik iki kez aranır: sayıda ve açık bir servise gelmiş olanlarda (open_count → cov_decide: kapsamadan
# önce banlanmış ya da servisi zaten kapalı tekil sayılmaz). Zaten kalıcı banlı blok hiç tutmaz.
# b24_hit ÖNEK(a.b.c) YOL → 0 = hücre etkin ve eşik aşılıyor; BH_N = sayı, BH_IPS = IP'ler
# KARTIN SEVİYE SATIRI — TEK KAYNAK (IP kartının her seviye satırı ve aralık kartı): lv_pp SEVİYE BİRİM [SAHİP_ANAHTARI] → REPLY =
# "[{p,n,t,r[,u,su][,h][,hit]}…]": birimin ETKİN yolları — p yol, n sayı, t eşik, r eşik aşılınca sonuç (1 bildir / 2 geçici / 3 kalıcı
# ban; cell_res), u / su farklı alt birim sayısı ve eşiği (yalnız üst seviyeler), h dağınık yolun dönemi (saat), hit eşik şu an aşılıyor
# (turun kararıyla aynı işlevler: b24_hit, pfx_hit, net_hit_k, wid_hit). BİRİM: blokta a.b.c, aralıkta CIDR, ağda A.B (SAHİP_ANAHTARI
# "A.B|ASN" verilmezse en çok tekili olan sahip: net_hit16), geniş ağda CIDR. Üst seviyelerden önce net_count çağrılmış olmalı.
# Önce blok kendi listesini (b24_card), üst seviyeler tek yolun özetini (lv_card) veriyordu: kart iki ayrı çiziciyle yazıyordu
lv_pp() {
    local IFS=$' \t\n' L="$1" u="$2" ok="${3:-}" P T k n t b su x o="" pts="$RULE_UP_PT" na=0 ip
    if [ "$L" = B24 ]; then
        pts="$RULE_B24_PT"; tpk_load
        for ip in "${TEL_IPS[@]}"; do [ "${ip%.*}" = "$u" ] && [ -z "${SINGLE_NOTE[$ip]+x}" ] && na=$((na + 1)); done
    fi
    for P in $pts; do
        k="RULE_${L}_${P}_ON"; [ "${!k:-0}" != 0 ] || continue; x=""; T=""; [ "$P" = ALL ] || T="$P:"
        case "$L" in
            B24) case "$P" in
                     PERM) n=${count24[$u]:-0}; t=$RULE_B24_PERM_N ;;
                     SAME) n=${TPK_N[$u]:-0}; t=$RULE_B24_SAME_N ;;
                     SLOW) n=${TSL_N[$u]:-0}; slow_thr; t=$REPLY ;;
                     *)    b24_all_perm "$u"; local -a bpa=($REPLY); n=$(( ${#bpa[@]} + na )); t=$RULE_B24_ALL_N ;;
                 esac
                 [ "$P" = SLOW ] && x+=",\"h\":$RULE_B24_SLOW_WIN"
                 b24_hit "$u" "$P" && x+=",\"hit\":1" ;;
            *)   case "$L" in
                     PFX) n=${NP_N[$T$u]:-0}; b=${NP_SUB[$T$u]:-0}; pfx_hit "$u" "$P" && x=",\"hit\":1" ;;
                     N16) k="$T$ok"; [ -n "$ok" ] || { net_hit16 "$u" "$P"; k="$NH_K"; }
                          n=0; b=0; [ -n "$k" ] && { n=${NO_N[$k]:-0}; b=${NO_U[$k]:-0}; net_hit_k "$k" "$P" && x=",\"hit\":1"; }
                          # ağda sayım sağlayıcı başına: hangi sağlayıcının sayıldığı (anahtar "A.B|ASN"; kart "bu sağlayıcıdan" diyordu, adını demiyordu)
                          [ -n "$k" ] && [ "$n" -gt 0 ] && [[ "${k##*|}" =~ ^[0-9]+$ ]] && x+=",\"ow\":\"${k##*|}\"" ;;
                     WID) n=${NW_N[$T$u]:-0}; b=${NW_SUB[$T$u]:-0}; wid_hit "$u" "$P" && x=",\"hit\":1" ;;
                 esac
                 k="RULE_${L}_${P}_N"; t=${!k}; k="RULE_${L}_${P}_SUB"; su=${!k}
                 [ "$P" = SLOW ] && { k="RULE_${L}_SLOW_WIN"; x=",\"h\":${!k}$x"; }
                 x=",\"u\":$b,\"su\":$su$x" ;;
        esac
        cell_res "$L" "$P"; o+="${o:+,}{\"p\":\"${P,,}\",\"n\":$n,\"t\":$t,\"r\":$REPLY$x}"
    done
    REPLY="[$o]"
}
RULE_B24_PT="PERM SAME SLOW ALL"    # blokta sayılan yollar; eşit ağırlıkta sonuçta bu sıra (aynı anda, dağınıktan önce)
b24_hit() {
    local k="RULE_B24_$2_ON" thr IFS=$' \t\n'; BH_N=0; BH_IPS=""
    [ "${!k:-0}" != 0 ] || return 1
    pa "lu · b24 öncesi"; tpk_load; b24_ta; pa "lu · b24 tpk"        # geçici eşiğin sayımı (turda zaten yapılmış; durum kipinde ilk çağrıda) ve blok başına geçici tekiller
    case "$2" in
        PERM) BH_N=${count24[$1]:-0}; BH_IPS="${ips24[$1]}"; thr="$RULE_B24_PERM_N" ;;
        SAME) BH_N=${TPK_N[$1]:-0}; BH_IPS="${TPK_I[$1]:-}"; thr="$RULE_B24_SAME_N" ;;
        SLOW) BH_N=${TSL_N[$1]:-0}; BH_IPS="${TSL_I[$1]}"; slow_thr; thr="$REPLY" ;;
        # türü fark etmeden: kalıcı tekiller (dönem içi) + geçici eşiğin saydığı geçici tekiller (TA24: şu an ve son turdan beri), her IP bir kez
        ALL)  b24_all_perm "$1"; BH_P="$REPLY"; BH_IPS="$BH_P${TA24[$1]:-}"; set -- "$1" "$2" $BH_IPS; BH_N=$(( $# - 2 )); thr="$RULE_B24_ALL_N" ;;
        *) return 1 ;;
    esac
    pa "lu · b24 sayı"; [ "$BH_N" -ge "$thr" ] || return 1
    ip2int "$1.0"; perm_covers "$REPLY" $((REPLY + 255)) && return 1
    case "$2" in
        PERM) open_count SINGLE_NOTE $BH_IPS ;;
        ALL)  open_count SINGLE_NOTE $BH_P; k=$REPLY; open_count TEL_NOTE ${TA24[$1]:-}; REPLY=$(( k + REPLY )) ;;
        *)    open_count TEL_NOTE $BH_IPS ;;
    esac
    [ "$REPLY" -ge "$thr" ] && return 0
    [ "${RUN_MODE:-0}" = 1 ] && logr "$(m "$M_C24_CLOSED" "$1" "$BH_N" "$REPLY")"; return 1
}
b24_all_perm() { # BLOK → REPLY = ALL yolunun saydığı kalıcı tekiller: RULE_B24_ALL_WIN içinde (tarihsiz sayılır), ban işlemeyen izinliler hariç
    local x c=$(( $(date +%s) - RULE_B24_ALL_WIN * 86400 )) o=""
    for x in ${ips24[$1]} ${ipsold24[$1]:-}; do
        [ -n "${INEFF[$x]+x}" ] && continue
        [ "${SGL_T[$x]:-0}" -gt 0 ] && [ "${SGL_T[$x]}" -lt "$c" ] && continue
        o+=" $x"
    done
    REPLY="$o"
}
declare -A TA24=(); B24TA_OK=""
b24_ta() {       # → TA24[önek] = blokta geçici eşiğin saydığı geçici tekiller ("türü fark etmeden" yolu); temp_elig'den sonra, bir kez
    [ -n "$B24TA_OK" ] && return 0; B24TA_OK=1; TA24=()
    local ip; for ip in "${TEL_IPS[@]}"; do [ -n "${SINGLE_NOTE[$ip]+x}" ] || TA24[${ip%.*}]+=" $ip"; done
}
lv_pick_cidr() { # CIDR → seviyesini genişliğinden bulur (/24 blok; /16 ağ; arası duyurulan aralık; daha geniş geniş ağ) ve lv_pick çağırır; LV_L = seviye
    local b="${1#*/}"
    if [ "$b" = 24 ]; then LV_L=B24; lv_pick B24 "${1%.0/24}"
    elif [ "$b" = 16 ]; then LV_L=N16; lv_pick N16 "${1%.0.0/16}"; elif [ "$b" -gt 16 ]; then LV_L=PFX; lv_pick PFX "$1"; else LV_L=WID; lv_pick WID "$1"; fi
}
net_reset() { NC_DONE=""; NSL_M=(); }
# SAHİP ÖN SORGUSU (tur, net_count'tan sonra): eşiğe yaklaşan ağlarda sahibi / duyurulan aralığı bilinmeyen blokların sahibi sorulur —
# sayım sahip ve aralık başına; sorulmazsa yeni blok ilk turda aralığı bilinmeden sayılıyordu. Aday her etkin üst seviye hücresinin
# yolundan: yolun /16 başına tekil listesi (NCX; dağınık yolda etkin hücrelerin en uzun dönemiyle) o yolun etkin hücrelerinin en küçük
# eşiğine ulaşıyorsa. Önce yalnız türü fark etmeden yolunun sayımı ve aralık / ağ eşikleri bakılıyordu (o yol kapalıysa hiç soru
# sorulmuyordu, geniş ağ ve geçici yollar hesaba girmiyordu). → 0 = en az bir sahip soruldu (sayım yenilenmeli)
own_pre() {
    local IFS=$' \t\n' P T L k mn ww ip p16 asked=1; local -A G=() Q=()     # Q: bu çağrıda sorulan bloklar (cevapsız blok her yolda yeniden sorulmasın)
    for P in $RULE_UP_PT; do
        mn=""; ww=0
        for L in PFX N16 WID; do
            k="RULE_${L}_${P}_ON"; [ "${!k:-0}" != 0 ] || continue
            k="RULE_${L}_${P}_N"; { [ -z "$mn" ] || [ "${!k}" -lt "$mn" ]; } && mn=${!k}
            [ "$P" = SLOW ] && { k="RULE_${L}_SLOW_WIN"; [ "${!k}" -gt "$ww" ] && ww=${!k}; }
        done
        [ -n "$mn" ] || continue
        G=()
        if [ "$P" = SLOW ]; then nc_slow_list "$ww"; for ip in "${NSL[@]}"; do G[${ip%.*.*}]+=" $ip"; done
        else T=""; [ "$P" = ALL ] || T="$P:"; for p16 in ${NCXK[k$T]}; do G[$p16]="${NCX[$T$p16]}"; done; fi
        for p16 in "${!G[@]}"; do
            set -- ${G[$p16]}; [ "$#" -ge "$mn" ] || continue
            for ip; do [ -n "${OWN_L[${ip%.*}]+x}" ] || [ -n "${Q[${ip%.*}]+x}" ] || { Q[${ip%.*}]=1; owner_lookup "$ip"; asked=0; }; done
        done
    done
    return $asked
}

# ── Geçici liste: TEK OKUYUCU ────────────────────────────────────────────────
# csf.tempban (zaman|adres|portlar|yön|süre|yorum). "Şu an geçici banlı" = satır dosyada: lfd 16.34 ipunblock() (lfd.pl) her
# LF_PARSE turunda (şimdi − zaman) >= süre olan satırı iptables kuralıyla BİRLİKTE siler; satır duruyorsa kural da duruyor
# (ölçüldü 2026-11-10). csf -t de dosyanın tamamını basar (süresi dolana "<1"). DENY_TEMP_IP_LIMIT lfd'de satır sayısıyla
# karşılaştırılır (port başına değil). Bütün okuyanlar (tur, durum, IP kartı, aralık kartı, Etkisini ölç, ban geçmişi) bunu
# kullanır; önce ~20 ayrı okuyucu ve 6 ayrı "canlı" tanımı vardı (süresi dolmuş satırı biri sayıyor öbürü saymıyordu).
TB_LD=""
tb_load() {      # → TB_T başlangıç, TB_E bitiş, TB_A adres, TB_P portlar, TB_D yön, TB_C yorum (dosya sırasıyla, boş satırlar yok);
    # TB_IP[ip] = tek IP'nin ilk satırının indisi; TB_RI = aralık satırlarının indisleri; TB_NL = dosyanın satır sayısı (lfd'nin sınırı)
    [ -n "$TB_LD" ] && return 0; TB_LD=1; TB_GEN=$(( ${TB_GEN:-0} + 1 ))   # TB_GEN: her yeniden okumada artar (cov_rng önbelleği)
    TB_T=(); TB_E=(); TB_A=(); TB_P=(); TB_D=(); TB_C=(); TB_RI=(); TB_NL=0; declare -gA TB_IP=(); TB_IP=()
    [ -r "$CSF_VAR/csf.tempban" ] || return 0
    local t a p d s c i=0 tf="$CSF_VAR/csf.tempban" tc=""
    # CSF'in kilidiyle alınmış kopyadan (1.16.52; deny_rd ile aynı sebep): lfd'nin ipunblock'ı dosyayı kilit altında boşaltıp yeniden yazar —
    # tur o anda okursa geçici banlar bitmiş görünür (ban geçmişinde erken kapanır, sayım düşer)
    # salt okur kipte CSF_VAR zaten kilitle alınmış kopya (csf_snapshot): kopyanın kopyası alınmaz (1.18.6)
    if [ "${SNAP_ON:-0}" != 1 ] && command -v flock >/dev/null 2>&1 && tc=$(mktemp 2>/dev/null); then snap_copy "$tf" "$tc"; tf="$tc"; fi
    while IFS='|' read -r t a p d s c || [ -n "$t$a" ]; do
        TB_NL=$((TB_NL + 1))
        # yalnız IPv4 (tek adres ya da aralık): lfd IPV6=1 iken IPv6 adresini de geçici banlar; satır ip2int'e girince bash
        # aritmetiği düşüyor, durum çıktısı hiç çıkmıyor ve tur geçici blok bölümünü sessizce 0 sayıyordu (WSL CSF 16.33, 2026-11-29).
        # Satır yine TB_NL'e sayılır: DENY_TEMP_IP_LIMIT dosyanın bütün satırlarıyla karşılaştırılır
        [[ "$a" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || continue
        [[ "$t" =~ ^[0-9]+$ ]] || t=0; [[ "$s" =~ ^[0-9]+$ ]] || s=0
        TB_T+=("$t"); TB_E+=("$(( t + s ))"); TB_A+=("$a"); TB_P+=("$p"); TB_D+=("$d"); TB_C+=("$c")
        if [[ "$a" == */* ]]; then TB_RI+=("$i"); elif [ -z "${TB_IP[$a]+x}" ]; then TB_IP[$a]=$i; fi
        i=$((i + 1))
    done < "$tf"
    [ -n "$tc" ] && rm -f "$tc"
    return 0
}
tb_reset() { TB_LD=""; }   # geçici listeye yazan eylemden (csf -td / -tr) sonra
tb_lines() {     # → stdout "adres|başlangıç|bitiş|portlar|yön|yorum" (awk ile okuyanlar için; satır sırası dosyanınki; yorumdaki
    # "|" boşluk olur: alan sayısı sabit)
    tb_load; local i
    for i in "${!TB_A[@]}"; do printf '%s|%s|%s|%s|%s|%s\n' "${TB_A[i]}" "${TB_T[i]}" "${TB_E[i]}" "${TB_P[i]}" "${TB_D[i]}" "${TB_C[i]//|/ }"; done
}
tb_cover() {     # N(int) → REPLY = N'yi içine alan ilk satırın indisi (dosya sırasıyla; tek IP ya da aralık); yoksa 1 döner
    tb_load; local i
    REPLY=""
    for i in "${!TB_A[@]}"; do
        cidr_range "${TB_A[i]}" 2>/dev/null || continue
        (( R_LO <= $1 && R_HI >= $1 )) && { REPLY=$i; return 0; }
    done
    return 1
}
tb_present() {   # ADRES → 0 = dosyada şimdi (önbelleksiz; bir eylemin gerçekten tutup tutmadığını denetlemek için)
    [ -r "$CSF_VAR/csf.tempban" ] || return 1
    csf_cat "$CSF_VAR/csf.tempban" | awk -F'|' -v a="$1" '$2 == a { f = 1 } END { exit !f }'     # kilitle (csf_cat): erken çıkmaz, boru kırılmaz
}

# ── Temp group bans: csf.tempban içinde bizim eklediğimiz /24'ler ────────────
declare -A TG_TTL TG_NOTE TG_T TG_K
read_temp_groups() {
    local i ip note now p re_m='csf_autogroup: (elle geçici|manual temporary) /'
    now=$(date +%s)
    tb_load
    for i in "${TB_RI[@]}"; do
        ip="${TB_A[i]}"; note="${TB_C[i]}"
        # elle süreli aralık banı (panel, her genişlik): kind "manual" + kalan süre
        if [[ "$note" =~ $re_m ]]; then
            TG_TTL[$ip]=$(( TB_E[i] - now )); TG_NOTE[$ip]="$note"; TG_T[$ip]=${TB_T[i]}; TG_K[$ip]=manual
            continue
        fi
        # eklentinin otomatik geçici banı: yorumundan tanınır, her genişlikte (1.16.1: otomatik aralık / ağ banı da; önce yalnız /24)
        if [[ "$note" == *Auto-grouped* ]]; then TG_TTL[$ip]=$(( TB_E[i] - now )); TG_NOTE[$ip]="$note"; TG_T[$ip]=${TB_T[i]}; continue; fi
        [[ "$ip" == */24 ]] || continue
        # yorumsuz /24: sayaç kaydından (v1.2 öncesi sürümlerin eklediği) tanınır
        p="${ip%.0/24}"
        if grep -qE "^${p//./\\.} " "$SAYAC_FILE" 2>/dev/null; then
            TG_TTL[$ip]=$(( TB_E[i] - now )); TG_NOTE[$ip]="$note"; TG_T[$ip]=${TB_T[i]}
        fi
    done
    # eklentinin süreli tek IP banı (IP'yi banla, süreli): o da eklentinin kendi banı — listede, kalan süresiyle (kind manual)
    local re_s='csf_autogroup: (elle geçici tekil ban|manual temporary single ban)'
    for i in "${!TB_A[@]}"; do
        ip="${TB_A[i]}"; [[ "$ip" == */* ]] && continue
        [[ "${TB_C[i]}" =~ $re_s ]] && [ -z "${TG_TTL[$ip]+x}" ] || continue
        TG_TTL[$ip]=$(( TB_E[i] - now )); TG_NOTE[$ip]="${TB_C[i]}"; TG_T[$ip]=${TB_T[i]}; TG_K[$ip]=manual
    done
}

# Olay kaydından önceki işler: günlükteki (ve arşivlerindeki) iş satırları bir kez olaya çevrilir ve
# saklanır (LOGHIST_FILE). Yalnız ilk olaydan önceki satırlar alınır; sonrası zaten olay kaydında.
# TR ve EN kalıplarının ikisi de tanınır (dil sonradan değişmiş olabilir). mktime için gawk gerekir.
loghist_build() {
    local first=0 f aw
    [ "$DRY" = 1 ] && return 0
    aw=$(command -v gawk 2>/dev/null)
    if [ -z "$aw" ] || [ ! -r "$LOG_FILE" ]; then : > "$LOGHIST_FILE" 2>/dev/null; return 0; fi
    [ -r "$EVENTS_FILE" ] && [[ "$(awk 'NR == 1' "$EVENTS_FILE")" =~ ^\{\"t\":([0-9]+), ]] && first="${BASH_REMATCH[1]}"
    # sınır, ilk olayı yazan turun BAŞLANGICI: tur günlük satırlarını olaylarından birkaç saniye önce yazar,
    # sınır olayın saati olursa o turun işleri hem olay kaydından hem günlükten gelip iki kez görünürdü
    if [ "$first" -gt 0 ] && [ -r "$EVENTS_FILE" ]; then
        local rl rt rd
        rl=$(grep -m1 '"type":"run"' "$EVENTS_FILE")
        [[ "$rl" =~ \"t\":([0-9]+) ]] && rt="${BASH_REMATCH[1]}"
        [[ "$rl" =~ \"dur\":([0-9]+) ]] && rd="${BASH_REMATCH[1]}"
        [ -n "$rt" ] && [ -n "$rd" ] && [ $(( rt - rd - 2 )) -lt "$first" ] && first=$(( rt - rd - 2 ))
    fi
    [ "$first" -gt 0 ] || first=$(( $(date +%s) + 1 ))
    { for f in $(ls -1r "$LOG_FILE".[0-9]*.gz 2>/dev/null); do zcat "$f" 2>/dev/null; done
      for f in "$LOG_FILE.1" "$LOG_FILE"; do [ -r "$f" ] && cat "$f"; done; } |
    grep -aE '^\[[0-9-]{10} [0-9:]{8}\] (OK |UYARI |WARNING |BLOK BANI: |BLOCK BAN: |GEÇİCİ BLOK BANI: |TEMP BLOCK BAN: |KALICIYA ALINDI: |MADE PERMANENT: |ŞÜPHELİ AĞ: |SUSPICIOUS RANGE: |Temizlendi: |Cleaned: |ATLANDI [0-9]|SKIPPED [0-9]|Silindi tekil: |Removed single: )' |
    "$aw" -v first="$first" '
        function js(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return "\"" s "\"" }
        function flush() { if (cur != "") { print cur (ips != "" ? ",\"ips\":[" ips "],\"total\":" nt : "") "}"; cur = ""; ips = ""; ni = 0; nt = 0 } }
        {
            ts = substr($0, 2, 19); msg = substr($0, 23)
            t = mktime(substr(ts, 1, 4) " " substr(ts, 6, 2) " " substr(ts, 9, 2) " " substr(ts, 12, 2) " " substr(ts, 15, 2) " " substr(ts, 18, 2))
            if (t <= 0 || t >= first) next
            if (msg ~ /^(Silindi tekil|Removed single): /) {          # bir önceki grup banının silinen tekilleri
                if (cur != "") nt++     # toplam: listelenmeyenler de sayılır (önce toplam en çok 40 görünüyordu)
                if (cur != "" && ni < 40) { ip = msg; sub(/^[^:]*: /, "", ip); sub(/ .*/, "", ip); ips = ips (ips != "" ? "," : "") "{\"ip\":" js(ip) "}"; ni++ }
                next
            }
            flush()
            ty = ""; c = ""; n = ""; sn = ""; dnd = "false"; wl = ""
            # v1.7.8 öncesi ("OK /24 eklendi", "UYARI Temp /16") ve sonraki ("BLOK BANI", "ŞÜPHELİ AĞ") kalıplar
            if (match(msg, /^(OK (Temp→Kalıcı|temp->permanent) \/24 [a-z]+|KALICIYA ALINDI|MADE PERMANENT): [0-9.]+\/24 \([0-9]+/)) ty = "promote"
            else if (match(msg, /^(OK (Temp|temp) \/24 [a-z]+|GEÇİCİ BLOK BANI|TEMP BLOCK BAN): [0-9.]+\/24 \([0-9]+/)) ty = "temp24"
            else if (match(msg, /^(OK \/24 [a-z]+|BLOK BANI|BLOCK BAN): [0-9.]+\/24 \([0-9]+/)) ty = "add24"
            else if (match(msg, /^(UYARI Temp|WARNING temp) \/16: /) || match(msg, /^(ŞÜPHELİ AĞ|SUSPICIOUS RANGE): .*(geçici banlardan|from temp bans)/)) ty = "warn16t"
            else if (match(msg, /^(UYARI|WARNING) \/16: /) || match(msg, /^(ŞÜPHELİ AĞ|SUSPICIOUS RANGE): /)) ty = "warn16"
            else if (match(msg, /^(Temizlendi|Cleaned): /)) ty = "clean_temp"
            else if (match(msg, /^(ATLANDI|SKIPPED) [0-9.]+\/24: .*\(.*\)$/) && msg !~ /(bugün zaten|already reported)/) ty = "skip_wl"
            if (ty == "") next
            if (match(msg, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?/)) c = substr(msg, RSTART, RLENGTH)
            if (ty ~ /^(add24|temp24|promote)$/ && match(msg, /\([0-9]+ /)) n = substr(msg, RSTART + 1, RLENGTH - 2)
            if (ty ~ /^warn16/) {
                if (match(msg, / - [0-9]+ /)) { n = substr(msg, RSTART + 3, RLENGTH - 4) }
                if (match(msg, /[0-9]+ (farklı (blok|alt birim|ağ)|distinct)/)) { sn = substr(msg, RSTART, RLENGTH); sub(/ .*/, "", sn) }
            }
            if ((ty == "promote" && msg ~ /do not delete/) || msg ~ /\[do not delete\]/) dnd = "true"
            if (ty == "skip_wl" && match(msg, /\(.*\)$/)) wl = substr(msg, RSTART + 1, RLENGTH - 2)
            cur = "{\"t\":" t ",\"type\":\"" ty "\",\"cidr\":" js(c) ",\"day\":\"" substr(ts, 1, 10) "\"" (n != "" ? ",\"n\":" n : "") (sn != "" ? ",\"subnets\":" sn : "") \
                  (ty ~ /^(add24|promote)$/ ? ",\"dnd\":" dnd : "") (wl != "" ? ",\"wl\":" js(wl) : "") ",\"src\":\"log\""
        }
        END { flush() }' | awk 'NR <= 1000' > "$LOGHIST_FILE.tmp.$$" 2>/dev/null && mv -f "$LOGHIST_FILE.tmp.$$" "$LOGHIST_FILE"
    rm -f "$LOGHIST_FILE.tmp.$$" "$(dirname "$SAYAC_FILE")/loghist.v2.jsonl"   # eski sürümün (çift kayıtlı) önbelleği
}
# ── --status ────────────────────────────────────────────────────────────────
declare -A DAYEP
PROF_T=0
declare -A PROF_A=() PROF_N=() PROF_C=()
PROF_CLK="${PROF_CLK:-}"      # tanı saati (ortamdan zorlanabilir): epoch = EPOCHREALTIME (bash 5, µs), uptime = /proc/uptime (10 ms; bash 4.4'te de alt süreçsiz), date
prof_now() {     # → PROF_NOW (µs). Döngü içi işaretler alt süreç açmasın: sunucuda date başına ~1 ms işaretin kendisini ölçüyordu
    if [ -z "$PROF_CLK" ]; then
        if [ -n "${EPOCHREALTIME:-}" ]; then PROF_CLK=epoch; elif [ -r /proc/uptime ]; then PROF_CLK=uptime; else PROF_CLK=date; fi
    fi
    local u _r
    case "$PROF_CLK" in
        epoch)  u="${EPOCHREALTIME/[.,]/}" ;;
        uptime) IFS=' ' read -r u _r < /proc/uptime; u="${u/./}0000" ;;   # durum çıktısı IFS=, ile çalışır: ayırıcı açıkça boşluk
        *)      u=$(date +%s%N); u="${u%???}" ;;
    esac
    [[ "$u" =~ ^[0-9]+$ ]] && PROF_NOW=$(( 10#$u )) || PROF_NOW=${PROF_T:-0}   # beklenmeyen değer: ölçüm atlanır, hata çıkmaz
}
pa() {     # tanı: AG_PROF=1 → bir önceki işaretten beri geçen süre bu etikete eklenir (bölüm içi, döngüde toplanır; prof_dump yazar)
    [ -n "${AG_PROF:-}" ] || return 0
    prof_now
    [ "${PROF_T:-0}" -gt 0 ] && { PROF_A[$1]=$(( ${PROF_A[$1]:-0} + PROF_NOW - PROF_T )); PROF_N[$1]=$(( ${PROF_N[$1]:-0} + 1 )); }
    PROF_T=$PROF_NOW
}
pc() { [ -n "${AG_PROF:-}" ] && PROF_C[$1]=$(( ${PROF_C[$1]:-0} + ${2:-1} )); return 0; }   # tanı: yalnız sayaç (süre ölçmez, alt süreç yok)
prof_dump() {    # tanı: pa toplamları (çoktan aza) ve pc sayaçları; bölüm satırları ("PROF … bölüm") pa'dan sonraki kalanı gösterir
    [ -n "${AG_PROF:-}" ] || return 0
    local k
    { echo "PROF  saat: $PROF_CLK"
      local v; for k in "${!PROF_A[@]}"; do v="${PROF_A[$k]}"; printf 'PROF %6d ms  · %s (%d kez)\n' $(( v / 1000 )) "$k" "${PROF_N[$k]}"; done | sort -k2,2nr   # etiket aritmetiğe girmez (kesme işareti indisi bozuyordu)
      for k in "${!PROF_C[@]}"; do printf 'PROF  sayı %6d  # %s\n' "${PROF_C[$k]}" "$k"; done | sort -k5; } >&2
}
RF_STEPS=""; ST_LAST=0     # $SECONDS betiğin başında 0: ilk bölüm (başlangıç) yüklemeyi de sayar
prof() {   # tanı: AG_PROF=1 → durum bölümlerinin süresi (ms, bir önceki işaretten beri) stderr'e
    # turun bölümleri ("turn …") her turda da ölçülür ($SECONDS: alt süreç yok): 2 saniyeyi aşan bölüm run olayına "steps"
    # ("kod:sn,…") — panelin Tur süresi ipucu uzun turun sebebini söyler. Önce yalnız yenileme işleri yazılıyordu; bildirim gönderen
    # ya da sorgu bekleyen tur sebepsiz uzun görünüyordu (sunucuda 12–53 sn'lik turlar, 2026-11-10)
    if [[ "$1" == "turn "* ]]; then
        if [ "$ST_LAST" -ge 0 ] && [ $(( SECONDS - ST_LAST )) -ge 2 ]; then
            local k
            case "${1#turn }" in
                "başlangıç") k=start ;; "kalıcı liste sınırı") k=plim ;; "geçici liste sınırı") k=tlim ;; "denetim+zorlama") k=enforce ;;
                "/24 kalıcı gruplama") k=b24 ;; "geçici okuma") k=tread ;; "/24 geçici gruplama") k=t24 ;; "/16 şüpheli ağ") k=w16 ;;
                "izinli ihlal+açık servis") k=aviol ;; "atlananlar") k=skip ;; "eski banlar") k=expire ;; "sağlık") k=health ;;
                "bildirim") k=notify ;; "sayaç+günlük") k=counter ;; "sahip/Imunify zenginleştirme") k=enrich ;; *) k=other ;;
            esac
            RF_STEPS+="${RF_STEPS:+,}$k:$(( SECONDS - ST_LAST ))"
        fi
        ST_LAST=$SECONDS
    fi
    [ -n "${AG_PROF:-}" ] || return 0
    prof_now
    [ "${PROF_T:-0}" -gt 0 ] && printf 'PROF %6d ms  %s\n' $(( (PROF_NOW - PROF_T) / 1000 )) "$1" >&2
    PROF_T=$PROF_NOW
}
day_epoch() {    # YYYY-MM-DD → REPLY (epoch), aynı gün için tek date çağrısı
    [ -n "${DAYEP[$1]}" ] || DAYEP[$1]=$(date -d "$1" +%s 2>/dev/null || echo 0)
    REPLY="${DAYEP[$1]}"
}
# ── KARAR DOSYASI (1.16.55): KARAR TURDA, PANEL KARARI OKUR ──────────────────
# Durum çıktısının karar bölümü (Kontrol edilecekler, İzlenenler, sağlayıcı sayımları, sıralamalar, grafik, tur geçmişi, denenen hesaplar)
# turun sonunda arkada hesaplanıp bu dosyaya yazılır; durum isteği okur. Dosya değiştiren her komut (tur, elle işlem, ayar) başta dosyayı
# siler (karar_drop): dosya yoksa durum isteği bugünkü gibi hesaplar ve yazar. Satır 1: karar bölümü (JSON parçası, "karar_v" sürümle);
# satır 2: "Q adresler" (durum kayıtlarına giren karar adresleri); sonra "P cidr değer" (aralık banının sağlayıcı kapsaması), "S cidr json"
# (kısmi banın bandan sonraki saldırıları). AG_KARAR=0: dosya okunmaz (sınama: hesap ve dosya aynı mı)
karar_save() {   # KARAR_BÖLÜMÜ ADRESLER   (PCOV / PSINCE çağıranın dizileri)
    [ "${#SETS[@]}" -eq 0 ] || return 0              # deneme ayarlarıyla hesaplanan sonuç dosyaya girmez
    local f="${SAYAC_FILE%/*}/karar.json" t c
    t="$f.tmp.$$"
    { printf '%s\n' "$1"; printf 'Q %s\n' "$2"
      for c in "${!PCOV[@]}"; do printf 'P %s %s\n' "$c" "${PCOV[$c]}"; done
      for c in "${!PCOVW[@]}"; do printf 'W %s %s\n' "$c" "${PCOVW[$c]}"; done
      for c in "${!PSINCE[@]}"; do printf 'S %s %s\n' "$c" "${PSINCE[$c]}"; done
    } > "$t" 2>/dev/null && mv -f "$t" "$f" 2>/dev/null || rm -f "$t" 2>/dev/null
    return 0
}
karar_load() {   # → KJ, KQ, KPC, KPW, KPS (çağıranın değişkenleri); 1: dosya yok, eski sürümün ya da okunmayacak
    [ "${AG_KARAR:-1}" = 0 ] && return 1
    local f="${SAYAC_FILE%/*}/karar.json" l k c v; local -a KL=()
    [ -r "$f" ] && mapfile -t KL 2>/dev/null < "$f" || return 1     # tek okuma: dosya arada yenilense de satırlar aynı sürümden
    [[ "${KL[0]:-}" == "\"karar_v\":\"$VERSION\","* ]] && [[ "${KL[1]:-}" == "Q "* ]] || return 1
    KJ="${KL[0]}"; KQ="${KL[1]#Q }"
    for l in "${KL[@]:2}"; do read -r k c v <<< "$l"; case "$k" in P) KPC[$c]="$v" ;; W) KPW[$c]="$v" ;; S) KPS[$c]="$v" ;; esac; done
    return 0
}
karar_drop() { rm -f "${SAYAC_FILE%/*}/karar.json" 2>/dev/null; return 0; }
karar_bg() {     # turun sonunda: karar bölümü arkada yazılır (tur süresi uzamaz; kilit tanımlayıcıları çocuğa geçmez)
    ( STATUS_PART=karar "$SELF_DIR/${0##*/}" --status --json </dev/null >/dev/null 2>&1 9>&- 8>&- 7>&- 6>&- 5>&- & ) 2>/dev/null
    return 0
}
do_status() {
    local now limit tlimit pc tc running=false last line tok kind dnd n added c u b
    local re_n=': ([0-9]+) '
    now=$(date +%s)
    prof start
    # KARAR TURDA (1.16.55, kullanıcı onayı): Kontrol edilecekler, İzlenenler, sağlayıcı sayımları, grafik, tur geçmişi gibi KARAR
    # hesapları turda yapılır ve karar dosyasına yazılır (karar_save); durum isteği onları dosyadan okur, yalnız ham durumu (banlar, izinler,
    # susturulanlar, durum kayıtları, son olaylar) her istekte okur. Dosya yoksa (dosya değiştiren bir komut sildi) bugünkü gibi hesaplar ve
    # yazar. Ölçüm (sunucu kopyası): durum süresinin %68'i karar hesabıydı
    local SPK=1 KJ="" KQ=""; local -A KPC=() KPW=() KPS=()
    [ "$JSON" = 1 ] && [ "${STATUS_PART:-}" != karar ] && karar_load && SPK=0
    [ "$SPK" = 0 ] && PD_HAM=1; parse_deny "$DENY_FILE" 1; PD_HAM=0
    prof parse_deny
    read_temp_groups; prof read_temp_groups
    hits_load; prof hits_load
    limit=$(num "$(conf_val DENY_IP_LIMIT)"); tlimit=$(num "$(conf_val DENY_TEMP_IP_LIMIT)")
    pc=$(deny_count)
    # Geçici liste doluluğu: turla aynı ölçü (tb_load: lfd'nin DENY_TEMP_IP_LIMIT'i satır sayısıdır)
    tb_load; tc=$TB_NL
    lock_busy && running=true
    last=$(grep '"type":"run"' "$EVENTS_FILE" 2>/dev/null | grep -E '^\{"t":[0-9]+,.*\}$' | tail -1)   # yarım satır JSON'u bozmasın
    local cronm; cronm=$(cron_now)
    prof counts_cron

    # Aktif grup banları (kalıcı + geçici)
    local groups=() gtext=() ghist="" gi
    wide_load
    prof wide_load
    # eklentinin kısmi banları (gelişmiş satırlar; bölünmüş olanlar tek kayıt) ve tam banların izin istisnaları
    pb_load
    local -A EXC_S=() EXC_X=()
    local pl re_ex='exception for ([0-9./]+) \[svc=([a-z,]*)(;ports=([0-9a-z,/-]+))?\]'
    while IFS= read -r pl; do
        [[ "$pl" =~ $re_ex ]] && { EXC_S[${BASH_REMATCH[1]}]="${BASH_REMATCH[2]}"; EXC_X[${BASH_REMATCH[1]}]="${BASH_REMATCH[4]}"; }
    done < <(grep -F 'csf_autogroup: exception for' "$CSF_DIR/csf.allow" 2>/dev/null)
    prof partial_parse
    local g_tok=() g_kind=() g_dnd=() g_n=() g_ds=() g_ep=() g_note=() gnote
    while IFS= read -r line; do
        tok="${line%%[[:space:]]*}"
        [[ "$tok" =~ $CIDR4_RE ]] || continue
        # tek IP satırı yalnız eklentinin kendi tek IP banıysa (IP kartı / menü → IP'yi banla): o da listede. Önce yalnız aralıklar
        # alınıyordu: eklentinin koyduğu kalıcı tek IP banı Aktif banlar'da yoktu, Geçmiş kaydı "artık banlı değil" diyor ve yeniden
        # "IP'yi banla" sunuyordu; IP kartı ise "tamamen banlı" (canlıda görüldü). lfd'nin tekilleri liste dışı kalır (eşik sayımında)
        [[ "$tok" == */* ]] || [[ "$line" == *"csf_autogroup:"* ]] || continue
        # lfd'nin ağ banı (LF_NETBLOCK; satır "BLOK # lfd: (NETBLOCK) …", ölçüldü): eklentinin değil ama aralık banı; listede kendi türüyle
        # (lfdnet, 1.15.178) — önce hiçbir listede, Geçmiş'te ve ban geçmişinde yoktu, kart "eklenti dışı satır" diyordu
        # 1.16.57 STANDART: CSF'te duran HER aralık banı listede. Eklenti dışı aralık satırı (elle eklenmiş, başka araçtan) kendi türüyle (ext)
        # ve notuyla; önce listeye hiç girmiyordu: sunucu kopyasında 178 aralık satırının 144'ü görünmüyordu, kaldırılacak yer yoktu
        # (canlı 104.28.0.0/16). Tek IP satırı yalnız eklentinin kendisininse (yukarıda)
        gnote=""
        case "$line" in
            *Auto-grouped*|*csf_autogroup:*|*"lfd: (NETBLOCK)"*)
                kind=perm; [[ "$line" == *"from temp"* ]] && kind=promoted; [[ "$line" == *csf_autogroup:* ]] && kind=manual
                [[ "$line" == *"lfd: (NETBLOCK)"* ]] && kind=lfdnet ;;
            *)  kind=ext; [[ "$line" == *"#"* ]] && { gnote="${line#*#}"; gnote="${gnote#"${gnote%%[![:space:]]*}"}"; [[ "$gnote" =~ $RE_DCUT ]] && gnote="${BASH_REMATCH[1]}"; gnote="${gnote:0:160}"; } ;;
        esac
        g_note+=("$gnote")
        dnd=false; is_dnd "$line" && dnd=true
        n=0; [[ "$line" =~ $re_n ]] && n="${BASH_REMATCH[1]}"
        added=""; [[ "$line" =~ $RE_DATE ]] && added="${BASH_REMATCH[1]}"
        g_tok+=("$tok"); g_kind+=("$kind"); g_dnd+=("$dnd"); g_n+=("$n"); g_ds+=("${added:-Thu Jan  1 00:00:00 1970}")
    done < "$DENY_FILE"
    # Eklenme tarihleri tek date çağrısıyla (satır başına alt süreç yerine); sayı tutmazsa tek tek
    if [ ${#g_ds[@]} -gt 0 ]; then
        mapfile -t g_ep < <(printf '%s\n' "${g_ds[@]}" | LC_ALL=C date -f - +%s 2>/dev/null)
        if [ ${#g_ep[@]} -ne ${#g_ds[@]} ]; then
            g_ep=(); for gi in "${!g_ds[@]}"; do g_ep+=("$(LC_ALL=C date -d "${g_ds[gi]}" +%s 2>/dev/null || echo 0)"); done
        fi
    fi
    prof groups_read
    # sağlayıcı banının içinde kalan banlar (geçici bloklar hariç: kendiliğinden kalkarlar)
    local -A PCOV=() PCOVW=(); local pcl=() gi2
    for gi2 in "${!g_tok[@]}"; do [ "${g_kind[gi2]}" = temp ] || pcl+=("${g_tok[gi2]}:${g_kind[gi2]}::"); done
    # kısmi banın port listesi bir kez (aşağıdaki kısmi ban satırları da kullanır; uniq_ports dört süreçli boru hattı)
    local -A PB_PP=() PB_UU=(); for c in "${!PB_P[@]}"; do PB_PP[$c]=$(uniq_ports "${PB_P[$c]}"); PB_UU[$c]=$(uniq_ports "${PB_U[$c]:-}"); pcl+=("$c:partial:${PB_PP[$c]}:${PB_S[$c]}:${PB_UU[$c]}"); done
    if [ "$SPK" = 1 ]; then prov_covmap "${pcl[@]}"; prof prov_covmap
    else for c in "${!KPC[@]}"; do PCOV[$c]="${KPC[$c]}"; done; for c in "${!KPW[@]}"; do PCOVW[$c]="${KPW[$c]}"; done; prof "karar dosyası: kapsama"; fi
    under_prep "${g_tok[@]}" "${!PB_P[@]}" "${!TG_TTL[@]}"
    for gi in "${!g_tok[@]}"; do
        added="${g_ep[gi]:-0}"; [[ "$added" =~ ^[0-9]+$ ]] && [ "$added" -gt 86400 ] || added=0
        tok="${g_tok[gi]}"; kind="${g_kind[gi]}"; dnd="${g_dnd[gi]}"
        pa "gj · başı"
        REPLY=""; cidr_range "$tok" && under_of "$R_LO" "$R_HI" "$tok"
        pa "gj · cidr+under_of"
        local gu="$REPLY" grn=0
        local grip=""
        if [ "$kind" = manual ]; then
            restore_file "$tok"
            if [ -s "$REPLY" ]; then
                grn=$(grep -vc -e '^#' -e '^$' -e '^cnt|' "$REPLY")                # #t| satırı kayıt değil
                grip=$(grep -oE '^[0-9][0-9./]+' "$REPLY" | head -n 6 | paste -sd, -)   # pencerede gösterilecek ilk adresler
            fi
        fi
        pa "gj · restore"
        # ek alanlar alt kabuksuz (önce grup başına iki $( … && echo …): her biri bir alt süreç)
        local gx=""
        [ "$grn" -gt 0 ] && gx+=",\"restore\":$grn,\"rips\":\"$grip\""
        [ -n "${EXC_S[$tok]+x}" ] && gx+=",\"open\":\"${EXC_S[$tok]}\",\"open_extra\":\"${EXC_X[$tok]}\""
        [ "$kind" != manual ] && [ "$kind" != lfdnet ] && [ "$kind" != ext ] && [ "$dnd" = false ] && blk_old "$tok" "$added" "$now" && gx+=",\"old\":true"   # expire_blocks'un ölçütü (lfd'nin ağ banı ve eklenti dışı satır eklentinin değil)
        # eklenti dışı satırın notu (csf.deny yorumu); kısmen kapsayan liste / sağlayıcı banı (pcovw: aralığın tamamını içine alır ama bu
        # banın kapattığı her şeyi kapatmaz — "Azure kiralık listesi yalnız Web'i kapatıyor, bu satır her şeyi")
        local gn="${g_n[gi]}"; [ "$kind" = ext ] && gn=0      # tekil sayısı eklentinin yorumundan; eklenti dışı satırda yok
        [ -n "${g_note[gi]}" ] && { jstr "${g_note[gi]}"; gx+=",\"note\":$REPLY"; }
        [ -n "${PCOVW[$tok]}" ] && [ -z "${PCOV[$tok]}" ] && gx+=",\"pcovw\":\"${PCOVW[$tok]}\""
        groups+=("{\"cidr\":\"$tok\",\"kind\":\"$kind\",\"dnd\":$dnd,${HIT[$tok]:+\"hit\":${HIT[$tok]},}\"n\":${gn},\"added\":$added,\"ttl\":0${gu:+,\"under\":\"$gu\"}${PCOV[$tok]:+,\"pcov\":\"${PCOV[$tok]}\"}$gx}")
        pa "gj · json satırı"
        [ "$kind" != ext ] && [ "$added" -gt 0 ] && [[ "$tok" == */* ]] && ghist+="$added $kind $tok"$'\n'      # grafik yalnız eklentinin aralık banlarını sayar (tek IP banı, eklenti dışı satır değil)
        [ "$JSON" = 1 ] || gtext+=("$(printf '%-18s %-9s %s' "$tok" "$kind" "$([ "$dnd" = true ] && echo 'do not delete')")")
    done
    pa "gj grup satırları"; pc "gj grup" "${#g_tok[@]}"; pc "gj kısmi ban" "${#PB_P[@]}"
    local -A PSINCE=()
    # attack_json'un girdisi (tekiller + ban geçmişindeki geçici banlar) kısmi ban başına değil bir kez: her ban için yeniden üretiliyordu
    # (sunucu kopyasında 5 kısmi ban × 1.111 tekil + 1.385 satır; ölçüldü 2026-11-25)
    local aj_in=""
    [ "$SPK" = 1 ] && [ ${#PB_P[@]} -gt 0 ] && aj_in=$(for x in "${!SINGLE_NOTE[@]}"; do printf '%s|%s\n' "$x" "${SINGLE_NOTE[$x]}"; done; bl_tlines)
    for c in "${!PB_P[@]}"; do
        local pa=0 pp
        pp="${PB_PP[$c]}"
        [ -n "${PB_D[$c]}" ] && pa=$(LC_ALL=C date -d "${PB_D[$c]}" +%s 2>/dev/null || echo 0)
        local psince="{}"
        pa "gj kp · tarih+port"
        if [ "$SPK" = 0 ]; then [ -n "${KPS[$c]+x}" ] && psince="${KPS[$c]}"
        elif [ "$pa" -gt 0 ] && cidr_range "$c"; then
            attack_json "$R_LO" "$R_HI" "$pa" "${PB_S[$c]}" <<< "$aj_in"
            psince="$REPLY"; PSINCE[$c]="$REPLY"
        fi
        pa "gj kp · attack_json"
        REPLY=""; cidr_range "$c" && under_of "$R_LO" "$R_HI" "$c"
        groups+=("{\"cidr\":\"$c\",\"since\":$psince,\"kind\":\"partial\",\"dnd\":false,\"n\":0,\"added\":${pa:-0},\"ttl\":0,\"svc\":\"${PB_S[$c]}\",\"extra\":\"${PB_X[$c]}\",\"ports\":\"$pp\",\"uports\":\"${PB_UU[$c]}\"${REPLY:+,\"under\":\"$REPLY\"}${PCOV[$c]:+,\"pcov\":\"${PCOV[$c]}\"}}")
        [ "$JSON" = 1 ] || gtext+=("$(printf '%-18s %-9s %s' "$c" "partial" "tcp $pp${PB_UU[$c]:+ udp ${PB_UU[$c]}}")")
    done
    pa "gj kısmi banlar"
    for c in "${!TG_TTL[@]}"; do
        [ "${TG_TTL[$c]}" -gt 0 ] || continue
        n=0; [[ "${TG_NOTE[$c]}" =~ $re_n ]] && n="${BASH_REMATCH[1]}"
        REPLY=""; cidr_range "$c" && under_of "$R_LO" "$R_HI" "$c"
        groups+=("{\"cidr\":\"$c\",\"kind\":\"${TG_K[$c]:-temp}\",\"dnd\":false,\"n\":$n,\"added\":${TG_T[$c]:-0},\"ttl\":${TG_TTL[$c]}${REPLY:+,\"under\":\"$REPLY\"}${PCOV[$c]:+,\"pcov\":\"${PCOV[$c]}\"}}")
        [ "$JSON" = 1 ] || gtext+=("$(printf '%-18s %-9s %s' "$c" "${TG_K[$c]:-temp}" "$(m "$M_S_TTL" "$(dur_text "${TG_TTL[$c]}")")")")
    done
    # eklenti dışı geçici aralık banı (csf -td ile elle ya da başka araçtan; lfd'nin geçici banları tek IP): o da listede, kalan süresiyle
    # (1.16.57 standardı; aynı aralığın port başına satırları tek kayıt, en geç bitiş)
    local -A XT_E=() XT_T=() XT_C=(); local xi xa
    for xi in "${TB_RI[@]}"; do
        xa="${TB_A[xi]}"; [ -n "${TG_TTL[$xa]+x}" ] && continue
        [ "${TB_E[xi]:-0}" -gt "${XT_E[$xa]:-0}" ] && { XT_E[$xa]="${TB_E[xi]}"; XT_T[$xa]="${TB_T[xi]:-0}"; XT_C[$xa]="${TB_C[xi]}"; }
    done
    for c in "${!XT_E[@]}"; do
        local xttl=$(( XT_E[$c] - now )) xg=""
        [ "$xttl" -gt 0 ] || continue
        [ -n "${XT_C[$c]}" ] && { jstr "${XT_C[$c]:0:160}"; xg=",\"note\":$REPLY"; }
        REPLY=""; cidr_range "$c" && under_of "$R_LO" "$R_HI" "$c"
        groups+=("{\"cidr\":\"$c\",\"kind\":\"ext\",\"dnd\":false,\"n\":0,\"added\":${XT_T[$c]:-0},\"ttl\":$xttl${REPLY:+,\"under\":\"$REPLY\"}$xg}")
        [ "$JSON" = 1 ] || gtext+=("$(printf '%-18s %-9s %s' "$c" "ext" "$(m "$M_S_TTL" "$(dur_text "$xttl")")")")
    done

    prof groups_json
    local pending=() review=() rtext=() ptext=() rprev="" rwin=""
    if [ "$SPK" = 1 ]; then   # ── KARAR: İzlenenler, Kontrol edilecekler ──
    # Terfi bekleyenler: sayaçtaki "a.b.c tarih" kayıtları
    local pending=() ptext=() age left ttl gu
    # Sayaç satırları tek awk geçişinde: kalan gün (day_epoch gibi yerel gece yarısı; geçersiz tarih 0 sayılır) ve kapsayan ilk
    # geniş ban (under_of gibi WD sırasıyla). Önce blok başına bash'te tarih çevirme + bütün geniş banlarla döngü: sunucuda 44
    # blok × 83 geniş ban ~0,3 sn ölçüldü.
    awk_wv
    tpk_load    # izlenen blokta son turdan bu yana aynı anda geçici banlı en çok tekil (geçici eşikle aynı hesap): "Unut" kararı için
    local pcid ppx pxr pxl pxa pxk pxb pxo pwant=" " pk pn pl prow=() x
    local -A PXN=() PXL=()
    mapfile -t prow < <( { for gi in "${!WD_LO[@]}"; do echo "W ${WD_LO[gi]} ${WD_HI[gi]} ${WD_TXT[gi]}"; done; echo "#--"; cat "$SAYAC_FILE" 2>/dev/null; } |
        awk -v now="$now" "${AWK_WV[@]}" "$AWK_WF"'
            !S && $0 == "#--" { S = 1; next }
            !S { n++; WL[n] = $2 + 0; WH[n] = $3 + 0; WT[n] = $4; next }
            $1 ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\.[0-9][0-9]?[0-9]?\/[0-9][0-9]?)?$/ && $2 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ && NF == 2 {
                split($2, d, "-"); ep = mktime(d[1] " " d[2] " " d[3] " 0 0 0"); if (ep < 0 || strftime("%Y-%m-%d", ep) != $2) ep = 0
                age = int((now - ep) / 86400); g = "-"; k = $1; sz = 256
                if (k ~ /\//) { split(k, q, "/"); k = q[1]; if (q[2] + 0 < 8 || q[2] + 0 > 23) next; sz = 2 ^ (32 - q[2]) }   # aralık anahtarı: /8 … /23
                split(k, o, ".")
                # kapsayan geniş ban: blokta her geniş ban; aralıkta yalnız kendisinden GENİŞ olan (kendi banı "kapsayan" değildir)
                if (o[1] + 0 <= 255 && o[2] + 0 <= 255 && o[3] + 0 <= 255) { lo = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + (sz > 256 ? o[4] + 0 : 0)
                    for (i = 1; i <= n; i++) if (WL[i] <= lo && WH[i] >= lo + sz - 1 && (sz == 256 || WH[i] - WL[i] + 1 > sz)) { g = WT[i]; break } }
                r = wdaysof($1)                                            # blok başına izleme süresi (watch_days ile aynı karar)
                if ($2 >= wcutof($1)) print $1, $2, (r - age > 0 ? r - age : 0), r, g }')
    # her izlenen birimin son otomatik geçici banı ve zinciri: olay kaydının TEK geçişi (rng_chain_awk; rng_chain ile aynı program)
    for x in "${prow[@]}"; do c="${x%% *}"; [ -n "$c" ] || continue; if [[ "$c" == */* ]]; then pwant+="$c "; else pwant+="$c.0/24 "; fi; done
    if [ "$pwant" != " " ] && [ -r "$EVENTS_FILE" ]; then
        while IFS=$'\t' read -r pk pn pl; do [ -n "$pk" ] && { PXN[$pk]="$pn"; PXL[$pk]="$pl"; }; done < <(grep -E '"type":"(temp24|promote|add24|manual_forget)"' "$EVENTS_FILE" 2>/dev/null | rng_chain_awk "$pwant")
    fi
    for x in "${prow[@]}"; do
        IFS=' ' read -r c u left wd gu <<< "$x"; [ -n "$c" ] || continue
        pc "pending blok"
        # anahtar blok öneki (a.b.c) ya da aralığın CIDR'i (1.16.5: otomatik geçici banlanan duyurulan aralık / ağ / geniş ağ da izlenir)
        if [[ "$c" == */* ]]; then pcid="$c"; ppx=""; else pcid="$c.0/24"; ppx="$c"; fi
        ttl="${TG_TTL[$pcid]:-0}"; [ "$ttl" -lt 0 ] && ttl=0
        [ "$gu" = "-" ] && gu=""
        # her birimde (blok dahil; 1.16.8): onu en son otomatik geçici banlayan hücre (lv, path) ve o hücrenin bugünkü ayarları — rep
        # (izlemede kaçıncı geçici banda kalıcı; 0 = hiç), dnd (kalıcıda silinmez işareti), auto (hücre hâlâ otomatik geçici banlıyor mu:
        # cell_res), k (zincirdeki ban sayısı). Panel izleme kuralının cümlesini bunlardan kurar; olay kaydı yoksa (liste sınırıyla kalkan
        # ban, elle başlatılan izleme) alanlar yazılmaz. 1.16.8 öncesi blok olayında seviye / yol alanı yok: blok, "slow" alanı varsa dağınık
        pxr=""; pxa=""
        pxl="${PXL[$pcid]:-}"
        if [[ "$pxl" =~ \"lv\":\"([a-z0-9]+)\",\"path\":\"([a-z]+)\" ]]; then pxb="${BASH_REMATCH[1]}"; pxo="${BASH_REMATCH[2]}"; pxa=1
        elif [ -n "$pxl" ] && [ -n "$ppx" ]; then pxb=b24; pxo=same; [[ "$pxl" == *'"slow":'* ]] && pxo=slow; pxa=1; fi
        if [ -n "$pxa" ]; then
            pxa="RULE_${pxb^^}_${pxo^^}"; pxr=",\"lv\":\"$pxb\",\"path\":\"$pxo\""
            pxk="${pxa}_REP"; pxr+=",\"rep\":$(num "${!pxk:-0}")"; pxk="${pxa}_DND"; pxr+=",\"dnd\":$([ "${!pxk:-0}" != 0 ] && echo true || echo false)"
            pxk="${pxa}_ON"; cell_res "${pxb^^}" "${pxo^^}"
            pxr+=",\"auto\":$([ "${!pxk:-0}" != 0 ] && [ "$REPLY" = 2 ] && echo true || echo false)"
            pxr+=",\"k\":${PXN[$pcid]:-0}"        # rng_chain'in programı (rng_chain_awk), tek geçişte
        fi
        pending+=("{\"prefix\":\"$ppx\",\"since\":\"$u\",\"days_left\":$left,\"temp_ttl\":$ttl,\"s\":${count24[$c]:-0},\"t\":${TPK_N[$c]:-0}${gu:+,\"under\":\"$gu\"},\"w\":${wd:-$WATCH_DAYS},\"cidr\":\"$pcid\"$pxr}")
        [ "$JSON" = 1 ] || ptext+=("$(printf '%-18s %s · %s' "$pcid" "$u" "$(m "$M_S_DAYSLEFT" "$left")")")
    done

    prof pending
    # Kontrol edilecekler: son REVIEW_DAYS gündeki /16 uyarıları ve beyaz liste atlamaları,
    # blok başına en yenisi; yoksayılanlar ve o arada banlanmış olanlar düşülür.
    local review=() rtext=() t ty rvn rvo
    local -A seen=() W16D=() RVPX=(); local x lx
    owners_load; prof owners_load
    asn_banned                                     # sağlayıcı banının kapattıkları listede tutulmaz
    prof asn_banned
    # tekrar eden şüpheli ağ: kontrol süresi içinde kaç ayrı günde işaretlendi (sayaçtaki günlük kayıtlar)
    if [ -r "$SAYAC_FILE" ]; then
        while read -r k u; do [ -n "$k" ] && W16D[$k]="$u"; done < <(awk -v s="$(date -d "$REVIEW_DAYS days ago" +%Y-%m-%d)" '
            $1 ~ /^(WARN16_|WARN_TEMP16_)/ && $2 >= s { p = $1; sub(/^WARN(_TEMP)?16_/, "", p); p = p ".0.0/16"; if (!((p, $2) in d)) { d[p, $2] = 1; c[p]++ } }
            $1 ~ /^WARNPFX_/ && $2 >= s { p = substr($1, 9); if (!((p, $2) in d)) { d[p, $2] = 1; c[p]++ } }
            END { for (p in c) print p, c[p] }' "$SAYAC_FILE")
    fi
    if [ -r "$EVENTS_FILE" ]; then
        local wre="\"type\":\"($EV_WARN_TYPES)\""   # uyarı türleri tek tanımdan (EV_WARN_TYPES)
        while IFS= read -r line; do
            [[ "$line" =~ ^\{\"t\":([0-9]+),.*\}$ ]] || continue; t="${BASH_REMATCH[1]}"   # yarım satırlar atlanır
            [ "$t" -lt $(( now - REVIEW_DAYS * 86400 )) ] && break
            [[ "$line" =~ $wre ]] || continue; ty="${BASH_REMATCH[1]}"
            [[ "$line" =~ \"cidr\":\"([0-9./]+)\" ]] || continue; c="${BASH_REMATCH[1]}"
            pc "rv_ev satır"; pa "rv_ev okuma"
            [ -n "${seen[$c]}" ] && continue; seen[$c]=1
            # şüpheli aralık / ağ satırı bugünkü veriyle turun ölçütünden yeniden geçer (sayaçtan gelen eski satırlar gibi): tutmuyorsa
            # (tekiller düşmüş, ya da 1.15.75 öncesi /16 uyarısı ama tekiller tek bir duyurulan aralıkta) satır düşer. Sayım tekil başına
            # kapsama kararını taşır (sgl_elig → cov_decide): aralığa sonradan kısmi ban kondu, servisi bir sağlayıcı / ülke banı ya da
            # kiralık liste kapattı → o tekiller sayılmaz, satır kendiliğinden düşer (önce burada üç ayrı "zaten kapalı" dalı vardı)
            if [[ "$ty" =~ ^warn(16|16t|pfx)$ ]]; then
                net_count; pa "rv_ev net_count"
                lv_pick_cidr "$c" || { pa "rv_ev pfx/net hit"; continue; }
                pa "rv_ev pfx/net hit"
            fi
            pc "rv_ev benzersiz"
            ign_covers "$c" && { pa "rv_ev ign_covers"; continue; }
            pa "rv_ev ign_covers"
            cidr_range "$c" && perm_covers "$R_LO" "$R_HI" && { pa "rv_ev perm_covers"; continue; }
            pa "rv_ev perm_covers"
            # atlanan blok (skip_wl): kayıttaki IP'lerin hiçbiri bugün eşiğe sayılmıyorsa (hepsi "önce" ya da "ban altında") bakılacak bir şey yok
            if [ "$ty" = skip_wl ] && [[ "$line" == *'"ips":[{'* ]]; then
                sgl_elig; rvn=0; rvo=0
                while IFS='|' read -r x lx _; do
                    [ -n "$x" ] || continue
                    rvn=$((rvn + 1)); cov_decide "$x" "$lx"; case "$REPLY" in none|open) rvo=$((rvo + 1)) ;; esac
                done < <(ev_ipsrc "$line")      # boru değil: alt kabukta önbellekler (COV_K, CLOUD_MEMO) kaybolurdu
                [ "$rvn" -gt 0 ] && [ "$rvo" = 0 ] && { pa "rv_ev kapsama"; continue; }
            fi
            pa "rv_ev kapsama"
            if { cover_any; } && [[ "$line" == *'"ips":[{'* ]] && prov_near < <(ev_ipsrc "$line"); then
                jstr "$PN_SRC"; line="${line%\}},\"pnear\":$REPLY,\"pnsvc\":\"$PN_SVC\"}"
            fi
            pa "rv_ev prov_near"
            [ -n "${W16D[$c]}" ] && line="${line%\}},\"rep\":${W16D[$c]}}"
            # şüpheli ağda kısmi ban varsa (yalnız seçilen servisler kapalı) satırda belirtilir
            if [[ "$ty" == warn* ]] && cidr_range "$c" && part_note "$R_LO" "$R_HI"; then
                line="${line%\}},\"partial\":\"${REPLY%%|*}\",\"partial_svc\":\"${REPLY#*|}\"}"
            fi
            pa "rv_ev pb+part"
            # aynı tekiller bir kez, en dar basamakta: tekillerinin hepsi daha yeni bir şüpheli aralık satırında olan ağ satırı gösterilmez
            # (1.15.75 öncesi /16 uyarıları; artık tek aralıktaki tekiller /16 bildirmez)
            if [ "$ty" = warnpfx ]; then
                for x in $(json_ips <<< "$line"); do RVPX[$x]=1; done
            elif [[ "$ty" == warn16* ]] && [ "${#RVPX[@]}" -gt 0 ]; then
                lx=0; [[ "$line" == *'"ip":"'* ]] || lx=1
                for x in $(json_ips <<< "$line"); do [ -n "${RVPX[$x]}" ] || { lx=1; break; }; done
                [ "$lx" = 0 ] && continue
            fi
            review+=("${line%\}},\"drop\":$(( t + REVIEW_DAYS * 86400 ))}")   # düşme tarihi (P15): satır zamanı + kontrol süresi
            rtext+=("$(printf '%-18s %s · %s' "$c" "$ty" "$(stamp_text "@$t"; printf '%s' "$REPLY")")")
            pa "rv_ev rtext"
        done < <(LC_ALL=C grep -E "\"type\":\"($EV_WARN_TYPES)\"" "$EVENTS_FILE" | tac)   # yalnız bu türler, önce süzülür sonra ters çevrilir
    fi
    prof review_events
    # Olay kaydı başlamadan önceki uyarılar ve atlamalar sayaçta tarihiyle duruyor (IP ayrıntısı yok)
    if [ -r "$SAYAC_FILE" ]; then
        local rsince k u hx hl hn hp ht hj hw hq hs hk hc hips
        rsince=$(date -d "$REVIEW_DAYS days ago" +%Y-%m-%d)
        # eski uyarının IP ayrıntısı olayda yok: bugünkü sayım (net_count, turun ölçütü ve basamakları)
        net_count
        while read -r k u; do
            [[ "$u" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue
            [[ "$u" < "$rsince" ]] && continue
            day_epoch "$u"; [ "$REPLY" -lt $(( now - REVIEW_DAYS * 86400 )) ] && continue   # düşme anı panelle aynı: satır zamanı + REVIEW_DAYS
            case "$k" in
                WARN16_*)      ty=warn16;  c="${k#WARN16_}.0.0/16" ;;
                WARNPFX_*)     ty=warnpfx; c="${k#WARNPFX_}" ;;
                WARN_TEMP16_*) ty=warn16t; c="${k#WARN_TEMP16_}.0.0/16" ;;
                WLSKIP_*)      ty=skip_wl; c="${k#WLSKIP_}"; [[ "$c" == */* ]] || c="$c.0/24" ;;
                *) continue ;;
            esac
            [[ "$c" =~ $CIDR4_RE ]] || continue
            [ -n "${seen[$c]}" ] && continue; seen[$c]=1
            ign_covers "$c" && continue
            cidr_range "$c" && perm_covers "$R_LO" "$R_HI" && continue
            [ -n "${PB_P[$c]+x}" ] && continue        # olay kaydından önceki uyarı; aralığa sonradan kısmi ban konmuş
            hj=""
            if [[ "$ty" == warn* ]]; then
                # bugünkü ölçüt turunkiyle aynı: aralıkta pfx_hit, ağda net_hit16 (aynı sahip, en az 2 alt birim); tutmuyorsa (tekiller blok
                # banıyla temizlenmiş, süresi dolmuş, kaldırılmış) bakılacak bir şey yok. Satırlar "ip|not|k" (k = p kalıcı, t geçici)
                lv_pick_cidr "$c" || continue; hips="$LV_IPS"
                hl=""
                for hx in $hips; do
                    if [ -n "${SINGLE_NOTE[$hx]+x}" ]; then hl+="$hx|${SINGLE_NOTE[$hx]//|/ }|p"$'\n'; else hl+="$hx|${TEL_NOTE[$hx]//|/ }|t"$'\n'; fi
                done
                hn=0; hp=0; ht=0; hs=""; local -a hpb=()
                while IFS='|' read -r hx hk hq; do
                    [ -n "$hx" ] || continue
                    hn=$((hn + 1)); [ "$hq" = p ] && hp=$((hp + 1)) || ht=$((ht + 1))
                    [[ " $hs " == *" ${hx%.*} "* ]] || hs+=" ${hx%.*}"
                    [[ "$hk" == *PERMBLOCK* ]] && hpb+=("$hx")
                done <<< "$hl"
                hc=($hs)
                [ "${#hpb[@]}" -gt 0 ] && perm_cls_load "${hpb[@]}"       # PERMBLOCK servisleri tek taramada
                # servisi geniş bir katmanın (sağlayıcı / kiralık liste / ülke) kapattığı tekiller sayımda zaten yok (cov_decide); kalanların
                # hepsi banlı bir sağlayıcıda / listede ama servisleri açıksa satır "port listesine ekleyin" der
                if cover_any; then
                    # üçüncü alan (p/t) ASN değil: kapsama işlevine "ip|sebep|" verilir; boru değil yönlendirme, yoksa PN_SRC/PN_SVC
                    # alt kabukta kalır
                    hk="${hl//|p$'\n'/|$'\n'}"; hk="${hk//|t$'\n'/|$'\n'}"
                    if prov_near < <(printf '%s' "$hk"); then jstr "$PN_SRC"; hj+=",\"pnear\":$REPLY,\"pnsvc\":\"$PN_SVC\""; fi
                fi
                hw=""; local hi=0 hv
                cls_map < <(printf '%s' "$hl" | cut -d'|' -f1,2)
                while IFS='|' read -r hx hl hq; do
                    [ -n "$hx" ] || continue
                    hi=$((hi + 1)); [ "$hi" -le 40 ] || break
                    hv="${CLSM[$hx]:-other}"
                    if [ "$hv" = repeat ]; then perm_cls "$hx"; hv="${REPLY:-repeat}"; fi
                    short_reason "$hl" "$hx"; jstr "$REPLY"; hk="$REPLY"; hq="${hx%.*}"
                    jstr "${OWN_L[$hq]}"
                    hw+="${hw:+,}{\"ip\":\"$hx\",\"host\":\"\",\"why\":$hk,\"svc\":\"$hv\",\"owner\":$REPLY,\"asn\":\"${OWN_A[$hq]}\",\"cc\":\"${OWN_C[$hq]}\",\"pfx\":\"${OWN_P[$hq]}\"}"
                done < <(printf '%s' "$hl" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n)
                hj+=",\"n\":$hn,\"perm\":$hp,\"temp\":$ht,\"subnets\":${#hc[@]},\"total\":$hn,\"ips\":[$hw]"
            fi
            day_epoch "$u"
            review+=("{\"t\":$REPLY,\"type\":\"$ty\",\"cidr\":\"$c\",\"day\":\"$u\",\"hist\":true${W16D[$c]:+,\"rep\":${W16D[$c]}}$hj,\"drop\":$(( REPLY + REVIEW_DAYS * 86400 ))}")
            rtext+=("$(printf '%-18s %s · %s' "$c" "$ty" "$(stamp_text "$u" day; printf '%s' "$REPLY")")")
        done < <(sort -k2,2r "$SAYAC_FILE")        # blok başına en yeni tarih
    fi

    prof review_sayac
    # İzinli ama ihlal eden IP'ler: izin kaydı bir aralıksa ve içinden en az 2 IP ihlal ediyorsa o kaydın satırında (karar o kayıt
    # hakkında), kalanlar kendi satırında ("İzinli" / "Ban işlemiyor"). 1.15.99'a kadar izinli IP'ler ayrıca /24 ("Atlandı") ve /16
    # ("Şüpheli ağ") satırlarında da toplanıyordu; ölçütü turunki değildi (izinli IP'nin denemesi ban sayılıyor, sahip ve duyurulan
    # aralık yok): turun hiç banlamayacağı blok "Atlandı", hiç bildirmeyeceği ağ "Şüpheli ağ" görünüyordu. Rozet tek anlam taşır.
    allow_atk_load $(( now - REVIEW_DAYS * 86400 ))
    prof rv_aa_load
    cls_map < <(for aai in "${!AA_IP[@]}"; do printf 'aa%s|%s\n' "$aai" "${AA_R[aai]}"; done)
    pa "aa · cls izinli"
    local -A AAG=() AAU=()
    local aai aaw aac aaj aap aaq aal aalc="" aat aan aak aax
    local -a aaa
    # bir saldırgan tek satırda: önceki uyarı satırlarının (olay kaydındaki Atlandı / Şüpheli ağ) IP listesinde olan izinli
    # saldırgan yeni gruplara girmez
    local -A RVIP=()
    for aaj in "${review[@]}"; do while read -r aaq; do RVIP[$aaq]=1; done < <(json_ips <<< "$aaj"); done
    for aai in "${!AA_IP[@]}"; do [ -n "${RVIP[${AA_IP[aai]}]}" ] && AAU[$aai]=1; done
    pa "aa · önceki satırlar"
    sgl_elig
    pa "aa · izinsiz tekiller"; pc "aa izinli IP" "${#AA_IP[@]}"
    rv_add() {   # TÜR CIDR WL_ETİKETİ "izinli indisleri" - EK_JSON  (5. parametre kullanılmıyor: izinsiz tekilli karışık grup satırı kalktı)
        local js="" x n=0 nb=0 t=0 aa=0 bl=" " tl=0
        # satırın zamanı (İşaretlendi) = kontrol süresindeki İLK kayıt; IP listesindeki t son kayıt (satır notunda "Son kayıt: … (ne zaman)").
        # Satır, izinli IP'lerin son kaydı pencerede kaldıkça durur: düşme anı = en son kayıt + REVIEW_DAYS ("drop"; panel bunu yazar —
        # önce satırın ilk kaydından hesaplıyordu, geçmiş bir tarih yazarken satır listede duruyordu)
        for x in $4; do n=$((n + 1)); aa=$((aa + 1)); { [ "$t" -eq 0 ] || [ "${AA_T0[x]:-${AA_T[x]}}" -lt "$t" ]; } && t=${AA_T0[x]:-${AA_T[x]}}; [ "${AA_T[x]:-0}" -gt "$tl" ] && tl=${AA_T[x]}; [[ "$bl" == *" ${AA_IP[x]%.*} "* ]] || bl+="${AA_IP[x]%.*} "; done
        aa_ipj $4; js="$REPLY"
        set -f; local -a ba=($bl); set +f; nb=${#ba[@]}
        local cmj=""; [ -n "${aalc:-}" ] && { jstr "$aalc"; cmj=",\"wlc\":$REPLY"; }   # izin satırındaki yorum
        jstr "$3"
        review+=("{\"t\":$t,\"type\":\"$1\",\"cidr\":\"$2\",\"wl\":$REPLY$cmj,\"aa\":$aa,\"n\":$n,\"subnets\":$nb,\"total\":$n,\"drop\":$(( tl + REVIEW_DAYS * 86400 )),\"ips\":[$js]$6}")
        rtext+=("$(printf '%-18s %s · %s izinli' "$2" "$1" "$aa")")
    }
    # a) izin kaydına göre
    for aai in "${!AA_IP[@]}"; do [ -n "${AAU[$aai]}" ] && continue; aaw=${AA_W[aai]}; [ "$aaw" -ge 0 ] && [ "${WL_HI[aaw]}" -gt "${WL_LO[aaw]}" ] && AAG[$aaw]+=" $aai"; done
    for aaw in "${!AAG[@]}"; do
        read -r -a aaa <<< "${AAG[$aaw]}"; [ "${#aaa[@]}" -ge 2 ] || continue
        aac="${WL_TXT[aaw]##*: }"; [[ "$aac" =~ $CIDR4_RE ]] || continue
        [ -n "${seen[$aac]}" ] && continue; ign_covers "$aac" && continue; seen[$aac]=1
        aalc="${WL_CM[aaw]}"
        rv_add allow_grp "$aac" "${WL_TXT[aaw]}" "${aaa[*]}" "" ""; aalc=""
        for aai in "${aaa[@]}"; do AAU[$aai]=1; done
    done
    pa "aa · a) izin kaydı"
    # d) kalanlar tek IP
    for aai in "${!AA_IP[@]}"; do
        [ -n "${AAU[$aai]}" ] && continue
        aac="${AA_IP[aai]}"; [ -n "${seen[$aac]}" ] && continue; ign_covers "$aac" && continue; seen[$aac]=1
        aal="${AA_S[aai]}"; aalc=""; [ "${AA_W[aai]}" -ge 0 ] && { aal="${WL_TXT[${AA_W[aai]}]}"; aalc="${WL_CM[${AA_W[aai]}]}"; }
        # sunucu IP'sinin denediği hesaplar satırda değil: durum çıktısının "accts" haritasında (denemeler önbelleği, IP kartıyla aynı);
        # önce burada her istekte posta günlükleri yeniden taranıyordu (sunucuda ölçüldü: 1,04 sn)
        rv_add allow_ban "$aac" "$aal" "$aai" "" ",\"bk\":\"${AA_K[aai]}\",\"cnt\":${AA_N[aai]},\"full\":${AA_F[aai]:-0}"; aalc=""
    done
    # Kısmi banı yetmeyen aralık: kısmi ban konduktan sonra kapalı olmayan servislere gelen saldırılar blok (/24) ya da ağ
    # (/16 ve daha geniş) eşiğine ulaştı — tekiller tek tek banlanıyor ama aralık o servislere açık
    # Öteki satırlar gibi Kontrol edilecekler penceresine bağlı: yalnız kısmi bandan sonra VE son REVIEW_DAYS içinde konan
    # tekiller sayılır; o sürede yeni ihlal gelmezse satır düşer (önce bandan sonraki bütün tekiller sayılıyordu, csf.deny'de
    # duran eski tekiller yüzünden satır hiç düşmeyebiliyordu). Aktif banlar'daki "bandan sonra" bilgisi bütün geçmişi tutar.
    pa "aa · d) tek IP"
    prof rv_aa_rows
    local rvwin=$(( now - REVIEW_DAYS * 86400 )) pao pws pjs pso=""
    # bütün tekiller (kalıcı + geçici) bir kez: her kısmi ban için binlerce satırı bash'te yeniden üretmek pahalıydı
    [ "${#PSINCE[@]}" -gt 0 ] && pso="$aj_in"      # kısmi ban satırlarında üretilen girdinin aynısı (tekiller + ban geçmişi)
    # Satır = adres: bir adresin birden çok durumu olabilir (şüpheli ağ + açık servis + ban altında ihlal). İkinci satır açılmaz; sonraki
    # durum, adresin var olan satırına ad verilmiş nesne olarak eklenir ("po" açık servis, "ub" ban altında ihlal) ve panel bütün
    # durumları aynı satırda gösterir. Önce ikinci durum "bu adresin satırı var" diye atlanıyordu (kayıt görünmüyordu).
    rv_attach() {   # CIDR AD NESNE_ALANLARI → 0: adresin satırına eklendi; 1: satırı yok (çağıran kendi satırını açar)
        local ri
        [ -n "${seen[$1]}" ] || return 1
        for ri in "${!review[@]}"; do
            [[ "${review[ri]}" == *"\"cidr\":\"$1\""* ]] || continue
            review[ri]="${review[ri]%\}},\"$2\":{$3}}"; return 0
        done
        return 1
    }
    for aac in "${!PSINCE[@]}"; do
        pao=0; [ -n "${PB_D[$aac]}" ] && pao=$(LC_ALL=C date -d "${PB_D[$aac]}" +%s 2>/dev/null || echo 0)
        pws=$(( pao > rvwin ? pao : rvwin ))
        cidr_range "$aac" || continue
        attack_json "$R_LO" "$R_HI" "$pws" "${PB_S[$aac]}" <<< "$pso"
        pjs="$REPLY"
        aan=$(grep -oE ':[0-9]+' <<< "$pjs" | tr -d ':' | awk '{ s += $1 } END { print s + 0 }')
        part_thr "$aac"; [ "$aan" -ge "$REPLY" ] || continue
        ign_covers "$aac" && continue
        pws="\"svc\":\"${PB_S[$aac]}\",\"extra\":\"${PB_X[$aac]}\",\"since\":$pjs,\"n\":$aan,\"last\":$ATK_LAST"
        rv_attach "$aac" po "$pws" || { seen[$aac]=1; review+=("{\"t\":$(( ATK_FIRST > 0 ? ATK_FIRST : now )),\"type\":\"part_open\",\"cidr\":\"$aac\",$pws,\"drop\":$(( ATK_LAST + REVIEW_DAYS * 86400 ))}"); }
        rtext+=("$(printf '%-18s %s · %s' "$aac" "part_open" "$aan")")
    done
    # Ban altında ihlal (cov_decide "under"; sgl_elig → SGL_U): bir kapsama servisi kapatırken sonradan banlanan tekiller. Aralık
    # kapsamasında (tam / geçici / kısmi ban) aralık başına bir satır; geniş kapsamada (sağlayıcı / ülke banı, kiralık liste) IP başına
    # bir satır — izinli IP satırları gibi: satırın adresi her zaman bir IP ya da aralık (IP kartı, Sustur, satıra git aynı çalışır).
    # Pencere öteki satırlarla aynı: banı son REVIEW_DAYS içinde olan tekiller. Alanlar olayla (under_events) aynı: ck, cn, cm, tcp,
    # udp, since, n, csfr, ips; ek: last (son ban). Aynı adresin başka satırı varsa (şüpheli ağ, açık servis) ikinci satır açılmaz
    # (panelde satır = adres): aynı alanlar o satıra "ub" nesnesi olarak eklenir, panel ikinci rozeti ve notu oradan çizer.
    sgl_elig; csfr_wins
    local uip ukey ut urk uj uq usv ubj uri; local -A URK=() URI=() URT=() URL=() URC=() URR=() UCD=() UCS=()
    # geçici banı bitmiş tekiller (1.16.61): ban geçmişinde pencere içinde başlamış geçici banlar da aynı kararla (cov_decide, ban anı)
    # satıra girer; önce satır yalnız şu an duran banlardan kuruluyordu, lfd'nin geçici banı bitince düşüyordu. Kalıcı tekili ya da
    # şimdiki geçici banı olan IP'nin kaydı oradan gelir. UXU yalnız bu liste için: olay (under_events) SGL_U'yu okur, yinelenmez
    local -A UXT=() UXN=() UXU=(); local uxa
    while IFS='|' read -r uip uq ut; do ut="${ut#e:}"; [[ "$ut" =~ ^[0-9]+$ ]] && [ "$ut" -ge "$rvwin" ] || continue
        [ -n "${SGL_U[$uip]+x}" ] || [ -n "${SINGLE_NOTE[$uip]+x}" ] || [ -n "${TEL_NOTE[$uip]+x}" ] || [ -n "${INEFF[$uip]+x}" ] && continue
        [ "$ut" -gt "${UXT[$uip]:-0}" ] && { UXT[$uip]=$ut; UXN[$uip]="$uq"; }
    done < <(bl_tlines "$rvwin")
    if [ "${#UXT[@]}" -gt 0 ]; then cov_prep UXN "${!UXN[@]}"
        for uip in "${!UXT[@]}"; do cov_decide "$uip" "${UXN[$uip]}" "${UXT[$uip]}"; [ "$REPLY" = under ] && UXU[$uip]="$COV_T0|$COV_KEY"; done; fi
    for uip in "${!SGL_U[@]}" "${!UXU[@]}"; do
        uxa="${SGL_U[$uip]:-${UXU[$uip]}}"; ukey="${uxa#*|}"; cov_parts "$ukey"
        if [ -n "${SINGLE_NOTE[$uip]+x}" ]; then ut="${SGL_T[$uip]:-0}"; uq="${SINGLE_NOTE[$uip]}"; elif [ -n "${UXT[$uip]+x}" ]; then ut="${UXT[$uip]}"; uq="${UXN[$uip]}"; else ut="${TEL_T[$uip]:-0}"; uq="${TEL_NOTE[$uip]}"; fi
        [ "$ut" -ge "$rvwin" ] || continue
        ign_covers "$uip" && continue
        case "$CVK" in ban|temp|part) urk="$CVN"; ign_covers "$urk" && continue ;; *) urk="$uip" ;; esac
        URK[$urk]="$uxa"; URI[$urk]+=" $uip"
        { [ -z "${URT[$urk]}" ] || [ "$ut" -lt "${URT[$urk]}" ]; } && URT[$urk]=$ut
        [ "$ut" -gt "${URL[$urk]:-0}" ] && URL[$urk]=$ut
        # sebepler olayla (under_events) aynı işlevlerden: CSF yeniden yüklenmesi, CDN arkasındaki site
        csfr_hit "$ut" && { URC[$urk]=$(( ${URC[$urk]:-0} + 1 )); [ "$REPLY" -gt "${URR[$urk]:-0}" ] && URR[$urk]=$REPLY; }
        cdn_hit "$uip" "$uq" && { UCD[$urk]=$(( ${UCD[$urk]:-0} + 1 )); [[ ", ${UCS[$urk]}, " == *", $REPLY, "* ]] || UCS[$urk]+="${UCS[$urk]:+, }$REPLY"; }
    done
    for urk in $(printf '%s\n' "${!URK[@]}" | sort -V); do
        [ -n "$urk" ] || continue
        cov_parts "${URK[$urk]#*|}"; uj=""; aan=0
        for uip in $(printf '%s\n' ${URI[$urk]} | sort -V); do
            aan=$((aan + 1)); [ "$aan" -le 40 ] || continue
            if [ -n "${SINGLE_NOTE[$uip]+x}" ]; then ut="${SGL_T[$uip]:-0}"; uq="${SINGLE_NOTE[$uip]}"; elif [ -n "${UXT[$uip]+x}" ]; then ut="${UXT[$uip]}"; uq="${UXN[$uip]}"; else ut="${TEL_T[$uip]:-0}"; uq="${TEL_NOTE[$uip]}"; fi
            usv="${COV_K[$uip]:-other}"; if [ "$usv" = repeat ]; then perm_cls "$uip"; usv="${REPLY:-repeat}"; fi
            short_reason "$uq" "$uip"; jstr "$REPLY"; uq="$REPLY"; jstr "${OWN_L[${uip%.*}]}"
            uj+="${uj:+,}{\"ip\":\"$uip\",\"host\":\"\",\"why\":$uq,\"svc\":\"$usv\",\"t\":$ut,\"owner\":$REPLY,\"asn\":\"${OWN_A[${uip%.*}]}\",\"cc\":\"${OWN_C[${uip%.*}]}\",\"pfx\":\"${OWN_P[${uip%.*}]}\"}"
        done
        jstr "${UCS[$urk]}"; uri="$REPLY"; jstr "$CVN"
        ubj="\"ck\":\"$CVK\",\"cn\":$REPLY,\"cm\":\"$CVM\",\"tcp\":\"$CVT\",\"udp\":\"$CVU\",\"since\":${URK[$urk]%%|*},\"n\":$aan,\"last\":${URL[$urk]},\"csfr\":${URC[$urk]:-0},\"cr_t\":${URR[$urk]:-0},\"cr_iv\":$(( CW_IV / 60 )),\"cdn\":${UCD[$urk]:-0},\"cdn_s\":$uri,\"total\":$aan,\"ips\":[$uj]"
        # adresin satırı varsa ona eklenir ("seen" olup satırı düşmüş adres kendi satırını alır)
        rv_attach "$urk" ub "$ubj" || { seen[$urk]=1; review+=("{\"t\":${URT[$urk]},\"type\":\"under_ban\",\"cidr\":\"$urk\",$ubj,\"drop\":$(( ${URL[$urk]} + REVIEW_DAYS * 86400 ))}"); }
        rtext+=("$(printf '%-18s %s · %s' "$urk" "under_ban" "$aan")")
    done
    prof review_allowban
    # Bir önceki pencerede (REVIEW_DAYS gün daha geride) kaç FARKLI blok/ağ işaretlenmişti: kartın haftalık
    # değişimi aynı ölçüyle (olay sayısı değil, farklı kayıt sayısı) karşılaştırılsın.
    rv_win() {   # A B → [A, B) aralığında işaretlenen farklı blok/ağ sayısı (olay kaydı + sayaçtaki eski kayıtlar)
        local rw1="$1" rw2="$2" rs1 rs2
        printf -v rs1 '%(%Y-%m-%d)T' "$rw1"; printf -v rs2 '%(%Y-%m-%d)T' "$rw2"
        { [ -r "$EVENTS_FILE" ] && awk -v a="$rw1" -v b="$rw2" -v wt="\"type\":\"($EV_WARN_TYPES)\"" '
                   match($0, /"t":[0-9]+/) { t = substr($0, RSTART + 4, RLENGTH - 4) + 0 }
                   t >= a && t < b && $0 ~ wt && match($0, /"cidr":"[0-9.\/]+"/) { print substr($0, RSTART + 8, RLENGTH - 9) }' "$EVENTS_FILE"
               [ -r "$SAYAC_FILE" ] && awk -v a="$rs1" -v b="$rs2" '$2 >= a && $2 < b {
                   k = $1
                   if (k ~ /^WARN16_/)           { sub(/^WARN16_/, "", k);      print k ".0.0/16" }
                   else if (k ~ /^WARNPFX_/)     { print substr(k, 9) }
                   else if (k ~ /^WARN_TEMP16_/) { sub(/^WARN_TEMP16_/, "", k); print k ".0.0/16" }
                   else if (k ~ /^WLSKIP_/)      { sub(/^WLSKIP_/, "", k);      print k (index(k, "/") ? "" : ".0/24") } }' "$SAYAC_FILE"; } | sort -u | grep -c .
    }
    local rprev rwin="" wd
    rprev=$(rv_win $(( now - 2 * REVIEW_DAYS * 86400 )) $(( now - REVIEW_DAYS * 86400 )))
    # özet kartı: son 7 gün ve ondan önceki 7 gün (30 da hesaplanır; panel kartlarda 7 kullanır)
    for wd in 7 30; do
        rwin+="${rwin:+,}\"$wd\":[$(rv_win $(( now - wd * 86400 )) $(( now + 1 ))),$(rv_win $(( now - 2 * wd * 86400 )) $(( now - wd * 86400 )))]"
    done

    prof review_win
    fi   # ── KARAR sonu (İzlenenler, Kontrol edilecekler) ──
    # Yoksayılanlar
    local ignored=() itext=()
    if [ -r "$IGNORE_FILE" ]; then
        local is
        while read -r c u b is _; do
            [[ "$c" =~ $CIDR4_RE ]] || continue
            [[ "$u" < "$TODAY" ]] && continue
            # yoksayma zamanı: satırın 4. alanı (1.15.3+); eski satırda olay kaydındaki son "yoksayıldı" olayından
            [[ "$is" =~ ^[0-9]+$ ]] || is=$(grep -F "\"type\":\"manual_ignore\",\"cidr\":\"$c\"" "$EVENTS_FILE" 2>/dev/null | tail -n 1 | grep -oE '^\{"t":[0-9]+' | grep -oE '[0-9]+$')
            jstr "$b"; ignored+=("{\"cidr\":\"$c\",\"until\":\"$u\",\"by\":$REPLY${is:+,\"since\":$is}}")
            itext+=("$(printf '%-18s → %s (%s)' "$c" "$u" "$b")")
        done < "$IGNORE_FILE"
    fi

    local recent=()
    # IP listeleri olmadan: sayaçlar ve "yeni" çubuğu için yeter; IP'li kayıtları Geçmiş --events ile sayfa sayfa alır,
    # aktif/izlenen blokların ban kaydı ise aşağıdaki evx'te tam gelir
    [ -r "$EVENTS_FILE" ] && mapfile -t recent < <(grep -v '"type":"run"' "$EVENTS_FILE" | grep -E '^\{"t":[0-9]+,.*\}$' | tail -n 300 | ev_strip_ips)
    # olay kaydından önceki işler (günlükten; bir kez hesaplanıp saklanır)
    [ -f "$LOGHIST_FILE" ] || loghist_build
    if [ -s "$LOGHIST_FILE" ]; then
        local lh=()
        mapfile -t lh < <(grep -E '^\{"t":[0-9]+,.*\}$' "$LOGHIST_FILE")
        recent=("${lh[@]}" "${recent[@]}")
    fi

    prof recent_loghist
    local owners=() tops=() btops=() imj='{"present":false}' daily="" dstart=0 runsj='{"n24":0,"first":0,"list":[]}'
    if [ "$SPK" = 1 ]; then   # ── KARAR: sahipler, sıralamalar, Imunify, grafik, tur geçmişi ──
    # Sahipler (önbellekten; yukarıda yüklendi), en çok saldıran ağlar, son 30 günün günlük etkinliği
    local owners=() pfx_seen=() dstart daily=""
    for p in $( { deny_prefixes; pending_prefixes; listed_prefixes; } | sort -u); do
        # sorgulanıp sağlayıcı çıkmayan blok (Team Cymru boş cevap: aralık duyurulmuyor) "-" ile: panel "henüz bilinmiyor"dan ayırır
        if [ -z "${OWN_A[$p]}" ]; then [ -n "${OWN_L[$p]+x}" ] && [ -z "${OWN_OLD[$p]+x}" ] && owners+=("\"$p\":[\"-\",\"\",\"\"]"); continue; fi
        # 4. alan duyurulan aralık (Cymru, OWN_P): liste menüleri de IP kartı gibi "Duyurulan aralığı banla" sunsun (1.15.90; önce yalnız
        # IP kartı biliyordu, menüde yoktu — kullanıcı fark etti)
        jstr "${OWN_N[$p]}"; owners+=("\"$p\":[\"${OWN_A[$p]}\",\"${OWN_C[$p]}\",$REPLY,\"${OWN_P[$p]}\"]")
    done
    prof owners
    asn_top 500                    # tam liste (panel kısa gösterir, ister genişletir)
    local tops=() a nm cc g bl sg den cl sv la dj
    if [ -n "$ASN_TOP" ]; then
        while IFS='|' read -r a nm cc g bl sg den cl cs sv la aw; do
            [[ "$la" =~ ^[0-9]+$ ]] || la=0; [[ "$aw" =~ ^[0-9]+$ ]] || aw=0; [[ "$cl" =~ ^[0-9]+$ ]] || cl=0; dj=false; [ "$den" = 1 ] && dj=true   # satır başına alt süreç yok
            jstr "${AWHY[$a]:-}"; local wj="$REPLY"
            jstr "$nm"; tops+=("{\"asn\":\"$a\",\"name\":$REPLY,\"why\":$wj,\"cs\":\"$cs\",\"svc\":\"$sv\",\"last\":$la,\"cc\":\"$cc\",\"groups\":$g,\"blocks\":$bl,\"singles\":$sg,\"w\":$aw,\"cloud\":$cl,\"denied\":$dj}")
        done <<< "$ASN_TOP"
    fi
    prof asn_top
    asn_top 500 blocks reuse       # aynı satırlar, blok sayısına göre (yeniden hesaplanmaz)
    prof asn_top_blocks
    local btops=()
    if [ -n "$ASN_TOP" ]; then
        while IFS='|' read -r a nm cc g bl sg den cl cs sv la aw; do
            [[ "$cl" =~ ^[0-9]+$ ]] || cl=0; dj=false; [ "$den" = 1 ] && dj=true
            jstr "${AWHY[$a]:-}"; local wj="$REPLY"
            jstr "$nm"; btops+=("{\"asn\":\"$a\",\"name\":$REPLY,\"why\":$wj,\"cs\":\"$cs\",\"cc\":\"$cc\",\"groups\":$g,\"blocks\":$bl,\"singles\":$sg,\"cloud\":$cl,\"denied\":$dj}")
        done <<< "$ASN_TOP"
    fi
    local imj='{"present":false}' itops=() icnt rs r1 rn rj
    if imunify_top 500; then
        if [ -n "$IM_TOP" ]; then
            while IFS='|' read -r a nm cc icnt rs; do
                rj=""
                for r1 in ${rs//,/ }; do rn="${r1##*:}"; [[ "$rn" =~ ^[0-9]+$ ]] || rn=0; rj+="${rj:+,}[\"${r1%:*}\",$rn]"; done
                jstr "$nm"; itops+=("{\"asn\":\"$a\",\"name\":$REPLY,\"cc\":\"$cc\",\"count\":$icnt,\"reasons\":[$rj]}")
            done <<< "$IM_TOP"
        fi
        local IFS=,
        imj="{\"present\":true,\"total\":$IM_TOTAL,\"known\":$IM_KNOWN,\"t\":$IM_T,\"top\":[${itops[*]}]}"
        unset IFS
    fi
    prof imunify
    dstart=$(date -d "$(date -d '29 days ago' +%Y-%m-%d) 00:00" +%s)
    # Günlük etkinlik: olay kaydı + olay kaydı başlamadan önceki günler için csf.deny'deki grup
    # tarihleri ve sayaçtaki tarihli kayıtlar. Aynı olay iki kaynakta da varsa (tür + blok + gün)
    # bir kez sayılır.
    local dlist="" di dd dfiles=()
    for di in $(seq 29 -1 0); do printf -v dd '%(%Y-%m-%d)T' $(( now - di * 86400 )); dlist+="${dlist:+,}$dd"; done   # printf %T: alt süreç yok
    [ -r "$EVENTS_FILE" ] && dfiles+=("$EVENTS_FILE")
    [ -r "$SAYAC_FILE" ] && dfiles+=("$SAYAC_FILE")
    daily=$(printf '%s' "$ghist" | awk -v s="$dstart" -v dl="$dlist" -v evf="$EVENTS_FILE" -v syf="$SAYAC_FILE" "$AWK_EVC"'
        BEGIN { nd = split(dl, D, ","); for (k = 1; k <= nd; k++) DI[D[k]] = k - 1 }
        function put(L, key, d) {
            if (d < 0 || d > 29 || ((L, key, d) in U)) return
            U[L, key, d] = 1; C[substr(L, 1, 1), d]++
        }
        FILENAME == evf {
            if (!match($0, /"t":[0-9]+/)) next; t = substr($0, RSTART + 4, RLENGTH - 4) + 0; if (t < s) next
            if (!match($0, /"type":"[a-z0-9_]+"/)) next; ty = substr($0, RSTART + 8, RLENGTH - 9)
            c = ""; if (match($0, /"cidr":"[0-9.\/]+"/)) c = substr($0, RSTART + 8, RLENGTH - 9)
            L = evcls(ty, c)
            if (L != "") put(L, c, int((t - s) / 86400))
            next
        }
        FILENAME == syf {
            if (!($2 in DI)) next; d = DI[$2]
            if ($1 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/) put("T", $1 ".0/24", d)
            else if ($1 ~ /^WARN16_/)      put("W1", substr($1, 8) ".0.0/16", d)
            else if ($1 ~ /^WARNPFX_/)     put("W1", substr($1, 9), d)
            else if ($1 ~ /^WARN_TEMP16_/) put("W2", substr($1, 13) ".0.0/16", d)
            else if ($1 ~ /^WLSKIP_/)      put("S", substr($1, 8) (index($1, "/") ? "" : ".0/24"), d)
            next
        }
        NF == 3 { put($2 == "promoted" ? "P" : "A", $3, int(($1 - s) / 86400)) }   # grup: eklenme tür cidr
        END { split("A T P W S", keys, " ")
              for (k = 1; k <= 5; k++) { line = ""
                  for (d = 0; d < 30; d++) line = line (d ? "," : "") (C[keys[k], d] + 0)
                  printf "\"%s\":[%s]%s", keys[k], line, (k < 5 ? "," : "") } }' "${dfiles[@]}" -)
    [ -z "$daily" ] && daily='"A":[],"T":[],"P":[],"W":[],"S":[]'
    prof daily
    # Son turlar (durum bandı): son 36 turun [zaman, süre]'si, son 24 saatteki tur sayısı, ilk tur
    local runsj='{"n24":0,"first":0,"list":[]}'
    if [ -r "$EVENTS_FILE" ]; then
        # p7/t7: 7 gün önceki (ya da daha yeni ilk) turun liste doluluğu — özet kartlarındaki haftalık değişim için
        runsj=$(grep '"type":"run"' "$EVENTS_FILE" | awk -v c=$(( now - 86400 )) -v w=$(( now - 7 * 86400 )) -v w30=$(( now - 30 * 86400 )) '
            { t = 0; d = 0
              if (match($0, /"t":[0-9]+/))   t = substr($0, RSTART + 4, RLENGTH - 4) + 0
              if (match($0, /"dur":[0-9]+/)) d = substr($0, RSTART + 6, RLENGTH - 6) + 0
              if (NR == 1) f = t; if (t >= c) n++; T[NR] = t; D[NR] = d
              # turu uzatan işler: yenilemeler (jobs), csf -r (sayı, ms), lfd yeniden başlatma
              J[NR] = match($0, /"jobs":"[a-z0-9,:\/]*"/) ? substr($0, RSTART + 8, RLENGTH - 9) : ""
              R[NR] = match($0, /"csfr":[0-9]+/) ? substr($0, RSTART + 7, RLENGTH - 7) + 0 : 0
              RM[NR] = match($0, /"csfr_ms":[0-9]+/) ? substr($0, RSTART + 10, RLENGTH - 10) + 0 : 0
              LR[NR] = match($0, /"lfdr":[0-9]+/) ? substr($0, RSTART + 7, RLENGTH - 7) + 0 : 0
              RX[NR] = match($0, /"csfr_t":[0-9]+/) ? substr($0, RSTART + 9, RLENGTH - 9) + 0 : 0
              SP[NR] = match($0, /"steps":"[a-z0-9,:]*"/) ? substr($0, RSTART + 9, RLENGTH - 10) : ""   # 2 saniyeyi aşan bölümler
              if (!got && t >= w && match($0, /"perm_used":[0-9]+/)) {
                  p7 = substr($0, RSTART + 12, RLENGTH - 12) + 0
                  if (match($0, /"temp_used":[0-9]+/)) t7 = substr($0, RSTART + 12, RLENGTH - 12) + 0; else t7 = -1
                  got = 1 }
              if (!got30 && t >= w30 && match($0, /"perm_used":[0-9]+/)) {
                  p30 = substr($0, RSTART + 12, RLENGTH - 12) + 0
                  if (match($0, /"temp_used":[0-9]+/)) t30 = substr($0, RSTART + 12, RLENGTH - 12) + 0; else t30 = -1
                  got30 = 1 } }
            END { # karşılaştırma yalnız dönemin başında (bir saat payla) kayıt varsa: yoksa en eski kayıtla kıyas "kurulumdan beri"
                  # diye gösteriliyordu, oysa o kayıt kurulum günü değil saklanan en eski tur
                  if (f > w + 3600) got = 0; if (f > w30 + 3600) got30 = 0
                  s = NR > 36 ? NR - 35 : 1; o = ""
                  for (i = s; i <= NR; i++) o = o (o != "" ? "," : "") "[" T[i] "," D[i] ",\"" J[i] "\"," R[i] "," RM[i] "," LR[i] "," RX[i] ",\"" SP[i] "\"]"
                  printf "{\"n24\":%d,\"first\":%d,\"p7\":%d,\"t7\":%d,\"p30\":%d,\"t30\":%d,\"list\":[%s]}", n, f, (got ? p7 : -1), (got ? t7 : -1), (got30 ? p30 : -1), (got30 ? t30 : -1), o }')
    fi
    fi   # ── KARAR sonu (sahipler, sıralamalar, Imunify, grafik, tur geçmişi) ──

    if [ "$JSON" = 1 ]; then
        local IFS=,
        local gqk="" gq=() gx
        if [ "$SPK" = 1 ]; then
            # ── KARAR BÖLÜMÜ: banlı sağlayıcılar, Sağlayıcılar sekmesi, ModSecurity metinleri, banların kayıtları, denenen hesaplar,
            # İzlenenler, Kontrol edilecekler. karar_save dosyaya yazar; durum isteği karar_load ile okur ──
            # sıralamalardan çıkarılan, CSF'te banlı sağlayıcılar (panel listenin altında gösterir)
            local bj="" ba bn
            asn_banned
            for ba in "${ASB_A[@]}"; do asn_name "AS$ba"; jstr "$REPLY"; bn="$REPLY"; asn_setn "AS$ba"; bnn="$REPLY"; cl_pol "as$ba"; bj+="${bj:+,}{\"asn\":\"$ba\",\"name\":$bn,\"how\":\"${ASB[$ba]}\",\"n\":$bnn,\"tcp\":\"$CP_T\",\"udp\":\"$CP_U\"}"; done
            for ba in "${CLB_A[@]}"; do asn_name "AS$ba"; jstr "$REPLY"; bj+="${bj:+,}{\"asn\":\"$ba\",\"name\":$REPLY,\"how\":\"cloud\",\"src\":\"${CLB_S[$ba]}\",\"n\":-1}"; done
            prof "asn_banned_json (banlı sağlayıcılar)"
            local prj; prov_json; prj="$REPLY"
            prof prov_json
            local msj=() msid
            # (burada IFS=, olduğu için liste satır satır okunur, kelimelere bölünmez)
            while read -r msid; do
                modsec_msg "$msid"; [ -n "$REPLY" ] && { jstr "$REPLY"; msj+=("\"$msid\":$REPLY"); }
            done < <( { cat "$EVENTS_FILE" "$CSF_VAR/csf.tempban" 2>/dev/null; grep -F 'mod_security' "$DENY_FILE" 2>/dev/null; } |
                      grep -oE 'mod_security \(id:[0-9]+\)' | grep -oE '[0-9]+' | sort -u | head -n 100)
            prof modsec
            # Aktif ve izlenen blokların banı koyduran son kayıt (IP'ler + sebepler): son 300 olaya girmeyen eski
            # bloklarda da panel IP'leri ve sebebi gösterebilsin. Yalnız bu bloklar → çıktı şişmez.
            local evx=() want
            want=$( { printf '%s\n' "${g_tok[@]}" "${!TG_TTL[@]}" "${!PB_P[@]}"; printf '%s\n' "${pending[@]}" | sed -n 's/.*"cidr":"\([0-9.\/]*\)".*/\1/p'; } | sort -u | paste -sd' ' -)
            [ -r "$EVENTS_FILE" ] && [ -n "$want" ] && mapfile -t evx < <(awk -v want="$want" -v bt="\"type\":\"($EV_BAN_TYPES)\"" '
                BEGIN { n = split(want, w, " "); for (i = 1; i <= n; i++) W[w[i]] = 1 }
                /"ips":\[\{/ && $0 ~ bt && match($0, /"cidr":"[0-9.\/]+"/) {
                    c = substr($0, RSTART + 8, RLENGTH - 9); if (c in W) L[c] = $0 }
                END { for (c in L) print L[c] }' "$EVENTS_FILE" | grep -E '^\{"t":[0-9]+,.*\}$')
            prof evx
            # Ayarlar → Eşikler: eşiğin etkisi panelde hesaplanmaz ("dist" çıktısı 1.15.86'da kalktı). Tam sonuç: deneme turu (--dry-run --set).
            # ekrandaki IP'lerin posta günlüğünde yanlış şifreyle denediği hesaplar (IP listeleri ve IP kartı bu haritadan okur)
            local -A AQ=(); local aj="" ax; local -a AXS=()
            mapfile -t AXS < <(printf '%s\n' "${groups[*]}" "${review[*]}" "${ignored[*]}" "${recent[*]}" | grep -oE '"(ip|cidr)":"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"' | cut -d'"' -f4 | sort -u)
            ACCT_RO=1; acct_need "${AXS[@]}"          # panel: önbelleği kurmaz (tur kurar)
            for ax in "${AXS[@]}"; do
                [ -n "${ACCTM[$ax]}" ] && [ -z "${AQ[$ax]}" ] && { AQ[$ax]=1; aj+="${aj:+,}\"$ax\":${ACCTM[$ax]}"; }
            done
            pa "dist accts"
            KJ="\"karar_v\":\"$VERSION\",\"karar_t\":$now,\"review_prev\":$(num "$rprev"),\"review_win\":{$rwin},\"runs\":$runsj,\"daily\":{\"start\":$dstart,$daily},\"owners\":{${owners[*]}},\"asn_top\":[${tops[*]}],\"blocks_top\":[${btops[*]}],\"imunify\":$imj,\"asn_banned\":[$bj],\"prov\":$prj,\"modsec\":{${msj[*]}},\"evx\":[${evx[*]}],\"accts\":{$aj},\"accts_t\":${ACCT_T:-0},\"pending\":[${pending[*]}],\"review\":[${review[*]}]"
            # durum kayıtlarına (sts) giren karar adresleri: Kontrol edilecekler satırları (IP'leriyle) ve izlenen birimler
            gqk=$( { printf '%s\n' "${review[@]}" | grep -oE '"(cidr|ip)":"[0-9./]+"' | cut -d'"' -f4
                     for gx in "${pending[@]}"; do [[ "$gx" =~ \"cidr\":\"([0-9./]+)\" ]] && printf '%s\n' "${BASH_REMATCH[1]}"; done; } | paste -sd' ' -)
            karar_save "$KJ" "$gqk"
            [ "${STATUS_PART:-}" = karar ] && return 0
        else gqk="$KQ"; fi
        srv_tz
        # tz / tzo: panel saatleri sunucu saatiyle yazar (mail, günlük, csf.deny yorumları ve cron ile aynı saat)
        printf '{"ok":true,"version":"%s","lang":"%s","now":%s,"tz":"%s","tzo":%s,"running":%s,' "$VERSION" "$MSG_LANG" "$now" "$TZN" "$TZO" "$running"
        health_check
        prof health_check
        printf '"enabled":%s,' "$([ "$ENABLED" = 0 ] && echo false || echo true)"
        printf '"health":{"csf":"%s","lfd":"%s","lfd_age":%s},"expire":{"days":%s,"auto":%s},"repeat_min":%s,' "$H_CSF" "$H_LFD" "${H_LFDAGE:--1}" "$(num "$BLOCK_EXPIRE_DAYS")" "$([ "$BLOCK_EXPIRE_AUTO" = 1 ] && echo true || echo false)" "$(( REPEAT16_MIN < REVIEW_DAYS ? REPEAT16_MIN : REVIEW_DAYS ))"
        printf '"config":{"t24":%s,"t24p":%s,"t16":%s,"tpfx":%s,"tt24":%s,"retention":%s,"review_days":%s,"lookup":%s,"svc_fail":%s,"cloud_fail":%s,"active_days":%s,"spfx":%s,"s16":%s,"widb":%s,"lwarn":%s},' \
            "$(num "$RULE_B24_PERM_N")" "$(num "$RULE_B24_PERM_DNDN")" "$(num "$RULE_N16_ALL_N")" "$(num "$RULE_PFX_ALL_N")" "$(num "$RULE_B24_SAME_N")" \
            "$(num "$WATCH_DAYS")" "$(num "$REVIEW_DAYS")" "$([ "$LOOK_INIT" = 1 ] && echo true || echo false)" \
            "$(num "$SVC_FAIL_DAYS")" "$(num "$CLOUD_FAIL_DAYS")" "$(num "$BLOCK_ACTIVE_DAYS")" \
            "$(num "$RULE_PFX_ALL_SUB")" "$(num "$RULE_N16_ALL_SUB")" "$(wid_on && num "$RULE_WID_BITS" || echo 0)" "$(num "$LIST_WARN_PCT")"   # spfx / s16: üst seviyelerin alt birim eşiği (Terimler)
        printf '"usage":{"perm":[%s,%s],"temp":[%s,%s]},' "$(num "$pc")" "$limit" "$(num "$tc")" "$tlimit"
        printf '"last_run":%s,' "${last:-null}"
        jstr "$cronm"; printf '"cron_min":%s,"evtypes":{"ban":"%s","ips":"%s","warn":"%s","new":"%s","health":"%s","fail":"%s"},' "$REPLY" "$EV_BAN_TYPES" "$EV_IPS_TYPES" "$EV_WARN_TYPES" "$EV_NEW_TYPES" "$EV_HEALTH_TYPES" "$EV_FAIL_TYPES"
        local wq=0; web_quic && wq=1       # panelin "Web kapalı mı" kararı motorla aynı ölçütle (UDP 443 yalnız HTTP/3 dinleniyorsa)
        # servis → TCP portları TEK TANIMDAN (svc_ports; T-2, 1.15.148): panelin kendi port tablosu (SVC_TCP) kalktı, bütün servisler
        # buradan. ssh / smtp / mread sunucudan okunur (sshd -T, Exim / Dovecot'un dinlediği portlar); eski anahtarlar (min, sync, mout,
        # wout) eski kayıtları okumak için
        local svj="" svk
        # svclu: "servis kapalı mı" kararının istediği UDP portları (svc_uports: DNS 53; web 443 yalnız HTTP/3 dinleniyorsa) — panel
        # bu kuralı kendisi yazıyordu (svcLiveUdp içinde sabit 53 / 443): aynı kural iki yerde (S4, 1.17.11)
        local svu="" svl=""; for svk in web ssh ftp cp smtp mread dns min sync mout wout; do svc_ports "$svk"; svj+="\"$svk\":\"$REPLY\","; svc_wudp "$svk"; [ -n "$REPLY" ] && svu+="${svu:+,}\"$svk\":\"$REPLY\""
            svc_uports "$svk"; [ -n "$REPLY" ] && svl+="${svl:+,}\"$svk\":\"$REPLY\""; done
        printf '"svcp":{%s"quic":%s},"svcpu":{%s},"svclu":{%s},' "$svj" "$wq" "$svu" "$svl"
        # ev_start: olay kaydının ilk satırının zamanı — panel, kaydı olmayan eski ban / izleme için "kayıt şu tarihte başladı" der
        local evs; evs=$(head -c 200 "$EVENTS_FILE" 2>/dev/null | sed -n '1s/^{"t":\([0-9]*\).*/\1/p')
        printf '"cron_interval":%s,"ev_start":%s,' "$(cron_interval "$cronm")" "$(num "$evs")"
        prof header
        printf '"dports":["%s","%s"],' "$(conf_val CC_DENY_PORTS_TCP | tr -cd '0-9,:')" "$(conf_val CC_DENY_PORTS_UDP | tr -cd '0-9,:')"
        local ccw; ccw=$(conf_val CC_DENY | LC_ALL=C tr '[:lower:]' '[:upper:]' | tr -cd 'A-Z0-9,')
        printf '"ccd":"%s",' "$ccw"
        # listelerdeki her öğenin ve menülerinin önerdiği üstlerin (blok /24, ağ /16) TEK DURUM KAYDI (obj_state, 1.15.142): panelin
        # "zaten kapalı mı" kararları ve liste etiketleri bundan okur. Ham: her istekte (karar bölümündeki adresler karar dosyasından)
        while read -r gx; do [ -n "$gx" ] && gq+=("$gx"); done < <( {
            printf '%s\n' "${groups[@]}" "${ignored[@]}" "${recent[@]}" 2>/dev/null | grep -oE '"(cidr|ip)":"[0-9./]+"' | cut -d'"' -f4
            [ -n "$gqk" ] && tr ' ' '\n' <<< "$gqk"     # burada IFS=,: boşluklu liste sözcüklere bölünmez, tr ile satıra
            printf '%s\n' "${!SINGLE_NOTE[@]}"; tb_load; printf '%s\n' "${!TB_IP[@]}"     # tekil ve geçici banlar (Geçmiş / IP kartı menüleri)
          } | awk -F'[./]' 'NF >= 4 { print; if (NF == 4 || $5 + 0 > 24) print $1 "." $2 "." $3 ".0/24"; if (NF == 4 || $5 + 0 > 16) print $1 "." $2 ".0.0/16" }' | sort -u)
        prof "sts listesi"      # etikette sayı yok: ölçek bekçisi 1 ↔ 3 kat koşuyu etiketle eşler
        st_prep
        prof "sts st_prep"
        # alan adı "sts": "now" zaten sunucunun saati (ilk denemede ezdi, panelin tarih hesabı çöktü)
        printf '"sts":{%s},' "$(printf '%s\n' "${gq[@]}" | obj_state | awk -F'\t' 'NF >= 3 { printf "%s\"%s\":%s", (n++ ? "," : ""), $1, $3 }')"
        prof "sts obj_state"
        # ELLE İZİNLER (1.16.24): panelden verilen izinler — csf.allow'da "csf_autogroup: elle izin (kim) - not - tarih", csf.tempallow'da
        # "zaman|IP|port|yön|süre|csf_autogroup: elle geçici izin (kim) - not". Yorum dili kaydın yazıldığı günün diliyle (ikisi de tanınır)
        local alw
        alw=$(awk -v now="$(date +%s)" "$AWK_DEP"'
            function js(x) { gsub(/\\/, "\\\\", x); gsub(/"/, "\\\"", x); return "\"" x "\"" }
            FILENAME ~ /csf\.allow$/ && $1 ~ /^[0-9.]+(\/[0-9]+)?$/ && match($0, /# csf_autogroup: (elle izin|manual allow) \(/) {
                c = substr($0, RSTART + RLENGTH); by = c; sub(/\).*/, "", by); nt = c; sub(/^[^)]*\)/, "", nt); sub(/^ - /, "", nt)
                nt = deny_cut(nt)          # CSF tarafindan eklenen tarih: csf.deny ile ayni tek tanim (AWK_DEP)
                printf "%s{\"ip\":%s,\"k\":\"perm\",\"by\":%s,\"note\":%s}", (n++ ? "," : ""), js($1), js(by), js(nt); next }
            FILENAME ~ /tempallow$/ { split($0, f, "|"); if (!match(f[6], /csf_autogroup: (elle geçici izin|manual temporary allow) \(/)) next
                c = substr(f[6], RSTART + RLENGTH); by = c; sub(/\).*/, "", by); nt = c; sub(/^[^)]*\)/, "", nt); sub(/^ - /, "", nt)
                left = f[1] + f[5] - now; if (left < 0) left = 0
                printf "%s{\"ip\":%s,\"k\":\"temp\",\"by\":%s,\"note\":%s,\"left\":%d}", (n++ ? "," : ""), js(f[2]), js(by), js(nt), left }' \
            "$CSF_DIR/csf.allow" "$CSF_VAR/csf.tempallow" 2>/dev/null)
        printf '"allows":[%s],' "$alw"
        hr_json      # sağlık kaydı (1.16.18): süren arızalar — panelin sağlık bandı ve Sunucu gereksinimleri kartı bundan okur
        # karar bölümü (KJ, sonu "review") eski yerinde: groups ile ignored arası — alan sırası eski çıktıyla aynı kalır
        printf '"groups":[%s],%s,"ignored":[%s],"events":[%s],"hrec":%s}\n' \
            "${groups[*]}" "$KJ" "${ignored[*]}" "${recent[*]}" "$REPLY"
        prof dist_end; prof_dump
        return 0
    fi

    local x p=0 tp=0
    [ "$limit" -gt 0 ] && p=$(( pc * 100 / limit )); [ "$tlimit" -gt 0 ] && tp=$(( tc * 100 / tlimit ))
    echo "$(m "$M_S_TITLE" "$VERSION")"
    if [ "$running" = true ]; then echo "  $M_S_LAST: $M_S_RUNNING"
    elif [[ "$last" =~ \"t\":([0-9]+) ]]; then stamp_text "@${BASH_REMATCH[1]}"; echo "  $M_S_LAST: $REPLY"
    else echo "  $M_S_LAST: $M_S_NEVER"; fi
    echo "  $M_S_USAGE: $M_S_PERM $pc/$limit (%$p) · $M_S_TEMP $tc/$tlimit (%$tp)"
    status_section() { local title="$1"; shift; echo; echo "$title (${#@})"; [ $# -eq 0 ] && echo "  $M_S_NONE"; for x in "$@"; do echo "  $x"; done; }
    status_section "$(m "$M_S_REVIEW" "$REVIEW_DAYS")" "${rtext[@]}"
    status_section "$M_S_PENDING" "${ptext[@]}"
    status_section "$M_S_GROUPS" "${gtext[@]}"
    [ ${#itext[@]} -gt 0 ] && status_section "$M_S_IGNORED" "${itext[@]}"
    echo; echo "$M_S_RECENT"
    for x in "${recent[@]: -12}"; do
        [[ "$x" =~ \"t\":([0-9]+) ]] && t="${BASH_REMATCH[1]}"
        [[ "$x" =~ \"type\":\"([a-z0-9_]+)\" ]] && ty="${BASH_REMATCH[1]}"
        c=""; [[ "$x" =~ \"cidr\":\"([0-9./]+)\" ]] && c="${BASH_REMATCH[1]}"
        printf '  %s  %-13s %s\n' "$(stamp_text "@$t"; printf '%s' "$REPLY")" "$ty" "$c"
    done
    [ ${#recent[@]} -eq 0 ] && echo "  $M_S_NONE"
    return 0
}

# ── --lookup IP ─────────────────────────────────────────────────────────────
# Olay satırından "ips":[…] alanını çıkarır (dizgi içindeki köşeli parantez ve kaçışlar sayılmaz)
ev_strip_ips() {
    awk '{
        s = $0; out = ""
        while ((i = index(s, ",\"ips\":[")) > 0) {
            out = out substr(s, 1, i - 1); j = i + 8; d = 1; q = 0; n = length(s)
            while (j <= n && d > 0) {
                c = substr(s, j, 1)
                if (q) { if (c == "\\") j++; else if (c == "\"") q = 0 }
                else if (c == "\"") q = 1
                else if (c == "[") d++
                else if (c == "]") d--
                j++
            }
            s = substr(s, j)
        }
        print out s
    }'
}
# ── --events latest|after|before T N ───────────────────────────────────────
# Geçmiş sekmesi için olay kaydından bir sayfa (tur kayıtları hariç, IP'leriyle):
#   latest       → son N olay; more = daha eskisi var mı
#   before T     → zamanı ≤ T olan son N olay; more = daha eskisi var mı
#   after T      → zamanı ≥ T olan olaylar (en çok N); more = N'den fazlaydı (panel baştan yükler)
# Sınır saniyesi iki sayfada da yer alır (aynı saniyedeki olaylar kaybolmasın); panel tekrarı ayıklar.
# 4. değer Q (isteğe bağlı, 1.15.165 Geçmiş araması): yalnız eşleşen olaylar, bütün olay kaydında (panel yalnız son sayfaları tutar).
#   Eşleşme: satırda geçen metin (IP, aralık, AS numarası, sahip adı, ülke, sebep; büyük-küçük harf ayırmaz) ya da Q bir IP / CIDR ise
#   olayın herhangi bir adresiyle ("cidr", "ip") kesişmesi: 1.2.3.4 → 1.2.3.0/24 banı da, 1.2.3.0/24 → içindeki tekil olaylar da.
do_events() {
    local mode="${1:-latest}" t="${2:-0}" n="${3:-300}" q="${4:-}"
    if ! [[ "$mode" =~ ^(latest|after|before)$ ]] || ! [[ "$t" =~ ^[0-9]{1,12}$ ]] || ! [[ "$n" =~ ^[0-9]{1,4}$ ]] || [ "$n" -lt 1 ] || [ "$n" -gt 1000 ] ||
       [ "${#q}" -gt 256 ] || [[ "$q" == *[\"\\\`\$]* ]] || [[ "$q" =~ [[:cntrl:]] ]]; then
        echo '{"ok":false,"error":"bad_input"}'; return 2
    fi
    { [ -r "$EVENTS_FILE" ] && grep -v '"type":"run"' "$EVENTS_FILE" | grep -E '^\{"t":[0-9]+,.*\}$'; } |
    AG_EVQ="$q" awk -v m="$mode" -v T="$t" -v N="$n" '
        function ipn(s,  p) { split(s, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        function rng(s,  r, b) { split(s, r, "/"); b = (r[2] == "" ? 32 : r[2] + 0); LO = ipn(r[1]); LO -= LO % 2 ^ (32 - b); HI = LO + 2 ^ (32 - b) - 1 }
        function hit(line,  s, x) {
            if (Q == "") return 1
            if (index(tolower(line), Q)) return 1
            if (!QIP) return 0
            s = line
            while (match(s, /"(cidr|ip)":"[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+(\/[0-9]+)?"/)) {
                x = substr(s, RSTART, RLENGTH); sub(/^"(cidr|ip)":"/, "", x); sub(/"$/, "", x)
                rng(x); if (LO <= QHI && HI >= QLO) return 1
                s = substr(s, RSTART + RLENGTH)
            }
            return 0
        }
        BEGIN { Q = tolower(ENVIRON["AG_EVQ"]); gsub(/^ +| +$/, "", Q)
                if (Q ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+(\/([0-9]|[12][0-9]|3[0-2]))?$/) { rng(Q); QLO = LO; QHI = HI; QIP = 1 } }
        !hit($0) { next }
        { match($0, /^\{"t":[0-9]+/); et = substr($0, 6, RLENGTH - 5) + 0
          if (m == "before" && et > T) next
          if (m == "after" && et < T) next
          c++; L[c % N] = $0 }
        END { k = c < N ? c : N
              printf "{\"ok\":true,\"more\":%s,\"events\":[", (c > N ? "true" : "false")
              for (i = c - k + 1; i <= c; i++) printf "%s%s", (i > c - k + 1 ? "," : ""), L[i % N]
              print "]}" }'
}
# ── Elle /16 ya da /24 banının kapsayacakları ─────────────────────────────
# Onay penceresi (--inside) ve ban eylemi aynı taramayı kullanır: pencerede görülen, silinenle aynıdır.
#   IN_COVER  aralığı zaten kapsayan kalıcı ban (kendisi ya da daha genişi)
#   IN_BLK    içindeki eklenti blok banları · IN_OTH başka kaynaklı aralıklar · IN_PORT port sınırlı satırlar (dokunulmaz)
#   IN_SGL    tekiller · IN_SGLD do not delete işaretli tekiller
#   Kapsananlar kaldırılırken bütün kalıcı satırlar (do not delete ve başka aralıklar dahil) silinir ve
#   RESTORE_DIR'de saklanır: ban kaldırılırken istenirse eski hâlleriyle geri yüklenir.
#   IN_TMP    geçici listedeki IP'ler ve aralıklar · IN_WATCH izlenen /24'ler (izleme her durumda biter)
#   IN_EVJ    olay kaydına giden kanıt: tekil ve geçici IP'ler, ban sebepleriyle (en çok 40) · IN_EVN toplam
inside_scan() {  # CIDR
    local lo hi i x ip t tip port dir to note line pcm
    local -A seen=() pf=()
    cidr_range "$1" || return 1
    lo=$R_LO; hi=$R_HI
    IN_COVER=""; IN_BLK=(); IN_OTH=(); IN_SGL=(); IN_SGLD=(); IN_TMP=(); IN_WATCH=(); IN_EVJ=(); IN_EVN=0; IN_PFX=(); IN_PORT=(); IN_PORTC=(); IN_OWNP=(); IN_PSVC=""; IN_PEXTRA=""; IN_TNOTE=(); IN_TEND=()
    local cw=-1    # kapsayanlardan en genişi kazanır (kendi /24 banı + onu kapsayan /16 varken sonuç dosya sırasına bağlıydı)
    for i in "${!DC_LO[@]}"; do
        if (( DC_LO[i] <= lo && DC_HI[i] >= hi )); then
            (( DC_HI[i] - DC_LO[i] > cw )) && { IN_COVER="${DC_TXT[i]}"; cw=$(( DC_HI[i] - DC_LO[i] )); }
            continue
        fi
        (( DC_LO[i] >= lo && DC_HI[i] <= hi )) || continue
        line="${DLINE[${DC_TXT[i]}]}"
        [ -n "$line" ] || continue                       # Include edilen dosyadaki satır: eklenti silemez, sayılmaz
        case "$line" in *Auto-grouped*|*csf_autogroup:*) IN_BLK+=("${DC_TXT[i]}") ;; *) IN_OTH+=("${DC_TXT[i]}") ;; esac
        x="${DC_TXT[i]%/*}"; pf[${x%.*}]=1
    done
    for ip in $(printf '%s\n' "${!SINGLE_NOTE[@]}" | sort -V); do
        ip2int "$ip"; (( REPLY >= lo && REPLY <= hi )) || continue
        if is_dnd "${SINGLE_NOTE[$ip]}"; then IN_SGLD+=("$ip"); else IN_SGL+=("$ip"); fi
        pf[${ip%.*}]=1
        short_reason "${SINGLE_NOTE[$ip]}" "$ip"; inside_ev "$ip" "$REPLY"
    done
    tb_load
    local ti
    for ti in "${!TB_A[@]}"; do
        tip="${TB_A[ti]}"; note="${TB_C[ti]}"
        [ -z "${seen[$tip]}" ] || continue
        cidr_range "$tip" 2>/dev/null || continue
        (( R_LO >= lo && R_HI <= hi )) || continue
        seen[$tip]=1; IN_TMP+=("$tip"); IN_TNOTE[$tip]="$note"; IN_TEND[$tip]=${TB_E[ti]}
        x="${tip%/*}"; pf[${x%.*}]=1
        if [[ "$tip" != */* ]] && [ -z "${SINGLE_NOTE[$tip]+x}" ]; then short_reason "$note" "$tip"; inside_ev "$tip" "$REPLY"; fi
    done
    # IN_WATCH bütün sayaç satırları (ban konunca hepsi temizlenir); IN_WATCHA yalnız izleme süresi içindekiler (kart "izleniyor"
    # der; turun ölçütü, süresi dolan satır turun sonunda silinir)
    IN_WATCHA=()
    while read -r x xd _; do
        # izleme anahtarı: blok "a.b.c" ya da aralığın CIDR'i (1.16.5); listeler CIDR tutar. Sorgulanan aralığın KENDİ izlemesi içerik
        # değildir (kartın izleme satırı)
        local xc
        if [[ "$x" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then xc="$x.0/24"; elif [[ "$x" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]]; then xc="$x"; else continue; fi
        [ -z "${seen[w$x]}" ] && cidr_range "$xc" 2>/dev/null || continue
        (( R_LO >= lo && R_HI <= hi )) || continue; [ "$R_LO" = "$lo" ] && [ "$R_HI" = "$hi" ] && [[ "$x" == */* ]] && continue
        seen[w$x]=1; IN_WATCH+=("$xc"); [[ "$x" == */* ]] || pf[$x]=1
        [[ "$xd" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [[ ! "$xd" < "$(watch_cut "$x")" ]] && IN_WATCHA+=("$xc")
    done < <(cat "$SAYAC_FILE" 2>/dev/null)
    # port sınırlı satırlar (tcp|in|d=22|s=…): tam ban değil, dokunulmaz; pencere bilgi olarak gösterir
    while IFS= read -r line; do
        adv_parse "$line" || continue
        adv_wide "$ADV_CIDR" && continue
        cidr_range "$ADV_CIDR" || continue
        (( R_LO >= lo && R_HI <= hi )) || continue
        if [[ "$line" == *"# csf_autogroup:"* ]]; then         # eklentinin kısmi banı (bölünmüş satırlar tek kayıt)
            [ -n "${seen[p$ADV_CIDR]}" ] && continue
            seen[p$ADV_CIDR]=1; IN_OWNP+=("$ADV_CIDR")
            if [ "$ADV_CIDR" = "$1" ]; then
                [[ "$line" =~ $RE_SV ]] && IN_PSVC="${BASH_REMATCH[1]}"
                [[ "$line" =~ $RE_PO ]] && IN_PEXTRA="${BASH_REMATCH[1]}"
            fi
        else IN_PORT+=("$ADV_CIDR $ADV_PROTO ${ADV_PORTS:-*}"); pcm=""; [[ "$line" == *"#"* ]] && pcm="${line#*# }"; IN_PORTC+=("$pcm"); fi   # portc: satırın yorumu (kim koydu, sebep, tarih)
    done < <(grep -F '|' "$DENY_FILE" 2>/dev/null | grep -v '^[[:space:]]*#')
    IN_PFX=("${!pf[@]}")
    return 0
}
restore_file() { REPLY="$RESTORE_DIR/${1//\//_}"; }   # CIDR → saklanan satırların dosyası
# Ban sebebinden servis: LFD sebebi servisi söyler ("(sshd) … [LF_SSHD]"); tanınmayanlar "other", port taraması "scan",
# LFD'nin tekrar eden saldırganı kalıcıya alması (PERMBLOCK) "repeat" — servis değil, öneri oranına girmez.
# Panelde aynı kural ag.js'teki svcOfReason'da (Kontrol edilecekler için) — birini değiştirirsen ötekini de değiştir.
AWK_CLS='function cls(r,  lf) {
    r = tolower(r)
    gsub(/ \([a-z][a-z]\/[^)]*\)/, "", r)          # "(us/united states/mail.smtp.example)" — ülke ve rDNS servis değildir
    if (r ~ /permblock/) return "repeat"         # LFD: çok geçici ban almış IP kalıcıya alındı (servisi söylemez)
    if (r ~ /mod_?security|lf_modsec/) return "web"   # ModSecurity yalnız web trafiğinde çalışır; kural mesajı yanıltmasın
    if (r ~ /port ?scan|ps_limit|lf_distattack/) return "scan"
    # lfd "yoksayıldı" satırı uygulama ön eki yazmaz ("Failed SSH login from IP - ignored"): metinden tanınır
    if (r ~ /failed ssh login/) return "ssh"
    if (r ~ /failed smtp auth/) return "smtp"
    if (r ~ /failed (pop3|imap) login/) return "mread"
    if (r ~ /failed ftp login/) return "ftp"
    if (r ~ /sshd|lf_sshd/) return "ssh"
    if (r ~ /ftpd|lf_ftpd|lf_distftp/) return "ftp"
    if (r ~ /cpanel|cpaneld|whm|webmail|lf_cpanel|webmin|lf_webmin|directadmin/) return "cp"
    if (r ~ /smtpauth|lf_smtpauth|lf_distsmtp|sasl/) return "smtp"          # SMTP AUTH: istemci Exim portuna bağlanır
    if (r ~ /imapd|pop3d|lf_pop3d|lf_imapd|dovecot|courier/) return "mread"
    if (r ~ /exim|lf_eximsyntax/) return "smtp"
    if (r ~ /named|lf_dns/) return "dns"
    # yazılım adları web olduğunu kendisi söyler (elle yazılmış "WordPress user enumeration attack" da web)
    if (r ~ /htpasswd|lf_htaccess|lf_apache|apache|nginx|litespeed|wordpress|wp-|xmlrpc|joomla|login\.php/) return "web"
    # iki anlamlı sözcükler (spam, smtp, relay, dns, http, 404) yalnız lfd satırında servis söyler ("lfd:" ön eki, "(sshd)" gibi
    # uygulama etiketi, [LF_…]); elle yazılmış "spam" açıklaması posta da web formu da olabilir: "diğer" (önce "Gelen posta")
    lf = (r ~ /lfd|lf_[a-z]|\([a-z0-9_]+\)/)
    if (lf && r ~ /smtp|relay|spam/) return "smtp"
    if (lf && r ~ /dns/) return "dns"
    if (lf && r ~ /http|404/) return "web"
    return "other"
}'
part_thr() {     # CIDR|IP → REPLY = kısmi banı yetmeyen aralığın eşiği: /24 ve daha dar (tek IP = /32) blok eşiği, daha geniş ağ eşiği.
    # Tur bildirimi (part_open_events) ve Kontrol edilecekler satırı ikisi de bunu kullanır (önce ikisinde ayrı kopya vardı ve tek IP
    # hedefinde "${c#*/}" IP'nin kendisini verip [ -ge ] sözdizimi hatasıyla ağ eşiğine düşüyordu)
    local b=32; [[ "$1" == */* ]] && b="${1#*/}"
    if [ "$b" -ge 24 ]; then REPLY=$RULE_B24_PERM_N; else REPLY=$RULE_N16_ALL_N; fi
}
attack_json() {  # LO HI [SONRA_EPOCH ATLANACAK_SERVİSLER] < "ip|sebep[|e:epoch]" → REPLY = {"ssh":12,…}
    # her IP bir kez; SONRA verilirse yalnız o zamandan sonra konan banlar (tekilde nottaki tarih, geçicide epoch).
    # ATK_LAST = sayılan banların en yenisinin zamanı (epoch; bilinmiyorsa 0) — Kontrol edilecekler'in düşme tarihi için
    # ATK_FIRST = sayılan banların en eskisinin zamanı (0: hiçbirinin zamanı bilinmiyor) — açık servis satırının İşaretlendi zamanı
    # tekrar banin (PERMBLOCK) servisi onceki gecici banindan: aralik karti (inside_attacks) boyle sayiyordu, burasi "tekrar banlanan"
    # diye sayiyordu → acik servis satiri ile kart ayni araligin servislerini farkli yaziyordu (1.16.70)
    local pcf; perm_svm; pcf="$REPLY"
    REPLY=$(awk -F'|' -v lo="$1" -v hi="$2" -v se="${3:-0}" -v skip=",${4}," -v ex="$INEFF_S" -v pc="${pcf:-/dev/null}" "$AWK_DEP$AWK_CLS"'
        function ipn(a,  p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        BEGIN { while ((getline l < pc) > 0) { split(l, x, " "); PC[x[1]] = x[2] } }
        $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && !($1 in S) && !index(ex, " " $1 " ") {
            v = ipn($1); if (v < lo || v > hi) next
            if (se > 0) { if ($3 ~ /^e:/) { if (substr($3, 3) + 0 <= se + 0) next } else { d = deny_t($2); if (d <= 0 || d <= se + 0) next } }
            S[$1] = 1; k = cls($2); if (k == "repeat" && ($1 in PC)) k = PC[$1]; if (index(skip, "," k ",")) next; C[k]++
            if ($3 ~ /^e:/) t = substr($3, 3) + 0
            else { t = deny_t($2); if (t < 0) t = 0 }
            if (t > L) L = t
            if (t > 0 && (F1 == 0 || t < F1)) F1 = t }
        END { o = ""; for (k in C) o = o (o == "" ? "" : ",") "\"" k "\":" C[k]; print "{" o "}|" (F1 + 0) "|" (L + 0) }')
    ATK_LAST="${REPLY##*|}"; REPLY="${REPLY%|*}"
    ATK_FIRST="${REPLY##*|}"; REPLY="${REPLY%|*}"
    [[ "$ATK_LAST" =~ ^[0-9]+$ ]] || ATK_LAST=0
    [[ "$ATK_FIRST" =~ ^[0-9]+$ ]] || ATK_FIRST=0
    [ -n "$REPLY" ] || REPLY="{}"
}
inside_attacks() { # CIDR → REPLY = {"ssh":12,"web":3,…}: aralıktaki IP'lerin ban sebeplerinden servis başına saldıran IP
    # sayısı; IN_ATKIPS = {"ssh":[{"ip","why"},…],…} (kartta sayı tıklanınca o servisin IP'leri). Kaynaklar: kalıcı listedeki
    # tekiller, geçici banlar, içteki banların olay kaydındaki IP sebepleri, ban geçmişi. Her IP bir kez, izinli IP'nin işlemeyen
    # banı yok; PERMBLOCK'un servisi tekil listesiyle aynı yoldan (perm_cls_load: ban geçmişi).
    local c="$1" ip x want="" lo hi k why
    IN_ATKIPS="{}"; IN_TRY="{}"
    cidr_range "$c" || { REPLY="{}"; return; }
    lo=$R_LO; hi=$R_HI
    for x in "${IN_BLK[@]}" "${IN_OTH[@]}" "${IN_OWNP[@]}" "$c"; do want+=" $x"; done
    for x in "${IN_WATCH[@]}"; do want+=" $x"; done
    local -a AL=() rp=()
    mapfile -t AL < <(awk -F'|' -v lo="$lo" -v hi="$hi" -v ex="$INEFF_S" "$AWK_CLS"'
        function ipn(a,  p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && !($1 in S) && !index(ex, " " $1 " ") {
            v = ipn($1); if (v < lo || v > hi) next
            S[$1] = 1; print $1 "|" cls($2) "|" $2 "|" $3 }' < <(
        for ip in "${IN_SGL[@]}" "${IN_SGLD[@]}"; do printf '%s|%s\n' "$ip" "${SINGLE_NOTE[$ip]}"; done
        for ip in "${!IN_TNOTE[@]}"; do [[ "$ip" == */* ]] || printf '%s|%s\n' "$ip" "${IN_TNOTE[$ip]}"; done
        # içteki ban ve izleme kayıtlarının son IP listesi (o bloklar banlanırken silinen tekillerin sebepleri burada)
        [ -r "$EVENTS_FILE" ] && awk -v want="$want" "$AWK_EVO"'
            BEGIN { n = split(want, w, " "); for (i = 1; i <= n; i++) W[w[i]] = 1 }
            /"ips":\[\{/ && match($0, /"cidr":"[0-9.\/]+"/) { k = substr($0, RSTART + 8, RLENGTH - 9); if (k in W) L[k] = $0 }
            END { for (k in L) { EVR = L[k]
                    while (ev_obj()) { why = ev_why(EVO); gsub(/\|/, " ", why); print EVIP "|" why } } }' "$EVENTS_FILE"
        # ban geçmişi: süresi dolmuş geçici ve listeden kalkmış kalıcı banlar (şu anki banlar ve olay kaydı önce gelir, onlar kazanır)
        bl_load; printf '%s\n' "$BLV" | sort -t'|' -k3,3nr | awk -F'|' 'NF >= 5 { print $1 "|" $5 "|" $3 }'))   # en yeni kaydı önce (zamanı kartta)
    for x in "${AL[@]}"; do IFS='|' read -r ip k _ <<< "$x"; [ "$k" = repeat ] && rp+=("$ip"); done
    [ ${#rp[@]} -gt 0 ] && perm_cls_load "${rp[@]}"
    local -A CN=() CJ=() ASN=()
    local bt sv
    for x in "${AL[@]}"; do
        IFS='|' read -r ip k why bt <<< "$x"
        [ "$k" = repeat ] && [ -n "${PERM_CLS[$ip]}" ] && k="${PERM_CLS[$ip]}"
        ASN["$ip|$k"]=1
        CN[$k]=$(( ${CN[$k]:-0} + 1 ))
        [ "${CN[$k]}" -le 256 ] || continue
        [[ "$bt" =~ ^[1-9][0-9]*$ ]] || bt=""      # yalnız ban geçmişinden gelen IP'de: son banının başlangıcı (kartta tarihi)
        short_reason "$why" "$ip"; jstr "$REPLY"; CJ[$k]+="${CJ[$k]:+,}{\"ip\":\"$ip\",\"why\":$REPLY${bt:+,\"t\":$bt}}"
    done
    # GÜNLÜKTEKİ DENEMELER İHLAL DEĞİL (1.16.63; kullanıcı kararı): ihlal = lfd'nin banladığı IP. Eşiğin altında kalıp hiç banlanmamış
    # IP'nin hatalı girişleri servis sayımına (attacks / attack_ips) GİRMEZ — 1.16.61 katıyordu, "6 ihlal var, niye banlanmadı" diye
    # okunuyordu. Ayrı alan: IN_TRY = {"servis": o servisi deneyen IP sayısı} (banlı olsun olmasın; izinli IP hariç). Ban penceresi
    # bunu "günlüklerdeki hatalı girişler" diye ayrı satırda söyler; tablosu Etkisini ölç'te
    local -A AWL=() TN=(); local ax; local IFS=$' \t\n'
    local -a AR=(); mapfile -t AR < <(acct_range "$lo" "$hi")
    if [ "${#AR[@]}" -gt 0 ]; then
        while read -r ax; do [ -n "$ax" ] && AWL[$ax]=1; done < <(printf '%s\n' "${AR[@]%%|*}" | wl_ff_ips)
        for x in "${AR[@]}"; do ip="${x%%|*}"; sv="${x#*|}"
            [ -n "${AWL[$ip]}" ] || [ -n "${INEFF[$ip]+x}" ] && continue
            for k in ${sv//,/ }; do [[ "$k" =~ ^[a-z]+$ ]] && TN[$k]=$(( ${TN[$k]:-0} + 1 )); done
        done
    fi
    IN_TRY=""; for k in "${!TN[@]}"; do IN_TRY+="${IN_TRY:+,}\"$k\":${TN[$k]}"; done; IN_TRY="{$IN_TRY}"
    REPLY=""; IN_ATKIPS=""
    for k in "${!CN[@]}"; do REPLY+="${REPLY:+,}\"$k\":${CN[$k]}"; IN_ATKIPS+="${IN_ATKIPS:+,}\"$k\":[${CJ[$k]}]"; done
    REPLY="{$REPLY}"; IN_ATKIPS="{$IN_ATKIPS}"
}
inside_ev() {    # IP SEBEP → IN_EVJ'ye ekle
    IN_EVN=$((IN_EVN + 1))
    [ "$IN_EVN" -le 256 ] || return 0   # olay kaydında 256'ya kadar (kaldırılanların hepsi geri yükleme kopyasında)
    local jw w="${2:-$M_H_NOREASON}"
    is_dnd "$w" && w=$(printf '%s' "$w" | sed -E 's/[[:space:]]*-?[[:space:]]*[Dd][Oo][[:space:]]+[Nn][Oo][Tt][[:space:]]+[Dd][Ee][Ll][Ee][Tt][Ee][[:space:]]*//')
    jstr "${w:-$M_H_NOREASON}"; jw="$REPLY"
    IN_EVJ+=("{\"ip\":\"$1\",\"why\":$jw}")
}
inside_owner() { # taranan aralığın sahibi: önbellekte bilinen ilk /24 (sorgu yapılmaz)
    local x
    OWN_LONG=""; OWN_ASN=""; OWN_CC=""
    for x in "$@" "${IN_PFX[@]}"; do
        [ -n "$x" ] || continue
        [ -n "${OWN_L[$x]}" ] && { own_clean "${OWN_L[$x]}"; OWN_LONG="$REPLY"; OWN_ASN="${OWN_A[$x]}"; OWN_CC="${OWN_C[$x]}"; return 0; }
    done
    return 0
}
do_inside() {    # CIDR → JSON (onay penceresi) ya da metin
    local c="$1" pfx24="" lst clo chi cbits="${1#*/}"
    if ! { [[ "$c" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.0\.0/16$ ]] || [[ "$c" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.0/24$ ]] ||
           [[ "$c" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/([89]|1[0-9]|2[0-9]|3[0-2])$ ]]; } || ! cidr_range "$c" || { ip2int "${c%/*}"; [ "$REPLY" != "$R_LO" ]; }; then
        # /8–/32: aralık kartı her öneki gösterir (tıklanan aralık neyse kart o); ban penceresi yalnız /16–/24'ü kullanır
        if [ "$JSON" = 1 ]; then echo '{"ok":false,"error":"bad_input"}'; else m "$M_BAD_TARGET" "$c"; echo; fi
        return 2
    fi
    clo=$R_LO; chi=$R_HI
    parse_deny "$DENY_FILE" 1
    owners_load
    inside_scan "$c"
    [[ "$c" == */24 ]] && pfx24="${c%.0/24}"
    inside_owner $pfx24
    # ülke/ASN banı (CC_DENY) aralığı zaten tamamen kapatıyorsa yeni banın etkisi olmaz. Blok kesin tek önekte
    # (duyurulan önekler /24'ten küçük olmaz); ağ (/16) ise yalnız duyurulan önek bütün ağı içeriyorsa kapalı sayılır.
    # LOOKUP kapalıysa sorulmaz, bilinmez.
    local ccd ccpd IN_CCP=""; geo_codes; ccd=" $GC_D "; ccpd=" $GC_P "       # ülke: CSF'in ayarı · sağlayıcı: eklentinin uygulanmış kuralı
    # blok penceresinin sahibi önbellekte yoksa tek çözücüden (önce yalnız CC_DENY doluyken soruluyordu: sahip satırı ülke banı
    # ayarına bağlıydı). Ağ (/16) için Team Cymru'nun en geniş öneki de soruluyordu, hiçbir yerde kullanılmıyordu (1.15.135'te silindi)
    [ -n "$pfx24" ] && [ -z "$OWN_LONG" ] && owner_lookup "$pfx24.1"
    if [ -z "$IN_COVER" ] && { [ "$ccd" != "  " ] || [ "$ccpd" != "  " ]; }; then
        # yalnız CSF'in kendi verisi (csf_geo_cover; IP kartı ve tur kararıyla aynı). CSF ülke / ASN kümesini bölge dosyasından doldurur
        # (csf.pl: "-e zone/$cc.zone" yoksa küme boş, kural hiçbir şeyi düşürmez; ölçüldü 2026-11-10): verisi olmayan kod kapatmaz.
        # Önce o durumda Cymru'nun ülke / ASN'i kullanılıyordu (kapanmayan aralık "kapalı" görünüyordu)
        local gc w; csf_geo_cover "$clo" "$chi" $ccd $ccpd; gc=" $REPLY "
        for w in $gc; do [[ "$ccd" == *" $w "* ]] && { IN_COVER="CC_DENY $w"; break; }; done
        if [ -z "$IN_COVER" ]; then for w in $gc; do [[ "$ccpd" == *" $w "* ]] && { IN_CCP="$w"; break; }; done; fi
    fi
    # beyaz liste: ban eylemindeki kontrolün aynısı (/24'te bloktaki IP'lerle, /16'da aralık çakışması)
    WL_HIT=""; WL_RETRY=0
    if [ -n "$pfx24" ]; then wl_check "$pfx24" "${ips24[$pfx24]:-$pfx24.1}"; else wl_range16 "${c%.*.*}" "$clo" "$chi"; fi
    if [ "$JSON" = 1 ]; then
        local o k
        jarr() { local a="" x; for x in "$@"; do a+="${a:+,}\"$x\""; done; REPLY="[$a]"; }
        o="{\"ok\":true,\"cidr\":\"$c\""
        jstr "$IN_COVER"; o+=",\"cover\":$REPLY"
        local cqf csrc=""
        if [ "$CLOUD_ON" = 1 ] && cqf=$(mktemp); then
            echo "r $clo $chi" > "$cqf"; csrc=$(cloud_cover "$cqf" | awk '{ print $2; exit }'); rm -f "$cqf"
            [ -n "$csrc" ] && { cl_pick "$csrc"; csrc="$REPLY"; }     # birden çok liste kapsıyorsa tek ad: en çok kapatan (IP kartıyla aynı seçim)
        fi
        if [ -n "$csrc" ]; then cl_pol "$csrc"; o+=",\"cloud\":\"$csrc\",\"cloud_mode\":\"$CP_K\",\"cloud_tcp\":\"$CP_T\",\"cloud_udp\":\"$CP_U\""; else o+=",\"cloud\":\"\""; fi
        # CSF blok listesi aralığın tamamını kapsıyorsa (her şey kapalı): bilgi — ban engellenmez (liste günlük değişir, kendi ban kalıcı)
        if bkl_range "$clo" "$chi"; then o+=",\"bkl\":\"$REPLY\""; else o+=",\"bkl\":\"\""; fi
        jstr "$WL_HIT"; o+=",\"wl\":$REPLY,\"wl_retry\":$([ "$WL_RETRY" = 1 ] && echo true || echo false)"
        jstr "$WL_PASS"; o+=",\"wlp\":$REPLY,\"wlp_n\":${WL_PASS_N:-0}"   # izni geçen izinli adresler: ban konunca geçmeye devam eder (wl_cut)
        jstr "$OWN_LONG"; o+=",\"owner\":$REPLY"
        # AbuseIPDB: kart açılınca SORULMAZ (blok sorgusu günde 100); anahtar varsa abk, önbellekte sonuç varsa abuse (düğme sorar)
        if abuse_on; then abuse_btoday; o+=",\"abk\":true,\"abt\":$REPLY,\"abm\":$ABUSE_BLK_MAX,\"abc\":$ABUSE_CACHE_H"; abuse_block "$c" cache && o+=",\"abuse\":$REPLY"; fi
        cidr_range "$c" && self_overlap "$R_LO" "$R_HI"; o+=",\"self\":\"$SELF_HIT\""
        jarr "${IN_BLK[@]}"; o+=",\"blocks\":$REPLY"
        jarr "${IN_OTH[@]}"; o+=",\"others\":$REPLY"
        jarr "${IN_PORT[@]}"; o+=",\"ports\":$REPLY"
        local pcj="" pcx; for pcx in "${IN_PORTC[@]}"; do jstr "$pcx"; pcj+="${pcj:+,}$REPLY"; done; o+=",\"portc\":[$pcj]"   # yorumlar serbest metin: kaçışlı
        jarr "${IN_OWNP[@]}"; o+=",\"own_partial\":$REPLY,\"partial_svc\":\"$IN_PSVC\",\"partial_extra\":\"$IN_PEXTRA\""
        ssh_ports; o+=",\"ssh\":\"$REPLY\""
        ftp_passive; o+=",\"ftp_pasv\":\"$REPLY\""
        inside_attacks "$c"; o+=",\"attacks\":$REPLY,\"attack_ips\":$IN_ATKIPS,\"tries\":$IN_TRY"
        # aralıktaki IP'lerin denediği hesaplar (posta, SSH, FTP, cPanel, web; IP kartıyla aynı kaynak): ban kararından önce, hatalı
        # girişler bir müşterinin kendi hesabına mı görülsün
        local aip aj="" al=()
        while IFS= read -r aip; do [ -n "$aip" ] && al+=("$aip"); done < <({ printf '%s\n' "${IN_SGL[@]}" "${IN_SGLD[@]}"; json_ips <<< "$IN_ATKIPS"; } | awk 'NF && !S[$0]++' | head -n 256)
        if [ "${#al[@]}" -gt 0 ]; then ACCT_RO=1; acct_need "${al[@]}"; for aip in "${al[@]}"; do [ -n "${ACCTM[$aip]}" ] && aj+="${aj:+,}\"$aip\":${ACCTM[$aip]}"; done; fi
        o+=",\"accts\":{$aj},\"accts_t\":${ACCT_T:-0}"
        # kısmi kapatan kod ve port listesi: ülkede CSF'in ortak listesi, sağlayıcıda kendi kuralı ("exc:" önekli = açık kalan portlar)
        local cpt2 cpu2; cpt2=$(conf_val CC_DENY_PORTS_TCP | tr -d ' '); cpu2=$(conf_val CC_DENY_PORTS_UDP | tr -d ' ')
        if [[ "$IN_CCP" =~ ^AS([0-9]+)$ ]]; then cl_pol "as${BASH_REMATCH[1]}"; cpt2="$CP_T"; cpu2="$CP_U"; [ "$CP_K" = exc ] && { cpt2="exc:$cpt2"; cpu2="exc:$cpu2"; }; fi
        o+=",\"ccport\":\"$IN_CCP\",\"ccp_tcp\":\"$cpt2\",\"ccp_udp\":\"$cpu2\""
        # aralık kartı: tekiller (ip, sebep, servis), en çok 40; PERMBLOCK'un servisi lfd günlüğünden
        local sj="" sx sn=0 sv sk; local -a spb=()
        for sx in "${IN_SGL[@]}" "${IN_SGLD[@]}"; do [[ "${SINGLE_NOTE[$sx]}" == *PERMBLOCK* ]] && spb+=("$sx"); done
        [ "${#spb[@]}" -gt 0 ] && perm_cls_load "${spb[@]}"
        for sx in "${IN_SGL[@]}" "${IN_SGLD[@]}"; do
            sn=$((sn + 1)); [ "$sn" -le 40 ] || break
            sv=$(awk -v r="${SINGLE_NOTE[$sx]}" "$AWK_CLS"' BEGIN { print cls(r) }')
            if [ "$sv" = repeat ]; then perm_cls "$sx"; sv="${REPLY:-repeat}"; fi
            short_reason "${SINGLE_NOTE[$sx]}" "$sx"; jstr "$REPLY"; sk="$REPLY"
            sj+="${sj:+,}{\"ip\":\"$sx\",\"why\":$sk,\"svc\":\"$sv\",\"dnd\":$(is_dnd "${SINGLE_NOTE[$sx]}" && echo true || echo false)}"
        done
        # geçici tek IP banları da listede (kalan süreyle): kart "1 geçici ban" diyor, Kontrol edilecekler satırı da o IP'yi
        # gösteriyordu, kartın listesinde yoktu
        local snow; snow=$(date +%s)
        for sx in "${IN_TMP[@]}"; do
            [[ "$sx" == */* ]] && continue; [ -n "${SINGLE_NOTE[$sx]+x}" ] && continue
            sn=$((sn + 1)); [ "$sn" -le 40 ] || break
            sv=$(awk -v r="${IN_TNOTE[$sx]}" "$AWK_CLS"' BEGIN { print cls(r) }')
            short_reason "${IN_TNOTE[$sx]}" "$sx"; jstr "$REPLY"; sk="$REPLY"
            sj+="${sj:+,}{\"ip\":\"$sx\",\"why\":$sk,\"svc\":\"$sv\",\"dnd\":false,\"temp\":$(( ${IN_TEND[$sx]:-0} > snow ? ${IN_TEND[$sx]:-0} - snow : 0 ))}"
        done
        o+=",\"sgl\":[$sj]"
        local ownf=false opn="" rcn=0
        if [ "$IN_COVER" = "$c" ] && [[ "$(deny_line "$c")" == *"csf_autogroup:"* ]]; then
            ownf=true
            opn=$(grep -F "csf_autogroup: exception for $c [" "$CSF_DIR/csf.allow" 2>/dev/null | head -n 1 | sed -n 's#.*\[svc=\([a-z,]*\)\(;ports=\([0-9a-z,/-]*\)\)\{0,1\}\].*#\1|\3#p')
            restore_file "$c"; [ -s "$REPLY" ] && rcn=$(grep -vc -e '^#' -e '^$' -e '^cnt|' "$REPLY")
        fi
        o+=",\"own_full\":$ownf,\"open\":\"${opn%%|*}\",\"open_extra\":\"$([ -n "$opn" ] && echo "${opn#*|}")\",\"restore\":$rcn"
        o+=",\"singles\":${#IN_SGL[@]},\"singles_dnd\":${#IN_SGLD[@]},\"temps\":${#IN_TMP[@]}"
        jarr "${IN_WATCHA[@]}"; o+=",\"watched\":$REPLY"
        # birimin seviye satırı (IP kartının o seviye satırıyla aynı kaynak: lv_pp). Seviye adresin genişliğinden (unit_lv); sayılmayan
        # bir aralıkta (duyurulan aralık olmayan /20 gibi) sayılar 0 gelir, kart satır yazmaz
        local ulv upp; unit_lv "$c"; ulv="$REPLY"; net_count
        case "$ulv" in
            b24) lv_pp B24 "$pfx24" ;;
            n16) lv_pp N16 "${c%.0.0/16}" ;;
            pfx) lv_pp PFX "$c" ;;
            *)   lv_pp WID "$c" ;;
        esac
        upp="$REPLY"; o+=",\"lvp\":{\"lv\":\"$ulv\",\"pp\":$upp}"
        # tek durum (obj_state): aralığın kendisi ve kartta görünen her IP (tekiller, geçiciler, ihlal edenler, panelin gönderdiği
        # Kontrol edilecekler / ban / izleme IP'leri: --states). Kartın hükmü ve IP tablosu yalnız bunu okur (önce kart kendisi hesaplıyordu:
        # geçici aralık banını ve kiralık listenin her şey kipini görmüyordu)
        st_prep; local stl sto="" sx2 sk2 sv2
        stl=$({ printf '%s\n' "$c" "${IN_SGL[@]}" "${IN_SGLD[@]}"; for sx2 in "${IN_TMP[@]}"; do [[ "$sx2" == */* ]] || printf '%s\n' "$sx2"; done
                json_ips <<< "$IN_ATKIPS"; [ -n "$IMP_STATES" ] && printf '%s\n' ${IMP_STATES//,/ }; } |
              awk 'NF && !S[$0]++' | head -n 400 | obj_state)
        while IFS=$'\t' read -r sk2 _ sv2; do
            [ -n "$sk2" ] || continue
            if [ "$sk2" = "$c" ]; then o+=",\"st\":$sv2"; else sto+="${sto:+,}\"$sk2\":$sv2"; fi
        done <<< "$stl"
        o+=",\"ipst\":{$sto}"
        # kapsayan csf.deny satırının kendisi (yorumu: neden, kim, ne zaman); eklenti dışı satırda kart başka hiçbir şey bilmiyordu
        # (1.16.55: 104.28.0.0/16 "kalıcı banlı (eklenti dışı satır)" deyip satırdaki "Cloudflare WARP - persistent scanner" notunu göstermiyordu)
        if [[ "$IN_COVER" == */* ]]; then local cl; cl="$(deny_line "$IN_COVER")"; [ -n "$cl" ] && { jstr "$cl"; o+=",\"cover_line\":$REPLY"; }; fi
        o+="}"
        echo "$o"; return 0
    fi
    echo "$c${OWN_LONG:+  ($OWN_LONG)}"
    [ -n "$IN_COVER" ] && echo "  $(m "$M_IN_COVER" "$IN_COVER")"
    echo "  $(m "$M_IN_SUM" ${#IN_BLK[@]} $(( ${#IN_SGL[@]} + ${#IN_SGLD[@]} )) ${#IN_SGLD[@]} ${#IN_TMP[@]} ${#IN_WATCH[@]} ${#IN_OTH[@]})"
    [ -n "$WL_HIT" ] && echo "  $(m "$M_IN_WL" "$WL_HIT")"
    return 0
}
# IP'yi ya da aralığı kapsayan CSF ülke / ASN banları CSF'in kendi verisinden: lfd'nin yazdığı bölge dosyası (zone/xx.zone,
# zone/asNNNN.zone); sağlayıcıda eklentinin uygulanmış listesi (geo_zone). Listesi / bölge dosyası olmayan kodun verisi yok sayılır.
# Aralık, kodun parçaları (bitişik olanlar birleştirilerek) onu baştan sona kapsıyorsa kapsanmış sayılır
# lfd'nin CC_IGNORE kararı — TEK KAYNAK (1.15.134). lfd.pl ignoreip: CC_IGNORE yalnız CC_LOOKUPS açıkken çalışır (kapalıysa lfd
# başlarken kapatır); ülke / ASN CSF'in kendi coğrafi verisinden ConfigServer::LookUpIP::iplookup(ip, 1) ile (ASN yalnız
# CC_LOOKUPS=3'te döner), eşleşme lfd'nin ifadesiyle ($config{CC_IGNORE} =~ /$cc/i). Ölçüldü WSL CSF 16.33 (lfd ~7790, LookUpIP.pm).
# Önce eklenti Team Cymru'nun ilk IP için verdiği ülke / ASN'e bakıyordu: lfd'den farklı karar verebiliyordu. CSF kitaplığı her
# çağrıda dosyaları taradığı için (~200 ms / süreç) sonuç dosyada önbellekli: imza CC_IGNORE + CC_LOOKUPS + Geo dosyalarının zamanı.
# IP… → CCI_HIT[ip] = eşleşen kod (yoksa boş), CCI_OK=0: CSF kitaplığı çağrılamadı (karar verilemedi)
declare -gA CCI_HIT=() CCI_SEEN=(); CCI_OK=1; CCI_SIG=""
CSF_LIB="${CSF_LIB:-/usr/local/csf/lib}"
csf_cc_ignore() {
    local ign lk p f sig ip h line; local -a q=()
    CCI_OK=1
    ign=$(conf_val CC_IGNORE | tr -d ' '); lk=$(conf_val CC_LOOKUPS | tr -d ' ')
    [ -n "$ign" ] && [ -n "$lk" ] && [ "$lk" != 0 ] || return 0
    f="$(dirname "$SAYAC_FILE")/ccignore"
    if [ -z "$CCI_SIG" ]; then
        CCI_SIG="$ign|$lk|$(stat -c %Y "$CSF_VAR"/Geo/* 2>/dev/null | sort | paste -sd, -)"
        if [ -r "$f" ] && [ "$(head -n 1 "$f")" = "$CCI_SIG" ]; then
            while IFS='|' read -r ip h; do CCI_SEEN[$ip]=1; [ -n "$h" ] && CCI_HIT[$ip]="$h"; done < <(tail -n +2 "$f")
        fi
    fi
    for ip in "$@"; do [ -n "${CCI_SEEN[$ip]:-}" ] || q+=("$ip"); done
    [ ${#q[@]} -gt 0 ] || return 0
    p=$(sed -n '1s/^#![[:space:]]*\([^[:space:]]*\).*/\1/p' "$CSF_BIN" 2>/dev/null); [[ "$p" == *perl* ]] || p=perl
    local out; out=$("$p" -I"$CSF_LIB" -MConfigServer::LookUpIP -e 'my $ign = shift;
        for my $ip (@ARGV) { my ($cc, $asn) = ConfigServer::LookUpIP::iplookup($ip, 1); ($asn) = split(/\s+/, defined $asn ? $asn : "");
            my $h = ""; if (defined $cc and length $cc and $ign =~ /$cc/i) { $h = $cc } elsif (defined $asn and length $asn and $ign =~ /$asn/i) { $h = $asn }
            print "$ip|$h\n" } print "OK\n"' "$ign" "${q[@]}" 2>/dev/null)
    [ "${out##*$'\n'}" = OK ] || [ "$out" = OK ] || { CCI_OK=0; return 0; }
    while IFS='|' read -r ip h; do [ "$ip" = OK ] && continue; CCI_SEEN[$ip]=1; [ -n "$h" ] && CCI_HIT[$ip]="$h"; done <<< "$out"
    [ "$DRY" = 1 ] && return 0
    { printf '%s\n' "$CCI_SIG"; for ip in "${!CCI_SEEN[@]}"; do printf '%s|%s\n' "$ip" "${CCI_HIT[$ip]:-}"; done; } > "$f.tmp.$$" 2>/dev/null && mv -f "$f.tmp.$$" "$f" || rm -f "$f.tmp.$$"
}
csf_geo_cover() {   # ALT ÜST KOD… → REPLY = aralığı kapsayan kodlar (boşlukla; verisi olmayan kodlar yok). GEO_ANY=1: aralığa değen kodlar
    local lo="$1" hi="$2" c z; local -a fz=(); shift 2
    for c in "$@"; do geo_zone "$c"; z="$REPLY"
        if [ -r "$z" ]; then fz+=("$z"); fi
    done
    REPLY=$( { [ ${#fz[@]} -gt 0 ] && awk -F'[./]' -v L="$lo" -v H="$hi" 'NF >= 4 && $1 ~ /^[0-9]+$/ { b = (NF == 5 ? $5 : 32); a = (($1 * 256 + $2) * 256 + $3) * 256 + $4
                    e = a + 2 ^ (32 - b) - 1; if (e >= L && a <= H) { f = FILENAME; sub(/.*\//, "", f); sub(/[.](zone|txt)$/, "", f); printf "%s %.0f %.0f\n", toupper(f), a, e } }' "${fz[@]}"
             } 2>/dev/null | sort -k1,1 -k2,2n | awk -v L="$lo" -v H="$hi" -v any="${GEO_ANY:-0}" '{ if ($1 != k) { k = $1; r[k] = L - 1 } if ($2 <= r[k] + 1 && $3 > r[k]) r[k] = $3 }
                    END { for (k in r) if (any == 1 || r[k] >= H) print k }' | sort | paste -sd' ' -)
}
# csf_geo_cover'ın toplu hâli (tur ve durum: birçok IP tek geçişte): IP… → GEOI[ip] = " KOD KOD " (CC_DENY / CC_DENY_PORTS'taki
# kodlardan CSF verisinde IP'yi kapsayanlar), GEO_HAS = " verisi olan kodlar " (verisi olmayan kodda Cymru'ya bakılır)
geo_ips_load() {
    declare -gA GEOI=(); GEO_HAS=" "
    local c z an="" ip codes; local -a fz=()
    local IFS=$' \t\n'; geo_codes; codes="$GC_D $GC_P"
    for c in $codes; do geo_zone "$c"; z="$REPLY"
        if [ -r "$z" ]; then fz+=("$z"); GEO_HAS+="$c "; fi
    done
    [ $# -gt 0 ] && [ "$GEO_HAS" != " " ] || return 0
    # eşleme ilk sekizliğe göre kovalanır (1.16.54): her IP yalnız kendi /8'ine düşen aralıklarla karşılaştırılır (önce her IP bütün
    # bölge / ASN aralıklarıyla: binlerce aralık × yüzlerce IP). Çıktı sırası aynı (kovadaki aralıklar okuma sırasıyla)
    # bölge / ASN aralıkları süreçte bir kez okunur (1.16.53): kapsama hazırlığı (cov_prep) her yeni IP kümesi için çağırıyor, her çağrı
    # bütün bölge dosyalarını yeniden okuyordu (canlıda dağınık yol iki seviyede açıkken iki kez, ~0,9 sn)
    if [ "${GEO_RK:-}" != "$codes|${fz[*]}|$an" ]; then
        GEO_RK="$codes|${fz[*]}|$an"
        GEO_RL=$( { [ ${#fz[@]} -gt 0 ] && awk -F'[./]' 'NF >= 4 && $1 ~ /^[0-9]+$/ { f = FILENAME; sub(/.*\//, "", f); sub(/[.](zone|txt)$/, "", f)
                b = (NF == 5 ? $5 : 32); a = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "R %s %.0f %.0f\n", toupper(f), a, a + 2 ^ (32 - b) - 1 }' "${fz[@]}"
            } 2>/dev/null )
    fi
    while read -r ip c; do GEOI[$ip]+=" $c "; done < <(
        { printf '%s\n' "$@" | sed 's/^/I /'; [ -n "$GEO_RL" ] && printf '%s\n' "$GEO_RL"; } | awk '$1 == "R" { n++; K[n] = $2; L[n] = $3 + 0; H[n] = $4 + 0
                for (o = int(L[n] / 16777216); o <= int(H[n] / 16777216); o++) B[o] = B[o] " " n; next }
            $1 == "I" { I[++m] = $2 }
            END { for (j = 1; j <= m; j++) { split(I[j], q, "."); v = ((q[1] * 256 + q[2]) * 256 + q[3]) * 256 + q[4]
                      c = split(B[q[1] + 0], ix, " ")
                      for (x = 1; x <= c; x++) { i = ix[x] + 0; if (v >= L[i] && v <= H[i] && !S[j, K[i]]++) print I[j], K[i] } } }')
}
# ── TEK DURUM (obj_state, 1.15.136) ─────────────────────────────────────────────────────────────────────────────────────────
# Bir nesnenin (tek IP ya da aralık) ŞU ANKİ koruma durumu tek yerde hesaplanır; IP kartı (--lookup), Etkisini ölç (--asn-impact),
# kaynak ayrıntısı (--src-ips), aralık kartı (--inside) ve durum çıktısı bu kaydı okur. Önce aynı soru motorda 6, panelde 12 yerde
# ayrı cevaplanıyordu (izinli + banlı IP kartta "izinli", Etkisini ölç'te "kalıcı banlı"; Imunify kara listesini yalnız Etkisini ölç
# görüyordu; kiralık listenin "her şey" kipi kartta "kısmi" …). Kaynaklar bir kez hazırlanır (st_prep), değerlendirme tek awk'tadır.
# Kayıt (JSON): {"e":"ban|part|alw|none", "k":[kapatanlar], "al":{izin}, "self":1, "w":"izleme günü", "ig":"susturma bitişi"}
#   kapatan: {"t":tür, "a":ad, "m":"all|ports", "tcp":"…", "udp":"…", "end":bitiş epoch (0 = kalıcı), "own":1 (eklentinin satırı)}
#   tür: ip (csf.deny tekil), cidr (csf.deny aralık), port (csf.deny port satırı), temp (csf.tempban; portlu satır m=ports),
#        cc / asn (CC_DENY: all, CC_DENY_PORTS: ports), cl (kiralık liste; kipi), bk (CSF blok listesi), imu (Imunify kuralı)
# Kurallar (STANDART.md "TEK DURUM"): izin banın önündedir (izinli + banlı = alw, kapatanlar yine listelenir: "ban işlemiyor"
# bulgusunun dayanağı); m=all kapatan varsa ban, yalnız m=ports kapatan varsa part. Geçici satır csf.tempban'da durdukça banlıdır
# (lfd kuralı ve satırı birlikte siler; ölçüldü 16.34). Imunify ayarından değil, kurulu kurallarından okunur (her entegrasyon
# biçiminde aynı): zincir INPUT_imunify360'tan yürünür; adres bir kümeye düşerse RETURN = CSF'e geçer (ne izin ne ban), ACCEPT
# portsuz = izin, ACCEPT yalnız bazı portlara ve sonra DROP = part, DROP / REJECT (ya da onlara giden zincir) = ban. Ölçüldü
# 2026-11-26 (lin, Imunify Firewall 8.16): beyaz liste kümeleri RETURN, kara liste imunify360_log_bl → NFLOG + DROP, gri liste
# WebShield portlarına ACCEPT sonra imunify360_log_gl → DROP.
ST_D=""
# İZİN SATIRLARI HAZIR VERİDEN (okuma yolu standardı, 1.18.4). Durum kaydının izin dosyası ("lo hi ff metin"; csf.allow ve Include'ları,
# csf.ignore, GLOBAL_*, DYNDNS, geçici izinler, Imunify'ın beyaz listesi, sunucunun kendi adresleri — lin'de 3.000'den çok kayıt) her
# istekte baştan kuruluyordu: dosyalar awk ile atamaya çevrilip bash dizilerine eval ediliyor, sonra satırlar yeniden üretiliyordu.
# Saklanan kopya (st.alw) girdileri değişmedikçe kullanılır ve izin listesi HİÇ yüklenmez. st.alw.meta: 1. satır imza, 2. satır
# geçerlilik sonu (en yakın geçici izin / Imunify kaydı bitişi; en çok 1 saat), sonra okunan dosyalar (CSF_DIR / CSF_VAR altındakiler
# "D:" / "V:" önekiyle: bu dizinler her istekte başka bir geçici kopyadır). İmza: sürüm, dil, dosya adları, dosyaların zamanı ve boyutu
# (bağın hedefinden), sunucunun adresleri. İzin dizilerine ihtiyacı olan kipler (IP kartının ayrıntısı, tur) listeyi eskisi gibi yükler
WL_FILES=()
st_alw_sig() {   # DOSYA… → REPLY = imza
    local f IFS=$' \t\n'; local -a n=()
    for f in "$@"; do case "$f" in "$CSF_DIR"/*) n+=("D:${f#"$CSF_DIR"/}") ;; "$CSF_VAR"/*) n+=("V:${f#"$CSF_VAR"/}") ;; *) n+=("$f") ;; esac; done
    # sunucunun adresleri kabuğun kendi okumasıyla ayıklanır (1.18.6; önce awk + tr + sort + tr): ip çıktısının 4. alanı (ömür sayaçları
    # imzaya girmez) + hostname -I; sıra iki programın kendi sırası (değişirse imza değişir, kopya yeniden kurulur: zararsız)
    local io hn a _x ad=""
    io=$(ip -4 -o addr show 2>/dev/null); hn=$(hostname -I 2>/dev/null)
    while read -r _x _x _x a _x; do [ -n "$a" ] && ad+="$a "; done <<< "$io"
    REPLY=$( { printf '%s\n' "$VERSION|$MSG_LANG" "${n[@]}"; stat -L -c '%Y %s' "$@" "$CSF_VAR/csf.tempallow" "$IMUNIFY_WL_FILE" "$SELF_DIR/config.env" 2>/dev/null
               printf '%s\n' "$ad|$hn"; } | cksum); REPLY=${REPLY// /}
}
st_alw_ok() {    # DİZİN → 0 = saklanan izin satırları geçerli (imza tutuyor, süresi dolmadı)
    local m="$1/st.alw.meta" sg="" vu="" f now; local -a fl=()
    [ -r "$m" ] && [ -r "$1/st.alw" ] || return 1
    { IFS= read -r sg; IFS= read -r vu
      while IFS= read -r f; do case "$f" in D:*) fl+=("$CSF_DIR/${f#D:}") ;; V:*) fl+=("$CSF_VAR/${f#V:}") ;; ?*) fl+=("$f") ;; esac; done; } 2>/dev/null < "$m"
    printf -v now '%(%s)T' -1
    [[ "$vu" =~ ^[0-9]+$ ]] && [ "$now" -lt "$vu" ] && [ "${#fl[@]}" -gt 0 ] || return 1
    st_alw_sig "${fl[@]}"; [ -n "$sg" ] && [ "$REPLY" = "$sg" ]
}
st_alw_save() {  # DİZİN → kurulan izin satırları ($ST_D/alw) ve imzası saklanır (deneme turu ve yazılamayan dizinde atlanır)
    [ -w "$1" ] && [ "${#WL_FILES[@]}" -gt 0 ] && [ -s "$ST_D/alw" ] || return 0
    local now vu f; printf -v now '%(%s)T' -1
    [ -e "$ST_D/alc" ] && cp "$ST_D/alc" "$1/st.alc.tmp.$$" 2>/dev/null && mv -f "$1/st.alc.tmp.$$" "$1/st.alc"     # yorumlar (wl_saved); önce bu
    vu=$( { [ -r "$CSF_VAR/csf.tempallow" ] && awk -F'|' -v now="$now" '$1 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ && $1 + $5 > now { print $1 + $5 }' "$CSF_VAR/csf.tempallow"
            [ -r "$IMUNIFY_WL_FILE" ] && awk -F'|' -v now="$now" '$2 ~ /^[0-9]+$/ && $2 + 0 > now { print $2 }' "$IMUNIFY_WL_FILE"
            echo $(( now + 3600 )); } 2>/dev/null | sort -n | head -n 1)
    st_alw_sig "${WL_FILES[@]}"
    { printf '%s\n%s\n' "$REPLY" "$vu"
      for f in "${WL_FILES[@]}"; do case "$f" in "$CSF_DIR"/*) printf 'D:%s\n' "${f#"$CSF_DIR"/}" ;; "$CSF_VAR"/*) printf 'V:%s\n' "${f#"$CSF_VAR"/}" ;; *) printf '%s\n' "$f" ;; esac; done
    } > "$1/st.alw.meta.tmp.$$" 2>/dev/null && cp "$ST_D/alw" "$1/st.alw.tmp.$$" 2>/dev/null &&
        mv -f "$1/st.alw.tmp.$$" "$1/st.alw" && mv -f "$1/st.alw.meta.tmp.$$" "$1/st.alw.meta"
    rm -f "$1/st.alw.tmp.$$" "$1/st.alw.meta.tmp.$$" "$1/st.alc.tmp.$$" 2>/dev/null
    return 0
}
st_prep() {      # → ST_D (geçici dizin; süreç sonunda silinir): bir kez
    [ -n "$ST_D" ] && return 0
    ST_D=$(tmp_dir) || return 1
    tmp_reg "$ST_D"
    # kod listeleri (CC_DENY, CLOUD_ACTIVE) kelimelere bölünür: çağıranın IFS inden bağımsız. Durum çıktısı IFS=, ile çağırıyordu:
    # liste tek sözcük kalıyor, sayfanın "Şu an" kayıtlarına ülke / sağlayıcı / kiralık liste kapsaması hiç girmiyordu (kart ise
    # aynı adrese "kısmi banlı" diyordu; 1.16.75, çapraz bekçi buldu)
    local k c z x i IFS=$' \t\n'
    pa "st · (önce)"; tb_lines > "$ST_D/tb"; pa "st · geçici liste"
    local sdir0; sdir0="$(dirname "$SAYAC_FILE")"
    # saklanan dosyalar yerinden okunur (ST_ALW / ST_GEO / ST_CLP; 1.18.6: önce geçici dizine bağ kuruluyordu — dosya başına bir ln)
    ST_ALW="$ST_D/alw"; ST_GEO="$ST_D/geo"; ST_CLP="$ST_D/clp"
    if [ "$WL_LOADED" != 1 ] && st_alw_ok1 "$sdir0"; then ST_ALW="$sdir0/st.alw"; pa "st · izin satırları (saklanan)"
    else
    [ "$WL_LOADED" = 1 ] || load_whitelist; pa "st · izin listesi yükleme"
    # izin: "lo hi ff metin" (ff: 1 bütün portlar, 2 sunucunun kendi IP si, 3 yalnız gelen yönde bütün portlar, 0 tek portluk)
    wl_ff_lines | paste -d'\t' - <(printf '%s\n' "${WL_TXT[@]//$'\t'/ }" | head -n "${#WL_LO[@]}") | awk -F'\t' '{ split($1, w, " "); print w[2], w[3], w[5], $2 }' > "$ST_D/alw"
    printf '%s\n' "${WL_CM[@]//$'\n'/ }" | head -n "${#WL_LO[@]}" > "$ST_D/alc"; pa "st · izin satırları"
    [ "$DRY" = 1 ] || st_alw_save "$sdir0"
    fi
    # ülke / sağlayıcı (ülkede CSF'in bölge dosyası, sağlayıcıda uygulanmış liste): "lo hi tür:KOD:all|ports"
    geo_codes; pa "st · kod listeleri"
    # ARALIK ve KURAL dosyaları SAKLANIR (1.18.1): girdileri (kodlar, bölge dosyaları, kiralık / sağlayıcı listeleri, blok listeleri,
    # kural ayarları) değişmedikçe yeniden kurulmaz. Önce her salt okur istek (IP kartı, aralık kartı, durum, WHMCS ucu) on binlerce
    # aralığı baştan okuyup sıralıyor, her listenin kuralını yeniden çözüyordu (lin'de ölçüldü: 480–540 + 300–600 ms / istek).
    # İmza: kod ve ayar değerleri + girdi dosyalarının zamanı ve boyutu (tek stat çağrısı). Saklanan dosyalar durum dizininde
    # (st.geo, st.clp, st.sig; tmp + mv); yazılamıyorsa eski yol (geçici dizinde kurulur)
    local sg="" sgf=() sdir stc=0; sdir="$(dirname "$SAYAC_FILE")"
    for c in $GC_D $GC_P; do geo_zone "$c"; if [ -r "$REPLY" ]; then sgf+=("$REPLY"); fi; done
    pa "st · bölge dosyası adları"
    if [ "$CLOUD_ON" = 1 ]; then for x in $CLOUD_ACTIVE; do sgf+=("$CLOUD_DIR/$x.txt"); done; fi
    sgf+=("$CSF_DIR/csf.blocklists" "$CLOUD_DIR/ports" "$CLOUD_DIR/active" "$CSF_CONF")
    for x in "$CSF_VAR"/csf.block.*; do [ -e "$x" ] && sgf+=("$x"); done
    # kuralın servis → port çözümü sunucunun dinlediği portlara da bağlı (posta portları önbelleği mailports; SSH portu): içerik ve
    # saat dilimi imzada — bilinmeyen bir girdi değişse de saklanan kopya en çok bir saat yaşar; sürüm de (biçim değişirse)
    local sgh sgm=""; printf -v sgh '%(%Y%m%d%H)T' -1; [ -r "$sdir/mailports" ] && sgm=$(< "$sdir/mailports")
    sg=$( { printf '%s\n' "$VERSION|$sgh|${sgm//$'\n'/ }|$GC_D|$GC_P|$CLOUD_ON|$CLOUD_ACTIVE|${ASB_A[*]}|$CLOUD_MODES|${CLOUD_TCP:-}|${CLOUD_UDP:-}|$CLOUD_BAN|$ASN_BAN|$ASN_LIST"
            # dosya ADI yoldan bağımsız (CSF dosyaları her istekte başka bir geçici dizindeki kilitli kopyadan / bağdan okunur: tam yol
            # imzaya girince imza her istekte değişiyor, saklanan kopya hiç kullanılmıyordu — ölçüldü); zaman ve boyut bağın hedefinden (-L)
            printf '%s\n' "${sgf[@]##*/}"; stat -L -c '%Y %s' "${sgf[@]}" 2>/dev/null; } | cksum); sg=${sg// /}
    local sgo=""; [ -r "$sdir/st.sig" ] && sgo=$(< "$sdir/st.sig")
    if [ -n "$sg" ] && [ "$sgo" = "$sg" ] && [ -r "$sdir/st.geo" ] && [ -r "$sdir/st.clp" ]; then stc=1; ST_GEO="$sdir/st.geo"; ST_CLP="$sdir/st.clp"; pa "st · ülke / sağlayıcı / kiralık / blok listesi (saklanan)"; fi
    if [ "$stc" != 1 ]; then
    { for k in all ports; do
          for c in $([ "$k" = all ] && echo "$GC_D" || echo "$GC_P"); do
              geo_zone "$c"; z="$REPLY"; x="$k"
              if [ -r "$z" ]; then
                  awk -F'[./]' -v s="$([[ "$c" == AS* ]] && echo asn || echo cc):$c:$x" 'NF >= 4 && $1 ~ /^[0-9]+$/ { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f %s\n", lo, lo + 2 ^ (32 - b) - 1, s }' "$z"
              fi
          done
      done
      if [ "$CLOUD_ON" = 1 ]; then
          for x in $CLOUD_ACTIVE; do
              [ -r "$CLOUD_DIR/$x.txt" ] && awk -F'[./]' -v s="cl:$x" 'NF >= 4 && $1 ~ /^[0-9]+$/ { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f %s\n", lo, lo + 2 ^ (32 - b) - 1, s }' "$CLOUD_DIR/$x.txt"
          done
      fi
      bkl_lines | awk '{ print $1, $2, "bk:" $3 }'
    } | awk '{ if (!($3 in F)) F[$3] = NR; print $3, $1, $2, F[$3] }' | LC_ALL=C sort -k1,1 -k2,2n |
        # aynı etiketin bitişik / örtüşen aralıkları birleşir (bir /16 iki bitişik /17 bölge satırıyla bütünüyle kapanabilir; eski
        # geo_ranges_cover da böyle birleştiriyordu), sonra başa göre sıralı (ikili arama); 4. alan etiketin ilk sırası (kayıttaki sıra)
        awk '{ if ($1 == t && $2 <= h + 1) { if ($3 > h) h = $3; next } if (t != "") printf "%.0f %.0f %s %s\n", l, h, t, q; t = $1; l = $2; h = $3; q = $4 }
             END { if (t != "") printf "%.0f %.0f %s %s\n", l, h, t, q }' | LC_ALL=C sort -n -k1,1 > "$ST_D/geo"; pa "st · ülke / sağlayıcı / kiralık / blok listesi"
    # kiralık listelerin kuralı: "ad kip tcp udp" (cl_pol: all | svc kapatılan portlar | exc açık kalan portlar)
    : > "$ST_D/clp"
    if [ "$CLOUD_ON" = 1 ]; then for x in $CLOUD_ACTIVE; do cl_pol "$x"; printf '%s %s %s %s\n' "$x" "${CP_K:-svc}" "${CP_T:--}" "${CP_U:--}" >> "$ST_D/clp"; done; fi
    # sağlayıcıların kuralı aynı dosyada, anahtar "AS<N>" (ülkenin port listesi CSF'in ortak listesi: ccpt / ccpu)
    for x in "${ASB_A[@]}"; do cl_pol "as$x"; printf 'AS%s %s %s %s\n' "$x" "${CP_K:-svc}" "${CP_T:--}" "${CP_U:--}" >> "$ST_D/clp"; done; pa "st · kiralık liste kuralları"
    # sakla: üçü de yerine konduysa imza yazılır (yarım kalan yazımda eski imza eşleşmez, sonraki istek yeniden kurar)
    if [ -n "$sg" ] && [ -w "$sdir" ]; then
        cp "$ST_D/geo" "$sdir/st.geo.tmp.$$" 2>/dev/null && cp "$ST_D/clp" "$sdir/st.clp.tmp.$$" 2>/dev/null && printf '%s\n' "$sg" > "$sdir/st.sig.tmp.$$" 2>/dev/null &&
            mv -f "$sdir/st.geo.tmp.$$" "$sdir/st.geo" && mv -f "$sdir/st.clp.tmp.$$" "$sdir/st.clp" && mv -f "$sdir/st.sig.tmp.$$" "$sdir/st.sig"
        rm -f "$sdir/st.geo.tmp.$$" "$sdir/st.clp.tmp.$$" "$sdir/st.sig.tmp.$$" 2>/dev/null
    fi
    fi
    # Imunify: filtre tablosunun kuralları (yalnız imunify zincirleri) ve kurallarda geçen kümelerin üyeleri
    : > "$ST_D/imr"; : > "$ST_D/ims"
    if [ -z "${ST_IPT+x}" ]; then ST_IPT=$(iptables -S 2>/dev/null | grep -E '^-A (INPUT_imunify360|imunify360)'); fi
    if [ -n "$ST_IPT" ]; then
        printf '%s\n' "$ST_IPT" > "$ST_D/imr"
        for x in $(printf '%s\n' "$ST_IPT" | grep -oE -- '--match-set [^ ]+ src' | awk '{ print $2 }' | sort -u); do
            ipset list -o save "$x" 2>/dev/null | awk '$1 == "add"' >> "$ST_D/ims"
        done
    fi
    pa "st · Imunify kuralları"
}
# Tek değerlendirici. Girdi satırları: "anahtar" (IP ya da CIDR). Çıktı: "anahtar<TAB>e<TAB>json"
AWK_ST='
function v4(a,  q) { split(a, q, "."); return ((q[1] * 256 + q[2]) * 256 + q[3]) * 256 + q[4] }
function rng(a,  y, b) { split(a, y, "/"); b = (y[2] == "" ? 32 : y[2] + 0); RL = v4(y[1]); RL = RL - RL % (2 ^ (32 - b)); RH = RL + 2 ^ (32 - b) - 1 }
function js(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/\t/, " ", s); return "\"" s "\"" }
function addk(t, a, m, tc, ud, en, ow, xj) { NK++; KS = KS (KS == "" ? "" : ",") "{\"t\":\"" t "\",\"a\":" js(a) ",\"m\":\"" m "\"" (tc != "" ? ",\"tcp\":\"" tc "\"" : "") (ud != "" ? ",\"udp\":\"" ud "\"" : "") ",\"end\":" (en + 0) (ow ? ",\"own\":1" : "") xj "}"
    if (m == "all") FULL = 1; else PART = 1 }
# csf.tempban port alani: virgulle ayrilan her parcanin KENDI protokolu ("80,443;udp" = 80 tcp + 443 udp; csf.pl dotempdeny, protokol
# yoksa tcp) → TPT tcp listesi, TPU udp listesi (izin tarafindaki okuyucuyla ayni kural; bekci tests/sizinti "iki okuyucu")
function tpsplit(p,  n, i, z, y) { TPT = ""; TPU = ""; n = split(p, z, ",")
    for (i = 1; i <= n; i++) { split(z[i], y, ";"); if (y[1] == "") continue
        if (y[2] == "udp") TPU = TPU (TPU == "" ? "" : ",") y[1]; else TPT = TPT (TPT == "" ? "" : ",") y[1] } }
function inset(s, v,  i, hit) { hit = 0
    for (i = 1; i <= SN[s]; i++) if (v >= SL[s, i] && v <= SH[s, i]) { if (SX[s, i]) return 0; hit = 1 }
    return hit }
# Imunify zinciri: adres için sonucu döndürür ("" = zincir sonuna kadar karar yok, "R" CSF e geçti, "A" izin, "D" ban); yalnız
# adrese özgü kurallar (match-set src ya da -s) değerlendirilir; herkese uygulanan port kuralları nesnenin durumu değildir
# spec = 1: zincire adrese özgü bir kuraldan girildi (ör. kara liste → imunify360_log_bl); orada koşulsuz kurallar da adrese
# uygulanır (NFLOG geçilir, DROP karar). spec = 0 iken koşulsuz kurallardan yalnız imunify zincirine atlamalar izlenir (ör. ülke
# kara listesi zinciri), herkese uygulanan port kuralları nesnenin durumu değildir
function iwalk(ch, v, d, spec,  i, r, s, sp, t, res, pts, sx) {
    if (d > 6) return ""
    for (i = 1; i <= CN[ch]; i++) { r = CR[ch, i]; s = ""; sp = ""; t = ""; pts = ""; sx = 0
        if (match(r, /--match-set [^ ]+ src/)) { s = substr(r, RSTART + 12, RLENGTH - 16); if (!inset(s, v)) continue; sx = 1 }
        else if (match(r, / -s [0-9.\/]+/)) { sp = substr(r, RSTART + 4, RLENGTH - 4); rng(sp); if (sp == "0.0.0.0/0") { if (!spec) continue } else if (v < RL || v > RH) continue; else sx = 1 }
        else if (!spec && r !~ / -j (imunify360|INPUT_imunify360)/) continue
        if (match(r, /--dports? [0-9,:]+/)) pts = substr(r, RSTART + (substr(r, RSTART + 7, 1) == "s" ? 9 : 8), RLENGTH - (substr(r, RSTART + 7, 1) == "s" ? 9 : 8))
        if (match(r, / -j [^ ]+/)) t = substr(r, RSTART + 4, RLENGTH - 4)
        if (pts != "") { if (t == "ACCEPT" && (sx || spec)) IPA = 1; continue }      # yalnız bazı portlara: kalan trafik sonraki kurallara
        if (s != "" && IMS == "") IMS = s
        if (t == "RETURN") { if (sx || spec) return "R"; continue }
        if (t == "ACCEPT") return "A"
        if (t == "DROP" || t == "REJECT") return "D"
        if (t in CN) { res = iwalk(t, v, d + 1, spec || sx); if (res != "") return res }
        if (s != "" && IMS == s) IMS = ""
    }
    return "" }
BEGIN { now = now + 0; AP2[1] = 4; AP2[2] = 3; AP2[3] = 2; AP2[0] = 1
    # own = eklentinin yazdığı satır (yorumu Auto-grouped ya da csf_autogroup:) — kalıcı ve geçici listede aynı ölçüt. Geçici listede
    # lfd kendi satırını "lfd - <sebep>" diye yazar (lfd.pl 16.33 ipblock); o satır eklentinin değildir
    while ((getline l < tbf) > 0) { split(l, x, "|"); tn++; TA[tn] = x[1]; TE[tn] = x[3] + 0; TP[tn] = x[4]; TD[tn] = x[5]
        TO[tn] = (x[6] !~ /^lfd - / && x[6] ~ /(Auto-grouped|csf_autogroup:)/) }
    while ((getline l < dnf) > 0) { own = (l ~ /#[ \t]*(csf_autogroup:|Auto-grouped)/); sub(/[ \t#].*/, "", l)
        if (l ~ /[|]/) { nf = split(l, f, "|"); pr = "tcp"; dr = "in"; pt = ""; ad = ""
            for (i = 1; i <= nf; i++) { if (f[i] ~ /^(tcp|udp|icmp)$/) pr = f[i]; else if (f[i] ~ /^(in|out)$/) dr = f[i]
                else if (f[i] ~ /^[sd]=/) { if (pt == "") pt = substr(f[i], 3); else if (ad == "") ad = substr(f[i], 3) } }
            split(ad, y, "/"); if (y[2] == "") y[2] = 32
            # /8 den geniş satır (herkese bir portu kapatan kural) nesnenin banı değildir (adv_wide ile aynı)
            if (dr == "in" && ad ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+([\/][0-9]+)?$/ && pt !~ /[.]/ && y[2] + 0 >= 8) {
                pn++; rng(ad); PL[pn] = RL; PH[pn] = RH; PA[pn] = ad; PR[pn] = pr; PO[pn] = own; gsub(/_/, ":", pt); PT[pn] = pt }
            continue }
        if (l ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+([\/][0-9]+)?$/) { dn++; rng(l); DL[dn] = RL; DH[dn] = RH; DA[dn] = l; DO[dn] = own } }
    # ülke / sağlayıcı / kiralık liste / blok listesi aralıkları başa göre sıralı; GX = o noktaya kadarki en büyük son (ikili arama:
    # nesneyi kapsayan aralıklar başı nesnenin başından küçük olanlar içinde, geriye doğru GX nesnenin sonundan küçük olana kadar)
    while ((getline l < gf) > 0) { split(l, x, " "); gn++; GL[gn] = x[1] + 0; GH[gn] = x[2] + 0; GS[gn] = x[3]; GQ[gn] = x[4] + 0
        GX[gn] = (gn > 1 && GX[gn - 1] > GH[gn]) ? GX[gn - 1] : GH[gn] }
    while ((getline l < cpf) > 0) { split(l, x, " "); CK[x[1]] = x[2]; CT[x[1]] = (x[3] == "-" ? "" : x[3]); CU[x[1]] = (x[4] == "-" ? "" : x[4]) }
    while ((getline l < af) > 0) { split(l, x, " "); an++; AL[an] = x[1] + 0; AH[an] = x[2] + 0; AF[an] = x[3] + 0; t = l; sub(/^[^ ]+ [^ ]+ [^ ]+ /, "", t); AT[an] = t }
    while ((getline l < wf) > 0) if (l ~ /^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+\/[0-9]+)? [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) { split(l, x, " "); if (x[2] >= wcutof(x[1])) { WT[x[1]] = x[2]; if (x[1] ~ /\//) { wn++; rng(x[1]); WRL[wn] = RL; WRH[wn] = RH; WRK[wn] = x[1] } } }   # anahtar: blok a.b.c ya da aralığın CIDR adresi
    while ((getline l < igf) > 0) { split(l, x, " "); if (x[2] >= today) { ign++; IGC[ign] = x[1]; IGU[ign] = x[2] } }
    while ((getline l < imrf) > 0) { split(l, x, " "); ch = x[2]; CN[ch]++; CR[ch, CN[ch]] = l " " }
    while ((getline l < imsf) > 0) { split(l, x, " ")
        if (ko != "") { s = x[3]; sub(/[.].*/, "", s); if (!index(ko, " " s " ")) { s = x[3]; if (s !~ /\//) continue; sub(/.*\//, "", s); if (s + 0 >= 8) continue } }
        s = x[2]; SN[s]++; rng(x[3]); SL[s, SN[s]] = RL; SH[s, SN[s]] = RH; SX[s, SN[s]] = (l ~ / nomatch/) }
    for (i = 1; i <= tn; i++) { rng(TA[i]); TL[i] = RL; TH[i] = RH }
    # izin ve csf.deny aralıkları başa göre sıralı dizinle (ülke aralıklarındaki gibi ikili arama + o noktaya kadarki en büyük son):
    # öğe başına bütün satırları taramak 584 öğe × binlerce izin kaydında durum çıktısının en büyük bölümüydü (2026-11-27 ölçümü)
    srt(AL, an, AO, AX, AH); srt(DL, dn, DO2, DX, DH)
}
# I dizisinin 1..n öğelerini değere göre sıralar: O[k] = k. sıradaki öğenin dizini, X[k] = ilk k öğenin en büyük sonu (H)
function srt(I, n, O, X, H,  i, k, V) {
    for (i = 1; i <= n; i++) V[i] = I[i]
    PROCINFO["sorted_in"] = "@val_num_asc"; k = 0; for (i in V) O[++k] = i + 0; delete PROCINFO["sorted_in"]
    for (k = 1; k <= n; k++) X[k] = (k > 1 && X[k - 1] > H[O[k]]) ? X[k - 1] : H[O[k]] }
# sıralı dizinde başı lo dan küçük ya da eşit son sıra (ikili arama)
function bs(I, O, n, lo,  a, b, c, r) { a = 1; b = n; r = 0; while (a <= b) { c = int((a + b) / 2); if (I[O[c]] <= lo) { r = c; a = c + 1 } else b = c - 1 } return r }
{ key = $1; if (key == "") next; rng(key); lo = RL; hi = RH; isip = (key !~ /\//)
  KS = ""; NK = 0; FULL = 0; PART = 0; BIDIR = 0
  # kapsayan csf.deny satırları dosya sırasıyla (kayıttaki sıra eskisiyle aynı)
  nm = 0; for (j = bs(DL, DO2, dn, lo); j >= 1 && DX[j] >= hi; j--) { i = DO2[j]; if (DH[i] >= hi) MQ[++nm] = i }
  for (j = 2; j <= nm; j++) { q0 = MQ[j]; z = j - 1; while (z >= 1 && MQ[z] > q0) { MQ[z + 1] = MQ[z]; z-- } MQ[z + 1] = q0 }
  for (z = 1; z <= nm; z++) { i = MQ[z]; addk(DL[i] == DH[i] ? "ip" : "cidr", DA[i], "all", "", "", 0, DO[i]); if (lfbio != 1) BIDIR = 1 }
  pa = ""
  for (i = 1; i <= pn; i++) if (PL[i] <= lo && PH[i] >= hi) { k = PA[i] SUBSEP PO[i]
      if (PR[i] == "udp") PU[k] = PU[k] (PU[k] == "" ? "" : ",") PT[i]; else PC[k] = PC[k] (PC[k] == "" ? "" : ",") PT[i]
      if (!(k in PS)) { PS[k] = 1; pa = pa SUBSEP k } }
  n = split(substr(pa, 2), q, SUBSEP)
  for (i = 1; i <= n; i += 2) { k = q[i] SUBSEP q[i + 1]; addk("port", q[i], "ports", PC[k], PU[k], 0, q[i + 1]); delete PC[k]; delete PU[k]; delete PS[k] }
  for (i = 1; i <= tn; i++) { if (TL[i] <= lo && TH[i] >= hi) { tpsplit(TP[i]); addk("temp", TA[i], TP[i] == "" ? "all" : "ports", TPT, TPU, TE[i], TO[i]); if (TD[i] ~ /out/) BIDIR = 1 } }
  a = 1; b = gn; kx = 0; while (a <= b) { c = int((a + b) / 2); if (GL[c] <= lo) { kx = c; a = c + 1 } else b = c - 1 }
  nm = 0; for (j = kx; j >= 1 && GX[j] >= hi; j--) if (GH[j] >= hi) { nm++; MQ[nm] = GQ[j]; MI2[nm] = j }
  for (j = 2; j <= nm; j++) { q0 = MQ[j]; i0 = MI2[j]; z = j - 1; while (z >= 1 && MQ[z] > q0) { MQ[z + 1] = MQ[z]; MI2[z + 1] = MI2[z]; z-- } MQ[z + 1] = q0; MI2[z + 1] = i0 }
  for (z = 1; z <= nm; z++) { i = MI2[z]; split(GS[i], g, ":"); kk = GS[i]; if (kk in GSEEN) continue; GSEEN[kk] = 1
      if (g[1] == "asn" && (g[2] in CK)) addk("asn", g[2], CK[g[2]] == "all" ? "all" : "ports", CK[g[2]] == "exc" ? "exc:" CT[g[2]] : CT[g[2]], CK[g[2]] == "exc" ? "exc:" CU[g[2]] : CU[g[2]], 0, 0)
       else if (g[1] == "cc" || g[1] == "asn") addk(g[1], g[2], g[3] == "all" ? "all" : "ports", g[3] == "all" ? "" : ccpt, g[3] == "all" ? "" : ccpu, 0, 0)
      else if (g[1] == "cl") addk("cl", g[2], CK[g[2]] == "all" ? "all" : "ports", CK[g[2]] == "exc" ? "exc:" CT[g[2]] : CT[g[2]], CK[g[2]] == "exc" ? "exc:" CU[g[2]] : CU[g[2]], 0, 0)
      else if (g[1] == "bk") addk("bk", g[2], "all", "", "", 0, 0) }
  delete GSEEN
  IMA = ""
  if (isip && CN["INPUT_imunify360"]) { IMS = ""; IPA = 0; r = iwalk("INPUT_imunify360", lo, 0, 0)
      # gri liste / captcha: yalnız WebShield (doğrulama sayfası) portlarına izin, gerisi düşer → kısmi, "ws":1
      if (r == "D") addk("imu", IMS, IPA ? "ports" : "all", "", "", 0, 0, IPA ? ",\"ws\":1" : "")
      else if (r == "A") IMA = IMS }
  # izin: en güçlüsü (1 bütün portlar > 2 sunucunun kendi IP si > 3 yalnız gelen yönde bütün portlar > 0 tek portluk). 3, ban iki
  # yönlüyse işlemez (IP kartının wfin kuralı: tekil / aralık banı LF_BLOCKINONLY 1 değilse iki yönlü, geçici satırın yönü satırdan)
  # eşit güçte iki satır kapsıyorsa dosyada önce gelen (eskisi gibi)
  al = ""; self = 0; aff = -1; ap = 0; ai = 0
  for (j = bs(AL, AO, an, lo); j >= 1 && AX[j] >= hi; j--) { i = AO[j]; if (AH[i] >= hi) { if (AF[i] == 2) self = 1; q2 = AP2[AF[i]]
      if (q2 > ap || (q2 == ap && i < ai)) { ap = q2; aff = AF[i]; al = AT[i]; ai = i } } }
  if (isip && IMA != "" && ap < 4) { aff = 1; al = "Imunify360: " IMA }
  e = FULL ? "ban" : (PART ? "part" : "none")
  if (aff == 1 || aff == 2 || (aff == 3 && !BIDIR)) e = "alw"
  o = "{\"e\":\"" e "\",\"k\":[" KS "]"
  if (aff >= 0) o = o ",\"al\":{\"ff\":" aff ",\"src\":" js(al) "}"
  if (self) o = o ",\"self\":1"
  # izleme: adresin bloğu (a.b.c) ya da onu içine alan izlenen ARALIK (1.16.10: "wc" = o aralık; önce aralık izlenirken içindeki adresin
  # satırı bunu söylemiyordu, kart söylüyordu). Aralık nesnesinde kendi kaydı
  p24 = key; sub(/\.[0-9]+(\/[0-9]+)?$/, "", p24); wq = 0
  if (isip || key ~ /\/24$/) {
      if (p24 in WT) { o = o ",\"w\":\"" WT[p24] "\""; wq = 1 }
      else for (i = 1; i <= wn; i++) if (WRL[i] <= lo && WRH[i] >= hi) { o = o ",\"w\":\"" WT[WRK[i]] "\",\"wc\":\"" WRK[i] "\""; wq = 1; break }
  } else if (key in WT) o = o ",\"w\":\"" WT[key] "\",\"wc\":\"" key "\""
  for (i = 1; i <= ign; i++) { c = IGC[i]; if (c == key) { o = o ",\"ig\":\"" IGU[i] "\""; break }
      if (c ~ /\//) { rng(c); if (RL <= lo && RH >= hi) { o = o ",\"ig\":\"" IGU[i] "\""; break } } }
  print key "\t" e "\t" o "}" }'
obj_state() {    # stdin: anahtarlar (IP / CIDR, satır başına) → stdout "anahtar<TAB>e<TAB>json"
    st_prep || return 1
    # KÜME ÜYELERİ KOVAYLA (1.18.3): Imunify kümelerinin üyeleri (lin'de ölçüldü: 40.700 satır) her çağrıda tek tek belleğe alınıyor, her
    # anahtar için baştan sona dolaşılıyordu. Bir anahtarı (IP ya da /8 ve daha dar aralık) yalnız kendi ilk sekizlisindeki üyeler ve
    # /8'den geniş üyeler kapsayabilir: anahtarların ilk sekizlileri awk'a verilir (ko), öteki üyeler yüklenmez. /8'den geniş bir anahtar
    # varsa ya da anahtar 64'ten çok farklı sekizliye yayılıyorsa (durum çıktısının toplu çağrısı) süzgeç kurulmaz: eski davranış
    local stk="" ko="" now lfb cpt cpu; IFS= read -r -d '' stk || true   # stdin'in tamamı, cat çalıştırmadan
    while [[ "$stk" == *$'\n' ]]; do stk=${stk%$'\n'}; done
    printf -v now '%(%s)T' -1
    lfb="${CONFV[LF_BLOCKINONLY]-}"; cpt="${CONFV[CC_DENY_PORTS_TCP]-}"; cpu="${CONFV[CC_DENY_PORTS_UDP]-}"
    if [ "$CONF_OK" != 1 ]; then lfb=$(conf_val LF_BLOCKINONLY); cpt=$(conf_val CC_DENY_PORTS_TCP); cpu=$(conf_val CC_DENY_PORTS_UDP); fi
    ko=$(printf '%s\n' "$stk" | LC_ALL=C awk -F'[./]' 'NF >= 4 { if (NF >= 5 && $5 + 0 < 8) w = 1; if (!($1 in S)) { S[$1] = 1; n++; o = o $1 " " } } END { if (!w && n > 0 && n <= 64) printf " %s", o }')
    awk_wv; printf '%s\n' "$stk" | LC_ALL=C awk -v ko="$ko" -v now="$now" -v today="$TODAY" "${AWK_WV[@]}" \
        -v tbf="$ST_D/tb" -v dnf="$DENY_FILE" -v gf="$ST_GEO" -v cpf="$ST_CLP" -v af="$ST_ALW" -v wf="$SAYAC_FILE" -v igf="$IGNORE_FILE" \
        -v imrf="$ST_D/imr" -v imsf="$ST_D/ims" -v lfbio="$lfb" -v ccpt="${cpt//[^0-9,:]/}" -v ccpu="${cpu//[^0-9,:]/}" "$AWK_WF$AWK_ST"
}
st_fill() {      # stdin: JSON satırı, şu anki durum yerine yer tutucu "\001IP" → yer tutucular tek durum kaydıyla doldurulur
    local L ips sf
    L=$(cat); ips=$(printf '%s' "$L" | grep -aoE $'\001[0-9.]+' | tr -d $'\001' | sort -u)
    if [ -z "$ips" ]; then printf '%s\n' "$L"; return 0; fi
    st_prep; sf=$(printf '%s\n' "$ips" | obj_state)
    printf '%s\n' "$L" | awk -v sf="$sf" 'BEGIN { n = split(sf, R, "\n"); for (i = 1; i <= n; i++) { split(R[i], x, "\t"); if (x[1] != "") S[x[1]] = x[3] } }
        { o = ""; r = $0; while (match(r, /"\001[0-9.]+"/)) { k = substr(r, RSTART + 2, RLENGTH - 3); o = o substr(r, 1, RSTART - 1) ((k in S) ? S[k] : "null"); r = substr(r, RSTART + RLENGTH) } print o r }'
}
obj_state1() {   # ANAHTAR → REPLY = json (tek nesne). st_prep ana kabukta: alt kabukta kurulsa her çağrıda yeniden hazırlanırdı
    st_prep || { REPLY='{"e":"none","k":[]}'; return 1; }
    REPLY=$(printf '%s\n' "$1" | obj_state); REPLY=${REPLY%%$'\n'*}
    if [[ "$REPLY" == *$'\t'*$'\t'* ]]; then REPLY=${REPLY#*$'\t'}; REPLY=${REPLY#*$'\t'}; REPLY=${REPLY%%$'\t'*}; else REPLY=""; fi
    [ -n "$REPLY" ] || REPLY='{"e":"none","k":[]}'
}
# ── WHMCS ORTAK UCU (1.16.47; csf-selfunblock oturumuyla birlikte tasarlandı, kullanıcı onayı 2026-12-05) ─────────────────────────
# Tek IP'yi şu an NE kapatıyor ve KİM koydu: kaynak IP kartının da kullandığı TEK DURUM KAYDI (obj_state); yeni hesap yok. WHMCS
# eklentisi yalnız talep açarken (personel notunda tam sebep) ve CSF çıktısında hem izin hem engel izi görünce (izin gerçekten geçiriyor
# mu) sorar; ana sayfa kontrolü sormaz. Sözleşme (tests/sozlesme bekçisi): {ok, v, ip, blocked, allowed, allow?{type,src}, by:[{kind,
# entry, rule, until, source, auto, comment?, lists?}]}. kind kümesi sabit: deny_ip deny_range partial temp_ip temp_range cc cc_ports
# asn asn_ports cloud_list blocklist i360_black i360_gray. source: plugin (eklenti), lfd, other (elle / başka araç).
# allow.type: plain (bütün portlar) temp (csf -ta) self (sunucunun kendi adresi) in_only (yalnız gelen yön) imunify (Imunify izni)
IPINFO_KINDS="deny_ip deny_range partial temp_ip temp_range cc cc_ports asn asn_ports cloud_list blocklist i360_black i360_gray"
do_ip_info() {
    local ip="$1" st k t a m tc ud en ow ws kind rule src auto cm ln lst by="" e al aff asrc atype
    if ! [[ "$ip" =~ $IPV4_RE ]] || ! cidr_range "$ip" || [[ "$ip" == */* ]]; then echo '{"ok":false,"error":"bad_ip"}'; return 2; fi
    [ -n "${AG_PROF:-}" ] && { prof_now; PROF_T=$PROF_NOW; }
    obj_state1 "$ip" || { echo '{"ok":false,"error":"state"}'; return 1; }
    st="$REPLY"; pa "ii · durum kaydı (değerlendirme)"
    [[ "$st" =~ \"e\":\"([a-z]+)\" ]] && e="${BASH_REMATCH[1]}"
    while IFS= read -r k; do
        [ -n "$k" ] || continue
        t=""; a=""; m=""; tc=""; ud=""; en=0; ow=0; ws=0
        [[ "$k" =~ \"t\":\"([a-z]+)\" ]] && t="${BASH_REMATCH[1]}"
        [[ "$k" =~ \"a\":\"([^\"]*)\" ]] && a="${BASH_REMATCH[1]}"
        [[ "$k" =~ \"m\":\"([a-z]+)\" ]] && m="${BASH_REMATCH[1]}"
        [[ "$k" =~ \"tcp\":\"([^\"]*)\" ]] && tc="${BASH_REMATCH[1]}"
        [[ "$k" =~ \"udp\":\"([^\"]*)\" ]] && ud="${BASH_REMATCH[1]}"
        [[ "$k" =~ \"end\":([0-9]+) ]] && en="${BASH_REMATCH[1]}"
        [[ "$k" == *'"own":1'* ]] && ow=1; [[ "$k" == *'"ws":1'* ]] && ws=1
        if [ "$m" = all ]; then rule="all"; else rule="${tc:+tcp:$tc}${ud:+${tc:+ }udp:$ud}"; [ -n "$rule" ] || rule="ports"; fi
        cm=""; lst=""; src="other"; auto=false
        case "$t" in
            ip|cidr)
                [ "$t" = ip ] && kind=deny_ip || kind=deny_range
                ln=$(grep -m1 -E "^${a//./\\.}([[:space:]#]|$)" "$DENY_FILE" 2>/dev/null); [[ "$ln" == *"#"* ]] && cm="${ln#*#}"; cm="${cm# }"
                if [ "$ow" = 1 ]; then src=plugin; [[ "$cm" == Auto-grouped* ]] && auto=true
                elif [[ "$cm" == lfd:* ]] || [[ "$cm" == *"(NETBLOCK)"* ]]; then src=lfd; auto=true; fi ;;
            port)
                kind=partial
                ln=$(grep -m1 -F "s=$a" "$DENY_FILE" 2>/dev/null); [[ "$ln" == *"#"* ]] && cm="${ln#*#}"; cm="${cm# }"
                [ "$ow" = 1 ] && src=plugin ;;
            temp)
                [[ "$a" == */* ]] && kind=temp_range || kind=temp_ip
                cm=$(awk -F'|' -v a="$a" '$2 == a { print $6; exit }' "$CSF_VAR/csf.tempban" 2>/dev/null)
                # kaynak durum kaydının own'undan (kalıcı satırla aynı ölçüt); lfd yalnız kendi yazdığı biçimle ("lfd - <sebep>", lfd.pl
                # ipblock). Önce boş olmayan her yorum lfd sayılıyordu: elle (csf -td "…") konan ban müşteriye lfd sebebiymiş gibi gidiyordu
                if [ "$ow" = 1 ]; then src=plugin; [[ "$cm" == Auto-grouped* ]] && auto=true
                elif [[ "$cm" == "lfd - "* ]]; then src=lfd; auto=true; fi ;;
            cc)  [ "$m" = all ] && kind=cc || kind=cc_ports ;;
            asn) [ "$m" = all ] && kind=asn || kind=asn_ports
                 [ -z "${ASBC[${a#AS}]:-}" ] && src=plugin ;;      # eklentinin kuralı (kod CSF'in ayarında duruyorsa CSF uyguluyor: other)
            cl)  kind=cloud_list; src=plugin; auto=true; cloud_label "$a"; jstr "$REPLY"; lst="[$REPLY]" ;;
            bk)  kind=blocklist ;;
            imu) [ "$ws" = 1 ] && kind=i360_gray || kind=i360_black ;;
            *)   continue ;;
        esac
        jstr "$a"; local ej="$REPLY"; jstr "$rule"; local rj="$REPLY"
        by+="${by:+,}{\"kind\":\"$kind\",\"entry\":$ej,\"rule\":$rj,\"until\":$(num "$en"),\"source\":\"$src\",\"auto\":$auto"
        [ -n "$cm" ] && { jstr "$cm"; by+=",\"comment\":$REPLY"; }
        [ -n "$lst" ] && by+=",\"lists\":$lst"
        by+="}"
    done < <(printf '%s' "$st" | grep -oE '\{"t":"[a-z]+"[^{}]*\}')
    local alj=""
    if [[ "$st" =~ \"al\":\{\"ff\":(-?[0-9]+),\"src\":\"(([^\"\\]|\\.)*)\" ]]; then
        aff="${BASH_REMATCH[1]}"; asrc="${BASH_REMATCH[2]}"
        case "$aff" in 2) atype=self ;; 3) atype=in_only ;; 1) atype=plain ;; *) atype=ports ;; esac
        [[ "$asrc" == csf.tempallow* ]] && [ "$aff" != 2 ] && atype=temp
        [[ "$asrc" == Imunify:* ]] && atype=imunify
        alj=",\"allow\":{\"type\":\"$atype\",\"src\":\"$asrc\"}"
    fi
    # TAMLIK (WHMCS'in kararı buna bağlı: complete false ise kaldırma yapmaz, kendi csf -g yoluna düşer). Kayıt csf.deny, csf.tempban,
    # izin listesi, ülke / sağlayıcı / blok listesi verisi, kiralık listeler ve Imunify kurallarını okur; şunları OKUMAZ: csf.deny'nin
    # Include ettiği dosyalar, GLOBAL_DENY, güvenlik duvarının kendisi (CSF yüklü değilse dosyalar ban der ama kural yoktur)
    pa "ii · satırlar ve yorumlar"; local gaps=""
    grep -qE '^[[:space:]]*Include[[:space:]]' "$DENY_FILE" 2>/dev/null && gaps+="${gaps:+,}\"deny_include\""
    [ -n "$(conf_val GLOBAL_DENY)" ] && gaps+="${gaps:+,}\"global_deny\""
    pa "ii · tamlık (dosyalar)"; health_check; [ "$H_CSF" = ok ] || gaps+="${gaps:+,}\"fw_$H_CSF\""; pa "ii · tamlık (güvenlik duvarı durumu)"   # tek işlevden (missing | off | testing | norules | unknown)
    [ -n "$SNAP_BUSY" ] && gaps+="${gaps:+,}\"csf_busy\""     # CSF dosyayı 5 sn'den uzun kilitli tuttu: okunan kopya yarım olabilir
    echo "{\"ok\":true,\"v\":1,\"ip\":\"$ip\",\"blocked\":$([ -n "$by" ] && echo true || echo false),\"allowed\":$([ "$e" = alw ] && echo true || echo false)$alj,\"by\":[$by],\"complete\":$([ -z "$gaps" ] && echo true || echo false),\"gaps\":[$gaps],\"locked_read\":$([ "$SNAP_LOCKED" = 1 ] && echo true || echo false)}"
}
# ── IPv6 TEK ADRES SORGUSU (V1, 1.19.0; devir-ipv6-tasarim.md madde 9) ────────────────────────────────────────────────────────────────
# IPv6 YENİ YOL: IPv4 okuyucularının (parse_deny, tb_load, wl_load, AWK_ST) içine girilmez; do_lookup'ın girdi kapısı adreste ":" görünce
# buraya gelir. CSF dosyaları (csf.deny, csf.tempban, csf.tempallow, izin dosyaları ve Include'ları, csf.ignore) TEK awk geçişinde okunur;
# satır biçimleri gerçek CSF'ten ölçüldü (2026-12-20, CSF 16.33 IPV6=1): IPv4 satırlarıyla aynı alanlar, adres yerinde IPv6. Adres her
# zaman ip6_hex / a6hex ile karşılaştırılır (elle yazılan satır uzun ya da büyük harfli olabilir), ekrana ip6_text yazımıyla çıkar.
# Cevap IPv4 sorgusunun alan adlarıyla: st {e: ban | part | none | alw, k: [{t: ip | cidr | port | temp, a, m: all | ports, tcp, udp, end}],
# al {ff, src}}, lvs (adresin /64 blok, /56 site, /48 ağ birimleri; onları BÜTÜNÜYLE kapsayan kayıtlarla), deny / temp / wl metinleri.
# Bu dilimde YOK (sonraki dilimler): sahip, ban geçmişi, sayımlar, sağlayıcı / ülke / kiralık liste kapsaması, eylemler → alanlar boş.
do_lookup6() {
    local ip="$1" h txt now csf6=0 i t a m tc ud en x1 x2 deny="" temp="" wl="" lig="" wfull=0 self=false u s f
    local -a KS=("" "" "" "" "") FU=(0 0 0 0 0) PA=(0 0 0 0 0) AF=(-1 -1 -1 -1 -1) AS=("" "" "" "" "") UN=()
    if [[ "$ip" == */* ]] || ! ip6_hex "$ip"; then
        if [ "$JSON" = 1 ]; then jstr "$(m "$M_BAD_IP6" "$ip")"; echo "{\"ok\":false,\"error\":$REPLY}"; else m "$M_BAD_IP6" "$ip"; echo; fi
        return 2
    fi
    h="$REPLY"; ip6_text "$h"; txt="$REPLY"; printf -v now '%(%s)T' -1
    [ "$(conf_val IPV6)" = 1 ] && csf6=1
    for i in 64 56 48; do ip6_unit "$txt" "$i"; UN+=("$REPLY"); done
    while read -r a; do ip6_hex "${a%%/*}" && [ "$REPLY" = "$h" ] && self=true; done < <(ip -6 -o addr show 2>/dev/null | awk '{ print $4 }')
    load_whitelist            # izin dosyalarının listesi (WL_FILES: csf.allow, Include edilenler, csf.ignore …); IPv6 satırları aşağıda okunur
    local -a args=()            # yalnız var olan dosyalar (olmayan dosya awk hatası vermesin); K = dosya türü, LB = izin dosyasının adı
    [ -r "$DENY_FILE" ] && args+=(K=D "$DENY_FILE"); [ -r "$CSF_VAR/csf.tempban" ] && args+=(K=T "$CSF_VAR/csf.tempban")
    [ -r "$CSF_VAR/csf.tempallow" ] && args+=(K=A "$CSF_VAR/csf.tempallow")
    for f in "${WL_FILES[@]}"; do [ -r "$f" ] && args+=(K=W "LB=${f##*/}" "$f"); done
    [ "${#args[@]}" -gt 0 ] || args=(K=D /dev/null)
    while IFS=$'\037' read -r i t a m tc ud en x1 x2; do      # ayraç \037: sekme IFS boşluğudur, ardışık boş alanları birleştirir
        [[ "$i" =~ ^[1-4]$ ]] || continue
        # adres tek yazımla (elle yazılmış uzun / büyük harfli satır da kısa yazılır): alan ve kaynak metni
        if ip6_hex "${a%%/*}"; then u="$a"; if [[ "$a" == */* ]]; then ip6_text "$REPLY" "${a#*/}"; else ip6_text "$REPLY"; fi; a="$REPLY"; x1="${x1/"$u"/"$a"}"; fi
        case "$t" in
            ip|cidr|port|temp)
                jstr "$a"; KS[i]+="${KS[i]:+,}{\"t\":\"$t\",\"a\":$REPLY,\"m\":\"$m\"${tc:+,\"tcp\":\"$tc\"}${ud:+,\"udp\":\"$ud\"},\"end\":$(num "$en")}"
                [ "$m" = all ] && FU[i]=1 || PA[i]=1
                if [ "$i" = 1 ]; then
                    case "$t" in
                        ip|cidr|port) [ -n "$deny" ] || deny="$x2" ;;
                        temp) if [ -z "$temp" ]; then
                                  if [ "$(num "$en")" -gt "$now" ]; then s=$(m "$M_TMIN_LEFT" "$(dur_text $(( en - now )))"); else s="$M_TMIN_GONE"; fi
                                  temp="$a · $s · $x2"; fi ;;
                    esac
                fi ;;
            allow|tallow)     # düz izin ve portsuz geçici izin: bütün portlar (ff 1); gelişmiş satır tek portluk (ff 0)
                [ "$m" = all ] && s=1 || s=0
                if [ "$s" -gt "${AF[i]}" ]; then AF[i]=$s; AS[i]="$x1"; fi
                if [ "$i" = 1 ] && { [ -z "$wl" ] || [ "$s" = 1 ] && [ "$wfull" = 0 ]; }; then wl="$x1${x2:+ ($x2)}"; wfull=$s; fi ;;
            lign) [ "$i" = 1 ] && [ -z "$lig" ] && lig="$x1" ;;
        esac
    done < <(awk -v h="$h" -v now="$now" "$AWK_A6""$AWK_SCM"'
        BEGIN { a6span(h, 128); TL[1] = A6LO; TH[1] = A6HI; a6span(h, 64); TL[2] = A6LO; TH[2] = A6HI
                a6span(h, 56); TL[3] = A6LO; TH[3] = A6HI; a6span(h, 48); TL[4] = A6LO; TH[4] = A6HI }
        function emit(t, a, m, tc, ud, en, x1, x2,   i) { gsub(/\037/, " ", x1); gsub(/\037/, " ", x2)
            for (i = 1; i <= 4; i++) if ((A6LO "" <= TL[i] "") && (A6HI "" >= TH[i] ""))
                print i "\037" t "\037" a "\037" m "\037" tc "\037" ud "\037" en "\037" x1 "\037" x2 }
        function span(a,   n, q, b, x) { n = split(a, q, "/"); b = (n > 1 ? q[2] : 128)
            if (b !~ /^[0-9]+$/ || b + 0 < 1 || b + 0 > 128) return 0
            x = a6hex(q[1]); if (x == "") return 0; a6span(x, b + 0); SB = b + 0; return 1 }
        function adv(tok,   nf, f, i, kv, v, pf) { AP = ""; AA = ""; pf = 0; nf = split(tok, f, "|"); APR = f[1]; ADR = f[2]
            for (i = 3; i <= nf; i++) { kv = f[i]; if (kv !~ /^[sd]=/) continue; v = substr(kv, 3)
                if (!pf) { if (index(v, ":") && v !~ /^[0-9:_]+$/) return 0; AP = v; pf = 1 } else { AA = v; break } }
            return (pf && AA != "" && index(AA, ":") > 0) }
        index($0, ":") == 0 { next }
        { l = $0; sub(/\r$/, "", l) }
        K == "T" || K == "A" {
            n = split(l, F, "|"); if (n < 5 || index(F[2], ":") == 0 || !span(F[2])) next
            tc = ""; ud = ""; p = F[3]; if (p != "") { if (p ~ /;udp/) { sub(/;udp/, "", p); ud = p } else { sub(/;tcp/, "", p); tc = p } }
            if (K == "T") emit("temp", tolower(F[2]), (F[3] == "" ? "all" : "ports"), tc, ud, F[1] + F[5], F[4], F[6])
            else if (F[1] + F[5] > now + 0) emit("tallow", tolower(F[2]), (F[3] == "" ? "all" : "ports"), tc, ud, F[1] + F[5], "csf.tempallow: " tolower(F[2]), F[6])
            next }
        { cm = ""; k = index(l, "#"); r = l; if (k) { cm = substr(l, k + 1); r = substr(l, 1, k - 1); gsub(/^[ \t]+|[ \t]+$/, "", cm); cm = scm(cm) }
          sub(/^[ \t]+/, "", r); if (r == "") next
          tok = r; sub(/[ \t].*$/, "", tok)
          if (index(tok, "|")) {
              if (!adv(tok) || !span(AA)) next
              tc = ""; ud = ""; if (APR == "udp") ud = AP; else tc = AP
              if (K == "D") emit("port", tolower(AA), "ports", tc, ud, 0, "", l)
              else if (LB != "csf.ignore") emit("allow", tolower(AA), "ports", tc, ud, 0, LB " (" APR " " ADR " " AP "): " tolower(AA), cm)
              next }
          if (index(tok, ":") == 0 || !span(tok)) next
          if (K == "D") emit(SB == 128 ? "ip" : "cidr", tolower(tok), "all", "", "", 0, "", l)
          else if (LB == "csf.ignore") emit("lign", tolower(tok), "all", "", "", 0, "csf.ignore: " tolower(tok), cm)
          else emit("allow", tolower(tok), "all", "", "", 0, LB ": " tolower(tok), cm) }' "${args[@]}" 2>/dev/null)
    # durum: tam ban > kısmi > yok; bütün portlara izin (düz satır, portsuz geçici izin) "alw". Sunucunun kendi adresi de izinli sayılır
    st6() { local j="$1" e=none o
        [ "${PA[j]}" = 1 ] && e=part; [ "${FU[j]}" = 1 ] && e=ban; [ "${AF[j]}" = 1 ] && e=alw
        [ "$j" = 1 ] && [ "$self" = true ] && e=alw
        o="{\"e\":\"$e\",\"k\":[${KS[j]}]"
        if [ "${AF[j]}" -ge 0 ]; then jstr "${AS[j]}"; o+=",\"al\":{\"ff\":${AF[j]},\"src\":$REPLY}"; fi
        [ "$j" = 1 ] && [ "$self" = true ] && o+=",\"self\":1"
        REPLY="$o}"; ST6_E="$e"; }
    if [ "$JSON" = 1 ]; then
        local o jd jt jw jl lv=""
        jstr "$deny"; jd="$REPLY"; jstr "$temp"; jt="$REPLY"; jstr "$wl"; jw="$REPLY"; jstr "$lig"; jl="$REPLY"
        st6 1; o="{\"ok\":true,\"ip\":\"$txt\",\"fam\":6,\"self\":$self,\"host\":\"\",\"asname\":\"\",\"pfx\":\"\",\"cc\":\"\",\"reg\":\"\",\"alloc\":\"\",\"asrc\":\"\",\"csrc\":\"\",\"serr\":\"\",\"psrc\":\"\""
        o+=",\"deny\":$jd,\"temp\":$jt,\"wl\":$jw,\"wle\":\"\",\"rig\":\"\",\"lig\":$jl,\"pend\":\"\",\"ign\":\"\",\"ign_by\":\"\",\"wfull\":$wfull,\"st\":$REPLY"
        for i in 2 3 4; do st6 "$i"; lv+="${lv:+,}\"${UN[i-2]}\":$REPLY"; done
        o+=",\"lvs\":{$lv},\"bl\":[],\"att\":{},\"try\":{},\"covers\":[],\"asn\":\"\",\"fwd\":false,\"lookup\":false,\"csf6\":$csf6}"
        printf '%s\n' "$o"
    else
        echo "$txt"
        st6 1
        [ -n "$deny" ] && lk_row "$M_L_DENY" "$deny"
        [ -n "$temp" ] && lk_row "$M_L_TEMP" "$temp"
        [ -n "$wl" ]   && { wl_short "$wl"; lk_row "$M_L_WL" "$REPLY"; }
        [ -n "$lig" ]  && lk_row "$M_L_WL" "$lig"
    fi
    return 0
}
do_lookup() {
    local ip="$1" n host="" fwd=false txt asn="" pfx="" cc="" reg="" alloc="" asname="" a b c d i
    local deny="" temp="" tlsec="" tdir="" wl="" rig="" pend="" ign="" line t tip port dir to note now
    if [[ "$ip" == *:* ]]; then do_lookup6 "$ip"; return; fi     # IPv6: ayrı yol (V1); aşağısı yalnız IPv4
    if ! [[ "$ip" =~ $IPV4_RE ]] || ! cidr_range "$ip"; then
        if [ "$JSON" = 1 ]; then jstr "$(m "$M_BAD_IP" "$ip")"; echo "{\"ok\":false,\"error\":$REPLY}"; else m "$M_BAD_IP" "$ip"; echo; fi
        return 2
    fi
    n=$R_LO; now=$(date +%s); pa "lk · başlangıç"
    # Ters DNS (ad + ileri doğrulama) ARKA PLANDA: ağ cevabını beklerken csf.deny okunur ve sahip sorulur (lin'de ölçüldü: ters DNS
    # 720 ms, sahip 2640 ms art arda). Sonuç dosyadan; dosya açılamazsa eski sıra (önce ters DNS)
    local ptf="" ptp=""
    ptf=$(mktemp 2>/dev/null) || ptf=""
    if [ -n "$ptf" ]; then
        ( ptr_lookup "$ip"; h="$REPLY"; f=false
          [ -n "$h" ] && resolve_a "$h" && printf '%s\n' "$REPLY" | grep -qxF "$ip" && f=true
          printf '%s\n%s\n' "$h" "$f" > "$ptf" ) >/dev/null 2>&1 &
        ptp=$!
    else
        ptr_lookup "$ip"; host="$REPLY"
        if [ -n "$host" ] && resolve_a "$host" && printf '%s\n' "$REPLY" | grep -qxF "$ip"; then fwd=true; fi; pa "lk · ters DNS"
    fi
    # hızlı aşamada ban geçmişi (bl_load) ve etkisiz ban hesabı (ineff_load) kurulmaz: ikisi de yalnız atlanan bölümlerde kullanılır
    [ "$LK_FAST" = 1 ] && [ "$JSON" = 1 ] && PD_HAM=1
    parse_deny "$DENY_FILE" 1; PD_HAM=0; pa "lk · csf.deny okuma"
    IFS=. read -r a b c d <<< "$ip"
    # sahip: listelerin önbelleğiyle aynı çözücü (ASN, ad, ülke CSF verisinden; duyurulan aralık Team Cymru'dan)
    local serr psrc pfxc=0 asrc csrc rdns
    owner_resolve "$ip"; asn="$RES_ASN"; asname="$RES_NAME"; cc="$RES_CC"; pfx="$RES_PFX"; reg="$RES_REG"; alloc="$RES_ALLOC"; serr="$RES_SERR"; psrc="$RES_PSRC"; rdns="$RES_DNS"
    pa "lk · sahip"
    if [ -n "$ptp" ]; then
        wait "$ptp" 2>/dev/null; { IFS= read -r host; IFS= read -r fwd; } 2>/dev/null < "$ptf"; rm -f "$ptf"
        [ "$fwd" = true ] || fwd=false; pa "lk · ters DNS (kalan bekleme)"
    fi
    asrc="$RES_ASRC"; csrc="$RES_CSRC"      # sağlayıcının ve ülkenin kaynağı (csf | cymru | cache): kartın Kim bölümü yazar
    # Team Cymru sorulamadıysa (SERVFAIL, REFUSED, zaman aşımı) bilinmeyen alanlar sahip önbelleğinden (son başarılı sorgu); kaynak
    # "cache" / pfxc. CSF verisi olmayan sunucuda sahip, verisi olan sunucuda duyurulan aralık böyle gelir; önbellek silinmez
    # Sorgu kapalıyken ya da cevap eksikken de (LOOKUP=0): tur kararlarını sahip önbelleğinden verir (duyurulan aralık sayımı, otomatik
    # aralık banı); kart aynı aralığı göstermezse "Duyurulan aralık" satırı ve sayımı hiç çizilmiyordu (gerçek CSF'te görüldü, 1.16.12)
    if [ "$rdns" = 0 ] || [ -z "$asn" ] || [ -z "$pfx" ]; then
        owners_load
        local q="$a.$b.$c"
        [ -z "$asn" ] && [ -n "${OWN_A[$q]}" ] && { asn="${OWN_A[$q]}"; asname="${OWN_N[$q]}"; asrc=cache; }
        [ -z "$cc" ] && [ -n "${OWN_C[$q]}" ] && { cc="${OWN_C[$q]}"; csrc=cache; }
        [ -z "$pfx" ] && [ -n "${OWN_P[$q]}" ] && { pfx="${OWN_P[$q]}"; pfxc=1; }
    fi
    if [ -n "$asn" ]; then
        # önbellekteki sahip bu taze cevaptan farklıysa blok "eskimiş" işaretlenir; tur onu önce yeniden sorar (backfill_owners).
        # Kart taze sahibi, listeler önbelleği gösteriyordu: blok başka ASN'ye geçince ikisi çelişiyordu (173.46.80: liste AS47007,
        # kart AS212238). Panel sahip dosyasına yazmaz (turla yarışmasın): yalnız işaret dosyasına satır ekler
        if [[ "$asn" =~ ^[0-9]+$ ]]; then
            owners_load
            # sahip ya da duyurulan aralık önbellektekinden farklıysa blok eskimiş sayılır, tur önce onu yeniler (liste menüsü kartla aynı aralığı önersin)
            [ -n "${OWN_A[$a.$b.$c]+x}" ] && { [ "${OWN_A[$a.$b.$c]}" != "$asn" ] || { [ -n "$pfx" ] && [ "${OWN_P[$a.$b.$c]}" != "$pfx" ]; }; } && [ "$DRY" != 1 ] && echo "$a.$b.$c" >> "$OWNERS_FILE.stale" 2>/dev/null
        fi
    fi
    [ -n "${DENY_IP[$ip]+x}" ] && deny="$(deny_line "$ip")"
    # IP'yi kapsayan bütün seviyeler, en dardan genişe: blok / ağ / başka aralıklar, port sınırlı satırlar
    # (yalnız IP'ye özgü olanlar; "herkese" kuralları sunucu geneli), CC_DENY ülke ve ASN listeleri
    local covers=() cvj ln ccd ccp op own psv pps
    local -A pseen=()
    for i in "${!DC_LO[@]}"; do
        (( DC_LO[i] <= n && DC_HI[i] >= n )) || continue
        ln="$(deny_line "${DC_TXT[i]}")"
        op=$(grep -F "csf_autogroup: exception for ${DC_TXT[i]} [" "$CSF_DIR/csf.allow" 2>/dev/null | head -n 1 | sed -n 's#.*\[svc=\([a-z,]*\)\(;ports=\([0-9a-z,/-]*\)\)\{0,1\}\].*#\1|\3#p')
        jstr "${ln:-${DC_TXT[i]}}"
        covers+=("$(( DC_HI[i] - DC_LO[i] ))|{\"kind\":\"cidr\",\"cidr\":\"${DC_TXT[i]}\",\"line\":$REPLY${op:+,\"open\":\"${op%%|*}\",\"open_extra\":\"${op#*|}\"}}")
    done
    while IFS= read -r ln; do
        adv_parse "$ln" || continue
        adv_wide "$ADV_CIDR" && continue
        cidr_range "$ADV_CIDR" || continue
        (( R_LO <= n && R_HI >= n )) || continue
        own=false; psv=""; pps="$ADV_PORTS"
        if [[ "$ln" == *"# csf_autogroup:"* ]]; then          # eklentinin kısmi banı: bölünmüş satırlar tek kayıt
            [ -n "${pseen[$ADV_CIDR]}" ] && continue
            pseen[$ADV_CIDR]=1; own=true
            [[ "$ln" =~ $RE_SV ]] && psv="${BASH_REMATCH[1]}"
            pps=$(uniq_ports "$(grep -F "|s=$ADV_CIDR # csf_autogroup:" "$DENY_FILE" | sed -n 's/.*|d=\([0-9,_]*\)|s=.*/\1/p' | paste -sd, -)")
            ln="${ln/|d=$ADV_PORTS|/|d=$pps|}"
        fi
        jstr "$ln"
        covers+=("$(( R_HI - R_LO ))|{\"kind\":\"port\",\"cidr\":\"$ADV_CIDR\",\"proto\":\"$ADV_PROTO\",\"dir\":\"$ADV_DIR\",\"ports\":\"$pps\",\"own\":$own,\"svc\":\"$psv\",\"line\":$REPLY}")
    done < <(grep -F '|' "$DENY_FILE" 2>/dev/null | grep -v '^[[:space:]]*#')
    geo_codes; ccd=" $GC_D "; ccp=" $GC_P "
    # ülke banı: yalnız CSF'in kendi verisi; sağlayıcı banı: eklentinin uygulanmış listesi (geo_zone). Verisi olmayan kod kapatmaz (csf.pl kümeyi bölge dosyasından
    # doldurur; ölçüldü 2026-11-10) — önce o durumda Team Cymru'nun ülke / ASN'i kullanılıyordu
    local cpt cpu w gc
    csf_geo_cover "$n" "$n" $ccd $ccp; gc=" $REPLY "
    cpt=$(conf_val CC_DENY_PORTS_TCP); cpu=$(conf_val CC_DENY_PORTS_UDP)
    [[ "$cpt" =~ ^[0-9,:_-]*$ ]] || cpt=""; [[ "$cpu" =~ ^[0-9,:_-]*$ ]] || cpu=""
    for w in $gc; do
        if [[ "$ccd" == *" $w "* ]]; then
            if [[ "$w" == AS* ]]; then covers+=("4294967297|{\"kind\":\"asn\",\"what\":\"$w\"}"); else covers+=("4294967296|{\"kind\":\"cc\",\"what\":\"$w\"}"); fi
        fi
        if [[ "$ccp" == *" $w "* ]]; then
            if [[ "$w" =~ ^AS([0-9]+)$ ]]; then       # sağlayıcının kendi kuralı; "exc":1 ise tcp / udp AÇIK kalan portlar (alan sonda)
                cl_pol "as${BASH_REMATCH[1]}"
                covers+=("4294967298|{\"kind\":\"ccport\",\"what\":\"$w\",\"tcp\":\"$CP_T\",\"udp\":\"$CP_U\"$([ "$CP_K" = exc ] && echo ',"exc":1')}")
            else covers+=("4294967298|{\"kind\":\"ccport\",\"what\":\"$w\",\"tcp\":\"$cpt\",\"udp\":\"$cpu\"}"); fi
        fi
    done
    if cloud_has "$ip"; then      # kapsayan HER liste kendi kuralıyla (ilk sırada cl_pick: en çok kapatan)
        local cwn cwf="$REPLY" cwi=0
        for cwn in $cwf ${CLOUD_ALL}; do
            [ "$cwi" -gt 0 ] && [ "$cwn" = "$cwf" ] && continue
            cl_desc "$cwn"; covers+=("4294967299.$cwi|{\"kind\":\"cloud\",\"what\":\"$cwn\",$REPLY}"); cwi=$((cwi + 1))
        done
    fi
    bkl_has "$ip" && covers+=("4294967300|{\"kind\":\"bkl\",\"what\":\"$REPLY\"}")    # CSF blok listesi (her port, gelen)
    cvj=$(printf '%s\n' "${covers[@]}" | grep . | sort -t'|' -k1,1n | cut -d'|' -f2- | paste -sd, -)
    if tb_cover "$n"; then                 # geçici liste: tek okuyucu (satır dosyadaysa ban duruyor; süresi dolmuşsa lfd kaldırıyor)
        local tbi=$REPLY tleft=$(( TB_E[REPLY] - now )); tlsec=$tleft
        if [ "$tleft" -gt 0 ]; then tleft=$(m "$M_TMIN_LEFT" "$(dur_text "$tleft")"); else tleft="$M_TMIN_GONE"; fi
        temp="${TB_A[tbi]} · $tleft · ${TB_C[tbi]}"; tdir="${TB_D[tbi]}"
    fi
    pa "lk · kapsamalar"; local wff=0
    if wl_saved "$n"; then [ -n "$WS_HIT" ] && { wl="$WS_HIT"; wff=$WS_FF; }
    else wl_best "$n" "$n" && { wl="$WL_HIT"; wff=$WL_BEST_FF; }; fi; pa "lk · iy · en güçlü izin (wl_best)"   # satır yorumuyla: "csf.allow: IP (ofis)"; tam izin tek portluk satırdan önce
    # gelişmiş izin satırı banla birlikte ne yapar (ölçüldü, CSF 16.33): ban gelen yönü, iki yönlüyse giden yönü de keser ve
    # kurulmuş bağlantıların kabulü ondan sonra gelir; tek yönlü satırın açtığı bağlantının cevabı öbür yönde düşer.
    # wle: pair = karşı yön satırı da var (aynı protokol, aralık ve port; port alanı karşı türde: gelen d=P ↔ giden s=P, gelen
    # s=P ↔ giden d=P; bütün portlarda tür fark etmez), satır o portu açar; in_ok = gelen yön satırı, ban
    # giden yönü kesmiyor (ya da ban yok), satır o portu açar; in_x = gelen yön satırı ama ban iki yönlü, açmaz; out = yalnız
    # sunucunun bu adrese açtığı bağlantılar için, ban onları da keser.
    local wle=""
    if [[ "$wl" =~ \((tcp|udp)\ (in|out)\ ([sd])=([^\)]*)\):\ ([0-9./]+) ]]; then
        wle="${BASH_REMATCH[2]}"
        if [ "$WS_OK" = 1 ]; then [ "$WS_PAIR" = 1 ] && wle=pair; else wl_pair_txt "$wl" && wle=pair; fi      # çift satır: aralık banı kararıyla aynı işlev (wl_cut)
        if [ "$wle" = in ]; then
            wle=in_ok
            { [ -n "$deny" ] || [[ "$cvj" == *'"kind":"cidr"'* ]]; } && [ "$(conf_val LF_BLOCKINONLY)" != 1 ] && wle=in_x
            [[ "$tdir" == *out* ]] && wle=in_x
        fi
    fi
    if [ -n "$host" ] && [ "${#RIGNORE[@]}" -gt 0 ]; then
        rig_match "$(printf '%s' "$host" | LC_ALL=C tr '[:upper:]' '[:lower:]')" "$ip" && rig="$REPLY"   # motorun beyaz liste kuralıyla aynı
    fi
    pa "lk · iy · izin çifti, ters DNS izni"; local lig=""; lfd_ign_list "$ip" && lig="$REPLY"; pa "lk · iy · lfd yoksayma listesi"
    local p24="${ip%.*}"
    line=$(grep -m1 -E "^${p24//./\\.} [0-9]{4}-[0-9]{2}-[0-9]{2}$" "$SAYAC_FILE" 2>/dev/null)
    [ -n "$line" ] && [[ ! "${line#* }" < "$(watch_cut "${line%% *}")" ]] && pend="${line#* }"   # turun ölçütü: süresi içinde
    # IP'yi içine alan her yoksayma (tek IP, /24, /16, izin ya da duyurulan aralık): motorun bildirim kuralıyla aynı
    local ign_by="" ign_t=""
    if ign_covers "$ip" && ign_until "$IGN_HIT"; then
        ign="$IGN_HIT → $IGN_UNTIL_TXT"; ign_since "$IGN_HIT"; ign_by="$IGN_BY"; ign_t="$IGN_T"
    fi

    pa "lk · iy · izleme, susturma"
    if [ "$JSON" = 1 ]; then
        local o="{\"ok\":true,\"ip\":\"$ip\"" k v
        if { [ "$WS_OK" = 1 ] && [ -n "$WS_SELF" ]; } || { [ "$WS_OK" != 1 ] && self_overlap "$n" "$n"; }; then o+=",\"self\":true"; else o+=",\"self\":false"; fi   # sunucunun kendi adresi: ban konamaz
        for k in host asname pfx cc reg alloc asrc csrc serr psrc deny temp wl wle rig pend ign ign_by; do
            v="${!k}"; jstr "$v"; o+=",\"$k\":$REPLY"
        done
        [ -n "$temp" ] && [ "${tlsec:-0}" -gt 0 ] && o+=",\"tleft\":$tlsec"   # geçici banın kalan süresi (sn): kart "Kendi banı" satırında gösterir
        [ "$pfxc" = 1 ] && o+=",\"pfxc\":true"     # aralık önbellekten (sahip kaynakları şu an sorulamadı)
        # izin bütün portları açıyor mu: motorun ölçütü (wl_full_idx; ineff ve izinli saldırgan sayımıyla aynı). Panel ban / izin
        # düğmelerini ve sonucu buna göre çizer (önce etiketten kendisi tahmin ediyordu: Imunify etiketini tam izin sayıyordu)
        if [ "$wff" = 3 ] && [ "$wle" = in_ok ]; then o+=",\"wfull\":1,\"wfin\":1"; else o+=",\"wfull\":$([ "$wff" = 1 ] && echo 1 || echo 0)"; fi
        [ -n "$ign_t" ] && o+=",\"ign_t\":$ign_t"
        pa "lk · izin, yoksayma"     # tek durum kaydı (Etkisini ölç, aralık kartı, kaynak ayrıntısı aynı işlevden)
        # üst seviyelerin kaydı (kartın Blok / Duyurulan aralık / Ağ satırları "kapalı mı, neyin içinde"yi buradan okur): blok, ağ ve
        # /8–/23 duyurulan aralık (blok ya da ağa eşit değilse)
        local lvk="${ip%.*}.0/24"$'\n'"${ip%.*.*}.0.0/16" lvj
        if [[ "$pfx" =~ ^[0-9.]+/([0-9]+)$ ]] && [ "${BASH_REMATCH[1]}" -ge 8 ] && [ "${BASH_REMATCH[1]}" -lt 24 ] && [ "${BASH_REMATCH[1]}" != 16 ]; then lvk+=$'\n'"$pfx"; fi
        if wid_on; then wid_unit "$ip"; [[ $'\n'"$lvk"$'\n' == *$'\n'"$REPLY"$'\n'* ]] || lvk+=$'\n'"$REPLY"; fi
        # IP'nin ve üst seviyelerin kaydı TEK çağrıda (1.18.1): durum kaydının awk'ı her çağrıda bütün girdileri (geçici liste, csf.deny,
        # izin satırları, ülke / sağlayıcı / kiralık / blok aralıkları, Imunify kümeleri) baştan yükler — ayrı iki çağrı hepsini iki kez
        # yüklüyordu (lin'de ölçüldü: 590 + 600 ms)
        local stall="" stj=""
        st_prep && stall=$(printf '%s\n%s\n' "$ip" "$lvk" | obj_state)
        stj=$(awk -F'\t' -v k="$ip" '$1 == k { print $3; exit }' <<< "$stall"); [ -n "$stj" ] || stj='{"e":"none","k":[]}'
        lvj=$(awk -F'\t' -v k="$ip" 'NF >= 3 && $1 != k { printf "%s\"%s\":%s", (n++ ? "," : ""), $1, $3 }' <<< "$stall")
        o+=",\"st\":$stj,\"lvs\":{$lvj}"; pa "lk · durum kaydı (IP + seviyeler)"
        # IP'nin kendi izni (panelden kaldırılabilen): csf.allow'daki kendi satırı ve geçici izin (kalan saniye)
        local al_l al_t
        al_l=$(grep -m1 -E "^${ip//./\\.}([[:space:]]|$)" "$CSF_DIR/csf.allow" 2>/dev/null)
        al_t=$(awk -F'|' -v ip="$ip" -v now="$now" '$2 == ip && $1 + $5 > now { print $1 + $5 - now; exit }' "$CSF_VAR/csf.tempallow" 2>/dev/null)
        if [ -n "$al_l" ]; then jstr "$al_l"; o+=",\"alw\":{\"k\":\"perm\",\"line\":$REPLY}"
        elif [[ "$al_t" =~ ^[0-9]+$ ]]; then o+=",\"alw\":{\"k\":\"temp\",\"left\":$al_t}"; fi
        pa "lk · izin kaydı"
        # KARTIN İKİ AŞAMASI (1.18.2): --fast yalnız buraya kadar olan KARAR alanlarını verir (kim, ne kapatıyor, izin, susturma, durum
        # kaydı, üst seviyelerin durumu) — panel kartı bununla hemen çizer; ban geçmişi, denemeler, kural sayımları, izlenen birimler ve
        # AbuseIPDB tam sorgudan (ikinci istek) gelir. Hızlı cevabın her alanı tam cevaptakiyle AYNI değerdir (bekçi: durum tablosu)
        if [ "$LK_FAST" = 1 ]; then
            [ -n "$lig" ] && { jstr "$lig"; o+=",\"lig\":$REPLY"; }
            o+=",\"part\":\"fast\",\"covers\":[$cvj],\"asn\":\"$asn\",\"fwd\":$fwd,\"lookup\":$([ "$LOOK_INIT" = 1 ] && echo true || echo false)}"
            echo "$o"; return 0
        fi
        ACCT_RO=1; acct_need "$ip"; pa "lk · denemeler"; [ -n "${ACCTM[$ip]}" ] && o+=",\"acct\":${ACCTM[$ip]}"   # günlüklerde bu IP'nin denedikleri (posta, SSH, FTP, cPanel, web)
        local bp="${ip%.*}" btc=0
        tpk_load; pa "lk · geçici eşik sayımı"; btc=${TPK_N[$bp]:-0}     # turun geçici eşik sayımıyla aynı (son turdan bu yana aynı anda geçici banlı en çok tekil)
        # ban geçmişi: bu IP'nin tekil banları, yeniden eskiye en çok 20 ([tür, başlangıç, bitiş, sebep]; bitiş 0 = kalıcı ve sürüyor)
        local bk bs be br blj=""
        bl_load
        local bx bv
        while IFS='|' read -r bk bs be br bx bv; do
            [ -n "$bk" ] || continue; short_reason "$br" "$ip"; jstr "$REPLY"; blj+="${blj:+,}[\"$bk\",$bs,$be,$REPLY,${bx:-$be},$([ "$bv" = e ] && echo 1 || echo 0)]"
        done < <(printf '%s\n' "$BLV" | awk -F'|' -v ip="$ip" '$1 == ip { print $2 "|" $3 "|" $4 "|" $5 "|" ($6 != "" ? $6 : $4) "|" $7 }' | sort -t'|' -k2,2nr | head -n 20)
        o+=",\"bl\":[$blj]"; pa "lk · ban geçmişi"
        # ihlal edilen servisler (1.16.61): ban geçmişinin sebepleri (cls; tekrar banda önceki banın servisi) + günlükteki denemeler —
        # aralıkta inside_attacks ile aynı iki kaynak. Ban penceresinin önerisi bunu okur (panel yeniden sınıflamaz)
        local atk atj="" atS=" " atI="$IFS"; IFS=$' \t\n'     # liste kelimelere bölünür: çağıranın IFS'inden bağımsız
        for atk in $(printf '%s\n' "$BLV" | awk -F'|' -v ip="$ip" "$AWK_CLS"'$1 == ip { print cls($5) }'); do
            if [ "$atk" = repeat ]; then perm_cls_load "$ip"; atk="${PERM_CLS[$ip]:-repeat}"; fi
            [[ "$atk" =~ ^[a-z]+$ ]] && [[ "$atS" != *" $atk "* ]] || continue; atS+="$atk "; atj+="${atj:+,}\"$atk\":1"
        done
        # günlükteki denemelerin servisleri AYRI alanda (1.16.63): ihlal değil; ban penceresi ayrı satırda söyler
        # izinli IP'nin denemeleri sayılmaz (1.16.74): aralık penceresinin IN_TRY kuralı (bütün portlara izinli ya da banı işlemeyen)
        local trk trj="" trw=""; trw=$(printf '%s\n' "$ip" | wl_ff_ips)
        if [ -z "$trw" ] && [ -z "${INEFF[$ip]+x}" ]; then for trk in ${ACCTS[$ip]//,/ }; do [[ "$trk" =~ ^[a-z]+$ ]] && trj+="${trj:+,}\"$trk\":1"; done; fi
        IFS="$atI"; o+=",\"att\":{$atj},\"try\":{$trj}"
        # izlenen blok: olay kaydı başlamadan izlemeye alınmışsa sebebi ban geçmişinden (izleme gününe kadar o blokta geçici banlananlar)
        if [ -n "$pend" ]; then
            local pe1 pbj="" pi pw
            pe1=$(date -d "${pend%% *} 23:59:59" +%s 2>/dev/null || echo 0)
            while IFS='|' read -r pi pw; do
                [ -n "$pi" ] || continue; short_reason "$pw" "$pi"; jstr "$REPLY"; pbj+="${pbj:+,}{\"ip\":\"$pi\",\"why\":$REPLY}"
            done < <(printf '%s\n' "$BLV" | awk -F'|' -v p="$bp." -v e1="$pe1" 'index($1, p) == 1 && $2 == "t" && $3 + 0 <= e1 + 0 && $3 + 0 >= T[$1] + 0 { T[$1] = $3; R[$1] = $5 }
                END { for (i in T) print T[i] "|" i "|" R[i] }' | sort -t'|' -k1,1nr | head -n 40 | cut -d'|' -f2-)
            o+=",\"pbl\":[$pbj]"
        fi
        local bold=(${ipsold24[$bp]:-})     # kalıcı tekil penceresinden eski (eşiğe sayılmayan) tekiller
        # "e": eşiğe sayılan tekil (turun sayımı: servisi zaten kapalı olanlar düşülür); tekil yoksa hesaplanmaz
        local bel=${count24[$bp]:-0}; [ "$bel" -gt 0 ] && { open_count SINGLE_NOTE ${ips24[$bp]}; bel=$REPLY; }
        o+=",\"blk\":{\"s\":${count24[$bp]:-0},\"o\":${#bold[@]},\"t\":$btc,\"ts\":$RULE_B24_PERM_N,\"tt\":$RULE_B24_SAME_N,\"pw\":$RULE_B24_PERM_WIN,\"w\":${TSL_N[$bp]:-0},\"wh\":${TSH_EFF:-0},\"e\":$bel,\"pp\":$(lv_pp B24 "$bp"; echo "$REPLY")}"   # w: dağınık geçici banlar sayımı (temp_elig, turla aynı)
        # ağ (/16): turun şüpheli ağ sayımının kendisi (net_count). Eşik RULE_N16_ALL_N ve en az 2 farklı blok
        # basamaklar turunkiyle aynı (net_count): ağda bu IP'nin sahibinin tekilleri ve alt birimleri (u: duyurulan aralık ya da blok),
        # duyurulan aralıkta (/17–/23) aralığın tekilleri ve blokları; h = bugün basamağı tutuyor mu
        pa "lk · blok satırı"; local p16="${bp%.*}" nk
        [[ "$asn" =~ ^[0-9]+$ ]] || owners_load        # sorgu yoksa da turun kullandığı sahip önbelleği (yukarıda yalnız sorgu tutunca yüklenir)
        net_count; pa "lk · net_count"
        nk="$p16|${OWN_A[$bp]}"
        # her seviyenin satırı etkin yolların listesiyle (lv_pp; blok satırındaki "pp" ile aynı biçim). Ağda sayım o IP'nin sahibinin
        # tekilleri ve farklı alt birimleri; geniş ağ yalnız seviyede etkin yol varken (liste boş değilse)
        lv_pp N16 "$p16" "$nk"; o+=",\"net\":{\"pp\":$REPLY}"
        net_unit "$bp"
        [ -n "$NU_PF" ] && { lv_pp PFX "$NU_PF"; o+=",\"pnet\":{\"p\":\"$NU_PF\",\"pp\":$REPLY}"; }
        wid_unit "$ip"; local wu="$REPLY"; lv_pp WID "$wu"
        [ "$REPLY" != "[]" ] && o+=",\"wnet\":{\"p\":\"$wu\",\"pp\":$REPLY}"
        # IP'yi içine alan izlenen aralıklar (otomatik geçici banlanmış duyurulan aralık / ağ / geniş ağ): kartın o seviye satırı "izleniyor" der
        local prj="" prc prd
        while read -r prc prd; do [ -n "$prc" ] && prj+="${prj:+,}{\"cidr\":\"$prc\",\"since\":\"$prd\"}"; done < <(watch_over "$ip")
        [ -n "$prj" ] && o+=",\"pendr\":[$prj]"; pa "lk · üst seviyeler"
        [ -n "${ACCTM[$ip]}" ] && o+=",\"acct_t\":${ACCT_T:-0}"
        [ -n "$lig" ] && { jstr "$lig"; o+=",\"lig\":$REPLY"; }   # lfd'nin yoksayma listesi (CC_IGNORE, relay): Kontrol satırının kaynağıyla aynı işlev
        abuse_pub "$ip" && abuse_check "$ip" && o+=",\"abuse\":$REPLY"; pa "lk · AbuseIPDB"     # AbuseIPDB (anahtar tanımlıysa; özel adres sorulmaz)
        o+=",\"covers\":[$cvj],\"asn\":\"$asn\",\"fwd\":$fwd,\"lookup\":$([ "$LOOK_INIT" = 1 ] && echo true || echo false)}"
        echo "$o"; return 0
    fi
    echo "$ip"
    lk_row "$M_L_HOST" "${host:--}$([ -n "$host" ] && { [ "$fwd" = true ] && echo " · $M_L_FWD" || echo " · $M_L_NOFWD"; })"
    [ -n "$asn" ] && { own_clean "AS$asn ${asname:-?}"; lk_row "$M_L_OWNER" "$REPLY"; }
    if abuse_pub "$ip" && abuse_check "$ip"; then abuse_text "$REPLY"; lk_row "AbuseIPDB" "$REPLY"; fi
    [ -n "$pfx" ] && lk_row "$M_L_PREFIX" "$pfx ($cc)"
    [ -n "$reg" ] && lk_row "$M_L_REG" "$reg · $alloc"
    [ -n "$deny" ]  && lk_row "$M_L_DENY" "$deny"
    local cv
    while IFS= read -r cv; do
        cv="${cv#*|}"
        case "$cv" in
            *'"kind":"cidr"'*)   lk_row "$M_L_DENY" "$(printf '%s' "$cv" | sed -n 's/.*"line":"\(.*\)"\(,"open":.*\)\{0,1\}}$/\1/p')" ;;
            *'"kind":"port"'*)   lk_row "$M_L_PORT" "$(printf '%s' "$cv" | sed -n 's/.*"line":"\(.*\)"}$/\1/p')" ;;
            # kiralık liste: kendi adıyla ve kuralıyla (önce aşağıdaki genel dala düşüp "CC_DENY azure" diye yazılıyordu). Kural yalnız
            # gelen yeni bağlantıya uygulanır; sunucunun o adrese giden bağlantısını kesmez
            *'"kind":"cloud"'*)  cloud_label "$(printf '%s' "$cv" | sed -n 's/.*"what":"\([^"]*\)".*/\1/p')"; local cln="$REPLY"
                                 cl_text "$(printf '%s' "$cv" | sed -n 's/.*"what":"\([^"]*\)".*/\1/p')"; lk_row "$M_L_CLOUD" "$cln · $REPLY" ;;
            *'"kind":"bkl"'*)    lk_row "$M_L_BKL" "$(printf '%s' "$cv" | sed -n 's/.*"what":"\([^"]*\)".*/\1/p') · $M_RULE_ALL" ;;
            # ülke / sağlayıcı banı: panelin seviye satırıyla aynı ("sağlayıcı banı AS1 · kapalı: Web"); önce ham "CC_DENY_PORTS AS1 · tcp 80,443"
            *)  local cw ct cu ck cl2; cw=$(printf '%s' "$cv" | sed -n 's/.*"what":"\([^"]*\)".*/\1/p')
                ct=$(printf '%s' "$cv" | sed -n 's/.*"tcp":"\([^"]*\)".*/\1/p'); cu=$(printf '%s' "$cv" | sed -n 's/.*"udp":"\([^"]*\)".*/\1/p')
                if [[ "$cw" == AS* ]]; then ck="$M_UK_asn"; cl2="$M_L_ASN"; else ck="$M_UK_cc"; cl2="$M_L_CC"; fi
                case "$cv" in *'"kind":"ccport"'*'"exc":1'*) ports_names "$ct" "$cu"; rule_text exc "$REPLY" ;;
                              *'"kind":"ccport"'*) ports_names "$ct" "$cu"; rule_text svc "$REPLY" ;; *) rule_text all ;; esac
                lk_row "$cl2" "$(m "$ck" "$cw") · $REPLY" ;;
        esac
    done < <(printf '%s\n' "${covers[@]}" | grep . | sort -t'|' -k1,1n)
    [ -n "$temp" ]  && lk_row "$M_L_TEMP" "$temp"
    [ -n "$wl" ]    && { wl_short "$wl"; lk_row "$M_L_WL" "$REPLY"; }
    [ -n "$rig" ]   && lk_row "$M_L_WL" "csf.rignore: $rig"
    [ -n "$lig" ]   && lk_row "$M_L_WL" "$lig"
    # izleme ve susturma satırının günü stamp_text ile (1.16.72, TUTARLILIK Z4: durum özeti ve bildirimler o biçimde, bu iki satır ham
    # ISO yazıyordu). Sondaki YYYY-AA-GG çevrilir; "süresiz" gibi metin olduğu gibi kalır
    lk_day() { if [[ "$1" =~ ^(.*[^0-9])?([0-9]{4}-[0-9]{2}-[0-9]{2})$ ]]; then local a="${BASH_REMATCH[1]}"; stamp_text "${BASH_REMATCH[2]}" day; REPLY="$a$REPLY"; else REPLY="$1"; fi; }
    [ -n "$pend" ]  && { lk_day "$pend"; lk_row "$M_L_PENDING" "${ip%.*}.0/24 · $REPLY"; }
    local lkc lkd; while read -r lkc lkd; do [ -n "$lkc" ] && { lk_day "$lkd"; lk_row "$M_L_PENDING" "$lkc · $REPLY"; }; done < <(watch_over "$ip")   # izlenen aralıklar (1.16.5)
    [ -n "$ign" ]   && { lk_day "$ign"; lk_row "$M_L_IGN" "$REPLY"; }
    acct_text "$ip"; [ -n "$REPLY" ] && lk_row "$M_L_ACCT" "$REPLY"
    return 0
}

# ── --action (WHM eklentisinin butonları) ───────────────────────────────────
# Çıkış kodu: 0 tamam · 1 başarısız · 2 geçersiz girdi · 3 meşgul · 4 ek onay gerekiyor (beyaz liste)
declare -A CSF_TN=() CSF_TMS=()   # csf çağrı sayısı ve süresi (ms), komut başına
ms_s() { printf '%d,%d' $(( $1 / 1000 )) $(( $1 % 1000 / 100 )); }   # 14230 → "14,2"
# (durum çıktısı da çağırır: İzlenenler satırının "k" alanı — tur bölümünde tanımlıyken durum kipinde yoktu)
rng_chain() {    # CIDR → REPLY = birimin (blok dahil) izlemedeki otomatik geçici ban zinciri (temp24 olayları; hangi yoldan olursa olsun). Zincir en
    # yeniden geriye: ardışık iki ban arası, öncekinin hücresinin izleme süresini aşmadıkça sürer. Sıfırlayanlar: kalıcı ban (add24,
    # promote), "İzlemeden çıkar" (manual_forget). Elle kaldırma sıfırlamaz: saldırgan "elle kaldırıldı, baştan başlıyor" fırsatı bulmasın.
    # TEK KAYNAK olay kaydı; blok dahil her birim (1.16.8: bloğun ayrı zincir sayımı kalktı — dağınık yol yalnız dağınık banları sayıyordu)
    REPLY=0; [ -r "$EVENTS_FILE" ] || return 0
    REPLY=$(grep -F "\"cidr\":\"$1\"" "$EVENTS_FILE" 2>/dev/null | rng_chain_awk " $1 " | cut -f2)
    [[ "$REPLY" =~ ^[0-9]+$ ]] || REPLY=0
}
# ZİNCİR SAYIMI TEK PROGRAM (1.16.53): rng_chain (tek birim) ve İzlenenler (bütün izlenen birimler, olay kaydının TEK geçişiyle) aynı
# awk'ı kullanır. Önce İzlenenler her izlenen birim için olay kaydını iki kez tarıyordu (son geçici ban + zincir): canlıda 43 blokta ~2,5 sn.
# Satırın birimi ilk "cidr" alanıdır (olay nesnesinin kendisi)
rng_chain_awk() { # " CIDR CIDR … " (stdin: olay satırları) → istenen her birim için "CIDR<TAB>zincir<TAB>son temp24 satırı"
    local tab; watch_tab; tab="$REPLY"
    LC_ALL=C awk -v want="$1" -v tab="$tab" -v wd="$WATCH_DAYS" -v now="$(date +%s)" '
        BEGIN { k = split(tab, a, " "); for (i = 1; i <= k; i++) { split(a[i], b, "="); W[b[1]] = b[2] } }
        { if (!match($0, /"cidr":"[0-9.\/]+"/)) next; c = substr($0, RSTART + 8, RLENGTH - 9); if (!index(want, " " c " ")) next
          if (!match($0, /"t":[0-9]+/)) next; t = substr($0, RSTART + 4, RLENGTH - 4) + 0
          if ($0 ~ /"type":"(promote|add24|manual_forget)"/) { N[c] = 0; L[c] = 0; next }
          if ($0 ~ /"type":"temp24"/) { lv = ""; pt = "all"; X[c] = $0
              if (match($0, /"lv":"[a-z0-9]+"/)) lv = substr($0, RSTART + 6, RLENGTH - 7)
              if (match($0, /"path":"[a-z]+"/)) pt = substr($0, RSTART + 8, RLENGTH - 9)
              if (lv == "") { lv = "b24"; pt = ($0 ~ /"slow":/) ? "slow" : "same" }      # 1.16.8 öncesi blok olayı: seviye / yol alanı yok
              R = (((lv ":" pt) in W) ? W[lv ":" pt] : wd) * 86400
              if (L[c] && t - L[c] > LR[c]) N[c] = 0
              LR[c] = R; N[c]++; L[c] = t } }
        END { k = split(want, q, " "); for (i = 1; i <= k; i++) { c = q[i]; n = N[c] + 0; if (L[c] && now - L[c] > LR[c]) n = 0; print c "\t" n "\t" X[c] } }'
}
slow_thr() {     # → REPLY = dağınık geçici banlarin eşiği (farklı IP): RULE_B24_SLOW_N (1.15.187'den beri düz sayı; eski "same" yüklemede çevrilir). TEK KAYNAK
    REPLY="${RULE_B24_SLOW_N:-3}"; [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 2 ] || REPLY="$RULE_B24_SAME_N"
}
temp_block_sec() {   # [HÜCRE = B24_SAME | B24_SLOW | PFX_ALL | N16_ALL] → REPLY = o hücrenin geçici banının süresi (saniye; RULE_<HÜCRE>_DUR), TB_SRC = set (Ayarlar'da saat) | csf (LF_TRIGGER_PERM) | def (TEMP_BLOCK_DEF)
    # "CSF ile aynı": csf.conf'un açıklaması ve lfd ~1685 (ölçüldü 2026-11-29): LF_TRIGGER > 0 iken LF_TRIGGER_PERM 1 = kalıcı, > 1 = o kadar
    # saniye geçici; LF_TRIGGER 0 iken her servisin LF_*_PERM'i ayrı ve LF_TRIGGER_PERM kullanılmaz → tek süre yok, TEMP_BLOCK_DEF
    local k="RULE_${1:-B24_SAME}_DUR" v; v="${!k:-csf}"
    if [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -gt 0 ]; then REPLY=$(( v * 3600 )); TB_SRC=set; return 0; fi
    tb_csf_sec
}
tb_csf_sec() {   # → REPLY = "CSF ile aynı" seçeneğinin süresi (saniye), TB_SRC csf | def — temp_block_sec ve çapraz kural (cfg_cross) aynı hesap
    local lt lp; lt=$(conf_val LF_TRIGGER); lp=$(conf_val LF_TRIGGER_PERM)
    if [[ "$lt" =~ ^[0-9]+$ && "$lp" =~ ^[0-9]+$ ]] && [ "$lt" -gt 0 ] && [ "$lp" -gt 1 ]; then REPLY="$lp"; TB_SRC=csf; return 0; fi
    REPLY="$TEMP_BLOCK_DEF"; TB_SRC=def
}
dur_text() {     # SANİYE → "7 gün" / "1 gün 6 sa" / "6 sa" / "1 sa 30 dk" / "15 dk" / "40 sn" — panelin dur() işleviyle aynı biçim
    # (gün varken dakika, saat varken saniye yazılmaz). Önce tam gün / tam saat dışındaki her süre saniyeyle yazılıyordu ("5400 sn")
    local s="${1:-0}" d h mn; [[ "$s" =~ ^[0-9]+$ ]] || s=0
    d=$(( s / 86400 )); h=$(( s % 86400 / 3600 )); mn=$(( s % 3600 / 60 ))
    if [ "$d" -gt 0 ]; then if [ "$h" -gt 0 ]; then m "$M_DUR_DH" "$d" "$h"; else m "$M_DUR_D" "$d"; fi
    elif [ "$h" -gt 0 ]; then if [ "$mn" -gt 0 ]; then m "$M_DUR_HM" "$h" "$mn"; else m "$M_DUR_H" "$h"; fi
    elif [ "$mn" -gt 0 ]; then m "$M_DUR_M" "$mn"
    else m "$M_DUR_S" "$s"; fi
}
act_out() {      # CODE MESAJ
    local ok=false k tl=""; [ "$1" = 0 ] && ok=true
    # elle işlem uzun sürerse nerede geçtiği görülsün: "Süre: 14,2 sn · csf -r 1× 9,1 sn · csf -tr 5× 4,0 sn"
    if [ -n "$ACT_T0" ]; then
        for k in "${!CSF_TMS[@]}"; do tl+=" · csf $k ${CSF_TN[$k]}× $(ms_s "${CSF_TMS[$k]}") sn"; done
        log "$(m "$M_A_TIME" "$ACT_NAME" "$(ms_s $(( ($(date +%s%N) - ACT_T0) / 1000000 )))")$tl"
        ACT_T0=""
    fi
    if [ "$JSON" = 1 ]; then jstr "$2"; echo "{\"ok\":$ok,\"code\":$1,\"message\":$REPLY}"; else echo "$2"; fi
    return "$1"
}
strip_dnd() {    # CIDR → satırdaki "do not delete" ifadesini kaldır (csf -dr ancak böyle siler)
    # csf.deny'nin inode'u korunur ve csf'in kendi kilidi (flock) tutulur: csf/lfd aynı anda
    # yazarsa beklesin, eski inode'a yazıp kaybolmasın. Önce yedek alınır.
    local tmp rc
    tmp=$(mktemp) || return 1
    cp -p "$DENY_FILE" "${DENY_FILE}.autogroup.bak" 2>/dev/null
    (
        command -v flock >/dev/null 2>&1 && { flock -x 8 || exit 1; }
        awk -v c="$1" '{ split($0, f, /[ \t]/); if (f[1] == c) gsub(/[ ]*-?[ ]*[Dd][Oo][ \t]+[Nn][Oo][Tt][ \t]+[Dd][Ee][Ll][Ee][Tt][Ee]/, ""); print }' \
            "$DENY_FILE" > "$tmp" && [ -s "$tmp" ] && cat "$tmp" > "$DENY_FILE"
    ) 8<"$DENY_FILE"
    rc=$?; rm -f "$tmp"; return $rc
}
SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
RE_SV='\[svc=([a-z,]*)'; RE_PO=';ports=([0-9a-z,/-]+)'
# csf.deny satırının TARİHİ tek tanım (P2 M-A, 1.15.173): lfd ve eklenti yorumun sonuna " - Sat Sep 26 12:00:00 2026" yazar
# (sunucu kopyasında tarihli 184 satırın hepsi bu biçimde). bash: RE_DATE (BASH_REMATCH[1] = tarih metni), RE_DCUT (tarihsiz metin);
# awk: AWK_DEP → deny_t(x) epoch (yoksa 0), deny_cut(x) tarihsiz metin. Önce altı kopya vardı: satır sonunda boşluk ya da CR, haftanın günü
# yazılmamış satırda farklı cevap veriyorlardı (biri tarih görüyor, öteki görmüyordu). Bekçi tests/tek-kaynak
RE_DATE='- ([A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]{1,2} [0-9:]{8} [0-9]{4})[[:space:]]*$'
RE_DCUT="^(.*[^[:space:]])[[:space:]]+$RE_DATE"
AWK_DEP='
function deny_t(x,  a, h, i) {
    if (!match(x, /- [A-Z][a-z][a-z] [A-Z][a-z][a-z] +[0-9][0-9]? [0-9][0-9]:[0-9][0-9]:[0-9][0-9] [0-9][0-9][0-9][0-9][[:space:]]*$/)) return 0
    split(substr(x, RSTART + 2), a, /[[:space:]]+/); split(a[4], h, ":")
    i = index("JanFebMarAprMayJunJulAugSepOctNovDec", a[2]); if (!i || (i - 1) % 3) return 0
    return mktime(a[5] " " ((i + 2) / 3) " " a[3] " " h[1] " " h[2] " " h[3]) }
function deny_cut(x) { sub(/[[:space:]]*- [A-Z][a-z][a-z] [A-Z][a-z][a-z] +[0-9][0-9]? [0-9][0-9]:[0-9][0-9]:[0-9][0-9] [0-9][0-9][0-9][0-9][[:space:]]*$/, "", x); return x }
# BAN SEBEBI tek kesici (1.16.70): bash short_reason ile ayni kural, awk yollari icin (saglayici banlari, kaynak ayrintisi, en sik sebep).
# Once uc yol uc ayri kesiciydi (biri tarihi, biri adresten sonrasini birakiyor, biri 100 / 120 / 140 karakterde kesiyordu).
# PERMBLOCK satiri kesilmez (sayilari kalir) ve ModSecurity numarasi cevrilmez: ikisini panelin whyText islevi cumleye cevirir.
# Bekci tests/senaryo/birim.sh (short_reason ile ayni cikti) ve tests/tek-kaynak
function why_cut(x, ip,  i, w, n, q, rn) {
    sub(/^[[:space:]]*#?[[:space:]]*/, "", x); sub(/^lfd: /, "", x); sub(/^lfd - /, "", x); x = deny_cut(x); rn = ""
    if (match(x, / - ([0-9.]+\/[0-9]+ kaldırılınca geri yüklendi|restored when [0-9.]+\/[0-9]+ was removed)$/)) { rn = substr(x, RSTART); x = substr(x, 1, RSTART - 1) }
    if (index(x, "(PERMBLOCK)")) return x rn
    if (ip != "") { i = index(x, ip); if (i > 1) x = substr(x, 1, i - 1) }
    sub(/[[:space:]]+$/, "", x)
    n = split(" from| by| for|:| -", q, "|")
    for (i = 1; i <= n; i++) { w = q[i]; if (length(x) >= length(w) && substr(x, length(x) - length(w) + 1) == w) x = substr(x, 1, length(x) - length(w)) }
    sub(/[[:space:]]+$/, "", x)
    return x rn }
'
# OLAY KAYDINDAKİ IP NESNESİ tek okuyucu (P2 M-C, 1.16.44): ev_obj() EVR'deki sıradaki {"ip":…} nesnesini EVO'ya, adresini EVIP'e alır
# (sebep metnindeki } ve \" nesneyi kesmez); ev_why(o) sebebi kaçışı çözülmüş düz metin olarak verir (\" → ", \\ → \, \n \t \r → boşluk).
# Önce yedi okuyucu vardı: dördü } içeren sebepte nesneyi yarıda kesiyor, kimi \" çözüyor kimi çözmüyordu; aralık kartı çözmeden yeniden
# JSON'a yazdığı için tırnak iki kez kaçışlanıyordu. Kullanım: EVR = satır; while (ev_obj()) { ip = EVIP; w = ev_why(EVO) … }
AWK_EVO='
function ev_obj() {
    if (!match(EVR, /"ip":"[0-9.]+"("([^"\\]|\\.)*"|[^"}])*/)) return 0
    EVO = substr(EVR, RSTART, RLENGTH); EVR = substr(EVR, RSTART + RLENGTH)
    EVIP = EVO; sub(/^"ip":"/, "", EVIP); sub(/".*/, "", EVIP); return 1 }
function ev_why(o,  v) {
    if (!match(o, /"why":"([^"\\]|\\.)*"/)) return ""
    v = substr(o, RSTART + 7, RLENGTH - 8)
    gsub(/\\\\/, "\001", v); gsub(/\\"/, "\"", v); gsub(/\\[nrt]/, " ", v); gsub(/\001/, "\\", v); return v }
'
# lfd GÜNLÜK SATIRI tek tanım (P2 M-L, 1.16.44). lfd satırı kendisi yazar (lfd.pl logfile, 16.33 ölçüldü): "Ay gün ss:dd:sn host lfd[PID]: mesaj",
# yıl yok (gelecekte kalan an geçen yıl sayılır). lfd_t → epoch (yoksa 0; ISO biçimi de okunur), lfd_msg → "lfd[PID]: " sonrası (lfd satırı
# değilse boş), lfd_ip → mesajdaki ilk IPv4; ilk adres bir aralıksa (NETBLOCK "a.b.c.0/24", CT_SUBNET) tekil ban değildir: boş. Önce iki okuyucu
# vardı: izinli IP okuyucusu NETBLOCK satırının ağ adresini tek IP banı sayıyordu, ban geçmişi okuyucusu atlıyordu.
AWK_LFD='
BEGIN { LFD_NOW = systime(); LFD_Y = strftime("%Y") + 0; split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", LFD_A, " "); for (LFD_I = 1; LFD_I <= 12; LFD_I++) LFD_MO[LFD_A[LFD_I]] = LFD_I }
function lfd_t(x,  a, h, e, q) {
    if (match(x, /^[A-Z][a-z][a-z] +[0-9]+ [0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) {
        split(substr(x, 1, RLENGTH), a, /[[:space:]]+/); if (!(a[1] in LFD_MO)) return 0; split(a[3], h, ":")
        e = mktime(LFD_Y " " LFD_MO[a[1]] " " a[2] " " h[1] " " h[2] " " h[3])
        if (e > LFD_NOW + 86400) e = mktime((LFD_Y - 1) " " LFD_MO[a[1]] " " a[2] " " h[1] " " h[2] " " h[3])
        return e > 0 ? e : 0 }
    if (match(x, /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ][0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) { q = substr(x, 1, 19); gsub(/[-T:]/, " ", q); e = mktime(q); return e > 0 ? e : 0 }
    return 0 }
function lfd_msg(x) { return match(x, /lfd(\[[0-9]+\])?: /) ? substr(x, RSTART + RLENGTH) : "" }
function lfd_ip(r,  v) { if (!match(r, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?/)) return ""; v = substr(r, RSTART, RLENGTH); return index(v, "/") ? "" : v }
'
SSH_PORTS_MEMO=""
ssh_ports() {    # sunucunun SSH port(lar)ı → REPLY ("22" ya da "33330"); süreç başına bir kez (sshd -T pahalı, kapsama denetimi IP başına sorar)
    local p
    [ -n "$SSH_PORTS_MEMO" ] && { REPLY="$SSH_PORTS_MEMO"; return; }
    p=$(sshd -T 2>/dev/null | awk '$1 == "port" && $2 ~ /^[0-9]+$/ { print $2 }' | sort -un | paste -sd, -)
    [ -z "$p" ] && p=$(awk 'tolower($1) == "port" && $2 ~ /^[0-9]+$/ { print $2 }' "$SSHD_CONFIG" 2>/dev/null | sort -un | paste -sd, -)
    REPLY="${p:-22}"; SSH_PORTS_MEMO="$REPLY"
}
# Posta portları her sunucuda farklı olabilir (WHM "exim on another port" 26 / 2525 ekler; Dovecot ManageSieve 4190): sunucudan okunur.
# Önce dinleyen süreç (ss -ltnp: "LISTEN … 0.0.0.0:465 … users:(("exim",…"), sonra yapılandırma (exim.conf daemon_smtp_ports,
# tls_on_connect_ports), yoksa varsayılan. Taklit köklerde (SIM_ROOT) makinenin süreçlerine bakılmaz: yalnız yapılandırma dosyası.
EXIM_CONF="${EXIM_CONF:-/etc/exim.conf}"
declare -A MAILP_MEMO=()
MAILP_SS=""; MAILP_SSD=""
MAILP_TTL=600
mail_ss() {      # → MAILP_SS = "exim=25,26,465,587 dovecot=110,143,993,995,4190" (dinleyen süreçler). ss -ltnp bir kez; sonuç
    # MAILP_TTL saniye dosyada (portlar nadiren değişir). -p bütün süreçlerin dosya tanıtıcılarını gezer: sunucuda tek çağrı 623 ms
    # ölçüldü ve durum çıktısı onu Exim ve Dovecot için iki kez çalıştırıyordu
    [ -n "$MAILP_SSD" ] && return 0; MAILP_SSD=1
    local f="$(dirname "$SAYAC_FILE")/mailports" now
    printf -v now '%(%s)T' -1
    if [ -r "$f" ] && [ $(( now - $(stat -c %Y "$f" 2>/dev/null || echo 0) )) -lt "$MAILP_TTL" ]; then MAILP_SS=$(< "$f"); return 0; fi
    MAILP_SS=$(ss -ltnp 2>/dev/null | awk '$1 == "LISTEN" { for (i = 1; i <= 2; i++) { pr = (i == 1 ? "exim" : "dovecot")
            if (index($0, "users:((\"" pr "\"")) { a = $4; sub(/.*:/, "", a); if (a ~ /^[0-9]+$/) P[pr, a + 0] = 1 } } }
        END { for (i = 1; i <= 2; i++) { pr = (i == 1 ? "exim" : "dovecot"); o = ""
                for (a = 1; a <= 65535; a++) if ((pr, a) in P) o = o (o == "" ? "" : ",") a
                printf "%s%s=%s", (i == 1 ? "" : " "), pr, o } }')
    [ -n "$MAILP_SS" ] && { printf '%s\n' "$MAILP_SS" > "$f.$$" && mv -f "$f.$$" "$f"; } 2>/dev/null
    return 0
}
mail_ports() {   # smtp | mread → REPLY = TCP portları ("25,26,465,587" / "110,143,993,995,4190"); süreç başına bir kez
    local k="$1" pr p=""
    [ -n "${MAILP_MEMO[$k]+x}" ] && { REPLY="${MAILP_MEMO[$k]}"; return; }
    [ "$k" = smtp ] && pr=exim || pr=dovecot
    if [ -z "${SIM_ROOT:-}" ]; then mail_ss; p=" $MAILP_SS"; p="${p#* $pr=}"; [ "$p" = " $MAILP_SS" ] && p=""; p="${p%% *}"; fi
    [ -z "$p" ] && [ "$k" = smtp ] && p=$(awk -F= '$1 ~ /^[ \t]*(daemon_smtp_ports|tls_on_connect_ports)[ \t]*$/ { n = split($2, a, /[ \t:,]+/); for (i = 1; i <= n; i++) if (a[i] ~ /^[0-9]+$/) print a[i] }' "$EXIM_CONF" 2>/dev/null | sort -un | paste -sd, -)
    [ "$k" = smtp ] && REPLY="${p:-25,465,587}" || REPLY="${p:-110,143,993,995}"
    MAILP_MEMO[$k]="$REPLY"
}
svc_ports() {    # SERVİS → REPLY = TCP portları (elle bandaki servis seçimi)
    case "$1" in
        web)  REPLY="80,443" ;;
        ssh)  ssh_ports ;;
        ftp)  REPLY="21" ;;
        cp)   REPLY="2077,2078,2079,2080,2082,2083,2086,2087,2095,2096" ;;   # cPanel, WHM, Webmail, WebDAV, CalDAV/CardDAV
        smtp|mread) mail_ports "$1" ;;                      # SMTP (Exim: teslim + şifreli gönderim) · posta okuma (Dovecot: IMAP, POP3)
        # eski anahtarlar (1.15.70 öncesi kayıtlar: csf.deny yorumu [svc=…], CLOUD_MODES): eski portlarıyla okunur, yeni seçimde yok
        min)  REPLY="25" ;;                                 # gelen posta (teslim)
        sync) REPLY="465,587,110,995,143,993" ;;            # posta eşitleme: gönderim, IMAP, POP3
        mout) REPLY="25" ;;                                 # giden posta
        wout) REPLY="80,443" ;;                             # giden web: sunucunun o aralıktaki API'lere, yedek hedeflerine erişimi
        dns)  REPLY="53" ;;
        *)    REPLY=""; return 1 ;;
    esac
}
WEBQ_MEMO=""
web_quic() {     # → 0: sunucuda UDP 443'ü dinleyen var (HTTP/3 / QUIC; LiteSpeed, yeni Apache/nginx). ss yoksa ya da taklit kökte
    # dinliyor sayılır (kısmi ban UDP 443 satırını her durumda yazar; bu yalnız "web kapalı mı" kararını etkiler)
    if [ -z "$WEBQ_MEMO" ]; then
        WEBQ_MEMO=1
        if [ -z "${SIM_ROOT:-}" ] && command -v ss >/dev/null 2>&1; then
            ss -lun 2>/dev/null | awk '$1 == "UNCONN" && $4 ~ /:443$/ { f = 1 } END { exit !f }' || WEBQ_MEMO=0
        fi
    fi
    [ "$WEBQ_MEMO" = 1 ]
}
udp_live() {     # "443,53,5000_5010" → REPLY = trafik taşıyan UDP portları: 443 yalnız sunucu HTTP/3 dinliyorsa (web_quic; svc_uports ile aynı
    # kural), ötekiler olduğu gibi. Kısmi web banı UDP 443 satırını her zaman yazar; QUIC yoksa o satır bir şey kapatmaz, kapsama
    # kararında sayılmaz (1.15.134: sağlayıcı kapsaması QUIC'e bakmadan UDP 443 istiyordu, "servis kapalı mı" kararı bakıyordu)
    local p o=""; for p in ${1//,/ }; do [ "$p" = 443 ] && ! web_quic && continue; o+="${o:+,}$p"; done; REPLY="$o"
}
svc_uports() {   # SERVİS → REPLY = "servis kapalı mı" denetiminin istediği UDP portları: web 443 (sunucu HTTP/3 dinliyorsa: web_quic),
    # dns 53. Sağlayıcı / ülke banı, kiralık liste ve eklentinin kısmi banı kararları hepsi bunu kullanır: önce ban web için UDP 443'ü
    # de kapatırken "web kapalı mı" denetimi yalnız TCP 80/443'e bakıyordu (HTTP/3 açıkken web kapalı sayılıyordu)
    case "$1" in web|wout) REPLY=""; web_quic && REPLY="443" ;; dns) REPLY="53" ;; *) REPLY="" ;; esac
}
uniq_ports() {   # "443,80,80,30000_35000" → "80,443,30000_35000" (tekil portlar ve CSF aralıkları, tekrarsız)
    uniq_ports_r "$1"; printf '%s\n' "$REPLY"
}
uniq_ports_r() { # aynısı → REPLY, dış program çalıştırmadan (1.18.5): önce her çağrı dört programlık boruydu (tr, awk, sort, paste) ve kural
    # çözümünde liste başına üç kez çağrılıyordu (ölçüldü: tek soruda ~27 çağrı). Sıra: ilk sayı, sonra aralığın ikinci sayısı (tekil port
    # aynı başlangıçlı aralıktan önce); aynı anahtarlı ikinci giriş atılır. Hatıra süreç boyunca
    local IFS=$' \t\n' x a b k i j n=0 K=() V=()
    if [ -n "${UPQ_M[_$1]+x}" ]; then REPLY="${UPQ_M[_$1]}"; return 0; fi
    for x in ${1//,/ }; do
        if [[ "$x" =~ ^[0-9]{1,9}$ ]]; then a=$((10#$x)); b=0; [ "$a" -ge 1 ] && [ "$a" -le 65535 ] || continue
        elif [[ "$x" =~ ^([0-9]{1,9})_([0-9]{1,9})$ ]]; then a=$((10#${BASH_REMATCH[1]})); b=$((10#${BASH_REMATCH[2]}))
        else continue; fi
        k=$(( a * 1000000000 + b ))
        for (( i = 0; i < n; i++ )); do [ "${K[i]}" -ge "$k" ] && break; done
        [ "$i" -lt "$n" ] && [ "${K[i]}" -eq "$k" ] && continue
        for (( j = n; j > i; j-- )); do K[j]="${K[j-1]}"; V[j]="${V[j-1]}"; done
        K[i]="$k"; V[i]="$x"; n=$(( n + 1 ))
    done
    REPLY=""; for (( i = 0; i < n; i++ )); do REPLY+="${REPLY:+,}${V[i]}"; done
    UPQ_M[_$1]="$REPLY"
}
declare -A UPQ_M=()
split_ports() {  # "8080, 30000-35000, 443/udp" → PS_ONE (TCP tekil portlar, virgüllü) · PS_RNG (TCP CSF aralıkları "A_B", boşluklu) ·
    # PS_UONE / PS_URNG (aynısı UDP: "/udp" son ekli olanlar; son eksiz ya da "/tcp" TCP); 1 = geçersiz
    local x a b u
    PS_ONE=""; PS_RNG=""; PS_UONE=""; PS_URNG=""
    [ -z "$1" ] && return 0
    [[ "$1" =~ ^[0-9]{1,5}(-[0-9]{1,5})?(/(tcp|udp))?(,[0-9]{1,5}(-[0-9]{1,5})?(/(tcp|udp))?)*$ ]] || return 1
    for x in ${1//,/ }; do
        u=0; case "$x" in */udp) u=1 ;; esac; x="${x%/*}"
        if [[ "$x" == *-* ]]; then
            a=$((10#${x%-*})); b=$((10#${x#*-}))
            [ "$a" -ge 1 ] && [ "$b" -le 65535 ] && [ "$a" -lt "$b" ] || return 1
            if [ "$u" = 1 ]; then PS_URNG+="${PS_URNG:+ }${a}_${b}"; else PS_RNG+="${PS_RNG:+ }${a}_${b}"; fi
        else
            a=$((10#$x)); [ "$a" -ge 1 ] && [ "$a" -le 65535 ] || return 1
            if [ "$u" = 1 ]; then PS_UONE+="${PS_UONE:+,}$a"; else PS_ONE+="${PS_ONE:+,}$a"; fi
        fi
    done
    return 0
}
ftp_passive() {  # FTP'nin pasif port aralığı (dosya aktarımı) → REPLY "30000_35000"; bulunamazsa boş
    local r=""
    [ -r "${PUREFTPD_CONF:-/etc/pure-ftpd.conf}" ] && r=$(awk '$1 == "PassivePortRange" && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ { print $2 "_" $3; exit }' "${PUREFTPD_CONF:-/etc/pure-ftpd.conf}")
    [ -z "$r" ] && [ -r "${PROFTPD_CONF:-/etc/proftpd.conf}" ] && r=$(awk '$1 == "PassivePorts" && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ { print $2 "_" $3; exit }' "${PROFTPD_CONF:-/etc/proftpd.conf}")
    # yoksa CSF'in TCP_IN'indeki ilk yüksek aralık (cPanel kurulumlarında pasif FTP için açılan 30000:35000 gibi)
    [ -z "$r" ] && r=$(conf_val TCP_IN | tr ',' '\n' | awk -F: 'NF == 2 && $1 >= 1024 && $2 > $1 { print $1 "_" $2; exit }')
    REPLY="$r"
}
chunks15() {     # "1,2,…" → 15'erlik gruplar (iptables multiport tek kuralda en çok 15 port alır)
    tr ',' '\n' <<< "$1" | awk 'NF { a[++n] = $1 } END { for (i = 1; i <= n; i += 15) { s = a[i]; for (j = i + 1; j < i + 15 && j <= n; j++) s = s "," a[j]; print s } }'
}
svc_wudp() {     # SERVİS → REPLY = kısmi banın o servis için YAZDIĞI UDP portları (TEK TANIM, T-2 1.15.148; panel durum JSON "svcpu"):
    # web 443 — HTTP/3 (QUIC) UDP 443'ten çalışır, LiteSpeed ve yeni Apache/nginx'te açık olabilir, satır her zaman yazılır; DNS 53
    case "$1" in web) REPLY="443" ;; dns) REPLY="53" ;; *) REPLY="" ;; esac
}
part_ports() {   # BSVC + BPORTS → REPLY = kapatılacak TCP portları; PART_UDPP = UDP'de de kapanacaklar; 1 = boş ya da geçersiz
    local x all=""
    PART_UDPP=""; PART_URNG=""
    for x in ${BSVC//,/ }; do
        case "$x" in
            web|ssh|ftp|cp|smtp|mread|min|sync|dns) svc_ports "$x"; all+="${all:+,}$REPLY"; svc_wudp "$x"; [ -n "$REPLY" ] && PART_UDPP+="${PART_UDPP:+,}$REPLY" ;;
            *) return 1 ;;
        esac
    done
    split_ports "$BPORTS" || return 1
    all+="${all:+,}$PS_ONE"; PART_RNG="$PS_RNG"
    PART_UDPP+="${PART_UDPP:+${PS_UONE:+,}}$PS_UONE"; PART_URNG="$PS_URNG"   # "Başka portlar"daki /udp olanlar
    uniq_ports_r "$all"
    [ -n "$REPLY$PART_RNG$PART_UDPP$PART_URNG" ]
}
exc_lines() {    # CIDR → EXC_LINES: tam banın yanına csf.allow'a girecek izin satırları; 1 = boş ya da geçersiz seçim
    local c="$1" x tin="" tout="" uin="" uout="" mk ch rng=""
    EXC_LINES=""
    [ -n "$BSVC$BPORTS" ] || return 1
    for x in ${BSVC//,/ }; do
        case "$x" in
            web|ssh|ftp|cp|smtp|mread|min|sync) svc_ports "$x"; tin+="${tin:+,}$REPLY" ;;   # aralıktan sunucuya gelen
            mout|wout) svc_ports "$x"; tout+="${tout:+,}$REPLY" ;;               # sunucudan aralığa giden
            dns) tin+="${tin:+,}53"; tout+="${tout:+,}53"; uin+="${uin:+,}53"; uout+="${uout:+,}53" ;;   # iki yönde, TCP ve UDP
            *) return 1 ;;
        esac
        case "$x" in                                                           # HTTP/3 (QUIC): UDP 443
            web) uin+="${uin:+,}443" ;;
            wout) uout+="${uout:+,}443" ;;
        esac
    done
    split_ports "$BPORTS" || return 1
    tin+="${tin:+,}$PS_ONE"; rng="$PS_RNG"; uin+="${uin:+${PS_UONE:+,}}$PS_UONE"; local urng="$PS_URNG"
    if [[ ",$BSVC," == *,ftp,* ]]; then ftp_passive; [ -n "$REPLY" ] && rng+="${rng:+ }$REPLY"; fi   # FTP aktarımı pasif portlardan
    [ -n "$tin$tout$rng$uin$urng" ] || return 1
    mk="csf_autogroup: exception for $c [svc=$BSVC${BPORTS:+;ports=$BPORTS}] - do not delete"
    tin=$(uniq_ports "$tin"); tout=$(uniq_ports "$tout"); uin=$(uniq_ports "$uin"); uout=$(uniq_ports "$uout")
    # CSF önce izin, sonra ban zincirine bakar; ban "kurulmuş bağlantı" kuralından da önce geldiği için her
    # servis iki yönlü yazılır: istek ve yanıt (yanıtın kaynak portu)
    for ch in $(chunks15 "$tin"); do EXC_LINES+="tcp|in|d=$ch|s=$c # $mk"$'\n'"tcp|out|s=$ch|d=$c # $mk"$'\n'; done
    for ch in $(chunks15 "$tout"); do EXC_LINES+="tcp|out|d=$ch|d=$c # $mk"$'\n'"tcp|in|s=$ch|s=$c # $mk"$'\n'; done
    for ch in $rng; do EXC_LINES+="tcp|in|d=$ch|s=$c # $mk"$'\n'"tcp|out|s=$ch|d=$c # $mk"$'\n'; done
    for ch in $(chunks15 "$uin"); do EXC_LINES+="udp|in|d=$ch|s=$c # $mk"$'\n'"udp|out|s=$ch|d=$c # $mk"$'\n'; done
    for ch in $(chunks15 "$uout"); do EXC_LINES+="udp|out|d=$ch|d=$c # $mk"$'\n'"udp|in|s=$ch|s=$c # $mk"$'\n'; done
    for ch in $urng; do EXC_LINES+="udp|in|d=$ch|s=$c # $mk"$'\n'"udp|out|s=$ch|d=$c # $mk"$'\n'; done
    EXC_LINES="${EXC_LINES%$'\n'}"
    [ -n "$EXC_LINES" ]
}
# ── Dosya yazımı: csf.deny / csf.allow tek kilitli yeniden yazımla değişir ───────
# csf'in kilidi (flock) tutulur, inode korunur (cat >), önce yedek alınır. Sonuç awk'tan geçtiği için son satır
# her zaman satır sonuyla biter: sonu satır sonsuz bir dosyada eklenen satır öncekinin yorumuna yapışmaz.
file_rewrite() { # DOSYA SİL_ADRESLER SİL_METİNLER EKLENECEK — ilk alanı listedeki adres olan ya da listedeki
    # metni içeren satırlar silinir, EKLENECEK satırlar sona eklenir; 1 = yazılamadı (dosya değişmez)
    local f="$1" tmp rc
    [ -e "$f" ] || : > "$f"
    tmp=$(mktemp) || return 1
    cp -p "$f" "$f.autogroup.bak" 2>/dev/null
    (
        command -v flock >/dev/null 2>&1 && { flock -x 8 || exit 1; }
        AG_ADD="$4" awk -v tf="$2" -v sf="$3" '
            BEGIN { while ((getline l < tf) > 0) if (l != "") T[l] = 1
                    while ((getline l < sf) > 0) if (l != "") S[++ns] = l }
            { split($0, a, /[ \t]/); k = a[1]; sub(/\r$/, "", k); if (k in T) next
              for (i = 1; i <= ns; i++) if (index($0, S[i])) next
              print }
            END { n = split(ENVIRON["AG_ADD"], L, "\n"); for (i = 1; i <= n; i++) if (L[i] != "") print L[i] }' "$f" > "$tmp" || exit 1
        cat "$tmp" > "$f" || exit 1
    ) 8<"$f"
    rc=$?; rm -f "$tmp"; return $rc
}
file_append_locked() { file_rewrite "$1" /dev/null /dev/null "$2"; }   # DOSYA SATIRLAR
file_drop_locked() {   # DOSYA METİN — metni içeren satırları sil
    local sf rc
    grep -qF -- "$2" "$1" 2>/dev/null || return 0
    sf=$(mktemp) || return 1
    printf '%s\n' "$2" > "$sf"
    file_rewrite "$1" /dev/null "$sf" ""; rc=$?; rm -f "$sf"; return $rc
}
own_partials_inside() { # LO HI → eklentinin bu aralıktaki kısmi banlarının CIDR'leri (tekrarsız)
    local l
    grep -F '# csf_autogroup:' "$DENY_FILE" 2>/dev/null | grep -F '|' | while IFS= read -r l; do
        adv_parse "$l" && cidr_range "$ADV_CIDR" && (( R_LO >= $1 && R_HI <= $2 )) && echo "$ADV_CIDR"
    done | sort -u
}
part_rule() {    # PORTLAR → kısmi banın kural metni ("kapalı: 80,443 · UDP 443"; işlem sonucu ve günlük)
    rule_text svc "$(part_shown "$1")"; printf '%s' "$REPLY"
}
part_shown() {   # PORTLAR → iletide gösterilecek liste (CSF aralıkları 30000-35000 biçiminde; UDP olanlar " · UDP …")
    local x="$1${PART_RNG:+${1:+,}${PART_RNG// /,}}" u="$PART_UDPP${PART_URNG:+${PART_UDPP:+,}${PART_URNG// /,}}"
    [ -n "$u" ] && u=$(uniq_ports "${u//-/_}")
    x="${x//_/-}${u:+${x:+ · }UDP ${u//_/-}}"
    printf '%s' "$x"
}
partial_write() { # CIDR BITS PORTLAR → kısmi ban satırları; aynı aralığın önceki kısmi banının yerine, tek yazımda
    local c="$1" b="$2" pp="$3" dt mk lines="" ch sf rc
    dt=$(LC_ALL=C date '+%a %b %d %H:%M:%S %Y')
    mk="csf_autogroup: $(m "$M_A_PCOMMENT" "$b" "$AG_BY") [svc=$BSVC${BPORTS:+;ports=$BPORTS}] - do not delete - $dt"
    for ch in $(chunks15 "$pp"); do lines+="tcp|in|d=$ch|s=$c # $mk"$'\n'; done
    for ch in $PART_RNG; do lines+="tcp|in|d=$ch|s=$c # $mk"$'\n'; done      # CSF'te aralık tek başına satır ister
    [ -n "$PART_UDPP" ] && for ch in $(chunks15 "$(uniq_ports "$PART_UDPP")"); do lines+="udp|in|d=$ch|s=$c # $mk"$'\n'; done
    for ch in $PART_URNG; do lines+="udp|in|d=$ch|s=$c # $mk"$'\n'; done
    sf=$(mktemp) || return 1
    printf '%s\n' "|s=$c # csf_autogroup:" > "$sf"
    file_rewrite "$DENY_FILE" /dev/null "$sf" "$lines"; rc=$?; rm -f "$sf"; return $rc
}
ban_partial() {  # CIDR BITS PORTLAR — yalnız seçilen servislere gelen bağlantıları kapatan gelişmiş satır(lar)
    local c="$1" b="$2" pp="$3" jw
    partial_write "$c" "$b" "$pp" || { act_out 1 "$(m "$M_A_BANFAIL" "$c" "csf.deny")"; return 1; }
    csf_run -r                                                        # gelişmiş satırı csf -d ekleyemez: yeniden yükle
    jstr "$WL_HIT"; jw="$REPLY"
    owners_load; inside_owner "${c%.0/24}"; owner_kv
    log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_PBANNED" "$c" "$(part_rule "$pp")")")"
    ev manual_ban "$c" "by=\"$AG_BY\"" "wl=$jw" "force=$([ "$FORCE" = 1 ] && echo true || echo false)" "${OKV[@]}" "${wlpkv[@]}" \
       "mode=\"svc\"" "svc=\"$BSVC\"" "extra=\"$BPORTS\"" "ports=\"$pp\"" "total=$IN_EVN" "ips=[$(IFS=,; echo "${IN_EVJ[*]}")]"
    local pmsg; pmsg="$(m "$M_A_PBANNED" "$c" "$(part_rule "$pp")")"
    [ "${wlpn:-0}" -gt 0 ] && pmsg="$(m "$M_A_WLP" "$pmsg" "$wlpn")"
    act_out 0 "$pmsg"
}
# Otomatik blok banı kalkarken geri yüklenecek tekiller — TEK SEÇİM (P13, 1.15.143): kaldırma eylemi ve kaldırma penceresinin önizlemesi
# (--restore-plan) aynı işlevden. Olay kaydında banı koyduran IP'lerden atlananlar: şu an csf.deny'de duran, başka bir aralık banının
# kapsadığı, izin listesindeki (ban işlemez). Önce pencere olay kaydındaki IP'lerin hepsini sayıyordu (fazla sayı, yanlış eşik uyarısı)
restore_plan() { # CIDR → stdout "IP<TAB>sebep" satırları (sırası olay kaydındaki gibi)
    local t="$1" rip rwhy rv evl; local -A RH=()
    # lfd'nin ağ banında (1.15.178) geri yüklenecek tekil yok: IP'ler lfd'nin kısa GEÇİCİ banları, hiç kalıcı tekil olmadılar (kalıcı
    # tekil diye yazmak banı ağırlaştırırdı). Kaldırma olayı IP'leri yine taşır (ev_ips_of)
    grep -qF "$t # lfd: (NETBLOCK)" "$DENY_FILE" 2>/dev/null && return 0
    ev_ips_of "$t"; evl="$REPLY"; [ -n "$evl" ] || return 0   # load_whitelist REPLY'yi ezer (önizleme kipinde liste yüklü değil)
    while read -r rip _; do [ -n "$rip" ] && RH[$rip]=1; done < "$DENY_FILE"
    [ "$WL_LOADED" = 1 ] || load_whitelist
    while IFS=$'\t' read -r rip rwhy; do
        [ -n "$rip" ] && [ -z "${RH[$rip]}" ] || continue
        ip2int "$rip"; rv=$REPLY
        wl_overlap "$rv" "$rv" && continue
        RH[$rip]=1; printf '%s\t%s\n' "$rip" "$rwhy"
    done < <(printf '%s\n' "$evl" | awk -v t="$t" -v df="$DENY_FILE" "$AWK_EVO"'
        function ipn(a,  p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        BEGIN { while ((getline l < df) > 0) { sub(/[ \t#].*/, "", l)       # csf.deny aralıkları (kaldırılan hariç)
                    if (l ~ /^[0-9.]+\/[0-9]+$/ && l != t) { split(l, c, "/"); b = c[2] + 0; lo = ipn(c[1]); sz = 2 ^ (32 - b); lo -= lo % sz; n++; LO[n] = lo; HI[n] = lo + sz - 1 } } }
        { EVR = $0
          while (ev_obj()) {
              ip = EVIP; w = ev_why(EVO); gsub(/\t/, " ", w)
              if (ip in S) continue; S[ip] = 1
              v = ipn(ip); cov = 0; for (i = 1; i <= n; i++) if (v >= LO[i] && v <= HI[i]) { cov = 1; break }
              if (!cov) print ip "\t" w } }')
}
# Aralığın içindeki tek IP banları — TEK LİSTE (1.15.175): kaldırma penceresinin "içindeki tekil banları da kaldır" seçeneği
# (--restore-plan "in") ve kaldırma eylemi (--singles) aynı listeden. csf.deny'deki tekil satırlar ("do not delete" işaretliler hariç:
# kullanıcının silinmesin dediği satıra dokunulmaz) ve geçici listedeki tek IP banları. Kapsanan tekiller 1.15.175'ten beri silinmiyor;
# blok kalkınca yerinde kalırlar ve eşiği dolduruyorlarsa sonraki turda bloğu yeniden banlatırlar (geri yükle seçeneğiyle aynı kural)
sgl_inside() {   # CIDR → stdout "IP<TAB>p|t<TAB>sebep"
    local lo hi ip rest i; local -A S=()
    cidr_range "$1" || return 1; lo=$R_LO; hi=$R_HI
    while read -r ip rest; do
        [[ "$ip" =~ $IPV4_RE ]] && [ -z "${S[$ip]}" ] || continue
        ip2int "$ip"; (( REPLY >= lo && REPLY <= hi )) || continue
        is_dnd "$rest" && continue
        S[$ip]=1; short_reason "$rest" "$ip"; printf '%s\tp\t%s\n' "$ip" "$REPLY"
    done < <(grep -v '^[[:space:]]*\(#\|$\)' "$DENY_FILE" 2>/dev/null)
    tb_load
    for i in "${!TB_A[@]}"; do
        ip="${TB_A[i]}"; [[ "$ip" =~ $IPV4_RE ]] && [ -z "${S[$ip]}" ] || continue
        ip2int "$ip"; (( REPLY >= lo && REPLY <= hi )) || continue
        S[$ip]=1; short_reason "${TB_C[i]}" "$ip"; printf '%s\tt\t%s\n' "$ip" "$REPLY"
    done
}
sgl_lift() {     # CIDR → aralığın içindeki tek IP banlarını kaldır (sgl_inside listesi); SG_N kaldırılan sayısı. Kalıcılar tek kilitli
    # yazımla dosyadan (csf -dr lfd'nin tekrar ban sayacını — csf.tempip — da silerdi; eklenti hiçbir yerde silmez), geçiciler csf -tr
    local ip k w tokf n=0; SG_N=0
    tokf=$(mktemp) || return 1
    while IFS=$'\t' read -r ip k w; do
        [ -n "$ip" ] || continue
        if [ "$k" = p ]; then printf '%s\n' "$ip" >> "$tokf"; n=$((n + 1)); else csf_run -tr "$ip"; tb_present "$ip" || SG_N=$((SG_N + 1)); fi
    done < <(sgl_inside "$1")
    if [ "$n" -gt 0 ]; then
        file_rewrite "$DENY_FILE" "$tokf" /dev/null "" || { rm -f "$tokf"; return 1; }
        while read -r ip; do deny_has "$ip" || SG_N=$((SG_N + 1)); done < "$tokf"
        csf_run -r
    fi
    rm -f "$tokf"; tb_reset
}
unban_full_core() { # CIDR → tam banı kaldır; RESTORE=1 ise kapsananları geri yükle; banın izin istisnaları da gider.
    # Hepsi tek kilitli yazım ve tek csf -r (satır başına csf -d / -dr yerine) → UB_RN (geri yüklenen), UB_ERR
    local t="$1" rf since now delta rl body k ts nd dl="" al="" cl="" n=0 tokf subf cut
    local -A PRC=()
    UB_RN=0; UB_ERR=""
    restore_file "$t"; rf="$REPLY"
    local -A HAVE=()
    # izlenen blokların sayaç satırları geri yükleme seçiminden bağımsız döner (ban değil, izleme): süresi dolmadıysa ve yoksa
    [ -s "$rf" ] && while IFS= read -r rl; do
        body="${rl#cnt|}"; read -r k ts _ <<< "$body"
        [[ "$ts" < "$(watch_cut "$k")" ]] && continue
        grep -qE "^${k//./\\.} " "$SAYAC_FILE" 2>/dev/null || cl+="$body"$'\n'
    done < <(grep '^cnt|' "$rf")
    if [ "$RESTORE" = 1 ] && [ -s "$rf" ]; then
        while read -r k _; do [ -n "$k" ] && HAVE[$k]=1; done < "$DENY_FILE"
        now=$(date +%s)
        since=$(sed -n 's/^#t|//p' "$rf" | head -n 1)
        [[ "$since" =~ ^[0-9]+$ ]] || since=$(stat -c %Y "$rf" 2>/dev/null || echo "$now")
        delta=$(( now - since )); [ "$delta" -lt 0 ] && delta=0
        while IFS= read -r rl; do
            case "$rl" in
                '#t|'*|'') continue ;;
                'allow|'*) body="${rl#allow|}"
                           grep -qxF -- "$body" "$CSF_DIR/csf.allow" 2>/dev/null || al+="$body"$'\n' ;;
                'cnt|'*)   continue ;;
                *)  k="${rl%%[[:space:]]*}"
                    if [[ "$k" =~ $CIDR4_RE ]]; then
                        [ -n "${HAVE[$k]}" ] && continue
                        # otomatik blok banı: ban altında geçen süre yaşına sayılmaz (eski blok temizliği hemen silmesin)
                        if [ "$delta" -gt 0 ] && [[ "$rl" == *Auto-grouped* && "$rl" =~ $RE_DATE ]]; then
                            ts=$(LC_ALL=C date -d "${BASH_REMATCH[1]}" +%s 2>/dev/null) && \
                            nd=$(LC_ALL=C date -d "@$(( ts + delta ))" '+%a %b %e %H:%M:%S %Y' 2>/dev/null) && rl="${rl/"${BASH_REMATCH[1]}"/$nd}"
                        fi
                        n=$((n + 1))
                    else
                        grep -qxF -- "$rl" "$DENY_FILE" && continue      # kısmi ban satırı zaten varsa
                        if adv_parse "$rl" && [ -z "${PRC[$ADV_CIDR]}" ]; then PRC[$ADV_CIDR]=1; n=$((n + 1)); fi
                    fi
                    dl+="$rl"$'\n' ;;
            esac
        done < "$rf"
    fi
    # otomatik blok banı (kopya dosyası yok): banın yerini aldığı tekil banlar olay kaydından geri yüklenir — lfd'den ban almış
    # IP'ler blok kalkınca tamamen açılıp deneme haklarını baştan kazanmasın. Atlananlar: şu an banlı, başka bir aralık banının
    # kapsadığı, izin listesindeki (ban zaten işlemez) IP. Satır lfd biçiminde: "IP # lfd: sebep - not - tarih"
    if [ "$RESTORE" = 1 ] && [ ! -s "$rf" ]; then
        local rip rwhy rdt
        rdt=$(LC_ALL=C date '+%a %b %e %H:%M:%S %Y')
        while IFS=$'\t' read -r rip rwhy; do
            [ -n "$rip" ] || continue
            dl+="$rip # lfd: ${rwhy:-$M_H_NOREASON} - $(m "$M_RESTORED_NOTE" "$t") - $rdt"$'\n'; n=$((n + 1))
        done < <(restore_plan "$t")
    fi
    tokf=$(mktemp) || { UB_ERR="$(m "$M_A_UNBANFAIL" "$t" "mktemp")"; return 1; }
    printf '%s\n' "$t" > "$tokf"
    if ! file_rewrite "$DENY_FILE" "$tokf" /dev/null "$dl"; then rm -f "$tokf"; UB_ERR="$(m "$M_A_UNBANFAIL" "$t" "csf.deny")"; return 1; fi
    rm -f "$tokf"
    deny_has "$t" && { UB_ERR="$(m "$M_A_UNBANFAIL" "$t" "csf.deny")"; return 1; }
    if [ -n "$al" ] || grep -qF "csf_autogroup: exception for $t [" "$CSF_DIR/csf.allow" 2>/dev/null; then
        subf=$(mktemp); printf '%s\n' "csf_autogroup: exception for $t [" > "$subf"
        if ! file_rewrite "$CSF_DIR/csf.allow" /dev/null "$subf" "$al"; then
            # ban kalktı ama izin satırları yazılamadı: kopya silinmez (geri yüklenecek izinler kaybolmasın), sonuç hata
            rm -f "$subf"; csf_run -r; UB_ERR="$(m "$M_A_UNBANFAIL" "$t" "csf.allow")"; return 1
        fi
        rm -f "$subf"
    fi
    [ -n "$cl" ] && printf '%s' "$cl" >> "$SAYAC_FILE"
    rm -f "$rf"                                   # yalnız yazımlar tuttuktan sonra
    UB_RN=$n
    csf_run -r
    return 0
}
replace_full() { # CIDR BITS → eklentinin tam banının kipini değiştir. Önce yeni hâl yazılır, sonra eskisi kalkar:
    # yarıda kesilse de aralık açıkta kalmaz
    local c="$1" b="$2" xn=0 msg subf
    case "$BMODE" in
        all|exc)
            subf=$(mktemp); printf '%s\n' "csf_autogroup: exception for $c [" > "$subf"
            if ! file_rewrite "$CSF_DIR/csf.allow" /dev/null "$subf" "$([ "$BMODE" = exc ] && printf '%s' "$EXC_LINES")"; then
                rm -f "$subf"; act_out 1 "$(m "$M_A_BANFAIL" "$c" "csf.allow")"; return
            fi
            rm -f "$subf"
            [ "$BMODE" = exc ] && xn=$(grep -c . <<< "$EXC_LINES")
            csf_run -r
            log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_CHANGED" "$c")")"
            ev manual_change "$c" "by=\"$AG_BY\"" "mode=\"$BMODE\"" $([ "$BMODE" = exc ] && echo "open=\"$BSVC\" extra=\"$BPORTS\"")
            msg="$(m "$M_A_CHANGED" "$c")"; [ "$xn" -gt 0 ] && msg="$(m "$M_A_EXC" "$msg" "$xn")"
            act_out 0 "$msg" ;;
        svc)
            # kısmi ban aralığı kapsamaz: önce kısmi satırlar yazılır, sonra tam ban kalkar ve kaldırdıkları geri gelir
            part_ports
            local pp="$REPLY"
            partial_write "$c" "$b" "$pp" || { act_out 1 "$(m "$M_A_BANFAIL" "$c" "csf.deny")"; return; }
            RESTORE=1; unban_full_core "$c" || { act_out 1 "$UB_ERR"; return; }
            log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_CHANGED" "$c")")"
            ev manual_change "$c" "by=\"$AG_BY\"" "mode=\"svc\"" "svc=\"$BSVC\"" "extra=\"$BPORTS\"" "ports=\"$pp\"" "restored=$UB_RN"
            msg="$(m "$M_A_PBANNED" "$c" "$(part_rule "$pp")")"
            [ "$UB_RN" -gt 0 ] && msg="$(m "$M_A_RESTORED" "$msg" "$UB_RN")"
            act_out 0 "$msg" ;;
    esac
}
# ── Durum dizininin bakımı (1.16.16): yalnız disk temizliği, görünen davranış değişmez; yalnız gerçek turda (deneme turu silmez) ──
list_prune() {   # DİZİN AD… → DİZİN'deki AD.txt / AD.fail / AD.st dosyalarından adı verilmeyenler silinir (panelden kaldırılan liste)
    local d="$1" f n; shift
    [ -d "$d" ] || return 0
    local -A K=(); for n in "$@"; do [ -n "$n" ] && K[$n]=1; done
    for f in "$d"/*.txt "$d"/*.fail "$d"/*.st; do
        [ -f "$f" ] || continue
        n="${f##*/}"; n="${n%.*}"
        [ -n "$n" ] && [ -z "${K[$n]+x}" ] && rm -f "$f"
    done
    return 0
}
state_prune() {  # tur sonunda: süresi dolmuş susturmalar, AbuseIPDB önbelleği, kaldırılan listelerin dosyaları, yarıda kalmış yazımlar
    [ "$DRY" = 1 ] && return 0
    local IFS=$' \t\n' sd l x names
    sd="$(dirname "$SAYAC_FILE")"
    tmp_sweep
    # susturma: bitişi bugünden önce olan satırlar (ign_load / ign_covers zaten saymıyordu); tarihi okunamayan satıra dokunulmaz
    if [ -s "$IGNORE_FILE" ]; then
        awk -v t="$TODAY" '!($2 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ && $2 < t)' "$IGNORE_FILE" > "$IGNORE_FILE.tmp.$$" 2>/dev/null &&
            { if cmp -s "$IGNORE_FILE.tmp.$$" "$IGNORE_FILE"; then rm -f "$IGNORE_FILE.tmp.$$"; else mv -f "$IGNORE_FILE.tmp.$$" "$IGNORE_FILE"; IGN_LD=""; fi; }
        rm -f "$IGNORE_FILE.tmp.$$"
    fi
    # AbuseIPDB önbelleği: sonuç ABUSE_CACHE_H saat geçerli; 4 katından eskisi silinir (sahip önbelleğinin owners_save kuralı)
    if [ -d "$ABUSE_DIR/c" ]; then
        find "$ABUSE_DIR/c" -maxdepth 1 -type f \( -name '*.json' -o -name '*.err' \) -mmin +$(( ABUSE_CACHE_H * 240 )) -delete 2>/dev/null
    fi
    # kaldırılan listelerin dosyaları: kiralık listeler (cloud), izinli servisler (services; araç EXTRA dosyasını kendi varsayılanından
    # okur), CSF blok listeleri yoklaması (bkl; csf.blocklists okunamıyorsa dokunulmaz). Seçili olmayan hazır kiralık listeler probe/ altında
    # yalnız katalog adlarıyla durur, budanmaz
    cloud_srclist; names="$CLOUD_ACTIVE"
    while IFS= read -r l; do [ -n "$l" ] && names+=" ${l%%|*}"; done <<< "$REPLY"
    [ "${ASN_ACT_OK:-0}" = 1 ] || asn_active
    names+=" $ASN_ACTIVE"                                  # etkin sağlayıcıların listeleri ("as<N>") de aynı dizinde durur
    list_prune "$CLOUD_DIR" $names
    svc_srclist; names=""
    while IFS= read -r l; do [ -n "$l" ] && names+=" ${l%%|*}"; done <<< "$REPLY"
    if [ -r "$CSF_DIR/csf_autogroup.services.extra" ]; then
        while IFS= read -r l; do l="${l%%#*}"; l="${l//[[:space:]]/}"; [[ "$l" == *"|"* ]] && names+=" ${l%%|*}"; done < "$CSF_DIR/csf_autogroup.services.extra"
    fi
    list_prune "$sd/services" $names
    if [ -r "$CSF_DIR/csf.blocklists" ]; then
        names=""; while IFS='|' read -r _ x _; do [ -n "$x" ] && names+=" $x"; done < <(bkl_conf)
        list_prune "$BKL_PROBE_DIR" $names
    fi
    # yarıda kalmış yazımlar: "dosya.tmp.PID" ve araçların "ad.dl.PID" indirmeleri, AbuseIPDB başlık dosyaları (h.XXXXXX). Süreç zaman
    # aşımıyla öldürülünce kalıyordu. Yalnız 1 saatten eskiler: o an yazmakta olan başka bir sürecin dosyasına dokunulmaz
    find "$sd" -maxdepth 3 -type f -regex '.*\.\(tmp\|dl\)\.[0-9]+' -mmin +60 -delete 2>/dev/null
    # ağ verisi (tools/net-data.sh) geçici dosyalarını adla açar ("dl.PID", "new.PID", "new.PID.s", "hdr.PID"; üst desene uymaz).
    # NET_FILES'tan çıkarılan dosyanın dizini, ilk hata işareti ve durum satırı silinir (list_prune'un ağ verisindeki karşılığı: eski
    # dizin okunmaya devam etmesin)
    # 1.18.12: eski ASN tablosu (ip2asn), indirme durumu, RIPEstat tamamlama kayıtları ve ad önbelleği kalktı
    rm -f "$sd/asn/ip2asn-combined.tsv" "$sd/asn/status" "$sd/asn/.tried" "$sd/asn/ip2asn.fail" "$sd/asn/ip2asn.shrink" "$sd/asn/lists/source" \
        "$sd/asn/lists/fill.status" "$sd/asn/lists/fill.fail0" "$sd"/asn/lists/*.ripe "$sd/services/asn_names2" 2>/dev/null
    if [ -d "$NET_DIR" ]; then
        find "$NET_DIR" -maxdepth 1 -type f -regex '.*/\(dl\|new\|hdr\)\.[0-9]+\(\.s\)?' -mmin +60 -delete 2>/dev/null
        for x in $NET_CATALOG; do
            [[ ",$NET_FILES," == *",$x,"* ]] && continue
            rm -f "$NET_DIR/$x.idx" "$NET_DIR/$x.fail" "$NET_DIR/$x.shrink"
        done
        [ -s "$NET_DIR/status" ] && awk -F'|' -v w=",$NET_FILES," 'index(w, "," $1 ",")' "$NET_DIR/status" > "$NET_DIR/status.tmp.$$" 2>/dev/null &&
            { if cmp -s "$NET_DIR/status.tmp.$$" "$NET_DIR/status"; then rm -f "$NET_DIR/status.tmp.$$"; else mv -f "$NET_DIR/status.tmp.$$" "$NET_DIR/status"; fi; }
        [ -n "$NET_FILES" ] || rm -f "$NET_DIR/.refreshed" "$NET_DIR/.refreshed.retry"
    fi
    [ -d "$ABUSE_DIR" ] && find "$ABUSE_DIR" -maxdepth 1 -type f -name 'h.*' -mmin +60 -delete 2>/dev/null
    return 0
}
orphans_clean() { # banı CSF ekranından (eklenti dışından) kaldırılmış elle banların artıkları: kurtarma kopyaları
    # ve "exception for" izin satırları. Başka bir kopyanın içinde saklanan iç içe banlarınkiler korunur.
    local f c n=0 x sf o
    if [ -d "$RESTORE_DIR" ]; then
        for f in "$RESTORE_DIR"/*; do
            [ -f "$f" ] || continue
            case "$f" in *.tmp) continue ;; esac
            c="${f##*/}"; c="${c//_//}"
            [[ "$c" =~ $CIDR4_RE ]] || continue
            deny_has "$c" && continue
            for o in "$RESTORE_DIR"/*; do
                [ "$o" != "$f" ] && [ -f "$o" ] && grep -q "^${c//./\\.} " "$o" 2>/dev/null && continue 2
            done
            # ban gitti: izlenen blokların süresi dolmamış sayaç satırları geri döner (banlar kendiliğinden geri yüklenmez)
            local rl k ts
            while IFS= read -r rl; do
                rl="${rl#cnt|}"; read -r k ts _ <<< "$rl"
                [[ "$ts" < "$(watch_cut "$k")" ]] || grep -qE "^${k//./\\.} " "$SAYAC_FILE" 2>/dev/null || echo "$rl" >> "$SAYAC_FILE"
            done < <(grep '^cnt|' "$f")
            rm -f "$f"; n=$((n + 1))
        done
    fi
    sf=$(mktemp) || return 0
    while read -r x; do
        deny_has "$x" || printf '%s\n' "csf_autogroup: exception for $x [" >> "$sf"
    done < <(grep -oE 'csf_autogroup: exception for [0-9./]+ \[' "$CSF_DIR/csf.allow" 2>/dev/null | awk '{ print $4 }' | sort -u)
    if [ -s "$sf" ] && file_rewrite "$CSF_DIR/csf.allow" /dev/null "$sf" ""; then
        n=$(( n + $(grep -c . "$sf") )); csf_run -r
    fi
    rm -f "$sf"
    [ "$n" -gt 0 ] && log "$(m "$M_ORPHANS" "$n")"
    return 0
}
# CSF'in kalıcı liste sınırı (DENY_IP_LIMIT) dolunca CSF her yeni banda dosyanın başındaki en eski "do not delete"
# olmayan satırları siler (csf.pl, CSF 16.33 kaynağından). Eklentinin işaretsiz /24'leri de gidebilir; içlerindeki tekiller
# zaten silinmiştir. Her tur bir önceki turun listesiyle karşılaştırılır: eklentinin kendi işlemi olmadan kaybolan blok
# izlemeye alınır (yeniden saldırırsa silinmez işaretli kalıcı ban) ve bildirilir.
OWN_SNAP="$(dirname "$SAYAC_FILE")/own_blocks"
# eklentinin işaretsiz otomatik banları: blok, kalıcıya alınmış blok ("Auto-grouped from temp") ve aralık (1.16.5; önce yalnız
# "# Auto-grouped /24:" satırları — kalıcıya alınmış işaretsiz blok ve otomatik aralık banı liste sınırıyla silinince fark edilmiyordu)
own_blocks_now() { awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ && index($0, "# Auto-grouped") && tolower($0) !~ /do not delete/ { print $1 }' "$DENY_FILE" 2>/dev/null | sort -u; }
own_blocks_save() { [ "$DRY" = 1 ] || { own_blocks_now > "$OWN_SNAP.tmp" && mv -f "$OWN_SNAP.tmp" "$OWN_SNAP"; }; }
limit_watch() {  # [BU TURDA KONAN BLOKLAR…] — önceki görüntüde (ve bu turda konup) artık csf.deny'de olmayan işaretsiz blok banları
    # Turun başında ve sonunda (görüntü kaydedilmeden hemen önce, ana kilit altında) çağrılır: turun kendi csf -d'leri DENY_IP_LIMIT
    # doluyken CSF'e eski blokları sildirir; önce görüntü turun sonunda bu silmeden SONRA yazılıyordu ve silinen blok hiç fark
    # edilmiyordu (bu turda konup silinen de). Görüntü yalnız zenginleştirme bölümünde yazılıyordu (o atlanınca hiç yazılmıyordu).
    [ "$DRY" = 1 ] && return 0
    [ -r "$OWN_SNAP" ] || [ $# -gt 0 ] || return 0
    local since now_l c p lim body="" gone=()
    since=$(stat -c %Y "$OWN_SNAP" 2>/dev/null || echo 0)
    now_l=$(own_blocks_now)
    while read -r c; do
        [ -n "$c" ] || continue
        grep -qxF "$c" <<< "$now_l" && continue
        deny_has "$c" && continue                         # satır duruyor (ör. silinmez işaretiyle yeniden yazılmış)
        # daha geniş bir ban kapsıyor (ör. elle /16 banı içini temizledi) — csf.deny'nin ŞİMDİKİ hâlinden (turun başında okunan aralık
        # listesi silinen bloğun kendisini hâlâ içerir; tur sonundaki denetimde blok kendini "kapsanıyor" sayıyordu)
        cidr_range "$c" && awk -v lo="$R_LO" -v hi="$R_HI" '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { split($1, s, "/"); split(s[1], p, ".")
            a = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; b = a + 2 ^ (32 - s[2]) - 1; if (a <= lo && b >= hi) { f = 1; exit } } END { exit !f }' "$DENY_FILE" 2>/dev/null && continue
        # eklentinin kendi kaldırma işlemi (elle kaldırma, eski blok temizliği, kip değişikliği) ya da zaten bildirilmiş silme olay
        # kaydındadır: o sayılmaz (yalnız kaldırma türleri; bu turdaki ban kaydı silmeyi gizlemesin)
        awk -v s="$since" -v k="\"cidr\":\"$c\"" 'index($0, k) && $0 ~ /"type":"(expire|manual_unban|manual_change|limit_gone)"/ && match($0, /"t":[0-9]+/) && substr($0, RSTART + 4, RLENGTH - 4) + 0 >= s - 5 { f = 1 } END { exit !f }' "$EVENTS_FILE" 2>/dev/null && continue
        gone+=("$c")
    done < <({ [ -r "$OWN_SNAP" ] && cat "$OWN_SNAP"; [ $# -gt 0 ] && printf '%s\n' "$@"; } | awk '!s[$0]++')
    [ ${#gone[@]} -gt 0 ] || return 0
    lim=$(conf_val DENY_IP_LIMIT)
    for c in "${gone[@]}"; do
        watch_key "$c"; p="$REPLY"
        cut -d' ' -f1 "$SAYAC_FILE" 2>/dev/null | grep -qxF -e "$p" || cnt_add "$p $TODAY"
        log "$(m "$M_LIM_GONE" "$c")"; ev_ips_of "$c"; ev limit_gone "$c" "limit=$(num "$lim")" ${REPLY:+"ips=$REPLY"}
        body+="  $c$NL"
    done
    mail_add "$(m "$M_LIM_SUBJ" "${#gone[@]}")" "$(m "$M_LIM_BODY" "${lim:-?}")$NL$NL$body" bad IE_LISTFULL
}
udp_has() {      # DOSYA ÖNEK SONEK PORT → "ÖNEK<portlar>SONEK" biçiminde, port listesinde PORT olan satır var mı
    awk -v pre="$2" -v suf="$3" -v p="$4" 'index($0, pre) == 1 { r = substr($0, length(pre) + 1); i = index(r, suf)
        if (i) { n = split(substr(r, 1, i - 1), a, ","); for (j = 1; j <= n; j++) if (a[j] == p) f = 1 } } END { exit !f }' "$1" 2>/dev/null
}
proto_fix() {    # 1.9.14 öncesi konan kısmi ban ve istisnalarda web'in UDP 443'ü (HTTP/3) yoktu: eksik satırları ekle
    local l c svc mk dadd="" aadd="" fixed=""
    local -A seen=()
    while IFS= read -r l; do                                           # kısmi banlar: csf.deny
        adv_parse "$l" || continue; c="$ADV_CIDR"
        [ -n "${seen[d$c]}" ] && continue; seen[d$c]=1
        [[ "$l" =~ $RE_SV ]] && svc="${BASH_REMATCH[1]}" || continue
        [[ ",$svc," == *,web,* ]] || continue
        udp_has "$DENY_FILE" "udp|in|d=" "|s=$c " 443 && continue
        dadd+="udp|in|d=443|s=$c # ${l#*# }"$'\n'; fixed+=" $c"
    done < <(grep -F '# csf_autogroup:' "$DENY_FILE" 2>/dev/null | grep '^tcp|in|d=')
    while IFS= read -r l; do                                           # istisnalar: csf.allow
        [[ "$l" =~ exception\ for\ ([0-9./]+)\ \[svc=([a-z,]*) ]] || continue
        c="${BASH_REMATCH[1]}"; svc="${BASH_REMATCH[2]}"
        [ -n "${seen[a$c]}" ] && continue; seen[a$c]=1
        mk="${l#*# }"
        if [[ ",$svc," == *,web,* ]] && ! udp_has "$CSF_DIR/csf.allow" "udp|in|d=" "|s=$c " 443; then
            aadd+="udp|in|d=443|s=$c # $mk"$'\n'"udp|out|s=443|d=$c # $mk"$'\n'; fixed+=" $c"
        fi
        if [[ ",$svc," == *,wout,* ]] && ! udp_has "$CSF_DIR/csf.allow" "udp|out|d=" "|d=$c " 443; then
            aadd+="udp|out|d=443|d=$c # $mk"$'\n'"udp|in|s=443|s=$c # $mk"$'\n'; fixed+=" $c"
        fi
    done < <(grep -F 'csf_autogroup: exception for ' "$CSF_DIR/csf.allow" 2>/dev/null | grep '^tcp|')
    [ -n "$fixed" ] || return 0
    [ -n "$dadd" ] && { file_append_locked "$DENY_FILE" "$dadd" || return 0; }
    [ -n "$aadd" ] && { file_append_locked "$CSF_DIR/csf.allow" "$aadd" || return 0; }
    csf_run -r
    for c in $(printf '%s\n' $fixed | sort -u); do log "$(m "$M_FIX_UDP" "$c")"; ev fix_udp "$c" "add=\"udp 443\""; done
    return 0
}
# ── Sağlayıcı banı ve izinli servisler ──────────────────────────────────────
PROV_STATE="$(dirname "$SAYAC_FILE")/provider"      # eklentinin CSF'e yazdıkları (kapatınca yalnız bunlar geri alınır)
SVC_OUT="$CSF_DIR/csf_autogroup.services.allow"
svc_urls() {     # KAYNAK → REPLY = "ad|adres" kayıtları (boşlukla); kaynaklar kendi listelerini yayımlıyor
    local G=https://developers.google.com/static/crawling/ipranges
    case "$1" in
        google)     REPLY="google-common|$G/common-crawlers.json google-special|$G/special-crawlers.json google-user|$G/user-triggered-fetchers.json google-user-google|$G/user-triggered-fetchers-google.json" ;;
        bing)       REPLY="bing|https://www.bing.com/toolbox/bingbot.json" ;;
        apple)      REPLY="apple|https://search.developer.apple.com/applebot.json" ;;
        duckduckgo) REPLY="duckduckgo|https://duckduckgo.com/duckduckbot.json" ;;
        openai)     REPLY="openai-gptbot|https://openai.com/gptbot.json openai-search|https://openai.com/searchbot.json openai-user|https://openai.com/chatgpt-user.json" ;;
        # Anthropic (Claude): ClaudeBot, Claude-User ve Claude-SearchBot tek listede (botlara göre ayrılmıyor; 2026-11-26: 14 satır,
        # OpenAI ile aynı JSON biçimi)
        anthropic)  REPLY="anthropic|https://claude.com/crawling/bots.json" ;;
        stripe)     REPLY="stripe|https://stripe.com/files/ips/ips_webhooks.txt" ;;
        mollie)     REPLY="mollie|https://ip-ranges.mollie.com/ips.txt" ;;
        uptimerobot) REPLY="uptimerobot|https://uptimerobot.com/inc/files/ips/IPv4.txt" ;;
        pingdom)    REPLY="pingdom|https://my.pingdom.com/probes/ipv4" ;;
        statuscake) REPLY="statuscake|https://www.statuscake.com/API/Locations/txt" ;;
        # 360 Monitoring (cPanel / WHM'in izleme servisi, kimlik monitoring360bot): düz metin, satır başına bir IPv4, # yorum satırları
        # (2026-12-02 belgesi: docs.360monitoring.com "Monitoring bot, whitelist IPs"); liste konum eklendikçe büyür
        monitoring360) REPLY="monitoring360|https://app.360monitoring.com/whitelist" ;;
        # ShortPixel (görsel optimizasyonu; eklentisi sitelerden görsel çeker ve geri yazar): JSON dizi, IPv4 dizgileri
        # (2026-12-02 ölçüldü: 11 adres)
        shortpixel) REPLY="shortpixel|https://api.shortpixel.com/shortpixel-whitelist-ips.php" ;;
        # Outlook / Exchange Online: yeni Outlook ve Outlook mobil, IMAP hesaplarını bu sunucular üzerinden eşitler ve gönderir
        microsoft365) REPLY="microsoft365|https://endpoints.office.com/endpoints/worldwide?ServiceAreas=Exchange&clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7" ;;
        # QUIC.cloud (LiteSpeed CDN, görsel / CSS optimizasyonu): düz metin, satır başına bir IPv4 (2026-11-08: 151 adres)
        quiccloud)  REPLY="quiccloud|https://www.quic.cloud/ips-v4" ;;
        *)          REPLY="" ;;
    esac
}
svc_srclist() {  # → REPLY = araca verilecek kaynaklar (satır satır): seçilen katalog kaynakları + elle eklenenler
    local x o=""
    local e n2 u
    for x in ${SVC_SOURCES//,/ }; do
        svc_urls "$x"
        for e in $REPLY; do
            n2="${e%%|*}"; case ",$SVC_SKIP," in *",$n2,"*) continue ;; esac              # panelde kapatılan alt liste
            u=$(printf '%s\n' $SVC_URLS | grep -m1 "^$n2|" | cut -d'|' -f2-)   # panelde değiştirilmiş adres
            o+="$n2|${u:-${e#*|}}"$'\n'
        done
    done
    for x in $SVC_EXTRA; do o+="extra-$x"$'\n'; done
    REPLY="$o"
}
CLOUD_DIR="$(dirname "$SAYAC_FILE")/cloud"
cloud_urls() {   # KAYNAK → REPLY = varsayılan liste adresi (firmanın kiraladığı sunucuların adresleri)
    case "$1" in
        gcp)          REPLY="https://www.gstatic.com/ipranges/cloud.json" ;;
        aws)          REPLY="https://ip-ranges.amazonaws.com/ip-ranges.json" ;;            # araç yalnız EC2'yi alır
        azure)        REPLY="https://www.microsoft.com/en-us/download/details.aspx?id=56519" ;;   # haftalık dosya bu sayfadan bulunur; araç AzureCloud'u alır
        oracle)       REPLY="https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json" ;;
        digitalocean) REPLY="https://digitalocean.com/geo/google.csv" ;;
        linode)       REPLY="https://geoip.linode.com/" ;;
        vultr)        REPLY="https://geofeed.constant.com/?text" ;;
        *)            REPLY="" ;;
    esac
}
cloud_flt() {    # KAYNAK → REPLY = hazır listenin varsayılan süzgeci (tools/src-filter.pl): AWS dosyasında yalnız EC2 (kiralık sunucular;
    # CloudFront, S3, Route 53 değil), Azure Service Tags'te yalnız AzureCloud etiketi. Panelde görünür, değiştirilebilir.
    case "$1" in aws) REPLY="j:service=EC2" ;; azure) REPLY="j:name=AzureCloud" ;; *) REPLY="" ;; esac
}
cloud_link() {   # KAYNAK → REPLY = adres bir sayfaysa listenin bağlantısını bulan desen (* her şey). Microsoft Service Tags dosyasını her
    # hafta yeni adla yayımlar; sabit olan indirme sayfası: araç sayfada desene uyan ilk https bağlantısını indirir
    case "$1" in azure) REPLY="download.microsoft.com/*ServiceTags_Public_*.json" ;; *) REPLY="" ;; esac
}
# KAYNAK ADLARI — TEK KURAL (1.16.40, bulgu 31): motorun her metni (bildirim, Geçmiş olayı, haftalık özet, düz metin sorgu) listeyi panelin
# clName / svName'iyle aynı adla yazar: kutunun başlığı (SRC_LABELS "tür:ad=başlık", URL kodlu) önce, sonra hazır listenin adı, sonra iç ad.
# Önce cloud_label SRC_LABELS'ı okumuyordu, izinli servis kaynağının ad işlevi hiç yoktu (bildirim "x-hetzner", "extra-odeme" diyordu);
# hazır adlar da panelden ayrışmıştı ("AWS EC2" ↔ "AWS"). Hazır adlar panelin cl_* / pv_src_* metinleriyle aynı (tests/tek-kaynak denetler)
src_lbl() {      # TÜR:AD → REPLY = kutunun SRC_LABELS'taki başlığı (yoksa 1 döner)
    local IFS=$' \t\n' e; REPLY=""
    for e in $SRC_LABELS; do [ "${e%%=*}" = "$1" ] || continue; e="${e#*=}"; printf -v REPLY '%b' "${e//%/\\x}"; return 0; done
    return 1
}
cl_one() { src_lbl "cl:$1" && return 0
    case "$1" in gcp) REPLY="Google Cloud" ;; aws) REPLY="AWS" ;; azure) REPLY="Azure" ;; oracle) REPLY="Oracle Cloud" ;; digitalocean) REPLY="DigitalOcean" ;;
        linode) REPLY="Linode" ;; vultr) REPLY="Vultr" ;; *) REPLY="$1" ;; esac; }
cloud_label() {  # KAYNAK → REPLY = görünen ad: "aws" → "AWS", "x-hetzner" → kutunun başlığı, "x-aws--eu-north-1" → "AWS · eu-north-1"
    local r
    case "$1" in x-*--*) r="${1#x-}"; cl_one "${r%%--*}"; local b="$REPLY"; src_lbl "cl:$r" || REPLY="${r#*--}"; REPLY="$b · $REPLY" ;;
        x-*) cl_one "${1#x-}" ;; *) cl_one "$1" ;; esac
}
sv_one() { src_lbl "svc:$1" && return 0
    case "$1" in google) REPLY="Google" ;; bing) REPLY="Bing" ;; apple) REPLY="Apple" ;; duckduckgo) REPLY="DuckDuckGo" ;; openai) REPLY="OpenAI" ;;
        anthropic) REPLY="Anthropic (Claude)" ;; stripe) REPLY="Stripe" ;; mollie) REPLY="Mollie" ;; uptimerobot) REPLY="UptimeRobot" ;;
        pingdom) REPLY="Pingdom" ;; statuscake) REPLY="StatusCake" ;; monitoring360) REPLY="360 Monitoring" ;; shortpixel) REPLY="ShortPixel" ;;
        microsoft365) REPLY="Microsoft 365" ;; quiccloud) REPLY="QUIC.cloud" ;;
        *) local c; for c in $SVC_CATALOG; do [[ "$1" == "$c"-* ]] && { sv_one "$c"; REPLY="$REPLY · ${1#"$c"-}"; return 0; }; done; REPLY="$1" ;; esac; }
svc_label() {    # İZİNLİ SERVİS KAYNAĞI → REPLY = görünen ad: "google-common" → "Google · common", "extra-odeme" → kutunun başlığı
    local r
    case "$1" in extra-*--*) r="${1#extra-}"; sv_one "${r%%--*}"; local b="$REPLY"; src_lbl "svc:$r" || REPLY="${r#*--}"; REPLY="$b · $REPLY" ;;
        extra-*) sv_one "${1#extra-}" ;; *) sv_one "$1" ;; esac
}
cloud_srcline() { # HAZIR_LİSTE_ADI → REPLY = araca verilecek "ad|adres[|süzgeç[|desen]]" satırı (adresi yoksa boş). Tek kurucu:
    # cloud_srclist (seçili listeler) ve cloud_probe (seçili olmayanlar) aynı satırı verir. Önce cloud_probe süzgeçsiz ve desensiz
    # indiriyordu: AWS'de bütün ip-ranges (CloudFront, S3…) sayılıyor, "N ihlal eden IP bu listede" sayısı şişiyordu
    local IFS=$' \t\n' x="$1" u d df dl
    cloud_urls "$x"; [ -n "$REPLY" ] || { REPLY=""; return 0; }; d="$REPLY"; cloud_flt "$x"; df="$REPLY"; cloud_link "$x"; dl="$REPLY"
    u=$(printf '%s\n' $CLOUD_URLS | grep -m1 "^$x|" | cut -d'|' -f2-)   # "adres[|süzgeç[|desen]]"; yazılmayan alan varsayılan
    case "$u" in
        *"|"*"|"*) REPLY="$x|$u" ;;
        *"|"*) REPLY="$x|$u${dl:+|$dl}" ;;
        *) [ -n "$df$dl" ] && REPLY="$x|${u:-$d}|${df:--}${dl:+|$dl}" || REPLY="$x|${u:-$d}" ;;
    esac
    return 0
}
cloud_srclist() { # → REPLY = araca verilecek "ad|adres" satırları (panelde değiştirilmiş adres önce)
    local IFS=$' \t\n' x o=""
    for x in ${CLOUD_SOURCES//,/ }; do
        cloud_srcline "$x"; [ -n "$REPLY" ] && o+="$REPLY"$'\n'
    done
    for x in $CLOUD_EXTRA; do o+="x-${x%%|*}|${x#*|}"$'\n'; done      # kendi listeleriniz
    REPLY="$o"
}
ASN_DIR="$(dirname "$SAYAC_FILE")/asn"                # yerel ağ verisinden üretilen sağlayıcı listeleri (lists/, probe/; tools/asn-cidr.pl)
# SAĞLAYICI VERİSİNİN TEK KAYNAĞI (1.18.12): yerel ağ verisinin duyurulan aralık dizini (tools/net-data.sh'ın ris.idx'i). Ban listeleri, IP
# kartının sağlayıcısı, kendi sağlayıcısı, sağlayıcı adı aynı veriden ve aynı kuralla (en dar duyurulan aralık). Eski ASN tablosu (ip2asn)
# ve RIPEstat tamamlaması kalktı. asn_ris → 0 ve REPLY = dizin dosyası; dizin yoksa (indirilmemiş ya da "ris" seçili değil) 1
asn_ris() { REPLY=""; [[ ",$NET_FILES," == *,ris,* ]] && [ -s "$NET_DIR/ris.idx" ] || return 1; REPLY="$NET_DIR/ris.idx"; }
ris_as() {       # IP → REPLY = adresi içeren en dar duyurulan aralığın sağlayıcısı (çok kaynaklıda en çok görülen); yoksa / sorulamazsa 1
    net_q "$1" || return 1
    REPLY="${REPLY%%|*}"; REPLY="${REPLY%%,*}"; [[ "$REPLY" =~ ^[1-9][0-9]*$ ]]
}
asn_lists() {    # etkin sağlayıcıların adres listeleri yerel ağ verisinin duyurulan aralık dizininden (tools/asn-cidr.pl; en dar önek kuralı):
    # liste yoksa ya da dizin listeden yeniyse yeniden kurulur. Ağ gerekmez. Dizin yoksa 1 (liste kurulamaz; önceki listeler yerinde kalır)
    local IFS=$' \t\n' tool="$SELF_DIR/tools/asn-cidr.pl" ris n need=0 nums=""
    [ -n "$ASN_ACTIVE" ] || return 0
    asn_ris || return 1
    ris="$REPLY"
    mkdir -p "$ASN_DIR/lists" || return 1
    for n in $ASN_ACTIVE; do
        nums+=" ${n#as}"
        { [ -e "$ASN_DIR/lists/$n.txt" ] && ! [ "$ris" -nt "$ASN_DIR/lists/$n.txt" ]; } || need=1
        if [ "$NET_DIR/ris6.idx" -nt "$ASN_DIR/lists/$n.txt" ]; then need=1; fi      # IPv6 ikizi ris6 dizininden
        if [ ! -s "$NET_DIR/ris6.idx" ] && [ -e "$ASN_DIR/lists/$n.txt6" ]; then need=1; fi      # IPv6 dizini kalktı: eski IPv6 listesi de kalkar
    done
    [ "$need" = 1 ] || return 0
    # araç çalışamazsa (perl yok, zaman aşımı) sebep günlüğe, günde bir kez
    local rc=0
    timeout 300 perl "$tool" "$ris" "$ASN_DIR/lists" $nums >/dev/null 2>&1 9>&- || rc=$?
    if [ "$rc" != 0 ]; then
        grep -qF "ASN_LISTFAIL $TODAY" "$SAYAC_FILE" 2>/dev/null || { log "$(m "$M_ASN_LISTFAIL" "$rc")"; [ "$DRY" = 1 ] || cnt_add "ASN_LISTFAIL $TODAY"; }
        return 1
    fi
    return 0
}
cloud_enforce() { # FORCE(1 = listeleri şimdi indir) → kiralık liste ve sağlayıcı banının kuralını kur / onar / kaldır
    # Sağlayıcı banı da aynı araçla uygulanır: etkin sağlayıcılar (ASN_ACTIVE, "as<N>") kiralık listelerin yanında araca verilir; kaynakları
    # "as<N>|asn:<N>" (liste eklentinin ASN verisinden: asn_lists). CLOUD_ACTIVE kiralık listelerin kimliği olarak kalır, sağlayıcı ona katılmaz.
    # → CLOUD_RULE_OK=1: kural bu çağrıda kurulu / yerinde ölçüldü (asn_release CSF'in ayarındaki kodu ancak o zaman siler)
    local IFS=$' \t\n' tool="$SELF_DIR/tools/cloud-ban.sh" sig sigf="$CLOUD_DIR/.sig" act="" self="" i lf need=0 n st con=0 src="" asrc="" aonly="" af
    CLOUD_RULE_OK=0
    [ -r "$tool" ] || return 1
    [ "${ASN_ACT_OK:-0}" = 1 ] || asn_active
    [ "$CLOUD_BAN" = 1 ] && [ -n "${CLOUD_ACTIVE// /}" ] && con=1
    if [ "$con" = 1 ] || [ -n "$ASN_ACTIVE" ]; then
        command -v ipset >/dev/null 2>&1 || return 1
        mkdir -p "$CLOUD_DIR" || return 1
        [ "$WL_LOADED" = 1 ] || load_whitelist
        for i in "${!WL_TXT[@]}"; do [[ "${WL_TXT[i]}" == "$M_WL_SELF: "* ]] && self+="${WL_TXT[i]#*: } "; done   # sunucunun kendi IP'leri listeden çıkarılır
        [ "$con" = 1 ] && act="$CLOUD_ACTIVE"
        act+="${act:+ }$ASN_ACTIVE"
        printf '%s\n' "$act" > "$CLOUD_DIR/active"; printf '%s\n' "$self" > "$CLOUD_DIR/self"
        # liste başına politika (tools/cloud-ban.sh: "p AD KİP TCP UDP", boş "-"); aynı politikadaki listeler tek kümede
        for n in $act; do cl_pol "$n"; printf 'p %s %s %s %s\n' "$n" "$CP_K" "${CP_T:--}" "${CP_U:--}"; done > "$CLOUD_DIR/ports"
        REPLY=""; [ "$con" = 1 ] && cloud_srclist
        src="$REPLY"; sig=$(printf '%s' "$src" | cksum | cut -d' ' -f1)
        if [ -n "$ASN_ACTIVE" ]; then
            asn_lists                                      # veriden listeler (veri yeniyse / liste yoksa); ağ gerekmez
            for n in $ASN_ACTIVE; do
                asrc+="$n|asn:${n#as}"$'\n'; af="$ASN_DIR/lists/$n.txt"
                # sağlayıcının listesi araçta yok ya da veriden üretilen yenisi var: yalnız o kaynak işlenir (kiralık listeler yeniden inmez)
                if [ ! -s "$CLOUD_DIR/$n.txt" ] || [ "$af" -nt "$CLOUD_DIR/$n.txt" ]; then aonly+="${aonly:+ }$n"; fi
            done
            # araç bir sağlayıcının listesini kabul etmediyse (veride aralığı yok, yarıdan çok küçüldü) zorlanmadıkça saatte birden sık denenmez
            lf=$(cat "$CLOUD_DIR/.asnfail" 2>/dev/null)
            [ -n "$aonly" ] && [ "${1:-0}" != 1 ] && [[ "$lf" =~ ^[0-9]+$ ]] && [ $(( $(date +%s) - lf )) -lt 3600 ] && aonly=""
        fi
        if [ "$con" = 1 ]; then
            for n in $CLOUD_ACTIVE; do [ -s "$CLOUD_DIR/$n.txt" ] || need=1; done
            [ "$(cat "$sigf" 2>/dev/null)" != "$sig" ] && need=2           # kaynak ya da adres değişti: hemen
        fi
        [ "${1:-0}" = 1 ] && need=1
        st=$(cat "$CLOUD_DIR/active" "$CLOUD_DIR/ports" "$CLOUD_DIR/self" | cksum | cut -d' ' -f1)
        if [ "$need" != 0 ]; then
            # son indirme başarısızsa (sunucu dışarı bağlanamıyor) zorlanmadıkça saatte birden sık denenmez
            # .fail = "zaman imza": kaynak ayarı değişince hemen denenir, ama AYNI ayarla başarısız olduysa yine saatte bir
            # (önce imza değişince her tur deneniyordu; sunucu dışarı çıkamıyorsa her tur 300 sn kilit tutuluyordu)
            local lfs=""; lf=""; [ -r "$CLOUD_DIR/.fail" ] && read -r lf lfs < "$CLOUD_DIR/.fail"
            if [ "${1:-0}" = 1 ] || ! [[ "$lf" =~ ^[0-9]+$ ]] || [ $(( $(date +%s) - lf )) -ge 3600 ] || { [ "$need" = 2 ] && [ "$lfs" != "$sig" ]; }; then
                local ct0; ct0=$(date +%s)
                if SRC="$src$asrc" CACHE="$CLOUD_DIR" ASN_DIR="$ASN_DIR" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 300 bash "$tool" >/dev/null 2>&1 9>&-; then
                    printf '%s' "$sig" > "$sigf"; printf '%s' "$st" > "$CLOUD_DIR/.applied"; rm -f "$CLOUD_DIR/.fail"; CLOUD_RULE_OK=1
                else echo "$(date +%s) $sig" > "$CLOUD_DIR/.fail"; st_fail_mark "$CLOUD_DIR/status" "$ct0"; fi
                return 0
            fi
        fi
        if [ -n "$aonly" ]; then      # yalnız sağlayıcı listeleri (yerel veriden; indirme yok), sonra kural
            if SRC="$asrc" ONLY="$aonly" CACHE="$CLOUD_DIR" ASN_DIR="$ASN_DIR" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 120 bash "$tool" >/dev/null 2>&1 9>&-; then
                printf '%s' "$st" > "$CLOUD_DIR/.applied"; CLOUD_RULE_OK=1; rm -f "$CLOUD_DIR/.asnfail"
                for n in $aonly; do [ -s "$CLOUD_DIR/$n.txt" ] && ! [ "$ASN_DIR/lists/$n.txt" -nt "$CLOUD_DIR/$n.txt" ] || date +%s > "$CLOUD_DIR/.asnfail"; done
            else RULES_BAD+=" cloud"; fi
            return 0
        fi
        # listeler hazır: kural yerinde ve Imunify360'ın zincirinden önce mi (araç sırayı kendisi düzeltir), csf.allow
        # değişti mi (muafiyetler), csfpost satırı yerinde mi, kaynak seçimi / portlar / sunucu IP'leri değişti mi
        if ! CACHE="$CLOUD_DIR" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 30 bash "$tool" --check >/dev/null 2>&1 9>&- ||
           ! grep -qF "# csf_autogroup cloud" "$CSF_POST" 2>/dev/null ||
           [ "$(cat "$CLOUD_DIR/.applied" 2>/dev/null)" != "$st" ]; then
            if CACHE="$CLOUD_DIR" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 120 bash "$tool" --sync >/dev/null 2>&1 9>&-; then printf '%s' "$st" > "$CLOUD_DIR/.applied"; CLOUD_RULE_OK=1
            else RULES_BAD+=" cloud"; fi      # listeler indi ama kural kurulamadı: sağlık kaydına (RulesFail)
        else CLOUD_RULE_OK=1
        fi
    elif [ -s "$CLOUD_DIR/active" ] || grep -qF "# csf_autogroup cloud" "$CSF_POST" 2>/dev/null; then
        CACHE="$CLOUD_DIR" CSF_DIR="$CSF_DIR" CSF_VAR="$CSF_VAR" LOG_FILE="$LOG_FILE" timeout 120 bash "$tool" --remove >/dev/null 2>&1 9>&-
        rm -f "$sigf" "$CLOUD_DIR/.applied"; log "$M_CLOUD_REMOVED"
    fi
    return 0
}
cloud_probe() {  # seçili olmayan hazır listeleri indir (CSF'e yazılmaz): panel "olay kaydında N saldırgan bu listede" der
    local IFS=$' \t\n' tool="$SELF_DIR/tools/cloud-ban.sh" x o=""
    [ -r "$tool" ] || return 0
    for x in $CLOUD_CATALOG; do
        [[ " $CLOUD_ACTIVE " == *" $x "* ]] && continue
        cloud_srcline "$x"; [ -n "$REPLY" ] && o+="$REPLY"$'\n'
    done
    [ -n "$o" ] || return 0
    mkdir -p "$CLOUD_DIR/probe" && SRC="$o" CACHE="$CLOUD_DIR/probe" LOG_FILE="$LOG_FILE" NOAPPLY=1 timeout 300 bash "$tool" >/dev/null 2>&1 9>&-
    return 0
}
cloud_pot() {    # → REPLY = JSON nesnesi {"gcp":12,…}: olay kaydındaki ve şu an banlı saldırgan IP'lerden kaç tanesi o listede
    # Girdileri (olay kaydı, csf.deny, geçici liste, liste dosyaları) değişmedikçe önbellekten: olay kaydının tamamı ve her liste
    # için ayrı sıralama her panel yenilemesinde yapılıyordu; olay kaydı yalnız turda / işlemde değişir
    local IFS=$' \t\n' qf x f c out="" ck sig
    REPLY="{}"
    [ -d "$CLOUD_DIR" ] || return 0
    ck="$(dirname "$SAYAC_FILE")/cloudpot.cache"
    sig=$(stat -c '%n %s %Y' "$EVENTS_FILE" "$DENY_FILE" "$CSF_VAR/csf.tempban" "$CLOUD_DIR"/*.txt "$CLOUD_DIR"/probe/*.txt 2>/dev/null | cksum)
    pa "cpot imza"
    if [ -r "$ck" ] && [ "$(head -n 1 "$ck")" = "$sig" ]; then REPLY=$(sed -n 2p "$ck"); [ -n "$REPLY" ] || REPLY="{}"; pc "cpot önbellekten"; return 0; fi
    pc "cpot yeniden hesap"
    qf=$(mktemp) || return 0
    { grep -ohE '"ip":"[0-9.]+"' "$EVENTS_FILE" 2>/dev/null | cut -d'"' -f4
      grep -oE '^[0-9]{1,3}(\.[0-9]{1,3}){3}([[:space:]]|$)' "$DENY_FILE" 2>/dev/null | tr -d ' \t'
      tb_lines | awk -F'|' '$1 ~ /^[0-9.]+$/ { print $1 }'
    } | sort -u | awk -F. 'NF == 4 { printf "%.0f\n", (($1 * 256 + $2) * 256 + $3) * 256 + $4 }' | sort -n > "$qf"
    pa "cpot sorgu IP listesi"; [ -n "${AG_PROF:-}" ] && pc "cpot sorgu IP" "$(wc -l < "$qf")"
    if [ -s "$qf" ]; then
        for x in $CLOUD_CATALOG $(for f in $CLOUD_ACTIVE; do [[ "$f" == x-* ]] && echo "$f"; done); do
            f="$CLOUD_DIR/$x.txt"; [ -r "$f" ] || f="$CLOUD_DIR/probe/$x.txt"; [ -r "$f" ] || continue
            c=$(awk -F'[./]' 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' "$f" | sort -n -k1,1 |
                awk -v qf="$qf" '{ n++; L[n] = $1 + 0; h = $2 + 0; PM[n] = (n == 1 || h > PM[n - 1]) ? h : PM[n - 1] }
                    END { while ((getline q < qf) > 0) { q += 0; a = 1; b = n; k = 0
                              while (a <= b) { m = int((a + b) / 2); if (L[m] <= q) { k = m; a = m + 1 } else b = m - 1 }
                              if (k && PM[k] >= q) c++ }
                          print c + 0 }')
            out+="${out:+,}\"$x\":$(num "$c")"
        done
    fi
    pa "cpot liste başına hesap"
    rm -f "$qf"; REPLY="{$out}"
    { echo "$sig"; echo "$REPLY"; } > "$ck.tmp.$$" 2>/dev/null && mv -f "$ck.tmp.$$" "$ck" || rm -f "$ck.tmp.$$"
}
declare -A PCP=()
prov_cloudpct() { # ASNNN … → PCP[ASNNN] = "yüzde kaynak": CSF'in o sağlayıcı için yüklediği adreslerin yüzde kaçı etkin kiralık sunucu listelerinde
    local IFS=$' \t\n' x q
    PCP=()
    [ $# -gt 0 ] && command -v ipset >/dev/null 2>&1 || return 0
    # liste aralıkları "C kaynak lo hi" ve hepsinin birleşimi "U * lo hi", sağlayıcıların yüklediği aralıklar "A ASNNN lo hi";
    # türe/anahtara ve başlangıca göre sıralanıp birleştirilir, kesişimler iki işaretçiyle (en çok hangi listede)
    while read -r q x; do PCP[$q]="$x"; done < <( {
        for x in $CLOUD_ACTIVE; do
            [ -r "$CLOUD_DIR/$x.txt" ] && awk -F'[./]' -v s="$x" 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4
                printf "C %s %.0f %.0f\nU * %.0f %.0f\n", s, lo, lo + 2 ^ (32 - b) - 1, lo, lo + 2 ^ (32 - b) - 1 }' "$CLOUD_DIR/$x.txt"
        done
        for q in "$@"; do
            ipset list "cc_${q,,}" 2>/dev/null | awk -v q="$q" '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ { split($1, s, "/"); split(s[1], p, "."); b = (s[2] == "" ? 32 : s[2] + 0)
                lo = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; printf "A %s %.0f %.0f\n", q, lo, lo + 2 ^ (32 - b) - 1 }'
        done; } | LC_ALL=C sort -k1,1 -k2,2 -k3,3n | LC_ALL=C awk '
        function inter(A, B,   i, j, s, a, b) { i = 1; j = 1; s = 0
            while (i <= N[A] && j <= N[B]) { a = (L[A, i] > L[B, j] ? L[A, i] : L[B, j]); b = (H[A, i] < H[B, j] ? H[A, i] : H[B, j])
                if (b >= a) s += b - a + 1; if (H[A, i] < H[B, j]) i++; else j++ }
            return s }
        { k = $1 " " $2; lo = $3 + 0; hi = $4 + 0; n = N[k] + 0
          if (n && lo <= H[k, n] + 1) { if (hi > H[k, n]) H[k, n] = hi } else { N[k] = ++n; L[k, n] = lo; H[k, n] = hi }
          if ($1 == "C") SRC[$2] = 1; else if ($1 == "A") AS[$2] = 1 }
        END { for (q in AS) { A = "A " q; tot = 0; for (i = 1; i <= N[A] + 0; i++) tot += H[A, i] - L[A, i] + 1
                  if (!tot) continue
                  cov = inter(A, "U *"); best = ""; bb = 0
                  for (x in SRC) { v = inter(A, "C " x); if (v > bb) { bb = v; best = x } }
                  p = int(cov * 100 / tot); if (p > 100) p = 100; print q, p, best } }')
}
declare -A CLOUD_MEMO=() CLSR=()
cloud_ranges() {  # → CR_MERGED ("lo hi kaynak", başlangıca göre sıralı) ve CR_BYSRC ("sıra lo hi kaynak": etkin listeler sırasıyla,
    # her listede başlangıca göre): etkin kiralık sunucu listelerinin aralıkları. Etkin listeler ve dosyaları değişmedikçe yeniden
    # kurulmaz: her durum isteğinde bütün listeleri okuyup sıralamak sunucuda cloud_cover'da ~270 ms ölçüldü.
    local IFS=$' \t\n' x dir sig files=() i=0 t
    [ "${CR_OK:-}" = "$CLOUD_ACTIVE" ] && return 0          # bu süreçte denetlendi (imza için stat + cksum her çağrıda gerekmez)
    dir="$(dirname "$SAYAC_FILE")"; CR_MERGED="$dir/cloud.merged"; CR_BYSRC="$dir/cloud.bysrc"
    for x in $CLOUD_ACTIVE; do [ -r "$CLOUD_DIR/$x.txt" ] && files+=("$x"); done
    sig="$CLOUD_ACTIVE|$(for x in "${files[@]}"; do stat -c '%n %s %Y' "$CLOUD_DIR/$x.txt"; done | cksum)"
    [ -r "$CR_MERGED" ] && [ -r "$CR_BYSRC" ] && [ "$(cat "$dir/cloud.sig" 2>/dev/null)" = "$sig" ] && { CR_OK="$CLOUD_ACTIVE"; return 0; }
    t="$dir/cloud.tmp.$$"
    for x in "${files[@]}"; do
        i=$((i + 1))
        awk -F'[./]' -v s="$x" -v n="$i" 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%d %.0f %.0f %s\n", n, lo, lo + 2 ^ (32 - b) - 1, s }' "$CLOUD_DIR/$x.txt"
    done > "$t" 2>/dev/null || { rm -f "$t"; return 1; }
    # cloud_cover'ın önceki sıralamasıyla aynı komut (eşitlikte satır karşılaştırması): seçilen kaynak etiketi değişmesin
    cut -d' ' -f2- "$t" | sort -n -k1,1 > "$CR_MERGED.tmp.$$" && LC_ALL=C sort -k1,1n -k2,2n "$t" > "$CR_BYSRC.tmp.$$" &&
        mv -f "$CR_MERGED.tmp.$$" "$CR_MERGED" && mv -f "$CR_BYSRC.tmp.$$" "$CR_BYSRC" && echo "$sig" > "$dir/cloud.sig"
    rm -f "$t" "$CR_MERGED.tmp.$$" "$CR_BYSRC.tmp.$$"
    [ -r "$CR_MERGED" ] && [ -r "$CR_BYSRC" ] && CR_OK="$CLOUD_ACTIVE"
}
# ── Kiralık liste üyeliği: TEK YOL (cloud_cover). Bir adres ya da aralık BİRDEN ÇOK listede olabilir (kiralık liste + sağlayıcı
# kuralı, iç içe iki liste) ve her listenin kendi kuralı vardır: çekirdekte her kümenin kuralı ayrı uygulanır, kapanan portlar
# birleşimdir. Bu yüzden üyelik sorusu HER kapsayan listeyi verir (etkin sırayla); "kapalı mı" sorusu cl_any_closed ile, tek ad
# gereken yerde cl_pick (en çok kapatan) ile cevaplanır. Önce üç ayrı yol vardı ve tek liste döndürüyorlardı: biri sıradaki ilk
# listeyi, öteki en geniş aralığın listesini — aynı adres için IP kartı bir listeyi, aralık kartı ötekini söylüyordu; yalnız 443
# kapatan liste öne düşünce her şeyi kapatan liste görülmüyordu (ölçüldü 2026-12-15; bekçi tests/durum-tablosu "clcok").
cloud_cover() {  # DOSYA ("anahtar lo hi" satırları) → stdout "anahtar liste1,liste2": sorguyu içine alan BÜTÜN etkin listeler
    # (etkin sırayla); hiçbir listede olmayan anahtar yazılmaz. Üyeliğin TEK yolu: cloud_prefill / cloud_has da bunu çağırır
    local IFS=$' \t\n'
    [ "$CLOUD_ON" = 1 ] && [ -n "${CLOUD_ACTIVE// /}" ] && [ -s "$1" ] || return 0
    cloud_ranges || return 0
    # her liste kendi içinde başlangıca göre sıralı (CR_BYSRC): liste başına ikili arama; o ana kadarki en büyük bitiş ≥ sorgunun
    # bitişi ise sorgu o listenin bir aralığının içindedir
    awk -v bf="$CR_BYSRC" 'BEGIN { while ((getline l < bf) > 0) { split(l, x, " "); k = x[1] + 0; c = ++N[k]; L[k, c] = x[2] + 0; h = x[3] + 0
                             PM[k, c] = (c == 1 || h > PM[k, c - 1]) ? h : PM[k, c - 1]; NM[k] = x[4]; if (k > ns) ns = k } }
        { lo = $2 + 0; hi = $3 + 0; s = ""
          for (k = 1; k <= ns; k++) { a = 1; b = N[k]; j = 0
              while (a <= b) { m = int((a + b) / 2); if (L[k, m] <= lo) { j = m; a = m + 1 } else b = m - 1 }
              if (j && PM[k, j] >= hi) s = s (s == "" ? "" : ",") NM[k] }
          if (s != "") print $1, s }' "$1"
}
cloud_prefill() { # IP … → CLOUD_MEMO[ip] = kapsayan listelerin adları (boşlukla, etkin sırayla) ya da "-"
    local IFS=$' \t\n' x ip want=() qf
    [ "$CLOUD_ON" = 1 ] || return 0
    for ip in "$@"; do [ -n "${CLOUD_MEMO[$ip]+x}" ] || want+=("$ip"); done
    [ "${#want[@]}" -gt 0 ] || return 0
    cloud_ranges || return 0
    # CSF'e yüklenmiş küme varsa (sunucu IP'leri ve izinli adresler nomatch) kümede olmayan IP listede sayılmaz
    local set=0; command -v ipset >/dev/null 2>&1 && ipset list -n ag_cloud >/dev/null 2>&1 && set=1
    qf=$(mktemp) || return 0
    printf '%s\n' "${want[@]}" | awk -F. 'NF == 4 { v = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%s %.0f %.0f\n", $0, v, v }' > "$qf"
    for ip in "${want[@]}"; do CLOUD_MEMO[$ip]="-"; done
    while read -r ip x; do
        if [ "$set" = 1 ] && ! ipset test ag_cloud "$ip" >/dev/null 2>&1; then continue; fi
        CLOUD_MEMO[$ip]="${x//,/ }"
    done < <(cloud_cover "$qf")
    rm -f "$qf"
}
cl_pick() {      # LİSTELER (boşluk ya da virgülle) → REPLY = tek ad gereken yerde gösterilecek liste: en çok kapatan (her şey >
    # her şey hariç > seçilen servisler), eşitlikte etkin sıradaki ilk
    local IFS=$' \t\n,' x best="" br=-1 r
    for x in $1; do cl_pol "$x"; case "$CP_K" in all) r=3 ;; exc) r=2 ;; svc) r=1 ;; *) r=0 ;; esac; [ "$r" -gt "$br" ] && { br=$r; best="$x"; }; done
    REPLY="$best"; [ -n "$best" ]
}
cl_any_closed() { # LİSTELER SERVİS → 0: listelerden birinin kuralı servisi kapatıyor (REPLY = o liste)
    local IFS=$' \t\n,' x
    for x in $1; do cl_svc_closed "$x" "$2" && { REPLY="$x"; return 0; }; done
    REPLY=""; return 1
}
cls_of() {       # SEBEP → REPLY = servis; rakamları atılmış sebep metnine göre akılda (IP ve tarih farkı türü değiştirmez)
    local k="${1//[0-9]/}"
    [ -n "${CLSR[$k]+x}" ] || CLSR[$k]=$(awk -v r="$1" "$AWK_CLS"' BEGIN { print cls(r) }')
    REPLY="${CLSR[$k]}"
}
# ── Kiralık liste politikası: liste başına ne kapatılır (CLOUD_MODES; ayarı olmayan liste eski CLOUD_TCP / CLOUD_UDP) ──
# Kural yalnız sunucuya gelen YENİ bağlantıya uygulanır (mangle PREROUTING, ctstate NEW): giden servisler (mout, wout) ve sunucunun
# açtığı bağlantıların cevapları hiçbir kipte kesilmez. Bütün ekranlar (IP kartı, ban penceresi, Etkisini ölç, kapsama, özet) buradan okur.
declare -A CLP_C=()
cl_pol() {       # AD → CP_K (svc | all | exc | none) · CP_T, CP_U = svc'de KAPANAN, exc'te AÇIK KALAN TCP / UDP portları ("80,443,30000:35000")
    local IFS=$' \t\n'       # CLOUD_MODES ve servis listesi kelimelere bölünür: çağıranın IFS'inden bağımsız (durum çıktısı IFS=, ile çağırır;
                             # o yolda sağlayıcının kayıtlı kuralı bulunamayıp varsayılan web yazılıyordu — gerçek CSF denemesi buldu)
    local n="$1" e="" k sv px x t="" u="" r BSVC BPORTS PART_UDPP PART_RNG PART_URNG PS_ONE PS_RNG PS_UONE PS_URNG   # elle banın seçimini ezmesin
    if [ -n "${CLP_C[$n]+x}" ]; then IFS='|' read -r CP_K CP_T CP_U <<< "${CLP_C[$n]}"; return 0; fi
    for x in $CLOUD_MODES; do [ "${x%%=*}" = "$n" ] && e="${x#*=}"; done
    # sağlayıcı ("as<N>") kuralı kayıtlı değilse web: eski ortak ayarın varsayılanı; kiralık listelerin eski CLOUD_TCP yedeğine düşmez
    [ -z "$e" ] && [[ "$n" =~ ^as[0-9]+$ ]] && e="svc:web:"
    IFS=: read -r k sv px <<< "$e"
    case "$k" in
        all) CP_K=all ;;
        svc) CP_K=svc; BSVC="$sv"; BPORTS="$px"
             if part_ports; then t="$REPLY"; u="$PART_UDPP"; for r in $PART_RNG; do t+="${t:+,}$r"; done; for r in $PART_URNG; do u+="${u:+,}$r"; done; fi ;;
        exc) CP_K=exc
             for x in ${sv//,/ }; do
                 case "$x" in
                     web|ssh|ftp|cp|smtp|mread|min|sync) svc_ports "$x"; t+="${t:+,}$REPLY" ;;
                     dns) t+="${t:+,}53"; u+="${u:+,}53" ;;
                 esac
                 [ "$x" = web ] && u+="${u:+,}443"                                   # HTTP/3 (QUIC)
                 if [ "$x" = ftp ]; then ftp_passive; [ -n "$REPLY" ] && t+="${t:+,}$REPLY"; fi   # FTP aktarımı pasif portlardan
             done
             if split_ports "$px"; then t+="${t:+,}$PS_ONE"; for r in $PS_RNG; do t+="${t:+,}$r"; done
                 u+="${u:+${PS_UONE:+,}}$PS_UONE"; for r in $PS_URNG; do u+="${u:+,}$r"; done; fi ;;
        *)   CP_K=svc; t="${CLOUD_TCP// /}"; u="${CLOUD_UDP// /}"; t="${t//:/_}"; u="${u//:/_}" ;;
    esac
    uniq_ports_r "$t"; t="$REPLY"; uniq_ports_r "$u"; u="$REPLY"; CP_T="${t//_/:}"; CP_U="${u//_/:}"
    [ "$CP_K" = all ] && { CP_T=""; CP_U=""; }
    [ "$CP_K" = svc ] && [ -z "$CP_T$CP_U" ] && CP_K=none
    CLP_C[$n]="$CP_K|$CP_T|$CP_U"
}
port_ovl() {     # PORT (a, a_b ya da a:b) ",liste," → 0: port listedeki bir portla ya da aralıkla kesişiyor
    local p="${1//_/:}" lo hi x a b; lo="${p%%:*}"; hi="${p##*:}"
    [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || return 1
    for x in ${2//,/ }; do a="${x%%:*}"; b="${x##*:}"; [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || continue; (( lo <= b && hi >= a )) && return 0; done
    return 1
}
cl_port_closed() { # AD tcp|udp PORT → 0: listenin kuralı bu portu (aralığın tamamını) kapatıyor
    local l; cl_pol "$1"; [ "$2" = udp ] && l="$CP_U" || l="$CP_T"
    case "$CP_K" in all) return 0 ;; svc) port_in "$3" ",$l," ;; exc) ! port_ovl "$3" ",$l," ;; *) return 1 ;; esac
}
cl_ports_closed() { # AD PORTLAR (virgüllü TCP; a_b ya da a:b) → 0: hepsi kapalı
    local p; for p in ${2//,/ }; do cl_port_closed "$1" tcp "$p" || return 1; done
}
cl_svc_closed() { # AD SERVİS → 0: kural servisin bütün TCP ve UDP (svc_uports) portlarını kapatıyor. Giden servisler (mout, wout) hiç kapanmaz; servisi belli
    # olmayan ihlal (diğer, tekrar ban, tarama, kayıtsız) yalnız "her şey" kipinde kapanmış sayılır
    case "$2" in mout|wout) return 1 ;; esac
    cl_pol "$1"; [ "$CP_K" = all ] && return 0
    svc_ports "$2" || return 1
    cl_ports_closed "$1" "$REPLY" || return 1
    local p; svc_uports "$2"; for p in ${REPLY//,/ }; do cl_port_closed "$1" udp "$p" || return 1; done
}
cl_desc() {      # AD → REPLY = JSON alanları: "mode","tcp","udp" (exc'te tcp / udp açık kalanlar)
    cl_pol "$1"; REPLY="\"mode\":\"$CP_K\",\"tcp\":\"$CP_T\",\"udp\":\"$CP_U\""
}
cl_text() {      # AD → REPLY = iletilerde kuralın kapattığı (rule_text): "kapalı: Web" / "her şey kapalı" / "her şey kapalı, açık: Web"
    local p; cl_pol "$1"
    ports_names "$CP_T" "$CP_U"; p="$REPLY"          # servis adıyla (panel ve cov_text ile aynı)
    case "$CP_K" in all|exc|svc) rule_text "$CP_K" "$p" ;; *) rule_text svc "" ;; esac
}
cloud_has() {    # IP → 0: etkin bir kiralık listede. CLOUD_ALL = kapsayan BÜTÜN listeler (boşlukla), REPLY = cl_pick (tek ad)
    local ip="$1"
    REPLY=""; CLOUD_ALL=""
    [ "$CLOUD_ON" = 1 ] || return 1
    [ -n "${CLOUD_MEMO[$ip]+x}" ] || cloud_prefill "$ip"
    [ -n "${CLOUD_MEMO[$ip]+x}" ] && [ "${CLOUD_MEMO[$ip]}" != "-" ] || return 1
    CLOUD_ALL="${CLOUD_MEMO[$ip]}"; cl_pick "$CLOUD_ALL"
}
# ── CSF'in blok listeleri (csf.blocklists: Spamhaus DROP, DShield, Tor …) — TEK OKUYUCU ─────────────────────────────────────────────
# Ölçüldü (WSL gerçek CSF 16.33, 2026-11-23): satır "AD|süre|en çok|adres"; lfd listeyi $CSF_VAR/csf.block.AD'ye indirir (satır başına IP
# ya da CIDR) ve bl_AD ipset kümesine yükler; LOCALINPUT'ta ALLOWIN ve DENYIN'den sonra, CC_DENY'den önce listenin kendi zinciri
# (-m set --match-set bl_AD src -j DROP): listedeki adresin GELEN trafiği bütün portlarda düşer, izin listesi önce gelir. Satır
# csf.blocklists'ten kaldırılınca dosya diskte KALIR: yalnız etkin satırların dosyaları okunur. LF_IPSET=0'daki kural biçimi ölçülmedi
# (eklenti dosyayı okur, kümeye bakmaz). Önce eklenti bu listeleri hiç bilmiyordu: listedeki adres için IP kartı "banlı değil" diyordu.
BKL_NAMES=""; BKL_LD=""; declare -A BKL_MEMO=()
bkl_load() {     # → BKL_NAMES = etkin ve dosyası olan listelerin adları (boşlukla); süreç başına bir kez
    [ -n "$BKL_LD" ] && return 0; BKL_LD=1; BKL_NAMES=""
    local n
    [ -r "$CSF_DIR/csf.blocklists" ] || return 0
    for n in $(awk -F'|' '/^[[:space:]]*#/ || NF < 4 { next } { gsub(/[[:space:]]/, "", $1); if ($1 ~ /^[A-Za-z0-9_]+$/) print $1 }' "$CSF_DIR/csf.blocklists"); do
        [ -s "$CSF_VAR/csf.block.$n" ] && BKL_NAMES+="${BKL_NAMES:+ }$n"
    done
    return 0
}
# csf.blocklists'teki BÜTÜN listeler (açık ve kapalı) → stdout "açık|AD|süre|en çok|adres|açıklama|ayrıntı" (Ayarlar → Kaynaklar kartı ve
# açma / kapama işleminin tek okuyucusu). Açıklama: listenin bloğundaki ilk yorum satırı (CSF'in kendi metni; "Details:" ayrıntı adresi,
# "Set URLGET" / "Note" satırları atlanır); bloklar boş satırla ayrılır. Ölçüldü (WSL CSF 16.33, 2026-11-24): açmak = satır başındaki "#"
# kalkar, csf -ra (4,4 sn); lfd listeyi ~1 sn'de indirir ($CSF_VAR/csf.block.AD, değişme saati = son indirme), bl_AD kümesine yükler,
# LOCALINPUT'ta DENYIN'den sonra; kapatınca csf -ra (5,2 sn) küme ve zincir kalkar, dosya diskte kalır.
BKL_MINE="$(dirname "$SAYAC_FILE")/bkl.mine"     # eklentinin panelden açtığı listeler: kapatma yalnız bunlara (elle açılana dokunulmaz)
# ── lfd'nin kendi ağ banı (LF_NETBLOCK) — 1.15.178, kullanıcı kararı 2026-11-29 (ONERI-RAPOR madde 4) ─────────────────────────────
# Ölçüldü (WSL CSF 16.33, gerçek lfd; lfd 8370–8625): lfd her banını csf.tempip'e "IP|kalıcı|zaman|sebep" yazar; yeni bir banda aynı
# sınıftaki (C /24, B /16, A /8) ÖTEKİ IP'lerin satırları + yeni ban > LF_NETBLOCK_COUNT (LF_NETBLOCK_INTERVAL içinde) olunca bloğu
# her zaman KALICI banlar: "BLOK # lfd: (NETBLOCK) BLOK (…) has had more than N blocks in the last S secs". Ban olayı sayar (en az 3
# farklı IP gerekti), izinli IP'li ve sunucunun kendi aralığını da banlar. Eklentiyle birlikte açıkken lfd'nin kalıcı banı eklentinin
# geçici kararını eziyor; eklenti bloğu kaldırsa da lfd'nin csf.tempip satırları kalıyor. Eklenti aynı işi geçici banla, farklı IP
# sayarak, izinli IP'yi gözeterek ve yavaş yayılanı da (RULE_B24_SLOW_WIN) yakalayarak yapıyor → Ayarlar kapatmayı önerir (tek tıklama, onaylı,
# ayar geçmişine yazılır; kurulum dokunmaz). Açma yalnız eklentinin kapattığını geri alır (NB_OFF işareti; csf-ozellik-acma standardı)
NB_OFF="$(dirname "$SAYAC_FILE")/netblock.off"
NB_SEEN="$(dirname "$SAYAC_FILE")/netblock.seen"
nb_events() {    # tur: her YENİ lfd ağ banı satırını Geçmiş'e bir kez yazar (olay lfd_netblock; önce Geçmiş'te ve ban geçmişinde hiç yoktu).
    # IP'ler ban geçmişinden: o bloktaki lfd banları, satırın tarihinden önceki LF_NETBLOCK_INTERVAL içinde. İlk tur (işaret dosyası yok)
    # duranları sessizce işaretler: güncelleme anında eski banlar "şimdi olmuş" gibi yazılmasın. Deneme turu yazmaz
    local line c ep iv ips ipl ip w why first=0 x tmp
    local -A NBC=()
    [ -e "$NB_SEEN" ] || first=1
    iv=$(conf_val LF_NETBLOCK_INTERVAL); [[ "$iv" =~ ^[0-9]+$ ]] || iv=86400
    while IFS= read -r line; do
        c="${line%%[[:space:]]*}"; [[ "$c" =~ $CIDR4_RE && "$c" == */* ]] || continue
        NBC[$c]=1
        grep -qxF "$c" "$NB_SEEN" 2>/dev/null && continue
        if [ "$first" = 1 ]; then [ "$DRY" = 1 ] || printf '%s\n' "$c" >> "$NB_SEEN"; continue; fi
        ep=$(date +%s); [[ "$line" =~ $RE_DATE ]] && { ep=$(LC_ALL=C date -d "${BASH_REMATCH[1]}" +%s 2>/dev/null) || ep=$(date +%s); }
        cidr_range "$c" || continue
        bl_load
        ips=$(printf '%s\n' "$BLV" | LC_ALL=C awk -F'|' -v lo="$R_LO" -v hi="$R_HI" -v a="$(( ep - iv ))" -v b="$(( ep + 60 ))" '
            $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $3 + 0 >= a && $3 + 0 <= b && $7 != "e" {
                split($1, p, "."); v = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; if (v >= lo && v <= hi) print $1 "\t" $5 }')
        ipl=""
        while IFS=$'\t' read -r ip w; do
            [ -n "$ip" ] || continue
            [ -n "${SINGLE_NOTE[$ip]+x}${TNOTE[$ip]+x}" ] || TNOTE[$ip]="$w"; ipl+=" $ip"
        done <<< "$ips"
        # sebep lfd'nin cümlesi, blok adresi ve ülke kısmı olmadan: "(NETBLOCK) has had more than 4 blocks in the last 86400 secs"
        # (short_reason "(NETBLOCK)"da kesiyordu). Tetikleyen son IP'yi lfd tekil banlamaz, günlüğe de adını yazmaz (ölçüldü) → IP'ler banlananlar
        w="${line#*has had }"; [[ "$w" =~ $RE_DCUT ]] && w="${BASH_REMATCH[1]}"; [ "$w" != "$line" ] && w="(NETBLOCK) has had $w" || w="(NETBLOCK)"
        jstr "$w"; why="$REPLY"
        # bildirim satırı (deneme turu da gösterir; ilk tur duranlar için yazılmaz: yukarıda işaretlenip geçildi): birim, sahip, IP'ler
        NB_MAIL+="$(m "$M_LFDNB_L" "$c" "$w")$NL"; NB_N=$((NB_N + 1))
        if [ "${c#*/}" -lt 24 ] 2>/dev/null && [ -n "${ipl// /}" ]; then unit_lines "$c" "$ipl" mix; NB_MAIL+="$REPLY"; owner_kv
        else
            owner_line "${c%/*}"; NB_MAIL+="$REPLY"
            owner_lookup "${c%/*}"; owner_kv
            ip_lines "$ipl" mix 0
            NB_MAIL+="$REPLY"
        fi
        if [ "$DRY" = 1 ]; then log "      [dry-run] lfd_netblock $c"; continue; fi
        ev lfd_netblock "$c" "why=$why" "${OKV[@]}" "n=${IPS_TOTAL:-0}" "ips=$IPS_J"
        printf '%s\n' "$c" >> "$NB_SEEN"
    done < <(grep -F 'lfd: (NETBLOCK)' "$DENY_FILE" 2>/dev/null)
    [ "$first" = 1 ] && [ "$DRY" != 1 ] && touch "$NB_SEEN"
    # işaretler yalnız csf.deny'de duran ağ banları için tutulur (under.seen'in kuralı): ban kalkınca işaret düşer, aynı aralık
    # yeniden banlanırsa Geçmiş'e yeni olay yazılır. Önce dosya yalnız büyüyordu, yeniden ban sessiz kalıyordu
    if [ "$DRY" != 1 ] && [ -s "$NB_SEEN" ]; then
        tmp="$NB_SEEN.tmp.$$"
        while IFS= read -r x; do [ -n "$x" ] && [ -n "${NBC[$x]+x}" ] && printf '%s\n' "$x"; done < "$NB_SEEN" > "$tmp" 2>/dev/null
        if cmp -s "$tmp" "$NB_SEEN"; then rm -f "$tmp"; else mv -f "$tmp" "$NB_SEEN"; fi
    fi
    return 0
}
nb_count() {     # BLOK_CIDR → REPLY = lfd'nin bu blok için csf.tempip'te tuttuğu ban olayı sayısı (LF_NETBLOCK_INTERVAL içinde; csf.tempip'in
    # TEK okuyucusu). NB_C = eşik (LF_NETBLOCK_COUNT: bu sayıdan fazlası olunca lfd bloğu kalıcı banlar). NETBLOCK kapalıysa 0
    REPLY=0; NB_C=$(conf_val LF_NETBLOCK_COUNT)
    [ "$(conf_val LF_NETBLOCK)" = 1 ] && [ -r "$CSF_VAR/csf.tempip" ] || return 0
    local iv; iv=$(conf_val LF_NETBLOCK_INTERVAL); [[ "$iv" =~ ^[0-9]+$ ]] || iv=86400
    cidr_range "$1" || return 0
    REPLY=$(LC_ALL=C awk -F'|' -v lo="$R_LO" -v hi="$R_HI" -v cut="$(( $(date +%s) - iv ))" '
        $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ && $3 + 0 > cut { a = $1; sub(/\/.*/, "", a); split(a, p, ".")
            v = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; if (v >= lo && v <= hi) n++ }
        END { print n + 0 }' "$CSF_VAR/csf.tempip" 2>/dev/null)
    [[ "$REPLY" =~ ^[0-9]+$ ]] || REPLY=0
}
bkl_conf() {
    [ -r "$CSF_DIR/csf.blocklists" ] || return 0
    awk '/^[[:space:]]*$/ { d = ""; det = ""; next }
        /^[[:space:]]*#?[[:space:]]*[A-Za-z0-9_]+\|[0-9]+\|[0-9]+\|/ {
            on = ($0 !~ /^[[:space:]]*#/); s = $0; sub(/^[[:space:]]*#?[[:space:]]*/, "", s); split(s, a, "|")
            u = s; sub(/^[^|]*\|[^|]*\|[^|]*\|/, "", u); gsub(/[[:space:]]+$/, "", u)
            print on "|" a[1] "|" a[2] + 0 "|" a[3] + 0 "|" u "|" d "|" det; d = ""; det = ""; next }
        /^[[:space:]]*#/ { c = $0; sub(/^[[:space:]]*#+[[:space:]]?/, "", c); gsub(/\|/, "/", c); gsub(/[[:space:]]+$/, "", c)
            if (c ~ /^Details:/) { det = c; sub(/^Details:[[:space:]]*/, "", det) }
            else if (d == "" && c != "" && c !~ /^(Set URLGET|Note|#|Copyright|This file|Each |Uncomment|After making|If you want|The downloaded)/) d = c }' "$CSF_DIR/csf.blocklists"
}
# Blok listesi yoklaması: her listenin kaynağı ne veriyor (adres sayısı, HTTP kodu, özel / ayrılmış aralık içeriyor mu). Açık
# listede CSF'in indirdiği dosya (csf.block.AD) esas; kapalı listede adres indirilir (CSF'e yazılmaz) → BKL_PROBE_DIR/AD.txt.
# Durum satırı AD.st: "zaman http adet özel". Günde bir (yenileme saatinde, refresh_tasks) ve panelin Ayrıntı'sı yoklanmamış listede
# (--src-ips / --asn-impact bk:AD). Satır biçimi: satır başındaki IPv4 / CIDR (Spamhaus "a.b.c.d/n ; SBL…", düz IP listeleri; ölçüldü
# 2026-11-24: SPAMEDROP kaynağı boş — DROP'a birleştirilmiş, MAXMIND 404, BOGON özel aralıklar). CSF'in en çok satır sınırı (mx) uygulanır.
BKL_PROBE_DIR="$(dirname "$SAYAC_FILE")/bkl"
bkl_probe() {    # [AD] [zorla] → yoklanmamış ya da 24 saatten eski listeler (AD verilirse yalnız o; "zorla" süreye bakmaz)
    local only="${1:-}" force="${2:-}" on n iv mx u d det now st t tmp code f cnt priv v6 src ferr
    mkdir -p "$BKL_PROBE_DIR" 2>/dev/null || return 1
    printf -v now '%(%s)T' -1
    while IFS='|' read -r on n iv mx u d det; do
        [ -z "$only" ] || [ "$n" = "$only" ] || continue
        [[ "$n" =~ ^[A-Za-z0-9_]{1,25}$ ]] || continue
        st="$BKL_PROBE_DIR/$n.st"; t=0
        [ -r "$st" ] && read -r t _ < "$st"; [[ "$t" =~ ^[0-9]+$ ]] || t=0
        [ -n "$force" ] || [ $(( now - t )) -ge 86400 ] || continue
        f="$BKL_PROBE_DIR/$n.txt"
        v6=0; ferr=""
        if [ "$on" = 1 ] && [ -s "$CSF_VAR/csf.block.$n" ]; then
            code=200; src="$CSF_VAR/csf.block.$n"
            awk '{ sub(/^[ \t]+/, "") } /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?/' "$src" > "$f.tmp.$$" && mv -f "$f.tmp.$$" "$f"
            v6=$(grep -cE '^[[:space:]]*[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]*(/[0-9]+)?' "$src")
        else
            [[ "$u" =~ ^https?://[A-Za-z0-9._~:/?#@=%+\&-]{4,500}$ ]] || { printf '%s 0 0 0\n' "$now" > "$st.tmp.$$" && mv -f "$st.tmp.$$" "$st"; continue; }
            tmp=$(mktemp) || return 1
            # indirme ortak işlevle (tools/fetch-lib.sh fetch_to: çıkış kodu, eksik aktarım, yarım JSON). Önce çıplak curl'dü: çıkış kodu
            # okunmuyordu (bağlantı kopunca gelen parça liste sayılıyordu) ve 200 dışındaki her cevapta ÖNCEKİ liste siliniyordu.
            # Şimdi alınamayan kaynağın önceki listesi kalır; durum satırı sebebi taşır (HTTP kodu; öteki hatalarda 0 + 6. alanda kod)
            type fetch_to >/dev/null 2>&1 || . "$SELF_DIR/tools/fetch-lib.sh" 2>/dev/null || { rm -f "$tmp"; return 1; }   # araç dizini yoksa yoklama yapılmaz, eldeki kalır
            code=200; ferr=""
            if ! FETCH_MAX=50000000 fetch_to "$tmp" "$u" 30 "Mozilla/5.0 (compatible; csf-autogroup blocklist-probe)"; then
                ferr="${FETCH_CODE:-curl}"; code=0; [[ "$ferr" =~ ^http:([0-9]{1,3})$ ]] && code=$(( 10#${BASH_REMATCH[1]} ))
            else
                v6=$(grep -cE '^[[:space:]]*[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]*(/[0-9]+)?' "$tmp")
                awk -v mx="$mx" '{ sub(/^[ \t]+/, "") } match($0, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?/) { print substr($0, 1, RLENGTH); k++; if (mx + 0 > 0 && k >= mx + 0) exit }' "$tmp" > "$f.tmp.$$" && mv -f "$f.tmp.$$" "$f"
            fi
            rm -f "$tmp"
        fi
        cnt=0; priv=0
        if [ -s "$f" ]; then
            cnt=$(grep -c . "$f")
            # özel / ayrılmış aralıklarla kesişen satır (BOGON gibi listeler sunucunun kendi ağını da keser): 0/8 10/8 100.64/10 127/8
            # 169.254/16 172.16/12 192.168/16
            priv=$(awk -F'[./]' 'NF >= 4 { b = (NF >= 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; hi = lo + 2 ^ (32 - b) - 1
                split("0 8|10 8|100.64 10|127 8|169.254 16|172.16 12|192.168 16", R, "|")
                for (i in R) { split(R[i], q, " "); m = split(q[1], o, "."); a = 0; for (j = 1; j <= 4; j++) a = a * 256 + (j <= m ? o[j] : 0)
                    z = a + 2 ^ (32 - q[2]) - 1; if (lo <= z && hi >= a) { print 1; exit } } } END { }' "$f" | head -n 1)
            [ "$priv" = 1 ] || priv=0
        fi
        [[ "$v6" =~ ^[0-9]+$ ]] || v6=0
        printf '%s %s %s %s %s %s\n' "$now" "$code" "$cnt" "$priv" "$v6" "${ferr:--}" > "$st.tmp.$$" && mv -f "$st.tmp.$$" "$st"
    done < <(bkl_conf)
    return 0
}
bkl_lines() {    # → stdout "lo hi ad" (etkin listelerin bütün satırları, sayı olarak): IP, aralık ve tablo okuyucularının tek kaynağı
    local n
    bkl_load
    for n in $BKL_NAMES; do
        awk -v s="$n" '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ { split($1, c, "/"); split(c[1], p, "."); b = (c[2] == "" ? 32 : c[2] + 0)
            w = 2 ^ (32 - b); lo = int((((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]) / w) * w; printf "%.0f %.0f %s\n", lo, lo + w - 1, s }' "$CSF_VAR/csf.block.$n"
    done
}
bkl_prefill() {  # IP … → BKL_MEMO[ip] = IP'yi içeren ilk etkin listenin adı ya da "-" (bütün listeler tek awk geçişinde)
    local ip x want=()
    bkl_load
    for ip in "$@"; do [ -n "${BKL_MEMO[$ip]+x}" ] || want+=("$ip"); done
    [ "${#want[@]}" -gt 0 ] || return 0
    if [ -z "$BKL_NAMES" ]; then for ip in "${want[@]}"; do BKL_MEMO[$ip]="-"; done; return 0; fi
    while read -r ip x; do [ -n "$ip" ] && BKL_MEMO[$ip]="$x"; done < <(bkl_lines | awk -v q="${want[*]}" '
        function v4(a,  p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        { k++; L[k] = $1 + 0; H[k] = $2 + 0; N[k] = $3 }
        END { m = split(q, Q, " "); for (j = 1; j <= m; j++) { v = v4(Q[j]); r = "-"
                  for (i = 1; i <= k; i++) if (v >= L[i] && v <= H[i]) { r = N[i]; break }
                  print Q[j], r } }')
}
bkl_range() {    # ALT ÜST → 0: aralığın TAMAMI bir etkin listenin tek satırının içinde (REPLY = listenin adı). Aralık kartı ve ban penceresi
    REPLY=""
    bkl_load; [ -n "$BKL_NAMES" ] || return 1
    REPLY=$(bkl_lines | awk -v a="$1" -v b="$2" '$1 + 0 <= a + 0 && $2 + 0 >= b + 0 { print $3; exit }')
    [ -n "$REPLY" ]
}
# ── AbuseIPDB (isteğe bağlı): IP'nin itibar bilgisi — yalnız IP kartı ve IP ban penceresi (tek IP sorgusu) ──────────────────────────
# Anahtar ayarlarda (config.env) DEĞİL: kendi dosyasında (0600); --config get ve Geçmiş anahtarın kendisini değil yalnız tanımlı mı
# ve son 4 karakterini taşır. Anahtar curl'e komut satırıyla değil başlık dosyasıyla verilir (-H @dosya; ps'te görünmez; curl 7.55+,
# WSL 7.76'da ölçüldü). Sorgu yalnız IP'yi gönderir. Cevap (ölçüldü 2026-11-23, lin, 158.101.136.233): data{ipAddress, isPublic,
# ipVersion, isWhitelisted, abuseConfidenceScore, countryCode, usageType, isp, domain, hostnames[], isTor, totalReports,
# numDistinctUsers, lastReportedAt}; hatada errors[{detail, status}] (401 ölçüldü). Sonuç IP başına ABUSE_CACHE_H saat önbellekte; hata 10 dk;
# günde ABUSE_IP_MAX sorgudan sonra sorulmaz ({"lim","n","t"}, önbelleğe yazılmaz); ABUSE_ON=0 iken hiç sorulmaz.
# Tur, durum çıktısı, mail ve Slack sorgu yapmaz (ücretsiz kota günde 1.000 sorgu): toplu listelerde itibar gösterilmez.
ABUSE_DIR="$(dirname "$SAYAC_FILE")/abuseipdb"
ABUSE_API="${ABUSE_API:-https://api.abuseipdb.com/api/v2/check}"
abuse_key() {    # → REPLY = anahtar (geçerliyse); yoksa 1
    REPLY=""; [ -r "$ABUSE_DIR/key" ] && REPLY=$(tr -d ' \t\r\n' < "$ABUSE_DIR/key")   # yokken "< dosya" yönlendirme hatası basmasın
    [[ "$REPLY" =~ ^[A-Za-z0-9]{20,200}$ ]] || { REPLY=""; return 1; }
}
abuse_on() {     # → 0: AbuseIPDB kullanılıyor (anahtar tanımlı ve ABUSE_ON=1); REPLY = anahtar
    abuse_key && [ "$ABUSE_ON" = 1 ]
}
abuse_today() {  # → REPLY = bugün yapılan sorgu sayısı
    local d="" n=0; [ -r "$ABUSE_DIR/count" ] && read -r d n < "$ABUSE_DIR/count"
    [ "$d" = "$(date +%F)" ] && [[ "$n" =~ ^[0-9]+$ ]] && REPLY=$n || REPLY=0
}
abuse_check() {  # IP → 0 ve REPLY = JSON nesnesi {"s","r","u","l","ut","isp","dom","tor","wl","t"} ya da {"err","code","t"}; anahtar yoksa 1
    local ip="$1" k c="$ABUSE_DIR/c/$1.json" e="$ABUSE_DIR/c/$1.err" now h body code
    abuse_on || return 1; k="$REPLY"
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    printf -v now '%(%s)T' -1
    if [ -s "$c" ] && [ $(( now - $(stat -c %Y "$c" 2>/dev/null || echo 0) )) -lt $(( ABUSE_CACHE_H * 3600 )) ]; then REPLY=$(cat "$c"); return 0; fi
    if [ -s "$e" ] && [ $(( now - $(stat -c %Y "$e" 2>/dev/null || echo 0) )) -lt 600 ]; then REPLY=$(cat "$e"); return 0; fi
    # günlük sınır (ABUSE_IP_MAX): dolunca sorulmaz, önbelleğe yazılmaz (sınır yükselince ya da ertesi gün sorulur)
    abuse_today; [ "$REPLY" -lt "$ABUSE_IP_MAX" ] || { REPLY="{\"lim\":$ABUSE_IP_MAX,\"n\":$REPLY,\"t\":$now}"; return 0; }
    mkdir -p "$ABUSE_DIR/c" 2>/dev/null; chmod 700 "$ABUSE_DIR" 2>/dev/null
    h=$(mktemp "$ABUSE_DIR/h.XXXXXX") || return 1; chmod 600 "$h"
    printf 'Key: %s\nAccept: application/json\n' "$k" > "$h"
    body=$(curl -sS --max-time 8 -G "$ABUSE_API" --data-urlencode "ipAddress=$ip" -d "maxAgeInDays=$ABUSE_MAX_AGE" -H @"$h" -w '\n%{http_code}' 2>/dev/null)
    rm -f "$h"
    code="${body##*$'\n'}"; body="${body%$'\n'*}"; [[ "$code" =~ ^[0-9]+$ ]] || code=0
    abuse_today; printf '%s %s\n' "$(date +%F)" "$(( REPLY + 1 ))" > "$ABUSE_DIR/count" 2>/dev/null
    REPLY=$(printf '%s' "$body" | perl -MJSON::PP -e '
        local $/; my $in = <STDIN>; my ($code, $now, $w) = @ARGV; my $J = JSON::PP->new->canonical;
        my $d = eval { $J->decode($in) };
        if ($code == 200 && ref $d eq "HASH" && ref $d->{data} eq "HASH") { my $x = $d->{data};
            print $J->encode({ s => ($x->{abuseConfidenceScore} // 0) + 0, r => ($x->{totalReports} // 0) + 0, u => ($x->{numDistinctUsers} // 0) + 0,
                l => $x->{lastReportedAt} // "", ut => $x->{usageType} // "", isp => $x->{isp} // "", dom => $x->{domain} // "",
                tor => $x->{isTor} ? JSON::PP::true : JSON::PP::false, wl => $x->{isWhitelisted} ? JSON::PP::true : JSON::PP::false, t => $now + 0,
                w => $w + 0 }) }   # w: sorgu penceresi (gün). Bildirim sayısı yalnız bu pencereyi sayar, son bildirim tarihi daha eski olabilir
        else { my $m = (ref $d eq "HASH" && ref $d->{errors} eq "ARRAY" && ref $d->{errors}[0] eq "HASH") ? ($d->{errors}[0]{detail} // "") : "";
            print $J->encode({ err => $m, code => $code + 0, t => $now + 0 }) }' "$code" "$now" "$ABUSE_MAX_AGE" 2>/dev/null)
    [ -n "$REPLY" ] || REPLY="{\"err\":\"\",\"code\":$code,\"t\":$now}"
    if [[ "$REPLY" == *'"err"'* ]]; then printf '%s' "$REPLY" > "$e.tmp.$$" && mv -f "$e.tmp.$$" "$e"
    else printf '%s' "$REPLY" > "$c.tmp.$$" && mv -f "$c.tmp.$$" "$c"; rm -f "$e"; fi
    return 0
}
abuse_pub() {    # IP → 0: herkese açık adres (özel, döngü, yerel ağ AbuseIPDB'ye sorulmaz)
    case "$1" in 10.*|127.*|0.*|169.254.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 1 ;; esac
    return 0
}
abuse_text() {   # JSON (abuse_check) → REPLY = düz metin satırı: "puan 100/100 · 426 bildirim (231 kişi) · son 2026-11-23 · Data Center/…"
    local j="$1" f
    f() { printf '%s' "$j" | sed -n "s/.*\"$1\":\(\"\([^\"]*\)\"\|\([0-9a-z]*\)\).*/\2\3/p"; }
    if [[ "$j" == *'"err"'* ]]; then REPLY=$(m "$M_AB_ERR" "$(f code)" "$(f err)"); return; fi
    if [[ "$j" == *'"lim"'* ]]; then REPLY=$(m "$M_AB_LIM" "$(f n)" "$(f lim)"); return; fi
    # sayı sorgu penceresini sayar (eski önbellekte pencere yok); sıfırsa "bildirim yok" (panelin abRep'i ile aynı)
    local w r rp; w=$(f w); r=$(f r)
    if [ "${r:-0}" = 0 ]; then { [ -n "$w" ] && [ "$w" != 0 ]; } && rp=$(m "$M_AB_NONE_W" "$w") || rp="$M_AB_NONE"
    else { [ -n "$w" ] && [ "$w" != 0 ]; } && w=$(m "$M_AB_WIN" "$w") || w=""; rp=$(m "$M_AB_REP" "$r" "$(f u)" "$w"); fi
    REPLY=$(m "$M_AB_LINE" "$(f s)" "$rp" "$(f l | cut -c1-10)" "$(f ut)")
    [ "$(f tor)" = true ] && REPLY+=" · Tor"
}
# Aralık (blok) sorgusu: check-block ucu. Belge (docs.abuseipdb.com, 2026-11-24 okundu): GET network=CIDR, maxAgeInDays (standart planda
# en çok 30), standart planda en geniş /24 (Basic /20, Premium /16; aşınca 402), günde 100 blok sorgusu (tek IP sorgusundan ayrı sayaç).
# Cevap data{networkAddress, netmask, minAddress, maxAddress, numPossibleHosts, addressSpaceDesc, reportedAddress[{ipAddress, numReports,
# mostRecentReport, abuseConfidenceScore, countryCode}]}; bloğun kendi puanı yok. GERÇEK CEVAPLA ÖLÇÜLMEDİ (anahtar sunucuda): ayrıştırıcı
# alan yoksa boş / 0 kabul eder; reportedAddress dizi değilse hata sayılır. Yalnız aralık kartındaki düğme sorar (--abuse-block);
# kart açılınca yalnız önbellek okunur (abuse_block CIDR cache). Önbellek 24 saat, hata 10 dk, sayaç count.blk.
ABUSE_BAPI="${ABUSE_BAPI:-https://api.abuseipdb.com/api/v2/check-block}"
abuse_block() {  # CIDR [cache] → 0 ve REPLY = {"net","n","mx","ips":[{"ip","r","s","l","cc"}],"t"} ya da {"err","code","t"}; anahtar yoksa / önbellekte yoksa 1
    local net="$1" only="${2:-}" k f c e now h body code age
    abuse_on || return 1; k="$REPLY"
    [[ "$net" =~ ^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/([0-9]+)$ ]] || return 1
    [ "${BASH_REMATCH[2]}" -ge 16 ] && [ "${BASH_REMATCH[2]}" -le 31 ] || return 1
    f="blk-${BASH_REMATCH[1]}-${BASH_REMATCH[2]}"; c="$ABUSE_DIR/c/$f.json"; e="$ABUSE_DIR/c/$f.err"
    printf -v now '%(%s)T' -1
    if [ -s "$c" ] && [ $(( now - $(stat -c %Y "$c" 2>/dev/null || echo 0) )) -lt $(( ABUSE_CACHE_H * 3600 )) ]; then REPLY=$(cat "$c"); return 0; fi
    if [ -s "$e" ] && [ $(( now - $(stat -c %Y "$e" 2>/dev/null || echo 0) )) -lt 600 ]; then REPLY=$(cat "$e"); return 0; fi
    [ "$only" = cache ] && return 1
    abuse_btoday; [ "$REPLY" -lt "$ABUSE_BLK_MAX" ] || { REPLY="{\"lim\":$ABUSE_BLK_MAX,\"n\":$REPLY,\"t\":$now}"; return 0; }
    age=$ABUSE_MAX_AGE; [ "$age" -gt 30 ] && age=30          # ücretsiz planda blok sorgusu en çok 30 gün (belge)
    mkdir -p "$ABUSE_DIR/c" 2>/dev/null; chmod 700 "$ABUSE_DIR" 2>/dev/null
    h=$(mktemp "$ABUSE_DIR/h.XXXXXX") || return 1; chmod 600 "$h"
    printf 'Key: %s\nAccept: application/json\n' "$k" > "$h"
    body=$(curl -sS --max-time 15 -G "$ABUSE_BAPI" --data-urlencode "network=$net" -d "maxAgeInDays=$age" -H @"$h" -w '\n%{http_code}' 2>/dev/null)
    rm -f "$h"
    code="${body##*$'\n'}"; body="${body%$'\n'*}"; [[ "$code" =~ ^[0-9]+$ ]] || code=0
    abuse_btoday; printf '%s %s\n' "$(date +%F)" "$(( REPLY + 1 ))" > "$ABUSE_DIR/count.blk" 2>/dev/null
    REPLY=$(printf '%s' "$body" | perl -MJSON::PP -e '
        local $/; my $in = <STDIN>; my ($code, $now, $net, $age) = @ARGV; my $J = JSON::PP->new->canonical;
        my $d = eval { $J->decode($in) };
        if ($code == 200 && ref $d eq "HASH" && ref $d->{data} eq "HASH" && ref $d->{data}{reportedAddress} eq "ARRAY") {
            my @a = map { { ip => $_->{ipAddress} // "", r => ($_->{numReports} // 0) + 0, s => ($_->{abuseConfidenceScore} // 0) + 0,
                l => $_->{mostRecentReport} // "", cc => $_->{countryCode} // "" } } grep { ref $_ eq "HASH" && ($_->{ipAddress} // "") =~ /^[0-9.]+$/ } @{ $d->{data}{reportedAddress} };
            @a = sort { $b->{s} <=> $a->{s} || $b->{r} <=> $a->{r} || $a->{ip} cmp $b->{ip} } @a;
            my $mx = 0; for (@a) { $mx = $_->{s} if $_->{s} > $mx }
            my $n = scalar @a; splice(@a, 256) if @a > 256;
            print $J->encode({ net => $net, n => $n, mx => $mx + 0, d => $age + 0, ips => \@a, t => $now + 0 }) }
        else { my $m = (ref $d eq "HASH" && ref $d->{errors} eq "ARRAY" && ref $d->{errors}[0] eq "HASH") ? ($d->{errors}[0]{detail} // "") : "";
            print $J->encode({ err => $m, code => $code + 0, t => $now + 0 }) }' "$code" "$now" "$net" "$age" 2>/dev/null)
    [ -n "$REPLY" ] || REPLY="{\"err\":\"\",\"code\":$code,\"t\":$now}"
    if [[ "$REPLY" == *'"err"'* ]]; then printf '%s' "$REPLY" > "$e.tmp.$$" && mv -f "$e.tmp.$$" "$e"
    else printf '%s' "$REPLY" > "$c.tmp.$$" && mv -f "$c.tmp.$$" "$c"; rm -f "$e"; fi
    return 0
}
abuse_btoday() { # → REPLY = bugün yapılan blok sorgusu sayısı
    local d="" n=0; [ -r "$ABUSE_DIR/count.blk" ] && read -r d n < "$ABUSE_DIR/count.blk"
    [ "$d" = "$(date +%F)" ] && [[ "$n" =~ ^[0-9]+$ ]] && REPLY=$n || REPLY=0
}
bkl_has() {      # IP → 0: etkin bir blok listesinde (REPLY = listenin adı)
    REPLY=""
    [ -n "${BKL_MEMO[$1]+x}" ] || bkl_prefill "$1"
    [ "${BKL_MEMO[$1]:--}" = "-" ] && return 1
    REPLY="${BKL_MEMO[$1]}"
}
# lst_over DURUM_DOSYASI GÜN [cl|svc] → REPLY = uyarı süresinden (GÜN) uzun süredir indirilemeyen liste sayısı; LO_BAD adlar, LO_BADR adlar
# sebepleriyle (tür verilirse görünen adla: cloud_label / svc_label).
# Kiralık listelerin ve izinli servislerin TEK ölçütü: bildirim (cloud_health / svc_health), haftalık özet ve Ayarlar'ın Yenileme tablosu
# (config get "rf" over) buradan. Satır "ad|sayı|zaman|hata|ilk hata"; ilk hata anı bilinmiyorsa (eski sürüm) sayılmaz
lst_over() {
    LO_BAD=""; LO_BADR=""; [ -r "$1" ] || { REPLY=0; return 0; }
    st_over "$2" "${3:-}" < "$1"; LO_BAD="$SO_BAD"; LO_BADR="$SO_BADR"; REPLY=$SO_N
}
# DIŞ KAYNAK DURUMU — TEK OKUYUCU, TEK ÖLÇÜM (G-C 2. adım, 1.18.14). Her dış kaynağın durumu aynı satır biçiminde okunur:
#   ad|kayıt|son başarılı|hata|ilk hata anı|…      (hata yokken 4. alan boş; ilk hata anı bilinmiyorsa 0)
# src_st KAYNAK satırları verir: kiralık liste ve izinli servis araçlarının durum dosyası, ağ verisininki zaten bu biçimde; Imunify360
# listesi (#t satırı + imunify.fail0), CDN taraması (#t + cdn_sites.fail0 / .err) ve CSF blok listeleri (lfd'nin dosyaları + bkl/AD.fail0)
# diskte kendi biçimlerinde durur, buradan aynı biçime çevrilir. st_over bu satırlardan TEK ölçümü yapar; kaynağın …_over / …_health
# işlevleri ve Ayarlar'ın Yenileme tablosu sayıları ondan alır (önce beş ayrı işlev "ilk hatadan beri uyarı süresi geçti mi"yi ayrı hesaplıyordu).
# st_over GÜN [cl|svc|net|bkl] < satırlar → SO_ANY (alınamayan var mı), SO_AGE (en eski ilk hatadan beri sn), SO_N (uyarı süresini aşan
# sayısı), SO_BAD (aşanların adları), SO_BADR (aşanlar sebebiyle), SO_ALL (alınamayanların hepsi sebebiyle). Tür: adın ve sebebin görünen hâli
st_over() {
    local days="$1" kd="${2:-}" n c t e f now r a lim; printf -v now '%(%s)T' -1; lim=$(( days * 86400 ))
    SO_ANY=0; SO_AGE=0; SO_N=0; SO_BAD=""; SO_BADR=""; SO_ALL=""
    while IFS='|' read -r n c t e f _; do
        [ -n "$e" ] || continue
        [[ "$f" =~ ^[0-9]+$ ]] && [ "$f" -gt 0 ] || continue
        a=$(( now - f )); SO_ANY=1; [ "$a" -gt "$SO_AGE" ] && SO_AGE=$a
        case "$kd" in
            cl)  cloud_label "$n"; n="$REPLY"; fe_text "$e"; r="$REPLY" ;;
            svc) svc_label "$n"; n="$REPLY"; fe_text "$e"; r="$REPLY" ;;
            net) net_fname "$n"; n="$REPLY"; fe_text "$e"; r="$REPLY" ;;
            bkl) if [[ "$e" =~ ^old:([0-9]+)$ ]]; then r=$(m "$M_BKL_R_OLD" "${BASH_REMATCH[1]}"); else r="$M_BKL_R_NONE"; fi ;;
            *)   fe_text "$e"; r="$REPLY" ;;
        esac
        SO_ALL+="${SO_ALL:+, }$n ($r)"
        [ "$a" -gt "$lim" ] || continue
        SO_N=$(( SO_N + 1 )); SO_BAD+="${SO_BAD:+, }$n"; SO_BADR+="${SO_BADR:+, }$n ($r)"
    done
    return 0
}
src_st() {       # KAYNAK (cloud|svc|net|imu|cdn|bkl) [w] → stdout: o kaynağın durum satırları (kaynak kapalıysa satır yok); "w" yalnız bkl'de (tur: ilk hata anını yazar)
    local t f0 n
    case "$1" in
        cloud) [ "$CLOUD_BAN" = 1 ] && cl_st ;;
        svc)   [ "$SVC_ALLOW" = 1 ] && cat "$(dirname "$SAYAC_FILE")/services/status" 2>/dev/null ;;
        net)   net_st ;;
        imu)   [ -n "$IMUNIFY_BIN" ] && [ -x "$IMUNIFY_BIN" ] || return 0
               t=$(sed -n '1s/^#t|//p' "$IMUNIFY_FILE" 2>/dev/null); f0=$(cat "$IMUNIFY_FILE.fail0" 2>/dev/null); [[ "$f0" =~ ^[0-9]+$ ]] || f0=0
               n=$(grep -vc '^#' "$IMUNIFY_FILE" 2>/dev/null)
               printf 'imu|%s|%s|%s|%s\n' "$(num "$n")" "$(num "$t")" "$([ "$f0" -gt 0 ] && echo fail)" "$f0" ;;
        cdn)   t=$(sed -n '1s/^#t|//p' "$CDN_FILE" 2>/dev/null); f0=$(cat "$CDN_FILE.fail0" 2>/dev/null); [[ "$f0" =~ ^[0-9]+$ ]] || f0=0
               n=$(grep -vc '^#' "$CDN_FILE" 2>/dev/null)
               printf 'cdn|%s|%s|%s|%s\n' "$(num "$n")" "$(num "$t")" "$([ "$f0" -gt 0 ] && echo fail)" "$f0" ;;
        bkl)   bkl_st "${2:-}" ;;
    esac
    return 0
}
# Aracın durum dosyasında (cloud/status) sağlayıcıların listeleri ("as<N>") de satırdır: aynı araç, aynı küme. KİRALIK LİSTE soran her
# yer (sağlık kaydı, yenileme sayımı, haftalık özet, panelin kutuları) dosyayı buradan okur; sağlayıcı satırı kiralık liste sayılmaz.
# Dosya isteyen işleve <(cl_st) verilir
cl_st() { [ -r "$CLOUD_DIR/status" ] && grep -v '^as[0-9][0-9]*|' "$CLOUD_DIR/status"; return 0; }
cloud_health() { # uyarı süresinden uzun süredir indirilemeyen bulut listeleri → sağlık kaydı
    local st="$CLOUD_DIR/status" bad="" badr=""
    if [ "$CLOUD_BAN" = 1 ] && [ -r "$st" ]; then lst_over <(cl_st) "$CLOUD_FAIL_DAYS" cl; bad="$LO_BAD"; badr="$LO_BADR"; fi
    jstr "$badr"; local jr="$REPLY"; jstr "$bad"
    health_rec CloudFail "$([ -n "$bad" ] && echo 1 || echo 0)" "$(m "$M_CLOUD_FAIL_SUBJ" "$bad")" "$(m "$M_CLOUD_FAIL_BODY" "$badr")" "$M_CLOUD_FAIL_OK" "names=$REPLY" "r=$jr"
}
# YENİLENEMEYEN KAYNAK — her kaynakta aynı kural (listelerdeki cloud_health / svc_health ile): yenileme süresi dolduğu hâlde uyarı
# süresinden (…_FAIL_DAYS) uzun süredir yenilenemiyorsa bildirim (IE_RUN e-posta + Slack, günde bir; düzelince Slack'e bir kez), Geçmiş
# olayı ve günlük. Önce ASN verisinin yenilenememesi yalnız günlüğe yazılıyordu; sahip bilgisi hiç bildirilmiyordu.
# Yenilenemeyen kaynağın bildirimi sağlık kaydından (health_rec; 1.16.14'teki src_fail onun içine katıldı): e-posta (IE_SOURCE, 1.16.18'e
# kadar IE_RUN) + Slack, sürerken günde bir; Geçmiş olayı <kaynak>_fail, düzelince health_ok. Yeni bir kaynak eklenince yalnız ölçümü
# (…_over), metinleri ve HR_DEF satırı yazılır
# Yerel ağ verisi (1.18.0; tools/net-data.sh): aracın durum dosyası net/status, satır "ad|kayıt|son başarılı|hata kodu|ilk hata anı|
# kaynak tarihi" (hata yokken 4. alan boş, 5. alan 0). Yalnız NET_FILES'taki dosyalar sayılır (kaldırılan dosyanın satırı state_prune'da
# silinir). net_over → REPLY = indirilemeyen dosyaların en eski İLK başarısız denemesinden beri geçen saniye, NET_BAD = "Duyurulan aralıklar
# (sebep), …" (sebep fe_text ile)
net_fname() { case "$1" in ris) REPLY="$M_NET_F_RIS" ;; ris6) REPLY="$M_NET_F_RIS6" ;; nro) REPLY="$M_NET_F_NRO" ;; names) REPLY="$M_NET_F_NAMES" ;; *) REPLY="$1" ;; esac; }
net_st() { [ -n "$NET_FILES" ] && [ -r "$NET_DIR/status" ] && awk -F'|' -v w=",$NET_FILES," 'NF >= 4 && index(w, "," $1 ",")' "$NET_DIR/status" 2>/dev/null; return 0; }
net_over() { REPLY=""; NET_BAD=""; [ -n "$NET_FILES" ] || return 1
    st_over 0 net < <(src_st net); NET_BAD="$SO_ALL"
    [ "$SO_ANY" = 1 ] || { REPLY=""; return 1; }
    REPLY=$SO_AGE; }
net_health() {
    local o=0 d=0 bad=0
    net_over && { o=$REPLY; d=$(( o / 86400 )); [ "$o" -gt $(( NET_FAIL_DAYS * 86400 )) ] && bad=1; }
    jstr "$NET_BAD"
    health_rec NetFail "$bad" "$(m "$M_NET_FAIL_SUBJ" "$d")" "$(m "$M_NET_FAIL_BODY" "$d" "${NET_BAD:-?}")" "$M_NET_FAIL_OK" "days=$d" "names=$REPLY"
}
net_json() {     # → stdout: config get rf.net {"on","n","t","over","e","files":[{"k","n","t","e","src"}]} (Ayarlar → Yenileme tablosunun satırı)
    local k n t e f0 src x o="" tot=0 mt=0 any=0 ov=0 bd="" IFS=$' \t\n'; local -A L=()
    while IFS='|' read -r k n t e f0 src; do [ -n "$k" ] && L[$k]="$(num "$n")|$(num "$t")|$e|$(num "$src")"; done < <(net_st)
    for k in ${NET_FILES//,/ }; do
        IFS='|' read -r n t e src <<< "${L[$k]:-0|0||0}"
        tot=$(( tot + n )); if [ "$t" -gt 0 ]; then { [ "$mt" = 0 ] || [ "$t" -lt "$mt" ]; } && mt=$t; else any=1; fi
        x=""; [ -n "$e" ] && { fe_text "$e"; x="$REPLY"; }
        jstr "$x"; o+="${o:+,}{\"k\":\"$k\",\"n\":$n,\"t\":$t,\"e\":$REPLY,\"src\":$src}"
    done
    [ "$any" = 1 ] && mt=0       # hiç inmemiş dosya varsa "en eski son başarılı" yok
    net_over && { [ "$REPLY" -gt $(( NET_FAIL_DAYS * 86400 )) ] && ov=$(( REPLY / 86400 )); bd="$NET_BAD"; }
    jstr "$bd"
    printf '{"on":%s,"n":%s,"t":%s,"over":%s,"e":%s,"files":[%s]}' "$([ -n "$NET_FILES" ] && echo true || echo false)" "$tot" "$mt" "$ov" "$REPLY" "$o"
}
# Imunify360 listesi: turun sonunda alınır (imunify_refresh); alınamadığı İLK an imunify.fail0'da, alınınca silinir. Önce yalnız günlüğe
# yazılıyordu — oysa izin listesi ban kararında okunur
imu_over() { REPLY=""; st_over 0 < <(src_st imu); [ "$SO_ANY" = 1 ] || return 1; REPLY=$SO_AGE; }
# CDN arkasındaki siteler: taranamadığı İLK an cdn_sites.fail0, sebebi .err (refresh_tasks); taranınca ikisi silinir (1.16.21)
cdn_over() { REPLY=""; st_over 0 < <(src_st cdn); [ "$SO_ANY" = 1 ] || return 1; REPLY=$SO_AGE; }
cdn_health() {
    local o=0 d=0 bad=0 e; e=$(head -n 1 "$CDN_FILE.err" 2>/dev/null)
    cdn_over && { o=$REPLY; d=$(( o / 86400 )); [ "$o" -gt $(( CDN_FAIL_DAYS * 86400 )) ] && bad=1; }
    jstr "${e:-?}"
    health_rec CdnFail "$bad" "$(m "$M_CDN_FAIL_SUBJ" "$d")" "$(m "$M_CDN_FAIL_BODY" "$d" "${e:-?}")" "$M_CDN_FAIL_OK" "days=$d" "err=$REPLY"
}
imu_health() {
    local o=0 d=0 bad=0
    imu_over && { o=$REPLY; d=$(( o / 86400 )); [ "$o" -gt $(( IMUNIFY_FAIL_DAYS * 86400 )) ] && bad=1; }
    health_rec ImuFail "$bad" "$(m "$M_IMU_FAIL_SUBJ" "$d")" "$(m "$M_IMU_FAIL_BODY" "$d")" "$M_IMU_FAIL_OK" "days=$d"
}
# CSF blok listeleri (bulgu 4 / 60): listeleri lfd indirir. lfd 16.33 blocklist() ölçüldü: dosyanın yaşı csf.blocklists'teki süreyi
# geçince indirir, indiremezse dosyaya dokunmaz ve 300 sn'de bir yeniden dener (SPAMDROP / SPAMEDROP 7200 sn'de bir). Dosyanın yaşı bu
# yüzden son başarılı indirmeden beri geçen süredir: ilk başarısız deneme = dosya zamanı + listenin süresi. Dosya yoksa ya da boşsa
# liste hiçbir şeyi kesmiyor: ilk görüldüğü an bkl/AD.fail0 (yalnız tur yazar: "w"). Önce yalnız Ayarlar → Kaynaklar kartı söylüyordu.
# bkl_over [w] → BKL_N (etkin liste), BKL_T (en yeni indirme), BKL_D (en uzun süren sorunun günü), BKL_BAD ("AD, AD"), BKL_BADR (sebepli)
# bkl_st [w] → etkin her liste için durum satırı "AD|0|dosya zamanı|hata|ilk hata anı" (src_st bkl): hata "old:GÜN" (dosya süresinden
# eski; ilk hata anı = dosya zamanı + süre) ya da "none" (dosya yok / boş; ilk hata anı bkl/AD.fail0, "w" ile yazılır)
bkl_st() {
    local wr="${1:-}" on n iv mx u ds det f x mt t0 now; printf -v now '%(%s)T' -1
    while IFS='|' read -r on n iv mx u ds det; do
        [ "$on" = 1 ] && [[ "$n" =~ ^[A-Za-z0-9_]{1,25}$ ]] || continue
        f="$CSF_VAR/csf.block.$n"; x="$BKL_PROBE_DIR/$n.fail0"; [[ "$iv" =~ ^[0-9]+$ ]] || iv=86400
        if [ -s "$f" ]; then
            mt=$(stat -c %Y "$f" 2>/dev/null); [[ "$mt" =~ ^[0-9]+$ ]] || { printf '%s|0|0||0\n' "$n"; continue; }
            [ "$wr" = w ] && [ "$DRY" != 1 ] && rm -f "$x" 2>/dev/null
            t0=$(( mt + iv ))
            if [ "$now" -gt "$t0" ]; then printf '%s|0|%s|old:%s|%s\n' "$n" "$mt" "$(( ( now - mt ) / 86400 ))" "$t0"; else printf '%s|0|%s||0\n' "$n" "$mt"; fi
        else
            t0=$(cat "$x" 2>/dev/null)
            [[ "$t0" =~ ^[0-9]+$ ]] || { t0=$now; [ "$wr" = w ] && [ "$DRY" != 1 ] && { mkdir -p "$BKL_PROBE_DIR" && printf '%s\n' "$now" > "$x"; } 2>/dev/null; }
            printf '%s|0|0|none|%s\n' "$n" "$t0"
        fi
    done < <(bkl_conf)
    return 0
}
bkl_over() {
    local n c t x; BKL_N=0; BKL_T=0; BKL_D=0; BKL_BAD=""; BKL_BADR=""
    local st; st=$(src_st bkl "${1:-}")
    while IFS='|' read -r n c t x; do [ -n "$n" ] || continue; BKL_N=$(( BKL_N + 1 )); [[ "$t" =~ ^[0-9]+$ ]] && [ "$t" -gt "$BKL_T" ] && BKL_T=$t; done <<< "$st"
    st_over "$BKL_FAIL_DAYS" bkl <<< "$st"
    BKL_BAD="$SO_BAD"; BKL_BADR="$SO_BADR"; [ "$SO_N" -gt 0 ] && BKL_D=$(( SO_AGE / 86400 ))
    return 0
}
bkl_health() {
    bkl_over w; jstr "$BKL_BAD"
    health_rec BklFail "$([ -n "$BKL_BAD" ] && echo 1 || echo 0)" "$(m "$M_BKL_FAIL_SUBJ" "$BKL_BAD")" "$(m "$M_BKL_FAIL_BODY" "$BKL_BADR")" "$M_BKL_FAIL_OK" "names=$REPLY" "days=$BKL_D"
}
# sahip bilgisi: turun sonundaki sorgu (backfill_owners) bitince, sorulacaklar listesinde olup süresi + uyarı süresi geçtiği hâlde hâlâ
# eski kalan bloklar owners.overdue'ya yazılır ("sayı örnek…"); bildirim sonraki turun başında bu ölçümden (posta turun ortasında gider)
own_over() { REPLY=""; [ "$LOOKUP" != 0 ] || return 1; local f="$OWNERS_FILE.overdue" n x; [ -r "$f" ] || return 1
    read -r n x < "$f"; [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -gt 0 ] || return 1; REPLY="$n $x"; }
own_health() {
    local n=0 x="" bad=0
    own_over && { read -r n x <<< "$REPLY"; bad=1; }
    jstr "${x//,/, }"
    os_text; local ost="$REPLY"; jstr "${x//,/, }"
    health_rec OwnFail "$bad" "$(m "$M_OWN_FAIL_SUBJ" "$n")" "$(m "$M_OWN_FAIL_BODY" "$n" "$OWNER_TTL_DAYS" "$ost" "${x//,/, }")" "$M_OWN_FAIL_OK" "n=$n" "names=$REPLY"
}
prov_resolve() { # "auto" ayarları CSF'teki duruma göre çöz (bir kez, ayarlar okunduktan sonra)
    local inc=0 d p a="" x
    grep -qE "^Include[[:space:]]+$SVC_OUT([[:space:]]|\$)" "$CSF_DIR/csf.allow" 2>/dev/null && inc=1
    if [ "$SVC_ALLOW" = auto ]; then
        SVC_ALLOW=$inc
        # aracı terminalden kullanmış sunucu: o zamanki kaynaklar (Google + Mollie) korunur
        [ "$inc" = 1 ] && [ -z "$SVC_SOURCES_SET" ] && SVC_SOURCES="google,mollie"
    fi
    # Sağlayıcı banı hiç kaydedilmemişse: CSF'in ayarında sağlayıcı kodu varsa açık (kodlar devralınır), yoksa kapalı
    ASN_AUTO=0; ASN_TAKE=""
    if [ "$ASN_BAN" = auto ]; then ASN_AUTO=1; csf_asns; if [ -n "$REPLY" ]; then ASN_BAN=1; else ASN_BAN=0; fi; fi
    asn_take
    return 0
}
csf_asns() {     # → REPLY = CSF'in ayarına yazılmış sağlayıcı kodları ("AS1,AS2") · CA_D = CC_DENY'dekiler, CA_P = CC_DENY_PORTS'takiler
    # süreç başına bir kez (ayar değişmedikçe): açılışta, kod listelerinde ve sağlayıcı sorularında art arda çağrılır; önce her çağrı kod
    # başına bir alt kabuk açıyordu (1.18.5)
    local IFS=$' \t\n' x d p
    if [ "$CONF_OK" = 1 ]; then d="${CONFV[CC_DENY]}"; p="${CONFV[CC_DENY_PORTS]}"; else d=$(conf_val CC_DENY); p=$(conf_val CC_DENY_PORTS); fi
    if [ -n "${CA_KEY+x}" ] && [ "$CA_KEY" = "$d|$p" ]; then REPLY="$CA_R"; return 0; fi
    CA_D=""; CA_P=""; CA_R=""
    for x in ${d//,/ }; do [[ "$x" =~ ^[Aa][Ss][0-9]+$ ]] || continue; x="AS${x:2}"; case ",$CA_D," in *",$x,"*) ;; *) CA_D+="${CA_D:+,}$x" ;; esac; done
    for x in ${p//,/ }; do [[ "$x" =~ ^[Aa][Ss][0-9]+$ ]] || continue; x="AS${x:2}"; case ",$CA_P," in *",$x,"*) ;; *) CA_P+="${CA_P:+,}$x" ;; esac; done
    CA_R="$CA_D"; for x in ${CA_P//,/ }; do case ",$CA_R," in *",$x,"*) ;; *) CA_R+="${CA_R:+,}$x" ;; esac; done
    CA_KEY="$d|$p"; REPLY="$CA_R"
}
asn_take() {     # CSF'in ayarındaki sağlayıcı kodları: eşdeğer kuralları belleğe alınır; sağlayıcı banı açıksa eklentinin listesine katılır
    # (bellekte; kalıcı yazımı asn_enforce yapar) → ASN_TAKE. Kural her durumda belleğe alınır: kod CSF'te durdukça CSF onu uyguluyordur ve
    # okuyucular (asn_banned → cl_pol "as<N>") o kuralı söyler — sağlayıcı banı kapalıyken elle yazılmış kodda ve ipset olmayan sunucuda da.
    # Listeye katma (devralma) yalnız eklentinin kuralı KURULABİLİYORSA: ipset yoksa kod CSF'te kalır, eklenti ona dokunmaz.
    # Sağlayıcı banını eklenti kendi kuralıyla uygular; CSF'in ayarına yazılmış kod (eski sürümün yazdığı ya da elle yazılmış) aynı kuralla
    # devralınır: CC_DENY → her şey; CC_DENY_PORTS → CSF'in ortak port listesi (TCP 80,443 + UDP 443 ise web). Port listesi boşsa CSF'teki
    # kayıt hiçbir şey kapatmıyordur, devralınmaz. Listede zaten olan sağlayıcının kayıtlı kuralı geçerlidir.
    local IFS=$' \t\n' x n t u y pl="" e cm
    ASN_TAKE=""
    csf_asns; [ -n "$REPLY" ] || return 0
    t=$(conf_val CC_DENY_PORTS_TCP); u=$(conf_val CC_DENY_PORTS_UDP)
    for y in ${t//,/ }; do [[ "$y" =~ ^[0-9]{1,5}(:[0-9]{1,5})?$ ]] && pl+="${pl:+,}${y/:/-}"; done
    for y in ${u//,/ }; do [[ "$y" =~ ^[0-9]{1,5}(:[0-9]{1,5})?$ ]] && pl+="${pl:+,}${y/:/-}/udp"; done
    for x in ${CA_D//,/ } ${CA_P//,/ }; do
        n="as${x#AS}"
        case ",$CA_D," in
            *",$x,"*) e="all::" ;;
            *) if [ "$t" = "80,443" ] && [ "$u" = "443" ]; then e="svc:web:"; elif [ -n "$pl" ]; then e="svc::$pl"; else continue; fi ;;
        esac
        if [[ " $CLOUD_MODES " != *" $n="* ]]; then
            cm="$CLOUD_MODES${CLOUD_MODES:+ }$n=$e"
            cfg_check CLOUD_MODES "$cm" || continue          # CSF'teki port listesi eklentinin kural biçimine sığmıyor: kod CSF'te kalır
            CLOUD_MODES="$CFG_VAL"
        fi
        [ "$ASN_BAN" = 1 ] && command -v ipset >/dev/null 2>&1 || continue
        case ",${ASN_LIST^^}," in *",$x,"*) continue ;; esac
        ASN_LIST=$(list_plus "$ASN_LIST" "$x"); ASN_TAKE=$(list_plus "$ASN_TAKE" "$x")
    done
    return 0
}
conf_set() {     # ANAHTAR DEĞER → csf.conf'ta satırı değiştir (yoksa ekle)
    if grep -qE "^[[:space:]]*$1[[:space:]]*=" "$CSF_CONF"; then
        sed -i "s|^[[:space:]]*$1[[:space:]]*=.*|$1 = \"$2\"|" "$CSF_CONF"
    else
        printf '%s = "%s"\n' "$1" "$2" >> "$CSF_CONF"
    fi
    conf_load                      # hafızadaki değerler yeni dosyayla aynı kalsın
}
list_minus() {   # "A,B,C" "B" → "A,C" (büyük/küçük harf duyarsız)
    local x o="" r=",${2^^},"
    for x in ${1//,/ }; do case "$r" in *",${x^^},"*) ;; *) o+="${o:+,}$x" ;; esac; done
    printf '%s' "$o"
}
list_plus() {    # "A,B" "B,C" → "A,B,C"
    local x o="$1"
    for x in ${2//,/ }; do case ",${o^^}," in *",${x^^},"*) ;; *) o+="${o:+,}$x" ;; esac; done
    printf '%s' "$o"
}
self_asns() {    # → REPLY = sunucunun kendi IP'lerinin ASN'leri ("AS1,AS2"; sorulamazsa boş)
    local i ip o=""
    [ "$WL_LOADED" = 1 ] || load_whitelist
    for i in "${!WL_TXT[@]}"; do
        [[ "${WL_TXT[i]}" == "$M_WL_SELF: "* ]] || continue
        ip="${WL_TXT[i]#*: }"; ip="${ip%% *}"; [[ "$ip" =~ $IPV4_RE ]] || continue
        owner_lookup "$ip"; [ -n "$OWN_ASN" ] && o=$(list_plus "$o" "AS$OWN_ASN")
    done
    # DNS sorgulanamazsa son bilinen değer (yoksa kendi sağlayıcısı bir tur banlanıp sonraki turda kalkabilirdi)
    [ -z "$o" ] && [ -r "$PROV_STATE" ] && o=$(sed -n 's/^self=//p' "$PROV_STATE")
    # o da yoksa yerel ağ verisi (ağ gerekmez): kendi adresinin en dar duyurulan aralığının sağlayıcısı
    if [ -z "$o" ] && asn_ris; then
        for i in "${!WL_TXT[@]}"; do
            [[ "${WL_TXT[i]}" == "$M_WL_SELF: "* ]] || continue
            ip="${WL_TXT[i]#*: }"; ip="${ip%% *}"; [[ "$ip" =~ $IPV4_RE ]] || continue
            ris_as "$ip" && o=$(list_plus "$o" "AS$REPLY")
        done
    fi
    REPLY="$o"
}
list_and() { list_minus "$1" "$(list_minus "$1" "$2")"; }   # "A,B,C" "B,C,D" → "B,C"
asn_active() {   # → ASN_ACTIVE = kuralı uygulanacak sağlayıcıların liste adları ("as24940 as9009": kiralık liste aracındaki adları) ·
    # ASN_STATE (ok | off | self) · ASN_MSG · ASN_SELF. Sunucunun kendi sağlayıcısı hiçbir kuralla banlanmaz; kendi sağlayıcısı hiçbir
    # yoldan öğrenilemiyorsa yeni sağlayıcı eklenmez, yalnız önceden uygulanmış olanlar (PROV_STATE asn=) kalır. Kuralı hiçbir şey
    # kapatmayan sağlayıcı (cl_pol "none") etkin sayılmaz.
    local IFS=$' \t\n' x had="" sa=""
    ASN_ACTIVE=""; ASN_STATE=off; ASN_MSG=""; ASN_SELF=""; ASN_ACT_OK=1; ASN_EFF="$ASN_BAN"
    [ "$ENABLED" = 0 ] && ASN_EFF=0                       # duraklatılmış: sağlayıcı kuralı da kalkar (kiralık listeyle aynı)
    [ "$ASN_EFF" = 1 ] && [ -n "${ASN_LIST//[, ]/}" ] || return 0
    command -v ipset >/dev/null 2>&1 || { ASN_STATE=noipset; ASN_MSG="$M_ASN_NOIPSET"; return 0; }
    [ -r "$PROV_STATE" ] && had=$(sed -n 's/^asn=//p' "$PROV_STATE")
    self_asns; sa="$REPLY"; ASN_SELF="$sa"
    for x in ${ASN_LIST//,/ }; do
        x="${x^^}"; [[ "$x" =~ ^AS[0-9]+$ ]] || continue
        if [ -z "$sa" ]; then case ",$had," in *",$x,"*) ;; *) ASN_STATE=self; ASN_MSG=$(m "$M_ASN_NOSELF" "$x"); continue ;; esac; fi
        case ",$sa," in *",$x,"*) ASN_STATE=self; ASN_MSG=$(m "$M_ASN_SELF" "$x"); continue ;; esac
        cl_pol "as${x#AS}"; [ "$CP_K" = none ] && continue
        ASN_ACTIVE+="${ASN_ACTIVE:+ }as${x#AS}"
    done
    [ -n "$ASN_ACTIVE" ] && [ "$ASN_STATE" = off ] && ASN_STATE=ok
    if [ -n "$ASN_ACTIVE" ] && ! asn_ris; then ASN_STATE=nodata; ASN_MSG="$M_ASN_NODATA"; fi
    return 0
}
asn_enforce() {  # sağlayıcı banının istenen durumu → ASN_ACTIVE (asn_active) + CSF'in ayarından devralınanların kalıcı yazımı.
    # Kuralı cloud_enforce kurar (kiralık listelerle aynı araç ve zincir); CSF'in ayarındaki kodları, kural kurulduktan SONRA asn_release
    # siler. Çağrı sırası her yerde: asn_enforce; cloud_enforce; asn_release
    asn_active
    if [ "$ASN_BAN" = 1 ] && [ -n "$ASN_TAKE" ] && [ "${ASN_SAVED:-0}" != 1 ]; then
        # "auto" yalnız hiç kaydedilmemişken geçerli: devralınan liste ve kurallar config.env'e yazılır (yoksa kodlar CSF'ten silinince
        # sonraki tur "CSF'te kod yok" deyip sağlayıcı banını kapalı sayardı)
        if cfg_write "ASN_BAN=1"$'\n'"ASN_LIST=$ASN_LIST"$'\n'"CLOUD_MODES=\"$CLOUD_MODES\""$'\n'; then
            ASN_SAVED=1
            [ -n "$ASN_TAKE" ] && { log "$(m "$M_ASN_TAKEN" "$ASN_TAKE")"; ev provider "" "asn=\"$ASN_TAKE\"" "op=\"take\"" ${EVBY:+"$EVBY"}; }
        fi
    fi
    # kendi sağlayıcısı: günde bir kez günlüğe (her turda değil)
    if [ "$ASN_STATE" = self ] || [ "$ASN_STATE" = noipset ] || [ "$ASN_STATE" = nodata ]; then
        grep -qF "ASN_WARN $TODAY" "$SAYAC_FILE" 2>/dev/null || { log "$ASN_MSG"; cnt_add "ASN_WARN $TODAY"; }
    fi
    return 0
}
asn_set_has() {  # LİSTE_ADI → 0: sağlayıcının listesi kural kümesinde (ölçülür: listenin ilk aralıklarından biri ag_cloud'da). İzinli bir
    # aralığın içinde kaldığı için kümeye alınmayan aralık olabilir; bu yüzden ilk 8 aralığa bakılır
    local f="$CLOUD_DIR/$1.txt" c
    [ -s "$f" ] || return 1
    command -v ipset >/dev/null 2>&1 || return 1
    while read -r c; do
        [[ "$c" =~ ^[0-9.]+(/[0-9]+)?$ ]] || continue
        ipset test ag_cloud "$c" >/dev/null 2>&1 && return 0
    done < <(head -n 8 "$f")
    return 1
}
asn_release() {  # CSF'in ayarındaki sağlayıcı kodlarını siler ve eklentinin uyguladığı durumu (PROV_STATE) kaydeder.
    # Sıra boşluk bırakmaz: bir kod ancak eklentinin kuralı o sağlayıcı için KURULU ve kümesi dolu ölçüldükten sonra silinir (önce yeni
    # kural, sonra eskisi). Silinenler: (1) kuralı kurulu sağlayıcılar — eski sürümün yazdığı ya da elle yazılmış, fark etmez; (2) eski
    # sürümün yazdığı (PROV_STATE'te "v=2" yok) ve artık istenmeyen kodlar (sağlayıcı banı kapatıldı / duraklatıldı / listeden çıkarıldı).
    # Sağlayıcı banı kapalıyken elle yazılmış koda dokunulmaz. Eski sürüm CSF'in ortak port listesini kendisi yazdıysa (ports=1) ve
    # CC_DENY_PORTS boşaldıysa önceki değerler geri gelir. Ülke kodları CSF'te kalır.
    local IFS=$' \t\n' x n d p t u nd np nt nu had="" pflag="" ptcp="" pudp="" v="" osig="" rm="" codes="" allc="" sig
    if [ -r "$PROV_STATE" ]; then
        had=$(sed -n 's/^asn=//p' "$PROV_STATE"); pflag=$(sed -n 's/^ports=//p' "$PROV_STATE"); v=$(sed -n 's/^v=//p' "$PROV_STATE")
        ptcp=$(sed -n 's/^prev_tcp=//p' "$PROV_STATE"); pudp=$(sed -n 's/^prev_udp=//p' "$PROV_STATE"); osig=$(sed -n 's/^sig=//p' "$PROV_STATE")
    fi
    csf_asns
    if [ -n "$REPLY" ]; then
        if [ -n "$ASN_ACTIVE" ] && [ "${CLOUD_RULE_OK:-0}" = 1 ]; then
            for x in ${REPLY//,/ }; do n="as${x#AS}"; [[ " $ASN_ACTIVE " == *" $n "* ]] && asn_set_has "$n" && rm=$(list_plus "$rm" "$x"); done
        fi
        if [ "$v" != 2 ]; then
            for x in ${had//,/ }; do
                case ",$REPLY," in *",$x,"*) ;; *) continue ;; esac
                if [ "${ASN_EFF:-0}" = 1 ]; then case ",${ASN_LIST^^}," in *",$x,"*) continue ;; esac; fi   # isteniyor: kuralı kurulunca (1) siler
                rm=$(list_plus "$rm" "$x")
            done
        fi
        if [ -n "$rm" ]; then
            d=$(conf_val CC_DENY); p=$(conf_val CC_DENY_PORTS); t=$(conf_val CC_DENY_PORTS_TCP); u=$(conf_val CC_DENY_PORTS_UDP)
            nd=$(list_minus "$d" "$rm"); np=$(list_minus "$p" "$rm"); nt="$t"; nu="$u"
            [ -z "$np" ] && [ "$pflag" = 1 ] && { nt="$ptcp"; nu="$pudp"; pflag=""; ptcp=""; pudp=""; }
            cp -p "$CSF_CONF" "$CSF_CONF.autogroup.bak" 2>/dev/null
            [ "$nd" != "$d" ] && conf_set CC_DENY "$nd"
            [ "$np" != "$p" ] && conf_set CC_DENY_PORTS "$np"
            [ "$nt" != "$t" ] && conf_set CC_DENY_PORTS_TCP "$nt"
            [ "$nu" != "$u" ] && conf_set CC_DENY_PORTS_UDP "$nu"
            csf_run -r
            lfd_restart   # ayar değişti: lfd eski ayarla küme doldurmasın; kilit ona geçmesin
            log "$(m "$M_ASN_MOVED" "$rm")"
            ev provider "" "asn=\"$rm\"" "op=\"migrate\"" ${EVBY:+"$EVBY"}
        fi
    fi
    # uygulanan durum değiştiyse kayıt: asn = seçilen servisler / hariç kurallılar, all = her şey kurallılar (olay kaydının eski alanları)
    for n in $ASN_ACTIVE; do
        [ -s "$CLOUD_DIR/$n.txt" ] || continue           # adres listesi yok (ASN verisinde aralığı yok): kuralı kapatacak adres yok, uygulanmış sayılmaz
        cl_pol "$n"; x="AS${n#as}"; codes=$(list_plus "$codes" "$x"); sig+="$n=$CP_K|$CP_T|$CP_U "
        [ "$CP_K" = all ] && allc=$(list_plus "$allc" "$x")
    done
    sig=$(printf '%s' "${sig:-}" | cksum | cut -d' ' -f1); [ -n "$codes" ] || sig=""
    if [ -n "$codes" ] && [ "${CLOUD_RULE_OK:-0}" != 1 ]; then return 0; fi        # kural henüz kurulamadı: kayıt eski hâliyle kalır
    if [ "$sig" != "$osig" ] || { [ "$v" != 2 ] && [ -n "$had$codes" ]; }; then
        if [ -n "$codes" ]; then
            log "$(m "$M_ASN_APPLIED" "$codes")"
            ev provider "" "asn=\"$(list_minus "$codes" "$allc")\"" "all=\"$allc\"" "mode=\"own\"" ${EVBY:+"$EVBY"}
        elif [ -n "$had" ]; then
            log "$(m "$M_ASN_REMOVED" "$had")"; ev provider "" "asn=\"\"" "removed=\"$had\"" ${EVBY:+"$EVBY"}
        fi
    fi
    if [ -n "$codes$ASN_SELF" ] || [ "$pflag" = 1 ]; then
        printf 'v=2\nasn=%s\nsig=%s\nports=%s\nprev_tcp=%s\nprev_udp=%s\nself=%s\n' "$codes" "$sig" "$pflag" "$ptcp" "$pudp" "$ASN_SELF" > "$PROV_STATE.tmp.$$" && mv -f "$PROV_STATE.tmp.$$" "$PROV_STATE"
    else rm -f "$PROV_STATE"; fi
    return 0
}
svc_enforce() {  # FORCE(1 = listeleri şimdi yenile) → izinli servisleri kur / kaldır
    local tool="$SELF_DIR/tools/services-allow.sh" sig inc=0 cache sigf
    cache="$(dirname "$SAYAC_FILE")/services"; sigf="$cache/.sig"
    grep -qE "^Include[[:space:]]+$SVC_OUT([[:space:]]|\$)" "$CSF_DIR/csf.allow" 2>/dev/null && inc=1
    [ -r "$tool" ] || return 0
    if [ "$SVC_ALLOW" = 1 ]; then
        svc_srclist; sig=$(printf '%s|%s' "$REPLY" "$SVC_EXCEPT" | cksum | cut -d' ' -f1)
        if [ "${1:-0}" = 1 ] || [ "$inc" = 0 ] || [ ! -s "$SVC_OUT" ] || [ "$(cat "$sigf" 2>/dev/null)" != "$sig" ]; then
            # son deneme başarısızsa (sunucu dışarı bağlanamıyor, kaynaklar boş) zorlanmadıkça saatte birden sık denenmez
            local lf; lf=$(cat "$cache/.fail" 2>/dev/null)
            if [ "${1:-0}" = 1 ] || ! [[ "$lf" =~ ^[0-9]+$ ]] || [ $(( $(date +%s) - lf )) -ge 3600 ]; then
                mkdir -p "$cache"; local st0; st0=$(date +%s)
                if SRC="$REPLY" EXCEPT="$SVC_EXCEPT" OUT="$SVC_OUT" ALLOW="$CSF_DIR/csf.allow" CSF_BIN="$CSF_BIN" LOG_FILE="$LOG_FILE" CACHE="$cache" \
                    timeout 300 bash "$tool" >/dev/null 2>&1 9>&-; then printf '%s' "$sig" > "$sigf"; rm -f "$cache/.fail"
                else date +%s > "$cache/.fail"; st_fail_mark "$cache/status" "$st0"; fi
            fi
        fi
    elif [ "$inc" = 1 ] || [ -e "$SVC_OUT" ]; then
        OUT="$SVC_OUT" ALLOW="$CSF_DIR/csf.allow" CSF_BIN="$CSF_BIN" LOG_FILE="$LOG_FILE" CACHE="$cache" timeout 120 bash "$tool" --remove >/dev/null 2>&1 9>&-
        rm -f "$sigf"; log "$M_SVC_REMOVED"
    fi
    return 0
}
# svcx_httpd_ok DOSYA: Apache yapılandırması bu dosyayı okuyan geçici bir ModSecurity kuralıyla sınanır (httpd -t -c; yalnız sınama,
# çalışan sunucuya dokunmaz); çıktı stdout'a. Kural kimliği yerel aralığın (1–99.999) sonundan: sunucunun kendi kurallarıyla çakışmasın.
svcx_httpd_ok() {
    timeout 60 "$SVCX_HTTPD" -t -c "SecRule REMOTE_ADDR \"@ipMatchFromFile $1\" \"id:99989,phase:1,pass,nolog\"" 2>&1 9>&-
}
svc_export() {   # birleşik servis dosyası (SVC_EXPORT=1 ve izinli servisler açıkken): CSF'e giden son liste → SVCX_FILE, yalnız değişince
    [ "$SVC_EXPORT" = 1 ] && [ "$SVC_ALLOW" = 1 ] && [ -r "$SVC_OUT" ] || return 0
    local new n prev d tmp out rc
    # /32 eksiz yazılır: Apache mod_security2 @ipMatchFromFile "a.b.c.d/32" satırını reddediyor (lin'de ölçüldü: AH00526
    # "Could not add entry … to IP list"); öteki önekler aynen
    new=$(awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ { sub(/\/32$/, "", $1); print $1 }' "$SVC_OUT" | sort -u | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n)
    n=$(printf '%s\n' "$new" | grep -c .)
    [ "$n" -gt 0 ] || return 0
    if [ -s "$SVCX_FILE" ]; then
        [ "$(cat "$SVCX_FILE")" = "$new" ] && return 0
        prev=$(grep -c . "$SVCX_FILE")
        # yarım kalan bir liste (kaynak indirilemedi, filtre boş döndü) ModSecurity muafiyetini daraltmasın: öncekinin yarısından azsa yazılmaz
        [ $(( n * 2 )) -ge "$prev" ] || { log "$(m "$M_SVCX_SHRINK" "$n" "$prev" "$SVCX_FILE")"; return 0; }
    fi
    # Apache'nin reddettiği liste aynen geldiyse yeniden denenmez (her tur httpd -t ve aynı sorun için yeni kayıt olmasın): svcx.check
    # satırı "zaman sonuç özet [hata]", sonuç 1 = reddedildi
    local ck="$(dirname "$SAYAC_FILE")/svcx.check" cko kh ckt ckr ckh
    kh=$(printf '%s\n' "$new" | cksum | tr -d ' ')
    [ -r "$ck" ] && read -r ckt ckr ckh _ < "$ck" && [ "$ckr" = 1 ] && [ "$ckh" = "$kh" ] && return 0
    d=$(dirname "$SVCX_FILE"); mkdir -p "$d" && chmod 755 "$d" || { log "$(m "$M_SVCX_FAIL" "$SVCX_FILE")"; return 0; }
    tmp="$SVCX_FILE.tmp.$$"
    { printf '%s\n' "$new" > "$tmp" && chmod 644 "$tmp"; } || { rm -f "$tmp"; log "$(m "$M_SVCX_FAIL" "$SVCX_FILE")"; return 0; }
    # Apache denetimi (httpd ve ModSecurity varsa): yeni liste @ipMatchFromFile'a verilip yapılandırma sınanır; geçmezse önceki dosya
    # kalır (bir kural bu dosyayı okuyorsa bozuk liste Apache'nin sonraki yeniden başlatılışını kırardı). Aynı sınama tek adreslik dosyayla
    # da geçmiyorsa (ModSecurity yüklü değil, yapılandırma zaten bozuk) denetim yapılamıyor demektir, liste yazılır.
    if [ -x "$SVCX_HTTPD" ]; then
        if ! cko=$(svcx_httpd_ok "$tmp"); then
            printf '127.0.0.1\n' > "$tmp.b"
            if svcx_httpd_ok "$tmp.b" >/dev/null; then
                rm -f "$tmp" "$tmp.b"
                cko=$(printf '%s' "$cko" | grep -a . | tail -n 1 | tr -d '\r' | cut -c1-300)
                printf '%s 1 %s %s\n' "$(date +%s)" "$kh" "$cko" > "$ck"
                log "$(m "$M_SVCX_BAD" "$n" "$SVCX_FILE" "$cko")"; return 0
            fi
            rm -f "$tmp.b"
        fi
        printf '%s 0 %s\n' "$(date +%s)" "$kh" > "$ck"
    else rm -f "$ck"      # httpd yok (kaldırıldı): eski bir red kaydı sorun olarak kalmasın
    fi
    mv -f "$tmp" "$SVCX_FILE" || { rm -f "$tmp"; log "$(m "$M_SVCX_FAIL" "$SVCX_FILE")"; return 0; }
    log "$(m "$M_SVCX_WROTE" "$n" "$SVCX_FILE")"
    if [ "$SVC_EXPORT_RELOAD" = 1 ]; then
        # komut ertelenirse ("Restarts are currently deferred") bekleyip yeniden dener: zaman aşımı geniş (ölçülen birkaç saniye)
        out=$(timeout 180 $SVCX_RELOAD_CMD 2>&1 9>&-); rc=$?
        printf '%s %s %s\n' "$(date +%s)" "$rc" "$(printf '%s' "$out" | grep -a . | tail -n 1 | tr -d '\r' | cut -c1-300)" > "$(dirname "$SAYAC_FILE")/svcx.reload"
        if [ "$rc" = 0 ]; then log "$(m "$M_SVCX_RELOAD" "$SVCX_RELOAD_CMD")"; else log "$(m "$M_SVCX_RELOADF" "$SVCX_RELOAD_CMD" "$rc" "$(printf '%s' "$out" | tail -n 1)")"; fi
    fi
    return 0
}
prov_json() {    # → REPLY = durum JSON'u: izinli servisler (kaynak başına sayı, son güncelleme) ve sağlayıcı banı (set boyutları)
    local IFS=$' \t\n'     # durum çıktısı IFS=, ile çağırır; buradaki döngüler boşlukla bölünür
    local nm o s="" n c t e a sets="" gt=0 cache
    cache="$(dirname "$SAYAC_FILE")/services"
    if [ -r "$cache/status" ]; then
        while IFS='|' read -r n c t e f w wm; do   # w: sınırdan (wm) geniş olduğu için alınmayan aralık (1.16.45)
            [[ "$n" =~ ^[A-Za-z0-9._|-]+$ ]] || continue
            jstr "$n"; s+="${s:+,}{\"n\":$REPLY,\"c\":$(num "$c"),\"t\":$(num "$t"),\"f\":$(num "$f")"; jstr "$e"; s+=",\"e\":$REPLY,\"w\":$(num "$w"),\"wm\":$(num "$wm")}"
        done < "$cache/status"
    fi
    prof prov_svc
    local -A SN=(); local pl=() al
    al="${ASN_LIST//,/ }"
    for a in $al; do asn_setn "$a"; SN[$a]="$REPLY"; [ "$CLOUD_ON" = 1 ] && [ "$REPLY" -gt 0 ] 2>/dev/null && pl+=("$a"); done
    prof prov_sets
    # kiralık liste yüzdesi (bütün listeler + her sağlayıcı kümesinin dökümü, sıralama): yalnız etkin listeler, sağlayıcılar, küme
    # boyutları ya da liste dosyaları değişince yeniden hesaplanır; panel her 60 sn'de bir soruyor
    local pck psig q x
    pck="$(dirname "$SAYAC_FILE")/cloudpct.cache"
    psig=$( { echo "$CLOUD_ACTIVE|${pl[*]}"; for a in "${pl[@]}"; do echo "$a ${SN[$a]}"; done
              stat -c '%n %s %Y' "$CLOUD_DIR"/*.txt 2>/dev/null; } | cksum)
    if [ -r "$pck" ] && [ "$(head -n 1 "$pck")" = "$psig" ]; then
        PCP=(); while read -r q x; do [ -n "$q" ] && PCP[$q]="$x"; done < <(tail -n +2 "$pck")
    else
        prov_cloudpct "${pl[@]}"             # bütün sağlayıcılar tek geçişte
        { echo "$psig"; for q in "${!PCP[@]}"; do echo "$q ${PCP[$q]}"; done; } > "$pck.tmp.$$" 2>/dev/null && mv -f "$pck.tmp.$$" "$pck" || rm -f "$pck.tmp.$$"
    fi
    prof prov_cloudpct
    for a in $al; do
        c="${SN[$a]}"
        local clp="" cls=""
        [ -n "${PCP[$a]}" ] && read -r clp cls <<< "${PCP[$a]}"
        asn_name "$a"; jstr "$REPLY"; sets+="${sets:+,}{\"a\":\"$a\",\"n\":$c,\"d\":$REPLY,\"cl\":$(num "$clp"),\"cls\":\"$cls\"}"     # n -1: ipset yok, bilinmiyor
    done
    prof prov_names
    asn_ris && gt=$(stat -c %Y "$REPLY" 2>/dev/null || echo 0)       # sağlayıcı listelerinin kurulduğu verinin anı
    local catj="" ck
    for ck in $SVC_CATALOG; do svc_urls "$ck"; jstr "$REPLY"; catj+="${catj:+,}\"$ck\":$REPLY"; done   # kaynak → "ad|adres ad|adres"
    jstr "$SVC_EXTRA"; o="{\"svc\":{\"on\":$([ "$SVC_ALLOW" = 1 ] && echo true || echo false),\"sources\":\"$SVC_SOURCES\",\"extra\":$REPLY,\"src\":[$s],\"cat\":{$catj},\"urls\":\"$SVC_URLS\",\"skip\":\"$SVC_SKIP\",\"except\":\"$SVC_EXCEPT\"}"
    # bulut listeleri: kaynak başına sayı / son indirme, CSF zincirindeki küme boyutu
    local cs="" ccat="" cn=-1 cx
    if [ -r "$CLOUD_DIR/status" ]; then
        while IFS='|' read -r n c t e f w wm; do   # w: sınırdan (wm) geniş olduğu için alınmayan aralık (1.16.45)
            [[ "$n" =~ ^[a-z0-9-]+$ ]] || continue
            cs+="${cs:+,}{\"n\":\"$n\",\"c\":$(num "$c"),\"t\":$(num "$t"),\"f\":$(num "$f"),\"e\":\"${e//[^a-z0-9:]/}\",\"w\":$(num "$w"),\"wm\":$(num "$wm")}"
        done < <(cl_st)
    fi
    local cflt=""
    local clnk=""
    for cx in $CLOUD_CATALOG; do cloud_urls "$cx"; ccat+="${ccat:+,}\"$cx\":\"$REPLY\""; cloud_flt "$cx"; [ -n "$REPLY" ] && cflt+="${cflt:+,}\"$cx\":\"$REPLY\""
        cloud_link "$cx"; [ -n "$REPLY" ] && clnk+="${clnk:+,}\"$cx\":\"$REPLY\""; done
    # küme yoksa -2 (liste açıkken CSF'e yüklenmemiş: ban uygulanmıyor); önce 0 veriyordu, panel "0 aralık" deyip uyarmıyordu
    if command -v ipset >/dev/null 2>&1; then
        if ipset list -n ag_cloud >/dev/null 2>&1; then cn=$(ipset list -t ag_cloud 2>/dev/null | awk -F': ' '/^Number of entries/ { print $2 }'); else cn=-2; fi
    fi
    [[ "$cn" =~ ^-?[0-9]+$ ]] || cn=0
    # ag_cloud birleşim kümesi: sağlayıcıların (as<N>) adresleri de içinde. Kiralık listelerin sayısı yalnız kendi listelerinden
    # (uygulanmış liste dosyalarındaki farklı aralık); sağlayıcı yokken kümenin sayısı aynen kalır
    [ "${ASN_ACT_OK:-0}" = 1 ] || asn_active
    if [ "$cn" -gt 0 ] && [ -n "${ASN_ACTIVE:-}" ]; then
        local cfl=() cf
        for cf in $CLOUD_ACTIVE; do [ -s "$CLOUD_DIR/$cf.txt" ] && cfl+=("$CLOUD_DIR/$cf.txt"); done
        cn=0; [ ${#cfl[@]} -gt 0 ] && cn=$(grep -hE '^[0-9.]+(/[0-9]+)?$' "${cfl[@]}" 2>/dev/null | sort -u | grep -c .)
        [[ "$cn" =~ ^[0-9]+$ ]] || cn=0
    fi
    prof prov_cloudlist
    local cpot; cloud_pot; cpot="$REPLY"
    prof prov_cloudpot
    local CL_SSH CL_FTP; ssh_ports; CL_SSH="$REPLY"; ftp_passive; CL_FTP="$REPLY"   # kip penceresinin servis çipleri (SSH portu, FTP pasif aralığı)
    jstr "$CLOUD_EXTRA"; o+=",\"cloud\":{\"extra\":$REPLY,\"pot\":$cpot,\"on\":$([ "$CLOUD_BAN" = 1 ] && echo true || echo false),\"sources\":\"$CLOUD_SOURCES\",\"tcp\":\"$CLOUD_TCP\",\"udp\":\"$CLOUD_UDP\",\"modes\":\"$CLOUD_MODES\",\"ssh\":\"$CL_SSH\",\"ftp_pasv\":\"$CL_FTP\",\"urls\":\"$CLOUD_URLS\",\"src\":[$cs],\"cat\":{$ccat},\"fcat\":{$cflt},\"lcat\":{$clnk},\"n\":$cn}"
    # ülke banı (1.16.34, salt okunur: ülke kodunu CSF'in ayarında kullanıcı yazar, eklenti dokunmaz): CC_DENY (her şey) ve
    # CC_DENY_PORTS (port listesi) içindeki iki harfli kodlar; n = CSF'in yüklediği aralık (cc_xx kümesi; -1 bilinmiyor), z = bölge
    # dosyasındaki aralık (-1 dosya yok: lfd henüz indirmedi)
    local ccj="" cc ck2 cz
    for ck2 in CC_DENY CC_DENY_PORTS; do
        for cc in $(conf_val "$ck2" | LC_ALL=C tr '[:lower:],' '[:upper:] '); do
            [[ "$cc" =~ ^[A-Z]{2}$ ]] || continue
            [[ "$ccj" == *"\"c\":\"$cc\""* ]] && continue      # iki listede birden: CSF her şeyi uygular (CC_DENY önce)
            asn_setn "$cc"; cz=-1; [ -r "$CSF_VAR/zone/${cc,,}.zone" ] && cz=$(grep -cE '^[0-9]' "$CSF_VAR/zone/${cc,,}.zone")
            [[ "$cz" =~ ^-?[0-9]+$ ]] || cz=-1                    # num() eksi işaretini atar: -1 (dosya yok) 0'a dönüyordu
            ccj+="${ccj:+,}{\"c\":\"$cc\",\"m\":\"$([ "$ck2" = CC_DENY ] && echo all || echo ports)\",\"n\":$REPLY,\"z\":$cz}"
        done
    done
    jstr "${ASN_MSG:-}"                     # yukarıdaki döngüler REPLY'yi ezdi: sağlayıcı banı iletisi burada hazırlanır
    o+=",\"asn\":{\"on\":$([ "$ASN_BAN" = 1 ] && echo true || echo false),\"list\":\"$ASN_LIST\",\"state\":\"${ASN_STATE:-}\",\"msg\":$REPLY,\"sets\":[$sets],\"geo_t\":$(num "$gt"),\"ipset\":$([ "$(conf_val LF_IPSET)" = 0 ] && echo false || echo true),\"ris\":$([ "$gt" -gt 0 ] && echo true || echo false)},\"cc\":[$ccj]}"
    REPLY="$o"
}
asn_bans_json() { # RNG ALW CLF CWEB COK → stdout JSON: sağlayıcının aralıklarına düşen csf.deny banları ve şu anki kapsamları
    # COK: portlarının hepsini kiralık liste kapatan servisler (",web,"); yalnız o servisteki ban "listede, zaten kapalı" sayılır,
    # öteki servislerde (SSH, posta …) ve servisi bilinmeyen banlarda ban listenin kapatmadığı portları da kapatır (tur da böyle sayar)
    awk -v rf="$1" -v af="$2" -v cf="$3" -v cweb="$4" -v cok="${5:-}" -v pc="${PERM_SVM:-$PERM_CACHE}" -v bf="${BLK_SVM:-/dev/null}" "$AWK_DEP$AWK_CLS"'
        function v4(x,  p) { split(x, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        function bs(L, H, n, v,  a, z, c, j) { a = 1; z = n; j = 0; while (a <= z) { c = int((a + z) / 2); if (L[c] <= v) { j = c; a = c + 1 } else z = c - 1 }; return j && H[j] >= v ? j : 0 }
        function js(x) { gsub(/\\/, "/", x); gsub(/"/, "", x); gsub(/[[:cntrl:]]/, " ", x); return "\"" x "\"" }
        BEGIN { while ((getline l < rf) > 0) { split(l, x, " "); lo = x[1] + 0; hi = x[2] + 0
                    if (rn && lo <= RH[rn] + 1) { if (hi > RH[rn]) RH[rn] = hi } else { rn++; RL[rn] = lo; RH[rn] = hi } }
                while ((getline l < af) > 0) { split(l, x, " "); an++; AL[an] = x[1] + 0; h = x[2] + 0
                    if (an == 1 || h > AH[an - 1]) { AH[an] = h; AN[an] = x[3] } else { AH[an] = AH[an - 1]; AN[an] = AN[an - 1] } }
                while ((getline l < cf) > 0) { split(l, x, " "); cn++; CL[cn] = x[1] + 0; h = x[2] + 0
                    if (cn == 1 || h > CH[cn - 1]) { CH[cn] = h; CN[cn] = x[3] } else { CH[cn] = CH[cn - 1]; CN[cn] = CN[cn - 1] } }
                while ((getline l < pc) > 0) { split(l, x, " "); PC[x[1]] = x[2] }
                while ((getline l < bf) > 0) { split(l, x, " "); BS[x[1]] = x[2] } }
        /^[[:space:]]*(#|$)/ { next }
        { c = $0; sub(/[ \t]*#.*/, "", c); cm = $0; sub(/^[^#]*#[ \t]*/, "", cm); k = ""
          if (c ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { k = "s"; t0 = c; lo = v4(c); hi = lo }
          else if (c ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) { k = "b"; t0 = c; split(c, q, "/"); lo = v4(q[1]); hi = lo + 2 ^ (32 - q[2]) - 1 }
          else if (c ~ /^tcp\|in\|/ && match(c, /s=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?/)) { k = "p"; t0 = substr(c, RSTART + 2, RLENGTH - 2)
              split(t0, q, "/"); if (q[2] != "" && q[2] + 0 < 8) next; lo = v4(q[1]); hi = (q[2] == "") ? lo : lo + 2 ^ (32 - q[2]) - 1
              if (t0 in SEENP) next; SEENP[t0] = 1 }
          if (k == "" || !rn || !bs(RL, RH, rn, lo)) next
          sv = cls(cm); if (sv == "repeat" && k == "s" && (t0 in PC)) sv = PC[t0]
          if (k == "b" && sv == "other") {          # blok banı: olay kaydındaki IP sebeplerinden
              if (t0 in BS) sv = BS[t0]
              else {                                # olay kaydında yok: yorumda sebep yoksa "sebebi kayıtlı değil" (diğer değil)
                  nq = tolower(deny_cut(cm)); if (nq ~ /^auto-grouped/ || index($0, "#") == 0) nq = ""   # eklentinin blok yorumu sebep taşımaz
                  gsub(/do not delete|[0-9]+ ip/, "", nq)
                  if (nq !~ /[a-z]/) sv = "norec" } }
          cv = "open"; j = an ? bs(AL, AH, an, lo) : 0; if (j && AH[j] >= hi) cv = "allow:" AN[j]
          else if (cn && k == "s") { j = bs(CL, CH, cn, lo); if (j && CH[j] >= hi && index(cok, "," CN[j] ":" sv ",")) cv = "cloud:" CN[j] }
          t = deny_t(cm); r = why_cut(cm, (k == "b") ? "" : t0)
          N++; K[k]++; if (t > LAST) LAST = t; SV[sv]++
          split(cv, w, ":"); CV[w[1]]++; if (w[2] != "") CS[w[1], w[2]]++
          I[N] = "[" js(t0) "," t "," js(k) "," js(cv) "," js(sv) "," js(r) "]"; IT[N] = t }
        function obj(A,  o, i) { o = ""; for (i in A) o = o (o == "" ? "" : ",") js(i) ":" A[i]; return "{" o "}" }
        function sub2(pre,  o, i, x) { o = ""; for (i in CS) { split(i, x, SUBSEP); if (x[1] == pre) o = o (o == "" ? "" : ",") js(x[2]) ":" CS[i] }; return "{" o "}" }
        END { o = ""; for (n = 0; n < 40; n++) { b = 0; bt = -1; for (i in IT) if (IT[i] > bt) { bt = IT[i]; b = i }; if (!b) break; o = o (o == "" ? "" : ",") I[b]; delete IT[b] }
              printf "{\"n\":%d,\"s\":%d,\"b\":%d,\"p\":%d,\"last\":%d,\"open\":%d,\"cloud\":%d,\"allow\":%d,\"csrc\":%s,\"asvc\":%s,\"svc\":%s,\"items\":[%s]}", N, K["s"], K["b"], K["p"], LAST, CV["open"], CV["cloud"], CV["allow"], sub2("cloud"), sub2("allow"), obj(SV), o }' "$DENY_FILE"
}
src_rng() {      # ANAHTAR DOSYA → DOSYA'ya sıralı "lo hi" aralıkları: sağlayıcı (ASnnn; CSF'in ASN verisi) ya da kiralık liste (cl:ad;
    # indirilen liste, seçili olmayan liste probe/ altında — kutudaki ihlal sayısı cloud_pot da aynı dosyayı okur). Çıkış 3 = ASN
    # verisi yok, 4 = liste yok, 2 = anahtar hatalı. Ayrıntı penceresinin IP listesi ve ölçümü aynı aralıkları kullanır.
    local k="$1" f pf
    case "$k" in
        AS[0-9]*)
            # banlı sağlayıcıda UYGULANAN liste (kuralın baktığı adresler; tamamlamayla eklenenler dahil): IP kartı ve kapsama da onu okur
            # (geo_zone). Banlı değilse ASN verisi
            if [ -s "$CLOUD_DIR/as${k#AS}.txt" ]; then
                awk -F'[./]' 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' "$CLOUD_DIR/as${k#AS}.txt" |
                    sort -n -k1,1 > "$2"; return 0
            fi
            # banlı olmayan sağlayıcı: liste ağ verisinden, banın kuracağı listeyle aynı kural; dizin değişene kadar saklanır
            asn_ris || return 3
            f="$REPLY"; pf="$ASN_DIR/probe/as${k#AS}.txt"
            if [ ! -s "$pf" ] || [ "$f" -nt "$pf" ]; then
                mkdir -p "$ASN_DIR/probe" 2>/dev/null && perl "$SELF_DIR/tools/asn-cidr.pl" "$f" "$ASN_DIR/probe" "${k#AS}" >/dev/null 2>&1 || return 3
            fi
            [ -s "$pf" ] || return 3
            awk -F'[./]' 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' "$pf" |
                sort -n -k1,1 > "$2" ;;
        cl:*) local x fs=()                  # bir kutunun birden çok kaynağı: cl:aws+x-aws2--eu
            local IFS='+'; for x in ${k#cl:}; do f="$CLOUD_DIR/$x.txt"; [ -r "$f" ] || f="$CLOUD_DIR/probe/$x.txt"; [ -r "$f" ] && fs+=("$f"); done; unset IFS
            [ "${#fs[@]}" -gt 0 ] || return 4
            awk -F'[./]' 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' "${fs[@]}" |
                sort -n -k1,1 > "$2" ;;
        net:*) cidr_range "${k#net:}" || return 2; printf '%s %s\n' "$R_LO" "$R_HI" > "$2" ;;   # tek IP (/32) ya da aralık (IP / aralık kartı)
        svc:*) local x fs=() sd="$(dirname "$SAYAC_FILE")/services"   # izinli servis kutusu (1.16.31, KARARLAR 7): indirilen listeleri
            local IFS='+'; for x in ${k#svc:}; do f="$sd/$x.txt"; [ -r "$f" ] && fs+=("$f"); done; unset IFS
            [ "${#fs[@]}" -gt 0 ] || return 4
            awk -F'[./]' '$1 ~ /^[0-9]+$/ && NF >= 4 { b = (NF >= 5 ? $5 + 0 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' "${fs[@]}" |
                sort -n -k1,1 > "$2" ;;
        cc:*) f="$CSF_VAR/zone/$(LC_ALL=C tr '[:upper:]' '[:lower:]' <<< "${k#cc:}").zone"   # ülke banı (1.16.34): CSF'in bölge dosyası;
            # lfd onu yalnız CC_DENY / CC_DENY_PORTS'taki kodlar için yazar (öteki ülkenin verisi yok: 3)
            [[ "${k#cc:}" =~ ^[A-Z]{2}$ ]] || return 2
            [ -r "$f" ] || return 3
            awk -F'[./]' '$1 ~ /^[0-9]+$/ && NF >= 4 { b = (NF >= 5 ? $5 + 0 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' "$f" |
                sort -n -k1,1 > "$2" ;;
        bk:*) local nm="${k#bk:}"; f="$CSF_VAR/csf.block.$nm"
            [ -s "$f" ] || { f="$BKL_PROBE_DIR/$nm.txt"; [ -s "$f" ] || { bkl_probe "$nm" zorla >/dev/null 2>&1; [ -s "$f" ] || { [ -r "$BKL_PROBE_DIR/$nm.st" ] && return 5; return 4; }; }; }
            awk -F'[./]' 'NF >= 4 { b = (NF >= 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f\n", lo, lo + 2 ^ (32 - b) - 1 }' "$f" |
                sort -n -k1,1 > "$2" ;;
        *) return 2 ;;
    esac
}
do_src_ips() {   # ANAHTAR (ASnnn | cl:ad) → JSON: o sağlayıcıya / kiralık listeye düşen ihlal eden IP'ler. Kaynaklar kutudaki sayıyla
    # (cloud_pot) aynı: olay kaydındaki IP'ler, csf.deny tekilleri, geçici liste — sayı ile tablo aynı veriden. IP başına en yeni kayıt
    # (zaman, nereden, sebep, servis) ve şu anki durumu: tekil kalıcı ban, geçici ban, ya da onu kapsayan aralık banı (csf.deny /
    # geçici listedeki CIDR). En yeni 500 satır; "n" hepsinin sayısı.
    local k="$1" rng svm rc
    [[ "$k" =~ ^(AS[0-9]{1,10}|(cl|svc):[a-z0-9-]{1,63}([+][a-z0-9-]{1,63}){0,30}|bk:[A-Za-z0-9_]{1,25}|cc:[A-Z]{2})$ ]] || { echo '{"ok":false,"error":"bad_key"}'; return 2; }
    rng=$(mktemp) || return 1
    src_rng "$k" "$rng"; rc=$?
    if [ "$rc" -ne 0 ]; then rm -f "$rng"; case "$rc" in 3) echo '{"ok":false,"error":"no_asn_data"}' ;; 5) echo '{"ok":false,"error":"no_v4"}' ;; *) echo '{"ok":false,"error":"no_list"}' ;; esac; return 1; fi
    svm=$(mktemp) && bl_svc_map "$svm"
    # şu anki durum tek durum kaydıdır (obj_state; IP kartı, Etkisini ölç, aralık kartı aynı): satır yer tutucu yazar, sonda st_fill
    # doldurur. Önce burada ayrı bir hesap vardı (tekil / geçici / aralık / blok listesi / tam izin), kiralık listeyi ve Imunify'ı bilmiyordu
    local now sj aip aj=""; local -a sal=(); printf -v now '%(%s)T' -1
    sj=$({ [ -r "$EVENTS_FILE" ] && grep -F '"ips":[{' "$EVENTS_FILE" 2>/dev/null | awk "$AWK_EVO"'
        { t = 0; ty = ""; if (match($0, /"t":[0-9]+/)) t = substr($0, RSTART + 4, RLENGTH - 4) + 0
          if (match($0, /"type":"[a-z_0-9]+"/)) ty = substr($0, RSTART + 8, RLENGTH - 9)
          EVR = $0; while (ev_obj()) { w = ev_why(EVO); gsub(/\t/, " ", w)
              print "E\t" EVIP "\t" t "\t" ty "\t" w } }'
      awk '/^[[:space:]]*#/ || NF == 0 { next }
        { c = $0; sub(/[ \t]*#.*/, "", c); cm = ""; if (index($0, "#")) { cm = $0; sub(/^[^#]*#[ \t]*/, "", cm) }
          if (c ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print "D\t" c "\t0\t\t" cm
          else if (c ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) print "C\t" c }' "$DENY_FILE" 2>/dev/null
      tb_lines | awk -F'|' '{ k = ($1 ~ /\//) ? "R" : "T"; print k "\t" $1 "\t" $2 "\t" $3 "\t" $6 }'   # dosyadaki satır = ban duruyor
    } | awk -F'\t' -v rf="$rng" -v pc="$svm" "$AWK_DEP$AWK_CLS"'
        function v4(x,  p) { split(x, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        function js(x) { gsub(/\\./, "", x); gsub(/"/, "", x); gsub(/[[:cntrl:]]/, " ", x); return "\"" x "\"" }
        function inr(v,  a, z, c, j) { a = 1; z = rn; j = 0; while (a <= z) { c = int((a + z) / 2); if (L[c] <= v) { j = c; a = c + 1 } else z = c - 1 }; return j && PM[j] >= v }
        BEGIN { while ((getline l < rf) > 0) { split(l, x, " "); rn++; L[rn] = x[1] + 0; h = x[2] + 0; PM[rn] = (rn == 1 || h > PM[rn - 1]) ? h : PM[rn - 1] }
                while ((getline l < pc) > 0) { split(l, x, " "); PC[x[1]] = x[2] } }
        $1 == "C" || $1 == "R" { next }
        { ip = $2; if (!(ip in IN)) IN[ip] = inr(v4(ip)); if (!IN[ip]) next
          t = $3 + 0; if ($1 == "D") { t = deny_t($5); D[ip] = 1 } else if ($1 == "T") TT[ip] = 1
          if (!(ip in BT) || t > BT[ip]) { BT[ip] = t; BW[ip] = ($1 == "E" ? $5 : why_cut($5, ip)); BF[ip] = ($1 == "E" ? $4 : $1 == "D" ? "deny" : "temp") } }
        END { n = 0
            for (ip in BT) { n++
                sv = cls(BW[ip]); if (sv == "repeat" && (ip in PC)) sv = PC[ip]
                K[n] = BT[ip]; R[n] = "[" js(ip) "," js(sv) "," js(BW[ip]) "," BT[ip] "," js(BF[ip]) ",\"\001" ip "\"]" }
            o = ""; m = 0
            for (j = 1; j <= n && m < 500; j++) { b = 0; bt = -1; for (i in K) if (K[i] > bt) { bt = K[i]; b = i }; if (!b) break; o = o (m++ ? "," : "") R[b]; delete K[b] }
            printf "{\"ok\":true,\"n\":%d,\"ips\":[%s]}\n", n, o }' | st_fill)
    rm -f "$rng" "$svm"
    # tablodaki IP'lerin denemeleri cevabın kendisinde (1.16.74; aralık kartının "accts" alanı gibi). Önce panel durum çıktısının
    # haritasını okuyordu: o yalnız ana listelerdeki IP'leri taşır, ayrıntıdaki IP başka listede değilse denemesi görünmüyordu
    while IFS= read -r aip; do [ -n "$aip" ] && sal+=("$aip"); done < <(grep -oE '\["[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+",' <<< "$sj" | cut -d'"' -f2)
    if [ "${#sal[@]}" -gt 0 ]; then ACCT_RO=1; acct_need "${sal[@]}"; for aip in "${sal[@]}"; do [ -n "${ACCTM[$aip]}" ] && aj+="${aj:+,}\"$aip\":${ACCTM[$aip]}"; done; fi
    if [[ "$sj" == *'}' ]]; then printf '%s,"accts":{%s}}\n' "${sj%\}}" "$aj"; else printf '%s\n' "$sj"; fi
}
# ── Site günlüğü arşivi (Etkisini ölç, 1.15.137) ───────────────────────────────────────────────────────────────────────────────
# cPanel'in istatistik işlemi (cpanel.config cycle_hours, varsayılan 24 saat; saati sunucuya ve yüke göre kayar) site günlüğünü
# (domlog) boşaltıp satırları kullanıcının ev dizinindeki aylık arşive ekler: <ev>/logs/<günlük adı>-<Ay>-<Yıl>.gz. Ölçüldü
# (lin, 2026-11-26): her çalışma arşive yeni bir gzip parçası ekler; parçanın başlığındaki zaman damgası o çalışmanın anıdır (parçanın
# son satırı); ay arşivi bir önceki ayın son çalışmasından sonraki satırla başlar. Günlük dosyası pencerenin başından sonra başlıyorsa
# eksik kısım arşivden okunur — yalnız pencereye düşen parçalar (ayın bütün arşivi sunucuda 578 MB, açması 68 sn ölçüldü).
# Doğrulama (sessiz bozulma yok; tutmayan arşiv kullanılmaz ve sebebiyle bildirilir):
#  - dosya yalnız günlüğün sahibinin ev dizininde, günlüğün kendi adıyla aranır ve o kullanıcıya ait olmalı;
#  - parça başı adayı: "1f 8b 08" ve bayrak / sıkıştırma / işletim sistemi baytları dosyanın İLK parçasınınkiyle aynı, zaman damgası ilk
#    parçanınkinden yeni ve dosyanın değişme anından eski (sıkıştırılmış verinin içinde aynı üç bayt rastgele çıkar: ölçülen dosyada 43
#    adayın 17'si sahteydi, bazıları gzip -t'den de geçiyordu; hepsinin bayrağı farklıydı);
#  - seçilen parçadan dosya sonuna kadar açma hatasız biter (gzip CRC) ve açılan HER satır günlük satırıdır ("adres … [gg/Ay/yyyy:").
# Web günlüğü satırının zamanı → epoch, satırın KENDİ saat dilimi ekiyle ("[26/Nov/2026:15:01:58" "+0300]"). Önce satırın duvar saati
# sunucunun yerel saatiyle karşılaştırılıyordu: web sunucusu başka saat diliminde yazıyorsa pencere saatlerce kayardı. Takvim hesabı
# aritmetikle (gawk'ın mktime saat dilimi seçeneği 4.2'den beri; eski sürümlere bağlı kalmasın). Okunamazsa 0
AWK_LGT='
function lg_ep(d, z,  a, y, m, dd, mp, era, yoe, doy, doe, off) {
    if (!match(d, /[0-9][0-9]\/[A-Z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) return 0
    split(substr(d, RSTART, RLENGTH), a, /[\/:]/)
    m = index("JanFebMarAprMayJunJulAugSepOctNovDec", a[2]); if (!m || (m - 1) % 3) return 0; m = (m + 2) / 3
    y = a[3] + 0; dd = a[1] + 0; if (m <= 2) y--
    era = int(y / 400); yoe = y - era * 400; mp = (m + 9) % 12
    doy = int((153 * mp + 2) / 5) + dd - 1; doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
    off = 0; if (match(z, /[-+][0-9][0-9][0-9][0-9]/)) off = (substr(z, RSTART + 1, 2) * 3600 + substr(z, RSTART + 3, 2) * 60) * (substr(z, RSTART, 1) == "-" ? -1 : 1)
    return (era * 146097 + doe - 719468) * 86400 + a[4] * 3600 + a[5] * 60 + a[6] - off }'
# Arşiv okuması tek perl sürecinde (1.15.138): site başına yalnız bir "gzip -dc". 1.15.137'de site başına ~12, aday başına 3 süreç
# açılıyordu; canlıda 825 arşivle ölçüm 180 sn'lik sınırı aştı (WSL'de aynı yük: 244 sn; aday denetimi perl'e alınınca 43 sn).
# Girdi (stdin): günlük dosyaları. Argümanlar: pencere başı (epoch), çıkış dizini, bu ay ve önceki ay ("Nov-2026"), passwd yolu,
# süre sınırı (sn). Çıktı: "F<TAB>dosya" (listeye eklenecek, adı günlüğün adı: site ve port ölçümde dosya adından) ve son satır
# "C<TAB>{kapsam}". Saat: satırın kendi saat dilimi ekiyle (Time::Local, perl ile her kurulumda gelir).
ARCH_PERL='
use strict; use warnings; use Time::Local qw(timegm); use File::Basename qw(basename dirname);
my ($se, $od, $mo, $pm, $pw, $bud) = @ARGV; my $t0 = time;
my %M; @M{qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec)} = (0 .. 11);
my $RE = qr{^\S+ \S+ \S+ \[(\d\d)/([A-Z][a-z][a-z])/(\d{4}):(\d\d):(\d\d):(\d\d) ([-+])(\d\d)(\d\d)\] };
sub lep { my $l = shift; return 0 unless defined $l && $l =~ $RE && exists $M{$2};
    my $e = eval { timegm($6, $5, $4, $1, $M{$2}, $3) }; return 0 unless defined $e; return $e - ($7 eq "-" ? -1 : 1) * ($8 * 3600 + $9 * 60) }
my %home; if (open(my $P, "<", $pw)) { while (<$P>) { my @f = split /:/; $home{$f[0]} = $f[5] if @f > 5 } close $P }
sub hdr { my ($F, $o) = @_; seek($F, $o, 0) or return; my $b; (read($F, $b, 10) // 0) == 10 or return; my @b = unpack("C10", $b);
    return unless $b[0] == 31 && $b[1] == 139 && $b[2] == 8; return ($b[3], $b[8], $b[9], $b[4] + $b[5] * 256 + $b[6] * 65536 + $b[7] * 16777216) }
# ARŞİV KULLANICI ÇIKIŞ → ("ok"|"first"|hata, ilk satır zamanı); pencereye düşen satırlar ÇIKIŞ dosyasına eklenir
sub part { my ($ar, $u, $out) = @_;
    return ("none") unless -f $ar && -r _;
    my $ow = getpwuid((stat _)[4]) // ""; return ("owner") unless $ow eq $u;
    open(my $F, "<", $ar) or return ("none"); binmode $F; my @h0 = hdr($F, 0) or return ("nohdr"); my $fm = (stat $ar)[9];
    my @o; my $pos = 0; my $buf = ""; seek($F, 0, 0);
    while (1) { my $n = read($F, my $c, 8 << 20) // 0; last unless $n; my $s = substr($buf, -2) . $c; my $base = $pos - length(substr($buf, -2));
        my $i = 0; while (($i = index($s, "\x1f\x8b\x08", $i)) >= 0) { push @o, $base + $i; $i++ } $buf = $c; $pos += $n }
    my %u; @o = grep { !$u{$_}++ } @o; my $start = -1;
    for my $o (sort { $b <=> $a } @o) { my @h = hdr($F, $o) or next;
        next unless $h[0] == $h0[0] && $h[1] == $h0[1] && $h[2] == $h0[2] && $h[3] >= $h0[3] && $h[3] <= $fm + 86400;
        if ($h[3] > $se) { $start = $o } else { last } }
    return ("ok", 0) if $start < 0;                                   # son parça da pencereden eski: arşivde pencereye düşen satır yok
    my $tg = "$out.gz.$$"; open(my $T, ">", $tg) or return ("bad"); binmode $T; seek($F, $start, 0);
    while (my $n = read($F, my $c, 8 << 20)) { print $T $c } close $T; close $F;
    open(my $G, "-|", "gzip", "-dc", $tg) or do { unlink $tg; return ("bad") };
    my (@keep, $fe, $bad); while (my $l = <$G>) { my $e = lep($l); if (!$e) { $bad = 1; last } $fe //= $e; push @keep, $l if $e >= $se }
    close $G; my $st = $?; unlink $tg;
    return ("bad") if $bad || $st;                                    # açılamadı (CRC) ya da günlük satırı olmayan satır: arşiv kullanılmaz
    if (@keep) { open(my $W, ">>", $out) or return ("bad"); print $W @keep; close $W }
    return ($start == 0 && ($fe // 0) > $se ? "first" : "ok", $fe // 0) }
my (%seen, %rs, %site, %short); my ($n, $na, $ns, $worst) = (0, 0, 0, 0);
while (my $f = <STDIN>) { chomp $f; next if $f eq ""; my $b = basename($f); next if $seen{$b}++; (my $sn = $b) =~ s/-ssl_log$//; $site{$sn} = 1;
    my $fe = 0; if (open(my $L, "<", $f)) { $fe = lep(scalar <$L>); close $L }
    next if $fe && $fe <= $se;                                        # günlük pencerenin başını zaten kapsıyor
    $fe ||= (stat $f)[9] // time;                                     # boş günlük: boşaltıldığı an
    my $u = basename(dirname($f)); unless (exists $home{$u}) { $u = getgrgid((stat $f)[5] // -1) // "" }
    my $hm = $home{$u}; my $out = "$od/$b"; my $cf = $fe; my $r = "";
    if (time - $t0 >= $bud) { $r = "time" } elsif (!$hm) { $r = "nouser" }
    else { my ($k, $x) = part("$hm/logs/$b-$mo.gz", $u, $out);
        if ($k eq "ok") { $cf = $se }
        elsif ($k eq "first") { $cf = $x; my ($k2, $x2) = part("$hm/logs/$b-$pm.gz", $u, "$out.p");
            if ($k2 eq "ok") { $cf = $se } elsif ($k2 eq "first") { $cf = $x2 } elsif ($k2 eq "none") { $r = "noprev" } else { $r = $k2; unlink "$out.p" }
            # önceki ayın satırları önce, bu ayınkiler sonra (aynı dosya: site adı dosya adından)
            if (-s "$out.p") { if (-s $out && open(my $A, ">>", "$out.p") && open(my $B, "<", $out)) { while (my $l = <$B>) { print {$A} $l } close $A; close $B } rename "$out.p", $out } }
        elsif ($k eq "none") { $r = "noarch" } else { $r = $k; unlink $out } }
    if (-s $out) { print "F\t$out\n"; $na++ }
    $rs{$r}++ if $r ne "";
    if ($cf > $se + 600) { $short{$sn} = 1; $worst = $cf if $cf > $worst } }
$n = scalar keys %site; $ns = scalar keys %short;
my $rj = join(",", map { "\"$_\":$rs{$_}" } sort keys %rs);
print "C\t{\"since\":$se,\"n\":$n,\"a\":$na,\"s\":$ns,\"from\":$worst,\"r\":{$rj}}\n";'
arch_fill() {    # LİSTE SINCE_EPOCH _ DİZİN → pencereden sonra başlayan günlükler arşivden tamamlanır (DİZİN/<günlük adı> listeye eklenir);
    # REPLY = kapsama JSON'u {"since","n","a" arşivden tamamlanan,"s" tamamı ölçülemeyen,"from" onların en geç başlangıcı,"r" sebepler}
    local lf="$1" se="$2" od="$4" pw="/etc/passwd" o mo pm
    [ -n "${SIM_ROOT:-}" ] && [ -r "$SIM_ROOT/etc/passwd" ] && pw="$SIM_ROOT/etc/passwd"
    mkdir -p "$od" || { REPLY='{}'; return 1; }
    mo=$(LC_ALL=C date +%b-%Y); pm=$(LC_ALL=C date -d "$(date +%Y-%m-01) -1 day" +%b-%Y)
    o=$(perl -e "$ARCH_PERL" "$se" "$od" "$mo" "$pm" "$pw" "${ARCH_BUDGET:-60}" 2>/dev/null < "$lf")
    printf '%s\n' "$o" | sed -n 's/^F\t//p' >> "$lf"
    REPLY=$(printf '%s\n' "$o" | sed -n 's/^C\t//p'); [ -n "$REPLY" ] || REPLY='{}'
}
svc_impact() {   # ARALIK_DOSYASI İZİN_DOSYASI BAŞLANGIÇ(epoch) → REPLY = JSON: web dışı servislerde bu aralıklardan gelen trafik (Etkisini ölç,
    # 1.16.59). Kullanıcı: "etkisini ölç yalnız web günlüklerine bakıyor; başarılı posta alışverişi var mı, kimden kime, SSH'ye saldırı var mı".
    # Satır biçimleri lin'de ölçüldü (2026-12-06): exim "<= gönderen H=ad [IP]:port P=esmtps … for alıcı" (gelen posta; P=esmtpa A=…:hesap
    # kimliği doğrulanmış gönderim), "H=(helo) [IP]:port F=<…> rejected RCPT <alıcı>:" (reddedilen gelen posta), "authenticator failed for …
    # [IP]… (set_id=hesap)"; dovecot 2.4 "imap-login: Logged in: user=<hesap>, method=…, rip=IP," ve "… (auth failed, …) … user=<hesap>, …
    # rip=IP,"; pure-ftpd "(?@IP) [INFO] hesap is now logged in" / "[WARNING] Authentication failed for user [hesap]"; cPanel login_log
    # yalnız hatalı girişi yazar ("[tarih] info [webmaild] IP - hesap \"…\" FAILED LOGIN"), başarılı giriş session_log'da ("[tarih] info
    # [cpaneld] IP NEW hesap:oturum address=IP,app=cpaneld,…"). sshd "Accepted yöntem for hesap from IP port …" / "Failed yöntem for (invalid
    # user )hesap from IP port …" (OpenSSH). Günlükler acct_files ile (csf.conf'un günlük yolları + döndürülmüş kopyalar), satırın kendi
    # saatiyle son 24 saat. Servis anahtarları panelin servis adları: mailin (gelen posta), smtp (posta gönderme), mread (posta okuma),
    # ftp, cp (cPanel / WHM / webmail), ssh. Servis başına {n: olay, ok: başarılı, ips, oips: başarılı IP, al: izinli adreslerden olay,
    # top: [[etiket, olay, başarılı]], ex: [[IP, olay, başarılı, durum]]}; durum yer tutucusu st_fill ile dolar
    local rf="$1" af="$2" se0="$3" REVIEW_DAYS=1 f sl
    acct_files SMTPAUTH_LOG POP3D_LOG IMAPD_LOG SSHD_LOG FTPD_LOG CPANEL_LOG || { REPLY='{}'; return 0; }
    for f in $(conf_val CPANEL_LOG); do sl="$(dirname "$f")/session_log"; [ -r "$sl" ] && ACCT_FL+=("$sl"); done
    REPLY=$(for f in "${ACCT_FL[@]}"; do zcat -f "$f" 2>/dev/null; done |
        { LC_ALL=C grep -aF -e ' <= ' -e 'rejected RCPT' -e 'authenticator failed for' -e 'auth failed' -e 'Logged in: ' -e 'sshd' \
            -e 'pure-ftpd' -e ' FAILED LOGIN' -e ' NEW ' || true; } |
        LC_ALL=C awk -v rf="$rf" -v af="$af" -v since="$(date -d "@$se0" +%Y%m%d%H%M%S)" -v cy="$(date +%Y)" -v cm="$(date +%m)" '
        BEGIN { while ((getline l < rf) > 0) { split(l, x, " "); m++; LO[m] = x[1] + 0; HI[m] = x[2] + 0 }
                while ((getline l < af) > 0) { split(l, x, " "); an++; AL[an] = x[1] + 0; h = x[2] + 0
                    if (an == 1 || h > AP[an - 1]) AP[an] = h; else AP[an] = AP[an - 1] }
                split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", MN, " "); for (i = 1; i <= 12; i++) MO[MN[i]] = i
                ns = split("mailin smtp mread ftp cp ssh", SV, " ") }
        function v4(ip,  p) { if (split(ip, p, ".") != 4) return -1; return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        function inr(ip,  v, a, b, c) { v = v4(ip); if (v < 0) return 0; a = 1; b = m
            while (a <= b) { c = int((a + b) / 2); if (v < LO[c]) b = c - 1; else if (v > HI[c]) a = c + 1; else return 1 }
            return 0 }
        function isal(ip,  v, a, b, c, k) { if (!an) return 0; v = v4(ip); a = 1; b = an; k = 0
            while (a <= b) { c = int((a + b) / 2); if (AL[c] <= v) { k = c; a = c + 1 } else b = c - 1 }
            return (k && AP[k] >= v) }
        function tk(  a, mo, y) {      # satırın zamanı YYYYMMDDHHMMSS; tanınmazsa 0 (sayılır)
            if (match($0, /^\[?[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) { a = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", a); return a }
            if ($0 ~ /^[A-Z][a-z][a-z] +[0-9]+ [0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) { mo = MO[substr($0, 1, 3)]; y = cy; if (mo > cm + 0) y--
                a = $3; gsub(/:/, "", a); return sprintf("%04d%02d%02d%s", y, mo, $2, a) }
            return 0 }
        function dom(s) { gsub(/^<|>$/, "", s); if (s == "") return "<>"; sub(/.*@/, "", s); return tolower(s) }
        function add(s, ip, lb, ok) { if (!inr(ip)) return; N[s]++; if (ok) K[s]++; I[s, ip] = 1; if (ok) OI[s, ip] = 1
            T[s, lb]++; if (ok) TK[s, lb]++; X[s, ip]++; if (ok) XK[s, ip]++; if (!(ip in AW)) AW[ip] = isal(ip); if (AW[ip]) A[s]++ }
        function js(s) { gsub(/\\/, "/", s); gsub(/"/, "", s); gsub(/[[:cntrl:]]/, " ", s); return "\"" s "\"" }
        function top(s, P, Q, k,  o, n, i, b, bk, sp) { o = ""
            for (n = 0; n < k; n++) { b = 0; bk = ""; for (i in P) { split(i, sp, SUBSEP); if (sp[1] == s && P[i] > b) { b = P[i]; bk = i } }
                if (bk == "") break; split(bk, sp, SUBSEP)
                o = o (o == "" ? "" : ",") "[" js(sp[2]) "," b "," (Q[bk] + 0) "]"; delete P[bk] }
            return "[" o "]" }
        function topx(s, k,  o, n, i, b, bk, sp) { o = ""
            for (n = 0; n < k; n++) { b = 0; bk = ""; for (i in X) { split(i, sp, SUBSEP); if (sp[1] == s && X[i] > b) { b = X[i]; bk = i } }
                if (bk == "") break; split(bk, sp, SUBSEP)
                o = o (o == "" ? "" : ",") "[" js(sp[2]) "," b "," (XK[bk] + 0) ",\"\001" sp[2] "\"]"; delete X[bk] }
            return "[" o "]" }
        { t = tk(); if (t && t < since) next }
        (p = index($0, " <= ")) > 0 && match($0, / H=[^[]*\[[0-9.]+\]/) {
            h = substr($0, RSTART, RLENGTH); match(h, /\[[0-9.]+\]/); ip = substr(h, RSTART + 1, RLENGTH - 2)
            r = substr($0, p + 4); split(r, W, " "); fr = W[1]
            if (match($0, / A=[^ ]+/)) { u = substr($0, RSTART + 3, RLENGTH - 3); sub(/^[^:]*:/, "", u); add("smtp", ip, u, 1); next }
            to = ""; if (match($0, / for [^ ]+/)) to = substr($0, RSTART + 5, RLENGTH - 5)
            add("mailin", ip, dom(fr) " > " dom(to), 1); next }
        index($0, " rejected RCPT ") && match($0, / H=[^[]*\[[0-9.]+\]/) {
            h = substr($0, RSTART, RLENGTH); match(h, /\[[0-9.]+\]/); ip = substr(h, RSTART + 1, RLENGTH - 2)
            fr = ""; if (match($0, / F=<[^>]*>/)) fr = substr($0, RSTART + 3, RLENGTH - 3)
            to = ""; if (match($0, /rejected RCPT <?[^ :>]*/)) { to = substr($0, RSTART + 14, RLENGTH - 14) }
            add("mailin", ip, dom(fr) " > " dom(to), 0); next }
        (p = index($0, "authenticator failed for ")) > 0 {
            r = substr($0, p); if (!match(r, /\[[0-9.]+\]/)) next; ip = substr(r, RSTART + 1, RLENGTH - 2)
            u = "?"; if (match(r, /\(set_id=[^)]*\)/)) u = substr(r, RSTART + 8, RLENGTH - 9); add("smtp", ip, u, 0); next }
        index($0, "-login: ") && match($0, /rip=[0-9.]+,/) {
            ip = substr($0, RSTART + 4, RLENGTH - 5); u = "?"; if (match($0, /user=<[^>]*>/)) u = substr($0, RSTART + 6, RLENGTH - 7)
            if (index($0, "-login: Logged in: ")) add("mread", ip, u, 1); else if (index($0, "auth failed") && u != "") add("mread", ip, u, 0)
            next }
        / pure-ftpd(\[[0-9]+\])?: \(\?@[0-9.]+\) / {
            match($0, /\(\?@[0-9.]+\)/); ip = substr($0, RSTART + 3, RLENGTH - 4)
            if (match($0, /\[INFO\] [^ ]+ is now logged in/)) { u = substr($0, RSTART + 7, RLENGTH - 24); add("ftp", ip, u, 1) }
            else if (match($0, /Authentication failed for user \[[^]]*\]/)) { u = substr($0, RSTART + 31, RLENGTH - 32); add("ftp", ip, u, 0) }
            next }
        / FAILED LOGIN/ && $0 ~ /^\[[^ ]+ [^ ]+ [^ ]+\] [A-Za-z0-9_]+ \[[A-Za-z0-9_]+\] [0-9.]+ - / {
            sv = $5; gsub(/[][]/, "", sv); sv = sv == "whostmgrd" ? "WHM" : sv == "cpaneld" ? "cPanel" : sv == "webmaild" ? "Webmail" : sv
            add("cp", $6, $8 " · " sv, 0); next }
        / NEW / && $0 ~ /^\[[^ ]+ [^ ]+ [^ ]+\] [A-Za-z0-9_]+ \[(cpaneld|whostmgrd|webmaild)\] [0-9.]+ NEW / {
            sv = $5; gsub(/[][]/, "", sv); sv = sv == "whostmgrd" ? "WHM" : sv == "cpaneld" ? "cPanel" : "Webmail"
            u = $8; sub(/:.*/, "", u); add("cp", $6, u " · " sv, 1); next }
        / sshd(-session)?\[[0-9]+\]: (Accepted|Failed|Invalid user|Illegal user) / {
            # olmayan hesap: bağlantı başına bir "Invalid user" satırı, şifre denemesinde ayrıca "Failed password for invalid user" — ikincisi
            # sayılmaz (aynı deneme iki kez sayılırdı). Yanlış anahtar INFO düzeyinde satır yazmaz (WSL OpenSSH 9.9, 2026-12-07 ölçüldü)
            r = $0; sub(/^.* sshd(-session)?\[[0-9]+\]: /, "", r); ok = (substr(r, 1, 9) == "Accepted ")
            if (r ~ /^(Invalid|Illegal) user /) { sub(/^[^ ]+ user /, "", r) }
            else { sub(/^[^ ]+ [^ ]+ for /, "", r); if (r ~ /^(invalid|illegal) user /) next }
            split(r, W, " "); if (W[2] == "from") add("ssh", W[3], W[1], ok); next }
        END { o = ""
            for (j = 1; j <= ns; j++) { s = SV[j]; if (!N[s]) continue; ni = 0; no = 0
                for (i in I) { split(i, sp, SUBSEP); if (sp[1] == s) ni++ }; for (i in OI) { split(i, sp, SUBSEP); if (sp[1] == s) no++ }
                o = o (o == "" ? "" : ",") "\"" s "\":{\"n\":" N[s] ",\"ok\":" (K[s] + 0) ",\"ips\":" ni ",\"oips\":" no ",\"al\":" (A[s] + 0) \
                    ",\"top\":" top(s, T, TK, 10) ",\"ex\":" topx(s, 8) "}" }
            print "{" o "}" }')
    [ -n "$REPLY" ] || REPLY='{}'
}
do_asn_impact() { # ANAHTAR (ASnnn | cl:ad | bk:ad | net:CIDR) → son 24 saatin web günlüklerinde bu sağlayıcıdan / kiralık listeden / CSF
    # blok listesinden / adresten (tek IP /32 ya da aralık /8–/32: IP ve aralık kartı) gelen istekler
    local a="$1" n="" dir="" d files rng rc
    [ -z "$IMP_STATES" ] || [[ "$IMP_STATES" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(,[0-9]{1,3}(\.[0-9]{1,3}){3}){0,299}$ ]] || { echo '{"ok":false,"error":"bad_states"}'; return 2; }
    if [[ "${a^^}" =~ ^AS([0-9]{1,10})$ ]]; then a="${a^^}"; n="${BASH_REMATCH[1]}"
    elif [[ "$a" =~ ^net:([0-9]{1,3}(\.[0-9]{1,3}){3})/([0-9]{1,2})$ ]]; then
        local nb="${BASH_REMATCH[3]}" na="${BASH_REMATCH[1]}"   # cidr_range kendi eşleşmesiyle BASH_REMATCH'i ezer
        (( nb >= 8 && nb <= 32 )) && cidr_range "${a#net:}" && ip2int "$na" && [ "$R_LO" = "$REPLY" ] ||
            { echo '{"ok":false,"error":"bad_asn"}'; return 2; }   # ağ adresiyle (198.51.100.0/24; 198.51.100.7/24 değil)
    elif ! [[ "$a" =~ ^((cl|svc):[a-z0-9-]{1,63}([+][a-z0-9-]{1,63}){0,30}|bk:[A-Za-z0-9_]{1,25}|cc:[A-Z]{2})$ ]]; then echo '{"ok":false,"error":"bad_asn"}'; return 2; fi   # svc: izinli servis kutusu (1.16.32)
    for d in ${DOMLOGS:-} /var/log/apache2/domlogs /usr/local/apache/domlogs /etc/apache2/logs/domlogs; do [ -d "$d" ] && { dir="$d"; break; }; done
    rng=$(mktemp) || return 1
    src_rng "$a" "$rng"; rc=$?
    if [ "$rc" -ne 0 ]; then rm -f "$rng"; case "$rc" in 3) echo '{"ok":false,"error":"no_asn_data"}' ;; 5) echo '{"ok":false,"error":"no_v4"}' ;; *) echo '{"ok":false,"error":"no_list"}' ;; esac; return 1; fi
    [ -n "$dir" ] || { rm -f "$rng"; echo '{"ok":false,"error":"no_logs"}'; return 1; }
    local lst since alw; lst=$(mktemp) || { rm -f "$rng"; return 1; }
    # izinli adresler: CSF bunlara bandan önce izin verir; ölçümde ayrıca işaretlenir. İzinli servisler (services.allow, servis adıyla)
    # ve kendi tam izinleriniz (csf.allow ve Include'ları, GLOBAL_ALLOW, geçici izin; "csfallow"). Önce yalnız servisler sayılıyordu:
    # ofis ya da müşteri izni "banın keseceği" isteklerde görünüyordu
    alw=$(mktemp) || { rm -f "$rng" "$lst"; return 1; }
    local wi wlo whi wix wff
    { [ -r "$SVC_OUT" ] && awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ { nm = $0; sub(/.*service /, "", nm); sub(/[[:space:]].*/, "", nm)
            split($1, s, "/"); split(s[1], p, "."); b = (s[2] == "" ? 32 : s[2] + 0); lo = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]
            printf "%.0f %.0f %s\n", lo, lo + 2 ^ (32 - b) - 1, nm }' "$SVC_OUT"
      load_whitelist >/dev/null 2>&1
      # sunucunun kendisi: kendi IP'leri (izin kaydı ff 2) ve 127.0.0.0/8 — CSF bu trafiği LOCALINPUT'a hiç sokmaz (INPUT "! -i lo";
      # kendi IP'sine bağlantı da lo'dan girer: WSL CSF 16.33'te ölçüldü 2026-11-24), hiçbir ban kesmez. Önce "şu an açık, ban keser"
      # sayılıyordu (BOGON'da 127.0.0.1 — LiteSpeed istemci başlığındaki IP'yi yazıyordu; kendi sağlayıcında WordPress'in kendi istekleri)
      printf '2130706432 2147483647 self\n'
      while read -r wi wlo whi wix wff; do
          if [ "$wff" = 2 ]; then printf '%s %s self\n' "$wlo" "$whi"; continue; fi
          [ "$wff" = 1 ] || continue; [[ "${WL_TXT[wix]}" == *services.allow* ]] && continue; printf '%s %s csfallow\n' "$wlo" "$whi"; done < <(wl_ff_lines)
    } | sort -n -k1,1 > "$alw"
    # etkin kiralık sunucu listeleri: web portlarını (80 ve 443) kapatıyorsa bu adreslerden gelen istekler CSF'te zaten düşer
    # (liste başına: kuralı 80 ve 443'ü kapatan listeler). Banların kapsaması için bütün etkin listeler ayrı dosyada (clfa)
    local clf clfa cweb=0 cwl="" x; clf=$(mktemp) && clfa=$(mktemp) || { rm -f "$rng" "$lst" "$alw" "$clf"; return 1; }
    if [ "$CLOUD_ON" = 1 ]; then
        local cwf=" " cf8 cf4
        # ölçülen liste sızıntı denetimine giriyorsa (bütün alt listeler açık ve 80 ile 443'ü kapatıyor) kendi adresleri bu kovada
        # sayılmaz; yalnız bir web portunu kapatan listede port port "zaten kapalı" ayrımı kalır
        local own="" ox osub
        if [[ "$a" == cl:* ]]; then
            own="+${a#cl:}+"; osub="${a#cl:}"; osub="${osub//+/ }"
            for ox in $osub; do [[ " $CLOUD_ACTIVE " == *" $ox "* ]] && cl_port_closed "$ox" tcp 80 && cl_port_closed "$ox" tcp 443 || { own=""; break; }; done
        fi
        for x in $CLOUD_ACTIVE; do
            [ -n "$own" ] && [[ "$own" == *"+$x+"* ]] && continue
            cf8=""; cf4=""; cl_port_closed "$x" tcp 80 && cf8=8; cl_port_closed "$x" tcp 443 && cf4=4
            [ -n "$cf8$cf4" ] && { cwl+="${cwl:+ }$x"; cwf+="$x:$cf8$cf4 "; }
        done
        [ -n "$cwl" ] && cweb=1
        for x in $CLOUD_ACTIVE; do
            [ -r "$CLOUD_DIR/$x.txt" ] && awk -F'[./]' -v s="$x" 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%.0f %.0f %s\n", lo, lo + 2 ^ (32 - b) - 1, s }' "$CLOUD_DIR/$x.txt"
        done | sort -n -k1,1 > "$clfa"
        awk -v w="$cwf" '{ i = index(w, " " $3 ":"); if (!i) next; f = substr(w, i + length($3) + 2); sub(/ .*/, "", f); print $1, $2, $3, f }' "$clfa" > "$clf"
    fi
    asn_banned; local ban="" bsince=0 bkey=""; [ -n "$n" ] && ban="${ASB[$n]:-}"   # kiralık listede sağlayıcı banı yok
    # banlıysa banın konduğu an: sağlayıcı olaylarında bu ASN'nin kesintisiz yer aldığı son dizinin ilk olayı;
    # ondan sonraki istekler ayrıca sayılır (ban işliyorsa web günlüğünde açık adreslerden istek kalmaz)
    # yalnız ban web portlarını kapatıyorsa (sağlayıcının kendi kuralı 80 ve 443'ü kapatıyorsa) ölçülür. "Hariç" kuralı da kısmi sayılır
    local bweb=0
    [ -n "$ban" ] && cl_port_closed "as$n" tcp 80 && cl_port_closed "as$n" tcp 443 && bweb=1
    [ "$ban" = exc ] && ban=ports
    if [ "$bweb" = 1 ] && [ -r "$EVENTS_FILE" ]; then
        bsince=$(grep -F '"type":"provider"' "$EVENTS_FILE" 2>/dev/null | grep -vF '"op":"' | awk -v a="AS$n" '
            { t = $0; sub(/.*"t":/, "", t); t += 0; s = ""
              if (match($0, /"asn":"[^"]*"/)) s = substr($0, RSTART + 7, RLENGTH - 8)
              if (match($0, /"all":"[^"]*"/)) s = s "," substr($0, RSTART + 7, RLENGTH - 8)
              if (index("," s ",", "," a ",")) { if (!on) b = t; on = 1 } else on = 0 }
            END { print (on ? b : 0) }')
        [[ "$bsince" =~ ^[0-9]+$ ]] || bsince=0
        [ "$bsince" -gt 0 ] && bkey=$(date -d "@$bsince" +%Y%m%d%H%M%S 2>/dev/null)
    fi
    # ülke banı (1.16.34): CSF'te banlıysa sağlayıcı banıyla aynı ölçüm — her şey ya da port listesi; port listesi 80 ve 443'ü kapatıyorsa
    # sızıntı denetimi. Ülke kodunu eklenti yazmaz (CSF'in kendi ayarı): başlangıç kapsama defterinden (eklentinin banı ilk gördüğü an)
    if [[ "$a" == cc:* ]]; then
        cov_conf
        if cov_gkey "${a#cc:}"; then
            local ckey="$REPLY"; ban=ports; [ "$CG_ALL" = 1 ] && ban=all
            { [ "$ban" = all ] || { port_in 80 "$COV_TCP" && port_in 443 "$COV_TCP"; }; } && bweb=1
            if [ "$bweb" = 1 ]; then cov_load; bsince="${COV_T[$ckey]:-0}"; [[ "$bsince" =~ ^[0-9]+$ ]] || bsince=0
                [ "$bsince" -gt 0 ] && bkey=$(date -d "@$bsince" +%Y%m%d%H%M%S 2>/dev/null); fi
        fi
    fi
    # liste açıksa ve web portlarını (80 ve 443) kapatıyorsa sızıntı denetimi sağlayıcı banıyla aynı hesap: listeden "açık" görünen istek
    # liste açıldıktan sonra gelmişse liste onu kesmemiştir (izinli, CDN arkasında değil). Başlangıç kapsama defterinden (eklentinin
    # listeyi ilk açık gördüğü an; cov_keys). CSF blok listesi her portu kapatır; kiralık listede bütün alt listeler açık ve kuralı 80 / 443'ü
    # kapatıyorsa. Önce açık listede de "şu an açık, ban keser" yazıyordu (kullanıcı: "açıkken paket gelmiyor")
    if [ -z "$n" ]; then
        local lks=() lx lt lmax=0 lok=1
        case "$a" in
            bk:*) bkl_load; [[ " $BKL_NAMES " == *" ${a#bk:} "* ]] && lks+=("bk:${a#bk:}|all||") || lok=0 ;;
            cl:*) [ "$CLOUD_ON" = 1 ] || lok=0
                  local lsub="${a#cl:}"; lsub="${lsub//+/ }"
                  for lx in $lsub; do
                      [[ " $CLOUD_ACTIVE " == *" $lx "* ]] && cl_port_closed "$lx" tcp 80 && cl_port_closed "$lx" tcp 443 || { lok=0; break; }
                      cl_pol "$lx"; lks+=("cl:$lx|$CP_K|$CP_T|$CP_U")
                  done ;;
            svc:*) lok=0 ;;   # izinli servis: ban değil izin — sızıntı denetimi yok, istekler izinli kovada sayılır
        esac
        # adresin kendi tam banı (csf.deny satırı ya da geçici listede portsuz satır): ban işliyor mu, aynı hesap. Başlangıç: aralıkta kapsama
        # defteri (ban:/temp:), tek IP'de ban geçmişinin süren kaydı. Kısmi ban ya da onu kapsayan daha geniş ban burada sayılmaz (satır
        # durumlarında görünür)
        if [[ "$a" == net:* ]]; then
            local nc="${a#net:}" nip="" nt=0 ni; [[ "$nc" == */32 ]] && nip="${nc%/32}"
            tb_load
            if deny_has "${nip:-$nc}"; then nt=p
            else for ni in "${!TB_A[@]}"; do [ "${TB_A[ni]}" = "${nip:-$nc}" ] && [ -z "${TB_P[ni]}" ] && [ "${TB_E[ni]}" -gt "$(date +%s)" ] && { nt=t; break; }; done; fi
            if [ "$nt" != 0 ]; then
                ban="own"; bweb=1; bsince=0
                if [ -z "$nip" ]; then cov_load; lt="${COV_T[$([ "$nt" = p ] && echo ban || echo temp):$nc]:-0}"; bsince=$lt
                else bl_load; bsince=$(printf '%s\n' "$BLV" | awk -F'|' -v ip="$nip" -v k="$nt" -v now="$(date +%s)" '$1 == ip && $2 == k && ($4 + 0 == 0 || $4 + 0 > now) && $3 + 0 > b { b = $3 + 0 } END { print b + 0 }'); fi
                [[ "$bsince" =~ ^[0-9]+$ ]] || bsince=0
                bkey=""; [ "$bsince" -gt 0 ] && bkey=$(date -d "@$bsince" +%Y%m%d%H%M%S 2>/dev/null)
            fi
        fi
        if [ "$lok" = 1 ] && [ "${#lks[@]}" -gt 0 ]; then
            ban="list"; bweb=1; cov_load
            for lx in "${lks[@]}"; do lt="${COV_T[$lx]:-0}"; [ "$lt" = 0 ] && { lmax=0; break; }; [ "$lt" -gt "$lmax" ] && lmax=$lt; done
            bsince=$lmax; bkey=""; [ "$bsince" -gt 0 ] && bkey=$(date -d "@$bsince" +%Y%m%d%H%M%S 2>/dev/null)
        fi
    fi
    # liste başına kapalı servisler (",ad:servis,"): tekil ban ancak servisini o listenin kuralı kapatıyorsa "listede, zaten kapalı"
    local cok="," cs; for x in $CLOUD_ACTIVE; do for cs in web ssh ftp cp smtp mread dns; do cl_svc_closed "$x" "$cs" && cok+="$x:$cs,"; done; done
    local bjf svm; svm=$(mktemp) && bl_svc_map "$svm"
    local bsm; bsm=$(mktemp) && blk_svc_map "$bsm"
    if [ -n "$IMP_STATES" ]; then bjf=$(mktemp)                       # yalnız durumlar: banlar dökümü gerekmez
    else bjf=$(mktemp) && PERM_SVM="$svm" BLK_SVM="$bsm" asn_bans_json "$rng" "$alw" "$clfa" "$cweb" "$cok" > "$bjf" 2>/dev/null; fi; rm -f "$svm" "$bsm"
    if [ -n "$IMP_STATES" ]; then : > "$lst"
    # aynı günlük dosyası iki yoldan görünür (cPanel: domlogs/SİTE ve domlogs/KULLANICI/SİTE aynı dosyaya sabit bağlantı; sunucuda ölçüldü
    # 2026-12-16): aygıt:inode ile tekilleştirilir. Önce her istek iki kez sayılıyordu
    else find -L "$dir" -type f -mmin -1440 ! -name '*bytes_log*' ! -name '*.offset*' ! -name '*.gz' -printf '%D:%i\t%p\n' 2>/dev/null | LC_ALL=C sort -t "$(printf '\t')" -k1,1 -u | cut -f2- > "$lst"; fi
    local se0 arcd="" covj=""; se0=$(( $(date +%s) - 86400 ))
    since=$(date -d "@$se0" +%Y%m%d%H%M%S)
    # günlüğü pencereden sonra başlayan siteler arşivden tamamlanır; gerçekte ölçülen kapsam cevapta (cov): ekran "son 24 saat" demez
    pa "imp · hazırlık (aralıklar, izinler, site listesi)"
    if [ -z "$IMP_STATES" ] && arcd=$(tmp_dir); then arch_fill "$lst" "$se0" "$since" "$arcd"; covj="$REPLY"; fi
    pa "imp · arşivli web günlükleri"
    # web dışı servisler (1.16.59): aynı aralıklar, aynı izin dosyası, aynı pencere
    local svj=""; if [ -z "$IMP_STATES" ]; then svc_impact "$rng" "$alw" "$se0"; svj="$REPLY"; pa "imp · web dışı servisler"; fi
    # dosyalar tek awk'a verilir (xargs çok dosyada gruplara bölüp yalnız son grubun sonucunu bırakıyordu)
    awk -v sts="$IMP_STATES" -v rf="$rng" -v lf="$lst" -v since="$since" -v af="$alw" -v cf="$clf" -v cdf="$CDN_FILE" -v cweb="$cweb" -v cact="$cwl" -v ban="$ban" -v bkey="$bkey" -v bkey2="$([ -n "$bkey" ] && date -d "@$(( bsince + 120 ))" +%Y%m%d%H%M%S)" -v bsince="$bsince" -v bweb="$bweb" -v now="$(date +%s)" -v se0="$se0" "$AWK_LGT"'
        BEGIN { while ((getline l < rf) > 0) { split(l, x, " "); m++; LO[m] = x[1] + 0; HI[m] = x[2] + 0 }
                while ((getline l < cf) > 0) { split(l, x, " "); cn++; CL[cn] = x[1] + 0; h = x[2] + 0   # 4. alan: kapattığı web portları (8 = 80, 4 = 443)
                    if (cn == 1 || h > CP[cn - 1]) { CP[cn] = h; CN[cn] = x[3]; CF[cn] = x[4] } else { CP[cn] = CP[cn - 1]; CN[cn] = CN[cn - 1]; CF[cn] = CF[cn - 1] } }
                while ((getline l < af) > 0) { split(l, x, " "); an++; AL[an] = x[1] + 0; h = x[2] + 0
                    if (an == 1 || h > AP[an - 1]) { AP[an] = h; AN[an] = x[3] } else { AP[an] = AP[an - 1]; AN[an] = AN[an - 1] } }
                # CDN arkasındaki site: yalnız yanıt başlığından CDN olduğu anlaşılan ("other" = DNS başka sunucuya gidiyor, CDN değil:
                # buraya gelen istek doğrudan gelir, ban keser — ölçüldü 2026-11-26, 14 sitenin 11 tanesi böyleydi, hepsi "ban kesemez" sayılıyordu)
                while ((getline l < cdf) > 0) { split(l, x, "|"); if (x[1] != "#t" && x[1] != "" && x[4] != "" && x[4] != "other") CDN[x[1]] = x[4] }
                while ((getline l < lf) > 0) if (l != "") ARGV[ARGC++] = l
                split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", MN, " "); for (i = 1; i <= 12; i++) MI[MN[i]] = sprintf("%02d", i) }
        function inr(ip,  p, v, a, b, c) {
            if (split(ip, p, ".") != 4) return 0
            v = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; a = 1; b = m
            while (a <= b) { c = int((a + b) / 2); if (v < LO[c]) b = c - 1; else if (v > HI[c]) a = c + 1; else return 1 }
            return 0 }
        function alw(ip,  p, v, a, b, c, k) {   # izinli servis adı ya da ""
            if (!an || split(ip, p, ".") != 4) return ""
            v = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; a = 1; b = an; k = 0
            while (a <= b) { c = int((a + b) / 2); if (AL[c] <= v) { k = c; a = c + 1 } else b = c - 1 }
            return (k && AP[k] >= v) ? AN[k] : "" }
        function cld(ip,  p, v, a, b, c, k) {   # adresi kapsayan etkin kiralık liste ya da ""
            if (!cn || split(ip, p, ".") != 4) return ""
            v = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]; a = 1; b = cn; k = 0
            while (a <= b) { c = int((a + b) / 2); if (CL[c] <= v) { k = c; a = c + 1 } else b = c - 1 }
            return (k && CP[k] >= v) ? CN[k] "|" CF[k] : "" }
        function v4(a,  q) { split(a, q, "."); return ((q[1] * 256 + q[2]) * 256 + q[3]) * 256 + q[4] }
        # şu anki durum: günlük taraması yalnız yer tutucu yazar ("\001IP"); tarama bitince listedeki bütün adresler tek durum işlevinden
        # (obj_state) tek seferde doldurulur (st_fill). Önce burada ayrı bir hesap vardı (ipst): izni ve kiralık liste kipini bilmiyordu
        function stp(ip) { return "\"\001" ip "\"" }
        function topip(A, k, X, N,  o, i, best, bk, n) { o = ""   # [IP, istek, başarılı, örnek, şu anki durum]
            for (n = 0; n < k; n++) { best = 0; bk = ""; for (i in A) if (A[i] > best) { best = A[i]; bk = i }
                if (bk == "") break; o = o (o == "" ? "" : ",") "[" js(bk) "," best "," (X[bk] + 0) "," js(N[bk]) "," stp(bk) "]"; delete A[bk] }
            return "[" o "]" }
        function js(s) { gsub(/\\/, "/", s); gsub(/"/, "", s); gsub(/[[:cntrl:]]/, " ", s); return "\"" s "\"" }   # JSON için: ters bölü ve tırnak sadeleşir
        { ip = $1; if (!(ip in SEEN)) SEEN[ip] = inr(ip); if (!SEEN[ip]) next
          ep = lg_ep($4, $5); if (ep && ep < se0) next; k = ep ? strftime("%Y%m%d%H%M%S", ep) : 0   # satırın saat dilimiyle
          tot++; IPS[ip] = 1
          site = FILENAME; sub(/.*\//, "", site); sub(/-ssl_log$/, "", site)
          if (!(ip in AW)) AW[ip] = alw(ip); w = AW[ip]; if (w != "" && !(site in CDN)) { atot++; AIP[ip] = 1 }   # CDN sitesindeki istek kendi kovasında
          q = index($0, "\""); r = substr($0, q + 1); e = index(r, "\""); req = substr(r, 1, e - 1); rest = substr(r, e + 2)
          split(rest, f, " "); code = f[1]; C[code]++
          site = FILENAME; sub(/.*\//, "", site); sub(/-ssl_log$/, "", site)          # site: bu satırın dosyası (önceki satırınki değil)
          split(req, rq3, " "); rqs = substr(rq3[1], 1, 6) " " substr(rq3[2], 1, 70)
          # dört grup: CDN arkasındaki site (güvenlik duvarı ziyaretçiyi görmez, ban etkilemez) / izinli servis (CSF bandan önce
          # geçirir) / etkin kiralık listede (CSF zaten keser) / açık (ban bunları keser)
          cl = ""; if (w == "") { if (!(ip in CW)) CW[ip] = cld(ip)          # listenin kuralı bu isteğin portunu kapatıyorsa (-ssl_log 443, öteki 80)
              if (CW[ip] != "") { split(CW[ip], cz, "|"); if (index(cz[2], FILENAME ~ /-ssl_log$/ ? "4" : "8")) cl = cz[1] } }
          prt = (FILENAME ~ /-ssl_log$/) ? 443 : 80                         # isteğin portu (cPanel: -ssl_log 443, öteki 80)
          if (site in CDN) { dtot++; DIP[ip] = 1; DC[code]++; DS[site]++; if (code ~ /^2/) dok++ }
          else if (w != "") { AC[code]++; AS[w]++
              if (code !~ /^[23]/) { ak = code " · " site " · " rqs; AQ[ak]++; AWN[ak] = w; if (!(ak in AI)) AI[ak] = ip } }   # izinli servisin reddedilen istek örnekleri
          else if (cl != "") { ctot++; CPT[prt]++; CIP[ip] = 1; CC[code]++; CS[cl]++; if (k > clast) clast = k; if (code ~ /^2/) { cok++; COK[ip]++ }
              CR[ip]++; if (!(ip in CSM)) CSM[ip] = cl " · " site " · " rqs
              ck = code " · " site " · " rqs; CQ[ck]++; if (!(ck in CI)) CI[ck] = ip }
          else { otot++; OPT[prt]++; OIPS[ip] = 1; OC[code]++; OR[ip]++; if (k > olast) olast = k; if (code ~ /^2/) { ook++; OOK[ip]++ }
              if (bkey != "" && k >= bkey) { btot++; BIP[ip] = 1; if (code ~ /^2/) bok++; if (k > blast) blast = k   # ban konduktan sonra
                  if (k >= bkey2) blate++                                          # kaydedildikten 2 dakika sonra ve sonrası
                  # en yeni 8 istek, yeniden eskiye (AK zaman, AE satır; dosyalar karışık sırayla okunur). Yalnız ilk 2 dakikadan
                  # sonrakiler: "ban işliyor" sonucunun altında kayıt anındaki 200 kodlu istekler ban işlemiyormuş gibi okunuyordu
                  if (k >= bkey2 && (nae < 8 || k > AK[nae])) { if (nae < 8) nae++; j = nae; while (j > 1 && AK[j - 1] < k) { AK[j] = AK[j - 1]; AE[j] = AE[j - 1]; j-- }
                      AK[j] = k; AE[j] = "[" js(k) "," js(ip) "," js(site) "," js(rqs) "," js(code) "]" } }
              if (!(ip in OSM)) OSM[ip] = site " · " rqs
              if (code !~ /^[23]/) { fk = code " · " site " · " rqs; FQ[fk]++; if (!(fk in FI)) FI[fk] = ip } }   # başarısız istek örnekleri (açık adresler)
          u = rest; sub(/^[^"]*"[^"]*" "/, "", u); sub(/"[^"]*$/, "", u)
          # tarama belirtileri (açık adresler; banın keseceği istekler): tarayıcı kimliği ve kaç IP paylaşıyor, kendini tarayıcı diye
          # bildirenler (ad), IP başına site sayısı, dosya istemeyen IP, form / API uçları
          if (w == "" && cl == "" && !(site in CDN)) {
              if (!(ip in OUA)) OUA[ip] = u
              if (!((u, ip) in XUI)) { XUI[u, ip] = 1; XUN[u]++ }; XUR[u]++
              bn = botname(u); if (bn != "") { if (!((bn, ip) in XBI)) { XBI[bn, ip] = 1; XBN[bn]++ }; XBR[bn]++; XB[ip] = 1 }
              if (!((ip, site) in XS)) { XS[ip, site] = 1; XNS[ip]++ }
              if (rq3[2] ~ /\.(css|js|png|jpe?g|gif|svg|webp|avif|woff2?|ttf|eot|ico|mp4|map)(\?|$)/) XA[ip]++
              if (rq3[2] ~ /wp-json|xmlrpc|wp-login|contact-forms|oembed|\/feed\/?($|\?)/) { ap = rq3[2]; sub(/\?.*/, "", ap); XP[ap]++ } }
          if (code ~ /^2/) { ok++; S[site]++
              if (req ~ /^POST /) { split(req, rq, " "); pk = site " · " substr(rq[2], 1, 60) " · " u; P[pk]++; if (!(pk in PI)) PI[pk] = ip; if (w != "") { PA[pk]++; PN[pk] = w } }
              if (u !~ /^Mozilla/) { B[u]++; if (w != "") { BA[u]++; BN[u] = w } } } }
        function topp(A, k, X, N, I,  o, i, best, bk, n) { o = ""    # top gibi + 6. alan: örnek adresin şu anki durumu (ipst)
            for (n = 0; n < k; n++) { best = 0; bk = ""; for (i in A) if (A[i] > best) { best = A[i]; bk = i }
                if (bk == "") break; o = o (o == "" ? "" : ",") "[" js(bk) "," best "," (X[bk] + 0) "," js(N[bk]) "," js(I[bk]) "," stp(I[bk]) "]"; delete A[bk] }
            return "[" o "]" }
        function top(A, k, X, N, I,  o, i, best, bk, n) { o = ""     # [anahtar, sayı, izinli sayı, izinli servis, örnek IP]
            for (n = 0; n < k; n++) { best = 0; bk = ""; for (i in A) if (A[i] > best) { best = A[i]; bk = i }
                if (bk == "") break; o = o (o == "" ? "" : ",") "[" js(bk) "," best "," (X[bk] + 0) "," js(N[bk]) "," js(I[bk]) "]"; delete A[bk] }
            return "[" o "]" }
        function obj(A,  o, i) { o = ""; for (i in A) o = o (o == "" ? "" : ",") js(i) ":" A[i]; return "{" o "}" }
        function botname(u,  b) {      # kendini tarayıcı diye bildiren kimlik: "…Bot/1.0", "crawler", "spider" ya da araç (curl, python …)
            if (match(u, /[A-Za-z0-9_.-]*([Bb][Oo][Tt]|[Cc]rawler|[Ss]pider|[Ss]craper|[Ss]lurp)[A-Za-z0-9_.-]*/)) return substr(u, RSTART, RLENGTH)
            if (match(u, /^(curl|[Ww]get|[Pp]ython|Go-http-client|Java|okhttp|axios|node-fetch|Scrapy|libwww|HeadlessChrome)[^ ;)]*/)) return substr(u, RSTART, RLENGTH)
            if (match(u, /HeadlessChrome/)) return "HeadlessChrome"
            return "" }
        function crawl(  o, b, n, i, k, mi, mr, pi, pr, fi, fr, fo, x, kk, pp, XMU) {   # tarama belirtileri JSON (açık adresler)
            o = ""; for (n = 0; n < 6; n++) { b = 0; k = ""; for (i in XBR) if (XBR[i] > b) { b = XBR[i]; k = i }; if (k == "") break
                o = o (o == "" ? "" : ",") "[" js(k) "," XBN[k] "," XBR[k] "]"; delete XBR[k] }
            x = "\"bots\":[" o "]"
            # aynı kimliği 10+ IP paylaşıyor ve tarama gibi davranıyor: IP başına ortalama en az 5 istek ya da bu adreslerin yarısı 3+ siteyi
            # geziyor. Yalnız IP sayısı yetmiyordu: VPN altyapısında (M247) sıradan bir iPhone kimliği 15 adreste, adres başına 2 istekle
            # "tarama" sayılıyordu; gerçek ziyaretçiler birkaç sayfa açıp gider
            for (kk in XUI) { split(kk, pp, SUBSEP); if (XNS[pp[2]] >= 3) XMU[pp[1]]++ }
            o = ""; for (n = 0; n < 6; n++) { b = 9; k = ""; for (i in XUN) if (XUN[i] > b && botname(i) == "" && (XUR[i] >= 5 * XUN[i] || XMU[i] * 2 >= XUN[i])) { b = XUN[i]; k = i }; if (k == "") break
                o = o (o == "" ? "" : ",") "[" js(substr(k, 1, 120)) "," XUN[k] "," XUR[k] "]"; PK[k] = 1; delete XUN[k] }
            x = x ",\"pool\":[" o "]"
            for (i in OUA) { if (XNS[i] >= 3) { mi++; mr += OR[i] }; if (!XA[i]) { pi++; pr += OR[i] }
                if ((i in XB) || (OUA[i] in PK) || XNS[i] >= 3) { fi++; fr += OR[i]; fo += OOK[i] } }
            o = ""; for (n = 0; n < 6; n++) { b = 0; k = ""; for (i in XP) if (XP[i] > b) { b = XP[i]; k = i }; if (k == "") break
                o = o (o == "" ? "" : ",") "[" js(substr(k, 1, 80)) "," XP[k] "]"; delete XP[k] }
            return "{" x ",\"multi\":[" mi + 0 "," mr + 0 "],\"pageonly\":[" pi + 0 "," pr + 0 "],\"api\":[" o "],\"flag\":[" fi + 0 "," fr + 0 "," fo + 0 "]}" }
        END { if (sts != "") { ns = split(sts, Q, ","); so = ""; for (i = 1; i <= ns; i++) so = so (so == "" ? "" : ",") js(Q[i]) ":" stp(Q[i])
                  printf "{\"ok\":true,\"st\":{%s}}\n", so; exit }
              nip = 0; for (i in IPS) nip++; naip = 0; for (i in AIP) naip++; ncip = 0; for (i in CIP) ncip++; noip = 0; for (i in OIPS) noip++
              printf "{\"ok\":true,\"total\":%d,\"ips\":%d,\"ok2xx\":%d,\"areq\":%d,\"aips\":%d,\"codes\":%s,\"ocodes\":%s,\"acodes\":%s,\"asvc\":%s,\"posts\":%s,\"bots\":%s,\"sites\":%s,\"fails\":%s,\"afails\":%s,",
                  tot, nip, ok, atot, naip, obj(C), obj(OC), obj(AC), obj(AS), topp(P, 15, PA, PN, PI), top(B, 15, BA, BN), top(S, 10), top(FQ, 12, FX, FN, FI), top(AQ, 8, AX, AWN, AI)
              printf "\"cloud\":{\"web\":%s,\"lists\":%s,\"req\":%d,\"ips\":%d,\"ok\":%d,\"codes\":%s,\"src\":%s,\"last\":\"%s\",\"pt\":%s,\"ex\":%s},",
                  (cweb == 1 ? "true" : "false"), js(cact), ctot, ncip, cok, obj(CC), obj(CS), clast, obj(CPT), topip(CR, 10, COK, CSM)
              ndip = 0; for (i in DIP) ndip++; dsv = ""; for (i in DS) dsv = dsv (dsv == "" ? "" : ",") js(i) ":[" DS[i] "," js(CDN[i]) "]"
              printf "\"cdn\":{\"req\":%d,\"ips\":%d,\"ok\":%d,\"codes\":%s,\"sites\":{%s}},", dtot, ndip, dok, obj(DC), dsv
              nbip = 0; for (i in BIP) nbip++; aex = ""; for (i = 1; i <= nae; i++) aex = aex (i > 1 ? "," : "") AE[i]
              printf "\"crawl\":%s,", crawl()
              printf "\"after\":{\"web\":%d,\"since\":%d,\"req\":%d,\"ips\":%d,\"ok\":%d,\"last\":\"%s\",\"late\":%d,\"ex\":[%s]},", bweb, bsince, btot, nbip, bok, blast, blate, aex
              printf "\"open\":{\"req\":%d,\"ips\":%d,\"ok\":%d,\"codes\":%s,\"last\":\"%s\",\"pt\":%s,\"top\":%s},\"ban\":%s}\n",
                  otot, noip, ook, obj(OC), olast, obj(OPT), topip(OR, 10, OOK, OSM), js(ban) }' /dev/null | grep . | { IFS= read -r L; b=$(cat "$bjf" 2>/dev/null); [ -n "$b" ] && L="${L%\}},\"bans\":$b}"; [ -n "$covj" ] && L="${L%\}},\"cov\":$covj}"; [ -n "$svj" ] && L="${L%\}},\"svcs\":$svj}"; printf '%s\n' "$L" | st_fill; } || echo '{"ok":true,"total":0,"ips":0,"ok2xx":0,"codes":{},"posts":[],"bots":[],"sites":[]}'
    pa "imp · web günlükleri ve sonuç"
    rm -f "$rng" "$lst" "$alw" "$clf" "$clfa" "$bjf"; [ -n "$arcd" ] && rm -rf "$arcd"
}
svc_health() {   # izinli servis kaynaklarından uyarı süresinden uzun süredir indirilemeyenler → sağlık kaydı
    local st="$(dirname "$SAYAC_FILE")/services/status" bad="" badr=""
    if [ "$SVC_ALLOW" = 1 ] && [ -r "$st" ]; then lst_over "$st" "$SVC_FAIL_DAYS" svc; bad="$LO_BAD"; badr="$LO_BADR"; fi   # ayar: indirilemezse uyar (gün); sebebiyle
    jstr "$badr"; local jr="$REPLY"; jstr "$bad"
    health_rec SvcFail "$([ -n "$bad" ] && echo 1 || echo 0)" "$(m "$M_SVC_FAIL_SUBJ" "$bad")" "$(m "$M_SVC_FAIL_BODY" "$badr")" "$M_SVC_FAIL_OK" "names=$REPLY" "r=$jr"
}
svcx_health() {  # birleşik servis dosyası: Apache reddi / web sunucusu yeniden yüklenemedi → bildirim (IE_SVCX e-posta, IC_SVCX Slack) ve
    # Geçmiş; her sorun (denetim ya da yeniden yükleme anı) bir kez bildirilir, svcx.told'da tutulur. Düzelince Slack'e "düzeldi".
    local d kt=0 kr=0 ke="" rt=0 rc=0 re="" key="" subj="" body="" f; d=$(dirname "$SAYAC_FILE"); f="$d/svcx.told"
    if [ "$SVC_EXPORT" = 1 ] && [ "$SVC_ALLOW" = 1 ]; then
        [ -r "$d/svcx.check" ] && read -r kt kr _ ke < "$d/svcx.check"
        [ -r "$d/svcx.reload" ] && read -r rt rc re < "$d/svcx.reload"
    fi
    if [ "$kr" = 1 ]; then
        key="c$kt"; subj="$M_SVCX_BAD_SUBJ"; body=$(m "$M_SVCX_BAD_BODY" "$SVCX_FILE" "$ke")
    elif [[ "$rc" =~ ^[0-9]+$ ]] && [ "$rc" != 0 ]; then
        key="r$rt"; subj="$M_SVCX_RLF_SUBJ"; body=$(m "$M_SVCX_RLF_BODY" "$SVCX_RELOAD_CMD" "$rc" "$re")
    fi
    if [ -n "$key" ] && ! grep -qxF "$key" "$f" 2>/dev/null; then
        mail_add "$subj" "$body" bad IE_SVCX ic
        [ "$DRY" = 1 ] || echo "$key" > "$f"     # deneme turu gösterir, bildirildi işaretini yazmaz
        local k; if [ "${key:0:1}" = c ]; then k=chk; else k=rl; fi
        jstr "${ke:-$re}"; ev svcx_fail "" "k=\"$k\"" "err=$REPLY" "rc=\"${rc//[^0-9]/}\""
    fi
    # sağlık kaydı: başlangıcı yukarısı bildirir (sorun başına bir kez; tabloda GÜN "-"), kayıt Slack'i ve "düzeldi"yi yürütür
    health_rec SvcxFail "$([ -n "$key" ] && echo 1 || echo 0)" "$subj" "$body" "$M_SVCX_OK"
}
refresh_due() {  # DOSYA GÜN → 0: yenileme zamanı (dosyada son yenilemenin epoch'u; yoksa hemen); her turda denetlenir
    local t; t=$(cat "$1" 2>/dev/null)
    [[ "$t" =~ ^[0-9]+$ ]] || return 0
    due_at "$t" "$2"
}
st_fail_mark() { # DURUM_DOSYASI BAŞLANGIÇ → araç bu çağrıda durum dosyasını yazamadıysa (zaman aşımında öldürüldü) her listeye hata
    # "timeout" ve ilk hata zamanı (varsa korunur; listenin .fail dosyası da). Yazılmazsa dosyada önceki başarılı satırlar kalıyordu:
    # liste günlerce inmese de bildirim (cloud_health / svc_health), panel kartı ve Tur süresi ipucu "sorun yok" diyordu
    local f="$1" t0="$2" d now n; [ -s "$f" ] || return 0
    [ "$(stat -c %Y "$f" 2>/dev/null || echo 0)" -ge "$t0" ] && return 0
    d=$(dirname "$f"); now=$(date +%s)
    while IFS='|' read -r n _; do
        [[ "$n" =~ ^[A-Za-z0-9._-]+$ ]] && [ ! -s "$d/$n.fail" ] && echo "$now" > "$d/$n.fail"
    done < "$f"
    awk -F'|' -v OFS='|' -v now="$now" 'NF >= 4 { $4 = "timeout"; if (NF < 5 || $5 + 0 == 0) $5 = now } { print }' "$f" > "$f.tmp.$$" &&
        mv -f "$f.tmp.$$" "$f" || rm -f "$f.tmp.$$"
}
rf_mark() {      # TÜR DURUM_DOSYASI → RF_JOBS'a "tür:indirilen/toplam". Ölçüt aracın kendi sonucu, çağrılmış olması değil: durum
    # satırı "ad|sayı|liste zamanı|hata|ilk hata" ve liste dosyası (zamanı) yalnız başarılı indirmede yenilenir; hata alanı boş ve
    # zaman bu turun başından yeni olanlar sayılır. Durum dosyası bu turda yazılmadıysa (zaman aşımı) hepsi 0 (ipucu "indirilemedi")
    local k; k=$(awk -F'|' -v t0="$RUN_T0" 'NF >= 4 { n++; if ($4 == "" && $3 + 0 >= t0) k++ } END { print k + 0 "/" n + 0 }' "$2" 2>/dev/null)
    RF_JOBS+="${RF_JOBS:+,}$1:${k:-0/0}"
}
rf_forced() { [ "$RF_FORCE" = "$1" ]; }   # panelin "Şimdi yenile"si bu kaynak için mi (--refresh KAYNAK)
# YENİDEN DENEME tek kural (her dış kaynak): alınamayan kaynağın DOSYA.retry'sinde son başarısız denemenin anı durur; RF_RETRY_SEC
# dolmadan yeniden denenmez (rf_retry_wait), dolunca denenir (rf_retry_due); alınınca dosya silinir. Beklemesiz yeniden deneme yok:
# önce Imunify360 listesi ve CDN taraması alınamayınca HER TUR yeniden deneniyordu (her biri zaman aşımına kadar turu uzatır)
rf_retry_due()  { local r; r=$(cat "$1.retry" 2>/dev/null); [[ "$r" =~ ^[0-9]+$ ]] && [ $(( $(date +%s) - r )) -ge "$RF_RETRY_SEC" ]; }
rf_retry_wait() { local r; r=$(cat "$1.retry" 2>/dev/null); [[ "$r" =~ ^[0-9]+$ ]] && [ $(( $(date +%s) - r )) -lt "${2:-$RF_RETRY_SEC}" ]; }
rf_retry_set()  { if awk -F'|' -v t0="$RUN_T0" 'NF >= 4 && ($4 != "" || $3 + 0 < t0) { f = 1 } END { exit !f }' "$2" 2>/dev/null
                  then date +%s > "$1.retry"; else rm -f "$1.retry"; fi; }
win_max() {      # → REPLY = kalıcı tekil sayan hücrelerin en uzun dönemi (gün): sağlayıcı sıralaması, ban geçmişi saklaması ve OLD_SGL
    local k v m=$RULE_B24_PERM_WIN
    for k in RULE_B24_ALL_WIN RULE_PFX_PERM_WIN RULE_PFX_ALL_WIN RULE_N16_PERM_WIN RULE_N16_ALL_WIN RULE_WID_PERM_WIN RULE_WID_ALL_WIN; do
        v=${!k:-0}; [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -gt "$m" ] && m=$v
    done
    REPLY=$m
}
due_at() {       # EPOCH GÜN → 0: yenileme zamanı geldi. REFRESH_HOUR saatse (0–23): son yenilemenin gününden bu yana GÜN takvim
    # günü geçti ve saat REFRESH_HOUR'u geçti; o saat kaçtıysa (sunucu kapalıydı, bir gün daha geçti) saat beklenmez. "off":
    # son yenilemeden tam GÜN×24 saat sonra (eski davranış; yenileme turu her gün bir tur kayıyordu)
    local t="$1" n="$2" now d h; now=$(date +%s)
    if [[ "$REFRESH_HOUR" =~ ^[0-9]+$ ]]; then
        # takvim günü farkı yerel gece yarılarından (yaz saati değişiminde fark 23/25 saat: yuvarlanır)
        d=$(( ( $(date -d "$(date +%F)" +%s) - $(date -d "$(date -d "@$t" +%F)" +%s) + 43200 ) / 86400 ))
        h=$(date +%-H)
        (( d > n || ( d == n && h >= 10#$REFRESH_HOUR ) ))
        return
    fi
    (( now - t >= n * 86400 ))
}
refresh_tasks() { # her tur, her iş kendi zaman damgasıyla (ayrı cron satırı gerekmez); süresi dolan sonraki turda yenilenir:
    # izinli servis listeleri (SVC_REFRESH_DAYS), kiralık sunucu listeleri (CLOUD_REFRESH_DAYS), CDN arkasındaki siteler. Önce günde
    # bir kez (günün ilk turunda) çalışıyordu: süre gün içinde dolunca ya da liste gün içinde elle yenilenince sonraki yenileme
    # ertesi günü bekliyordu (kayma bir güne kadar). Son deneme zamanı .refreshed'de; yenileme çalışamazsa yazılmaz, sonraki
    # tur yeniden dener. REFRESH_HOUR (varsayılan 4): üçü de o saatten sonraki ilk turda (due_at);
    # yapılan işler RF_JOBS'a (run olayı "jobs": panelin Tur süresi grafiği uzun turun sebebini yazar)
    local cref="$CLOUD_DIR/.refreshed" sref="$(dirname "$SAYAC_FILE")/services/.refreshed" c0 c1
    # bir liste inemediyse (araç önceki listeyi korur, durum satırında hata) saatte bir yeniden denenir (.retry); hepsi inince kalkar.
    # Önce .refreshed her durumda yazılıyordu: inemeyen liste bir sonraki yenileme gününe (ya da *_FAIL_DAYS bildirimine) kadar eski kalıyordu
    if [ "$SVC_ALLOW" = 1 ] && { rf_forced svc || refresh_due "$sref" "$SVC_REFRESH_DAYS" || rf_retry_due "$sref"; }; then
        svc_enforce 1; svc_export; mkdir -p "$(dirname "$sref")"; date +%s > "$sref"; rf_mark svc "$(dirname "$sref")/status"; rf_retry_set "$sref" "$(dirname "$sref")/status"; fi
    if [ "$CLOUD_BAN" = 1 ] && { rf_forced cloud || refresh_due "$cref" "$CLOUD_REFRESH_DAYS" || rf_retry_due "$cref"; }; then
        cloud_enforce 1 && { cloud_probe; rf_mark cloud <(cl_st); date +%s > "$cref"; rf_retry_set "$cref" <(cl_st); }; fi
    # CDN arkasındaki siteler: istekleri güvenlik duvarına CDN'den gelir, ziyaretçinin IP'si görünmez (Etkisini ölç ve ban-leak ayırır).
    # Dosyanın ilk satırı "#t|EPOCH" (son tarama); saat ayarlıysa zamanı due_at verir, araç her çağrıda tarar
    if [ -r "$SELF_DIR/tools/cdn-sites.sh" ]; then
        local cdue=1 crc=0 cerr=""
        c0=$(head -n 1 "$CDN_FILE" 2>/dev/null)
        # süre CDN_REFRESH_DAYS (1.16.21; önce sabit 1 gün); saat ayarlıysa zamanı due_at verir
        if ! rf_forced cdn && [[ "$c0" =~ ^#t\|([0-9]+)$ ]]; then
            local ct="${BASH_REMATCH[1]}"      # önce saklanır: başarısız bir =~ (aşağıda REFRESH_HOUR) BASH_REMATCH'i siler
            if [[ "$REFRESH_HOUR" =~ ^[0-9]+$ ]]; then due_at "$ct" "$CDN_REFRESH_DAYS" || cdue=0
            else [ $(( $(date +%s) - ct )) -ge $(( CDN_REFRESH_DAYS * 86400 - 3600 )) ] || cdue=0; fi
        fi
        # tarama olmadıysa RF_RETRY_SEC dolmadan yeniden denenmez (önce her tur: araç 600 sn'ye kadar sürebilir)
        rf_forced cdn || ! rf_retry_wait "$CDN_FILE" || cdue=0
        if [ "$cdue" = 1 ] && [ "$DRY" != 1 ]; then
            cerr=$(OUT="$CDN_FILE" LOG_FILE="$LOG_FILE" timeout 600 bash "$SELF_DIR/tools/cdn-sites.sh" 2>&1 >/dev/null); crc=$?
            c1=$(head -n 1 "$CDN_FILE" 2>/dev/null)
            # tarama olmadıysa (web günlükleri yok, getent yok, zaman aşımı): ilk başarısız an ve sebebi; olunca ikisi silinir
            if [ "$c1" != "$c0" ] && [ "$crc" = 0 ]; then RF_JOBS+="${RF_JOBS:+,}cdn"; rm -f "$CDN_FILE.fail0" "$CDN_FILE.err" "$CDN_FILE.retry"
            else
                [ "$crc" = 124 ] && cerr="$M_CDN_TO"; cerr="${cerr%%$'\n'*}"
                date +%s > "$CDN_FILE.retry"
                [ -s "$CDN_FILE.fail0" ] || date +%s > "$CDN_FILE.fail0"; printf '%s\n' "${cerr:-?}" > "$CDN_FILE.err"
                RF_JOBS+="${RF_JOBS:+,}cdn:0/1"
            fi
        fi
    fi
    # CSF blok listelerinin yoklaması (panelde her listenin kaynağı ne veriyor): yenileme saatinde, listeler 24 saatte bir
    if [ -r "$CSF_DIR/csf.blocklists" ]; then
        local bref="$BKL_PROBE_DIR/.refreshed"
        rf_forced bkl || refresh_due "$bref" 1 || bref=""
        [ -n "$bref" ] && { bkl_probe "" zorla && { mkdir -p "$BKL_PROBE_DIR"; date +%s > "$BKL_PROBE_DIR/.refreshed"; RF_JOBS+="${RF_JOBS:+,}bkl"; }; }
    fi
    net_refresh
    return 0
}
net_refresh() {  # yerel ağ verisi (1.18.0; tools/net-data.sh): NET_FILES boş değilse, NET_REFRESH_DAYS dolunca yenileme saatinde (due_at),
    # dizin hiç yoksa hemen, "Şimdi yenile" (--refresh net) istendiyse; bir dosya inemediyse (araç önceki dizini korur, durum satırında hata)
    # saatte bir yeniden denenir (.retry; kiralık listelerin kalıbı), hepsi inince kalkar. Tur kaydının işi ÖLÇÜLEN sonuçtan (aracın durum
    # dosyası, bu turda başarılı olan / istenen): hepsi indiyse "net", değilse "net:k/n". Araç zaman aşımında öldürülürse durum dosyası
    # yazılmaz: st_fail_mark her satıra "timeout" ve ilk hata anını yazar (bildirim ve panel eski başarılı satırı okumasın)
    local nref="$NET_DIR/.refreshed" tool="$SELF_DIR/tools/net-data.sh" t0 k
    [ -n "$NET_FILES" ] && [ "$DRY" != 1 ] && [ -r "$tool" ] || return 0
    # seçili dosyanın dizini hiç yoksa (yeni seçildi, güncellemeyle yeni dosya geldi) yenileme saati beklenmez; inemediyse saatlik deneme
    local miss=0 mx IFS=$' \t\n'
    for mx in ${NET_FILES//,/ }; do [ -s "$NET_DIR/$mx.idx" ] || miss=1; done
    [ -e "$nref.retry" ] && miss=0
    rf_forced net || refresh_due "$nref" "$NET_REFRESH_DAYS" || rf_retry_due "$nref" || [ "$miss" = 1 ] || return 0
    mkdir -p "$NET_DIR" || return 0
    t0=$(date +%s)
    # her istenen dosyanın durum satırı araçtan ÖNCE vardır: araç hiç yazamadan düşerse (zaman aşımı; çıkış 3 = curl / gzip / awk / sort
    # yok ya da dizin açılamıyor) hata o satırlara işlenir — yoksa ilk kurulumda eksik araçla hiçbir kayıt, hiçbir bildirim oluşmuyordu
    local rc x
    for x in ${NET_FILES//,/ }; do grep -q "^$x|" "$NET_DIR/status" 2>/dev/null || printf '%s|0|0||0|0\n' "$x" >> "$NET_DIR/status"; done
    touch -d "@$(( t0 - 1 ))" "$NET_DIR/status" 2>/dev/null
    DIR="$NET_DIR" LOG_FILE="$LOG_FILE" NET_FILES="$NET_FILES" NET_RIS_PEERS="$NET_RIS_PEERS" timeout 600 bash "$tool" --fetch >/dev/null 2>&1 9>&-; rc=$?
    st_fail_mark "$NET_DIR/status" "$t0"
    [ "$rc" = 3 ] && sed -i 's/^\([a-z0-9]*|[0-9]*|[0-9]*|\)timeout|/\1noapp|/' "$NET_DIR/status" 2>/dev/null     # sebep zaman aşımı değil: araç çalışamadı
    date +%s > "$nref"
    k=$(net_st | awk -F'|' -v t0="$RUN_T0" '{ n++; if ($4 == "" && $3 + 0 >= t0) k++ } END { if (n) printf "%d/%d", k, n }')
    case "$k" in "") ;; */*) [ "${k%/*}" = "${k#*/}" ] && RF_JOBS+="${RF_JOBS:+,}net" || RF_JOBS+="${RF_JOBS:+,}net:$k" ;; esac
    rf_retry_set "$nref" <(net_st)
    # yeni dizinle sorulsun: açık arama yardımcısı (net_q) kapatılır, sonraki soruda yeniden açılır
    [ "$NLK_ST" = 1 ] && { exec {NLK_W}>&- {NLK_R}<&-; } 2>/dev/null; NLK_ST=""
    return 0
}
part_note() {    # LO HI → REPLY = "CIDR|svc" (aralıktaki ilk kısmi ban) ya da boş
    local x l
    REPLY=""
    x=$(own_partials_inside "$1" "$2" | head -n 1); [ -n "$x" ] || return 1
    l=$(grep -F "|s=$x # csf_autogroup:" "$DENY_FILE" | head -n 1)
    [[ "$l" =~ $RE_SV ]] && REPLY="$x|${BASH_REMATCH[1]}" || REPLY="$x|"
}
do_action() {    # NAME TARGET [DAYS]
    local name="$1" t="$2" days="${3:-30}" cidr bits pfx ip line jw
    [ "$DRY" = 1 ] && { act_out 2 "$M_A_NODRY"; return 2; }
    ACT_T0=$(date +%s%N); ACT_NAME="$name $t"
    [ -z "$BSVC" ] || [[ "$BSVC" =~ ^[a-z]+(,[a-z]+){0,9}$ ]] || { act_out 2 "$(m "$M_BAD_TARGET" "$BSVC")"; return 2; }
    take_lock || { act_out 3 "$M_BUSY"; return 3; }
    parse_deny "$DENY_FILE" 1
    case "$name" in
        ban1)
            # tek IP: "Her şey" kalıcı (csf -d) ya da geçici (csf -td, iki yönlü; süre --ttl) · "Seçilen servisler" kalıcı kısmi satır
            # (tcp|in|d=…|s=IP, aralık banıyla aynı yazım). Aralık banının denetimleri: sunucunun kendi IP'si, mevcut ban, kapsayan
            # kalıcı ban, beyaz liste (yine de banla = --force; CSF izin dosyasındaki IP'yi csf -d yine reddeder, ileti onu söyler)
            [[ "$t" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && ip2int "$t" || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            local lo="$REPLY" hi="$REPLY" pp="" cm
            [[ "$BTTL" =~ ^[0-9]{1,8}$ ]] || { act_out 2 "$(m "$M_BAD_TARGET" "$BTTL")"; return; }
            case "$BMODE" in
                all) ;;
                svc) [ "$BTTL" -gt 0 ] && { act_out 2 "$M_A1_TSVC"; return; }
                     split_ports "$BPORTS" || { act_out 2 "$(m "$M_A_BADPORTS" "$BPORTS")"; return; }
                     part_ports || { act_out 2 "$M_A_NOSVC"; return; }; pp="$REPLY" ;;
                exc) [ "$BTTL" -gt 0 ] && { act_out 2 "$M_A1_TSVC"; return; }   # her şey, seçilenler hariç (1.16.23; aralık banıyla aynı satırlar)
                     split_ports "$BPORTS" || { act_out 2 "$(m "$M_A_BADPORTS" "$BPORTS")"; return; }
                     exc_lines "$t" || { act_out 2 "$M_A_NOSVC"; return; } ;;
                *)   act_out 2 "$(m "$M_BAD_TARGET" "$BMODE")"; return ;;
            esac
            self_overlap "$lo" "$hi" && { act_out 1 "$(m "$M_A_SELF" "$t" "$SELF_HIT")"; return; }
            # Banı değiştir (--replace): IP'nin eklentiye ait kısmi banı (csf.deny "…|s=IP # csf_autogroup:") yeni seçimle değişir.
            # Yalnız o varken: IP'nin kalıcı / geçici tam banı ya da eklentinin olmayan kısmi satırı varsa yine "zaten banlı"
            local rp1=0 tpr=0
            if [ "$REPLACE" = 1 ] && [ "$BTTL" = 0 ] && [ "$BMODE" != svc ] && tb_present "$t" && ! deny_has "$t" &&
               ! grep -qF "|s=$t # " "$DENY_FILE" 2>/dev/null; then tpr=1      # Kalıcıya al: yalnız geçici banı olan IP
            elif [ "$REPLACE" = 1 ] && grep -qF "|s=$t # csf_autogroup:" "$DENY_FILE" 2>/dev/null && ! deny_has "$t" &&
               ! grep -F "|s=$t # " "$DENY_FILE" 2>/dev/null | grep -qvF "# csf_autogroup:" &&
               ! tb_present "$t"; then rp1=1
            elif deny_has "$t" || grep -qF "|s=$t # " "$DENY_FILE" 2>/dev/null || tb_present "$t"; then
                act_out 1 "$(m "$M_A1_EXISTS" "$t")"; return
            fi
            perm_covers "$lo" "$hi" && { act_out 1 "$(m "$M_A_EXISTS" "$t")"; return; }
            WL_HIT=""; wl_overlap "$lo" "$hi"
            if [ -n "$WL_HIT" ] && [ "$FORCE" != 1 ]; then act_out 4 "$(m "$M_A_WL" "$t" "$WL_HIT")"; return; fi
            local old1=""
            if [ "$rp1" = 1 ] && [ "$BMODE" = all ]; then
                # kısmi → her şey: kısmi satırlar dosyadan kalkar, tam ban yazılır, csf -r eski kısmi kuralları da siler. Tam ban
                # yazılamazsa eski satırlar geri konur (IP açıkta kalmasın)
                local sf1; sf1=$(mktemp) || { act_out 1 "$(m "$M_A_BANFAIL" "$t" "csf.deny")"; return; }
                old1=$(grep -F "|s=$t # csf_autogroup:" "$DENY_FILE")
                printf '%s\n' "|s=$t # csf_autogroup:" > "$sf1"
                file_rewrite "$DENY_FILE" /dev/null "$sf1" "" || { rm -f "$sf1"; act_out 1 "$(m "$M_A_BANFAIL" "$t" "csf.deny")"; return; }
                rm -f "$sf1"
            fi
            if [ "$BMODE" = svc ]; then
                partial_write "$t" 32 "$pp" || { act_out 1 "$(m "$M_A_BANFAIL" "$t" "csf.deny")"; return; }
                csf_run -r
                cm="$(m "$M_A_PBANNED" "$t" "$(part_rule "$pp")")"
            elif [ "$BTTL" -gt 0 ]; then
                csf_run -td "$t" "$BTTL" -d inout "$(m "$M_A1_TCOMMENT" "$AG_BY")"
                tb_present "$t" || { [ -n "$old1" ] && file_append_locked "$DENY_FILE" "$old1"$'\n'
                    act_out 1 "$(m "$M_A_BANFAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
                cm="$(m "$M_A1_TBANNED" "$t" "$(dur_text "$BTTL")")"
            else
                local xn1=0
                if [ "$BMODE" = exc ]; then
                    file_append_locked "$CSF_DIR/csf.allow" "$EXC_LINES" || { act_out 1 "$(m "$M_A_BANFAIL" "$t" "csf.allow")"; return; }
                    xn1=$(grep -c . <<< "$EXC_LINES")
                fi
                csf_run -d "$t" "$(m "$M_A1_COMMENT" "$AG_BY")"
                deny_has "$t" || { [ -n "$old1" ] && file_append_locked "$DENY_FILE" "$old1"$'\n'
                    [ "$BMODE" = exc ] && file_drop_locked "$CSF_DIR/csf.allow" "csf_autogroup: exception for $t ["
                    act_out 1 "$(m "$M_A_BANFAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
                cm="$(m "$M_A1_BANNED" "$t")"
                [ "$BMODE" = exc ] && { csf_run -r; cm="$(m "$M_A_EXC" "$cm" "$xn1")"; }   # istisna satırları izin listesine yeni yazıldı
                [ "$tpr" = 1 ] && { csf_run -tr "$t"; cm="$(m "$M_A_TPROM" "$cm")"; }       # geçici katman kalkar (kalıcı yerinde)
            fi
            [ -n "$old1" ] && csf_run -r
            jstr "$WL_HIT"; jw="$REPLY"
            owners_load; inside_owner "${t%.*}" "$t"; owner_kv
            log "$(m "$M_A_LOG" "$AG_BY" "$cm")"
            ev "$([ "$rp1" = 1 ] && echo manual_change || echo manual_ban)" "$t" "by=\"$AG_BY\"" "kind=\"ip\"" "wl=$jw" "force=$([ "$FORCE" = 1 ] && echo true || echo false)" "${OKV[@]}" \
               "mode=\"$BMODE\"" "ttl=$BTTL" $([ "$BMODE" = svc ] && echo "svc=\"$BSVC\" extra=\"$BPORTS\" ports=\"$pp\"") \
               $([ "$BMODE" = exc ] && echo "open=\"$BSVC\" extra=\"$BPORTS\"") $([ "$tpr" = 1 ] && echo "promoted=1")
            act_out 0 "$cm" ;;
        allow1)
            # tek IP'ye izin: süresiz csf -a ya da süreli csf -ta (iki yönlü, bütün portlar). Ölçüldü (CSF 16.33): csf -a IP'nin
            # csf.deny'deki kalıcı tekil satırını da siler; zaten izinli IP'yi "add failed" ile reddeder; csf -ta kalıcı izinli IP'yi
            # reddeder. İzin bandan önce gelir (ALLOWIN). Kiralık liste ve ban koruması izinleri kendi kümelerine alır: hemen
            # yenilenir, yoksa sonraki tura kadar liste o IP'yi kesmeye devam ederdi.
            [[ "$t" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && ip2int "$t" || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            local n="$REPLY" i cm nt="" hd=0 re_bad='[#|\"`$;<>'"'"']'
            [[ "$BTTL" =~ ^[0-9]{1,8}$ ]] || { act_out 2 "$(m "$M_BAD_TARGET" "$BTTL")"; return; }
            if [ -n "$BNOTE" ]; then
                if [ "${#BNOTE}" -gt 60 ] || [[ "$BNOTE" =~ $re_bad ]] || [[ "$BNOTE" == *\\* ]] || [[ "$BNOTE" == *$'\n'* ]]; then act_out 2 "$M_AL_BADNOTE"; return; fi
                nt=" - $BNOTE"
            fi
            [ "$WL_LOADED" = 1 ] || load_whitelist
            for i in "${!WL_LO[@]}"; do
                (( WL_LO[i] <= n && WL_HI[i] >= n )) || continue
                wl_full_idx "$i"; [ "$REPLY" = 1 ] && { wl_label "$i"; act_out 1 "$(m "$M_AL_EXISTS" "$t" "$REPLY")"; return; }
            done
            deny_has "$t" && hd=1
            if [ "$BTTL" -gt 0 ]; then
                csf_run -ta "$t" "$BTTL" -d inout "$(m "$M_AL_TCOMMENT" "$AG_BY" "$nt")"
                awk -F'|' -v ip="$t" '$2 == ip { f = 1 } END { exit !f }' "$CSF_VAR/csf.tempallow" 2>/dev/null || { act_out 1 "$(m "$M_AL_FAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
                cm="$(m "$M_AL_TDONE" "$t" "$(dur_text "$BTTL")")"
            else
                csf_run -a "$t" "$(m "$M_AL_COMMENT" "$AG_BY" "$nt")"
                grep -qE "^${t//./\\.}([[:space:]]|$)" "$CSF_DIR/csf.allow" 2>/dev/null || { act_out 1 "$(m "$M_AL_FAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
                cm="$(m "$M_AL_DONE" "$t")"
                [ "$hd" = 1 ] && ! deny_has "$t" && cm="$(m "$M_AL_UNDENY" "$cm")"
            fi
            WL_LOADED=0; cloud_enforce 0 >/dev/null 2>&1; guard_update
            jstr "$BNOTE"; local jn="$REPLY"
            owners_load; inside_owner "${t%.*}" "$t"; owner_kv
            log "$(m "$M_A_LOG" "$AG_BY" "$cm")"
            ev manual_allow "$t" "by=\"$AG_BY\"" "ttl=$BTTL" "note=$jn" "undeny=$([ "$hd" = 1 ] && ! deny_has "$t" && echo true || echo false)" "${OKV[@]}"
            act_out 0 "$cm" ;;
        unallow1)
            # elle izni kaldır: IP'nin csf.allow'daki kendi satırı (csf -ar) ve geçici izni (csf -tra; csf -tr geçici banı da siler,
            # ölçüldü). Include edilen dosyalardaki izinlere (izinli servisler, Imunify360…) dokunulmaz.
            [[ "$t" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            local hp=0 ht=0 cm
            grep -qE "^${t//./\\.}([[:space:]]|$)" "$CSF_DIR/csf.allow" 2>/dev/null && hp=1
            awk -F'|' -v ip="$t" '$2 == ip { f = 1 } END { exit !f }' "$CSF_VAR/csf.tempallow" 2>/dev/null && ht=1
            [ "$hp" = 1 ] || [ "$ht" = 1 ] || { act_out 1 "$(m "$M_UA_NONE" "$t")"; return; }
            if [ "$hp" = 1 ]; then
                csf_run -ar "$t"
                grep -qE "^${t//./\\.}([[:space:]]|$)" "$CSF_DIR/csf.allow" && { act_out 1 "$(m "$M_UA_FAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
            fi
            if [ "$ht" = 1 ]; then
                csf_run -tra "$t"
                awk -F'|' -v ip="$t" '$2 == ip { f = 1 } END { exit !f }' "$CSF_VAR/csf.tempallow" 2>/dev/null && { act_out 1 "$(m "$M_UA_FAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
            fi
            if [ "$hp" = 1 ]; then cm="$(m "$M_UA_DONE" "$t")"; else cm="$(m "$M_UA_TDONE" "$t")"; fi
            WL_LOADED=0; cloud_enforce 0 >/dev/null 2>&1; guard_update
            log "$(m "$M_A_LOG" "$AG_BY" "$cm")"
            ev manual_unallow "$t" "by=\"$AG_BY\"" "kind=\"$([ "$hp" = 1 ] && echo perm || echo temp)\""
            act_out 0 "$cm" ;;
        ban16|ban24|banpfx)
            bits="${name#ban}"
            # duyurulan aralık: /8–/23 (/16 = ban16), ağ adresiyle verilmeli (176.88.120.0/21). /16'dan genişi 1.15.88'de açıldı: CSF 16.33
            # /12 ve /7 satırını kabul ediyor, chain_DENY ipset'ine giriyor, DENY_IP_LIMIT'te tek satır (ölçüldü); izin denetimi wl_range16
            # aralığın bütün bloklarını sorar
            if [ "$name" = banpfx ]; then
                if [[ "$t" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/([89]|1[0-5]|1[7-9]|2[0-3])$ ]] && cidr_range "$t" && ip2int "${t%/*}" && [ "$REPLY" = "$R_LO" ]; then
                    cidr="$t"; bits="${t#*/}"
                fi
            elif [ "$bits" = 16 ]; then [[ "$t" =~ ^[0-9]{1,3}\.[0-9]{1,3}$ ]] && cidr="$t.0.0/16"
            else [[ "$t" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] && cidr="$t.0/24"; fi
            { [ -n "$cidr" ] && cidr_range "$cidr"; } || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            local lo=$R_LO hi=$R_HI
            [[ "$BTTL" =~ ^[0-9]{1,8}$ ]] || { act_out 2 "$(m "$M_BAD_TARGET" "$BTTL")"; return; }
            [ "$BTTL" -gt 0 ] && { [ "$BMODE" = all ] && [ "$REPLACE" != 1 ] || { act_out 2 "$M_A1_TSVC"; return; }; }
            [ "$BMODE" = all ] || split_ports "$BPORTS" || { act_out 2 "$(m "$M_A_BADPORTS" "$BPORTS")"; return; }
            case "$BMODE" in
                all) ;;
                svc) part_ports || { act_out 2 "$M_A_NOSVC"; return; } ;;
                exc) exc_lines "$cidr" || { act_out 2 "$M_A_NOSVC"; return; } ;;
                *)   act_out 2 "$(m "$M_BAD_TARGET" "$BMODE")"; return ;;
            esac
            if perm_covers "$lo" "$hi"; then
                # aynı aralıkta eklentinin kendi tam banı varsa ve değiştirmek isteniyorsa: kipini değiştir
                if [ "$REPLACE" = 1 ] && [[ "$(deny_line "$cidr")" == *"csf_autogroup:"* ]]; then replace_full "$cidr" "$bits"; return; fi
                act_out 1 "$(m "$M_A_EXISTS" "$cidr")"; return
            fi
            self_overlap "$lo" "$hi" && { act_out 1 "$(m "$M_A_SELF" "$cidr" "$SELF_HIT")"; return; }
            inside_scan "$cidr"
            WL_HIT=""; WL_RETRY=0
            if [ "$bits" = 24 ]; then wl_check "$t" "${ips24[$t]:-$t.1}"; else wl_range16 "${cidr%.*.*}" "$lo" "$hi"; fi
            # doğrulanamadı (ülke / ters DNS bilinmiyor): izin kaydı değil, otomatik ban bunu sonraki tura bırakır; elle banı engellemez
            [ "${WL_RETRY:-0}" = 1 ] && WL_HIT=""
            if [ -n "$WL_HIT" ] && [ "$FORCE" != 1 ]; then act_out 4 "$(m "$M_A_WL" "$cidr" "$WL_HIT")"; return; fi
            # izni geçen izinliler (wl_cut, 1.15.176): ban konur, onlar geçmeye devam eder — olayda ve sonuç mesajında
            local wlpn=${WL_PASS_N:-0} wlpkv=(); [ -n "$WL_PASS" ] && { jstr "$WL_PASS"; wlpkv=("wlp=$REPLY"); }
            # süreli ban (yalnız "Her şey"): csf -td, iki yönlü. İçindeki banlara, izlemelere ve kısmi banlara dokunulmaz: süre bitince
            # aralık banından önceki hâline döner (kalıcı bandaki temizlik ve geri yükleme kopyası yok)
            if [ "$BTTL" -gt 0 ]; then
                if tb_present "$cidr"; then
                    act_out 1 "$(m "$M_AR_TEXISTS" "$cidr")"; return
                fi
                csf_run -td "$cidr" "$BTTL" -d inout "$(m "$M_AR_TCOMMENT" "$bits" "$AG_BY")"
                tb_present "$cidr" || { act_out 1 "$(m "$M_A_BANFAIL" "$cidr" "${CSF_OUT%%$NL*}")"; return; }
                jstr "$WL_HIT"; jw="$REPLY"
                owners_load; inside_owner "${t%.*}" "$t"; owner_kv
                local msg; msg="$(m "$M_AR_TBANNED" "$cidr" "$(dur_text "$BTTL")")"
                [ "$wlpn" -gt 0 ] && msg="$(m "$M_A_WLP" "$msg" "$wlpn")"
                log "$(m "$M_A_LOG" "$AG_BY" "$msg")"
                ev manual_ban "$cidr" "by=\"$AG_BY\"" "wl=$jw" "restorable=0" "force=$([ "$FORCE" = 1 ] && echo true || echo false)" "${OKV[@]}" "${wlpkv[@]}" \
                   "mode=\"all\"" "ttl=$BTTL" "total=$IN_EVN" "ips=[$(IFS=,; echo "${IN_EVJ[*]}")]"
                act_out 0 "$msg"; return
            fi
            # kısmi ban: aralığı tamamen kapsamaz; içindekilere ve izlemelere dokunulmaz
            if [ "$BMODE" = svc ]; then part_ports; ban_partial "$cidr" "$bits" "$REPLY"; return; fi
            # İçindekilere dokunulmaz (1.15.175): tekil ve geçici banlar, iç aralık banları, kısmi banlar, izlemeler ve içteki "hariç"
            # banların istisna satırları olduğu gibi kalır; ban kalkınca hepsi kendi hâlinde sürer. Önce "Kapsananları kaldır" (varsayılan
            # açık) bunları siler, kopyasını geri yükleme dosyasına yazardı. İçteki hariç banın istisna satırları izin listesinde: CSF izni
            # bandan önce uygular (ölçüldü), o portlar bu banla da açık kalır — ban penceresi söyler
            local xn=0 msg rf
            restore_file "$cidr"; rf="$REPLY"
            rm -f "$rf"                                    # aynı aralığın eski kopyası: ban yokken kalmış, artık geçersiz
            if [ "$BMODE" = exc ]; then
                file_append_locked "$CSF_DIR/csf.allow" "$EXC_LINES" || { rm -f "$rf"; act_out 1 "$(m "$M_A_BANFAIL" "$cidr" "csf.allow")"; return; }
                xn=$(grep -c . <<< "$EXC_LINES")
            fi
            csf_run -d "$cidr" "$(m "$M_A_COMMENT" "$bits" "$AG_BY")"
            if ! deny_has "$cidr"; then
                [ "$BMODE" = exc ] && file_drop_locked "$CSF_DIR/csf.allow" "csf_autogroup: exception for $cidr ["
                rm -f "$rf"; act_out 1 "$(m "$M_A_BANFAIL" "$cidr" "${CSF_OUT%%$NL*}")"; return
            fi
            [ "$BMODE" = exc ] && csf_run -r              # istisna satırları izin listesine yeni yazıldı
            local tpr=0; tb_present "$cidr" && { csf_run -tr "$cidr"; tpr=1; }
            jstr "$WL_HIT"; jw="$REPLY"
            owners_load; inside_owner "${t%.*}" "$t"; owner_kv
            log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_BANNED" "$cidr")")"
            ev manual_ban "$cidr" "by=\"$AG_BY\"" "wl=$jw" "restorable=0" "force=$([ "$FORCE" = 1 ] && echo true || echo false)" "${OKV[@]}" "${wlpkv[@]}" \
               "mode=\"$BMODE\"" $([ "$BMODE" = exc ] && echo "open=\"$BSVC\" extra=\"$BPORTS\"") \
               "total=$IN_EVN" "ips=[$(IFS=,; echo "${IN_EVJ[*]}")]" $([ "$tpr" = 1 ] && echo "promoted=1")
            msg="$(m "$M_A_BANNED" "$cidr")"
            [ "$xn" -gt 0 ] && msg="$(m "$M_A_EXC" "$msg" "$xn")"
            [ "$tpr" = 1 ] && msg="$(m "$M_A_TPROM" "$msg")"
            [ "$wlpn" -gt 0 ] && msg="$(m "$M_A_WLP" "$msg" "$wlpn")"
            act_out 0 "$msg" ;;
        chttl)    # geçici banın (--layer yoksa) ya da geçici iznin (--layer allow) süresini değiştir: yeni süre şimdiden; port, yön ve not
            # aynı kalır (1.16.23). Ölçüldü (CSF 16.33, 2026-12-02): satır "zaman|IP|port|yön|süre|not"; csf -trd yalnız banı, csf -tra yalnız
            # izni kaldırır (csf -tr ikisini birden); csf -td IP SÜRE -p PORT -d YÖN "not" aynı satırı kurar. Aynı adresin her satırı (port başına)
            [[ "$t" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/([89]|[12][0-9]|3[0-2]))?$ ]] || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            [[ "$BTTL" =~ ^[0-9]{1,8}$ ]] && [ "$BTTL" -gt 0 ] || { act_out 2 "$(m "$M_BAD_TARGET" "$BTTL")"; return; }
            local tf="$CSF_VAR/csf.tempban" trm=-trd tadd=-td tw=ban lns ln tport tdir tcm n0=0 n1=0
            [ "$BLAYER" = allow ] && { tf="$CSF_VAR/csf.tempallow"; trm=-tra; tadd=-ta; tw=allow; }
            lns=$(awk -F'|' -v x="$t" '$2 == x' "$tf" 2>/dev/null)
            [ -n "$lns" ] || { act_out 1 "$(m "$M_TT_NONE" "$t")"; return; }
            csf_run "$trm" "$t"
            while IFS='|' read -r _ _ tport tdir _ tcm; do
                n0=$((n0 + 1))
                if [ -n "$tport" ]; then csf_run "$tadd" "$t" "$BTTL" -p "$tport" -d "${tdir:-in}" "$tcm"
                else csf_run "$tadd" "$t" "$BTTL" -d "${tdir:-inout}" "$tcm"; fi
            done <<< "$lns"
            n1=$(awk -F'|' -v x="$t" '$2 == x' "$tf" 2>/dev/null | grep -c .)
            [ "$n1" -ge "$n0" ] || { act_out 1 "$(m "$M_TT_FAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
            log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_TT_OK" "$t" "$(dur_text "$BTTL")")")"
            ev manual_change "$t" "by=\"$AG_BY\"" "what=\"ttl\"" "layer=\"$tw\"" "ttl=$BTTL"
            act_out 0 "$(m "$M_TT_OK" "$t" "$(dur_text "$BTTL")")" ;;
        forget|rewatch)   # hedef = izleme anahtarı: blok öneki (a.b.c) ya da izlenen aralığın CIDR'i (/8 … /23; 1.16.5). rewatch: izleme süresi
            # baştan — sayaç satırının tarihi bugün olur (kalan süre = birimin izleme süresi)
            local wn
            if [[ "$t" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then wn="$t.0/24"
            elif [[ "$t" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/([89]|1[0-9]|2[0-3])$ ]]; then wn="$t"
            else act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; fi
            grep -qF -x -e "$t" <(cut -d' ' -f1 "$SAYAC_FILE" 2>/dev/null) || { act_out 1 "$(m "$M_A_NOREC" "$wn")"; return; }
            cnt_del_prefix "$t"
            if [ "$name" = forget ]; then
                log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_FORGOT" "$wn")")"
                ev manual_forget "$wn" "by=\"$AG_BY\""
                act_out 0 "$(m "$M_A_FORGOT" "$wn")"
            else
                cnt_add "$t $TODAY"
                log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_REWATCHED" "$wn")")"
                ev manual_rewatch "$wn" "by=\"$AG_BY\""
                act_out 0 "$(m "$M_A_REWATCHED" "$wn")"
            fi ;;
        unban)
            { [[ "$t" =~ $CIDR4_RE ]] && cidr_range "$t"; } || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            case "$BLAYER" in ""|temp|perm) ;; *) act_out 2 "$(m "$M_BAD_TARGET" "$BLAYER")"; return ;; esac
            line=$(deny_line "$t")
            # aynı aralıkta kalıcı satır (csf.deny; eklentinin ya da lfd NETBLOCK gibi başkasının) ve geçici ban (csf.tempban) birlikte
            # olabilir. Önce csf.deny satırı seçiliyordu: panelde "geçici · 53 dk kaldı" yazan elle banın "Banı kaldır"ı lfd'nin kalıcı
            # satırını silip geçici banı bırakıyordu (WSL CSF 16.33, 2026-11-29). Katman verilmemişse ve ikisi de varsa hiçbiri kalkmaz
            local tbp=0 msg; tb_present "$t" && tbp=1
            if [ -z "$BLAYER" ] && [ -n "$line" ] && [ "$tbp" = 1 ]; then act_out 1 "$(m "$M_A_TWO" "$t")"; return; fi
            [ "$BLAYER" = temp ] && line=""
            [ "$BLAYER" = perm ] && tbp=0
            if [ -z "$line" ] && [ "$BLAYER" != temp ] && grep -qF "|s=$t # csf_autogroup:" "$DENY_FILE" 2>/dev/null; then   # kısmi ban
                file_drop_locked "$DENY_FILE" "|s=$t # csf_autogroup:" || { act_out 1 "$(m "$M_A_UNBANFAIL" "$t" "csf.deny")"; return; }
                csf_run -r
                SG_N=0; [ "$SINGLES" = 1 ] && sgl_lift "$t"
                log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_PREMOVED" "$t")")"
                ev manual_unban "$t" "by=\"$AG_BY\"" "mode=\"svc\"" "singles=$SG_N"
                msg="$(m "$M_A_PREMOVED" "$t")"; [ "$SG_N" -gt 0 ] && msg="$(m "$M_A_SGLOUT" "$msg" "$SG_N")"
                act_out 0 "$msg"; return
            fi
            UB_RN=0
            if [ -n "$line" ]; then
                unban_full_core "$t" || { act_out 1 "$UB_ERR"; return; }
            elif [ "$tbp" = 1 ]; then
                csf_run -tr "$t"
                tb_present "$t" && { act_out 1 "$(m "$M_A_UNBANFAIL" "$t" "${CSF_OUT%%$NL*}")"; return; }
            else
                act_out 1 "$(m "$M_A_NOTFOUND" "$t")"; return
            fi
            SG_N=0; [ "$SINGLES" = 1 ] && [[ "$t" == */* ]] && sgl_lift "$t"
            log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_UNBANNED" "$t")")"
            ev_ips_of "$t"; ev manual_unban "$t" "by=\"$AG_BY\"" "restored=$UB_RN" "singles=$SG_N" ${REPLY:+"ips=$REPLY"}
            msg="$(m "$M_A_UNBANNED" "$t")"
            [ "$UB_RN" -gt 0 ] && msg="$(m "$M_A_RESTORED" "$msg" "$UB_RN")"
            [ "$SG_N" -gt 0 ] && msg="$(m "$M_A_SGLOUT" "$msg" "$SG_N")"
            act_out 0 "$msg" ;;
        expire)
            # hedef = arayüzün gördüğü gün sayısı; ayar arada değiştiyse işlem yapılmaz
            [ "$t" = "$BLOCK_EXPIRE_DAYS" ] || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            expire_blocks "$AG_BY"
            if [ "$EXP_N" -gt 0 ]; then act_out 0 "$(m "$M_A_EXPIRED" "$EXP_N")"; else act_out 0 "$M_A_EXPNONE"; fi ;;
        ignore|unignore)
            # hedef, Kontrol edilecekler satırının aralığı: /16, /24, duyurulan ya da izin aralığı (/8–/31) ya da tek IP
            # (izinli / yoksayılan saldırgan satırı). Dosyada satırın yazdığı biçimde durur, ign_until aynı metinle eşler.
            [[ "$t" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/([89]|[12][0-9]|3[01]))?$ ]] && cidr_range "$t" \
                || { act_out 2 "$(m "$M_BAD_TARGET" "$t")"; return; }
            local keep=""
            [ -r "$IGNORE_FILE" ] && keep=$(awk -v c="$t" '$1 != c' "$IGNORE_FILE")
            if [ "$name" = unignore ]; then
                ign_until "$t" || { act_out 1 "$(m "$M_A_NOTIGN" "$t")"; return; }
                printf '%s\n' "$keep" | sed '/^$/d' > "$IGNORE_FILE"; IGN_LD=""
                log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_A_UNIGNORED" "$t")")"
                ev manual_unignore "$t" "by=\"$AG_BY\""
                act_out 0 "$(m "$M_A_UNIGNORED" "$t")"; return
            fi
            # geçersiz gün sayısı reddedilir (1.16.39; önce sessizce 30 oluyordu: "400" ya da "abc" yazan 30 günlük susturma alıyordu)
            [[ "$days" =~ ^[0-9]{1,3}$ ]] && [ "$days" -le 365 ] || { act_out 2 "$(m "$M_BAD_DAYS" "$days")"; return 2; }
            local until; if [ "$days" = 0 ]; then until="$IGN_FOREVER"; else until=$(date -d "+$days days" +%Y-%m-%d); fi   # 0 gün = süresiz
            # satır: "hedef bitiş kim başlangıç(epoch)"; süre değiştirilince ilk yoksayma zamanı korunur
            local isince=""; [ -r "$IGNORE_FILE" ] && isince=$(awk -v c="$t" '$1 == c && $4 ~ /^[0-9]+$/ { print $4; exit }' "$IGNORE_FILE")
            [ -n "$isince" ] || isince=$(date +%s)
            { printf '%s\n' "$keep" | sed '/^$/d'; echo "$t $until $AG_BY $isince"; } > "$IGNORE_FILE"; IGN_LD=""
            local itxt; if [ "$days" = 0 ]; then itxt=$(m "$M_A_IGNORED_F" "$t"); else itxt=$(m "$M_A_IGNORED" "$t" "$until"); fi
            log "$(m "$M_A_LOG" "$AG_BY" "$itxt")"
            ev manual_ignore "$t" "by=\"$AG_BY\"" "until=\"$until\""
            act_out 0 "$itxt" ;;
        *)
            act_out 2 "$(m "$M_A_UNKNOWN" "$name")" ;;
    esac
}

# ── Top attacking networks: gruplar + tekiller ASN'e göre ────────────────────
asn_banned() {   # → ASB[ASN numarası] = all | ports | exc · ASB_ORD, ASB_A: eklentinin kuralıyla ŞU AN banlı sağlayıcılar.
    # Kaynak UYGULANMIŞ durum: kural aracına verilen etkin liste ve politika dosyası (cloud_enforce yazar: $CLOUD_DIR/active, ports
    # "p as<N> KİP TCP UDP") ve sağlayıcının liste dosyası; kural kümesi yüklü değilse (duraklatılmış, ipset var ama ag_cloud yok) boş.
    # csf.conf okunmaz: sağlayıcı kodu CSF'in ayarında durmaz (kalmış kod ilk turda eklentinin kuralına taşınır). Kuralın portları tek
    # yerden sorulur: cl_pol / cl_port_closed / cl_svc_closed "as<N>" (kiralık listelerle aynı işlevler)
    # ASBC[numara]=1: kod CSF'in ayarında duruyor ve eklentinin kuralı (henüz) kurulu değil — CSF uyguluyor (güncellemeden sonraki ilk tura
    # kadar; sağlayıcı banı kapalıyken elle yazılmış kod; ipset olmayan sunucu). Kuralı asn_take'in belleğe aldığı eşdeğer kuraldan okunur.
    declare -gA ASB=() ASBC=(); ASB_ORD=""; ASB_A=()
    local k n pk pt pu act a x IFS=$' \t\n'                    # durum çıktısı IFS=, ile çağırır
    if [ "$ENABLED" != 0 ] && [ -r "$CLOUD_DIR/ports" ] && [ -r "$CLOUD_DIR/active" ] &&
       { ! command -v ipset >/dev/null 2>&1 || ag_cloud_set; }; then
        act=$(< "$CLOUD_DIR/active"); act=" ${act//$'\n'/ } "
        while read -r k n pk pt pu; do
            [ "$k" = p ] && [[ "$n" =~ ^as([0-9]+)$ ]] || continue
            a="${BASH_REMATCH[1]}"
            [[ "$act" == *" $n "* ]] && [ -s "$CLOUD_DIR/$n.txt" ] && [ -z "${ASB[$a]:-}" ] || continue
            case "$pk" in all) ASB[$a]=all ;; svc) ASB[$a]=ports ;; exc) ASB[$a]=exc ;; *) continue ;; esac
            ASB_ORD+="$a "; ASB_A+=("$a")
        done < "$CLOUD_DIR/ports"
    fi
    csf_asns
    for x in ${CA_D//,/ } ${CA_P//,/ }; do
        a="${x#AS}"; [ -z "${ASB[$a]:-}" ] || continue
        case ",$CA_D," in *",$x,"*) ASB[$a]=all ;; *) cl_pol "as$a"; [ "$CP_K" = none ] && continue; ASB[$a]=ports ;; esac
        ASBC[$a]=1; ASB_ORD+="$a "; ASB_A+=("$a")
    done
    return 0
}
up_c() { local LC_ALL=C; REPLY="${1^^}"; }   # büyük harf, bayt kuralıyla (Türkçe harf ayarında i → İ olmasın); dış program yok
geo_codes() {    # → GC_D / GC_P = şu an banlı kodlar (boşlukla, büyük harf): her şeyi kapatanlar / yalnız bazı portları kapatanlar.
    # Ülke kodu CSF'in ayarından (CC_DENY / CC_DENY_PORTS), sağlayıcı (AS…) eklentinin uygulanmış kuralından (asn_banned)
    local c a d p IFS=$' \t\n'; GC_D=""; GC_P=""
    if [ "$CONF_OK" = 1 ]; then d="${CONFV[CC_DENY]}"; p="${CONFV[CC_DENY_PORTS]}"; else d=$(conf_val CC_DENY); p=$(conf_val CC_DENY_PORTS); fi
    up_c "$d"; for c in ${REPLY//,/ }; do [[ "$c" =~ ^AS[0-9]+$ ]] || GC_D+="${GC_D:+ }$c"; done
    up_c "$p"; for c in ${REPLY//,/ }; do [[ "$c" =~ ^AS[0-9]+$ ]] || GC_P+="${GC_P:+ }$c"; done
    asn_banned
    for a in "${ASB_A[@]}"; do if [ "${ASB[$a]}" = all ]; then GC_D+="${GC_D:+ }AS$a"; else GC_P+="${GC_P:+ }AS$a"; fi; done
    return 0
}
geo_zone() {     # KOD → REPLY = kodun adres aralığı dosyası (satır başına CIDR): sağlayıcıda eklentinin uygulanmış listesi, ülkede CSF'in bölge dosyası
    # (eklentinin listesi yoksa — kod CSF'in ayarında duruyor — CSF'in bölge dosyası)
    if [[ "$1" =~ ^AS([0-9]+)$ ]] && [ -r "$CLOUD_DIR/as${BASH_REMATCH[1]}.txt" ]; then REPLY="$CLOUD_DIR/as${BASH_REMATCH[1]}.txt"; else REPLY="$CSF_VAR/zone/${1,,}.zone"; fi
}
asn_name() {     # ASNNN → REPLY = sağlayıcının adı (yerel ağ verisinin ad dizini; yoksa boş)
    if net_q "$1" && [ -n "$REPLY" ]; then REPLY="${REPLY//[|\"\\]/}"; else REPLY=""; fi
}
asn_setn() {     # KOD → REPLY = yüklü aralık sayısı. Sağlayıcı (AS…): eklentinin uygulanmış listesindeki aralık sayısı (liste yoksa 0).
    # Ülke: CSF'in yüklediği küme (cc_xx; -1: ipset yok ya da LF_IPSET=0 — CSF aralıkları küme yerine tek tek kural kurar, bilinmiyor)
    if [[ "$1" =~ ^[Aa][Ss]([0-9]+)$ ]] && [ -r "$CLOUD_DIR/as${BASH_REMATCH[1]}.txt" ]; then REPLY=$(grep -c . "$CLOUD_DIR/as${BASH_REMATCH[1]}.txt" 2>/dev/null); [[ "$REPLY" =~ ^[0-9]+$ ]] || REPLY=0; return 0; fi
    REPLY=-1; command -v ipset >/dev/null 2>&1 || return 0
    [ "$(conf_val LF_IPSET)" = 0 ] && return 0
    REPLY=$(ipset list -t "cc_${1,,}" 2>/dev/null | awk -F': *' '/^Number of entries/ { print $2; f = 1 } END { if (!f) print "x" }')
    [ "$REPLY" = x ] && REPLY=$(ipset list "cc_${1,,}" 2>/dev/null | grep -cE '^[0-9]')   # başlıkta sayı olmayan eski ipset
    [[ "$REPLY" =~ ^-?[0-9]+$ ]] || REPLY=-1
}
pc_ports() {     # SERVİS ",tcp,listesi," ",udp,listesi," → 0: servisin bütün TCP portları ve UDP portları (svc_uports) listelerde
    svc_ports "$1" || return 1
    local p; for p in ${REPLY//,/ }; do port_in "$p" "$2" || return 1; done
    svc_uports "$1"; for p in ${REPLY//,/ }; do port_in "$p" "${3:-,}" || return 1; done
}
port_in() {      # PORT ",liste," → 0: port (ya da "a_b" / "a:b" aralığının tamamı) listede; liste "a:b" aralıkları içerebilir
    local p="${1//_/:}" lo hi x a b
    [[ "$2" == *",$p,"* ]] && return 0
    lo="${p%%:*}"; hi="${p##*:}"; [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || return 1
    for x in ${2//,/ }; do
        a="${x%%:*}"; b="${x##*:}"; [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || continue
        (( lo >= a && hi <= b )) && return 0
    done
    return 1
}
PCV_LO=(); PCV_HI=(); PCV_P=(); PCV_U=(); PCV_C=(); PCV_T=(); PCV_OK=0
pcv_load() {     # eklentinin kısmi banları (csf.deny'de "tcp|in|d=PORTLAR|s=CIDR # csf_autogroup:") → PCV_LO / PCV_HI aralık, PCV_P / PCV_U
    # kapattığı TCP / UDP portları (",80,443,"), PCV_C aralığın yazımı, PCV_T satırın tarihi (epoch; tarihsizse 0). Bir kez okunur.
    [ "$PCV_OK" = 0 ] || return 0; PCV_OK=1
    local l c pt pr
    # aralık başına TCP ve UDP portları birlikte (15 portluk bölünmüş satırlar ve web'in UDP 443 satırı aynı banın parçası)
    local -A pt_t=() pt_u=() pt_d=(); local ord=()
    while IFS= read -r l; do
        [[ "$l" =~ ^(tcp|udp)\|in\|d=([0-9,_:]+)\|s=([0-9./]+)[[:space:]] ]] || continue
        pr="${BASH_REMATCH[1]}"; pt="${BASH_REMATCH[2]}"; c="${BASH_REMATCH[3]}"
        [ -n "${pt_t[$c]+x}${pt_u[$c]+x}" ] || ord+=("$c")
        if [ "$pr" = udp ]; then pt_u[$c]+="${pt//_/:},"; else pt_t[$c]+="${pt//_/:},"; fi
        [ -z "${pt_d[$c]}" ] && [[ "$l" =~ $RE_DATE ]] && pt_d[$c]="${BASH_REMATCH[1]}"
    done < <(grep -F '# csf_autogroup:' "$DENY_FILE" 2>/dev/null)
    for c in "${ord[@]}"; do
        cidr_range "$c" || continue
        PCV_LO+=("$R_LO"); PCV_HI+=("$R_HI"); PCV_P+=(",${pt_t[$c]}"); PCV_U+=(",${pt_u[$c]}"); PCV_C+=("$c")
        l=0; [ -n "${pt_d[$c]}" ] && l=$(LC_ALL=C date -d "${pt_d[$c]}" +%s 2>/dev/null || echo 0)
        PCV_T+=("$l")
    done
}
part_covers() {  # IP SERVİS → 0: IP'yi kapsayan eklenti kısmi banı servisin bütün portlarını kapatıyor
    local ip="$1" k="$2" i n
    pcv_load
    [ "${#PCV_LO[@]}" -gt 0 ] || return 1
    ip2int "$ip"; n="$REPLY"
    for i in "${!PCV_LO[@]}"; do
        (( PCV_LO[i] <= n && PCV_HI[i] >= n )) && pc_ports "$k" "${PCV_P[i]}" "${PCV_U[i]}" && return 0
    done
    return 1
}
open_count() {   # NOT_DİZİSİ_ADI IP… → REPLY = blok eşiğine sayılan tekil sayısı: kapsama kararı (cov_decide) none ya da open olanlar
    local nm="$1"; local -n NT="$1"; shift
    local ip o=0
    pa "oc · başı"
    cov_prep "$nm" "$@"
    pa "oc · hazırlık"
    for ip in "$@"; do
        cov_decide "$ip" "${NT[$ip]}"
        case "$REPLY" in none|open) o=$((o + 1)) ;; esac
    done
    pa "oc · karar"
    REPLY=$o
}
cover_any() {    # 0: geniş bir engel katmanı var (sağlayıcı banı, etkin kiralık liste, ülke banı) → kapsama denetimine değer
    [ -n "$ASB_ORD" ] || [ "$CLOUD_ON" = 1 ] || [ -n "$(conf_val CC_DENY)$(conf_val CC_DENY_PORTS)" ]
}
declare -A PERM_CLS=()
PERM_CACHE="$(dirname "$SAYAC_FILE")/perm_cls"     # ban geçmişinden önceki sürümlerin "IP servis" önbelleği (yalnız okunur)
# ── İzinli ama saldıran IP'ler (lfd günlüğü) ───────────────────────────────────────────────────────────────────
# Gerçek lfd ile ölçüldü (CSF 16.33): izinli/yoksayılan IP için lfd ya banlar ama ban işlemez ("… from IP … - *Blocked in
# csf* …"; csf.allow ve Include'ları, aralık da olsa, IGNORE_ALLOW=0) ya da hiç banlamaz ve her denemeyi "… from IP - ignored"
# diye yazar (IGNORE_ALLOW=1, csf.ignore IP/aralık, csf.rignore). Geçici ban 12 saatte düştüğü için kaynak ban kaydı değil
# günlük: pencerede değişmiş bütün lfd.log* (döndürme biçiminden bağımsız). Döndürülmüş dosyaların gün özeti önbellekte.
declare -A CLSM=()
srv_tz() {       # → TZN = sunucunun saat dilimi adı (IANA, ör. Europe/Istanbul; bulunamazsa boş), TZO = şu anki farkı (saniye)
    # Kaynak sırası: TZ ortam değişkeni, sonra /etc/localtime bağlantısı (WSL AlmaLinux 9'da ölçüldü: ".../zoneinfo/Europe/Istanbul",
    # timedatectl ile aynı). Ad yoksa panel sabit farkı kullanır (yaz saati geçişinde bir saat kayabilir).
    local z o
    z="${TZ#:}"; z="${z#/usr/share/zoneinfo/}"
    if [ -z "$z" ]; then z=$(readlink -f /etc/localtime 2>/dev/null); z="${z#*zoneinfo/}"; fi
    z="${z#posix/}"; z="${z#right/}"
    [[ "$z" =~ ^[A-Za-z]+(/[A-Za-z0-9_+-]+)*$ ]] || z=""
    TZN="$z"
    o=$(date +%z 2>/dev/null)
    if [[ "$o" =~ ^([+-])([0-9]{2})([0-9]{2})$ ]]; then TZO=$(( 10#${BASH_REMATCH[2]} * 3600 + 10#${BASH_REMATCH[3]} * 60 )); [ "${BASH_REMATCH[1]}" = - ] && TZO=$(( -TZO ))
    else TZO=0; fi
}
cls_map() {      # stdin "anahtar|sebep" → CLSM[anahtar] = servis (tek awk; IP başına süreç açılmaz)
    local k c
    while IFS='|' read -r k c; do [ -n "$k" ] && CLSM[$k]="$c"; done < <(LC_ALL=C awk -F'|' "$AWK_CLS"' { k = $1; r = substr($0, length($1) + 2); print k "|" cls(r) }')
}
aa_trig() {      # → REPLY = lfd'nin hatalı giriş eşikleri, awk'a verilecek biçimde: "iv=SANİYE all=N" (LF_TRIGGER > 0: bütün uygulamalar
    # birlikte sayılır) ya da "iv=SANİYE sshd=N ftpd=N …" (uygulama başına). lfd.pl 16.33'ten ölçüldü: sayım penceresi LF_INTERVAL
    # (60'tan küçükse 300), eşik LF_TRIGGER ya da uygulamanın LF_* ayarı (cpanel / whm / webmail → LF_CPANEL).
    local iv k v out
    iv=$(num "$(conf_val LF_INTERVAL)"); [ "$iv" -ge 60 ] || iv=300
    out="iv=$iv"; v=$(num "$(conf_val LF_TRIGGER)")
    if [ "$v" -gt 0 ]; then out+=" all=$v"
    else for k in SSHD FTPD HTACCESS CXS MODSEC BIND SUHOSIN CPANEL SMTPAUTH EXIMSYNTAX QOS SYMLINK POP3D IMAPD; do out+=" ${k,,}=$(num "$(conf_val "LF_$k")")"; done; fi
    REPLY="$out"
}
aa_days() {      # DOSYA… → stdout "ip|k|gün|sayı|son|sebep|ilk|eşik" (k: b = banlandı ama izinli olabilir, i = yoksayıldı)
    # eşik (8. alan): b satırında hep 1 (lfd zaten eşikte banlar). i satırında lfd saymaz, her hatalı giriş için bir "- ignored"
    # satırı yazar; burada lfd'nin kendi ölçütü uygulanır: satırlar sayım penceresi (LF_INTERVAL) içinde eşiğe (aa_trig) ulaştıysa 1
    # ("yoksayılmasaydı lfd banlardı"). Önce tek satır kayıt ve bildirim açıyordu: izinli IP'de eşik beklenirken yoksayılan IP'de tek
    # yanlış şifre bildirim oluyordu (kullanıcı 2026-11-13). Sebebi tanınmayan satır (uygulaması bilinmiyor) eskisi gibi sayılır.
    local AAT; aa_trig; AAT="$REPLY"
    # "*SSH login*" başarılı giriş bildirimidir (LF_SSH_EMAIL_ALERT; izinli IP için "- ignored" ile biter), saldırı değil
    { for f in "$@"; do zcat -f "$f" 2>/dev/null; done; } | LC_ALL=C grep -E '\*Blocked in csf\*| - ignored[[:space:]]*$' | LC_ALL=C grep -vF '*SSH login*' |
    LC_ALL=C awk -v trig="$AAT" "$AWK_LFD"'
        BEGIN { n = split(trig, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, "="); TG[b[1]] = b[2] + 0 } }
        function app(r) {      # lfd sebep metni → uygulama (RegexMain.pm 16.33)
            if ("all" in TG) return "all"
            if (r ~ /cxs mod_security/) return "cxs"; if (r ~ /mod_security/) return "modsec"
            if (r ~ /Failed SSH login/) return "sshd"; if (r ~ /Failed FTP login/) return "ftpd"
            if (r ~ /Failed web page login/) return "htaccess"; if (r ~ /Failed cPanel login/) return "cpanel"
            if (r ~ /Failed SMTP AUTH login/) return "smtpauth"; if (r ~ /Exim syntax errors/) return "eximsyntax"
            if (r ~ /POP3/) return "pop3d"; if (r ~ /IMAP/) return "imapd"; if (r ~ /^bind /) return "bind"
            if (r ~ /Suhosin/) return "suhosin"; if (r ~ /mod_qos/) return "qos"; if (r ~ /symlink/) return "symlink"
            return "" }
        { ts = lfd_t($0); if (ts <= 0) next
          g = lfd_msg($0); if (g == "") next
          ip = lfd_ip(g); if (ip == "") next          # aralık banı satırı (NETBLOCK) tek IP değil
          k = (g ~ / - ignored[ \t]*$/) ? "i" : "b"; d = strftime("%Y%m%d", ts)
          r = g; sub(/ (from|by) [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+.*$/, "", r); gsub(/\|/, " ", r)
          K = ip "|" k "|" d; N[K]++; if (ts >= T[K]) { T[K] = ts; R[K] = r }; if (!(K in T0) || ts < T0[K]) T0[K] = ts
          if (k == "b") H[K] = 1
          else { ap = app(r)
                 if (ap == "" || !(TG[ap] > 0)) H[K] = 1     # uygulama tanınmadı ya da eşiği csf.conf içinde yok: ölçüt bilinmiyor, gizlenmez
                 else { q = ip SUBSEP ap; QT[q, ++QN[q]] = ts } } }
        # pencere sayımı sonda, zamana göre sıralı: satırlar dosyada her zaman artan sırada olmayabilir (birden çok dosya, test verisi)
        END { for (q in QN) { split(q, qa, SUBSEP); n = QN[q]; delete A; for (i = 1; i <= n; i++) A[i] = QT[q, i]; n = asort(A); h = 1
                  for (i = 1; i <= n; i++) { while (A[i] - A[h] > TG["iv"]) h++
                      if (i - h + 1 >= TG[qa[2]]) H[qa[1] "|i|" strftime("%Y%m%d", A[i])] = 1 } }
              for (K in N) print K "|" N[K] "|" T[K] "|" R[K] "|" T0[K] "|" (H[K] + 0) }'
}
AA_IP=(); AA_K=(); AA_N=(); AA_T=(); AA_R=(); AA_W=(); AA_F=(); AA_T0=()
allow_atk_load() {  # SINCE_EPOCH → AA_* (IP başına: k, olay sayısı, son zaman, son sebep, izin kaydı indisi, tam izin mi, ilk zaman)
    # Yalnız "ban işlemiyor"u gösteren kayıtlar: b → IP bütün portlara izin veren bir listede (csf.allow ve Include'ları, GLOBAL_ALLOW,
    # geçici izin, dyndns; tek portluk izin satırı ve sunucunun kendi IP'si değil); i → her zaman (lfd hiç banlamadı).
    # Imunify360'ın beyaz listesi CSF'e csf.allow Include'u ile girer (/var/imunify360/files/whitelist/v2/imunify360.txt; sunucuda
    # ölçüldü 2026-10-13): "csf.allow → imunify360.txt" etiketiyle tam izin sayılır. INPUT_imunify360 beyaz liste için CSF'ten
    # önce kabul etmez (yalnız gri/splash/captcha/uzak vekil kümelerini WebShield portlarına); "Imunify:" etiketli kayıtlar
    # (imunify360-agent önbelleği) yalnız etiket için.
    # Sunucunun kendi IP'si: lfd kendi adreslerini her zaman yoksayar (lfd.pl ignoreip, ilk denetim; ölçüldü 16.33) → full=2.
    # Gelişmiş satır yalnız wl_full_idx'in koşullarında tam izindir (tek yönlü satır iki yönlü banı aşmaz). Hiçbir listede olmayan "ignored" kaydının
    # kaynağı lfd'nin sırasıyla aranır (aa_src_resolve): CC_IGNORE, relay listeleri, csf.rignore.
    local since="$1" dir base f sig day0 cache rot=() cur i
    AA_IP=(); AA_K=(); AA_N=(); AA_T=(); AA_R=(); AA_W=(); AA_F=(); AA_S=(); AA_T0=()
    [ -n "$LFD_LOG" ] || return 0
    [ "$WL_LOADED" = 1 ] || load_whitelist
    dir=$(dirname "$LFD_LOG"); base=$(basename "$LFD_LOG"); day0=$(date -d "@$since" +%Y%m%d)
    cache="$(dirname "$SAYAC_FILE")/allowatk.cache"
    while IFS= read -r f; do [ "$f" = "$LFD_LOG" ] || rot+=("$f"); done < <(find "$dir" -maxdepth 1 -name "$base*" -newermt "@$since" -printf '%T@ %p\n' 2>/dev/null | sort -n | cut -d' ' -f2-)
    aa_trig      # 3.: satır biçimi (eşik alanı); eşikler değişince önbellek yeniden kurulur
    sig="3.$( { echo "$REPLY"; for f in "${rot[@]}"; do stat -c '%n %s %Y' "$f" 2>/dev/null; done; } | cksum | cut -d' ' -f1)"
    if [ "${#rot[@]}" -gt 0 ] && { [ ! -r "$cache" ] || [ "$(head -n 1 "$cache")" != "$sig" ]; }; then
        { echo "$sig"; aa_days "${rot[@]}"; } > "$cache.tmp" 2>/dev/null && mv -f "$cache.tmp" "$cache"
    fi
    # yalnız gelen yönde tam izin (ff 3): lfd'nin banları da yalnız gelen yönü kesiyorsa işlemez — geçici ban LF_SELECT=1 ve
    # LF_TRIGGER=0 iken "in" (öteki durumlarda "inout", lfd.pl block), kalıcı ban LF_BLOCKINONLY=1 iken; günlük satırı hangisi
    # olduğunu söylemediği için üçü birden gerekir. Şu an CSF'te olan ban kendi yönüyle ineff_load'da (aa_ineff_rows) sayılır.
    local f3=0
    [ "$(conf_val LF_SELECT)" = 1 ] && [ "$(num "$(conf_val LF_TRIGGER)")" = 0 ] && [ "$(conf_val LF_BLOCKINONLY)" = 1 ] && f3=1
    while IFS='|' read -r AAx AAk AAn AAt AAw AAf AAr AAt0; do
        AA_IP+=("$AAx"); AA_K+=("$AAk"); AA_N+=("$AAn"); AA_T+=("$AAt"); AA_W+=("$AAw"); AA_F+=("$AAf"); AA_R+=("$AAr"); AA_T0+=("${AAt0:-$AAt}")
    done < <({
        wl_ff_lines
        echo "#--"
        { [ "${#rot[@]}" -gt 0 ] && tail -n +2 "$cache" 2>/dev/null; [ -r "$LFD_LOG" ] && aa_days "$LFD_LOG"; } | awk -F'|' -v d0="$day0" -v s="$since" '$3 > d0 || ($3 == d0 && $5 + 0 >= s)'
        aa_ineff_rows "$since"
    } | awk -v f3="$f3" '
        function v4(x,  p) { split(x, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
        !S && $0 == "#--" { S = 1; FS = "|"; next }
        # beyaz liste kayıtları /16 kovalarına (256 kovadan geniş olanlar ayrı): her IP yalnız kendi kovasıyla karşılaştırılır. lfd
        # günlüğündeki her ban satırı burada (binlerce IP) × binlerce izinli servis aralığı sunucuda ~0,7 sn sürüyordu. Seçim aynı:
        # sunucunun kendi adresi (ff 2), yoksa tam izin (ff 1), yoksa herhangi bir kayıt; her birinde en küçük indis.
        !S { lo = $2 + 0; hi = $3 + 0; a = int(lo / 65536); b = int(hi / 65536)
             if (b - a > 256) { nw++; XL[nw] = lo; XH[nw] = hi; XI[nw] = $4 + 0; XF[nw] = $5 + 0 }
             else for (k = a; k <= b; k++) { c = ++BN[k]; BL[k, c] = lo; BH[k, c] = hi; BI[k, c] = $4 + 0; BF[k, c] = $5 + 0 }
             next }
        # ff 3: CSF içinde duran işlemeyen ban (Z, yönüyle ineff_load seçti) ya da lfd banları yalnız gelen yönü kesiyorsa (f3) tam izin
        function pick(ix, fx) { if (fx == 3) fx = (f3 || z) ? 1 : 0; if (fx == 2) { if (h2 < 0 || ix < h2) h2 = ix } else if (fx == 1) { if (h1 < 0 || ix < h1) h1 = ix }; if (h0 < 0 || ix < h0) h0 = ix }
        $1 == "Z" { K = $2 "|b"; ZT[K] = $3 + 0; ZR[K] = $4; next }     # CSF içindeki işlemeyen ban (aa_ineff_rows)
        { K = $1 "|" $2; N[K] += $4; if ($5 >= T[K]) { T[K] = $5; R[K] = $6 }; if (!(K in T0) || $7 + 0 < T0[K]) T0[K] = $7 + 0; if ($8 + 0) HT[K] = 1 }
        END { for (K in ZT) if (!(K in N)) { N[K] = 1; T[K] = ZT[K]; R[K] = ZR[K]; T0[K] = ZT[K] }   # lfd günlüğünde kaydı yoksa
              for (K in N) { split(K, f, "|"); v = v4(f[1]); h2 = -1; h1 = -1; h0 = -1; k = int(v / 65536); z = (K in ZT)
                for (i = 1; i <= BN[k]; i++) if (v >= BL[k, i] && v <= BH[k, i]) pick(BI[k, i], BF[k, i])
                for (i = 1; i <= nw; i++) if (v >= XL[i] && v <= XH[i]) pick(XI[i], XF[i])
                if (h2 >= 0) { hit = h2; full = 2 } else if (h1 >= 0) { hit = h1; full = 1 } else { hit = h0; full = 0 }   # kendi adresi önce
                if (f[2] == "b" && full < 1) continue    # banlandı ve izinli değil: ban işliyor
                if (f[2] == "i" && !(K in HT)) continue  # yoksayıldı ama lfd eşiğine ulaşmadı (aa_days): kayıt da bildirim de yok
                print f[1] "|" f[2] "|" N[K] "|" T[K] "|" hit "|" full "|" R[K] "|" T0[K] } }' | sort -t'|' -k4,4nr | awk -F'|' '!($1 in S) { S[$1] = 1; print }')
    for i in "${!AA_IP[@]}"; do      # listelerde olmayan yoksayma: kaynağı lfd'nin sırasıyla bul
        AA_S[i]=""
        [ "${AA_K[i]}" = i ] && [ "${AA_W[i]}" -lt 0 ] && { aa_src_resolve "${AA_IP[i]}"; AA_S[i]="$REPLY"; }
    done
}
aa_ineff_rows() {  # SINCE_EPOCH → stdout "Z|ip|zaman|sebep": CSF'te banı olan ama bütün portlara izinli (banı işlemeyen, INEFF) IP'ler.
    # Kontrol edilecekler'in "İzinli · Ban işlemiyor" satırı lfd günlüğünden kurulur; izin bandan sonra eklenmişse ya da günlük
    # dönmüşse o satır yoktu ve yalnız IP kartı "ban işlemiyor" diyordu. lfd'de aynı IP'nin kaydı varsa o kullanılır (sayı ondan).
    # Zaman: geçici banda ekleme anı, kalıcı tekilde satırın sonundaki tarih; pencereden (REVIEW_DAYS) eski ban satır açmaz.
    local ip t note
    [ "${#INEFF[@]}" -gt 0 ] || return 0
    local -A TB=()
    tb_load
    for ip in "${!TB_IP[@]}"; do [ -n "${INEFF[$ip]+x}" ] && TB[$ip]="${TB_T[${TB_IP[$ip]}]}|${TB_C[${TB_IP[$ip]}]}"; done
    for ip in "${!INEFF[@]}"; do
        if [ -n "${TB[$ip]}" ]; then t="${TB[$ip]%%|*}"; note="${TB[$ip]#*|}"
        elif [ -n "${SINGLE_NOTE[$ip]+x}" ]; then note="${SINGLE_NOTE[$ip]}"
            # satırın sonundaki tarih; yoksa (elle yazılmış, "do not delete") zamanı bilinmez, satır açılmaz: date -d "" hata
            # vermeden bugünü döndürür, ban her gün yeniden "bugün" sayılıp her gün bildirilirdi
            t=""; [[ "$note" =~ $RE_DATE ]] && t="${BASH_REMATCH[1]}"
            if [ -n "$t" ]; then t=$(LC_ALL=C date -d "$t" +%s 2>/dev/null) || t=0; else t=0; fi
        else continue; fi
        [[ "$t" =~ ^[0-9]+$ ]] && [ "$t" -ge "$1" ] || continue
        short_reason "$note" "$ip"; printf 'Z|%s|%s|%s\n' "$ip" "$t" "${REPLY//|/ }"
    done
}
AA_SRC_Q=0
# lfd'nin DNS istemeyen yoksayma listeleri — TEK KAYNAK (1.16.75): CC_IGNORE (ülke / ASN; lfd'nin kendi kararı csf_cc_ignore) ve
# relay listesi. Kontrol edilecekler satırı (aa_src_resolve) ve IP kartı (sorgunun "lig" alanı) aynı işlevden; önce kart yalnız
# csf.ignore / GLOBAL_IGNORE / csf.rignore kaynağını biliyordu, satır yedisini.
lfd_ign_list() {    # IP → 0: REPLY = "CC_IGNORE: XX" ya da "RELAYHOSTS: /etc/relayhosts"; 1: yok (REPLY boş)
    local ip="$1"
    REPLY=""
    if grep -q '^CC_IGNORE=' <<< "$CC_LIST"; then
        csf_cc_ignore "$ip"     # lfd'nin kendi kararı (wl_check ile aynı işlev; önce Team Cymru sahip önbelleğine bakıyordu)
        [ -n "${CCI_HIT[$ip]:-}" ] && { REPLY="CC_IGNORE: ${CCI_HIT[$ip]}"; return 0; }
    fi
    [ "$(conf_val RELAYHOSTS)" = 1 ] && grep -qxF "$ip" /etc/relayhosts 2>/dev/null && { REPLY="RELAYHOSTS: /etc/relayhosts"; return 0; }
    REPLY=""; return 1
}
aa_src_resolve() {  # IP → REPLY = lfd'nin yoksayma kaynağı: lfd.pl ignoreip'in sırasıyla (kendi IP'leri ve csf.ignore /
    # GLOBAL_IGNORE beyaz listeden gelir) CC_IGNORE (ülke / ASN), relay listeleri (RELAYHOSTS, DYNDNS_IGNORE ile dyndns),
    # csf.rignore (ters DNS: önce lfd'nin kendi önbelleği csf.dnscache, yoksa sorgu). Bulunamazsa boş. En çok 10 DNS sorgusu/tur.
    local ip="$1" q="${1%.*}" v vals host fwd line
    lfd_ign_list "$ip" && return 0
    if [ "${#RIGNORE[@]}" -gt 0 ]; then
        line=$(LC_ALL=C grep -m1 "^${ip//./\\.}|" "$CSF_VAR/csf.dnscache" 2>/dev/null)
        if [ -n "$line" ]; then                   # ip|ileri çözümlenen ip|ad — lfd ileri doğrulamayı kendi yapmış
            host="${line##*|}"; fwd="${line#*|}"; fwd="${fwd%%|*}"
            host=$(printf '%s' "$host" | LC_ALL=C tr '[:upper:]' '[:lower:]')
            [ -n "$host" ] && [ "$fwd" = "$ip" ] && rig_pat "$host" && { REPLY="csf.rignore: $REPLY ($ip = $host)"; return 0; }
        elif [ "$LOOK_INIT" = 1 ] && [ "$AA_SRC_Q" -lt 10 ]; then
            AA_SRC_Q=$((AA_SRC_Q + 1)); ptr_lookup "$ip"; host=$(printf '%s' "$REPLY" | LC_ALL=C tr '[:upper:]' '[:lower:]')
            [ -n "$host" ] && rig_match "$host" "$ip" && { REPLY="csf.rignore: $REPLY ($ip = $host)"; return 0; }
        fi
    fi
    REPLY=""; return 1
}
rig_pat() {      # HOST(küçük harf) → 0: bir csf.rignore kaydıyla eşleşiyor (REPLY = kayıt); ileri doğrulama yapılmaz
    local d re
    for d in "${RIGNORE[@]}"; do
        d=$(printf '%s' "$d" | LC_ALL=C tr '[:upper:]' '[:lower:]'); re="${d}\$"
        if [ "$1" = "$d" ] || { [[ "$d" == *.* ]] && [[ "$1" =~ $re ]]; }; then REPLY="$d"; return 0; fi
    done
    REPLY=""; return 1
}
# Günlük satırının günü (awk işlevi dk(); since/cy/cm değişkenleriyle): exim/ISO "2026-10-20 …", login_log "[2026-10-20 …",
# syslog "Oct 20 …" (yıl yok: bu yıl, ay ileride ise geçen yıl), Apache "[Tue Oct 20 … 2026]", nginx "2026/10/20 …", eski
# login_log "[10/20/2026:…". acct_build kullanır.
AWK_DK='
                # DİKKAT: bu işlev başka awk programlarının başına eklenir; kullandığı her dizi YEREL olmalı (parametre listesinde).
                # 1.16.61-62: split(a, P, …) genel P dizisine yazıyordu, acct_build posta servisini (smtp / mread) aynı adlı dizide
                # tutuyordu → ModSecurity / cPanel biçimli her satır servisleri siliyordu (lin: ban penceresinin önerisi hep boş)
                function dk(   a, m, y, dp, da, di) {       # satırın günü YYYYMMDD; tanınmazsa 0 (sayılır)
                    if (!DK_MOI) { DK_MOI = split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", da, " "); for (di = 1; di <= 12; di++) DK_MO[da[di]] = di }
                    if (match($0, /^\[?[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/)) { a = substr($0, RSTART, RLENGTH); sub(/^\[/, "", a); gsub(/-/, "", a); return a + 0 }
                    if ($0 ~ /^[A-Z][a-z][a-z] +[0-9]+ [0-9]/) { m = DK_MO[substr($0, 1, 3)]; y = cy; if (m > cm + 0) y--; return y * 10000 + m * 100 + $2 }
                    if (match($0, /^\[[A-Z][a-z][a-z] [A-Z][a-z][a-z] +[0-9]+ [0-9:.]+ [0-9][0-9][0-9][0-9]\]/)) {
                        a = substr($0, RSTART + 1, RLENGTH - 2); split(a, dp, / +/); return dp[5] * 10000 + DK_MO[dp[2]] * 100 + dp[3] }
                    if (match($0, /^[0-9][0-9][0-9][0-9]\/[0-9][0-9]\/[0-9][0-9] /)) { a = substr($0, 1, 10); gsub(/\//, "", a); return a + 0 }
                    if (match($0, /\[[0-9][0-9]\/[0-9][0-9]\/[0-9][0-9][0-9][0-9]:/)) { a = substr($0, RSTART + 1, 10); split(a, dp, "/"); return dp[3] * 10000 + dp[1] * 100 + dp[2] }
                    return 0
                }
'
acct_files() {   # [csf.conf ANAHTARI …] → ACCT_FL = okunacak günlükler (bugünkü + REVIEW_DAYS içinde döndürülmüşler), ACCT_LB = asıl
    # dosya adları. Varsayılan posta günlükleri. Döndürülmüş kopya yanında (secure-YYYYMMDD, exim_mainlog-YYYYMMDD.gz) ya da
    # cPanel'in arşivinde (/usr/local/cpanel/logs/archive/login_log-AA-YYYY.gz: cPanel günlüklerini boyutla döndürür).
    local f r k dir base since=$(( $(date +%s) - REVIEW_DAYS * 86400 ))
    # liste boşlukla birleştirilip aranır: çağıranın IFS'i değişikse (tur / durum çıktısının bazı adımları) "zaten listede" denetimi
    # tutmuyor, POP3D_LOG ile IMAPD_LOG aynı dosyayken günlük İKİ KEZ okunuyordu → posta okuma denemeleri iki katı sayılıyordu (lin
    # 1.16.63: aynı hesap bir kurulumda 6, sonrakinde 3 hatalı giriş; ölçüldü: IFS satır sonu / virgül / boru iken 2 yerine 3 dosya)
    local IFS=$' \t\n'
    ACCT_FL=(); ACCT_LB=()
    [ $# -gt 0 ] || set -- SMTPAUTH_LOG POP3D_LOG IMAPD_LOG
    for k in "$@"; do for f in $(conf_val "$k"); do
        [ -n "$f" ] && [ -r "$f" ] || continue
        [[ " ${ACCT_FL[*]} " == *" $f "* ]] && continue
        dir=$(dirname "$f"); base=$(basename "$f"); ACCT_FL+=("$f"); ACCT_LB+=("$base")
        while IFS= read -r r; do [ -r "$r" ] && [[ " ${ACCT_FL[*]} " != *" $r "* ]] && { ACCT_FL+=("$r"); ACCT_LB+=("$base"); }; done \
            < <(find "$dir" "$dir/archive" -maxdepth 1 -name "$base[-.]*" -newermt "@$since" 2>/dev/null | sort)
    done; done
    [ ${#ACCT_FL[@]} -gt 0 ]
}
ACCT_CACHE="$(dirname "$SAYAC_FILE")/denemeler"   # "IP<TAB>JSON<TAB>metin<TAB>web": bütün IP'lerin denemeleri, en çok 10 dakikalık
acct_all() {     # → ACCTM[IP] = JSON [{"s":servis,"u":hesap/hedef,"n":deneme(,"i":kural)(,"p":"smtp,mread" posta servisi)}]; ACCTT[IP] = "servis:a (2), b (1)" parçaları,
    # ACCTW[IP] = "kural:site /adres (n)" parçaları (ayıraç \036). Bir IP'nin günlüklerde neyi denediği, lfd'nin saydığı satırlardan
    # (CSF 16.33 RegexMain.pm ifadeleri; hesabı lfd de aynı yerden çıkarır):
    #   mail  exim "authenticator failed for … [IP]… 535 … (set_id=hesap)"; dovecot "auth failed … user=<hesap>, … rip=IP," (lfd gibi satır başına 1)
    #   ssh   sshd(-session)[pid]: "Failed password|none|keyboard-interactive for (invalid user )hesap from IP", "Invalid|Illegal user
    #         hesap from IP", "User hesap from IP not allowed", pam_unix "authentication failure; … rhost=IP user=hesap"
    #   ftp   pure-ftpd "(?@IP) [WARNING] Authentication failed for user [hesap]"
    #   cp    login_log "[tarih] info [whostmgrd] IP - hesap \"…\" FAILED LOGIN whostmgrd: …" (eski biçim "IP - hesap [tarih] …");
    #         hesap "root · WHM", API anahtarıyla deneme "root · WHM API"
    #   web   ModSecurity "Access denied" (lfd yalnız bunu sayar, "Warning" satırlarını saymaz): [hostname] [uri], kural [id]
    #   htp   web sayfası şifresi (htpasswd): "[client IP] user hesap not found:" / ": authentication failure for", nginx biçimleri
    # Yalnız Kontrol edilecekler penceresi (REVIEW_DAYS): her satırın kendi tarihi (login_log yıllarca döndürülmeyebilir; error_log'da
    # iki tarih biçimi var). Hesabı olmayan satırlar (Did not receive identification…) bilgi taşımaz, sayılmaz. IP+servis başına en çok
    # 10 kayıt (web: kural başına 5). Bütün günlükler tek geçişte, önce sabit sözcüklerle süzülür; sonuç ACCT_CACHE'te 10 dakika.
    # Bu işlev yalnız önbelleği güncel tutar; satırlar acct_need ile, istenen IP'ler için yüklenir (kaba kuvvet alan sunucuda önbellekte
    # on binlerce IP olur: hepsini her durum isteğinde belleğe almak paneli saniyelerce yavaşlatıyordu, ölçüldü 40.000 IP ≈ 1,5 sn).
    [ -n "$ACCT_DONE" ] && return 0; ACCT_DONE=1
    declare -gA ACCTM=() ACCTT=() ACCTW=() ACCTL=() ACCTS=() ACCTN=()
    local ip now age; printf -v now '%(%s)T' -1
    # tur 10 dakikadan eski önbelleği yeniden kurar; panel ve IP kartı (ACCT_RO=1) yalnız önbellek yoksa ya da 2 saatten eskiyse:
    # büyük günlükte kurmak saniyeler sürer, sayfa beklemesin
    age=$(( now - $(stat -c %Y "$ACCT_CACHE" 2>/dev/null || echo 0) ))
    # eski biçimli önbellek (5. sütun = denenen servisler yok; 1.16.61 öncesi) eskimiş sayılır: güncellemeden sonra panel 2 saate kadar
    # servissiz satır okuyor, ban penceresinin önerisi boş kalıyordu (canlıda ölçüldü). Boş dosya biçimce geçerlidir
    # 1.16.66: 6. sütun (kesilen grupların gerçek sayısı) da biçimin parçası
    local fmt=1; [ -s "$ACCT_CACHE" ] && { LC_ALL=C awk -F'\t' 'NR == 1 { exit !(NF >= 6) }' "$ACCT_CACHE" || fmt=0; }
    if ! [ -f "$ACCT_CACHE" ] || [ "$fmt" = 0 ] || { [ "${ACCT_RO:-0}" != 1 ] && [ "$age" -gt 600 ]; } || [ "$age" -gt 7200 ]; then
        if [ "${ACCT_RO:-0}" = 1 ]; then
            # panel ve IP kartı: kurulum arka planda (istek beklemez, zaman aşımına düşüp her yoklamada yeniden denemez); bu istek
            # var olanı okur, önbellek henüz yoksa denemeler bir sonraki yenilemede gelir
            ( TMPDIR="${TMP_ORIG:-/tmp}"; acct_build ) </dev/null >/dev/null 2>&1 9>&- &     # ana süreçten uzun yaşar: kökü kullanmaz
        else acct_build; fi
    fi
}
acct_build() {   # → ACCT_CACHE'i günlüklerden yeniden kurar (acct_all'ın taraması). Aynı anda tek kurulum (flock; panel ve tur birlikte
    # kurmaya kalkarsa ikincisi atlar), kendi geçici dosyası (iki kurulum aynı dosyayı yarım bırakmasın), eşleşen satır yoksa da
    # (grep 1 döner; pipefail) boş önbellek yazılır: eski sonuç pencereden taşmasın, her istek günlükleri yeniden taramasın
    local ip now tmp="$ACCT_CACHE.tmp.$$"; printf -v now '%(%s)T' -1
    if command -v flock >/dev/null 2>&1; then { exec 6>"$ACCT_CACHE.lock"; } 2>/dev/null && { flock -n 6 || { exec 6>&-; return 0; }; }; fi
        if acct_files SMTPAUTH_LOG POP3D_LOG IMAPD_LOG SSHD_LOG FTPD_LOG CPANEL_LOG MODSEC_LOG HTACCESS_LOG; then
            for ip in "${ACCT_FL[@]}"; do zcat -f "$ip" 2>/dev/null; done |
            { LC_ALL=C grep -F -e 'authenticator failed for' -e 'auth failed' -e 'sshd' -e 'pure-ftpd' -e ' FAILED LOGIN' -e 'Access denied' \
                -e ' not found:' -e 'authentication failure for' -e 'password mismatch, client:' -e 'was not found in' || true; } |
            LC_ALL=C awk -v since="$(date -d "@$(( now - REVIEW_DAYS * 86400 ))" +%Y%m%d)" -v cy="$(date +%Y)" -v cm="$(date +%m)" "$AWK_DK"'
                function tag(t,   p, s) {       # [t "değer"] → değer
                    p = index($0, "[" t " \""); if (!p) return ""
                    s = substr($0, p + length(t) + 3); return substr(s, 1, index(s, "\"") - 1)
                }
                # pr: posta denemesinin servisi (smtp = exim gönderme, mread = dovecot okuma; panelin servis anahtarları); aynı hesap iki
                # serviste denenince sayı birleşir, servisler P dizisinde virgüllü (ban penceresi önerisi: ag.js ipBan)
                function add(ip, s, u, n, id, pr,   k) { sub(/^::ffff:/, "", ip); if (ip == "" || u == "") return; k = ip "\t" s "\t" id "\t" u; N[k] += n
                    if (pr != "" && index("," P[k] ",", "," pr ",") == 0) P[k] = P[k] (P[k] != "" ? "," : "") pr }
                { k = dk(); if (k && k < since + 0) next }
                (p = index($0, "authenticator failed for ")) > 0 {
                    r = substr($0, p)
                    if (match(r, /\[[0-9a-fA-F.:]+\]/)) { ip = substr(r, RSTART + 1, RLENGTH - 2) } else next
                    if (index(r, " 535 ") && match(r, /\(set_id=[^)]*\)/)) add(ip, "mail", substr(r, RSTART + 8, RLENGTH - 9), 1, "", "smtp")
                    next }
                index($0, "auth failed") && match($0, /rip=[0-9a-fA-F.:]+,/) {
                    ip = substr($0, RSTART + 4, RLENGTH - 5)
                    if (!match($0, /user=<[^>]*>/)) next
                    u = substr($0, RSTART + 6, RLENGTH - 7); n = 1
                    add(ip, "mail", u, n, "", "mread"); next }
                / sshd(-session)?\[[0-9]+\]: / {
                    r = $0; sub(/^.* sshd(-session)?\[[0-9]+\]: /, "", r)
                    if (r ~ /^Failed (none|password|keyboard-interactive(\/pam)?) for /) {
                        sub(/^Failed [^ ]+ for /, "", r); sub(/^(invalid|illegal) user /, "", r)
                        split(r, W, " "); if (W[2] == "from") add(W[3], "ssh", W[1], 1, "")
                    } else if (r ~ /^(Invalid|Illegal) user [^ ]* from /) { split(r, W, " "); add(W[5], "ssh", W[3], 1, "")
                    } else if (r ~ /^User [^ ]* from [^ ]+ +not allowed because not listed in AllowUsers/) { split(r, W, " "); add(W[4], "ssh", W[2], 1, "")
                    } else if (r ~ /^pam_unix\(sshd:auth\): authentication failure;/ && match(r, /rhost=[^ ]+/)) {
                        ip = substr(r, RSTART + 6, RLENGTH - 6); if (match(r, /user=[^ ]+/)) add(ip, "ssh", substr(r, RSTART + 5, RLENGTH - 5), 1, "") }
                    next }
                / pure-ftpd(\[[0-9]+\])?: \(\?@[^)]+\) \[WARNING\] Authentication failed for user \[/ {
                    match($0, /\(\?@[^)]+\)/); ip = substr($0, RSTART + 3, RLENGTH - 4)
                    match($0, /for user \[[^]]*\]/); add(ip, "ftp", substr($0, RSTART + 10, RLENGTH - 11), 1, ""); next }
                / FAILED LOGIN/ {
                    if ($0 ~ /^\[[^ ]+ [^ ]+ [^ ]+\] [A-Za-z0-9_]+ \[[A-Za-z0-9_]+\] [^ ]+ - [^ ]+ "[^"]+" FAILED LOGIN/) {
                        sv = $5; gsub(/[][]/, "", sv); ip = $6; u = $8
                        sv = sv == "whostmgrd" ? "WHM" : sv == "cpaneld" ? "cPanel" : sv == "webmaild" ? "Webmail" : sv
                        u = u " · " sv (index($0, "accesshash or API token") ? " API" : "")
                    } else if ($0 ~ /^[^ ]+ - [^ ]* ?\[[^ ]+ [^ ]+\] "[^"]*" FAILED LOGIN/) { ip = $1; u = ($3 ~ /^\[/) ? "" : $3
                    } else next
                    add(ip, "cp", u, 1, ""); next }
                index($0, "ModSecurity:") && index($0, "Access denied") && match($0, /\[(client|remote) [^]]+\]/) {
                    ip = substr($0, RSTART + 1, RLENGTH - 2); sub(/^[a-z]+ /, "", ip); if (ip ~ /^[0-9.]+:[0-9]+$/) sub(/:[0-9]+$/, "", ip)
                    h = tag("hostname"); u = tag("uri"); if (length(u) > 60) u = substr(u, 1, 57) "..."
                    id = tag("id"); if (id == "") id = "unknown"
                    add(ip, "web", (h != "" ? h " " : "") (u != "" ? u : "/"), 1, id); next }
                match($0, /\[(client|remote) [^]]+\] ([A-Za-z0-9]+: )?user [^ ]*( not found:|: authentication failure for)/) {
                    r = substr($0, RSTART, RLENGTH); nw = split(r, W, " "); ip = W[2]; sub(/\]$/, "", ip); if (ip ~ /^[0-9.]+:[0-9]+$/) sub(/:[0-9]+$/, "", ip)
                    for (i = 3; i <= nw; i++) if (W[i] == "user") { u = W[i + 1]; sub(/:$/, "", u); break }
                    add(ip, "htp", u, 1, ""); next }
                / \[error\] .*(password mismatch|was not found in).*, client: / {
                    match($0, /user "[^"]*"/); u = substr($0, RSTART + 6, RLENGTH - 7)
                    match($0, /, client: [^,]+,/); add(substr($0, RSTART + 10, RLENGTH - 11), "htp", u, 1, ""); next }
                END { for (k in N) { split(k, a, "\t"); print a[1] "\t" a[2] "\t" a[3] "\t" N[k] "\t" a[4] "\t" P[k] } }' |
            LC_ALL=C sort -t$'\t' -k1,1 -k2,2 -k3,3 -k4,4rn | LC_ALL=C awk -F'\t' '
                # 6. sutun: sinirdan (10; web kural basina 5) fazla kaydi olan gruplarin GERCEK sayisi ("mail=37,web:1302=9"); ayni sayi
                # JSON da grubun ilk ogesinde "of". Satirda "ve N tane daha" bundan (acct_text, ag.js acctParts); kesilmeyen grupta yok
                function gend() { if (gi && gc > c) { X[gi] = ",\"of\":" gc; tot = tot (tot != "" ? "," : "") gk "=" gc } gi = 0 }
                function out(   i, j) { gend(); if (ip == "") return
                    j = ""; for (i = 1; i <= nj; i++) j = j (i > 1 ? "," : "") J[i] X[i] "}"
                    print ip "\t[" j "]\t" (t != "" ? t : "-") "\t" (w != "" ? w : "-") "\t" (sv != "" ? sv : "-") "\t" (tot != "" ? tot : "-") }
                $1 != ip { out(); ip = $1; nj = 0; split("", X); t = ""; w = ""; g = ""; c = 0; gc = 0; sv = ""; tot = "" }
                # 5. sütun: IP nin denedigi servisler, ban penceresinin anahtarlariyla (TEK ESLEME: posta = P alani smtp / mread, web sayfasi
                # sifresi ve ModSecurity = web, digerleri kendi adi); sayfa siniri (c) burada gecerli degil
                { m = ($2 == "mail") ? $6 : ($2 == "htp" ? "web" : $2); nm = split(m, MM, ",")
                  for (q = 1; q <= nm; q++) if (MM[q] != "" && index("," sv ",", "," MM[q] ",") == 0) sv = sv (sv != "" ? "," : "") MM[q] }
                ($2 "\t" $3) != g { gend(); g = $2 "\t" $3; c = 0; gc = 0; gk = ($2 == "web") ? "web:" $3 : $2; if ($2 != "web") t = t (t != "" ? "\036" : "") $2 ":" }
                { gc++ }
                c < ($2 == "web" ? 5 : 10) {
                    u = $5; gsub(/[[:cntrl:]]/, " ", u); x = u; gsub(/\\/, "\\\\", x); gsub(/"/, "\\\"", x)
                    J[++nj] = "{\"s\":\"" $2 "\",\"u\":\"" x "\",\"n\":" $4 ($2 == "web" ? ",\"i\":\"" $3 "\"" : "") ($6 != "" ? ",\"p\":\"" $6 "\"" : "")
                    if (!c) gi = nj
                    if ($2 == "web") w = w (w != "" ? "\036" : "") $3 ":" u " (" $4 ")"
                    else t = t (c ? ", " : "") u " (" $4 ")"
                    c++ }
                END { out() }' > "$tmp" 2>/dev/null
        else : > "$tmp" 2>/dev/null; fi
    mv -f "$tmp" "$ACCT_CACHE" 2>/dev/null || rm -f "$tmp"
    exec 6>&-    # kilidi bırak (turun sonradan başlattığı süreçler devralmasın)
}
acct_need() {    # IP … → bu IP'lerin satırları ACCTM / ACCTT / ACCTW'ye (önbellekten tek awk geçişi; yüklenmiş olanlar atlanır)
    local ip js tx wb sv tn q=""
    acct_all
    for ip in "$@"; do [ -n "$ip" ] && [ -z "${ACCTL[$ip]}" ] && { ACCTL[$ip]=1; q+="$ip"$'\n'; }; done
    [ -n "$q" ] && [ -s "$ACCT_CACHE" ] || return 0
    ACCT_T=$(stat -c %Y "$ACCT_CACHE" 2>/dev/null || echo 0)   # önbelleğin kurulduğu an (panel: "günlüklerden … okundu")
    while IFS=$'\t' read -r ip js tx wb sv tn; do
        ACCTM[$ip]="$js"; [ "$tx" != "-" ] && ACCTT[$ip]="$tx"; [ "$wb" != "-" ] && ACCTW[$ip]="$wb"
        [ -n "$tn" ] && [ "$tn" != "-" ] && ACCTN[$ip]="$tn"     # sınırdan fazla kaydı olan grupların gerçek sayısı
        [ -n "$sv" ] && [ "$sv" != "-" ] && ACCTS[$ip]="$sv"     # denenen servisler (eski önbellek satırında yok)
    done < <(printf '%s' "$q" | LC_ALL=C awk -F'\t' 'NR == FNR { W[$1] = 1; next } ($1 in W)' - "$ACCT_CACHE")
}
acct_range() {   # LO HI → stdout "ip|servisler": önbellekte denemesi olan, aralıktaki IP'ler (önbelleğin tek geçişi)
    acct_all; [ -s "$ACCT_CACHE" ] || return 0
    LC_ALL=C awk -F'\t' -v lo="$1" -v hi="$2" '$5 != "" && $5 != "-" { split($1, p, "."); v = ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]
        if (v >= lo && v <= hi) print $1 "|" $5 }' "$ACCT_CACHE"
}
acct_text() {    # IP [SEBEP] → REPLY = "denenen posta hesapları: a (2) · denenen SSH kullanıcıları: root (4) · hedef: site /x (3)";
    # sebepte ModSecurity kural numarası varsa (lfd "id:1302", kısa sebep "ModSecurity 1302") web hedefleri yalnız o kuralınkiler
    # 3. parametre SINIR (1.16.66): servis başına en çok o kadar kayıt (bildirim satırı ACCT_ROW; panelin IP tabloları AC_ROW, aynı
    # sayı). Verilmezse önbellekteki bütün kayıtlar (IP kartının Denemeler'i gibi). Gösterilen gerçek toplamdan azsa sona
    # "ve N tane daha" (toplam: ACCTN, yoksa kayıt sayısı) — panelin acctParts'ıyla aynı kural
    local p s k rid="" wt="" out="" wn=0 max="${3:-0}" us=$'\037' e n tot sh i str; local -a PA=() IT=(); local -A SV=() GT=()
    local IFS=$' \t\n'
    acct_need "$1"; REPLY=""
    [ -n "${ACCTM[$1]}" ] || return 0
    for e in ${ACCTN[$1]//,/ }; do GT[${e%%=*}]="${e##*=}"; done
    IFS=$'\036' read -r -a PA <<< "${ACCTT[$1]}"
    for p in "${PA[@]}"; do [ -n "$p" ] && SV[${p%%:*}]="${p#*:}"; done
    # sayı ne demek yazılsın (önce yalnız "(282)"): hesaplarda hatalı giriş satırı, web'de ModSecurity'nin reddettiği istek (ag.js ac_n / ac_nw)
    for s in mail cp ssh ftp htp; do       # panelle aynı sıra (ag.js AC_ORD)
        [ -n "${SV[$s]}" ] || continue; k="M_ACCT_$s"
        IFS="$us" read -r -a IT <<< "${SV[$s]//), /)$us}"
        n=${#IT[@]}; tot="${GT[$s]:-$n}"; sh=$n; [ "$max" -gt 0 ] && [ "$sh" -gt "$max" ] && sh=$max
        str=""; for (( i = 0; i < sh; i++ )); do str+="${str:+, }${IT[i]}"; done
        str=$(sed -E "s/ \(([0-9]+)\)(, |\$)/ (\1 $M_ACCT_N)\2/g" <<< "$str")
        [ "$tot" -gt "$sh" ] && str+=", $(m "$M_ACCT_MORE" "$(( tot - sh ))")"
        out+="${out:+ · }$(m "${!k}" "$str")"
    done
    [[ "$2" =~ (id:|ModSecurity\ )([0-9]+) ]] && rid="${BASH_REMATCH[2]}"
    IFS=$'\036' read -r -a PA <<< "${ACCTW[$1]}"
    # web hedefinde site her yolda yinelenmez ("site /a (3), site /b (2)" → "site: /a (3), /b (2)"; panelin acctParts'ıyla aynı)
    local -A WH=() WC=(); local -a WO=(); local x h r wl=5 wtot=0
    [ "$max" -gt 0 ] && [ "$max" -lt 5 ] && wl=$max
    # sıra panelin acctParts sırası (1.16.74): bütün kurallar arasında çoktan aza, eşitlikte önbellek sırası. Önce önbellek sırasıyla
    # (kural numarası, sonra sayı) alınıyordu: sebepte kural numarası yokken bildirimdeki ilk hedefler panelin satırındakilerden farklıydı
    local -a PS=(); local pn qn j
    for p in "${PA[@]}"; do
        [ -n "$p" ] || continue; pn=0; [[ "$p" =~ \(([0-9]+)\)$ ]] && pn="${BASH_REMATCH[1]}"
        for (( j = ${#PS[@]}; j > 0; j-- )); do
            qn=0; [[ "${PS[j-1]}" =~ \(([0-9]+)\)$ ]] && qn="${BASH_REMATCH[1]}"
            [ "$qn" -ge "$pn" ] && break; PS[j]="${PS[j-1]}"
        done; PS[j]="$p"
    done; PA=("${PS[@]}")
    for p in "${PA[@]}"; do
        [ -n "$p" ] || continue; [ -n "$rid" ] && [ "${p%%:*}" != "$rid" ] && continue
        r="${p%%:*}"; WC[$r]=$(( ${WC[$r]:-0} + 1 ))
        wn=$((wn + 1)); [ "$wn" -le "$wl" ] || continue; x="${p#*:}"
        if [[ "$x" =~ ^([^/\ ][^\ ]*)\ (/.*)$ ]]; then h="${BASH_REMATCH[1]}"; r="${BASH_REMATCH[2]}"; else h="-"; r="$x"; fi
        [ -n "${WH[$h]+y}" ] || WO+=("$h"); WH[$h]+="${WH[$h]:+, }$r"
    done
    for h in "${WO[@]}"; do wt+="${wt:+; }$([ "$h" = "-" ] || printf '%s: ' "$h")${WH[$h]}"; done
    if [ -n "$wt" ]; then
        wt=$(sed -E "s/ \(([0-9]+)\)(, |; |\$)/ (\1 $M_ACCT_NW)\2/g" <<< "$wt")
        for r in "${!WC[@]}"; do wtot=$(( wtot + ${GT[web:$r]:-${WC[$r]}} )); done      # kural başına gerçek sayı (kesildiyse ACCTN)
        [ "$wn" -gt "$wl" ] && wn=$wl
        [ "$wtot" -gt "$wn" ] && wt+="; $(m "$M_ACCT_MORE" "$(( wtot - wn ))")"
        out+="${out:+ · }$(m "$M_ACCT_web" "$wt")"
    fi
    REPLY="$out"
}
aa_ipj() {       # İNDİS … → REPLY = IP listesi JSON'u (izinli saldırganlar: sebep, servis, izin kaydı, kaç kez)
    local i o="" v w q x
    for i in "$@"; do
        v="${CLSM[aa$i]:-other}"
        jstr "${AA_R[i]}"; w="$REPLY"; q="${AA_IP[i]%.*}"
        if [ "${AA_W[i]}" -ge 0 ] 2>/dev/null; then x="${AA_W[i]}"; jstr "${WL_TXT[$x]}${WL_CM[$x]:+ (${WL_CM[$x]})}"; else jstr "${AA_S[i]}"; fi; local al="$REPLY"
        jstr "${OWN_L[$q]}"
        o+="${o:+,}{\"ip\":\"${AA_IP[i]}\",\"host\":\"\",\"why\":$w,\"svc\":\"$v\",\"al\":$al,\"bk\":\"${AA_K[i]}\",\"cnt\":${AA_N[i]},\"full\":${AA_F[i]:-0},\"t\":${AA_T[i]},\"owner\":$REPLY,\"asn\":\"${OWN_A[$q]}\",\"cc\":\"${OWN_C[$q]}\",\"pfx\":\"${OWN_P[$q]}\"}"
    done
    REPLY="$o"
}
perm_cls_load() { # IP … → PERM_CLS: PERMBLOCK alan IP'nin servisi = ban geçmişinde kalıcıya alınmadan önceki son geçici banının
    # servisi; geçici ban kaydı yoksa PERMBLOCK satırındaki tetik ([LF_SSHD] gibi; LF_TRIGGER servis söylemez). Ban geçmişinden önceki
    # sürümlerin önbelleği (perm_cls dosyası) yalnız geçmişte kaydı olmayan IP için okunur, artık yazılmaz.
    local ip k
    [ $# -gt 0 ] || return 0
    for ip in "$@"; do PERM_CLS[$ip]=""; done
    bl_load
    while IFS='|' read -r ip k; do [ -n "${PERM_CLS[$ip]+x}" ] && PERM_CLS[$ip]="$k"; done < <(
        { printf '%s\n' "$@" | sed 's/^/W|/'; printf '%s\n' "$BLV"; } | awk -F'|' "$AWK_CLS"'
            $1 == "W" { W[$2] = 1; next }
            ($1 in W) && $2 == "t" { c = cls($5); if (c != "repeat" && c != "other" && c != "scan" && $3 + 0 >= TS[$1] + 0) { TS[$1] = $3; L[$1] = c } }
            ($1 in W) && $2 == "p" && index($5, "PERMBLOCK") { t = $5; g = ""; while (match(t, /\[LF_[A-Z_]+\]/)) { g = substr(t, RSTART, RLENGTH); t = substr(t, RSTART + RLENGTH) }
                if (g != "") { c = cls(g); if (c != "repeat" && c != "other") G[$1] = c } }
            END { for (ip in W) { r = (ip in L) ? L[ip] : (ip in G) ? G[ip] : ""; if (r != "") print ip "|" r } }')
    if [ -r "$PERM_CACHE" ]; then while read -r ip k; do [ -n "${PERM_CLS[$ip]+x}" ] && [ -z "${PERM_CLS[$ip]}" ] && PERM_CLS[$ip]="$k"; done < "$PERM_CACHE"; fi
    return 0
}
perm_cls() {     # IP → REPLY = PERMBLOCK alan IP'nin lfd günlüğündeki son geçici ban sebebinin servisi ("" bulunamadı)
    # perm_cls_load ile aynı kaynak (önbellek + arşivler dahil bütün lfd günlükleri): tur ve durum ekranı aynı servisi bulur.
    # Turda tekiller önceden topluca yüklenir (perm_cls_preload); burada yalnız yüklenmemiş IP için tek tarama.
    local ip="$1"
    [ -n "${PERM_CLS[$ip]+x}" ] || perm_cls_load "$ip"
    REPLY="${PERM_CLS[$ip]}"
}
perm_cls_preload() { # tekillerin PERMBLOCK olanları → PERM_CLS (tek tarama)
    local ip l=()
    for ip in "${!SINGLE_NOTE[@]}"; do [[ "${SINGLE_NOTE[$ip]}" == *PERMBLOCK* ]] && l+=("$ip"); done
    [ ${#l[@]} -gt 0 ] && perm_cls_load "${l[@]}"
    return 0
}
prov_covmap() {  # "CIDR:TÜR:TCP:SERVİS:UDP" … → PCOV[CIDR]=ASNNN (çağıran local -A PCOV tanımlar)
    # Ban, CSF'in o sağlayıcı için YÜKLEDİĞİ aralıkların içinde kalıyorsa (ipset ile doğrulanır; ASN verisi farklı olabilir)
    # ve sağlayıcı banı bu banın kapattığı her şeyi kapatıyorsa: tam ban için "her şey", kısmi ban için portları listede.
    local IFS=$' \t\n' x c k tp sv up a q="" el ew dt du rf ok pt
    PCOV=(); PCOVW=()      # PCOVW: aralığı içine alan ama bu banın kapattığı her şeyi kapatmayan (1.16.57; çağıran local -A tanımlar)
    pa "pcov · öncesi"; asn_banned; pa "pcov · asn_banned"
    [ ${#ASB_A[@]} -gt 0 ] || [ "$CLOUD_ON" = 1 ] || return 0
    local cx; local -A CPK1=()      # listenin kipi bir kez (satır başına cl_pol değil)
    if [ "$CLOUD_ON" = 1 ]; then for cx in $CLOUD_ACTIVE; do cl_pol "$cx"; CPK1[$cx]="$CP_K"; done; fi
    for x in "$@"; do
        IFS=: read -r c k tp sv up <<< "$x"
        udp_live "$up"; up="$REPLY"                                         # yalnız trafik taşıyan UDP portları (443: HTTP/3 varsa)
        cidr_range "$c" || continue
        el=""; ew=""
        for a in "${ASB_A[@]}"; do
            if [ "${ASB[$a]}" = all ]; then el+="${el:+,}$a"
            elif [ "$k" = partial ] && [ -n "$tp" ]; then
                ok=1; cl_ports_closed "as$a" "$tp" || ok=0                   # sağlayıcının kendi kuralı (seçilen servisler / hariç)
                for pt in ${up//,/ }; do [ "$ok" = 1 ] || break; cl_port_closed "as$a" udp "$pt" || ok=0; done
                [ "$ok" = 1 ] && el+="${el:+,}$a"
            elif [ "$k" != partial ]; then ew+=",w_$a"                          # her şeyi kapatmayan sağlayıcı kuralı tam banın yalnız bir kısmını kapatır
            fi
        done
        # kısmen kapsayan kiralık liste (1.16.57): tam banın aralığını içine alan ama yalnız seçili portları kapatan liste ("Azure yalnız Web")
        if [ "$CLOUD_ON" = 1 ] && [ "$k" != partial ]; then
            for cx in $CLOUD_ACTIVE; do [ "${CPK1[$cx]}" = all ] && el+="${el:+,}c_$cx" || ew+=",w_c_$cx"; done
        fi
        if [ -n "$el" ]; then el+="$ew"; else el="${ew#,}"; fi      # tam kapsayanlar önde, kısmen kapsayanlar (w_) sonra
        # bulut listesi (kendi port listesiyle; yalnız kısmi banlar — tam ban her şeyi kapatır, liste yalnız seçilen portları)
        if [ "$CLOUD_ON" = 1 ] && [ "$k" = partial ] && [ -n "$tp" ]; then
            for cx in $CLOUD_ACTIVE; do
                cl_ports_closed "$cx" "$tp" || continue
                ok=1; for pt in ${up//,/ }; do cl_port_closed "$cx" udp "$pt" || { ok=0; break; }; done; [ "$ok" = 1 ] || continue
                el+="${el:+,}c_$cx"
            done
        fi
        [ -n "$el" ] && q+="$c $R_LO $R_HI $el"$'\n'
    done
    pa "pcov · ban döngüsü"
    [ -n "$q" ] || return 0
    rf=$(mktemp) || return 0
    for a in "${ASB_A[@]}"; do      # sağlayıcının uygulanmış listesi (kural kümesinin kaynağı)
        geo_zone "AS$a"; [ -r "$REPLY" ] && awk -F'[./]' -v a="$a" 'NF >= 4 && $1 ~ /^[0-9]+$/ { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%s %.0f %.0f\n", a, lo, lo + 2 ^ (32 - b) - 1 }' "$REPLY"
    done > "$rf.a"
    if [ "$CLOUD_ON" = 1 ]; then
        for cx in $CLOUD_ACTIVE; do
            [ -r "$CLOUD_DIR/$cx.txt" ] && awk -F'[./]' -v a="c_$cx" 'NF >= 4 { b = (NF == 5 ? $5 : 32); lo = (($1 * 256 + $2) * 256 + $3) * 256 + $4; printf "%s %.0f %.0f\n", a, lo, lo + 2 ^ (32 - b) - 1 }' "$CLOUD_DIR/$cx.txt"
        done >> "$rf.a"
    fi
    pa "pcov · küme okuma"
    sort -k1,1 -k2,2n "$rf.a" > "$rf"; rm -f "$rf.a"; pa "pcov · sıralama"
    # w_ öneki: kısmen kapsayan (PCOVW); önce tam kapsayanlar denenir (dizide önde)
    local wv wt wu
    while read -r c a; do [ -n "$a" ] || continue; wv="${a#w_}"; if [[ "$wv" == c_* ]]; then wv="cloud:${wv#c_}"; else wv="AS$wv"; fi
        # kısmen kapsayanın kuralı değerin içinde ("cloud:azure|svc|80,443|443"; exc'te TCP / UDP açık kalanlar): panel ayarları yüklemeden yazar
        if [[ "$a" == w_c_* ]]; then cl_pol "${a#w_c_}"; PCOVW[$c]="$wv|$CP_K|$CP_T|$CP_U"
        elif [[ "$a" == w_* ]]; then cl_pol "as${a#w_}"; PCOVW[$c]="$wv|$CP_K|$CP_T|$CP_U"
        else PCOV[$c]="$wv"; fi; done < <(printf '%s' "$q" | awk -v rf="$rf" '
        BEGIN { while ((getline l < rf) > 0) { split(l, x, " "); a = x[1]; lo = x[2] + 0; hi = x[3] + 0; n = N[a] + 0
                    if (n && lo <= H[a, n] + 1) { if (hi > H[a, n]) H[a, n] = hi } else { N[a] = ++n; L[a, n] = lo; H[a, n] = hi } } }
        { lo = $2 + 0; hi = $3 + 0; k = split($4, as, ",")
          # birleşik aralıklar sıralı ve ayrık: ikili arama (1.16.57; önce her ban listenin bütün aralıklarını dolaşıyordu, iç içe tarama)
          for (j = 1; j <= k; j++) { a = as[j]; b = a; sub(/^w_/, "", b); x0 = 1; x1 = N[b] + 0; f = 0
              while (x0 <= x1) { m = int((x0 + x1) / 2); if (L[b, m] <= lo) { f = m; x0 = m + 1 } else x1 = m - 1 }
              if (f && H[b, f] >= hi) { print $1, a; next } } }')
    rm -f "$rf"; pa "pcov · eşleme"
}
prov_near() {    # stdin "ip|sebep|asn" → 0: her IP banlı bir sağlayıcıda ya da bulut listesinde ama bazı saldırılar
    # kapalı olmayan portlara (PN_SRC = kapsayanlar, PN_SVC = kapanmayan servisler; panel "port listesine ekleyin" der)
    local IFS=$' \t\n' ip r a k n=0 tcp udp ct lab pl
    ct=""; PN_SRC=""; PN_SVC=""
    pa "pnear · başı"
    local -a pnl=(); mapfile -t pnl; cloud_prefill $(printf '%s\n' "${pnl[@]}" | cut -d'|' -f1)
    geo_ips_load $(printf '%s\n' "${pnl[@]}" | cut -d'|' -f1)                   # sağlayıcı banı CSF'in kendi verisinden (cov_decide gibi)
    pa "pnear · cloud_prefill"
    local w
    for ip in "${pnl[@]}"; do
        IFS='|' read -r ip r a <<< "$ip"
        [ -n "$ip" ] || continue
        # IP'yi kapsayan banlı sağlayıcı: CSF'in verisinde bu IP'yi içeren ASN (önce Team Cymru'nun ASN'i alınıyordu; CSF'in o ASN için
        # verisi yoksa ya da Cymru başka ASN diyorsa karar gerçekle uyuşmuyordu)
        a=""; for w in ${GEOI[$ip]}; do [[ "$w" =~ ^AS([0-9]+)$ ]] && [ -n "${ASB[${BASH_REMATCH[1]}]}" ] && { a="${BASH_REMATCH[1]}"; break; }; done
        cls_of "$r"; k="$REPLY"
        pa "pnear · cls_of"
        if [ "$k" = repeat ]; then perm_cls "$ip"; [ -n "$REPLY" ] && k="$REPLY"; fi     # PERMBLOCK: önceki geçici banın servisi
        pa "pnear · perm_cls"
        if [ -n "$a" ] && [ -n "${ASB[$a]}" ]; then
            n=$((n + 1)); [ "${ASB[$a]}" = all ] && continue
            lab="AS$a"; pl="as:as$a"
        elif cloud_has "$ip"; then ct="$CLOUD_ALL"; cloud_label "$REPLY"; lab="$REPLY"; pl="cl:$ct"; n=$((n + 1))
        elif bkl_has "$ip"; then n=$((n + 1)); continue                 # CSF blok listesi: gelen her port zaten kapalı
        else return 1; fi
        [[ ", $PN_SRC, " == *", $lab, "* ]] || PN_SRC+="${PN_SRC:+, }$lab"
        # sağlayıcının port listesi bu servisi kapatmıyorsa kiralık liste kapatıyor olabilir (ikisi birden geçerli)
        if [[ "$pl" == as:* ]] && ! cl_svc_closed "${pl#as:}" "$k" && cloud_has "$ip" && cl_any_closed "$CLOUD_ALL" "$k"; then continue; fi
        if { [[ "$pl" == as:* ]] && ! cl_svc_closed "${pl#as:}" "$k"; } || { [[ "$pl" == cl:* ]] && ! cl_any_closed "${pl#cl:}" "$k"; }; then case "$k" in other|repeat|scan) ;; *) [[ ",$PN_SVC," == *",$k,"* ]] || PN_SVC+="${PN_SVC:+,}$k" ;; esac; fi
        pa "pnear · kapsama"
    done
    [ "$n" -gt 0 ] && [ -n "$PN_SVC" ]
}
ev_ipsrc() {     # OLAY_SATIRI → stdout "ip|sebep|asn" (olaydaki IP listesinden)
    printf '%s\n' "$1" | awk "$AWK_EVO"'{ EVR = $0
        while (ev_obj()) {
            o = EVO; ip = EVIP; w = ev_why(o)
            a = ""; if (match(o, /"asn":"[0-9]*"/)) a = substr(o, RSTART + 7, RLENGTH - 8)
            gsub(/\|/, " ", w); print ip "|" w "|" a } }'
}
declare -A CLB_S=()   # bütün banları bulut listesinde kalan sağlayıcılar → kaynak (asn_top doldurur)
declare -A AWHY=()    # sağlayıcı → en sık ban sebebi (tekil ban notlarından; asn_top doldurur)
CLB_A=()
asn_top() {      # [N] [evidence|blocks] → ASN_TOP satırları: "ASN|KURUM|CC|grup|blok|tekil|cc_deny(0/1)|bulutta|bulut listesi"
    # Sıralama saldırı kanıtına göre: kendi grup banlarımız + tekil banlar (lfd'nin yakaladıkları).
    # csf.deny'deki başka kaynaklı bloklar (elle / başka araç) gösterilir ama sıralamaya girmez.
    local -A G=() B=() T=() NM=() CC=() IS_AG=() DEN=() M=() IS_M=() CCOV=() CV=() CVS=() SCL=() PBC=() SVN=() SEP=() LA=()
    local c i p a qf k src ptl ptu sv pb rp=()
    if [ "${3:-}" = reuse ] && [ -n "${ASN_ROWS_SET:-}" ]; then asn_top_sort "${1:-10}" "${2:-evidence}"; return 0; fi
    pa "asn · öncesi"; asn_banned; pa "asn · asn_banned"
    # sayılan tekiller (blok ve şüpheli ağ eşiğiyle aynı pencere): kalıcı tekil penceresindeki (RULE_B24_PERM_WIN) csf.deny
    # tekilleri + ban geçmişinde aynı pencerede geçici banlanmış IP'ler (süresi dolmuş olanlar da: önce yalnız şu an listede
    # duranlar sayılıyor, süresi dolan geçici banlar sağlayıcının sayımından düşüyordu). Geçici kaydın notuna lfd biçiminde
    # tarihi eklenir: son ihlal zamanı (SEP) tekillerle aynı yoldan okunur.
    local -A ASG=()
    for c in "${!SINGLE_NOTE[@]}"; do [ -n "${OLD_SGL[$c]+x}" ] || ASG[$c]="${SINGLE_NOTE[$c]}"; done
    pa "asn · tekiller"; bl_load; pa "asn · bl_load"
    while IFS='|' read -r c k; do [ -n "${ASG[$c]+x}" ] || [ -n "${DENY_IP[$c]+x}" ] || ASG[$c]="$k"; done < <(printf '%s\n' "$BLV" |
        LC_ALL=C awk -F'|' -v cut=$(( $(date +%s) - RULE_B24_PERM_WIN * 86400 )) '$2 == "t" && $3 + 0 >= cut && $3 + 0 >= T[$1] + 0 { T[$1] = $3; R[$1] = $5 }
            END { for (i in T) print i "|" R[i] " - " strftime("%a %b %e %H:%M:%S %Y", T[i]) }')
    pa "asn · ban geçmişi tekilleri"
    # tekillerin saldırdığı servis bir kez (PERMBLOCK: lfd günlüğündeki önceki geçici ban; hepsi tek taramada). Kapsama kararıyla
    # (cov_prep) aynı ortamda: LC_ALL=C (sebepler ASCII; UTF-8 harf ayarında awk ~2 kat yavaş, çıktı aynı — ölçüldü)
    while read -r c k; do SCL[$c]="$k"; [ "$k" = repeat ] && rp+=("$c"); done < <(for c in "${!ASG[@]}"; do printf '%s|%s\n' "$c" "${ASG[$c]}"; done | LC_ALL=C awk -F'|' "$AWK_CLS"'{ print $1, cls($2) }')
    pa "asn servis sınıfı"; pc "asn tekil" "${#ASG[@]}"
    perm_cls_load "${rp[@]}"
    for c in "${rp[@]}"; do [ -n "${PERM_CLS[$c]}" ] && SCL[$c]="${PERM_CLS[$c]}"; done
    pa "asn PERMBLOCK servisi"
    while read -r c k; do SEP[$c]="$k"; done < <(for c in "${!ASG[@]}"; do printf '%s|%s\n' "$c" "${ASG[$c]}"; done |
        awk -F'|' '{ n = split($2, a, /[ \t]+/); if (n < 5 || a[n] !~ /^[0-9]{4}$/ || a[n-1] !~ /^[0-9]{2}:[0-9]{2}:[0-9]{2}$/) next
                   m = index("JanFebMarAprMayJunJulAugSepOctNovDec", a[n-3]); if (!m) next
                   split(a[n-1], h, ":"); e = mktime(a[n] " " ((m + 2) / 3) " " a[n-2] " " h[1] " " h[2] " " h[3]); if (e > 0) print $1, e }')
    pa "asn son saldırı zamanı"
    # bulut listesinin kapsadığı tekiller sayılmaz (ihlal ettikleri servis zaten kapalı); ayrıca sayılır. Blok banları sayılır:
    # bloğun hangi servis yüzünden konduğu bilinmiyor, liste yalnız kendi portlarını kapatır
    if [ "$CLOUD_ON" = 1 ] && qf=$(mktemp); then
        { for c in "${!ASG[@]}"; do ip2int "$c"; echo "$c $REPLY $REPLY"; done; } > "$qf"
        pa "asn · bulut sorgu dosyası"
        while read -r k src; do CCOV[$k]="$src"; done < <(cloud_cover "$qf")
        rm -f "$qf"
        pa "asn · cloud_cover"
        # tekil ban ancak saldırdığı servisin portları bulut listesinde kapalıysa kapsanmış sayılır (SSH saldırısı web listesiyle kapanmaz)
        local -A CLS_OK=() cl
        for c in "${!ASG[@]}"; do
            [ -n "${CCOV[$c]}" ] || continue
            cl="${SCL[$c]}"
            # CCOV kapsayan BÜTÜN listeler ("a,b"): servisi kapatan ilk liste kalır (CLS_OK = o listenin adı ya da "-")
            [ -n "${CLS_OK[${CCOV[$c]}:$cl]}" ] || { cl_any_closed "${CCOV[$c]}" "$cl" && CLS_OK[${CCOV[$c]}:$cl]="$REPLY" || CLS_OK[${CCOV[$c]}:$cl]=-; }
            if [ "${CLS_OK[${CCOV[$c]}:$cl]}" = - ]; then unset "CCOV[$c]"; else CCOV[$c]="${CLS_OK[${CCOV[$c]}:$cl]}"; fi
        done
    fi
    pa "asn bulut kapsaması"
    for c in "${AGG[@]}"; do IS_AG[$c]=1; done
    for c in "${MANB[@]}"; do IS_M[$c]=1; done                   # elle banlar: listede görünür, kanıt ağırlığı almaz
    for c in "${!ASG[@]}"; do
        p="${c%.*}"; a="${OWN_A[$p]}"; [ -n "$a" ] || continue
        NM[$a]="${OWN_N[$p]}"; CC[$a]="${OWN_C[$p]}"
        if [ -n "${CCOV[$c]}" ]; then CV[$a]=$(( ${CV[$a]:-0} + 1 )); CVS[$a]="${CCOV[$c]}"; continue; fi
        # her şeyi kapatmayan kuralla banlı sağlayıcı: kuralının kapattığı servise yapılan ihlal kapalı (sayılmaz); açık servislere olanlar sayılır
        if [ -n "${ASB[$a]}" ] && [ "${ASB[$a]}" != all ] && cl_svc_closed "as$a" "${SCL[$c]}"; then PBC[$a]=$(( ${PBC[$a]:-0} + 1 )); continue; fi
        T[$a]=$(( ${T[$a]:-0} + 1 )); SVN[$a|${SCL[$c]:-other}]=$(( ${SVN[$a|${SCL[$c]:-other}]:-0} + 1 ))   # saldırılan servis
        [ -n "${SEP[$c]}" ] && (( ${SEP[$c]} > ${LA[$a]:-0} )) && LA[$a]="${SEP[$c]}"                  # son saldırı
    done
    for i in "${!DC_TXT[@]}"; do
        c="${DC_TXT[i]%/*}"; p="${c%.*}"; a="${OWN_A[$p]}"; [ -n "$a" ] || continue
        [ -n "${ASB[$a]}" ] && continue                   # banlı sağlayıcının blok banları zaten ele alınmış (kanıt değil)
        if [ -n "${IS_AG[${DC_TXT[i]}]}" ]; then G[$a]=$(( ${G[$a]:-0} + 1 )); else B[$a]=$(( ${B[$a]:-0} + 1 )); fi
        [ -n "${IS_M[${DC_TXT[i]}]}" ] && M[$a]=$(( ${M[$a]:-0} + 1 ))
        NM[$a]="${OWN_N[$p]}"; CC[$a]="${OWN_C[$p]}"
    done
    pa "asn sayım döngüleri"
    # en sık ban sebebi: lfd notunun "(sshd) Failed SSH login" / "(mod_security) … (id:2008) triggered" kısmı (panel ModSecurity mesajını ekler)
    AWHY=()
    while IFS='|' read -r a k; do AWHY[$a]="$k"; done < <(for c in "${!ASG[@]}"; do p="${c%.*}"; [ -n "${OWN_A[$p]}" ] && printf '%s|%s|%s\n' "${OWN_A[$p]}" "$c" "${ASG[$c]}"; done |
        # lfd ön eki yalnız başta ("lfd: " ya da geçici listedeki "lfd - "): önce [^:]*lfd[^:]*: "lfd - (mod_security) … (id:1206)"
        # satırını "(id:"e kadar siliyordu, panelde "en sık: 1206) triggered" kalıyordu. Sondaki CSF tarihi atılır (1.16.60: ban geçmişinden
        # gelen geçici kaydın notuna son ihlal zamanı için eklenen tarih "en sık" sebebinde görünüyordu; IP'siz csf.deny yorumunda da)
        awk -F'|' "$AWK_DEP"'{ r = why_cut($3, $2); gsub(/["\\]/, " ", r); if (r == "") next
                     C[$1, r]++; if (C[$1, r] > B[$1]) { B[$1] = C[$1, r]; W[$1] = r } } END { for (a in W) print a "|" W[a] }')
    pa "asn en sık sebep"
    # bütün banları bulut listesinde kalan sağlayıcı sıralamaya girmez, "banlı" satırında listeyle görünür
    CLB_A=(); CLB_S=()
    for a in "${!CV[@]}"; do
        [ -z "${ASB[$a]}" ] && [ $(( ${G[$a]:-0} + ${B[$a]:-0} + ${T[$a]:-0} )) -eq 0 ] && { CLB_A+=("$a"); CLB_S[$a]="${CVS[$a]}"; }
    done
    local -A SVS=()
    for k in "${!SVN[@]}"; do a="${k%%|*}"; SVS[$a]+="${SVS[$a]:+,}${k#*|}:${SVN[$k]}"; done   # saldırılan servisler
    ASN_ROWS=$(for a in $(printf '%s\n' "${!G[@]}" "${!B[@]}" "${!T[@]}" | sort -u); do
        # "her şey" banlı sağlayıcı sıralamaya girmez; port listesiyle banlı olan ancak açık servislere saldırı sürüyorsa girer
        [ "${ASB[$a]}" = all ] && continue
        [ -n "${ASB[$a]}" ] && [ $(( ${G[$a]:-0} + ${B[$a]:-0} + ${T[$a]:-0} )) -eq 0 ] && continue
        # alan 7: 1 = port listesiyle banlı (kalan saldırılar açık servislere)
        pb=0; [ -n "${ASB[$a]}" ] && pb=1
        printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$a" "${NM[$a]//|/ }" "${CC[$a]}" "${G[$a]:-0}" "${B[$a]:-0}" "${T[$a]:-0}" \
            "$pb" "${CV[$a]:-0}" "${CVS[$a]:-}" $(( (${G[$a]:-0} - ${M[$a]:-0}) * 4 + ${T[$a]:-0} )) "${SVS[$a]:-}" "${LA[$a]:-0}"
    done | awk -F'|' -v OFS='|' '{   # alan 11: servisler çoktan aza (eşitse ada göre)
        n = split($11, p, ","); for (i = 2; i <= n; i++) { x = p[i]; split(x, xv, ":"); j = i - 1
            while (j > 0) { split(p[j], pv, ":"); if (pv[2] + 0 < xv[2] + 0 || (pv[2] + 0 == xv[2] + 0 && pv[1] > xv[1])) { p[j + 1] = p[j]; j-- } else break }
            p[j + 1] = x }
        o = ""; for (i = 1; i <= n; i++) o = o (i > 1 ? "," : "") p[i]; $11 = o; print }')
    ASN_ROWS_SET=1
    asn_top_sort "${1:-10}" "${2:-evidence}"
}
asn_top_sort() { # N evidence|blocks → ASN_TOP (asn_top'un hesapladığı ASN_ROWS'tan; durum çıktısı iki sıralamayı tek hesaptan alır)
    ASN_TOP=$(printf '%s\n' "$ASN_ROWS" | awk 'NF' | if [ "$2" = blocks ]; then awk -F'|' '$5 > 0' | sort -t'|' -k5,5nr; else sort -t'|' -k10,10nr -k5,5nr; fi \
         | awk -F'|' -v OFS='|' -v n="$1" 'NR <= n { print $1, $2, $3, $4, $5, $6, $7, $8, $9, $11, $12, $10 }')   # head değil: bkz. SIGPIPE notu; son alan sıralama ağırlığı
}

# ── Imunify360: sunucunun KENDİ kara listesi (scope local, purpose drop) ────
# Yalnız okunur; bundan CSF banı üretilmez. "cloud" (merkezi) liste kullanılmaz.
# Komut ve alanlar sunucuda doğrulandı (Imunify 8.14, 2026-09-27): eski "blacklist ip list"
# kullanımdan kalkıyor, yerine "ip-list local list --purpose drop".
imunify_refresh() {
    local off=0 total=0 out page n tmp last
    IM_R=none; IM_N=0; IM_AGE=0
    [ "$DRY" = 1 ] && return 0
    if [ -z "$IMUNIFY_BIN" ] || [ ! -x "$IMUNIFY_BIN" ]; then rm -f "$IMUNIFY_FILE" "$IMUNIFY_WL_FILE" "$IMUNIFY_FILE.retry"; return 0; fi
    # Liste yalnız panelde gösteriliyor, ban kararına girmiyor; imunify360-agent her çağrıda yavaş
    # açıldığı için her turda değil IMUNIFY_REFRESH_MIN dakikada bir alınır.
    last=$(sed -n 's/^#t|//p' "$IMUNIFY_FILE" 2>/dev/null | awk 'NR == 1')
    # 2 dk pay: liste turun birkaç saniye içinde alınır; payın yokluğunda süre sonraki turda birkaç saniye eksik kalıyor,
    # yenileme bir tur kayıyordu (60 dk ayarı, 15 dk'lık turlarla 75 dk'da bir; sunucuda ölçüldü 2026-11-08)
    if ! rf_forced imu && [[ "$last" =~ ^[0-9]+$ ]] && [ $(( $(date +%s) - last )) -lt $(( IMUNIFY_REFRESH_MIN * 60 - 120 )) ]; then
        IM_R=fresh; IM_AGE=$(( ($(date +%s) - last) / 60 )); return 0
    fi
    # alınamadıysa RF_RETRY_SEC (yenileme süresi daha kısaysa o) dolmadan yeniden denenmez: imunify360-agent cevap vermiyorsa her
    # çağrı zaman aşımına kadar (90 sn, iki liste) bekler; önce bu her turda yineleniyordu
    local rw=$(( IMUNIFY_REFRESH_MIN * 60 - 120 )); [ "$rw" -lt "$RF_RETRY_SEC" ] || rw=$RF_RETRY_SEC
    if ! rf_forced imu && rf_retry_wait "$IMUNIFY_FILE" "$rw"; then IM_R=wait; return 0; fi
    IM_R=fail; date +%s > "$IMUNIFY_FILE.retry"
    # İki liste de SAYFA SAYFA (imu_pages; 1.16.44). Önce izin listesi tek sayfada en çok 1000 kayıt okunuyordu (fazlası sessizce düşüyordu;
    # liste ban kararında kullanılır, bkz. load_whitelist); kara liste toplam sayı (max_count) gelmezse yalnız ilk sayfada kalıyordu.
    # Hata → o listenin eski önbelleği kalır.
    local wtmp="$IMUNIFY_WL_FILE.tmp.$$"
    if imu_pages white "$wtmp"; then mv -f "$wtmp" "$IMUNIFY_WL_FILE"; fi
    rm -f "$wtmp"
    tmp="$IMUNIFY_FILE.tmp.$$"
    imu_pages drop "$tmp" || { rm -f "$tmp"; return 0; }
    total="$IMP_TOTAL"
    IM_N=$(grep -c . "$tmp")
    { echo "#t|$(date +%s)"; echo "#total|$(num "$total")"; cat "$tmp"; } > "$tmp.2" && mv -f "$tmp.2" "$IMUNIFY_FILE" && IM_R=ok
    rm -f "$tmp"
}
imu_pages() {     # AMAÇ(white|drop) DOSYA → DOSYA: white "ip|bitiş|yorum", drop "ip|sebep" satırları; IMP_TOTAL = Imunify'ın toplamı (max_count)
    # Sayfa 500 kayıt; durma: boş sayfa, eksik sayfa, toplama ulaşıldı ya da 20.000 kayıt (sunucuyu yormasın). Komut başarısızsa 1
    local pur="$1" f="$2" off=0 out page n
    IMP_TOTAL=0; : > "$f"
    while :; do
        out=$(timeout 90 "$IMUNIFY_BIN" ip-list local list --purpose "$pur" --by-type ip --limit 500 --offset "$off" --json 2>/dev/null 9>&-) || return 1
        if [ "$pur" = white ]; then
            page=$(printf '%s' "$out" | grep -oE '"max_count": ?[0-9]+|"ip": ?"[^"]*"|"expiration": ?[0-9]+|"comment": ?(null|"[^"]*")' | awk '
                function out() { if (ip != "") print ip "|" ex "|" cm }
                /^"max_count"/  { sub(/^[^0-9]*/, ""); print "#total|" $0; next }
                /^"ip"/         { out(); ip = $0; sub(/^"ip": ?"/, "", ip); sub(/"$/, "", ip); ex = 0; cm = ""; next }
                /^"expiration"/ { ex = $0; sub(/^[^0-9]*/, "", ex); next }
                /^"comment"/    { cm = $0; sub(/^"comment": ?/, "", cm); if (cm == "null") cm = ""; gsub(/^"|"$/, "", cm); gsub(/\|/, "/", cm); next }
                END             { out() }')
        else
            page=$(printf '%s' "$out" | grep -oE '"max_count": ?[0-9]+|"ip": ?"[^"]*"|"comment": ?(null|"[^"]*")' | awk '
                /^"max_count"/ { sub(/^[^0-9]*/, ""); print "#total|" $0; next }
                /^"ip"/        { if (ip != "") print ip "|" r; ip = $0; sub(/^"ip": ?"/, "", ip); sub(/"$/, "", ip); r = "other"; next }
                /^"comment"/   { if (match($0, /[A-Z][A-Z0-9_]{2,}/)) r = substr($0, RSTART, RLENGTH); next }
                END            { if (ip != "") print ip "|" r }')
        fi
        [ "$off" -eq 0 ] && IMP_TOTAL=$(num "$(printf '%s\n' "$page" | sed -n 's/^#total|//p' | awk 'NR == 1')")
        n=$(printf '%s\n' "$page" | grep -cE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\|')
        printf '%s\n' "$page" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\|' >> "$f"
        off=$(( off + 500 ))
        { [ "$n" -lt 500 ] || { [ "$IMP_TOTAL" -gt 0 ] && [ "$off" -ge "$IMP_TOTAL" ]; } || [ "$off" -ge 20000 ]; } && break
    done
    return 0
}
backfill_imunify() { # Imunify IP'lerinin /24'leri için ayrı sorgu bütçesi
    local p n=0
    BF_N=0
    own_can && [ -r "$IMUNIFY_FILE" ] || return 0
    for p in $(grep -v '^#' "$IMUNIFY_FILE" | cut -d'|' -f1 | sed 's/\.[0-9]*$//' | awk '!seen[$0]++'); do
        [ -n "${OWN_L[$p]+x}" ] && continue
        [ "$n" -ge "$IMUNIFY_BACKFILL" ] && break
        owner_lookup "$p.1"; n=$((n + 1))
        own_can || break
    done
    BF_N=$n
}
imunify_top() {  # [N] → IM_TOP satırları "ASN|KURUM|CC|IP sayısı|SEBEP:n,SEBEP:n,…"; IM_TOTAL, IM_KNOWN, IM_T
    local p k v IFS=$' \t\n'
    IM_TOP=""; IM_TOTAL=0; IM_KNOWN=0; IM_T=0
    [ -r "$IMUNIFY_FILE" ] || return 1
    asn_banned
    # tek akış: sahipler "önek|ASN|ülke|ad" (önbellekten yüklenenler), "#--" ayracı, Imunify listesi "ip|sebep" (+ #total, #t)
    pa "im önce"; pc "im sahip önbelleği" "${#OWN_A[@]}"
    # sahipler owners_load'un süzgeciyle doğrudan dosyadan (geçerli, süresi dolmamış), ardından bu süreçte yeni sorulanlar (OWN_NEW,
    # dosyaya tur yazar): sonuncusu geçerli, ASN'si boş dönen kayıt öncekini siler — bellekteki OWN_* ile aynı sonuç. Önce 2.400
    # kayıt bash döngüsüyle yeniden yazdırılıyordu (sunucuda ~0,15 sn)
    local omin=$(( $(date +%s) - OWNER_TTL_DAYS * 86400 ))
    IM_TOP=$( { [ -r "$OWNERS_FILE" ] && awk -F'|' -v min="$omin" '$1 ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?$/ && $5 ~ /^[0-9]+$/ && $5 + 0 >= min + 0 { print $1 "|" $2 "|" $3 "|" $4 }' "$OWNERS_FILE"
               for p in "${!OWN_NEW[@]}"; do printf '%s|%s|%s|%s\n' "$p" "${OWN_A[$p]}" "${OWN_C[$p]}" "${OWN_N[$p]//|/ }"; done
               echo '#--'; cat "$IMUNIFY_FILE"; } | awk -F'|' -v ban=" ${ASB_ORD}" '
        !L { if ($0 == "#--") L = 1; else if ($2 != "") { A[$1] = $2; C[$1] = $3; M[$1] = $4 } else delete A[$1]; next }   # ayraca kadar sahipler
        $1 == "#total" { print "#total|" $2; next }
        $1 == "#t"     { print "#t|" $2; next }
        { p = $1; sub(/\.[0-9]+$/, "", p); if (!(p in A)) next
          a = A[p]; kn++; CN[a]++; NM[a] = M[p]; CC[a] = C[p]; RC[a, $2]++; if (!((a, $2) in RSN)) { RSN[a, $2] = 1; RL[a] = RL[a] SUBSEP $2 } }
        END { print "#known|" kn + 0
              for (a in CN) { if (index(ban, " " a " ")) continue
                  k = split(substr(RL[a], 2), rr, SUBSEP)
                  for (i = 2; i <= k; i++) { x = rr[i]; j = i - 1      # sebepler çoktan aza, ilk 3
                      while (j > 0 && (RC[a, rr[j]] < RC[a, x] || (RC[a, rr[j]] == RC[a, x] && rr[j] < x))) { rr[j + 1] = rr[j]; j-- }
                      rr[j + 1] = x }
                  o = ""; for (i = 1; i <= k && i <= 3; i++) o = o (i > 1 ? "," : "") rr[i] ":" RC[a, rr[i]]
                  print CN[a] "|" a "|" NM[a] "|" CC[a] "|" CN[a] "|" o } }')
    pa "im sahip+liste awk"
    while IFS='|' read -r k v; do
        case "$k" in "#total") IM_TOTAL=$(num "$v") ;; "#t") IM_T=$(num "$v") ;; "#known") IM_KNOWN=$(num "$v") ;; esac
    done < <(printf '%s\n' "$IM_TOP" | grep '^#')
    IM_TOP=$(printf '%s\n' "$IM_TOP" | grep -v '^#' | awk 'NF' | sort -t'|' -k1,1nr -k2,2 | awk -F'|' -v OFS='|' -v n="${1:-10}" 'NR <= n { print $2, $3, $4, $5, $6 }')
    return 0
}
ev_reason() {    # CIDR → REPLY = "3 IP · (sshd) Failed SSH login" (olay kaydından; yoksa boş)
    local id
    # yalnız banın kendi olayı: aynı adresin başka türden kaydı (ban altında ihlal, açık servis) banın sebebi değildir — gerçek CSF
    # denemesinde elle kısmi ban özet mailinde "3 IP · ModSecurity" ile listelendi (IP'ler sonradan gelen ihlal kaydınındı)
    REPLY=$(grep -F "\"cidr\":\"$1\"" "$EVENTS_FILE" 2>/dev/null | grep -E "\"type\":\"($EV_BAN_TYPES)\"" | grep -F '"ips":[{' | tail -n 1 | awk -v f="$M_H_RSUM" "$AWK_EVO"'
        NR == 1 { EVR = $0; n = 0
                  while (ev_obj()) { w = ev_why(EVO); C[w]++; n++ }
                  if (n) { b = ""; bm = 0; for (w in C) if (C[w] > bm) { bm = C[w]; b = w }; printf f, n, b }
                  exit }')
    REPLY="${REPLY/lfd - /}"
    # eski kayıtlarda ModSecurity sebebi yalnız numaralı: mesajı ekle
    if [[ "$REPLY" =~ \(mod_security\)\ mod_security\ \(id:([0-9]+)\)\ triggered ]]; then
        id="${BASH_REMATCH[1]}"; local pre="${REPLY%%(mod_security)*}"
        modsec_msg "$id"; REPLY="${pre}ModSecurity $id${REPLY:+: $REPLY}"
    fi
}
asn_parts() {    # grup blok tekil → "8 grup · 3 tekil · +2 blok başka kaynaklı" (sıfırlar atlanır)
    local out=""
    [ "$1" -gt 0 ] && out+="$(m "$M_DG_PG" "$1")"
    [ "$3" -gt 0 ] && out+="${out:+ · }$(m "$M_DG_PT" "$3")"
    [ "$2" -gt 0 ] && out+="${out:+ · }$(m "$M_DG_PB" "$2")"
    printf '%s' "$out"
}
cron_interval() { # crontab'daki dakika alanı → saniye (bilinmiyorsa 0); [önceden okunmuş alan]
    local c; if [ $# -gt 0 ]; then c="$1"; else c="$(cron_now)"; fi
    case "$c" in
        "*/"*) [[ "${c#*/}" =~ ^[0-9]+$ ]] && echo $(( ${c#*/} * 60 )) || echo 0 ;;
        "*") echo 60 ;;
        *,*)    # dakika listesi (0,15,30,45): en kısa ara, saat dönüşü dahil
            [[ "$c" =~ ^[0-9]+(,[0-9]+)+$ ]] || { echo 0; return; }
            local -a a; local i g m=3600
            IFS=$'\n' read -r -d '' -a a < <(printf '%s\n' ${c//,/ } | sort -n -u; printf '\0')
            [ "${#a[@]}" -gt 1 ] || { echo 3600; return; }
            for (( i = 0; i < ${#a[@]}; i++ )); do
                if [ "$i" -eq 0 ]; then g=$(( 10#${a[0]} + 60 - 10#${a[${#a[@]}-1]} )); else g=$(( 10#${a[i]} - 10#${a[i-1]} )); fi
                [ "$g" -lt "$m" ] && m=$g
            done
            echo $(( m * 60 )) ;;
        [0-9]*) [[ "$c" =~ ^[0-9]+$ ]] && echo 3600 || echo 0 ;;
        *) echo 0 ;;
    esac
}
digest_build() { # → DG_SUBJ, DG_BODY
    local now since k a b line cidr owner n=0 t p u left age iv exp=0 runs perm0="-" pc limit tlimit tc
    now=$(date +%s); since=$(( now - 7 * 86400 ))
    local -A C=()
    if [ -r "$EVENTS_FILE" ]; then
        local d0; d0=$(date -d "$(date -d "@$since" +%Y-%m-%d) 00:00" +%s 2>/dev/null) || d0=$since    # gün kovaları yerel gece yarısından (grafikle aynı)
        while IFS='|' read -r k a; do C[$k]="$a"; done < <(awk -v s="$since" -v d0="$d0" "$AWK_EVC"'
            match($0, /"t":[0-9]+/) { t = substr($0, RSTART + 4, RLENGTH - 4) + 0 } t < s { next }
            match($0, /"type":"[a-z0-9_]+"/) { ty = substr($0, RSTART + 8, RLENGTH - 9)
                # blok olayları grafikteki gibi sayılır: sınıf + adres + gün bir kez (evcls)
                cd = ""; if (match($0, /"cidr":"[0-9.\/]+"/)) cd = substr($0, RSTART + 8, RLENGTH - 9)
                L = evcls(ty, cd)
                if (L != "") { dk = L SUBSEP cd SUBSEP int((t - d0) / 86400); if (!(dk in U)) { U[dk] = 1; g[substr(L, 1, 1)]++ } }
                if (ty == "add24" || ty == "promote" || ty == "temp24" || ty == "warn16" || ty == "warn16t" || ty == "warnpfx" || ty == "skip_wl") next
                if (ty ~ /^manual_/) ty = "manual"     # panelden yapılan işlemler; ayar değişikliği (config) ayrı sayılır
                c[ty]++
                if (ty == "run" && p0 == "" && match($0, /"perm_used":[0-9]+/)) p0 = substr($0, RSTART + 12, RLENGTH - 12) }
            END { for (k in c) print k "|" c[k]; print "perm0|" p0
                  print "add24|" (g["A"] + 0); print "promote|" (g["P"] + 0); print "temp24|" (g["T"] + 0); print "warn16|" (g["W"] + 0); print "skip_wl|" (g["S"] + 0) }' "$EVENTS_FILE")
    fi
    [ -n "${C[perm0]}" ] && perm0="${C[perm0]}"
    limit=$(num "$(conf_val DENY_IP_LIMIT)"); tlimit=$(num "$(conf_val DENY_TEMP_IP_LIMIT)")
    pc=$(deny_count)
    tb_load; tc=$TB_NL                 # turla ve panelle aynı ölçü (lfd'nin sınırı satır sayısıdır)
    DG_SUBJ=$(m "$M_DG_SUBJ" "$(hostname 2>/dev/null || echo "$HOSTNAME")")
    DG_BODY="$(m "$M_DG_HEAD" "$(stamp_text "@$since" day; printf '%s' "$REPLY")" "$(stamp_text "@$now" day; printf '%s' "$REPLY")")$NL$NL"
    local DGH="" hr hi hlab hv hk hcls
    DG_HTML=""
    DG_HSUB="$(hostname 2>/dev/null || echo "$HOSTNAME") · $(stamp_text "@$since" day; printf '%s' "$REPLY") – $(stamp_text "@$now" day; printf '%s' "$REPLY")"
    # yeni sürüm var mı (GitHub; en çok 30 sn, ulaşılamazsa satır eklenmez)
    local br rv to=""
    command -v timeout >/dev/null 2>&1 && to="timeout 30"
    if command -v git >/dev/null 2>&1 && [ -d "$SELF_DIR/.git" ]; then
        br=$(git -C "$SELF_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null)
        if [ -n "$br" ] && [ "$br" != HEAD ] && GIT_TERMINAL_PROMPT=0 $to git -C "$SELF_DIR" fetch --quiet origin "$br" >/dev/null 2>&1 9>&-; then
            rv=$(git -C "$SELF_DIR" show "origin/$br:csf_autogroup.sh" 2>/dev/null | sed -n 's/^VERSION="\([^"]*\)".*/\1/p' | awk 'NR == 1')
            if [ -n "$rv" ] && [ "$rv" != "$VERSION" ] && [ "$(git -C "$SELF_DIR" rev-parse @ 2>/dev/null)" != "$(git -C "$SELF_DIR" rev-parse "origin/$br" 2>/dev/null)" ]; then
                DG_BODY+="$(m "$M_DG_UPD" "$VERSION" "$rv")$NL$NL"
                h_esc "$(m "$M_DG_UPD" "$VERSION" "$rv")"
                DGH+="<tr><td bgcolor=\"#eef2ff\" style=\"background:#eef2ff;border:1px solid #c7d2fe;border-radius:12px;padding:12px 18px;font-family:$H_FONT;font-size:13px;color:#3730a3;\">$REPLY</td></tr>$H_SP"
            fi
        fi
    fi
    DG_BODY+="$(m "$M_DG_COUNTS" "${C[add24]:-0}" "${C[temp24]:-0}" "${C[promote]:-0}" "${C[warn16]:-0}" "${C[skip_wl]:-0}" "${C[manual]:-0}" "${C[config]:-0}")$NL"
    DG_BODY+="$(m "$M_DG_RV" "${C[allow_viol]:-0}" "${C[part_open]:-0}" "${C[under_ban]:-0}")$NL"
    # sağlık kaydı (1.16.18): bu haftanın arıza kayıtları (başlangıç olayları) ve şu an süren arızalar — yalnız varsa
    local hfn=0 hty hact="" hk2 hs2 ha2
    for hty in ${EV_HEALTH_TYPES//|/ }; do [ "$hty" = health_ok ] || hfn=$(( hfn + ${C[$hty]:-0} )); done
    hr_file r
    for hk2 in "$HR_FILE" "$REPLY"; do [ -r "$hk2" ] && while IFS=$'\t' read -r _ _ _ ha2 _ hs2; do [ "$ha2" = 1 ] && hact+="${hact:+, }$hs2"; done < "$hk2"; done
    if [ "$hfn" -gt 0 ] || [ -n "$hact" ]; then
        DG_BODY+="$(m "$M_DG_HR" "$hfn" "${hact:--}")$NL"
        h_esc "$(m "$M_DG_HR" "$hfn" "${hact:--}")"
        DGH+="<tr><td bgcolor=\"#fff7ed\" style=\"background:#fff7ed;border:1px solid #fdba74;border-radius:12px;padding:12px 18px;font-family:$H_FONT;font-size:13px;color:#c2410c;\">$REPLY</td></tr>$H_SP"
    fi
    DG_BODY+="$(m "$M_DG_USAGE" "$pc" "$limit" "$([ "$limit" -gt 0 ] && echo $(( pc * 100 / limit )) || echo 0)" "$perm0")$NL"
    DG_BODY+="$(m "$M_DG_TUSAGE" "$tc" "$tlimit")$NL$NL"
    # HTML: sayılar (yedi hücre) + liste doluluğu
    hr=""; hi=0; IFS='|' read -ra hlab <<< "$M_H_CNT"
    for hv in "${C[add24]:-0}" "${C[temp24]:-0}" "${C[promote]:-0}" "${C[warn16]:-0}" "${C[skip_wl]:-0}" "${C[manual]:-0}" "${C[config]:-0}"; do
        hr+="<td align=\"center\" style=\"padding:12px 4px;width:14%;${hr:+border-left:1px solid #eef0f3;}\"><div style=\"font-size:22px;font-weight:700;$([ "$hi" = 3 ] && [ "$hv" -gt 0 ] && echo 'color:#b45309;')\">$hv</div><div style=\"font-size:11.5px;color:#5f6776;\">${hlab[hi]}</div></td>"
        hi=$((hi + 1))
    done
    DGH+="<tr><td bgcolor=\"#ffffff\" style=\"background:#ffffff;border:1px solid #e6e8ef;border-radius:12px;padding:6px;font-family:$H_FONT;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\"><tr>$hr</tr></table></td></tr>$H_SP"
    h_usage "$pc" "$limit" "$tc" "$tlimit" "$([[ "$perm0" =~ ^[0-9]+$ ]] && echo "$perm0")"; DGH+="$REPLY"
    if [ "${C[allow_viol]:-0}" -gt 0 ] || [ "${C[part_open]:-0}" -gt 0 ] || [ "${C[under_ban]:-0}" -gt 0 ]; then   # kontrol edilecekler (Geçmiş'teki günlük kayıtlar)
        h_esc "$(m "$M_DG_RV" "${C[allow_viol]:-0}" "${C[part_open]:-0}" "${C[under_ban]:-0}")"
        DGH+="<tr><td bgcolor=\"#fffbeb\" style=\"background:#fffbeb;border:1px solid #fde68a;border-radius:12px;padding:12px 18px;font-family:$H_FONT;font-size:13px;color:#92400e;\">$REPLY</td></tr>$H_SP"
    fi
    hr=""
    # yeni grup banları (7 gün): add24 / promote / manual_ban
    DG_BODY+="$M_DG_NEW$NL"
    if [ -r "$EVENTS_FILE" ]; then
        while IFS='|' read -r cidr owner hk; do
            ev_reason "$cidr"; local rs="$REPLY" op="${cidr%/*}"; op="${op%.*}"
            [ -n "$owner" ] || owner="${OWN_L[$op]:-}"       # olay yazılırken sahip bilinmiyorduysa (elle ban) sahip önbelleğinden
            DG_BODY+="   $(printf '%-18s' "$cidr") ${owner:--}${rs:+ · $rs}$NL"; n=$((n + 1))
            hv="M_H_K_$hk"; h_esc "${owner:-—}"; [ -n "$rs" ] && { local ho="$REPLY"; h_esc "$rs"; REPLY="$ho<br><span style=\"font-size:12px;color:#5f6776;\">$REPLY</span>"; }
            hcls="background:#f3f4f6;color:#4b5563;border:1px solid #e6e8ef"
            # ban olayları işlemdir: renksiz rozet (panelin Geçmiş rozetiyle aynı görsel dil)
            hr+="<tr$([ $((n % 2)) = 0 ] && echo ' bgcolor="#f7f8fa" style="background:#f7f8fa;"')><td style=\"padding:8px 8px 8px 18px;font-family:$H_MONO;font-weight:600;\">$cidr</td><td style=\"padding:8px;color:#4b5563;\">$REPLY</td><td align=\"right\" style=\"padding:8px 18px 8px 8px;\"><span style=\"$hcls;border-radius:10px;padding:2px 8px;font-size:11.5px;font-weight:600;white-space:nowrap;\">${!hv:-$hk}</span></td></tr>"
        done < <(awk -v s="$since" "$AWK_EVC"'
            match($0, /"t":[0-9]+/) { t = substr($0, RSTART + 4, RLENGTH - 4) + 0 } t < s { next }
            /"type":"(add24|promote|manual_ban|lfd_netblock)"/ {
                c = ""; o = ""
                if (match($0, /"cidr":"[0-9.\/]+"/)) c = substr($0, RSTART + 8, RLENGTH - 9)
                if (match($0, /"type":"[a-z0-9_]+"/) && evcls(substr($0, RSTART + 8, RLENGTH - 9), c) == "") next     # sayımla aynı küme: elle tek IP banı blok banı değil
                if (match($0, /"owner":"([^"\\]|\\.)*"/)) { o = substr($0, RSTART + 9, RLENGTH - 10); gsub(/\\"/, "\"", o) }
                if (match($0, /"type":"[a-z0-9_]+"/)) ty = substr($0, RSTART + 8, RLENGTH - 9)
                print c "|" o "|" ty }' "$EVENTS_FILE" | tail -n 25)
    fi
    [ "$n" -eq 0 ] && DG_BODY+="$M_DG_NONE$NL"
    if [ -n "$hr" ]; then
        hr="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"font-size:13px;\"><tr><td style=\"$H_TH;padding:10px 8px 6px 18px;\">$M_H_BLOCK</td><td style=\"$H_TH;padding:10px 8px 6px;\">$M_H_OWNER</td><td align=\"right\" style=\"$H_TH;padding:10px 18px 6px 8px;\">$M_H_STATE</td></tr>$hr</table><div style=\"height:8px;\"></div>"
    else h_box "padding:12px 18px 14px;font-size:13px;color:#5f6776;" "$M_H_NONE"; hr="$REPLY"; fi
    h_card "$M_H_NEWT" "$hr"; DGH+="$REPLY"; hr=""; hi=0
    # sağlayıcı banı: CSF'te banlı sağlayıcılar (sıralamalara girmezler) + izinli servislerin durumu
    asn_banned
    local svl="" svf="" stf
    stf="$(dirname "$SAYAC_FILE")/services/status"
    if [ "$SVC_ALLOW" = 1 ] && [ -r "$stf" ]; then
        local sn st se stot=0 slast=0
        while IFS='|' read -r sn st se _; do
            [[ "$st" =~ ^[0-9]+$ ]] && stot=$(( stot + st )); [[ "$se" =~ ^[0-9]+$ ]] && [ "$se" -gt "$slast" ] && slast=$se
        done < "$stf"
        lst_over "$stf" "$SVC_FAIL_DAYS"; svf="$LO_BAD"
        svl=$(m "$M_H_SVC" "$stot" "$([ "$slast" -gt 0 ] && { stamp_text "@$slast"; printf '%s' "$REPLY"; } || echo '—')")
    fi
    local cll=""
    if [ "$CLOUD_BAN" = 1 ] && [ -r "$CLOUD_DIR/status" ]; then
        local cnn ccc cpk
        while IFS='|' read -r cnn ccc hk; do cloud_label "$cnn"; cpk="$REPLY"; cl_text "$cnn"; cll+="${cll:+, }$cpk $ccc ($REPLY)"; done < <(cl_st)
        [ -n "$cll" ] && cll=$(m "$M_DG_CLOUD" "$cll")
    fi
    if [ -n "$ASB_ORD" ] || [ -n "$svl" ] || [ -n "$cll" ]; then
        DG_BODY+="$M_DG_PBH$NL"
        for a in "${ASB_A[@]}"; do
            asn_name "AS$a"; owner="$REPLY"; asn_setn "AS$a"; b="$REPLY"
            cl_text "as$a"; hv="$REPLY"          # sağlayıcının kendi kuralı, panelin satırıyla aynı söz ("kapalı: Web" / "her şey kapalı")
            asn_name "AS$a"; owner="$REPLY"
            DG_BODY+="$(m "$M_DG_PBL" "AS$a" "${owner:0:44}" "$hv$([ "$b" -ge 0 ] && echo " · $([ "$b" -gt 0 ] && echo "$b $M_H_PBR" || echo "$M_H_PBNL")")")$NL"
            h_esc "$owner"; hi=$((hi + 1)); line="$REPLY"; h_esc "$hv"
            hr+="<tr$([ $((hi % 2)) = 0 ] && echo ' bgcolor="#f7f8fa" style="background:#f7f8fa;"')><td style=\"padding:8px 8px 8px 18px;\"><b style=\"font-family:$H_MONO;color:#4338ca;\">AS$a</b> $line</td><td style=\"padding:8px;color:#4b5563;\">$REPLY</td>"
            if [ "$b" -eq 0 ]; then hr+="<td align=\"right\" style=\"padding:8px 18px 8px 8px;color:#b45309;font-weight:600;\">$M_H_PBNL</td></tr>"
            else hr+="<td align=\"right\" style=\"padding:8px 18px 8px 8px;\">$([ "$b" -gt 0 ] && echo "$b" || echo '—')</td></tr>"; fi
        done
        [ -n "$cll" ] && DG_BODY+="   $cll$NL"
        [ -n "$svl" ] && DG_BODY+="   $svl$NL"
        [ -n "$svf" ] && DG_BODY+="   $(m "$M_H_SVCF" "$svf")$NL"
        [ -n "$hr" ] && hr="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"font-size:13px;\"><tr><td style=\"$H_TH;padding:10px 8px 6px 18px;\">$M_H_PROV</td><td style=\"$H_TH;padding:10px 8px 6px;\">$M_H_PBK</td><td align=\"right\" style=\"$H_TH;padding:10px 18px 6px 8px;\">$M_H_PBR</td></tr>$hr</table>"
        if [ -n "$cll" ]; then h_esc "$cll"; h_box "padding:10px 18px 4px;font-size:12.5px;color:#4b5563;${hr:+border-top:1px solid #eef0f3;}" "$REPLY"; hr+="$REPLY"; fi
        if [ -n "$svl" ]; then h_esc "$svl"; h_box "padding:10px 18px 4px;font-size:12.5px;color:#4b5563;${hr:+border-top:1px solid #eef0f3;}" "$REPLY"; hr+="$REPLY"; fi
        if [ -n "$svf" ]; then h_esc "$(m "$M_H_SVCF" "$svf")"; h_box "padding:2px 18px 4px;font-size:12.5px;color:#b45309;font-weight:600;" "$REPLY"; hr+="$REPLY"; fi
        hr+="<div style=\"height:8px;\"></div>"
        h_card "$M_H_PBT" "$hr" "$([ -n "$svf" ] && echo warn)" "$([ -n "$ASB_ORD" ] && echo "$M_H_PBS")"; DGH+="$REPLY"; hr=""; hi=0
        DG_BODY+="$NL"
    fi
    # en çok saldıran ağlar
    DG_BODY+="$M_DG_TOP$NL"
    asn_top 5
    if [ -n "$ASN_TOP" ]; then
        while IFS='|' read -r a owner k b bl line den cl cs sv la aw; do
            DG_BODY+="$(m "$M_DG_TOPL" "AS$a" "${owner:0:44}" "$(asn_parts "$b" "$bl" "$line")")$NL"   # kurum adı ülkeyle bitiyor
            h_esc "$owner"; hi=$((hi + 1))
            hr+="<tr$([ $((hi % 2)) = 0 ] && echo ' bgcolor="#f7f8fa" style="background:#f7f8fa;"')><td style=\"padding:8px 8px 8px 18px;\"><b style=\"font-family:$H_MONO;color:#4338ca;\">AS$a</b> $REPLY</td>"
            hr+="<td align=\"right\" style=\"padding:8px;$([ "$b" -gt 0 ] && echo 'font-weight:600;' || echo 'color:#5f6776;')\">$([ "$b" -gt 0 ] && echo "$b" || echo '—')</td>"
            hr+="<td align=\"right\" style=\"padding:8px;$([ "$line" -gt 0 ] && echo 'font-weight:600;' || echo 'color:#5f6776;')\">$([ "$line" -gt 0 ] && echo "$line" || echo '—')</td>"
            hr+="<td align=\"right\" style=\"padding:8px 18px 8px 8px;color:#5f6776;\">$([ "$bl" -gt 0 ] && m "$M_H_OTHV" "$bl" || echo '—')</td></tr>"
        done <<< "$ASN_TOP"
    else DG_BODY+="$M_DG_NONE$NL"; fi
    if [ -n "$hr" ]; then
        hr="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"font-size:13px;\"><tr><td style=\"$H_TH;padding:10px 8px 6px 18px;\">$M_H_PROV</td><td align=\"right\" style=\"$H_TH;padding:10px 8px 6px;\">$M_H_BLK</td><td align=\"right\" style=\"$H_TH;padding:10px 8px 6px;\">$M_H_SGL</td><td align=\"right\" style=\"$H_TH;padding:10px 18px 6px 8px;\">$M_H_OTH</td></tr>$hr</table><div style=\"height:8px;\"></div>"
    else h_box "padding:12px 18px 14px;font-size:13px;color:#5f6776;" "$M_H_NONE"; hr="$REPLY"; fi
    h_card "$M_H_TOPT" "$hr" "" "$M_H_TOPS"; DGH+="$REPLY"; hr=""; hi=0
    # Imunify360: sunucunun kendi kara listesi
    if imunify_top 5 && [ -n "$IM_TOP" ]; then
        DG_BODY+="$NL$(m "$M_DG_IM" "$IM_TOTAL")$NL"
        while IFS='|' read -r a owner k b line; do
            line="${line//:/ }"; line="${line//,/, }"          # "CAPTCHA_DOS_ALERT 900, WAF 12"
            DG_BODY+="$(m "$M_DG_IML" "AS$a" "${owner:0:44}" "$b" "${line:+ ($line)}")$NL"
            h_esc "$owner"; hi=$((hi + 1)); hv="$REPLY"; h_esc "$line"
            hr+="<tr$([ $((hi % 2)) = 0 ] && echo ' bgcolor="#f7f8fa" style="background:#f7f8fa;"')><td style=\"padding:8px 8px 8px 18px;\"><b style=\"font-family:$H_MONO;color:#4338ca;\">AS$a</b> $hv</td><td align=\"right\" style=\"padding:8px;font-weight:600;\">$b</td><td align=\"right\" style=\"padding:8px 18px 8px 8px;color:#5f6776;font-size:12px;\">$REPLY</td></tr>"
        done <<< "$IM_TOP"
        hr="<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"font-size:13px;\"><tr><td style=\"$H_TH;padding:10px 8px 6px 18px;\">$M_H_PROV</td><td align=\"right\" style=\"$H_TH;padding:10px 8px 6px;\">$M_H_IPS</td><td align=\"right\" style=\"$H_TH;padding:10px 18px 6px 8px;\">$M_H_RSN</td></tr>$hr</table><div style=\"height:8px;\"></div>"
        h_card "$M_H_IMT" "$hr" "" "$(m "$M_H_IMS" "$IM_TOTAL")"; DGH+="$REPLY"; hr=""
    fi
    # süresi dolacak terfi kayıtları
    DG_BODY+="$NL$M_DG_EXP$NL"; local wcx
    while read -r p u; do
        [[ "$p" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3}/[0-9]{1,2})?$ && "$u" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue; wcx=$(watch_cut "$p"); [[ "$u" < "$wcx" ]] && continue   # izleme sınırı (watch_cut): süresi dolan blok listelenmez
        age=$(( (now - $(date -d "$u" +%s)) / 86400 )); watch_days "$p"; left=$(( REPLY - age )); [ "$left" -lt 0 ] && left=0
        [ "$left" -le 14 ] || continue
        local xc="$p.0/24" xp="$p"; [[ "$p" == */* ]] && { xc="$p"; xp="${p%.*}"; }     # aralık anahtarı: CIDR; sahibi ilk bloğununki
        ev_reason "$xc"; local xr="$REPLY" xo="${OWN_L[$xp]}"
        DG_BODY+="$(m "$M_DG_EXPL" "$xc" "$left")${xo:+ · $xo}${xr:+ · $xr}$NL"; exp=$((exp + 1))
        h_esc "${xo}${xo:+${xr:+ · }}${xr}"
        hr+="${hr:+<br>}<span style=\"font-family:$H_MONO;\">$xc</span> <span style=\"color:#5f6776;\">· $(m "$M_H_DAYS" "$left")</span>${REPLY:+<br><span style=\"font-size:12px;color:#5f6776;\">$REPLY</span>}"
    done < "$SAYAC_FILE"
    [ "$exp" -eq 0 ] && DG_BODY+="$M_DG_NONE$NL"
    # Beklenen tur sayısı, olay kaydının başladığı andan itibaren hesaplanır: kayıt yeni başladıysa
    # "7 günde 2 tur (beklenen 336)" gibi yanlış bir alarm vermesin.
    iv=$(cron_interval); runs="${C[run]:-0}"
    local first win
    first=$(grep -m1 '"type":"run"' "$EVENTS_FILE" 2>/dev/null | grep -o '"t":[0-9]*' | cut -d: -f2)
    win=$(( now - since )); [ -n "$first" ] && [ "$first" -gt "$since" ] && win=$(( now - first ))
    if [ "$iv" -gt 0 ]; then
        local ivt; ivt=$(m "$M_IV" "$(dur_text "$iv")")
        if [ "$MSG_LANG" = tr ]; then DG_BODY+="$NL$(m "$M_DG_RUNS" "$runs" "$ivt" "$(( win / iv + 1 ))")$NL"
        else DG_BODY+="$NL$(m "$M_DG_RUNS" "$runs" "$(( win / iv + 1 ))" "$ivt")$NL"; fi
    else DG_BODY+="$NL$(m "$M_DG_RUNS0" "$runs")$NL"; fi
    [ -n "$PANEL_FOOT" ] && DG_BODY+="$NL${PANEL_FOOT%$NL}"
    # HTML: izleme + tur sağlığı tek kartta; turlar beklenenin %90'ının altındaysa rozet turuncu
    hv="?"; [ "$iv" -gt 0 ] && hv=$(( win / iv + 1 ))
    hcls="background:#f3f4f6;color:#4b5563;border:1px solid #e6e8ef"   # tamam renksiz; yalnız eksik tur dikkat (amber)
    [[ "$hv" =~ ^[0-9]+$ ]] && [ $(( runs * 10 )) -lt $(( hv * 9 )) ] && hcls="background:#fffbeb;color:#b45309;border:1px solid #fde68a"
    DGH+="<tr><td bgcolor=\"#ffffff\" style=\"background:#ffffff;border:1px solid #e6e8ef;border-radius:12px;padding:14px 18px;font-family:$H_FONT;font-size:13px;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\">"
    DGH+="<tr><td valign=\"top\" style=\"padding-bottom:10px;\"><b>$M_H_EXPT</b> <span style=\"color:#5f6776;\">· $M_H_EXPS</span>${hr:+<br>$hr}</td><td align=\"right\" valign=\"top\" style=\"padding-bottom:10px;color:#5f6776;\">$([ -z "$hr" ] && echo "$M_H_NONE_S")</td></tr>"
    DGH+="<tr><td style=\"border-top:1px solid #eef0f3;padding-top:10px;\"><b>$M_H_RUNS</b> <span style=\"color:#5f6776;\">· $M_H_RUNSS</span></td><td align=\"right\" style=\"border-top:1px solid #eef0f3;padding-top:10px;\"><span style=\"$hcls;border-radius:10px;padding:2px 8px;font-size:12px;font-weight:600;white-space:nowrap;\">$(m "$M_H_RUNSV" "$runs" "$hv")</span></td></tr></table></td></tr>$H_SP"
    h_doc "$M_H_WEEK" "$DG_HSUB" "$DGH"; DG_HTML="$REPLY"
    return 0
}
digest_maybe() { # çalışma sonunda: seçilen gün, DIGEST_HOUR'dan sonra (varsayılan 09), haftada bir kez
    local wk
    [ "$DIGEST" = 1 ] || return 0
    [ "$(date +%u)" = "$DIGEST_DAY" ] || return 0
    [ "$((10#$(date +%H)))" -ge "$DIGEST_HOUR" ] || return 0
    wk="DIGEST_$(date +%G-W%V)"
    grep -q "^$wk " "$SAYAC_FILE" && return 0
    digest_build
    mail_cat IE_DIGEST && mail_send_q "$DG_SUBJ" "$DG_BODY" "$DG_HTML"
    slack_on && [ "$IC_DIGEST" = 1 ] && ic_send Digest "$DG_SUBJ" "$DG_BODY"
    cnt_add "$wk $TODAY"
    log "$(m "$M_DG_SENT" "$ALERT_MAIL")"
    ev digest ""
}

# ── --config (WHM eklentisinin Ayarlar sekmesi) ─────────────────────────────
CFG_FILE="$SELF_DIR/config.env"
INSTALL_CONF="$SELF_DIR/.install.conf"
cron_now() { crontab -l 2>/dev/null | grep -F "$SELF_DIR/csf_autogroup.sh" | grep -v '^[[:space:]]*#' | awk 'NR == 1 {print $1}'; }
cfg_value() {    # KEY → etkin değer (config.env + varsayılanlar yüklendikten sonra)
    if [ "$1" = CRON_MIN ]; then cron_now; else printf '%s' "${!1}"; fi
}
cfg_write() {    # "KEY=VALUE" satırları (stdin) → config.env: yorumlar korunur, atomik yazılır, yedek alınır
    local tmp
    tmp=$(mktemp "$SELF_DIR/.config.env.XXXXXX") || return 1
    if [ -f "$CFG_FILE" ]; then
        cp -p "$CFG_FILE" "$CFG_FILE.bak"
        # Liste ortam değişkeniyle geçer: awk -v çok satırlı değerde bazı sürümlerde hata verir.
        CFG_LIST="$1" awk '
            BEGIN { n = split(ENVIRON["CFG_LIST"], a, "\n"); for (i = 1; i <= n; i++) { if (a[i] == "") continue; k = a[i]; sub(/=.*/, "", k); val[k] = a[i]; order[++m] = k } }
            { line = $0; k = line; sub(/=.*/, "", k)
              if (line ~ /^[A-Z_0-9]+=/ && (k in val)) { if (!(k in done)) { print val[k]; done[k] = 1 } ; next }
              print line }
            END { hdr = 0
                  for (i = 1; i <= m; i++) { k = order[i]; if (!(k in done)) { if (!hdr) { print ""; print "# Set from the WHM plugin"; hdr = 1 } print val[k] } } }
        ' "$CFG_FILE" > "$tmp" || { rm -f "$tmp"; return 1; }
    else
        { echo "# CSF Auto-Group config — written by the WHM plugin"; printf '%s' "$1"; } > "$tmp"
    fi
    chmod 600 "$tmp" && mv -f "$tmp" "$CFG_FILE"
}
install_conf_write() {   # .install.conf: update.sh / install.sh --yes buradan okur; panel ayarları ezilmesin
    printf 'MSG_LANG="%s"; ALERT_MAIL="%s"; CRON_MIN="%s"\n' "$1" "$2" "$3" > "$INSTALL_CONF.tmp" && mv -f "$INSTALL_CONF.tmp" "$INSTALL_CONF"
}
cron_write() {   # CRON_MIN → crontab satırı (install.sh ile aynı biçim)
    # Önce mevcut crontab tamamen okunur, sonra yazılır: aynı boru hattında okuyup yazmak diğer
    # işleri silebiliyordu (simülasyonda yakalandı). Okuma "crontab yok" dışında bir sebeple
    # başarısız olursa hiçbir şey yazılmaz — kullanıcının diğer cron işleri riske atılmaz.
    local cur rc other
    command -v crontab >/dev/null 2>&1 || return 1
    cur=$(crontab -l 2>&1); rc=$?
    if [ "$rc" -ne 0 ]; then
        [[ "$cur" == *"no crontab"* ]] || return 1
        cur=""
    fi
    other=$(printf '%s\n' "$cur" | grep -vF "$SELF_DIR/csf_autogroup.sh")
    { [ -n "$other" ] && printf '%s\n' "$other"; echo "$1 * * * * $SELF_DIR/csf_autogroup.sh >/dev/null 2>&1"; } | crontab -
}
do_config() {
    local sub="${ARGS[0]:-get}" k v o i
    case "$sub" in
        get)
            if [ "$JSON" = 1 ]; then
                o="{\"ok\":true,\"values\":{"
                i=0
                for k in $CFG_KEYS; do jstr "$(cfg_value "$k")"; o+="$([ $i -gt 0 ] && echo ,)\"$k\":$REPLY"; i=1; done
                # varsayılanlar ve şema ayar şemasından (CFG_SCHEMA): panel sayı sınırlarını, seçenekleri ve deneme anahtarlarını buradan alır
                o+="},\"defaults\":{"; i=""
                for k in $CFG_KEYS; do [[ "${CFG_FL[$k]}" == *n* ]] && continue; jstr "${CFG_DEF[$k]}"; o+="$i\"$k\":$REPLY"; i=,; done
                o+="},\"schema\":{"; i=""
                for k in $CFG_KEYS; do
                    v="${CFG_RULE[$k]}"
                    case "$v" in o:*) v="${v#o:}"; v="\"o\":[\"${v//,/\",\"}\"]" ;; f) v="\"f\":1" ;; *) v="\"r\":[${v%-*},${v#*-}]" ;; esac
                    [[ "${CFG_FL[$k]}" == *t* ]] && v+=",\"t\":1"; [[ "${CFG_FL[$k]}" == *p* ]] && v+=",\"p\":1"
                    o+="$i\"$k\":{$v}"; i=,
                done
                o+="}"
                # birbirini bozan ayarlar tablosu (cfg_cross): panel aynı satırları aynı biçimde denetler; "csf" süresi (durw) tb_csf_sec
                o+=",\"cross\":["; i=""; for v in "${CFG_CROSS[@]}"; do jstr "$v"; o+="$i$REPLY"; i=,; done; tb_csf_sec; o+="],\"cross_csf\":$REPLY"
                ALERT_MAIL=whm mail_to; jstr "$REPLY"; o+=",\"whm_contact\":$REPLY"
                # AbuseIPDB: anahtarın kendisi panele gitmez — yalnız tanımlı mı, son 4 karakteri, bugünkü sorgu sayısı
                local akt="" atd atb; abuse_key && akt="${REPLY: -4}"; abuse_today; atd=$REPLY; abuse_btoday; atb=$REPLY
                o+=",\"abuse\":{\"set\":$([ -n "$akt" ] && echo true || echo false),\"tail\":\"$akt\",\"today\":$atd,\"btoday\":$atb}"
                # CSF blok listeleri (Ayarlar → Kaynaklar): her liste açık mı, yüklü satır, son indirme; açık ama dosyası yoksa lfd'nin o liste
                # için son günlük satırı; eklentinin açtıkları (mine). LF_IPSET: CSF uzun listeler için ister (csf.blocklists notu)
                local bj="" bon bn biv bmx bu bd bdt bc bt blm
                while IFS='|' read -r bon bn biv bmx bu bd bdt; do
                    [ -n "$bn" ] || continue; bc=0; bt=0; blm=""
                    if [ "$bon" = 1 ] && [ -s "$CSF_VAR/csf.block.$bn" ]; then bc=$(grep -c . "$CSF_VAR/csf.block.$bn"); bt=$(stat -c %Y "$CSF_VAR/csf.block.$bn")
                    elif [ "$bon" = 1 ]; then blm=$(grep -a -F "blocklist $bn " "$LFD_LOG" 2>/dev/null | tail -n 1 | sed 's/^.*lfd\[[0-9]*\]: //'); fi
                    local pt=0 ph=0 pc=0 pp=0 p6=0 pe="" pej; [ -r "$BKL_PROBE_DIR/$bn.st" ] && read -r pt ph pc pp p6 pe _ < "$BKL_PROBE_DIR/$bn.st"
                    # yoklama alınamadıysa sebebi (6. alan, fetch_to kodu; 1.18.13'ten önceki satırda yok): panel HTTP kodu olmayan hatada bunu yazar
                    pej=""; [[ "$pe" =~ ^[a-z]+(:[a-z0-9:]+)?$ ]] && { fe_text "$pe"; pej="$REPLY"; }; jstr "$pej"; pej="$REPLY"
                    jstr "$bu"; bu="$REPLY"; jstr "$bd"; bd="$REPLY"; jstr "$bdt"; bdt="$REPLY"; jstr "$blm"; blm="$REPLY"
                    bj+="${bj:+,}{\"n\":\"$bn\",\"on\":$([ "$bon" = 1 ] && echo true || echo false),\"iv\":$biv,\"mx\":$bmx,\"url\":$bu,\"d\":$bd,\"det\":$bdt,\"c\":$bc,\"t\":$bt,\"lm\":$blm,\"pt\":$(num "$pt"),\"ph\":$(num "$ph"),\"pc\":$(num "$pc"),\"pp\":$(num "$pp"),\"p6\":$(num "$p6"),\"mine\":$(grep -qxF "$bn" "$BKL_MINE" 2>/dev/null && echo true || echo false),\"pe\":$pej}"
                done < <(bkl_conf)
                o+=",\"bkl\":[$bj],\"bkl_ipset\":\"$(conf_val LF_IPSET)\",\"bkl_file\":$([ -w "$CSF_DIR/csf.blocklists" ] && echo true || echo false)"
                # geçici blok banının şu an geçerli süresi ve kaynağı (RULE_B24_SAME_DUR; Ayarlar → Ban kuralları alanının notu)
                temp_block_sec B24_SAME; o+=",\"tblk\":{\"s\":$REPLY,\"src\":\"$TB_SRC\",\"tp\":\"$(conf_val LF_TRIGGER_PERM)\""; temp_block_sec B24_SLOW; o+=",\"ss\":$REPLY,\"ssrc\":\"$TB_SRC\""
                # "CSF ile aynı" seçeneğinin şu anki karşılığı (hücreden bağımsız: her hücrenin DUR alanı aynı kaynağı okur) ve kural modelinin sırası
                local RULE_NONE_DUR=csf; temp_block_sec NONE; o+=",\"csf\":$REPLY,\"csrc\":\"$TB_SRC\"}"
                # kuralların CSF'e bağlı sınırları (Ayarlar → Ban kuralları notları): lfd hatalı girişleri hep kalıcı mı banlıyor (geçici
                # tekil sayan yollar boşa durur) ve csf.deny'deki en eski tarihli tekil ile liste sınırı (CSF liste dolunca en eskiyi siler:
                # sayılan dönem fiilen o tarihe kadar gider)
                local lperm=0 dold dn; lfd_login_perm && lperm=1
                read -r dold dn < <(LC_ALL=C awk "$AWK_DEP"'/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+[ \t]/ { n++; t = deny_t($0); if (t > 0 && (m == 0 || t < m)) m = t } END { print m + 0, n + 0 }' "$DENY_FILE" 2>/dev/null)
                o+=",\"lfd_perm\":$lperm,\"deny_old\":$(num "${dold:-0}"),\"deny_n\":$(num "${dn:-0}"),\"deny_lim\":$(num "$(conf_val DENY_IP_LIMIT)")"
                o+=",\"rule\":{\"lv\":[\"${RULE_LV// /\",\"}\"],\"pt\":[\"${RULE_PT// /\",\"}\"],\"fd\":[\"${RULE_FD// /\",\"}\"]}"
                # lfd'nin ağ banı (LF_NETBLOCK): Ayarlar → Ban kuralları kartı. mine = eklenti kapattı (geri açılabilir), w = csf.conf yazılabilir
                local nbc nbi; nbc=$(conf_val LF_NETBLOCK_COUNT); nbi=$(conf_val LF_NETBLOCK_INTERVAL)
                o+=",\"netblock\":{\"on\":$([ "$(conf_val LF_NETBLOCK)" = 1 ] && echo 1 || echo 0),\"cls\":\"$(conf_val LF_NETBLOCK_CLASS)\",\"cnt\":$(num "$nbc"),\"int\":$(num "$nbi"),\"mine\":$([ -e "$NB_OFF" ] && echo 1 || echo 0),\"w\":$([ -w "$CSF_CONF" ] && echo 1 || echo 0)}"
                # birleşik servis dosyası (Ayarlar → Kaynaklar ve yenileme): yolu, satır sayısı, son yazım; son yeniden yükleme (zaman, çıkış kodu)
                local xr=0 xc="" xe=""; [ -r "$(dirname "$SAYAC_FILE")/svcx.reload" ] && read -r xr xc xe < "$(dirname "$SAYAC_FILE")/svcx.reload"
                local kt=0 kr=0 ke=""; [ -r "$(dirname "$SAYAC_FILE")/svcx.check" ] && read -r kt kr _ ke < "$(dirname "$SAYAC_FILE")/svcx.check"
                jstr "$SVCX_FILE"; o+=",\"svcx\":{\"f\":$REPLY,\"n\":$(num "$(grep -c . "$SVCX_FILE" 2>/dev/null)"),\"t\":$(num "$(stat -c %Y "$SVCX_FILE" 2>/dev/null)"),\"rt\":$(num "$xr"),\"rc\":\"${xc//[^0-9]/}\",\"ct\":$(num "$kt"),\"cr\":$(num "$kr")"; jstr "$ke"; o+=",\"ce\":$REPLY"; jstr "$xe"; o+=",\"re\":$REPLY}"
                slack_url; o+=",\"slack\":$([ -n "$REPLY" ] && echo true || echo false)"
                # lfd'nin geçici ban süreleri (saniye; en kısa ve en uzun): LF_TRIGGER açıksa LF_TRIGGER_PERM, değilse açık
                # her tetikleyicinin (LF_X > 0) LF_X_PERM'i; 1 kalıcı demek, yalnız 1'den büyükler geçici süredir
                local tpr; tpr=$(awk -F= '{ k = $1; v = $2; gsub(/[ \t"\r]/, "", k); gsub(/[ \t"\r]/, "", v); if (k ~ /^LF_[A-Z0-9_]+$/) C[k] = v }
                    END { if (C["LF_TRIGGER"] + 0 > 0) { if (C["LF_TRIGGER_PERM"] + 0 > 1) { mn = mx = C["LF_TRIGGER_PERM"] + 0 } }
                          else for (k in C) if (k ~ /_PERM$/ && k != "LF_TRIGGER_PERM") { b = k; sub(/_PERM$/, "", b); v = C[k] + 0
                              if ((b in C) && C[b] + 0 > 0 && v > 1) { if (mn == "" || v < mn) mn = v; if (v > mx) mx = v } }
                          printf "%d,%d", mn, mx }' "$CSF_CONF" 2>/dev/null)
                [[ "$tpr" =~ ^[0-9]+,[0-9]+$ ]] || tpr="0,0"
                o+=",\"csf\":{\"deny_limit\":$(num "$(conf_val DENY_IP_LIMIT)"),\"temp_limit\":$(num "$(conf_val DENY_TEMP_IP_LIMIT)"),\"tban\":[$tpr]}"
                local lb=0 la=0 ll=0 lo=0 eo en en0 er er0
                [ -f "$LOG_FILE" ] && { lb=$(wc -c < "$LOG_FILE"); ll=$(wc -l < "$LOG_FILE")
                    lo=$(sed -n 's/^\[\([0-9]\{4\}-[0-9][0-9]-[0-9][0-9] [0-9:]\{8\}\)\].*/\1/p' "$LOG_FILE" | head -n 1)
                    [ -n "$lo" ] && lo=$(date -d "$lo" +%s 2>/dev/null); }
                la=$(ls -1 "$LOG_FILE".[0-9]* 2>/dev/null | grep -c .)
                o+=",\"log\":{\"rotate\":$([ -f "$LOGROTATE_CONF" ] && echo true || echo false),\"bytes\":$(num "$lb"),\"lines\":$(num "$ll"),\"oldest\":$(num "$lo"),\"archives\":$(num "$la")}"
                # olay kaydı: kaç olay / tur, en eskisi ne zaman (Ayarlar → Sunucu → Kayıt saklama)
                eo=$(awk 'match($0, /^\{"t":[0-9]+/) { t = substr($0, 6, RLENGTH - 5) + 0
                         if (index($0, "\"type\":\"run\"")) { r++; if (!r0 || t < r0) r0 = t } else { n++; if (!n0 || t < n0) n0 = t } }
                         END { printf "%d %d %d %d", n, n0, r, r0 }' "$EVENTS_FILE" 2>/dev/null)
                read -r en en0 er er0 <<< "${eo:-0 0 0 0}"
                o+=",\"ev\":{\"n\":$(num "$en"),\"oldest\":$(num "$en0"),\"runs\":$(num "$er"),\"runs_oldest\":$(num "$er0"),\"bytes\":$(num "$(stat -c %s "$EVENTS_FILE" 2>/dev/null)"),\"bl_n\":$(num "$(grep -c . "$BANLOG_FILE" 2>/dev/null)"),\"bl_oldest\":$(num "$(awk -F'|' -v n="$(date +%s)" '$3 + 0 > 0 && $4 + 0 > 0 && $4 + 0 <= n { if (!m || $3 < m) m = $3 } END { print m + 0 }' "$BANLOG_FILE" 2>/dev/null)"),\"bl_on\":$(num "$(awk -F'|' -v n="$(date +%s)" '$4 == 0 || $4 + 0 > n { c++ } END { print c + 0 }' "$BANLOG_FILE" 2>/dev/null)"),\"bl_bytes\":$(num "$(stat -c %s "$BANLOG_FILE" 2>/dev/null)")}"
                # Ayarlar → Kaynaklar → Yenileme tablosunun "Şu an" sütunu: liste sayısı ARACIN durum dosyasından (satır = liste), son yenileme
                # .refreshed'den, sahip önbelleği satır sayısından (ölçülen; ayardan türetilmez)
                local rfd rfc rfs rfo=0; rfd="$(dirname "$SAYAC_FILE")"
                rfc="$(cl_st | grep -c '|'),$(num "$(cat "$CLOUD_DIR/.refreshed" 2>/dev/null)")"
                rfs="$(grep -c '|' "$rfd/services/status" 2>/dev/null),$(num "$(cat "$rfd/services/.refreshed" 2>/dev/null)")"
                [ -r "$OWNERS_FILE" ] && rfo=$(grep -c . "$OWNERS_FILE" 2>/dev/null)
                bkl_over      # CSF blok listeleri: ölçüm turunkiyle aynı işlev (işaret yazmaz)
                o+=",\"rf\":{\"cloud\":{\"on\":$([ "$CLOUD_BAN" = 1 ] && echo true || echo false),\"n\":$(num "${rfc%,*}"),\"t\":${rfc#*,},\"over\":$([ "$CLOUD_BAN" = 1 ] && lst_over <(cl_st) "$CLOUD_FAIL_DAYS" && echo "$REPLY" || echo 0)},\"svc\":{\"on\":$([ "$SVC_ALLOW" = 1 ] && echo true || echo false),\"n\":$(num "${rfs%,*}"),\"t\":${rfs#*,},\"over\":$([ "$SVC_ALLOW" = 1 ] && lst_over "$rfd/services/status" "$SVC_FAIL_DAYS" && echo "$REPLY" || echo 0)},\"own\":{\"n\":$(num "$rfo"),\"over\":$(own_over && echo "${REPLY%% *}" || echo 0),\"src\":$(os_json)},\"cdn\":{\"n\":$(num "$(grep -vc '^#' "$CDN_FILE" 2>/dev/null)"),\"t\":$(num "$(sed -n '1s/^#t|//p' "$CDN_FILE" 2>/dev/null)"),\"over\":$(cdn_over && [ "$REPLY" -gt $(( CDN_FAIL_DAYS * 86400 )) ] && echo $(( REPLY / 86400 )) || echo 0),\"e\":$(jstr "$(head -n 1 "$CDN_FILE.err" 2>/dev/null)"; printf '%s' "$REPLY")},\"imu\":{\"n\":$(num "$(grep -vc '^#' "$IMUNIFY_FILE" 2>/dev/null)"),\"t\":$(num "$(sed -n 's/^#t|//p' "$IMUNIFY_FILE" 2>/dev/null | head -n 1)"),\"over\":$(imu_over && [ "$REPLY" -gt $(( IMUNIFY_FAIL_DAYS * 86400 )) ] && echo $(( REPLY / 86400 )) || echo 0)},\"bkl\":{\"n\":$BKL_N,\"t\":$BKL_T,\"over\":$BKL_D,\"bad\":$(jstr "$BKL_BAD"; printf '%s' "$REPLY")},\"net\":$(net_json)}"
                # Sunucu gereksinimleri (Ayarlar sekmesindeki kart): ok | missing | warn
                local dp="" dk ds
                for dk in csf crontab mail dns logrotate flock timeout git imunify modsec sqlite3; do
                    ds=missing
                    case "$dk" in
                        csf)       { [ -x "$CSF_BIN" ] || command -v csf >/dev/null 2>&1; } && ds=ok ;;
                        dns)       [ -n "$DIG_BIN$HOST_BIN" ] && ds=ok ;;
                        imunify)   [ -n "$IMUNIFY_BIN" ] && [ -x "$IMUNIFY_BIN" ] && ds=ok ;;
                        # ModSecurity: cPanel'in eşleşme kaydı var → ok; yalnız günlük var → warn (kural dosyasından okunur)
                        modsec)    if [ -r "$MODSEC_DB" ]; then ds=ok; elif [ -r "$(conf_val MODSEC_LOG)" ]; then ds=warn; fi ;;
                        logrotate) if command -v logrotate >/dev/null 2>&1 && [ -d "$(dirname "$LOGROTATE_CONF")" ]; then
                                       ds=ok; [ -f "$LOGROTATE_CONF" ] || ds=warn      # kurulu ama bizim dosyamız yok
                                   fi ;;
                        *)         command -v "$dk" >/dev/null 2>&1 && ds=ok ;;
                    esac
                    dp+="${dp:+,}{\"k\":\"$dk\",\"s\":\"$ds\"}"
                done
                o+=",\"deps\":[$dp]"
                o+=",\"dns_tool\":$([ -n "$DIG_BIN$HOST_BIN" ] && echo true || echo false),\"crontab\":$(command -v crontab >/dev/null 2>&1 && echo true || echo false)}"
                echo "$o"
            else
                for k in $CFG_KEYS; do printf '%-24s %s\n' "$k" "$(cfg_value "$k")"; done
            fi
            return 0 ;;
        set)
            take_lock || { act_out 3 "$M_BUSY"; return 3; }
            local -A NEW=()
            for kv in "${ARGS[@]:1}"; do
                k="${kv%%=*}"; v="${kv#*=}"
                cfg_check "$k" "$v" || { act_out 2 "$CFG_ERR"; return 2; }
                NEW[$k]="$CFG_VAL"
            done
            cfg_rules "${NEW[RULE_B24_PERM_N]:-$RULE_B24_PERM_N}" "${NEW[RULE_B24_PERM_DNDN]:-$RULE_B24_PERM_DNDN}" \
                || { act_out 2 "$CFG_ERR"; return 2; }
            CX_NEW=(); for k in "${!NEW[@]}"; do CX_NEW[$k]="${NEW[$k]}"; done
            cfg_cross || { act_out 2 "$CFG_ERR"; return 2; }
            local lines="" changes="" n=0 old cron_new="" logs=() msg
            for k in $CFG_KEYS; do
                [ -n "${NEW[$k]+x}" ] || continue
                old="$(cfg_value "$k")"
                [ "$old" = "${NEW[$k]}" ] && continue
                n=$((n + 1))
                # config.env bash ile okunur: boşluk ya da özel karakter içeren değer (ör. SVC_EXTRA) tırnaklı yazılır
                if [ "$k" = CRON_MIN ]; then cron_new="${NEW[$k]}"
                elif [[ "${NEW[$k]}" =~ [^A-Za-z0-9@._%+*/:,=-] ]]; then lines+="$k=\"${NEW[$k]}\""$'\n'
                else lines+="$k=${NEW[$k]}"$'\n'; fi
                jstr "$old"; o="$REPLY"; jstr "${NEW[$k]}"
                changes+="${changes:+,}{\"key\":\"$k\",\"from\":$o,\"to\":$REPLY}"
                logs+=("$(m "$M_CFG_LOG" "$AG_BY" "$k" "${old:--}" "${NEW[$k]}")")
            done
            [ "$n" -eq 0 ] && { act_out 0 "$M_CFG_NOCHANGE"; return 0; }
            # sağlayıcı ayarlarından biri kaydedilince hepsi o anki değerleriyle yazılır: "auto" (CSF'teki elle kurulumu
            # devralma) yalnız hiç kaydedilmemişken geçerli; yoksa her tur CSF'teki değişikliği istek sanırdı
            local pk pv pt=0
            for pk in $PROV_KEYS; do [ -n "${NEW[$pk]+x}" ] && pt=1; done
            if [ "$pt" = 1 ]; then
                for pk in $PROV_KEYS; do
                    [[ $'\n'"$lines" == *$'\n'"$pk="* ]] && continue          # değişti, zaten yazılacak
                    grep -qE "^$pk=" "$CFG_FILE" 2>/dev/null && continue
                    pv="$(cfg_value "$pk")"
                    if [[ "$pv" =~ [^A-Za-z0-9@._%+*/:,=-] ]]; then lines+="$pk=\"$pv\""$'\n'; else lines+="$pk=$pv"$'\n'; fi
                done
            fi
            # Sıra: önce cron (dışarıya bağımlı adım), sonra config.env. Cron başarısız olursa hiçbir şey
            # değişmemiş olur; kayıtlar da yalnızca her şey yazıldıktan sonra düşülür.
            if [ -n "$cron_new" ]; then cron_write "$cron_new" || { act_out 1 "$M_CFG_CRONFAIL"; return 1; }; fi
            if [ -n "$lines" ]; then cfg_write "$lines" || { act_out 1 "$M_CFG_WFAIL"; return 1; }; fi
            install_conf_write "${NEW[MSG_LANG]:-$MSG_LANG}" "${NEW[ALERT_MAIL]:-$ALERT_MAIL}" "${cron_new:-$(cron_now)}"
            if [[ "$lines" == *LOG_ROTATE_* ]]; then
                logrotate_write "${NEW[LOG_ROTATE_MB]:-$LOG_ROTATE_MB}" "${NEW[LOG_ROTATE_KEEP]:-$LOG_ROTATE_KEEP}" || logs+=("$M_CFG_ROTFAIL")
            fi
            for msg in "${logs[@]}"; do log "$msg"; done
            ev config "" "by=\"$AG_BY\"" "changes=[$changes]"
            act_out 0 "$(m "$M_CFG_SAVED" "$n")" ;;
        abuse-key)
            # AbuseIPDB anahtarı standart girdiden (komut satırında görünmesin); boş satır anahtarı kaldırır. Geçmiş'e anahtar değil
            # yalnız son 4 karakteri yazılır
            # yazan her dal turla aynı kilidi alır (1.16.39; önce yalnız "set" alıyordu: blocklist / netblock tur sürerken csf -ra /
            # lfd yeniden başlatması yapabiliyordu)
            take_lock || { act_out 3 "$M_BUSY"; return 3; }
            local nk ok="" nt=""; IFS= read -r nk; nk="${nk//[[:space:]]/}"
            abuse_key && ok="${REPLY: -4}"
            if [ -n "$nk" ]; then
                [[ "$nk" =~ ^[A-Za-z0-9]{20,200}$ ]] || { act_out 2 "$M_AB_BAD"; return; }
                mkdir -p "$ABUSE_DIR" && chmod 700 "$ABUSE_DIR" || { act_out 1 "$M_CFG_WFAIL"; return; }
                ( umask 077; printf '%s\n' "$nk" > "$ABUSE_DIR/key.tmp.$$" ) && mv -f "$ABUSE_DIR/key.tmp.$$" "$ABUSE_DIR/key" || { rm -f "$ABUSE_DIR/key.tmp.$$"; act_out 1 "$M_CFG_WFAIL"; return; }
                rm -f "$ABUSE_DIR"/c/*.err 2>/dev/null; nt="${nk: -4}"
            else
                [ -n "$ok" ] || { act_out 0 "$M_CFG_NOCHANGE"; return 0; }
                rm -f "$ABUSE_DIR/key"
            fi
            [ "$ok" = "$nt" ] && [ -n "$nt" ] && { act_out 0 "$M_CFG_NOCHANGE"; return 0; }
            log "$(m "$M_CFG_LOG" "$AG_BY" ABUSEIPDB_KEY "${ok:+…$ok}" "${nt:+…$nt}")"
            ev config "" "by=\"$AG_BY\"" "changes=[{\"key\":\"ABUSEIPDB_KEY\",\"from\":\"${ok:+…$ok}\",\"to\":\"${nt:+…$nt}\"}]"
            act_out 0 "$(m "$M_CFG_SAVED" 1)" ;;
        blocklist)
            # CSF blok listesi aç / kapat (standart: yalnız panelde kullanıcının işlemiyle; kapatma yalnız eklentinin açtığına).
            # csf.blocklists'te o listenin tek satırının başındaki "#" kalkar / gelir, sonra csf -ra (CSF'in kendi talimatı: csf ve lfd
            # yeniden başlar; ölçülen 4–5 sn). Geçmiş'e CSF_BLOCKLIST:AD 0 → 1 yazılır
            take_lock || { act_out 3 "$M_BUSY"; return 3; }
            local bn="${ARGS[1]:-}" bw="${ARGS[2]:-}" bf="$CSF_DIR/csf.blocklists" bcur bex
            [[ "$bn" =~ ^[A-Za-z0-9_]{1,25}$ ]] && [[ "$bw" =~ ^(on|off)$ ]] || { act_out 2 "$M_BKL_BAD"; return; }
            [ -w "$bf" ] || { act_out 1 "$(m "$M_ERR_NOFILE" "$bf")"; return; }
            bex=$(grep -cE "^[[:space:]]*#?[[:space:]]*${bn}\|[0-9]+\|[0-9]+\|" "$bf"); bcur=$(grep -cE "^[[:space:]]*${bn}\|[0-9]+\|[0-9]+\|" "$bf")
            [ "$bex" = 1 ] || { act_out 2 "$(m "$M_BKL_NONE" "$bn")"; return; }
            if [ "$bw" = on ]; then
                [ "$bcur" = 1 ] && { act_out 0 "$M_CFG_NOCHANGE"; return 0; }
                sed -i -E "s/^([[:space:]]*)#[[:space:]]*(${bn}\|[0-9]+\|[0-9]+\|)/\1\2/" "$bf" || { act_out 1 "$M_CFG_WFAIL"; return; }
                grep -qxF "$bn" "$BKL_MINE" 2>/dev/null || printf '%s\n' "$bn" >> "$BKL_MINE"
            else
                [ "$bcur" = 0 ] && { act_out 0 "$M_CFG_NOCHANGE"; return 0; }
                grep -qxF "$bn" "$BKL_MINE" 2>/dev/null || { act_out 2 "$(m "$M_BKL_NOTMINE" "$bn")"; return; }
                sed -i -E "s/^([[:space:]]*)(${bn}\|[0-9]+\|[0-9]+\|)/\1#\2/" "$bf" || { act_out 1 "$M_CFG_WFAIL"; return; }
                sed -i "/^${bn}\$/d" "$BKL_MINE"
            fi
            "$CSF_BIN" -ra >/dev/null 2>&1 9>&-
            log "$(m "$M_CFG_LOG" "$AG_BY" "CSF_BLOCKLIST:$bn" "$([ "$bw" = on ] && echo 0 || echo 1)" "$([ "$bw" = on ] && echo 1 || echo 0)")"
            ev config "" "by=\"$AG_BY\"" "changes=[{\"key\":\"CSF_BLOCKLIST:$bn\",\"from\":\"$([ "$bw" = on ] && echo 0 || echo 1)\",\"to\":\"$([ "$bw" = on ] && echo 1 || echo 0)\"}]"
            act_out 0 "$(m "$([ "$bw" = on ] && echo "$M_BKL_ON" || echo "$M_BKL_OFF")" "$bn")" ;;
        netblock)
            # lfd'nin ağ banı (LF_NETBLOCK) kapat / geri aç — Ayarlar'ın önerisi (1.15.178): yalnız panelde kullanıcının işlemiyle; csf.conf'ta
            # tek satır değişir, lfd yeniden başlar (lfd ayarı; csf kuralları değişmez). Açma yalnız eklentinin kapattığını geri alır (NB_OFF)
            take_lock || { act_out 3 "$M_BUSY"; return 3; }
            local nw="${ARGS[1]:-}" ncur
            [[ "$nw" =~ ^(on|off)$ ]] || { act_out 2 "$M_NB_BAD"; return; }
            [ -w "$CSF_CONF" ] || { act_out 1 "$(m "$M_ERR_NOFILE" "$CSF_CONF")"; return; }
            grep -qE '^[[:space:]]*LF_NETBLOCK[[:space:]]*=' "$CSF_CONF" || { act_out 2 "$M_NB_BAD"; return; }
            CONF_OK=0; ncur=$(conf_val LF_NETBLOCK)
            if [ "$nw" = off ]; then
                [ "$ncur" = 1 ] || { act_out 0 "$M_CFG_NOCHANGE"; return 0; }
                sed -i -E 's/^([[:space:]]*LF_NETBLOCK[[:space:]]*=[[:space:]]*)"?1"?/\1"0"/' "$CSF_CONF" || { act_out 1 "$M_CFG_WFAIL"; return; }
                : > "$NB_OFF"
            else
                [ "$ncur" = 1 ] && { act_out 0 "$M_CFG_NOCHANGE"; return 0; }
                [ -e "$NB_OFF" ] || { act_out 2 "$M_NB_NOTMINE"; return; }
                sed -i -E 's/^([[:space:]]*LF_NETBLOCK[[:space:]]*=[[:space:]]*)"?0"?/\1"1"/' "$CSF_CONF" || { act_out 1 "$M_CFG_WFAIL"; return; }
                rm -f "$NB_OFF"
            fi
            CONF_OK=0
            [ "$(conf_val LF_NETBLOCK)" = "$([ "$nw" = on ] && echo 1 || echo 0)" ] || { act_out 1 "$M_CFG_WFAIL"; return; }
            lfd_restart
            log "$(m "$M_CFG_LOG" "$AG_BY" "CSF_NETBLOCK" "$([ "$nw" = on ] && echo 0 || echo 1)" "$([ "$nw" = on ] && echo 1 || echo 0)")"
            ev config "" "by=\"$AG_BY\"" "changes=[{\"key\":\"CSF_NETBLOCK\",\"from\":\"$([ "$nw" = on ] && echo 0 || echo 1)\",\"to\":\"$([ "$nw" = on ] && echo 1 || echo 0)\"}]"
            act_out 0 "$([ "$nw" = on ] && echo "$M_NB_ON" || echo "$M_NB_OFF")" ;;
        test-mail)
            local out rc
            # Panel bağlantısı test mailinde de var: gerçek bir uyarı beklemeden bağlantı denenebilsin.
            panel_init; local plink="$PANEL_FOOT"
            local tmt tmh
            tmt=$( m "$M_TM_BODY" "$(hostname 2>/dev/null || echo "$HOSTNAME")" "$AG_BY"; printf '\n\n%s' "$plink" )
            h_text "$(m "$M_TM_BODY" "$(hostname 2>/dev/null || echo "$HOSTNAME")" "$AG_BY")"; h_card "$M_H_TMT" "$REPLY"; tmh="$REPLY"
            h_doc "CSF Auto-Group" "$M_H_TMS" "$tmh"
            send_mail "$M_TM_SUBJ" "$tmt" "$REPLY"; rc=$?; out="$SM_OUT"
            if [ "$rc" -eq 0 ]; then
                log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_TM_SENT" "$SM_TO")")"
                jstr "$SM_TO"; ev test_mail "" "by=\"$AG_BY\"" "to=$REPLY"
                act_out 0 "$(m "$M_TM_SENT" "$SM_TO")"
            else
                log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_TM_FAIL" "${out%%$NL*}")")"     # başarısızlık da günlükte (1.16.39; önce yalnız ekrandaydı)
                act_out 1 "$(m "$M_TM_FAIL" "${out%%$NL*}")"
            fi ;;
        test-slack)
            # ayarlardan bağımsız: WHM'deki Slack adresini hemen dener. Deneme e-postasıyla aynı: başarı günlük + Ayar geçmişi olayı
            # (test_slack; 1.16.39'a kadar olay yoktu), başarısızlık günlükte
            if ic_send Test "$M_IC_TEST_S" "$(m "$M_IC_TEST_B" "$(hostname 2>/dev/null || echo "$HOSTNAME")" "$AG_BY")"; then
                log "$(m "$M_A_LOG" "$AG_BY" "$M_IC_SENT")"; ev test_slack "" "by=\"$AG_BY\""; act_out 0 "$M_IC_SENT"
            else log "$(m "$M_A_LOG" "$AG_BY" "$(m "$M_IC_FAIL" "${IC_OUT%%$NL*}")")"; act_out 1 "$(m "$M_IC_FAIL" "${IC_OUT%%$NL*}")"; fi ;;
        *) act_out 2 "$(m "$M_A_UNKNOWN" "$sub")" ;;
    esac
}

# CSF'in dosyası yoksa hiçbir kip çalışamaz. Tur bunu sağlık kaydına yazar (art arda iki turda sürerse bildirim, Geçmiş olayı; düzelince
# "düzeldi"); önce yalnız günlükte kalıyordu ve sağlık denetiminden önce çıkıldığı için hiç bildirilemiyordu
for _mf in "$DENY_FILE" "$CSF_CONF"; do
    [ -f "$_mf" ] && continue
    log "$(m "$M_ERR_NOFILE" "$_mf")"
    if [ "$MODE" = run ] && [ "$DRY" != 1 ] && mkdir -p "$(dirname "$SAYAC_FILE")" 2>/dev/null && take_lock; then
        jstr "$_mf"; health_rec CsfFile 1 "$M_HR_CSF_SUBJ" "$(m "$M_HR_CSF_BODY" "$_mf")" "$M_HR_CSF_OK" "f=$REPLY"; mail_flush
    fi
    [ "$RUN_MARK_OWN" = 1 ] && rm -f "$RUN_MARK" 2>/dev/null
    exit 1
done
[ -d "${SAYAC_FILE%/*}" ] || mkdir -p "$(dirname "$SAYAC_FILE")"; [ -e "$SAYAC_FILE" ] || touch "$SAYAC_FILE"
conf_load        # csf.conf bir kez okunur (conf_val hafızadan; conf_set yazınca tazelenir)

prov_resolve     # "auto" ayarlar: CSF'te elle kurulmuş sağlayıcı banı / izin listesi devralınır
# DENEME BAYRAĞI YAZAN KİPTE (1.16.39): --dry-run yalnız turda ve --action'da tanınıyordu; "--dry-run --config set K=V" config.env'e,
# "--config blocklist AD on" csf.blocklists'e yazıp csf -ra çalıştırıyor, --prov-apply CSF'e uyguluyor, "--digest --send" gönderiyordu.
# Yazan, yeniden başlatan ya da dışarıya gönderen her kip deneme bayrağıyla reddedilir (do_action'ın M_A_NODRY kalıbı); salt okuma
# kipleri ve "config get" etkilenmez. Bekçi: tests/komut-satiri
if [ "$DRY" = 1 ] && { [ "$MODE" = prov ] || { [ "$MODE" = config ] && [ "${ARGS[0]:-get}" != get ]; } || { [ "$MODE" = digest ] && [ "$SEND" = 1 ]; }; }; then
    LOG_MODE=quiet; act_out 2 "$M_A_NODRY"; exit 2
fi
# ── CSF DOSYALARINI KİLİTLE OKUMA (1.16.49) ──────────────────────────────────────────────────────────────────────────────────────
# CSF ve lfd csf.deny, csf.allow, csf.tempban ve csf.tempallow'u YERİNDE yeniden yazar: dosyayı LOCK_EX ile kilitler, sıfırlar (seek +
# truncate), kalan satırları geri yazar (ölçüldü: /usr/sbin/lfd ipunblock ~8770, /usr/sbin/csf ~1750 / ~1936; lfd'nin kendi okuyucusu
# LOCK_SH alır). Kilitsiz okuyan o kısa anda dosyayı boş ya da yarım görür: lin'de WHMCS'in sorduğu geçici banlı bir IP için ip_info bir
# kez "by":[] döndü (2026-12-05 06:19:36), yeniden sorulunca doğruydu. Salt okur kiplerde dört dosya paylaşımlı kilitle (CSF'in
# kilidiyle aynı) kopyalanır ve o çalışma tutarlı kopyayı okur; CSF_VAR ve CSF_DIR'in öteki girdileri kopyaya bağlantıdır. Kilit 5 sn'de
# alınamazsa dosya yine kopyalanır, SNAP_BUSY o dosyaları sayar (ip_info: complete false, "csf_busy"). Tur ve eylemler (csf'e yazan
# yollar) bu kopyayı kullanmaz: yazarken zaten csf'in kilidini tutarlar
TMP_DIRS=(); TMP_PIDS=(); SNAP_BUSY=""; SNAP_LOCKED=0; SNAP_ON=0
# Geçici dizinler TEK KAYITTAN (tmp_reg; 1.16.59). Her dizin onu açan süreçle (BASHPID) kaydedilir, o süreç çıkarken silinir. Önce yalnız
# ana kabuğun EXIT tuzağı siliyordu: st_prep boru hattının alt kabuğunda (st_fill: --src-ips, --asn-impact ve panelin durum yenilemesi
# --asn-impact --states) çağrılınca dizin alt kabuğun dizi kopyasına giriyor, alt kabuk ana kabuğun tuzağını çalıştırmıyordu
# (WSL bash 5.1'de ölçüldü). lin'de 11 günde 329 dizin, tmpfs'te ~950 MB (server status monitor, 2026-12-07). Alt kabuk kendi tuzağını
# kurar ve yalnız kendi açtıklarını siler (kopyada duran ana kabuğun dizinlerine dokunmaz)
tmp_clean() { local i; for i in "${!TMP_DIRS[@]}"; do [ "${TMP_PIDS[i]}" = "$BASHPID" ] && rm -rf "${TMP_DIRS[i]}"; done; return 0; }
tmp_reg() { TMP_DIRS+=("$1"); TMP_PIDS+=("$BASHPID"); [ "$BASHPID" != "$$" ] && trap tmp_clean EXIT; return 0; }
# TEK KÖK (1.16.61): alt kabuğun kendi tuzağına güvenilmez. Ölçüldü (bash 5.1.8, 2026-12-07): x=$(işlev) kalıbında, komut ikamesinin
# içindeki işlevin kurduğu EXIT tuzağı çalışmıyor (ikame + düz komut, boru halkaları, arka plan alt kabuğunda çalışıyor); lin 1.16.60
# kurulduktan sonra da bir st_prep dizini kaldı (server status monitor). Bütün geçici dizinler ana sürecin açtığı kökün altında
# açılır (tmp_dir), ana süreç çıkarken kökü siler: hangi alt kabukta açıldığı fark etmez. Kök açılamazsa eski yol (tmp_reg) kalır
# TMPDIR köke çevrilir: motorun ve çağırdığı araçların açtığı HER geçici dosya / dizin (düz mktemp, sort'un taşma dosyaları) kendiliğinden
# kökün altına düşer; tek tek "rm" unutulsa ya da süreç yarıda kesilse de kökle birlikte gider. Ana süreçten uzun yaşayan arka plan işi
# (acct_build) eski TMPDIR ile çalışır (TMP_ORIG): kök o bitmeden silinir. Süreç zorla öldürülürse (SIGKILL: tuzak çalışmaz) kalan kökü
# sonraki tur süpürür (tmp_sweep): adı sabit önekli (csf_autogroup.), 2 saatten eski
TMP_ORIG="${TMPDIR:-/tmp}"
TMP_ROOT=$(mktemp -d "$TMP_ORIG/csf_autogroup.XXXXXXXX" 2>/dev/null) || TMP_ROOT=""
[ -n "$TMP_ROOT" ] && export TMPDIR="$TMP_ROOT"
tmp_dir() { if [ -n "$TMP_ROOT" ] && [ -d "$TMP_ROOT" ]; then mktemp -d -p "$TMP_ROOT"; else mktemp -d; fi; }
tmp_exit() {     # ana süreç çıkarken: kökün ALTINDAKİ dizinler kökle birlikte gider (tek rm); kök dışında kalanlar ayrıca
    local i; local -a o=()
    for i in "${!TMP_DIRS[@]}"; do
        [ "${TMP_PIDS[i]}" = "$BASHPID" ] || continue
        if [ -n "$TMP_ROOT" ] && [[ "${TMP_DIRS[i]}" == "$TMP_ROOT"/* ]]; then continue; fi
        o+=("${TMP_DIRS[i]}")
    done
    [ -n "$TMP_ROOT" ] && o+=("$TMP_ROOT")
    [ "${#o[@]}" -gt 0 ] && rm -rf "${o[@]}"
    return 0
}
tmp_sweep() {    # tur sonunda (state_prune): yarıda ölen sürecin kökleri + 1.16.61 öncesinin sızdırdığı durum dizinleri (tmp.* içinde tb, alw
    # ve ims üçü birden: st_prep'in dosyaları; başka programın dizini bu üçünü birlikte taşımaz). Yalnız root'un, 2 saatten eski olanlar
    local d
    while IFS= read -r d; do [ -n "$d" ] && [ "$d" != "$TMP_ROOT" ] && rm -rf "$d"; done < <(find "$TMP_ORIG" -maxdepth 1 -type d -name 'csf_autogroup.*' -user "$(id -un)" -mmin +120 2>/dev/null)
    while IFS= read -r d; do [ -n "$d" ] && [ -f "$d/tb" ] && [ -f "$d/alw" ] && [ -f "$d/ims" ] && rm -rf "$d"; done < <(find "$TMP_ORIG" -maxdepth 1 -type d -name 'tmp.*' -user "$(id -un)" -mmin +120 2>/dev/null)
    return 0
}
trap tmp_exit EXIT
snap_copy() {    # KAYNAK HEDEF → kaynak paylaşımlı kilitle kopyalanır (yoksa hedef yok)
    [ -e "$1" ] || return 0
    [ -L "$2" ] && rm -f "$2"      # hedef bağ ise üstüne yazmak kaynağı ezerdi (csf_snapshot kopyalanacak dosyaya bağ kurmaz)
    # kopya kaynağın değişme zamanını taşır (saklanan kopyaların imzası dosya zamanı ve boyutundan: st_alw_sig). cp -p zamanı dosyayı
    # açarken okur (kopyadan ÖNCE): arada dosya değişirse kopya yeni içerik + eski zaman taşır, sonraki soru yeni zamanı görüp yeniden
    # kurar (tersi eskiyi yaşatırdı). Tek program (1.18.6; önce rm + stat + cat + touch)
    if command -v flock >/dev/null 2>&1; then
        flock -s -w 5 "$1" cp -p "$1" "$2" 2>/dev/null || { cp -p "$1" "$2" 2>/dev/null; SNAP_BUSY+="${SNAP_BUSY:+ }${1##*/}"; }
    else cp -p "$1" "$2" 2>/dev/null; fi
    return 0
}
# TUR: csf.deny'nin yokluğuna göre karar veren adımlar (ana okuma + ban geçmişi, sınır izleme, artık temizliği, görüntü) dosyanın CSF
# kilidiyle alınmış kopyasını okur (1.16.52). CSF / lfd dosyayı kilit altında boşaltıp yeniden yazıyor (1.16.49'da ölçüldü); tur o anda
# okursa banlar yok görünüyordu: gerçek CSF'te yanlış "otomatik ban eklenti dışında kaldırıldı" bildirimi, izleme ve ban geçmişinde biten
# kalıcı banlar oldu; artık temizliği elle banın kurtarma kopyasını ve istisna izinlerini silebiliyordu. Tur csf.deny'ye yazdığı için
# DENY_FILE bütün tur boyunca kopyaya çevrilmez (salt okur kiplerdeki csf_snapshot gibi): yalnız adımın süresince
deny_rd() {      # KOMUT… (eval) → komut DENY_FILE kilitle alınmış kopyayken çalışır
    local DENY_FILE="$DENY_FILE" c rc
    if [ -e "$DENY_FILE" ] && c=$(mktemp); then snap_copy "$DENY_FILE" "$c"; DENY_FILE="$c"; fi
    eval "$*"; rc=$?
    [ -n "$c" ] && rm -f "$c"; return $rc
}
csf_snapshot() { # salt okur kipler: CSF_VAR, CSF_DIR, DENY_FILE kilitle alınmış tutarlı kopyaya
    local d x; local -a lv=() le=()
    # dizin ana sürecin geçici kökünde sabit adla (mktemp çalıştırılmaz); kök yoksa eski yol
    if [ -n "$TMP_ROOT" ] && [ -d "$TMP_ROOT" ] && [ ! -e "$TMP_ROOT/snap" ]; then d="$TMP_ROOT/snap"; else d=$(tmp_dir) || return 0; fi
    tmp_reg "$d"; mkdir -p "$d/var" "$d/etc" || return 0
    # bağlar dizin başına TEK ln çağrısıyla (1.18.6; önce dosya başına bir program: CSF dizinlerinde onlarca dosya). Kilitle kopyalanacak
    # dosyalara bağ kurulmaz (kopya doğrudan yerine yazılır)
    for x in "$CSF_VAR"/* "$CSF_VAR"/.[!.]*; do [ -e "$x" ] || continue; case "${x##*/}" in csf.tempban|csf.tempallow) ;; *) lv+=("$x") ;; esac; done
    for x in "$CSF_DIR"/* "$CSF_DIR"/.[!.]*; do [ -e "$x" ] || continue
        case "$x" in "$CSF_DIR/csf.allow") ;; "$DENY_FILE") ;; *) le+=("$x") ;; esac; done
    [ "${#lv[@]}" -gt 0 ] && ln -s -t "$d/var" -- "${lv[@]}" 2>/dev/null
    [ "${#le[@]}" -gt 0 ] && ln -s -t "$d/etc" -- "${le[@]}" 2>/dev/null
    snap_copy "$CSF_VAR/csf.tempban" "$d/var/csf.tempban"
    snap_copy "$CSF_VAR/csf.tempallow" "$d/var/csf.tempallow"
    snap_copy "$CSF_DIR/csf.allow" "$d/etc/csf.allow"
    # csf.deny CSF_DIR'deyse kopyası da orada (o yolla okuyan da kopyayı görsün), değilse ayrı
    if [ "$DENY_FILE" = "$CSF_DIR/csf.deny" ]; then snap_copy "$DENY_FILE" "$d/etc/csf.deny"; DENY_FILE="$d/etc/csf.deny"
    else snap_copy "$DENY_FILE" "$d/deny"; DENY_FILE="$d/deny"; fi
    CSF_VAR="$d/var"; CSF_DIR="$d/etc"; SNAP_ON=1
    command -v flock >/dev/null 2>&1 && SNAP_LOCKED=1     # okuma CSF'in kilidine uydu (ip_info "locked_read")
}
case "$MODE" in ipinfo|objstate|status|lookup|inside|srcips|events|rplan) csf_snapshot ;; esac
case "$MODE" in   # KARAR DOSYASI: okuyan komut silmez; dosya değiştiren her komut siler (sonraki durum isteği yeniden hesaplar)
    ipinfo|objstate|status|lookup|inside|srcips|events|rplan|asnimpact|abuseblk|busy) ;;
    run) [ "$DRY" = 1 ] || karar_drop ;;
    *) karar_drop ;;
esac
case "$MODE" in
    status) LOG_MODE=quiet; do_status; exit $? ;;
    lookup) LOG_MODE=quiet; do_lookup "${ARGS[0]}"; _rc=$?; prof_dump; exit $_rc ;;   # AG_PROF=1: adım süreleri stderr'e
    rplan) LOG_MODE=quiet                        # {"ok":true,"ips":[{"ip","why"}]}: kaldırma eyleminin geri yükleyeceği tekiller, aynı işlevden
        cidr_range "${ARGS[0]:-}" && [[ "${ARGS[0]}" == */* ]] || { echo '{"ok":false,"error":"bad_input"}'; exit 2; }
        _o=""; while IFS=$'\t' read -r _i _w; do jstr "$_w"; _o+="${_o:+,}{\"ip\":\"$_i\",\"why\":$REPLY}"; done < <(restore_plan "${ARGS[0]}")
        # "in": aralığın içinde şu an duran tek IP banları (sgl_inside; kaldırma eyleminin --singles listesi), k: p kalıcı, t geçici
        _n=""; while IFS=$'\t' read -r _i _k _w; do jstr "$_w"; _n+="${_n:+,}{\"ip\":\"$_i\",\"k\":\"$_k\",\"why\":$REPLY}"; done < <(sgl_inside "${ARGS[0]}")
        # "nb": lfd'nin ağ banı açıksa lfd'nin bu blok için csf.tempip'te tuttuğu ban olayı sayısı ve eşiği (nb_count; kaldırma sayacı silmez)
        _b=""; if [ "$(conf_val LF_NETBLOCK)" = 1 ]; then nb_count "${ARGS[0]}"; _b=",\"nb\":{\"n\":$REPLY,\"c\":$(num "$NB_C"),\"h\":$(( $(num "$(conf_val LF_NETBLOCK_INTERVAL)") / 3600 ))}"; fi
        echo "{\"ok\":true,\"ips\":[$_o],\"in\":[$_n]$_b}"; exit 0 ;;
    ipinfo) LOG_MODE=quiet; do_ip_info "${ARGS[0]:-}"; _rc=$?; prof_dump; exit $_rc ;;   # AG_PROF=1: adım süreleri stderr'e
    objstate) LOG_MODE=quiet
        for _k in "${ARGS[@]}"; do [[ "$_k" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/([89]|[12][0-9]|3[0-2]))?$ ]] || { echo '{"ok":false,"error":"bad_input"}'; exit 2; }; done
        st_prep || exit 1
        if [ "$JSON" = 1 ]; then   # panel (Geçmiş "şu an" notu): {"ok":true,"st":{adres:kayıt}}
            printf '%s\n' "${ARGS[@]}" | obj_state | awk -F'\t' 'BEGIN { printf "{\"ok\":true,\"st\":{" } NF >= 3 { printf "%s\"%s\":%s", (n++ ? "," : ""), $1, $3 } END { print "}}" }'
        elif [ "${#ARGS[@]}" -gt 0 ]; then printf '%s\n' "${ARGS[@]}" | obj_state; else obj_state; fi; exit $? ;;
    abuseblk) LOG_MODE=quiet                     # CIDR ağ adresiyle (aralık kartının gönderdiği biçim); anahtar yoksa nokey
        abuse_key || { echo '{"ok":false,"error":"nokey"}'; exit 1; }
        [ "$ABUSE_ON" = 1 ] || { echo '{"ok":false,"error":"abuse_off"}'; exit 1; }
        cidr_range "${ARGS[0]:-}" && [[ "${ARGS[0]}" == */* ]] && [ "${ARGS[0]#*/}" -ge 16 ] && [ "${ARGS[0]#*/}" -le 31 ] &&
            ip2int "${ARGS[0]%/*}" && [ "$REPLY" -eq "$R_LO" ] || { echo '{"ok":false,"error":"bad_input"}'; exit 2; }
        abuse_block "${ARGS[0]}"; echo "{\"ok\":true,\"abuse\":$REPLY}"; exit 0 ;;
    events) LOG_MODE=quiet; do_events "${ARGS[0]}" "${ARGS[1]}" "${ARGS[2]}" "${ARGS[3]}"; exit $? ;;
    inside) LOG_MODE=quiet
        [ -z "$IMP_STATES" ] || [[ "$IMP_STATES" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(,[0-9]{1,3}(\.[0-9]{1,3}){3}){0,299}$ ]] || { echo '{"ok":false,"error":"bad_states"}'; exit 2; }
        do_inside "${ARGS[0]}"; exit $? ;;
    asnimpact) LOG_MODE=quiet; pa "imp · açılış"; do_asn_impact "${ARGS[0]}"; _rc=$?; prof_dump; exit $_rc ;;   # AG_PROF=1: adım süreleri stderr'e
    srcips) LOG_MODE=quiet; do_src_ips "${ARGS[0]}"; exit $? ;;
    prov)   LOG_MODE=file; take_lock || { act_out 3 "$M_BUSY"; exit 3; }
            svc_enforce 0; svc_export
            if [ "$ENABLED" = 0 ]; then ASN_BAN=0 asn_enforce; CLOUD_BAN=0 cloud_enforce 0; asn_release; else asn_enforce; cloud_enforce 0; asn_release; guard_update; fi
            prov_json; echo "{\"ok\":true,\"prov\":$REPLY}"; exit 0 ;;
    action) LOG_MODE=file; do_action "$ACT" "${ARGS[0]}" "${ARGS[1]}"; exit $? ;;
    config) LOG_MODE=file; do_config; exit $? ;;
    busy)   if lock_busy; then echo busy; else echo idle; fi; exit 0 ;;
    logrotate) logrotate_write && { echo "$LOGROTATE_CONF"; exit 0; }; exit 1 ;;   # install.sh çağırır   # eklenti "Şimdi çalıştır"dan önce sorar
    digest) LOG_MODE=file; owners_load; parse_deny "$DENY_FILE" 1; panel_init; digest_build
            if [ "$SEND" = 1 ]; then mail_cat IE_DIGEST && send_mail "$DG_SUBJ" "$DG_BODY" "$DG_HTML"; slack_on && [ "$IC_DIGEST" = 1 ] && ic_send Digest "$DG_SUBJ" "$DG_BODY"; log "$(m "$M_DG_SENT" "$ALERT_MAIL")"; ev digest "" "by=\"$AG_BY\""
            else printf '%s\n\n%s\n' "$DG_SUBJ" "$DG_BODY"; fi
            exit 0 ;;
esac
# Buraya yalnız tur (MODE=run) gelir. Bir mod içinde bash genişletme hatası olursa (ör. $(( )) sözdizimi) bash bütün case
# bloğunu terk eder, "exit" çalışmaz ve akış tura düşerdi: 2026-10-23'te --status bu yüzden gerçek bir tur çalıştırdı.
[ "$MODE" = run ] || { echo "csf_autogroup: '$MODE' modu yarıda kaldı (beklenmeyen hata); tur çalıştırılmadı" >&2; exit 3; }

# Tek seferde tek çalışma: cron turu uzarsa ikinci kopya aynı bloğu tekrar eklemesin.
# Kilidi alamayan kopya sağlık kaydına yazar (art arda iki atlamada bildirim; asıl tur takılı kalmış olabilir, bildirimi bu kopya gönderir)
lock_stuck() {
    [ "$DRY" = 1 ] && return 0
    local p="" s="" info="$M_HR_LOCK_NOPID"
    read -r p s 2>/dev/null < "$RUN_MARK"
    if [[ "$p" =~ ^[0-9]+$ ]] && [[ "$s" =~ ^[0-9]+$ ]] && [ "$p" != "$$" ] && [ -d "/proc/$p" ]; then info=$(m "$M_HR_LOCK_PID" "$p" "$(dur_text $(( $(date +%s) - s )))"); fi
    health_rec LockStuck 1 "$M_HR_LOCK_SUBJ" "$(m "$M_HR_LOCK_BODY" "$info")" "$M_HR_LOCK_OK"
    mail_flush
}
# Kilit alınamazsa (önceki tur sürüyor): cron'da 0 (atlanan tur hata değil), elle başlatılanda (terminal ya da kısa komut "run",
# AG_MANUAL=1) 3 = meşgul — 1.16.35 öncesi her durumda 0'dı, "csf-autogroup run" meşgulken başarılı görünüyordu (bulgu 114)
# 1.16.53: cron turu kilit için 90 sn bekler (canlıda 22:00 turu, panelden yapılan bir eylem kilidi tutarken "ATLANDI" ile kayboldu: eylemler
# csf -r ile 10–15 sn sürer; tur 15 dakika sonraya kalıyordu). Elle başlatılan tur beklemez: hemen meşgul (3) der
LK_W=${AG_LOCK_WAIT:-90}; { [ -t 0 ] || [ "${AG_MANUAL:-}" = 1 ]; } && LK_W=0
take_lock "$LK_W" || { [ "$RUN_MARK_OWN" = 1 ] && rm -f "$RUN_MARK" 2>/dev/null; log "$M_LOCKED"; lock_stuck; [ "$LK_W" = 0 ] && exit 3; exit 0; }
# Tur işareti betiğin başında yazıldı (run_mark_set); yazılamadıysa (önceki turun işareti duruyordu, o tur artık yok) şimdi.
# Kilit yoklanmaz: kilidi bir an tutan yoklama cron'un flock -n'ine denk gelirse tur atlanır (yukarıdaki satır).
[ "$RUN_MARK_OWN" = 1 ] || run_mark_set
[ "$DRY" = 1 ] && log "$M_DRY_ON"
[ ${#SETS[@]} -gt 0 ] && log "$(m "$M_DRY_OVR" "${SETS[*]}")"
declare -A TURN_B24=(); TURN_ADDED=(); RUN_T0=$(date +%s); RUN_LB=$(stat -c %s "$LOG_FILE" 2>/dev/null || echo 0)   # günlüğün tur başındaki boyu: araçların bu turdaki satırları
prof start
panel_init
owners_load
[ "$DRY" = 1 ] || owners_csf_sync      # 1.15.134 öncesi kayıtların sağlayıcı / ülkesi CSF verisinden (bir kez, DNS'siz)
RUN_MODE=1
logr "$M_START (v$VERSION)"
if [ "$ENABLED" = 0 ]; then
    [ "$DRY" = 1 ] || { ASN_BAN=0 asn_enforce; CLOUD_BAN=0 cloud_enforce 0; asn_release; hits_remove; guard_remove; }    # sağlayıcı ve bulut banı, sayaç, ban koruması CSF'te kapalı kalsın
    logr "$M_PAUSED"
    ev run "" "v=\"$VERSION\"" "dur=$(( $(date +%s) - RUN_T0 ))" "added=0" "warn16=0" "paused=true"
    exit 0
fi
# tur kilidi alındı ve CSF'in dosyaları yerinde: bu iki arıza sürüyorduysa düzeldi (bildirimi bu turun e-postasında)
health_rec LockStuck 0 "" "" "$M_HR_LOCK_OK"; health_rec CsfFile 0 "" "" "$M_HR_CSF_OK"

prof "turn başlangıç"
# ── Permanent deny limit ────────────────────────────────────────────────────
limit=$(grep "^DENY_IP_LIMIT" "$CSF_CONF" | cut -d'=' -f2 | tr -d ' "')
current_count=$(deny_count)          # CSF'in kendi sayımıyla aynı (do not delete satırları sınıra girmez)
if [ -n "$limit" ] && [ "$limit" -gt 0 ] 2>/dev/null; then
    percent=$((current_count * 100 / limit))
    logr "$(m "$M_PERM_USAGE" "$current_count" "$limit" "$percent")"
    if [ "$percent" -ge "$LIST_WARN_PCT" ]; then
        log "$(m "$M_PERM_WARN" "$LIST_WARN_PCT")"
        doluluk_satiri=$(m "$M_PERM_FULL" "$current_count" "$limit" "$percent")
    else
        doluluk_satiri=$(m "$M_PERM_USAGE" "$current_count" "$limit" "$percent")
    fi
    # sağlık kaydı: e-posta sürerken günde bir (eski "LIMIT_PERM gün" işaretiyle), Slack başlayınca ve düzelince, Geçmiş olayı
    HR_IS="$(m "$M_IC_PERM" "$percent")" HR_IB="$(m "$M_PERM_FULL" "$current_count" "$limit" "$percent")$NL$(m "$M_MAIL_PERMFULL_BODY")" HR_NOLOG=1 \
        health_rec ListPerm "$([ "$percent" -ge "$LIST_WARN_PCT" ] && echo 1 || echo 0)" "$(m "$M_MAIL_PERMFULL_SUBJ" "$percent")" "$(m "$M_MAIL_PERMFULL_BODY")" "$(m "$M_IC_PERM_OK" "$LIST_WARN_PCT")" "pct=$percent"
else
    log "$(m "$M_NOLIMIT" "DENY_IP_LIMIT")"; doluluk_satiri=""
fi

prof "turn kalıcı liste sınırı"
# ── Temp deny limit ─────────────────────────────────────────────────────────
temp_limit=$(grep "^DENY_TEMP_IP_LIMIT" "$CSF_CONF" | cut -d'=' -f2 | tr -d ' "')
# Geçici liste turda bir kez okunur (tb_load; aradaki adımlar geçici listeye yazmaz, geçici blok banları ondan sonra konur).
# Doluluk lfd'nin kendi ölçüsüyle: DENY_TEMP_IP_LIMIT dosyanın satır sayısıyla karşılaştırılır, aşınca en eskiler kalkar (lfd
# ipunblock; ölçüldü 2026-11-10). Önce çok portlu satır port başına sayılıyordu (csf -t'nin gösterimi) ve yüzde yüksek çıkıyordu.
tb_load
temp_current=$TB_NL
if [ -n "$temp_limit" ] && [ "$temp_limit" -gt 0 ] 2>/dev/null; then
    temp_percent=$((temp_current * 100 / temp_limit))
    logr "$(m "$M_TEMP_USAGE" "$temp_current" "$temp_limit" "$temp_percent")"
    if [ "$temp_percent" -ge "$LIST_WARN_PCT" ]; then
        log "$(m "$M_TEMP_WARN" "$LIST_WARN_PCT")"
        temp_doluluk_satiri=$(m "$M_TEMP_FULL" "$temp_current" "$temp_limit" "$temp_percent")
    else
        temp_doluluk_satiri=$(m "$M_TEMP_USAGE" "$temp_current" "$temp_limit" "$temp_percent")
    fi
    HR_IS="$(m "$M_IC_TEMP" "$temp_percent")" HR_IB="$(m "$M_TEMP_FULL" "$temp_current" "$temp_limit" "$temp_percent")$NL$(m "$M_MAIL_TEMPFULL_BODY")" HR_NOLOG=1 \
        health_rec ListTemp "$([ "$temp_percent" -ge "$LIST_WARN_PCT" ] && echo 1 || echo 0)" "$(m "$M_MAIL_TEMPFULL_SUBJ" "$temp_percent")" "$(m "$M_MAIL_TEMPFULL_BODY")" "$(m "$M_IC_TEMP_OK" "$LIST_WARN_PCT")" "pct=$temp_percent"
else
    log "$(m "$M_NOLIMIT" "DENY_TEMP_IP_LIMIT")"; temp_doluluk_satiri=""
fi

# ── Read csf.deny: singles (grouping) + CIDRs (coverage) ────────────────────
prof "turn geçici liste sınırı"
INEFF_RESET=1         # ineff_load beyaz listeyi bıraksın: tur izinleri değiştirebilir (izinli servisler, sağlayıcı istisnası)
deny_rd 'parse_deny "$DENY_FILE" 1'       # kilitle alınmış kopyadan (deny_rd): ban geçmişi de bu okumadan
pa "turn csf.deny okuma"; [ "$DRY" = 1 ] || deny_rd orphans_clean       # eklenti dışından kaldırılmış elle banların artıkları
pa "turn artık temizliği"; [ "$DRY" = 1 ] || deny_rd limit_watch # CSF sınır dolunca sildiyse: izlemeye al, bildir
pa "turn sınır izleme"; [ "$DRY" = 1 ] || proto_fix           # eski kısmi ban / istisnalara eksik UDP 443 (HTTP/3)
pa "turn UDP 443"; [ "$DRY" = 1 ] || { svc_enforce 0; svc_export; asn_enforce; cloud_enforce 0; asn_release; cloud_on_calc; hits_update; guard_update; }   # izinli servisler, sağlayıcı banı, bulut listeleri: istenen durum CSF'te mi
pa "turn servis/sağlayıcı/bulut zorlama"; [ "$DRY" = 1 ] || refresh_tasks; CR_OK=""   # günde bir: servis izin listeleri, CSF'in ASN verisi; kiralık listeler yenilenmiş olabilir: aralık önbelleği yeniden denetlensin
pa "turn günlük işler"; svc_health; cloud_health; svcx_health; net_health; own_health; imu_health; cdn_health; bkl_health   # yenilenemeyen kaynak: bildirim. Deneme turunda da: gösterir, yazmaz (ev, cnt_add, ic_track, svcx.told DRY'da yazmaz)
pa "turn sağlık"; cov_keep            # kapsama defteri: zorlamadan sonra yürürlükte olan her kapsama, ilk görüldüğü anla (kararlar buradan okur)
pa "turn kapsama defteri"

prof "turn denetim+zorlama"
# ── /24 grouping (permanent): auto-ban + drop singles ───────────────────────
asn_banned            # CSF'te banlı sağlayıcılar (ASB): aşağıdaki adımlar (sahip satırı, yakın kapsama) okur
pa "turn asn_banned"
perm_cls_preload      # PERMBLOCK tekillerinin servisi: durum ekranıyla aynı kaynak (bütün lfd arşivi + önbellek), tek tarama
pa "turn perm_cls_preload"
added24=0                            # blok kararı aşağıda, geçici banlar okunduktan sonra, bütün yollar birlikte (lv_unit B24)

prof "turn /24 kalıcı gruplama"
# ── /16: şüpheli ağ uyarısı geçici banlar okunduktan sonra, kalıcı ve geçici tekiller birlikte (aşağıda) ─
warn16=0
# ── Read temp bans ──────────────────────────────────────────────────────────
# IPv6 satırları (ör. "2001:db8::1") IPv4 sayılmasın diye adres tam eşleşmeli. Kalıcı ban kapsamındaki geçici tekil banlar artık
# kaldırılmaz (1.15.175): kendi süreleriyle biter, eşiğe zaten sayılmaz (kapsama kararı "önce"). Önce csf -tr ile kaldırılıp
# clean_temp olayı yazılıyordu; eski olaylar Geçmiş'te okunmaya devam eder
declare -A temp_count24 temp_ips24 TNOTE
TC_LO=(); TC_HI=()
for x in "${TB_RI[@]}"; do cidr_range "${TB_A[x]}" && { TC_LO+=("$R_LO"); TC_HI+=("$R_HI"); }; done   # temp_covers
for x in "${!TB_A[@]}"; do
    ip="${TB_A[x]}"; [[ "$ip" =~ $IPV4_RE ]] || continue
    [ -z "${TNOTE[$ip]+x}" ] || continue; TNOTE[$ip]="${TB_C[x]}"
done
# eşik sayımı (temp_elig; panelle ortak): son turdan bu yana her blokta AYNI ANDA geçici banlı en çok tekil (ban geçmişi + geçici
# liste). Şu an listede olmayan (iki tur arasında açılıp kapanmış) banlar da sayılır; kalıcıya alınmış, aralık banının içinde
# kalan ve izinli IP'ler sayılmaz
bl_update                           # ban geçmişi: son turdan beri gelen banlar dosyaya (eşik de aynı görünümden sayar)
temp_t0; TURN_T0=$REPLY; TURN_NOW=$(date +%s)
temp_elig "$TURN_T0" "$TURN_NOW"
for ip in "${!TEL_NOTE[@]}"; do [ -n "${TNOTE[$ip]+x}" ] || TNOTE[$ip]="${TEL_NOTE[$ip]}"; done
for p in "${!TPK_N[@]}"; do temp_count24[$p]=${TPK_N[$p]}; temp_ips24[$p]="${TPK_I[$p]}"; done
TPK_OK=1                            # aynı süreçte panel yolu (lookup) yeniden hesaplamasın
B24TA_OK=""; b24_ta                 # blok başına geçici eşiğin saydığı geçici tekiller (blokta "türü fark etmeden" yolu: b24_hit ALL)
[ "$DRY" = 1 ] || echo "$TURN_NOW" > "$TEMP_SINCE_FILE"

prof "turn geçici okuma"
# Bir basamağın (duyurulan aralık ya da /16) bildirim kararı: susturma, son uyarıdan beri yeni IP, günde bir. Hangi tekilin sayıldığı
# burada değil sayımda belli olur (sgl_elig → cov_decide: kapsamadan önce banlanmış ya da kapalı servise gelmiş tekil IP listesine hiç
# girmez; önce bu işlevde dört ayrı "zaten kapalı" dalı vardı). Bildirilecekse LW_BODY'ye mail parçası, olay ve sayaç işareti yazılır.
# level_warn SEVİYE(B24|PFX|N16|WID) CIDR "IP'ler" [YOL] [ALT_BİRİM] → 0 = bildirildi (olay türü: B24, PFX ve WID warnpfx, N16 warn16; seviye "lv" alanında)
level_warn() {
    local L="$1" c="$2" ips="$3" P="${4:-ALL}" U="${5:-}" ty lo hi n=0 np=0 nt=0 ns pe=0 i ip lwl lips lcnt ltot ln fresh lt key word cnt
    local -A sx=()
    case "$L" in B24|PFX|WID) ty=warnpfx; key="WARNPFX_$c" ;; *) ty=warn16; key="WARN16_${c%.0.0/16}" ;; esac
    unit_word "$L"; word="$REPLY"
    cidr_range "$c" || return 1; lo=$R_LO; hi=$R_HI
    if ign_covers "$c" && ign_until "$IGN_HIT"; then logr "$(m "$M_IGN16" "$word" "$c" "$IGN_UNTIL_TXT")"; return 1; fi
    for ip in $ips; do
        n=$((n + 1)); sx[${ip%.*}]=1
        if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then np=$((np + 1)); else nt=$((nt + 1)); fi
    done
    ns=${#sx[@]}
    # aralığın kendi kısmi banı (pe = satırının tarihi): sayılan tekiller bandan sonra açık servise gelenlerdir; olay "after" ile
    # işaretlenir, önceki uyarı ve günlük sınır yalnız bandan sonraki uyarıya bakar
    pcv_load; for i in "${!PCV_C[@]}"; do [ "${PCV_C[i]}" = "$c" ] && pe="${PCV_T[i]}"; done
    # aynı aralık için son uyarıdan bu yana yeni IP gelmediyse tekrar bildirilmez (Kontrol edilecekler'de zaten duruyor)
    lwl=$(grep -F "\"type\":\"$ty\",\"cidr\":\"$c\"" "$EVENTS_FILE" 2>/dev/null | tail -n 1)
    [ "${pe:-0}" -gt 0 ] && [[ "$lwl" != *"\"after\":$pe"* ]] && lwl=""
    if [ -n "$lwl" ]; then
        lips=" $(json_ips <<< "$lwl" | tr '\n' ' ')"
        lcnt=$(grep -oE '"ip":"' <<< "$lwl" | grep -c .); ltot=$(grep -oE '"total":[0-9]+' <<< "$lwl" | head -n 1 | cut -d: -f2)
        ln=$(grep -oE '"n":[0-9]+' <<< "$lwl" | head -n 1 | cut -d: -f2)
        fresh=0
        for ip in $ips; do [[ "$lips" == *" $ip "* ]] || { fresh=1; break; }; done
        [ "$fresh" = 1 ] && [ "$lcnt" -gt 0 ] && [ "${ltot:-0}" -gt "$lcnt" ] && [ "$n" -le "${ln:-0}" ] && fresh=0   # liste kısaltılmışsa sayıya bak
        [ "$fresh" = 0 ] && { logr "$(m "$M_SAME16" "$word" "$c")"; return 1; }
    fi
    # günde en çok bir uyarı; kısmi banlı aralıkta bugünkü uyarı bandan ÖNCE atıldıysa sayılmaz
    if grep -qF "$key $TODAY" "$SAYAC_FILE"; then
        lt=0; [[ "$lwl" =~ ^\{\"t\":([0-9]+) ]] && lt="${BASH_REMATCH[1]}"
        if [ "${pe:-0}" -eq 0 ] || [ "$lt" -ge "$(date -d 'today 00:00' +%s)" ]; then logr "$(m "$M_SKIP16" "$word" "$c")"; return 1; fi
    fi
    local ex=() b=""
    cnt_text "$L" "$P" "$n" "$np" "$nt" "$U"; cnt="$REPLY"     # otomatik banla aynı söz (blokta alt birim sayısı yok)
    case "$L" in
        WID) log "$(m "$M_WARNWID" "$c" "$cnt")"; b+="$(m "$M_WARNPFX_B" "$c" "$cnt")$NL" ;;
        B24) log "$(m "$M_WARNB24" "$c" "$cnt")"; b+="$(m "$M_WARNB24_B" "$c" "$cnt")$NL" ;;
        PFX) log "$(m "$M_WARNPFX" "$c" "$cnt")"; b+="$(m "$M_WARNPFX_B" "$c" "$cnt")$NL" ;;
        *)   log "$(m "$M_WARN16" "${c%.0.0/16}" "$cnt")"; b+="$(m "$M_WARN16_B" "${c%.0.0/16}" "$cnt")$NL" ;;
    esac
    # otomatik ban seçiliydi ama konamadı (lv_unit → range_auto): neden bildirimde ve olayda ("nb" / "nbw"; panel aynı sözü yazar)
    [ "${LW_NOBAN:-}" = fail ] && b+="$M_NB_FAIL$NL"   # izinli adres / sunucunun kendi adresi 1.16.26'dan beri "Atlandı" kaydı (wl_skip)
    WL_HIT=""; wl_overlap "$lo" "$hi" && { wl_short "$WL_HIT"; b+="$(m "$M_WL_NOTE" "$REPLY")$NL"; }
    if part_note "$lo" "$hi"; then local pnc="${REPLY%%|*}"; svc_names "${REPLY#*|}"; rule_text svc "$REPLY"; b+="$(m "$M_PART_NOTE" "$pnc" "$REPLY")$NL"; fi
    unit_lines "$c" "$ips" mix; b+="$REPLY"
    LW_BODY="$b"; cnt_add "$key $TODAY"
    jstr "$WL_HIT"
    [ "${pe:-0}" -gt 0 ] && ex+=("after=$pe")
    local nbx=(); if [ -n "${LW_NOBAN:-}" ]; then local nbj; nbj="$REPLY"; jstr "${LW_NOBANW:-}"; nbx=("nb=\"$LW_NOBAN\"" "nbw=$REPLY"); REPLY="$nbj"; fi
    ev "$ty" "$c" "n=$n" "perm=$np" "temp=$nt" "subnets=$ns" "wl=$REPLY" "total=$IPS_TOTAL" "ips=$IPS_J" "${ex[@]}" "lv=\"${L,,}\"" "path=\"${P,,}\"" "${nbx[@]}" "${CNT_KV[@]}" "${CNT_U[@]}"
    return 0
}
# OTOMATİK ARALIK BANI (1.16.1; kullanıcı: "isteyen duyurulan aralığı da banlatabilsin"). Seviyenin ACT'i ban ise eşiği aşan birim
# banlanır; elle aralık banının korumalarıyla: susturulmuşsa, zaten kapsanıyorsa ya da geçici banlıysa dokunulmaz; sunucunun kendi
# adresini içeriyorsa ya da izinli adresi kesecekse (wl_range16 → wl_cut) BANLANMAZ, bildirime düşer; izin denetimi doğrulanamadıysa
# sonraki tura kalır. Ban bitince (geçici) aralık, son karardan (ban, kaldırma, süre dolması) beri YENİ bir tekil ban gelmedikçe yeniden
# banlanmaz: duran kalıcı tekiller aralığı her bitişte yeniden banlatmasın (bildirimdeki "yeni IP yoksa yinelenmez" kuralının karşılığı).
# İçindeki tekil banlara dokunulmaz (1.15.175). Olay türü /24 ile aynı (add24 kalıcı, temp24 geçici), seviye "lv" alanında.
# range_auto SEVİYE(B24|PFX|N16|WID) YOL CIDR "IP'ler" [ALT_BİRİM] → 0 = banlandı (RA_BODY = mail parçası, RA_KIND = olay türü) · 1 = banlanamadı: bildir ·
# 2 = yapılacak şey yok. Blok (/24) da buradan geçer (1.16.7); 1.16.8'den beri günlük, bildirim, csf yorumu ve olay da her seviyede
# aynı biçimde (önce bloğun yedi ayrı mesaj ailesi vardı). Yorumlar okuyucuların tanıdığı kalıplarla başlar: "Auto-grouped /N",
# "Auto-grouped temp /N", "Auto-grouped from temp /N"
range_auto() {
    local L="$1" P="$2" c="$3" ips="$4" U="${5:-}" lo hi n=0 np=0 nt=0 ns ip bk word bits lt=0 fresh=0 need=1 secs txt wlp key pre="" cnt wk IFS=$' \t\n'; local -A sx=(); local wlpkv=() tkv=()
    bits="${c#*/}"; unit_word "$L"; word="$REPLY"; watch_key "$c"; key="$REPLY"; [ "$L" = B24 ] && pre="$key"
    cidr_range "$c" || return 2; lo=$R_LO; hi=$R_HI
    # susturma üst seviyelerde bildirimi de banı da durdurur; blokta yalnız "atlandı" bildirimini (wl_report) — blok banı susturmaya bakmaz
    if [ "$L" != B24 ] && ign_covers "$c" && ign_until "$IGN_HIT"; then logr "$(m "$M_IGN16" "$word" "$c" "$IGN_UNTIL_TXT")"; return 2; fi
    perm_covers "$lo" "$hi" && return 2
    [ "$L" = B24 ] || { tb_present "$c" && return 2; }
    for ip in $ips; do
        n=$((n + 1)); sx[${ip%.*}]=1
        if [ -n "${SINGLE_NOTE[$ip]+x}" ]; then np=$((np + 1)); else nt=$((nt + 1)); fi
    done
    ns=${#sx[@]}
    local kind rk=0 rep dnd dc="" dt="" de=false xk
    cell_res "$L" "$P"; kind="$CELL_BAN"
    # SON KARARDAN BERİ YENİ TEKİL: birimin en yeni ban / kaldırma / bitiş olayından sonra banlanmış tekil yoksa birim yeniden banlanmaz —
    # duran kalıcı tekiller her ban bitişinde birimi yeniden banlatmasın. Üst seviyelerde her yolda; blokta yalnız duran tekilleri sayan
    # yollar (kalıcı tekil, türü fark etmeden) GEÇİCİ ban veriyorsa: bloğun aynı anda yolu zaten yalnız son turdan beri olanı, dağınık
    # yolu bloğun son kararından sonraki banları sayar (temp_elig), kalıcı ban ise bir kez konur (elle kaldırılan blokta duran tekiller
    # eşiği dolduruyorsa yeniden banlanır: 1.15.27 kararı)
    # 1.16.51: blokta son karar OTOMATİK KALDIRMA (expire: eski blok banı) ise her yolda bu denetim yapılır — kaldırılan eski blok, içindeki
    # tarihsiz ya da dönem içi tekillerle sonraki turda yeniden konuyordu (kaldırmanın amacını boşa çıkarıyordu). Elle kaldırmada 1.15.27
    # kararı aynen: duran tekiller eşiği dolduruyorsa yeniden banlanır
    local le; le=$(grep -F "\"cidr\":\"$c\"" "$EVENTS_FILE" 2>/dev/null | grep -E "\"type\":\"($EV_DECIDE_TYPES)\"" | tail -n 1)
    # 1.16.51: blokta aynı anda yolu da (geçici ban): o yolun sayımı (temp_peak) şu an hâlâ geçici banlı eski tekilleri de sayar; blok banı
    # tekillerin kendi banından önce biterse aynı tekiller bloğu hemen yeniden banlatıyor, izlemede ikinci sayılıp kalıcıya alıyordu
    if [ "$L" != B24 ] || { [ "$kind" = temp ] && [ "$P" != SLOW ]; } || [[ "$le" == *'"type":"expire"'* ]]; then
        lt=$(printf '%s' "$le" | grep -oE '^\{"t":[0-9]+' | cut -d: -f2)
        if [[ "$lt" =~ ^[0-9]+$ ]] && [ "$lt" -gt 0 ]; then
            # dağınık yol dönem içindeki eski banları da sayar: son karardan sonra eşik kadar yeni IP gerekir
            if [ "$P" = SLOW ]; then bk="RULE_${L}_SLOW_N"; need="${!bk}"; fi
            for ip in $ips; do [ "${SGL_T[$ip]:-${TEL_T[$ip]:-0}}" -gt "$lt" ] && { fresh=$((fresh + 1)); [ "$fresh" -ge "$need" ] && break; }; done
            [ "$fresh" -ge "$need" ] || { logr "$(m "$M_RNG_OLD" "$c")"; return 2; }
        fi
    fi
    # izinli adres ya da sunucunun kendi adresi: birim atlanır ve "Atlandı" olarak bildirilir (wl_skip: olay skip_wl, Kontrol edilecekler
    # satırı, günde bir). 1.16.26'dan beri her seviyede aynı; önce üst seviyelerde neden yalnız seviye bildiriminin metnindeydi (RA_NOBAN)
    if [ "$L" = B24 ]; then
        if wl_check "$pre" "$ips"; then wl_skip "$c" "$n" "$pre" "$ips" "$([ "$P" = PERM ] && echo perm || echo temp)" "$L" "$P"; return 2; fi
    else
        local nia skk; nia=$(wc -w <<< "$ips"); skk=temp; [ "$P" = PERM ] && skk=perm
        if self_overlap "$lo" "$hi"; then WL_HIT="$M_WL_SELF: $SELF_HIT"; WL_RETRY=0
            wl_skip "$c" "$nia" "$c" "$ips" "$skk" "$L" "$P"; return 2; fi
        WL_HIT=""; WL_RETRY=0; WL_PASS=""; wl_range16 "${c%.*.*}" "$lo" "$hi" "$ips"
        if [ "${WL_RETRY:-0}" = 1 ]; then logr "$(m "$M_RNG_RETRY" "$c")"; DNS_RETRY=$((DNS_RETRY + 1)); return 2; fi
        if [ -n "$WL_HIT" ]; then wl_skip "$c" "$nia" "$c" "$ips" "$skk" "$L" "$P"; return 2; fi
    fi
    wlp="$WL_PASS"; [ -n "$wlp" ] && { jstr "$wlp"; wlpkv=("wlp=$REPLY"); }
    # SONUÇ — her seviyede aynı: kalıcı ban (hücrenin ban türü) · izlenen birimde RULE_.._REP. otomatik geçici banda kalıcıya alma · geçici
    # ban (birim izlemeye girer; süre hücrenin RULE_.._WATCH'ı). Tekrar sayısı olay kaydındaki zincirden (rng_chain: birimin izlemedeki
    # otomatik geçici banları, hangi yoldan olursa olsun; "İzlemeden çıkar" ve kalıcı ban sıfırlar). İzleme elle yeniden başlatıldıysa
    # (sayaç satırı var, zincir kopmuş) en az 2. ban sayılır
    xk="RULE_${L}_${P}_REP"; rep="${!xk:-0}"; [[ "$rep" =~ ^[0-9]+$ ]] || rep=0
    if [ "$kind" != perm ] && [ "$rep" -gt 0 ] && cnt_watched "$key"; then
        rng_chain "$c"; rk=$(( (REPLY > 0 ? REPLY : 1) + 1 )); [ "$rk" -ge "$rep" ] && kind=promo
    fi
    # silinmez işareti: hücrenin RULE_.._DND'si. Hücrenin RULE_.._DNDN'si varsa (bloğun kalıcı tekil yolu) doğrudan kalıcı banda işareti
    # o belirler: kalıcı tekil sayısı eşiğe ulaştıysa ya da birim izleniyorsa (geçici banı bitmiş ya da liste sınırıyla silinmiş, yeniden geldi)
    xk="RULE_${L}_${P}_DND"; dnd="${!xk:-0}"; xk="RULE_${L}_${P}_DNDN"
    if [ "$kind" = perm ] && [ -n "${!xk:-}" ]; then dnd=0; { [ "$np" -ge "${!xk}" ] || cnt_watched "$key"; } && dnd=1; fi
    [ "$dnd" != 0 ] && { dc=" - do not delete"; dt=" [do not delete]"; de=true; }
    # sayım sözü — yolun ne saydığı (günlük, bildirim ve csf yorumu aynı sözden; bildirimle ortak işlev)
    cnt_text "$L" "$P" "$n" "$np" "$nt" "$U"; cnt="$REPLY"; tkv+=("${CNT_KV[@]}")
    if [ "$kind" = perm ] || [ "$kind" = promo ]; then
        if [ "$kind" = promo ]; then csf_run -d "$c" "$(m "$M_RNG_PC" "$bits" "$cnt" "$rk" "$dc")"
        else csf_run -d "$c" "$(m "$M_RNG_C" "$bits" "$cnt")$dc"; fi
        # csf -d başarısızken de 0 döner → dosyada gerçekten var mı diye bakılır
        perm_added "$c" || { log "$(m "$M_RNG_FAIL" "$c")"; RA_NOBAN="fail"; return 1; }
        DC_LO+=("$lo"); DC_HI+=("$hi"); DC_TXT+=("$c"); cnt_del_prefix "$key"      # kalıcı ban: izleme bitti
        if [ "$kind" = promo ]; then
            log "$(m "$M_RNG_POK" "$word" "$c" "$cnt" "$rk" "$dt")"
            RA_BODY="$(m "$M_RNG_PB" "$c" "$word" "$cnt" "$rk" "$dt")$NL"; RA_KIND=promote; tkv+=("rk=$rk" "dnd=$de")
        else
            log "$(m "$M_RNG_OK" "$word" "$c" "$cnt")$dt"
            RA_BODY="$(m "$M_RNG_B" "$c" "$word" "$cnt")$dt$NL"; RA_KIND=add24; tkv+=("dnd=$de")
        fi
        [ "$de" = true ] || TURN_ADDED+=("$c")      # turun sonundaki liste sınırı denetimi (CSF bu turda silerse)
    else
        temp_block_sec "${L}_${P}"; secs="$REPLY"; txt=$(dur_text "$secs")
        csf_run -td "$c" "$secs" "$(m "$M_RNG_TC" "$bits" "$cnt" "$txt")"
        temp_added "$c" || { log "$(m "$M_RNG_FAIL" "$c")"; RA_NOBAN="fail"; return 1; }
        TC_LO+=("$lo"); TC_HI+=("$hi")
        # süresi dolmuş eski sayaç satırı tur sonuna kadar duruyordu (IP kartı o arada "izlenmiyor" diyordu): önce silinir. Birim izlemede
        xk="RULE_${L}_${P}_WATCH"; cnt_del_prefix "$key"; cnt_add "$key $TODAY"; watch_mark "$key" "${!xk:-$WATCH_DAYS}"
        log "$(m "$M_RNG_TOK" "$word" "$c" "$cnt" "$txt")"
        RA_BODY="$(m "$M_RNG_TB" "$c" "$word" "$cnt" "$txt" "${!xk:-$WATCH_DAYS}")$NL"; RA_KIND=temp24; tkv+=("ttl=$secs")
    fi
    [ "$L" = B24 ] && TURN_B24[$pre]=1          # bu turda banlanan blok: üst seviyelerin sayımı tekillerini saymaz
    unit_lines "$c" "$ips" mix; RA_BODY+="$UL_OWN"; owner_kv
    [ -n "$wlp" ] && { wl_short "$wlp"; RA_BODY+="$(m "$M_WLP" "$REPLY")$NL"; }
    RA_BODY+="$UL_IPS"
    ev "$RA_KIND" "$c" "n=$n" "lv=\"${L,,}\"" "path=\"${P,,}\"" "perm=$np" "temp=$nt" "subnets=$ns" "${tkv[@]}" "${OKV[@]}" "${wlpkv[@]}" "total=$IPS_TOTAL" "ips=$IPS_J" "${CNT_U[@]}"
    return 0
}
rngban=0; rng_body=""; rngtemp=0; rngt_body=""; rngprom=0; rngp_body=""   # kalıcı / geçici / kalıcıya alma: üç bildirim bölümü, her seviyenin (blok dahil) satırları birlikte
# Birimin kararı (lv_pick: tutan yollardan sonucu en ağır olan) uygulanır: otomatik ban (range_auto; banlanamıyorsa bildirim) ya da bildirim.
# Seviyeler aşağıdan yukarı; alt seviyede eşiği aşan birimin tekilleri üstte sayılmadı (net_count)
warnwid=0; warnw_body=""; warnb24=0; warnb_body=""
lv_unit() {      # SEVİYE(B24|PFX|N16|WID) BİRİM(a.b.c | aralık | A.B | geniş ağ) CIDR
    local L="$1" c="$3"
    pa "lu · öncesi"; lv_pick "$L" "$2" || { pa "lu · seçim"; return 0; }
    pa "lu · seçim"
    RA_NOBAN=""; RA_NOBANW=""; LW_NOBAN=""; LW_NOBANW=""
    [ "$L" = B24 ] || pc "t16 eşiği aşan birim"
    if [ "$LV_R" -ge 2 ]; then
        range_auto "$L" "$LV_P" "$c" "$LV_IPS" "$LV_U"
        case $? in
            0) case "$L:$RA_KIND" in
                   B24:add24)   added24=$((added24 + 1)); rng_body+="$RA_BODY" ;;
                   B24:temp24)  temp_added24=$((temp_added24 + 1)); rngt_body+="$RA_BODY" ;;
                   B24:promote) temp_perm_added24=$((temp_perm_added24 + 1)); rngp_body+="$RA_BODY" ;;
                   *:temp24)    rngtemp=$((rngtemp + 1)); rngt_body+="$RA_BODY" ;;
                   *:promote)   rngprom=$((rngprom + 1)); rngp_body+="$RA_BODY" ;;
                   *)           rngban=$((rngban + 1)); rng_body+="$RA_BODY" ;;
               esac; return 0 ;;
            2) return 0 ;;
        esac
        LW_NOBAN="$RA_NOBAN"; LW_NOBANW="$RA_NOBANW"     # banlanamadı: bildirim nedeni söyler
    fi
    level_warn "$L" "$c" "$LV_IPS" "$LV_P" "$LV_U" || return 0
    case "$L" in B24) warnb24=$((warnb24 + 1)); warnb_body+="$LW_BODY" ;; PFX) warnpfx=$((warnpfx + 1)); warnp_body+="$LW_BODY" ;; N16) warn16=$((warn16 + 1)); warn_body+="$LW_BODY" ;; WID) warnwid=$((warnwid + 1)); warnw_body+="$LW_BODY" ;; esac
}
# ── Temp /24 grouping ───────────────────────────────────────────────────────
temp_added24=0; temp_perm_added24=0
# BLOK (/24) ADIMI — bütün yollar tek kararda (lv_unit B24 → lv_pick → range_auto; üst seviyelerle aynı akış). Yollar: kalıcı tekil banlar
# (count24), aynı anda geçici banlar (temp_count24: temp_peak), dağınık geçici banlar (TSL_N: son RULE_B24_SLOW_WIN saatte farklı IP).
# Birden çok yol tutarsa sonucu en ağır olan uygulanır (kalıcı ban > geçici ban), blok başına turda tek işlem. Önce iki ayrı döngüydü
# (kalıcı tekiller geçici liste okunmadan önce, geçici yollar sonra)
for prefix in $(printf '%s\n' "${!count24[@]}" "${!ipsold24[@]}" "${!temp_count24[@]}" "${!TSL_N[@]}" "${!TA24[@]}" | sort -uV); do lv_unit B24 "$prefix" "$prefix.0/24"; done   # ipsold24: ALL yolu kendi döneminde (1.16.25) blok PERM döneminden eski tekilleri de sayabilir
logr "$(m "$M_24_DONE" "$added24")"
logr "$(m "$M_T24_DONE" "$temp_added24" "$temp_perm_added24")"

NB_MAIL=""; NB_N=0
nb_events             # lfd'nin yeni ağ banları Geçmiş'e (1.15.178) ve bildirime (1.16.27; önce yalnız Geçmiş'te)
[ "$NB_N" -gt 0 ] && mail_add "$(m "$M_LFDNB_SUBJ" "$NB_N")" "$M_LFDNB_BODY$NL$NL$NB_MAIL"
prof "turn /24 geçici gruplama"
# ── /16: şüpheli ağ, kalıcı ve geçici tekiller birlikte; yalnız uyarı, günde bir kez ──────────────
# Aynı ağdan gelen saldırı, LFD'nin onu hangi listeye koyduğuna bakılmadan görülsün: bir IP bir kez sayılır
# (iki listede birden varsa kalıcı sayılır). Bu turda banlanan bloklar (kalıcı ya da geçici) sayılmaz. Sayım net_count'ta
# (Kontrol edilecekler ve IP kartıyla ortak).
net_count
# basamağa yaklaşan ağlarda sahibi / duyurulan aralığı bilinmeyen bloklar şimdi sorulur (sayım sahip ve aralık başına); yoksa yeni
# blokların sahibi tur sonundaki zenginleştirmeye kalıyor, ilk tur aralığı bilinmeden sayılıyordu
if own_can; then own_pre && { net_reset; net_count; }; fi
pa "t16 · /16 sayımı"
warn16=0; warnpfx=0; warn_body=""; warnp_body=""; temp_warn16=0
asn_banned
pa "t16 · asn_banned"
for c in $(printf '%s\n' "${!NP_N[@]}" | sed 's/^[A-Z]*://' | sort -uV); do lv_unit PFX "$c" "$c"; done
pa "t16 · duyurulan aralık"
for prefix in $(printf '%s\n' "${!NO_KEYS[@]}" | sed 's/^[A-Z]*://' | sort -uV); do lv_unit N16 "$prefix" "$prefix.0.0/16"; done
pa "t16 · /16"
for c in $(printf '%s\n' "${!NW_N[@]}" | sed 's/^[A-Z]*://' | sort -uV); do lv_unit WID "$c" "$c"; done
pa "t16 · geniş ağ"
# otomatik banların bildirimi: seviyeden bağımsız üç bölüm (birimin türü satırında); sayılar blok + üst seviyeler
[ "$(( added24 + rngban ))" -gt 0 ] && mail_add "$(m "$M_MAILRNG_SUBJ" "$(( added24 + rngban ))")" "$M_MAILRNG_BODY$NL$NL$rng_body"
[ "$(( temp_added24 + rngtemp ))" -gt 0 ] && mail_add "$(m "$M_MAILRNGT_SUBJ" "$(( temp_added24 + rngtemp ))")" "$M_MAILRNGT_BODY$NL$NL$rngt_body"
[ "$(( temp_perm_added24 + rngprom ))" -gt 0 ] && mail_add "$(m "$M_MAILRNGP_SUBJ" "$(( temp_perm_added24 + rngprom ))")" "$M_MAILRNGP_BODY$NL$NL$rngp_body"
[ "$warnb24" -gt 0 ] && mail_add "$(m "$M_MAILB24W_SUBJ" "$warnb24")" "$M_MAILB24W_BODY$NL$NL$warnb_body"
if [ "$warnpfx" -gt 0 ]; then
    mail_add "$(m "$M_MAILPFX_SUBJ" "$warnpfx")" "$(printf '%b' "$(m "$M_MAILPFX_BODY")")$NL$NL$warnp_body"
fi
if [ "$warn16" -gt 0 ]; then
    mail_add "$(m "$M_MAIL16_SUBJ" "$warn16")" "$(printf '%b' "$(m "$M_MAIL16_BODY")")$NL$NL$warn_body"
fi
[ "$warnwid" -gt 0 ] && mail_add "$(m "$M_MAILWID_SUBJ" "$warnwid")" "$M_MAILWID_BODY$NL$NL$warnw_body"
logr "$(m "$M_16_DONE" "$warnpfx" "$warn16" "$warnwid" "$(( rngban + rngtemp + rngprom ))")"

prof "turn /16 şüpheli ağ"
# ── Kontrol edilecekler'in kalıcı kaydı: izinli IP'den ihlal (IP başına günde bir), açık servis (aralık başına günde bir) ──
# Olay Geçmiş'e yazılır; aynı gün ilk kez görülenler bildirime de girer — kendi sınıfı: e-posta IE_REVIEW, Slack IC_REVIEW
# (1.15.3; önce tur bildirimleriyle birlikte IE_RUN / IC_RUN'du, ayrı açılıp kapatılamıyordu)
allow_viol_events
part_open_events
under_events          # ban altında ihlal: kapsama servisi kapatırken sonradan banlanan tekiller (kapsama başına günde bir, yalnız yeni IP)
[ "${#UB_MAIL[@]}" -gt 0 ] && mail_add "$(m "$M_UNDER_SUBJ" "$UB_N")" "$M_UNDER_BODY$NL$NL$(printf '%s\n' "${UB_MAIL[@]}")" "" IE_REVIEW
[ "${#AV_MAIL[@]}" -gt 0 ] && mail_add "$(m "$M_AVIOL_SUBJ" "${#AV_MAIL[@]}")" "$M_AVIOL_BODY$NL$NL$(printf '%s\n' "${AV_MAIL[@]}")" "" IE_REVIEW
[ "${#PO_MAIL[@]}" -gt 0 ] && mail_add "$(m "$M_POPEN_SUBJ" "${#PO_MAIL[@]}")" "$M_POPEN_BODY$NL$NL$(printf '%s\n' "${PO_MAIL[@]}")" "" IE_REVIEW

prof "turn izinli ihlal+açık servis"
# ── Whitelist skips: one email per run (each block once per day) ────────────
if [ "$wl_skipped" -gt 0 ]; then
    mail_add "$(m "$M_MAILWL_SUBJ" "$wl_skipped")" "$(printf '%b' "$(m "$M_MAILWL_BODY")")$NL$NL$wl_skip_body"
fi

prof "turn atlananlar"
# ── Eski blok banları (Ayarlar → Saklama; varsayılan kapalı) ────────────────
if [ "$BLOCK_EXPIRE_AUTO" = 1 ]; then
    expire_blocks cron
    [ "$EXP_N" -gt 0 ] && mail_add "$(m "$M_EXP_SUBJ" "$EXP_N")" "$(m "$M_EXP_BODY" "$BLOCK_EXPIRE_DAYS")$NL$NL$EXP_BODY"
fi

prof "turn eski banlar"
# ── SAĞLIK KAYDI: güvenlik duvarı, bildirim kanalları, durum dizini, DNS, kuralların uygulanması (health_rec; sorun sürerken
# e-posta günde bir, Slack başlayınca, düzelince "düzeldi") ────────────────────────────────────────────────────────────────────────────
mail_q_retry                          # önceki turlarda gönderilemeyen mailler (24 saate kadar): sonucu aşağıdaki e-posta ölçümüne girer
health_check
h_msgs=()
[ "$H_LFD" = down ] && h_msgs+=("$M_H_LFD")
case "$H_CSF" in missing) h_msgs+=("$M_H_CSF_MISSING") ;; off) h_msgs+=("$M_H_CSF_OFF") ;; testing) h_msgs+=("$M_H_CSF_TEST") ;; norules) h_msgs+=("$M_H_CSF_RULES") ;;
    unknown) h_msgs+=("$M_H_CSF_UNKNOWN") ;; esac     # 1.16.18: iptables bulunamıyorsa da (önce hiç bildirilmiyordu)
h_body="$M_H_BODY$NL"; h_subj=""; h_all=""
for hm in "${h_msgs[@]}"; do h_body+="  - $hm$NL"; h_subj+="${h_subj:+, }$hm"; h_all+="${h_all:+, }$hm"; done
HR_IS="$(m "$M_IC_FW" "$h_all")" HR_IB="$M_H_BODY $h_all" HR_NOLOG=1 \
    health_rec Firewall "$([ ${#h_msgs[@]} -gt 0 ] && echo 1 || echo 0)" "$h_subj" "$h_body" "$M_IC_FW_OK" "csf=\"$H_CSF\"" "lfd=\"$H_LFD\""
[ "$HR_SENT" = 1 ] && for hm in "${h_msgs[@]}"; do log "$(m "$M_H_LOG" "$hm")"; done          # günlüğe de günde bir kez
# e-posta / Slack gönderilemiyor: ilk başarısız gönderimden HR_SEND_MIN sonra hâlâ gidemiyorsa (kuyruk 24 saate kadar yeniden dener).
# E-posta arızası Slack'ten, Slack arızası e-postadan bildirilir (tablodaki KANAL); seçili olmayan kanal sorun sayılmaz
hb=0; if mail_on && hr_age "$MAIL_ERR" && [ "$REPLY" -ge "$HR_SEND_MIN" ]; then hb=1; fi
health_rec MailFail "$hb" "$M_HR_MAIL_SUBJ" "$(m "$M_HR_MAIL_BODY" "$(dur_text "${REPLY:-0}")" "$HR_ERR")" "$M_HR_MAIL_OK"
hb=0; if slack_on && hr_age "$SLACK_ERR" && [ "$REPLY" -ge "$HR_SEND_MIN" ]; then hb=1; fi
health_rec SlackFail "$hb" "$M_HR_SLACK_SUBJ" "$(m "$M_HR_SLACK_BODY" "$(dur_text "${REPLY:-0}")" "$HR_ERR")" "$M_HR_SLACK_OK"
# durum dizini: yazma denemesi ve boş alan (kayıt /run'da tutulur: dizine yazılamıyorken de bildirim günde bir kalsın)
hw=""; hd=$(dirname "$SAYAC_FILE")
if ! { : > "$hd/.wprobe.$$"; } 2>/dev/null; then hw=$(m "$M_HR_STATE_W" "$hd")
else rm -f "$hd/.wprobe.$$"; hk=$(df -Pk "$hd" 2>/dev/null | awk 'NR == 2 { print $4 }')
    [[ "$hk" =~ ^[0-9]+$ ]] && [ "$hk" -lt "$(num "$STATE_FREE_MIN_KB")" ] && hw=$(m "$M_HR_STATE_F" "$hd" "$(( hk / 1024 ))"); fi
health_rec StateFail "$([ -n "$hw" ] && echo 1 || echo 0)" "$M_HR_STATE_SUBJ" "$(m "$M_HR_STATE_BODY" "$hw")" "$M_HR_STATE_OK"
# DNS: bu turda sorgular kapandıysa ya da önceki turun sonundaki sahip sorgularında (kilitten sonra, dns.end) kapanmışsa; art arda iki turda
hb=0; hx=""; hn="$DNS_RETRY"
if [ "$LOOK_INIT" = 1 ]; then
    if [ "$LOOK_OK" = 0 ]; then hb=1; hx="$LOOK_ERR"; fi
    if read -r ha hy 2>/dev/null < "$DNS_END" && [ "$ha" = 1 ]; then hb=1; [ -n "$hx" ] || hx="$hy"; fi
fi
health_rec DnsFail "$hb" "$M_HR_DNS_SUBJ" "$(m "$M_HR_DNS_BODY" "${hx:-?}" "$hn")" "$M_HR_DNS_OK" "retry=$hn"
# kurallar: liste / küme hazır ama araç kuralı kuramadı (ban koruması, kiralık liste kuralı, blok sayacı); art arda iki turda
hx=""; for hy in $RULES_BAD; do hv="M_HR_R_$hy"; [[ ", $hx, " == *", ${!hv}, "* ]] || hx+="${hx:+, }${!hv}"; done
jstr "${RULES_BAD# }"
[ "$DRY" = 1 ] || health_rec RulesFail "$([ -n "$hx" ] && echo 1 || echo 0)" "$M_HR_RULES_SUBJ" "$(m "$M_HR_RULES_BODY" "$hx" "$LOG_FILE")" "$M_HR_RULES_OK" "what=$REPLY"

prof "turn sağlık"
# CSF'in liste sınırı bu turun kendi banları yüzünden blok sildiyse (turun başındaki denetim bunu göremez): bildirim bu turun mailine
# girsin; sonra eklentinin işaretsiz blok banlarının görüntüsü (sonraki tur karşılaştırır) — ana kilit altında, her turda
[ "$DRY" = 1 ] || deny_rd 'limit_watch "${TURN_ADDED[@]}"; own_blocks_save'
# ── Bu turun bildirimleri: tek mail ─────────────────────────────────────────
mail_flush
# kuyrukta yalnız Slack'e seçili sınıfların parçaları var (mail_flush IC_* denetler): hangi sınıftan olursa olsun boşaltılır
slack_queue_prune                     # 24 saattir gönderilemeyen Slack kayıtları bırakılır (Slack kapalıyken de)
slack_on && slack_queue_flush

prof "turn bildirim"
# ── Counter retention + log rotation ────────────────────────────────────────
state_prune                           # süresi dolmuş susturmalar, AbuseIPDB önbelleği, kaldırılan listelerin dosyaları, yarım yazımlar
if [ "$DRY" != 1 ] && [ -f "$SAYAC_FILE" ]; then
    awk_wv; awk "${AWK_WV[@]}" "$AWK_WF"'$2 >= wcutof($1)' "$SAYAC_FILE" > "${SAYAC_FILE}.tmp" && mv "${SAYAC_FILE}.tmp" "$SAYAC_FILE"
    logr "$(m "$M_CLEANCNT" "$WATCH_DAYS")"
fi
# Günlüğü sistemin logrotate'i döndürüyorsa (1 MB, 5 sıkıştırılmış arşiv) burada kesilmez; logrotate
# yoksa yedek yöntem: LOG_KEEP_DAYS günden eski satırlar silinir (tarihsiz satır kendinden önceki tarihli satırla gider).
if [ "$DRY" != 1 ] && [ -f "$LOG_FILE" ] && [ ! -f "$LOGROTATE_CONF" ]; then
    lcut=$(date -d "$LOG_KEEP_DAYS days ago" '+%Y-%m-%d')
    lfirst=$(sed -n 's/^\[\([0-9]\{4\}-[0-9][0-9]-[0-9][0-9]\) .*/\1/p' "$LOG_FILE" | head -n 1)
    if [ -n "$lfirst" ] && [[ "$lfirst" < "$lcut" ]]; then
        lbefore=$(wc -l < "$LOG_FILE")
        awk -v c="$lcut" '/^\[[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] / { k = (substr($0, 2, 10) >= c) } k' "$LOG_FILE" > "${LOG_FILE}.tmp" && mv "${LOG_FILE}.tmp" "$LOG_FILE"
        logr "$(m "$M_LOGTRIM" "$LOG_KEEP_DAYS" "$(( lbefore - $(wc -l < "$LOG_FILE") ))")"
    fi
fi
# Olay kaydı: tur kayıtları RUN_DAYS, öteki olaylar EVENTS_DAYS gün tutulur (ayrı: sessiz turlar banları kayıttan itmesin).
# Dosya her turda yeniden yazılmaz: yalnız süresinden bir günden fazla eskiyen satır varsa kırpılır (en çok günde bir).
# Satır başında zaman yoksa (bozuk satır) dokunulmaz.
if [ "$DRY" != 1 ] && [ -f "$EVENTS_FILE" ]; then
    ev_now=$(date +%s)
    # duran banlar ve izlemeler: csf.deny'deki aralıklar (gelişmiş satırın s= aralığı dahil), geçici aralık banları, izlenen /24'ler
    ev_keep=$(mktemp) || ev_keep=/dev/null
    { awk '{ l = $0; sub(/[ \t]*#.*/, "", l); n = split(l, f, "|"); for (i = 1; i <= n; i++) { x = f[i]; sub(/^[sd]=/, "", x); if (x ~ /^[0-9.]+\/[0-9]+$/) print x } }' "$DENY_FILE" 2>/dev/null
      tb_reset; tb_load; for x in "${TB_RI[@]}"; do echo "${TB_A[x]}"; done      # turda konan geçici blok banları dahil
      awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ { print $1 ".0/24" } $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1 }' "$SAYAC_FILE" 2>/dev/null; } > "$ev_keep"
    EV_TRIM='FILENAME == ARGV[1] { K[$0] = 1; next }
        { old = 0 }
        match($0, /^\{"t":[0-9]+/) { t = substr($0, 6, RLENGTH - 5) + 0; old = t < (index($0, "\"type\":\"run\"") ? cr : co)
            if (old && match($0, /"cidr":"[0-9.\/]+"/) && (substr($0, RSTART + 8, RLENGTH - 9) in K)) old = 0 }'
    if awk -v cr=$(( ev_now - (RUN_DAYS + 1) * 86400 )) -v co=$(( ev_now - (EVENTS_DAYS + 1) * 86400 )) "$EV_TRIM"'
           old { f = 1; exit } END { exit !f }' "$ev_keep" "$EVENTS_FILE"; then
        awk -v cr=$(( ev_now - RUN_DAYS * 86400 )) -v co=$(( ev_now - EVENTS_DAYS * 86400 )) "$EV_TRIM"'
            !old { print }' "$ev_keep" "$EVENTS_FILE" > "${EVENTS_FILE}.tmp" && mv "${EVENTS_FILE}.tmp" "$EVENTS_FILE"
    fi
    [ "$ev_keep" = /dev/null ] || rm -f "$ev_keep"
fi
digest_maybe

# Ban işleri bitti: ana kilit bırakılır. Aşağıdaki sahip ve Imunify sorguları ban kararlarına girmez
# ve dakikalar sürebilir; o sırada paneldeki işlemler "meşgul" demesin, sıradaki cron turu atlanmasın.
# Aynı anda iki zenginleştirme çalışmasın diye ayrı bir kilit (fd 8) kullanılır; tutuluyorsa atlanır.
[ "$RUN_MARK_OWN" = 1 ] && rm -f "$RUN_MARK" 2>/dev/null    # kilit elimizdeyken, işaret bu turunsa (sonraki tur kilidi ancak bundan sonra alır)
if command -v flock >/dev/null 2>&1; then flock -u 9 2>/dev/null; exec 9>&-; fi
ENRICH=1
if command -v flock >/dev/null 2>&1; then exec 8>"$LOCK_FILE.enrich"; flock -n 8 || ENRICH=0; fi
if [ "$ENRICH" = 1 ]; then
# Adım süreleri günlüğe: tur uzun sürdüğünde nerede geçtiği görünsün
prof "turn sayaç+günlük"
st=$(date +%s); backfill_owners; own_measure
[ "$BF_N" -gt 0 ] && logr "$(m "$M_STEP_OWN" "$BF_N" "$(( $(date +%s) - st ))")"
st=$(date +%s); imunify_refresh
case "$IM_R" in   # alındığı tur uzun sürer (imunify360-agent her çağrıda ~2,5 sn): run olayı "jobs" → panel ipucu
    ok)    rm -f "$IMUNIFY_FILE.fail0" "$IMUNIFY_FILE.retry"; RF_JOBS+="${RF_JOBS:+,}imu"; logr "$(m "$M_STEP_IM" "$IM_N" "$(( $(date +%s) - st ))")" ;;
    fresh) logr "$(m "$M_STEP_IMFRESH" "$(dur_text $(( IM_AGE * 60 )))" "$(dur_text $(( IMUNIFY_REFRESH_MIN * 60 )))")" ;;
    fail)  [ -e "$IMUNIFY_FILE.fail0" ] || date +%s > "$IMUNIFY_FILE.fail0"; RF_JOBS+="${RF_JOBS:+,}imu:0/1"; log "$(m "$M_STEP_IMFAIL" "$(( $(date +%s) - st ))")" ;;
esac
st=$(date +%s); backfill_imunify
[ "$BF_N" -gt 0 ] && logr "$(m "$M_STEP_IMOWN" "$BF_N" "$(( $(date +%s) - st ))")"
prof "turn sahip/Imunify zenginleştirme"
owners_save
fi
# DNS'in turun sonundaki durumu (sahip sorguları kilit bırakıldıktan sonra): sonraki turun sağlık kaydı okur (DnsFail)
if [ "$DRY" != 1 ]; then
    os_save
    if [ "$LOOK_INIT" = 1 ] && [ "$LOOK_OK" = 0 ]; then echo "1 ${LOOK_ERR:-?}" > "$DNS_END" 2>/dev/null
    else rm -f "$DNS_END" 2>/dev/null; fi
fi
# csfr_t: services-allow'un turda kendi çalıştırdığı csf -r sayısı, günlük satırından. Araç MSG_LANG diliyle yazar (1.16.36): desen iki
# dili de tanır, dil değiştirilen turda da sayı doğru (tests/metin arac-dil.js: makinenin okuduğu metin iki dilli)
ev run "" "v=\"$VERSION\"" "dur=$(( $(date +%s) - RUN_T0 ))" "added=$added24" "warn16=$warn16" "warnpfx=$warnpfx" \
    "temp_added=$temp_added24" "promoted=$temp_perm_added24" "temp_warn16=$temp_warn16" "wl_skipped=$wl_skipped" \
    "perm_used=$(num "$current_count")" "perm_limit=$(num "$limit")" "temp_used=$(num "$temp_current")" "temp_limit=$(num "$temp_limit")" \
    "jobs=\"$RF_JOBS\"" "steps=\"$RF_STEPS\"" "csfr=$(num "${CSF_TN[-r]:-0}")" "csfr_ms=$(num "${CSF_TMS[-r]:-0}")" "lfdr=$(num "$LFD_RN")" \
    "csfr_t=$(num "$(tail -c +$(( RUN_LB + 1 )) "$LOG_FILE" 2>/dev/null | grep -cE 'services-allow: csf -r (çalıştı|ran)')")" \
    "warnwid=${warnwid:-0}" "warnb24=${warnb24:-0}" "rng_added=${rngban:-0}" "rng_temp=${rngtemp:-0}" "rng_promoted=${rngprom:-0}"   # turu uzatan işler (Tur süresi ipucu); csfr_t: izinli servis aracının kendi csf -r'si (günlüğünden)
RUN_DUR=$(( $(date +%s) - RUN_T0 ))
if [ "$EVENTFUL" = 0 ] && [ "$DRY" != 1 ] && [ "$LOG_MODE" = tee ]; then
    printf '[%(%Y-%m-%d %H:%M:%S)T] %s\n' -1 "$(m "$M_END_T" "$RUN_DUR")"          # ekrana her zamanki gibi
    printf '[%(%Y-%m-%d %H:%M:%S)T] %s\n' -1 "$(m "$M_QUIET" "$(num "$current_count")" "$(num "$limit")" "$(num "$temp_current")" "$(num "$temp_limit")" "$RUN_DUR")" >> "$LOG_FILE"
else
    logr "$(m "$M_END_T" "$RUN_DUR")"
fi
[ "$DRY" = 1 ] || karar_bg     # karar bölümü arkada (panel bir sonraki açılışta hazır okur)
prof "turn son"; prof_dump
