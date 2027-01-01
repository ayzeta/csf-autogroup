#!/bin/bash
# KİRALIK LİSTE / SAĞLAYICI KURALININ IPv6 İKİZİ ve İZİNLİ SERVİSLERİN IPv6 SATIRLARI (1.19.14, V8a). Taklit ipset / iptables / ip6tables / ip ile
# (gerçek çekirdeğe yazılmaz): araçların IPv6 ayıklayıcısı gerçek kaynak dosyalarından kesilmiş örneklerle (tests/senaryo/ornek/v6-*), kural
# akışı (ipset restore + ip6tables-restore), kapı (CSF IPV6 = "1" ve sunucunun genel IPv6 adresi) ve kapı kapalıyken IPv6'nın hiç kurulmaması.
# Gerçek CSF + gerçek trafikle aynı davranış ölçüldü (WSL CSF 16.33, 2026-12-27; scratchpad asn/v8a-gercek.sh 34/34).
#   bash tests/senaryo/v6-kural.sh        (birim.sh çağırır; TOOLS=dizin: başka araç kopyasını sınar — eski kodla düşürme)
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"; TL="${TOOLS:-$REPO/tools}"; O="$H/ornek"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
F=0
k() { if [ "$2" = 0 ]; then echo "  ✓ $1"; else F=1; echo "  ✗ $1"; fi; }
# ── 1. ayıklayıcı (fetch-lib ipv6_list + src-filter.pl SRCF_FAM=6), gerçek kesitler ──
a6() { ( . "$TL/fetch-lib.sh" >/dev/null 2>&1; ipv6_list "$@" ); }
x=$(SRCF_FAM=6 perl "$TL/src-filter.pl" 'j:service=EC2' < "$O/v6-aws-ip-ranges.json" | a6 19 | tr '\n' ' ')
k "AWS ip-ranges, süzgeç j:service=EC2: yalnız EC2'nin 4 IPv6 öneki ($x)" "$([ "$x" = '2406:daba:f000::/40 2600:1f6a:c800::/46 2600:9000:5206::/48 2600:f0f0:2::/48 ' ]; echo $?)"
k "AWS süzgeçsiz: 7 IPv6 öneki" "$([ "$(a6 19 < "$O/v6-aws-ip-ranges.json" | grep -c .)" = 7 ]; echo $?)"
k "süzgecin IPv4 çıktısı değişmedi (SRCF_FAM yokken IPv6 yok)" "$(perl "$TL/src-filter.pl" 'j:service=EC2' < "$O/v6-aws-ip-ranges.json" | grep -q ':' && echo 1 || echo 0)"
x=$(SRCF_FAM=6 perl "$TL/src-filter.pl" 'j:name=AzureCloud' < "$O/v6-azure-servicetags.json" | a6 19 | tr '\n' ' ')
k "Azure Service Tags, süzgeç j:name=AzureCloud: 3 önek, öteki etiket alınmaz ($x)" "$([ "$x" = '2602:fd5e:1:2::/64 2602:fd5e:1::/63 2602:fd5e:2::/48 ' ]; echo $?)"
k "Google Cloud cloud.json: 3 IPv6 öneki" "$([ "$(a6 19 < "$O/v6-gcp-cloud.json" | grep -c .)" = 3 ]; echo $?)"
k "Googlebot: 3 IPv6 /64" "$([ "$(a6 29 < "$O/v6-googlebot.json" | grep -c '/64$')" = 3 ]; echo $?)"
x=$(printf '%s\n' '"2001:DB8:0:0:0:0:0:1"' '2001:db8::5/64' '12:34:56' 'aa:bb:cc:dd:ee:ff' '::ffff:1.2.3.4' 'fe80::1%eth0' 'ff02::1' '::1' '2001:db8:::1' '2001:db8::/0' '2001:db8::/129' | a6 19 | tr '\n' ' ')
k "tek yazım ve ağ adresi; saat, MAC, IPv4 eşlemeli, bağlantı yerel, çoklu yayın, geri döngü ve bozuk yazım alınmaz ($x)" "$([ "$x" = '2001:db8::/64 2001:db8::1 ' ]; echo $?)"
x=$(echo '2a05:d000::/25 2001:db8::/48' | IPV6_WIDE_F="$T/w" a6 32 | tr '\n' ' ')
k "sınırdan geniş önek alınmaz ve sayılır" "$([ "$x" = '2001:db8::/48 ' ] && [ "$(cat "$T/w")" = 1 ]; echo $?)"
# ── 2. kural akışı (taklit) ──
mkdir -p "$T/bin" "$T/log"
B=$T/bin
printf '%s\n' '#!/bin/bash' 'echo "ipset $*" >> "$LOGD/ipset"' 'case "$1" in restore) cat >> "$LOGD/ipset" ;; list) [ "$2" = -n ] && [ -z "$3" ] && exit 0; exit 1 ;; esac' 'exit 0' > $B/ipset
printf '%s\n' '#!/bin/bash' 'case " $* " in *" -L "*|*" -S "*) exit 0 ;; *" -D "*|*" -C "*) exit 1 ;; esac' 'exit 0' > $B/iptables
printf '%s\n' '#!/bin/bash' 'cat > /dev/null' > $B/iptables-restore
printf '%s\n' '#!/bin/bash' 'echo "ip6tables $*" >> "$LOGD/ip6t"' 'case " $* " in *" -S "*) exit 0 ;; *" -L AG_CLOUD "*) [ -s "$LOGD/ip6tr" ] && exit 0; exit 1 ;; *" -L "*|*" -D "*|*" -C "*) exit 1 ;; esac' 'exit 0' > $B/ip6tables
printf '%s\n' '#!/bin/bash' 'echo "ARG $*" >> "$LOGD/ip6tr"; cat >> "$LOGD/ip6tr"' > $B/ip6tables-restore
printf '%s\n' '#!/bin/bash' 'case "$*" in "-6 -o addr show"*) echo "2: eth0    inet6 2001:db8:ff::10/64 scope global \\       valid_lft forever" ;; esac' 'exit 0' > $B/ip
chmod +x $B/*
kur() {   # KÖK IPV6_DEĞERİ
    local R=$1; rm -rf "$R"; mkdir -p $R/csf $R/var $R/c $R/src $R/log
    printf '%s\n' "IPV6 = \"$2\"" 'CC_ALLOW = ""' > $R/csf/csf.conf
    # izin: düz IPv6 (tek adres ve aralık), gelişmiş tek portluk IPv6 satırı, IPv4 satırları
    printf '%s\n' '2001:db8:a::1 # ofis6' '2001:db8:a00::/40 # genis izin' 'tcp|in|d=22|s=2001:db8:b::/48' '203.0.113.5' > $R/csf/csf.allow
    printf '%s\n' '#!/bin/bash' > $R/csf/csfpost.sh
    printf '%s\n' '198.51.100.0/24' '2001:db8:a::/48' '2001:db8:a10::/44' > $R/src/l1.txt      # ikincisi izinli /40'ın içinde: kümeye girmez
    printf '%s\n' '192.0.2.0/24' '2001:db8:2::/48' > $R/src/l2.txt
    printf '%s\n' l1 l2 > $R/c/active; printf '%s\n' "p l1 svc 80,443 443" "p l2 exc 22 -" > $R/c/ports; : > $R/c/self
}
cb() { local R=$1; shift; LOGD=$R/log PATH="$B:$PATH" CSF_DIR=$R/csf CSF_VAR=$R/var LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/c bash "$TL/cloud-ban.sh" "$@" >/dev/null 2>&1; }
R=$T/acik; kur $R 1
SRC="l1|file://$R/src/l1.txt"$'\n'"l2|file://$R/src/l2.txt" cb $R
S=$R/log/ipset; Y=$R/log/ip6tr
k "liste başına IPv6 dosyası (.txt6) ve durum satırının 8. alanı" "$([ "$(cat $R/c/l1.txt6 | tr '\n' ' ')" = '2001:db8:a10::/44 2001:db8:a::/48 ' ] && [ "$(grep '^l1|' $R/c/status | cut -d'|' -f8)" = 2 ]; echo $?)"
k "IPv6 kümeleri: grup kümeleri ag6_cl1 / ag6_cl2 ve birleşim ag6_cloud (inet6)" "$(grep -q '^create ag6_cl1 hash:net family inet6' $S && grep -q '^create ag6_cl2 hash:net family inet6' $S && grep -q '^create ag6_cloud hash:net family inet6' $S; echo $?)"
k "liste aralığı kümede, izinli geniş aralığın içindeki liste aralığı kümeye girmez" "$(grep -q '^add ag6_cl1_t 2001:db8:a::/48 -exist' $S && ! grep -q '2001:db8:a10::/44 -exist' $S; echo $?)"
k "nomatch: izinli IPv6 adresi ve sunucunun IPv6 adresi" "$(grep -q '^add ag6_cloud_t 2001:db8:a::1 nomatch' $S && grep -q '^add ag6_cloud_t 2001:db8:ff::10 nomatch' $S; echo $?)"
k "IPv6 kuralları tek ip6tables-restore akışında (--noflush): seçilen servis portları, hariç alt zinciri, tek portluk izin RETURN" "$([ "$(grep -c '^ARG ' $Y)" = 1 ] && grep -qx 'ARG --noflush' $Y && grep -q -- '^-A AG_CLOUD -p tcp --dport 80 -m conntrack --ctstate NEW -m set --match-set ag6_cl1 src -j DROP$' $Y && grep -q -- '^-A AG_CLOUD -p udp --dport 443 -m conntrack --ctstate NEW -m set --match-set ag6_cl1 src -j DROP$' $Y && grep -q -- '^-A AG_CLOUD -m conntrack --ctstate NEW -m set --match-set ag6_cl2 src -j AG_CLX2$' $Y && grep -q -- '^-A AG_CLX2 -p tcp --dport 22 -j RETURN$' $Y && grep -q -- '^-A AG_CLOUD -p tcp -s 2001:db8:b::/48 --dport 22 -j RETURN$' $Y; echo $?)"
k "IPv6 atlaması mangle PREROUTING'in başına; groups6 yazıldı, groups'a IPv6 girmez" "$(grep -q 'ip6tables -t mangle -I PREROUTING 1 ! -i lo -j AG_CLOUD' $R/log/ip6t && grep -q '^ag6_cl2 exc 22 - cl' $R/c/groups6 && ! grep -q ag6 $R/c/groups; echo $?)"
R=$T/kapali; kur $R 0
SRC="l1|file://$R/src/l1.txt"$'\n'"l2|file://$R/src/l2.txt" cb $R
k "kapı kapalı (CSF IPV6=0): IPv6 kümesi ve ip6tables-restore yok, IPv6 listesi yine yazılır" "$(! grep -q 'inet6' $R/log/ipset && [ ! -s $R/log/ip6tr ] && [ ! -e $R/c/groups6 ] && [ -s $R/c/l1.txt6 ]; echo $?)"
# ── 3. izinli servisler: IPv6 satırı yalnız kapı açıkken ──
sv() { local R=$1; LOGD=$R/log PATH="$B:$PATH" CSF_DIR=$R/csf LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/s CSF_BIN=/bin/true SRC="s|198.51.100.9,2001:db8:5::1" bash "$TL/services-allow.sh" >/dev/null 2>&1; }
sv $T/acik; sv $T/kapali
k "izinli servis dosyası: kapı açıkken IPv6 satırı var, kapalıyken yok; durum 8. alanı" "$(grep -q '^2001:db8:5::1 # csf_autogroup: service s' $T/acik/csf/csf_autogroup.services.allow && ! grep -q '^2001' $T/kapali/csf/csf_autogroup.services.allow && grep -q '^198.51.100.9 ' $T/kapali/csf/csf_autogroup.services.allow && [ "$(cut -d'|' -f8 $T/acik/s/status)" = 1 ]; echo $?)"
# ── 4. YALNIZ IPv6 YAYIMLAYAN KAYNAK (1.19.15): IPv4'ü boş, IPv6 listesi geçerli kaynak kabul edilir (önce "empty" diye reddediliyordu);
#    kesik indirme koruması IPv6 listesine de aynen (öncekinin yarısından küçük liste ilk iki kezde reddedilir, önceki kalır). Gerçek
#    Googlebot kesitinden IPv4 satırları çıkarılmış hâli (3 IPv6 /64); küçülme için AWS kesitinin IPv4'süz hâli (7 IPv6 öneki) ve tek önekli
#    küçülmüş hâli (öncekinin yarısından küçük: list_accept'in kuralı tamsayıyla, 3 → 1 küçülme sayılmaz)
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["prefixes"]=[p for p in d["prefixes"] if "ipv6Prefix" in p]; json.dump(d, open(sys.argv[2], "w"))' "$O/v6-googlebot.json" "$T/g6.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["prefixes"]=[]; json.dump(d, open(sys.argv[2], "w")); d["ipv6_prefixes"]=d["ipv6_prefixes"][:1]; json.dump(d, open(sys.argv[3], "w"))' "$O/v6-aws-ip-ranges.json" "$T/a6.json" "$T/a6k.json"
R=$T/acik
SRC="l3|file://$T/g6.json" ONLY=l3 cb $R
k "yalnız IPv6 kiralık liste kabul: IPv4 dosyası boş, .txt6 3 önek, durum satırında hata yok (2. alan 0, 8. alan 3)" "$([ "$(grep -c . $R/c/l3.txt)" = 0 ] && [ "$(grep -c . $R/c/l3.txt6)" = 3 ] && grep -q '^l3|0|[1-9][0-9]*||0|' $R/c/status && [ "$(grep '^l3|' $R/c/status | cut -d'|' -f8)" = 3 ] && [ ! -e $R/c/l3.fail ]; echo $?)"
cp $R/c/active $T/act0; cp $R/c/ports $T/ports0; echo l3 > $R/c/active; echo "p l3 all - -" > $R/c/ports; : > $R/log/ipset; : > $R/log/ip6tr
cb $R --sync
k "yalnız IPv6 liste tek etkin listeyken kural kurulur: IPv6 kümesinde ve ip6tables akışında (önce IPv4 listesi boş diye bütün kural kaldırılıyordu)" "$(grep -q '^add ag6_cloud_t 2001:4860:4801:10::/64' $R/log/ipset && grep -q -- '-m set --match-set ag6_cloud src' $R/log/ip6tr; echo $?)"
cp $T/act0 $R/c/active; cp $T/ports0 $R/c/ports
cp $T/a6.json $T/a6s.json; SRC="l4|file://$T/a6s.json" ONLY=l4 cb $R; n4=$(grep -c . $R/c/l4.txt6 2>/dev/null)
# AYNI adres, içerik küçüldü (H50, 1.19.25: adres değişirse küçülme ilk seferde kabul edilir — yeni bir indirme arızası değil)
cp $T/a6k.json $T/a6s.json; SRC="l4|file://$T/a6s.json" ONLY=l4 cb $R
k "yalnız IPv6 kiralık liste: öncekinin yarısından küçük IPv6 listesi reddedilir (shrink:1:7), önceki 7 önek kalır" "$([ "$n4" = 7 ] && [ "$(grep -c . $R/c/l4.txt6)" = 7 ] && grep -q '^l4|0|[0-9]*|shrink:1:7|[1-9]' $R/c/status; echo $?)"
s6() { local R=$1; LOGD=$R/log PATH="$B:$PATH" CSF_DIR=$R/csf LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/s6 CSF_BIN=/bin/true SRC="g6|2001:db8:6::1,2001:db8:7::/64" bash "$TL/services-allow.sh" >/dev/null 2>&1; }
s6 $T/acik; s6 $T/kapali
k "yalnız IPv6 izinli servis: kabul (hata yok, 8. alan 2); kapı açıkken başlık + IPv6 satırları dosyada, kapalıyken dosyaya girmez" "$(grep -q '^g6|0|[1-9][0-9]*||0|' $T/acik/s6/status && [ "$(cut -d'|' -f8 $T/acik/s6/status)" = 2 ] && grep -q '^# g6 (' $T/acik/csf/csf_autogroup.services.allow && grep -q '^2001:db8:7::/64 # csf_autogroup: service g6' $T/acik/csf/csf_autogroup.services.allow && grep -q '^g6|0|[1-9][0-9]*||0|' $T/kapali/s6/status && ! grep -q '^2001:db8:6' $T/kapali/csf/csf_autogroup.services.allow; echo $?)"
# ── 5. SINIRDAN GENİŞ IPv6 ARALIK SAYISI (1.19.16, H12): IPv4'ün 6. / 7. alanının ikizi durum satırının 9. / 10. alanında (kiralık liste /19,
#    izinli servis /29); önce ayıklayıcı sayıyordu ama araçlar dosyasını vermiyordu, geniş IPv6 aralığı sessizce düşüyordu
printf '%s\n' '198.51.101.0/24' '2a05:d000::/16' '2001:db8:c::/48' '2001:db8:d::/48' > $T/genis.txt
SRC="l5|file://$T/genis.txt" ONLY=l5 cb $T/acik
s7() { local R=$1; LOGD=$R/log PATH="$B:$PATH" CSF_DIR=$R/csf LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/s7 CSF_BIN=/bin/true SRC="g7|198.51.100.10,2001:db8:e::/24,2001:db8:f::/48" bash "$TL/services-allow.sh" >/dev/null 2>&1; }
s7 $T/acik
k "sınırdan geniş IPv6 aralığı sayılır: kiralık listede 9. alan 1 / 10. alan 19, izinli serviste 1 / 29; alınanlar listede (2 ve 1)" "$([ "$(grep '^l5|' $T/acik/c/status | cut -d'|' -f9-10)" = '1|19' ] && [ "$(grep -c . $T/acik/c/l5.txt6)" = 2 ] && [ "$(cut -d'|' -f9-10 $T/acik/s7/status)" = '1|29' ] && [ "$(cut -d'|' -f8 $T/acik/s7/status)" = 1 ]; echo $?)"
# ── 6. IPv6 İKİZİ KURULAMIYOR (H24, 1.19.19): legacy arka uçta çekirdeğin IPv6 mangle tablosu yüklü değilken ip6tables / ip6tables-restore
#    hata verir (taklitlerin hata satırı gerçek çıktıdan: scratchpad asn\legacy-11916.out). IPv4 kuralı kurulur ve araç BAŞARILI döner (önce
#    1: motor kiralık listeyi her turda "kurulamadı" sayıyordu); arıza sebebiyle CACHE/.v6fail'de; --check taze arızada 0, bir saat sonra 3
#    (yeniden kurdurur); ikiz kurulunca dosya silinir. Eski araçla düşer
B2=$T/bin2; mkdir -p $B2; cp $B/* $B2/
printf '%s\n' "ip6tables v1.8.10 (legacy): can't initialize ip6tables table \`mangle': Table does not exist (do you need to insmod?)" 'Perhaps ip6tables or your kernel needs to be upgraded.' > $T/le.txt
printf '%s\n' '#!/bin/bash' "case \" \$* \" in *\" -t mangle \"*) cat $T/le.txt >&2; exit 3 ;; esac" 'exit 0' > $B2/ip6tables
printf '%s\n' '#!/bin/bash' 'cat > /dev/null' "head -n 1 $T/le.txt >&2; exit 1" > $B2/ip6tables-restore; chmod +x $B2/*
cbl() { local R=$1; shift; LOGD=$R/log PATH="$B2:$PATH" CSF_DIR=$R/csf CSF_VAR=$R/var LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/c bash "$TL/cloud-ban.sh" "$@" >/dev/null 2>&1; }
R=$T/leg; kur $R 1
SRC="l1|file://$R/src/l1.txt"$'\n'"l2|file://$R/src/l2.txt" cbl $R; rl=$?
cbl $R --check; rc1=$?
k "IPv6 ikizi kurulamıyor: araç başarılı (IPv4 kuralı kurulu: groups yazıldı), groups6 yok, .v6fail adımı ve ip6tables'ın hatasıyla; taze arızada --check 0 ($rl / $rc1)" \
    "$([ "$rl" = 0 ] && [ -s $R/c/groups ] && [ ! -e $R/c/groups6 ] && grep -q "^[0-9]* IPv6 kuralları yüklenemedi (ip6tables v1.8.10 (legacy): can't initialize ip6tables table .mangle.: Table does not exist" $R/c/.v6fail && [ "$rc1" = 0 ]; echo $?)"
sed -i "s/^[0-9]* /$(( $(date +%s) - 4000 )) /" $R/c/.v6fail 2>/dev/null
cbl $R --check; rc2=$?
k "IPv6 ikizi kurulamıyor: taze arızada --check 0, bir saatten eski arızada 3 (yeniden kurdurur) ($rc1 / $rc2)" "$([ "$rc1" = 0 ] && [ "$rc2" = 3 ]; echo $?)"
cb $R --sync
k "IPv6 ikizi hiç kurulamadıysa .v6kept yok; kurulunca .v6fail silinir, groups6 yazılır" "$([ ! -e $R/c/.v6kept ] && [ ! -e $R/c/.v6fail ] && [ -s $R/c/groups6 ]; echo $?)"
# kurulu ikiz YENİLENEMEZSE (1.19.20): arıza zincire dokunulmadan önceyse (IPv6 kümesi doldurulamadı) önceki kurulumun zinciri yerinde →
# .v6fail ile birlikte .v6kept (motor adresi yine listede sayar); arıza zincir yüklemesindeyse (yedek yol zinciri boşaltır) .v6kept YOK;
# yeniden kurulunca ikisi de silinir
B3=$T/bin3; mkdir -p $B3; cp $B/* $B3/
printf '%s\n' '#!/bin/bash' 'if [ "$1" = restore ]; then d=$(cat); case "$d" in *inet6*) exit 1 ;; esac; printf "%s\n" "$d" | '"$B"'/ipset "$@"; exit $?; fi' 'exec '"$B"'/ipset "$@"' > $B3/ipset; chmod +x $B3/*
LOGD=$R/log PATH="$B3:$PATH" CSF_DIR=$R/csf CSF_VAR=$R/var LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/c bash "$TL/cloud-ban.sh" --sync >/dev/null 2>&1
k "kurulu IPv6 ikizi yenilenemezse (IPv6 kümesi doldurulamadı, zincire dokunulmadı) .v6fail ile birlikte .v6kept bırakılır" "$([ -s $R/c/.v6fail ] && [ -e $R/c/.v6kept ]; echo $?)"
B4=$T/bin4; mkdir -p $B4; cp $B/* $B4/
printf '%s\n' '#!/bin/bash' 'cat > /dev/null' "head -n 1 $T/le.txt >&2; exit 1" > $B4/ip6tables-restore
printf '%s\n' '#!/bin/bash' 'case " $* " in *" -A "*) exit 1 ;; *" -D "*|*" -C "*) exit 1 ;; esac' 'exit 0' > $B4/ip6tables; chmod +x $B4/*
LOGD=$R/log PATH="$B4:$PATH" CSF_DIR=$R/csf CSF_VAR=$R/var LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/c bash "$TL/cloud-ban.sh" --sync >/dev/null 2>&1
k "arıza zincir yüklemesindeyse (yedek yol zinciri boşaltmış olabilir) zincir dursa da .v6kept bırakılmaz" "$([ -s $R/c/.v6fail ] && [ ! -e $R/c/.v6kept ]; echo $?)"
cb $R --sync
k "yeniden kurulunca .v6fail ve .v6kept silinir" "$([ ! -e $R/c/.v6fail ] && [ ! -e $R/c/.v6kept ]; echo $?)"
# ── 7. İZİNLİ SERVİS İSTİSNASININ IPv6'sı VE BİRLEŞİK DOSYANIN IPv6 LİSTESİ (H10, 1.19.24): EXCEPT'in IPv6 girdisi IPv4'teki kuralla
#    uygulanır (istisnayı içeren aralık istisna dışarıda kalacak en az parçaya bölünür, bütünüyle kapsanan aralık düşer); istisnalar düşülmüş
#    IPv6 listesi kapıdan bağımsız CACHE/.export6'ya (eklentinin services-all6.txt'si). /48'den /56 çıkınca 8 parça (/49 … /56). Eski araçla düşer
s8() { local R=$1; LOGD=$R/log PATH="$B:$PATH" CSF_DIR=$R/csf LOG_FILE=$R/log/ag.log MSG_LANG=tr CACHE=$R/s8 CSF_BIN=/bin/true \
    SRC="g8|198.51.100.0/30,2001:db8:5::/48,2001:db8:6::1,2001:db8:7::/64" EXCEPT="198.51.100.1 2001:db8:5:100::/56 2001:DB8:7::/64" bash "$TL/services-allow.sh" >/dev/null 2>&1; }
s8 $T/acik; s8 $T/kapali
E8='2001:db8:5:1000::/52 2001:db8:5:2000::/51 2001:db8:5:200::/55 2001:db8:5:4000::/50 2001:db8:5:400::/54 2001:db8:5:8000::/49 2001:db8:5:800::/53 2001:db8:5::/56 2001:db8:6::1 '
x=$(cat $T/kapali/s8/.export6 2>/dev/null | tr '\n' ' ')
k "IPv6 istisnası: /48'den /56 çıkınca 8 parça, tek adres kalır, bütünüyle istisna edilen /64 düşer; liste kapı kapalıyken de yazılır ($x)" "$([ "$x" = "$E8" ]; echo $?)"
k "kapı açıkken izinli servis dosyasına aynı parçalar girer (istisna edilen /56 ve /64 yok), IPv4 istisnası eskisi gibi; kapalıyken IPv6 satırı yok" \
    "$(F8=$T/acik/csf/csf_autogroup.services.allow; [ "$(grep -c '^2001:db8:5:' $F8)" = 8 ] && ! grep -q '^2001:db8:5:100::/56' $F8 && ! grep -q '^2001:db8:7::' $F8 && grep -q '^2001:db8:6::1 ' $F8 \
       && grep -q '^198.51.100.0 ' $F8 && grep -q '^198.51.100.2/31 ' $F8 && ! grep -q '^2001' $T/kapali/csf/csf_autogroup.services.allow && cmp -s $T/acik/s8/.export6 $T/kapali/s8/.export6; echo $?)"
LOGD=$T/acik/log PATH="$B:$PATH" CSF_DIR=$T/acik/csf LOG_FILE=$T/acik/log/ag.log MSG_LANG=tr CACHE=$T/acik/s8 CSF_BIN=/bin/true OUT=$T/acik/csf/csf_autogroup.services.allow bash "$TL/services-allow.sh" --remove >/dev/null 2>&1
k "--remove birleşik dosyanın IPv6 listesini de kaldırır" "$([ ! -e $T/acik/s8/.export6 ]; echo $?)"
[ "$F" = 0 ] && echo "  ✓ kiralık liste kuralının IPv6 ikizi ve izinli servislerin IPv6 satırları (taklit, gerçek kesitler)"
exit "$F"
