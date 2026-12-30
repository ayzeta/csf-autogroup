#!/bin/bash
# tools/ban-leak.sh: ban yürürlükteyken siteye ulaşan istek sayımı PROTOKOLÜ biliyor mu (S2).
# HTTP/3 isteği UDP 443'ten gelir: yalnız TCP kapatan ban altında sızıntı DEĞİLDİR, UDP 443 kapatan ban altında sızıntıdır.
# Web günlüğü satırları gerçek sunucu çıktısının biçimi (LiteSpeed SSL günlüğü, istek satırı "GET /yol HTTP/3"); adresler belgeleme ağı.
#
#   bash tests/sizinti/calistir.sh          (TOOLS=dizin: başka araç kopyasıyla, ör. eski sürümle düşürmek için)
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"; TOOLS="${TOOLS:-$REPO/tools}"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
mkdir -p "$W/etc" "$W/var" "$W/state/cloud" "$W/dom" "$W/bin"
printf '#!/bin/bash\nexit 0\n' > "$W/bin/iptables"
# kiralık liste / sağlayıcı kümeleri: cloud-ban.sh'ın groups dosyası ("küme kip tcp udp üye"; boş alan "-") + ipset save çıktısı
printf '#!/bin/bash\n[ "$1" = save ] && printf "%%s\\n" "add ag_cl1 198.18.1.0/24" "add ag_cl2 198.18.2.0/24"\nexit 0\n' > "$W/bin/ipset"
chmod +x "$W/bin/ipset" "$W/bin/iptables"
printf '%s\n' "ag_cl1 svc 80,443 - cl" "ag_cl2 svc 443 443 as" > "$W/state/cloud/groups"
: > "$W/etc/csf.conf"; : > "$W/var/csf.tempallow"; : > "$W/lfd.log"; : > "$W/state/cdn_sites"
BD=$(LC_ALL=C date -d '2 days ago' '+%a %b %e %H:%M:%S %Y')          # banların tarihi (csf.deny yorumunun sonu)
T1=$(LC_ALL=C date -d '50 minutes ago' '+%d/%b/%Y:%H:%M:%S %z')      # isteklerin anı
NOW=$(date +%s)
printf '%s\n' \
    "tcp|in|d=80,443|s=198.51.100.0/24 # csf_autogroup: elle /24 kısmi ban [svc=web] - $BD" \
    "udp|in|d=443|s=203.0.113.0/24 # yalnız UDP 443 kapalı - $BD" \
    "192.0.2.9 # lfd: (sshd) Failed SSH login from 192.0.2.9 (-): 5 in the last 3600 secs - $BD" > "$W/etc/csf.deny"
printf '%s\n' "$((NOW - 7200))|192.0.2.50|443;udp|in|86400|geçici: yalnız UDP 443" "$((NOW - 7200))|192.0.2.60|80,443|in|86400|geçici: yalnız TCP" > "$W/var/csf.tempban"
UA='"https://www.example.com/" "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36"'
L() { printf '%s - - [%s] "GET %s %s" 200 1918 %s\n' "$1" "$T1" "$2" "$3" "$UA"; }
{ L 198.51.100.5 /a.js HTTP/3      # TCP kısmi ban, istek UDP → sızıntı değil
  L 198.51.100.6 /b.js HTTP/2      # TCP kısmi ban, istek TCP → sızıntı
  L 203.0.113.7 /c.js HTTP/3       # UDP kısmi ban, istek UDP → sızıntı
  L 203.0.113.8 /d.js HTTP/1.1     # UDP kısmi ban, istek TCP → sızıntı değil
  L 192.0.2.9 /e.js HTTP/3         # tam ban → her protokolde sızıntı
  L 192.0.2.50 /f.js HTTP/3        # geçici UDP 443 banı, istek UDP → sızıntı
  L 192.0.2.50 /g.js HTTP/2        # aynı ban, istek TCP → sızıntı değil
  L 192.0.2.60 /h.js HTTP/3        # geçici TCP banı, istek UDP → sızıntı değil
  L 192.0.2.60 /i.js HTTP/1.1      # aynı ban, istek TCP → sızıntı
  L 198.18.1.5 /j.js HTTP/3        # kiralık liste yalnız TCP 80,443 kapatıyor, istek UDP → sızıntı değil
  L 198.18.2.5 /k.js HTTP/3        # sağlayıcı kuralı UDP 443 ü de kapatıyor, istek UDP → sızıntı
} > "$W/dom/site.invalid-ssl_log"
# cPanel aynı günlüğü iki yoldan gösterir: domlogs/SİTE ve domlogs/KULLANICI/SİTE aynı dosyaya sabit bağlantı (sunucuda ölçüldü 2026-12-16:
# aynı aygıt:inode, bağlantı sayısı 2). Araç ağacın tamamını taradığı için her isteği iki kez sayıyordu (1.17.15: aşağıdaki "1 istek" ve
# "toplam 6" kuralları 2 ve 12 verir) → dosya listesi aygıt:inode ile tekil
mkdir -p "$W/dom/kullanici"; ln "$W/dom/site.invalid-ssl_log" "$W/dom/kullanici/site.invalid-ssl_log"
R=$(env PATH="$W/bin:/usr/bin:/bin" MSG_LANG=tr CSF_DIR="$W/etc" CSF_VAR="$W/var" LFD_LOG="$W/lfd.log" STATE_DIR="$W/state" DOMLOGS="$W/dom" \
    OUT="$W/rapor.txt" bash "$TOOLS/ban-leak.sh" 2 2>&1)
N=0; F=0
chk() {   # AÇIKLAMA KOŞUL(0 = sağlandı)
    N=$((N + 1)); if [ "$2" = 0 ]; then echo "  ✓ $1"; else F=$((F + 1)); echo "  ✗ $1"; fi
}
has() { grep -qE "^ +$1 +[0-9]+ istek" <<< "$R"; echo $?; }
no()  { grep -qE "^ +$1 +[0-9]+ istek" <<< "$R" && echo 1 || echo 0; }
chk "yalnız TCP kapatan kısmi ban altında HTTP/3 isteği sızıntı sayılmaz (UDP açık)" "$(no 198.51.100.5)"
chk "aynı ban altında TCP isteği sızıntı" "$(has 198.51.100.6)"
chk "UDP 443 kapatan kısmi ban altında HTTP/3 isteği sızıntı" "$(has 203.0.113.7)"
chk "aynı ban altında TCP isteği sızıntı sayılmaz" "$(no 203.0.113.8)"
chk "tam ban altında HTTP/3 isteği sızıntı" "$(has 192.0.2.9)"
chk "geçici UDP 443 banı (443;udp): HTTP/3 isteği sızıntı, TCP isteği değil (1 istek)" "$(grep -qE '^ +192\.0\.2\.50 +1 istek' <<< "$R"; echo $?)"
chk "geçici TCP banı (80,443): TCP isteği sızıntı, HTTP/3 isteği değil (1 istek)" "$(grep -qE '^ +192\.0\.2\.60 +1 istek' <<< "$R"; echo $?)"
chk "HTTP/3 sızıntısının örnek satırı protokolü söyler (UDP 443)" "$(grep -E '^ +203\.0\.113\.7 ' <<< "$R" | grep -q 'UDP 443'; echo $?)"
chk "kiralık liste yalnız TCP kapatıyorsa HTTP/3 isteği sızıntı sayılmaz" "$(no 198.18.1.5)"
chk "kümenin kuralı UDP 443'ü de kapatıyorsa HTTP/3 isteği sızıntı (sağlayıcı banı)" "$(has 198.18.2.5)"
chk "toplam: 6 istek, 6 IP" "$(grep -q 'ulaşan istek: 6 (6 IP)' <<< "$R"; echo $?)"
# --- İKİ OKUYUCU (S2): aynı csf.deny / csf.tempban satırını motor (IP sorgusunun "st" kaydı: tcp / udp port listesi) ve bu araç aynı
# okuyor mu. Her adres × (TCP 80, TCP 443, UDP 443): motor "kapalı" diyorsa araç o isteği sızıntı sayar, "açık" diyorsa saymaz.
E="$W/esit"; mkdir -p "$E/app" "$E/state" "$E/d80" "$E/d443" "$E/du"
cp "${AG_ENGINE:-$REPO/csf_autogroup.sh}" "$E/app/csf_autogroup.sh"
printf '%s\n' \
    "tcp|in|d=80|s=192.0.2.20 # yalnız 80 - $BD" \
    "tcp|in|d=400_500|s=192.0.2.21 # port aralığı - $BD" \
    "tcp|in|d=22|s=192.0.2.22 # web dışı port - $BD" \
    "tcp|out|d=443|d=192.0.2.23 # dışarı giden - $BD" \
    "tcp|in|d=22,80,8080|s=192.0.2.24 # karışık liste - $BD" \
    "udp|in|d=53,443|s=192.0.2.25 # udp listesi - $BD" >> "$W/etc/csf.deny"
printf '%s\n' "$((NOW - 7200))|192.0.2.51|80;tcp,443;udp|in|86400|geçici: karışık protokol" >> "$W/var/csf.tempban"
: > "$E/state/counter"
printf '%s\n' "MSG_LANG=tr" "ALERT_MAIL=" "DENY_FILE=$W/etc/csf.deny" "CSF_CONF=$W/etc/csf.conf" "CSF_BIN=/bin/true" "CSF_VAR=$W/var" \
    "LOG_FILE=$E/log" "SAYAC_FILE=$E/state/counter" "IMUNIFY_BIN=$E/yok" "LFD_LOG=$W/lfd.log" "LOOKUP=0" > "$E/app/config.env"
IPS="198.51.100.5 203.0.113.7 192.0.2.9 192.0.2.20 192.0.2.21 192.0.2.22 192.0.2.23 192.0.2.24 192.0.2.25 192.0.2.50 192.0.2.51 192.0.2.60 192.0.2.99"
for ip in $IPS; do
    L "$ip" /x HTTP/1.1 >> "$E/d80/site.invalid"; L "$ip" /x HTTP/1.1 >> "$E/d443/site.invalid-ssl_log"; L "$ip" /x HTTP/3 >> "$E/du/site.invalid-ssl_log"
done
leak() { env PATH="$W/bin:/usr/bin:/bin" MSG_LANG=tr CSF_DIR="$W/etc" CSF_VAR="$W/var" LFD_LOG="$W/lfd.log" STATE_DIR="$W/state" DOMLOGS="$1" \
    OUT="$E/r.txt" bash "$TOOLS/ban-leak.sh" 2 2>&1; }
R80=$(leak "$E/d80"); R443=$(leak "$E/d443"); RU=$(leak "$E/du")
ar() { grep -qE "^ +${2//./\\.} +[0-9]+ istek" <<< "$1" && echo 1 || echo 0; }
inl() {   # PORT LİSTE ("80,443" ya da "400:500" aralıklı) → 1 kapalı
    local IFS=, x; for x in $2; do
        if [[ "$x" == *:* ]]; then [ "$1" -ge "${x%%:*}" ] && [ "$1" -le "${x##*:}" ] && { echo 1; return; }
        elif [ "$x" = "$1" ]; then echo 1; return; fi
    done; echo 0; }
BAD=""; NE=0
for ip in $IPS; do
    j=$(env SIM_ROOT="$E" PATH="/usr/bin:/bin" AG_BY=root bash "$E/app/csf_autogroup.sh" --lookup "$ip" --json 2>/dev/null)
    k=$(printf '%s' "$j" | sed -n 's/.*"st":{"e":"[a-z]*","k":\[\([^]]*\)\].*/\1/p')
    [ -n "$j" ] || { BAD+=" $ip(motor cevap vermedi)"; continue; }
    m80=0; m443=0; mu=0
    while IFS= read -r o; do
        [ -n "$o" ] || continue
        if [[ "$o" == *'"m":"all"'* ]]; then m80=1; m443=1; mu=1; continue; fi
        t=$(sed -n 's/.*"tcp":"\([^"]*\)".*/\1/p' <<< "$o"); u=$(sed -n 's/.*"udp":"\([^"]*\)".*/\1/p' <<< "$o")
        [ "$(inl 80 "$t")" = 1 ] && m80=1; [ "$(inl 443 "$t")" = 1 ] && m443=1; [ "$(inl 443 "$u")" = 1 ] && mu=1
    done <<< "$(grep -o '{[^}]*}' <<< "$k")"
    a="$(ar "$R80" "$ip")$(ar "$R443" "$ip")$(ar "$RU" "$ip")"; NE=$((NE + 1))
    [ "$a" = "$m80$m443$mu" ] || BAD+=" $ip(araç $a motor $m80$m443$mu)"
done
chk "iki okuyucu: $NE adreste motorun kapalı dediği port (TCP 80 / TCP 443 / UDP 443) = aracın sızıntı saydığı istek${BAD:+ —$BAD}" "$([ -z "$BAD" ] && [ "$NE" -ge 13 ]; echo $?)"
# --- IPv6 (V8b, 1.19.23): IPv6 kapısı açıkken (CSF IPV6 = "1", sunucunun genel IPv6 adresi, ip6tables) IPv6 istemciler de IPv6 banlarına göre
# sayılır. Biçimler gerçek çıktılardan (scratchpad asn\v23-httpd.sh, v23-olc.sh): Apache combined ilk alan köşeli ayraçsız IPv6 adresi; lfd
# "(sshd) Failed SSH login from ADRES (Unknown): … *Blocked in csf* for N secs [LF_TRIGGER]"; CSF'in IPv6 kısmi banı "tcp|in|d=…|s=ADRES[/n]".
# Kapı kapalıyken IPv6 satırları eskisi gibi atlanır (rapor IPv4'te öncekiyle aynı)
V="$W/v6"; mkdir -p "$V/etc" "$V/var" "$V/state/cloud" "$V/dom" "$V/bin"
printf '#!/bin/bash\nexit 0\n' > "$V/bin/iptables"; cp "$V/bin/iptables" "$V/bin/ip6tables"
printf '#!/bin/bash\ncase "$*" in "-6 -o addr show"*) echo "2: eth0    inet6 2001:db8:ff::10/64 scope global \\\\       valid_lft forever" ;; esac\nexit 0\n' > "$V/bin/ip"
printf '#!/bin/bash\n[ "$1" = save ] && printf "%%s\\n" "add ag6_cl1 2001:db8:100::/48" "add ag6_cl1 2001:db8:100::7 nomatch"\nexit 0\n' > "$V/bin/ipset"
chmod +x "$V/bin/"*
echo "ag6_cl1 svc 80,443 - cl" > "$V/state/cloud/groups6"
printf '%s\n' 'IPV6 = "1"' > "$V/etc/csf.conf"; : > "$V/var/csf.tempallow"; : > "$V/state/cdn_sites"
printf '%s\n' '2001:db8:a::5 # izinli IPv6' > "$V/etc/csf.allow"
printf '%s\n' \
    "tcp|in|d=80,443|s=2001:db8:a::/64 # csf_autogroup: elle IPv6 kısmi ban [svc=web] - $BD" \
    "udp|in|d=443|s=2001:db8:b::/64 # yalnız UDP 443 kapalı - $BD" \
    "2001:db8:c::9 # lfd: (sshd) Failed SSH login from 2001:db8:c::9 (-): 5 in the last 3600 secs - $BD" \
    "2001:db8:d::/64 # Auto-grouped IPv6 /64 - $BD" \
    "2001:db8:a::5 # izinli adresin banı (etkisiz) - $BD" > "$V/etc/csf.deny"
printf '%s\n' "$((NOW - 7200))|2001:db8:e::50|443;udp|in|86400|geçici: yalnız UDP 443" "$((NOW - 7200))|2001:db8:e::60|80,443|in|86400|geçici: yalnız TCP" > "$V/var/csf.tempban"
printf '%s lfd[4242]: (sshd) Failed SSH login from 2001:db8:f::1 (Unknown): 10 in the last 3600 secs - *Blocked in csf* for 43200 secs [LF_TRIGGER]\n' "$(LC_ALL=C date -d '2 hours ago' '+%b %e %H:%M:%S') v6test" > "$V/lfd.log"
{ L 2001:db8:a::6 /a HTTP/2        # TCP kısmi ban, istek TCP → sızıntı
  L 2001:db8:a::7 /b HTTP/3        # TCP kısmi ban, istek UDP → değil
  L 2001:db8:a::5 /c HTTP/2        # izinli adres → değil
  L 2001:db8:b::7 /d HTTP/3        # UDP 443 kısmi ban, istek UDP → sızıntı
  L 2001:db8:b::8 /e HTTP/1.1      # aynı ban, istek TCP → değil
  L 2001:db8:c::9 /f HTTP/3        # tam tekil ban → sızıntı
  L 2001:db8:d::1 /g HTTP/1.1      # eklentinin /64 banı → sızıntı
  L 2001:db8:e::50 /h HTTP/3       # geçici UDP 443 banı, istek UDP → sızıntı
  L 2001:db8:e::50 /i HTTP/2       # aynı ban, TCP → değil
  L 2001:db8:e::60 /j HTTP/3       # geçici TCP banı, UDP → değil
  L 2001:db8:e::60 /k HTTP/1.1     # aynı ban, TCP → sızıntı
  L 2001:db8:f::1 /l HTTP/2        # lfd'nin geçici banı (günlükten) → sızıntı
  L 2001:db8:100::5 /m HTTP/2      # IPv6 kiralık liste kümesi (TCP 80,443) → sızıntı
  L 2001:db8:100::7 /n HTTP/2      # kümede nomatch (muaf) → değil
  L 2001:db8:999::1 /o HTTP/2      # bansız → değil
} > "$V/dom/site6.invalid-ssl_log"
lk6() { env PATH="$V/bin:/usr/bin:/bin" MSG_LANG=tr CSF_DIR="$V/etc" CSF_VAR="$V/var" LFD_LOG="$V/lfd.log" STATE_DIR="$V/state" DOMLOGS="$V/dom" \
    OUT="$V/r.txt" bash "$TOOLS/ban-leak.sh" 2 2>&1; }
R6=$(lk6)
h6() { grep -qE "^ +$1 +[0-9]+ istek" <<< "$R6"; echo $?; }
n6() { grep -qE "^ +$1 +[0-9]+ istek" <<< "$R6" && echo 1 || echo 0; }
chk "IPv6: TCP kısmi ban altında TCP isteği sızıntı, HTTP/3 isteği değil" "$([ "$(h6 2001:db8:a::6)" = 0 ] && [ "$(n6 2001:db8:a::7)" = 0 ]; echo $?)"
chk "IPv6: izinli adres sayılmaz" "$(n6 2001:db8:a::5)"
chk "IPv6: UDP 443 kısmi ban altında HTTP/3 sızıntı, TCP değil" "$([ "$(h6 2001:db8:b::7)" = 0 ] && [ "$(n6 2001:db8:b::8)" = 0 ]; echo $?)"
chk "IPv6: tam tekil ban ve eklentinin /64 banı altında sızıntı" "$([ "$(h6 2001:db8:c::9)" = 0 ] && [ "$(h6 2001:db8:d::1)" = 0 ]; echo $?)"
chk "IPv6: geçici banlar protokolüyle (443;udp ↔ 80,443), birer istek" "$(grep -qE '^ +2001:db8:e::50 +1 istek' <<< "$R6" && grep -qE '^ +2001:db8:e::60 +1 istek' <<< "$R6"; echo $?)"
chk "IPv6: lfd günlüğündeki geçici ban (gerçek lfd satır biçimi)" "$(h6 2001:db8:f::1)"
chk "IPv6: kiralık liste kümesi (ag6_cl1, groups6 politikası) sızıntı, nomatch adresi değil, bansız adres değil" "$([ "$(h6 2001:db8:100::5)" = 0 ] && [ "$(n6 2001:db8:100::7)" = 0 ] && [ "$(n6 2001:db8:999::1)" = 0 ]; echo $?)"
chk "IPv6: toplam 8 istek, 8 IP" "$(grep -q 'ulaşan istek: 8 (8 IP)' <<< "$R6"; echo $?)"
chk "IPv6: izinli adresin banı etkisiz banlar listesinde" "$(sed -n '/Banlı ama izin listesinde/,/toplam/p' <<< "$R6" | grep -qE '^  2001:db8:a::5 +izinli|^  2001:db8:a::5 ' && sed -n '/Banlı ama izin listesinde/,/toplam/p' <<< "$R6" | grep -q 'toplam: 1'; echo $?)"
printf '%s\n' 'IPV6 = "0"' > "$V/etc/csf.conf"; R6K=$(lk6)
chk "kapı kapalı (IPV6 = 0): IPv6 istemciler atlanır, IPv6 adımı yazılmaz" "$(grep -q 'Ban yürürlükteyken siteye ulaşan istek yok' <<< "$R6K" && ! grep -q 'IPv6' <<< "$R6K"; echo $?)"
printf '%s\n' 'IPV6 = "1"' > "$V/etc/csf.conf"
# IPv6 iki okuyucu: motorun IPv6 durum kaydı (--lookup <IPv6>: "st") ile aracın sayımı aynı csf.deny / csf.tempban satırlarında aynı portlar
E6="$W/esit6"; mkdir -p "$E6/app" "$E6/state" "$E6/d80" "$E6/d443" "$E6/du"
cp "${AG_ENGINE:-$REPO/csf_autogroup.sh}" "$E6/app/csf_autogroup.sh"; : > "$E6/state/counter"
printf '%s\n' "MSG_LANG=tr" "ALERT_MAIL=" "DENY_FILE=$V/etc/csf.deny" "CSF_CONF=$V/etc/csf.conf" "CSF_BIN=/bin/true" "CSF_VAR=$V/var" \
    "LOG_FILE=$E6/log" "SAYAC_FILE=$E6/state/counter" "IMUNIFY_BIN=$E6/yok" "LFD_LOG=$V/lfd.log" "LOOKUP=0" > "$E6/app/config.env"
IPS6="2001:db8:a::6 2001:db8:b::7 2001:db8:c::9 2001:db8:d::1 2001:db8:e::50 2001:db8:e::60 2001:db8:999::1"
for ip in $IPS6; do
    L "$ip" /x HTTP/1.1 >> "$E6/d80/site.invalid"; L "$ip" /x HTTP/1.1 >> "$E6/d443/site.invalid-ssl_log"; L "$ip" /x HTTP/3 >> "$E6/du/site.invalid-ssl_log"
done
lk6d() { env PATH="$V/bin:/usr/bin:/bin" MSG_LANG=tr CSF_DIR="$V/etc" CSF_VAR="$V/var" LFD_LOG="$W/lfd.log" STATE_DIR="$V/state" DOMLOGS="$1" \
    OUT="$E6/r.txt" bash "$TOOLS/ban-leak.sh" 2 2>&1; }
S80=$(lk6d "$E6/d80"); S443=$(lk6d "$E6/d443"); SU=$(lk6d "$E6/du")
BAD=""; NE=0
for ip in $IPS6; do
    j=$(env SIM_ROOT="$E6" PATH="$V/bin:/usr/bin:/bin" AG_BY=root bash "$E6/app/csf_autogroup.sh" --lookup "$ip" --json 2>/dev/null)
    k=$(printf '%s' "$j" | sed -n 's/.*"st":{"e":"[a-z]*","k":\[\([^]]*\)\].*/\1/p')
    [ -n "$j" ] || { BAD+=" $ip(motor cevap vermedi)"; continue; }
    m80=0; m443=0; mu=0
    while IFS= read -r o; do
        [ -n "$o" ] || continue
        if [[ "$o" == *'"m":"all"'* ]]; then m80=1; m443=1; mu=1; continue; fi
        t=$(sed -n 's/.*"tcp":"\([^"]*\)".*/\1/p' <<< "$o"); u=$(sed -n 's/.*"udp":"\([^"]*\)".*/\1/p' <<< "$o")
        [ "$(inl 80 "$t")" = 1 ] && m80=1; [ "$(inl 443 "$t")" = 1 ] && m443=1; [ "$(inl 443 "$u")" = 1 ] && mu=1
    done <<< "$(grep -o '{[^}]*}' <<< "$k")"
    a="$(ar "$S80" "$ip")$(ar "$S443" "$ip")$(ar "$SU" "$ip")"; NE=$((NE + 1))
    [ "$a" = "$m80$m443$mu" ] || BAD+=" $ip(araç $a motor $m80$m443$mu)"
done
chk "IPv6 iki okuyucu: $NE adreste motorun kapalı dediği port = aracın sızıntı saydığı istek${BAD:+ —$BAD}" "$([ -z "$BAD" ] && [ "$NE" -ge 7 ]; echo $?)"
[ "$F" = 0 ] && echo "GEÇTİ: ban sızıntısı raporu ($N kural)" || { echo "DÜŞTÜ: ban sızıntısı raporu $F/$N"; echo "--- rapor"; echo "$R"; exit 1; }
