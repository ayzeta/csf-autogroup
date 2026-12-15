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
[ "$F" = 0 ] && echo "GEÇTİ: ban sızıntısı raporu ($N kural)" || { echo "DÜŞTÜ: ban sızıntısı raporu $F/$N"; echo "--- rapor"; echo "$R"; exit 1; }
