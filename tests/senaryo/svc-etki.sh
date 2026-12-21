#!/bin/bash
# Etkisini ölç'ün web dışı servis sayımı (svc_impact, 1.16.59): posta, FTP, cPanel ve SSH günlüklerinden ölçülen aralıklara düşen
# trafik. Örnek satırlar sunucuda ölçülen biçimlerden (lin 2026-12-06: exim gelen / AUTH / ret, dovecot 2.4, pure-ftpd, cPanel login_log
# ve session_log; e-posta kullanıcı kısımları x@ ile maskeli) ve WSL'de gerçek OpenSSH 9.9'un yazdığı satırlardan (2026-12-07).
# Satırların saati son 24 saate kaydırılır; iki gün önceki satır sayılmamalı, aralık dışındaki adres sayılmamalı.
#   bash tests/senaryo/svc-etki.sh   (birim.sh de çağırır)
H="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$H/../.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fn() { awk -v n="$2" '$0 ~ "^"n"\\(\\) \\{" {f=1} f{print} f && /^}$/{exit}' "$1"; }   # dosyadan tek işlev
eval "$(fn "$REPO/csf_autogroup.sh" acct_files)"; eval "$(fn "$REPO/csf_autogroup.sh" svc_impact)"
eval "$(awk '/^AWK_SSH=.$/ {f=1} f{print} f && /^.$/{exit}' "$REPO/csf_autogroup.sh")"   # işlevin kullandığı ortak awk parçası (yoksa eski motor: boş)
conf_val() { case "$1" in SMTPAUTH_LOG) echo "$T/exim_mainlog" ;; POP3D_LOG|IMAPD_LOG) echo "$T/maillog" ;; SSHD_LOG) echo "$T/secure" ;;
    FTPD_LOG) echo "$T/messages" ;; CPANEL_LOG) echo "$T/login_log" ;; esac; }
E=$(date -d '-1 hour' '+%Y-%m-%d %H:%M:%S'); O=$(date -d '-2 days' '+%Y-%m-%d %H:%M:%S')
S=$(LC_ALL=C date -d '-1 hour' '+%b %e %H:%M:%S'); C="[$E +0300]"
printf '%s\n' \
  "$E 1xa0QN-0000000Fc6M-15Gb <= x@admin.prmemails.com H=mail-1.prmemails.com [51.38.208.39]:60735 P=esmtps X=TLS1.3:TLS_AES_256_GCM_SHA384:256 S=11548 id=x@admin.prmemails.com T=\"Size\" for x@kayserikombicim.com" \
  "$O 1xa0QN-0000000Fc6M-15Ga <= x@admin.prmemails.com H=mail-1.prmemails.com [51.38.208.39]:60735 P=esmtps S=11548 id=x@admin.prmemails.com T=\"eski\" for x@kayserikombicim.com" \
  "$E 1xa0sm-0000000FmMl-2WiX <= x@ebelgemail.com H=eagle32-139.ebulteni.com [185.131.209.139]:51957 P=esmtps S=20259 id=x@eagle32-139.ebulteni.com T=\"ELOGO\" for x@kaymerotoservis.com" \
  "$E 1xa2DR-0000000GG97-2uSj <= x@esarpvesaldunyasi.com H=(esarpvesaldunyasi.com) [163.172.109.100]:58910 P=esmtpa A=dovecot_login:x@esarpvesaldunyasi.com S=5476 id=x@esarpvesaldunyasi.com T=\"X\" for x@gmail.com" \
  "$E dovecot_plain authenticator failed for H=(localhost) [111.119.35.106]:9821: 535 Incorrect authentication data (set_id=x@sistemdtm.com)" \
  "$E H=(cbdforlifeenhancement.com) [41.175.19.6]:43238 F=<x@cbdforlifeenhancement.com> rejected RCPT <x@cagrijenerator.com>: \"JunkMail rejected - (cbdforlifeenhancement.com) [41.175.19.6]:43238 is in an RBL\"" \
  > "$T/exim_mainlog"
printf '%s\n' \
  "$S lin dovecot[3038566]: imap-login: Logged in: user=<x@deratrade.com>, method=PLAIN, rip=217.131.107.194, lip=163.172.109.100, mpid=3721397, TLS, session=<X>" \
  "$S lin dovecot[3038566]: imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<x@ktssogutma.com>, method=PLAIN, rip=43.162.124.176, lip=62.210.13.153, TLS, session=<X>" \
  "$S lin dovecot[3038566]: imap-login: Login aborted: Connection closed: SSL_accept() failed: no shared cipher (disconnected during TLS handshake) (X): user=<>, rip=87.236.176.238, lip=163.172.109.100, TLS handshaking" \
  > "$T/maillog"
printf '%s\n' \
  "$S lin pure-ftpd[3726454]: (?@95.14.230.11) [INFO] x@ayzeta.net is now logged in" \
  "$S lin pure-ftpd[3832208]: (?@34.14.106.177) [WARNING] Authentication failed for user [anonymous]" > "$T/messages"
printf '%s\n' "$C info [webmaild] 213.108.0.118 - x@primesteelyapi.com \"POST /login/?login_only=1 HTTP/1.1\" FAILED LOGIN webmaild: user password incorrect" > "$T/login_log"
printf '%s\n' \
  "$C info [whostmgrd] 176.33.98.170 NEW root:X address=176.33.98.170,app=whostmgrd,creator=root,method=handle_form_login,path=form,possessed=0" \
  "$C info [xml-api] 163.172.109.100 NEW euwebsco:X address=163.172.109.100,app=Whostmgr::API::1::Session,creator=root,method=create_user_session" > "$T/session_log"
printf '%s\n' \
  "$S lin sshd-session[123]: Accepted publickey for agsshtest from 198.51.100.9 port 54834 ssh2: ED25519 SHA256:x" \
  "$S lin sshd-session[124]: Invalid user boyleyok from 198.51.100.9 port 55368" \
  "$S lin sshd-session[124]: Failed password for invalid user boyleyok from 198.51.100.9 port 55368 ssh2" \
  "$S lin sshd-session[125]: Failed password for root from 198.51.100.9 port 55370 ssh2" \
  "$S lin sshd-session[126]: Invalid user root from 198.51.100.200 from 192.0.2.50 port 40344" > "$T/secure"
v4() { local IFS=.; set -- $1; echo $(( (($1 * 256 + $2) * 256 + $3) * 256 + $4 )); }
for c in 51.38.208.0/24 163.172.109.100/32 111.119.35.106/32 41.175.19.6/32 217.131.107.194/32 43.162.124.176/32 87.236.176.238/32 \
         95.14.230.11/32 34.14.106.177/32 213.108.0.118/32 176.33.98.170/32 198.51.100.0/24; do
    lo=$(v4 "${c%/*}"); echo "$lo $(( lo + (1 << (32 - ${c#*/})) - 1 ))"; done | sort -n > "$T/rng"
lo=$(v4 95.14.230.11); echo "$lo $lo csfallow" > "$T/alw"
svc_impact "$T/rng" "$T/alw" "$(( $(date +%s) - 86400 ))"; J="$REPLY"
F=0; N=0
ok() { N=$((N + 1)); if [[ "$J" == *"$2"* ]]; then echo "  ✓ $1"; else F=$((F + 1)); echo "  ✗ $1: «$2» yok"; fi; }
no() { N=$((N + 1)); if [[ "$J" != *"$2"* ]]; then echo "  ✓ $1"; else F=$((F + 1)); echo "  ✗ $1: «$2» olmamalı"; fi; }
ok "gelen posta: 1 alınan + 1 reddedilen, eski satır ve aralık dışı sayılmaz" '"mailin":{"n":2,"ok":1,"ips":2,"oips":1,"al":0'
ok "gelen posta kimden > kime (alan adı)" '["admin.prmemails.com > kayserikombicim.com",1,1]'
ok "reddedilen gelen posta" '["cbdforlifeenhancement.com > cagrijenerator.com",1,0]'
ok "posta gönderme: kimliği doğrulanmış gönderim + hatalı AUTH" '"smtp":{"n":2,"ok":1,"ips":2,"oips":1'
ok "gönderen hesap" '["x@esarpvesaldunyasi.com",1,1]'
ok "posta okuma: giriş + hatalı giriş (TLS kopması sayılmaz)" '"mread":{"n":2,"ok":1,"ips":2'
ok "FTP: giriş + hatalı giriş, izinli adresten 1" '"ftp":{"n":2,"ok":1,"ips":2,"oips":1,"al":1'
ok "cPanel: webmail hatalı + WHM girişi (xml-api oturumu sayılmaz)" '"cp":{"n":2,"ok":1,"ips":2,"oips":1'
ok "cPanel etiketi hesap · uygulama" '["root · WHM",1,1]'
ok "SSH: giriş + olmayan hesap + hatalı şifre (olmayan hesabın şifresi ikinci kez sayılmaz)" '"ssh":{"n":3,"ok":1,"ips":1,"oips":1'
ok "adres satırı durum yer tutucusuyla" $'["198.51.100.9",3,1,"\001198.51.100.9"]'
no "aralık dışındaki gönderen" 'ebelgemail'
# gerçek sshd satırı (OpenSSH 9.9, ad "root from <IP>"): istemci sondaki adres (aralık dışı); addaki adres sayılmaz
no "SSH: kullanıcı adındaki adres istemci sayılmaz" '198.51.100.200'
echo "servis etkisi: $N durum, $F beklenmeyen"; [ "$F" -eq 0 ]
