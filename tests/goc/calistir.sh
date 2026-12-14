#!/bin/bash
# 1.17 tek seferlik çevirme (tools/migrate-1.17.sh): ortak sağlayıcı ayarları (ASN_ALL / ASN_MODE / ASN_TCP / ASN_UDP) → sağlayıcı
# başına kural (CLOUD_MODES "as<N>=…"), ASN_LIST = banlı bütün sağlayıcılar. config.env biçimi ("AD=değer" / "AD=\"değer\"") sunucu
# kopyasından ölçülmüştü (1.16 çevirmesi). Çevirme adımı silinince bu test de silinir.
#   bash tests/goc/calistir.sh
cd "$(dirname "$0")/../.." || exit 1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
F=0; ok() { echo "GEÇTİ: $1"; }; bad() { echo "DÜŞTÜ: $1"; F=$((F + 1)); }
chk() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
mig() { SIM_ROOT=1 MSG_LANG=en bash tools/migrate-1.17.sh "$1" 2>&1; }
g() { grep -qxF "$2" "$1"; }

# 1) port listesi kipi + her şey listesi + var olan kiralık liste kuralı
C="$T/c1"; printf '%s\n' 'MSG_LANG=tr' '# sağlayıcı' 'ASN_BAN=1' 'ASN_LIST=AS396982,as14061' 'ASN_ALL="AS9009,AS14061"' 'ASN_MODE=ports' \
    'ASN_TCP="22,80,443,30000:35000"' 'ASN_UDP=443' 'CLOUD_MODES="aws=svc::443,443/udp"' 'CLOUD_TCP=80,443' > "$C"
cp "$C" "$T/c1.once"; out=$(mig "$C"); rc=$?
chk "çevirme hatasız biter ve kaç sağlayıcının çevrildiğini söyler" '[ $rc = 0 ] && grep -q "config.env: 3 provider" <<< "$out"'
chk "port listesi kipi: her sağlayıcı aynı portlarla kendi kuralını alır (aralık a-b, UDP /udp); var olan kural durur" \
    'g "$C" "CLOUD_MODES=\"aws=svc::443,443/udp as396982=svc::22,80,443,30000-35000,443/udp as14061=svc::22,80,443,30000-35000,443/udp as9009=all::\""'
chk "her şey listesindeki sağlayıcı listeye katılır; iki listede de olan ortak kuralla kalır" 'g "$C" "ASN_LIST=AS396982,AS14061,AS9009"'
chk "eski dört ayar silinir, öteki satırlar ve yorumlar aynen kalır" \
    '! grep -qE "^(ASN_ALL|ASN_MODE|ASN_TCP|ASN_UDP)=" "$C" && g "$C" MSG_LANG=tr && g "$C" "# sağlayıcı" && g "$C" ASN_BAN=1 && g "$C" CLOUD_TCP=80,443'
chk "yedek bir kez alınır" 'cmp -s "$T/c1.once" "$C.pre-1.17"'
cp "$C" "$T/c1.two"; out2=$(mig "$C")
chk "ikinci çalıştırma hiçbir şey değiştirmez, bir şey bildirmez" '[ -z "$out2" ] && cmp -s "$T/c1.two" "$C"'

# 2) web kipi (ASN_MODE satırı yok: eski varsayılan web), CLOUD_MODES satırı yok
C="$T/c2"; printf '%s\n' 'ASN_LIST=AS24940' 'ASN_TCP=80,443' 'ASN_UDP=443' > "$C"; mig "$C" >/dev/null
chk "kip satırı yoksa eski varsayılan (web): servis kuralı; CLOUD_MODES satırı eklenir" 'g "$C" "CLOUD_MODES=\"as24940=svc:web:\"" && g "$C" ASN_LIST=AS24940'

# 3) eski "hepsi her şey" kipi
C="$T/c3"; printf '%s\n' 'ASN_MODE=all' 'ASN_LIST=AS1,AS2' 'ASN_ALL=AS3' > "$C"; mig "$C" >/dev/null
chk "kip all: listedekilerin hepsi her şey" 'g "$C" "CLOUD_MODES=\"as1=all:: as2=all:: as3=all::\"" && g "$C" ASN_LIST=AS1,AS2,AS3'

# 4) port listesi kipi, portlar boş: kural hiçbir şey kapatmıyordu → listeden çıkar, söylenir; her şey listesindeki kalır
C="$T/c4"; printf '%s\n' 'ASN_MODE=ports' 'ASN_TCP=' 'ASN_UDP=""' 'ASN_LIST=AS5,AS6' 'ASN_ALL=AS6,AS7' > "$C"; out=$(mig "$C")
chk "boş port listesi: sağlayıcı web kuralına DÜŞMEZ, listeden çıkar ve bildirilir" \
    'g "$C" ASN_LIST=AS7 && g "$C" "CLOUD_MODES=\"as7=all::\"" && grep -q "removed from the list.*AS5,AS6$" <<< "$out"'

# 5) yalnız ASN_ALL
C="$T/c5"; printf '%s\n' 'ASN_BAN=1' 'ASN_ALL=AS8' > "$C"; mig "$C" >/dev/null
chk "yalnız her şey listesi: ASN_LIST satırı eklenir" 'g "$C" ASN_LIST=AS8 && g "$C" "CLOUD_MODES=\"as8=all::\""'

# 6) eski ayar yoksa dosyaya dokunulmaz
C="$T/c6"; printf '%s\n' 'ASN_BAN=1' 'ASN_LIST=AS9' > "$C"; cp "$C" "$T/c6.once"; out=$(mig "$C")
chk "eski ayar yoksa dokunulmaz, yedek alınmaz" '[ -z "$out" ] && cmp -s "$T/c6.once" "$C" && [ ! -e "$C.pre-1.17" ]'

# 7) üretilen kuralları motorun ayar denetimi kabul eder (biçim tek tanım: cfg_check CLOUD_MODES)
if command -v flock >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
    mkdir -p "$T/app"; cp csf_autogroup.sh "$T/app/"; cp -r tools "$T/app/"; cp "$T/c1" "$T/app/config.env"
    : > "$T/csf.conf"      # makinenin gerçek csf.conf'u okunmasın: oradaki sağlayıcı kodlarını motor listeye katar (devralma)
    j=$(CSF_CONF="$T/csf.conf" CSF_DIR="$T" bash "$T/app/csf_autogroup.sh" --config get --json 2>/dev/null)
    chk "çevrilmiş config.env'i motor okur (kurallar ve liste aynen)" \
        'grep -q "as396982=svc::22,80,443,30000-35000,443/udp" <<< "$j" && grep -q "\"ASN_LIST\":\"AS396982,AS14061,AS9009\"" <<< "$j"'
fi
[ "$F" = 0 ] && echo "GEÇTİ: 1.17 çevirme" || { echo "DÜŞTÜ: $F kural"; exit 1; }
