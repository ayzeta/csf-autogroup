#!/bin/bash
# Kısa komutu (/usr/sbin/csf-autogroup) install.sh'ın kendi yazım bloğundan sınama dizinine kurar; motor ve update.sh / install.sh
# yerine argümanlarını yazan taklitler. Çağıran: tests/komut-satiri ve tests/sozlesme (aynı kurulum; kural iki yerde kopya değil)
#   kisa-kur.sh DİZİN   → DİZİN/csf-autogroup (taklit motor DİZİN/repo/csf_autogroup.sh: "ARGS:<argümanlar> MANUAL:<AG_MANUAL>")
set -u
REPO_SRC="$(cd "$(dirname "$0")/../.." && pwd)"; T="$1"; mkdir -p "$T/repo"
for f in update.sh install.sh; do printf '#!/bin/bash\necho "%s:$*"\n' "$f" > "$T/repo/$f"; done
# kısa komutun yardımı her çalışmada deponun tools/args-lib.sh'ını okur (ag_cmd_usage, dil MSG_LANG'dan; 1.16.36): gerçek dosya
mkdir -p "$T/repo/tools" && cp "$REPO_SRC/tools/args-lib.sh" "$T/repo/tools/"
cat_stub='#!/bin/bash
case "${1:-}" in
  --help) if [ "${MSG_LANG:-en}" = tr ]; then printf "%s\n" "CSF Auto-Group" "" "Kullanım:" "  csf_autogroup.sh --status"; else printf "%s\n" "CSF Auto-Group" "" "Usage:" "  csf_autogroup.sh --status"; fi; exit 0 ;;
  --version) echo 9.9.9; exit 0 ;;
  --yok-boyle) echo "unknown option: $1" >&2; exit 2 ;;
esac
echo "ARGS:$* MANUAL:${AG_MANUAL:-}"'
printf '%s\n' "$cat_stub" > "$T/repo/csf_autogroup.sh"; chmod +x "$T/repo/csf_autogroup.sh"
# install.sh'ta kısa komutu yazan blok: "    {" … "    } > \"$WRAPPER.new.$$\"" arası (yalnız echo / printf satırları)
blk=$(awk '/^WRAPPER=\/usr\/sbin\/csf-autogroup/ { w = 1 } w && /^    \{$/ { f = 1; next } f && /^    \} > "\$WRAPPER\.new/ { exit } f' "$REPO_SRC/install.sh")
[ -n "$blk" ] || { echo "install.sh'ta kısa komut bloğu bulunamadı" >&2; exit 2; }
( SRC="$T/repo"; SCRIPT="$T/repo/csf_autogroup.sh"; MARK='# CSF Auto-Group management command'; eval "$blk" ) > "$T/csf-autogroup"
chmod +x "$T/csf-autogroup"; bash -n "$T/csf-autogroup" || { echo "kısa komut sözdizimi bozuk" >&2; exit 2; }
echo "$T/csf-autogroup"
