#!/bin/bash
# Araçların ortak argüman kuralı — TEK KAYNAK (1.16.35, KARARLAR 8). Her araç ilk iş olarak bunu okur ve ag_args çağırır:
#   -h | --help              kullanım stdout'a, çıkış 0
#   izinli ilk argüman       (ya da hiç argüman yok) devam
#   başka her şey            "bilinmeyen argüman" + kullanım stderr'e, çıkış 2; hiçbir iş yapılmaz
# Önce her araç kendi yolunu kuruyordu: ban-guard kullanımı stdout'a basıyordu, block-hits "bilinmeyen" demiyordu, ban-leak geçersiz
# sayıyı sessizce 24 sayıyordu, --help hiçbir araçta yoktu. Çıkış kodları motorla aynı tablo (README "Exit codes").
#   ag_args "KULLANIM" "İZİNLİ (düzenli ifade; boş = argüman almaz)" "$@"
ag_args() {
    local u="$1" ok="$2"; shift 2
    case "${1:-}" in -h|--help) printf '%s\n' "$u"; exit 0 ;; esac
    [ $# -eq 0 ] && return 0
    [ -n "$ok" ] && [[ "$1" =~ ^($ok)$ ]] && return 0
    printf 'bilinmeyen argüman: %s\n%s\n' "$1" "$u" >&2
    exit 2
}
