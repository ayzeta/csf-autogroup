#!/bin/bash
# ════════════════════════════════════════════════════════
# CSF Auto-Group — one-time migration to the 1.16 rule setting names.
#   bash tools/migrate-1.16.sh /path/to/config.env
# 1.16 renamed the ban-rule settings to RULE_<LEVEL>_<PATH>_<FIELD> and gave every path its own
# settings; the engine no longer reads the old names. This rewrites an existing config.env and the
# setting-change records in the event log (History → Settings history) to the new names.
# Safe to run again: with nothing left to convert it changes nothing. Backups are kept next to the
# files as <file>.pre-1.16 (written once). Called from install.sh; removed in a later release.
# ════════════════════════════════════════════════════════
set -u
CFG="${1:-}"
[ -n "$CFG" ] && [ -f "$CFG" ] || { echo "migrate-1.16: no config.env at '${CFG:-}' (nothing to do)"; exit 0; }

# eski → yeni (bire bir olanlar)
MAP='THRESHOLD_24_PERMANENT RULE_B24_PERM_DNDN
THRESHOLD_TEMP_24 RULE_B24_SAME_N
THRESHOLD_24 RULE_B24_PERM_N
THRESHOLD_PFX RULE_PFX_ALL_N
THRESHOLD_16 RULE_N16_ALL_N
PERM_WINDOW_DAYS RULE_B24_PERM_WIN
TEMP_PROMOTE_N RULE_B24_SAME_REP
TEMP_SLOW_PERM RULE_B24_SLOW_REP
TEMP_SLOW_N RULE_B24_SLOW_N
TEMP_SLOW_H RULE_B24_SLOW_WIN'
# eski tek ayar → her yolun kendi ayarı (aynı değer)
SPLIT='TEMP_BLOCK_H RULE_B24_SAME_DUR RULE_B24_SLOW_DUR
TEMP_PERM_DND RULE_B24_SAME_DND RULE_B24_SLOW_DND
SAYAC_RETENTION_DAYS WATCH_DAYS RULE_B24_SAME_WATCH RULE_B24_SLOW_WATCH'
# artık hiçbir kodun okumadığı satırlar (kullanımı sayılarak ölçüldü)
DEAD='THRESHOLD_TEMP_16 ICONTACT'
OLD_RE='^(THRESHOLD_(24_PERMANENT|TEMP_24|TEMP_16|24|PFX|16)|PERM_WINDOW_DAYS|TEMP_(PROMOTE_N|SLOW_PERM|SLOW_N|SLOW_H|BLOCK_H|PERM_DND)|SAYAC_RETENTION_DAYS|ICONTACT)='

val() { sed -n "s/^$1=//p" "$CFG" | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"; }

n_cfg=$(grep -cE "$OLD_RE" "$CFG")
if [ "$n_cfg" -gt 0 ]; then
    [ -e "$CFG.pre-1.16" ] || cp -p "$CFG" "$CFG.pre-1.16"
    same_n=$(val THRESHOLD_TEMP_24); [[ "$same_n" =~ ^[0-9]+$ ]] || same_n=3
    tmp=$(mktemp "$(dirname "$CFG")/.config.env.XXXXXX") || exit 1
    awk -v map="$MAP" -v split_="$SPLIT" -v dead="$DEAD" -v same_n="$same_n" '
        BEGIN { n = split(map, a, "\n"); for (i = 1; i <= n; i++) { split(a[i], f, " "); M[f[1]] = f[2] }
                n = split(split_, a, "\n"); for (i = 1; i <= n; i++) { k = a[i]; sub(/ .*/, "", k); S[k] = a[i] }
                n = split(dead, a, " "); for (i = 1; i <= n; i++) D[a[i]] = 1 }
        /^[A-Z][A-Z0-9_]*=/ {
            k = $0; sub(/=.*/, "", k); v = substr($0, length(k) + 2); bare = v; gsub(/^["\x27]|["\x27]$/, "", bare)
            if (k in D) next
            # dağınık yol: "0 = kapalı" artık ayrı anahtar (dönem varsayılana döner); "same" eşiği o anki aynı anda eşiği
            if (k == "TEMP_SLOW_H" && bare == "0") { print "RULE_B24_SLOW_ON=0"; next }
            if (k == "TEMP_SLOW_N" && bare == "same") { print "RULE_B24_SLOW_N=" same_n; next }
            if (k in M) { print M[k] "=" v; next }
            if (k in S) { m = split(S[k], f, " "); for (i = 2; i <= m; i++) print f[i] "=" v; next }
        }
        { print }' "$CFG" > "$tmp" || { rm -f "$tmp"; echo "migrate-1.16: could not rewrite $CFG"; exit 1; }
    chmod --reference="$CFG" "$tmp" 2>/dev/null; chown --reference="$CFG" "$tmp" 2>/dev/null
    mv "$tmp" "$CFG"
    echo "migrate-1.16: config.env: $n_cfg setting line(s) converted to the 1.16 names (backup: $CFG.pre-1.16)"
fi

# olay kaydı: ayar değişikliği kayıtlarındaki adlar ({"type":"config",…"changes":[{"key":"AD","from":"…","to":"…"}]})
SF=$(val SAYAC_FILE); EV=$(val EVENTS_FILE)
[ -n "$EV" ] || EV="$(dirname "${SF:-/var/lib/csf_autogroup/counter}")/events.jsonl"
EV_RE='"key":"(THRESHOLD_(24_PERMANENT|TEMP_24|24|PFX|16)|PERM_WINDOW_DAYS|TEMP_(PROMOTE_N|SLOW_PERM|SLOW_N|SLOW_H|BLOCK_H|PERM_DND)|SAYAC_RETENTION_DAYS)"'
if [ -f "$EV" ]; then
    n_ev=$(grep -a '"type":"config"' "$EV" | grep -acE "$EV_RE")
    if [ "$n_ev" -gt 0 ]; then
        [ -e "$EV.pre-1.16" ] || cp -p "$EV" "$EV.pre-1.16"
        sedargs=()
        while read -r o nw; do [ -n "$o" ] && sedargs+=(-e "s/\"key\":\"$o\"/\"key\":\"$nw\"/g"); done <<< "$MAP"
        # tek ayarın değişikliği artık iki / üç ayarın değişikliği: kayıt aynı değerlerle çoğaltılır
        while read -r o rest; do
            [ -n "$o" ] || continue; rep=""
            for nw in $rest; do rep+="${rep:+,}{\"key\":\"$nw\",\\1}"; done
            sedargs+=(-E -e "s/\\{\"key\":\"$o\",(\"from\":\"[^\"]*\",\"to\":\"[^\"]*\")\\}/$rep/g")
        done <<< "$SPLIT"
        tmp=$(mktemp "$(dirname "$EV")/.events.XXXXXX") || exit 1
        # yalnız ayar olayı satırları değişir; öteki satırlar bayt bayt aynı kalır
        awk '{ print ($0 ~ /"type":"config"/ ? "C" : "O") "\t" $0 }' "$EV" | {
            while IFS=$'\t' read -r tag line; do
                if [ "$tag" = C ]; then printf '%s\n' "$line" | sed "${sedargs[@]}"; else printf '%s\n' "$line"; fi
            done
        } > "$tmp" || { rm -f "$tmp"; echo "migrate-1.16: could not rewrite $EV"; exit 1; }
        if [ "$(wc -l < "$tmp")" = "$(wc -l < "$EV")" ]; then
            chmod --reference="$EV" "$tmp" 2>/dev/null; chown --reference="$EV" "$tmp" 2>/dev/null
            mv "$tmp" "$EV"
            echo "migrate-1.16: event log: $n_ev setting-change record(s) converted (backup: $EV.pre-1.16)"
        else rm -f "$tmp"; echo "migrate-1.16: event log left untouched (line count would change)"; fi
    fi
fi
exit 0
