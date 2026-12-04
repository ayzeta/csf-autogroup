// SÜRE TEK BİÇİMDE (1.16.43, bulgu 130): hesaplanan bir süre metne yer tutucuyla giriyorsa biçimi panelde dur(), motorda dur_text
// verir ("3 gün", "1 sa 30 dk", "15 dk"). Metnin kendisi yer tutucunun ardına uzun birim yazmaz ("{0} saat", "%s dakika", "%s hours"):
// önce PERMBLOCK sebebi "24 saat", dağınık yol "72 saat içinde", tur aralığı "15 dakikada bir" diyordu, aynı ekranın öteki süreleri
// "1 gün / 15 dk". Ölçülen geçen süre (ör. "%s sn") kısa birimle kalabilir.
// Kullanım: node sure.js ag.js csf_autogroup.sh
const fs = require('fs');
const js = fs.readFileSync(process.argv[2], 'utf8'), sh = fs.readFileSync(process.argv[3], 'utf8');
const LONG = /(\{\d\}|%s)\s*(saat|dakika|saniye|hours?|minutes?|seconds?|hour\(s\)|minute\(s\)|second\(s\))\b/;
const bad = [];
for (const m of js.matchAll(/([A-Za-z0-9_'-]+): '((?:[^'\\]|\\.)*)'/g)) if (LONG.test(m[2])) bad.push('ag.js ' + m[1] + ': ' + m[2].slice(0, 90));
sh.split('\n').forEach((l, i) => { if (/^\s*#/.test(l)) return; for (const m of l.matchAll(/(M_[A-Z0-9_]+)="([^"]*)"/g)) if (LONG.test(m[2])) bad.push('motor ' + (i + 1) + ' ' + m[1] + ': ' + m[2].slice(0, 90)); });
if (bad.length) { console.log('DÜŞTÜ: süre metinde uzun birimle (dur / dur_text kullanılmalı):\n  ' + bad.join('\n  ')); process.exit(1); }
console.log('GEÇTİ: hesaplanan süreler tek biçimde (yer tutucunun ardında uzun birim yok)');
