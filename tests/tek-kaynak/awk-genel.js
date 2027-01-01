// Motorun ORTAK awk parçaları (AWK_AD='…': başka awk programlarının başına eklenen işlevler) genel diziye yazmaz.
// 1.16.61-62: tarih çözücü dk() "split(a, P, …)" ile genel P dizisine yazıyordu; onu başına ekleyen acct_build posta servisini aynı
// adlı dizide tutuyordu → ModSecurity / cPanel biçimli her satır servisleri siliyordu (canlıda ban penceresinin önerisi boş). Küçük test
// verisinde görünmedi. Kural: ortak parçadaki işlevin yazdığı her dizi ya parametre listesinde (yerel) ya da parçanın kendi önekiyle
// adlandırılmış (DK_, LFD_ …) olmalı. Bütün program olan parçalar (kendi dizileri kendilerinin) PROGRAM listesinde.
'use strict';
const fs = require('fs');
const s = fs.readFileSync(process.argv[2], 'utf8');
const PROGRAM = { AWK_ST: 1, AWK_LGT: 1, AWK_BLM: 1, AWK_VIA: 1 };      // AWK_BLM: ban geçmişi birleştirmesi, AWK_VIA: isteği kim getirdi (via_load; önüne yalnız AWK_A6 eklenir) — bütün programlar, başka programa eklenmez
const YERLESIK = { RSTART: 1, RLENGTH: 1, PROCINFO: 1, ARGV: 1, ENVIRON: 1 };
const bad = [];
let n = 0;
const re = /^(AWK_[A-Z0-9_]+)='([^']*)'/gm;
let m;
while ((m = re.exec(s))) {
  const ad = m[1], g = m[2];
  if (PROGRAM[ad]) continue;
  n++;
  const onek = ad.slice(4) + '_';
  const fr = /function\s+(\w+)\s*\(([^)]*)\)\s*\{/g;
  let f;
  while ((f = fr.exec(g))) {
    const ps = f[2].split(',').map(x => x.trim()).filter(Boolean);
    let b = g.slice(f.index + f[0].length);
    const nx = b.search(/\n\s*function\s+\w+\s*\(/);
    if (nx >= 0) b = b.slice(0, nx);
    const hed = new Set();
    let x;
    const r1 = /split\([^,]+,\s*([A-Za-z_]\w*)/g; while ((x = r1.exec(b))) hed.add(x[1]);
    const r2 = /\b([A-Za-z_]\w*)\[[^\]]*\]\s*(?:=[^=]|\+=|\+\+)/g; while ((x = r2.exec(b))) hed.add(x[1]);
    hed.forEach(h => { if (ps.indexOf(h) < 0 && !YERLESIK[h] && h.indexOf(onek) !== 0) bad.push(ad + ' ' + f[1] + '(): ' + h); });
  }
}
if (n < 6) { console.log('DÜŞTÜ: ortak awk parçaları bulunamadı (' + n + ')'); process.exit(1); }
if (bad.length) { console.log('DÜŞTÜ: ortak awk parçası genel diziye yazıyor (parametre listesine al ya da parçanın önekiyle adlandır):'); bad.forEach(b => console.log('  ' + b)); process.exit(1); }
console.log('GEÇTİ: ortak awk parçaları (' + n + ') genel diziye yazmıyor');
