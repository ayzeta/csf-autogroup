// KARAR DOSYASI eşdeğerliği (1.16.55): dosyadan okuyan durum çıktısı = her şeyi hesaplayan durum çıktısı (zaman alanları sıfırlanır,
// anahtar sırası önemsiz). Kullanım: node karar-esit.js HESAP.json DOSYA.json → farkları yazar, fark varsa çıkış 1
const fs = require('fs');
const Z = new Set(['now', 't', 'since', 'age', 'left', 'lfd_age', 'ms', 'tleft', 'temp_ttl', 'days_left', 'accts_t', 'acct_t', 'end', 'until', 'running', 'ttl']);
const norm = x => Array.isArray(x) ? x.map(norm) : x && typeof x === 'object'
  ? Object.fromEntries(Object.entries(x).filter(([k]) => k !== 'karar_t' && k !== 'karar_v').map(([k, v]) => [k, Z.has(k) && typeof v !== 'object' ? 0 : norm(v)]))
  : typeof x === 'string' ? x.replace(/\d+ (sn|ms|s)\b/g, 'N') : x;
const out = [];
function fark(a, b, y) {
  if (out.length > 20) return;
  if (typeof a !== typeof b || Array.isArray(a) !== Array.isArray(b)) return out.push(`${y}: tür farklı`);
  if (Array.isArray(a)) { if (a.length !== b.length) out.push(`${y}: uzunluk ${a.length} ↔ ${b.length}`); a.forEach((v, i) => i < b.length && fark(v, b[i], `${y}[${i}]`)); return; }
  if (a && typeof a === 'object') { new Set([...Object.keys(a), ...Object.keys(b)]).forEach(k => !(k in a) ? out.push(`${y}.${k}: yalnız dosyalıda`) : !(k in b) ? out.push(`${y}.${k}: yalnız hesaplananda`) : fark(a[k], b[k], `${y}.${k}`)); return; }
  if (a !== b) out.push(`${y}: ${String(a).slice(0, 60)} ↔ ${String(b).slice(0, 60)}`);
}
let A, B;
try { A = norm(JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))); B = norm(JSON.parse(fs.readFileSync(process.argv[3], 'utf8'))); }
catch (e) { console.log('JSON okunamadı: ' + e.message); process.exit(1); }
fark(A, B, '');
out.forEach(x => console.log('    ' + x));
process.exit(out.length ? 1 : 0);
