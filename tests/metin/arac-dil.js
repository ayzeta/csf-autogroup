// Araç / kurulum metni MSG_LANG'a uyar (1.16.36, KARARLAR 9). Önce araçlar hep Türkçe, kurulum / güncelleme hep İngilizce yazıyordu:
// İngilizce sunucuda günlük yarı Türkçe, csf.allow'a Türkçe yorum giriyordu. Kural (tools/*.sh, install.sh, update.sh):
//  1) yorum olmayan kod satırında Türkçe harfli sabit yalnız tx / txf çağrısında (iki dilli) ya da "dil-tanı" işaretli satırda
//     (makinenin okuduğu metni iki dilde tanıyan desen: eski kurulumların Türkçe satırı da tanınır);
//  2) tx / txf'nin İngilizce (ikinci) argümanında Türkçe harf yok;
//  3) install.sh ve update.sh'ta (İngilizce yazılmıştı: harf kuralı görmez) ekrana sözcük basan echo / printf tx'siz değil — kısa komutu
//     yazan blok (üretilen kod) ve "dil-yok" işaretli satır hariç.
//   node arac-dil.js REPO
const fs = require('fs'), path = require('path');
const repo = process.argv[2];
const TR = /[çğıöşüÇĞİÖŞÜ]/;
const files = fs.readdirSync(path.join(repo, 'tools')).filter(f => f.endsWith('.sh')).map(f => 'tools/' + f).concat(['install.sh', 'update.sh']);
// satırın sondaki yorumu (tırnak dışındaki boşluk + #) atılır
function code(l) {
  let q = '', out = '';
  for (let i = 0; i < l.length; i++) {
    const c = l[i];
    if (q) { out += c; if (c === '\\' && q === '"') { out += l[++i] || ''; continue; } if (c === q) q = ''; continue; }
    if (c === '"' || c === "'") { q = c; out += c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(l[i - 1]))) break;
    out += c;
  }
  return out;
}
// tx / txf çağrılarının ikinci argümanı ("…" ya da '…')
const ARG = `("(?:[^"\\\\]|\\\\.)*"|'[^']*')`;
const CALL = new RegExp(`\\btxf?\\s+${ARG}\\s+${ARG}`, 'g');
let bad = [];
for (const f of files) {
  const lines = fs.readFileSync(path.join(repo, f), 'utf8').split('\n');
  let wrap = false;
  lines.forEach((l, i) => {
    const at = `${f}:${i + 1}`;
    if (f === 'install.sh') {
      if (/^WRAPPER=\/usr\/sbin\/csf-autogroup/.test(l)) wrap = true;
      if (wrap && /^    \} > "\$WRAPPER\.new/.test(l)) wrap = false;
    }
    if (/^\s*#/.test(l) || i === 0) return;
    const c = code(l);
    if (/dil-tanı|dil-yok/.test(l)) return;
    let m; CALL.lastIndex = 0;
    while ((m = CALL.exec(c))) if (TR.test(m[2])) bad.push(`${at}: tx'in İngilizce tarafında Türkçe harf → ${l.trim().slice(0, 120)}`);
    const rest = c.replace(CALL, '');
    if (TR.test(rest)) bad.push(`${at}: Türkçe sabit tx / txf dışında → ${l.trim().slice(0, 120)}`);
    if ((f === 'install.sh' || f === 'update.sh') && !wrap && /\b(echo|printf)\s+(-[a-z]+\s+)?["'][^"'$%]*[A-Za-z]{3,}/.test(rest)
        && !/printf '(MSG_LANG|\{"version"|%s\\n%s\\n)/.test(rest)) bad.push(`${at}: kurulum metni tx'siz → ${l.trim().slice(0, 120)}`);
  });
}
if (bad.length) { console.log('  ✗ araç / kurulum metni MSG_LANG\'a uymuyor:'); bad.forEach(b => console.log('      ' + b)); process.exit(1); }
console.log(`  ✓ araç / kurulum metni iki dilli (${files.length} dosya)`);
