// DURUM DOSYALARI BELGEDE (1.16.38): motorun ve araçların durum dizininde ("$(dirname "$SAYAC_FILE")/AD") açtığı her dosya README'nin
// "Files and backup" bölümünde adıyla geçer; eklentinin CSF dosyalarına aldığı ".autogroup.bak" kopyaları ve /opt'a yazdığı dosya da
// "Uninstall"da. Önce README yalnız banlog ve covers'ı anıyordu: sunucu taşıyan neyi geri koyacağını, kaldıran neyin kaldığını bilmiyordu.
// Yeni bir durum dosyası eklenince README'ye de girer (yedeklenir mi, yeniden mi kurulur).
//   node durum-dosya.js DEPO
const fs = require('fs'), path = require('path');
const R = process.argv[2];
const read = (f) => fs.readFileSync(path.join(R, f), 'utf8');
const md = read('README.md');
const sec = (h) => { const i = md.indexOf('\n## ' + h + '\n'); if (i < 0) return ''; const j = md.indexOf('\n## ', i + 4); return md.slice(i, j < 0 ? md.length : j); };
const files = sec('Files and backup'), un = sec('Uninstall');
const src = ['csf_autogroup.sh'].concat(fs.readdirSync(path.join(R, 'tools')).filter((f) => /\.sh$/.test(f)).map((f) => 'tools/' + f)).map(read).join('\n');
const bad = [];
if (!files) bad.push('README\'de "## Files and backup" bölümü yok');
const names = new Set();
for (const m of src.matchAll(/dirname "\$SAYAC_FILE"\)\/([A-Za-z0-9._-]+)/g)) names.add(m[1]);
names.forEach((n) => {
  // owners → owners*, allowviol.seen → *.seen, xyz.cache → *.cache, loghist.v2 (eski sürüm, okunmaz) hariç
  if (/^loghist\.v2/.test(n)) return;
  const ok = files.includes('`' + n) || files.includes(n + '/') || (/\.seen$/.test(n) && files.includes('`*.seen`')) ||
    (/\.cache$/.test(n) && files.includes('`*.cache`')) || (/^svcx\./.test(n) && files.includes('`svcx.*`'));
  if (!ok) bad.push('durum dosyası README "Files and backup"ta yok: ' + n);
});
['csf.deny', 'csf.allow', 'csf.conf', 'csfpost.sh'].forEach((f) => { if (!files.includes(f + '.autogroup.bak')) bad.push('Files and backup: ' + f + '.autogroup.bak yok'); });
if (!/autogroup\.bak/.test(un)) bad.push('Uninstall .autogroup.bak kopyalarını saymıyor');
const opt = /SVCX_FILE="\$\{SVCX_FILE:-([^/}]*\/[^}]+)\}"/.exec(src);
if (opt) { const d = path.posix.dirname(opt[1]); if (!un.includes(d)) bad.push('Uninstall ' + d + ' dizinini saymıyor'); }
// birleşik dosyanın IPv6 ikizi (H10, 1.19.24): motorun yazdığı dosya adı README'nin dışarıya yazılanlar listesinde
const opt6 = /SVCX6_FILE="\$\{SVCX6_FILE:-[^}]*\/([A-Za-z0-9._-]+)\}"/.exec(src);
if (opt6 && !files.includes(opt6[1])) bad.push('Files and backup birleşik dosyanın IPv6 ikizini (' + opt6[1] + ') saymıyor');
if (bad.length) { bad.forEach((x) => console.log('  ✗ ' + x)); process.exit(1); }
console.log('  ✓ durum dosyaları belgede (' + names.size + ' ad)');
