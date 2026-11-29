// AYNI ARALIKTA İKİ BAN bekçisi (1.15.174): aynı /24'te eklentinin geçici banı (csf.tempban) ve başkasının kalıcı satırı (csf.deny; ör.
// lfd NETBLOCK) birlikteyken (WSL CSF 16.33'te ölçüldü, 2026-11-29)
//  · "Şu an" (stMain) kalıcı satırı seçer — önce "geçici · 52 dk kaldı" diyordu, süre bitince aralık kalıcı satırla kapalı kalıyordu;
//  · aralık kartı (rgOther) eklentinin satırının yanında öteki banı da yazar — önce yalnız "elle · 53 dk kaldı" diyordu.
// ag.js gerçek koduyla yüklenir (durum-adi.js düzeni). Kullanım: node iki-ban.js [ag.js]
const fs = require('fs'), path = require('path');
let src = fs.readFileSync(process.argv[2] || path.join(__dirname, '../../whm/assets/ag.js'), 'utf8');
const tail = src.lastIndexOf('})();');
src = src.slice(0, tail) + `globalThis.__AG = { stMain: stMain, rgOther: typeof rgOther === 'function' ? rgOther : null };\n` + src.slice(tail);
const el = () => new Proxy(function () {}, { get: (t, k) => k === 'length' ? 0 : k === Symbol.toPrimitive ? () => '' : el(), apply: () => el(), set: () => true });
globalThis.window = { AG_BOOT: {}, addEventListener() {}, location: { search: '' }, matchMedia: () => ({ matches: false, addEventListener() {} }) };
globalThis.document = { getElementById: () => el(), querySelector: () => el(), querySelectorAll: () => [], addEventListener() {}, createElement: el, body: el(), documentElement: el(), hidden: true };
globalThis.location = window.location; globalThis.addEventListener = () => {};
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.navigator = { language: 'tr' };
globalThis.fetch = () => new Promise(() => {});
globalThis.setInterval = () => 0; globalThis.setTimeout = () => 0; globalThis.clearTimeout = () => {};
try { new Function(src)(); } catch (e) { console.log('DÜŞTÜ: ag.js yüklenemedi: ' + e.message); process.exit(1); }
const AG = globalThis.__AG;
const C = '198.51.100.0/24', end = Math.round(Date.now() / 1000) + 3000;
const tmp = { t: 'temp', a: C, m: 'all', end }, perm = { t: 'cidr', a: C, m: 'all', end: 0 };
let F = 0;
function ok(ad, kosul) { if (kosul) console.log('  ✓ ' + ad); else { F++; console.log('  ✗ ' + ad); } }
for (const ks of [[tmp, perm], [perm, tmp]]) {
  const b = AG.stMain({ e: 'ban', k: ks });
  ok(`Şu an: geçici + kalıcı (${ks[0].t} önce) → kalıcı satır`, b && b.t === 'cidr');
}
ok('Şu an: tek IP kalıcı banı aralık banından önce (değişmedi)', (AG.stMain({ e: 'ban', k: [perm, { t: 'ip', a: '198.51.100.7', m: 'all' }] }) || {}).t === 'ip');
if (!AG.rgOther) { F++; console.log('  ✗ aralık kartı: rgOther yok (öteki ban seçimi kartın içinde)'); }
else {
  const st = { e: 'ban', k: [tmp, perm] };
  const gm = { cidr: C, kind: 'manual', ttl: 3000 }, gp = { cidr: C, kind: 'auto', ttl: 0 }, gt = { cidr: C, kind: 'temp', ttl: 3000 };
  ok('aralık kartı: eklentinin geçici elle banı + kalıcı satır → kalıcı satır da yazılır', AG.rgOther(C, gm, st).map(k => k.t).join() === 'cidr');
  ok('aralık kartı: eklentinin geçici blok banı + kalıcı satır → kalıcı satır da yazılır', AG.rgOther(C, gt, st).map(k => k.t).join() === 'cidr');
  ok('aralık kartı: eklentinin kalıcı banı + geçici ban → geçici ban da yazılır', AG.rgOther(C, gp, st).map(k => k.t).join() === 'temp');
  ok('aralık kartı: eklentinin satırı yok → ilk tam ban (tek satır)', AG.rgOther(C, null, st).length === 1);
  ok('aralık kartı: yalnız eklentinin geçici banı → başka satır yazılmaz', AG.rgOther(C, gm, { e: 'ban', k: [tmp] }).length === 0);
}
console.log(F ? `DÜŞTÜ: aynı aralıkta iki ban ${F} kuralda yanlış gösteriliyor` : 'GEÇTİ: aynı aralıkta iki ban — Şu an kalıcıyı seçer, kart iki banı da yazar');
process.exit(F ? 1 : 0);
