// KARDEŞ TUTARLILIK bekçisi (1.16.17): aynı türden iki öğe aynı davranışı alır. ag.js gerçek koduyla yüklenir.
//   - "Banı değiştir" elle tam / kısmi aralık banının her genişliğinde (/8–/24; önce yalnız /16–/24: /12 banında menüde yalnız "Banı kaldır")
//   - susturulan öğenin eylemleri (Süreyi değiştir / Susturmayı bitir) tek kaynaktan: Susturulanlar listesi, Geçmiş menüsü ve aralık kartı
//     aynı öğeler (önce yalnız Susturulanlar listesinde elle yazılıydı; Geçmiş'te ve aralık kartında hiç yoktu)
//   - Ayarlar'da çizilen her ayar bir bölümün anahtar listesinde (bölüm noktası değişince / hatalıyken yanar; önce tabloya eklenen
//     GEO_FAIL_DAYS, OWNER_FAIL_DAYS, IMUNIFY_FAIL_DAYS listede yoktu)
//   - listenin uyarı süresi ölçütü tek işlev (failOld): yeni hata uyarı sayılmaz (önce katman kartı kiralık listede her hatayı sayıyordu)
// Kullanım: node kardes.js [ag.js]
const fs = require('fs'), path = require('path');
let src = fs.readFileSync(process.argv[2] || path.join(__dirname, '../../whm/assets/ag.js'), 'utf8');
src = src.replace(/function menu\(key, items\) \{/, m => m + ' if (globalThis.__MENU) globalThis.__MENU(key, items);');
const tail = src.lastIndexOf('})();');
src = src.slice(0, tail) + `globalThis.__AG = { set: function (s, l) { S = s; LANG = l; }, cfg: function (c) { CFG = c; DRAFT = {}; },
  itemState: itemState, itemMenu: itemMenu, objItems: objItems, ignored: ignored, settingsSections: settingsSections,
  failOld: typeof failOld === 'function' ? failOld : null };\n` + src.slice(tail);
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
let F = 0, N = 0;
const chk = (ad, ok, det) => { N++; if (!ok) { F++; console.log(`  ✗ ${ad}${det ? ' → ' + det : ''}`); } };
const acts = a => (a || []).map(i => i.act + (/data-chg="1"/.test(i.attrs || '') ? '+chg' : '')).filter(x => !/^(toggle|ipcard|goto)$/.test(x)).sort().join(',');
const S0 = { config: {}, review: [], pending: [], usage: {}, owners: {},
  groups: [{ cidr: '198.16.0.0/12', kind: 'partial', svc: 'web' }, { cidr: '198.32.0.0/12', kind: 'manual' }, { cidr: '10.0.0.0/8', kind: 'manual' },
    { cidr: '198.48.0.0/12', kind: 'manual', ttl: 3600 }, { cidr: '192.0.2.0/24', kind: 'manual' }],
  ignored: [{ cidr: '203.0.113.0/24', until: '9999-12-31', by: 'root' }, { cidr: '198.51.100.7', until: '2026-12-31', by: 'root' }, { cidr: '192.0.2.0/24', until: '2026-12-31', by: 'root' }] };
for (const lang of ['tr', 'en']) {
  AG.set(JSON.parse(JSON.stringify(S0)), lang);
  const menuOf = c => acts(AG.itemMenu(c, { ips: [] }, AG.itemState(c)));
  // Banı değiştir: kalıcı elle tam ve kısmi banın her aralık genişliğinde; geçici elle bandaysa yok (kendi süresi biter)
  for (const c of ['198.16.0.0/12', '198.32.0.0/12', '10.0.0.0/8', '192.0.2.0/24']) chk(`${lang}: ${c} banının menüsünde "Banı değiştir"`, /(^|,)chg(,|$)/.test(menuOf(c)), menuOf(c));
  chk(`${lang}: geçici elle aralık banında "Banı değiştir" yok`, !/(^|,)chg(,|$)/.test(menuOf('198.48.0.0/12')), menuOf('198.48.0.0/12'));
  // susturulan öğe: Geçmiş menüsü (itemMenu) ve aralık kartı (objItems) Süreyi değiştir + Susturmayı bitir; Susturulanlar menüsü aynı
  const L = {}; globalThis.__MENU = (k, items) => { L[k] = items; }; try { AG.ignored(); } catch (e) { chk(`${lang}: Susturulanlar çizilir`, false, e.message); }
  globalThis.__MENU = null;
  for (const c of ['203.0.113.0/24', '198.51.100.7', '192.0.2.0/24']) {
    const h = menuOf(c), o = acts(AG.objItems(c)), l = acts(L['im:' + c]);
    chk(`${lang}: susturulan ${c}: menüde Süreyi değiştir ve Susturmayı bitir`, /ignore\+chg/.test(h) && /unignore/.test(h), h);
    chk(`${lang}: susturulan ${c}: "Sustur" yeniden sunulmaz`, !/(^|,)ignore(,|$)/.test(h), h);
    chk(`${lang}: susturulan ${c}: Susturulanlar menüsü = öğenin menüsü (aralık kartı / Geçmiş)`, l && l === o && o === h, `liste [${l}] kart [${o}] Geçmiş [${h}]`);
  }
  chk(`${lang}: banlı ve susturulan aralıkta Banı kaldır da kalır`, /unban/.test(menuOf('192.0.2.0/24')), menuOf('192.0.2.0/24'));
}
// Ayarlar bölümleri: çizilen her ayar (field / seg / tablo satırının hücreleri) bir bölümün anahtar listesinde
{
  AG.set(JSON.parse(JSON.stringify(S0)), 'tr'); AG.cfg({ values: {}, schema: {}, rule: { lv: ['B24', 'PFX', 'N16', 'WID'], pt: [], fd: [] } });   // seviyelerin hücre dışı ayarları (RULE_LK) rKeys'ten
  let sec = []; try { sec = AG.settingsSections(); } catch (e) { chk('settingsSections çalışır', false, e.message); }
  const all = new Set(); sec.forEach(x => (x.keys || []).forEach(k => all.add(k)));
  const drawn = new Set();
  for (const m of src.matchAll(/\b(?:field|seg)\('([A-Z][A-Z0-9_]+)'/g)) drawn.add(m[1]);
  for (const m of src.matchAll(/var STB_(?:RF|KEEP) = \{([\s\S]*?)\};/g)) for (const k of m[1].matchAll(/'([A-Z][A-Z0-9_]+)'/g)) drawn.add(k[1]);
  for (const m of src.matchAll(/cells: \[([^\]]*)\]/g)) for (const k of m[1].matchAll(/'([A-Z][A-Z0-9_]+)'/g)) drawn.add(k[1]);   // eski biçim: elle yazılı hücreler
  const miss = [...drawn].filter(k => !all.has(k));
  chk(`Ayarlar: çizilen her ayar bir bölümde (${drawn.size} ayar)`, drawn.size > 15 && !miss.length, 'bölümsüz: ' + miss.join(', '));
}
// uyarı süresi ölçütü tek işlev: yeni hata (1 gün) sayılmaz, eski (5 gün) sayılır, hatasız sayılmaz
{
  const f = AG.failOld, now = Math.floor(Date.now() / 1000);
  chk('failOld genel işlev (şerit ve katman kartı ortak)', !!f);
  if (f) { const p = f(3); chk('failOld: 5 günlük hata uyarı, 1 günlük ve hatasız değil', p({ e: 'http:404', f: now - 5 * 86400 }) && !p({ e: 'dns', f: now - 86400 }) && !p({ f: now - 9 * 86400 })); }
}
console.log(F ? `DÜŞTÜ: kardeş tutarlılığı — ${F}/${N} denetim` : `GEÇTİ: kardeş tutarlılığı (${N} denetim: Banı değiştir genişliği, susturma eylemleri, Ayarlar bölümleri, uyarı süresi ölçütü)`);
process.exit(F ? 1 : 0);
