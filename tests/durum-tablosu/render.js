// Durum × ekran tablosu: ag.js'yi gerçek koduyla yükler (DOM taklidiyle), her senaryonun motor çıktısını
// verir, her ekranın o öğe için sunduğu eylemleri toplar ve kurallara göre denetler.
// calistir.sh çağırır: node render.js <ag.js> <motor çıktıları dizini> [-q]
const fs = require('fs'), path = require('path');
const [, , AGJS, OUT, OPT] = process.argv, QUIET = OPT === '-q';
let src = fs.readFileSync(AGJS, 'utf8');

// test kancaları yalnız bu kopyada: menü öğelerini topla, iç işlevleri dışarı ver
src = src.replace(/function menu\(key, items\) \{/, m => m + ' if (globalThis.__MENU) globalThis.__MENU(key, items);');
const tail = src.lastIndexOf('})();');
src = src.slice(0, tail) + `globalThis.__AG = { set: function (s, l, nw) { S = s; LANG = l || 'tr'; NOWST = nw || {}; NOWST_T = Date.now(); }, review: review, groupRows: groupRows,
  pending: pending, itemState: itemState, itemMenu: itemMenu, drActs: drActs, coverBits: coverBits, UI: UI, lvBanOf: typeof lvBanOf === 'function' ? lvBanOf : null,
  ltSort: ltSort, G_SORT: G_SORT, evDetail: evDetail, ownerOf: ownerOf, ownerHtml: ownerHtml,
  v6Cnt: typeof v6Cnt === 'function' ? v6Cnt : null, lv6Geo: typeof lv6Geo === 'function' ? lv6Geo : null };\n` + src.slice(tail);

const el = () => new Proxy(function () {}, { get: (t, k) => k === 'length' ? 0 : k === Symbol.toPrimitive ? () => '' : el(), apply: () => el(), set: () => true });
globalThis.window = { AG_BOOT: {}, addEventListener() {}, location: { search: '' }, matchMedia: () => ({ matches: false, addEventListener() {} }) };
globalThis.document = { getElementById: () => el(), querySelector: () => el(), querySelectorAll: () => [], addEventListener() {}, createElement: el, body: el(), documentElement: el(), hidden: true };
globalThis.location = window.location; globalThis.addEventListener = () => {};
globalThis.localStorage ={ getItem: () => null, setItem() {}, removeItem() {} };
globalThis.navigator = { language: 'tr' };
globalThis.fetch = () => new Promise(() => {});
globalThis.setInterval = () => 0; globalThis.setTimeout = () => 0;
try { new Function(src)(); } catch (e) { console.error('yükleme hatası:', e.message); process.exit(1); }
const AG = globalThis.__AG;
// Geçmiş öğelerinin tek durum kaydı (panel states ucuyla alır; 1.15.142): dump() motorun --obj-state --json çıktısını yazar
function nowOf(s) { try { return JSON.parse(fs.readFileSync(path.join(OUT, s + '.now.json'), 'utf8')).st || {}; } catch (e) { return {}; } }
if (!AG) { console.error('ag.js dışa veremedi'); process.exit(1); }

const IP = '151.80.7.9', BLK = '151.80.7.0/24', NET = '151.80.0.0/16', IN = c => String(c).startsWith('151.80');
const BAN = /^(ban16|ban24|banforce|promote)$/;
const scen = fs.readdirSync(OUT).filter(f => f.endsWith('.status.json')).map(f => f.replace('.status.json', ''));
const order = ['none', 'single', 'temp', 'watched', 'b24auto', 'b24full', 'b24part', 'b16full', 'b16part', 'b16p_b24f', 'b16f_other', 'cc', 'wl', 'alwip', 'review16', 'partopen'];
scen.sort((a, b) => order.indexOf(a) - order.indexOf(b));

const strip = h => h.replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').trim();
function htmlActs(html) {   // düğme ve menü öğeleri: [act, hedef, etiket]
  const r = [], re = /<button[^>]*data-(?:act|dr)="([^"]+)"([^>]*)>([\s\S]*?)<\/button>/g; let m;
  while ((m = re.exec(html))) { const t = (/data-t="([^"]*)"/.exec(m[2]) || [])[1] || ''; r.push([m[1], t, strip(m[3])]); }
  return r;
}
let fails = 0; const lines = [];
function fail(s, msg) { fails++; lines.push('  ✗ ' + s + ': ' + msg); }

for (const s of scen) {
  const st = JSON.parse(fs.readFileSync(path.join(OUT, s + '.status.json'), 'utf8'));
  const lk = JSON.parse(fs.readFileSync(path.join(OUT, s + '.lookup.json'), 'utf8'));
  AG.set(st, 'tr', nowOf(s));
  const menus = {}; globalThis.__MENU = (k, items) => { menus[k] = items; };
  const scr = {};
  // IP kartı
  const mb = AG.coverBits(lk);
  // kartın verisiyle (kendi banı varsa "Banı kaldır"); tek IP düğmelerinin hedefi IP'nin kendisi
  scr['IP kartı ' + IP] = htmlActs(AG.drActs(IP, mb, lk.pfx, '', lk)).map(a => [a[0], a[0] === 'ban16' ? NET : /^(un)?ban1$/.test(a[0]) ? IP : BLK, a[2]]);
  // Dikkat edilecekler
  const rv = AG.review();
  rv.split('<div class="ag-item"').slice(1).forEach(row => {
    const c = (/data-row="([^"]+)"/.exec(row) || [])[1];
    if (IN(c)) scr['Dikkat ' + c] = htmlActs(row).filter(a => a[0] !== 'toggle');
  });
  // Aktif blok banları, İzlenenler (menüler kancadan)
  AG.groupRows(); AG.pending();
  Object.keys(menus).forEach(k => {
    const c = k.slice(3);
    if (!IN(c)) return;
    const name = (k.startsWith('gm:') ? 'Blok banları ' : k.startsWith('pm:') ? 'İzlenenler ' : 'Dikkat menü ') + c;
    scr[name] = menus[k].filter(i => !/toggle|ipcard/.test(i.act)).map(i => [i.act, (/data-[tc]="([^"]*)"/.exec(i.attrs || '') || [])[1] || '', i.label]);
  });
  // Geçmiş menüsü (öğenin şu anki durumuna göre)
  for (const c of [IP, BLK, NET]) {
    const ist = AG.itemState(c);
    scr['Geçmiş ' + c] = AG.itemMenu(c, { type: c === NET ? 'warn16' : c === BLK ? 'add24' : 'manual_ban', ips: [] }, ist)
      .filter(i => !/goto|ipcard/.test(i.act)).map(i => [i.act, (/data-[tc]="([^"]*)"/.exec(i.attrs || '') || [])[1] || '', i.label]);
  }

  lines.push('\n## ' + s + '   (IP kartı kapsama: ' + (mb === 99 ? 'yok' : mb === 0 ? 'ülke/ASN' : '/' + mb) +
    (lk.covers || []).filter(c => c.kind === 'port').map(c => ', kısmi ' + c.cidr).join('') + (lk.temp ? ', geçici' : '') + (lk.deny ? ', tekil' : '') + ')');
  Object.keys(scr).forEach(k => lines.push('  ' + k.padEnd(34) + (scr[k].map(a => a[2] + ' [' + a[0] + ']').join(' · ') || '—')));

  // ── kurallar ──
  const all = Object.entries(scr);
  const bans = all.flatMap(([k, a]) => a.filter(x => BAN.test(x[0])).map(x => [k, x]));
  // K1: IP'yi tamamen kapsayan /16 ya da daha geniş ban varken hiçbir ekran bu ağ içinde ban önermez
  if (mb <= 16) bans.forEach(([k, x]) => fail(s, `${k}: "${x[2]}" — ağ zaten tamamen kapalı (/${mb})`));
  // K2: blok tamamen banlıyken (kendi banı ya da geniş tam ban) blok için ban önerilmez
  // (blok yalnız KENDİ geçici banıyla kapalıysa "Kalıcı yap" aynı banın türünü değiştirir, yeni ban değil: önerilir; 1.15.136'dan beri
  // tek durum kaydı geçici aralık banını da kapsayan ban sayıyor)
  const ownT = mb === 24 && ((lk.st || {}).k || []).some(k => k.t === 'temp' && k.m === 'all' && k.a === BLK);
  if (mb <= 24) bans.filter(([k, x]) => x[0] === 'ban24' || (x[0] === 'promote' && !ownT)).forEach(([k, x]) => fail(s, `${k}: "${x[2]}" — blok zaten tamamen kapalı`));
  // K3: aynı aralığın kısmi banı varken düğme "Banı değiştir" demeli
  (lk.covers || []).filter(c => c.kind === 'port' && c.own).forEach(c => {
    const want = c.cidr.endsWith('/16') ? 'ban16' : 'ban24';
    bans.filter(([k, x]) => x[0] === want).forEach(([k, x]) => { if (!/değiştir/i.test(x[2])) fail(s, `${k}: "${x[2]}" — ${c.cidr} kısmi banlı, etiket değiştirmeyi söylemeli`); });
  });
  // K5: kısmi banı yetmeyen aralık (part_open) satırının eylemi her ekranda "Banı değiştir": Geçmiş menüsü de Kontrol edilecekler
  // satırı gibi (1.15.71'e kadar Geçmiş "Yine de banla" sunuyordu)
  if ((st.review || []).some(r => r.cidr === BLK && r.type === 'part_open')) {
    const g = scr['Geçmiş ' + BLK] || [];
    if (g.some(x => x[0] === 'banforce') || !g.some(x => x[0] === 'chg')) fail(s, `Geçmiş ${BLK}: açık servis satırında "Banı değiştir" yok ya da "Yine de banla" var (${g.map(x => x[2]).join(' · ')})`);
  }
  // K4: IP kartı ile Geçmiş'teki aynı IP aynı ban eylemlerini sunar (Geçmiş bir şey sunuyorsa). "IP'yi banla" da (ban1; 1.15.142:
  // Geçmiş izinli IP'ye sunuyordu, kart sunmuyordu — kayıt artık sayfada, menü kartın kararını verir)
  const BAN4 = /^(ban16|ban24|banforce|promote|ban1)$/;
  // K10: IP'nin kendi geçici banı (lfd'nin ya da elle; daha geniş tam ban yokken) kartta "Kalıcıya al" ve "Süreyi değiştir" ile sunulur —
  // menünün geçici tek IP banı için sunduğu öğeler (objItems). lfd'nin tek IP banını sayfa verisi taşımadığı için Geçmiş menüsü onu bilemez
  // ("Banı kaldır" gibi yalnız kartta); K4'e girmez. 1.16.60'a kadar kart yalnız "Banı kaldır" sunuyordu
  const ownTemp = ((lk.st || {}).k || []).some(k => k.t === 'temp' && (k.a === IP || k.a === IP + '/32'));
  if (ownTemp && !(mb < 32)) {
    const ca = scr['IP kartı ' + IP].map(x => x[0]);
    if (!ca.includes('promote1') || !ca.includes('chttl')) fail(s, `IP kartı ${IP}: kendi geçici banı var, "Kalıcıya al" / "Süreyi değiştir" yok (${ca.join(',')})`);
  }
  const ka = scr['IP kartı ' + IP].filter(x => BAN4.test(x[0])).map(x => x[0]).sort().join(','),
        ha = scr['Geçmiş ' + IP].filter(x => BAN4.test(x[0])).map(x => x[0]).sort().join(',');
  if (ka !== ha) fail(s, `IP kartı [${ka || '—'}] ile Geçmiş [${ha || '—'}] farklı ban eylemleri sunuyor (${IP})`);
  // K7: bir liste satırının ⋯ menüsü ile Geçmiş'in aynı öğe için menüsü aynı eylemleri sunar (tek kaynak: acts*). Öğe birden çok
  // listedeyse Geçmiş en önce gelenin eylemlerini sunar (Kontrol edilecekler → aralık banı → izlenen); yalnız o liste karşılaştırılır.
  // Önce Geçmiş şüpheli aralık satırına "Yine de banla" (ilk /24), duyurulan aralık önerisi yoktu; "Kalıcı yap" ayrı koşuldaydı
  const act2 = a => a.map(i => i.act + '|' + ((/data-[tc]="([^"]*)"/.exec(i.attrs || '') || [])[1] || '')).filter(x => !/^(toggle|ipcard|goto)\|/.test(x)).sort().join(', ');
  Object.keys(menus).forEach(k => {
    const kind = k.slice(0, 3), c = kind === 'pm:' && !k.includes('/') ? k.slice(3) + '.0/24' : k.slice(3);   // izleme anahtarı: blok öneki ya da aralığın CIDR adresi (1.16.5)
    if (!/^(rm|gm|pm):$/.test(kind) || !IN(c)) return;
    const ist = AG.itemState(c);
    if (!ist || (kind !== 'rm:' && ist.r) || (kind === 'pm:' && ist.g)) return;
    const h = act2(AG.itemMenu(c, { type: 'x', ips: [] }, ist)), l = act2(menus[k]);
    if (h !== l) fail(s, `${c}: liste menüsü [${l || '—'}] ile Geçmiş menüsü [${h || '—'}] farklı`);
  });
  // K9: IP kartı "IP'yi banla" sunuyorsa Geçmiş menüsü de sunar (1.15.97'ye kadar tek IP banı yalnız karttaydı; menüde karar
  // tıklanınca kartın sorgusuyla verilir — ipCanBan). Tersi aranmaz: menü izin / ban durumunu sorgudan önce bilemez
  if (scr['IP kartı ' + IP].some(x => x[0] === 'ban1') && !scr['Geçmiş ' + IP].some(x => x[0] === 'ban1'))
    fail(s, `IP kartı "IP'yi banla" sunuyor, Geçmiş menüsü sunmuyor (${IP})`);
  // K6: sunulan ban, motorun banla penceresinde "zaten banlı" diye reddediliyorsa düğme çıkmaza götürür
  const inn = {};
  for (const [k, f] of [['ban24', 'in24'], ['ban16', 'in16']]) {
    try { inn[k] = JSON.parse(fs.readFileSync(path.join(OUT, s + '.' + f + '.json'), 'utf8')); } catch (e) { inn[k] = null; }
  }
  bans.forEach(([k, x]) => {
    const d = inn[x[0]];
    if (d && d.ok && d.cover && !d.own_full) fail(s, `${k}: "${x[2]}" — pencere reddeder (zaten banlı: ${d.cover})`);
  });
  lines.push('  ' + 'Banla penceresi'.padEnd(34) + ['ban24', 'ban16'].map(k => k + ': ' + (!inn[k] ? '?' : inn[k].cover ? 'zaten banlı ' + inn[k].cover + (inn[k].own_full ? ' (kendi, değiştirilebilir)' : '') : 'açılır')).join(' · '));
  // K5: aynı hedef için ekranlar arasında farklı etiket olmamalı
  const lab = {};
  bans.forEach(([k, x]) => { const key = x[0] + '|' + x[1]; (lab[key] = lab[key] || new Set()).add(x[2]); });
  Object.entries(lab).forEach(([key, set]) => { if (set.size > 1 && !key.startsWith('banforce')) fail(s, `${key}: farklı etiketler ${[...set].join(' / ')}`); });
}
// K8: üst seviye banları (blok, duyurulan aralık, ağ) IP kartında ve liste menülerinde aynı karardan (lvOffer). Satırın menüsü, IP
// kartının sunduğu seviyelerden satırın kendisinden geniş olanları sunar. Duyurulan aralık /20 olarak hem IP sorgusuna hem motorun sahip
// haritasına eklenir (taklit DNS /16 veriyor; /20 olmadan kural aralığı görmezdi). Önce menüde duyurulan aralık hiç yoktu (1.15.89'a kadar)
const PFX = '151.80.0.0/20';
for (const s of scen) {
  const st = JSON.parse(fs.readFileSync(path.join(OUT, s + '.status.json'), 'utf8'));
  const lk = JSON.parse(fs.readFileSync(path.join(OUT, s + '.lookup.json'), 'utf8'));
  lk.pfx = PFX; st.owners = st.owners && !Array.isArray(st.owners) ? st.owners : {};
  Object.keys(st.owners).forEach(k => { if (IN(k) && Array.isArray(st.owners[k])) st.owners[k][3] = PFX; });
  if (!st.owners['151.80.7']) st.owners['151.80.7'] = ['16276', 'FR', 'OVH, FR', PFX];
  AG.set(st, 'tr', nowOf(s));
  const menus = {}; globalThis.__MENU = (k, items) => { menus[k] = items; };
  AG.review(); AG.groupRows(); AG.pending();
  const card = htmlActs(AG.drActs(IP, AG.coverBits(lk), lk.pfx, '', lk)).filter(a => /^ban(24|16|pfx)$/.test(a[0]))
    .map(a => ({ k: a[0], b: a[0] === 'ban24' ? 24 : a[0] === 'ban16' ? 16 : 20 }));
  Object.keys(menus).forEach(k => {
    const kind = k.slice(0, 3), c = kind === 'pm:' && !k.includes('/') ? k.slice(3) + '.0/24' : k.slice(3);   // izleme anahtarı: blok öneki ya da aralığın CIDR adresi (1.16.5)
    if (!/^(gm|pm):$/.test(kind) || !IN(c) || !(c === IP + '/32' || c === IP || c === BLK)) return;
    const cb = c === BLK ? 24 : 32;
    const want = card.filter(x => x.b < cb).map(x => x.k).sort().join(','), got = menus[k].map(i => i.act).filter(a => /^ban(24|16|pfx)$/.test(a)).sort().join(',');
    if (want !== got) fail(s, `K8 ${c}: liste menüsü [${got || '—'}] ≠ IP kartının üst seviyeleri [${want || '—'}] (duyurulan aralık ${PFX})`);
  });
}
// K9: IP kartının seviye satırları (blok, duyurulan aralık, ağ) motorun seviye kaydıyla (lookup "lvs", obj_state) aynı kararı verir:
// kayıt kapalı diyorsa satır "banlı değil" demez, kısmi diyorsa kısmi der. Önce satır kararı eklentinin gruplarından ve kapsama kaydından
// çıkarıyordu: ülke banı (cc kökü) bloğu kapatırken "/24: banlı değil" (1.15.144'e kadar)
for (const s of scen) {
  const st = JSON.parse(fs.readFileSync(path.join(OUT, s + '.status.json'), 'utf8'));
  const lk = JSON.parse(fs.readFileSync(path.join(OUT, s + '.lookup.json'), 'utf8'));
  AG.set(st, 'tr', nowOf(s));
  if (!lk.lvs) { fail(s, 'K9: IP sorgusu seviye kayıtlarını (lvs) vermiyor'); continue; }
  if (!AG.lvBanOf) { fail(s, 'K9: IP kartının seviye satırı tek durum kaydından okunmuyor (lvBanOf yok)'); continue; }
  Object.entries(lk.lvs).forEach(([c, rec]) => {
    const r = AG.lvBanOf(lk, IP, c, Number(c.split('/')[1]));
    const want = rec.e === 'ban' ? 'kapalı' : rec.e === 'part' ? 'kısmi' : rec.e === 'none' ? 'açık' : null;
    const got = !r ? 'açık' : r.k === 'part' ? 'kısmi' : 'kapalı';
    if (want && want !== got) fail(s, `K9 ${c}: kayıt "${rec.e}" ama IP kartının seviye satırı "${r ? r.s : 'banlı değil'}"`);
  });
}
// K11: Sahip sütununa göre sıralama ekranda görünen ada göre, Türkçe harf sırasıyla; sahibi bilinmeyen sonda (1.16.60; önce "AS13335 …"
// etiketiyle AS numarasının metin sırasına diziliyordu). AS numarası sırası ile ad sırası bilerek ters
{
  AG.set({ owners: { '198.51.100': ['100', 'US', 'ZETA-AS - Zeta Net, US', ''], '198.51.101': ['200', 'TR', 'CAN-AS - Çamlıca Telekom, TR', ''],
    '198.51.102': ['300', 'DE', 'ALFA-AS - Alfa GmbH, DE', ''] }, groups: [] }, 'tr', {});
  AG.UI.L = AG.UI.L || {}; AG.UI.L.g = { q: '', s: 'owner', d: 1, p: 0 };
  const L = ['198.51.100.0/24', '198.51.103.0/24', '198.51.101.0/24', '198.51.102.0/24'].map(c => ({ cidr: c }));
  const got = AG.ltSort('g', L, AG.G_SORT).map(g => g.cidr.split('.')[2]).join(',');
  if (got !== '102,101,100,103') { fails++; lines.push(`  ✗ K11: Sahip sıralaması ada göre değil (beklenen Alfa, Çamlıca, Zeta, bilinmeyen = 102,101,100,103; çıkan ${got})`); }
}
// K12: Birim olayının "N kalıcı · M geçici" dağılımı yalnız iki türü birlikte sayan yolda (ALL) ve yolu kayıtsız eski kayıtta; tek türlü
// yolda (kalıcı / aynı anda / dağınık) yazılmaz — mail ve Slack de yalnız ALL'da yazar (1.16.61; canlıda "0 kalıcı · 5 geçici · sayan yol:
// Dağınık geçici banlar"). Boş öğe ayırıcı bırakmaz.
{
  AG.set({ owners: {}, groups: [] }, 'tr', {});
  const base = { t: 1, type: 'warn16', cidr: '198.51.0.0/16', lv: 'n16', n: 5, u: 4, perm: 0, temp: 5 };
  const strip = h => String(h).replace(/<[^>]*>/g, '');
  [['slow', false], ['same', false], ['perm', false], ['all', true], [null, true]].forEach(([p, want]) => {
    const e = Object.assign({}, base); if (p) e.path = p;
    const h = strip(AG.evDetail(e, '', ''));
    const has = /kalıcı · \d+ geçici/.test(h);
    if (has !== want) { fails++; lines.push(`  ✗ K12: yol ${p || 'kayıtsız'}: dağılım ${want ? 'yazılmalı' : 'yazılmamalı'} (${h.slice(0, 140)})`); }
    if (/· +·/.test(h)) { fails++; lines.push(`  ✗ K12: yol ${p || 'kayıtsız'}: boş öğe ayırıcı bıraktı (${h.slice(0, 140)})`); }
  });
}
// K13: /24'ten GENİŞ ARALIĞIN SAHİBİ satırın saydığı IP'lerden gelir; saldıran her sağlayıcı IP sayısıyla listelenir (1.16.62; canlıda
// 129.121.0.0/16: on IP'nin onu da Oracle ağından, satır ağın İLK bloğunun sahibini — Unified Layer — yazıyordu). IP yoksa: bloklar tek
// sağlayıcıya aitse o, birden çoğuna aitse "N ayrı sağlayıcı"; ilk blok sahip sanılmaz. /24 ve dar aralık eskisi gibi
{
  const OW = { '129.121.0': ['46606', 'US', 'UNIFIEDLAYER-AS-1 - Unified Layer, US', '129.121.0.0/20'], '129.121.74': ['31898', 'US', 'ORACLE-BMC-31898 - Oracle Corporation, US', '129.121.72.0/22'],
    '129.121.52': ['31898', 'US', 'ORACLE-BMC-31898 - Oracle Corporation, US', '129.121.48.0/21'], '198.18.5': ['64500', 'DE', 'TEK-AS - Tek GmbH, DE', ''], '198.18.9': ['64500', 'DE', 'TEK-AS - Tek GmbH, DE', ''] };
  AG.set({ owners: OW, groups: [] }, 'tr', {});
  const bad = (m) => { fails++; lines.push('  ✗ K13: ' + m); };
  const strip = h => String(h).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  let o = AG.ownerOf('129.121.0.0/16', [{ ip: '129.121.74.149' }, { ip: '129.121.52.181' }, { ip: '129.121.52.239' }]);
  if (o.asn !== '31898' || o.all) bad(`IP'lerin hepsi tek sağlayıcıdan: sahip o olmalı, ilk blok değil (asn ${o.asn}, all ${JSON.stringify(o.all || null)})`);
  o = AG.ownerOf('129.121.0.0/16', [{ ip: '129.121.74.149' }, { ip: '129.121.0.9' }, { ip: '129.121.52.181' }]);
  const h = strip(AG.ownerHtml(o));
  if (!(o.all && o.all.length === 2 && o.all[0].o.asn === '31898' && o.all[0].n === 2 && o.all[1].o.asn === '46606' && o.all[1].n === 1)) bad(`iki sağlayıcıdan IP: ikisi de IP sayısıyla listelenmeli (${JSON.stringify((o.all || []).map(x => [x.o.asn, x.n]))})`);
  if (!(/AS31898/.test(h) && /AS46606/.test(h) && /2 IP/.test(h) && /1 IP/.test(h))) bad(`iki sağlayıcı çiziminde ikisi de adı ve IP sayısıyla görünmeli (${h.slice(0, 160)})`);
  o = AG.ownerOf('129.121.0.0/16');
  if (o.asn || o.mix !== 2 || !/en az 2 sağlayıcı/.test(strip(AG.ownerHtml(o)))) bad(`IP siz karışık aralık: "en az 2 sağlayıcı" (asn ${o.asn}, mix ${o.mix}, ${strip(AG.ownerHtml(o)).slice(0, 80)})`);
  o = AG.ownerOf('198.18.0.0/16');
  if (o.asn !== '64500' || o.mix) bad(`IP'siz, blokları tek sağlayıcıya ait aralık: sahip o (asn ${o.asn}, mix ${o.mix})`);
  o = AG.ownerOf('129.121.0.0/24', [{ ip: '129.121.74.149' }]);
  if (o.asn !== '46606') bad(`/24 kendi bloğunun sahibiyle (asn ${o.asn})`);
}
// K14: KİRALIK LİSTE / SAĞLAYICI KURALININ IPv6 İKİZİ (1.19.14, V8a): (a) listenin ve sağlayıcının IPv6 aralık sayısı (motorun c6 / n6) var olan
// sayının yanında yalnız sayı > 0 ve IPv6 kapısı açıkken (prov.cloud.g6) yazılır — kapı kapalıyken sayı kuralın kapsamı değildir; (b) IPv6
// kartlarının kiralık liste / sağlayıcı satırları motorun covers'ından, IPv4 kartının satır sözüyle (aralık kartında "bu aralık listede")
{
  const bad = (m) => { fails++; lines.push('  ✗ K14: ' + m); };
  const strip = h => String(h).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  if (!AG.v6Cnt || !AG.lv6Geo) bad('IPv6 sayı / satır çizicisi yok (v6Cnt, lv6Geo)');
  else {
    AG.set({ prov: { cloud: { g6: 1, src: [] }, asn: { sets: [] } }, owners: {} }, 'tr', {});
    if (!/IPv6: 5 aralık/.test(strip(AG.v6Cnt(5)))) bad(`kapı açık, sayı 5: "IPv6: 5 aralık" yazılmalı (${strip(AG.v6Cnt(5))})`);
    if (AG.v6Cnt(0) !== '') bad('sayı 0: yazılmamalı');
    AG.set({ prov: { cloud: { g6: 0, src: [] }, asn: { sets: [] } }, owners: {} }, 'tr', {});
    if (AG.v6Cnt(5) !== '') bad('kapı kapalı: sayı yazılmamalı');
    // servis → port haritası durum çıktısından (motorun svcp / svclu; panelde sabit port yok)
    AG.set({ prov: { cloud: { g6: 1, src: [] }, asn: { sets: [] } }, owners: {}, svcp: { web: '80,443', ssh: '22' }, svclu: { web: '443' }, svcpu: { web: '443' } }, 'tr', {});
    const cv = [{ kind: 'cloud', what: 'oracle', mode: 'all', tcp: '', udp: '' }, { kind: 'cloud', what: 'vultr', mode: 'svc', tcp: '80,443', udp: '443' }, { kind: 'ccport', what: 'AS64777', tcp: '22', udp: '', exc: 1 }];
    const a = AG.lv6Geo({ covers: cv }), r = AG.lv6Geo({ covers: cv }, true);
    const tx = a.map(x => x[0] + ' | ' + strip(x[1]) + ' | ' + x[2].s).join(' || ');
    if (a.length !== 3 || a[0][0] !== 'Kiralık liste' || !/Oracle Cloud/.test(strip(a[0][1])) || !/bu IP listede · her şey kapalı/.test(a[0][2].s) || !/kapalı: Web/.test(a[1][2].s) ||
        a[2][0] !== 'Sağlayıcı' || !/AS64777/.test(strip(a[2][1])) || !/sağlayıcı banı · her şey kapalı, açık: SSH/.test(a[2][2].s) || a[2][2].k !== 'part') bad(`adres kartı satırları (${tx})`);
    if (!/bu aralık listede/.test(r[0][2].s)) bad(`aralık kartı satırı "bu aralık listede" demeli (${r[0][2].s})`);
    if (AG.lv6Geo({ covers: [] }).length) bad('covers boşken (kural yok) satır yok');
  }
}
console.log((QUIET ? lines.filter(l => l.startsWith('  ✗')) : lines).join('\n'));
console.log('\n' + (fails ? fails + ' kural ihlali' : 'Bütün kurallar geçti'));
process.exit(fails ? 1 : 0);
