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
  failOld: typeof failOld === 'function' ? failOld : null, drSub: typeof drSub === 'function' ? drSub : null, t: t,
  asnInfo: typeof asnInfo === 'function' ? asnInfo : null, asnB: typeof asnB === 'function' ? asnB : null, cfgListDiff: typeof cfgListDiff === 'function' ? cfgListDiff : null,
  osTable: typeof osTable === 'function' ? osTable : null, insideHtml: typeof insideHtml === 'function' ? insideHtml : null,
  asnItems: typeof asnItems === 'function' ? asnItems : null, asnEvs: typeof asnEvs === 'function' ? asnEvs : null, asnCardBody: asnCardBody,
  bannedAsn: bannedAsn, topAsn: topAsn, provLayers: provLayers, ui: function () { return UI; },
  srcCardHtml: typeof srcCardHtml === 'function' ? srcCardHtml : null, evName: typeof evName === 'function' ? evName : null, u6Items: typeof u6Items === 'function' ? u6Items : null, coverBits: typeof coverBits === 'function' ? coverBits : null,
  hrLine: typeof hrLine === 'function' ? hrLine : null, stText: typeof stText === 'function' ? stText : null, review: review, allows: typeof allows === 'function' ? allows : null, pendingRows: pendingRows, seen: function (v) { SEEN0 = v; },
  ubCdn: typeof ubCdn === 'function' ? ubCdn : null, evPill: typeof evPill === 'function' ? evPill : null, rvKind: typeof rvKind === 'function' ? rvKind : null };\n` + src.slice(tail);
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
const S0 = { config: {}, review: [{ type: 'skip_wl', cidr: '198.18.0.0/20', lv: 'pfx', path: 'all', n: 5, t: 1 }, { type: 'skip_wl', cidr: '198.19.0.0/16', n: 6, t: 1 }], pending: [], usage: {}, owners: {},
  groups: [{ cidr: '198.16.0.0/12', kind: 'partial', svc: 'web' }, { cidr: '198.32.0.0/12', kind: 'manual' }, { cidr: '10.0.0.0/8', kind: 'manual' },
    { cidr: '198.48.0.0/12', kind: 'manual', ttl: 3600 }, { cidr: '192.0.2.0/24', kind: 'manual' }, { cidr: '198.51.100.9', kind: 'manual', ttl: 600 }],
  ignored: [{ cidr: '203.0.113.0/24', until: '9999-12-31', by: 'root' }, { cidr: '198.51.100.7', until: '2026-12-31', by: 'root' }, { cidr: '192.0.2.0/24', until: '2026-12-31', by: 'root' }] };
for (const lang of ['tr', 'en']) {
  AG.set(JSON.parse(JSON.stringify(S0)), lang);
  // 1.16.20 sağlayıcı adı tek kaynaktan: sahip haritasında olmayan sağlayıcı, adı bir kez görüldüyse (rozet) her yerde adıyla; kayıt
  // penceresi adı ve kuralı söyler; ban penceresi "bütün ağı" deyip port listesiyle çelişmez (canlıda IP kartından Hetzner eklenirken görüldü)
  if (AG.asnInfo && AG.asnB && AG.cfgListDiff) {
    AG.cfg({ values: { ASN_MODE: 'web', ASN_LIST: '' }, defaults: {}, schema: {} }); AG.asnB('64496', 'Example Hosting GmbH');
    chk(`${lang}: sahip haritasında olmayan sağlayıcının adı rozetten öğrenilir`, AG.asnInfo('AS64496').name === 'Example Hosting GmbH', JSON.stringify(AG.asnInfo('AS64496')));
    const df = (AG.cfgListDiff('ASN_LIST', '', 'AS64496') || []).join(' ');
    chk(`${lang}: kayıt penceresi eklenen sağlayıcının adını ve kuralını söyler`, /Example Hosting GmbH/.test(df) && /Web|80, 443/.test(df), df);
    chk(`${lang}: sağlayıcı ban penceresi "bütün ağı" demez`, !/bütün ağı|whole network/i.test(AG.t('m_asn_b0', 'X')), AG.t('m_asn_b0', 'X'));
  } else chk(`${lang}: asnInfo / asnB / cfgListDiff dışa açık`, false);
  // ayar tablosunun özel hücresi (çözücü) de varsayılandan farklıyken "varsayılan …" der, öteki hücreler gibi (1.16.20 canlıda eksikti)
  if (AG.osTable) {
    const base = { defaults: { CYMRU_DNS: '', OWNER_SOURCES: 'cymru,ripestat' }, schema: {}, rf: { own: { src: [{ k: 'cymru', on: true }, { k: 'ripestat', on: true }] } } };
    AG.cfg(Object.assign({ values: { CYMRU_DNS: '1.1.1.1', OWNER_SOURCES: 'cymru,ripestat', LOOKUP: '1' } }, base));
    const d = AG.t('default_v', AG.t('os_dns_ph')).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]), h1 = AG.osTable({});
    AG.cfg(Object.assign({ values: { CYMRU_DNS: '', OWNER_SOURCES: 'cymru,ripestat', LOOKUP: '1' } }, base));
    const h0 = AG.osTable({});
    chk(`${lang}: çözücü varsayılandan farklıyken hücre "${d}" der, varsayılandayken demez`, h1.indexOf(d) >= 0 && h0.indexOf(d) < 0, h1.indexOf(d) + ' / ' + h0.indexOf(d));
  } else chk(`${lang}: osTable dışa açık`, false);
  const menuOf = c => acts(AG.itemMenu(c, { ips: [] }, AG.itemState(c)));
  // Banı değiştir: kalıcı elle tam ve kısmi banın her aralık genişliğinde; geçici elle bandaysa yok (kendi süresi biter)
  for (const c of ['198.16.0.0/12', '198.32.0.0/12', '10.0.0.0/8', '192.0.2.0/24']) chk(`${lang}: ${c} banının menüsünde "Banı değiştir"`, /(^|,)chg(,|$)/.test(menuOf(c)), menuOf(c));
  chk(`${lang}: geçici elle aralık banında "Banı değiştir" yok`, !/(^|,)chg(,|$)/.test(menuOf('198.48.0.0/12')), menuOf('198.48.0.0/12'));
  // 1.16.23: her geçici banda "Kalıcıya al" (önce yalnız otomatik geçici /24): elle geçici aralık her genişlikte ve geçici tek IP
  chk(`${lang}: elle geçici /12 banında "Kalıcıya al"`, /(^|,)promote(,|$)/.test(menuOf('198.48.0.0/12')), menuOf('198.48.0.0/12'));
  chk(`${lang}: geçici aralık ve tek IP banında "Süreyi değiştir"`, /(^|,)chttl(,|$)/.test(menuOf('198.48.0.0/12')) && /(^|,)chttl(,|$)/.test(menuOf('198.51.100.9')), menuOf('198.48.0.0/12') + ' / ' + menuOf('198.51.100.9'));
  chk(`${lang}: geçici tek IP banında "Kalıcıya al"`, /(^|,)promote1(,|$)/.test(menuOf('198.51.100.9')), menuOf('198.51.100.9'));
  // 1.16.55: eklenti dışı tam aralık satırı (csf.deny'ye elle ya da başka araçla yazılmış; lfd'nin geçici aralık banı) her genişlikte
  // "Banı kaldır" alır — önce eklentinin listesinde olmayan aralığın kartında hiç düğme yoktu (canlı 104.28.0.0/16)
  {
    const X = ['100.64.0.0/10', '100.80.0.0/12', '100.96.0.0/16', '100.97.16.0/20', '100.98.1.0/24', '100.99.0.0/16'], S1 = JSON.parse(JSON.stringify(S0));
    S1.sts = {}; X.forEach((c, i) => { S1.sts[c] = { e: 'ban', k: [{ t: i === 5 ? 'temp' : 'cidr', a: c, m: 'all', end: i === 5 ? 9e9 : 0 }] }; });
    AG.set(S1, lang);
    for (const c of X) chk(`${lang}: eklenti dışı ${c} satırının menüsünde "Banı kaldır"`, /(^|,)unban(,|$)/.test(menuOf(c)), menuOf(c));
    AG.set(JSON.parse(JSON.stringify(S0)), lang);
  }
  // susturulan öğe: Geçmiş menüsü (itemMenu) ve aralık kartı (objItems) Süreyi değiştir + Susturmayı bitir; Susturulanlar menüsü aynı
  const L = {}; globalThis.__MENU = (k, items) => { L[k] = items; }; try { AG.ignored(); } catch (e) { chk(`${lang}: Susturulanlar çizilir`, false, e.message); }
  globalThis.__MENU = null;
  for (const c of ['203.0.113.0/24', '198.51.100.7', '192.0.2.0/24']) {
    const h = menuOf(c), o = acts(AG.objItems(c)), l = acts(L['im:' + c]);
    chk(`${lang}: susturulan ${c}: menüde Süreyi değiştir ve Susturmayı bitir`, /ignore\+chg/.test(h) && /unignore/.test(h), h);
    chk(`${lang}: susturulan ${c}: "Sustur" yeniden sunulmaz`, !/(^|,)ignore(,|$)/.test(h), h);
    chk(`${lang}: susturulan ${c}: Susturulanlar menüsü = öğenin menüsü (aralık kartı / Geçmiş)`, l && l === o && o === h, `liste [${l}] kart [${o}] Geçmiş [${h}]`);
  }
  // 1.16.26: üst seviyede atlanan birim (skip_wl) — ban önerisi birimin kendisi; önce pfx() /20'yi /24'e indirip "Yine de banla" bloğu sunuyordu
  for (const [c, a] of [['198.18.0.0/20', 'banpfx'], ['198.19.0.0/16', 'ban16']]) {
    const it = AG.itemMenu(c, { ips: [] }, AG.itemState(c)), b = (it || []).filter(x => /^ban/.test(x.act));
    chk(`${lang}: atlanan ${c}: ban önerisi birimin kendisi (${a}), bloğa inmez`, b.length === 1 && b[0].act === a && !/\.0\/24|data-t="198\.1[89]\.0"/.test(b[0].attrs || ''), acts(it) + ' ' + (b[0] && b[0].attrs));
  }
  // 1.16.27 (gerçek CSF'te görüldü): ban penceresinin sahip satırı aralığın bütün sahipleri (kart başlığıyla aynı kaynak, rgOwners);
  // motorun "bilinen ilk /24"ü karışık sahipli aralıkta içerideki başka bloğun sahibini gösteriyordu
  if (AG.insideHtml) {
    const keep = globalThis.__AG; const S1 = JSON.parse(JSON.stringify(S0));
    S1.owners = { '198.18.81': ['64501', 'NL', 'Ornek A'], '198.18.90': ['64502', 'FR', 'Ornek B'] }; AG.set(S1, lang);
    const h = AG.insideHtml({ blocks: [], others: ['198.18.90.0/24'], singles: 4, singles_dnd: 0, temps: 0, watched: [], own_partial: [], ports: [], owner: 'AS64502 Ornek B, FR' }, 20, '198.18.80.0/20');
    chk(`${lang}: ban penceresi karışık sahipli aralıkta iki sahibi de söyler`, /64501/.test(h) && /64502/.test(h), h.slice(-400));
    AG.set(JSON.parse(JSON.stringify(S0)), lang); void keep;
  }
  // 1.16.28 (KARARLAR 7): nesne listeleri aynı liste bileşeni — sıralanır başlık (ltTh) ve gövde / sayı kimliği (aramada yalnız onlar
  // çizilir); İzlenenler'de "yeni" noktası. Önce Kontrol edilecekler, Susturulanlar ve Elle izinler yalnız sayfalıydı
  {
    const S2 = JSON.parse(JSON.stringify(S0));
    S2.allows = [{ ip: '198.51.100.20', k: 'perm', by: 'root' }]; S2.pending = [{ cidr: '198.51.100.0/24', prefix: '198.51.100', since: 2000000000, days_left: 100 }];
    AG.set(S2, lang); AG.seen(1000);
    const out = {};
    for (const [ad, fn] of [['rv', AG.review], ['ign', AG.ignored], ['alw', AG.allows]]) {
      let h = ''; try { h = fn ? fn() : ''; } catch (e) { h = 'HATA ' + e.message; }
      out[ad] = h;
      chk(`${lang}: ${ad} listesi ortak bileşenle (sıralanır başlık, ag-lb-${ad})`, h.indexOf('data-act="lsort" data-k="' + ad + '"') >= 0 && h.indexOf('id="ag-lb-' + ad + '"') >= 0, h.slice(0, 200));
    }
    // 1.16.29: Elle izinler'in bitiş sütunu kendi adıyla (önce Susturulanlar'ın "Susturma bitişi" metniydi; canlıda görüldü)
    chk(`${lang}: Elle izinler başlığı Susturulanlar'ın metnini taşımaz`, out.alw.indexOf(AG.t('col_until')) < 0 && out.alw.indexOf(AG.t('col_alw_until')) >= 0, AG.t('col_until'));
    let p = ''; try { p = AG.pendingRows(); } catch (e) { p = 'HATA ' + e.message; }
    chk(`${lang}: İzlenenler satırında yeni noktası ve sıralanır Şu an`, /ag-newdot/.test(p) && p.indexOf('data-k="p" data-s="now"') >= 0, p.slice(0, 200));
    AG.seen(null); AG.set(JSON.parse(JSON.stringify(S0)), lang);
  }
  chk(`${lang}: banlı ve susturulan aralıkta Banı kaldır da kalır`, /unban/.test(menuOf('192.0.2.0/24')), menuOf('192.0.2.0/24'));
  // 1.19.15: elle banın rozeti türünü olayın alanlarından yazar (kip svc kısmi, süre geçici) — IPv4 ve IPv6 aynı; önce olay rengine bakıyordu,
  // elle ban renksiz olduğundan geçici / kısmi ban da "Elle ban" çıkıyordu (IPv6 geçici elle banında görüldü)
  if (AG.evName) {
    const nm = e => AG.evName(e), T0 = AG.t('ev_manual_ban'), TT = AG.t('ev_manual_ban_t'), TP = AG.t('ev_manual_ban_p');
    const r = [nm({ type: 'manual_ban', kind: 'ip6', mode: 'all', ttl: 3600 }), nm({ type: 'manual_ban', kind: 'net6', mode: 'all', ttl: 600 }), nm({ type: 'manual_ban', kind: 'ip', mode: 'all', ttl: 3600 }),
      nm({ type: 'manual_ban', kind: 'ip', mode: 'svc', ttl: 0 }), nm({ type: 'manual_ban', kind: 'ip6', mode: 'all', ttl: 0 }), nm({ type: 'manual_ban', cidr: '198.51.100.0/24', mode: 'all' })];
    chk(`${lang}: elle ban rozeti türünü yazar (geçici IPv6 adres / önek / IPv4 → "${TT}", kısmi → "${TP}", kalıcı → "${T0}")`, r.join('|') === [TT, TT, TT, TP, T0, T0].join('|'), r.join('|'));
  } else chk(`${lang}: evName dışa açık`, false);
  // 1.19.15: IPv6 birimin Banla kararı IPv4 kartının ölçütüyle (fullCovK): kiralık listenin "her şey" kuralı birimi kapatsa da Banla kalır
  // (yalnız gelen yeni bağlantıyı keser), kapsayan kalıcı ya da geçici aralık banı ve sağlayıcının "her şey" banı Banla'yı gizler
  if (AG.u6Items && AG.coverBits) {
    const ua = s => AG.u6Items('2001:db8:1::/64', s, { csf6: 1 }).map(x => x.act).join(',');
    const sCl = { e: 'ban', k: [{ t: 'cl', a: 'oracle', m: 'all', end: 0 }] }, sRg = { e: 'ban', k: [{ t: 'cidr', a: '2001:db8::/32', m: 'all', end: 0 }] },
      sTr = { e: 'ban', k: [{ t: 'temp', a: '2001:db8::/48', m: 'all', end: 9e9 }] }, sAs = { e: 'ban', k: [{ t: 'asn', a: 'AS64777', m: 'all', end: 0 }] };
    chk(`${lang}: IPv6 birim · kiralık liste "her şey" kuralı Banla'yı gizlemez; kapsayan kalıcı / geçici aralık ve sağlayıcı "her şey" banı gizler`,
      /ban6/.test(ua(sCl)) && !/ban6/.test(ua(sRg)) && !/ban6/.test(ua(sTr)) && !/ban6/.test(ua(sAs)), [ua(sCl), ua(sRg), ua(sTr), ua(sAs)].join(' | '));
    chk(`${lang}: IPv4 kartı aynı ölçüt (kiralık liste kapsamaz, aralık / sağlayıcı kapsar)`, AG.coverBits({ st: sCl }) === 99 && AG.coverBits({ st: { k: [{ t: 'cidr', a: '198.51.0.0/16', m: 'all' }] } }) === 16 && AG.coverBits({ st: sAs }) === 24);
  } else chk(`${lang}: u6Items / coverBits dışa açık`, false);
  // 1.19.15: yalnız IPv6 yayımlayan kaynağın kutusu (IPv4 sayısı 0, IPv6 3): "henüz indirilmedi" demez; IPv6 kuralı kapalıyken "yalnız IPv6 …
  // etkin değil", açıkken IPv6 sayısı; IPv4'ü olan kaynağın satırı değişmez
  if (AG.srcCardHtml) {
    const cd = (n, n6) => ({ k: 'g6', label: 'G6', desc: 'd', subs: [{ id: 'x:g6', nm: 'g6', src: 'g6', label: 'G6', builtin: false }], n: n, n6: n6, last: 1700000000, fail: null, wide: 0, wm: 0, pot: 0 });
    const card = (g6, n, n6) => { const s = JSON.parse(JSON.stringify(S0)); s.prov = { cloud: { g6: g6 } }; AG.set(s, lang); return AG.srcCardHtml('svc', cd(n, n6), null); };
    const off = card(0, 0, 3), on = card(1, 0, 3), v4 = card(0, 5, 3), none = card(0, 0, 0);
    const T = k => AG.t(k).split('{')[0].replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    chk(`${lang}: yalnız IPv6 kaynak kutusu "boş / indirilmedi" demez, kapı kapalıyken etkin değil der, açıkken IPv6 sayısı; IPv4'lü kutu aynı`,
      off.indexOf(T('pv_src_v6only')) >= 0 && off.indexOf(T('pv_tile_none')) < 0 && on.indexOf(T('pv_src_t6')) >= 0 && v4.indexOf(T('pv_src_t')) >= 0 && v4.indexOf(T('pv_src_v6only')) < 0 && none.indexOf(T('pv_tile_wait')) >= 0,
      [off, on].map(h => (h.match(/<em[^>]*>[^<]*/) || [''])[0]).join(' | '));
    // 1.19.16 (H12): sınırdan geniş IPv6 aralık sayısı IPv4'ünkiyle AYNI bileşen ve sözle (pv_src_wide), "IPv6 /19" sınırıyla; IPv6 kuralı
    // etkin değilken yazılmaz (v6Cnt'in kapısı)
    const cw = (g6) => { const s = JSON.parse(JSON.stringify(S0)); s.prov = { cloud: { g6: g6 } }; AG.set(s, lang); const c = cd(5, 3); c.wide = 2; c.wm = 10; c.wide6 = 4; c.wm6 = 19; return AG.srcCardHtml('cl', c, null); };
    const w1 = cw(1), w0 = cw(0), ws = AG.t('pv_src_wide_h').slice(0, 20);
    chk(`${lang}: sınırdan geniş IPv6 aralığı IPv4'ünkiyle aynı bileşen (iki not, ikisi aynı ipucuyla; IPv6 sınırı "IPv6 /19"), kapı kapalıyken yalnız IPv4 notu`,
      w1.indexOf(AG.t('pv_src_wide', '4', 'IPv6 /19')) >= 0 && w1.indexOf(AG.t('pv_src_wide', '2', '/10')) >= 0 && w1.split(ws).length - 1 === 2 &&
      w0.indexOf('IPv6 /19') < 0 && w0.indexOf(AG.t('pv_src_wide', '2', '/10')) >= 0, (w1.match(/<em[^>]*>[\s\S]*?<\/em>/) || [''])[0]);
    AG.set(JSON.parse(JSON.stringify(S0)), lang);
  } else chk(`${lang}: srcCardHtml dışa açık`, false);
  // 1.19.16 (H21): Imunify'ın yalnız bir protokolü kapatan kuralı (motor m ports, tcp / udp "1:65535") kısmi ban sözüyle — kara liste ("Imunify kara
  // listesinde", tam ban) diye yazılmaz; gri liste ve kara liste sözleri değişmez
  if (AG.stText) {
    const st = k => AG.stText({ e: k.m === 'all' ? 'ban' : 'part', k: [Object.assign({ t: 'imu', a: 'x', end: 0 }, k)] });
    const p = st({ m: 'ports', tcp: '1:65535' }), u = st({ m: 'ports', udp: '1:65535' }), g = st({ m: 'ports', ws: 1 }), b = st({ m: 'all' });
    chk(`${lang}: Imunify protokol kuralı kısmi ban sözüyle (TCP / UDP), gri ve kara liste sözü aynı`,
      p === AG.t('im_st_imup', 'TCP') && u === AG.t('im_st_imup', 'UDP') && g === AG.t('im_st_imug') && b === AG.t('im_st_imu'), [p, u, g, b].join(' | '));
  } else chk(`${lang}: stText dışa açık`, false);
}
// 1.16.29 (KARARLAR 7, bulgu 100): ayar geçmişi aranır (ortak ltSearch); Geçmiş'in grup satırı açılınca her adres Şu an ve menüsüyle
{
  const gr = (/function grpRow\(g\) \{[\s\S]*?\n    \}/.exec(src) || [''])[0];
  chk('ayar geçmişi arama kutusu (ltSearch cev)', /ltSearch\('cev'/.test(src) && /function cfgHay\(/.test(src), '');
  // bulgu 96: her kaynak arızası (sağlık kaydının SOURCE / SVCX sınıfı) Genel bakış çubuğunda — HR_DEF'teki kaynak anahtarları panelde
  const sb = (/function svcFailBar\(\) \{[\s\S]*?\n  \}/.exec(src) || [''])[0];
  const mot = fs.readFileSync(path.join(__dirname, '../../csf_autogroup.sh'), 'utf8');
  const srcK = (mot.match(/\[([A-Za-z]+)\]="(SOURCE|SVCX) /g) || []).map(x => x.slice(1, x.indexOf(']'))).filter(k => !/^(SvcFail|CloudFail)$/.test(k));
  const eks = srcK.filter(k => sb.indexOf(k) < 0);
  // 1.16.33: motorun src_rng'sinin tanıdığı her liste türü (cl, bk, svc; AS ve net değil) Etkisini ölç'te liste diliyle (isCl) — izinli
  // servis kutusu sağlayıcı diliyle "banlanırsa ne değişir" diyordu (canlıda görüldü)
  const srb = (/\nsrc_rng\(\) \{[\s\S]*?\n\}/.exec(mot) || [''])[0];
  const lt = (srb.match(/\n        ([a-z]+):\*\)/g) || []).map(x => x.trim().replace(/:\*\)$/, '')).filter(x => x !== 'net');
  const isClRe = (/var isCl = \/\^\(([a-z|]+)\):\//.exec(src) || ['', ''])[1].split('|');
  // 1.16.34: ülke banı (cc) liste değil, kendi diliyle (im_lead_cc …): tür ya isCl'de ya kendi giriş cümlesiyle çizilir — sağlayıcı
  // dilinde ("bu sağlayıcının adreslerinden", "banlanırsa ne değişir") kalan tür olmaz
  const ltEks = lt.filter(x => isClRe.indexOf(x) < 0 && src.indexOf("'im_lead_" + x + "'") < 0);
  chk('Etkisini ölç her kaynak türünü kendi diliyle çizer (src_rng türleri ⊂ isCl ∪ kendi metni)', lt.length >= 4 && !ltEks.length, 'eksik: ' + ltEks.join(', ') + ' / isCl: ' + isClRe.join('|'));
  // 1.16.34 (bulgu 92): CSF'teki her geniş kapsama türünün (kapsama defteri: asn, cc, cl, bk) Sağlayıcılar sekmesinde katmanı ve
  // ayrıntısı — ülke banı yalnız IP kartının bir satırındaydı (kaç adres yüklü, o ülkeden ihlal, ban işliyor mu sorulamıyordu)
  const layIds = ['ag-cloud-card', 'ag-prov-card', 'ag-cc-card', 'ag-bkl-card'];
  const plb = (/function provLayers\(\) \{[\s\S]*?\n  \}/.exec(src) || [''])[0];
  const layEks = layIds.filter(id => plb.indexOf("lay('" + id + "'") < 0 || src.indexOf("pc('" + id + "'") < 0);
  chk('Sağlayıcılar sekmesinde her CSF kapsama türünün katmanı ve kartı (sağlayıcı, ülke, kiralık liste, blok listesi)', !layEks.length, layEks.join(', '));
  chk('Ülke banının ayrıntısı ve ölçümü (detBtn cc:)', /detBtn\(k\)[\s\S]{0,200}UI\.srcd === k \? srcDetailHtml\(k, lbl, \{ cc: true/.test(src) && /var k = 'cc:' \+ x\.c/.test(src), 'ülke satırında Ayrıntı yok');
  chk('Genel bakış çubuğu her kaynak arızasını gösterir (HR_DEF SOURCE / SVCX)', srcK.length >= 5 && !eks.length, eks.join(', '));
  // 1.16.40 (bulgu 31): kaynak adları tek kural — motorun hazır liste adları (cl_one / sv_one) panelin cl_* / pv_src_* metinleriyle aynı ve
  // her katalog adını kapsıyor. Önce motor "AWS EC2" / "Linode (Akamai)", panel "AWS" / "Linode" diyordu; izinli servisin motorda adı yoktu
  const fnB = (nm) => (new RegExp('\\n' + nm + '\\(\\) \\{[\\s\\S]*?esac; \\}').exec(mot) || [''])[0];
  const tbl = (b) => { const o = {}; (b.match(/([a-z0-9]+)\) REPLY="([^"]*)"/g) || []).forEach(x => { const m = /([a-z0-9]+)\) REPLY="([^"]*)"/.exec(x); o[m[1]] = m[2]; }); return o; };
  const clT = tbl(fnB('cl_one')), svT = tbl(fnB('sv_one'));
  const cat = (v) => ((new RegExp('^' + v + '="([^"]*)"', 'm').exec(mot) || ['', ''])[1]).split(/\s+/).filter(Boolean);
  const pvTR = (k) => { const m = new RegExp("[ {]" + k + ": '((?:[^'\\\\]|\\\\.)*)'").exec(src); return m ? m[1] : null; };
  const adEks = cat('CLOUD_CATALOG').filter(k => !clT[k] || clT[k] !== pvTR('cl_' + k)).map(k => 'cl:' + k + '=' + clT[k] + '/' + pvTR('cl_' + k))
    .concat(cat('SVC_CATALOG').filter(k => !svT[k] || svT[k] !== pvTR('pv_src_' + k)).map(k => 'svc:' + k + '=' + svT[k] + '/' + pvTR('pv_src_' + k)));
  chk('motorun hazır kaynak adları panelinkiyle aynı (cl_one / sv_one ↔ cl_* / pv_src_*)', cat('CLOUD_CATALOG').length >= 7 && cat('SVC_CATALOG').length >= 15 && !adEks.length, adEks.join(', '));
  // 1.19.26 (H53): hazır kaynağın ALT LİSTELERİ de (svc_urls'in "ad|adres" kayıtları; google-common, openai-gptbot …) iki dilde panelin adıyla —
  // panel svName svs_* ("Googlebot"), motor svc_label "Google · common" diyordu; bekçi yalnız kutu adlarına bakıyordu. Motorun adı dil
  // bloklarındaki M_SVS_<ad> (tire alt çizgi), panelinki svs_<ad>; ikisinde de TR ilk, EN ikinci tanım
  const suB = (/\nsvc_urls\(\) \{[\s\S]*?\n\}/.exec(mot) || [''])[0];
  const subs = Array.from(new Set((suB.match(/[ "]([a-z0-9]+-[a-z0-9-]+)\|(?:https?:|\$)/g) || []).map(x => x.slice(1, x.indexOf('|')))));
  const allV = (re) => { const o = []; let m; while ((m = re.exec(src)) !== null) o.push(m[1]); return o; };
  const subEks = [];
  subs.forEach(n => {
    const pv = allV(new RegExp("'svs_" + n.replace(/-/g, '\\-') + "': '((?:[^'\\\\]|\\\\.)*)'", 'g'));
    const mv = []; const re = new RegExp('M_SVS_' + n.replace(/-/g, '_') + '="([^"]*)"', 'g'); let m; while ((m = re.exec(mot)) !== null) mv.push(m[1]);
    if (pv.length < 2 || mv.length < 2 || pv[0] !== mv[0] || pv[1] !== mv[1]) subEks.push(n + ' panel ' + pv.join('/') + ' motor ' + mv.join('/'));
  });
  chk('motorun alt liste adları panelinkiyle aynı, iki dilde (M_SVS_* ↔ svs_*)', subs.length >= 7 && !subEks.length, 'alt liste ' + subs.length + ': ' + subEks.join(', '));
  // 1.19.26 (H51): "CDN arkasından gelen" — motorun ub_cdn'i (bildirim) / AWK_UBC (özet sayısı) ile panelin ubCdn'i (rozet, süzgeç) aynı
  // alanlardan (n, cdn, csfr) aynı kararı verir; rozetin adı, rengi ve Kontrol süzgeci o karardan. Tablo birim testindekiyle aynı
  const ubT = [[2, 2, 0, 1], [3, 2, 0, 0], [2, 2, 1, 0], [1, 0, 0, 0], [1, 1, 0, 1], [0, 0, 0, 0]], ubE = [];
  const motUb = /\nub_cdn\(\) \{ \[ "\$\{2:-0\}" -gt 0 \] && \[ "\$\{2:-0\}" -ge "\$\{1:-0\}" \] && \[ "\$\{3:-0\}" -eq 0 \]; \}/.test(mot);
  if (AG.ubCdn && AG.evPill && AG.rvKind) {
    AG.set({ config: {}, review: [], events: [] }, 'tr');
    ubT.forEach(([n, c, r, w]) => {
      const e = { type: 'under_ban', cidr: '198.51.100.9', ck: 'cc', cn: 'FR', n: n, cdn: c, csfr: r };
      const p = AG.evPill(e), k = AG.rvKind(e);
      const ok = (AG.ubCdn(e) ? 1 : 0) === w && (w ? /data-st="warn"/.test(p) || /ag-pill-dw|ag-pill-warn/.test(p) : /leak/.test(p)) && p.indexOf(AG.t(w ? 'ev_under_cdn' : 'ev_under_ban')) >= 0 && k === (w ? 'ubc' : 'ub');
      if (!ok) ubE.push(n + '/' + c + '/' + r + ' → ' + p + ' ' + k);
    });
    // 1.19.27 (H52): "via" alanı olan kayıtta karar via'dan (ölçülen aracı); cdn (hedef site CDN arkasında) yalnız bilgi — ters değerle sınanır
    ubT.forEach(([n, c, r, w]) => {
      const e = { type: 'under_ban', cidr: '198.51.100.9', ck: 'cc', cn: 'FR', n: n, cdn: c > 0 ? 0 : n, csfr: r, via: c, via_s: 'x', vx: 0, vq: '' };
      const k = AG.rvKind(e);
      if ((AG.ubCdn(e) ? 1 : 0) !== w || k !== (w ? 'ubc' : 'ub')) ubE.push('via ' + n + '/' + c + '/' + r + ' → ' + k);
    });
  } else ubE.push('ubCdn / evPill / rvKind yok');
  chk('CDN arkasından gelen tek kural: motor ub_cdn ↔ panel ubCdn aynı tabloda; rozet adı, rengi (leak değil) ve Kontrol süzgeci ondan', motUb && !ubE.length, (motUb ? '' : 'motorda ub_cdn kuralı değişti · ') + ubE.join(' | '));
  // 1.16.40: arızanın adı ve motorun konusu yan yana yazılınca ad bir kez (hrLine / hrDet); çubuk, sorun satırı ve Geçmiş satırı
  const hrRaw = (src.match(/hrName\([a-z.]+\) \+ \([a-z.]+ \? ': ' \+|e\.m !== hrName\(/g) || []);
  const hl = typeof AG.hrLine === 'function' ? AG.hrLine('CdnFail', AG.t('hr_cdnfail') + ' (4)') : '';
  chk('sağlık arızasının adı satırda bir kez (hrLine)', !hrRaw.length && hl === AG.t('hr_cdnfail') + ' (4)', hrRaw.join(' | ') + ' · ' + hl);
  // 1.16.40 (bulgu 4 / 60 / 11): "alınamazsa bildir" ailesi — şemadaki her …_FAIL_DAYS Ayarlar → Yenileme tablosunda (STB_RF) ve motorda
  // sağlık kaydıyla (health_rec … "$(m "$M_…_FAIL_SUBJ"). CSF blok listesi yalnız Sağlayıcılar kartında söylüyordu, ayarı ve bildirimi yoktu
  const fdK = (mot.match(/^    '([A-Z_]+_FAIL_DAYS)\|/gm) || []).map(x => x.trim().slice(1, -1));
  const stbB = (/var STB_RF = \{[\s\S]*?\};/.exec(src) || [''])[0];
  const fdEks = fdK.filter(k => stbB.indexOf("'" + k + "'") < 0 || !new RegExp('\\b' + k + '\\b').test(mot.replace(/^    '[A-Z_]+_FAIL_DAYS\|.*$/gm, '')));
  const hrN = (mot.match(/^\s+\[[A-Za-z]+\]="SOURCE /gm) || []).length;
  chk('her …_FAIL_DAYS ayarı Yenileme tablosunda ve motorda okunuyor; her kaynak arızası sağlık kaydında', fdK.length >= 7 && !fdEks.length && hrN >= fdK.length - 1, 'eksik: ' + fdEks.join(', ') + ' · ' + fdK.length + ' ayar, ' + hrN + ' SOURCE');
  // 1.17.5: Yenileme tablosunda SATIR = TEK KAYNAK (bir satır başka bir kaynağın durumunu taşımaz; 1.18.12'de ASN verisi ve RIPEstat
  // tamamlaması satırları kaynaklarıyla birlikte kalktı). Düğmesi olan her satırın kaynağı motorun --refresh listesinde
  const rfM = ((/\[\[ "\$RF_FORCE" =~ \^\(([a-z|]+)\)\$ \]\]/.exec(mot) || [])[1] || '').split('|');
  const rfP = (src.match(/\{ rf: [^,]*'([a-z]+)'/g) || []).map(x => /'([a-z]+)'$/.exec(x)[1]).concat((src.match(/rows\.push\(\{ rf: '([a-z]+)'/g) || []).map(x => /'([a-z]+)'$/.exec(x)[1]));
  const rfEks = rfP.filter(k => rfM.indexOf(k) < 0);
  chk('Yenileme tablosunda satır = tek kaynak: düğmesi olan her satırın kaynağı motorun --refresh listesinde; kalkan kaynakların satırı / çizicisi yok',
    rfP.length >= 5 && rfP.indexOf('net') >= 0 && !rfEks.length && !/geoNow|ripeNow|STB_RF\.(geo|ripe)/.test(src) && !/\[(GeoFail|RipeFail)\]=/.test(mot),
    'satır kaynakları ' + rfP.join(',') + ' · --refresh ' + rfM.join(',') + ' · eksik ' + rfEks.join(','));
  // 1.16.30 (bulgu 98): olay satırı tek işlevde (evRowHtml; grup satırı grpRow) — Sağlayıcılar olay kartı elle kuruyordu (menü, IP listesi,
  // yeni noktası yoktu). Olay simgesi (ag-ev-ic) yalnız bu iki yerde çizilir
  const evIc = (src.match(/class="ag-ev-ic /g) || []).length, evFn = /function evRowHtml\(e, i, o\)/.test(src);
  chk('olay satırı tek işlevde (evRowHtml + grpRow)', evFn && evIc === 2, 'ag-ev-ic ' + evIc + ', evRowHtml ' + evFn);
  // bulgu 94: IP tablosunda Şu an sütunu ve ortak sayfa çubuğu
  const ipt = (/function ipTable\(ips, total, id\) \{[\s\S]*?\n  \}/.exec(src) || [''])[0];
  chk('IP tablosu Şu an sütunu ve ltPage', /nowRec\(i\.ip\)/.test(ipt) && /stText\(/.test(ipt) && /ltPage\('ipt:'/.test(ipt), ipt.slice(0, 80));
  chk('Geçmiş grup satırında adres başına Şu an ve menü', /nowChip\(x\.cidr/.test(gr) && /itemMenu\(x\.cidr/.test(gr), gr.slice(0, 120));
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
// KART BAŞLIĞI KARDEŞLİĞİ (1.16.19): IP kartı, aralık kartının her birim türü ve sağlayıcı kartı başlığı tek kurucudan (drSub) ve aynı
// alanlarla: sahibi biliniyorsa ülke (bayrak + ad), AS rozeti, sağlayıcının adı; karışık sahipli aralıkta her sağlayıcının rozeti; sorgulanıp
// sağlayıcı çıkmadıysa "sağlayıcı yok"; tür ve büyüklük (dar aralık "duyurulan aralık" değil). Önce sağlayıcı kartı metin bağlantısından
// açılınca adsızdı (AS24940), karışık sahipli aralığın başlığı boştu, IP kartı "sağlayıcı yok" demiyordu, /28 "Duyurulan aralık" yazıyordu
{
  const f = AG.drSub;
  chk('kart başlığı tek kurucu (drSub: IP, aralık, sağlayıcı kartı)', !!f);
  if (f) for (const lang of ['tr', 'en']) {
    AG.set({ config: { widb: 12 }, review: [], pending: [], usage: {}, groups: [], ignored: [],
      owners: { '198.18.0': ['64500', 'DE', 'EXAMPLE-AS - Example GmbH, DE', '198.18.0.0/20'], '198.18.1': ['64500', 'DE', 'EXAMPLE-AS - Example GmbH, DE', '198.18.0.0/20'],
        '198.20.0': ['64501', 'DE', 'ONE - One AG, DE', '198.20.0.0/24'], '198.20.1': ['64503', 'FR', 'TWO - Two SAS, FR', '198.20.1.0/24'], '198.19.0': ['-', '', ''] },
      asn_top: [], asn_banned: [{ asn: '64502', name: 'BANNED-AS - Banned Ltd, GB', how: 'all' }] }, lang);
    const T = (k, ...a) => AG.t(k, ...a);
    const has = (h, ...xs) => xs.every(x => h.includes(x));
    const one = h => ({ ulke: /class="ag-ccn"/.test(h), rozet: /data-act="asncard" data-v="AS64500"/.test(h), ad: h.includes('Example GmbH') });
    const kinds = [['ip', '198.18.0.9', ''], ['rg', '198.18.0.0/24', T('rg_k24')], ['rg', '198.18.0.0/20', T('rg_kp', '/20', lang === 'tr' ? '4.096' : '4,096')],
      ['rg', '198.18.0.0/16', T('rg_k16')], ['rg', '198.18.0.16/28', T('rg_kn', '/28', '16')]];
    for (const [k, c, kt] of kinds) {
      let h = ''; try { h = f(k, c, {}); } catch (e) { h = 'HATA ' + e.message; }
      const o = one(h);
      chk(`${lang}: ${c} kartının başlığı ülke + AS rozeti + sağlayıcı adı`, o.ulke && o.rozet && o.ad, JSON.stringify(o) + ' ' + h.slice(0, 200));
      if (kt) chk(`${lang}: ${c} kartının başlığında tür ve büyüklük "${kt}"`, h.startsWith(kt.replace(/&/g, '&amp;')), h.slice(0, 120));
    }
    // geniş ağ birimi, blokları iki sağlayıcıya ait aralık (ülkeleri farklı: ülke yazılmaz, iki rozet)
    { const h = f('rg', '198.16.0.0/12', {}); chk(`${lang}: geniş ağ (/12) başlığı "Geniş ağ" ve karışık sahip`, h.startsWith(T('rg_kw', '/12', lang === 'tr' ? '1.048.576' : '1,048,576')) && h.includes(T('rg_mix_s', '3')), h.slice(0, 200)); }
    { const h = f('rg', '198.20.0.0/23', {}); chk(`${lang}: karışık sahipli aralığın başlığı her sağlayıcının rozetiyle`, has(h, 'data-v="AS64501"', 'data-v="AS64503"', T('rg_mix_s', '2')) && !/ag-ccn/.test(h), h.slice(0, 240)); }
    // sağlayıcı yok: IP ve aralık kartı aynı söz
    for (const [k, c] of [['ip', '198.19.0.5'], ['rg', '198.19.0.0/24']]) { const h = f(k, c, {}); chk(`${lang}: ${c} kartının başlığında "sağlayıcı yok"`, h.includes(T('own_none')), h.slice(0, 160)); }
    // sahip haritasında olmayan /16: motorun sahip metni aynı bileşenle (rozet + ad + ülke)
    { const h = f('rg', '203.0.0.0/16', { owner: 'AS64504 SAMPLE - Sample Inc, US' }); chk(`${lang}: sahip haritasında olmayan aralık motorun sahip metniyle`, has(h, 'data-v="AS64504"', 'Sample Inc', 'ag-ccn'), h.slice(0, 200)); }
    // sağlayıcı kartı: ad ve ülke tıklanan rozetin adına bağlı değil; ayraç satır sonunda tek kalmaz
    { const h = f('asn', 'AS64500', {}); chk(`${lang}: sağlayıcı kartı başlığı ülke + ad (sahip haritasından)`, has(h, 'Example GmbH', 'ag-ccn') && !/·\s*(<|$)/.test(h), h.slice(0, 200)); }
    { const h = f('asn', 'AS64502', {}); chk(`${lang}: sağlayıcı kartı adı rozetsiz açılışta da (Banlı sağlayıcılar)`, h.includes('Banned Ltd'), h.slice(0, 200)); }
  }
}
// 1.16.41 (bulgu 81, 82): birim olayının sayım sözü TEK İŞLEVDEN — motorda otomatik ban (range_auto) ve bildirim (level_warn) cnt_text'i
// çağırır, M_CNT_* başka yerde biçimlenmez; panelde alt birim sayısı (n_subnets / n_u_*) yalnız subTxt'te, sayan yol (ev_path) yalnız
// pathTxt'te. Önce bildirim kendi kalıbını yazıyordu (dağınık yolun dönemi yok, "farklı blok" kuralın saydığı alt birim değil); Geçmiş'te
// ban satırı yolun dönemini yazıyor, bildirim satırı yazmıyordu. AG_MOTOR: kuralı eski motorla sınamak için
{
  const mot = fs.readFileSync(process.env.AG_MOTOR || path.join(__dirname, '../../csf_autogroup.sh'), 'utf8');
  const fnB = n => { const i = mot.indexOf('\n' + n + '() {'); return i < 0 ? '' : mot.slice(i, mot.indexOf('\n}\n', i)); };
  for (const f of ['level_warn', 'range_auto']) chk(`motor: ${f} sayım sözünü cnt_text'ten alır`, /\bcnt_text "\$L"/.test(fnB(f)), '');
  const cb = fnB('cnt_text'), dis = mot.split('\n').filter(l => /\$M_CNT_|"M_CNT_SUB_/.test(l) && !/^\s*#/.test(l) && !cb.includes(l));
  chk('motor: M_CNT_* yalnız cnt_text içinde biçimlenir', cb && !dis.length, dis.join(' | ').slice(0, 300));
  const raw = fs.readFileSync(process.argv[2] || path.join(__dirname, '../../whm/assets/ag.js'), 'utf8');
  const body = n => { const i = raw.indexOf('function ' + n + '('); return i < 0 ? '' : raw.slice(i, raw.indexOf('\n  }', i)); };
  const out = (re, fb) => raw.split('\n').filter(l => re.test(l) && !(fb && fb.includes(l.trim())));
  const a = out(/t\('n_(subnets|u_)/, body('subTxt')), b = out(/t\('ev_path'/, body('pathTxt'));
  chk('panel: alt birim sayısı yalnız subTxt\'te yazılır', body('subTxt') && !a.length, a.map(l => l.trim().slice(0, 90)).join(' | '));
  chk('panel: sayan yol (ev_path) yalnız pathTxt\'te yazılır', body('pathTxt') && !b.length, b.map(l => l.trim().slice(0, 90)).join(' | '));
}
// 1.16.42 (bulgu 55, 95, 99, 29): SAĞLAYICI EYLEMLERİ TEK KAYNAK (asnItems) — sağlayıcı kartı, Banlı sağlayıcılar satırı, Genel bakış
// sıralaması (üç sekme) aynı öğeler; sağlayıcı listelerinin hepsinde Şu an çipi; kart kendi sağlayıcı banı kayıtlarını gösterir; katman
// kutusu süren kaynak arızasını (ASN verisi) söyler. Önce kart düğmeleri elle yazılıydı, Banlı sağlayıcılar satırında ve sıralamada
// eylem yoktu, port listesi / kiralık liste kuralı yalnız Sağlayıcılar sekmesindeydi, Imunify sekmesinde Şu an yoktu
{
  const raw = fs.readFileSync(process.argv[2] || path.join(__dirname, '../../whm/assets/ag.js'), 'utf8');
  const elle = raw.split('\n').filter(l => /data-act=\\?"(asnop|asnhint)\\?"/.test(l) && !/asn_hint_h/.test(l));
  chk('panel: sağlayıcı eylem düğmesi elle yazılmaz (yalnız MI / asnItems; sıralamadaki öneri bağlantısı hariç)', !elle.length, elle.map(l => l.trim().slice(0, 100)).join(' | '));
  for (const lang of ['tr', 'en']) {
    const ev = (t, asn, all, mode) => ({ type: 'provider', t, asn, all, mode: mode || 'own', by: 'root' });
    const S = { config: {}, review: [], pending: [], usage: {}, owners: {}, groups: [], ignored: [], dports: ['80,443', '443'],
      asn_banned: [{ asn: '64510', name: 'ALL-NET - All Net, DE', how: 'all', n: 4 }, { asn: '64511', name: 'PORT-NET - Port Net, NL', how: 'ports', n: 2, tcp: '80,443', udp: '443' },
        { asn: '64512', name: 'CL-NET - Cloud Net, US', how: 'cloud', src: 'aws', n: -1 }],
      asn_top: [{ asn: '64513', name: 'TOP-NET - Top Net, FR', cc: 'FR', singles: 3, groups: 1, last: 1, w: 7 }, { asn: '64511', name: 'PORT-NET - Port Net, NL', singles: 2, groups: 0, last: 1, w: 2 }],
      blocks_top: [{ asn: '64514', name: 'BLK-NET - Blk Net, GB', blocks: 2 }], imunify: { present: 1, total: 5, known: 5, top: [{ asn: '64515', name: 'IM-NET - Im Net, SE', count: 5, reasons: [] }] },
      events: [ev(10, 'AS64511', ''), { type: 'provider', t: 15, asn: 'AS64511', op: 'take', by: 'root' }, ev(20, 'AS64511', 'AS64510'), ev(30, 'AS64511,AS64516', 'AS64510'), ev(40, 'AS64511', 'AS64510')],
      prov: { asn: { on: 1, list: 'AS64511,AS64510', sets: [{ n: 4 }, { n: 2 }] } }, hrec: [{ k: 'NetFail', a: 1, t0: 1, m: '' }] };
    AG.set(S, lang); const T = AG.t;
    if (!AG.asnItems || !AG.asnEvs) { chk(`${lang}: asnItems / asnEvs tanımlı`, false, ''); continue; }
    const ia = a => AG.asnItems(a).map(x => x.act + (/data-op="(\w+)"/.exec(x.attrs || '') || [, ''])[1]).join(',');
    chk(`${lang}: banlı değil → Sağlayıcıyı banla`, ia('64513') === 'asnhint', ia('64513'));
    chk(`${lang}: her şey kapalı → kuralı değiştir, kaldır`, ia('64510') === 'asnoprule,asnoprm', ia('64510'));
    chk(`${lang}: seçilen servisler → kuralı değiştir, kaldır (aynı iki eylem: her sağlayıcının kuralı kendi penceresinden)`, ia('64511') === 'asnoprule,asnoprm', ia('64511'));
    chk(`${lang}: kiralık listede → banla, listenin kuralı`, ia('64512') === 'asnhint,asnopcl' && /data-src="aws"/.test(AG.asnItems('64512')[1].attrs), ia('64512'));
    const want = a => AG.asnItems(a).map(x => x.act + '|' + x.attrs).sort().join('\n');
    // kartın düğmeleri = asnItems
    for (const a of ['64510', '64511', '64512', '64513']) {
      let h = ''; try { h = AG.asnCardBody('AS' + a); } catch (e) { h = 'HATA ' + e.message; }
      const acts = (h.split('ag-dr-acts')[1] || '').split('</div>')[0], got = (acts.match(/data-act="[^"]+"[^>]*/g) || []).map(x => x.replace(/^data-act="([^"]+)" /, '$1|').replace(/>$/, '')).sort().join('\n');
      chk(`${lang}: AS${a} kartının düğmeleri asnItems'ın öğeleri`, got === want(a), got.replace(/\n/g, ' ; ').slice(0, 220));
    }
    // menüler: Banlı sağlayıcılar ve Genel bakış sıralamasının üç sekmesi (her satır asnItems'la)
    const M = {}; globalThis.__MENU = (k, items) => { M[k] = items.map(x => x.act + '|' + x.attrs).sort().join('\n'); };
    try { AG.bannedAsn(); } catch (e) { chk(`${lang}: bannedAsn çizildi`, false, e.message); }
    for (const b of S.asn_banned) chk(`${lang}: Banlı sağlayıcılar AS${b.asn} satırında öğe menüsü`, M['ab:' + b.asn] === want(b.asn), String(M['ab:' + b.asn]).slice(0, 120));
    let hb = ''; try { hb = AG.bannedAsn(); } catch (e) {}
    chk(`${lang}: Banlı sağlayıcılar satırında Şu an çipi`, (hb.match(/ag-now-l/g) || []).length === S.asn_banned.length, hb.slice(0, 160));
    for (const [tab, list] of [['atk', S.asn_top], ['blk', S.blocks_top], ['im', S.imunify.top]]) {
      AG.ui().at = tab; let h = ''; try { h = AG.topAsn(); } catch (e) { h = 'HATA ' + e.message; }
      for (const a of list) chk(`${lang}: sıralama (${tab}) AS${a.asn} satırında öğe menüsü`, M[tab ? 'at:' + tab + ':' + a.asn : ''] === want(a.asn), String(M['at:' + tab + ':' + a.asn]).slice(0, 120));
      chk(`${lang}: sıralama (${tab}) her satırda Şu an çipi`, (h.match(/ag-now-l/g) || []).length === list.length, h.slice(0, 160));
    }
    globalThis.__MENU = null;
    // kartın kendi sağlayıcı banı kayıtları: eklendiği (10), CSF'in ayarından devralındığı (15: op kaydı, durum dizisine girmez) — 20, 30 ve 40
    // başka sağlayıcının değişikliği
    const e10 = AG.asnEvs('AS64511').map(e => e.t).join(','), e16 = AG.asnEvs('64516').map(e => e.t).join(',');
    chk(`${lang}: AS64511 kaydı eklendi + devralındı (10, 15)`, e10 === '15,10', e10);
    chk(`${lang}: AS64516 kaydı eklendi + çıkarıldı (30, 40)`, e16 === '40,30', e16);
    // katman kutusu: ağ verisi (sağlayıcı listelerinin kaynağı) indirilemiyorsa sağlayıcı banı kutusu uyarı
    let hl = ''; try { hl = AG.provLayers(); } catch (e) { hl = 'HATA ' + e.message; }
    chk(`${lang}: Sağlayıcı banı katmanı ağ verisinin indirilemediğini söyler`, hl.includes(T('pv_lay_geo')) && /ag-st warn/.test(hl.split('ag-prov-card')[1] || ''), hl.slice(0, 200));
  }
}
console.log(F ? `DÜŞTÜ: kardeş tutarlılığı — ${F}/${N} denetim` : `GEÇTİ: kardeş tutarlılığı (${N} denetim: Banı değiştir genişliği, susturma eylemleri, Ayarlar bölümleri, uyarı süresi ölçütü, kart başlığı)`);
process.exit(F ? 1 : 0);
