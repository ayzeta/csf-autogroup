// BİRİM TÜRÜ bekçisi (1.16.5): bir birim blok (/24), duyurulan aralık, ağ (/16) ya da geniş ağ olabilir; her tür için rozet adı, rozet
// ipucu, ban türü ipucu, menü etiketi ve izleme kuralı cümlesi VAR ve o türün adını taşıyor (başka türün adını taşımıyor). Önce aralığın
// kalıcıya alınması "izlenen blok", geniş ağ "duyurulan aralık / şüpheli aralık" görünüyor, IP kartında aralığın izleme düğmeleri
// çıkmıyordu (hedefe ".0/24" ekleniyordu). ag.js gerçek koduyla yüklenir. Kullanım: node birim-turu.js [ag.js]
const fs = require('fs'), path = require('path');
let src = fs.readFileSync(process.argv[2] || path.join(__dirname, '../../whm/assets/ag.js'), 'utf8');
const tail = src.lastIndexOf('})();');
src = src.slice(0, tail) + `globalThis.__AG = { set: function (s, l) { S = s; LANG = l; CLOCK = 0; }, evName: evName, evKey: evKey,
  evTip: typeof evTip === 'function' ? evTip : null, kindTip: typeof kindTip === 'function' ? kindTip : null, uLv: typeof uLv === 'function' ? uLv : null,
  uW: typeof uW === 'function' ? uW : null, watchRuleR: typeof watchRuleR === 'function' ? watchRuleR : null,
  cfg: function (c) { CFG = c; DRAFT = {}; }, rSentence: typeof rSentence === 'function' ? rSentence : null, ldOff: typeof ldOff === 'function' ? ldOff : null, lvPaths: typeof lvPaths === 'function' ? lvPaths : null, MI: MI, miTarget: miTarget, rvLabel: rvLabel, t: t };\n` + src.slice(tail);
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
if (!AG.uLv || !AG.uW || !AG.kindTip || !AG.evTip || !AG.watchRuleR) { console.log('DÜŞTÜ: birim türü işlevleri yok (uLv / uW / kindTip / evTip / watchRuleR)'); process.exit(1); }
// b64 (1.19.12, V7a): IPv6 blok (/64) — kendi adıyla ("IPv6 blok"); bir blok olduğu için "blok" sözcüğü serbest, /24 bloğun metni değil (/64 der)
const U = [{ c: '198.51.100.0/24', lv: 'b24' }, { c: '198.18.16.0/20', lv: 'pfx' }, { c: '198.18.0.0/16', lv: 'n16' }, { c: '198.16.0.0/12', lv: 'wid' }, { c: '2001:db8:5:1::/64', lv: 'b64' }];
const ISBLK = lv => lv === 'b24' || lv === 'b64';
// "blok" bir BİRİM olarak (blok banı, izlenen blok, the block …): aralık metninde geçmemeli. "bloktan / blocks" (alt birim sayımı) serbest
const BLK = { tr: /blok banı|izlenen blok|blok kalıcı|blok izlen|blokta \(/i, en: /block ban|watched block|the block /i };
for (const lang of ['tr', 'en']) {
  AG.set({ config: { widb: 12 }, groups: [], pending: [], review: [], ignored: [] }, lang);
  const W = {}; U.forEach(u => { W[u.lv] = AG.uW(u.lv); });
  chk(`${lang}: ${U.length} birimin adı ayrı ve dolu`, new Set(Object.values(W)).size === U.length && Object.values(W).every(x => x && !/^u_/.test(x)), JSON.stringify(W));
  for (const u of U) {
    chk(`${lang}: tür genişlikten de bulunur (${u.c})`, AG.uLv(u.c) === u.lv && AG.uLv(u.c, u.lv) === u.lv, AG.uLv(u.c));
    for (const ty of ['add24', 'temp24', 'promote']) {
      const e = { type: ty, cidr: u.c, n: 5 }; if (u.lv !== 'b24') { e.lv = u.lv; e.path = 'all'; }
      const k = AG.evKey(e), nm = AG.evName(e), tip = AG.evTip(k, e);
      chk(`${lang}: ${ty} × ${u.lv}: rozet adı var`, nm && !/^ev_/.test(nm), nm);
      chk(`${lang}: ${ty} × ${u.lv}: ipucu var, yer tutucusuz`, tip && !/\{\d\}/.test(tip), tip);
      if (u.lv !== 'b24') chk(`${lang}: ${ty} × ${u.lv}: ipucu birimin adını taşır`, tip.includes(W[u.lv]), tip);
      if (!ISBLK(u.lv)) chk(`${lang}: ${ty} × ${u.lv}: ipucu "blok"u birim diye anmaz`, !BLK[lang].test(tip), tip);
      if (u.lv === 'b64') chk(`${lang}: ${ty} × b64: ipucu /24 demez, rozet /24 bloğunkiyle aynı değil`, !/\/24/.test(tip) && (ty === 'promote' || nm !== AG.evName({ type: ty, cidr: '198.51.100.0/24' })), nm + ' | ' + tip);
    }
    for (const kind of ['perm', 'temp', 'promoted']) {
      const tip = AG.kindTip({ cidr: u.c, kind });
      chk(`${lang}: ban türü ${kind} × ${u.lv}: ipucu var`, tip && !/^kind_/.test(tip) && !/\{\d\}/.test(tip), tip);
      if (u.lv !== 'b24') chk(`${lang}: ban türü ${kind} × ${u.lv}: birimin adı`, tip.includes(W[u.lv]), tip);
      if (!ISBLK(u.lv)) chk(`${lang}: ban türü ${kind} × ${u.lv}: "blok" yok`, !BLK[lang].test(tip), tip);
      if (u.lv === 'b64') chk(`${lang}: ban türü ${kind} × b64: /24 demez, aralık banı demez`, !/\/24|aralık banı|range ban/i.test(tip), tip);
    }
  }
  { const w6 = AG.evName({ type: 'warnpfx', cidr: '2001:db8:5:1::/64', lv: 'b64' }), w60 = AG.evName({ type: 'warnpfx', cidr: '2001:db8:5:1::/64' }), w4 = AG.evName({ type: 'warnpfx', cidr: '198.51.100.0/24', lv: 'b24' });
    const tp = AG.evTip(AG.evKey({ type: 'warnpfx', cidr: '2001:db8:5:1::/64', lv: 'b64' }), { type: 'warnpfx', cidr: '2001:db8:5:1::/64', lv: 'b64' });
    chk(`${lang}: IPv6 blok bildirimi kendi adıyla (lv'siz de), /24 bloğunkinden ayrı; ipucu birimin adıyla, /24 demez`, w6 && w6 === w60 && w6 !== w4 && !/^ev_/.test(w6) && tp.includes(W.b64) && !/\/24/.test(tp), w6 + ' | ' + w4 + ' | ' + tp); }
  // geniş ağ bildirimi: lv ile de, lv'siz (sayaçtan gelen eski satır; genişlikten) de kendi adıyla — rozet ve Kontrol edilecekler etiketi aynı
  const ww = AG.evName({ type: 'warnpfx', cidr: '198.16.0.0/12', lv: 'wid' }), w0 = AG.evName({ type: 'warnpfx', cidr: '198.16.0.0/12' }), wp = AG.evName({ type: 'warnpfx', cidr: '198.18.16.0/20', lv: 'pfx' });
  chk(`${lang}: geniş ağ bildirimi kendi adıyla (lv'siz de), aralık bildiriminden ayrı`, ww === w0 && ww !== wp && AG.rvLabel({ type: 'warnpfx', cidr: '198.16.0.0/12' }) === ww, `${ww} | ${w0} | ${wp}`);
  // menü: geniş ağın ban etiketi ve ipucu; /16'dan geniş duyurulan aralığın ipucu "/16'nın tamamını kapatmadan" demez
  const bw = AG.MI.banpfx('198.16.0.0/12', 'wid'), bp = AG.MI.banpfx('198.16.0.0/12'), bn = AG.MI.banpfx('198.18.16.0/20');
  chk(`${lang}: geniş ağın ban etiketi duyurulan aralığınkinden ayrı`, bw.label !== bp.label && bw.label.toLowerCase().includes(W.wid), `${bw.label} | ${bp.label}`);
  chk(`${lang}: /16'dan geniş hedefin ipucu dar aralık ipucuyla aynı değil`, /title="([^"]*)"/.exec(bp.attrs)[1] !== /title="([^"]*)"/.exec(bn.attrs)[1].replace(/[\d.,]+/, 'X') && !/\/16(&#39;|')n[ıi]n tamamını kapatmadan|instead of the whole \/16/.test(bp.attrs + bw.attrs), bp.attrs);
  // izleme eylemlerinin hedefi: aralıkta CIDR'in kendisi, blokta önek + .0/24
  chk(`${lang}: izleme eylemi hedefi aralıkta CIDR, blokta /24`, AG.miTarget(AG.MI.rewatch('198.18.16.0/20')) === '198.18.16.0/20' && AG.miTarget(AG.MI.forget('198.18.16.0/20')) === '198.18.16.0/20' &&
    AG.miTarget(AG.MI.rewatch('198.51.100')) === '198.51.100.0/24', AG.miTarget(AG.MI.rewatch('198.18.16.0/20')));
  // blok bildirimi (1.16.9: blokta "Bildir" seçilince) kendi adıyla — aralık bildiriminin adını taşımaz; lv'siz de (genişlikten)
  const wb = AG.evName({ type: 'warnpfx', cidr: '198.51.100.0/24', lv: 'b24' }), wb0 = AG.evName({ type: 'warnpfx', cidr: '198.51.100.0/24' }), wpx = AG.evName({ type: 'warnpfx', cidr: '198.18.16.0/20', lv: 'pfx' });
  chk(`${lang}: blok bildirimi kendi adıyla (lv'siz de), aralık bildiriminden ayrı; Kontrol edilecekler etiketi aynı`, wb && wb === wb0 && wb !== wpx && !/^ev_/.test(wb) &&
    AG.rvLabel({ type: 'warnpfx', cidr: '198.51.100.0/24', lv: 'b24' }) === wb, wb + ' / ' + wb0 + ' / ' + wpx);
  { const tp = AG.evTip(AG.evKey({ type: 'warnpfx', cidr: '198.51.100.0/24', lv: 'b24' }), { type: 'warnpfx', cidr: '198.51.100.0/24', lv: 'b24' });
    chk(`${lang}: blok bildirimi ipucu var, yer tutucusuz, aralığı anmaz`, tp && !/\{\d\}|^evh_/.test(tp) && !/duyurulan aralık|announced range/i.test(tp), tp); }
  // izlenen aralığın kuralı: satırın taşıdığı hücreye göre dört ayrı cümle (koşulsuz tek cümle yok)
  const R = [AG.watchRuleR({}), AG.watchRuleR({ lv: 'pfx', path: 'all', rep: 2, dnd: true, auto: false, k: 1 }), AG.watchRuleR({ lv: 'pfx', path: 'all', rep: 0, dnd: false, auto: true, k: 1 }),
    AG.watchRuleR({ lv: 'n16', path: 'slow', rep: 3, dnd: true, auto: true, k: 2 })];
  chk(`${lang}: izlenen aralığın kuralı ayar durumuna göre dört ayrı cümle, yer tutucusuz`, new Set(R).size === 4 && R.every(x => x && !/\{\d\}|^wr_/.test(x)) && /3/.test(R[3]) && /2/.test(R[3]), JSON.stringify(R));
}
// KURAL CÜMLESİ VE SOLUK HÜCRE — HER SEVİYEDE AYNI KURUCU (1.16.8): blok da hücrenin ayarlarından (ban türü, süre, izleme, tekrar, işaret)
// okur. Önce bloğun üç sabit cümlesi vardı: kalıcı tekil yolu hep "kalıcı banlanır" diyordu, geçici yolların ban türü seçilemiyordu
(function () {
  if (!AG.rSentence || !AG.ldOff) { chk('kural cümlesi işlevleri var (rSentence, ldOff)', false); return; }
  const LV = ['B24', 'PFX', 'N16', 'WID'], PT = ['PERM', 'SAME', 'SLOW', 'ALL'];
  function mk(over) {
    const sch = {}, val = {};
    for (const L of LV) for (const P of PT) {
      const base = { ON: '1', N: '3', BAN: P === 'PERM' && L === 'B24' ? 'perm' : 'temp', DUR: '6', WATCH: '180', REP: '2', DND: '1' };
      if (L !== 'B24') { base.SUB = '2'; base.ACT = 'ban'; }
      if (P === 'SLOW') base.WIN = '72'; if (L === 'B24' && P === 'PERM') { base.WIN = '30'; base.DNDN = '5'; }
      for (const F in base) { sch['RULE_' + L + '_' + P + '_' + F] = { t: 1 }; val['RULE_' + L + '_' + P + '_' + F] = base[F]; }
    }
    Object.assign(val, over || {});
    return { schema: sch, values: val, defaults: val, rule: { lv: LV, pt: PT, fd: ['ON', 'N', 'SUB', 'WIN', 'ACT', 'BAN', 'DUR', 'WATCH', 'REP', 'DND', 'DNDN'] }, tblk: {} };
  }
  for (const lang of ['tr', 'en']) {
    AG.set({ config: {}, groups: [], pending: [], review: [], ignored: [] }, lang);
    const TEMP = AG.t('sm_r_temp', 'X').replace(/<[^>]+>/g, '').replace('X', '').trim(), PERM = AG.t('sm_r_perm', '').trim();
    AG.cfg(mk());
    for (const L of LV) for (const P of PT) {
      const x = AG.rSentence(L, P).replace(/<[^>]+>/g, '');
      chk(`${lang}: kural cümlesi ${L} × ${P}: dolu, yer tutucusuz`, x.length > 20 && !/\{\d\}|undefined|^sm_/.test(x), x);
    }
    const txt = (L, P) => AG.rSentence(L, P).replace(/<[^>]+>/g, '');
    chk(`${lang}: blok · kalıcı tekil yolu varsayılanla kalıcı ban der`, txt('B24', 'PERM').includes(PERM) && !txt('B24', 'PERM').includes(TEMP), txt('B24', 'PERM'));
    chk(`${lang}: blok · aynı anda yolu varsayılanla geçici ban der`, txt('B24', 'SAME').includes(TEMP), txt('B24', 'SAME'));
    AG.cfg(mk({ RULE_B24_PERM_BAN: 'temp', RULE_B24_SAME_BAN: 'perm' }));
    chk(`${lang}: blok · kalıcı tekil yolunda geçici ban seçilince cümle geçici banı ve izlemeyi söyler`, txt('B24', 'PERM').includes(TEMP) && !txt('B24', 'PERM').includes(PERM + ';'), txt('B24', 'PERM'));
    chk(`${lang}: blok · aynı anda yolunda kalıcı ban seçilince cümle kalıcı banı söyler`, txt('B24', 'SAME').includes(PERM.split(' ')[0]) && !txt('B24', 'SAME').includes(TEMP), txt('B24', 'SAME'));
    // soluk hücre: aynı kural her seviyede
    const off = (k) => AG.ldOff(k);
    chk(`${lang}: soluk hücre: blokta geçici ban seçiliyken süre / izleme / tekrar kullanılır, silinmez eşiği kullanılmaz`,
      !off('RULE_B24_PERM_DUR') && !off('RULE_B24_PERM_WATCH') && !off('RULE_B24_PERM_REP') && off('RULE_B24_PERM_DNDN') && !off('RULE_B24_PERM_DND'));
    chk(`${lang}: soluk hücre: blokta kalıcı ban seçiliyken süre / izleme / tekrar kullanılmaz; işaret hücrenin silinmez ayarından`,
      off('RULE_B24_SAME_DUR') && off('RULE_B24_SAME_WATCH') && off('RULE_B24_SAME_REP') && !off('RULE_B24_SAME_DND'));
    AG.cfg(mk());
    chk(`${lang}: soluk hücre: bloğun kalıcı tekil yolu kalıcı banlarken silinmez eşiği kullanılır, silinmez işareti ve geçici ban ayarları kullanılmaz`,
      !off('RULE_B24_PERM_DNDN') && off('RULE_B24_PERM_DND') && off('RULE_B24_PERM_DUR') && off('RULE_B24_PERM_REP'));
    chk(`${lang}: soluk hücre: üst seviyede aynı kural (geçici banda süre ve izleme; tekrar kapalıyken işaret kullanılmaz)`,
      !off('RULE_PFX_ALL_DUR') && !off('RULE_PFX_ALL_WATCH') && !off('RULE_PFX_ALL_DND') && (AG.cfg(mk({ RULE_PFX_ALL_REP: '0' })), off('RULE_PFX_ALL_DND')));
    // izleme kuralı: blok da satırın taşıdığı hücreden
    const wb = AG.watchRuleR({ lv: 'b24', path: 'slow', rep: 5, dnd: true, auto: true, k: 3 });
    chk(`${lang}: izlenen bloğun kuralı da satırın hücresinden (seviye · yol adı, tekrar sayısı, zincir)`, /5/.test(wb) && /3/.test(wb) && wb.includes(AG.t('rl_B24')) && wb.includes(AG.t('rp_SLOW')), wb);
  }
})();
// IPv6 ÜST SEVİYELER (1.19.13, V7b): site (/56), ağ (/48), duyurulan aralık — yalnız bildirir. Her birinin adı ayrı (IPv4 aralığından ve IPv6
// bloktan da), tür genişlikten de bulunur, bildirim rozeti kendi adıyla ve ipucu birimin adını taşır; kural cümlesi (ACT ayarı yok) "bildirilir"
// der, ban demez; panelin seviye kimliği PFX6 motorun RULE6_PFX_* ayarına çevrilir (IPv4'ün RULE_PFX_*'i ile karışmaz)
(function () {
  const U6 = [{ c: '2001:db8:20::/56', lv: 's56' }, { c: '2001:db8:20::/48', lv: 'n48' }, { c: '2001:db8::/32', lv: 'pfx6' }];
  for (const lang of ['tr', 'en']) {
    AG.set({ config: {}, groups: [], pending: [], review: [], ignored: [] }, lang);
    const names = U6.map(u => AG.uW(u.lv)).concat([AG.uW('pfx'), AG.uW('b64'), AG.uW('n16')]);
    chk(`${lang}: IPv6 üst birimlerin adı ayrı ve dolu`, new Set(names).size === names.length && names.every(x => x && !/^u_/.test(x)), JSON.stringify(names));
    for (const u of U6) {
      chk(`${lang}: IPv6 tür genişlikten de bulunur (${u.c})`, AG.uLv(u.c) === u.lv && AG.uLv(u.c, u.lv) === u.lv, AG.uLv(u.c));
      const e = { type: 'warnpfx', cidr: u.c, lv: u.lv, path: 'all', n: 3, u: 2 }, k = AG.evKey(e), nm = AG.evName(e), tip = AG.evTip(k, e);
      chk(`${lang}: şüpheli ${u.lv}: rozet kendi adıyla (IPv4 aralığınınkinden ve IPv6 bloğunkinden ayrı), ipucu birimin adıyla`, nm && !/^ev_/.test(nm) &&
        nm !== AG.evName({ type: 'warnpfx', cidr: '198.18.16.0/20', lv: 'pfx' }) && nm !== AG.evName({ type: 'warnpfx', cidr: '2001:db8:5:1::/64', lv: 'b64' }) &&
        tip && tip.includes(AG.uW(u.lv)) && !/\{\d\}/.test(tip) && !/\/24/.test(tip), nm + ' | ' + tip);
    }
    // 1.19.17 (V7c): üst seviyeler de banlar — otomatik ban / geçici ban / kalıcıya alma rozeti birimin adıyla (aralık metni, /24 demez)
    for (const u of U6) for (const ty of ['add24', 'temp24', 'promote']) {
      const e = { type: ty, cidr: u.c, lv: u.lv, path: 'all', n: 3, u: 2 }, k = AG.evKey(e), nm = AG.evName(e), tip = AG.evTip(k, e);
      chk(`${lang}: ${ty} × ${u.lv}: rozet ve ipucu birimin adıyla`, nm && !/^ev_/.test(nm) && tip && tip.includes(AG.uW(u.lv)) && !/\{\d\}/.test(tip) && !/\/24/.test(tip), nm + ' | ' + tip);
    }
    // H25 (1.19.17): sunucunun adresini içeren birimin sayım satırı sonucu değil "bildirilmez, banlanmaz" der (motorun "self"i)
    if (AG.lvPaths) {
      const a = AG.lvPaths('s56', [{ p: 'all', n: 3, t: 3, r: 2, u: 3, su: 2, hit: 1, self: 1 }]).replace(/<[^>]+>/g, ' ').replace(/&#39;/g, "'");
      const b = AG.lvPaths('s56', [{ p: 'all', n: 3, t: 3, r: 2, u: 3, su: 2, hit: 1 }]).replace(/<[^>]+>/g, ' ').replace(/&#39;/g, "'");
      const w = AG.lvPaths('s56', [{ p: 'all', n: 3, t: 3, r: 1, u: 3, su: 2, hit: 1, self: 1 }]).replace(/<[^>]+>/g, ' ').replace(/&#39;/g, "'");
      const S1 = AG.t('lvt_rself1'), S2 = AG.t('lvt_rself2');
      // kipine göre tek söz: ban kipinde "banlanmaz", Bildir kipinde "bildirilmez" (ikisi birden değil)
      chk(`${lang}: sayım satırı sunucunun adresini içeren birimde kipine göre "banlanmaz" / "bildirilmez" der, eşik doldu / sonuç demez`,
        S1 && S2 && S1 !== S2 && a.includes(S2) && !a.includes(S1) && w.includes(S1) && !w.includes(S2) && !a.includes(AG.t('lvt_hit')) && !a.includes(AG.t('lvt_r2')) &&
        !w.includes(AG.t('lvt_r1')) && b.includes(AG.t('lvt_r2')) && !b.includes(S1) && !b.includes(S2), a + ' | ' + w + ' | ' + b);
    } else chk(`${lang}: lvPaths yok`, false);
    if (!AG.rSentence || !AG.cfg) continue;
    const sch = {}, val = {}, LV6 = ['S56', 'N48', 'PFX'];
    for (const L of LV6) for (const F of ['ON', 'N', 'SUB', 'WIN', 'ACT', 'BAN', 'DUR', 'WATCH', 'REP', 'DND']) { sch['RULE6_' + L + '_ALL_' + F] = { t: 1 }; val['RULE6_' + L + '_ALL_' + F] = { ON: '1', N: '3', SUB: '2', WIN: '7', ACT: 'warn', BAN: 'temp', DUR: 'csf', WATCH: '180', REP: '0', DND: '0' }[F]; }
    sch.RULE_PFX_ALL_ON = { t: 1 }; val.RULE_PFX_ALL_ON = '0';
    AG.cfg({ schema: sch, values: val, defaults: val, rule: { lv: ['PFX'], pt: ['ALL'], fd: ['ON', 'N', 'SUB', 'WIN', 'ACT', 'BAN', 'DUR', 'WATCH', 'REP', 'DND', 'DNDN'] }, rule6: { on: 1, lv: ['B64'].concat(LV6), pt: ['ALL'] }, tblk: {} });
    const WARN = AG.t('sm_r_warn'), TEMP = AG.t('sm_r_temp', 'X').replace(/<[^>]+>/g, '').replace('X', '').trim();
    for (const L of ['S56', 'N48', 'PFX6']) {
      const x = AG.rSentence(L, 'ALL').replace(/<[^>]+>/g, '');
      chk(`${lang}: IPv6 ${L} kural cümlesi: dolu, "bildirilir", ban demez`, x.length > 20 && !/\{\d\}|undefined|^sm_/.test(x) && x.includes(WARN) && !x.includes(TEMP), x);
    }
    // "Otomatik banla" seçilince (V7c) cümle geçici ban + izleme der, ban ayarları soluk değil
    const vb = Object.assign({}, val); for (const L of LV6) vb['RULE6_' + L + '_ALL_ACT'] = 'ban';
    AG.cfg({ schema: sch, values: vb, defaults: vb, rule: { lv: ['PFX'], pt: ['ALL'], fd: ['ON', 'N', 'SUB', 'WIN', 'ACT', 'BAN', 'DUR', 'WATCH', 'REP', 'DND', 'DNDN'] }, rule6: { on: 1, lv: ['B64'].concat(LV6), pt: ['ALL'] }, tblk: {} });
    for (const L of ['S56', 'N48', 'PFX6']) {
      const x = AG.rSentence(L, 'ALL').replace(/<[^>]+>/g, ''), M = L === 'PFX6' ? 'PFX' : L;
      chk(`${lang}: IPv6 ${L} ban kipinde cümle geçici ban der, ban ayarları kullanılır`, x.includes(TEMP) && !x.includes(WARN) && !AG.ldOff('RULE6_' + M + '_ALL_BAN') && !AG.ldOff('RULE6_' + M + '_ALL_WATCH'), x);
    }
  }
})();
console.log(F ? `DÜŞTÜ: birim türü ${F} / ${N} denetimde eksik ya da yanlış` : `GEÇTİ: birim türü ${N} denetim (4 tür × olay, ban türü, menü, izleme kuralı; TR + EN)`);
process.exit(F ? 1 : 0);
