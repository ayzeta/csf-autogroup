// BİRİM TÜRÜ bekçisi (1.16.5): bir birim blok (/24), duyurulan aralık, ağ (/16) ya da geniş ağ olabilir; her tür için rozet adı, rozet
// ipucu, ban türü ipucu, menü etiketi ve izleme kuralı cümlesi VAR ve o türün adını taşıyor (başka türün adını taşımıyor). Önce aralığın
// kalıcıya alınması "izlenen blok", geniş ağ "duyurulan aralık / şüpheli aralık" görünüyor, IP kartında aralığın izleme düğmeleri
// çıkmıyordu (hedefe ".0/24" ekleniyordu). ag.js gerçek koduyla yüklenir. Kullanım: node birim-turu.js [ag.js]
const fs = require('fs'), path = require('path');
let src = fs.readFileSync(process.argv[2] || path.join(__dirname, '../../whm/assets/ag.js'), 'utf8');
const tail = src.lastIndexOf('})();');
src = src.slice(0, tail) + `globalThis.__AG = { set: function (s, l) { S = s; LANG = l; CLOCK = 0; }, evName: evName, evKey: evKey,
  evTip: typeof evTip === 'function' ? evTip : null, kindTip: typeof kindTip === 'function' ? kindTip : null, uLv: typeof uLv === 'function' ? uLv : null,
  uW: typeof uW === 'function' ? uW : null, watchRuleR: typeof watchRuleR === 'function' ? watchRuleR : null, MI: MI, miTarget: miTarget, rvLabel: rvLabel, t: t };\n` + src.slice(tail);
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
const U = [{ c: '198.51.100.0/24', lv: 'b24' }, { c: '198.18.16.0/20', lv: 'pfx' }, { c: '198.18.0.0/16', lv: 'n16' }, { c: '198.16.0.0/12', lv: 'wid' }];
// "blok" bir BİRİM olarak (blok banı, izlenen blok, the block …): aralık metninde geçmemeli. "bloktan / blocks" (alt birim sayımı) serbest
const BLK = { tr: /blok banı|izlenen blok|blok kalıcı|blok izlen|blokta \(/i, en: /block ban|watched block|the block /i };
for (const lang of ['tr', 'en']) {
  AG.set({ config: { widb: 12 }, groups: [], pending: [], review: [], ignored: [] }, lang);
  const W = {}; U.forEach(u => { W[u.lv] = AG.uW(u.lv); });
  chk(`${lang}: dört birimin adı ayrı ve dolu`, new Set(Object.values(W)).size === 4 && Object.values(W).every(x => x && !/^u_/.test(x)), JSON.stringify(W));
  for (const u of U) {
    chk(`${lang}: tür genişlikten de bulunur (${u.c})`, AG.uLv(u.c) === u.lv && AG.uLv(u.c, u.lv) === u.lv, AG.uLv(u.c));
    for (const ty of ['add24', 'temp24', 'promote']) {
      const e = { type: ty, cidr: u.c, n: 5 }; if (u.lv !== 'b24') { e.lv = u.lv; e.path = 'all'; }
      const k = AG.evKey(e), nm = AG.evName(e), tip = AG.evTip(k, e);
      chk(`${lang}: ${ty} × ${u.lv}: rozet adı var`, nm && !/^ev_/.test(nm), nm);
      chk(`${lang}: ${ty} × ${u.lv}: ipucu var, yer tutucusuz`, tip && !/\{\d\}/.test(tip), tip);
      if (u.lv !== 'b24') {
        chk(`${lang}: ${ty} × ${u.lv}: ipucu birimin adını taşır`, tip.includes(W[u.lv]), tip);
        chk(`${lang}: ${ty} × ${u.lv}: ipucu "blok"u birim diye anmaz`, !BLK[lang].test(tip), tip);
      }
    }
    for (const kind of ['perm', 'temp', 'promoted']) {
      const tip = AG.kindTip({ cidr: u.c, kind });
      chk(`${lang}: ban türü ${kind} × ${u.lv}: ipucu var`, tip && !/^kind_/.test(tip) && !/\{\d\}/.test(tip), tip);
      if (u.lv !== 'b24') chk(`${lang}: ban türü ${kind} × ${u.lv}: birimin adı, "blok" yok`, tip.includes(W[u.lv]) && !BLK[lang].test(tip), tip);
    }
  }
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
  // izlenen aralığın kuralı: satırın taşıdığı hücreye göre dört ayrı cümle (koşulsuz tek cümle yok)
  const R = [AG.watchRuleR({}), AG.watchRuleR({ lv: 'pfx', path: 'all', rep: 2, dnd: true, auto: false, k: 1 }), AG.watchRuleR({ lv: 'pfx', path: 'all', rep: 0, dnd: false, auto: true, k: 1 }),
    AG.watchRuleR({ lv: 'n16', path: 'slow', rep: 3, dnd: true, auto: true, k: 2 })];
  chk(`${lang}: izlenen aralığın kuralı ayar durumuna göre dört ayrı cümle, yer tutucusuz`, new Set(R).size === 4 && R.every(x => x && !/\{\d\}|^wr_/.test(x)) && /3/.test(R[3]) && /2/.test(R[3]), JSON.stringify(R));
}
console.log(F ? `DÜŞTÜ: birim türü ${F} / ${N} denetimde eksik ya da yanlış` : `GEÇTİ: birim türü ${N} denetim (4 tür × olay, ban türü, menü, izleme kuralı; TR + EN)`);
process.exit(F ? 1 : 0);
