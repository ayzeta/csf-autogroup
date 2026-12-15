// Aralık kartının port satırı metni (portGroupLine): ag.js'yi gerçek koduyla yükler (render.js'teki DOM taklidi) ve
// --inside çıktısından gruplanan satırları denetler. calistir.sh çağırır: node portline.js <ag.js> < inport.json
// Kurallar: portlar bir kez yazılır (adı çıkmayan port "port N" diye yazıldıysa ham liste ayrıca parantezde yinelenmez);
// her port bir servis adına girdiyse ham liste parantezde; lfd yorumunda IP ve ülke kalkar, tarih gün olarak.
const fs = require('fs');
let src = fs.readFileSync(process.argv[2], 'utf8');
const tail = src.lastIndexOf('})();');
src = src.slice(0, tail) + 'globalThis.__AG = { set: function (s, l) { S = s; LANG = l || \'tr\'; }, portGroups: portGroups, portGroupLine: portGroupLine, portCovGroups: portCovGroups, whyText: whyText, portWhy: portWhy, stampKey: stampKey, ignTxt: ignTxt, dayStr: dayStr, verdict: verdict, selNorm: selNorm };\n' + src.slice(tail);
const el = () => new Proxy(function () {}, { get: (t, k) => k === 'length' ? 0 : k === Symbol.toPrimitive ? () => '' : el(), apply: () => el(), set: () => true });
globalThis.window = { AG_BOOT: {}, addEventListener() {}, location: { search: '' }, matchMedia: () => ({ matches: false, addEventListener() {} }) };
globalThis.document = { getElementById: () => el(), querySelector: () => el(), querySelectorAll: () => [], addEventListener() {}, createElement: el, body: el(), documentElement: el(), hidden: true };
globalThis.location = window.location; globalThis.addEventListener = () => {};
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.navigator = { language: 'tr' };
globalThis.fetch = () => new Promise(() => {});
globalThis.setInterval = () => 0; globalThis.setTimeout = () => 0;
try { new Function(src)(); } catch (e) { console.error('yükleme hatası:', e.message); process.exit(1); }
// Servis portları motordan gelir (durum JSON svcp / svcpu; T-2 1.15.148, panelin kendi tablosu yok): lin gibi Exim'i 26'da da dinleyen
// sunucu ve motorun varsayılanı (25, 465, 587) ayrı sınanır. Değerler motorun svc_ports / svc_wudp çıktısıyla aynı
const SVCP = { web: '80,443', ssh: '22', ftp: '21', cp: '2077,2078,2079,2080,2082,2083,2086,2087,2095,2096', mread: '110,143,993,995', dns: '53',
  min: '25', sync: '465,587,110,995,143,993', mout: '25', wout: '80,443' };
const SRV26 = { svcp: Object.assign({}, SVCP, { smtp: '25,26,465,587' }), svcpu: { web: '443', dns: '53' }, svclu: { dns: '53' } };
const SRVDEF = { svcp: Object.assign({}, SVCP, { smtp: '25,465,587' }), svcpu: { web: '443', dns: '53' }, svclu: { dns: '53' } };
const AG = globalThis.__AG; AG.set(SRV26, 'tr');
const d = JSON.parse(fs.readFileSync(0, 'utf8'));
if (process.argv[3] === 'ip') {   // IP kartı (--lookup): port satırları adres + yön başına bir grup; sonuç kutusunda adres bir kez
  const strip = h => h.replace(/<[^>]+>/g, '').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
  const pc = (d.covers || []).filter(c => c.kind === 'port' && !c.own);
  const G = AG.portCovGroups(d.covers), v = strip(AG.verdict(d, 99)), bad = [];
  if (pc.length < 2) bad.push('test verisi: adresin en az iki port satırı beklenirdi (' + pc.length + ')');
  if (G.length !== 1) bad.push('grup sayısı ' + G.length + ' (beklenen 1)');
  else {
    if (G[0].name !== 'Posta gönderme (SMTP)') bad.push('grup adı (Exim 25, 26, 465, 587): ' + G[0].name);
    AG.set(SRVDEF, 'tr'); const g2 = AG.portCovGroups(d.covers); AG.set(SRV26, 'tr');
    if (g2[0].name !== 'Posta gönderme (SMTP), port 26') bad.push('grup adı (varsayılan portlu sunucu): ' + g2[0].name);
    if (G[0].lines.length !== pc.length) bad.push('ham satır sayısı ' + G[0].lines.length + ' / ' + pc.length);
    const w = AG.portWhy(G[0].cm); if (w.why !== 'AUTHRELAY limit exceeded' || w.dt !== '26 Haz 2026') bad.push('sebep/tarih: ' + JSON.stringify(w));
  }
  const n = (v.match(/151\.80\.7\.44/g) || []).length;
  if (n !== 1) bad.push('sonuç kutusunda adres ' + n + ' kez: ' + v);
  if (bad.length) { console.error(bad.join('\n') + '\n' + JSON.stringify(d.covers)); process.exit(1); }
  process.exit(0);
}
const txt = AG.portGroups(d).map(g => AG.portGroupLine(g).replace(/<[^>]+>/g, '').replace(/&quot;/g, '"').replace(/&amp;/g, '&'));
const bad = [];
const a = txt.find(s => s.startsWith('151.80.7.44 ')), b = txt.find(s => s.startsWith('151.80.7.45 '));
// sunucudaki AUTHRELAY biçimi (her SMTP portu ayrı satır): hepsi Exim'in portu → servis adı + ham liste parantezde
if (!a || a !== '151.80.7.44 · Posta gönderme (SMTP) (25, 26, 465, 587) · AUTHRELAY limit exceeded · 26 Haz 2026') bad.push('AUTHRELAY satırı: ' + a);
// varsayılan portlu sunucuda 26 servise girmez: "port 26" bir kez, ham liste yinelenmez
AG.set(SRVDEF, 'tr');
const a2 = AG.portGroups(d).map(g => AG.portGroupLine(g).replace(/<[^>]+>/g, '')).find(s => s.startsWith('151.80.7.44 '));
AG.set(SRV26, 'tr');
if (a2 !== '151.80.7.44 · Posta gönderme (SMTP), port 26 · AUTHRELAY limit exceeded · 26 Haz 2026') bad.push('AUTHRELAY satırı (varsayılan portlar): ' + a2);
// SEBEP METNİ tek işlev (1.16.70, aile B): ham csf.deny yorumu ile motorun kısa sebebi aynı yazıya çıkar. Tekrar banın ham satırı motorun
// cümlesiyle (M_PERMB) aynı; önce yalnız "Tekrar ban (PERMBLOCK)" yazıyordu
[['lfd: (PERMBLOCK) 198.51.100.7 (US/United States/-) has had more than 3 temp blocks in the last 86400 secs - Sat Sep 26 12:00:00 2026',
  'Tekrar ban (PERMBLOCK): son 1 gün içinde en az 4 geçici ban aldı, kalıcıya alındı'],
 ['(PERMBLOCK) 198.51.100.7 (US/United States/-) has had more than 3 temp blocks in the last 5400 secs', 'Tekrar ban (PERMBLOCK): son 1 sa 30 dk içinde en az 4 geçici ban aldı, kalıcıya alındı'],
 ['lfd: 151.80.7.44 (TR/Turkey/-) AUTHRELAY limit exceeded - Fri Jun 26 13:32:31 2026', 'AUTHRELAY limit exceeded'],
 ['lfd - (sshd) Failed SSH login', '(sshd) Failed SSH login'],
 ['csf_autogroup: elle tekil ban (root) - do not delete', 'elle tekil ban (root)'],
 ['Tekrar ban (PERMBLOCK): son 1 gün içinde en az 4 geçici ban aldı, kalıcıya alındı', 'Tekrar ban (PERMBLOCK): son 1 gün içinde en az 4 geçici ban aldı, kalıcıya alındı'],
 // 1.16.71: kayda eski sürümün süre biçimiyle geçmiş cümle (1.16.43 öncesi "72 saat", "90 dakika", "72 hour(s)") bugünkü biçimde
 ['Tekrar ban (PERMBLOCK): son 72 saat içinde en az 4 geçici ban aldı, kalıcıya alındı', 'Tekrar ban (PERMBLOCK): son 3 gün içinde en az 4 geçici ban aldı, kalıcıya alındı'],
 ['Tekrar ban (PERMBLOCK): son 90 dakika içinde en az 4 geçici ban aldı, kalıcıya alındı - 172.94.9.0/24 kaldırılınca geri yüklendi',
  'Tekrar ban (PERMBLOCK): son 1 sa 30 dk içinde en az 4 geçici ban aldı, kalıcıya alındı - 172.94.9.0/24 kaldırılınca geri yüklendi'],
 ['Repeat ban (PERMBLOCK): in the last 72 hour(s), at least 4 temp bans, made permanent', 'Repeat ban (PERMBLOCK): in the last 3 gün, at least 4 temp bans, made permanent']
].forEach(function (x) { const w = AG.whyText(x[0]); if (w !== x[1]) bad.push('whyText «' + x[0] + '» → «' + w + '» (beklenen «' + x[1] + '»)'); });
// ZAMAN BİÇİMİ (1.16.72, aile Z): sunucu saatli anahtar stamp biçiminde (başka yılda yıl da), susturma bitişi dayStr ile, süresiz aynen
(function () {
  const y = new Date().getFullYear(), k = String(y) + '1205142000', ko = String(y - 2) + '1205142000';
  [[AG.stampKey(k), '05.12 14:20'], [AG.stampKey(ko), '05.12.' + (y - 2) + ' 14:20'], [AG.stampKey('2026'), ''],
   [AG.ignTxt('198.51.100.0/24 → 2026-12-17'), '198.51.100.0/24 → ' + AG.dayStr('2026-12-17')], [AG.ignTxt('198.51.100.7 → süresiz'), '198.51.100.7 → süresiz']
  ].forEach(function (x) { if (x[0] !== x[1]) bad.push('zaman biçimi «' + x[0] + '» (beklenen «' + x[1] + '»)'); });
  if (/^\d{4}-/.test(AG.dayStr('2026-12-17'))) bad.push('dayStr ham ISO döndürdü');
})();
// eski kayıtlı seçim (min 25 + sync 465/587/IMAP/POP; 1.15.70 öncesi) yeni çiplere aynı portlarla: 26'lı sunucuda SMTP tam değil
// (eski ban 26'yı kapatmıyordu) → portlar "Başka portlar"da; varsayılan sunucuda iki servis. Eski anahtar yoksa dokunulmaz.
const js = o => JSON.stringify([Object.keys(o.sel).sort(), o.extra]);
const n26 = js(AG.selNorm('min,sync,mout', '8080')); AG.set(SRVDEF, 'tr'); const n0 = js(AG.selNorm('min,sync', '')); const n1 = js(AG.selNorm('web,ssh', '25')); AG.set(SRV26, 'tr');
if (n26 !== JSON.stringify([['mout', 'mread'], '25,465,587,8080'])) bad.push('eski seçim (26\'lı sunucu): ' + n26);
if (n0 !== JSON.stringify([['mread', 'smtp'], ''])) bad.push('eski seçim (varsayılan): ' + n0);
if (n1 !== JSON.stringify([['ssh', 'web'], '25'])) bad.push('yeni seçim değişmemeli: ' + n1);
if (!b || !/^151\.80\.7\.45 · SSH \(22\) · elle "ofis" \\ deneme$/.test(b)) bad.push('SSH satırı (her port adlı → parantezde ham liste): ' + b);
if (bad.length) { console.error(bad.join('\n') + '\n' + JSON.stringify(txt)); process.exit(1); }
