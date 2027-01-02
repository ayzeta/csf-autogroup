// Arayüz testi (tests/arayuz/calistir.sh çağırır): node tarayici.js <url> [görüntü dizini]
// Playwright ile başsız Chromium: sekmeler, genişlikler, IP kartları, menüler, Yoksay akışı. Her denetim bir satır.
const { chromium } = require('playwright');
const [URL, OUT = ''] = process.argv.slice(2);
const KB = /Kalıcı tekil ban\s*2 \/ 3\s*kalıcı banlar[\s\S]*farklı IP\s*1 \/ 3\s*geçici banlar/;   // kural sayımı tablosu (1.16.62): sayılan · sayı / eşik · eşik dolunca
let N = 0, F = 0;
function check(name, ok, info) { N++; if (!ok) F++; console.log(`  ${ok ? '✓' : '✗'} ${name}${info ? ' → ' + info : ''}`); }
let V6CSF = 1;   // durum cevabına eklenen IPv6 kayıtlarında CSF'in IPV6 ayarı (IPv6 satırları ana listelerde, 1.19.8)
let V6N = 0;     // 0 değilse durum cevabının v6.n'i (toplam; satır sınırı aşılmış hâl, 1.19.10)
async function ready(page) {
  await page.waitForFunction(() => { const a = document.getElementById('ag-app'); return a && a.getAttribute('aria-busy') !== 'true'; }, null, { timeout: 90000 });
  await page.waitForTimeout(600);
}
// Tıklanan her öğe tıklanabilir görünmeli: kenarlık, zemin ya da alt çizgi (simge düğmesi hariç). Kabul edilen kalıplar:
// sıralanan tablo başlığı, zeminli çip grubu (sekme gibi), üzerine gelince renklenen satır / döşeme, simge düğmesi.
const KURAL = `window.agHizaKayik = function (root) {
  // sütun başlığı ile hücreleri aynı hizada (sağa yaslı başlık, sola yaslı içerik okuyanı şaşırtır)
  const out = [];
  Array.from(root.querySelectorAll('table')).filter(tb => tb.offsetWidth > 0).forEach(tb => {
    const th = Array.from(tb.querySelectorAll('thead th')), tr = tb.querySelector('tbody tr'); if (!th.length || !tr) return;
    const td = Array.from(tr.children);
    th.forEach((h, i) => { const c = td[i]; if (!c || !h.offsetWidth || !c.textContent.trim()) return;
      const a = getComputedStyle(h).textAlign, b = getComputedStyle(c).textAlign;
      const n = x => (x === 'start' ? 'left' : x === 'end' ? 'right' : x);
      if (n(a) !== n(b)) out.push((tb.className || 'table') + ': ' + h.textContent.trim() + ' (' + n(a) + ' / ' + n(b) + ')'); });
  });
  return out;
};
window.agIpBagsiz = function (root) {
  // metinde geçen her IP / aralık ve ASnnn kartını açmalı: tek başına yazan öğe de, cümle ya da rozet içindeki de (addrHtml).
  // Hariç: kartın / pencerenin başlığı ve kartın kendi adresi (.ag-addr-self), giriş kutuları, CSF satırı / komut çıktısı, örnek adres ("ör." / "e.g.").
  // 1.15.131 canlı: Geçmiş rozeti "X banının içinde", IP kartı seviye satırı, aralık kartı "Sağlayıcı banı (ASnnn)" düz yazıydı;
  // eski kural yalnız metni tümüyle IP olan öğeye bakıyordu.
  const re = /\\b\\d{1,3}(\\.\\d{1,3}){3}(\\/\\d{1,2})?\\b|\\bAS\\d{3,}\\b/;
  const out = [], tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = tw.nextNode())) {
    const s = n.nodeValue, p = n.parentElement;
    if (!p || !p.offsetWidth || !re.test(s) || /ör\\.|e\\.g\\./.test(s)) continue;
    if (p.closest('[data-ip], [data-act], a, button, input, textarea, select, option, pre, code, .ag-mono, .ag-out, .ag-target, .ag-addr-self, .ag-drawer-h, .ag-title, .ag-modal h3, .ag-srcd-h')) continue;   // başlıklar: sunucu adı, pencerenin konusu
    out.push((p.className || p.tagName) + ': ' + s.trim().slice(0, 70));
  }
  return out;
};
window.agGorunmez = function (root) {
  function saydam(c) { return !c || c === 'transparent' || /rgba\\(.*,\\s*0\\)$/.test(c); }
  return Array.from(root.querySelectorAll('[data-ip],[data-act],[data-dr],button,a')).filter(e => {
    const r = e.getBoundingClientRect(); if (!r.width || !r.height) return false;
    if (e.closest('.ag-tabs') || e.matches('input,select,textarea,label,summary')) return false;
    if (e.matches('.ag-th, .ag-chips:not(.ag-icwrap) > .ag-chip, .ag-ev.clickable, .ag-tile-m, .ag-lay-i, .ag-tile-ed, .ag-iconbtn, .ag-menu-i, .ag-setnav-i, .ag-x')) return false;
    const cs = getComputedStyle(e);
    if (!e.textContent.trim() && e.querySelector('svg')) return false;
    if (/underline/.test(cs.textDecorationLine)) return false;
    if (['Top', 'Right', 'Bottom', 'Left'].some(s => parseFloat(cs['border' + s + 'Width']) > 0 && !saydam(cs['border' + s + 'Color']))) return false;
    if (!saydam(cs.backgroundColor) && cs.backgroundColor !== 'rgb(255, 255, 255)') return false;
    return true;
  }).map(e => (typeof e.className === 'string' && e.className ? e.className : e.tagName) + ': ' + e.textContent.trim().replace(/\\s+/g, ' ').slice(0, 30));
};
window.agUlkeTekrar = function (root) {
  // ülke rozetinin (US) yanındaki metin aynı kodu yeniden yazmaz ("Amazon.com, Inc., US US" gibi)
  return Array.from(root.querySelectorAll('.ag-flag')).filter(f => f.offsetWidth > 0).map(f => {
    const cc = f.textContent.trim(), p = f.parentElement; if (!/^[A-Z]{2}$/.test(cc) || !p) return null;
    const s = Array.from(p.childNodes).filter(n => n !== f).map(n => n.textContent).join(' ');
    return new RegExp('(^|[^A-Za-z])' + cc + '($|[^A-Za-z])').test(s) ? cc + ': ' + p.textContent.replace(/\\s+/g, ' ').trim().slice(0, 60) : null;
  }).filter(Boolean);
};
// kardeş satır tutarlılığı ve dolgu (kullanıcının gözüyle bulduğu sınıflar, 2026-11-06): banlanabilen seviye (blok, ağ, sağlayıcı)
// banlı değilse düğmesi olur (yalnız Blok ve Ağ'da vardı); ülke rozeti yalnız Ülke satırında (Duyurulan aralık'ta da vardı);
// sıfır sayaç yazılmaz ("0/3"); bir cümle kapattığı servisi "açık" diye örneklemez
window.agKardes = function (root) {
  const R = [], self = /kendi adresi|own address/.test(root.innerText || '');   // sunucunun kendi IP'si: hiçbir seviye banlanmaz
  root.querySelectorAll('.ag-lv-t tbody tr').forEach(tr => {
    if (self) return;
    const c = tr.children, lab = (c[0] || {}).textContent.trim(), st = tr.querySelector('.ag-lv-st');
    // IPv6 kartında (data-fam=6; 1.19.9): birim satırı (Blok, Site, Ağ) banlı da izinli de değilse ban düğmesi taşır — CSF'te IPv6
    // kapalıyken (kart bunu yazar) ya da birimde sunucunun adresi varken (data-self) eylem yok
    const v6 = !!(root.closest('[data-fam="6"]') || root.querySelector('[data-fam="6"]')), v6off = v6 && /IPv6 kapalı|IPv6 is off/.test(root.innerText || '');
    if (v6 ? !v6off && /^(Blok|Block|Site|Ağ|Network)$/.test(lab) && st && !/\\b(perm|temp|part|ban|allow)\\b/.test(st.className) && !tr.hasAttribute('data-self') && !tr.querySelector('.ag-lv-act button')
           : /^(Blok|Block|Ağ|Network|Sağlayıcı|Provider)$/.test(lab) && st && !/\\b(ban|part)\\b/.test(st.className) && !tr.querySelector('.ag-lv-act button'))
      R.push(lab + ': banlı değil ama ban düğmesi yok');
    if (!/^(Ülke|Country)$/.test(lab) && c[1] && c[1].querySelector('.ag-flag')) R.push(lab + ': ülke rozeti ülke satırı dışında');
  });
  const tx = root.innerText || '';
  (tx.match(/(^|[^0-9.\\/])0\\/\\d+\\b[^\\n]{0,30}/g) || []).forEach(m => R.push('sıfır sayaç: ' + m.trim()));
  (tx.match(/[^.\\n]*kapalı[^.\\n]*\\.[^.\\n]*\\([^)\\n]*\\)\\s*açık/g) || []).forEach(s => {
    const kap = s.split('.')[0], ac = (s.match(/\\(([^)]*)\\)\\s*açık/) || [])[1] || '';
    ac.split(/[,…]/).map(x => x.trim()).filter(x => x && new RegExp('(^|[^A-Za-zçğıöşü])' + x + '($|[^A-Za-zçğıöşü])', 'i').test(kap)).forEach(x => R.push('çelişen cümle (' + x + ' hem kapalı hem açık): ' + s.trim().slice(0, 80)));
  });
  // "her IP bütün servislere ulaşabilir" diyen kart ayrıca tek tek servis saymaz (canlıda: banlı olmayan aralıkta "Aralığın geneline
  // açık: Web."); tek IP'nin kendi kısmi banı "aralık" demez
  // ban altında ihlal kaydı olan kart "ihlallerin hepsi kesiliyor" demez (gerçek CSF denemesinde tam banlı aralığın kartında ikisi birlikteydi)
  if (/Ban altında ihlal olarak işaretli|marked as Violation under a ban/i.test(tx) && /hepsi kesiliyor|Every violation above is cut/.test(tx)) R.push('ban altında ihlal kaydı varken "hepsi kesiliyor"');
  if (/bütün servislere ulaşabilir|can reach every service/.test(tx) && /geneline açık:|Open for the range as a whole:/.test(tx)) R.push('her şey açıkken ayrıca açık servis satırı');
  (tx.match(/Kısmi \\(bu IP\\)[^\\n]*\\n[^\\n]*\\n?[^\\n]*bu aralıktan[^\\n]*/g) || []).forEach(m => R.push('tek IP banı "aralık" diyor: ' + m.replace(/\\s+/g, ' ').slice(0, 80)));
  return R;
};
window.agBasliksiz = function (root) {
  return Array.from(root.querySelectorAll('table')).filter(tb => tb.offsetWidth > 0 && tb.querySelector('tbody tr'))
    .filter(tb => { const h = tb.querySelector('thead'); return !h || h.offsetHeight === 0; })
    .map(tb => (tb.className || 'table') + ': ' + (tb.querySelector('tbody tr').textContent || '').trim().slice(0, 25));
};
window.agKart = function () {
  const d = document.querySelector('.ag-drawer'); if (!d) return null;
  d.querySelectorAll('details').forEach(x => { x.open = true; });
  const kendi = ((d.querySelector('.ag-drawer-h h3') || {}).textContent || '').trim();
  const n = {}; d.querySelectorAll('[data-ip]').forEach(e => { const k = e.textContent.trim(); if (k !== kendi) n[k] = (n[k] || 0) + 1; });
  const say = {}; (d.querySelector('.ag-drawer-b') || d).textContent.replace(/(\\d+)\\s+(tekil|geçici|kalıcı)(?![a-zçğıöşü])/g, (m, x, w) => { (say[w] = say[w] || new Set()).add(x); return m; });
  return { kardes: window.agKardes(d), ulke: window.agUlkeTekrar(d), bas: window.agBasliksiz(d), ipb: window.agIpBagsiz(d), hiz: window.agHizaKayik(d), gor: window.agGorunmez(d), cok: Object.keys(n).filter(k => n[k] > 1).map(k => k + ' × ' + n[k]),
    celis: Object.keys(say).filter(w => say[w].size > 1).map(w => w + ': ' + Array.from(say[w]).join(' / ')) };
};`;
// sayfa yeniden çizilse de (veri geç geldi, yoklama) tıklama anında öğeyi yeniden bulur; page.$ tutamacı geçersiz kalıyordu
// ("Element is not attached to the DOM", ara sıra)
// Görünüm envanteri (G9; kullanıcı: "tablolar çeşit çeşit", "bu tarz tutarsızlıkları sen bul"): aynı görevdeki öğe (rol) her ekranda
// tek görünümde. Her ekran / kart taramasında rol başına görünüm imzası (yazı boyutu, kalınlık, büyük harf, harf aralığı, renk, yazı
// ailesi; düğmede yükseklik ve zemin) toplanır; sonda rol başına birden çok imza düşer, imzanın görüldüğü yerlerle. Boş öğe sayılmaz
// (başlık satırının sondaki boş hücresi yanlış fark üretiyordu). ROL_IST: bilinçli istisna (seçici → gerekçe)
// rol → seçici; renk ayrımı tür farkıdır (düğmede normal / birincil / kırmızı): düğmelerde yalnız boyut, kalınlık, yükseklik karşılaştırılır
const ROLES = {
  'liste / tablo başlığı': '.ag-thead .ag-th, table thead th',
  'tablo hücresi': '.ag-im-t tbody td, .ag-evm tbody td',
  'liste ana hücresi': '.ag-tbl > .ag-item > .ag-tr > .ag-td-main',
  'liste ikincil hücresi': '.ag-tbl > .ag-item > .ag-tr > .ag-td-why, .ag-tbl > .ag-item > .ag-tr > .ag-td-until',
  'liste zaman sütunu': '.ag-tbl > .ag-item > .ag-tr > .ag-when',
  'kart başlığı': '.ag-card-h h2',
  'kart açıklaması': '.ag-card-h .ag-hint',
  'bölüm başlığı': '.ag-drawer h4, .ag-fact-l',
  'bağlantı': '.ag-link',
  'adres bağlantısı': '.ag-cidr',
  'düğme': '.ag-btn:not(.ag-btn-sm)',
  'küçük düğme': '.ag-btn.ag-btn-sm',
  'kart altı metni': '.ag-pager > span',
  'boş durum': '.ag-empty',
};
// bilinçli istisnalar (seçici: gerekçe) — o rolde sayılmaz
const ROL_IST = {
  '.ag-td-why .ag-link, .ag-tile .ag-link, .ag-mode-hint .ag-link, .ag-warnbox .ag-link': 'cümle içi bağlantı: çevresindeki metnin boyutunu alır',
  '.ag-lookup .ag-btn': 'IP sorgula: yanındaki büyük arama kutusuyla aynı yükseklik (38 px)',
  '.ag-th.on': 'seçili sıralama sütununun başlığı koyu (durum; boyutu ve kalınlığı öteki başlıklarla aynı)',
  '.ag-pill .ag-cidr': 'dolu durum çipinin içindeki adres çipin yazı rengini alır (dolu rozet yazısı beyaz, 1.15.166; Şu an "1.2.0.0/16 banlı içinde")',
};

const INV = {};
// adres bağlantısı (IP / aralık) hiçbir yerde birden çok satıra bölünmez. 1.15.93'e kadar IP listesinde yandaki metin uzunsa
// (hedef listesi) telefonda adres "79 / .1 / 35 …" diye parçalanıyordu (canlıda kullanıcı gördü; tablo hücresinde "her yerden böl"
// vardı, adreste "bölünmez" yoktu). Her genişlikteki her taramada denetlenir
const BOLUNEN = [];
async function adresBol(page, ad) {
  const b = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-cidr, .ag-asn-x')).filter(e => e.offsetWidth > 0 && e.getClientRects().length > 1).map(e => e.textContent.trim()).slice(0, 3));
  b.forEach(x => { if (BOLUNEN.length < 8) BOLUNEN.push(ad + ' ‹' + x + '›'); });
}
// sonlu CSS canlandırmalarının bitmesini bekler (sonsuzlar — dönen simge, iskelet — beklenmez). Kaydet çubuğu ve pencereler
// scale(.97)'den açılır: canlandırma sırasında ölçülen 34 px'lik düğme 33 çıkıyor, envanter ara sıra düşüyordu (ölçüldü 2026-11-24)
async function animBekle(page) {
  await page.evaluate(() => Promise.race([
    Promise.all(document.getAnimations().filter(a => { const t = a.effect && a.effect.getComputedTiming(); return t && isFinite(t.endTime); })
      .map(a => a.finished.catch(() => {}))),
    new Promise(r => setTimeout(r, 3000))])).catch(() => {});
}
async function rolInv(page, ad) {
  await animBekle(page);
  const got = await page.evaluate(([R, IST]) => {
    const out = [], ist = Object.keys(IST).join(', ');
    Object.keys(R).forEach(role => Array.from(document.querySelectorAll(R[role])).forEach(e => {
      if (!(e.offsetWidth > 0 && e.offsetHeight > 0) || e.closest('.ag-menu') || !e.textContent.trim() || e.matches(ist)) return;
      const c = getComputedStyle(e), btn = /düğme/.test(role);
      const sig = btn ? [c.fontSize, c.fontWeight, 'h' + e.offsetHeight].join(' · ')
        : [c.fontSize, c.fontWeight, c.textTransform === 'none' ? '' : c.textTransform, c.letterSpacing === 'normal' ? '' : 'ls ' + c.letterSpacing,
          c.color, c.fontFamily.split(',')[0].replace(/"/g, '')].filter(Boolean).join(' · ');
      const card = e.closest('.ag-card, .ag-drawer, .ag-modal'), h = card && card.querySelector('h2, h3');
      out.push([role, sig, (h ? h.textContent.trim().slice(0, 24) : '?') + ' ‹' + e.textContent.trim().slice(0, 18) + '›', (e.className || e.tagName).toString().slice(0, 40)]);
    }));
    return out;
  }, [ROLES, ROL_IST]);
  got.forEach(([role, sig, where, cls]) => { const r = INV[role] = INV[role] || {}; const s = r[sig] = r[sig] || { n: 0, w: new Set(), cls: new Set() }; s.n++; if (s.w.size < 4) s.w.add(ad + ' › ' + where); s.cls.add(cls); });
}
function rolRapor() {
  check('adres bağlantısı hiçbir ekranda birden çok satıra bölünmüyor', BOLUNEN.length === 0, BOLUNEN.join(' | '));
  Object.keys(ROLES).forEach(role => {
    const r = INV[role] || {}, sigs = Object.keys(r);
    const info = sigs.map(s => `${r[s].n}× [${s}] ${Array.from(r[s].w).join('; ')} {${Array.from(r[s].cls).slice(0, 3).join(' | ')}}`).join('\n      ');
    check(`görünüm envanteri · ${role}: tek görünüm (${sigs.length})`, sigs.length <= 1, sigs.length > 1 ? '\n      ' + info : '');
  });
}
// aynı durum aynı renk: data-st taşıyan rozet (.ag-pill) ve seviye metni (.ag-lv-st) bütün ekranlarda ve kartlarda tek renk.
// ST_CLS (ag.js) tek kaynak; önce Etkisini ölç'te banlar arayüz kırmızısı, izinli istekler yeşildi, IP kartında geçici blok banı kalıcı rengindeydi
const ST_SEEN = {};
async function stRenk(page, ad) {
  const sts = await page.evaluate(() => Array.from(document.querySelectorAll('[data-st]')).filter(e => e.offsetWidth > 0).map(e => {
    const cs = getComputedStyle(e), p = e.classList.contains('ag-pill');
    return { st: e.getAttribute('data-st'), p, bg: p ? cs.backgroundColor : '', fg: cs.color, tx: e.textContent.trim().slice(0, 30) }; }));
  const bad = [];
  sts.forEach(x => {
    const o = ST_SEEN[x.st] = ST_SEEN[x.st] || {};
    function cmp(k, v) { if (!o[k]) o[k] = { v, tx: x.tx, ad }; else if (o[k].v !== v) bad.push(x.st + ' "' + x.tx + '" ' + v + ' ≠ "' + o[k].tx + '" (' + o[k].ad + ') ' + o[k].v); }
    // seviye metninin rengi rozetin "mürekkebi"yle aynı: yazı rengi, dolu rozette (beyaz yazı: geçici ban, ban altında ihlal) zemin rengi.
    // 1.19.10: IPv6 kartının geçici birim satırı (.ag-lv-st.temp, geçici rozetin zemin kırmızısı) ilk kez denetlendi; kural dolu rozetin
    // beyaz yazısını istiyordu (beyaz zeminde beyaz metin)
    const ink = x.p ? (x.fg === 'rgb(255, 255, 255)' ? x.bg : x.fg) : x.fg;
    if (x.p) { cmp('bg', x.bg); cmp('fg', x.fg); } cmp('ink', ink);
  });
  check(`${ad} · aynı durum aynı renk (${sts.length} rozet)`, bad.length === 0, bad.slice(0, 3).join(' | '));
}
async function tik(page, sel) { const l = page.locator(sel).first(); if (!(await l.count())) return false; await l.click({ timeout: 15000 }); return true; }
async function kartKurallari(page, ad) {
  await page.evaluate(KURAL);
  const k = await page.evaluate(() => window.agKart());
  if (!k) return;
  check(`kart ${ad} · tıklanabilir öğeler tıklanabilir görünüyor`, k.gor.length === 0, k.gor.slice(0, 4).join(' | '));
  check(`kart ${ad} · aynı IP bir kez`, k.cok.length === 0, k.cok.slice(0, 4).join(' | '));
  check(`kart ${ad} · çelişen sayı yok`, k.celis.length === 0, k.celis.join(' | '));
  check(`kart ${ad} · tablolar başlıklı`, k.bas.length === 0, k.bas.join(' | '));
  check(`kart ${ad} · kardeş satırlar tutarlı, sıfır dolgu ve çelişen cümle yok`, k.kardes.length === 0, k.kardes.slice(0, 4).join(' | '));
  check(`kart ${ad} · ülke kodu rozetin yanında yinelenmiyor`, k.ulke.length === 0, k.ulke.slice(0, 3).join(' | '));
  check(`kart ${ad} · IP / aralık yazan her öğe tıklanıyor`, k.ipb.length === 0, k.ipb.slice(0, 4).join(' | '));
  check(`kart ${ad} · sütun başlıkları hücrelerle aynı hizada`, k.hiz.length === 0, k.hiz.slice(0, 4).join(' | '));
  await stRenk(page, 'kart ' + ad);
  await adresBol(page, 'kart ' + ad);
  await rolInv(page, 'kart ' + ad);
}
async function layoutChecks(page, label, width) {
  await page.evaluate(KURAL);
  const gor = await page.evaluate(() => window.agGorunmez(document.getElementById('ag-app')));
  const bas = await page.evaluate(() => window.agBasliksiz(document.getElementById('ag-app')));
  check(`${label} · ${width} px · tablolar başlıklı`, bas.length === 0, bas.slice(0, 3).join(' | '));
  // 1.15.187: kart başlığının alt satırında ayraç ("·") satır sonunda tek başına kalmaz (aralık kartı "Blok (/24) · 256 adres ·" + sahip alt satırda)
  const sep = await page.evaluate(() => { const s = document.querySelector('.ag-drawer #ag-dr-sub'); return s ? { bad: s.innerText.split('\n').filter(x => /[·•]\s*$/.test(x)), txt: s.innerText } : { bad: [], txt: null }; });
  check(`${label} · ${width} px · kart başlığında satır sonunda ayraç yok`, sep.bad.length === 0, JSON.stringify(sep));
  // rozet okunur: yazı (içindeki adres bağlantısı dahil) ile rozet zemini arasında karşıtlık ≥ 3 (2026-11-28 kullanıcı: Geçmiş'teki
  // dolu kırmızı "şu an banlı" rozetinde yazı griye çekilmişti, okunmuyordu — .ag-ev-st beyaz yazıyı eziyordu)
  const kars = await page.evaluate(() => {
    const rgb = s => (s.match(/[\d.]+/g) || []).map(Number);
    const lum = c => { const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]); };
    const oran = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
    const out = [];
    document.querySelectorAll('#ag-app .ag-pill').forEach(p => {
      if (!p.offsetParent) return;
      const bg = rgb(getComputedStyle(p).backgroundColor); if (bg.length < 3 || (bg.length > 3 && bg[3] < 0.5)) return;   // saydam zemin: sayfa zemini
      [p].concat(Array.from(p.querySelectorAll('*'))).forEach(e => {
        if (!e.childNodes.length || !Array.from(e.childNodes).some(n => n.nodeType === 3 && n.textContent.trim())) return;
        const r = oran(rgb(getComputedStyle(e).color), bg);
        if (r < 3) out.push(p.textContent.trim().slice(0, 30) + ' ' + r.toFixed(1));
      });
    });
    return out;
  });
  check(`${label} · ${width} px · rozet yazısı zeminiyle okunur (karşıtlık ≥ 3)`, kars.length === 0, kars.slice(0, 4).join(' | '));
  // H31 (1.19.18): çipteki adres (IPv6: harfli) yazıldığı gibi görünür — kapsayıcının büyük harf dönüşümü (kartın "Şu an" başlığı) çipe
  // geçmez. innerText CSS dönüşümünü uygular, textContent uygulamaz: harfli adres innerText'te aynen olmalı
  const buyuk = await page.evaluate(() => { const re = /[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}(?:\/\d{1,3})?/gi, out = [];
    document.querySelectorAll('#ag-app .ag-pill, .ag-drawer .ag-pill, .ag-modal .ag-pill').forEach(p => { if (!p.offsetParent) return;
      const it = p.innerText; (p.textContent.match(re) || []).forEach(a => { if (/[a-f]/i.test(a) && it.indexOf(a) < 0) out.push(a + ' → ' + it.trim().slice(0, 40)); }); });
    return out; });
  check(`${label} · ${width} px · çipteki adres yazıldığı gibi (büyük harfe dönmez)`, buyuk.length === 0, buyuk.slice(0, 3).join(' | '));
  const ulke = await page.evaluate(() => window.agUlkeTekrar(document.getElementById('ag-app')));
  check(`${label} · ${width} px · ülke kodu rozetin yanında yinelenmiyor`, ulke.length === 0, ulke.slice(0, 3).join(' | '));
  const ipb = await page.evaluate(() => [].concat(window.agIpBagsiz(document.getElementById('ag-app')), ...Array.from(document.querySelectorAll('.ag-drawer, .ag-modal')).map(x => window.agIpBagsiz(x))));
  check(`${label} · ${width} px · IP / aralık yazan her öğe tıklanıyor`, ipb.length === 0, ipb.slice(0, 4).join(' | '));
  check(`${label} · ${width} px · tıklanabilir öğeler tıklanabilir görünüyor`, gor.length === 0, gor.slice(0, 4).join(' | '));
  const kd = await page.evaluate(() => [].concat(window.agKardes(document.getElementById('ag-app')), ...Array.from(document.querySelectorAll('.ag-drawer, .ag-modal')).map(x => window.agKardes(x))));
  check(`${label} · ${width} px · kardeş satırlar tutarlı, sıfır dolgu ve çelişen cümle yok`, kd.length === 0, kd.slice(0, 4).join(' | '));
  // hiçbir yerde yatay kaydırma yok (kullanıcı kararı: kartta / pencerede / tabloda yatay çubuk istenmiyor); komut çıktısı hariç
  const yk = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-app *, .ag-drawer *, .ag-modal *')).filter(e => {
    if (!e.offsetWidth || e.closest('pre, .ag-out, textarea')) return false;
    const ox = getComputedStyle(e).overflowX; return /auto|scroll/.test(ox) && e.scrollWidth > e.clientWidth + 1;
  }).map(e => (e.className || e.tagName) + ' ' + e.scrollWidth + '>' + e.clientWidth));
  check(`${label} · ${width} px · yatay kaydırma yok`, yk.length === 0, yk.slice(0, 4).join(' | '));
  // sağa yaslı (sayı) sütunun başlık metni sütundaki değerlerle aynı yerde biter (Tekil: başlık sağındaki boş sıralama oku yeri
  // metni sayıların 12 px solunda bitiriyordu)
  const hz = await page.evaluate(() => { const R = [], txr = e => { const s = document.createRange(); s.selectNodeContents(e); const r = s.getBoundingClientRect(); return r.width ? r.right : null; };
    document.querySelectorAll('#ag-app .ag-thead .ag-th.ag-num-c').forEach(h => { if (!h.offsetWidth) return;
      const tn = Array.from(h.childNodes).find(n => n.nodeType === 3 && n.textContent.trim()); if (!tn) return;
      const s = document.createRange(); s.selectNodeContents(tn); const hr = s.getBoundingClientRect().right;
      const tb = h.parentElement.parentElement, c = tb && tb.querySelector('.ag-tr .ag-td.ag-num-c'); if (!c || !c.offsetWidth) return;
      const cr = txr(c); if (cr != null && Math.abs(cr - hr) > 3) R.push(tn.textContent.trim() + ' başlık ' + Math.round(hr) + ' / değer ' + Math.round(cr)); });
    return R; });
  check(`${label} · ${width} px · sayı sütununun başlığı değerlerle hizalı`, hz.length === 0, hz.slice(0, 3).join(' | '));
  // harflerden oluşan sözcük ortadan bölünmez (IP kartı seviye sütununda "Duyur-ulan", "Sağlay-ıcı"); IP / adres / kod sayılmaz
  const bol = await page.evaluate(() => { const R = [], roots = [document.getElementById('ag-app')].concat(Array.from(document.querySelectorAll('.ag-drawer, .ag-modal')));
    roots.forEach(root => { if (!root) return; const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT); let n;
      while ((n = w.nextNode()) && R.length < 6) { const p = n.parentElement; if (!p || !p.offsetWidth || p.closest('pre, .ag-mono, .ag-raw, input, textarea')) continue;
        const re = /[A-Za-zÇĞİÖŞÜçğıöşü]{5,}/g; let m;
        while ((m = re.exec(n.textContent))) { const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
          const rs = Array.from(r.getClientRects()).filter(x => x.width > 0); if (rs.length > 1 && Math.abs(rs[0].top - rs[rs.length - 1].top) > 4) { R.push(m[0]); break; } } } });
    return R; });
  check(`${label} · ${width} px · sözcük ortadan bölünmüyor`, bol.length === 0, bol.join(' | '));
  // kısa yazılı düğme satır boyu gerilmez (sağlayıcı satırındaki "Ayrıntı" eski bir seçici yüzünden telefonda kartın enine uzuyordu)
  const ger = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-app .ag-btn, .ag-modal .ag-btn')).filter(b => {
    if (!b.offsetWidth || b.closest('.ag-head-actions, .ag-modal-f, .ag-lookup, .ag-savebar')) return false;
    const tx = b.textContent.trim(), cs = getComputedStyle(b);
    const pad = parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight), ic = b.querySelector('svg') ? 24 : 0;
    const need = (() => { const s = document.createElement('span'); s.style.cssText = 'position:absolute;visibility:hidden;white-space:nowrap;font:' + cs.font; s.textContent = tx; document.body.appendChild(s); const w = s.offsetWidth; s.remove(); return w; })();
    return tx.length > 0 && tx.length <= 24 && b.offsetWidth > (need + pad + ic) * 1.8 + 40;
  }).map(b => b.textContent.trim() + ' ' + b.offsetWidth + 'px'));
  check(`${label} · ${width} px · kısa yazılı düğme gerilmiyor`, ger.length === 0, ger.slice(0, 4).join(' | '));
  // tarih ham ISO biçiminde yazılmaz (IP kartında "izleniyor · 2026-11-06"); CSF satırı, komut çıktısı ve giriş kutuları hariç
  const iso = await page.evaluate(() => { const R = [];
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
    while ((n = w.nextNode())) { const e = n.parentElement; if (!e || !e.offsetWidth || e.closest('pre, code, details, .ag-mono, textarea, .ag-out, .ag-commits')) continue;
      if (!e.closest('#ag-app, .ag-modal, .ag-drawer')) continue;
      // stamp()'in başka yıldan kaydı yılla yazması ("27.12.2026 14:27", yıl bu yıl değil) ham tarih değil: yıl dönümünde (2027-01-01)
      // birkaç gün önceki test kayıtları bu biçimi alıp kuralı 61 yerde düşürüyordu. Bu yılın tarihi ya da saatsiz yazım yine yakalanır
      const y0 = new Date().getFullYear(), tx = n.textContent.replace(/\b(\d{2})\.(\d{2})\.(20\d\d) \d{2}:\d{2}\b/g, function (s, a, b, y) { return +y !== y0 ? '' : s; });
      const m = tx.match(/\b20\d\d-\d\d-\d\d\b|\b\d{1,2}\.\d{1,2}\.20\d\d\b/); if (m) R.push(n.textContent.trim().slice(0, 60)); }
    return R; });
  check(`${label} · ${width} px · tarih ham (YYYY-AA-GG / GG.AA.YYYY) yazılmıyor`, iso.length === 0, iso.slice(0, 3).join(' | '));
  // tıklanan iki öğe üst üste binmez (dar ekranda sığmayan düğmenin yanındakinin üstüne taşması)
  const lapB = await page.evaluate(() => {
    // kapalı <details> içindeki öğeler çizilmez ama Chromium'da ölçü kutusu kalır (offsetWidth > 0, konumu özet satırının üstü): sayılmaz
    // (1.15.118 CSF blok listelerinin "Kapalı listeler" bölümü; ⋯ düğmeleri aşağıdaki düğmelerle "biniyor" görünüyordu)
    const E = Array.from(document.querySelectorAll('#ag-app button, #ag-app a, #ag-app input, #ag-app select, #ag-app .ag-chip')).filter(e => e.offsetWidth > 0 && !e.closest('details:not([open]) > :not(summary)'));
    const R = E.map(e => e.getBoundingClientRect()), out = [];
    for (let i = 0; i < E.length && out.length < 4; i++) for (let j = i + 1; j < E.length; j++) {
      if (E[i].contains(E[j]) || E[j].contains(E[i])) continue;
      // döşemenin köşesindeki Adres düğmesi bilerek döşemenin üstünde (metin ona yer bırakır)
      if ([E[i], E[j]].some(e => e.matches('.ag-tile-ed')) && [E[i], E[j]].some(e => e.matches('.ag-tile-m'))) continue;
      // kaydet çubuğu bilerek içeriğin üstünde yüzer (position: fixed): altındaki düğmeyle binmesi yerleşim hatası değil
      if ([E[i], E[j]].filter(e => e.closest('.ag-savebar')).length === 1) continue;
      const a = R[i], b = R[j];
      // yazısız öğe (⋯ menüsü, simge düğmesi) sınıfı ve data-act'ıyla adlandırılır: yalnız boş "↔ Kapalı" bulguyu tanıtmıyordu
      const nm = e => (e.textContent.trim().slice(0, 15) || ((e.getAttribute('data-act') || e.tagName.toLowerCase()) + '.' + String(e.className || '').split(' ')[0])) + '@' + Math.round(e.getBoundingClientRect().top);
      if (a.left < b.right - 2 && b.left < a.right - 2 && a.top < b.bottom - 2 && b.top < a.bottom - 2) { out.push(nm(E[i]) + ' ↔ ' + nm(E[j])); break; }
    }
    return out;
  });
  check(`${label} · ${width} px · tıklanan öğeler üst üste binmiyor`, lapB.length === 0, lapB.join(' | '));
  // kimlik (IP / aralık adı) hiç kısaltılmaz
  // öğenin kendisi taşmasa da taşmayı gizleyen bir üst kutu onu kesebilir (telefonda "173.239.240.0/24" → "…/2" göründü)
  const cut = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-cidr, [data-ip]')).filter(e => {
    if (!e.offsetWidth) return false;
    if (e.scrollWidth > e.clientWidth + 1) return true;
    const r = e.getBoundingClientRect();
    for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) {
      const o = getComputedStyle(a); if (o.overflowX === 'visible' && o.overflow === 'visible') continue;
      const q = a.getBoundingClientRect(); return r.right > q.right + 1 || r.left < q.left - 1;
    }
    return false;
  }).map(e => e.textContent.trim().slice(0, 20) + ' (' + String(e.className || e.tagName).slice(0, 20) + ' ⊂ ' + String((e.closest('.ag-item, .ag-card, .ag-drawer, .ag-modal') || {}).className || '').slice(0, 30) + ')'));
  check(`${label} · ${width} px · IP / aralık adı kesilmiyor`, cut.length === 0, cut.slice(0, 4).join(' | '));
  // her yazı (1.16.55): gizleyen üst kutu yazıyı SOLDAN kesmez (flex-end + nowrap: "…ı kaldı · Başlangıç"), sağdan da yalnız "…" ile;
  // scrollWidth sola taşmayı saymaz, yukarıdaki kural da yalnız kimliğe bakıyordu. Kaydırmalı kutu (auto / scroll) kesmez.
  const tcut = await page.evaluate(() => {
    const out = [], w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      const e = n.parentElement; if (!n.nodeValue.trim() || !e || !e.closest('[class*="ag-"]') || !e.offsetWidth) continue;
      const rg = document.createRange(); rg.selectNodeContents(n); const r = rg.getBoundingClientRect(); if (!r.width) continue;
      let ell = false;
      for (let a = e; a && a !== document.body; a = a.parentElement) {
        const o = getComputedStyle(a); if (o.textOverflow === 'ellipsis') ell = true;
        if (a === e || o.overflowX === 'visible') continue;
        if (/auto|scroll/.test(o.overflowX)) break;
        const q = a.getBoundingClientRect();
        if (r.left < q.left - 1 || (!ell && r.right > q.right + 1)) out.push(n.nodeValue.trim().slice(0, 30) + ' (' + String(e.className || e.tagName).slice(0, 20) + ')');
        break;
      }
    }
    return out;
  });
  check(`${label} · ${width} px · yazı kutusundan kesilmiyor`, tcut.length === 0, tcut.slice(0, 4).join(' | '));
  const sw = await page.evaluate(() => document.documentElement.scrollWidth);
  check(`${label} · ${width} px · yatay taşma yok`, sw <= width, `belge ${sw}px`);
  const clipped = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-pill')).filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.textContent.trim()));
  check(`${label} · ${width} px · kesilen rozet yok`, clipped.length === 0, clipped.slice(0, 5).join(' | '));
  // satıra sarılan rozet yüksekliğiyle büyür (1.16.56, canlı İzlenenler: "104.28.0.0/16 banlı içinde" 132 px sütunda iki satıra indi, kutu
  // 18 px'te kaldı, ikinci satır rozetin dışına taştı); yukarıdaki kural yalnız genişliğe bakıyordu
  const vclip = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-pill')).filter(e => e.offsetHeight && e.scrollHeight > e.clientHeight + 1).map(e => e.textContent.trim().slice(0, 40)));
  check(`${label} · ${width} px · rozet yazısı aşağı taşmıyor`, vclip.length === 0, vclip.slice(0, 5).join(' | '));
  // liste satırının durum rozeti tek satır (C3, 1.15.131: "tekrar geldi, kalıcı" 132 px'lik sütunda iki satıra iniyordu, öteki rozetler tek)
  const wrapped = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-td-state .ag-pill')).filter(e => e.offsetHeight > 0 && e.getBoundingClientRect().height > 26).map(e => e.textContent.trim()));
  check(`${label} · ${width} px · durum rozeti iki satıra inmez`, wrapped.length === 0, wrapped.slice(0, 5).join(' | '));
  // telefon kart düzeninde yalnız "—" yazan görünür hücre yok (1.16.58, canlı Aktif banlar: tarihsiz eklenti dışı aralık banında
  // sahip satırının altında tek başına tire); masaüstü tablosunda tire sütun hizası için kalır
  if (width < 761) {
    const dash = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-item .ag-td')).filter(e => e.offsetWidth && e.innerText.trim() === '—')
      .map(e => (e.closest('[data-row]') || {}).getAttribute ? e.closest('[data-row]').getAttribute('data-row') + ' ' + e.className : e.className));
    check(`${label} · ${width} px · tek başına "—" hücresi yok`, dash.length === 0, dash.slice(0, 4).join(' | '));
  }
  // metin bağlantısı düğmesi (.ag-link) yazısını çevresinin hizasıyla dizer (1.16.60, canlı Etkisini ölç: iki satıra sarılan "Posta okuma (IMAP/POP)"
  // tarayıcının düğme varsayılanıyla ortalanıp sütunun solundan içeri kayıyordu)
  const lkAl = await page.evaluate(() => Array.from(document.querySelectorAll('button.ag-link')).filter(e => e.offsetWidth && e.parentElement)
    .filter(e => getComputedStyle(e).textAlign !== getComputedStyle(e.parentElement).textAlign).map(e => e.textContent.trim().slice(0, 30)));
  check(`${label} · ${width} px · bağlantı düğmesinin yazısı çevresiyle aynı hizada`, lkAl.length === 0, lkAl.slice(0, 5).join(' | '));
  // görünümün sağından taşan öğe (kart içinde kesilen düğme / seçenek sırası dahil)
  const over =await page.evaluate(w => Array.from(document.querySelectorAll('button, .ag-chip, .ag-pill, .ag-card, input, select')).filter(e => {
    const r = e.getBoundingClientRect(); return r.width > 0 && r.right > w + 1; }).map(e => (e.className || e.tagName) + ': ' + (e.textContent || '').trim().slice(0, 30)), width);
  check(`${label} · ${width} px · sağdan taşan öğe yok`, over.length === 0, over.slice(0, 4).join(' | '));
  // tutarlılık: tablo başlığının sütun sayısı satırın hücre sayısına eşit (başlık, altındaki satırla örtüşmeli)
  // görünmeyen başlık (telefonda tablo kart düzenine geçer, .ag-thead gizli) karşılaştırılmaz: 0 tekilli aralık banı satırında tekil
  // hücresi gizli, zaman tam genişlik — kural önce bunu "başlık 6 / satır 5" sayıyordu (1.16.27, gerçek CSF'te lfd ağ banıyla görüldü)
  const mism = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-thead')).filter(h => getComputedStyle(h).display !== 'none').map(h => {
    const row = h.parentElement && h.parentElement.querySelector('.ag-tr'); if (!row) return null;
    // bütün genişliği kaplayan alt satır (Susturulanlar'ın sahip satırı, grid-column 1 / -1) sütun değil
    // adres hücresi tam genişlikte de sütundur (1.19.15: uzun IPv6 adresi ilk sırayı tek başına kaplar)
    const cols = Array.from(row.children).filter(c => { const s = getComputedStyle(c); return c.classList.contains('ag-td-main') || !(s.gridColumnStart === '1' && s.gridColumnEnd === '-1'); }).length;
    return h.children.length === cols ? null : h.textContent.trim().slice(0, 30) + ': başlık ' + h.children.length + ' / satır ' + cols; }).filter(Boolean));
  check(`${label} · ${width} px · tablo başlığı satırla aynı sütun sayısında`, mism.length === 0, mism.join(' | '));
  // tutarlılık: sağlayıcı satırları (En çok engellenen, Banlı sağlayıcılar) aynı bileşen — sahip bilgisi satırın aynı yerinden başlar.
  // Önce sıralama kartında sıra numarası vardı (sahip 48 px'ten), Banlı sağlayıcılar kendi kopyasıydı (18 px'ten); kullanıcı fark etti
  const pal = await page.evaluate(() => {
    const m = {}; Array.from(document.querySelectorAll('.ag-asn-r')).filter(r => r.offsetWidth > 0).forEach(r => {
      const o = r.querySelector('.ag-asn-t'); if (!o) return; const c = r.closest('.ag-card'), h = c && c.querySelector('h2');
      const x = Math.round(o.getBoundingClientRect().left - r.getBoundingClientRect().left); (m[x] = m[x] || new Set()).add(h ? h.textContent.trim().slice(0, 24) : '?'); });
    return Object.keys(m).map(x => x + ' px: ' + Array.from(m[x]).join(', '));
  });
  check(`${label} · ${width} px · sağlayıcı satırları aynı hizada başlar (sıra numarası yok)`, pal.length <= 1 && !(await page.$('.ag-rank')), pal.join(' | '));
  // son satır kartın dibine yapışmasın: satırdaki en alttaki metin ile satırın alt kenarı arasında en az 6 px
  const tight = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-card-b')).map(b => {
    const rows = b.querySelectorAll(':scope > .ag-item, :scope > .ag-tbl > .ag-item, :scope > .ag-asn-r, :scope > .ag-ev, :scope > .ag-row'); const last = rows[rows.length - 1]; if (!last) return null;
    const lb = last.getBoundingClientRect().bottom; let mx = 0;
    last.querySelectorAll('*').forEach(e => { const r = e.getBoundingClientRect(); if (!e.children.length && r.height > 0) mx = Math.max(mx, r.bottom); });
    if (!mx) return null; const gap = Math.round(lb - mx), c = b.closest('.ag-card'), h = c && c.querySelector('h2');
    return gap < 6 ? (h ? h.textContent.trim().slice(0, 25) : '?') + ': ' + gap + ' px' : null; }).filter(Boolean));
  check(`${label} · ${width} px · son satır kartın dibine yapışık değil`, tight.length === 0, tight.slice(0, 4).join(' | '));
  // her liste satırında içerik satırın üst ve alt kenarından en az 6 px içeride (önce yalnız son satıra bakılıyordu; Susturulanlar'ın
  // iki satırlı satırı masaüstünde üstte 2, altta 0 px'ti — kullanıcı ekran görüntüsünden)
  const rpad = await page.evaluate(() => {
    const vis = e => { const cs = getComputedStyle(e); return e.offsetWidth > 0 && e.offsetHeight > 0 && cs.visibility !== 'hidden' && !e.closest('.ag-menu'); };
    // ölçü birimi öğe (satır + altındaki not): Kontrol edilecekler satırı notuna 4 px bırakır, öğe altta 9 px ile biter
    return Array.from(document.querySelectorAll('.ag-tbl > .ag-item')).filter(vis).map(r => {
      const rr = r.getBoundingClientRect(); let mn = 1e9, mx = -1e9;
      r.querySelectorAll('*').forEach(e => { if (!vis(e) || Array.from(e.children).some(vis)) return; const q = e.getBoundingClientRect(); mn = Math.min(mn, q.top); mx = Math.max(mx, q.bottom); });
      if (mx < 0) return null;
      const top = Math.round(mn - rr.top), bot = Math.round(rr.bottom - mx), c = r.closest('.ag-card'), h = c && c.querySelector('h2');
      return top < 6 || bot < 6 ? (h ? h.textContent.trim().slice(0, 22) : '?') + ' · ' + r.textContent.trim().slice(0, 18) + ': üst ' + top + ', alt ' + bot + ' px' : null;
    }).filter(Boolean);
  });
  check(`${label} · ${width} px · liste satırının içeriği satır kenarına yapışık değil`, rpad.length === 0, rpad.slice(0, 3).join(' | '));
  // tablo satırında hücreler üst üste binmesin (⋯ düğmesinin metnin altında kalması gibi)
  const lap = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-tr')).map(row => {
    const cs = Array.from(row.children).map(e => e.getBoundingClientRect()).filter(r => r.width > 0 && r.height > 0);
    for (let i = 0; i < cs.length; i++) for (let j = i + 1; j < cs.length; j++) {
      const a = cs[i], b = cs[j]; if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) return row.textContent.trim().slice(0, 30); }
    return null; }).filter(Boolean));
  check(`${label} · ${width} px · satır hücreleri üst üste binmiyor`, lap.length === 0, lap.slice(0, 3).join(' | '));
  // tasarım standardı: liste satırının eylemleri yalnız ⋯ menüsünde (satırda düğme yok; bağlantı biçimindeki sayı/adres serbest).
  // Kontrol edilecekler satırı önce karar düğmesini satırda, Sustur'u menüde gösteriyordu (1.15.77'de kalktı)
  const rbtn = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-tbl > .ag-item > .ag-tr')).map(row => {
    const b = Array.from(row.querySelectorAll('button.ag-btn')).filter(x => !x.closest('.ag-td-act, .ag-menu') && x.offsetWidth > 0)[0];
    return b ? row.textContent.trim().slice(0, 25) + ' → ' + b.textContent.trim() : null; }).filter(Boolean));
  check(`${label} · ${width} px · liste satırında eylem düğmesi yok (eylemler ⋯ menüsünde)`, rbtn.length === 0, rbtn.slice(0, 3).join(' | '));
  // tıklanan ile açılan aynı: adres bağlantısı (.ag-cidr) yazdığı adresi açar (önce aralık yazan bağlantı ilk IP'yi taşıyordu)
  const lnk = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-cidr[data-ip]')).filter(e => e.offsetWidth > 0)
    .map(e => { const tx = e.textContent.trim(), d = e.getAttribute('data-ip'); return tx === d || tx === d + '/32' ? null : tx + ' → ' + d; }).filter(Boolean));
  check(`${label} · ${width} px · adres bağlantısı yazdığı adresi açar`, lnk.length === 0, lnk.slice(0, 3).join(' | '));
  await stRenk(page, `${label} · ${width} px`);
  await adresBol(page, label + ' ' + width);
  if (width >= 1000) await rolInv(page, label);   // masaüstü genişliği (telefonda boyutlar bilinçli küçülür; ayrı denetlenir)
}
const errs = [];          // sayfanın JS hataları: test yarıda düşerse de yazılır
const API_LOG = [];
let API_PEND = 0;
// sekme / bölüm değişiminden sonra: panelin bekleyen API isteği kalmayınca (+ çizim payı) döner, en çok 30 sn. Sabit beklemeler istek
// kuyrukta gecikince boş ekranı ölçüyordu (Kontrol edilecekler 0 satır, Ayarlar kartı yok; 2026-11-25)
async function sakin(page) {
  const t0 = Date.now(); let z = 0;
  while (Date.now() - t0 < 30000) { await page.waitForTimeout(100); z = API_PEND > 0 ? 0 : z + 1; if (z >= 3) return; }
  console.log('  [tanı] 30 sn\'de istekler bitmedi · ' + apiSon(6));
}
async function taniDurum(page, t0) {   // kararsız düşüşte ekranın anı: geçen süre, kart, dönen simge, pencere, bildirimler, son istekler
  const s = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'), q = x => (document.querySelector(x) || {}).innerText || '';
    return { n: document.querySelectorAll('.ag-drawer').length, spin: !!(d && d.querySelector('.ag-spin')), dr: d ? d.innerText.replace(/\s+/g, ' ').slice(0, 160) : '',
      modal: q('.ag-modal').replace(/\s+/g, ' ').slice(0, 120), toast: (window.__agToasts || []).slice(-4).join(' / ') }; });
  return ` [tanı: ${Date.now() - t0} ms, kart ${s.n} «${s.dr}», dönen simge ${s.spin}, pencere «${s.modal}», bildirim «${s.toast}», istekler: ${apiSon(8)}]`;
}
function apiSon(n) {      // son n API isteği: "a=… başladı +ms, süre ms | bekliyor"
  const t = Date.now();
  return API_LOG.slice(-n).map(q => { const a = ((q.postData() || '').match(/^a=[a-z0-9_]+/) || ['?'])[0], r = q.timing && q.timing();
    const done = r && r.responseEnd > 0; return a + ' -' + (t - q._t0) + 'ms ' + (done ? 'süre ' + Math.round(r.responseEnd) + 'ms' : 'bekliyor'); }).join(' | ');
}
(async () => {
  const opts = { args: ['--no-sandbox'] };
  if (process.env.AG_CHROME) opts.executablePath = process.env.AG_CHROME;
  const browser = await chromium.launch(opts);
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  page.on('pageerror', e => errs.push(e.message));
  // API isteklerinin zaman çizelgesi (tanı): kararsız düşüşte son istekler süreleriyle yazılır (apiSon)
  await page.addInitScript(() => {   // tanı: bildirimler kaybolur; metinleri zamanıyla biriktirilir (window.__agToasts)
    window.AG_NOFAST = 1;            // kart denetimleri TAM kartı bekler (hızlı aşama kendi kuralında açılır: "IP kartı iki aşamada")
    window.__agToasts = [];
    new MutationObserver(ms => ms.forEach(m => m.addedNodes.forEach(n => { if (n.nodeType === 1 && n.classList && n.classList.contains('ag-toast'))
      setTimeout(() => window.__agToasts.push(new Date().toTimeString().slice(0, 8) + ' ' + n.innerText.replace(/\s+/g, ' ').slice(0, 90)), 0); })))
      .observe(document, { childList: true, subtree: true });
  });
  page.on('request', q => { if (/api\.php/.test(q.url())) { q._t0 = Date.now(); API_PEND++; API_LOG.push(q); if (API_LOG.length > 60) API_LOG.shift(); } });
  page.on('requestfinished', q => { if (/api\.php/.test(q.url())) API_PEND = Math.max(0, API_PEND - 1); });
  page.on('requestfailed', q => { if (/api\.php/.test(q.url())) API_PEND = Math.max(0, API_PEND - 1); });
  page.on('console', m => { var u = (m.location && m.location().url) || ''; if (m.type() === 'error' && !/favicon/.test(m.text() + u)) errs.push(m.text() + (u ? ' (' + u + ')' : '')); });
  const shot = async (name) => { if (OUT) await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true }); };
  // test makinesinde ASN sorgusu cevapsız kalır, IP kartının sağlayıcı satırları hiç çizilmezdi (canlıda "shortName is not
  // defined" yalnız ASN gelince düştü): sorgu ASN döndürmediyse belgeleme ASN'si ve Cymru biçiminde ad eklenir
  // Susturulanlar'daki adreslerin sahibi de yoksa (test makinesinde sorgu cevapsız) uzun bir ad eklenir: 1.15.59'da sahip satırı dar
  // kartta bitişi ve ⋯ menüsünü kartın dışına itiyordu, sahipsiz test verisinde görünmedi
  await page.route('**/api.php', async route => {
    const pd = route.request().postData() || '';
    if (!/^a=(lookup|status|inside)(&|$)/.test(pd)) return route.continue();
    // sayfa / bağlam kapanırken yoldaki istek: route.fetch atar, yakalanmazsa bütün test düşüyordu (2026-11-10, son denetimde)
    let r; try { r = await route.fetch(); } catch (e) { return; }
    let j = null;
    try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
    // aralık kartı (1.15.187): test makinesinde aralığın sahibi yok → başlıkta sahip satırı hiç çizilmiyordu (ayraç kuralı boşa çalışıyordu)
    if (/^a=inside/.test(pd) && j && j.ok && !j.owner) j.owner = 'AS64500 TEST-AS Example Network, US';
    if (/^a=lookup/.test(pd) && j && j.ok && !j.asn) { j.asn = '64500'; j.asname = 'TEST-AS - Example Network, US'; j.cc = j.cc || 'US'; }
    // duyurulan aralık da (canlıda sahip sorgusu açıkken her kartta): "Duyurulan aralığı banla (/17)" düğmesi çizilsin — testte
    // yoktu, telefonda o düğmenin kartı 61 px yatay kaydırdığını göremedi
    // IP sorgula testinin IP'si (198.51.100.77) /16'dan geniş aralıkta: 1.15.88'den beri o satırda da ban düğmesi var
    if (/^a=lookup/.test(pd) && j && j.ok && !j.pfx && /^\d+\.\d+\.\d+\.\d+$/.test(j.ip || '')) { const o = j.ip.split('.'); j.pfx = j.ip === '198.51.100.77' ? '198.48.0.0/12' : o[0] + '.' + o[1] + '.' + (o[2] & 128) + '.0/17'; }
    // SEVİYE SATIRI TEK ÇİZİCİ (1.16.12): test verisinde sayım yok → kartın sayım cümlesi hiç çizilmiyordu. Blokta iki yol (kalıcı tekil +
    // dağınık), ağda iki yol (türü fark etmeden bildirir + kalıcı tekil kalıcı banlar); aralık kartı bloğun aynı listesini alır
    const PPB = [{ p: 'perm', n: 2, t: 3, r: 3 }, { p: 'same', n: 0, t: 3, r: 2 }, { p: 'slow', n: 1, t: 3, r: 2, h: 72 }];
    const PPN = [{ p: 'all', n: 3, t: 5, r: 1, u: 2, su: 2 }, { p: 'perm', n: 3, t: 4, r: 3, u: 2, su: 2 }];
    if (/^a=lookup/.test(pd) && j && j.ok && j.ip === '198.51.100.77') { if (j.blk) j.blk.pp = PPB; j.net = { pp: PPN }; }
    if (/^a=inside/.test(pd) && j && j.ok && j.cidr === '198.51.100.0/24') j.lvp = { lv: 'b24', pp: PPB };
    if (/^a=status/.test(pd) && j && j.ok) {
      // boş harita PHP'den [] gelir (json_encode boş diziyi nesne yapmaz); diziye eklenen anahtar JSON'a yazılmaz
      if (!j.owners || Array.isArray(j.owners)) j.owners = {};
      (j.ignored || []).forEach(g => { const p = String(g.cidr).replace(/\/\d+$/, '').split('.').slice(0, 3).join('.');
        if (!j.owners[p] || j.owners[p][0] === '-') j.owners[p] = ['64500', 'TR', 'TEST-AS - Turk Telekomunikasyon Anonim Sirketi Uzun Bir Kurum Adi Ornegi, TR']; });
      // 1.15.187: test makinesinde izlenen blok yok → bir satır (uzun sahip adıyla: telefonda kalan süre metni ve sahip adının sarması
      // denetlenir); aralık banlarına ve izlenene sahip (aralık kartı başlığında sahip satırı çizilsin)
      if (!(j.pending || []).length) j.pending = [{ prefix: '192.0.2', since: new Date((j.now - 5 * 86400) * 1000).toISOString().slice(0, 10), days_left: 2, temp_ttl: 0, s: 1, t: 0 }];
      // 1.16.5: izlenen ARALIK satırı (otomatik geçici banlanmış duyurulan aralık; anahtar CIDR, önek boş) — belgeleme ağı 198.18.16.0/20
      if (!(j.pending || []).some(p => p.cidr === '198.18.16.0/20')) j.pending.push({ prefix: '', since: new Date((j.now - 80 * 86400) * 1000).toISOString().slice(0, 10), days_left: 100, temp_ttl: 0, s: 0, t: 0, w: 180, cidr: '198.18.16.0/20' });
      // 1.16.56: geniş bir aralık banının İÇİNDEKİ izlenen blok — Şu an çipi "198.18.0.0/15 banlı içinde" 132 px sütunda iki satıra iner
      // (canlıda 104.28.162.0/24, kutu yüksekliği sabitken ikinci satır taşıyordu); test makinesinde böyle satır yoktu
      if (!(j.pending || []).some(p => p.prefix === '198.18.80')) j.pending.push({ prefix: '198.18.80', since: new Date((j.now - 20 * 86400) * 1000).toISOString().slice(0, 10), days_left: 37, temp_ttl: 0, s: 0, t: 0 });
      if (!j.sts || Array.isArray(j.sts)) j.sts = {};
      j.sts['198.18.80.0/24'] = { e: 'ban', k: [{ t: 'cidr', a: '198.18.0.0/15', m: 'all', end: 0 }] };
      // 1.16.57 STANDART: eklenti dışı aralık banı (CSF'te elle / başka araçla eklenmiş satır) Aktif banlar'da — kalıcısı notuyla, "do not
      // delete" işaretiyle ve kısmen kapsayan kiralık listeyle; geçicisi kalan süresiyle. Test makinesinin csf.deny'sinde böyle satır yok
      if (!(j.groups || []).some(g => g.kind === 'ext')) j.groups = (j.groups || []).concat([
        { cidr: '198.18.96.0/20', kind: 'ext', dnd: true, n: 0, added: 0, ttl: 0, note: 'SPAM REQUEST - do not delete', pcovw: 'cloud:azure|svc|80,443|443' },
        { cidr: '198.18.112.0/24', kind: 'ext', dnd: false, n: 0, added: j.now - 600, ttl: 3000, note: 'elle geçici aralık' }]);
      // 1.19.4 (V4) / 1.19.8 (V6b-1): IPv6 satırları — test makinesinin CSF dosyalarında IPv6 satırı yok. Satırlar motorun GERÇEK çıktısının
      // biçimiyle (IPv6 satırlı sunucu kopyası, 2026-12-21; durum tablosu v6st / v6k kökleri: "k" kaydı kim koydu, "ts" zamanı). Aktif banlar /
      // Elle izinler listelerine girenler ve girmeyenler (lfd'nin ve eklenti dışı tekiller, tek adresin gelişmiş satırı, eklenti dışı izin,
      // csf.ignore) birlikte. V6CSF: CSF'in IPV6 ayarı (kapalı hâli ayrı sınanır)
      if (!((j.v6 || {}).rows || []).length) j.v6 = { csf6: V6CSF, n: 14, rows: [
        { t: 'ip', a: '2001:db8::1', m: 'all', end: 0, src: '', cm: 'csf_autogroup: elle tekil ban (root) - do not delete - Sun Dec 20 18:13:09 2026', k: 'manual', ts: j.now - 7200 },
        { t: 'ip', a: '2001:db8::2', m: 'all', end: 0, src: '', cm: 'lfd: (sshd) Failed SSH login from 2001:db8::2 (-): 5 in the last 3600 secs - Sun Dec 20 18:13:09 2026', k: 'lfd', ts: j.now - 7000 },
        { t: 'ip', a: '2001:db8::3', m: 'all', end: 0, src: '', cm: 'test tekil - Sun Dec 20 18:13:09 2026', k: 'ext', ts: j.now - 6900 },
        // "hit" (1.19.23, V8b): IPv6 sayacının (ag6_hits) gördüğü son deneme, motorun alan sırasıyla nesnenin sonunda (durum tablosu v8bt kökü)
        { t: 'cidr', a: '2001:db8:5::/64', m: 'all', end: 0, src: '', cm: 'test onek - Sun Dec 20 18:13:10 2026', k: 'ext', ts: j.now - 3 * 86400, hit: j.now - 7200 },
        { t: 'temp', a: '2001:db8:6::7', m: 'all', end: j.now + 3000, src: '', cm: 'lfd - (sshd) Failed SSH login from 2001:db8:6::7 (-): 5 in the last 3600 secs', k: 'lfd', ts: j.now - 600 },
        { t: 'temp', a: '2001:db8:6::8', m: 'all', end: j.now + 3000, src: '', cm: 'csf_autogroup: elle geçici tekil ban (root)', k: 'manual', ts: j.now - 600 },
        { t: 'temp', a: '2001:db8:7::/64', m: 'ports', tcp: '22', end: j.now + 3000, src: '', cm: 'gecici onek port', k: 'ext', ts: j.now - 600 },
        { t: 'port', a: '2001:db8:c::/64', m: 'ports', tcp: '80,443', end: 0, src: '', cm: 'kismi', k: 'ext', ts: 0 },
        { t: 'port', a: '2001:db8:e::1', m: 'ports', tcp: '22', end: 0, src: '', cm: 'tek adres gelismis', k: 'ext', ts: 0 },
        { t: 'allow', a: '2a09:bac0:1001:68e::/64', m: 'all', end: 0, src: 'csf.allow', cm: 'cPanel-support-access', k: 'ext', ts: 0 },
        { t: 'allow', a: '2001:db8:a::1', m: 'ports', tcp: '22', end: 0, src: 'csf.allow (tcp in 22)', cm: 'gelismis v6', k: 'ext', ts: 0 },
        { t: 'allow', a: '2001:db8:f::1', m: 'all', end: 0, src: 'csf.allow', cm: 'csf_autogroup: elle izin (root) - ofis', k: 'manual', ts: j.now - 3600 },
        { t: 'tallow', a: '2001:db8:9::1', m: 'all', end: j.now + 3000, src: 'csf.tempallow', cm: 'csf_autogroup: elle geçici izin (root) - deneme', k: 'manual', ts: j.now - 600 },
        { t: 'lign', a: '2400:cb00::/32', m: 'all', end: 0, src: 'csf.ignore', cm: '', k: 'ext', ts: 0 }], inc: [{ f: 'inc-imunify360.txt', n: 65 }] };
      if (V6N && j.v6) j.v6.n = V6N;      // 1.19.10: motorun V6_ROWS_MAX sınırı aşılmış gibi (toplam satırlardan çok)
      const LONG = ['64500', 'CN','TEST-AS - CHINANET Guangdong province network Uzun Bir Kurum Adi Ornegi, CN'];
      (j.pending || []).forEach(p => { const k = p.prefix || String(p.cidr).split('.').slice(0, 3).join('.'); if (!j.owners[k] || j.owners[k][0] === '-') j.owners[k] = LONG; });
      (j.groups || []).forEach(g => { const p = String(g.cidr || '').split('/')[0].split('.').slice(0, 3).join('.'); if (p && (!j.owners[p] || j.owners[p][0] === '-')) j.owners[p] = LONG; });
      // geçici blok banının olay kaydı (IP'leriyle): Kaldır penceresi geri yükleme kutusunu bu kayıttan kurar. Yalnız sahip dizinine
      // giren evx'e eklenir (Geçmiş ve sayaçlar değişmez). 1.15.92'de geçici blokta da kutu çıkıyordu, motor geçici blokta onu okumuyordu
      j.evx = (j.evx || []).concat([{ t: j.now - 600, type: 'temp24', cidr: '203.0.113.0/24', n: 3,
        ips: ['203.0.113.5', '203.0.113.6', '203.0.113.7'].map(ip => ({ ip: ip, why: '(sshd) Failed SSH login from ' + ip })) }]);
      // ban altında ihlal (1.15.94): test makinesinde bu kaydı doğuran veri yok (kapsamanın defterde eskimesi gerekir) → iki satır
      // eklenir: kendi satırı (kiralık liste, IP başına) ve başka türden satıra eklenmiş kayıt (şüpheli ağ + kısmi ban, "ub"). Eski
      // tarihli: sıralamada sona düşer, Sustur akışının ilk satırı olmaz; susturulmuşsa eklenmez (akış onları düşmüş görmeli)
      const mute = c => (j.ignored || []).some(g => g.cidr === c), d0 = j.now - 5 * 86400, d1 = j.now - 2 * 86400;
      const uip = (ip, w, s) => ({ ip: ip, host: '', why: w, svc: s, t: d1, owner: '', asn: '', cc: '', pfx: '' });
      j.review = j.review || [];
      if (!mute('198.51.100.200')) j.review.push({ t: d1, type: 'under_ban', cidr: '198.51.100.200', ck: 'cl', cn: 'aws', cm: 'svc', tcp: '80,443', udp: '443', since: d0, n: 1, last: d1, csfr: 1, cr_t: d1 - 240, cr_iv: 60, cdn: 1, cdn_s: 'www.site-c.example (other)', total: 1,
        ips: [uip('198.51.100.200', 'mod_security (id:2008) triggered', 'web')] });
      // CDN arkasından gelen (H51, 1.19.26): bütün IP'leri CDN arkasındaki siteyi hedeflemiş, csf -r yok → ayrı bulgu adı, amber rozet, kendi süzgeci
      if (!mute('198.51.100.201')) j.review.push({ t: d1 - 30, type: 'under_ban', cidr: '198.51.100.201', ck: 'cl', cn: 'aws', cm: 'svc', tcp: '80,443', udp: '443', since: d0, n: 1, last: d1 - 30, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 1, cdn_s: 'www.site-c.example (other)', total: 1,
        ips: [uip('198.51.100.201', 'mod_security (id:2008) triggered', 'web')] });
      // 1.19.27 (H52): karar ÖLÇÜLEN aracıdan (via; motor via_of). 202: isteği QUIC.cloud getirdi, hedef site CDN'siz (cdn 0) → CDN arkasından gelen;
      // 203: hedef site CDN arkasında ama isteği kimin getirdiği ölçülemedi (vx 1) → ban altında ihlal, notta bakılan kaynaklar
      if (!mute('198.51.100.202')) j.review.push({ t: d1 - 40, type: 'under_ban', cidr: '198.51.100.202', ck: 'cl', cn: 'aws', cm: 'svc', tcp: '80,443', udp: '443', since: d0, n: 1, last: d1 - 40, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 0, cdn_s: '', total: 1,
        ips: [uip('198.51.100.202', 'mod_security (id:2008) triggered', 'web')], via: 1, via_s: 'QUIC.cloud (65.109.39.175)', vx: 0, vq: '' });
      if (!mute('198.51.100.203')) j.review.push({ t: d1 - 50, type: 'under_ban', cidr: '198.51.100.203', ck: 'cl', cn: 'aws', cm: 'svc', tcp: '80,443', udp: '443', since: d0, n: 1, last: d1 - 50, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 1, cdn_s: 'www.site-c.example (QUIC.cloud)', total: 1,
        ips: [uip('198.51.100.203', 'mod_security (id:2008) triggered', 'web')], via: 0, via_s: '', vx: 1, vq: '/usr/local/apache/logs/error_log, /var/log/imunify360-webshield/access.log (-)' });
      // 1.19.28 (H66 + H68): 204 isteği aynı izinli servisin iki adresi getirdi (motor via_join: ad bir kez) → CDN arkasından gelen; 205 isteği izin
      // listesinde olmayan bir adres getirdi (vu 1; motor via_of viau) → ban altında ihlal, notta ub_vu satırı ve adresin kart bağlantısı
      if (!mute('198.51.100.204')) j.review.push({ t: d1 - 60, type: 'under_ban', cidr: '198.51.100.204', ck: 'cl', cn: 'aws', cm: 'svc', tcp: '80,443', udp: '443', since: d0, n: 1, last: d1 - 60, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 0, cdn_s: '', total: 1,
        ips: [uip('198.51.100.204', 'mod_security (id:2008) triggered', 'web')], via: 1, via_s: 'QUIC.cloud (65.109.39.175, 65.109.39.176)', vx: 0, vq: '', vu: 0, vu_s: '' });
      if (!mute('198.51.100.205')) j.review.push({ t: d1 - 70, type: 'under_ban', cidr: '198.51.100.205', ck: 'cl', cn: 'aws', cm: 'svc', tcp: '80,443', udp: '443', since: d0, n: 1, last: d1 - 70, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 0, cdn_s: '', total: 1,
        ips: [uip('198.51.100.205', 'mod_security (id:2008) triggered', 'web')], via: 0, via_s: '', vx: 0, vq: '', vu: 1, vu_s: '203.0.113.50' });
      // 1.16.57: bu IP'nin kendi geçici banı (canlıdaki gibi: kiralık listede ihlal, sonra lfd geçici banladı) → Şu an "geçici banlı",
      // kalan süre çipin altında. Önce çipin içindeydi, dar sütunda çip üç satırlık bir kütleye dönüyordu (canlı, 20.38.175.95)
      if (!j.sts || Array.isArray(j.sts)) j.sts = {};
      j.sts['198.51.100.200'] = { e: 'ban', k: [{ t: 'temp', a: '198.51.100.200', m: 'all', end: j.now + 42600 }] };
      if (!mute('198.18.0.0/16')) j.review.push({ t: d1 - 60, type: 'warn16', cidr: '198.18.0.0/16', n: 5, perm: 5, temp: 0, subnets: 3, wl: '', total: 5,
        ips: ['198.18.7.1', '198.18.7.2', '198.18.8.1', '198.18.8.2', '198.18.9.1'].map(ip => uip(ip, '(sshd) Failed SSH login', 'ssh')),
        ub: { ck: 'part', cn: '198.18.0.0/16', cm: 'ports', tcp: '80,443', udp: '443', since: d0, n: 2, last: d1, csfr: 0, total: 2,
          ips: ['198.18.20.1', '198.18.21.1'].map(ip => uip(ip, 'mod_security (id:2008) triggered', 'web')) } });
      // sağlayıcı listeleri (1.15.171, Faz B "Şu an"): test makinesinde ASN verisi yok, sıralama ve Banlı sağlayıcılar boş kalıyordu →
      // üç belgeleme ASN'si: port listesiyle banlı, her şey banlı, banlı değil (öneri eşiğinde)
      if (!(j.asn_top || []).length) j.asn_top = [
        { asn: '64501', name: 'TEST-PORTS - Example Ports, NL', cc: 'NL', singles: 7, groups: 2, last: d1, svc: 'mread:4,ssh:3', denied: 1, w: 15 },
        { asn: '64502', name: 'TEST-ALL - Example All, US', cc: 'US', singles: 3, groups: 1, last: d1, svc: 'ssh:3', denied: 1, w: 7 },
        { asn: '64503', name: 'TEST-NONE - Example None, DE', cc: 'DE', singles: 5, groups: 5, last: d1, svc: 'web:5', w: 25 }];
      // test makinesinin CSF'inde başka sağlayıcı banı olabilir (ilk sürüm yalnız boşsa ekliyordu, hiç eklenmedi): belgeleme ASN'leri eklenir
      if (!(j.asn_banned || []).some(b => /^6450[12]$/.test(String(b.asn)))) j.asn_banned = (j.asn_banned || []).concat([{ asn: '64501', name: 'TEST-PORTS - Example Ports, NL', how: 'ports', n: 4, tcp: '80,443', udp: '443' }, { asn: '64502', name: 'TEST-ALL - Example All, US', how: 'all', n: 2, tcp: '', udp: '' }]);
    }
    // gövde açıkça verilir: { response, json } birlikte verilince özgün gövde gidiyordu (enjeksiyon hiç işlemiyordu; ölçüldü)
    return route.fulfill({ status: r.status(), contentType: 'application/json', body: JSON.stringify(j) });
  });
  console.log('Arayüz');
  await page.goto(URL, { waitUntil: 'networkidle', timeout: 90000 }); await ready(page);
  check('sayfa açıldı, durum yüklendi', await page.$('.ag-head') !== null);
  // test düzeni: tıklama seçiciyle (tik / page.click) — page.$ ile alınan öğe, panel arada yeniden çizilirse kopar ve takımı durdurur
  // ("Element is not attached to the DOM", 2026-11-24 dört koşunun birinde)
  { const src = require('fs').readFileSync(__filename, 'utf8').split('\n'), hb = [];
    src.forEach((l, i) => { if (/await (?!page\b|l\b)[A-Za-z0-9_]+\.click\(/.test(l)) hb.push(i + 1); });
    check('test düzeni: öğe tutamağıyla tıklama yok (seçiciyle tıklanır)', hb.length === 0, 'satır ' + hb.join(', '));
    const sb = []; src.forEach((l, i) => { if (/(\.ag-tabs \[data-tab=|\.ag-setnav \[data-s)/.test(l) && /waitForTimeout\(/.test(l)) sb.push(i + 1); });
    check('test düzeni: sekme / bölüm değişiminden sonra sabit bekleme yok (sakin: istekler bitene kadar)', sb.length === 0, 'satır ' + sb.join(', ')); }
  // geçici blok banını kaldırma penceresi: motor geçici blokta yalnız csf -tr yapar (geri yükleme yok, csf -r yok) → pencerede geri
  // yükleme kutusu ve "kalıcı listeden kaldırılır" yok; aynı olay kaydıyla kalıcı blokta kutu var (karşılaştırma). Düğme sayfaya
  // eklenip tıklanır: test verisinde geçici blok banı olmayabilir
  // 1.15.143 (P13): kalıcı blokta geri yüklenecekler MOTORDAN (a=restore_plan; motorun seçimi durum tablosunda gerçek veriyle sınanır).
  // Burada motorun iki cevabı verilir: iki tekil (kutu, iki satır) ve hiçbiri (olay kaydının IP'leri banlı / izinli: kutu yok, not var)
  let rplan = null;
  const rpr = async route => { const pd = route.request().postData() || '';
    if (!/^a=restore_plan/.test(pd) || !rplan) return route.fallback();
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, ips: rplan }) }); };
  await page.route('**/api.php', rpr);
  for (const kd of ['temp', 'perm', 'permskip']) {
    rplan = kd === 'perm' ? [{ ip: '203.0.113.5', why: '(sshd) Failed SSH login' }, { ip: '203.0.113.6', why: '(sshd) Failed SSH login' }] : [];
    await page.evaluate(k => { const b = document.createElement('button'); b.id = 'ag-test-ub'; b.setAttribute('data-act', 'unban'); b.setAttribute('data-c', '203.0.113.0/24');
      b.setAttribute('data-kind', k === 'permskip' ? 'perm' : k); b.setAttribute('data-dnd', '0'); b.setAttribute('data-restore', '0'); document.getElementById('ag-app').appendChild(b); }, kd);
    await page.click('#ag-test-ub'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
    const ub = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? { box: !!m.querySelector('#ag-restore'), n: m.querySelectorAll('.ag-rs-l').length, txt: m.innerText } : null; });
    if (kd === 'permskip') check('kalıcı blok: motor hiçbir tekili geri yüklemeyecekse kutu yok, atlananlar notta', !!ub && !ub.box && /geri yüklenmez|not restored/.test(ub.txt), JSON.stringify(ub && { box: ub.box, txt: ub.txt.slice(0, 300) }));
    else if (kd === 'temp') check('geçici blok banını kaldır: geri yükleme kutusu ve "kalıcı listeden" yok', !!ub && !ub.box && !/kalıcı listeden|permanent list/.test(ub.txt), JSON.stringify(ub && { box: ub.box, txt: ub.txt.slice(0, 160) }));
    else check('kalıcı otomatik blok banını kaldır: motorun geri yükleyeceği tekillerle kutu var (2 satır)', !!ub && ub.box && ub.n === 2, JSON.stringify(ub && { box: ub.box, n: ub.n }));
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-modal'), null, { timeout: 5000 }).catch(() => {});
    await page.evaluate(() => { const b = document.getElementById('ag-test-ub'); if (b) b.remove(); });
  }
  await page.unroute('**/api.php', rpr);
  // 1.15.175: kapsanan tekiller silinmiyor; kaldırma penceresi içindeki tek IP banlarını motordan ("in", sgl_inside) gösterir ve
  // "onları da kaldır" kutusu sunar (varsayılan kapalı; kalan kalıcılar eşiği dolduruyorsa uyarı). İşaretlenince istek singles=1 taşır
  let sgReq = '';
  const sgr = async route => { const pd = route.request().postData() || '';
    if (/^a=restore_plan/.test(pd)) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, ips: [],
      in: [{ ip: '203.0.113.5', k: 'p', why: '(sshd) Failed SSH login' }, { ip: '203.0.113.6', k: 'p', why: '(sshd) Failed SSH login' },
           { ip: '203.0.113.7', k: 'p', why: '(sshd) Failed SSH login' }, { ip: '203.0.113.8', k: 't', why: '(sshd) Failed SSH login' }] }) });
    if (/(^|&)a=action/.test(pd) && /name=unban/.test(pd)) { sgReq = pd; return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, code: 0, message: 'test' }) }); }
    return route.fallback(); };
  await page.route('**/api.php', sgr);
  await page.evaluate(() => { const b = document.createElement('button'); b.id = 'ag-test-ub'; b.setAttribute('data-act', 'unban'); b.setAttribute('data-c', '203.0.113.0/24');
    b.setAttribute('data-kind', 'perm'); b.setAttribute('data-dnd', '0'); b.setAttribute('data-restore', '0'); document.getElementById('ag-app').appendChild(b); });
  await page.click('#ag-test-ub'); await page.waitForSelector('.ag-modal #ag-sglout', { timeout: 8000 }).catch(() => {});
  const sg = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); const cb = m && m.querySelector('#ag-sglout');
    return m ? { box: !!cb, on: cb ? cb.checked : null, n: m.querySelectorAll('.ag-rs-l').length, txt: m.innerText } : null; });
  check('blok kaldırma: içindeki tek IP banları listelenir, "onları da kaldır" kutusu varsayılan kapalı, 3 kalıcı tekil eşiği doldurunca uyarı',
    !!sg && sg.box && sg.on === false && sg.n === 4 && /yeniden banlanır|banned again/.test(sg.txt), JSON.stringify(sg && { box: sg.box, on: sg.on, n: sg.n, txt: sg.txt.slice(0, 300) }));
  if (sg && sg.box) {
    await page.click('.ag-modal #ag-sglout'); await page.click('.ag-modal [data-m="ok"]');
    await page.waitForFunction(() => !document.querySelector('.ag-modal'), null, { timeout: 8000 }).catch(() => {});
    for (let i = 0; i < 40 && !sgReq; i++) await page.waitForTimeout(100);
    check('blok kaldırma: kutu işaretlenince istek singles=1 ve katman (perm) taşır', /singles=1/.test(sgReq) && /layer=perm/.test(sgReq), sgReq.slice(0, 200));
  }
  await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-modal'), null, { timeout: 5000 }).catch(() => {});
  await page.evaluate(() => { const b = document.getElementById('ag-test-ub'); if (b) b.remove(); });
  await page.unroute('**/api.php', sgr);
  // Tur süresi ipucu: calistir.sh'nin olay kaydına eklediği tur (motorun durum çıktısından): kısmen inen liste "indirilemedi" der
  const tips = await page.$$eval('.ag-spark i', L => L.map(i => i.title));
  check('Tur süresi ipucu turu uzatan işleri yazar (yenilenen, inemeyen, csf -r)', tips.some(x => /izinli servis listeleri yenilendi/.test(x) &&
    /kiralık listeler: 7\/8 yenilendi, 1 indirilemedi/.test(x) && /csf -r 1× \(4 sn\)/.test(x)), tips.slice(-2).join(' | '));
  // sekmeler, iki genişlikte
  for (const tab of ['overview', 'history', 'prov', 'settings']) {
    for (const width of [1280, 390]) {
      await page.setViewportSize({ width, height: 900 });
      if (await tik(page, `.ag-tabs [data-tab="${tab}"]`)) await sakin(page);
      await layoutChecks(page, tab, width);
      await shot(`${tab}-${width}`);
      // 1.16.55: açılmış satırlar da (satırın IP tablosu "Şu an" sütunuyla) — kapalı satırlarla ölçülüyordu; canlıda 480 px'lik WHM
      // bölmesinde aralık banı satırının IP tablosu kartın sağından taşıp kesildi. Her listenin ilk açılır satırı açılır, ölçülür, kapatılır
      if (tab === 'overview') {
        const acW = width === 390 ? [390, 480] : [width];
        const acn = await page.evaluate(() => { let n = 0; document.querySelectorAll('.ag-tbl').forEach(t => { const b = t.querySelector('[data-act="toggle"]'); if (b) { b.click(); n++; } }); return n; });
        await page.waitForTimeout(600);
        check(`${width} px · genel bakışta açılır satırlar var (açık hâl ölçülür)`, acn > 0, String(acn));
        for (const w of acW) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'overview-acik', w); await shot(`overview-acik-${w}`); }
        await page.setViewportSize({ width, height: 900 });
        await page.evaluate(() => { document.querySelectorAll('.ag-tbl').forEach(t => { const b = t.querySelector('[data-act="toggle"][aria-expanded="true"], .open [data-act="toggle"]') || t.querySelector('[data-act="toggle"]'); if (b) b.click(); }); });
        await page.waitForTimeout(400);
      }
      if (tab === 'overview') {
        // Faz B: Kontrol edilecekler sütun adı "Bulgu" (satırın bulgusu), ayrıca "Şu an" sütunu; her satırda Şu an hücresi
        const rv = await page.evaluate(() => { const s = document.getElementById('ag-sec-review'); if (!s) return null;
          const th = Array.from(s.querySelectorAll('.ag-thead .ag-th')).map(x => x.textContent.trim().toLowerCase());
          const rows = s.querySelectorAll('.ag-tr.ag-tr-r'), now = s.querySelectorAll('.ag-tr.ag-tr-r > .ag-td-now');
          return { th, rows: rows.length, now: now.length }; });
        // Faz B nesne satırları: Aktif aralık banlarında "Şu an" sütunu (kural düz yazı, kapsayan ban çipin eki — Sahip sütununda
        // kapsama etiketi yok); İzlenenler'de her satırda Şu an hücresi
        const ob = await page.evaluate(() => { const g = document.getElementById('ag-sec-groups');
          const gth = g ? Array.from(g.querySelectorAll('.ag-thead .ag-th')).map(x => x.textContent.replace(/[↑↓]/g, '').trim().toLowerCase()) : null;
          const ownTag = g ? g.querySelectorAll('.ag-td-own .ag-ctag, .ag-td-own .ag-pill').length : 0;
          const p = Array.from(document.querySelectorAll('.ag-card')).find(c => c.querySelector('.ag-tr-p'));
          return { gth, ownTag, prow: p ? p.querySelectorAll('.ag-tr.ag-tr-p').length : 0, pnow: p ? p.querySelectorAll('.ag-tr.ag-tr-p > .ag-td-now').length : 0 }; });
        check(`${width} px · Aktif aralık banları "Şu an" sütunu, Sahip'te kapsama etiketi yok; İzlenenler her satırda Şu an`,
          (!ob.gth || !ob.gth.length || ob.gth.some(x => /^(şu an|now)$/.test(x))) && ob.ownTag === 0 && ob.pnow === ob.prow, JSON.stringify(ob));   // boş listede başlık yok
        check(`${width} px · Kontrol edilecekler: Bulgu ve Şu an sütunu, her satırda Şu an hücresi`, rv === null || (rv.th.some(x => /^(bulgu|finding)$/.test(x)) && rv.th.some(x => /^(şu an|now)$/.test(x)) && rv.rows > 0 && rv.now === rv.rows), JSON.stringify(rv));
        // 1.16.57 STANDART: CSF'teki her aralık banı Aktif banlar'da. Eklenti dışı satırlar (enjekte: kalıcı + geçici) "Eklenti dışı" süzgeciyle
        // ayrılır; durum rozeti türü yazar, satırın notu ve kalan süresi kural satırında, kısmen kapsayan kiralık liste kuralıyla; ⋯ menüsünde
        // Banı kaldır (önce bu satırlar listede hiç yoktu: canlı 104.28.0.0/16'da kaldırılacak yer yoktu)
        const xc = '#ag-sec-groups [data-act="gf"][data-f="ext"]';
        // listede yalnız eklenti dışı satır varsa süzgeç çipi çizilmez (Tümü ile aynı); o zaman "pill" denetimi her satırın bu türde olduğunu sınar
        const xok = (await tik(page, xc)) || !(await page.locator('#ag-sec-groups .ag-item[data-row] .ag-td-state .ag-pill-t').evaluateAll(a => a.some(p => !/^(dış satır|external)$/.test(p.textContent.trim()))));
        await page.waitForTimeout(400);
        const ex = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-sec-groups .ag-item[data-row]')).map(r => ({ c: r.getAttribute('data-row'),
          pill: ((r.querySelector('.ag-td-state .ag-pill-t') || {}).textContent || '').trim(), rule: ((r.querySelector('.ag-td-state .ag-rule-t') || {}).textContent || ''),
          tag: ((r.querySelector('.ag-td-state .ag-ctag') || {}).textContent || '').replace(/\s+/g, ' ').trim(), lock: !!r.querySelector('.ag-td-state .ag-pill svg') })));
        const e96 = ex.find(x => x.c === '198.18.96.0/20') || {}, e112 = ex.find(x => x.c === '198.18.112.0/24') || {};
        // test makinesinin csf.deny'sinde eklenti dışı satır olabilir: enjekte edilen iki satır listede olmalı, süzgeçteki her satır aynı türde
        const xk = { xok, n: ex.length >= 2, pill: ex.every(x => /^(dış satır|external)$/.test(x.pill)), rule: /SPAM REQUEST/.test(e96.rule), lock: !!e96.lock && !e112.lock,
          tag: /^(kiralık listede · kapalı: Web|in a rented-server list · closed: Web)$/.test(e96.tag), temp: /elle geçici aralık/.test(e112.rule) && /dk|min/.test(e112.rule) };
        check(`${width} px · eklenti dışı aralık banları Aktif banlar'da: süzgeç, rozet, not, silinmez işareti, kısmen kapsayan liste, kalan süre`,
          Object.values(xk).every(Boolean), JSON.stringify(xk) + ' ' + JSON.stringify([e96, e112]));
        let xa = [];
        if (await tik(page, '#ag-sec-groups .ag-item[data-row="198.18.96.0/20"] [data-act="menu"]')) {
          await page.waitForTimeout(400);
          xa = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-sec-groups .ag-item[data-row="198.18.96.0/20"] .ag-menu [data-act]')).map(b => b.getAttribute('data-act')));
          await page.keyboard.press('Escape'); await page.waitForTimeout(300);
        }
        check(`${width} px · eklenti dışı aralık banının menüsünde Banı kaldır`, xa.includes('unban'), xa.join(','));
        // Şu an çipi tek satır: geçici banın kalan süresi çipin içinde değil altında düz yazı (Aktif banlar'ın kural satırıyla aynı)
        const tb = await page.evaluate(() => { const r = document.querySelector('#ag-sec-review .ag-item[data-row="198.51.100.200"] .ag-td-now');
          if (!r) return null; const p = r.querySelector('.ag-pill'), s = r.querySelector('.ag-now-s');
          return { pill: p ? p.textContent.trim() : '', h: p ? Math.round(p.getBoundingClientRect().height) : 0, sub: s ? s.textContent.trim() : '' }; });
        check(`${width} px · Şu an: "geçici banlı" çipi tek satır, kalan süre altında`, !!tb && /^(geçici banlı|banned temporarily)$/.test(tb.pill) && tb.h <= 24 && /(kaldı|left)$/.test(tb.sub), JSON.stringify(tb));
        await tik(page, '#ag-sec-groups [data-act="gf"][data-f="all"]'); await page.waitForTimeout(300);
        await page.mouse.move(1, 1);   // fare tıklanan yerde kalırsa altındaki başlık :hover rengiyle ölçülür (görünüm envanteri)
      }
      // 1.15.187 (kullanıcı: "telefonda neyin ne olduğu anlaşılıyor mu"): telefonda sütun başlığı yok → değer kendi anlamını taşır. İzlenenler'de
      // kalan süre "… kaldı" (yalnız "2 gün" ne olduğu belirsizdi), sahip adı kesilmez; Geçmiş'te "Şu an" her satırda aynı yerde (rozetin
      // altında kendi satırı; önce sığınca yanına, sığmayınca alta düşüyordu)
      if (width === 390 && tab === 'overview') {
        const pw = await page.evaluate(() => { const out = [], R = Array.from(document.querySelectorAll('.ag-tr.ag-tr-p'));
          R.forEach(r => { const l = r.querySelector('.ag-td-left'), o = r.querySelector('.ag-td-own .ag-org'), c = (r.querySelector('.ag-td-stack') || {}).innerText || '?';
            if (l && !/kaldı|left|günden az|under a day/.test(l.innerText)) out.push('kalan:' + c + ':' + l.innerText.trim());
            if (o && o.scrollWidth > o.clientWidth + 1) out.push('kesik sahip:' + c); });
          return { n: R.length, out }; });
        check('390 px · İzlenenler: kalan süre "… kaldı" diye yazılır, sahip adı kesilmez', pw.n > 0 && !pw.out.length, JSON.stringify(pw));
        // sahibi olan aralık kartı (izlenen bloğa uzun adlı sahip enjekte edilir): başlığın alt satırında ayraç satır sonunda kalmaz
        const G1 = '.ag-tr.ag-tr-p .ag-cidr[data-ip*="/"]';
        if (await tik(page, G1)) { await page.waitForSelector('.ag-drawer #ag-dr-sub .ag-own-s', { timeout: 15000 }).catch(() => {});
          const hs = await page.evaluate(() => { const s = document.querySelector('.ag-drawer #ag-dr-sub'); return s ? { own: !!s.querySelector('.ag-own-s'), bad: s.innerText.split('\n').filter(x => /[·•]\s*$/.test(x)), txt: s.innerText } : null; });
          check('390 px · aralık kartı başlığı: sahip kendi satırında, satır sonunda ayraç yok', !!hs && hs.own && !hs.bad.length, JSON.stringify(hs));
          await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer.open, .ag-drawer'), null, { timeout: 5000 }).catch(() => {}); }
        else check('390 px · aralık kartı başlığı: test verisinde izlenen blok var', false, 'yok');
      }
      if (width === 390 && tab === 'history') {
        const hn = await page.evaluate(() => { const out = [], N = Array.from(document.querySelectorAll('.ag-ev-t > .ag-now'));
          // kendi satırı = satırın tam genişliği (yanına sığsa da); rozetin üstünde değil
          N.forEach(n => { const r = n.getBoundingClientRect(), pw = n.parentElement.getBoundingClientRect().width, p = n.previousElementSibling;
            if (r.width < pw - 2 || (p && r.top < p.getBoundingClientRect().bottom - 1)) out.push((n.parentElement.innerText || '').slice(0, 40)); });
          return { n: N.length, out }; });
        check('390 px · Geçmiş: "Şu an" her satırda rozetin altında kendi satırında', hn.n > 0 && !hn.out.length, JSON.stringify(hn));
      }
      if (width === 390 && tab === 'overview') {
        // başlık düğmeleri telefonda tek sırada (sağda alt alta dizilince başlık iki kat yükseliyordu)
        const tops = await page.$$eval('.ag-head-actions .ag-btn', L => L.map(b => Math.round(b.getBoundingClientRect().top)));
        check('390: başlık düğmeleri aynı satırda', tops.length >= 3 && Math.max(...tops) - Math.min(...tops) <= 2, tops.join(','));
        // IP sorgula telefonda özet kartlarının hemen altında, listelerden önce (önce iki sütun alt alta dizilince en alta düşüyordu)
        const lk = await page.evaluate(() => { const g = document.querySelector('.ag-grid:not(.ag-provtab)'); const c = document.querySelector('.ag-lkcard'); if (!g || !c) return null;
          const ust = Array.from(g.querySelectorAll('.ag-card')).filter(x => x !== c && x.offsetParent).map(x => Math.round(x.getBoundingClientRect().top));
          const k = document.querySelector('.ag-kpis'); return { lk: Math.round(c.getBoundingClientRect().top), ilk: Math.min(...ust), kpiAlt: k ? Math.round(k.getBoundingClientRect().bottom) : 0 }; });
        check('390: IP sorgula özet kartlarının altında, öteki kartlardan önce', !!lk && lk.lk < lk.ilk && lk.lk > lk.kpiAlt, JSON.stringify(lk));
        // tablet (tek sütun) de aynı; masaüstünde (iki sütun) sağ sütunun başında, listelerle aynı hizada
        const lkW = async (w) => { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300);
          return page.evaluate(() => { const g = document.querySelector('.ag-grid:not(.ag-provtab)'); const c = document.querySelector('.ag-lkcard'); if (!g || !c) return null;
            const r = c.getBoundingClientRect(), L = Array.from(g.querySelectorAll('.ag-card')).filter(x => x !== c && x.offsetParent).map(x => x.getBoundingClientRect());
            return { lk: Math.round(r.top), x: Math.round(r.left), ilk: Math.min(...L.map(q => Math.round(q.top))), ilkX: Math.round(L[0].left), sw: document.documentElement.scrollWidth, w: innerWidth }; }); };
        const t9 = await lkW(900), t12 = await lkW(1280); await page.setViewportSize({ width: 390, height: 900 }); await page.waitForTimeout(300);
        check('900 (tablet): IP sorgula öteki kartlardan önce, taşma yok', !!t9 && t9.lk < t9.ilk && t9.sw <= t9.w, JSON.stringify(t9));
        check('1280: IP sorgula sağ sütunun başında (listelerle aynı hiza)', !!t12 && Math.abs(t12.lk - t12.ilk) <= 2 && t12.x > t12.ilkX, JSON.stringify(t12));
      }
      if (width === 1280 && tab === 'history') {
        // 1.16.57 SAYFA BOYU: varsayılan listenin yerinden (Geçmiş tam sekme: 20); sayfa çubuğunda 5 seçilince sayfada 5 satır, seçim
        // tarayıcıda hatırlanır (yeniden yüklemede de 5); 20'ye geri alınır. Önce boy her listede elle yazılı sayıydı (3–20)
        const evN = () => page.evaluate(() => document.querySelectorAll('#ag-events .ag-ev').length);
        const pgOn = () => page.evaluate(() => { const b = document.querySelector('.ag-pg-n.on[data-k="ep"]'); return b ? b.textContent : ''; });
        const n0 = await evN(), on0 = await pgOn();
        let n5 = -1, on5 = '', n5r = -1;
        if (await tik(page, '.ag-pager .ag-pg-n[data-k="ep"][data-n="5"]')) {
          await page.waitForTimeout(400); n5 = await evN(); on5 = await pgOn();
          await page.reload({ waitUntil: 'networkidle' }); await ready(page); if (await tik(page, '.ag-tabs [data-tab="history"]')) await sakin(page);
          n5r = await evN();
          await tik(page, '.ag-pager .ag-pg-n[data-k="ep"][data-n="20"]'); await page.waitForTimeout(400); await page.mouse.move(1, 1);
        }
        check('Geçmiş: sayfa boyu varsayılanı 20, seçim (5) uygulanır ve tarayıcıda hatırlanır', on0 === '20' && n0 <= 20 && n0 > 5 && on5 === '5' && n5 <= 5 && n5r <= 5 && (await evN()) === n0,
          JSON.stringify({ n0, on0, n5, on5, n5r }));
        // zaman sütunu bütün satırlarda aynı sağ kenarda (menüsüz satırlar 42 px sağa kayıyordu); her satırda menü hücresi var
        const r = await page.evaluate(() => { const rows = Array.from(document.querySelectorAll('#ag-events .ag-ev')); if (!rows.length) return null;
          const R = rows.map(x => { const t = x.querySelector('.ag-ev-time'); return t ? Math.round(t.getBoundingClientRect().right) : -1; }).filter(v => v > 0);
          // tarih metninin sağ kenarı: aç/kapa işaretinin yeri her satırda ayrılmış olmalı (yoksa rakamlar kayar)
          const T = rows.map(x => { const t = x.querySelector('.ag-ev-time'); if (!t || !t.firstChild || t.firstChild.nodeType !== 3) return -1; const rg = document.createRange(); rg.selectNodeContents(t.firstChild); return Math.round(rg.getBoundingClientRect().right); }).filter(v => v > 0);
          return { n: rows.length, spread: Math.max(...R) - Math.min(...R), textSpread: T.length ? Math.max(...T) - Math.min(...T) : 0, noMenu: rows.filter(x => !x.querySelector('.ag-ev-m')).length }; });
        check('1280: Geçmiş satırlarında zaman sütunu ve tarih metni aynı hizada, her satırda menü hücresi', r === null || (r.spread <= 1 && r.textSpread <= 1 && r.noMenu === 0), r ? JSON.stringify(r) : 'olay yok, atlandı');
        // Geçmiş araması (1.15.165): motor bütün olay kaydında arar; IP yazılınca o IP'nin olayı ve onu içeren /24'ün olayı gelir,
        // başkası gelmez; kutu odağını korur; temizleyince liste geri gelir (calistir.sh 21 + 1 olay ekler)
        // Faz B "Şu an" alanı (nowChip): adresin yalnız en yeni satırında, başlık satırında olay rozetinin ardında; açıklama metninin
        // içinde not yok (eski stateNote)
        const now = await page.evaluate(() => { const L = Array.from(document.querySelectorAll('#ag-events .ag-ev')); const seen = {}, cift = [], yer = [];
          L.forEach(x => { const n = x.querySelector('.ag-now'); if (!n) return; const a = (x.querySelector('.ag-ev-t [data-ip], .ag-ev-t .ag-cidr') || {}).textContent;
            if (seen[a]) cift.push(a); seen[a] = 1; if (!n.parentElement.classList.contains('ag-ev-t') || !(n.previousElementSibling && n.previousElementSibling.classList.contains('ag-pill'))) yer.push(a); });
          return { n: Object.keys(seen).length, cift, yer, dNot: document.querySelectorAll('#ag-events .ag-ev-d .ag-ev-st').length }; });
        check('Geçmiş: "Şu an" alanı adres başına bir kez, başlıkta olay rozetinin ardında; açıklamada not yok', now.cift.length === 0 && now.yer.length === 0 && now.dNot === 0, JSON.stringify(now));
        const QB = '.ag-lq[data-l="ev"]', qb = !!(await page.$(QB));   // seçiciyle (sonuç gelince sayfa yeniden çizilir, tutamak kopar)
        check('Geçmiş: arama kutusu var (liste bir sayfadan uzun)', qb);
        if (qb) {
          await page.fill(QB, '192.0.2.110');
          await page.waitForFunction(() => { const L = document.querySelectorAll('#ag-events .ag-ev'); return L.length > 0 && L.length <= 5 && !/aranıyor|Searching/.test(document.querySelector('#ag-events').innerText); }, null, { timeout: 15000 }).catch(() => {});
          const s = await page.evaluate(() => ({ adr: Array.from(document.querySelectorAll('#ag-events .ag-ev .ag-ev-t')).map(x => (x.querySelector('[data-ip],.ag-cidr') || x).textContent.trim()),
            odak: document.activeElement && document.activeElement.getAttribute('data-l') }));
          const a = s.adr.join(' ');
          check('Geçmiş araması: IP\'nin olayı ve onu içeren /24 olayı gelir, başkası gelmez; kutu odakta', s.adr.length === 2 && /192\.0\.2\.110\b/.test(a) && /192\.0\.2\.0\/24/.test(a) && s.odak === 'ev', JSON.stringify(s));
          await page.fill(QB, '');
          await page.waitForFunction(() => document.querySelectorAll('#ag-events .ag-ev').length > 5, null, { timeout: 15000 }).catch(() => {});
          check('Geçmiş araması: kutu temizlenince liste geri gelir', await page.$$eval('#ag-events .ag-ev', L => L.length) > 5);
        }
      }
      if (width === 390 && tab === 'history') {
        // Geçmiş satırı: zaman ayrıntı metninin içinde (başlıktaki gizli), ⋯ üst satırın sağında; zaman hiçbir satırda tek başına
        // bir satır başında kalmaz (önünde metin olur; rozetler arada kalıp saati alta itiyordu); durum rozetsiz satır en çok 100 px
        const r = await page.evaluate(() => { const L = Array.from(document.querySelectorAll('.ag-ev')); if (!L.length) return null;
          const e = L[0], b = e.querySelector('.ag-ev-b'), d = e.querySelector('.ag-ev-d'), t = e.querySelector('.ag-ev-t .ag-ev-time'), t2 = e.querySelector('.ag-ev-tm2'), m = e.querySelector('.ag-ev-m');
          const alone = L.filter(x => { const dd = x.querySelector('.ag-ev-d'), tt = x.querySelector('.ag-ev-tm2'); if (!dd || !tt || !dd.textContent.replace(tt.textContent, '').trim()) return false;
            return tt.getBoundingClientRect().left - dd.getBoundingClientRect().left < 8; }).length;
          // uzun adres (10.255.255.254) ile tür rozeti sığmayınca rozet alta geçer: o satırda bir satır fazlası olağan (125 px)
          const tall = L.filter(x => { if (x.querySelector('.ag-ev-st')) return false;
            // adres öğesi kendi seçicisiyle: "yeni" noktalı satırda ilk öğe nokta (1.15.165'te yeni test olaylarıyla ortaya çıktı)
            const tt = x.querySelector('.ag-ev-t'), a = tt && (tt.querySelector('[data-ip], .ag-cidr') || tt.firstElementChild), p = tt && tt.querySelector('.ag-pill');
            const wr = a && p && p.getBoundingClientRect().top >= a.getBoundingClientRect().bottom - 2;
            // sahip bloğu (.ag-ev-o) sayılmaz: uzun ad kesilmeden alt satırlara kayar (kimlik kesilmez kuralı; canlıda "AS9121 TTNet Turk
            // Telekomunikasyon…" 56 px, satır 104 px). Sınır başlık + ayrıntı + saat içindir
            const oh = (y => { const o = y.querySelector('.ag-ev-o'); return o ? o.getBoundingClientRect().height : 0; });
            return x.getBoundingClientRect().height - oh(x) > (wr ? 125 : 100); }).map(x => Math.round(x.getBoundingClientRect().height));
          return { ok: !!(d && t2) && d.contains(t2) && t2.getBoundingClientRect().height > 0 && (!t || t.getBoundingClientRect().height === 0),
            menuTop: m ? Math.round(m.getBoundingClientRect().top - b.getBoundingClientRect().top) : 0, alone, tall }; });
        check('390: Geçmiş satırında zaman ayrıntıda ve tek başına kalmıyor, menü üstte, rozetsiz satır ≤ 100 px', r === null || (r.ok && r.menuTop <= 6 && r.alone === 0 && r.tall.length === 0), r ? JSON.stringify(r) : 'olay yok, atlandı');
        // aynı bilgi bir satırda iki kez yazılmaz ("Sunucu IP'si · … · beyaz liste: sunucu IP'si" gibi)
        const tek = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-ev-d')).map(d => {
          const tm = d.querySelector('.ag-ev-tm2'); const s = d.textContent.replace(tm ? tm.textContent : '', '');
          const P = s.split('·').map(x => x.trim().toLowerCase()).filter(x => x.length > 3);
          return P.some((a, i) => P.some((b, j) => i !== j && (a === b || b.endsWith(': ' + a)))) ? s.trim().slice(0, 90) : null; }).filter(Boolean));
        check('390: Geçmiş satırında aynı bilgi iki kez yok', tek.length === 0, tek.slice(0, 3).join(' | '));
        // önünde metin olan saat metne yapışmaz ("10 kez31.10 12:58"): ayırıcı (· ) görünür
        const yap = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-ev-d .ag-ev-tm2')).filter(tm => {
          if (!tm.getBoundingClientRect().width) return false;
          const d = tm.closest('.ag-ev-d'), r = document.createRange(); r.setStart(d, 0); r.setEndBefore(tm);
          const once = r.toString().trim(), c = getComputedStyle(tm, '::before').content;
          return once && !/[·]$/.test(once) && (!c || c === 'none' || c === 'normal'); }).map(tm => tm.closest('.ag-ev-d').textContent.trim().slice(0, 60)));
        check('390: Geçmiş satırında saat metne yapışık değil', yap.length === 0, yap.slice(0, 3).join(' | '));
      }
    }
  }
  // kısa telefon ekranı (tarayıcı çubukları açıkken): Terimler penceresi başlığı ve Kapat düğmesiyle görünüm içinde kalmalı
  await page.setViewportSize({ width: 390, height: 560 });
  await page.click('.ag-tabs [data-tab="overview"]'); await sakin(page);
  {
    if (await tik(page, '[data-act="terms"]')) {
      await page.waitForTimeout(600);
      const r = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null; const h = m.querySelector('.ag-modal-h'), f = m.querySelector('.ag-modal-f');
        const R = e => e ? e.getBoundingClientRect() : null, mh = R(h), mf = R(f); return { ok: !!(mh && mf) && mh.top >= 0 && mf.bottom <= window.innerHeight, head: mh && Math.round(mh.top), foot: mf && Math.round(mf.bottom), vh: window.innerHeight }; });
      check('390×560: Terimler penceresi başlık ve Kapat ile görünüm içinde', !!r && r.ok, JSON.stringify(r));
      await page.keyboard.press('Escape'); await page.waitForTimeout(300);
    }
  }
  // Ayarlar: sayı kutusunun + / − düğmesi bir adım atar (kaydedilmez; geri alınır)
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.click('.ag-tabs [data-tab="settings"]');
  await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(function () {}); await sakin(page);
  {
    // Ayarlar ilk açılışta menünün ilk bölümüyle (Genel) gelir; öncelik sırası menüdeki sırayla aynı
    const first = await page.$$eval('.ag-setnav [data-s]', L => ({ f: L[0] && L[0].getAttribute('data-s'), on: (L.filter(b => b.classList.contains('on'))[0] || {}).getAttribute ? L.filter(b => b.classList.contains('on'))[0].getAttribute('data-s') : null }));
    check('Ayarlar: ilk açılışta ilk bölüm (Genel) seçili', first.f === 'general' && first.on === 'general', JSON.stringify(first));
  }
  {
    // her bölüm aynı kalıpla açılır: ilk öğe tek satır açıklama, sonra kartlar (bölümler arası geçişte içerik kaymasın)
    const secs = await page.$$eval('.ag-setnav [data-s]', L => L.map(b => b.getAttribute('data-s')));
    const bad = [], tops = [], edge = [], pw = [], dup = [], stb = [];
    for (const s of secs) {
      await page.click(`.ag-setnav [data-s="${s}"]`); await sakin(page);
      const r = await page.evaluate(() => { const m = document.querySelector('.ag-setmain'); const f = m && m.firstElementChild; const n = f && f.nextElementSibling;
        // kart içeriği kartın kenarına yapışmaz: metin, giriş kutusu, düğme kartın sol / sağ kenarından en az 12 px içeride (AbuseIPDB kartı
        // ortak kart gövdesi olmadan yazılmıştı, metin kenara dayanıyordu — kullanıcı ekranı 1.15.114)
        const E = [];
        (m ? m.querySelectorAll('.ag-card') : []).forEach(function (c) {
          const cr = c.getBoundingClientRect(); if (!cr.width) return;
          c.querySelectorAll('input, button, select, textarea, label, p, span, a').forEach(function (x) {
            const xr = x.getBoundingClientRect(); if (!xr.width || !xr.height || getComputedStyle(x).visibility === 'hidden') return;
            if (!x.matches('input, button, select, textarea') && !Array.from(x.childNodes).some(function (n) { return n.nodeType === 3 && n.textContent.trim(); })) return;
            if (xr.left - cr.left < 12 || cr.right - xr.right < 12) E.push(((c.querySelector('.ag-card-h h2') || {}).textContent || '?').trim().slice(0, 30) + ' → ' + (x.textContent || x.placeholder || x.tagName).trim().slice(0, 30) + ' ' + Math.round(xr.left - cr.left) + '/' + Math.round(cr.right - xr.right));
          });
        });
        // parola alanı yok: tarayıcının parola yöneticisi sayfayı giriş formu sanıp kayıtlı kullanıcı adını WHM'in arama kutusuna yazıyordu
        const P = Array.from(document.querySelectorAll('input[type="password"]')).map(function (x) { return x.id || x.name || '?'; });
        // AYAR TABLOSU standardı (1.16.14): aynı ayar bir bölümde iki kez çizilmez (aynı etiket ayrı kartlarda yineleniyordu: "Listeleri
        // yenile", "İndirilemezse uyar", "Durum"); tablodaki seçim kutuları tek genişlikte
        const LB = {}; (m ? m.querySelectorAll('.ag-field-l label') : []).forEach(function (l) { const x = l.textContent.trim(); if (x) LB[x] = (LB[x] || 0) + 1; });
        // tabloda aynı sütunun hücreleri aynı türden giriş: biri seçim kutusu, öteki sayı kutusu olmaz (yeni eklenen iki uyarı süresi sayı
        // kutusuyla çizilmişti, kardeşleri seçim kutusu; gerçek CSF verisiyle açılan panelde görüldü)
        const KT = {}; (m ? m.querySelectorAll('.ag-stb .ag-stb-c:not(.na)') : []).forEach(function (c) { const l = c.getAttribute('data-l'); (KT[l] = KT[l] || {})[c.querySelector('select') ? 'seçim' : c.querySelector('.ag-numwrap') ? 'sayı' : '?'] = 1; });
        const SW = {}; (m ? m.querySelectorAll('.ag-stb .ag-sel') : []).forEach(function (x) { const w = Math.round(x.getBoundingClientRect().width); if (w) SW[w] = 1; });
        return { lead: !!(f && f.classList.contains('ag-sec-lead') && f.textContent.trim()), top: n ? Math.round(n.getBoundingClientRect().top) : -1, E: E, P: P,
          dup: Object.keys(LB).filter(function (k) { return LB[k] > 1; }), sw: Object.keys(SW), kt: Object.keys(KT).filter(function (k) { return Object.keys(KT[k]).length > 1; }), nstb: m ? m.querySelectorAll('.ag-stb').length : 0,
          // her tablo satırı işleyişini söyler (1.16.38: yenileme / bildirim süresinin ne zaman denendiği ekrandan okunmuyordu)
          how: m ? Array.from(m.querySelectorAll('.ag-stb-r')).filter(function (x) { return !x.querySelector('.ag-how'); }).map(function (x) { return (x.firstChild || {}).textContent || '?'; }) : [] }; });
      r.dup.forEach(function (x) { dup.push(s + ': ' + x); }); if (r.sw.length > 1) stb.push(s + ': kutu genişlikleri ' + r.sw.join('/')); r.kt.forEach(function (x) { stb.push(s + ': "' + x + '" sütununda karışık giriş türü'); }); if ((s === 'src' || s === 'server') && !r.nstb) stb.push(s + ': tablo yok'); r.how.forEach(function (x) { stb.push(s + ': "' + x + '" satırı işleyişini söylemiyor'); });
      if (!r.lead) bad.push(s + ': açıklama yok'); else tops.push(r.top);   // ilk kartın üst kenarı bölümden bölüme aynı olmalı
      r.E.forEach(function (x) { edge.push(s + ': ' + x); }); r.P.forEach(function (x) { pw.push(s + ': ' + x); });
      // 1.16.76: ara genişlikte (960 px: yan menü yanda, içerik ~600 px) ayar tablosunun hiçbir hücresi şerit kadar daralmaz (ilk sütun
      // bir harf genişliğine sıkışıp ad harf harf alt alta yazıyordu; denetimin görüntüsünde bulundu)
      if (r.nstb) { await page.setViewportSize({ width: 960, height: 900 }); await page.waitForTimeout(300);
        const dar = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-setmain .ag-stb > div')).filter(function (c) { const w = c.getBoundingClientRect().width; return w > 0 && w < 80 && c.textContent.trim().length > 3; }).map(function (c) { return c.textContent.trim().slice(0, 18) + ' ' + Math.round(c.getBoundingClientRect().width) + 'px'; }).slice(0, 4));
        dar.forEach(function (x) { stb.push(s + ' 960: şerit hücre ' + x); });
        await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(300); }
      if (s === 'server') { await shot('ayar-sunucu-1280'); await page.setViewportSize({ width: 390, height: 900 }); await page.waitForTimeout(400); await shot('ayar-sunucu-390');
        const r2 = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-setmain .ag-card')).filter(function (c) { return c.scrollWidth > c.clientWidth + 1; }).map(function (c) { return ((c.querySelector('h2') || {}).textContent || '?').trim().slice(0, 30); }));
        r2.forEach(function (x) { edge.push('server 390: taşan kart ' + x); });
        // dar kapta tablo satır başına bloktur: başlık satırı görünmez, her alan etiketini taşır (başlık satırı bir kez alt alta kalmıştı)
        const r3 = await page.evaluate(() => { const T = document.querySelector('.ag-setmain .ag-stb'); if (!T) return ['tablo yok'];
          const o = []; T.querySelectorAll('.ag-stb-h').forEach(function (h) { if (h.getBoundingClientRect().height > 0) o.push('başlık görünüyor: ' + h.textContent.trim()); });
          T.querySelectorAll('.ag-stb-c:not(.na), .ag-stb-n').forEach(function (c) { if (!getComputedStyle(c, '::before').content.replace(/["']/g, '').trim() || getComputedStyle(c, '::before').content === 'none') o.push('etiketsiz alan'); });
          return o; });
        r3.forEach(function (x) { stb.push('server 390: ' + x); });
        await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(300); }
    }
    const spread = tops.length ? Math.max(...tops) - Math.min(...tops) : 0;
    check('Ayarlar: her bölüm açıklama ile başlıyor, ilk kart aynı hizada (±24 px)', bad.length === 0 && spread <= 24, bad.join(' | ') + ' ' + tops.join(','));
    check('Ayarlar: kart içeriği kart kenarına yapışmaz (≥12 px), telefonda kart taşmaz', edge.length === 0, edge.slice(0, 6).join(' | '));
    check('Ayarlar: parola türünde alan yok (tarayıcı WHM arama kutusunu dolduruyordu)', pw.length === 0, pw.join(' | '));
    check('Ayarlar: aynı etiket bir bölümde iki kez çizilmez (yinelenen ayar tabloya girer)', dup.length === 0, dup.join(' | '));
    check('Ayarlar: ayar tablosu — Kaynaklar ve Sunucu bölümünde var, kutuları tek genişlikte, telefonda satır başına etiketli blok', stb.length === 0, stb.slice(0, 6).join(' | '));
    // AbuseIPDB kayıtlı anahtar (1.15.122, kullanıcı: "anahtar kayıtlıysa kutuda olsun"): test makinesinde anahtar yok → ayar cevabı
    // "kayıtlı" taklit edilir. Kutuda maskeli anahtar (salt okunur), Değiştir ile boş yazılabilir kutu + Vazgeç; beş ayar; iki genişlikte düzen
    {
      const cfr = async route => {
        const pd = route.request().postData() || '';
        if (!/^a=config_get/.test(pd)) return route.continue();
        let r; try { r = await route.fetch(); } catch (e) { return; }
        let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok) j.abuse = Object.assign({}, j.abuse || {}, { set: true, tail: 'WXYZ', today: 3, btoday: 1 });
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) });
      };
      await page.route('**/api.php*', cfr);
      await page.click('.ag-tabs [data-tab="overview"]').catch(() => {}); await sakin(page);
      await page.click('.ag-tabs [data-tab="settings"]'); await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(() => {});
      if (await tik(page, '.ag-setnav [data-s="server"]')) await page.waitForSelector('#ag-abkey', { timeout: 10000 }).catch(() => {});
      const k0 = await page.evaluate(() => { const i = document.getElementById('ag-abkey'); const c = i && i.closest('.ag-card');
        return i ? { ro: i.readOnly, v: i.value, sec: i.classList.contains('ag-secret'), edit: !!(c && c.querySelector('[data-act="abuseedit"][data-v="1"]')), clr: !!(c && c.querySelector('[data-act="abuseclr"]')),
          on: !!(c && c.querySelector('[data-k="ABUSE_ON"]')), f: ['ABUSE_CACHE_H', 'ABUSE_IP_MAX', 'ABUSE_BLK_MAX', 'ABUSE_MAX_AGE'].filter(k => c && c.querySelector('[data-cfg="' + k + '"]')).length } : null; });
      check('AbuseIPDB: kayıtlı anahtar kutuda maskeli ve salt okunur, Değiştir ve Anahtarı kaldır, açma / kapama ve dört ayar', !!k0 && k0.ro && /^•+WXYZ$/.test(k0.v) && !k0.sec && k0.edit && k0.clr && k0.on && k0.f === 4, JSON.stringify(k0));
      // masaüstünde kutu ve iki düğmesi tek satırda (maskeli kutu genişlik kuralının dışında kalınca "Anahtarı kaldır" alta düşüyordu)
      const row = await page.evaluate(() => { const i = document.getElementById('ag-abkey'), r = i && i.closest('.ag-addrow');
        return r ? Array.from(r.children).map(x => Math.round(x.getBoundingClientRect().top)) : null; });
      check('AbuseIPDB: 1280 px\'te anahtar kutusu, Değiştir ve Anahtarı kaldır aynı satırda', !!row && row.length === 3 && Math.max(...row) - Math.min(...row) <= 6, JSON.stringify(row));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'abuse-kayitli', w); await shot('abuse-kayitli-' + w);
        // maskeli anahtar kesilmez (son 4 karakter anahtarı tanıtan tek parça; 390'da kutu daralıp "••••••••WX" kalıyordu)
        const cut = await page.evaluate(() => { const i = document.getElementById('ag-abkey'); return i ? { sw: i.scrollWidth, cw: i.clientWidth } : null; });
        check(`AbuseIPDB: ${w} px'te maskeli anahtar kutuya sığar (son 4 karakter kesilmez)`, !!cut && cut.sw <= cut.cw + 1, JSON.stringify(cut)); }
      await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(200);
      await page.click('[data-act="abuseedit"][data-v="1"]').catch(() => {}); await page.waitForTimeout(300);
      const k1 = await page.evaluate(() => { const i = document.getElementById('ag-abkey'); return i ? { ro: i.readOnly, v: i.value, sec: i.classList.contains('ag-secret'), focus: document.activeElement === i, back: !!document.querySelector('[data-act="abuseedit"][data-v="0"]') } : null; });
      await page.click('[data-act="abuseedit"][data-v="0"]').catch(() => {}); await page.waitForTimeout(300);
      const k2 = await page.evaluate(() => { const i = document.getElementById('ag-abkey'); return i ? i.readOnly : null; });
      check('AbuseIPDB: Değiştir boş, gizli, odaklı yazılabilir kutu açar; Vazgeç maskeli hâle döner', !!k1 && !k1.ro && k1.v === '' && k1.sec && k1.focus && k1.back && k2 === true, JSON.stringify([k1, k2]));
      await page.unroute('**/api.php*', cfr);
      await page.click('.ag-tabs [data-tab="overview"]').catch(() => {}); await sakin(page);
      await page.click('.ag-tabs [data-tab="settings"]'); await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(() => {});
    }
    // lfd'nin ağ banı (LF_NETBLOCK, 1.15.178): test makinesinde kapalı → ayar cevabı "açık" taklit edilir. Ban kuralları'nda kart, aç / kapa
    // öteki anahtarlarla AYNI bileşen (seg çipi data-act="cfgchip" data-k="CSF_NETBLOCK"), kapatma önerisi; Kapalı çipi taslağa yazar, Kaydet
    // onay penceresi csf.conf'un değişip lfd'nin yeniden başlayacağını söyler; kaydedilmez (Vazgeç). Kapalı ve eklentinin değilse kart yok
    {
      let nbv = { on: 1, cls: 'C', cnt: 4, int: 86400, mine: 0, w: 1 }, R6ON = 0;
      const nbr = async route => {
        const pd = route.request().postData() || '';
        if (!/^a=config_get/.test(pd)) return route.continue();
        let r; try { r = await route.fetch(); } catch (e) { return; }
        let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok) j.netblock = nbv;
        // 1.19.12 (V7a): IPv6 kurallarının kapısı (test makinesinde CSF'in IPv6'sı kapalı: motor on 0 der) — R6ON iken açık taklit edilir
        if (j && j.ok && j.rule6 && R6ON) { j.rule6.on = 1; j.rule6.csf6 = 1; j.rule6.addr = 1; }
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) });
      };
      await page.route('**/api.php*', nbr);
      await page.click('.ag-tabs [data-tab="overview"]').catch(() => {}); await sakin(page);
      await page.click('.ag-tabs [data-tab="settings"]'); await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(() => {});
      if (await tik(page, '.ag-setnav [data-s="thr"]')) await page.waitForSelector('[data-k="CSF_NETBLOCK"]', { timeout: 10000 }).catch(() => {});
      const nb0 = await page.evaluate(() => { const c = document.querySelector('.ag-card:has([data-k="CSF_NETBLOCK"])');
        return c ? { chips: c.querySelectorAll('.ag-chip[data-act="cfgchip"][data-k="CSF_NETBLOCK"]').length, on: !!c.querySelector('.ag-chip.on[data-k="CSF_NETBLOCK"][data-v="1"]'),
          warn: !!c.querySelector('.ag-warnbox'), txt: c.innerText.replace(/\s+/g, ' ') } : null; });
      check('lfd ağ banı: açıkken Ban kuralları\'nda kart, Etkin / Devre dışı çipi, kapatma önerisi ve eşik (/24, 4, 1 gün)', !!nb0 && nb0.chips === 2 && nb0.on && nb0.warn && /\/24/.test(nb0.txt) && /1\u00a0gün|1 gün/.test(nb0.txt), JSON.stringify(nb0));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'netblock', w); await shot('netblock-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(200);
      await page.click('.ag-chip[data-k="CSF_NETBLOCK"][data-v="0"]').catch(() => {}); await page.waitForTimeout(400);
      const nbBar = await page.evaluate(() => !!document.querySelector('.ag-savebar'));
      await page.click('[data-act="cfgsave"]').catch(() => {}); await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
      const nbm = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\s+/g, ' ') : ''; });
      check('lfd ağ banı: Devre dışı çipi taslağa yazar; onay penceresi csf.conf ve lfd yeniden başlatmayı söyler', nbBar && /LF_NETBLOCK/.test(nbm) && /lfd/.test(nbm), nbBar + ' ' + nbm.slice(0, 260));
      if (await page.$('.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)')) await tik(page, '.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)'); else await page.keyboard.press('Escape');
      await page.waitForTimeout(300); await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(300);
      // 1.15.186: Ayarlar'dan duraklatma, başlıktaki Sürdür ile aynı bilgiyi verir (etkisi yazılır). Sağlayıcı banı eklentinin kendi kuralıyla
      // uygulandığından (1.17) duraklatma CSF'i yeniden yüklemez: csf -r notu çıkmaz (önce sağlayıcı banı açıkken çıkıyordu)
      const asnOn = await page.evaluate(async () => { const b = new URLSearchParams(); b.set('a', 'status'); b.set('csrf', (window.AG_BOOT || {}).csrf || '');
        const j = await fetch('api.php', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: b.toString() }).then(r => r.json()).catch(() => null);
        const a = j && j.prov && j.prov.asn; return a ? !!a.on && /AS\d/i.test(a.list || '') : null; });
      if (await tik(page, '.ag-setnav [data-s="general"]')) await page.waitForSelector('.ag-chip[data-k="ENABLED"][data-v="0"]', { timeout: 10000 }).catch(() => {});
      await page.click('.ag-chip[data-k="ENABLED"][data-v="0"]').catch(() => {}); await page.waitForTimeout(400);
      await page.click('[data-act="cfgsave"]').catch(() => {}); await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
      const enm = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\s+/g, ' ') : ''; });
      check('duraklatma: Kaydet penceresi etkisini söyler, csf -r notu yok (sağlayıcı banı açıkken de)', asnOn !== null && /Duraklatınca yeni ban konmaz/.test(enm) && !/csf -r/.test(enm), 'sağlayıcı banı ' + asnOn + ' · ' + enm.slice(0, 400));
      if (await page.$('.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)')) await tik(page, '.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)'); else await page.keyboard.press('Escape');
      await page.waitForTimeout(300); await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(300);
      // 1.16.20 sahip kaynakları: satır başına Etkin / Devre dışı ve sıra (ortak ayar tablosu); taslak OWNER_SOURCES etkinleri sırayla yazar
      if (await tik(page, '.ag-setnav [data-s="src"]')) await page.waitForSelector('[data-act="osrc"]', { timeout: 10000 }).catch(() => {});
      const osRows = () => page.evaluate(() => [...document.querySelectorAll('.ag-stb-r')].map(x => x.innerText.split('\n')[0].trim()).filter(x => /Cymru|^RIPEstat/.test(x)));   // ^: Yenileme tablosunun "… tamamlaması (RIPEstat)" satırı sahip kaynağı değil
      const os0 = await osRows();
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'ownsrc', w); await shot('ownsrc-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(200);
      await page.click('[data-act="osrc"][data-v="cymru"][data-d="up"]').catch(() => {}); await page.waitForTimeout(300);
      const os1 = await osRows();
      await page.click('[data-act="osrc"][data-v="ripestat"][data-d="0"]').catch(() => {}); await page.waitForTimeout(300);
      const os2 = await osRows(), osOff = await page.evaluate(() => { const r = [...document.querySelectorAll('.ag-stb-r')].find(x => /^RIPEstat/.test(x.innerText.trim())); return !!r && r.classList.contains('off'); });
      await page.click('[data-act="cfgsave"]').catch(() => {}); await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
      const osm = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\s+/g, ' ') : ''; });
      check('sahip kaynakları: tablo sırayla, ↑ sırayı değiştirir, Devre dışı kaynağı sona alır ve soluklaştırır; Kaydet penceresi ayarı adıyla söyler',
        os0.join() === 'RIPEstat,Team Cymru' && os1.join() === 'Team Cymru,RIPEstat' && os2.join() === 'Team Cymru,RIPEstat' && osOff && /Sahip kaynakları/.test(osm),
        JSON.stringify({ os0, os1, os2, osOff }) + ' ' + osm.slice(0, 200));
      if (await page.$('.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)')) await tik(page, '.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)'); else await page.keyboard.press('Escape');
      await page.waitForTimeout(300); await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(300);
      // 1.16.21 "Şimdi yenile": Yenileme tablosunun her etkin satırında, CDN satırı dahil; pencere açılır, Vazgeç tur başlatmaz
      if (await tik(page, '.ag-setnav [data-s="src"]')) await page.waitForSelector('[data-act="rfnow"]', { timeout: 10000 }).catch(() => {});
      const rf0 = await page.evaluate(() => [...document.querySelectorAll('[data-act="rfnow"]')].map(b => b.getAttribute('data-v')));
      let rfReq = 0; const rfCount = req => { if (/a=run_now/.test(req.postData() || '')) rfReq++; }; page.on('request', rfCount);
      await page.click('[data-act="rfnow"][data-v="cdn"]').catch(() => {}); await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
      const rfm = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\s+/g, ' ') : ''; });
      if (await page.$('.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)')) await tik(page, '.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)'); else await page.keyboard.press('Escape');
      await page.waitForTimeout(500); page.off('request', rfCount);
      check('Şimdi yenile: CDN satırında düğme, pencere kaynağı adıyla açılır, Vazgeç tur başlatmaz', rf0.indexOf('cdn') >= 0 && /CDN arkasındaki siteler/.test(rfm) && rfReq === 0, JSON.stringify(rf0) + ' ' + rfm.slice(0, 160) + ' istek ' + rfReq);
      // kullanıcının kapattığı (eklentinin değil): kart yok
      nbv = { on: 0, cls: 'C', cnt: 4, int: 86400, mine: 0, w: 1 };
      await page.click('.ag-tabs [data-tab="overview"]').catch(() => {}); await sakin(page);
      await page.click('.ag-tabs [data-tab="settings"]'); await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(() => {});
      if (await tik(page, '.ag-setnav [data-s="thr"]')) await page.waitForSelector('[data-cfg="RULE_B24_SLOW_WIN"]', { timeout: 10000 }).catch(() => {});
      const nb1 = await page.evaluate(() => ({ card: !!document.querySelector('[data-k="CSF_NETBLOCK"]'), sec: !!document.querySelector('[data-cfg="RULE_B24_SLOW_WIN"]') }));
      check('lfd ağ banı: kullanıcının kapattığı ayarda kart yok (eklenti açmaz)', nb1.sec && !nb1.card, JSON.stringify(nb1));
      // geçici blok banı süresi (RULE_B24_SAME_DUR, 1.15.179): ortak seçim alanı (selField), seçenekler şemadan, ilki "CSF ile aynı"; altında motorun çözdüğü
      // şu anki süre (config tblk). Saat seçimi (REFRESH_HOUR) aynı bileşenden: iki alanın sınıfı ve yapısı aynı
      const tb = await page.evaluate(() => { const s = document.querySelector('select[data-cfg="RULE_B24_SAME_DUR"]'), f = s && s.closest('.ag-field, .ag-ld-c');
        return s && f ? { n: s.options.length, o0: s.options[0].text, v: s.value, now: /Şu an: /.test(f.innerText), cls: s.className } : null; });
      check('geçici blok banı süresi: seçim alanı (CSF ile aynı + saatler), şu anki süre notu', !!tb && tb.n === 10 && tb.o0 === 'CSF ile aynı' && tb.now && /\bag-input\b/.test(tb.cls), JSON.stringify(tb));
      // BLOK BANI KARŞILAŞTIRMA TABLOSU (1.15.181; kullanıcı: "ban kuralları en sade, en net; birbirini etkileyenler işleyişi bozamayacak şekilde"):
      // üç yol başlığı, sekiz ayarın her biri kendi girişiyle (birleştirme yok), ayarlardan kurulan canlı özet; yavaş pencere kapalıyken ona bağlı
      // "kalıcıya alma" hücresi soluk ve özet bunu söyler; süre ayarları seçim listesi (sayı kutusu değil); değiştirilen değer özette vurgulu
      const ld = await page.evaluate(() => { const L = document.querySelector('.ag-ladder'); if (!L) return null;
        // 1.15.183: önce kodda sabit olan üç karar da ayar (yavaş yolun eşiği, aynı anda yolunda kaçıncı kez kalıcı, silinmez işareti)
        // 1.16.0: her yolun her ayarı kendi girişi (ortak hücre yok): dağınık yolun kendi süresi, silinmez işareti, izleme süresi
        const keys = ['RULE_B24_PERM_N', 'RULE_B24_SAME_N', 'RULE_B24_SLOW_N', 'RULE_B24_PERM_WIN', 'RULE_B24_SLOW_WIN', 'RULE_B24_SAME_DUR', 'RULE_B24_SLOW_DUR', 'RULE_B24_SAME_REP', 'RULE_B24_SLOW_REP',
          'RULE_B24_PERM_DNDN', 'RULE_B24_SAME_DND', 'RULE_B24_SLOW_DND', 'RULE_B24_SAME_WATCH', 'RULE_B24_SLOW_WATCH',
          // 1.16.8: her yolun ban türü, kalıcı tekil yolunun geçici ban ayarları, dördüncü yol (türü fark etmeden)
          'RULE_B24_PERM_BAN', 'RULE_B24_SAME_BAN', 'RULE_B24_SLOW_BAN', 'RULE_B24_PERM_DUR', 'RULE_B24_PERM_WATCH', 'RULE_B24_PERM_REP', 'RULE_B24_PERM_DND', 'RULE_B24_ALL_N', 'RULE_B24_ALL_BAN'];
        return { h: Array.from(L.querySelectorAll('.ag-ld-h')).map(x => x.innerText.trim()).filter(Boolean), miss: keys.filter(k => !L.querySelector('[data-cfg="' + k + '"]')),
          sel: ['RULE_B24_PERM_WIN', 'RULE_B24_SLOW_WIN', 'RULE_B24_SAME_WATCH', 'RULE_B24_SLOW_WATCH'].filter(k => (L.querySelector('[data-cfg="' + k + '"]') || {}).tagName !== 'SELECT'),
          sum: ((document.getElementById('ag-ld-sum') || {}).innerText || '').replace(/\s+/g, ' ') }; });
      // 1.15.187 (kullanıcı: "dağınık geçici banları niye diğerleri gibi göstermedik"): üç yolun eşiği aynı giriş (sayı kutusu + "IP")
      const thrIn = await page.evaluate(() => ['RULE_B24_PERM_N', 'RULE_B24_SAME_N', 'RULE_B24_SLOW_N'].map(k => { const c = document.querySelector('.ag-ld-c[data-k="' + k + '"]');
        return c ? (c.querySelector('.ag-numwrap input[type="number"]') ? 'sayı' : c.querySelector('select') ? 'liste' : '?') + (/\bIP\b/.test(c.innerText) ? '+IP' : '') : 'yok'; }));
      check('blok banı tablosu: üç yolun eşiği aynı giriş (sayı kutusu + IP)', thrIn.every(x => x === 'sayı+IP'), JSON.stringify(thrIn));
      check('blok banı tablosu: dört yol, her ayar kendi girişiyle (ortak hücre yok), süreler seçim listesi, canlı özet (ortak kurucudan: sayılan → sonuç)', !!ld && ld.h.length === 4 && !ld.miss.length && !ld.sel.length && /kalıcı tekil ban/.test(ld.sum) && /blok kalıcı banlanır/.test(ld.sum) && /geçici banlanır/.test(ld.sum), JSON.stringify(ld));
      // 1.16.0: yol başına Etkin / Devre dışı (öteki katmanlarla aynı çip). Devre dışı yolun bütün ayarları soluk (çipin kendisi değil),
      // özet o yol için "devre dışı" der; üç yolda da çip var. Değiştirilen eşik özette vurgulu
      const chipN = await page.$$eval('.ag-ladder .ag-ld-c [data-act="cfgchip"][data-v="0"]', L => L.map(b => b.getAttribute('data-k')).sort().join(','));
      await tik(page, '.ag-ladder [data-act="cfgchip"][data-k="RULE_B24_SLOW_ON"][data-v="0"]'); await page.waitForTimeout(400);
      await tik(page, '[data-act="numstep"][data-k="RULE_B24_SAME_N"][data-d="1"]'); await page.waitForTimeout(400);
      const ld2 = await page.evaluate(() => { const off = k => { const c = document.querySelector('.ag-ld-c[data-k="' + k + '"]'); return !!c && c.classList.contains('off'); };
        return { off: ['RULE_B24_SLOW_N', 'RULE_B24_SLOW_WIN', 'RULE_B24_SLOW_DUR', 'RULE_B24_SLOW_REP', 'RULE_B24_SLOW_DND', 'RULE_B24_SLOW_WATCH'].filter(k => !off(k)), chipOff: off('RULE_B24_SLOW_ON'), same: off('RULE_B24_SAME_N'),
          sum: (document.getElementById('ag-ld-sum') || {}).innerText || '', np: document.querySelectorAll('#ag-ld-sum p').length, bs: (document.querySelector('.ag-ld-bs[data-p="SLOW"]') || {}).textContent || '',
          chg: Array.from(document.querySelectorAll('#ag-ld-sum b.ag-chg')).map(x => x.innerText) }; });
      // 1.16.51 (kullanıcı: "kapalıyken bir şey görünmüyor, hangi satır hangi ayardan anlaşılmıyor"): özet HER yolu yazar, cümle yolun
      // adıyla başlar; devre dışı yol soluk ve "Devre dışı. Etkin olsaydı: …" — önce yalnız etkin yollar yazılıyordu
      check('blok banı tablosu: dört yolda Etkin / Devre dışı çipi; devre dışı yolun ayarları soluk (çipi ve öteki yollar değil); özet her yolu adıyla yazar, devre dışı yol "etkin olsaydı" der; değişen eşik vurgulu',
        chipN === 'RULE_B24_ALL_ON,RULE_B24_PERM_ON,RULE_B24_SAME_ON,RULE_B24_SLOW_ON' && !!ld2 && !ld2.off.length && !ld2.chipOff && !ld2.same && ld2.np === 4 && /Dağınık geçici banlar:? Devre dışı\. Etkin olsaydı:/.test(ld2.sum) && /Devre dışı\. Etkin olsaydı:/.test(ld2.bs) && ld2.chg.length >= 1, chipN + ' ' + JSON.stringify(ld2));
      await tik(page, '.ag-ladder [data-act="cfgchip"][data-k="RULE_B24_SLOW_ON"][data-v="1"]'); await page.waitForTimeout(400);
      // 1.15.183: kalıcıya alma sayısı ve silinmez işareti özette (önce "yine olursa kalıcı ve silinmez" sabit cümleydi)
      const ld3 = await page.evaluate(async () => { const set = (k, v) => { const s = document.querySelector('select[data-cfg="' + k + '"]'); if (s) { s.value = v; s.dispatchEvent(new Event('input', { bubbles: true })); } return !!s; };
        const ok = set('RULE_B24_SAME_REP', '3') && set('RULE_B24_SAME_DND', '0'); await new Promise(r => setTimeout(r, 300));
        const P = () => ((document.querySelectorAll('#ag-ld-sum p')[1] || {}).innerText || '').replace(/\s+/g, ' '), P3 = () => ((document.querySelectorAll('#ag-ld-sum p')[2] || {}).innerText || '');
        const sum = P(), slow = P3();
        set('RULE_B24_SAME_REP', '0'); await new Promise(r => setTimeout(r, 300));
        return { ok, sum, slow, sum0: P() }; });
      check('blok banı tablosu: kalıcıya alma sayısı ve silinmez işareti yolun kendi cümlesinde (aynı anda: 3. kez, silinmez yok; dağınık yolunki değişmez; 0 = kalıcıya alınmaz)', !!ld3 && ld3.ok && /izlemede 3\. kez olursa kalıcı banlanır/.test(ld3.sum) && !/kalıcı ve silinmez/.test(ld3.sum) && /kalıcı ve silinmez/.test(ld3.slow) && /tekrarlansa da kalıcıya alınmaz/.test(ld3.sum0), JSON.stringify(ld3));
      // BAN KURALLARI TEK BİLEŞEN (1.16.3; kullanıcı: "/24 için olan her ayar üst seviyelerde de olacak; ortak tasarım; standart"): seviye seçici
      // (Blok · Duyurulan aralık · Ağ · Geniş ağ), her seviye AYNI tabloyla — aynı satır adları, aynı giriş türleri; hücrede hangi alanın
      // olduğu şemadan. Otomatik ban seçilince uyarı (kaç adres, banlanmayan durumlar); ban türü ve süre yalnız o seçimde kullanılır
      // (öbürlerinde soluk); devre dışı yolun ayarları soluk; değişikliği olan seviye seçicide işaretli
      const C = (k, v) => `[data-act="cfgchip"][data-k="${k}"][data-v="${v}"]`, LVB = v => `[data-act="rulelv"][data-v="${v}"]`;
      const lvs = await page.$$eval('[data-act="rulelv"]', L => L.map(b => b.getAttribute('data-v') + (b.classList.contains('on') ? '*' : '')).join(','));
      const shape = async () => page.evaluate(() => { const L = document.querySelector('.ag-ladder'); if (!L) return null;
        const kind = c => c.querySelector('.ag-chips') ? 'çip' : c.querySelector('.ag-numwrap') ? 'sayı' : c.querySelector('select') ? 'liste' : c.classList.contains('na') ? '—' : 'yazı';
        const rows = {}; L.querySelectorAll('.ag-ld-c').forEach(c => { const r = c.getAttribute('data-r'); (rows[r] = rows[r] || []).push(kind(c)); });
        return { lv: L.getAttribute('data-lv'), cols: Array.from(L.querySelectorAll('.ag-ld-h')).map(x => x.innerText.trim()).filter(Boolean), rows }; });
      const sh = {}; for (const lv of ['B24', 'PFX', 'N16', 'WID']) { await tik(page, LVB(lv)); await page.waitForTimeout(350); sh[lv] = await shape(); }
      // aynı adlı satır her seviyede aynı giriş türü ("—" hücre dışında)
      const tipler = {}; Object.values(sh).forEach(x => x && Object.keys(x.rows).forEach(r => x.rows[r].forEach(k => { if (k !== '—' && k !== 'yazı') (tipler[r] = tipler[r] || new Set()).add(k); })));
      const karisik = Object.keys(tipler).filter(r => tipler[r].size > 1);
      check('ban kuralları: seviye seçici (dört seviye, ilki seçili); her seviye kendi tablosuyla — sütunlar yollar; aynı satır her seviyede aynı giriş türü',
        lvs === 'B24*,PFX,N16,WID' && ['B24', 'PFX', 'N16', 'WID'].every(l => sh[l] && sh[l].lv === l && sh[l].cols.length >= 2) && ['B24', 'PFX', 'N16', 'WID'].every(l => sh[l].cols.length === 4) && !karisik.length &&
        ['Durum', 'Eşik', 'Ban türü'].every(r => ['B24', 'PFX', 'N16', 'WID'].every(l => sh[l].rows[r])) && ['PFX', 'N16', 'WID'].every(l => sh[l].rows['En az alt birim'] && sh[l].rows['Eşik aşılınca'] && sh[l].rows['Ban türü']),
        lvs + ' ' + JSON.stringify(karisik) + ' ' + JSON.stringify(Object.fromEntries(Object.entries(sh).map(([k, v]) => [k, v && v.cols]))));
      await tik(page, LVB('PFX')); await page.waitForTimeout(350);
      const u0 = await page.evaluate(() => { const off = k => { const c = document.querySelector('.ag-ld-c[data-k="' + k + '"]'); return !!c && c.classList.contains('off'); };
        return { act: (document.getElementById('ag-f-RULE_PFX_ALL_ACT') || {}).value, banOff: off('RULE_PFX_ALL_BAN') && off('RULE_PFX_ALL_DUR'), nOn: !off('RULE_PFX_ALL_N'), permOff: off('RULE_PFX_PERM_N'),
          wide: (document.getElementById('ag-f-RULE_PFX_WIDEST') || { options: [] }).options.length, sum: (document.getElementById('ag-ld-sum') || {}).innerText || '', warn: /adrese kadar/.test((document.getElementById('ag-ld-notes') || {}).innerText || '') }; });
      check('ban kuralları · duyurulan aralık: varsayılan "Bildir" — ban türü ve süresi soluk, uyarı yok; devre dışı yolun (kalıcı tekil) ayarları soluk; genişlik seçimi (7 seçenek); özet yalnız etkin yolu yazar',
        u0.act === 'warn' && u0.banOff && u0.nOn && u0.permOff && u0.wide === 7 && !u0.warn && /bildirilir/.test(u0.sum) && !/devre dışı/.test(u0.sum), JSON.stringify(u0));
      await page.selectOption('#ag-f-RULE_PFX_ALL_ACT', 'ban'); await page.waitForTimeout(400);
      const u1 = await page.evaluate(() => { const off = k => { const c = document.querySelector('.ag-ld-c[data-k="' + k + '"]'); return !!c && c.classList.contains('off'); };
        return { banOn: !off('RULE_PFX_ALL_BAN') && !off('RULE_PFX_ALL_DUR'), note: (document.getElementById('ag-ld-notes') || {}).innerText || '', sum: (document.getElementById('ag-ld-sum') || {}).innerText || '',
          dot: Array.from(document.querySelectorAll('[data-act="rulelv"]')).filter(b => b.querySelector('.ag-rl-dot')).map(b => b.getAttribute('data-v')).join(',') }; });
      check('ban kuralları · duyurulan aralık: "Otomatik banla" seçilince ban türü ve süresi kullanılır, uyarı (32.768 adrese kadar; banlanmayan durumlar), özet "geçici banlanır" der',
        u1.banOn && /32\.768 adrese kadar/.test(u1.note) && /banlanmaz, bildirilir/.test(u1.note) && /geçici banlanır/.test(u1.sum), JSON.stringify(u1));
      await page.selectOption('#ag-f-RULE_PFX_ALL_BAN', 'perm'); await page.waitForTimeout(400);
      const u2 = await page.evaluate(() => ({ durOff: document.querySelector('.ag-ld-c[data-k="RULE_PFX_ALL_DUR"]').classList.contains('off'), sum: (document.getElementById('ag-ld-sum') || {}).innerText || '' }));
      await tik(page, LVB('B24')); await page.waitForTimeout(350);
      const dot = await page.$$eval('[data-act="rulelv"]', L => L.filter(b => b.querySelector('.ag-rl-dot')).map(b => b.getAttribute('data-v')).join(','));
      check('ban kuralları: kalıcı banda süre soluk, özet "kalıcı banlanır"; başka seviyeye geçince değişikliği olan seviye seçicide işaretli', u2.durOff && /kalıcı banlanır/.test(u2.sum) && /PFX/.test(dot), JSON.stringify(u2) + ' ' + dot);
      await tik(page, LVB('PFX')); await page.waitForTimeout(300); await page.selectOption('#ag-f-RULE_PFX_ALL_BAN', 'temp'); await page.waitForTimeout(300);   // düzen denetimi ban alanları kullanılırken
      const selKesik = () => page.evaluate(() => Array.from(document.querySelectorAll('.ag-ladder .ag-ld-c select')).filter(e => getComputedStyle(e.closest('.ag-ld-c')).display !== 'none').map(e => {
        const w0 = e.offsetWidth; e.style.maxWidth = 'none'; const w1 = e.offsetWidth; e.style.maxWidth = ''; return w1 > w0 + 1 ? e.getAttribute('data-cfg') + ' ' + w0 + '<' + w1 : ''; }).filter(Boolean));
      for (const lv of ['PFX', 'WID']) { await tik(page, LVB(lv)); await page.waitForTimeout(350);
        for (const w of [1280, 960, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300);
          // 1.16.75: ara genişlikte (WHM menüsü açıkken ~1120 px pencere) dört sütunun denetimleri yandaki sütunun üstüne biniyordu.
          // 960 px ölçülerek seçildi: Ayarlar'ın yan menüsü yanda kalır, tablo ~600 px'e iner (900'de menü üste çıkar, tablo yine geniş)
          const bin = await page.evaluate(() => { const E = Array.from(document.querySelectorAll('.ag-ladder .ag-ld-c select, .ag-ladder .ag-ld-c .ag-chips, .ag-ladder .ag-ld-c .ag-numwrap')).filter(e => e.offsetWidth > 0);
            const R = E.map(e => e.getBoundingClientRect()), o = [];
            for (let i = 0; i < E.length; i++) for (let j = i + 1; j < E.length; j++) { const a = R[i], b = R[j];
              if (E[i].closest('.ag-ld-c') !== E[j].closest('.ag-ld-c') && a.left < b.right - 2 && b.left < a.right - 2 && a.top < b.bottom - 2 && b.top < a.bottom - 2) o.push((E[i].closest('.ag-ld-c').getAttribute('data-k') || '?') + '↔' + (E[j].closest('.ag-ld-c').getAttribute('data-k') || '?')); }
            return o; });
          check('ban kuralları ' + lv + ' ' + w + ' px: sütunların denetimleri üst üste binmez', !bin.length, JSON.stringify(bin.slice(0, 4)));
          if (w === 960) continue;
          await layoutChecks(page, 'ban-kurallari-' + lv, w); await shot('ban-kurallari-' + lv + '-' + w);
          const sk = await selKesik(); check('ban kuralları ' + lv + ' ' + w + ' px: seçim kutusu en geniş seçeneğini sığdırır (ad kesilmez)', !sk.length, JSON.stringify(sk.slice(0, 6))); } }
      // dar kap: şu anki seçimle kullanılmayan alan (devre dışı yol, "Bildir" seçiliyken ban türü / süresi) gizli — blok kısa kalır
      const gz = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-ladder .ag-ld-c.off')).filter(c => getComputedStyle(c).display !== 'none').length);
      check('ban kuralları 390 px: kullanılmayan alanlar gizli (devre dışı yolun bloğunda yalnız durum)', gz === 0, String(gz));
      // ayarsız bilgi hücresi ("şu an banlı olanlar") de yolun durumunu izler: devre dışı yolun bloğunda görünmez (1.16.4; önce görünür kalıyordu)
      const gb = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-ladder .ag-ld-c:not([data-k])')).filter(c => getComputedStyle(c).display !== 'none' &&
        !(c.getAttribute('data-on') && !c.classList.contains('off'))).map(c => c.innerText.trim()).join(' | '));
      check('ban kuralları 390 px: devre dışı yolun bloğunda ayarsız bilgi hücresi de görünmez', gb === '', gb);
      await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(200);
      await tik(page, LVB('B24')); await page.waitForTimeout(350);
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'ban-kurallari', w); await shot('ban-kurallari-' + w);
        { const sk = await selKesik(); check('ban kuralları B24 ' + w + ' px: seçim kutusu en geniş seçeneğini sığdırır (ad kesilmez)', !sk.length, JSON.stringify(sk.slice(0, 6))); }
        // 1.15.183 (kullanıcı ekranı: "sütunlardaki açıklamalar dışarı taşıyor"): her hücre tek sütun (yayılan hücrenin notu öteki sütunun altına
        // düşüyordu), hücrenin hiçbir öğesi hücre kutusunun dışına çıkmaz
        const lw = await page.evaluate(() => { const L = document.querySelector('.ag-ladder'); if (!L) return null; const H = L.querySelector('.ag-ld-h:nth-child(2)'), out = [];
          const cw = H && getComputedStyle(H).display !== 'none' ? H.getBoundingClientRect().width : 0;
          L.querySelectorAll('.ag-ld-c').forEach(c => { const r = c.getBoundingClientRect(); if (getComputedStyle(c).display === 'none') return;
            if (cw && r.width > cw + 2) out.push('geniş:' + (c.getAttribute('data-k') || c.innerText.slice(0, 20)));
            c.querySelectorAll('*').forEach(e => { const q = e.getBoundingClientRect(); if (q.width && (q.right > r.right + 1 || q.left < r.left - 1)) out.push('taşan:' + (c.getAttribute('data-k') || '') + ':' + e.className); }); });
          return out; });
        check('blok banı tablosu ' + w + ' px: her hücre tek sütun, hücre içeriği hücrede kalır', !!lw && !lw.length, JSON.stringify(lw));
        // 1.15.187 (kullanıcı: "telefonda o 3'lü sütun birbiriyle karışıyor"): dar ekranda yol başına blok — her yolun başlığı, hemen altında
        // kendi özet cümlesi, sonra yalnız o yolun hücreleri (ekrandaki dikey sırayla); satır başlıkları ve ortak özet görünmez, hücrede satır
        // adı yazar. Geniş ekranda blok özetleri görünmez (aynı cümle tablonun üstünde bir kez)
        const lb = await page.evaluate(() => { const L = document.querySelector('.ag-ladder'); if (!L) return null;
          const vis = e => e && getComputedStyle(e).display !== 'none' && e.getBoundingClientRect().height > 0, top = e => e.getBoundingClientRect().top;
          const H = Array.from(L.querySelectorAll('.ag-ld-h')).filter(vis), S = Array.from(L.querySelectorAll('.ag-ld-bs')).filter(vis), out = [];
          const col = k => { const m = /^RULE_B24_(PERM|SAME|SLOW|ALL)_/.exec(k); return m ? ['PERM', 'SAME', 'SLOW', 'ALL'].indexOf(m[1]) : undefined; };   // hücrenin yolu ayar adından
          if (S.length) {
            if (H.length !== 4 || S.length !== 4) out.push('başlık/özet ' + H.length + '/' + S.length);
            // her görünür hücrenin dar düzendeki sırası (--o) var: ayarsız bilgi hücresi ("şu an banlı olanlar") sırasız kalıp tablonun en
            // üstünde, ilk yolun başlığından önce duruyordu (1.16.4'ten beri; önizleme görüntüsünde görüldü 2026-12-01)
            L.querySelectorAll('.ag-ld-c').forEach(c => { if (vis(c) && !/--o:/.test(c.getAttribute('style') || '')) out.push('sırasız hücre:' + c.innerText.trim().slice(0, 24)); });
            S.forEach((s, i) => { if (!H[i] || top(s) < top(H[i]) || (H[i + 1] && top(s) > top(H[i + 1]))) out.push('özet yerinde değil:' + i); if (!/tekil ban|devre dışı/.test(s.innerText)) out.push('özet boş:' + i); });
            L.querySelectorAll('.ag-ld-c[data-k]').forEach(c => { const i = col(c.getAttribute('data-k')); if (i === undefined || !vis(c)) return;
              if (top(c) < top(S[i] || c) || (H[i + 1] && top(c) > top(H[i + 1]))) out.push('blok dışında:' + c.getAttribute('data-k'));
              if (!getComputedStyle(c, '::before').content.replace(/["none]/g, '')) out.push('satır adı yok:' + c.getAttribute('data-k')); });
            if (Array.from(L.querySelectorAll('.ag-ld-r')).some(vis)) out.push('satır başlığı görünüyor');
            if (vis(document.getElementById('ag-ld-sum'))) out.push('ortak özet de görünüyor');
          }
          return { blok: S.length > 0, out }; });
        check('blok banı tablosu ' + w + ' px: ' + (w < 700 ? 'yol başına blok (başlık, kendi özeti, yalnız kendi ayarları)' : 'blok özetleri yok, tablo'),
          !!lb && (w < 700 ? lb.blok : !lb.blok) && !lb.out.length, JSON.stringify(lb)); }
      await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(200);
      await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(300);
      // IPv6 KURALLARI (1.19.12, V7a): kapı açıkken (config "rule6".on) seviye seçicide "IPv6 blok (/64)", AYNI tabloyla — tek yol (tekil banlar,
      // türü fark etmeden), IPv4 hücresinin alanları (alt birim ve silinmez eşiği yok); cümle birimin adıyla; değişiklik seviye seçicide işaretli,
      // kayıt penceresinde ayarın adı seviye · yol · alan. Kapı kapalıyken seviye yok (yukarıdaki dört seviye denetimi motorun gerçek cevabıyla)
      {
        R6ON = 1;
        await page.click('.ag-tabs [data-tab="overview"]').catch(() => {}); await sakin(page);
        await page.click('.ag-tabs [data-tab="settings"]'); await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(() => {});
        if (await tik(page, '.ag-setnav [data-s="thr"]')) await page.waitForSelector(LVB('B64'), { timeout: 10000 }).catch(() => {});
        const lv6 = await page.$$eval('[data-act="rulelv"]', L => L.map(b => b.getAttribute('data-v')).join(','));
        await tik(page, LVB('B64')); await page.waitForTimeout(350);
        const s6 = await shape(), sum6 = await page.evaluate(() => (document.getElementById('ag-ld-sum') || {}).innerText || '');
        const R6 = ['Durum', 'Eşik', 'Sayılan dönem', 'Eşik aşılınca', 'Ban türü', 'Geçici ban süresi', 'İzleme süresi', 'İzlemede tekrarlarsa', 'Silinmez işareti'];
        check('ban kuralları · IPv6: kapı açıkken beşinci seviye "IPv6 blok (/64)", aynı tablo — tek yol, IPv4 hücresinin alanları (alt birim ve silinmez eşiği yok), cümle birimin adıyla, varsayılan geçici ban',
          lv6 === 'B24,PFX,N16,WID,B64,S56,N48,PFX6' && !!s6 && s6.lv === 'B64' && s6.cols.length === 1 && R6.every(r => s6.rows[r]) && !s6.rows['En az alt birim'] && !s6.rows['Silinmez eşiği'] && /IPv6 blokta \(\/64\)/.test(sum6) && /geçici banlanır/.test(sum6),
          lv6 + ' ' + JSON.stringify(s6) + ' ' + sum6.slice(0, 200));
        for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'ban-kurallari-B64', w); await shot('ban-kurallari-B64-' + w);
          const sk = await selKesik(); check('ban kuralları B64 ' + w + ' px: seçim kutusu en geniş seçeneğini sığdırır (ad kesilmez)', !sk.length, JSON.stringify(sk.slice(0, 6))); }
        await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(200);
        await page.selectOption('#ag-f-RULE6_B64_ALL_ACT', 'warn').catch(() => {}); await page.waitForTimeout(400);
        const w6 = await page.evaluate(() => ({ off: ['RULE6_B64_ALL_BAN', 'RULE6_B64_ALL_DUR', 'RULE6_B64_ALL_WATCH'].every(k => { const c = document.querySelector('.ag-ld-c[data-k="' + k + '"]'); return !!c && c.classList.contains('off'); }),
          sum: (document.getElementById('ag-ld-sum') || {}).innerText || '' }));
        await tik(page, LVB('B24')); await page.waitForTimeout(350);     // işaret seviye değişince çizilir (IPv4 denetimi de böyle)
        w6.dot = await page.$$eval('[data-act="rulelv"]', L => L.filter(b => b.querySelector('.ag-rl-dot')).map(b => b.getAttribute('data-v')).join(','));
        await page.click('[data-act="cfgsave"]').catch(() => {}); await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
        const m6 = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\s+/g, ' ') : ''; });
        check('ban kuralları · IPv6: "Bildir" seçilince ban ayarları soluk, cümle bildirir der, seviye seçicide işaret; kayıt penceresinde ad seviye · yol · alan (ham anahtar yok)',
          w6.off && /bildirilir/.test(w6.sum) && w6.dot === 'B64' && /IPv6 blok \(\/64\) · Tekil banlar \(türü fark etmeden\) · Eşik aşılınca/.test(m6) && !/RULE6_/.test(m6), JSON.stringify(w6) + ' ' + m6.slice(0, 260));
        if (await page.$('.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)')) await tik(page, '.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)'); else await page.keyboard.press('Escape');
        await page.waitForTimeout(300); await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(300);
        // 1.19.13 (V7b) + 1.19.17 (V7c): IPv6 site / ağ / duyurulan aralık — aynı tablo, IPv4 üst seviye hücresinin alanları (Durum, Eşik, En az
        // alt birim, Sayılan dönem + ban ayarları: Eşik aşılınca, Ban türü, süre, izleme, tekrar, silinmez işareti); varsayılan "bildirilir"
        // (ban ayarları soluk), "Otomatik banla" seçilince cümle geçici ban der ve kapsam uyarısı /64 blok sayısıyla çıkar; duyurulan aralıkta
        // otomatik ban için en geniş boyut seçimi (RULE6_PFX_WIDEST). Panelin PFX6'sı motorun RULE6_PFX_* ayarı (IPv4'ün RULE_PFX_*'i değil)
        const up6 = {};
        const R6U = ['Durum', 'Eşik', 'En az alt birim', 'Sayılan dönem', 'Eşik aşılınca', 'Ban türü', 'Geçici ban süresi', 'İzleme süresi', 'İzlemede tekrarlarsa', 'Silinmez işareti'];
        for (const L of ['S56', 'N48', 'PFX6']) {
          await tik(page, LVB(L)); await page.waitForTimeout(350);
          const sh = await shape(), sm = await page.evaluate(() => (document.getElementById('ag-ld-sum') || {}).innerText || '');
          const ks = await page.$$eval('.ag-ladder [data-k]', L => L.map(x => x.getAttribute('data-k')).join(','));
          const M = L === 'PFX6' ? 'PFX' : L, ak = 'RULE6_' + M + '_ALL_ACT';
          const off0 = await page.evaluate(k => { const c = document.querySelector('.ag-ld-c[data-k="' + k + '"]'); return !!c && c.classList.contains('off'); }, 'RULE6_' + M + '_ALL_BAN');
          const wsel = L === 'PFX6' ? !!(await page.$('#ag-f-RULE6_PFX_WIDEST')) : true;
          await page.selectOption('#ag-f-' + ak, 'ban').catch(() => {}); await page.waitForTimeout(400);
          const b = await page.evaluate(k => ({ sum: (document.getElementById('ag-ld-sum') || {}).innerText || '', notes: (document.getElementById('ag-ld-notes') || {}).innerText || '',
            on: (function (c) { return !!c && !c.classList.contains('off'); })(document.querySelector('.ag-ld-c[data-k="' + k + '"]')) }), 'RULE6_' + M + '_ALL_BAN');
          up6[L] = { ok: !!sh && sh.lv === L && sh.cols.length === 1 && R6U.every(r => sh.rows[r]) && !sh.rows['Silinmez eşiği'] &&
            /bildirilir/.test(sm) && !/banlanır/.test(sm) && off0 && wsel && ks.split(',').every(k => k.indexOf('RULE6_' + M + '_ALL_') === 0 || k === 'RULE6_PFX_WIDEST') &&
            /geçici banlanır/.test(b.sum) && b.on && /IPv6 bloğa \(\/64\) kadar/.test(b.notes), sm: sm.slice(0, 160), ks, b: { sum: b.sum.slice(0, 160), notes: b.notes.slice(0, 200), on: b.on }, off0, wsel };
          for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'ban-kurallari-' + L, w); await shot('ban-kurallari-' + L + '-' + w);
            const sk = await selKesik(); if (sk.length) up6[L].ok = false, up6[L].kesik = sk.slice(0, 4); }
          await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(200);
          await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(300);
        }
        check('ban kuralları · IPv6 site / ağ / duyurulan aralık: aynı tablo, IPv4 üst seviye alanları (ban ayarları dahil), varsayılan "bildirilir" (ban ayarları soluk), "Otomatik banla" ile geçici ban cümlesi ve /64 kapsam uyarısı, duyurulan aralıkta en geniş boyut seçimi; ayarlar RULE6_<seviye>_ALL_*',
          up6.S56.ok && up6.N48.ok && up6.PFX6.ok, JSON.stringify(up6));
        R6ON = 0;
      }
      await page.unroute('**/api.php*', nbr);
      await page.click('.ag-tabs [data-tab="overview"]').catch(() => {}); await sakin(page);
      await page.click('.ag-tabs [data-tab="settings"]'); await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(() => {});
    }
    // CSF blok listeleri (1.15.118: Sağlayıcılar sekmesinin bir katmanı; 1.15.117'de Ayarlar'daydı). Test makinesinin gerçek csf.blocklists'i:
    // üstte katman özet kutusu (tıklanınca karta gider), kart katman bileşeniyle (pc), her liste bir satır. 1.15.123: aç / kapa öteki
    // katmanlarla AYNI bileşen (kullanıcı: "sağlayıcılar sayfasında bir sürü aç-kapa anahtarı var, blok listelerini farklı yapmışsın"):
    // satırda Açık / Kapalı çipi (cfgchip, CSF_BLOCKLIST:<ad>), ⋯ menüsü ve ayrı pencere yok; tıklayınca Kaydet çubuğu, onay penceresi
    // değişen listeyi ve csf -ra'yı söyler (onaylanmaz, Vazgeç). Ayarlar'da artık yok
    const bkSet = await page.evaluate(() => !!document.querySelector('.ag-setmain .ag-bkl'));
    check('CSF blok listeleri Ayarlar\'da yok (Sağlayıcılar sekmesinde katman)', !bkSet, '');
    await page.click('.ag-tabs [data-tab="prov"]'); await page.waitForSelector('#ag-bkl-card', { timeout: 20000 }).catch(() => {});
    const bk = await page.evaluate(() => { const c = document.querySelector('#ag-bkl-card.ag-pc'); const tl = document.querySelector('.ag-lay [data-act="laygo"][data-v="ag-bkl-card"]');
      const L = Array.from(document.querySelectorAll('.ag-lay [data-act="laygo"]')).map(b => b.getAttribute('data-v'));
      const rows = c ? Array.from(c.querySelectorAll('.ag-bkl .ag-dep')) : [];
      return c ? { n: rows.length, chip: rows.filter(r => r.querySelectorAll('.ag-chip[data-act="cfgchip"][data-k^="CSF_BLOCKLIST:"]').length === 2).length,
        m: c.querySelectorAll('[data-act="menu"]').length, tile: !!tl, sira: L.join(','), how: !!c.querySelector('details.ag-how'),
        kart: Array.from(document.querySelectorAll('section.ag-pc')).map(s => s.id).join(',') } : null; });
    // 1.16.34: özet kutularının sırası kartların sırasıyla aynı (ülke banı katmanı CSF'te ülke varken araya girer: sağlayıcı banının yanında)
    check('Sağlayıcılar: CSF blok listeleri katmanı (özet kutuları kartlarla aynı sırada, kart katman bileşeniyle, her liste bir satır)',
      !!bk && bk.tile && bk.sira === bk.kart && /^ag-cloud-card,ag-prov-card,(ag-cc-card,)?ag-bkl-card,ag-svc-card$/.test(bk.sira) && bk.how && bk.n > 0, JSON.stringify(bk));
    // bekçi: sekmedeki bütün aç / kapa seçimleri tek bileşen — her blok listesi satırında katmanların Açık / Kapalı çipi, ⋯ menüsü yok
    check('Sağlayıcılar: blok listesi aç / kapa öteki katmanlarla aynı bileşen (Açık / Kapalı çipi, menü yok)', !!bk && bk.n > 0 && bk.chip === bk.n && bk.m === 0, JSON.stringify(bk));
    // kapalı listeler katlanmış bölümde (kart 15 satırla uzuyordu); açık listeler doğrudan
    const kat = await page.evaluate(() => { const d = document.querySelector('#ag-bkl-card details.ag-more2'); return d ? { open: d.open, off: d.querySelectorAll('.ag-dep').length, onv: document.querySelectorAll('#ag-bkl-card .ag-bkl:not(details .ag-bkl) .ag-dep').length } : null; });
    check('CSF blok listeleri: kapalı listeler katlanmış bölümde, başta kapalı', !!kat && !kat.open && kat.off > 0, JSON.stringify(kat));
    // Ayrıntı (1.15.123): sağlayıcı / kiralık listeyle aynı pencere (ihlal eden IP'ler + Etkisini ölç); cevap taklit (kapalı listenin
    // yoklaması internetten indirir, test ona bağlı kalmasın)
    {
      const bkr = async route => { const pd = route.request().postData() || '';
        if (/^a=asn_impact/.test(pd) && /asn=bk%3A/.test(pd)) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, total: 0, ips: 0, ok2xx: 0, codes: {}, posts: [], bots: [], sites: [] }) });
        if (!/^a=src_ips/.test(pd) || !/asn=bk%3A/.test(pd)) return route.continue();
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, n: 1, ips: [['198.51.100.7', 'ssh', 'lfd: (sshd) Failed SSH login', Math.floor(Date.now() / 1000) - 3600, 'deny', 'deny']] }) }); };
      await page.route('**/api.php*', bkr);
      await page.evaluate(() => { const d = document.querySelector('#ag-bkl-card details.ag-more2'); if (d) d.open = true; }); await page.waitForTimeout(200);
      const bn = await page.evaluate(() => { const b = document.querySelector('#ag-bkl-card [data-act="srcinfo"][data-v^="bk:"]'); if (!b) return ''; b.click(); return b.getAttribute('data-v'); });
      await page.waitForSelector('#ag-bkl-card #ag-srcd table', { timeout: 8000 }).catch(() => {});
      const sd = await page.evaluate(() => { const w = document.querySelector('#ag-bkl-card #ag-srcd'); return w ? { ip: /198\.51\.100\.7/.test(w.innerText), imp: !!w.querySelector('[data-act="asnimpact"][data-v^="bk:"]'), port: /port listesi|port list/i.test(w.innerText) } : null; });
      check('blok listesi: Ayrıntı sağlayıcı ve kiralık listeyle aynı pencereyi açar (ihlal eden IP tablosu, Etkisini ölç; port önerisi yok)', !!bn && !!sd && sd.ip && sd.imp && !sd.port, bn + ' ' + JSON.stringify(sd));
      // Etkisini ölç: blok listesi bir liste — sağlayıcının sorusu ("Her şey" ile banlarsanız), kararı ve "bu sağlayıcıdan" metni yok
      // (1.15.123 ilk hâlinde ölçüm penceresi yalnız cl: önekini liste sayıyordu; kullanıcının telefon ekranı)
      await page.click('#ag-bkl-card #ag-srcd [data-act="asnimpact"]').catch(() => {});
      await page.waitForSelector('#ag-bkl-card #ag-srcd .ag-impact .ag-im-lead', { timeout: 8000 }).catch(() => {});
      const im = await page.evaluate(() => { const w = document.querySelector('#ag-bkl-card #ag-srcd .ag-impact'); return w ? w.innerText.replace(/\s+/g, ' ') : ''; });
      check('blok listesi Etkisini ölç: liste metinleri (sağlayıcı sorusu, kararı ve "bu sağlayıcıdan" yok)', !!im && /listenin|list's/.test(im) && !/Her şey|Everything|sağlayıcı|provider/i.test(im), im.slice(0, 260));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'blok-ayrinti', w); await shot('blok-ayrinti-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { const b = document.querySelector('#ag-bkl-card [data-act="srcinfo"][aria-expanded="true"]'); if (b) b.click(); }); await page.waitForTimeout(300);
      await page.unroute('**/api.php*', bkr);
    }
    if (kat && kat.off) {
      await page.evaluate(() => { const d = document.querySelector('#ag-bkl-card details.ag-more2'); if (d) d.open = true; }); await page.waitForTimeout(200);
      const ad = await page.evaluate(() => { const b = document.querySelector('#ag-bkl-card details.ag-more2 .ag-chip[data-k^="CSF_BLOCKLIST:"][data-v="1"]:not([disabled])'); if (!b) return ''; b.click(); return b.getAttribute('data-k').slice(14); });
      await page.waitForTimeout(400);
      const sb = await page.evaluate(() => ({ bar: !!document.querySelector('.ag-savebar'), open: !!(document.querySelector('#ag-bkl-card details.ag-more2') || {}).open, on: !!document.querySelector('#ag-bkl-card details.ag-more2 .ag-chip.on[data-v="1"]') }));
      await page.click('[data-act="cfgsave"]').catch(() => {}); await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
      const mt = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\s+/g, ' ') : ''; });
      check('blok listesi: Açık çipi taslağa yazar (Kaydet çubuğu, katlı bölüm açık kalır); onay penceresi listeyi ve csf -ra\'yı söyler', !!ad && sb.bar && sb.open && sb.on && mt.indexOf(ad) >= 0 && /csf -ra/.test(mt), ad + ' ' + JSON.stringify(sb) + ' ' + mt.slice(0, 260));
      const cancel = await page.$('.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)');
      if (cancel) await tik(page, '.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)'); else await page.keyboard.press('Escape');
      await page.waitForTimeout(300); await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(300);
    }
    // birleşik servis dosyası 1.15.120'den beri Ayarlar'da (listenin nasıl işlediği); Sağlayıcılar'daki İzinli servisler kartında seçeneği yok
    const sxp = await page.evaluate(() => !!document.querySelector('[data-k="SVC_EXPORT"], [data-k="SVC_EXPORT_RELOAD"]'));
    check('birleşik servis dosyası seçenekleri Sağlayıcılar sekmesinde yok (Ayarlar → Kaynaklar ve yenileme)', !sxp, 'Sağlayıcılar\'da SVC_EXPORT');
    // sonraki denetimler Ayarlar'da sürer
    await page.click('.ag-tabs [data-tab="settings"]'); await page.waitForSelector('.ag-setnav [data-s]', { timeout: 20000 }).catch(() => {}); await sakin(page);
    // birleşik servis dosyası (1.15.120): Ayarlar → Kaynaklar ve yenileme → İzinli servis listeleri kartı; test makinesinde izinli servisler
    // kapalı → açınca "Sağlayıcılar'da kapalı" notu; yeniden yükleme seçeneği dosya kapalıyken soluk; Vazgeç ile taslak atılır
    if (await tik(page, '.ag-setnav [data-s="src"]')) await sakin(page);
    const sxc = '.ag-card:has([data-k="SVC_EXPORT"])';
    // bölüm ayarlar sunucudan gelince çizilir: sabit 500 ms, istek kuyrukta gecikince kartı bulamıyordu ([null,null], 2026-11-25 iki koşu)
    await page.waitForSelector(sxc, { timeout: 20000 }).catch(async () => console.log('  [tanı] birleşik dosya kartı 20 sn\'de çizilmedi · istekler: ' + apiSon(6)));
    const sx0 = await page.evaluate((q) => { const c = document.querySelector(q); return c ? { rl: !!c.querySelector('.ag-bagli.off [data-k="SVC_EXPORT_RELOAD"]'), ref: !!document.querySelector('.ag-stb [data-cfg="SVC_REFRESH_DAYS"]') } : null; }, sxc);   // girişin kendisi (1.15.181'den beri seçim listesi; −/+ düğmesi yok)
    await page.click(sxc + ' [data-act="cfgchip"][data-k="SVC_EXPORT"][data-v="1"]').catch(() => {}); await page.waitForTimeout(400);
    const sx1 = await page.evaluate((q) => { const c = document.querySelector(q); return c ? { rl: !!c.querySelector('.ag-bagli:not(.off) [data-k="SVC_EXPORT_RELOAD"]'), yol: /services-all\.txt/.test(c.innerText) && /services-all6\.txt/.test(c.innerText) && /(Dosya \(IPv6\)|File \(IPv6\))/i.test(c.innerText), not: /restartsrv_httpd --graceful/.test(c.innerText), nosvc: /(Sağlayıcılar sekmesinde devre dışı|off on the Providers tab)/.test(c.innerText) } : null; }, sxc);
    check('Ayarlar: birleşik servis dosyası kendi kartında, listelerin yenileme süreleri aynı bölümün Yenileme tablosunda (açınca yeniden yükleme seçeneği etkin, dosya yolu — IPv6 dosyası da, H10 —, izinli servisler kapalı notu)', !!sx0 && sx0.rl && sx0.ref && !!sx1 && sx1.rl && sx1.yol && sx1.not && sx1.nosvc, JSON.stringify([sx0, sx1]));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'svc-birlesik', w); await shot('svc-birlesik-' + w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.click('[data-act="cfgdiscard"]').catch(() => {}); await page.waitForTimeout(400);
  }
  {
    // 1.16.53 (canlıda kullanıcı: "kaydet diyorum, kaydedilmedi bandı 8-10 sn duruyor"): kayıt sürerken çubuk "Kaydediliyor…" der, kayıt
    // onaylanınca çubuk HEMEN kalkar ve alan yeni değeri gösterir — durum isteği (sunucuda 8–11 sn) beklenmez. Önce CFG silinip durum
    // cevabı bekleniyordu. Kayıt cevabı taklit (1,5 sn; ayar dosyası değişmez), durum cevabı 8 sn geciktirilir
    if (await tik(page, '.ag-setnav [data-s="thr"]')) await sakin(page);
    if (await page.$('#ag-f-RULE_B24_PERM_N')) {
      const v0 = +(await page.inputValue('#ag-f-RULE_B24_PERM_N'));
      await page.click('[data-act="numstep"][data-k="RULE_B24_PERM_N"][data-d="1"]'); await page.waitForTimeout(300);
      const kyav = async route => { const pd = route.request().postData() || '';
        if (/^a=config_set(&|$)/.test(pd)) { await new Promise(r => setTimeout(r, 1500)); return route.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true,"message":""}' }); }
        // ayarların yeniden okunması (cfgReload) da geciktirilir: kayıt taklit olduğu için dosya değişmez, gerçek okuma ESKİ değeri getirir.
        // Okuma WSL'de 1,21–1,35 sn ölçüldü (2026-12-10), denetim alanı kayıt cevabından 1,2 sn sonra okuyor → tam sınırda yarışıyordu
        // ("v":"3","v0":3 ile ara sıra düşen kural buydu)
        if (/^a=(status|config_get)(&|$)/.test(pd)) await new Promise(r => setTimeout(r, 8000));
        return route.fallback(); };
      await page.route('**/api.php', kyav);
      await page.click('[data-act="cfgsave"]').catch(() => {}); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 5000 }).catch(() => {});
      const kc = page.waitForResponse(r => /^a=config_set(&|$)/.test(r.request().postData() || ''), { timeout: 20000 }).catch(() => null);
      await page.click('.ag-modal [data-m="ok"]').catch(() => {}); await page.waitForTimeout(500);
      const sr = await page.evaluate(() => ((document.querySelector('.ag-savebar') || {}).innerText || '').trim());
      await kc; await page.waitForTimeout(1200);
      const sn = await page.evaluate(() => ({ bar: !!document.querySelector('.ag-savebar'), v: (document.getElementById('ag-f-RULE_B24_PERM_N') || {}).value }));
      check('Ayarlar: Kaydet sürerken çubuk "Kaydediliyor…"; kayıt onaylanınca çubuk hemen kalkar, alan yeni değerde (durum isteği beklenmez)',
        /Kaydediliyor|Saving/.test(sr) && !sn.bar && +sn.v === v0 + 1, JSON.stringify({ sr, sn, v0 }));
      await page.unroute('**/api.php', kyav);
      await page.waitForFunction(v => { const i = document.getElementById('ag-f-RULE_B24_PERM_N'); return i && +i.value === v; }, v0, { timeout: 30000 }).catch(() => {});
      await sakin(page);
    }
  }
  {
    if (await tik(page, '.ag-setnav [data-s="thr"]')) await sakin(page);
    const inp = await page.$('#ag-f-RULE_B24_PERM_N');
    if (inp) {
      const v0 = +(await inp.inputValue());
      await page.click('[data-act="numstep"][data-k="RULE_B24_PERM_N"][data-d="1"]'); await page.waitForTimeout(200);
      const v1 = +(await page.inputValue('#ag-f-RULE_B24_PERM_N'));
      await page.click('[data-act="numstep"][data-k="RULE_B24_PERM_N"][data-d="-1"]'); await page.waitForTimeout(200);
      const v2 = +(await page.inputValue('#ag-f-RULE_B24_PERM_N'));
      check('Ayarlar: sayı kutusu + / − bir adım atar', v1 === v0 + 1 && v2 === v0, `${v0} → ${v1} → ${v2}`);
      const dirty = await page.$('.ag-savebar, [data-act="cfgsave"]');
      check('Ayarlar: + sonra − ile taslak temiz (kaydet çubuğu yok)', !dirty || !(await dirty.isVisible()), '');
      // eşik düşürülünce etkisi panelin tahmini değil: deneme turuna yönlendirir (önce "yaklaşık N blok daha banlanırdı"; tur izin /
      // kapsama yüzünden bir kısmını banlamazdı). Taslak sonra geri alınır
      if (v0 > 2) {
        await page.click('[data-act="numstep"][data-k="RULE_B24_PERM_N"][data-d="-1"]'); await page.waitForTimeout(200);
        // 1.15.181'den beri eşik blok banı tablosunda: not tablonun altında (#ag-ld-notes), yazarken yenilenir
        const hi = await page.evaluate(() => { const f = document.querySelector('#ag-f-RULE_B24_PERM_N'); const w = f && (f.closest('.ag-field') || document.getElementById('ag-ld-notes')); const i = w && (w.querySelector('.ag-field-i')); return i ? i.textContent : ''; });
        const tryBtn = await page.$('[data-act="cfgtry"]');
        check('Ayarlar: blok eşiği düşünce tahmini sayı yok, deneme turuna yönlendirir', /Kaydetmeden önce dene|Try before saving/.test(hi) && !/yaklaşık|about \d/.test(hi) && !!tryBtn, hi.slice(0, 90));
        await page.click('[data-act="numstep"][data-k="RULE_B24_PERM_N"][data-d="1"]'); await page.waitForTimeout(200);
      }
    } else check('Ayarlar: sayı kutusu var', false, '#ag-f-RULE_B24_PERM_N yok');
  }
  {
    // Bildirim: olay × kanal tablosu — 5 olay (1.15.4: Kontrol edilecekler bulguları) × 2 kanal; hücre tıklanınca kaydet çubuğu çıkar, geri tıklanınca taslak temiz; telefonda sığar
    if (await tik(page, '.ag-setnav [data-s="notify"]')) await sakin(page);
    // 1.15.120: 6 olay (birleşik servis dosyası sorunları); her satırda iki kanal hücresi
    const cells = await page.$$('.ag-evm .ag-chk');
    const evRows = await page.$$eval('.ag-evm tbody tr', r => r.length).catch(() => 0);
    check('Bildirim: olay × kanal tablosu 7 olay × 2 kanal (1.16.18: Kaynak sorunları satırı)', evRows === 7 && cells.length === 14, evRows + ' satır, ' + cells.length + ' hücre');
    if (cells.length === 10) {
      const sel = '.ag-evm .ag-chk[data-k="IE_RUN"]';
      const p0 = await page.getAttribute(sel, 'aria-pressed');
      await page.click(sel); await page.waitForTimeout(300);
      const p1 = await page.getAttribute(sel, 'aria-pressed'), bar1 = await page.$('.ag-savebar');
      await page.click(sel); await page.waitForTimeout(300);
      const p2 = await page.getAttribute(sel, 'aria-pressed'), bar2 = await page.$('.ag-savebar');
      check('Bildirim: hücre tıklanınca değişir ve kaydet çubuğu çıkar, geri tıklanınca taslak temiz', p1 !== p0 && p2 === p0 && !!bar1 && !bar2, `${p0}→${p1}→${p2}`);
      await page.setViewportSize({ width: 390, height: 800 }); await page.waitForTimeout(400);
      const r = await page.evaluate(() => { const t = document.querySelector('.ag-evm'); const b = t && t.getBoundingClientRect();
        return b ? { r: Math.round(b.right), w: document.documentElement.clientWidth, sw: document.documentElement.scrollWidth } : null; });
      check('Bildirim: tablo 390 px\'te sığıyor', !!r && r.r <= r.w && r.sw <= r.w, JSON.stringify(r));
      await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(400);
    }
  }
  await page.click('.ag-tabs [data-tab="overview"]'); await sakin(page);
  {
    // Son tur ipucu: durum verisinin alındığı saat (ss:dd:ss); geri sayım kutusu var
    const tip = await page.$eval('#ag-last', b => b.parentElement.getAttribute('title') || '').catch(() => '');
    check('Son tur ipucunda veri saati var', /\d{1,2}:\d\d:\d\d/.test(tip), tip);
  }
  // Terimler penceresi
  const terms = await page.$('[data-act="terms"]');
  if (terms) { await tik(page, '[data-act="terms"]'); await page.waitForTimeout(600); check('Terimler penceresi açılıyor', await page.$('.ag-terms') !== null); const no = await page.$('[data-m="no"], [data-m="ok"]'); if (no) await tik(page, '[data-m="no"], [data-m="ok"]'); await page.waitForTimeout(400); }
  // Kontrol edilecekler satırları: IP kartı ve menü
  let ipBanSinandi = false;
  // liste çizilmeden satır toplanmaz: Ayarlar'dan dönüşte liste yeniden çizilirken 0 satır sayılıp ban altında ihlal denetimleri
  // "yok" diye düşüyordu (2026-11-24, dört koşunun birinde). Enjekte satır her koşuda var → onu bekle. Bekleme bir yoklama aralığını (60 sn)
  // ve durum isteğinin süresini kapsar: 20 sn iken satırsız durumda sıradaki yoklamanın cevabı tam 20. saniyeye denk gelip kaçıyordu
  // (ölçüldü 2026-12-01: son a=status 44,6 sn önce, süresi 4,7 sn)
  await page.waitForSelector('.ag-item[data-row="198.51.100.200"] .ag-tr-r', { timeout: 80000 }).catch(async () => console.log('  [tanı] Kontrol edilecekler 80 sn\'de çizilmedi · sekme ' +
    await page.evaluate(() => { const a = document.querySelector('.ag-tabs .on, .ag-tabs [aria-selected="true"], .ag-tabs .active'); return (a ? a.getAttribute('data-tab') || a.textContent.trim() : '?') +
      ' · Kaydet çubuğu ' + !!document.querySelector('.ag-savebar') + ' · satır ' + document.querySelectorAll('.ag-item[data-row]').length +
      // 2026-11-28 tanı genişletildi (Faz B'den sonra üç koşunun ikisinde düştü): Kontrol kartı / boş çubuk / kart sayısı / kartın metni
      ' · Kontrol kartı ' + !!document.getElementById('ag-sec-review') + ' · boş çubuk ' + !!document.querySelector('.ag-okbar') +
      ' · kart ' + document.querySelectorAll('#ag-app .ag-card').length + ' · «' + ((document.getElementById('ag-sec-review') || document.querySelector('.ag-okbar') || {}).innerText || '').slice(0, 120).replace(/\n/g, ' ') + '»'; }) + await taniDurum(page, Date.now())));
  const rows =await page.evaluate(() => Array.from(document.querySelectorAll('.ag-item[data-row] .ag-tr-r')).map(r => ({
    cidr: r.closest('.ag-item').getAttribute('data-row'), ip: (r.querySelector('.ag-cidr') || {}).getAttribute ? r.querySelector('.ag-cidr').getAttribute('data-ip') : '' })));
  console.log(`  Kontrol edilecekler: ${rows.length} satır`);
  // ban altında ihlal: kendi satırı rozetiyle ve notuyla (kapatan ban); başka türden satırda (şüpheli ağ) ikinci rozet + not, açılan IP
  // listesinde eklenen IP'ler aynı rozetle. Satır = adres: aynı adrese ikinci satır açılmaz
  {
    const ub = await page.evaluate(() => {
      const row = c => document.querySelector(`.ag-item[data-row="${c}"]`), tx = e => e ? e.textContent.replace(/\s+/g, ' ').trim() : '';
      const a = row('198.51.100.200'), b = row('198.18.0.0/16');
      return { a: a ? tx(a.querySelector('.ag-td-state')) + ' | ' + tx(a.querySelector('.ag-tr-note')) : 'yok',
        b: b ? tx(b.querySelector('.ag-td-state')) + ' | ' + tx(b.querySelector('.ag-ub-l')) : 'yok',
        nb: document.querySelectorAll('.ag-item[data-row="198.18.0.0/16"]').length };
    });
    check('ban altında ihlal satırı: rozet ve not (kapatan: kiralık liste AWS, kapattığı Web; sebepler: CSF yeniden yüklenmesi + kiralık liste yalnız yeni bağlantı, CDN arkasındaki site ve "other" çevrilmiş)',
      /^(Ban altında ihlal|Violation under a ban) \| .*AWS · (kapalı|closed): Web.*(CSF yeniden yüklendi|CSF was reloaded).*(kiralık liste kuralı yalnız yeni|rented-server rule cuts new).*(CDN arkasında: www\.site-c\.example \(başka adres\)|behind a CDN: www\.site-c\.example \(another address\))/.test(ub.a), ub.a);
    check('ban altında ihlal eki: şüpheli ağ satırının Durum sütununda ikinci rozet, notta açıklaması (2 IP, kısmi ban), tek satır', /^(Şüpheli ağ|Suspicious network) ?(Ban altında ihlal|Violation under a ban) \| (Ban altında ihlal|Violation under a ban): 2 IP/.test(ub.b) && ub.nb === 1, ub.b + ' · satır ' + ub.nb);
    // CDN arkasından gelen (H51, 1.19.26): bütün IP'leri CDN arkasındaki siteyi hedeflemiş, csf -r yok → ayrı bulgu adı, amber (warn, koyu leak değil),
    // açıklaması aynı (CDN sebebi); csf -r sebebi de olan kayıt (198.51.100.200) ban altında ihlal kalır. Süzgeç çipi "ubc" yalnız o satırı gösterir
    const cdn = await page.evaluate(() => { const r = document.querySelector('.ag-item[data-row="198.51.100.201"]'), p = r && r.querySelector('.ag-td-state [data-st]'), q = document.querySelector('.ag-item[data-row="198.51.100.200"] .ag-td-state [data-st]');
      return r ? { pill: p ? p.textContent.trim() : '', st: p ? p.getAttribute('data-st') : '', note: (r.querySelector('.ag-tr-note') || {}).textContent || '', st0: q ? q.getAttribute('data-st') : '',
        chip: !!document.querySelector('#ag-sec-review [data-act="rvf"][data-f="ubc"]') } : null; });
    check('Kontrol edilecekler · CDN arkasından gelen: ayrı bulgu adı, amber rozet (leak değil), notta CDN sebebi; csf -r sebepli kayıt ban altında ihlal kalır; "ubc" süzgeç çipi',
      !!cdn && /^(CDN arkasından gelen|Behind a CDN)$/.test(cdn.pill) && cdn.st === 'warn' && /CDN/.test(cdn.note) && cdn.st0 === 'leak' && cdn.chip, JSON.stringify(cdn));
    if (cdn && cdn.chip) {
      await tik(page, '#ag-sec-review [data-act="rvf"][data-f="ubc"]'); await page.waitForTimeout(400);
      const fr = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-lb-rv .ag-item[data-row]')).map(r => r.getAttribute('data-row')));
      check('Kontrol edilecekler · "CDN arkasından gelen" süzgeci yalnız o kayıtları gösterir', fr.length >= 1 && fr.every(c => c === '198.51.100.201' || c === '198.51.100.202' || c === '198.51.100.204'), fr.join(', '));
      await tik(page, '#ag-sec-review [data-act="rvf"][data-f="all"]'); await page.waitForTimeout(400);
    }
    // 1.19.27 (H52): karar ölçülen aracıdan — 202 (via 1, hedef site CDN'siz) CDN arkasından gelen, notta aracının adı ve adresi; 203 (hedef site CDN
    // arkasında ama ölçülemedi) ban altında ihlal (leak), notta "ölçülemedi" + bakılan kaynaklar (okunamayan işaretli), CDN sözü yalnız bilgi
    const via = await page.evaluate(() => { const g = c => { const r = document.querySelector('.ag-item[data-row="' + c + '"]'), p = r && r.querySelector('.ag-td-state [data-st]');
      return r ? { st: p ? p.getAttribute('data-st') : '', note: ((r.querySelector('.ag-tr-note') || {}).textContent || '').replace(/\s+/g, ' ') } : null; };
      return { a: g('198.51.100.202'), b: g('198.51.100.203') }; });
    check('Kontrol edilecekler · isteği kim getirdi (H52): aracı üzerinden gelen kayıt amber, notta "QUIC.cloud (65.109.39.175)"; ölçülemeyen kayıt leak, notta bakılan kaynaklar ve okunamayan; CDN sözü iddiasız',
      !!via.a && !!via.b && via.a.st === 'warn' && /QUIC\.cloud \(65\.109\.39\.175\)/.test(via.a.note) && via.b.st === 'leak' && /(ölçülemedi|could not be measured)/.test(via.b.note) &&
      /access\.log \((okunamadı|unreadable)\)/.test(via.b.note) && /www\.site-c\.example \(QUIC\.cloud\)/.test(via.b.note) && !/(kesemez|cannot cut)/.test(via.b.note.replace(/^.*?(CDN arkasında|behind a CDN)/, '')), JSON.stringify(via));
    // 1.19.28 (H66 + H68): tanınmayan aracı satırı (ub_vu) ban altında ihlal rozetiyle, notta açıklama ve aracının adresi kart bağlantısı (asıl bağlanan);
    // aynı izinli servisin iki adresi adıyla bir kez, iki adres de bağlantı. Eski panelde ub_vu yok: düşer
    const vu = await page.evaluate(() => { const g = c => { const r = document.querySelector('.ag-item[data-row="' + c + '"]'), p = r && r.querySelector('.ag-td-state [data-st]'), n = r && r.querySelector('.ag-tr-note');
      return r ? { st: p ? p.getAttribute('data-st') : '', note: ((n || {}).textContent || '').replace(/\s+/g, ' '), links: n ? Array.from(n.querySelectorAll('.ag-cidr[data-ip]')).map(e => e.getAttribute('data-ip')) : [] } : null; };
      return { a: g('198.51.100.204'), b: g('198.51.100.205') }; });
    check('Kontrol edilecekler · tanınmayan aracı (H66): kayıt ban altında ihlal (leak), notta "izin listesinde olmayan" satırı ve aracının adresi kart bağlantısı; aynı servisin iki adresi "QUIC.cloud (a, b)" (H68), ikisi de bağlantı',
      !!vu.a && !!vu.b && vu.b.st === 'leak' && /(izin listesinde olmayan bir adres getirdi|not on the allow list)/.test(vu.b.note) && vu.b.links.indexOf('203.0.113.50') >= 0 &&
      vu.a.st === 'warn' && /QUIC\.cloud \(65\.109\.39\.175, 65\.109\.39\.176\)/.test(vu.a.note) && vu.a.links.indexOf('65.109.39.175') >= 0 && vu.a.links.indexOf('65.109.39.176') >= 0, JSON.stringify(vu));
    // tek kural (rvStates): satırın bütün durumları Durum sütununda rozet; not bölümü yalnız açıklama — rozet taşımaz
    const np = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-tbl .ag-tr-note [data-st], .ag-tbl .ag-tr-note .ag-pill')).map(e => e.textContent.trim()).join(', '));
    check('durum standardı: Kontrol edilecekler satırlarının not bölümünde rozet yok (durumlar Durum sütununda)', np === '', np);
    const tg = await page.$('.ag-item[data-row="198.18.0.0/16"] .ag-td-why [data-act="toggle"]');
    if (tg) {
      await tik(page, '.ag-item[data-row="198.18.0.0/16"] .ag-td-why [data-act="toggle"]'); await page.waitForTimeout(400);
      const ipr = await page.evaluate(() => { const rs = Array.from(document.querySelectorAll('.ag-item[data-row="198.18.0.0/16"] .ag-ip-t tbody tr'));
        return rs.length + ' satır, rozetli ' + rs.filter(r => /Ban altında ihlal|Violation under a ban/.test(r.textContent)).length; });
      check('ban altında ihlal eki: IP listesinde 5 + 2 IP, eklenen 2 IP rozetli', ipr === '7 satır, rozetli 2', ipr);
      const tg2 = await page.$('.ag-item[data-row="198.18.0.0/16"] .ag-td-why [data-act="toggle"]'); if (tg2) { await tik(page, '.ag-item[data-row="198.18.0.0/16"] .ag-td-why [data-act="toggle"]'); await page.waitForTimeout(300); }
    } else check('ban altında ihlal eki: IP listesi açılır', false, 'aç/kapa bağlantısı yok');
  }
  for (const r of rows) {
    const before = errs.length;
    const el = await page.$(`.ag-item[data-row="${r.cidr}"] .ag-cidr`);
    if (!el) continue;
    await tik(page, `.ag-item[data-row="${r.cidr}"] .ag-cidr`);
    await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer'); return d && d.innerText.length > 40 && !d.querySelector('.ag-spin'); }, null, { timeout: 20000 }).catch(function () {});
    // aralık satırı (/16, /24…) aralık kartını açar: başlık hemen gelir, gövde motorun cevabıyla (ölçüldü: ~2 sn) — karar satırı
    // çizilene kadar beklenir (önce Kontrol edilecekler'de aralık satırı olan test verisi yoktu, gövde beklenmeden denetleniyordu)
    if (/\//.test(r.cidr)) await page.waitForSelector('.ag-drawer .ag-verdict', { timeout: 30000 }).catch(function () {});
    await page.waitForTimeout(300);
    const txt = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); return d ? d.innerText : ''; });
    if (process.env.AG_TANI && /\//.test(r.cidr)) console.log('  [tanı] ' + r.cidr + ' ' + await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); return d ? 'spin=' + !!d.querySelector('.ag-spin') + ' html=' + d.innerHTML.length + ' :: ' + d.innerText.replace(/\s+/g, ' ').slice(0, 400) : 'kart yok'; }));
    check(`IP kartı açılıyor: ${r.cidr}`, errs.length === before && txt.length > 40, errs.slice(before).join(' | '));
    await kartKurallari(page, r.cidr);
    // durum standardı: satırın birden çok durumu varsa IP kartı da hepsini gösterir (şüpheli ağ + ban altında ihlal)
    if (r.cidr === '198.18.0.0/16') check('durum standardı: IP kartı satırın ek durumunu da gösterir (ban altında ihlal rozeti ve açıklaması)',
      /(Ban altında ihlal|Violation under a ban)[\s\S]*(Ban altında ihlal|Violation under a ban): 2 IP/.test(txt), txt.replace(/\s+/g, ' ').slice(0, 300));
    // kartın Kontrol edilecekler satırı Yoksay (yoksayılmamışsa) ya da Yoksaymayı kaldır sunmalı
    const cardIgn = await page.evaluate(() => !!document.querySelector('.ag-drawer [data-act="ignore"], .ag-drawer [data-act="unignore"]'));
    check(`IP kartında Sustur / kaldır var: ${r.cidr}`, cardIgn);
    // kart sayfa gövdesinde (eklentinin alanı dışında): düğme tıklanınca işlem çalışmalı (önce hiçbir şey olmuyordu)
    if (cardIgn) {
      await page.click('.ag-drawer [data-act="ignore"], .ag-drawer [data-act="unignore"]'); await page.waitForTimeout(700);
      check(`IP kartındaki Sustur / kaldır tıklanınca pencere açılır: ${r.cidr}`, await page.$('.ag-modal') !== null);
      await page.keyboard.press('Escape'); await page.waitForTimeout(400);   // onaylamadan kapat
    }
    // tek IP banı: kartta "IP'yi banla" (ya da kendi banı varsa "Banı kaldır"); pencere aralık banının bileşeniyle, yalnız "Her şey" ve
    // "Seçilen servisler" kipleri, süre seçimi yalnız "Her şey"de; onaylamadan kapatılır (bir satırda yeter)
    if (!ipBanSinandi && await page.$('.ag-drawer [data-dr="ban1"]')) {
      ipBanSinandi = true;
      await page.click('.ag-drawer [data-dr="ban1"]'); await page.waitForSelector('.ag-modal #ag-ttl', { timeout: 8000 }).catch(() => {});
      const ib = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null;
        const modes = Array.from(m.querySelectorAll('[data-mode]')).map(b => b.getAttribute('data-mode')).join(',');
        const ttlAll = m.querySelector('#ag-ttl').style.display !== 'none'; m.querySelector('[data-mode="svc"]').click();
        return { modes, ttlAll, ttlSvc: m.querySelector('#ag-ttl').style.display !== 'none', sure: m.querySelectorAll('[data-ttl]').length, cikis: !!m.querySelector('[data-svc="mout"]'),
          adlar: Array.from(m.querySelectorAll('[data-ttl]')).map(b => b.textContent.trim()) }; });
      check('tek IP banı: pencere kipleri "Her şey", "Seçilen servisler" ve "Seçilenler hariç" (1.16.23), süre yalnız "Her şey"de, giden servis yok', !!ib && ib.modes === 'all,svc,exc' && ib.ttlAll && !ib.ttlSvc && ib.sure === 5 && !ib.cikis, JSON.stringify(ib));
      // süre adı "1 sa 0 dk" / "168 sa 0 dk" değil: sıfır dakika yazılmaz, tam gün gün olarak
      check('tek IP banı: süre adlarında "0 dk / 0 min" yok, tam gün gün olarak', !!ib && !ib.adlar.some(a => /\b0[\s ](dk|min)\b/.test(a)) && ib.adlar.some(a => /^7[\s ](gün|d)$/.test(a)), ib ? ib.adlar.join(' | ') : '');
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ip-banla', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.keyboard.press('Escape'); await page.waitForTimeout(400);
    }
    await page.keyboard.press('Escape');   // üst katmanı (IP kartı) kapatır
    await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(function () {});
    await page.waitForTimeout(300);
    const mb = await page.$(`.ag-item[data-row="${r.cidr}"] [data-act="menu"]`);
    if (mb) {
      await tik(page, `.ag-item[data-row="${r.cidr}"] [data-act="menu"]`); await page.waitForTimeout(400);
      const acts = await page.evaluate(c => Array.from(document.querySelectorAll(`.ag-item[data-row="${c}"] .ag-menu [data-act]`)).map(b => b.getAttribute('data-act')), r.cidr);
      check(`menüde Sustur var: ${r.cidr}`, acts.includes('ignore'), acts.join(','));
      await page.keyboard.press('Escape'); await page.waitForTimeout(300);
    }
  }
  // 1.15.176: izni ban altında da geçen izinli (motor wl_cut → inside "wlp") aralığın banını engellemez; kartın İzin listesi bölümü onu
  // yazar ve "geçmeye devam eder" der (önce izin çakışması d.wl'deydi; karar değişince kart "Yok" yazmasın). Cevaba wlp eklenir
  if (await page.$('#ag-lk-ip')) {
    const wlr = async route => {
      const pd = route.request().postData() || '';
      if (!/^a=inside/.test(pd)) return route.fallback();
      let r; try { r = await route.fetch(); } catch (e) { return; }
      let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
      if (j && j.ok) { j.wl = ''; j.wl_retry = false; j.wlp = 'csf.allow: 198.51.100.50 (test ofis)'; j.wlp_n = 1; }
      return route.fulfill({ status: r.status(), contentType: 'application/json', body: JSON.stringify(j) });
    };
    await page.route('**/api.php', wlr);
    await page.fill('#ag-lk-ip', '198.51.100.0/24'); await page.press('#ag-lk-ip', 'Enter');
    await page.waitForSelector('.ag-drawer .ag-verdict', { timeout: 30000 }).catch(() => {});
    const wtx = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); return d ? d.innerText : ''; });
    check('aralık kartı: izni ban altında da geçen izinli İzin listesi bölümünde, "geçmeye devam eder" notuyla', /198\.51\.100\.50/.test(wtx) && /geçmeye devam eder|keep getting through/.test(wtx), wtx.slice(0, 400));
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
    await page.unroute('**/api.php', wlr);
  }
  // AbuseIPDB aralık sorgusu (1.15.116): test makinesinde anahtar yok → aralık kartı cevabına anahtar bilgisi (abk) eklenir, blok
  // sorgusunun cevabı taklit edilir (14 adres: 12'si görünür, "hepsini göster"). Kart açılınca sorgu GİTMEZ; düğmeyle bir kez
  if (await page.$('#ag-lk-ip')) {
    const ABR = []; for (let i = 1; i <= 14; i++) ABR.push({ ip: '198.51.100.' + i, r: 30 - i, s: i === 3 ? 100 : 40, l: '2026-11-2' + (i % 9) + 'T08:00:00+00:00', cc: 'US' });
    ABR.sort((a, b) => b.s - a.s || b.r - a.r);
    let abCalls = 0;
    const abr = async route => {
      const pd = route.request().postData() || '';
      if (/^a=abuse_block/.test(pd)) { abCalls++; return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, abuse: { net: '198.51.100.0/24', n: 14, mx: 100, ips: ABR, t: Math.floor(Date.now() / 1000) - 5 } }) }); }
      if (/^a=inside/.test(pd)) {
        let r; try { r = await route.fetch(); } catch (e) { return; }
        let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok) { j.abk = true; j.abt = 3; }
        // bu işleyici cevabı kendisi çektiği için genel işleyicinin eklediği yol listesi buraya gelmez: bloğun aynı listesi
        if (j && j.ok && j.cidr === '198.51.100.0/24') j.lvp = { lv: 'b24', pp: [{ p: 'perm', n: 2, t: 3, r: 3 }, { p: 'same', n: 0, t: 3, r: 2 }, { p: 'slow', n: 1, t: 3, r: 2, h: 72 }] };
        return route.fulfill({ status: r.status(), contentType: 'application/json', body: JSON.stringify(j) });
      }
      return route.fallback();
    };
    await page.route('**/api.php', abr);
    await page.fill('#ag-lk-ip', '198.51.100.0/24'); await page.press('#ag-lk-ip', 'Enter');
    await page.waitForSelector('.ag-drawer .ag-verdict', { timeout: 30000 }).catch(() => {});
    // aralık kartı bloğun kural sayımını IP kartının blok satırıyla aynı sözle yazar (aynı çizici, aynı liste)
    const rgCnt = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); return d ? d.innerText : ''; });
    check('aralık kartı: banlı olmayan birimin kural sayımı IP kartının o seviye satırıyla aynı sözle ("Kural sayımı")',
      /Kural sayımı|KURAL SAYIMI/.test(rgCnt) && KB.test(rgCnt), rgCnt.slice(0, 400));
    // aralık kartında da IP kartıyla aynı Etkisini ölç bölümü (anahtar aralığın kendisi)
    check('aralık kartı: Etkisini ölç bölümü (anahtar net:aralık, IP kartıyla aynı bileşen)', !!(await page.$('.ag-drawer [data-impbox="net:198.51.100.0/24"] [data-act="asnimpact"]')));
    // 1.15.170 (kullanıcı: "fazladan bir adım"): kart açılınca kendiliğinden tek istek, düğme yok (önce "AbuseIPDB'de sor" düğmesiyle)
    await page.waitForSelector('.ag-drawer .ag-ab-t', { timeout: 15000 }).catch(() => {});
    const q0 = await page.evaluate(() => !!document.querySelector('.ag-drawer #ag-ab-blk button:not([data-dr="aball"])'));
    check('AbuseIPDB aralık: kart açılınca kendiliğinden sorulur (tek istek), sorgu düğmesi yok', !q0 && abCalls === 1, 'düğme ' + q0 + ', istek ' + abCalls);
    // sitedeki aralık sayfası (1.15.171; kullanıcının tarayıcısında /24 ölçüldü): IP kartıyla aynı bileşen (abLink), kartın alt çubuğunda
    const abL = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-drawer .ag-drawer-f a')).map(a => a.getAttribute('href')).filter(h => /abuseipdb/.test(h)));
    check('AbuseIPDB aralık: alt çubukta sitedeki aralık sayfası (check-block/198.51.100.0/24)', abL.length === 1 && abL[0] === 'https://www.abuseipdb.com/check-block/198.51.100.0/24', JSON.stringify(abL));
    if (abCalls === 1) {
      const ab = await page.evaluate(() => { const b = document.querySelector('.ag-drawer #ag-ab-blk'); if (!b) return null;
        const rows = Array.from(b.querySelectorAll('.ag-ab-t tbody tr')).filter(r => !r.hidden);
        return { n: rows.length, first: rows[0] ? rows[0].cells[0].textContent.trim() : '', link: !!(rows[0] && rows[0].querySelector('[data-ip]')), all: !!b.querySelector('[data-dr="aball"]'), txt: b.innerText.split('\n')[0] }; });
      check('AbuseIPDB aralık: tek istek; özet, puana göre ilk 12 adres, IP kartına bağlı, "hepsini göster"', !!ab && abCalls === 1 && ab.n === 12 && ab.first === '198.51.100.3' && ab.link && ab.all && /14/.test(ab.txt) && /100\/100/.test(ab.txt), JSON.stringify(ab) + ' istek ' + abCalls);
      await page.click('.ag-drawer [data-dr="aball"]').catch(() => {}); await page.waitForTimeout(200);
      const n2 = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-drawer .ag-ab-t tbody tr')).filter(r => !r.hidden).length);
      check('AbuseIPDB aralık: "hepsini göster" 14 adres', n2 === 14, String(n2));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'aralik-abuse', w); await shot('aralik-abuse-' + w);
        // puan rozeti tek satır ("100/ 100" diye bölünmez; ilk sürümde 390 px'te bölünüyordu)
        const bol = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-drawer .ag-ab-t .ag-pill')).filter(p => p.getClientRects().length > 1 || p.getBoundingClientRect().height > 26).map(p => p.textContent));
        check(`AbuseIPDB aralık: puan rozeti bölünmez (${w} px)`, bol.length === 0, bol.slice(0, 4).join(' | '));
      }
      await page.setViewportSize({ width: 1280, height: 900 });
    }
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
    await page.fill('#ag-lk-ip', '198.51.0.0/16'); await page.press('#ag-lk-ip', 'Enter');
    await page.waitForSelector('.ag-drawer .ag-verdict', { timeout: 30000 }).catch(() => {});
    const w16 = await page.evaluate(() => { const b = document.querySelector('.ag-drawer #ag-ab-blk'); return b ? { btn: !!b.querySelector('button'), t: b.innerText, site: !!document.querySelector('.ag-drawer .ag-drawer-f a[href*="abuseipdb"]') } : null; });
    check('AbuseIPDB aralık: /24\'ten geniş aralıkta düğme ve site bağlantısı yok, standart planın sınırını söyler', !!w16 && !w16.btn && !w16.site && /\/24/.test(w16.t) && abCalls === 1, JSON.stringify(w16));
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
    await page.unroute('**/api.php', abr);
  }
  // KART İKİ AŞAMADA (1.18.2): hızlı sorgu (yalnız karar alanları) gelince kart hemen çizilir — karar kutusu ve işlem düğmesi var, ban
  // geçmişi ve kural sayımları "yükleniyor" der ("yok" demez); tam sorgu gelince kart yeniden çizilir, "yükleniyor" kalmaz. Tam sorgu
  // burada 4 sn geciktirilir (yerelde ikisi neredeyse aynı anda döner). Öteki kart denetimleri tam kartı bekler: AG_NOFAST
  if (await page.$('#ag-lk-ip')) {
    const fsr = async (route) => { const pd = route.request().postData() || '';
      if (/^a=lookup/.test(pd) && !/fast=1/.test(pd)) await new Promise(r => setTimeout(r, 4000));
      return route.fallback(); };
    await page.route('**/api.php', fsr);
    await page.evaluate(() => { window.AG_NOFAST = 0; });
    await page.fill('#ag-lk-ip', '198.51.100.99'); await page.press('#ag-lk-ip', 'Enter');
    await page.waitForSelector('.ag-drawer[data-part="fast"] .ag-verdict', { timeout: 20000 }).catch(() => {});
    const f1 = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); return d ? { part: d.getAttribute('data-part'), verdict: !!d.querySelector('.ag-verdict'), ban: !!d.querySelector('[data-dr="ban1"]'), wait: d.querySelectorAll('.ag-dr-wait').length, yok: /ban geçmişi yok/i.test(d.innerText) } : null; });
    await page.waitForSelector('.ag-drawer[data-part="full"] .ag-verdict', { timeout: 30000 }).catch(() => {});
    const f2 = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); return d ? { part: d.getAttribute('data-part'), verdict: !!d.querySelector('.ag-verdict'), ban: !!d.querySelector('[data-dr="ban1"]'), wait: d.querySelectorAll('.ag-dr-wait').length } : null; });
    check('IP kartı iki aşamada: hızlı cevapla karar ve işlem düğmesi hemen çizilir, geçmiş ve sayımlar "yükleniyor" der; tam cevapla kart tamamlanır',
      !!f1 && f1.part === 'fast' && f1.verdict && f1.ban && f1.wait >= 2 && !f1.yok && !!f2 && f2.part === 'full' && f2.verdict && f2.ban && f2.wait === 0, JSON.stringify({ f1, f2 }));
    await page.evaluate(() => { window.AG_NOFAST = 1; });
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
    await page.unroute('**/api.php', fsr);
  }
  // BAN PENCERESİNİN ÖNERİSİ KARTIN DENEMELERİNDEN DE (1.16.61; canlıda 129.121.74.149: hiç banlanmamış IP'nin kartı "denenen posta hesapları"
  // gösterirken pencere "kayıtlı ihlal sebebi yok" diyordu). Ban geçmişi boş, günlükte dovecot (okuma) denemesi olan IP: "Seçilen
  // servisler"de Posta okuma işaretli, Posta gönderme ve SSH değil
  if (await page.$('#ag-lk-ip')) {
    const acr = async (route) => { const req = route.request(), pd = req.postData() || ''; const r = await route.fetch(); let j = null;
      try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
      if (/^a=lookup/.test(pd) && j && j.ok && j.ip === '198.51.100.88') { j.bl = []; j.att = {}; j['try'] = { mread: 1 }; j.acct = [{ s: 'mail', u: 'info@shop.test', n: 12, p: 'mread' }]; }
      return route.fulfill({ response: r, body: JSON.stringify(j) }); };
    await page.route('**/api.php', acr);
    await page.fill('#ag-lk-ip', '198.51.100.88'); await page.press('#ag-lk-ip', 'Enter');
    await page.waitForSelector('.ag-drawer [data-dr="ban1"]', { timeout: 20000 }).catch(() => {});
    let ac = null;
    if (await page.$('.ag-drawer [data-dr="ban1"]')) {
      await tik(page, '.ag-drawer [data-dr="ban1"]'); await page.waitForSelector('.ag-modal [data-mode="svc"]', { timeout: 8000 }).catch(() => {});
      ac = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null; m.querySelector('[data-mode="svc"]').click();
        const on = k => { const b = m.querySelector('[data-svc="' + k + '"]'); return !!b && b.classList.contains('on'); };
        return { mread: on('mread'), smtp: on('smtp'), ssh: on('ssh'), not: (m.querySelector('#ag-hints') || {}).innerText || '' }; });
      await page.keyboard.press('Escape'); await page.waitForTimeout(400);
    }
    check('IP banı önerisi kartın denemelerinden: dovecot denemesi olan, ban geçmişi olmayan IP\'de Posta okuma işaretli, öteki servisler değil',
      !!ac && ac.mread && !ac.smtp && !ac.ssh && /ban geçmişi yok/.test(ac.not) && /Günlüklerdeki hatalı girişler \(ban sebebi değil\)/.test(ac.not) && !/ihlal görülen/.test(ac.not), JSON.stringify(ac));
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
    await page.unroute('**/api.php', acr);
  }
  // IPv6 adres kartı (V2, 1.19.1): IP sorgula IPv6 adresini kabul eder, kart motorun --lookup <IPv6> cevabını çizer. İlk sorgu GERÇEK
  // motora gider (yazım tek biçime çevrilir, tek istek, hızlı aşama yok); banlı / izinli durumlar motorun gerçek cevaplarından alınmış
  // örneklerle (IPv6 satırlı sunucu kopyası, 2026-12-21; yalnız geçici banın bitişi ileri alındı)
  if (await page.$('#ag-lk-ip')) {
    const v6ac = async (ip) => {
      await page.evaluate(() => { const x = document.querySelector('.ag-drawer [data-dr="x"]'); if (x) x.click(); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.fill('#ag-lk-ip', ip); await page.press('#ag-lk-ip', 'Enter');
      await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel'); }, null, { timeout: 30000 }).catch(() => {});
      return page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        return { h: (d.querySelector('h3') || {}).textContent || '', sub: (d.querySelector('#ag-dr-sub') || {}).textContent || '',
          chip: ((d.querySelector('.ag-dr-sec-now .ag-pill') || {}).textContent || '').trim(), chipSt: (d.querySelector('.ag-dr-sec-now .ag-pill') || { getAttribute() { return ''; } }).getAttribute('data-st') || '',
          rows: Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).map(tr => ({ l: tr.cells[0].textContent.trim(), u: tr.cells[1].textContent.trim(), s: tr.cells[2].textContent.trim(), st: (tr.cells[2].querySelector('[data-st]') || { getAttribute() { return ''; } }).getAttribute('data-st') || '' })),
          act: Array.from(d.querySelectorAll('[data-act], [data-dr="ban1"], [data-dr="allow1"]')).filter(b => !/^(un)?ignore$/.test(b.getAttribute('data-act') || '')).length, note: !!d.querySelector('.ag-v6-note'), raw: d.querySelectorAll('details.ag-raw').length, blr: Array.from(d.querySelectorAll('.ag-bl-t tbody tr')).map(tr => tr.textContent.trim()),
          blf: Array.from(d.querySelectorAll('.ag-fact-l')).filter(x => /^ban geçmişi$/i.test(x.textContent.trim())).length,
          wl: Array.from(d.querySelectorAll('.ag-fact')).filter(f => /İzin listesi/.test((f.querySelector('.ag-fact-l') || {}).textContent || '')).map(f => f.querySelector('.ag-fact-v').textContent.trim())[0] || '',
          alert: (d.querySelector('.ag-empty') || {}).textContent || '', txt: d.innerText }; });
    };
    const v6n = [];
    const v6say = (r) => { const pd = r.postData() || ''; if (/^a=lookup/.test(pd) && /ip=2001/.test(pd)) v6n.push(pd); };
    page.on('request', v6say);
    const k0 = await v6ac('2001:0DB8:0:0:0:0:0:99');
    await page.waitForTimeout(600);
    page.off('request', v6say);
    check('IPv6 kartı: IP sorgula IPv6 adresini kabul eder, kart açılır (başlık motorun tek yazımıyla)', !!k0 && k0.h === '2001:db8::99' && /IPv6/.test(k0.sub), JSON.stringify(k0 && { h: k0.h, sub: k0.sub, alert: k0.alert }));
    check('IPv6 kartı: tek istek, hızlı aşama yok', v6n.length === 1 && !/fast=1/.test(v6n[0]), JSON.stringify(v6n));
    // 1.19.11 (V6b-4): birimin aralığı bağlantı (aralık kartını açar); önce düz yazıydı
    const k0l = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d ? Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).map(tr => !!tr.cells[1].querySelector('.ag-cidr[data-ip="' + tr.cells[1].textContent.trim() + '"]')) : []; });
    check('IPv6 kartı: Şu an çipi + üç üst birim (Blok /64, Site /56, Ağ /48), birimin aralığı bağlantı (aralık kartı)',
      !!k0 && !!k0.chip && k0.rows.length === 3 && k0.rows.map(r => r.l).join() === 'Blok,Site,Ağ' && k0.rows[0].u === '2001:db8::/64' && k0.rows[1].u === '2001:db8::/56' && k0.rows[2].u === '2001:db8::/48' && k0l.length === 3 && k0l.every(Boolean), JSON.stringify(k0 && { chip: k0.chip, rows: k0.rows, k0l }));
    check('IPv6 kartı: CSF\'te IPv6 kapalıyken (testin CSF\'i) eylem düğmesi yok, kapsamı söyleyen not var', !!k0 && k0.act === 0 && k0.note, JSON.stringify(k0 && { act: k0.act, note: k0.note }));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    const son = Math.floor(Date.now() / 1000) + 3600;
    const V6B = { ok: true, fam: 6, self: false, host: '', asname: '', pfx: '', cc: '', reg: '', alloc: '', asrc: '', csrc: '', serr: '', psrc: '', wle: '', rig: '', pend: '', ign: '', ign_by: '', bl: [], att: {}, try: {}, covers: [], asn: '', fwd: false, lookup: false, csf6: 1 };
    const V6F = {
      '2001:db8:5::abcd': Object.assign({}, V6B, { ip: '2001:db8:5::abcd', deny: '2001:db8:5::/64 # test onek - Sun Dec 20 18:13:10 2026', temp: '', wl: '', lig: '', wfull: 0,
        st: { e: 'ban', k: [{ t: 'cidr', a: '2001:db8:5::/64', m: 'all', end: 0 }] },
        lvs: { '2001:db8:5::/64': { e: 'ban', k: [{ t: 'cidr', a: '2001:db8:5::/64', m: 'all', end: 0 }] }, '2001:db8:5::/56': { e: 'none', k: [] }, '2001:db8:5::/48': { e: 'none', k: [] } } }),
      '2001:db8:7::1': Object.assign({}, V6B, { ip: '2001:db8:7::1', deny: '', temp: '2001:db8:7::/64 · 1 sa kaldı · gecici onek port', wl: '', lig: '', wfull: 0,
        st: { e: 'part', k: [{ t: 'temp', a: '2001:db8:7::/64', m: 'ports', tcp: '22', end: son }] },
        lvs: { '2001:db8:7::/64': { e: 'part', k: [{ t: 'temp', a: '2001:db8:7::/64', m: 'ports', tcp: '22', end: son }] }, '2001:db8:7::/56': { e: 'none', k: [] }, '2001:db8:7::/48': { e: 'none', k: [] } } }),
      '2001:db8:8:1::5': Object.assign({}, V6B, { ip: '2001:db8:8:1::5', deny: '', temp: '', wl: 'csf.allow: 2001:db8:8:1::/64 (izin onek)', lig: '', wfull: 1,
        st: { e: 'alw', k: [], al: { ff: 1, src: 'csf.allow: 2001:db8:8:1::/64' } },
        lvs: { '2001:db8:8:1::/64': { e: 'alw', k: [], al: { ff: 1, src: 'csf.allow: 2001:db8:8:1::/64' } }, '2001:db8:8::/56': { e: 'none', k: [] }, '2001:db8:8::/48': { e: 'none', k: [] } } }),
      '2001:db8:b::1': Object.assign({}, V6B, { ip: '2001:db8:b::1', deny: '2001:db8:b::1 # test tekil - Sun Dec 20 18:13:09 2026', temp: '', wl: '', lig: 'csf.ignore: 2001:db8:b::1', wfull: 0,
        // ban geçmişi motorun gerçek cevabının biçimiyle (durum tablosu v6bl kökü): [tür, başlangıç, bitiş, sebep, asıl bitiş, olaydan mı]
        bl: [['p', son - 4000, 0, '(sshd) Failed SSH login', 0, 0], ['t', son - 90000, son - 89400, '(sshd) Failed SSH login', son - 89400, 0]],
        st: { e: 'ban', k: [{ t: 'ip', a: '2001:db8:b::1', m: 'all', end: 0 }] },
        lvs: { '2001:db8:b::/64': { e: 'none', k: [] }, '2001:db8:b::/56': { e: 'none', k: [] }, '2001:db8:b::/48': { e: 'none', k: [] } } }),
      // CSF artığı IPv6 kuralı (H16, 1.19.17): durum kaydı ban (stray), "stray" alanı zincirler ve temizleyen komutla (durum tablosu v6sa kökü)
      '2001:db8:af::7': Object.assign({}, V6B, { ip: '2001:db8:af::7', deny: '', temp: '', wl: '', lig: '', wfull: 0, csf6: 0,
        st: { e: 'ban', k: [{ t: 'stray', a: '2001:db8:af::7', m: 'all', end: 0 }] },
        lvs: { '2001:db8:af::/64': { e: 'none', k: [] }, '2001:db8:af::/56': { e: 'none', k: [] }, '2001:db8:af::/48': { e: 'none', k: [] } },
        stray: [{ a: '2001:db8:af::7', ch: 'DENYIN,DENYOUT', cmd: 'ip6tables -D DENYIN -s 2001:db8:af::7/128 ! -i lo -j DROP; ip6tables -D DENYOUT -d 2001:db8:af::7/128 ! -o lo -j LOGDROPOUT' }] }),
      // H25 (1.19.17): sunucunun adresini içeren blok (yolu Bildir) ve site (yolu ban): sayım satırı kipine göre tek söz (motorun "self"i; v7cw kökü)
      '2001:db8:ff:1::a': Object.assign({}, V6B, { ip: '2001:db8:ff:1::a', deny: '', temp: '', wl: '', lig: '', wfull: 0,
        st: { e: 'none', k: [] },
        lvs: { '2001:db8:ff:1::/64': { e: 'none', k: [], self: 1 }, '2001:db8:ff::/56': { e: 'none', k: [], self: 1 }, '2001:db8:ff::/48': { e: 'none', k: [], self: 1 } },
        b64: { u: '2001:db8:ff:1::/64', on: 1, pp: [{ p: 'all', n: 3, t: 3, r: 1, hit: 1, self: 1 }], win: 7, watch: null },
        // ağ (/48): motor sayacı sıfır yolu da "self" ile verir (gor-v17 kökünde ölçüldü); sayım çizilmez, satırın notu kalmalı
        up6: [{ lv: 's56', u: '2001:db8:ff::/56', on: 1, pp: [{ p: 'all', n: 3, t: 3, r: 2, u: 3, su: 2, hit: 1, self: 1 }] },
          { lv: 'n48', u: '2001:db8:ff::/48', on: 1, pp: [{ p: 'all', n: 0, t: 4, r: 3, u: 0, su: 2, self: 1 }] }] }),
      // H49 (1.19.25): izinli servisin IPv6 aralığındaki adres — motorun "svc6" alanı (durum tablosu v6svc kökünün cevabı). Kapı kapalıyken izin
      // CSF'te değil (csf 0: CSF'te IPv6 kapalı, satır yok); kapı açıkken izinli servis dosyasının satırı CSF'te (csf 1, durum izinli)
      '2001:4860:4801:10::7': Object.assign({}, V6B, { ip: '2001:4860:4801:10::7', deny: '', temp: '', wl: '', lig: '', wfull: 0, csf6: 0, st: { e: 'none', k: [] },
        lvs: { '2001:4860:4801:10::/64': { e: 'none', k: [] }, '2001:4860:4801::/56': { e: 'none', k: [] }, '2001:4860:4801::/48': { e: 'none', k: [] } },
        svc6: { n: 'google-common', r: '2001:4860:4801:10::/64', csf: 0, x: 1 } }),
      '2001:4860:4801:11::7': Object.assign({}, V6B, { ip: '2001:4860:4801:11::7', deny: '', temp: '', wl: 'csf_autogroup.services.allow: 2001:4860:4801:11::/64 (csf_autogroup: service google-common)', lig: '', wfull: 1,
        st: { e: 'alw', k: [], al: { ff: 1, src: 'csf_autogroup.services.allow: 2001:4860:4801:11::/64' } },
        lvs: { '2001:4860:4801:11::/64': { e: 'alw', k: [], al: { ff: 1, src: 'csf_autogroup.services.allow: 2001:4860:4801:11::/64', svc: 'google-common' } }, '2001:4860:4801::/56': { e: 'none', k: [] }, '2001:4860:4801::/48': { e: 'none', k: [] } },
        svc6: { n: 'google-common', r: '2001:4860:4801:11::/64', csf: 1, x: 1 } }),
      // H54 (1.19.26): IPv6 aralık kartı — izinli servis satırı (motorun v6_rowj biçimi: src dosya adı, cm "csf_autogroup: service AD")
      '2001:4860:4801:11::/64': { ok: true, ip: '2001:4860:4801:11::/64', fam: 6, bits: 64, self: false, deny: '', temp: '', wl: 'csf_autogroup.services.allow: 2001:4860:4801:11::/64 (csf_autogroup: service google-common)', wfull: 1, lig: '',
        st: { e: 'alw', k: [], al: { ff: 1, src: 'csf_autogroup.services.allow: 2001:4860:4801:11::/64' } },
        own: [{ t: 'allow', a: '2001:4860:4801:11::/64', m: 'all', end: 0, src: 'csf_autogroup.services.allow', cm: 'csf_autogroup: service google-common', k: 'manual', ts: 0 }], cov: [], in: [], in_n: 0, csf6: 1, covers: [] }
    };
    const v6r = async (route) => { const pd = route.request().postData() || ''; const m = /(?:^|&)ip=([^&]+)/.exec(pd); const ip = m ? decodeURIComponent(m[1]) : '';
      if (/^a=lookup/.test(pd) && V6F[ip]) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(V6F[ip]) });
      return route.fallback(); };
    await page.route('**/api.php', v6r);
    const kb = await v6ac('2001:db8:5::abcd');
    check('IPv6 kartı · /64 banı altındaki adres: çip kapsayan banı söyler, Blok satırı banlı ve aralığın adıyla, ham satır açılır',
      !!kb && kb.chipSt === 'perm' && /2001:db8:5::\/64/.test(kb.chip) && kb.rows[0].st === 'perm' && /2001:db8:5::\/64/.test(kb.rows[0].s) && !/192\.0\.2\./.test(kb.txt) && /banlı değil/.test(kb.rows[1].s) && kb.raw >= 1, JSON.stringify(kb && { chip: kb.chip, st: kb.chipSt, rows: kb.rows, raw: kb.raw }));
    const kp = await v6ac('2001:db8:7::1');
    check('IPv6 kartı · /64 geçici port banı: kısmi (kapalı: SSH) ve kalan süre', !!kp && kp.chipSt === 'part' && kp.rows[0].st === 'part' && /SSH/.test(kp.rows[0].s) && /kaldı/.test(kp.rows[0].s), JSON.stringify(kp && { chip: kp.chip, rows: kp.rows }));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-banli', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    const ka = await v6ac('2001:db8:8:1::5');
    check('IPv6 kartı · izinli önek: çip izinli, izin kaydı ve Blok satırı kaynağıyla', !!ka && ka.chipSt === 'allow' && /izinli/.test(ka.chip) && /csf\.allow: 2001:db8:8:1::\/64/.test(ka.wl) && ka.rows[0].st === 'allow' && /csf\.allow/.test(ka.rows[0].s), JSON.stringify(ka && { chip: ka.chip, wl: ka.wl, rows: ka.rows }));
    const kt = await v6ac('2001:db8:b::1');
    check('IPv6 kartı · tekil ban + csf.ignore: kendi banı (ham satırıyla) ve lfd yoksayması ayrı satırda', !!kt && kt.chipSt === 'perm' && /KENDİ BANI|Kendi banı/.test(kt.txt) && /Kalıcı \(tekil\)/.test(kt.txt) && /csf\.ignore: 2001:db8:b::1/.test(kt.txt) && /YOKSAYMA \(LFD\)|Yoksayma \(lfd\)/.test(kt.txt) && kt.raw >= 1, JSON.stringify(kt && { chip: kt.chip, txt: kt.txt.slice(0, 400) }));
    check('IPv6 kartı · ban geçmişi: IPv4 kartının tablosu (kalıcı sürüyor, geçici süresiyle); geçmişi olmayan adreste bölüm yok',
      !!kt && kt.blr.length === 2 && /Kalıcı/.test(kt.blr[0]) && /sürüyor/.test(kt.blr[0]) && /Geçici/.test(kt.blr[1]) && /10\s*dk/.test(kt.blr[1]) && !!ka && ka.blr.length === 0 && ka.blf === 0,
      JSON.stringify({ kt: kt && kt.blr, ka: ka && ka.blr, blf: ka && ka.blf }));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-gecmis', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    // H49 (1.19.25): izinli servisin IPv6 aralığındaki adres — İzin listesi satırı IPv4 kartının sözüyle (izinli servis <ad> (<aralık>)), izin CSF'te
    // değilse bunu söyler (yanlış güvence yok), "İzinli servislerden hariç tut" düğmesi IPv4'ün menü öğesinden (data-act svcexc, hedef adres);
    // kapı açıkken izinli servis dosyasının ham satırı yinelenmez. Düğme IPv4'ün penceresini açar, izin CSF'te değilse pencere sözü buna göre
    const sv6 = async () => page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
      const b = d.querySelector('[data-act="svcexc"]');
      return { b: b ? { t: b.getAttribute('data-t'), n: b.getAttribute('data-n'), off: b.getAttribute('data-off'), tx: b.textContent.trim() } : null }; }).catch(() => null);
    const kv0 = await v6ac('2001:4860:4801:10::7'); const kv0b = await sv6();
    check('IPv6 kartı · H49: izinli servisin IPv6 aralığındaki adres — İzin listesi satırı servis adı ve aralıkla, izin CSF\'te değil sözü, hariç tut düğmesi (hedef adres)',
      !!kv0 && /izinli servis Googlebot \(2001:4860:4801:10::\/64\)/.test(kv0.wl) && /CSF'e girmiyor/.test(kv0.wl) && /services-all6\.txt/.test(kv0.wl) &&
      !!kv0b && !!kv0b.b && kv0b.b.t === '2001:4860:4801:10::7' && kv0b.b.n === 'google-common' && kv0b.b.off === '1' && /hariç tut/.test(kv0b.b.tx), JSON.stringify({ wl: kv0 && kv0.wl, b: kv0b }));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-svc', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.evaluate(() => { const b = document.querySelector('.ag-drawer[data-fam="6"] [data-act="svcexc"]'); if (b) b.click(); });
    await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
    const mx = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText : ''; }).catch(() => '');
    check('IPv6 kartı · H49: hariç tut düğmesi IPv4\'ün penceresini açar; izin CSF\'te değilken pencere banların zaten işlediğini söyler', /2001:4860:4801:10::7 izinli servislerden hariç tutulsun mu/.test(mx) && /CSF'e girmediği için banlar bu adrese zaten işler/.test(mx) && /Googlebot listesinde/.test(mx) && !/google-common/.test(mx), mx.slice(0, 300));
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-modal'), null, { timeout: 5000 }).catch(() => {});
    const kv1 = await v6ac('2001:4860:4801:11::7'); const kv1b = await sv6();
    check('IPv6 kartı · H49: izin CSF\'te (IPv6 kapısı açık) — "girmiyor" sözü yok, izinli servis dosyasının ham satırı yinelenmez, düğme izin sözüyle',
      !!kv1 && /izinli servis Googlebot \(2001:4860:4801:11::\/64\)/.test(kv1.wl) && !/girmiyor/.test(kv1.wl) && !/services\.allow/.test(kv1.wl) && !!kv1b && !!kv1b.b && kv1b.b.off === null,
      JSON.stringify({ wl: kv1 && kv1.wl, b: kv1b }));
    // H54 (1.19.26): birim (blok) satırının izin kaynağı servisin adıyla (durum kaydının al.svc), ham dosya adı ekranda yok (yalnız ipucunda)
    check('IPv6 kartı · H54: blok satırının izin kaynağı "izinli servis Googlebot (aralık)", ham dosya adı ekranda yok',
      !!kv1 && /izinli servis Googlebot \(2001:4860:4801:11::\/64\)/.test(kv1.rows[0].s) && !/services\.allow/.test(kv1.txt), JSON.stringify(kv1 && { rows: kv1.rows }));
    {
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.fill('#ag-lk-ip', '2001:4860:4801:11::/64'); await page.press('#ag-lk-ip', 'Enter');
      await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-v6r]'); return d && !d.querySelector('.ag-skel'); }, null, { timeout: 30000 }).catch(() => {});
      const rg54 = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-v6r]'); return d ? d.innerText.replace(/\s+/g, ' ') : ''; });
      check('IPv6 aralık kartı · H54: izin kaynağı ve kayıt tablosu servisin adıyla ("izinli servis Googlebot"), ham dosya adı ve yorumu ekranda yok',
        /izinli servis Googlebot/.test(rg54) && !/services\.allow/.test(rg54) && !/csf_autogroup: service|service google-common/.test(rg54), rg54.slice(0, 500));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-aralik-svc', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
    }
    // CSF artığı kural (H16): çip kuralın adıyla, "CSF artığı kural" satırı zincirleri ve temizleyen komutu gösterir (komut kesilmez, taşmaz)
    const sx = async () => page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
      const f = Array.from(d.querySelectorAll('.ag-fact')).filter(x => ((x.querySelector('.ag-fact-l') || {}).textContent || '').trim() === 'CSF artığı kural')[0] || null;
      const m = f && f.querySelector('.ag-mono'), r = m && m.getBoundingClientRect(), dr = d.getBoundingClientRect();
      return { f: !!f, cmd: m ? m.textContent : '', inb: !!r && r.left >= dr.left - 1 && r.right <= dr.right + 1, sw: m ? m.scrollWidth <= m.clientWidth + 1 : false, ch: f ? f.textContent : '' }; }).catch(() => null);
    const ks = await v6ac('2001:db8:af::7');
    for (const w of [1280, 390]) {
      await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250);
      const x = await sx();
      check('IPv6 kartı · CSF artığı kural (' + w + ' px): çip artık kuralı söyler, satır zincirleri ve temizleyen komutu gösterir; komut kartın içinde, kesilmez',
        !!ks && ks.chipSt === 'perm' && /CSF artığı kural/.test(ks.chip) && !!x && x.f && /DENYIN,DENYOUT/.test(x.ch) && x.cmd === 'ip6tables -D DENYIN -s 2001:db8:af::7/128 ! -i lo -j DROP; ip6tables -D DENYOUT -d 2001:db8:af::7/128 ! -o lo -j LOGDROPOUT' && x.inb && x.sw,
        JSON.stringify({ chip: ks && ks.chip, st: ks && ks.chipSt, x }));
      await layoutChecks(page, 'ipv6-kart-artik', w);
    }
    await page.setViewportSize({ width: 1280, height: 900 });
    // H25: sunucunun adresini içeren birimin sayım satırı kipine göre tek söz — Bildir yolunda "bildirilmez", ban yolunda "banlanmaz";
    // aynı satırda "banlanamaz" notu yinelenmez (sayım satırı olmayan ağ satırında not kalır)
    const kh = await v6ac('2001:db8:ff:1::a');
    for (const w of [1280, 390]) {
      await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250);
      const rr = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d ? Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).slice(0, 3).map(tr => tr.cells[2].textContent) : []; }).catch(() => []);
      const S1 = 'sunucunun adresini içerir: bildirilmez', S2 = 'sunucunun adresini içerir: banlanmaz', NB = 'Sunucunun IPv6 adresi bu aralıkta: banlanamaz.';
      const cnt = (x, y) => x.split(y).length - 1;
      check('IPv6 kartı · H25 (' + w + ' px): blok (Bildir) "bildirilmez", site (ban) "banlanmaz" — birer kez, öteki söz yok; "banlanamaz" notu yalnız sayımı olmayan ağ satırında',
        !!kh && rr.length === 3 && cnt(rr[0], S1) === 1 && !rr[0].includes(S2) && cnt(rr[1], S2) === 1 && !rr[1].includes(S1) && !rr[0].includes(NB) && !rr[1].includes(NB) && rr[2].includes(NB),
        JSON.stringify(rr));
      await layoutChecks(page, 'ipv6-kart-h25', w);
    }
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.unroute('**/api.php', v6r);
    // IPv6 ARALIK KARTI (V6b-4, 1.19.11): IP sorgula IPv6 önekini kabul eder (/1–/127; /128 adres kartı), kart motorun --lookup <IPv6 önek>
    // cevabını IPv4 aralık kartının bileşenleriyle çizer: bölümler drSecs (Şu an · Kapsayanlar · Aralığın içi), durum çipi, başlıklı tablolar,
    // adres tıklanınca kendi kartı, eylemler MI öğeleri (adres kartının birim satırıyla aynı u6Items). İlk sorgu GERÇEK motora gider
    {
      const r6 = async (q) => {
        await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
        await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
        if (q) { await page.fill('#ag-lk-ip', q); await page.press('#ag-lk-ip', 'Enter'); }
        await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-v6r]'); return d && !d.querySelector('.ag-skel'); }, null, { timeout: 30000 }).catch(() => {});
        return page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-v6r]'); if (!d) return null;
          const tb = (i) => { const T = d.querySelectorAll('table.ag-v6r-t')[i]; return T ? { th: Array.from(T.querySelectorAll('thead th')).map(x => x.textContent.trim()), rows: Array.from(T.querySelectorAll('tbody tr')).map(tr => ({ a: tr.cells[0].textContent.trim(), link: !!tr.cells[0].querySelector('.ag-cidr[data-ip]'), st: (tr.cells[1].querySelector('[data-st]') || { getAttribute() { return ''; } }).getAttribute('data-st') || '', s: tr.cells[1].textContent.trim(), n: tr.cells[2].textContent.trim(), hid: tr.hidden })) } : null; };
          return { h: (d.querySelector('h3') || {}).textContent || '', sub: (d.querySelector('#ag-dr-sub') || {}).textContent || '', fam: d.getAttribute('data-fam'),
            chip: ((d.querySelector('.ag-dr-sec-now .ag-pill') || {}).textContent || '').trim(), chipSt: (d.querySelector('.ag-dr-sec-now .ag-pill') || { getAttribute() { return ''; } }).getAttribute('data-st') || '',
            secs: Array.from(d.querySelectorAll('.ag-dr-sec')).map(x => x.textContent.trim()), acts: Array.from(d.querySelectorAll('.ag-dr-acts [data-act]')).filter(b => !/^(un)?ignore$/.test(b.getAttribute('data-act') || '')).map(b => b.getAttribute('data-act') + (b.getAttribute('data-layer') ? ':' + b.getAttribute('data-layer') : '')),
            nt: d.querySelectorAll('table.ag-v6r-t').length, t0: tb(0), t1: tb(1), note: ((d.querySelector('.ag-v6-note') || {}).textContent || ''), more: !!d.querySelector('[data-dr="ipall"]'),
            warn: !!d.querySelector('.ag-warn-t'), alert: (d.querySelector('.ag-empty') || {}).textContent || '', txt: d.innerText }; });
      };
      const n6 = []; const n6s = (r) => { const pd = r.postData() || ''; if (/^a=lookup/.test(pd) && /ip=2001/.test(pd)) n6.push(decodeURIComponent(pd)); };
      page.on('request', n6s);
      const g0 = await r6('2001:DB8:0::5/48');
      await page.waitForTimeout(400); page.off('request', n6s);
      check('IPv6 aralık kartı: IP sorgula IPv6 önekini kabul eder, gerçek motor cevabıyla açılır (ağ adresiyle tek yazım; tek istek, hızlı aşama yok)',
        !!g0 && g0.h === '2001:db8::/48' && /IPv6 aralığı/.test(g0.sub) && g0.fam === '6' && n6.length === 1 && !/fast=1/.test(n6[0]), JSON.stringify({ g0: g0 && { h: g0.h, sub: g0.sub, alert: g0.alert }, n6 }));
      check('IPv6 aralık kartı: bölümler IPv4 aralık kartının sırasıyla (Şu an çipi · Kapsayanlar ve kurallar · Aralığın içi), sahip / sayım yok sözü; CSF\'te IPv6 kapalıyken eylem yok, uyarı var',
        !!g0 && !!g0.chip && g0.secs.indexOf('Aralığın içi') > g0.secs.indexOf('Kapsayanlar ve kurallar') && g0.secs.indexOf('Kapsayanlar ve kurallar') > 0 && /Sahip bilgisi IPv6 için henüz yok\./.test(g0.note) && !/yalnız blokta/.test(g0.note) && g0.acts.length === 0 && g0.warn,
        JSON.stringify(g0 && { secs: g0.secs, chip: g0.chip, note: g0.note, acts: g0.acts, warn: g0.warn }));
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.fill('#ag-lk-ip', '2001:db8::5/128'); await page.press('#ag-lk-ip', 'Enter');
      const a128 = await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.hasAttribute('data-v6r') && !d.querySelector('.ag-skel') && (d.querySelector('h3') || {}).textContent === '2001:db8::5'; }, null, { timeout: 30000 }).then(() => true).catch(() => false);
      check('IPv6 aralık kartı: /128 adres kartını açar (IPv4\'te /32 gibi); /32 IPv6 aralığı tek adres sanılmaz', a128);
      const g32 = await r6('2001:db8::/32');
      check('IPv6 aralık kartı: /32 IPv6 aralığı aralık kartıdır', !!g32 && g32.h === '2001:db8::/32', JSON.stringify(g32 && { h: g32.h }));
      // motorun cevap biçimi (durum tablosu v6rg kökü, do_lookup6r): own / cov / in satırları durum çıktısının satır biçimiyle
      const nw = Math.floor(Date.now() / 1000), R48 = '2001:db8:e::/48', acts6 = []; let hr6 = 'iki';
      const RW = (t, a, o) => Object.assign({ t, a, m: 'all', end: 0, src: '', cm: '', k: 'ext', ts: 0 }, o || {});
      const RB = { ok: true, fam: 6, self: false, deny: '', temp: '', wl: '', wfull: 0, lig: '', csf6: 1, own: [], cov: [], in: [], in_n: 0 };
      const R6 = () => ({
        [R48]: Object.assign({}, RB, { ip: R48, bits: 48, deny: R48 + ' # csf_autogroup: elle /48 aralık banı (root) - Sun Dec 20 18:13:10 2026',
          st: { e: 'ban', k: [{ t: 'cidr', a: R48, m: 'all', end: 0 }, { t: 'cidr', a: '2001:db8::/32', m: 'all', end: 0 }].concat(hr6 === 'iki' ? [{ t: 'temp', a: R48, m: 'all', end: nw + 3000 }] : []) },
          own: [RW('cidr', R48, { cm: 'csf_autogroup: elle /48 aralık banı (root) - Sun Dec 20 18:13:10 2026', k: 'manual' })].concat(hr6 === 'iki' ? [RW('temp', R48, { end: nw + 3000, cm: 'gecici ayni', ts: nw - 60 })] : []),
          cov: [RW('cidr', '2001:db8::/32', { cm: 'genis' })],
          in: [RW('ip', '2001:db8:e:5::1', { cm: 'tekil icerde' }), RW('cidr', '2001:db8:e:7::/64', { cm: 'elle buyuk harf' }), RW('port', '2001:db8:e:8::/64', { m: 'ports', tcp: '22', cm: 'port icerde' }),
            RW('temp', '2001:db8:e:9::5', { end: nw + 3000, cm: 'gecici icerde' }), RW('tallow', '2001:db8:e:a::1', { end: nw + 3000, src: 'csf.tempallow', cm: 'izin icerde' }), RW('lign', '2001:db8:e:c::1', { src: 'csf.ignore', cm: 'yok say' })],
          in_n: 6 }),
        '2001:db8:f::/64': Object.assign({}, RB, { ip: '2001:db8:f::/64', bits: 64, st: { e: 'none', k: [] } }),
        '2001:db8:f::/60': Object.assign({}, RB, { ip: '2001:db8:f::/60', bits: 60, st: { e: 'none', k: [] } }),
        '2001:db8:ff::/48': Object.assign({}, RB, { ip: '2001:db8:ff::/48', bits: 48, self: true, st: { e: 'none', k: [], self: 1 } }),
        '2001:db8:20::/48': Object.assign({}, RB, { ip: '2001:db8:20::/48', bits: 48, st: { e: 'none', k: [] },
          in: Array.from({ length: 15 }, (_, i) => RW('ip', '2001:db8:20::' + (i + 1).toString(16))), in_n: 205 })
      });
      const rr6 = async (route) => { const pd = decodeURIComponent((route.request().postData() || '').replace(/\+/g, ' '));
        const ip = (/(?:^|&)(?:ip|target)=([^&]+)/.exec(pd) || [])[1] || '', L = R6();
        if (/^a=action/.test(pd) && L[ip]) { acts6.push(pd); if (/name=unban/.test(pd) && /layer=temp/.test(pd)) hr6 = 'tek'; return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, code: 0, message: ip + ' tamam' }) }); }
        if (/^a=lookup/.test(pd) && L[ip]) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(L[ip]) });
        return route.fallback(); };
      await page.route('**/api.php', rr6);
      const g1 = await r6(R48);
      check('IPv6 aralık kartı · kendi kalıcı + geçici banı ve kapsayan /32: çip banlı, kendi satırları rozetleriyle, eylemler Banı kaldır (kalıcı) + Süreyi değiştir + Banı kaldır (geçici)',
        !!g1 && g1.chipSt === 'perm' && /Kendi banı|KENDİ BANI/.test(g1.txt) && /elle \/48 aralık banı/.test(g1.txt) && JSON.stringify(g1.acts) === JSON.stringify(['unban6:perm', 'chttl', 'unban6:temp']),
        JSON.stringify(g1 && { chip: g1.chip, st: g1.chipSt, acts: g1.acts, txt: g1.txt.slice(0, 300) }));
      check('IPv6 aralık kartı · kapsayanlar tablosu (başlıklı, adres bağlantı, durum rozeti, not) ve içindekiler tablosu (6 satır; tekil, dar aralık, port, geçici, geçici izin, lfd yoksayması)',
        !!g1 && g1.nt === 2 && g1.t0 && JSON.stringify(g1.t0.th) === JSON.stringify(['Aralık', 'Şu an', 'Not']) && g1.t0.rows.length === 1 && g1.t0.rows[0].a === '2001:db8::/32' && g1.t0.rows[0].link && g1.t0.rows[0].st === 'perm' && g1.t0.rows[0].n === 'genis' &&
        g1.t1 && JSON.stringify(g1.t1.th) === JSON.stringify(['Adres', 'Şu an', 'Not']) && g1.t1.rows.length === 6 && g1.t1.rows.every(r => r.link) && g1.t1.rows[2].st === 'part' && /SSH/.test(g1.t1.rows[2].s) && /kaldı/.test(g1.t1.rows[3].s) && g1.t1.rows[4].st === 'allow' && /Yoksayma/.test(g1.t1.rows[5].s),
        JSON.stringify(g1 && { t0: g1.t0, t1: g1.t1 }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-aralik-karti', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      // eylemden sonra kart yeni durumla yeniden açılır (IPv4 aralık kartı gibi drAct / drRefresh)
      n6.length = 0; page.on('request', n6s);
      await page.evaluate(() => { const b = document.querySelector('.ag-drawer[data-v6r] .ag-dr-acts [data-act="unban6"][data-layer="temp"]'); if (b) b.click(); });
      await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
      await tik(page, '.ag-modal [data-m="ok"]');
      const yen = await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-v6r]'); return d && !d.querySelector('.ag-skel') && !d.querySelector('.ag-dr-acts [data-layer="temp"]') && !!d.querySelector('.ag-dr-acts [data-layer="perm"]'); }, null, { timeout: 30000 }).then(() => true).catch(() => false);
      page.off('request', n6s);
      check('IPv6 aralık kartı · eylemden sonra kart açık kalır ve yeni durumla yeniden çizilir (geçici katman kalktı, kalıcı duruyor); motora unban + katman temp gider',
        yen && acts6.length === 1 && /name=unban(&|$)/.test(acts6[0]) && /layer=temp/.test(acts6[0]) && acts6[0].indexOf('target=' + R48) >= 0 && n6.filter(x => x.indexOf('ip=' + R48) >= 0).length >= 1, JSON.stringify({ yen, acts6, n6 }));
      // içindeki adres tıklanınca kendi kartı (IPv6 adres kartı)
      await page.evaluate(() => { const l = document.querySelector('.ag-drawer[data-v6r] table.ag-v6r-t tbody .ag-cidr[data-ip="2001:db8:e:5::1"]'); if (l) l.click(); });
      const ack = await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.hasAttribute('data-v6r') && /2001:db8:e:5::1/.test((d.querySelector('h3') || {}).textContent || ''); }, null, { timeout: 30000 }).then(() => true).catch(() => false);
      check('IPv6 aralık kartı · içindeki adres tıklanınca IPv6 adres kartı açılır', ack);
      // adres kartının birim satırındaki aralık tıklanınca aralık kartı (2001:db8:e:5::/64 → sorgu gerçek motora gider)
      await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel'); }, null, { timeout: 30000 }).catch(() => {});
      await page.evaluate(() => { const l = document.querySelector('.ag-drawer[data-fam="6"] .ag-lv-t .ag-cidr[data-ip$="/48"]'); if (l) l.click(); });
      const bck = await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-v6r]'); return d && (d.querySelector('h3') || {}).textContent === '2001:db8:e::/48'; }, null, { timeout: 30000 }).then(() => true).catch(() => false);
      check('IPv6 adres kartı · birim satırının aralığı tıklanınca aralık kartı açılır', bck);
      const gu = await r6('2001:db8:f::/64'), gn = await r6('2001:db8:f::/60'), gs = await r6('2001:db8:ff::/48'), gm = await r6('2001:db8:20::/48');
      check('IPv6 aralık kartı · banlı olmayan birim (/64) Banla sunar; birim olmayan genişlik (/60) ve sunucunun adresini içeren aralık sunmaz (sebebi yazılı)',
        !!gu && JSON.stringify(gu.acts) === JSON.stringify(['ban6']) && !!gn && gn.acts.length === 0 && !!gs && gs.acts.length === 0 && /Sunucunun IPv6 adreslerinden biri bu aralıkta/.test(gs.txt) && /içinde kayıt yok/.test(gu.txt),
        JSON.stringify({ gu: gu && gu.acts, gn: gn && gn.acts, gs: gs && { acts: gs.acts, txt: gs.txt.slice(0, 300) } }));
      check('IPv6 aralık kartı · içindekiler sınırı: ilk 12 satır görünür, "Tümünü göster", motorun sınırı aşılınca toplam yazılı',
        !!gm && gm.t0 && gm.t0.rows.length === 15 && gm.t0.rows.filter(r => !r.hid).length === 12 && gm.more && /İlk 15 kayıt gösteriliyor, toplam 205/.test(gm.txt), JSON.stringify(gm && { n: gm.t0 && gm.t0.rows.length, more: gm.more }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-aralik-karti-uzun', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.fill('#ag-lk-ip', '');
      await page.unroute('**/api.php', rr6);
    }
    // IPv6 EYLEMLERİ (V6a, 1.19.7): kartta banla / banı kaldır / izin ver / izni kaldır. Motorun eylemleri gerçek CSF'te gerçek trafikle
    // sınandı (asn\v6-gercek.sh) ve durum tablosunun v6ac kökünde; burada kartın düğmeleri, pencereleri ve motora giden istek. Cevaplar
    // motorun gerçek cevap biçimiyle (v6ac kökü); eylem isteği yakalanır (testin CSF'inde IPv6 kapalı)
    {
      const A6 = '2001:db8:d::1', acts6 = []; let hal = 'yok';
      const LV0 = { '2001:db8:d::/64': { e: 'none', k: [] }, '2001:db8:d::/56': { e: 'none', k: [] }, '2001:db8:d::/48': { e: 'none', k: [] } };
      const f6 = () => {
        const o = Object.assign({}, V6B, { ip: A6, deny: '', temp: '', wl: '', lig: '', wfull: 0, st: { e: 'none', k: [] }, lvs: LV0 });
        if (hal === 'perm') { o.deny = A6 + ' # csf_autogroup: elle tekil ban (root) - do not delete - Tue Dec 22 12:53:06 2026'; o.st = { e: 'ban', k: [{ t: 'ip', a: A6, m: 'all', end: 0 }] }; }
        if (hal === 'temp') { o.temp = A6 + ' · 1 sa kaldı · csf_autogroup: elle geçici tekil ban (root)'; o.st = { e: 'ban', k: [{ t: 'temp', a: A6, m: 'all', end: son }] }; }
        if (hal === 'alw') { o.wl = 'csf.allow: ' + A6 + ' (csf_autogroup: elle izin (root) - ofis)'; o.wfull = 1; o.st = { e: 'alw', k: [], al: { ff: 1, src: 'csf.allow: ' + A6 } }; o.alw = { k: 'perm', line: A6 + ' # csf_autogroup: elle izin (root) - ofis' }; }
        if (hal === 'talw') { o.wl = 'csf.tempallow: ' + A6; o.wfull = 1; o.st = { e: 'alw', k: [], al: { ff: 1, src: 'csf.tempallow: ' + A6 } }; o.alw = { k: 'temp', left: 3000 }; }
        if (hal === 'kapali') o.csf6 = 0;
        return o;
      };
      const a6r = async (route) => { const pd = decodeURIComponent((route.request().postData() || '').replace(/\+/g, ' '));
        if (/^a=action/.test(pd) && pd.indexOf('target=' + A6) >= 0) { acts6.push(pd);
          if (/name=ban1/.test(pd)) hal = /ttl=3600/.test(pd) ? 'temp' : 'perm'; else if (/name=unban(&|$)/.test(pd)) hal = 'yok'; else if (/name=allow1/.test(pd)) hal = 'alw'; else if (/name=unallow1/.test(pd)) hal = 'yok';
          return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, code: 0, message: A6 + ' tamam' }) }); }
        if (/^a=lookup/.test(pd) && pd.indexOf('ip=' + A6) >= 0) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(f6()) });
        return route.fallback(); };
      await page.route('**/api.php', a6r);
      const btn6 = () => page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        return { ban: d.querySelectorAll('[data-dr="ban1"]').length, unban: d.querySelectorAll('[data-dr="unban1"]').length, alw: d.querySelectorAll('[data-dr="allow1"]').length,
          unalw: d.querySelectorAll('[data-dr="unallow1"]').length, ttl: d.querySelectorAll('[data-dr="chttl_a"]').length, ch: Array.from(d.querySelectorAll('.ag-dr-acts [data-act="chttl"]')).map(b => b.getAttribute('data-c') + ':' + b.textContent.trim()).join('|'),
          note: ((d.querySelector('.ag-v6-note') || {}).textContent || '') }; });
      const bekle6 = (sel) => page.waitForFunction((s) => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel') && d.querySelector(s); }, sel, { timeout: 30000 }).then(() => true).catch(() => false);
      const sakin6 = () => page.waitForFunction(() => !document.querySelector('.ag-modal') && !document.querySelector('.ag-wrap.ag-stale'), null, { timeout: 60000 }).catch(() => {});
      await v6ac(A6);
      const b0 = await btn6();
      check('IPv6 eylem · banlı olmayan adres: IP\'yi banla ve İzin ver düğmeleri var, kaldırma düğmesi yok; not eylemi anar',
        !!b0 && b0.ban === 1 && b0.alw === 1 && b0.unban === 0 && b0.unalw === 0 && /ban ve izin, bloğa \(\/64\), siteye \(\/56\) ve ağa \(\/48\) ban konabilir/.test(b0.note), JSON.stringify(b0));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-eylem', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.click('.ag-drawer[data-fam="6"] [data-dr="ban1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
      const m6 = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null;
        return { ttl: Array.from(m.querySelectorAll('[data-ttl]')).map(b => b.getAttribute('data-ttl')).join(), mode: m.querySelectorAll('[data-mode]').length, svc: m.querySelectorAll('[data-svc]').length, on: (m.querySelector('[data-ttl].on') || { getAttribute() { return ''; } }).getAttribute('data-ttl'), txt: m.innerText }; });
      check('IPv6 eylem · ban penceresi: süre seçimi var (kalıcı ön seçili), servis / kip seçimi yok, sözü bunu söyler',
        !!m6 && m6.ttl === '0,3600,21600,86400,604800' && m6.mode === 0 && m6.svc === 0 && m6.on === '0' && /servis seçilemez/.test(m6.txt), JSON.stringify(m6));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ban-penceresi', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.click('.ag-modal [data-ttl="3600"]'); await page.click('.ag-modal [data-m="ok"]');
      const r1 = await bekle6('[data-dr="unban1"]'); const b1 = await btn6();
      check('IPv6 eylem · geçici ban: motora ban1 + adres + süre gider (kip yok); kart yeniden açılır, Banı kaldır düğmesiyle',
        r1 && acts6.length === 1 && /name=ban1/.test(acts6[0]) && /ttl=3600/.test(acts6[0]) && !/mode=/.test(acts6[0]) && acts6[0].indexOf('confirm=' + A6) >= 0 && !!b1 && b1.unban === 1 && b1.ban === 0, JSON.stringify({ r1, acts6, b1 }));
      await sakin6();
      // SÜREYİ DEĞİŞTİR (V6b-3, 1.19.10): kendi geçici banında IPv4 kartının öğesi (MI.chttl) ve penceresi (ttlChange: süre seçimi, 0 yok);
      // motora chttl + adres + yeni süre gider (katman yok). IPv4 kartı gibi kart kapanır, eylem çalışır; kart sonra yeniden açılır
      check('IPv6 eylem · geçici banlı adres: kartta Süreyi değiştir (adresin kendisi), Banı kaldır\'ın yanında', !!b1 && b1.ch === A6 + ':Süreyi değiştir', JSON.stringify(b1));
      await page.evaluate(() => { const b = document.querySelector('.ag-drawer[data-fam="6"] .ag-dr-acts [data-act="chttl"]'); if (b) b.click(); });
      await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
      const mt6 = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? { txt: m.innerText, ttl: Array.from(m.querySelectorAll('[data-ttl]')).map(b => b.getAttribute('data-ttl')).join() } : null; });
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-sure-penceresi', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      if (mt6) { await page.click('.ag-modal [data-ttl="86400"]'); await page.click('.ag-modal [data-m="ok"]'); }
      await page.waitForFunction(() => !document.querySelector('.ag-modal'), null, { timeout: 15000 }).catch(() => {});
      for (let i = 0; i < 50 && acts6.length < 2; i++) await page.waitForTimeout(200);   // eylem isteği (doAction) pencere kapandıktan sonra gider
      const ac6 = acts6.slice(1);
      check('IPv6 eylem · Süreyi değiştir: pencere başlığı adresle, geçici banın sözü, süre seçimi (kalıcı yok); motora chttl + adres + yeni süre gider, katman yok',
        !!mt6 && /Süreyi değiştir · 2001:db8:d::1/.test(mt6.txt) && /Geçici ban yeni süreyle/.test(mt6.txt) && mt6.ttl === '3600,21600,86400,604800' &&
        ac6.length === 1 && /name=chttl/.test(ac6[0]) && ac6[0].indexOf('target=' + A6) >= 0 && /ttl=86400/.test(ac6[0]) && !/layer=/.test(ac6[0]), JSON.stringify({ mt6: mt6 && { ttl: mt6.ttl, txt: mt6.txt.slice(0, 200) }, ac6 }));
      acts6.splice(1); await sakin6(); await v6ac(A6);
      await page.click('.ag-drawer[data-fam="6"] [data-dr="unban1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
      const mu = await page.evaluate(() => (document.querySelector('.ag-modal') || {}).innerText || '');
      await page.click('.ag-modal [data-m="ok"]');
      const r2 = await bekle6('[data-dr="ban1"]');
      check('IPv6 eylem · banı kaldır: pencere geçici banı söyler, motora unban + katman (temp) gider; kart yeniden banla düğmesiyle',
        r2 && /geçici banı/.test(mu) && acts6.length === 2 && /name=unban&/.test(acts6[1] + '&') && /layer=temp/.test(acts6[1]), JSON.stringify({ r2, mu: mu.slice(0, 160), a: acts6[1] }));
      await sakin6();
      await page.click('.ag-drawer[data-fam="6"] [data-dr="allow1"]'); await page.waitForSelector('.ag-modal #ag-al-note', { timeout: 8000 }).catch(() => {});
      await page.fill('.ag-modal #ag-al-note', 'ofis'); await page.click('.ag-modal [data-m="ok"]');
      const r3 = await bekle6('[data-dr="unallow1"]'); const b3 = await btn6();
      check('IPv6 eylem · izin ver: motora allow1 + not gider; kart izinli, İzni kaldır düğmesiyle, ban düğmesi yok',
        r3 && acts6.length === 3 && /name=allow1/.test(acts6[2]) && /note=ofis/.test(acts6[2]) && !!b3 && b3.unalw === 1 && b3.ban === 0 && b3.alw === 0, JSON.stringify({ r3, a: acts6[2], b3 }));
      await sakin6();
      await page.click('.ag-drawer[data-fam="6"] [data-dr="unallow1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
      await page.click('.ag-modal [data-m="ok"]');
      const r4 = await bekle6('[data-dr="allow1"]');
      check('IPv6 eylem · izni kaldır: motora unallow1 gider; kart yeniden İzin ver düğmesiyle', r4 && acts6.length === 4 && /name=unallow1/.test(acts6[3]), JSON.stringify({ r4, a: acts6[3] }));
      await sakin6();
      // 1.19.10 (V6b-3): geçici izinde IPv4 kartının "Süreyi değiştir" düğmesi ve penceresi; motora chttl + layer=allow gider, kart açık kalır
      hal = 'talw'; await v6ac(A6); const b5 = await btn6();
      check('IPv6 eylem · geçici izin: İzni kaldır ve Süreyi değiştir var', !!b5 && b5.unalw === 1 && b5.ttl === 1, JSON.stringify(b5));
      await page.click('.ag-drawer[data-fam="6"] [data-dr="chttl_a"]').catch(() => {}); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
      const ma6 = await page.evaluate(() => (document.querySelector('.ag-modal') || {}).innerText || '');
      if (ma6) await page.click('.ag-modal [data-m="ok"]');
      for (let i = 0; i < 50 && acts6.length < 5; i++) await page.waitForTimeout(200);
      const ra6 = await bekle6('[data-dr="chttl_a"]');
      check('IPv6 eylem · geçici iznin süresi: pencere geçici iznin sözüyle, motora chttl + adres + layer=allow gider; kart açık kalır (yeniden çizilir)',
        /Geçici izin yeni süreyle/.test(ma6) && acts6.length === 5 && /name=chttl/.test(acts6[4]) && /layer=allow/.test(acts6[4]) && acts6[4].indexOf('target=' + A6) >= 0 && /ttl=3600/.test(acts6[4]) && ra6,
        JSON.stringify({ ma6: ma6.slice(0, 160), a: acts6[4], ra6 }));
      await sakin6();
      hal = 'kapali'; await v6ac(A6); const b6 = await btn6();
      check('IPv6 eylem · CSF\'te IPv6 kapalı: hiçbir eylem düğmesi yok', !!b6 && b6.ban + b6.unban + b6.alw + b6.unalw === 0, JSON.stringify(b6));
      await page.unroute('**/api.php', a6r);
    }
    // IPv6 BİRİM EYLEMLERİ (V6b-2, 1.19.9): kartın Blok /64, Site /56, Ağ /48 satırlarında banla / kalıcıya al / banı kaldır. Motorun
    // eylemleri gerçek CSF'te gerçek trafikle sınandı (asn\v6-gercek-onek.sh) ve durum tablosunun v6pf kökünde; burada düğmeler (MI
    // öğeleri), pencereler ve motora giden istek (banpfx / unban + hedef aralık). Eylem isteği yakalanır (testin CSF'inde IPv6 kapalı)
    {
      const A7 = '2001:db8:e::1', U64 = '2001:db8:e::/64', U56 = '2001:db8:e::/56', U48 = '2001:db8:e::/48', acts7 = []; let h7 = 'yok', w7 = false;
      const N0 = () => ({ e: 'none', k: [] });
      const f7 = () => {
        const L = { [U64]: N0(), [U56]: N0(), [U48]: N0() }, o = Object.assign({}, V6B, { ip: A7, deny: '', temp: '', wl: '', lig: '', wfull: 0, st: { e: 'none', k: [] }, lvs: L });
        const K = (t, a) => ({ t: t, a: a, m: 'all', end: t === 'temp' ? son : 0 });
        if (h7 === 'temp64') { L[U64] = { e: 'ban', k: [K('temp', U64)] }; o.st = { e: 'ban', k: [K('temp', U64)] }; o.temp = U64 + ' · 1 sa kaldı · csf_autogroup: elle geçici /64 ban (root)'; }
        if (h7 === 'perm64') { L[U64] = { e: 'ban', k: [K('cidr', U64)] }; o.st = { e: 'ban', k: [K('cidr', U64)] }; o.deny = U64 + ' # csf_autogroup: elle /64 ban (root) - do not delete - Wed Dec 23 04:00:00 2026'; }
        if (h7 === 'perm48') { const k = K('cidr', U48); L[U64] = { e: 'ban', k: [k] }; L[U56] = { e: 'ban', k: [k] }; L[U48] = { e: 'ban', k: [k] }; o.st = { e: 'ban', k: [k] }; o.deny = U48 + ' # csf_autogroup: elle /48 ban (root) - do not delete - Wed Dec 23 04:00:00 2026'; }
        if (h7 === 'self') L[U48] = { e: 'none', k: [], self: 1 };
        if (h7 === 'kapali') o.csf6 = 0;
        return o;
      };
      const a7r = async (route) => { const pd = decodeURIComponent((route.request().postData() || '').replace(/\+/g, ' '));
        if (/^a=action/.test(pd) && /target=2001:db8:e::\//.test(pd)) { acts7.push(pd);
          // izinli adres içeren /56: motor onay ister (kod 4); onaylı (force=1) istek banlar
          if (/name=banpfx/.test(pd) && pd.indexOf('target=' + U56) >= 0 && !/force=1/.test(pd)) return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: false, code: 4, message: U56 + ' izin listesiyle çakışıyor (csf.allow: 2001:db8:e::9). Yine de banlamak için ayrıca onay gerekiyor' }) });
          if (/name=banpfx/.test(pd)) h7 = /force=1/.test(pd) ? 'perm48' : /replace=1/.test(pd) ? 'perm64' : /ttl=3600/.test(pd) ? 'temp64' : 'perm64';
          else if (/name=unban(&|$)/.test(pd)) h7 = 'yok';
          return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, code: 0, message: 'tamam' }) }); }
        if (/^a=lookup/.test(pd) && pd.indexOf('ip=' + A7) >= 0) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(f7()) });
        return route.fallback(); };
      await page.route('**/api.php', a7r);
      const ub7 = () => page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        return Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).map(tr => ({ l: tr.cells[0].textContent.trim(), self: tr.hasAttribute('data-self'), x: (tr.querySelector('.ag-lv-x') || {}).textContent || '',
          b: Array.from(tr.querySelectorAll('.ag-lv-act [data-act]')).filter(b => !/^(un)?ignore$/.test(b.getAttribute('data-act') || '')).map(b => b.getAttribute('data-act') + ':' + (b.getAttribute('data-layer') || '') + ':' + b.textContent.trim() + ':' + b.getAttribute('data-c')).join('|') })); });
      const bekle7 = (fn) => page.waitForFunction(fn, null, { timeout: 30000 }).then(() => true).catch(() => false);
      const tik7 = async (row, act) => { await page.evaluate((x) => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); const tr = d && d.querySelectorAll('.ag-lv-t tbody tr')[x[0]]; const b = tr && tr.querySelector('.ag-lv-act [data-act="' + x[1] + '"]'); if (b) b.click(); }, [row, act]);
        await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
        return page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? { txt: m.innerText, ttl: Array.from(m.querySelectorAll('[data-ttl]')).map(b => b.getAttribute('data-ttl')).join(), mode: m.querySelectorAll('[data-mode]').length, svc: m.querySelectorAll('[data-svc]').length, typed: !!m.querySelector('#ag-typed') } : null; }); };
      const sakin7 = () => page.waitForFunction(() => !document.querySelector('.ag-modal') && !document.querySelector('.ag-wrap.ag-stale'), null, { timeout: 60000 }).catch(() => {});
      await v6ac(A7);
      const u0 = await ub7();
      check('IPv6 birim · banlı olmayan birimler: her satırda kendi ban düğmesi (Bloğu banla /64, Siteyi banla /56, Ağı banla /48), hedef birimin kendisi',
        !!u0 && u0.length === 3 && u0[0].b === 'ban6::Bloğu banla (/64):' + U64 && u0[1].b === 'ban6::Siteyi banla (/56):' + U56 && u0[2].b === 'ban6::Ağı banla (/48):' + U48, JSON.stringify(u0));
      w7 = (await page.evaluate(() => (window.agKardes ? window.agKardes(document.querySelector('.ag-drawer[data-fam="6"]')) : ['yok']))).length === 0;
      check('IPv6 birim · kardeş satır kuralı (banlı değilse düğme) kartta ihlalsiz', w7);
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-birim-kart', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      const mb = await tik7(0, 'ban6');
      check('IPv6 birim · ban penceresi: başlık aralıkla, süre seçimi (kalıcı ön seçili), servis / kip yok; söz bağlantıları da kestiğini ve izinlilerin geçtiğini söyler',
        !!mb && /2001:db8:e::\/64 banlansın mı/.test(mb.txt) && mb.ttl === '0,3600,21600,86400,604800' && mb.mode === 0 && mb.svc === 0 && /servis seçilemez/.test(mb.txt) && /bağlantıları da keser/.test(mb.txt) && /izinli adresler geçmeye devam eder/.test(mb.txt), JSON.stringify(mb));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-birim-penceresi', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.click('.ag-modal [data-ttl="3600"]'); await page.click('.ag-modal [data-m="ok"]');
      const r71 = await bekle7(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel') && d.querySelector('.ag-lv-act [data-act="promote6"]'); });
      const u1 = await ub7();
      // 1.19.10 (V6b-3): geçici banında Süreyi değiştir de (MI.chttl, hedef birim)
      check('IPv6 birim · geçici ban: motora banpfx + birim + süre gider (kip yok); kart yeniden açılır, Blok satırında Kalıcıya al + Süreyi değiştir + Banı kaldır (geçici), öbür birimlerde ban',
        r71 && acts7.length === 1 && /name=banpfx/.test(acts7[0]) && acts7[0].indexOf('target=' + U64) >= 0 && acts7[0].indexOf('confirm=' + U64) >= 0 && /ttl=3600/.test(acts7[0]) && !/mode=/.test(acts7[0]) &&
        !!u1 && u1[0].b === 'promote6::Kalıcıya al:' + U64 + '|chttl::Süreyi değiştir:' + U64 + '|unban6:temp:Banı kaldır:' + U64 && /^ban6:/.test(u1[1].b) && /^ban6:/.test(u1[2].b), JSON.stringify({ r71, acts7, u1 }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-birim-gecici', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await sakin7();
      const mp = await tik7(0, 'promote6'); await page.click('.ag-modal [data-m="ok"]');
      const r72 = await bekle7(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel') && !d.querySelector('.ag-lv-act [data-act="promote6"]') && d.querySelector('.ag-lv-act [data-act="unban6"]'); });
      const u2 = await ub7();
      check('IPv6 birim · Kalıcıya al: pencere aralığı söyler (do not delete), motora banpfx + replace gider (süre yok); kartta yalnız Banı kaldır (kalıcı)',
        r72 && !!mp && /Aralık csf\.deny/.test(mp.txt) && /do not delete/.test(mp.txt) && acts7.length === 2 && /name=banpfx/.test(acts7[1]) && /replace=1/.test(acts7[1]) && !/ttl=[1-9]/.test(acts7[1]) && !!u2 && u2[0].b === 'unban6:perm:Banı kaldır:' + U64, JSON.stringify({ r72, mp: mp && mp.txt.slice(0, 200), a: acts7[1], u2 }));
      await sakin7();
      const mu7 = await tik7(0, 'unban6'); await page.click('.ag-modal [data-m="ok"]');
      const r73 = await bekle7(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel') && !d.querySelector('.ag-lv-act [data-act="unban6"]'); });
      check('IPv6 birim · Banı kaldır: pencere aralığın kalıcı banını söyler, motora unban + aralık + katman perm gider; kart yeniden banla düğmeleriyle',
        r73 && !!mu7 && /Bu aralığın kalıcı banı kaldırılır/.test(mu7.txt) && acts7.length === 3 && /name=unban(&|$)/.test(acts7[2]) && /layer=perm/.test(acts7[2]) && acts7[2].indexOf('target=' + U64) >= 0, JSON.stringify({ r73, mu: mu7 && mu7.txt.slice(0, 160), a: acts7[2] }));
      await sakin7();
      await tik7(1, 'ban6'); await page.click('.ag-modal [data-m="ok"]');
      const fz = await page.waitForSelector('.ag-modal #ag-typed', { timeout: 15000 }).then(() => true).catch(() => false);
      const fzt = await page.evaluate(() => (document.querySelector('.ag-modal') || {}).innerText || '');
      if (fz) { await page.fill('.ag-modal #ag-typed', U56); await page.click('.ag-modal [data-m="ok"]'); }
      const r74 = await bekle7(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel') && !d.querySelector('.ag-lv-act [data-act="ban6"]'); });
      const u4 = await ub7();
      check('IPv6 birim · izinli adres içeren aralık: motor onay ister (kod 4) → onay penceresi izin kaynağıyla, aralık yazdırılır; onaylı istek force ile gider',
        fz && /csf\.allow: 2001:db8:e::9/.test(fzt) && acts7.length === 5 && /name=banpfx/.test(acts7[3]) && !/force=1/.test(acts7[3]) && /force=1/.test(acts7[4]) && acts7[4].indexOf('target=' + U56) >= 0 && r74, JSON.stringify({ fz, fzt: fzt.slice(0, 200), a: acts7.slice(3), r74 }));
      check('IPv6 birim · kapsayan kalıcı /48: Blok ve Site satırlarında düğme yok, Ağ satırında kendi banının Banı kaldır\'ı',
        !!u4 && u4[0].b === '' && u4[1].b === '' && u4[2].b === 'unban6:perm:Banı kaldır:' + U48, JSON.stringify(u4));
      await sakin7();
      h7 = 'self'; await v6ac(A7); const u5 = await ub7();
      check('IPv6 birim · sunucunun adresi birimde: o satırda düğme yok, sebebi yazılı; öbür birimlerde ban var',
        !!u5 && u5[2].b === '' && u5[2].self && /sunucunun IPv6 adresi bu aralıkta/i.test(u5[2].x) && /^ban6:/.test(u5[0].b) && /^ban6:/.test(u5[1].b), JSON.stringify(u5));
      h7 = 'kapali'; await v6ac(A7); const u6 = await ub7();
      check('IPv6 birim · CSF\'te IPv6 kapalı: birim satırlarında düğme yok', !!u6 && u6.every(r => r.b === ''), JSON.stringify(u6));
      await page.unroute('**/api.php', a7r);
    }
    const kx = await v6ac('2001:db8:::1');
    check('IPv6 kartı · geçersiz adres: motorun hata sözü kartta', !!kx && /IPv6/.test(kx.alert) && kx.rows.length === 0, JSON.stringify(kx && { alert: kx.alert }));
    await page.evaluate(() => { const x = document.querySelector('.ag-drawer [data-dr="x"]'); if (x) x.click(); });
    await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
    await page.fill('#ag-lk-ip', '');
    // IPv6 SATIRLARI ANA LİSTELERDE (V6b-1, 1.19.8): durum çıktısının "v6" satırları Aktif banlar ve Elle izinler listelerinde, IPv4 ile
    // aynı ölçütle (tek adres yalnız eklentinin kendi banıysa, aralıkların hepsi; izinde eklentinin kendi izni). Ayrı "IPv6 kayıtları"
    // kartı yok. Sayı (başlık, Aktif ban kutusu) satırlarla aynı; menü öğeleri IPv6 kartının pencerelerine gider; tek adres kartı açar
    await page.evaluate(() => { localStorage.setItem('ag-pg', JSON.stringify({ g: 50, alw: 50 })); });
    await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    // sayfa boyu 50: testin listesi tek sayfada (sayı = satır denetimi bütün satırları görür; sayfa dolarsa denetim bunu söyler)
    const v6l = async () => {
      await page.waitForTimeout(300);
      return page.evaluate(() => {
        const rd = (sec) => { const c = document.querySelector(sec); if (!c) return null; const rows = {}, ord = [];
          c.querySelectorAll('.ag-item[data-row]').forEach(it => { const a = it.getAttribute('data-row'); ord.push(a);
            const st = it.querySelector('.ag-td-state, .ag-td-until'), p = st && st.querySelector('[data-st]'), nc = it.querySelector('.ag-num-c'), wh = it.querySelector('.ag-when'), ow = it.querySelector('.ag-td-own'), ns = it.querySelector('.ag-own-s');
            rows[a] = { fam: it.getAttribute('data-fam') || '', link: !!it.querySelector('.ag-td-main .ag-cidr[data-ip]'), st: st ? st.textContent.replace(/\s+/g, ' ').trim() : '', c: p ? p.getAttribute('data-st') : '',
              pill: ((it.querySelector('.ag-td-state .ag-pill-t') || {}).textContent || '').trim(), rule: ((it.querySelector('.ag-td-state .ag-rule-t') || {}).textContent || '').trim(), lock: !!it.querySelector('.ag-td-state [data-st] svg'),
              tip: p ? (p.getAttribute('title') || '') : '',
              n: nc ? nc.textContent.trim() : null, when: wh ? wh.textContent.trim() : null, own: ow ? ow.textContent.trim() : null, note: ns ? ns.textContent.trim() : '', menu: !!it.querySelector('[data-act="menu"]') }; });
          return { n: (c.querySelector('.ag-count') || {}).textContent || '', rows, ord }; };
        const kp = document.querySelector('.ag-kpi-go[data-sec="groups"]');
        const cp = document.querySelectorAll('.ag-v6-cap');
        return { g: rd('#ag-sec-groups'), a: rd('#ag-sec-allows'), kpi: kp ? kp.textContent.trim() : '', eski: !!document.querySelector('#ag-v6-card'),
          cap: cp.length ? { n: cp.length, txt: cp[0].textContent.trim(), sec: !!cp[0].closest('#ag-sec-groups') } : null }; });
    };
    const six = (L) => Object.keys((L || {}).rows || {}).filter(a => /:/.test(a)).sort();
    const tot = (s) => +String(s || '').split('/').pop().replace(/\D/g, '');
    const vl = await v6l(), G6 = six(vl.g), A6l = six(vl.a), GR = (a) => ((vl.g || {}).rows || {})[a] || {}, AR = (a) => ((vl.a || {}).rows || {})[a] || {};
    check('IPv6 satırları · Aktif banlar: eklentinin tek adres banları (kalıcı, geçici) ve bütün aralık banları var; lfd\'nin ve eklenti dışı tekiller, tek adresin gelişmiş satırı, izinler yok; ayrı kart yok',
      JSON.stringify(G6) === JSON.stringify(['2001:db8:5::/64', '2001:db8:6::8', '2001:db8:7::/64', '2001:db8::1', '2001:db8:c::/64']) && !vl.eski, JSON.stringify({ G6, eski: vl.eski }));
    check('IPv6 satırları · Elle izinler: eklentinin izni (csf.allow düz satırı, geçici izin) var; eklenti dışı izin, tek portluk izin, csf.ignore yok',
      JSON.stringify(A6l) === JSON.stringify(['2001:db8:9::1', '2001:db8:f::1']), JSON.stringify(A6l));
    check('IPv6 satırları · sayı satırla aynı: başlıktaki toplam ve Aktif ban kutusu IPv6 satırlarını sayar',
      !!vl.g && vl.g.ord.length < 50 && tot(vl.g.n) === vl.g.ord.length && tot(vl.g.n) === +String(vl.kpi).replace(/\D/g, '') && !!vl.a && tot(vl.a.n) === vl.a.ord.length, JSON.stringify({ g: vl.g && vl.g.n, satir: vl.g && vl.g.ord.length, kpi: vl.kpi, a: vl.a && vl.a.n, as: vl.a && vl.a.ord.length }));
    // Şu an sütunu IPv4 satırıyla aynı: tür rozeti (renk durumdan), altında kural sözü (adresin kendi durum sözünün kalanı) ve satırın notu
    check('IPv6 satırları · görünüm: tür rozeti IPv4 satırınınki gibi (elle / dış satır / kısmi; silinmez kilidi), kural sözü kalan süre ve kapalı servisle, not CSF tarihi ve önek olmadan, sahip ve tekil "—", zaman sütunu',
      GR('2001:db8::1').pill === 'elle' && GR('2001:db8::1').c === 'perm' && GR('2001:db8::1').rule === '' && GR('2001:db8::1').lock &&
      GR('2001:db8:6::8').pill === 'elle' && GR('2001:db8:6::8').c === 'temp' && /^[0-9]+\s*dk kaldı$/.test(GR('2001:db8:6::8').rule) && !GR('2001:db8:6::8').lock &&
      GR('2001:db8:7::/64').pill === 'dış satır' && GR('2001:db8:7::/64').c === 'temp' && /^kapalı: SSH · .* kaldı · gecici onek port$/.test(GR('2001:db8:7::/64').rule) &&
      GR('2001:db8:c::/64').pill === 'kısmi' && GR('2001:db8:c::/64').c === 'part' && /^kapalı: .*(Web|80).* · kismi$/.test(GR('2001:db8:c::/64').rule) &&
      GR('2001:db8:5::/64').pill === 'dış satır' && GR('2001:db8:5::/64').c === 'perm' && GR('2001:db8:5::/64').rule === 'test onek' && GR('2001:db8::1').own === '—' && GR('2001:db8::1').n === '—' && GR('2001:db8:c::/64').when === '—' && /önce/.test(GR('2001:db8::1').when) && GR('2001:db8::1').fam === '6', JSON.stringify(vl.g && G6.map(a => [a, GR(a)])));
    // 1.19.23 (V8b): IPv6 ban satırının son denemesi IPv4 aralık satırının aynı ipucuyla (g_hit, rozetin title'ı); denemesi olmayan satırda yok
    check('IPv6 satırları · sayaç: son deneme rozetin ipucunda IPv4 satırınınki gibi ("son deneme: …"), denenmeyen satırda yok',
      /son deneme: .*(önce|sa)/.test(GR('2001:db8:5::/64').tip || '') && !/son deneme/.test(GR('2001:db8::1').tip || ''), JSON.stringify({ g5: GR('2001:db8:5::/64').tip, g1: GR('2001:db8::1').tip }));
    // 1.19.9 (V6b-2): aralık satırının da menüsü var (Banı kaldır / Kalıcıya al); tek portluk (gelişmiş) aralık satırının yok
    // 1.19.11 (V6b-4): aralık da bağlantı (aralık kartı), port satırının aralığı da
    check('IPv6 satırları · tek adres bağlantı (IPv6 kartı), aralık bağlantı (aralık kartı) ve menülü, port satırı menüsüz; izin satırı bitiş · kim, not altta',
      GR('2001:db8::1').link && GR('2001:db8:5::/64').link && GR('2001:db8:c::/64').link && GR('2001:db8:5::/64').menu && !GR('2001:db8:c::/64').menu && GR('2001:db8:6::8').menu && AR('2001:db8:f::1').link && /^süresiz · root$/.test(AR('2001:db8:f::1').st) && AR('2001:db8:f::1').note === 'ofis' && /kaldı · root$/.test(AR('2001:db8:9::1').st) && AR('2001:db8:9::1').note === 'deneme',
      JSON.stringify({ g1: GR('2001:db8::1'), g5: GR('2001:db8:5::/64'), f: AR('2001:db8:f::1'), t: AR('2001:db8:9::1') }));
    // menü öğeleri (MI): tek adresin kalıcı banı Banı kaldır, geçicisi Kalıcıya al + Banı kaldır; izin İzni kaldır; hepsinde IP kartı
    const mOf = async (a) => { await page.evaluate((x) => { const b = document.querySelector('.ag-item[data-row="' + x + '"] [data-act="menu"]'); if (b) b.click(); }, a);
      await page.waitForTimeout(250);
      const r = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-menu [data-act]')).map(b => b.getAttribute('data-act')).join(','));
      await page.evaluate((x) => { const b = document.querySelector('.ag-item[data-row="' + x + '"] [data-act="menu"]'); if (b && document.querySelector('.ag-menu')) b.click(); }, a);
      await page.waitForTimeout(150); return r; };
    const m1 = await mOf('2001:db8::1'), m2 = await mOf('2001:db8:6::8'), m3 = await mOf('2001:db8:f::1'), m4 = await mOf('2001:db8:9::1'), m5 = await mOf('2001:db8:7::/64');
    // 1.19.10 (V6b-3): geçici ban ve geçici izin satırında Süreyi değiştir (IPv4 satırının öğeleri: chttl / chttla, aynı sıra)
    check('IPv6 satırları · menü: kalıcı ban → Banı kaldır + IP kartı; geçici ban → Kalıcıya al + Süreyi değiştir + Banı kaldır + IP kartı; izin → İzni kaldır + IP kartı; geçici izin → Süreyi değiştir + İzni kaldır + IP kartı; aralığın geçici port banı → Süreyi değiştir + Banı kaldır',
      m1 === 'unban6,ipcard' && m2 === 'promote6,chttl,unban6,ipcard' && m3 === 'unallow,ipcard' && m4 === 'chttla,unallow,ipcard' && m5 === 'chttl,unban6', JSON.stringify({ m1, m2, m3, m4, m5 }));
    check('IPv6 satırları · sınır sözü: satırlar sınırın altındayken Aktif banlar\'da "ilk N" sözü yok', !vl.cap, JSON.stringify(vl.cap));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ana-liste', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    // adres sıralaması: IPv6 satırları IPv4'lerin arkasında, kendi içinde metin sırasıyla
    await page.evaluate(() => { const b = document.querySelector('#ag-sec-groups [data-act="lsort"][data-s="cidr"]'); if (b) b.click(); }); await page.waitForTimeout(300);
    const so = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-sec-groups .ag-item[data-row]')).map(it => it.getAttribute('data-row')));
    const s6 = so.filter(a => /:/.test(a)), i6 = so.findIndex(a => /:/.test(a));
    check('IPv6 satırları · adres sıralaması: IPv6 satırları IPv4\'ün arkasında, kendi içinde metin sırasıyla',
      i6 >= 0 && so.slice(i6).every(a => /:/.test(a)) && JSON.stringify(s6) === JSON.stringify(s6.slice().sort((x, y) => x.localeCompare(y, 'tr'))), JSON.stringify(so));
    // eylemler: menüden IPv6 kartının pencereleri; motora giden istek yakalanır (testin CSF'inde IPv6 kapalı)
    {
      const acts = [], LV = (p) => ({ [p + '/64']: { e: 'none', k: [] }, [p + '/56']: { e: 'none', k: [] }, [p + '/48']: { e: 'none', k: [] } });
      const LK = {
        '2001:db8::1': Object.assign({}, V6B, { ip: '2001:db8::1', deny: '2001:db8::1 # csf_autogroup: elle tekil ban (root) - do not delete - Sun Dec 20 18:13:09 2026', temp: '', wl: '', lig: '', wfull: 0,
          st: { e: 'ban', k: [{ t: 'ip', a: '2001:db8::1', m: 'all', end: 0 }] }, lvs: LV('2001:db8::') }),
        '2001:db8:6::8': Object.assign({}, V6B, { ip: '2001:db8:6::8', deny: '', temp: '2001:db8:6::8 · 50 dk kaldı · csf_autogroup: elle geçici tekil ban (root)', wl: '', lig: '', wfull: 0,
          st: { e: 'ban', k: [{ t: 'temp', a: '2001:db8:6::8', m: 'all', end: son }] }, lvs: LV('2001:db8:6::') }),
        '2001:db8:f::1': Object.assign({}, V6B, { ip: '2001:db8:f::1', deny: '', temp: '', wl: 'csf.allow: 2001:db8:f::1 (csf_autogroup: elle izin (root) - ofis)', lig: '', wfull: 1,
          st: { e: 'alw', k: [], al: { ff: 1, src: 'csf.allow: 2001:db8:f::1' } }, alw: { k: 'perm', line: '2001:db8:f::1 # csf_autogroup: elle izin (root) - ofis' }, lvs: LV('2001:db8:f::') }),
        // 1.19.10: Süreyi değiştir eylemlerinin hedefleri (geçici izin, aralığın geçici banı): yalnız eylem isteği yakalanır
        '2001:db8:9::1': Object.assign({}, V6B, { ip: '2001:db8:9::1', deny: '', temp: '', wl: 'csf.tempallow: 2001:db8:9::1', lig: '', wfull: 1,
          st: { e: 'alw', k: [], al: { ff: 1, src: 'csf.tempallow: 2001:db8:9::1' } }, alw: { k: 'temp', left: 3000 }, lvs: LV('2001:db8:9::') }),
        '2001:db8:7::/64': { ok: true }
      };
      const ar = async (route) => { const pd = decodeURIComponent((route.request().postData() || '').replace(/\+/g, ' '));
        const ip = (/(?:^|&)(?:ip|target)=([^&]+)/.exec(pd) || [])[1] || '';
        if (/^a=action/.test(pd) && LK[ip]) { acts.push(pd); return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, code: 0, message: ip + ' tamam' }) }); }
        if (/^a=lookup/.test(pd) && LK[ip]) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(LK[ip]) });
        return route.fallback(); };
      await page.route('**/api.php', ar);
      const mAct = async (a, act) => { await page.evaluate((x) => { const b = document.querySelector('.ag-item[data-row="' + x + '"] [data-act="menu"]'); if (b) b.click(); }, a);
        await page.waitForSelector('.ag-menu [data-act="' + act + '"]', { timeout: 5000 }).catch(() => {});
        await tik(page, '.ag-menu [data-act="' + act + '"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 15000 }).catch(() => {});
        const tx = await page.evaluate(() => (document.querySelector('.ag-modal') || {}).innerText || ''); return tx; };
      const okM = async () => { await tik(page, '.ag-modal [data-m="ok"]'); await page.waitForFunction(() => !document.querySelector('.ag-modal'), null, { timeout: 15000 }).catch(() => {}); await sakin(page); };
      const t1 = await mAct('2001:db8::1', 'unban6'); await okM();
      check('IPv6 satırı · Banı kaldır: IPv6 kartının penceresi (kalıcı banı), motora unban + katman perm gider',
        /2001:db8::1/.test(t1) && /kalıcı/i.test(t1) && acts.length === 1 && /name=unban(&|$)/.test(acts[0]) && /layer=perm/.test(acts[0]) && acts[0].indexOf('target=2001:db8::1') >= 0, JSON.stringify({ t1: t1.slice(0, 200), acts }));
      const t2 = await mAct('2001:db8:6::8', 'promote6'); await okM();
      check('IPv6 satırı · Kalıcıya al: onay penceresi sözüyle, motora ban1 + replace gider (süre ve kip yok)',
        /2001:db8:6::8/.test(t2) && /do not delete/.test(t2) && acts.length === 2 && /name=ban1/.test(acts[1]) && /replace=1/.test(acts[1]) && !/ttl=[1-9]/.test(acts[1]) && !/mode=/.test(acts[1]), JSON.stringify({ t2: t2.slice(0, 200), a: acts[1] }));
      const t3 = await mAct('2001:db8:6::8', 'unban6'); await okM();
      check('IPv6 satırı · geçici banı kaldır: pencere geçici banı söyler, katman temp', /geçici/.test(t3) && acts.length === 3 && /layer=temp/.test(acts[2]), JSON.stringify({ t3: t3.slice(0, 200), a: acts[2] }));
      const t4 = await mAct('2001:db8:f::1', 'unallow'); await okM();
      check('IPv6 satırı · İzni kaldır: IPv4 / IPv6 kartının penceresi, motora unallow1 gider', /2001:db8:f::1/.test(t4) && acts.length === 4 && /name=unallow1/.test(acts[3]) && acts[3].indexOf('target=2001:db8:f::1') >= 0, JSON.stringify({ t4: t4.slice(0, 200), a: acts[3] }));
      // SÜREYİ DEĞİŞTİR (V6b-3, 1.19.10): IPv4 satırının penceresi (ttlChange); motora chttl + hedef + süre (geçici izinde layer=allow)
      const t5 = await mAct('2001:db8:6::8', 'chttl'); await okM();
      const t6 = await mAct('2001:db8:9::1', 'chttla'); await okM();
      const t7 = await mAct('2001:db8:7::/64', 'chttl'); await okM();
      check('IPv6 satırı · Süreyi değiştir: geçici ban, geçici izin ve aralığın geçici banı aynı pencereyle; motora chttl + hedef + süre gider, yalnız geçici izinde layer=allow',
        /Süreyi değiştir · 2001:db8:6::8/.test(t5) && /Geçici ban yeni süreyle/.test(t5) && /Süreyi değiştir · 2001:db8:9::1/.test(t6) && /Geçici izin yeni süreyle/.test(t6) && /Süreyi değiştir · 2001:db8:7::\/64/.test(t7) &&
        acts.length === 7 && /name=chttl/.test(acts[4]) && acts[4].indexOf('target=2001:db8:6::8') >= 0 && /ttl=3600/.test(acts[4]) && !/layer=/.test(acts[4]) &&
        /name=chttl/.test(acts[5]) && acts[5].indexOf('target=2001:db8:9::1') >= 0 && /layer=allow/.test(acts[5]) && /name=chttl/.test(acts[6]) && acts[6].indexOf('target=2001:db8:7::/64') >= 0 && !/layer=/.test(acts[6]),
        JSON.stringify({ t5: t5.slice(0, 120), t6: t6.slice(0, 120), t7: t7.slice(0, 120), a: acts.slice(4) }));
      await page.evaluate(() => { const l = document.querySelector('#ag-sec-groups .ag-item[data-row="2001:db8::1"] .ag-cidr'); if (l) l.click(); });
      const vac = await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); return d && !d.querySelector('.ag-skel') && /2001:db8::1/.test(d.innerText); }, null, { timeout: 30000 }).then(() => true).catch(() => false);
      check('IPv6 satırı · tek adres Aktif banlar\'da tıklanınca IPv6 adres kartı açılır', vac);
      await page.evaluate(() => { const x = document.querySelector('.ag-drawer [data-dr="x"]'); if (x) x.click(); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.unroute('**/api.php', ar);
    }
    // GEÇMİŞ'TE IPv6 (V6b-3, 1.19.10): IPv6 olay satırı (tek adres ve aralık) IPv4 satırıyla aynı yerde "Şu an" çipi taşır — durum S.v6
    // satırlarından (kalıcı / geçici + kalan süre / kısmi / izinli / kapsayan aralığın içinde / banlı değil); menü öğenin bugünkü durumunun
    // MI öğeleri (Aktif banlar satırıyla aynı), öğesi yoksa menü düğmesi yok (yer tutucu). Olaylar olay listesine eklenir (motorun biçimiyle)
    {
      const N6 = Math.floor(Date.now() / 1000);
      const EV6 = [
        { t: N6 - 70, type: 'manual_ban', cidr: '2001:db8:6::8', by: 'root', kind: 'ip6', wl: '', force: false, mode: 'all', ttl: 3600 },
        { t: N6 - 60, type: 'manual_ban', cidr: '2001:db8:5::/64', by: 'root', kind: 'net6', wl: '', force: false, mode: 'all', ttl: 0 },
        { t: N6 - 50, type: 'manual_unban', cidr: '2001:db8:3::/64', by: 'root', kind: 'net6', layer: 'perm' },
        { t: N6 - 40, type: 'manual_unban', cidr: '2001:db8:d::4', by: 'root', kind: 'ip6', layer: 'temp' },
        { t: N6 - 30, type: 'manual_change', cidr: '2001:db8:7::/64', by: 'root', what: 'ttl', layer: 'ban', ttl: 3600, kind: 'net6' },
        { t: N6 - 25, type: 'manual_change', cidr: '2001:db8:9::1', by: 'root', what: 'ttl', layer: 'allow', ttl: 86400, kind: 'ip6' },
        { t: N6 - 22, type: 'manual_change', cidr: '198.51.100.66', by: 'root', what: 'ttl', layer: 'allow', ttl: 7200 },
        { t: N6 - 21, type: 'manual_change', cidr: '198.51.100.0/24', by: 'root', mode: 'svc', svc: 'ssh', extra: '', ports: '22' },
        { t: N6 - 20, type: 'manual_allow', cidr: '2001:db8:f::1', by: 'root', ttl: 0, note: 'ofis', undeny: false, kind: 'ip6' },
        { t: N6 - 10, type: 'manual_unban', cidr: '2001:db8:5::9', by: 'root', kind: 'ip6', layer: 'perm' }];
      const evr = async (route) => { const pd = route.request().postData() || '';
        if (!/^a=events(&|$)/.test(pd) || !/(^|&)m=latest(&|$)/.test(pd) || /(^|&)q=/.test(pd)) return route.fallback();
        let r; try { r = await route.fetch(); } catch (e) { return; }
        let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok) j.events = (j.events || []).concat(EV6);
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
      await page.route('**/api.php', evr);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
      if (await tik(page, '.ag-tabs [data-tab="history"]')) await sakin(page);
      await page.waitForFunction(() => /2001:db8:5::9/.test((document.querySelector('#ag-events') || {}).innerText || ''), null, { timeout: 30000 }).catch(() => {});
      const ADR = EV6.map(e => e.cidr).filter(a => /:/.test(a));   // IPv4 olayları (1.19.11 rozet denetimi) bu denetimin dışında
      const gx = await page.evaluate((A) => { const L = Array.from(document.querySelectorAll('#ag-events .ag-ev')), o = {};
        A.forEach(a => { const x = L.find(r => { const t = r.querySelector('.ag-ev-t'), s = t && t.querySelector('[data-ip], .ag-cidr, .ag-mono'); return s && s.textContent.trim() === a; });
          if (!x) return; const n = x.querySelector('.ag-ev-t > .ag-now'), p = n && n.querySelector('[data-st]');
          o[a] = { now: n ? (p ? p.textContent.trim() : '?') : '', sub: n ? ((n.querySelector('.ag-now-s') || {}).textContent || '').trim() : '', rozet: !!(n && n.previousElementSibling && n.previousElementSibling.classList.contains('ag-pill')),
            st: p ? p.getAttribute('data-st') : '', menu: x.querySelectorAll('.ag-ev-m [data-act="menu"]').length, m0: x.querySelectorAll('.ag-ev-m .ag-ev-m0').length }; });
        return o; }, ADR);
      const G = (a) => gx[a] || {};
      check('Geçmiş IPv6 · Şu an çipi her satırda, rozetin ardında: geçici banlı (kalan süreyle), banlı, banlı değil, kısmi banlı, izinli, kapsayan aralığın içinde',
        ADR.every(a => !!gx[a] && !!gx[a].now && gx[a].rozet) && G('2001:db8:6::8').now === 'geçici banlı' && /kaldı$/.test(G('2001:db8:6::8').sub) && G('2001:db8:6::8').st === 'perm' && G('2001:db8:5::/64').now === 'banlı' &&
        G('2001:db8:3::/64').now === 'banlı değil' && G('2001:db8:d::4').now === 'banlı değil' && G('2001:db8:7::/64').now === 'kısmi banlı' && G('2001:db8:7::/64').st === 'part' &&
        G('2001:db8:f::1').now === 'izinli' && G('2001:db8:f::1').st === 'allow' && G('2001:db8:5::9').now === '2001:db8:5::/64 banının içinde', JSON.stringify(gx));
      check('Geçmiş IPv6 · öğesi olmayan menü düğmesi çizilmez: banlı olmayan aralıkta düğme yok (yer tutucu var); öteki satırlarda düğme',
        G('2001:db8:3::/64').menu === 1 && G('2001:db8:3::/64').m0 === 0 && ['2001:db8:6::8', '2001:db8:5::/64', '2001:db8:d::4', '2001:db8:7::/64', '2001:db8:f::1', '2001:db8:5::9'].every(a => G(a).menu === 1 && G(a).m0 === 0), JSON.stringify(gx));
      const hmb = (a) => page.evaluate((x) => { const L = Array.from(document.querySelectorAll('#ag-events .ag-ev'));
        const r = L.find(q => { const t = q.querySelector('.ag-ev-t'), s = t && t.querySelector('[data-ip], .ag-cidr, .ag-mono'); return s && s.textContent.trim() === x; });
        const b = r && r.querySelector('.ag-ev-m [data-act="menu"]'); if (b) b.click(); return !!b; }, a);
      const hm = async (a) => { if (!(await hmb(a))) return '';
        await page.waitForTimeout(250);
        const r = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-menu [data-act]')).map(b => b.getAttribute('data-act') + (b.getAttribute('data-layer') ? ':' + b.getAttribute('data-layer') : '')).join(','));
        if (await page.$('.ag-menu')) await hmb(a);      // aynı düğme menüyü kapatır (liste menüsü testinin yolu)
        await page.waitForTimeout(150); return r; };
      const hA = {}; for (const a of ['2001:db8:6::8', '2001:db8:5::/64', '2001:db8:d::4', '2001:db8:7::/64', '2001:db8:f::1', '2001:db8:5::9', '2001:db8:3::/64']) hA[a] = await hm(a);
      check('Geçmiş IPv6 · menü öğenin bugünkü durumuna göre: geçici banlı adres Kalıcıya al + Süreyi değiştir + Banı kaldır + IP kartı; kalıcı aralık Banı kaldır; aralığın geçici port banı Süreyi değiştir + Banı kaldır; banlı olmayan / izinli / kapsanan adres IP kartı',
        hA['2001:db8:6::8'] === 'promote6,chttl,unban6:temp,ignore,ipcard' && hA['2001:db8:5::/64'] === 'unban6:perm,ignore,ipcard' && hA['2001:db8:7::/64'] === 'chttl,unban6:temp,ignore,ipcard' &&
        hA['2001:db8:d::4'] === 'ignore,ipcard' && hA['2001:db8:f::1'] === 'ignore,ipcard' && hA['2001:db8:5::9'] === 'ignore,ipcard' && hA['2001:db8:3::/64'] === 'ban6,ignore,ipcard', JSON.stringify(hA));
      // SÜREYİ DEĞİŞTİR OLAYI (1.19.11, IPv4 + IPv6): rozet katmana göre (geçici izin "İzin değiştirildi", geçici ban "Ban değiştirildi"),
      // ayrıntıda yeni süre; kipi değişen ban (mode) eskisi gibi "Ban değiştirildi" ve kuralıyla
      const mc = await page.evaluate(() => { const o = {};
        Array.from(document.querySelectorAll('#ag-events .ag-ev')).forEach(r => { const t = r.querySelector('.ag-ev-t'), s = t && t.querySelector('[data-ip], .ag-cidr, .ag-mono');
          const p = t && t.querySelector('.ag-pill'); if (s && p && !o[s.textContent.trim()]) o[s.textContent.trim()] = { p: p.textContent.trim(), d: ((r.querySelector('.ag-ev-d') || {}).textContent || '').trim() }; });
        return o; });
      const MC = (a) => mc[a] || {};
      check('Geçmiş · Süreyi değiştir olayı: geçici izinde "İzin değiştirildi" (IPv4 ve IPv6), geçici banda "Ban değiştirildi"; ayrıntıda yeni süre; kip değişikliği eskisi gibi',
        MC('2001:db8:9::1').p === 'İzin değiştirildi' && /yeni süre: 1\s*gün/.test(MC('2001:db8:9::1').d) && MC('198.51.100.66').p === 'İzin değiştirildi' && /yeni süre: 2\s*sa/.test(MC('198.51.100.66').d) &&
        MC('2001:db8:7::/64').p === 'Ban değiştirildi' && /yeni süre: 1\s*sa/.test(MC('2001:db8:7::/64').d) && MC('198.51.100.0/24').p === 'Ban değiştirildi' && /kapalı: SSH/.test(MC('198.51.100.0/24').d) && !/yeni süre/.test(MC('198.51.100.0/24').d),
        JSON.stringify({ a: MC('2001:db8:9::1'), b: MC('198.51.100.66'), c: MC('2001:db8:7::/64'), d: MC('198.51.100.0/24') }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-gecmis', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.unroute('**/api.php', evr);
      if (await tik(page, '.ag-tabs [data-tab="overview"]')) await sakin(page);
    }
    // IPv6 OTOMATİK KARAR (1.19.12, V7a): otomatik geçici /64 banı (k "auto") Aktif banlar'da IPv4 otomatik satırının türüyle, izlenen IPv6
    // bloğu İzlenenler'de kendi satırıyla (Şu an çipi, kalan gün, kural ipucu; menüde İzlemeden çıkar + bloğun eylemleri), Geçmiş'te otomatik
    // IPv6 olayları kendi adlarıyla (IPv6 blok banı / Şüpheli IPv6 blok / Atlandı / Kalıcıya alındı; ipucu birimin adıyla, /24 değil; IP
    // tablosu IPv6 adresleriyle), adres kartının /64 satırı ve /64 aralık kartı kural sayımını ve izlemeyi gösterir. Veri motorun gerçek
    // cevaplarının biçimiyle (durum tablosu v7c / v7w / v7s kökleri)
    {
      const N7 = Math.floor(Date.now() / 1000), U7 = '2001:db8:7:1::/64', P7 = '2001:db8:9:1::/64';
      const W7 = { cidr: U7, since: N7 - 600, days_left: 179, w: 180, lv: 'b64', path: 'all', rep: 2, dnd: true, auto: true, k: 1 };
      const ip7 = (p, n) => Array.from({ length: n }, (_, i) => ({ ip: p + (10 + i).toString(16), host: '', why: '(sshd) Failed SSH login' }));
      const ROW7 = [{ t: 'temp', a: U7, m: 'all', end: N7 + 42600, src: '', cm: 'Auto-grouped temp /64: 3 tekil ban (3 kalıcı, 0 geçici) (12 sa)', k: 'auto', ts: N7 - 600 },
        { t: 'cidr', a: P7, m: 'all', end: 0, src: '', cm: 'Auto-grouped from temp /64: 4 tekil ban (4 kalıcı, 0 geçici), izlemede 2. geçici ban - kalıcı ban - do not delete - Sat Dec 26 12:00:00 2026', k: 'auto', ts: N7 - 300 },
        // H28 (1.19.18): csf.deny'nin Include ettiği dosyadaki aralık banı (motorun v6_rowj satırı: src dosyanın yolu)
        { t: 'cidr', a: '2001:db8:e2::/64', m: 'all', end: 0, src: '/etc/csf/inc6.deny', cm: 'include onek', k: 'ext', ts: N7 - 100 }];
      const EV7 = [{ t: N7 - 600, type: 'temp24', cidr: U7, n: 3, lv: 'b64', path: 'all', perm: 3, temp: 0, ttl: 43200, total: 3, ips: ip7('2001:db8:7:1::', 3) },
        { t: N7 - 500, type: 'warnpfx', cidr: '2001:db8:8:1::/64', n: 3, perm: 2, temp: 1, total: 3, ips: ip7('2001:db8:8:1::', 3), lv: 'b64', path: 'all' },
        { t: N7 - 400, type: 'skip_wl', cidr: '2001:db8:ff::/64', n: 3, wl: 'sunucu IP\'si: 2001:db8:ff::10', kind: 'temp', total: 3, ips: ip7('2001:db8:ff::', 3), lv: 'b64', path: 'all' },
        { t: N7 - 300, type: 'promote', cidr: P7, n: 4, lv: 'b64', path: 'all', perm: 4, temp: 0, rk: 2, dnd: true, total: 4, ips: ip7('2001:db8:9:1::', 4) }];
      const B7 = { u: U7, on: 1, pp: [{ p: 'all', n: 3, t: 3, r: 2 }], win: 7, watch: Object.assign({}, W7) };
      const LK7 = { '2001:db8:7:1::a': Object.assign({}, V6B, { ip: '2001:db8:7:1::a', deny: '', temp: '', wl: '', lig: '', wfull: 0,
          st: { e: 'ban', k: [{ t: 'temp', a: U7, m: 'all', end: N7 + 42600 }] },
          lvs: { [U7]: { e: 'ban', k: [{ t: 'temp', a: U7, m: 'all', end: N7 + 42600 }] }, '2001:db8:7::/56': { e: 'none', k: [] }, '2001:db8:7::/48': { e: 'none', k: [] } }, b64: B7 }),
        [U7]: { ok: true, ip: U7, fam: 6, bits: 64, self: false, deny: '', temp: U7 + ' · 11 sa 50 dk kaldı · Auto-grouped temp /64', wl: '', wfull: 0, lig: '',
          st: { e: 'ban', k: [{ t: 'temp', a: U7, m: 'all', end: N7 + 42600 }] }, own: [ROW7[0]], cov: [], in: [], in_n: 0, csf6: 1, b64: B7 } };
      // banlı olmayan blok (eşiğin altında: 2 / 3): kural sayımı adres kartında ve aralık kartında çizilir (banlı blokta çizilmez: IPv4 kartları gibi)
      const U8 = '2001:db8:8:2::/64', B8 = { u: U8, on: 1, pp: [{ p: 'all', n: 2, t: 3, r: 2 }], win: 7, watch: null };
      LK7['2001:db8:8:2::a'] = Object.assign({}, V6B, { ip: '2001:db8:8:2::a', deny: '2001:db8:8:2::a # lfd: (sshd) Failed SSH login - Sat Dec 26 12:00:00 2026', temp: '', wl: '', lig: '', wfull: 0,
        st: { e: 'ban', k: [{ t: 'ip', a: '2001:db8:8:2::a', m: 'all', end: 0 }] },
        lvs: { [U8]: { e: 'none', k: [] }, '2001:db8:8::/56': { e: 'none', k: [] }, '2001:db8:8::/48': { e: 'none', k: [] } }, b64: B8 });
      LK7[U8] = { ok: true, ip: U8, fam: 6, bits: 64, self: false, deny: '', temp: '', wl: '', wfull: 0, lig: '', st: { e: 'none', k: [] }, own: [], cov: [], in: [], in_n: 0, csf6: 1, b64: B8 };
      const r7 = async (route) => { const pd = route.request().postData() || '', pdd = decodeURIComponent(pd.replace(/\+/g, ' '));
        const ip = (/(?:^|&)ip=([^&]+)/.exec(pdd) || [])[1] || '';
        if (/^a=lookup/.test(pd) && LK7[ip]) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(LK7[ip]) });
        const st = /^a=status(&|$)/.test(pd), ev = /^a=events(&|$)/.test(pd) && /(^|&)m=latest(&|$)/.test(pd) && !/(^|&)q=/.test(pd);
        if (!st && !ev) return route.fallback();
        let r; try { r = await route.fetch(); } catch (e) { return; }
        let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok && st) { j.v6 = j.v6 || { csf6: 1, n: 0, rows: [], inc: [] }; j.v6.csf6 = 1; j.v6.rows = (j.v6.rows || []).filter(x => x.a !== U7 && x.a !== P7).concat(ROW7); j.v6.n = j.v6.rows.length; j.v6.watch = [W7]; }
        if (j && j.ok && ev) j.events = (j.events || []).concat(EV7);
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
      await page.route('**/api.php', r7);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
      await page.waitForSelector('#ag-lb-p .ag-item[data-row="' + U7 + '"]', { timeout: 30000 }).catch(() => {});
      const p7 = await page.evaluate((u) => { const r = document.querySelector('#ag-lb-p .ag-item[data-row="' + u + '"]'); if (!r) return null;
        return { fam: r.getAttribute('data-fam'), now: ((r.querySelector('.ag-td-now [data-st]') || {}).textContent || '').trim(), st: (r.querySelector('.ag-td-now [data-st]') || { getAttribute() { return ''; } }).getAttribute('data-st'),
          left: ((r.querySelector('.ag-td-left') || {}).innerText || '').trim(), tip: (r.querySelector('.ag-td-now') || { getAttribute() { return ''; } }).getAttribute('title') || '', link: !!r.querySelector('.ag-cidr[data-ip="' + u + '"]') }; }, U7);
      const pmb = (u) => page.evaluate((x) => { const b = document.querySelector('#ag-lb-p .ag-item[data-row="' + x + '"] [data-act="menu"]'); if (b) b.click(); return !!b; }, u);
      await pmb(U7); await page.waitForTimeout(250);
      const pm7 = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-menu [data-act]')).map(b => b.getAttribute('data-act')).join(','));
      if (await page.$('.ag-menu')) await pmb(U7); await page.waitForTimeout(150);
      check('İzlenenler · IPv6 blok: kendi satırı (adres bağlantı, Şu an geçici banlı, kalan gün), ipucunda izleme kuralı (IPv6 blok (/64) · tekrar sayısı); menü İzlemeden çıkar + bloğun eylemleri (Geçmiş / Aktif banlar ile aynı)',
        !!p7 && p7.fam === '6' && p7.link && p7.now === 'geçici banlı' && p7.st === 'perm' && /179/.test(p7.left) && /IPv6 blok \(\/64\)/.test(p7.tip) && /2\. otomatik geçici banında/.test(p7.tip) &&
        pm7 === 'forget,rewatch,promote6,chttl,unban6,ignore,ipcard', JSON.stringify({ p7, pm7 }));   // İzlemeyi yeniden başlat 1.19.17 (V7c; IPv4 satırında da)
      const g7 = await page.evaluate((A) => A.map(a => { const r = document.querySelector('#ag-sec-groups .ag-item[data-row="' + a + '"]'); const p = r && r.querySelector('.ag-td-state [data-st]');
        return p ? { a, k: p.textContent.trim(), tip: p.getAttribute('title') || '', rule: ((r.querySelector('.ag-rule-t') || {}).textContent || '').trim() } : { a }; }), [U7, P7]);
      check('Aktif banlar · otomatik IPv6 blok banı: türü IPv4 otomatik satırınınki (geçici / kalıcıya alındı, silinmez kilidi), ipucu birimin adıyla, yorum satırda yazmaz',
        g7[0].k === 'geçici' && /IPv6 blok \(\/64\)/.test(g7[0].tip) && !/\/24/.test(g7[0].tip) && !/Auto-grouped/.test(g7[0].rule) && g7[1].k === 'kalıcıya alındı' && /Silinmez/.test(g7[1].tip), JSON.stringify(g7));
      const inc7 = await page.evaluate((a) => { const r = document.querySelector('#ag-sec-groups .ag-item[data-row="' + a + '"]'); return r ? { menu: !!r.querySelector('[data-act="menu"]'), rule: ((r.querySelector('.ag-rule-t') || {}).textContent || '').trim() } : null; }, '2001:db8:e2::/64');
      check('Aktif banlar · csf.deny\'nin Include ettiği dosyadaki IPv6 aralık banı: satırda dosyası yazar, Banı kaldır yok (eklenti o dosyayı düzenlemez)',
        !!inc7 && !inc7.menu && /Include ettiği dosyada: \/etc\/csf\/inc6\.deny/.test(inc7.rule), JSON.stringify(inc7));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-izlenen', w); await shot('ipv6-izlenen-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      if (await tik(page, '.ag-tabs [data-tab="history"]')) await sakin(page);
      await page.waitForFunction((u) => ((document.querySelector('#ag-events') || {}).innerText || '').indexOf(u) >= 0, U7, { timeout: 30000 }).catch(() => {});
      const e7 = await page.evaluate((A) => { const L = Array.from(document.querySelectorAll('#ag-events .ag-ev')), o = {};
        A.forEach(a => { const x = L.find(r => { const t = r.querySelector('.ag-ev-t'), s = t && t.querySelector('.ag-cidr'); return s && s.textContent.trim() === a; }); if (!x) return;
          const p = x.querySelector('.ag-ev-t .ag-pill'); o[a] = { p: p ? p.textContent.trim() : '', tip: p ? p.getAttribute('title') || '' : '', d: ((x.querySelector('.ag-ev-d') || {}).textContent || '').trim(), tg: x.classList.contains('clickable') }; });
        return o; }, [U7, '2001:db8:8:1::/64', '2001:db8:ff::/64', P7]);
      const E = (a) => e7[a] || {};
      // H29 (1.19.18): sunucunun adresini içeren atlanan birimin sebebi "izin kaydı" değil "sunucunun kendi adresini içeriyor" (eski kaydın wl biçimi de)
      check('Geçmiş · otomatik IPv6 olayları kendi adlarıyla (Geçici IPv6 blok banı, Şüpheli IPv6 blok, Atlandı, Kalıcıya alındı), ipucu birimin adıyla (/24 değil), ayrıntıda sayım (IP sayısı, kalıcı / geçici), sahip yok; atlanan birimde sebep sunucunun kendi adresi (izin kaydı değil)',
        E(U7).p === 'Geçici IPv6 blok banı' && /IPv6 blok \(\/64\)/.test(E(U7).tip) && !/\/24/.test(E(U7).tip) && /3 IP/.test(E(U7).d) && E('2001:db8:8:1::/64').p === 'Şüpheli IPv6 blok' && /IPv6 blok \(\/64\)/.test(E('2001:db8:8:1::/64').tip) &&
        /3 IP/.test(E('2001:db8:8:1::/64').d) && !/farklı blok/.test(E('2001:db8:8:1::/64').d) && /sunucunun kendi adresini içeriyor \(2001:db8:ff::10\)/.test(E('2001:db8:ff::/64').d) && !/izin kaydı/.test(E('2001:db8:ff::/64').d) && E(P7).p === 'Kalıcıya alındı' && /izlemede 2\./.test(E(P7).d) && !/AS\d/.test(E(U7).d + E(P7).d), JSON.stringify(e7));
      // Şüpheli IPv6 blok satırının ⋯ menüsü: IPv4 şüpheli blok satırının eylemlerinin IPv6 karşılıkları (Banla, Sustur, aralık kartı; v6Items)
      const hmb = (u) => page.evaluate((x) => { const L = Array.from(document.querySelectorAll('#ag-events .ag-ev')); const r = L.find(e => { const s = e.querySelector('.ag-ev-t .ag-cidr'); return s && s.textContent.trim() === x; });
        const b = r && r.querySelector('.ag-ev-m [data-act="menu"]'); if (b) b.click(); return !!b; }, u);
      const hm8 = await hmb('2001:db8:8:1::/64'); await page.waitForTimeout(250);
      const hma8 = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-menu [data-act]')).map(b => b.getAttribute('data-act')).join(','));
      if (await page.$('.ag-menu')) await hmb('2001:db8:8:1::/64'); await page.waitForTimeout(150);
      check('Geçmiş · Şüpheli IPv6 blok satırında ⋯ menüsü: IPv4 şüpheli blok satırının eylemlerinin IPv6 karşılıkları (Banla, Sustur, aralık kartı)', hm8 && hma8 === 'ban6,ignore,ipcard', JSON.stringify({ hm8, hma8 }));
      await page.evaluate((u) => { const L = Array.from(document.querySelectorAll('#ag-events .ag-ev.clickable')); const x = L.find(r => { const s = r.querySelector('.ag-ev-t .ag-cidr'); return s && s.textContent.trim() === u; }); if (x) x.click(); }, U7);
      await page.waitForTimeout(400);
      const it7 = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-events .ag-ip-t tbody tr')).map(tr => ({ ip: ((tr.cells[0] || {}).textContent || '').trim(), link: !!tr.querySelector('.ag-cidr[data-ip]') })).filter(x => /:/.test(x.ip)));
      check('Geçmiş · otomatik IPv6 olayının IP tablosu IPv6 adresleriyle, her adres kartına bağlantı', it7.length === 3 && it7.every(x => x.link) && it7[0].ip === '2001:db8:7:1::a', JSON.stringify(it7));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-oto-gecmis', w); await shot('ipv6-oto-gecmis-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      if (await tik(page, '.ag-tabs [data-tab="overview"]')) await sakin(page);
      const kRow = (u) => page.evaluate((x) => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); const tr = d && Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).find(r => (r.cells[1] || {}).textContent.trim() === x);
        return tr ? { lvt: !!tr.querySelector('.ag-lvt'), txt: tr.cells[2].innerText.replace(/\s+/g, ' '), fg: !!tr.querySelector('[data-act="forget"]') } : null; }, u);
      const k7 = await v6ac('2001:db8:7:1::a'), kr7 = await kRow(U7);
      // H31 (1.19.18): kartın "Şu an" çipi kapsayan IPv6 aralığını adıyla yazar ("… banının içinde"); başlığın büyük harf dönüşümü çipe geçmez
      const ch7 = await page.evaluate(() => { const p = document.querySelector('.ag-drawer[data-fam="6"] .ag-dr-sec-now .ag-pill'); return p ? { tx: p.textContent.trim(), it: p.innerText.trim(), tt: getComputedStyle(p).textTransform } : null; });
      check('IPv6 adres kartı · Şu an çipindeki IPv6 aralığı küçük harf (başlığın büyük harf dönüşümü çipe geçmez)', !!ch7 && /2001:db8:7:1::\/64/.test(ch7.tx) && ch7.it.indexOf('2001:db8:7:1::/64') >= 0 && ch7.tt === 'none', JSON.stringify(ch7));
      check('IPv6 adres kartı · banlı Blok (/64) satırı: izleme (179 gün kaldı, kuralı) ve İzlemeden çıkar düğmesi; banlı blokta sayım tablosu yok (IPv4 kartı gibi)',
        !!k7 && !!kr7 && !kr7.lvt && /179 gün kaldı/.test(kr7.txt) && /IPv6 blok \(\/64\)/.test(kr7.txt) && kr7.fg, JSON.stringify(kr7));
      const k8 = await v6ac('2001:db8:8:2::a'), kr8 = await kRow(U8);
      check('IPv6 adres kartı · banlı olmayan Blok (/64) satırı: kural sayımı tablosu (2 / 3, eşik dolunca geçici banlar), izleme ve İzlemeden çıkar yok',
        !!k8 && !!kr8 && kr8.lvt && /2\s*\/\s*3/.test(kr8.txt) && /geçici banlar/.test(kr8.txt) && !/izleniyor/.test(kr8.txt) && !kr8.fg, JSON.stringify(kr8));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-b64', w); await shot('ipv6-kart-b64-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      const rCard = async (adr, u) => { await v6ac(adr);
        await page.evaluate((x) => { const l = document.querySelector('.ag-drawer[data-fam="6"] .ag-lv-t .ag-cidr[data-ip="' + x + '"]'); if (l) l.click(); }, u);
        await page.waitForFunction((x) => { const d = document.querySelector('.ag-drawer[data-v6r="1"]'); return d && !d.querySelector('.ag-skel') && (d.querySelector('h3') || {}).textContent === x; }, u, { timeout: 30000 }).catch(() => {});
        return page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-v6r="1"]'); if (!d) return null;
          const f = l => Array.from(d.querySelectorAll('.ag-fact')).filter(x => new RegExp(l, 'i').test((x.querySelector('.ag-fact-l') || {}).textContent || '')).map(x => x.innerText.replace(/\s+/g, ' '))[0] || '';
          return { cnt: f('^kural sayımı$'), wch: f('zleniyor$'), acts: Array.from(d.querySelectorAll('.ag-dr-acts [data-act]')).map(b => b.getAttribute('data-act')).join(','), note: ((d.querySelector('.ag-v6-note') || {}).textContent || '') }; }); };
      const rc8 = await rCard('2001:db8:8:2::a', U8);
      check('IPv6 aralık kartı · banlı olmayan /64: Kural sayımı (2 / 3) IPv4 aralık kartının yerinde; izleme yok; not sahibi söyler, kural sayımını yok demez',
        !!rc8 && /2\s*\/\s*3/.test(rc8.cnt) && !rc8.wch && /Sahip bilgisi/.test(rc8.note) && !/Sahip ve kural sayımı/.test(rc8.note), JSON.stringify(rc8));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-aralik-b64s', w); await shot('ipv6-aralik-b64s-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      const rc7 = await rCard('2001:db8:7:1::a', U7);
      check('IPv6 aralık kartı · izlenen, geçici banlı /64: İzleniyor olgusu (IPv4 aralık kartının yeri ve sözü), eylemlerde İzlemeden çıkar; banlı aralıkta sayım yok',
        !!rc7 && !rc7.cnt && /179 gün kaldı/.test(rc7.wch) && /forget/.test(rc7.acts), JSON.stringify(rc7));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-aralik-b64', w); await shot('ipv6-aralik-b64-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.unroute('**/api.php', r7);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    }
    // IPv6 ÜST SEVİYELER VE SUSTURMA (1.19.13, V7b): şüpheli IPv6 site / ağ satırları Kontrol edilecekler'de (motorun v6.rv'si; rozet kendi adıyla,
    // menüde Banla · Sustur · kart), susturulan IPv6 öğeleri Susturulanlar'da (v6.ign; menüde Süreyi değiştir · Susturmayı bitir · kart), Geçmiş'te
    // şüpheli site olayı kendi adıyla ve menüsüyle, adres kartının site satırında kural sayımı ve susturma olgusu
    {
      const N9 = Math.floor(Date.now() / 1000), S9 = '2001:db8:20::/56', A9 = '2001:db8:20:1::a', I9 = '2001:db8:50::/48';
      const ip9 = [1, 2, 3].map(x => ({ ip: '2001:db8:20:' + x + '::a', host: '', why: '(sshd) Failed SSH login' }));
      const EV9 = { t: N9 - 900, type: 'warnpfx', cidr: S9, n: 3, perm: 3, temp: 0, total: 3, ips: ip9, lv: 's56', path: 'all', u: 3 };
      const RV9 = Object.assign({ drop: N9 - 900 + 7 * 86400 }, EV9), IG9 = [{ cidr: I9, until: '2027-01-26', by: 'root', since: N9 - 3600, k: 'net6' }, { cidr: '2001:db8:51:1::a', until: '9999-12-31', by: 'root', since: N9 - 1800, k: 'ip6' }];
      const LK9 = Object.assign({}, V6B, { ip: A9, deny: '', temp: '', wl: '', lig: '', wfull: 0, st: { e: 'ban', k: [{ t: 'ip', a: A9, m: 'all', end: 0 }] },
        lvs: { '2001:db8:20:1::/64': { e: 'none', k: [] }, [S9]: { e: 'none', k: [] }, '2001:db8:20::/48': { e: 'none', k: [] } },
        b64: { u: '2001:db8:20:1::/64', on: 1, pp: [{ p: 'all', n: 1, t: 3, r: 2 }], win: 7, watch: null },
        up6: [{ lv: 's56', u: S9, on: 1, pp: [{ p: 'all', n: 3, t: 3, r: 1, u: 3, su: 2, hit: 1 }], win: 7 }, { lv: 'n48', u: '2001:db8:20::/48', on: 1, pp: [{ p: 'all', n: 0, t: 4, r: 1, u: 0, su: 2 }], win: 7 }],
        ign6: { cidr: A9, until: '2027-01-26', by: 'root', since: N9 - 600 } });
      const r9 = async (route) => { const pd = route.request().postData() || '', pdd = decodeURIComponent(pd.replace(/\+/g, ' '));
        const ip = (/(?:^|&)ip=([^&]+)/.exec(pdd) || [])[1] || '';
        if (/^a=lookup/.test(pd) && ip === A9) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(LK9) });
        const st = /^a=status(&|$)/.test(pd), ev = /^a=events(&|$)/.test(pd) && /(^|&)m=latest(&|$)/.test(pd) && !/(^|&)q=/.test(pd);
        if (!st && !ev) return route.fallback();
        let r; try { r = await route.fetch(); } catch (e) { return; }
        let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok && st) { j.v6 = j.v6 || { csf6: 1, n: 0, rows: [], inc: [] }; j.v6.csf6 = 1; j.v6.rv = [RV9]; j.v6.ign = IG9; }
        if (j && j.ok && ev) j.events = (j.events || []).concat([EV9]);
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
      await page.route('**/api.php', r9);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
      await page.waitForSelector('#ag-lb-rv .ag-item[data-row="' + S9 + '"]', { timeout: 30000 }).catch(() => {});
      const rvm = async (sel, a) => { await page.evaluate((q) => { const b = document.querySelector(q); if (b) b.click(); }, sel + ' .ag-item[data-row="' + a + '"] [data-act="menu"]'); await page.waitForTimeout(250);
        const r = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-menu [data-act]')).map(b => b.getAttribute('data-act') + (b.getAttribute('data-chg') ? ':chg' : '')).join(','));
        if (await page.$('.ag-menu')) await page.evaluate((q) => { const b = document.querySelector(q); if (b) b.click(); }, sel + ' .ag-item[data-row="' + a + '"] [data-act="menu"]');
        await page.waitForTimeout(150); return r; };
      const rv9 = await page.evaluate((a) => { const r = document.querySelector('#ag-lb-rv .ag-item[data-row="' + a + '"]'); if (!r) return null;
        const p = r.querySelector('.ag-td-state [data-st]');
        return { fam: r.getAttribute('data-fam'), pill: p ? p.textContent.trim() : '', tip: p ? p.getAttribute('title') || '' : '', why: ((r.querySelector('.ag-td-why') || {}).innerText || '').replace(/\s+/g, ' '),
          drop: ((r.querySelector('.ag-tr-note') || {}).innerText || '').trim(), cnt: ((document.getElementById('ag-lc-rv') || {}).textContent || '').trim() }; }, S9);
      const rm9 = await rvm('#ag-lb-rv', S9);
      check('Kontrol edilecekler · IPv6 şüpheli site: kendi satırı (rozet "Şüpheli IPv6 site", ipucu birimin adıyla), neden IP sayısı + alt birim + kalıcı / geçici, düşme tarihi; menüde IP\'ler · Banla · Sustur · kart',
        !!rv9 && rv9.fam === '6' && rv9.pill === 'Şüpheli IPv6 site' && /IPv6 site \(\/56\)/.test(rv9.tip) && /3 IP/.test(rv9.why) && /3 farklı IPv6 blok/.test(rv9.why) && /listeden|düşer/.test(rv9.drop) && rm9 === 'toggle,ban6,ignore,ipcard', JSON.stringify({ rv9, rm9 }));
      const ig9 = await page.evaluate((A) => A.map(a => { const r = document.querySelector('#ag-lb-ign .ag-item[data-row="' + a + '"]'); return r ? { a, fam: r.getAttribute('data-fam'), u: ((r.querySelector('.ag-td-until') || {}).innerText || '').trim() } : { a }; }), [I9, '2001:db8:51:1::a']);
      const im9 = await rvm('#ag-lb-ign', I9);
      check('Susturulanlar · IPv6 kayıtları aynı listede (adres ve önek; bitiş · kim), menü Geçmiş menüsüyle aynı (banlanmamış birimde Banla) + Süreyi değiştir · Susturmayı bitir · kart',
        ig9.every(x => x.fam === '6' && /root/.test(x.u || '')) && /süresiz/.test(ig9[1].u) && im9 === 'ban6,ignore:chg,unignore,ipcard', JSON.stringify({ ig9, im9 }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ust-genel', w); await shot('ipv6-ust-genel-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      if (await tik(page, '.ag-tabs [data-tab="history"]')) await sakin(page);
      await page.waitForFunction((u) => ((document.querySelector('#ag-events') || {}).innerText || '').indexOf(u) >= 0, S9, { timeout: 30000 }).catch(() => {});
      const e9 = await page.evaluate((a) => { const x = Array.from(document.querySelectorAll('#ag-events .ag-ev')).find(r => { const s = r.querySelector('.ag-ev-t .ag-cidr'); return s && s.textContent.trim() === a; });
        const p = x && x.querySelector('.ag-ev-t .ag-pill'); return x ? { p: p ? p.textContent.trim() : '', d: ((x.querySelector('.ag-ev-d') || {}).textContent || '').trim() } : null; }, S9);
      check('Geçmiş · IPv6 şüpheli site olayı kendi adıyla, ayrıntıda IP sayısı ve farklı IPv6 blok sayısı', !!e9 && e9.p === 'Şüpheli IPv6 site' && /3 IP/.test(e9.d) && /3 farklı IPv6 blok/.test(e9.d), JSON.stringify(e9));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ust-gecmis', w); await shot('ipv6-ust-gecmis-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      if (await tik(page, '.ag-tabs [data-tab="overview"]')) await sakin(page);
      await v6ac(A9);
      const k9 = await page.evaluate((s9) => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        const tr = Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).find(r => (r.cells[1] || {}).textContent.trim() === s9);
        const f = Array.from(d.querySelectorAll('.ag-fact')).filter(x => /susturuldu/i.test((x.querySelector('.ag-fact-l') || {}).textContent || '')).map(x => x.innerText.replace(/\s+/g, ' '))[0] || '';
        return { lvt: !!(tr && tr.querySelector('.ag-lvt')), txt: tr ? tr.cells[2].innerText.replace(/\s+/g, ' ') : '', ign: f, rowAct: tr ? Array.from(tr.querySelectorAll('[data-act]')).map(b => b.getAttribute('data-act')).join(',') : '',
          acts: Array.from(d.querySelectorAll('.ag-dr-acts [data-act]')).map(b => b.getAttribute('data-act') + (b.getAttribute('data-chg') ? ':chg' : '')).join(',') }; }, S9);
      check('IPv6 adres kartı · Site (/56) satırı kural sayımı (3 / 3, alt birim 3 / 2, bildirilir), satırda Banla + Sustur; adresin susturma olgusu (bitiş · kim) ve adres düğmelerinde Süreyi değiştir + Susturmayı bitir',
        !!k9 && k9.lvt && /3\s*\/\s*3/.test(k9.txt) && /bildirir/i.test(k9.txt) && k9.rowAct === 'ban6,ignore' && /2001:db8:20:1::a/.test(k9.ign) && /root/.test(k9.ign) && /ignore:chg,unignore/.test(k9.acts), JSON.stringify(k9));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-ust', w); await shot('ipv6-kart-ust-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.unroute('**/api.php', r9);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    }
    // IPv6 ADRES KARTINDA DUYURULAN ARALIK (1.19.22, H37): motorun lvs'inde /64 /56 /48'den sonra duyurulan önek ("lv":"pfx6"; durum tablosu v6pa
    // kökünün gerçek çıktısının biçimi), kural sayımı up6 pfx6 satırından. Satır öteki birim satırlarının çizicisiyle: adı "Duyurulan aralık",
    // adresi aralık kartına açılır, kural sayımı lvPaths, eylemler u6Items (elle ban yalnız /64 /56 /48'de: Banla yok, Sustur var)
    {
      const A12 = '2a03:2880:f101::a', P12 = '2a03:2880::/32';
      const LK12 = Object.assign({}, V6B, { ip: A12, deny: '', temp: '', wl: '', lig: '', wfull: 0, st: { e: 'ban', k: [{ t: 'ip', a: A12, m: 'all', end: 0 }] },
        lvs: { '2a03:2880:f101::/64': { e: 'none', k: [] }, '2a03:2880:f101::/56': { e: 'none', k: [] }, '2a03:2880:f101::/48': { e: 'none', k: [] }, [P12]: { e: 'none', k: [], lv: 'pfx6' } },
        b64: { u: '2a03:2880:f101::/64', on: 1, pp: [{ p: 'all', n: 1, t: 3, r: 2 }], win: 7, watch: null },
        up6: [{ lv: 's56', u: '2a03:2880:f101::/56', on: 1, pp: [{ p: 'all', n: 1, t: 3, r: 1, u: 1, su: 2 }], win: 7 }, { lv: 'n48', u: '2a03:2880:f101::/48', on: 1, pp: [{ p: 'all', n: 1, t: 4, r: 1, u: 1, su: 2 }], win: 7 },
          { lv: 'pfx6', u: P12, on: 1, pp: [{ p: 'all', n: 5, t: 5, r: 1, u: 5, su: 2, hit: 1 }], win: 7 }], ign6: null });
      const r12 = async (route) => { const pd = route.request().postData() || '', pdd = decodeURIComponent(pd.replace(/\+/g, ' '));
        const ip = (/(?:^|&)ip=([^&]+)/.exec(pdd) || [])[1] || '';
        if (/^a=lookup/.test(pd) && ip === A12) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(LK12) });
        return route.fallback(); };
      await page.route('**/api.php', r12);
      const k12 = await v6ac(A12);
      const p12 = await page.evaluate((p) => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        const tr = Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).find(r => (r.cells[1] || {}).textContent.trim() === p);
        return tr ? { l: tr.cells[0].textContent.trim(), lnk: !!tr.cells[1].querySelector('[data-ip="' + p + '"]'), lvt: !!tr.querySelector('.ag-lvt'), txt: tr.cells[2].innerText.replace(/\s+/g, ' '),
          acts: Array.from(tr.querySelectorAll('[data-act]')).map(b => b.getAttribute('data-act')).join(',') } : null; }, P12);
      check('IPv6 adres kartı · duyurulan aralık satırı (H37): birimlerden sonra "Duyurulan aralık" adıyla, adres aralık kartına açılır, kural sayımı (5 / 5, bildirir), satırda yalnız Sustur',
        !!k12 && !!p12 && k12.rows.map(r => r.l).join() === 'Blok,Site,Ağ,Duyurulan aralık' && p12.lnk && p12.lvt && /5\s*\/\s*5/.test(p12.txt) && /bildirir/i.test(p12.txt) && p12.acts === 'ignore', JSON.stringify({ rows: k12 && k12.rows.map(r => r.l), p12 }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-pfx', w); await shot('ipv6-kart-pfx-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.unroute('**/api.php', r12);
    }
    // IPv6 BAN ALTINDA İHLAL (1.19.21, H23): motorun v6.rv "under_ban" satırları (durum tablosu v6ub kökünün gerçek çıktısının biçimi) Kontrol
    // edilecekler'de IPv4 satırının bileşenleriyle: koyu "Ban altında ihlal" rozeti (leak), neden IP sayısı + servisler, not kapsamanın adı ve
    // başlangıcı (ubNote), düşme sözü; aralık başına (elle aralık banı) ve adres başına (kiralık liste) satır. Adres kartının Açık bulgular
    // bölümünde aynı kayıt (rvCard); Geçmiş'te olayın rozeti
    {
      const N11 = Math.floor(Date.now() / 1000), R11 = '2001:db8:60::/48', A11 = '2001:db8:70:1::a', S11 = N11 - 3 * 86400;
      const ip11 = (a) => [{ ip: a, host: '', why: '(sshd) Failed SSH login', svc: 'ssh', t: N11 - 600 }];
      const UB = (cidr, ck, cn, cm, ips, kind) => ({ t: N11 - 600, type: 'under_ban', cidr, ck, cn, cm, tcp: '', udp: '', since: S11, n: ips.length, last: N11 - 600, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 0, cdn_s: '', total: ips.length, ips, drop: N11 - 600 + 7 * 86400, kind });
      // CDN arkasından gelen (H51, 1.19.26): IPv6 adres satırı ve Geçmiş olayı (cdn = n, csfr 0) ayrı bulgu adıyla, amber
      const C11 = '2001:db8:71:1::a', UBC = Object.assign(UB(C11, 'cl', 'oracle', 'all', ip11(C11), 'ip6'), { cdn: 1, cdn_s: 'www.site-c.example (other)' });
      const RV11 = [UB(R11, 'ban', R11, 'all', ip11('2001:db8:60:1::a'), 'net6'), UB(A11, 'cl', 'oracle', 'all', ip11(A11), 'ip6'), UBC];
      const EV11 = { t: N11 - 500, type: 'under_ban', cidr: R11, ck: 'ban', cn: R11, cm: 'all', tcp: '', udp: '', since: S11, n: 1, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 0, cdn_s: '', total: 1, ips: [{ ip: '2001:db8:60:1::a', host: '', why: '(sshd) Failed SSH login' }], kind: 'net6' };
      const EV11C = { t: N11 - 450, type: 'under_ban', cidr: '2001:db8:72::/48', ck: 'ban', cn: '2001:db8:72::/48', cm: 'all', tcp: '', udp: '', since: S11, n: 1, csfr: 0, cr_t: 0, cr_iv: 60, cdn: 1, cdn_s: 'www.site-c.example (other)', total: 1, ips: [{ ip: '2001:db8:72:1::a', host: '', why: 'mod_security (id:2008) triggered' }], kind: 'net6' };
      const LK11 = Object.assign({}, V6B, { ip: A11, deny: '', temp: '', wl: '', lig: '', wfull: 0, st: { e: 'ban', k: [{ t: 'cl', a: 'oracle', m: 'all', end: 0 }] },
        lvs: { '2001:db8:70:1::/64': { e: 'ban', k: [{ t: 'cl', a: 'oracle', m: 'all', end: 0 }] }, '2001:db8:70::/56': { e: 'ban', k: [{ t: 'cl', a: 'oracle', m: 'all', end: 0 }] }, '2001:db8:70::/48': { e: 'ban', k: [{ t: 'cl', a: 'oracle', m: 'all', end: 0 }] } },
        covers: [{ kind: 'cloud', what: 'oracle', mode: 'all', tcp: '', udp: '' }], ign6: null });
      const r11 = async (route) => { const pd = route.request().postData() || '', pdd = decodeURIComponent(pd.replace(/\+/g, ' '));
        const ip = (/(?:^|&)ip=([^&]+)/.exec(pdd) || [])[1] || '';
        if (/^a=lookup/.test(pd) && ip === A11) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(LK11) });
        const st = /^a=status(&|$)/.test(pd), ev = /^a=events(&|$)/.test(pd) && /(^|&)m=latest(&|$)/.test(pd) && !/(^|&)q=/.test(pd);
        if (!st && !ev) return route.fallback();
        let r; try { r = await route.fetch(); } catch (e) { return; }
        let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok && st) { j.v6 = j.v6 || { csf6: 1, n: 0, rows: [], inc: [] }; j.v6.csf6 = 1; j.v6.rv = RV11; }
        if (j && j.ok && ev) j.events = (j.events || []).concat([EV11, EV11C]);
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
      await page.route('**/api.php', r11);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
      await page.waitForSelector('#ag-lb-rv .ag-item[data-row="' + R11 + '"]', { timeout: 30000 }).catch(() => {});
      const ub11 = await page.evaluate((L) => L.map(a => { const r = document.querySelector('#ag-lb-rv .ag-item[data-row="' + a + '"]'); if (!r) return { a };
        const p = r.querySelector('.ag-td-state [data-st]');
        return { a, fam: r.getAttribute('data-fam'), st: p ? p.getAttribute('data-st') : '', pill: p ? p.textContent.trim() : '', why: ((r.querySelector('.ag-td-why') || {}).innerText || '').replace(/\s+/g, ' '),
          note: ((r.querySelector('.ag-tr-note') || {}).innerText || '').replace(/\s+/g, ' ') }; }), [R11, A11]);
      check('Kontrol edilecekler · IPv6 ban altında ihlal: aralık ve adres satırı koyu rozetle (leak, "Ban altında ihlal"), neden IP sayısı + servis, notta kapsamanın adı · kuralı · başlangıcı ve düşme sözü',
        ub11.every(x => x.fam === '6' && x.st === 'leak' && x.pill === 'Ban altında ihlal' && /1 IP/.test(x.why) && /SSH/.test(x.why) && /tarihinden beri yürürlükte/.test(x.note)) &&
        /aralık banı 2001:db8:60::\/48/.test(ub11[0].note) && /kiralık liste Oracle Cloud · her şey kapalı/.test(ub11[1].note), JSON.stringify(ub11));
      const uc11 = await page.evaluate((a) => { const r = document.querySelector('#ag-lb-rv .ag-item[data-row="' + a + '"]'), p = r && r.querySelector('.ag-td-state [data-st]');
        return r ? { st: p ? p.getAttribute('data-st') : '', pill: p ? p.textContent.trim() : '', note: ((r.querySelector('.ag-tr-note') || {}).innerText || '').replace(/\s+/g, ' ') } : null; }, C11);
      check('Kontrol edilecekler · IPv6 CDN arkasından gelen: ayrı bulgu adı, amber rozet (leak değil), notta CDN sebebi', !!uc11 && uc11.pill === 'CDN arkasından gelen' && uc11.st === 'warn' && /CDN arkasında/.test(uc11.note), JSON.stringify(uc11));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ub-genel', w); await shot('ipv6-ub-genel-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      const k11 = await v6ac(A11);
      const kf11 = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        return Array.from(d.querySelectorAll('.ag-fact')).filter(x => /kontrol/i.test((x.querySelector('.ag-fact-l') || {}).textContent || '')).map(x => x.innerText.replace(/\s+/g, ' '))[0] || ''; });
      check('IPv6 adres kartı · Kontrol edilecekler kaydı (ban altında ihlal): kapsamanın adı ve başlangıcı, düşme sözü (IPv4 kartının bileşeni)',
        !!k11 && /Ban altında ihlal/.test(kf11 || '') && /kiralık liste Oracle Cloud/.test(kf11 || '') && /listeden/i.test(kf11 || ''), JSON.stringify({ kf11 }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ub-kart', w); await shot('ipv6-ub-kart-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      if (await tik(page, '.ag-tabs [data-tab="history"]')) await sakin(page);
      await page.waitForFunction((u) => ((document.querySelector('#ag-events') || {}).innerText || '').indexOf(u) >= 0, R11, { timeout: 30000 }).catch(() => {});
      const e11 = await page.evaluate((a) => { const x = Array.from(document.querySelectorAll('#ag-events .ag-ev')).find(r => { const s = r.querySelector('.ag-ev-t .ag-cidr'); return s && s.textContent.trim() === a; });
        const p = x && x.querySelector('.ag-ev-t .ag-pill'); return x ? { p: p ? p.textContent.trim() : '', st: p ? p.getAttribute('data-st') : '', d: ((x.querySelector('.ag-ev-d') || {}).textContent || '').trim() } : null; }, R11);
      check('Geçmiş · IPv6 ban altında ihlal olayı rozetiyle (leak) ve ayrıntıda kapatan aralık banıyla', !!e11 && e11.p === 'Ban altında ihlal' && e11.st === 'leak' && /aralık banı 2001:db8:60::\/48/.test(e11.d), JSON.stringify(e11));
      // CDN arkasından gelen olay (H51): rozeti kendi adıyla ve amber; Geçmiş süzgeci "ubc" onu gösterir, "ub" göstermez
      const ec11 = await page.evaluate(() => { const x = Array.from(document.querySelectorAll('#ag-events .ag-ev')).find(r => { const s = r.querySelector('.ag-ev-t .ag-cidr'); return s && s.textContent.trim() === '2001:db8:72::/48'; });
        const p = x && x.querySelector('.ag-ev-t .ag-pill'); return x ? { p: p ? p.textContent.trim() : '', st: p ? p.getAttribute('data-st') : '', chip: !!document.querySelector('[data-act="ef"][data-f="ubc"]') } : null; });
      let ecf = null;
      if (ec11 && ec11.chip) {
        await tik(page, '[data-act="ef"][data-f="ubc"]'); await page.waitForTimeout(400);
        ecf = await page.evaluate(() => Array.from(document.querySelectorAll('#ag-events .ag-ev')).map(r => ((r.querySelector('.ag-ev-t .ag-pill') || {}).textContent || '').trim()).filter(Boolean));
        await tik(page, '[data-act="ef"][data-f="ub"]'); await page.waitForTimeout(400);
        ecf = { ubc: ecf, ub: await page.evaluate(() => Array.from(document.querySelectorAll('#ag-events .ag-ev')).map(r => ((r.querySelector('.ag-ev-t .ag-pill') || {}).textContent || '').trim()).filter(Boolean)) };
        await tik(page, '[data-act="ef"][data-f="all"]'); await page.waitForTimeout(400);
      }
      check('Geçmiş · CDN arkasından gelen olay kendi adıyla (amber); süzgeci "ubc" yalnız onu, "ub" onsuz gösterir',
        !!ec11 && ec11.p === 'CDN arkasından gelen' && ec11.st === 'warn' && !!ecf && ecf.ubc.length >= 1 && ecf.ubc.every(x => x === 'CDN arkasından gelen') && ecf.ub.indexOf('CDN arkasından gelen') < 0 && ecf.ub.length >= 1,
        JSON.stringify({ ec11, ecf }));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ub-gecmis', w); await shot('ipv6-ub-gecmis-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      if (await tik(page, '.ag-tabs [data-tab="overview"]')) await sakin(page);
      await page.unroute('**/api.php', r11);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    }
    // KİRALIK LİSTE / SAĞLAYICI KURALININ IPv6 İKİZİ (1.19.14, V8a): IPv6 adres kartının "Üst seviyeler" tablosunda ve aralık kartında kapsayan
    // kiralık liste / sağlayıcı satırları IPv4 kartının satırıyla (Kiralık liste · ad · "bu IP listede · kural", Sağlayıcı · AS · "sağlayıcı banı ·
    // kural" + sağlayıcının eylemleri), Şu an çipi kapsayan listeyi adıyla söyler. Veri motorun gerçek cevabının biçimiyle (durum tablosu v8a kökü)
    {
      const A10 = '2001:db8:70::1', R10 = '2001:db8:70::/48';
      const CV10 = [{ kind: 'cloud', what: 'oracle', mode: 'all', tcp: '', udp: '' }, { kind: 'ccport', what: 'AS64777', tcp: '22', udp: '', exc: 1 }];
      const K10 = [{ t: 'cl', a: 'oracle', m: 'all', end: 0 }, { t: 'asn', a: 'AS64777', m: 'ports', tcp: 'exc:22', udp: 'exc:', end: 0 }];
      const LK10 = Object.assign({}, V6B, { ip: A10, deny: '', temp: '', wl: '', lig: '', wfull: 0, st: { e: 'ban', k: K10 }, covers: CV10,
        lvs: { '2001:db8:70::/64': { e: 'ban', k: K10 }, '2001:db8:70::/56': { e: 'ban', k: K10 }, [R10]: { e: 'ban', k: K10 } } });
      const LR10 = { ok: true, ip: R10, fam: 6, bits: 48, self: false, deny: '', temp: '', wl: '', wfull: 0, lig: '', st: { e: 'ban', k: K10 }, own: [], cov: [], in: [], in_n: 0, csf6: 1, ign6: null, covers: CV10 };
      const r10 = async (route) => { const pd = route.request().postData() || '', pdd = decodeURIComponent(pd.replace(/\+/g, ' '));
        const ip = (/(?:^|&)ip=([^&]+)/.exec(pdd) || [])[1] || '';
        if (/^a=lookup/.test(pd) && ip === A10) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(LK10) });
        if (/^a=lookup/.test(pd) && ip === R10) return route.fulfill({ contentType: 'application/json', body: JSON.stringify(LR10) });
        return route.fallback(); };
      await page.route('**/api.php', r10);
      const k10 = await v6ac(A10);
      const g10 = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        const R = Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).filter(tr => /^(Kiralık liste|Sağlayıcı)$/.test(tr.cells[0].textContent.trim()));
        return R.map(tr => ({ l: tr.cells[0].textContent.trim(), n: tr.cells[1].textContent.replace(/\s+/g, ' ').trim(), s: (tr.cells[2].querySelector('.ag-lv-st') || {}).textContent || '',
          st: (tr.cells[2].querySelector('[data-st]') || { getAttribute() { return ''; } }).getAttribute('data-st') || '', acts: Array.from(tr.querySelectorAll('[data-act]')).map(b => b.getAttribute('data-act')).join(',') })); });
      check('IPv6 adres kartı · kiralık liste / sağlayıcı kuralı: Üst seviyeler tablosunda birimlerden sonra IPv4 kartının satırıyla (ad, kural sözü, eylem); Şu an çipi kapsayan listeyi adıyla söyler',
        !!k10 && !!g10 && g10.length === 2 && g10[0].l === 'Kiralık liste' && /Oracle Cloud/.test(g10[0].n) && /bu IP listede · her şey kapalı/.test(g10[0].s) && g10[0].acts === 'tab' &&
        g10[1].l === 'Sağlayıcı' && /AS64777/.test(g10[1].n) && /sağlayıcı banı · her şey kapalı, açık: SSH/.test(g10[1].s) && g10[1].st === 'part' && /^asn/.test(g10[1].acts) &&
        k10.rows.slice(0, 3).map(r => r.l).join() === 'Blok,Site,Ağ' && k10.chipSt === 'perm' && /Oracle Cloud/.test(k10.chip), JSON.stringify({ chip: k10 && k10.chip, chipSt: k10 && k10.chipSt, g10 }));
      // 1.19.15: aynı bilgi bir kez — birim satırları kapsayan liste / sağlayıcı kuralını yinelemez (IPv4 kartının "… banının içinde" sözü; kuralın
      // kendisi kendi satırında); kiralık listenin "her şey" kuralı Banla'yı ne adreste ne birimde gizler (IPv4 kartının ölçütü: fullCovK)
      const u10 = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-fam="6"]'); if (!d) return null;
        const R = Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).filter(tr => /^(Blok|Site|Ağ)$/.test(tr.cells[0].textContent.trim()));
        return { rows: R.map(tr => ({ s: tr.cells[2].innerText.replace(/\s+/g, ' '), acts: Array.from(tr.querySelectorAll('[data-act]')).map(b => b.getAttribute('data-act')).join(',') })),
          ban1: !!d.querySelector('[data-dr="ban1"]'), rule: (d.innerText.match(/her şey kapalı/g) || []).length }; });
      check('IPv6 adres kartı · birim satırları kapsayan liste / sağlayıcı kuralını yinelemez ("… banının içinde", kısmi kuralda "kısmi banlı · …"), kural yalnız kendi satırında; kiralık listenin "her şey" kuralı adresin ve birimlerin Banla düğmesini gizlemez (IPv4 kartı gibi)',
        !!u10 && u10.rows.length === 3 && u10.rows.every(r => /Oracle Cloud banının içinde/.test(r.s) && /kısmi banlı · sağlayıcı banı AS64777/.test(r.s) && !/her şey kapalı/.test(r.s) && /(^|,)ban6(,|$)/.test(r.acts)) && u10.ban1, JSON.stringify(u10));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-kart-liste', w); await shot('ipv6-kart-liste-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate((x) => { const l = document.querySelector('.ag-drawer[data-fam="6"] .ag-lv-t .ag-cidr[data-ip="' + x + '"]'); if (l) l.click(); }, R10);
      await page.waitForFunction((x) => { const d = document.querySelector('.ag-drawer[data-v6r="1"]'); return d && !d.querySelector('.ag-skel') && (d.querySelector('h3') || {}).textContent === x; }, R10, { timeout: 30000 }).catch(() => {});
      const rr10 = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-v6r="1"]'); if (!d) return null;
        return Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).map(tr => tr.cells[0].textContent.trim() + ' | ' + tr.cells[1].textContent.replace(/\s+/g, ' ').trim() + ' | ' + ((tr.cells[2].querySelector('.ag-lv-st') || {}).textContent || '')); });
      check('IPv6 aralık kartı · kiralık liste / sağlayıcı kuralı: Üst seviyeler başlığı altında aynı satırlar ("bu aralık listede")',
        !!rr10 && rr10.length === 2 && /^Kiralık liste \| Oracle Cloud \| bu aralık listede · her şey kapalı$/.test(rr10[0]) && /^Sağlayıcı \| .*AS64777/.test(rr10[1]), JSON.stringify(rr10));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-aralik-liste', w); await shot('ipv6-aralik-liste-' + w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { document.querySelectorAll('.ag-drawer [data-dr="x"]').forEach(x => x.click()); });
      await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      await page.unroute('**/api.php', r10);
    }
    // 1.19.15: EN UZUN IPv6 YAZIMI (39 karakter, sıfırsız sekiz grup) Aktif banlar'ın adres sütununda 1280 ve 390 px'te: kesilmez, satırdan
    // taşmaz, tek parça (adres bölünmez kuralı). Önce yalnız kısa test adresleri vardı, uzun adres hiç ölçülmemişti
    {
      const LA = 'abcd:ef01:2345:6789:abcd:ef01:2345:6789', LN = Math.floor(Date.now() / 1000);
      const LROW = { t: 'ip', a: LA, m: 'all', end: 0, src: '', cm: 'csf_autogroup: elle tekil ban (root) - do not delete - Sun Dec 20 18:13:09 2026', k: 'manual', ts: LN + 60 };
      const rL = async (route) => { const pd = route.request().postData() || ''; if (!/^a=status(&|$)/.test(pd)) return route.fallback();
        let r; try { r = await route.fetch(); } catch (e) { return; } let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok) { j.v6 = j.v6 || { csf6: 1, n: 0, rows: [], inc: [] }; j.v6.csf6 = 1; j.v6.rows = (j.v6.rows || []).concat([LROW]); j.v6.n = j.v6.rows.length; }
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
      await page.route('**/api.php', rL);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
      await page.waitForSelector('#ag-sec-groups .ag-item[data-row="' + LA + '"]', { timeout: 30000 }).catch(() => {});
      for (const w of [1280, 390]) {
        await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300);
        const m = await page.evaluate((a) => { const r = document.querySelector('#ag-sec-groups .ag-item[data-row="' + a + '"]'); if (!r) return null;
          const l = r.querySelector('.ag-td-main .ag-cidr'), td = r.querySelector('.ag-td-main'); if (!l || !td) return { yok: 1 };
          const lr = l.getBoundingClientRect(), tr = td.getBoundingClientRect(), ir = r.getBoundingClientRect(), cs = getComputedStyle(l), lh = parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.3;
          return { txt: l.textContent, lw: Math.round(lr.width), tdw: Math.round(tr.width), over: Math.round(lr.right - tr.right), overRow: Math.round(lr.right - ir.right), h: Math.round(lr.height), lh: Math.round(lh), sw: l.scrollWidth, cw: l.clientWidth, ell: cs.textOverflow }; }, LA);
        console.log('  ölçüm uzun IPv6 adresi ' + w + ' px: ' + JSON.stringify(m));
        check('IPv6 uzun adres (39 karakter) Aktif banlar adres sütununa sığar (' + w + ' px): kesilmez, hücreden ve satırdan taşmaz, tek satır', !!m && m.txt === LA && m.over <= 1 && m.overRow <= 1 && m.sw <= m.cw + 1 && m.h < 1.8 * m.lh, JSON.stringify(m));
        await layoutChecks(page, 'ipv6-uzun-adres', w); await shot('ipv6-uzun-adres-' + w);
      }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.unroute('**/api.php', rL);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    }
    // H42 (1.19.24): eski otomatik IPv6 aralık banı (motorun "old"u, blk_old6) IPv4 satırıyla AYNI süzgeç çipine, sayıya ve "eski banları
    // kaldır" çubuğuna girer (önce panel IPv6 satırının old'unu okumuyor, çubuk yalnız IPv4 gruplarını sayıyordu). Eski panelle düşer
    {
      const OA = '2001:db8:4242::/64', ON = Math.floor(Date.now() / 1000);
      const OROW = { t: 'cidr', a: OA, m: 'all', end: 0, src: '', cm: 'Auto-grouped /64: 3 tekil ban - kalıcı ban - Sun Dec 20 18:13:09 2025', k: 'auto', ts: ON - 400 * 86400, old: true };
      // eski olmayan bir satır daha: çip, süzgeç listenin tamamına eşitken gizlenir (Tümü ile aynı)
      const NROW = { t: 'cidr', a: '2001:db8:4243::/64', m: 'all', end: 0, src: '', cm: 'Auto-grouped /64: 3 tekil ban - kalıcı ban - Sun Dec 20 18:13:09 2026', k: 'auto', ts: ON - 86400 };
      const rO = async (route) => { const pd = route.request().postData() || ''; if (!/^a=status(&|$)/.test(pd)) return route.fallback();
        let r; try { r = await route.fetch(); } catch (e) { return; } let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok) { j.v6 = j.v6 || { csf6: 1, n: 0, rows: [], inc: [] }; j.v6.csf6 = 1; j.v6.rows = (j.v6.rows || []).filter(x => x.a !== OA && x.a !== NROW.a).concat([OROW, NROW]); j.v6.n = j.v6.rows.length; j.expire = { days: 365, auto: false }; }
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
      await page.route('**/api.php', rO);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
      await page.waitForSelector('#ag-sec-groups .ag-item[data-row="' + OA + '"]', { timeout: 30000 }).catch(() => {});
      await page.evaluate(() => { const c = document.querySelector('#ag-sec-groups [data-act="gf"][data-f="old"]'); if (c) c.click(); });
      await page.waitForSelector('#ag-sec-groups .ag-oldbar', { timeout: 10000 }).catch(() => {});
      for (const w of [1280, 390]) {
        await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300);
        const o = await page.evaluate((a) => { const s = document.querySelector('#ag-sec-groups'); if (!s) return null;
          const chip = s.querySelector('[data-act="gf"][data-f="old"]'), bar = s.querySelector('.ag-oldbar [data-act="expireall"]');
          const rows = [...s.querySelectorAll('#ag-lb-g .ag-item')].map(x => x.getAttribute('data-row'));
          return { chip: chip ? chip.textContent : null, on: !!(chip && chip.classList.contains('on')), n: bar ? +bar.getAttribute('data-n') : null, rows: rows, has: rows.indexOf(a) >= 0 }; }, OA);
        check('H42 eski IPv6 aralık banı "Eski" süzgecinde, sayısı çubukta ve çipte (' + w + ' px)', !!o && o.on && o.has && o.n >= 1 && o.n === o.rows.length && new RegExp(String(o.n) + '$').test(o.chip || ''), JSON.stringify(o));
        await layoutChecks(page, 'ipv6-eski-ban', w); await shot('ipv6-eski-ban-' + w);
      }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => { const c = document.querySelector('#ag-sec-groups [data-act="gf"][data-f="all"]'); if (c) c.click(); });
      await page.unroute('**/api.php', rO);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    }
    // H33 (1.19.19): IPv6 kapısı açıkken motor boş kural takımını health.fam'da verir ("6", "4 6"); güvenlik duvarı çipinin ipucu ve tur
    // kartının alt sözü hangi takımın (iptables / ip6tables) boş olduğunu söyler — tek söz (csfTxt). fam yokken önceki söz
    for (const fam of ['6', '4 6']) {
      const rH = async (route) => { const pd = route.request().postData() || ''; if (!/^a=status(&|$)/.test(pd)) return route.fallback();
        let r; try { r = await route.fetch(); } catch (e) { return; } let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
        if (j && j.ok) j.health = { csf: 'norules', lfd: 'ok', lfd_age: 600, fam: fam };
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
      await page.route('**/api.php', rH);
      await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
      const want = fam === '6' ? "CSF'in IPv6 kuralları (ip6tables) yüklü değil: IPv6 banları uygulanmıyor" : 'CSF kuralları yüklü değil (IPv4 ve IPv6)';
      for (const w of [1280, 390]) {
        await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300);
        // çipin ipucu (bandın alt sözü aşağıdaki H35 bloğunda)
        const hz = await page.evaluate(() => ({ tips: [...document.querySelectorAll('.ag-hc')].map(x => x.title), band: (document.querySelector('.ag-band b') || {}).textContent || '' }));
        check('H33 güvenlik duvarı sözü boş takımı anar (fam ' + fam + ', ' + w + ' px): güvenlik duvarı çipinin ipucu', hz.tips.indexOf(want) >= 0, JSON.stringify(hz));
        await layoutChecks(page, 'fw-fam-' + fam.replace(/\s/g, ''), w); await shot('fw-fam-' + fam.replace(/\s/g, '') + '-' + w);
      }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.unroute('**/api.php', rH);
    }
    // H35 (1.19.20): bandın başlığı ve alt sözü tek öncelik listesinden — güvenlik duvarı (CSF, sonra lfd) > turlar. Güvenlik duvarı sorunu
    // varken crontab satırı da yoksa (cron_interval 0) alt söz güvenlik duvarını söyler; cron sözü çipinde kalır. Önce başlık güvenlik
    // duvarı, alt söz yalnız cron'du (eski panelle düşer)
    {
      const CR = "Crontab'";
      const H35 = [
        { h: { csf: 'norules', lfd: 'ok', lfd_age: 600, fam: '6' }, sub: "CSF'in IPv6 kuralları (ip6tables) yüklü değil: IPv6 banları uygulanmıyor", ad: 'csf' },
        { h: { csf: 'ok', lfd: 'down', lfd_age: 0 }, sub: 'lfd çalışmıyor: yeni ban gelmez', ad: 'lfd' },
        { h: { csf: 'testing', lfd: 'down', lfd_age: 0 }, sub: 'CSF test modunda (TESTING = 1) · lfd çalışmıyor: yeni ban gelmez', ad: 'test-lfd' }
      ];
      for (const c of H35) {
        const rB = async (route) => { const pd = route.request().postData() || ''; if (!/^a=status(&|$)/.test(pd)) return route.fallback();
          let r; try { r = await route.fetch(); } catch (e) { return; } let j = null; try { j = await r.json(); } catch (e) { return route.fulfill({ response: r }); }
          if (j && j.ok) { j.health = c.h; j.cron_interval = 0; j.enabled = true; j.running = false; }
          return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
        await page.route('**/api.php', rB);
        await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
        for (const w of [1280, 390]) {
          await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300);
          const bz = await page.evaluate(() => { const s = document.querySelector('.ag-band-s > div'); if (!s) return null;
            const ch = [...s.querySelectorAll('.ag-hc')].map(x => ({ t: x.textContent, c: x.className, tip: x.title }));
            return { b: (s.querySelector('b') || {}).textContent || '', sub: (s.querySelector(':scope > span') || {}).textContent || '', ch }; });
          const cron = bz && bz.ch.filter(x => x.tip.indexOf(CR) === 0);
          check('H35 bandın alt sözü güvenlik duvarını söyler, crontab satırı yokken de (' + c.ad + ', ' + w + ' px): başlık ile alt söz aynı sorundan, cron çipte (uyarı)',
            !!bz && bz.b === 'Güvenlik duvarında sorun var' && bz.sub === c.sub && cron.length === 1 && / warn/.test(' ' + cron[0].c), JSON.stringify(bz));
          await layoutChecks(page, 'band-h35-' + c.ad, w); await shot('band-h35-' + c.ad + '-' + w);
        }
        await page.setViewportSize({ width: 1280, height: 900 });
        await page.unroute('**/api.php', rB);
      }
    }
    await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    // CSF'te IPV6 kapalı: csf.deny / csf.allow satırı kural değildir (ölçüldü, CSF 16.33) → listelerde yok; geçici liste kalır, eylem yok.
    // 1.19.10: aynı yüklemede satır sınırı aşılmış (v6.n satırlardan çok) → Aktif banlar listenin altında "ilk N" sözü bir kez
    V6CSF = 0; V6N = 600; await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
    const vl0 = await v6l(), m0 = await mOf('2001:db8:6::8');
    check('IPv6 satırları · sınır sözü: v6 toplamı satırlardan çokken Aktif banlar\'da listenin altında bir kez "ilk N tanesi gösteriliyor (toplam M)"',
      !!vl0.cap && vl0.cap.n === 1 && vl0.cap.sec && vl0.cap.txt === 'IPv6 satırlarından ilk 14 tanesi gösteriliyor (toplam 600).', JSON.stringify({ cap: vl0.cap }));
    check('IPv6 satırları · CSF\'te IPV6 kapalı: dosya satırları listelerde yok, geçici ban ve geçici izin var; menüde yalnız IP kartı',
      JSON.stringify(six(vl0.g)) === JSON.stringify(['2001:db8:6::8', '2001:db8:7::/64']) && JSON.stringify(six(vl0.a)) === JSON.stringify(['2001:db8:9::1']) && m0 === 'ipcard' &&
      tot(vl0.g.n) === vl0.g.ord.length && tot(vl0.g.n) === +String(vl0.kpi).replace(/\D/g, ''), JSON.stringify({ g: six(vl0.g), a: six(vl0.a), m0, n: vl0.g && vl0.g.n, kpi: vl0.kpi }));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ipv6-ana-liste-kapali', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    V6CSF = 1; V6N = 0; await page.evaluate(() => { localStorage.removeItem('ag-pg'); });
    await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
  }
  // Kontrol edilecekler satırları çoğunlukla aralık (aralık kartı açılır); tek IP banı IP sorgula'dan banlı olmayan bir IP'de sınanır
  if (!ipBanSinandi && await page.$('#ag-lk-ip')) {
    await page.fill('#ag-lk-ip', '198.51.100.77'); await page.press('#ag-lk-ip', 'Enter');
    await page.waitForFunction(() => { const d = document.querySelector('.ag-drawer'); return d && d.innerText.length > 40 && !d.querySelector('.ag-spin'); }, null, { timeout: 20000 }).catch(() => {});
    const var1 = !!(await page.$('.ag-drawer [data-dr="ban1"]'));
    check('tek IP banı: banlı olmayan IP\'nin kartında "IP\'yi banla" var', var1);
    // IP kartının düzeni: Bu IP · Üst seviyeler (tablo: blok, ağ… her seviyenin aralığı tıklanır, ban düğmesi kendi satırında) · Kim;
    // eski "Bloğun durumu" paragrafı ve kapsayan banların karışık listesi yok
    const kd = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); if (!d) return null;
      // "Şu an" başlığı durum çipini taşır (1.16.55): bölümün adı çipin etiketi
      const sec = Array.from(d.querySelectorAll('.ag-dr-sec')).map(x => (x.querySelector('.ag-now-l') || x).textContent.trim());
      const rows = Array.from(d.querySelectorAll('.ag-lv-t tbody tr')).map(tr => ({ l: tr.cells[0].textContent.trim(), c: !!tr.cells[1].querySelector('[data-ip]'), b: Array.from(tr.querySelectorAll('[data-act]')).map(b => b.getAttribute('data-act')).join(','), x: tr.cells[2].textContent }));
      return { sec, rows, chip: !!d.querySelector('.ag-dr-sec-now .ag-pill'), eski: /Bloğun durumu|Bu IP'yi kapsayan banlar/.test(d.innerText), th: d.querySelectorAll('.ag-lv-t thead th').length }; });
    const r24 = kd && kd.rows.filter(r => r.l === 'Blok')[0], r16 = kd && kd.rows.filter(r => r.l === 'Ağ')[0];
    // Faz B kart bölüm sırası (drSecs): Şu an → Açık bulgular → Kapsayanlar ve kurallar (üst seviyeler tablosu burada) → Geçmiş →
    // Etkisini ölç → Kim; boş bölüm yok. Önce "Bu IP · Üst seviyeler · Kim"
    const ORD = ['Şu an', 'Açık bulgular', 'Kapsayanlar ve kurallar', 'Geçmiş', 'Etkisini ölç', 'Kim'];
    const ix = kd ? kd.sec.map(s => ORD.indexOf(s)) : [];
    check('IP kartı düzeni: bölümler ortak sırada (Şu an ilk, Kapsayanlar ve kurallar, Kim); tabloda Blok ve Ağ satırı, aralık tıklanır, Bloğu / Ağı banla kendi satırında; eski bölümler yok',
      !!kd && ix[0] === 0 && ix.every((v, i) => v >= 0 && (i === 0 || v > ix[i - 1])) && ix.indexOf(2) > 0 && ix.indexOf(5) > 0 && kd.th === 3 &&
      !!r24 && r24.c && r24.b === 'ban24' && !!r16 && r16.c && r16.b === 'ban16' && !kd.eski && kd.chip, JSON.stringify(kd));
    // seviye satırının sayımı her seviyede aynı çiziciden (lvPaths): her etkin yol kendi sayısı / eşiğiyle, sonuca göre gruplu; sıfır
    // sayaç yazılmaz; üst seviyede alt birim yolun yanında. Önce üst seviyeler yalnız tek yolu yazıyordu
    check('IP kartı seviye satırı: blokta her etkin yol kendi sayımıyla, sonuca göre gruplu (sıfır sayaçlı yol yazılmaz)',
      !!r24 && KB.test(r24.x) && !/Aynı anda geçici tekil ban/.test(r24.x), r24 && r24.x);
    check('IP kartı seviye satırı: ağda da aynı çizici — iki yol ayrı ayrı, alt birim sayısıyla (önce yalnız tek yol yazılıyordu)',
      !!r16 && /Kalıcı tekil ban\s*3 \/ 4\s*2 \/ 2\s*kalıcı banlar/.test(r16.x) && /Tekil ban \(kalıcı ve geçici birlikte\)\s*3 \/ 5\s*2 \/ 2\s*bildirir/.test(r16.x) && (r16.x.match(/sağlayıcı başına/g) || []).length === 1, r16 && r16.x);
    // /16'dan geniş duyurulan aralık (/12) da banlanabilir: satırı ağın altında, kendi düğmesiyle (önce düğme yoktu; kullanıcı sordu)
    const rpw = kd && kd.rows.filter(r => r.l === 'Duyurulan aralık')[0];
    check('IP kartı: /16\'dan geniş duyurulan aralık satırında ban düğmesi (banpfx)', !!rpw && rpw.c && rpw.b === 'banpfx', JSON.stringify(rpw));
    // düğmenin açtığı pencere aynı aralığı söyler (1.15.88 ilk hâlinde "198.48.0.0/12.0/24 … bloktaki 256 adres" diyordu; canlıda görüldü).
    // Onaylanmaz, Vazgeç
    if (rpw) {
      await page.click('.ag-drawer .ag-lv-t [data-act="banpfx"]'); await page.waitForSelector('.ag-modal', { timeout: 15000 }).catch(() => {});
      const mt = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText : ''; });
      check('IP kartı: /12 ban penceresi aralığın kendisini söyler (/24 değil, birkaç ağın tamamı)', /198\.48\.0\.0\/12 /.test(mt) && !/\/12\.0\/24|256/.test(mt) && /16 ağ|16 whole/.test(mt), mt.slice(0, 160));
      await tik(page, '.ag-modal [data-m="no"]'); await page.waitForTimeout(400);
    }
    // telefonlar 320–390 arası (büyük yazı boyutu da dar genişlik gibi davranır): kart her birinde yatay kaymamalı
    for (const w of [1280, 390, 360, 320]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ip-karti', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    // IP kartında Etkisini ölç (1.15.129): sağlayıcıdaki aynı ölçüm, anahtar net:IP/32; yalnız tıklanınca, kart açık kalır, sonuç kartın
    // kutusunda; metinler adresin diliyle (sağlayıcı / liste sözü ve "Her şey ile banlarsanız" sorusu yok). Cevap taklit
    {
      let webYok = false;   // ikinci ölçüm: web'e istek yok, yalnız gelen posta (1.16.60)
      const imr = async route => { const pd = route.request().postData() || '';
        if (!/^a=asn_impact/.test(pd) || !/asn=net%3A/.test(pd) || /states=/.test(pd)) return route.fallback();
        if (webYok) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, total: 0, ips: 0, ok2xx: 0, areq: 0, aips: 0, codes: {},
          ocodes: {}, posts: [], bots: [], sites: [], fails: [], afails: [], cloud: { web: false, lists: '', req: 0, ips: 0 }, cdn: { req: 0 }, crawl: { bots: [] },
          after: { web: 0, since: 0, req: 0 }, open: { req: 0, ips: 0, ok: 0, codes: {}, last: '', pt: {}, top: [] }, ban: '',
          svcs: { mailin: { n: 3, ok: 2, ips: 1, oips: 1, al: 0, top: [['sender.test > shop.test', 3, 2]], ex: [['198.51.100.77', 3, 2, null]] } } }) });
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, total: 4, ips: 1, ok2xx: 3, areq: 0, aips: 0, codes: { 200: 3, 404: 1 },
          ocodes: { 200: 3, 404: 1 }, posts: [], bots: [], sites: [['shop.test', 3, 0, '', '']], fails: [['404 · shop.test · GET /.env', 1, 0, '', '198.51.100.77']], afails: [],
          cloud: { web: false, lists: '', req: 0, ips: 0 }, cdn: { req: 0 }, crawl: { bots: [] }, after: { web: 0, since: 0, req: 0 },
          open: { req: 4, ips: 1, ok: 3, codes: { 200: 3, 404: 1 }, last: '', pt: { 443: 4 }, top: [['198.51.100.77', 4, 3, 'shop.test · GET /', '']] }, ban: '',
          // web dışı servisler (1.16.59, motor svc_impact): biri başarılı trafikli (gelen posta), biri yalnız hatalı (SSH)
          svcs: { mailin: { n: 3, ok: 2, ips: 1, oips: 1, al: 0, top: [['sender.test > shop.test', 3, 2]], ex: [['198.51.100.77', 3, 2, null]] },
            ssh: { n: 5, ok: 0, ips: 1, oips: 0, al: 0, top: [['root', 5, 0]], ex: [['198.51.100.77', 5, 0, null]] } } }) }); };
      await page.route('**/api.php', imr);
      const kb = await page.$('.ag-drawer [data-impbox="net:198.51.100.77/32"] [data-act="asnimpact"]');
      check('IP kartı: Etkisini ölç bölümü (anahtar net:IP/32, yalnız tıklanınca)', !!kb);
      if (kb) {
        await tik(page, '.ag-drawer [data-impbox="net:198.51.100.77/32"] [data-act="asnimpact"]');
        await page.waitForSelector('.ag-drawer [data-impbox] .ag-im-lead', { timeout: 10000 }).catch(() => {});
        const ki = await page.evaluate(() => { const b = document.querySelector('.ag-drawer [data-impbox]'); return { kart: !!document.querySelector('.ag-drawer'), t: b ? b.innerText.replace(/\s+/g, ' ') : '' }; });
        check('IP kartı Etkisini ölç: kart açık kalır, sonuç kartta; adresin metinleri (sağlayıcı / liste / "Her şey" yok)', ki.kart && /bu adresten|this address/.test(ki.t) && /198\.51\.100\.77/.test(ki.t) && !/sağlayıcı|provider|listenin|Her şey|Everything/i.test(ki.t), ki.t.slice(0, 300));
        // servis özeti (1.16.59): web dışı servisler de tek tabloda — servis başına satır, banın sonucu; trafiği olmayanlar tek notta;
        // ayrıntı servis adına tıklanınca (kimden → kime). Eski panel yalnız web gösteriyordu (kullanıcı: "posta, SSH hiç yok")
        const sv = await page.evaluate(() => { const b = document.querySelector('.ag-drawer [data-impbox] .ag-imsv'); if (!b) return null;
          return { satir: Array.from(b.querySelectorAll('tbody tr')).map(r => r.cells[0].innerText.trim() + '=' + r.cells[3].innerText.trim()),
            not: (b.nextElementSibling || {}).innerText || '', dt: !!document.querySelector('.ag-drawer #ag-imsv-mailin') }; });
        check('Etkisini ölç servis özeti: Web, gelen posta (başarılı trafik kesilir) ve SSH (yalnız hatalı) satırları; trafiği olmayanlar tek notta',
          !!sv && sv.satir.length === 3 && /^Web=/.test(sv.satir[0]) && /(Gelen posta|Incoming mail).*=(kesilir|cut): 2/.test(sv.satir[1]) && /SSH=(yalnız hatalı|failures only)/.test(sv.satir[2]) &&
          /FTP/.test(sv.not) && sv.dt, JSON.stringify(sv));
        await tik(page, '.ag-drawer .ag-imsv [data-act="imsv"][data-k="mailin"]').catch(() => {});
        const so = await page.evaluate(() => { const d = document.querySelector('.ag-drawer #ag-imsv-mailin'); return d ? { open: d.open, t: d.innerText.replace(/\s+/g, ' ') } : null; });
        check('Etkisini ölç servis özeti: servis adına tıklayınca ayrıntısı açılır (kimden → kime, adres)', !!so && so.open && /sender\.test → shop\.test/.test(so.t) && /198\.51\.100\.77/.test(so.t), JSON.stringify(so));
        for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ip-etki', w); await shot('ip-etki-' + w); }
        await page.setViewportSize({ width: 1280, height: 900 });
        await tik(page, '.ag-drawer [data-impbox] [data-act="asnimpact"][data-again]').catch(() => {});   // yeniden ölç: kart yine açık
        await page.waitForTimeout(600);
        check('IP kartı Etkisini ölç: Yeniden ölç kartı kapatmaz', !!(await page.$('.ag-drawer [data-impbox]')));
        // web'e istek yoksa Web yalnız tablonun "Trafik yok" satırında: ayrı Web başlığı ve "istek gelmemiş" cümlesi yinelenmez (1.16.60, canlıda
        // ikisi alt alta yazıyordu); ban denetimi yoksa Web başlığının altında söylenecek bir şey kalmaz
        webYok = true;
        await tik(page, '.ag-drawer [data-impbox] [data-act="asnimpact"][data-again]').catch(() => {});
        await page.waitForFunction(() => { const b = document.querySelector('.ag-drawer [data-impbox] .ag-imsv'); return b && b.querySelectorAll('tbody tr').length === 1; }, { timeout: 10000 }).catch(() => {});
        const wy = await page.evaluate(() => { const b = document.querySelector('.ag-drawer [data-impbox]'); if (!b) return null;
          return { h: Array.from(b.querySelectorAll('.ag-imsv-h')).map(x => x.innerText.trim()), lead: Array.from(b.querySelectorAll('.ag-im-lead')).map(x => x.innerText.trim()),
            not: ((b.querySelector('.ag-imsv') || {}).nextElementSibling || {}).innerText || '' }; });
        check('Etkisini ölç: web\'e istek yokken Web yalnız "Trafik yok" satırında (ayrı başlık ve "istek gelmemiş" cümlesi yok)',
          !!wy && !wy.h.includes('Web') && wy.lead.length === 0 && /Web/.test(wy.not), JSON.stringify(wy));
      }
      await page.unroute('**/api.php', imr);
    }
    if (var1) {
      await page.click('.ag-drawer [data-dr="ban1"]'); await page.waitForSelector('.ag-modal #ag-ttl', { timeout: 8000 }).catch(() => {});
      const ib = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null;
        const modes = Array.from(m.querySelectorAll('[data-mode]')).map(b => b.getAttribute('data-mode')).join(',');
        const ttlAll = m.querySelector('#ag-ttl').style.display !== 'none'; m.querySelector('[data-mode="svc"]').click();
        return { modes, ttlAll, ttlSvc: m.querySelector('#ag-ttl').style.display !== 'none', sure: m.querySelectorAll('[data-ttl]').length, cikis: !!m.querySelector('[data-svc="mout"]'),
          adlar: Array.from(m.querySelectorAll('[data-ttl]')).map(b => b.textContent.trim()) }; });
      check('tek IP banı: pencere kipleri "Her şey", "Seçilen servisler" ve "Seçilenler hariç" (1.16.23), süre yalnız "Her şey"de, giden servis yok', !!ib && ib.modes === 'all,svc,exc' && ib.ttlAll && !ib.ttlSvc && ib.sure === 5 && !ib.cikis, JSON.stringify(ib));
      check('tek IP banı: süre adlarında "0 dk / 0 min" yok, tam gün gün olarak', !!ib && !ib.adlar.some(a => /\b0[\s ](dk|min)\b/.test(a)) && ib.adlar.some(a => /^7[\s ](gün|d)$/.test(a)), ib ? ib.adlar.join(' | ') : '');
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ip-banla', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.keyboard.press('Escape'); await page.waitForTimeout(400);
    }
    // İzin ver (gerçek CSF'te uçtan uca): kartta "İzin ver…" → pencere (5 süre, ilki süresiz; not; geçersiz notta onay kapalı) → 1 sa +
    // not → kart yeniden açılır, "İzni kaldır" ve kalan süre → kaldır → yeniden "İzin ver…"
    const alw = await page.$('.ag-drawer [data-dr="allow1"]');
    check('izin: banlı / izinli olmayan IP\'nin kartında "İzin ver…" var', !!alw);
    if (alw) {
      await tik(page, '.ag-drawer [data-dr="allow1"]'); await page.waitForSelector('.ag-modal #ag-al-note', { timeout: 8000 }).catch(() => {});
      const am = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null;
        const n = m.querySelector('#ag-al-note'), ok = m.querySelector('[data-m="ok"]');
        n.value = 'a#b'; n.dispatchEvent(new Event('input', { bubbles: true })); const bad = ok.disabled;
        n.value = 'ofis'; n.dispatchEvent(new Event('input', { bubbles: true }));
        return { sure: Array.from(m.querySelectorAll('[data-ttl]')).map(b => b.textContent.trim()), bad, ok: !ok.disabled, d: (m.querySelector('#ag-ttl-d') || {}).textContent || '' }; });
      check('izin penceresi: 5 süre (ilki süresiz), açıklama, geçersiz notta onay kapalı, geçerlide açık', !!am && am.sure.length === 5 && /^(Süresiz|No end)$/.test(am.sure[0]) && am.bad && am.ok && am.d.length > 20, JSON.stringify(am));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'ip-izin', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      const akA = Date.now();
      await page.click('.ag-modal [data-ttl="3600"]'); await page.click('.ag-modal [data-m="ok"]');
      const akT0 = Date.now();
      await page.waitForSelector('.ag-drawer [data-dr="unallow1"]', { timeout: 60000 }).catch(() => {});
      const ak = await page.evaluate(() => { const d = document.querySelector('.ag-drawer'); return d ? { un: !!d.querySelector('[data-dr="unallow1"]'), txt: d.innerText,
        spin: !!d.querySelector('.ag-spin'), n: document.querySelectorAll('.ag-drawer').length, modal: (document.querySelector('.ag-modal') || {}).innerText || '' } : null; });
      const akOk = !!ak && ak.un && /csf\.tempallow/.test(ak.txt) && /(kaldı|left)/.test(ak.txt);
      // eylemden sonra yalnız açık kaynak ayrıntısı yeniden istenir (en çok bir --src-ips); önce önbellekteki bütün kaynaklar isteniyordu
      // (4 istek ~25 sn, kartın sorgusu arkalarında 48 sn'de gelmedi)
      const akSrc = API_LOG.filter(q => q._t0 >= akA && /^a=src_ips/.test(q.postData() || '')).length;
      check('eylemden sonra yalnız açık kaynak ayrıntısı yeniden istenir (en çok 1 src_ips)', akSrc <= 1, akSrc + ' istek');
      check('izin: onaydan sonra kart "İzni kaldır" ve geçici iznin kalan süresini gösterir', akOk, (ak ? ak.txt.slice(0, 400) : '') + (akOk ? '' : await taniDurum(page, akT0)));
      if (ak && ak.un) {
        await page.click('.ag-drawer [data-dr="unallow1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
        const unT0 = Date.now();
        await page.click('.ag-modal [data-m="ok"]');
        await page.waitForSelector('.ag-drawer [data-dr="allow1"]', { timeout: 60000 }).catch(() => {});
        const unOk = !!(await page.$('.ag-drawer [data-dr="allow1"]'));
        check('izin: İzni kaldır sonrası kart yeniden "İzin ver…" gösterir', unOk, unOk ? '' : await taniDurum(page, unT0));
      }
      // eylemden sonra kart sayfanın durumunu BEKLEMEDEN yenilenir (canlıda: ban bildirimi geldi, kart ~8 sn "açık" demeye devam etti), bekleme
      // kutusu kartın ÜSTÜNDE görünür (önce kartın arkasında kalıyordu: kart açıkken ekran boş bekliyordu) ve yenilenen karttaki bir sonraki
      // düğme beklemez (kartın verisi eylemden sonra alındı). Durum cevabı bilerek 8 sn, eylem 2 sn geciktirilir
      if (await page.$('.ag-drawer [data-dr="allow1"]')) {
        const yav = async route => { const pd = route.request().postData() || '';
          if (/^a=status(&|$)/.test(pd)) await new Promise(r => setTimeout(r, 8000));
          else if (/(^|&)name=allow1(&|$)/.test(pd)) await new Promise(r => setTimeout(r, 2000));
          return route.fallback(); };
        await page.route('**/api.php', yav);
        await tik(page, '.ag-drawer [data-dr="allow1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
        const evCevap = page.waitForResponse(r => /(^|&)name=allow1(&|$)/.test(r.request().postData() || ''), { timeout: 60000 }).catch(() => null);
        await page.click('.ag-modal [data-ttl="3600"]'); await page.click('.ag-modal [data-m="ok"]');
        const yT0 = Date.now(); await page.waitForTimeout(700);
        const ust = await page.evaluate(() => { const w = document.getElementById('ag-wait-l'), e = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
          return { var: !!w, ustte: !!(w && e && w.contains(e)), kart: !!document.querySelector('.ag-drawer'), en: e ? e.className : '' }; });
        check('eylem sürerken bekleme kutusu açık kartın üstünde görünür', ust.var && ust.ustte && ust.kart, JSON.stringify(ust));
        await evCevap; const yA = Date.now();
        const stCevap = page.waitForResponse(r => /^a=status(&|$)/.test(r.request().postData() || ''), { timeout: 60000 }).catch(() => null);
        // ölçüt sıra, süre değil (makine yükünde kartın sorgusu tek başına 7 sn'yi aşıyordu, 2026-12-06): kartın sorgusu eylem cevabından
        // hemen sonra gider (durumun 8 sn'lik cevabını beklemez) ve kart sonunda yenilenir. Eski panel sorguyu durum cevabından sonra gönderiyordu
        await page.waitForSelector('.ag-drawer [data-dr="unallow1"]', { timeout: 60000 }).catch(() => {});
        const yC = Date.now(), kartTaze = !!(await page.$('.ag-drawer [data-dr="unallow1"]'));
        const lkQ = API_LOG.find(q => q._t0 >= yA - 500 && /^a=lookup(&|$)/.test(q.postData() || '')), lkG = lkQ ? lkQ._t0 - yA : -1;
        check('eylemden sonra kart sayfanın durumunu beklemeden yenilenir (durum 8 sn gecikmeli)', kartTaze && lkQ && lkG < 4000,
          'eylem ' + (yA - yT0) + ' ms, kartın sorgusu ' + lkG + ' ms, kart ' + (yC - yA) + ' ms sonra' + (kartTaze ? '' : await taniDurum(page, yT0)));
        if (kartTaze) {                          // durum hâlâ beklenirken karttaki sonraki düğme pencereyi açar, "biraz bekleyin" demez
          const tn = (await page.evaluate(() => (window.__agToasts || []).length));
          await page.click('.ag-drawer [data-dr="unallow1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 4000 }).catch(() => {});
          const pen = !!(await page.$('.ag-modal [data-m="ok"]')), bek = await page.evaluate(n => (window.__agToasts || []).slice(n).join(' / '), tn);
          check('yenilenen karttaki sonraki düğme beklemez (kartın verisi eylemden sonra alındı)', pen && !/(Güncel durum alınıyor|Fetching the current status)/.test(bek), (pen ? 'pencere açıldı' : 'pencere yok') + ' · ' + bek);
          if (pen) { await page.click('.ag-modal [data-m="ok"]'); }
        }
        await stCevap; await page.unroute('**/api.php', yav);
        await page.waitForSelector('.ag-drawer [data-dr="allow1"]', { timeout: 60000 }).catch(() => {});
        if (!(await page.$('.ag-drawer [data-dr="allow1"]')) && await page.$('.ag-drawer [data-dr="unallow1"]')) {   // geri al
          await page.click('.ag-drawer [data-dr="unallow1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
          await page.click('.ag-modal [data-m="ok"]'); await page.waitForSelector('.ag-drawer [data-dr="allow1"]', { timeout: 60000 }).catch(() => {});
        }
        await sakin(page);
      }
      // kart kapatıldıktan sonra biten eylem kartı yeniden açmaz (canlıda: arka arkaya IP'lere 1 sa izin verirken bir önceki IP'nin kartı
      // yenisinin üstüne geliyordu — istek sunucuda sürerken kart kapatılmış, cevap gelince eski kart açılıyordu). İstek bilerek geciktirilir
      if (await page.$('.ag-drawer [data-dr="allow1"]')) {
        const gec = async route => { if (/(^|&)name=allow1(&|$)/.test(route.request().postData() || '')) await new Promise(r => setTimeout(r, 2500)); return route.fallback(); };
        await page.route('**/api.php', gec);
        await page.click('.ag-drawer [data-dr="allow1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
        const cevap = page.waitForResponse(r => /(^|&)name=allow1(&|$)/.test(r.request().postData() || ''), { timeout: 60000 }).catch(() => null);
        await page.click('.ag-modal [data-ttl="3600"]'); await page.click('.ag-modal [data-m="ok"]');
        await page.waitForTimeout(300);
        await page.evaluate(() => { const x = document.querySelector('.ag-drawer [data-dr="x"]'); if (x) x.click(); });
        // kart eylem cevabından hemen sonra, ardından durum yenilemesinden sonra yeniden çizilir (1.15.129'a kadar yalnız yenilemeden sonra):
        // ikisini de bekler. İlk sürüm yalnız eylem cevabını bekliyordu; eski panelle de geçti, hatayı yakalamıyordu
        const yenile = cevap.then(() => page.waitForResponse(r => /^a=status(&|$)/.test(r.request().postData() || ''), { timeout: 60000 }).catch(() => null));
        await cevap; await yenile; await page.waitForTimeout(2000);
        check('izin: kart kapatıldıktan sonra biten izin, kartı yeniden açmaz', !(await page.$('.ag-drawer')));
        await page.unroute('**/api.php', gec);
        // geri al: kartı aç, izni kaldır (sonraki adımlar izinsiz IP bekler)
        await page.fill('#ag-lk-ip', '198.51.100.77'); await page.press('#ag-lk-ip', 'Enter');
        await page.waitForSelector('.ag-drawer [data-dr="unallow1"]', { timeout: 60000 }).catch(() => {});
        if (await page.$('.ag-drawer [data-dr="unallow1"]')) {
          await page.click('.ag-drawer [data-dr="unallow1"]'); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
          await page.click('.ag-modal [data-m="ok"]');
          await page.waitForSelector('.ag-drawer [data-dr="allow1"]', { timeout: 60000 }).catch(() => {});
        }
      }
    }
    // Süreli aralık banı (gerçek CSF): Bloğu banla penceresinde süre yalnız "Her şey"de; süre seçilince açıklama, kapsananlar kaldırılmaz;
    // 1 sa ile onay → kartın Blok satırı kalan süreyi gösterir → Aktif banlar satırı "elle · süre", ⋯ → Banı kaldır (yazarak)
    const b24 = await page.$('.ag-drawer .ag-lv-t [data-act="ban24"]');
    if (b24) {
      await tik(page, '.ag-drawer .ag-lv-t [data-act="ban24"]'); await page.waitForSelector('.ag-modal #ag-ttl', { timeout: 30000 }).catch(() => {});
      const rb = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); const tt = m && m.querySelector('#ag-ttl'); if (!tt) return null;
        const vis = () => tt.style.display !== 'none', r = { all: vis(), n: m.querySelectorAll('#ag-ttl [data-ttl]').length };
        m.querySelector('[data-mode="svc"]').click(); r.svc = vis(); m.querySelector('[data-mode="exc"]').click(); r.exc = vis();
        m.querySelector('[data-mode="all"]').click(); m.querySelector('#ag-ttl [data-ttl="3600"]').click();
        const cb = m.querySelector('#ag-clean'); r.cb = cb ? cb.disabled : null; r.d = (m.querySelector('#ag-ttl-d') || {}).textContent || ''; return r; });
      check('aralık banı: süre yalnız "Her şey"de (5 seçenek); süre seçilince açıklama, kapsananlar kaldırılmaz', !!rb && rb.all && !rb.svc && !rb.exc && rb.n === 5 && rb.d.length > 20 && rb.cb !== false, JSON.stringify(rb));
      for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'aralik-sureli', w); }
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.click('.ag-modal [data-m="ok"]');
      await page.waitForFunction(() => /(kaldı|left)/.test(((document.querySelector('.ag-drawer .ag-lv-t') || {}).innerText) || ''), null, { timeout: 60000 }).catch(() => {});
      const lvTxt = await page.evaluate(() => { const d = document.querySelector('.ag-drawer .ag-lv-t'); return d ? d.innerText : ''; });
      check('aralık banı: süreli /24 banından sonra kartın Blok satırı kalan süreyi gösterir', /(Blok|Block)[^\n]*\n?[^\n]*(kaldı|left)/.test(lvTxt), lvTxt.slice(0, 300));
      await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
      // 1.16.50: sayfa verisi bandan ESKİYKEN açılan kart. Canlıda (2026-12-05) tur geçici /24 koyduktan sonra gizli sekmede açılan kart
      // "aralığın tamamı banlı" diyor, eylem olarak "Bloğu banla" sunuyor, "Banı kaldır" sunmuyordu (hüküm kartın taze sorgusundan,
      // eylemler sayfanın eski verisinden). Burada sayfa, banın olmadığı eski durumla yeniden yüklenir; kart açılınca çelişkiyi görüp
      // sayfa verisini yenilemeli, eylemler yeni veriyle gelmeli. Eski panel: kart "Bloğu banla" ile kalır
      {
        const sg0 = '198.51.100.0/24';
        const old = async route => { const pd = route.request().postData() || '';
          if (!/^a=status(&|$)/.test(pd)) return route.fallback();
          const r = await route.fetch(); const j = await r.json().catch(() => null);
          if (!j || !j.groups) return route.fulfill({ response: r });
          j.groups = j.groups.filter(g => g.cidr !== sg0);
          return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(j) }); };
        await page.route('**/api.php', old);
        await page.reload({ waitUntil: 'networkidle', timeout: 90000 }); await ready(page); await sakin(page);
        const eskiSayfa = !(await page.$(`.ag-item[data-row="${sg0}"]`));
        await page.unroute('**/api.php', old);
        // eşitleme isteği (a=status) geciktirilir: makine boşken cevap kartın ilk çiziminden önce geliyor, "ilk" ölçümü eşitleme bitmiş
        // kartı görüyordu (1.18.15 koşusunda bir kez düştü: sync false, eylemler zaten yeni)
        const gec = async route => { const pd = route.request().postData() || '';
          if (/^a=status(&|$)/.test(pd)) await new Promise(r => setTimeout(r, 3000));
          return route.fallback(); };
        await page.route('**/api.php', gec);
        await page.fill('#ag-lk-ip', sg0); await page.press('#ag-lk-ip', 'Enter');
        await page.waitForSelector('.ag-drawer .ag-verdict', { timeout: 60000 }).catch(() => {});
        const ilk = await page.evaluate(() => ({ sync: !!document.querySelector('.ag-drawer .ag-dr-sync'),
          acts: Array.from(document.querySelectorAll('.ag-drawer .ag-dr-acts [data-act]')).map(b => b.getAttribute('data-act')) }));
        await page.unroute('**/api.php', gec);
        await page.waitForFunction(() => !!document.querySelector('.ag-drawer .ag-dr-acts [data-act="unban"]') && !document.querySelector('.ag-drawer .ag-dr-sync'), null, { timeout: 60000 }).catch(() => {});
        const son = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-drawer .ag-dr-acts [data-act]')).map(b => b.getAttribute('data-act')));
        check('eski sayfa verisiyle açılan aralık kartı: kayıtla çelişkiyi görür, sayfa verisi yenilenince eylemler banın eylemleri (Banı kaldır var, Bloğu banla yok)',
          eskiSayfa && son.includes('unban') && !son.includes('ban24'), JSON.stringify({ eskiSayfa, ilk, son }));
        // yenileme sürerken kartın durum değiştiren düğmesi bekler (pencere açılmaz): ilk çizimde eşitleme notu vardı
        check('eski sayfa verisiyle açılan kart: eşitleme sürerken "güncelleniyor" notu görünür', ilk.sync, JSON.stringify(ilk));
        await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
        await page.waitForSelector(`.ag-item[data-row="${sg0}"]`, { timeout: 30000 }).catch(() => {});
      }
      const gr = '198.51.100.0/24', gm = await page.$(`.ag-item[data-row="${gr}"] [data-act="menu"]`);
      const pill = await page.evaluate(c => { const r = document.querySelector(`.ag-item[data-row="${c}"] .ag-td-state`); return r ? Array.from(r.children).map(x => x.textContent.trim()).join(' | ') : ''; }, gr);
      // Faz B: Şu an hücresinde "elle" rozeti, altında kural / kalan süre düz yazı (önce ikisi tek rozette "elle · 59 dk kaldı")
      check('aralık banı: Aktif banlar Şu an hücresi "elle" rozeti, altında kalan süre; menüde Banı değiştir yok', /^(elle|manual) \| \d.*(kaldı|left)/.test(pill), pill);
      if (gm) {
        await tik(page, `.ag-item[data-row="${gr}"] [data-act="menu"]`); await page.waitForTimeout(400);
        const acts = await page.evaluate(c => Array.from(document.querySelectorAll(`.ag-item[data-row="${c}"] .ag-menu [data-act]`)).map(b => b.getAttribute('data-act')), gr);
        check('aralık banı: süreli elle banın menüsünde Banı değiştir yok, Banı kaldır var', !acts.includes('chg') && acts.includes('unban'), acts.join(','));
        await page.click(`.ag-item[data-row="${gr}"] .ag-menu [data-act="unban"]`); await page.waitForSelector('.ag-modal [data-m="ok"]', { timeout: 8000 }).catch(() => {});
        // pencere kaldırma planını arkadan yükler: plan gelene kadar onay düğmesi kapalıdır, yazarak onay kutusu (varsa) plandan SONRA
        // çizilir. Kutu plan gelmeden aranırsa bulunmaz, doldurulmaz, düğme kapalı kalır ve tıklama 30 sn bekleyip düşer (yüklü makinede
        // iki tam koşuda aynı yerde düştü, 2026-12-17) → önce "düğme açıldı ya da kutu çizildi" beklenir
        await page.waitForFunction(() => { const m = document.querySelector('.ag-modal'); if (!m) return false; const ok = m.querySelector('[data-m="ok"]'); return !!m.querySelector('#ag-typed') || (ok && !ok.disabled); }, null, { timeout: 30000 }).catch(() => {});
        const ty = await page.$('.ag-modal #ag-typed'); if (ty) await ty.fill(gr);
        await page.click('.ag-modal [data-m="ok"]');
        await page.waitForFunction(c => !document.querySelector(`.ag-item[data-row="${c}"]`), gr, { timeout: 60000 }).catch(() => {});
        check('aralık banı: süreli ban kaldırıldı', !(await page.$(`.ag-item[data-row="${gr}"]`)));
      }
    }
    if (await page.$('.ag-drawer')) { await page.keyboard.press('Escape'); await page.waitForTimeout(400); }
  }
  // Yoksay akışı: ilk satır yoksayılır, Yoksayılanlar'da görünür, geri alınır
  if (rows.length) {
    const c = rows[0].cidr;
    await page.click(`.ag-item[data-row="${c}"] [data-act="menu"]`); await page.waitForTimeout(400);
    await page.click(`.ag-item[data-row="${c}"] .ag-menu [data-act="ignore"]`); await page.waitForTimeout(600);
    check('Sustur penceresi açıldı', await page.$('.ag-modal [data-m="ok"]') !== null);
    await page.click('.ag-modal [data-m="ok"]');
    await page.waitForFunction(c => !document.querySelector(`.ag-item[data-row="${c}"] .ag-tr-r`) && document.querySelector(`[data-act="menu"][data-key="im:${c}"]`), c, { timeout: 30000 }).catch(function () {});
    const gone = await page.$(`.ag-item[data-row="${c}"] .ag-tr-r`) === null;
    const listed = await page.$(`[data-act="menu"][data-key="im:${c}"]`) !== null;
    check(`Sustur: ${c} listeden düştü ve Susturulanlar'da`, gone && listed, `düştü=${gone} listede=${listed}`);
    // Yoksayılanlar satırının ⋯ menüsü: Süreyi değiştir ve Yoksaymayı kaldır, görünür (kartın / görünümün dışına taşmadan)
    const untilOf = () => page.evaluate(c => { const r = document.querySelector(`.ag-item[data-row="${c}"] .ag-td-until`); return r ? r.textContent : ''; }, c);
    const openIm = async () => { await page.click(`[data-act="menu"][data-key="im:${c}"]`); await page.waitForTimeout(400); };
    if (listed) {
      // Faz B (1.15.171): satırda "Şu an" çipi (tek durum kaydı gelince), "susturuldu" eki yok (liste zaten susturulanlar)
      await page.waitForSelector(`.ag-item[data-row="${c}"] .ag-td-now .ag-now`, { timeout: 15000 }).catch(() => {});
      const sn = await page.evaluate(c => { const n = document.querySelector(`.ag-item[data-row="${c}"] .ag-td-now .ag-now`); return n ? n.innerText : ''; }, c);
      check('Susturulanlar satırında Şu an çipi, susturma eki yok', /Şu an/i.test(sn) && !/sustur/i.test(sn), sn);
      // satırın bitişi, ⋯ düğmesi, sahibi ve Şu an'ı kartın içinde (sahip uzun adla; 1.15.59'da kartın dışına itiliyordu)
      for (const w of [1280, 390]) {
        await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300);
        const ic = await page.evaluate(async c => { const it = document.querySelector(`.ag-item[data-row="${c}"]`); if (!it) return 'satır yok';
          const card = it.closest('.ag-card').getBoundingClientRect(), bad = [];
          [['bitiş', '.ag-td-until'], ['⋯', '[data-act="menu"]'], ['sahip', '.ag-own-s'], ['şu an', '.ag-td-now .ag-now']].forEach(([n, s]) => { const e = it.querySelector(s); if (!e) { bad.push(n + ' yok'); return; }
            const r = e.getBoundingClientRect(); if (r.width < 1 || r.right > card.right + 1 || r.left < card.left - 1) bad.push(`${n} ${Math.round(r.left)}–${Math.round(r.right)} (kart ${Math.round(card.left)}–${Math.round(card.right)})`); });
          return bad.length ? bad.join(', ') : 'ok'; }, c);
        check(`Susturulanlar satırı kartın içinde (bitiş, ⋯, sahip) · ${w} px`, ic === 'ok', ic);
      }
      await page.setViewportSize({ width: 1280, height: 900 }); await page.waitForTimeout(300);
      await openIm();
      const vis = await page.evaluate(() => { const b = document.querySelector('.ag-menu [data-act="unignore"]'); if (!b) return 'yok';
        const r = b.getBoundingClientRect(); return r.width > 0 && r.right <= window.innerWidth + 1 && r.left >= -1 ? 'ok' : `menü ${Math.round(r.left)}–${Math.round(r.right)}`; });
      const acts = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-menu [data-act]')).map(b => b.getAttribute('data-act')));
      check('Susturulanlar menüsü: Süreyi değiştir + Susturmayı bitir, görünür', vis === 'ok' && acts.includes('ignore') && acts.includes('unignore'), vis + ' ' + acts.join(','));
      // Süreyi değiştir: 30 gün → 7 gün; bitiş tarihi değişmeli
      const before7 = await untilOf();
      await page.click(`.ag-menu [data-act="ignore"][data-c="${c}"]`); await page.waitForTimeout(600);
      await tik(page, '.ag-modal #ag-days [data-d="7"]');
      await page.click('.ag-modal [data-m="ok"]');
      await page.waitForFunction(([c, b]) => { const r = document.querySelector(`.ag-item[data-row="${c}"] .ag-td-until`); return r && r.textContent !== b; }, [c, before7], { timeout: 30000 }).catch(function () {});
      const after7 = await untilOf();
      check(`Süreyi değiştir: ${c} bitişi değişti`, after7 && after7 !== before7, `${before7} → ${after7}`);
      await openIm();
      await page.click(`.ag-menu [data-act="unignore"][data-c="${c}"]`); await page.waitForTimeout(600);
      await tik(page, '.ag-modal [data-m="ok"]');
      await page.waitForFunction(c => document.querySelector(`.ag-item[data-row="${c}"] .ag-tr-r`), c, { timeout: 30000 }).catch(function () {});
      check(`Susturmayı bitir: ${c} geri geldi`, await page.$(`.ag-item[data-row="${c}"] .ag-tr-r`) !== null);
    }
  }
  // İzlenenler: satır menüsünde "İzlemeyi yeniden başlat" ve kalan süre yenilenir (izlenen blok yoksa atlanır)
  const wrow = await page.$('.ag-item [data-act="menu"][data-key^="pm:"], .ag-item [data-act="menu"][data-key^="wm:"]');
  const wmenu = await page.evaluate(() => { const b = Array.from(document.querySelectorAll('[data-act="menu"]')).filter(b => /^(pm|wm|w):/.test(b.getAttribute('data-key') || ''))[0]; return b ? b.getAttribute('data-key') : ''; });
  // 1.16.5: izlenen ARALIK satırı — adresi CIDR'in kendisi (".0/24" eklenmez), menüde aralığın ban eylemi + izlemeyi yeniden başlat +
  // izlemeden çıkar (hedef CIDR); pencere başlığı aralığın adresi, metni aralığın kuralı
  const RNG = '198.18.16.0/20';
  const rrow = await page.evaluate(c => { const r = Array.from(document.querySelectorAll('#ag-lb-p .ag-item[data-row]')).filter(x => x.getAttribute('data-row') === c)[0];
    return r ? { txt: r.innerText.replace(/\n/g, ' '), key: (r.querySelector('[data-act="menu"]') || { getAttribute() { return ''; } }).getAttribute('data-key') } : null; }, RNG);
  check('İzlenenler: aralık satırı kendi adresiyle (CIDR), kalan süresiyle', !!rrow && rrow.txt.includes(RNG) && !/\.0\/24/.test(rrow.txt) && /100/.test(rrow.txt) && rrow.key === 'pm:' + RNG, JSON.stringify(rrow));
  if (rrow) {
    await page.click(`[data-act="menu"][data-key="pm:${RNG}"]`); await page.waitForTimeout(400);
    const ra = await page.evaluate(() => Array.from(document.querySelectorAll('.ag-menu [data-act]')).map(b => b.getAttribute('data-act') + ':' + (b.getAttribute('data-t') || b.getAttribute('data-c') || '')));
    check('İzlenenler: aralık satırı menüsü — aralığı banla, izlemeyi yeniden başlat, izlemeden çıkar (hedef CIDR)',
      ra.includes('rewatch:' + RNG) && ra.includes('forget:' + RNG) && ra.some(x => /^banpfx:/.test(x)) && !ra.some(x => /^promote:/.test(x)), ra.join(','));
    await tik(page, '.ag-menu [data-act="forget"]'); await page.waitForTimeout(500);
    const fm = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\n/g, ' ') : ''; });
    check('İzlemeden çıkar penceresi (aralık): başlıkta aralığın adresi, metin aralığın kuralı (blok eşikleri yok)', fm.includes(RNG) && !fm.includes(RNG + '.0/24') && /ilk ban sayılır/.test(fm) && !/kalıcı tekil ban birikirse/.test(fm), fm.slice(0, 200));
    await tik(page, '.ag-modal [data-m="no"]'); await page.waitForTimeout(400);   // vazgeç: izleme kaydı test verisinde kalır
  }
  if (wmenu) {
    await page.click(`[data-act="menu"][data-key="${wmenu}"]`); await page.waitForTimeout(400);
    const acts = await page.evaluate(k => Array.from(document.querySelectorAll(`[data-key="${k}"] ~ .ag-menu [data-act], .ag-menu-wrap .ag-menu [data-act]`)).map(b => b.getAttribute('data-act')), wmenu);
    check('İzlenenler menüsünde izlemeyi yeniden başlat var', acts.includes('rewatch'), acts.join(','));
    const rw = await page.$('.ag-menu [data-act="rewatch"]');
    if (rw) {
      const pfx = await rw.getAttribute('data-t');
      await tik(page, '.ag-menu [data-act="rewatch"]'); await page.waitForTimeout(500);
      await tik(page, '.ag-modal [data-m="ok"]');
      await page.waitForTimeout(6000);
      const left = await page.evaluate(p => { const r = Array.from(document.querySelectorAll('.ag-item[data-row]')).filter(x => x.getAttribute('data-row') === p + '.0/24')[0]; return r ? r.innerText : ''; }, pfx);
      check(`İzlemeyi yeniden başlat: ${pfx}.0/24 satırı duruyor`, left.length > 0, left.slice(0, 60).replace(/\n/g, ' '));
    }
  } else console.log('  (izlenen blok yok: izlemeyi yeniden başlat denenmedi)');
  // Deneme turu: gerçek motor kuru çalışır; pencere özetle açılmalı (ham çıktı açılır bölümde)
  const dryBtn = await page.$('[data-act="dry"]');
  if (dryBtn) {
    await tik(page, '[data-act="dry"]');
    await page.waitForFunction(() => document.querySelector('.ag-modal .ag-dry'), null, { timeout: 90000 }).catch(function () {});
    const dry = await page.evaluate(() => { const d = document.querySelector('.ag-modal .ag-dry'); return d ? { sum: d.querySelectorAll('.ag-dry-s').length, raw: !!d.querySelector('.ag-dry-raw pre') } : null; });
    check('Deneme turu penceresi özetle açılıyor (ham çıktı ayrı)', !!dry && dry.sum > 0 && dry.raw, JSON.stringify(dry));
    await shot('deneme-turu');
    await page.keyboard.press('Escape'); await page.waitForTimeout(400);
  }
  // C4 (1.15.131): yeniden çizimde tıklanan öğe ekranda aynı yerde kalır, üstteki içerik uzasa da (önce kaydırma değeri geri konuyordu,
  // telefonda ölçüm / yenileme sonrası bakılan yer kayboluyordu). Üstteki başlığı yalnız 30 gün seçiliyken 300 px uzatan kural eklenir,
  // 30 gün çipi tıklanır: çip yerinden oynamamalı (eski panelde 300 px aşağı kayar)
  await page.click('.ag-tabs [data-tab="overview"]'); await sakin(page);
  const konum = await page.evaluate(async () => {
    const st = document.createElement('style'); st.id = 'c4-test'; st.textContent = '.ag-wrap:has(.ag-period .ag-chip.on[data-d="30"]) .ag-head { margin-bottom: 300px; }'; document.head.appendChild(st);
    const c7 = document.querySelector('.ag-period [data-d="7"]'); if (c7 && !c7.classList.contains('on')) { c7.click(); await new Promise(r => setTimeout(r, 300)); }
    const ch = document.querySelector('.ag-period [data-d="30"]'); if (!ch) return null;
    window.scrollTo(0, 0); const y0 = ch.getBoundingClientRect().top; window.scrollTo(0, Math.max(0, y0 - 150));
    const t0 = ch.getBoundingClientRect().top; ch.click(); await new Promise(r => setTimeout(r, 400));
    const t1 = document.querySelector('.ag-period [data-d="30"]').getBoundingClientRect().top;
    document.querySelector('.ag-period [data-d="7"]').click(); await new Promise(r => setTimeout(r, 300)); st.remove();
    return { t0: Math.round(t0), t1: Math.round(t1) };
  });
  check('C4: yeniden çizimde tıklanan öğe yerinde kalır (üstteki içerik uzasa da)', !!konum && Math.abs(konum.t1 - konum.t0) <= 2, JSON.stringify(konum));
  // sekmeye eski veriyle dönüş: yeni durum gelene kadar salt okuyan eylem (menü) çalışır, durum değiştiren (Sustur) bildirimle bekler.
  // Önce bütün eylemler kapanıyordu; durum isteği sunucuda 5-7 sn sürünce kullanıcı sayfayı donmuş sanıyordu
  await page.click('.ag-tabs [data-tab="overview"]'); await sakin(page);
  const back = await page.evaluate(async () => {
    const od = Date.now; Date.now = () => od() + 120000;               // eldeki veri 2 dakika eski görünsün
    // yeni durum isteği sürerken sınanır: yerel sunucu 30 ms içinde cevaplarsa veri tazelenip denetim yanlış düşüyordu
    const of = window.fetch; window.fetch = (u, o) => o && /^a=status(&|$)/.test(String(o.body || '')) ? new Promise(r => setTimeout(() => r(of(u, o)), 3000)) : of(u, o);
    document.dispatchEvent(new Event('visibilitychange'));
    await new Promise(r => setTimeout(r, 30));
    const upd = !!document.querySelector('.ag-back-t');                // "güncelleniyor" (istek sürüyor)
    const mb = document.querySelector('.ag-item [data-act="menu"]'); if (mb) mb.click();
    await new Promise(r => setTimeout(r, 30));
    const menu = !!document.querySelector('.ag-menu');
    const mut = document.querySelector('.ag-menu [data-act="ignore"], .ag-menu [data-act="unban"], .ag-menu [data-act="forget"]');
    const n0 = document.querySelectorAll('.ag-toast').length; if (mut) mut.click();
    await new Promise(r => setTimeout(r, 30));
    const toast = document.querySelectorAll('.ag-toast').length > n0, modal = !!document.querySelector('.ag-modal');
    Date.now = od; window.fetch = of;
    return { upd, menu, mut: !!mut, toast, modal };
  });
  check('eski veriyle dönüş: menü hemen açılır, durum değiştiren eylem bildirimle bekler (pencere açılmaz)', back.upd && back.menu && back.mut && back.toast && !back.modal, JSON.stringify(back));
  // önceki denetimin durum isteği 3 sn geciktirildi ve o süre ağa çıkmadığı için sakin onu görmez: bitmeden başlarsak yeni panel o
  // isteği paylaşır (doğru davranış) ve aşağıdaki sayım 0 çıkardı
  await page.waitForTimeout(3500); await sakin(page);
  // dönüşte tek durum isteği: arka arkaya iki "görünür" olayı süren isteği paylaşır (canlıda ikisi de ~11 sn'lik iki istek açıyordu)
  const cift = await page.evaluate(async () => {
    const od = Date.now; Date.now = () => od() + 120000;
    let n = 0; const of = window.fetch;
    window.fetch = (u, o) => { if (o && /^a=status(&|$)/.test(String(o.body || ''))) { n++; return new Promise(r => setTimeout(() => r(of(u, o)), 1500)).then(r => { Date.now = od; return r; }); } return of(u, o); };   // saat cevap anında geri: aşağıdaki agHata notu (cevap 1,5 + 1,26 sn, pay 2,58 sn: sınırdaydı; kayan saat farkı sonraki kuralı n: 0 ile düşürüyordu)
    document.dispatchEvent(new Event('visibilitychange')); await new Promise(r => setTimeout(r, 40));
    document.dispatchEvent(new Event('visibilitychange')); await new Promise(r => setTimeout(r, 40));
    const k = n; await new Promise(r => setTimeout(r, 2500)); Date.now = od; window.fetch = of; return k;
  });
  check('sekmeye dönüş: arka arkaya iki görünürlük olayı tek durum isteği açar', cift === 1, cift + ' istek');
  await sakin(page);
  // tek ağ hatası uyarı değil (telefon tarayıcısı arka plandaki sekmenin bağlantısını keser): yeniden denenir, uyarı yalnız art arda
  // ikinci hatada. fail = kaç durum isteği ağ hatasıyla düşsün
  const agHata = async (fail) => page.evaluate(async (fail) => {
    const od = Date.now; Date.now = () => od() + 120000;
    let n = 0; const of = window.fetch;
    window.fetch = (u, o) => { if (o && /^a=status(&|$)/.test(String(o.body || ''))) { n++; if (n <= fail) return Promise.reject(new TypeError('Failed to fetch'));
      // geçen durum isteğinin cevabı kaydırılmış saatle işlenmesin: panel sunucu saati farkını (CLOCK) cevap anındaki Date.now'dan
      // hesaplar; cevap kaydırma sürerken gelirse fark 120 sn kayar, sonraki "sekmeye dönüş" veriyi taze sanıp istek açmaz. Durum
      // 1,26 sn, aşağıdaki pay 1,2 sn ölçüldü (2026-12-10; tanı: uyarıdan sonra 30 sn hiç durum isteği yok) — ara sıra düşen üç
      // kuralın (n: 0, uyarı çıkmadı, uyarı kalkmadı) sebebi buydu. Saat cevap geldiği anda, panelin işleyicisinden önce geri alınır
      return of(u, o).then(r => { Date.now = od; return r; }); } return of(u, o); };
    document.dispatchEvent(new Event('visibilitychange'));
    await new Promise(r => setTimeout(r, 400));
    const w0 = !!document.querySelector('.ag-conn');
    // koşul beklemesi (1.16.62): yük altında durum isteği 3 sn'de başlamıyordu (n: 0) ve kural ara sıra düşüyordu. İstenen hata
    // sayısı + bir istek görülene (ya da uyarı çıkana) kadar, en çok 25 sn; sonra uyarının çizilmesi için kısa pay
    // n hâlâ 0 ise görünürlük olayı süren bir durum isteğini paylaşmıştır (önceki denetimin son isteği; panelin doğru davranışı) ve
    // yeni istek açılmamıştır: o istek bitince olay yeniden gönderilir (ikinci koşuda 25 sn boyunca n: 0 kalmıştı)
    for (let i = 0; i < 100 && n < fail + 1 && !(fail > 1 && n >= fail && document.querySelector('.ag-conn')); i++) {
      await new Promise(r => setTimeout(r, 250));
      if (n === 0 && i % 8 === 7) document.dispatchEvent(new Event('visibilitychange'));
    }
    await new Promise(r => setTimeout(r, 1200));
    const w1 = !!document.querySelector('.ag-conn'), k = n; Date.now = od; window.fetch = of; return { w0, w1, n: k };
  }, fail);
  const h1 = await agHata(1);
  check('tek ağ hatası: uyarı çıkmaz, durum 2 sn sonra yeniden istenir', !h1.w0 && !h1.w1 && h1.n >= 2, JSON.stringify(h1));
  await sakin(page);
  const h2 = await agHata(2);
  check('art arda iki ağ hatası: "Sunucuya ulaşılamıyor" uyarısı çıkar', !h2.w0 && h2.w1 && h2.n >= 2, JSON.stringify(h2));
  // uyarıyı kaldır: yeni durum gelsin
  const ahT0 = Date.now();
  await page.evaluate(() => { const od = Date.now; Date.now = () => od() + 120000; document.dispatchEvent(new Event('visibilitychange')); setTimeout(() => { Date.now = od; }, 200); });
  await page.waitForFunction(() => !document.querySelector('.ag-conn'), null, { timeout: 30000 }).catch(() => {});
  const ahOk = !(await page.$('.ag-conn'));
  check('ağ hatası sonrası ilk başarılı durumda uyarı kalkar', ahOk, ahOk ? '' : await taniDurum(page, ahT0));
  await sakin(page);
  // Sağlayıcılar: kiralık liste ve izinli servis kutuları tek tip — hazır gelenler de kendi eklenenler de aynı kutu, ekle / sil,
  // kutuya kaynak (taslakta; sonunda vazgeçilir, kaydedilmez)
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.click('.ag-tabs [data-tab="prov"]');
  await page.waitForSelector('#ag-cloud-card', { timeout: 30000 }).catch(() => {});   // sekme ayarları yeniden yükler (sabit bekleme yetmiyordu)
  // Faz B (1.15.171): sağlayıcı sıralamasında her satırda "Şu an" çipi, kaynağı Banlı sağlayıcılar verisi (enjekte üç ASN). Önce yalnız
  // port listesiyle banlıda durum ve bulgu tek rozette ("Web banlı; açık servislere ihlal sürüyor"), ötekilerde durum yoktu
  {
    const an = await page.evaluate(() => { const o = {}; document.querySelectorAll('#ag-lb-asn .ag-asn-r').forEach(r => { const a = r.querySelector('[data-act="asncard"]'), n = r.querySelector('.ag-now');
      if (a) o[a.getAttribute('data-v')] = { now: n ? n.innerText.replace(/\s+/g, ' ').trim() : '', eski: /banlı; açık servislere/.test(r.innerText), not: /açık bıraktığı servislere/.test(r.innerText) }; }); return o; });
    const A = an.AS64501, B = an.AS64502, C = an.AS64503;
    check('Sağlayıcı sıralaması: her satırda Şu an (port listesi → kısmi banlı + açık servis notu, her şey → banlı, banlı değil)',
      !!A && /kısmi banlı/i.test(A.now) && A.not && !A.eski && !!B && /banlı$/i.test(B.now) && !/kısmi|değil/i.test(B.now) && !B.not && !!C && /banlı değil/i.test(C.now) && !C.not, JSON.stringify(an));
    // sağlayıcı kartı: IP ve aralık kartıyla aynı bölüm sırası (drSecs): Şu an → Geçmiş → Etkisini ölç; ölçüm kendi bölümünde
    await tik(page, '#ag-lb-asn [data-act="asncard"][data-v="AS64501"]');
    await page.waitForSelector('.ag-drawer[data-asncard] .ag-dr-sec', { timeout: 15000 }).catch(() => {});
    const ac = await page.evaluate(() => { const d = document.querySelector('.ag-drawer[data-asncard]'); if (!d) return null;
      return { sec: Array.from(d.querySelectorAll('.ag-dr-sec')).map(x => (x.querySelector('.ag-now-l') || x).textContent.trim()), chip: !!d.querySelector('.ag-dr-sec-now .ag-pill'), imp: !!d.querySelector('.ag-dr-imp [data-act="asnimpact"]'), eski: !!d.querySelector('.ag-srcd-w') }; });
    check('Sağlayıcı kartı: bölümler ortak sırada (Şu an, Geçmiş, Etkisini ölç), ölçüm kendi bölümünde', !!ac && ac.sec.join('|') === 'Şu an|Geçmiş|Etkisini ölç' && ac.chip && ac.imp && !ac.eski, JSON.stringify(ac));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(250); await layoutChecks(page, 'saglayici-karti', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.querySelector('.ag-drawer'), null, { timeout: 5000 }).catch(() => {});
  }
  {
    const ac = async (k) => { await tik(page, `[data-act="cfgchip"][data-k="${k}"][data-v="1"]`); await page.waitForTimeout(400); };
    await ac('CLOUD_BAN'); await ac('SVC_ALLOW');
    // 1.15.186: izinli servisleri ilk açmak csf.allow'a Include ekler → services-allow.sh csf -r yapar; Kaydet penceresi bunu söyler
    // (kiralık listeler mangle'da kendi kümesiyle: csf -r yok). Önce yalnız sağlayıcı banı / duraklatmada söylüyordu
    await page.click('[data-act="cfgsave"]').catch(() => {}); await page.waitForSelector('.ag-modal', { timeout: 5000 }).catch(() => {});
    const svm = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); return m ? m.innerText.replace(/\s+/g, ' ') : ''; });
    check('izinli servisleri ilk açma: Kaydet penceresi csf -r der', /İzinli servis/.test(svm) && /csf -r/.test(svm), svm.slice(0, 300));
    if (await page.$('.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)')) await tik(page, '.ag-modal [data-act="cancel"], .ag-modal .ag-btn:not(.ag-btn-primary)'); else await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.querySelector('.ag-modal'), null, { timeout: 5000 }).catch(() => {});
    const G = '#ag-cloud-card .ag-tiles', SG = '#ag-svc-card .ag-tiles';
    const hazir = await page.evaluate(() => ({ add: document.querySelectorAll('#ag-cloud-card .ag-tile-add').length, sadd: document.querySelectorAll('#ag-svc-card .ag-tile-add').length,
      modal: (document.querySelector('.ag-modal') || {}).innerText || '', kart: ((document.querySelector('#ag-cloud-card') || {}).innerText || '').slice(0, 160),
      sekme: Array.from(document.querySelectorAll('.ag-tabs [data-tab]')).filter(b => b.classList.contains('on') || b.getAttribute('aria-selected') === 'true').map(b => b.getAttribute('data-tab')).join(','),
      kartlar: Array.from(document.querySelectorAll('#ag-app section[id]')).map(x => x.id).join(','), sayfa: document.querySelector('#ag-app').innerText.slice(0, 200) }));
    check('Sağlayıcılar: katmanlar açılınca kutular ve "Ekle" düğmeleri çizilir', hazir.add === 1 && hazir.sadd === 1 && !hazir.modal, JSON.stringify(hazir));
    if (hazir.modal) { await page.keyboard.press('Escape'); await page.waitForTimeout(300); }
    // kaynak ayrıntısı: kutudaki satır açar; özet, IP bölümü ve "son 24 saat" (ölçüm aynı anahtarla) — sağlayıcı satırıyla aynı bileşen
    await tik(page, '#ag-cloud-card [data-act="srcinfo"][data-v="cl:gcp"]');
    await page.waitForSelector('#ag-srcd', { timeout: 15000 }).catch(() => {});
    await page.waitForFunction(() => { const d = document.querySelector('#ag-srcd'); return d && !d.querySelector('.ag-spin'); }, null, { timeout: 30000 }).catch(() => {});
    const sd = await page.evaluate(() => { const d = document.querySelector('#ag-srcd'); if (!d) return null;
      return { b: (d.querySelector('.ag-srcd-h b') || {}).textContent, w: !!d.querySelector('.ag-srcd-w h4'), m: (d.querySelector('[data-act="asnimpact"]') || {}).getAttribute ? d.querySelector('[data-act="asnimpact"]').getAttribute('data-v') : null, ham: /\bx-[a-z]|\bcl:/.test(d.innerText) }; });
    check('kaynak ayrıntısı: kiralık liste kutusundan açılır, başlık, son 24 saat bölümü, ölçüm kutunun anahtarıyla, ham ad yok', !!sd && /Google Cloud/.test(sd.b || '') && sd.w && sd.m === 'cl:gcp' && !sd.ham, JSON.stringify(sd));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'kaynak-ayrinti', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    await tik(page, '#ag-srcd [data-act="srcinfo"]'); await page.waitForTimeout(300);
    check('kaynak ayrıntısı: Kapat ile kapanır', !(await page.$('#ag-srcd')));
    // liste başına kip: kutudaki "Ne kapatılsın" aralık banıyla aynı bileşeni açar (kipler, servis çipleri, özet); giden servisler yok
    // (kural yalnız gelen yeni bağlantıya). "Her şey, şunlar hariç" + Web → taslakta gcp=exc:web:, kutu yazısı yeni kurala göre
    await tik(page, '#ag-cloud-card [data-act="clmode"][data-v="cl:gcp"]');
    await page.waitForSelector('.ag-modal #ag-svcbox', { timeout: 10000 }).catch(() => {});
    await page.click('.ag-modal [data-mode="exc"]').catch(() => {}); await page.waitForTimeout(200);
    const cm0 = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null;
      return { out: !!m.querySelector('[data-svc="mout"],[data-svc="wout"]'), web: !!m.querySelector('[data-svc="web"]'), sum: (m.querySelector('#ag-sum') || {}).innerText || '',
        ok: (m.querySelector('[data-m="ok"]') || {}).disabled, md: (m.querySelector('#ag-md') || {}).innerText || '' }; });
    check('liste kipi: pencere ortak bileşenle (servis çipleri, özet), giden servis yok, seçimsiz "hariç" uygulanamaz', !!cm0 && cm0.web && !cm0.out && /adreslerden/.test(cm0.md) && cm0.ok === true, JSON.stringify(cm0));
    // 1.15.186: kural TCP 25'i kapatıyorsa posta uyarısı (ortak bileşen, o.mail); "hariç" seçimsiz = her şey kapalı → var, svc seçimsiz → yok
    const w25 = async () => page.evaluate(() => { const h = document.querySelector('.ag-modal #ag-hints'); return !!h && h.style.display !== 'none' && /port 25/.test(h.innerText); });
    const cmM1 = await w25();
    await page.click('.ag-modal [data-mode="svc"]').catch(() => {}); await page.waitForTimeout(200);
    const cmM0 = await w25();
    await page.click('.ag-modal [data-mode="exc"]').catch(() => {}); await page.waitForTimeout(200);
    check('liste kipi: kural port 25\'i kapatıyorsa posta sunucusu uyarısı, kapatmıyorsa yok', cmM1 && !cmM0, JSON.stringify([cmM1, cmM0]));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'liste-kipi', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    // ek portta /udp: özet "UDP 443" yazar (panelin geri kalanıyla aynı; bir kez "port 443, 443/udp" yazıyordu)
    await page.fill('.ag-modal #ag-xports', '8443, 443/udp').catch(() => {}); await page.waitForTimeout(200);
    const cmU = await page.evaluate(() => (document.querySelector('.ag-modal #ag-sum') || {}).innerText || '');
    check('liste kipi: ek portta /udp özetde "port 8443, UDP 443" diye yazılır', /port 8443, UDP 443/.test(cmU) && !/443\/udp/.test(cmU), cmU);
    await page.fill('.ag-modal #ag-xports', '').catch(() => {}); await page.waitForTimeout(150);
    await page.click('.ag-modal [data-svc="web"]').catch(() => {}); await page.waitForTimeout(150);
    await page.click('.ag-modal [data-m="ok"]').catch(() => {}); await page.waitForTimeout(400);
    const cm1 = await page.evaluate(() => { const t = Array.from(document.querySelectorAll('#ag-cloud-card .ag-tile')).find(x => x.querySelector('[data-act="clmode"][data-v="cl:gcp"]'));
      return { em: t ? (t.querySelector('em.cm .ag-stlink') || {}).textContent : null, modal: !!document.querySelector('.ag-modal') }; });
    check('liste kipi: Uygula taslağa yazar, kutu yeni kuralı söyler ("Her şey kapalı, açık: Web"), kaydet çubuğu çıkar', !!cm1.em && /Her şey kapalı, açık: Web/.test(cm1.em) && !cm1.modal && !!(await page.$('.ag-savebar')), JSON.stringify(cm1));    const names = async (g) => page.$$eval(`${g} .ag-tile-m b`, L => L.map(b => b.textContent.trim()));
    const chips = async (g, nm) => page.$$eval(`${g} .ag-tile`, (L, nm) => { const x = L.find(e => (e.querySelector('.ag-tile-m b') || {}).textContent === nm);
      return x ? Array.from(x.querySelectorAll('.ag-tile-subs .ag-chip')).map(c => c.firstChild.textContent.trim()) : null; }, nm);
    // yeni kutu: başlık + kaynak satırları; kutunun içinden: kaynak başlığı + adres
    const addForm = async (n, u, rows) => { await page.waitForSelector('.ag-modal [data-row]', { timeout: 10000 });
      // pencere açıldıktan 40 ms sonra ilk alanına odaklanır (setTimeout). Yük altında o zamanlayıcı doldurma sürerken çalışınca adres,
      // odağın taşındığı başlık alanına yazılıyordu (düşen koşunun kaydı: satır "ek203.0.113.10|||" — iki değer tek alanda). Odak
      // pencereye yerleşene kadar beklenir
      await page.waitForFunction(() => { const a = document.activeElement; return !!(a && a.matches && a.matches('.ag-modal #ag-an, .ag-modal [data-f="t"], .ag-modal [data-ri]')); }, null, { timeout: 5000 }).catch(() => {});
      if (await page.$('.ag-modal #ag-an')) await page.fill('#ag-an', n); else await page.fill('.ag-modal [data-row="0"] [data-f="t"]', n);
      if (rows) for (let i = 0; i < rows.length; i++) { if (i) await page.click('#ag-addrow'); await page.fill(`.ag-modal [data-row="${i}"] [data-f="t"]`, rows[i][0]); await page.fill(`.ag-modal [data-row="${i}"] [data-f="u"]`, rows[i][1]);
        if (rows[i][2]) await page.fill(`.ag-modal [data-row="${i}"] [data-f="f"]`, rows[i][2]); }
      else await page.fill('.ag-modal [data-row="0"] [data-f="u"]', u);
      // düğme alanlar dolunca açılır: açılmasını bekle (bir koşuda kapalıyken basılıp 30 sn'de zaman aşımına düştü)
      const on = await page.waitForSelector('.ag-modal [data-m="ok"]:not([disabled])', { timeout: 10000 }).then(() => true, () => false);
      if (!on) {                     // açılmadı: sebebi (pencere sayısı, hata satırı, alanlar) sonuçta görünsün, 30 sn tıklama beklenmesin
        const why = await page.evaluate(() => ({ modals: document.querySelectorAll('.ag-modal').length,
          title: Array.from(document.querySelectorAll('.ag-modal h3, .ag-modal .ag-modal-t')).map(e => e.textContent.trim()),
          err: (document.querySelector('.ag-modal #ag-aerr') || {}).textContent || '',
          rows: Array.from(document.querySelectorAll('.ag-modal [data-row]')).map(r => Array.from(r.querySelectorAll('input')).map(i => i.value).join('|')) }));
        check(`ekleme penceresi (${n}): Ekle düğmesi alanlar dolunca açılır`, false, JSON.stringify(why));
        await page.keyboard.press('Escape'); await page.waitForTimeout(300); return;
      }
      await page.click('.ag-modal [data-m="ok"]'); await page.waitForTimeout(400); };
    // yeni kutu
    await tik(page, `${G} .ag-tile-add`); await addForm('deneme', 'https://ornek.com/liste.txt');
    const n1 = await names(G);
    check('kiralık liste: "Liste ekle" ile yeni kutu öteki kutular gibi görünür', n1.includes('deneme'), n1.join(','));
    // kutuya kaynak: düzenleyicideki "Kaynak ekle"
    await tik(page, `${G} .ag-tile:has(.ag-tile-m b:text-is("deneme")) .ag-tile-ed`); await page.waitForTimeout(300);
    await tik(page, '[data-act="srcadd"][data-v="cl|deneme"]'); await addForm('', '', [['ikinci', 'https://ornek.com/iki.json', 'service=EC2&region=eu-north-1']]);
    const c2 = await chips(G, 'deneme');
    // süzgeç kaynağın satırında görünür (düzenleyici açık kalır)
    const f2 = await page.$eval('.ag-urled-r[data-src="cl|x|deneme--ikinci"] [data-f="f"]', e => e.value).catch(() => null);
    check('kiralık liste: kaynağa yazılan süzgeç düzenleyicide görünür', f2 === 'service=EC2&region=eu-north-1', JSON.stringify(f2));
    check('kiralık liste: kutuya ikinci kaynak eklenince kaynaklar çip olarak görünür', !!c2 && c2.length === 2 && c2.includes('ikinci'), JSON.stringify(c2));
    await tik(page, `${G} .ag-tile:has(.ag-tile-m b:text-is("deneme")) .ag-chip-x[data-v="cl|x:deneme--ikinci"]`); await page.waitForTimeout(300);
    const c3 = await chips(G, 'deneme');
    check('kiralık liste: kaynak × ile kalkar', !!c3 && c3.length === 0, JSON.stringify(c3));
    // hazır kutu silinir, "Liste ekle" penceresinden geri gelir
    const gcp = await page.evaluate(() => (Array.from(document.querySelectorAll('#ag-cloud-card .ag-tile-m b')).map(b => b.textContent.trim()).find(t => /Google/.test(t))) || '');
    if (gcp) {
      await tik(page, `${G} .ag-tile:has(.ag-tile-m b:text-is("${gcp}")) .ag-tile-rm`); await page.waitForTimeout(300);
      const gone = !(await names(G)).includes(gcp);
      await tik(page, `${G} .ag-tile-add`); await page.waitForSelector('.ag-modal [data-ri]', { timeout: 10000 }).catch(() => {});
      const back = await page.$$eval('.ag-modal [data-ri]', L => L.map(b => b.textContent.trim()));
      const bi = back.findIndex(t => t.indexOf(gcp) === 0);
      if (bi >= 0) { await page.click(`.ag-modal [data-ri="${bi}"]`); await page.click('.ag-modal [data-m="ok"]'); await page.waitForTimeout(400); }
      else await page.keyboard.press('Escape');
      check('kiralık liste: hazır kutu silinir ve "Liste ekle"den geri gelir', gone && bi >= 0 && (await names(G)).includes(gcp), JSON.stringify({ gone, back }));
    } else check('kiralık liste: hazır kutu silinir ve "Liste ekle"den geri gelir', false, 'Google Cloud kutusu yok');
    // hazır AWS kutusunun süzgeci (service=EC2) düzenleyicide görünür: kullanıcı örnek alıp kendi kutusunda kurabilir
    await tik(page, `${G} .ag-tile-add`); await page.waitForSelector('.ag-modal [data-ri]', { timeout: 10000 }).catch(() => {});
    const ai = (await page.$$eval('.ag-modal [data-ri]', L => L.map(b => b.textContent.trim()))).findIndex(t => /^AWS/.test(t));
    if (ai >= 0) { await page.click(`.ag-modal [data-ri="${ai}"]`); await page.click('.ag-modal [data-m="ok"]'); await page.waitForTimeout(400); } else await page.keyboard.press('Escape');
    const awsT = (await names(G)).find(t => /^AWS/.test(t)) || '';
    if (awsT) { await tik(page, `${G} .ag-tile:has(.ag-tile-m b:text-is("${awsT}")) .ag-tile-ed`); await page.waitForTimeout(300); }
    const af = await page.$eval('.ag-urled-r[data-src="cl|b|aws"] [data-f="f"]', e => e.value).catch(() => null);
    check('kiralık liste: hazır AWS kutusunun süzgeci düzenleyicide görünür', af === 'service=EC2', JSON.stringify({ awsT, af }));
    // kutudan açılan pencere tıklanan kutunun HEMEN altında (1.15.133; önce bütün kutuların altındaydı, telefonda sayfanın sonuna kaydırılıyordu)
    const edPos = awsT ? await page.$eval(`${G} .ag-tile:has(.ag-tile-m b:text-is("${awsT}"))`, tl => {
      const x = tl.nextElementSibling, ed = x && x.querySelector('.ag-urled');
      if (!ed) return { ok: false, why: 'kutunun ardında düzenleyici yok' };
      const a = tl.getBoundingClientRect(), b = ed.getBoundingClientRect();
      return { ok: b.top >= a.bottom - 1 && b.top - a.bottom < 40, gap: Math.round(b.top - a.bottom) };
    }).catch(e => ({ ok: false, why: String(e).slice(0, 80) })) : { ok: false, why: 'AWS kutusu yok' };
    check('kutunun adres düzenleyicisi tıklanan kutunun hemen altında açılır', edPos.ok, JSON.stringify(edPos));
    if (awsT) { await tik(page, `${G} .ag-tile:has(.ag-tile-m b:text-is("${awsT}")) .ag-tile-rm`); await page.waitForTimeout(300); }
    // izinli servisler: hazır kutuya kendi kaynağınız, hazır alt kaynak silinir ve geri gelir
    const goo = (await names(SG)).find(t => /Google/.test(t)) || '';
    if (goo) {
      await tik(page, `${SG} .ag-tile:has(.ag-tile-m b:text-is("${goo}")) .ag-tile-ed`); await page.waitForTimeout(300);
      await tik(page, '[data-act="srcadd"][data-v="svc|google"]'); await addForm('ek', '203.0.113.10');
      const s1 = await chips(SG, goo);
      check('izinli servis: hazır kutuya kendi kaynağınız çip olarak eklenir', !!s1 && s1.includes('ek'), JSON.stringify(s1));
      const sub = s1 && s1.find(x => x !== 'ek');
      // adres düzenleyicisinin her satırı da kaldırılabilir (çipteki × ile aynı eylem; 1.15.132'ye kadar yalnız çipte vardı)
      const edRm = await page.$$eval('.ag-urled-r[data-src]', R => R.map(r => !!r.querySelector('[data-act="srcrm"]')));
      check('izinli servis: adres düzenleyicisinde her kaynak satırının kendi kaldırma düğmesi var', edRm.length > 1 && edRm.every(Boolean), JSON.stringify(edRm));
      await tik(page, `${SG} .ag-tile:has(.ag-tile-m b:text-is("${goo}")) .ag-chip-x[data-v^="svc|b:"]`); await page.waitForTimeout(300);
      const s2 = await chips(SG, goo);
      await tik(page, `${SG} .ag-tile-add`); await page.waitForSelector('.ag-modal [data-ri]', { timeout: 10000 }).catch(() => {});
      const back = await page.$$eval('.ag-modal [data-ri]', L => L.map(b => b.textContent.trim()));
      await page.keyboard.press('Escape'); await page.waitForTimeout(200);
      check('izinli servis: hazır alt kaynak × ile kalkar, "Servis ekle"de geri getirilecekler arasında', !!s2 && s2.length === s1.length - 1 && back.some(t => t.indexOf(sub || '?') >= 0), JSON.stringify({ s1, s2, back }));
    } else check('izinli servis: hazır kutuya kendi kaynağınız çip olarak eklenir', false, 'Google kutusu yok');
    // sıfırdan Google / OpenAI gibi kutu: serbest başlık (Türkçe, boşluklu), açıklama, başlıklı kaynaklar
    await tik(page, `${SG} .ag-tile-add`); await page.waitForSelector('.ag-modal #ag-an', { timeout: 10000 });
    await page.fill('#ag-ad', 'Yapay zekâ tarayıcıları');
    await addForm('Yapay Zekâ Botları', '', [['Arama botu', 'https://ornek.com/arama.json'], ['Kullanıcı istekleri', 'https://ornek.com/kullanici.json']]);
    const yz = await chips(SG, 'Yapay Zekâ Botları');
    const yzd = await page.evaluate(() => { const x = Array.from(document.querySelectorAll('#ag-svc-card .ag-tile')).find(e => (e.querySelector('.ag-tile-m b') || {}).textContent === 'Yapay Zekâ Botları'); return x ? x.querySelector('.ag-tile-m small').textContent : null; });
    check('izinli servis: sıfırdan kutu serbest başlık, açıklama ve başlıklı kaynaklarla kurulur (OpenAI gibi)', !!yz && yz.join('|') === 'Arama botu|Kullanıcı istekleri' && yzd === 'Yapay zekâ tarayıcıları', JSON.stringify({ yz, yzd }));
    // ham liste adı ekranda görünmez (x-…, extra-…, kutu--kaynak)
    const ham = await page.evaluate(() => (document.querySelector('#ag-app').innerText.match(/\b(x-[a-z0-9-]+|extra-[A-Za-z0-9._-]+|[a-z0-9]+--[a-z0-9-]+)\b/g) || []).slice(0, 5));
    check('kutular: ekranda ham liste adı yok', ham.length === 0, ham.join(', '));
    // sağlayıcı banının ortak port listesi: servis adlarıyla özet ve CSF'e yazılan değer; "Değiştir" servis çipli pencere (hariç kipi
    // yok); SSH seçilince CSF değeri TCP 22,80,443 olur, Uygula taslağa yazar
    // sağlayıcının kuralı (1.17): her sağlayıcının kuralı KENDİ satırında, kiralık listelerin kural bağlantısı ve penceresiyle (clmode); ortak port
    // listesi yok. Kuralın kesmediği servise gelen ihlal o sağlayıcının satırında (servis, IP sayısı, adres bağlantısı) ve ayrıntısında, seçenek
    // "Kuralı değiştir". Test sağlayıcısının ayrıntı verisine SMTP ihlali enjekte edilir
    const spr = async route => { const pd = route.request().postData() || '';
      if (!/^a=src_ips/.test(pd) || !/asn=AS64500/.test(pd)) return route.continue();
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, ips: [['198.51.100.25', 'smtp', 0, '']] }) }); };
    await page.route('**/api.php', spr);
    await ac('ASN_BAN'); await page.waitForSelector('#ag-asn-add', { timeout: 10000 }).catch(() => {});
    await page.fill('#ag-asn-add', 'AS64500').catch(() => {}); await tik(page, '[data-act="asnaddin"]'); await page.waitForTimeout(600);
    await page.waitForSelector('#ag-prow-AS64500 .ag-prow-x .ag-cidr', { timeout: 10000 }).catch(() => {});
    const ap0 = await page.evaluate(() => { const b = document.querySelector('#ag-prow-AS64500 [data-act="clmode"][data-v="AS64500"]');
      return { t: b ? b.innerText : '', eski: !!document.querySelector('#ag-prov-card [data-act="asnports"], #ag-prov-card [data-act="asnmode"], #ag-prov-card [data-act="asnsvcadd"]') }; });
    check('sağlayıcı kuralı: satırda kendi kuralı (kaydı yoksa Web), ortak port listesi bölümü ve kip çipleri yok', /Kapalı: Web/.test(ap0.t) && !ap0.eski, JSON.stringify(ap0));
    const apSrc = await page.evaluate(() => { const r = document.querySelector('#ag-prow-AS64500'); const n = r && Array.from(r.querySelectorAll('.ag-prow-x')).find(x => x.querySelector('.ag-cidr[data-ip="198.51.100.25"]'));
      return { not: n ? n.innerText.replace(/\s+/g, ' ') : '' }; });
    check('sağlayıcı kuralı: kuralın kesmediği serviste ihlal sağlayıcının satırında (servis, IP sayısı, adres)', /Posta gönderme \(SMTP\) 1 IP/.test(apSrc.not), JSON.stringify(apSrc));
    // eklenen sağlayıcının ayrıntısı kendiliğinden açılır; açık değilse açılır
    if (!(await page.$('#ag-prov-card #ag-srcd'))) { await tik(page, '#ag-prow-AS64500 [data-act="srcinfo"][data-v="AS64500"]'); await page.waitForSelector('#ag-prov-card #ag-srcd', { timeout: 10000 }).catch(() => {}); }
    await page.waitForSelector('#ag-prov-card .ag-srcd [data-act="clmode"]', { timeout: 10000 }).catch(() => {});
    const sdA = await page.evaluate(() => { const d = document.querySelector('#ag-prov-card .ag-srcd'); if (!d) return null;
      return { chg: !!d.querySelector('[data-act="clmode"][data-v="AS64500"]'), eski: !!d.querySelector('[data-act="asnmode"], [data-act="asnports"]'), smtp: /Posta gönderme/.test(d.innerText) }; });
    check('sağlayıcı ayrıntısı: kuralın kesmediği servisi söyler, seçenek Kuralı değiştir (kiralık listeyle aynı bağlantı)', !!sdA && sdA.chg && !sdA.eski && sdA.smtp, JSON.stringify(sdA));
    await page.unroute('**/api.php', spr);
    await tik(page, '#ag-prow-AS64500 .ag-chips [data-act="clmode"]'); await page.waitForSelector('.ag-modal #ag-svcbox [data-svc="ssh"]', { timeout: 10000 }).catch(() => {});
    const ap1 = await page.evaluate(() => { const m = document.querySelector('.ag-modal'); if (!m) return null;
      return { web: !!m.querySelector('[data-svc="web"].on'), modes: m.querySelectorAll('.ag-chip[data-mode]').length, out: !!m.querySelector('[data-svc="mout"],[data-svc="wout"]') }; });
    check('sağlayıcı kuralı: pencere kiralık listelerinkiyle aynı (üç kip, servis çipleri, Web seçili, giden servis yok)', !!ap1 && ap1.web && ap1.modes === 3 && !ap1.out, JSON.stringify(ap1));
    // Posta gönderme seçilince port 25 uyarısı (Web'de yok)
    const apW = async () => page.evaluate(() => { const m = document.querySelector('.ag-modal'); const h = m && m.querySelector('#ag-hints');
      return { mail: !!h && h.style.display !== 'none' && /port 25/.test(h.innerText) }; });
    const apM0 = await apW();
    await page.click('.ag-modal [data-svc="smtp"]').catch(() => {}); await page.waitForTimeout(200);
    const apM1 = await apW();
    await page.click('.ag-modal [data-svc="smtp"]').catch(() => {}); await page.waitForTimeout(200);
    check('sağlayıcı kuralı: posta uyarısı yalnız posta gönderme seçilince', !apM0.mail && apM1.mail, JSON.stringify([apM0, apM1]));
    await page.click('.ag-modal [data-svc="ssh"]').catch(() => {}); await page.waitForTimeout(200);
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(300); await layoutChecks(page, 'saglayici-kural', w); }
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.click('.ag-modal [data-m="ok"]').catch(() => {}); await page.waitForTimeout(400);
    const ap3 = await page.evaluate(() => ((document.querySelector('#ag-prow-AS64500 .ag-chips [data-act="clmode"]') || {}).innerText || ''));
    check('sağlayıcı kuralı: Uygula taslağa yazar, satır "Kapalı: Web, SSH", kaydet çubuğu çıkar', /Kapalı: Web, SSH/.test(ap3) && !!(await page.$('.ag-savebar')), JSON.stringify(ap3));
    // "Her şey" kipi: satır "Her şey kapalı" der (öteki sağlayıcıların kuralı değişmez)
    await tik(page, '#ag-prow-AS64500 .ag-chips [data-act="clmode"]'); await page.waitForSelector('.ag-modal .ag-chip[data-mode="all"]', { timeout: 10000 }).catch(() => {});
    await page.click('.ag-modal .ag-chip[data-mode="all"]').catch(() => {}); await page.waitForTimeout(200);
    await page.click('.ag-modal [data-m="ok"]').catch(() => {}); await page.waitForTimeout(400);
    const ap4 = await page.evaluate(() => ((document.querySelector('#ag-prow-AS64500 .ag-chips [data-act="clmode"]') || {}).innerText || ''));
    check('sağlayıcı kuralı: Her şey seçilince satır "Her şey kapalı"', /Her şey kapalı/.test(ap4), JSON.stringify(ap4));
    for (const w of [1280, 390]) { await page.setViewportSize({ width: w, height: 900 }); await page.waitForTimeout(400); await layoutChecks(page, 'prov-kutular', w); await shot(`prov-kutular-${w}`); }
    await page.setViewportSize({ width: 1280, height: 900 });
    await tik(page, '[data-act="cfgdiscard"]'); await page.waitForTimeout(400);
  }
  await page.waitForTimeout(3000); await page.keyboard.press('Escape');
  check('JS hatası yok', errs.length === 0, errs.slice(0, 3).join(' | '));
  rolRapor();
  await browser.close();
  console.log(`Arayüz: ${N} denetim, ${F} beklenmeyen`);
  process.exit(F ? 1 : 0);
})().catch(e => { console.log('  ✗ HATA: ' + e.message + (errs.length ? ' · sayfa hataları: ' + errs.slice(0, 3).join(' | ') : '')); process.exit(1); });
