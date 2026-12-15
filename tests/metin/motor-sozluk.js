// MOTOR METNİ ↔ PANEL SÖZLÜĞÜ genel eşitlik (S5): aynı söz iki yerde yazılıyorsa (motorun M_* metni: e-posta, Slack, düz metin sorgu;
// panelin sözlüğü: ekran) iki dilde de aynı olmalı. Tek tek kurallar (M_FE_*, M_PERMB, rj_* …) ayrı testlerde; bu genel tarama:
//   1) motor ile panelde TÜRKÇESİ aynı olan her metin çiftinin İNGİLİZCESİ de aynıdır,
//   2) İNGİLİZCESİ aynı olan her çiftin TÜRKÇESİ de aynıdır.
// Karşılaştırmada yer tutucular (%s, {0}) tek işarete iner; baştaki / sondaki boşluk ve sondaki nokta sayılmaz. Bilerek farklı
// bırakılan çift IZIN listesine gerekçesiyle yazılır.
//   node tests/metin/motor-sozluk.js whm/assets/ag.js csf_autogroup.sh
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8'), sh = fs.readFileSync(process.argv[3], 'utf8');
const enAt = src.indexOf('\n    en: {'), dEnd = src.indexOf('\n  };', enAt);
const re = /(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]*): '((?:[^'\\]|\\.)*)'/g;
function dict(seg) { const o = {}; let m; re.lastIndex = 0; while ((m = re.exec(seg))) if (!(m[1] in o)) o[m[1]] = m[2].replace(/\\'/g, "'"); return o; }
const PT = dict(src.slice(src.indexOf('var DICT = {'), enAt)), PE = dict(src.slice(enAt, dEnd));
const b0 = sh.indexOf('if [ "$MSG_LANG" = "tr" ]; then'), b1 = sh.indexOf('\nelse\n', b0), b2 = sh.indexOf('\nfi\n', b1);
const MT = {}, ME = {};
for (const [o, seg] of [[MT, sh.slice(b0, b1)], [ME, sh.slice(b1, b2)]])
  for (const m of seg.matchAll(/(M_[A-Z0-9_]+)="((?:[^"\\]|\\.)*)"/g)) o[m[1]] = m[2].replace(/\\"/g, '"');
const norm = v => String(v).replace(/%s|\{\d+\}/g, '§').replace(/\s+/g, ' ').trim().replace(/\.$/, '');
// kısa sözcükler (tek sözcük, 12 karakterden kısa) bağlama göre başka çevrilebilir ("ban", "açık"): taranmaz
const worth = v => { const n = norm(v); return n.length >= 12 && /\s/.test(n); };
const IZIN = new Set([
  // 'M_AD|anahtar'   — gerekçe
]);
function idx(d) { const o = {}; for (const k of Object.keys(d)) { if (!worth(d[k])) continue; (o[norm(d[k])] = o[norm(d[k])] || []).push(k); } return o; }
let bad = 0, pairs = 0;
function scan(Ma, Pa, Mb, Pb, la, lb) {
  const ix = idx(Pa);
  for (const mk of Object.keys(Ma)) {
    if (!worth(Ma[mk]) || !(mk in Mb)) continue;
    for (const pk of ix[norm(Ma[mk])] || []) {
      if (!(pk in Pb)) continue;
      pairs++;
      if (norm(Mb[mk]) !== norm(Pb[pk]) && !IZIN.has(mk + '|' + pk)) {
        bad++; console.log(`  ✗ ${mk} ↔ ${pk}: ${la} aynı («${norm(Ma[mk])}»), ${lb} farklı:\n      motor «${norm(Mb[mk])}»\n      panel «${norm(Pb[pk])}»`);
      }
    }
  }
}
scan(MT, PT, ME, PE, 'TR', 'EN');
scan(ME, PE, MT, PT, 'EN', 'TR');
if (bad) { console.log(`DÜŞTÜ: motor ↔ panel sözlüğü ${bad} çelişki (${pairs} ortak metin)`); process.exit(1); }
console.log(`GEÇTİ: motor ↔ panel sözlüğü (${pairs} ortak metin iki dilde aynı)`);
