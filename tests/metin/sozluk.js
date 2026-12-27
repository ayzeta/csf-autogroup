// Sözlük kapsamı: panelde rozet olarak görünen her durum etiketinin Terimler sözlüğünde (TERMS) bir maddesi olmalı.
// Etiket, madde adında geçiyorsa (büyük/küçük harf duyarsız; "Kalıcı / geçici" gibi birleşik maddeler dahil) kapsanmış sayılır.
// Yeni bir durum rozeti eklendiğinde anahtarı ETIKET listesine ekleyin.
//   node tests/metin/sozluk.js whm/assets/ag.js
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const ETIKET = ['ab_b', 'ab_i', 'ab_y', 'ab_s', 'ab_g', 'po', 'ev_under_ban', 'rep_n', 'ev_warn16', 'ev_warnpfx', 'ev_warnb24', 'ev_warnb64', 'u_b64', 'ev_warns56', 'ev_warnn48', 'ev_warnpfx6', 'u_s56', 'u_n48', 'u_pfx6', 'ev_skip_wl', 'kind_perm', 'kind_temp', 'kind_promoted',
  'kind_manual', 'kind_partial', 'kind_lfdnet', 'kind_ext', 'dnd_s', 'f_old', 'ev_health_fail', 'ev_health_ok'];
// Bir maddenin birden çok rozeti açıkladığı yerler (1.16.27): rozet madde gövdesinde «etiket» olarak geçer. Madde adı TR / EN
const GRUP = { ev_svc_fail: 'Yenilenemeyen kaynak|Source not refreshing', ev_cloud_fail: 'Yenilenemeyen kaynak|Source not refreshing',
  ev_svcx_fail: 'Yenilenemeyen kaynak|Source not refreshing', ev_ripe_fail: 'Yenilenemeyen kaynak|Source not refreshing', ev_net_fail: 'Yenilenemeyen kaynak|Source not refreshing', ev_geo_fail: 'Yenilenemeyen kaynak|Source not refreshing',
  ev_own_fail: 'Yenilenemeyen kaynak|Source not refreshing', ev_imu_fail: 'Yenilenemeyen kaynak|Source not refreshing',
  ev_cdn_fail: 'Yenilenemeyen kaynak|Source not refreshing', ev_bkl_fail: 'Yenilenemeyen kaynak|Source not refreshing', ev_limit_gone: 'İzlenen|Watched' };
const enAt = src.indexOf('\n    en: {');
function val(seg, k) {
  const m = new RegExp('(?<![A-Za-z0-9_])' + k + ": '((?:[^'\\\\]|\\\\.)*)'").exec(seg);
  return m ? m[1].replace(/\\'/g, "'") : null;
}
const tm = /var TERMS = (\{ tr: .*\});/.exec(src);
if (!tm) { console.log('  ✗ TERMS bulunamadı'); process.exit(1); }
const TERMS = Function('return ' + tm[1])();
let bad = 0;
for (const [lang, seg] of [['tr', src.slice(0, enAt)], ['en', src.slice(enAt)]]) {
  const terms = TERMS[lang].filter(x => x[0] !== '§').map(x => x[0].toLowerCase());
  for (const k of ETIKET) {
    const v = val(seg, k);
    if (v == null) { console.log(`  ✗ ${lang}: ${k} sözlükte yok (ag.js metni)`); bad++; continue; }
    const l = v.toLowerCase().replace(/ · .*$/, '');
    if (!terms.some(t => t.includes(l))) { console.log(`  ✗ ${lang}: «${v}» (${k}) Terimler sözlüğünde açıklanmıyor`); bad++; }
  }
  for (const [k, tt] of Object.entries(GRUP)) {
    const v = val(seg, k), ad = tt.split('|')[lang === 'tr' ? 0 : 1], it = TERMS[lang].filter(x => x[0] === ad)[0];
    if (v == null) { console.log(`  ✗ ${lang}: ${k} sözlükte yok (ag.js metni)`); bad++; continue; }
    if (!it || it[1].indexOf('«' + v + '»') < 0) { console.log(`  ✗ ${lang}: «${v}» (${k}) Terimler'in «${ad}» maddesinde anılmıyor`); bad++; }
  }
  // SADE SÖZLÜK (1.16.46): madde terimin ne olduğunu söyler; ayar yolu, varsayılan ve işleyiş ayrıntısı ayarın ipucundadır. Madde en çok
  // 400 karakter (önce AbuseIPDB 987, İzin listesi 625: maddeler kılavuz gibiydi, aynı bilgi ipuçlarında da yazıyordu)
  for (const x of TERMS[lang]) if (x[0] !== '§' && x[1].length > 400) { console.log(`  ✗ ${lang}: «${x[0]}» maddesi ${x[1].length} karakter (en çok 400)`); bad++; }
}
if (bad) { console.log(`Sözlük kapsamı: ${bad} durum etiketi açıklamasız`); process.exit(1); }
console.log(`Sözlük kapsamı: ${ETIKET.length + Object.keys(GRUP).length} durum etiketinin hepsi Terimler'de (tr + en)`);
