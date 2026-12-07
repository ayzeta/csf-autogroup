// STANDART (1.16.57): CSF'te duran HER aralık banı Aktif banlar listesinde (durum çıktısının "groups"u).
// Kullanım: node aralik-say.js DURUM.json csf.deny csf.tempban → çıkış 0: csf.deny'nin düz aralık satırları ve csf.tempban'ın süresi
// dolmamış aralıkları, listedeki tam (kısmi olmayan) aralık banlarıyla birebir aynı; değilse eksik / fazla adresleri basar, çıkış 1
'use strict';
const fs = require('fs');
const [st, deny, temp] = process.argv.slice(2);
const S = JSON.parse(fs.readFileSync(st, 'utf8'));
const now = Date.now() / 1000;
const want = new Set();
for (const l of fs.readFileSync(deny, 'utf8').split('\n')) {
  const m = /^(\d+\.\d+\.\d+\.\d+\/\d+)(\s|$)/.exec(l);
  if (m) want.add(m[1]);
}
for (const l of fs.readFileSync(temp, 'utf8').split('\n')) {
  const p = l.split('|');
  if (p.length < 5 || !/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(p[1])) continue;
  if (+p[0] + +p[4] > now) want.add(p[1]);
}
const have = new Set((S.groups || []).filter(g => g.kind !== 'partial' && /\//.test(g.cidr)).map(g => g.cidr));
const miss = [...want].filter(c => !have.has(c)), extra = [...have].filter(c => !want.has(c));
if (miss.length || extra.length || !want.size) { console.log('eksik:', miss.join(' ') || '-', ' fazla:', extra.join(' ') || '-', ' csf:', want.size); process.exit(1); }
