<?php
// Tek ayar şeması (T-1): motorun CFG_SCHEMA dizisi her ayarın tek tanımı. Bu betik şemadan türeyenlerin doğru, kopyaların yok olduğunu
// denetler. Çıktı: her bulgu "SEMA <tab> anahtar <tab> - <tab> açıklama" satırı (boşsa geçti).
// kullanım: php sema_check.php MOTOR API.PHP AG.JS CONFIG.ENV.EXAMPLE README.MD GET.JSON DEĞERLER.TSV
[$_, $eng, $api, $js, $ex, $rd, $gj, $vt] = $argv;
$E = file_get_contents($eng); $A = file_get_contents($api); $J = file_get_contents($js);
$X = file_get_contents($ex); $R = file_get_contents($rd); $G = json_decode(file_get_contents($gj), true);
$out = [];
$bad = function (string $k, string $m) use (&$out) { $out[] = "SEMA\t$k\t-\t$m"; };

// şema satırları motor dosyasından (dizinin elemanları)
if (!preg_match('/^CFG_SCHEMA=\(\n(.*?)\n\)$/ms', $E, $m)) { echo "SEMA\t-\t-\tmotorda CFG_SCHEMA dizisi bulunamadı\n"; exit; }
preg_match_all("/^ +'([A-Z][A-Z0-9_]+)\\|([^|]*)\\|([^|]*)\\|([^|']*)'/m", $m[1], $rr, PREG_SET_ORDER);
$S = [];
foreach ($rr as $r) {
    if (isset($S[$r[1]])) { $bad($r[1], 'şemada iki kez'); }
    $S[$r[1]] = ['r' => $r[2], 'd' => $r[3], 'f' => $r[4]];
    if (!preg_match('/^(o:[^,|]+(,[^,|]+)*|f|[0-9]+-[0-9]+)$/', $r[2])) { $bad($r[1], "denetim biçimi tanınmıyor: {$r[2]}"); }
    if (preg_match('/[^tpknc]/', $r[4])) { $bad($r[1], "bilinmeyen bayrak: {$r[4]}"); }
}
if (count($S) < 50) { $bad('-', 'şemada yalnız ' . count($S) . ' anahtar okundu'); }

// 1) kopyalar yok: motorda elle yazılmış liste / dal / dosya başı varsayılanı, api.php'de anahtar listesi, panelde sınır / deneme listesi
foreach (['CFG_KEYS', 'PROV_KEYS', 'CFG_TRY_KEYS'] as $n) {
    if (preg_match('/^' . $n . '="[A-Z]/m', $E)) { $bad($n, 'motorda elle yazılmış liste (şemadan üretilmeli)'); }
}
$a = strpos($E, "\ncfg_check() {"); $b = strpos($E, "\ncfg_rules() {", (int) $a);
$cc = $a !== false && $b !== false ? substr($E, $a, $b - $a) : '';
if ($cc === '') { $bad('cfg_check', 'motorda cfg_check bulunamadı'); }
if (preg_match_all('/^ +([A-Z][A-Z0-9_|]+)\) (opts="|lo=[0-9])/m', $cc, $mm)) { $bad(implode(',', $mm[1]), 'cfg_check\'te elle yazılmış sınır / seçenek dalı (şemada olmalı)'); }
foreach ($S as $k => $s) {
    $has = preg_match('/^ +([A-Z0-9_]+\|)*' . $k . '(\|[A-Z0-9_]+)*\)(\s.*)?$/m', $cc);
    if ($s['r'] === 'f' && !$has) { $bad($k, 'şemada özel denetim (f) ama cfg_check\'te dalı yok'); }
    if ($s['r'] !== 'f' && $has) { $bad($k, 'cfg_check\'te özel dalı var ama şemada f değil'); }
    if (preg_match('/^[^#\n]*\b' . $k . '="\$\{' . $k . ':?-/m', $E)) { $bad($k, 'motorda dosya başı varsayılanı elle yazılmış (şemadan gelmeli)'); }
}
foreach (['RULE_B24_PERM_N', 'REVIEW_DAYS', 'ABUSE_IP_MAX'] as $k) {
    if (strpos($A, "'$k'") !== false) { $bad($k, 'api.php\'de ayar anahtarı listesi (motorun şeması karar verir)'); }
}
if (preg_match('/\$(keys|try)\s*=\s*\[\s*\'[A-Z]/', $A)) { $bad('api.php', 'api.php\'de elle yazılmış anahtar listesi'); }
if (preg_match_all('/\b([A-Z][A-Z0-9_]+): \[-?[0-9]+, *-?[0-9]+\]/', $J, $mm)) {
    foreach (array_unique($mm[1]) as $k) { if (isset($S[$k])) { $bad($k, 'ag.js\'te elle yazılmış sayı sınırı (şemadan okunmalı)'); } }
}
if (preg_match('/\b(TRY_KEYS|RANGES)\s*=\s*[\[{]/', $J)) { $bad('ag.js', 'ag.js\'te elle yazılmış sınır / deneme anahtarı listesi (RANGES / TRY_KEYS)'); }

// 2) --config get --json şemayı aynen verir; varsayılanlar şemadan
$GS = $G['schema'] ?? null; $GD = $G['defaults'] ?? null;
if (!is_array($GS) || !is_array($GD)) { $bad('-', '--config get --json schema / defaults vermiyor'); $GS = []; $GD = []; }
foreach ($S as $k => $s) {
    $g = $GS[$k] ?? null;
    if ($g === null) { $bad($k, '--config get şemasında yok'); continue; }
    if ($s['r'] === 'f') { $ok = !empty($g['f']); }
    elseif (strpos($s['r'], 'o:') === 0) { $ok = ($g['o'] ?? null) === explode(',', substr($s['r'], 2)); }
    else { [$lo, $hi] = array_map('intval', explode('-', $s['r'])); $ok = ($g['r'] ?? null) === [$lo, $hi]; }
    if (!$ok) { $bad($k, 'şema JSON\'u motorun satırından farklı: ' . json_encode($g)); }
    if (!empty($g['t']) !== (strpos($s['f'], 't') !== false)) { $bad($k, 'deneme bayrağı JSON\'da farklı'); }
    $nd = strpos($s['f'], 'n') !== false;
    if ($nd && array_key_exists($k, $GD)) { $bad($k, 'n bayraklı ("auto") varsayılan panele gidiyor'); }
    if (!$nd && ($GD[$k] ?? null) !== $s['d']) { $bad($k, 'panele giden varsayılan şemadan farklı: ' . json_encode($GD[$k] ?? null) . ' / ' . $s['d']); }
}
foreach (array_keys($GS) as $k) { if (!isset($S[$k])) { $bad($k, 'JSON şemasında var, motor şemasında yok'); } }

// 3) panelin sayı kutusu çizdiği her ayarın şemada aralığı var (field('K', …))
preg_match_all("/\\bfield\\('([A-Z][A-Z0-9_]+)'/", $J, $mm);
// ayar tablosu (setTable, 1.16.14): satırın hücreleri cells: ['K', …] dizisinde — onlar da sayı / süre kutusu çizer
preg_match_all("/cells: \\[([^\\]]*)\\]/", $J, $cm);
foreach ($cm[1] as $cl) { if (preg_match_all("/'([A-Z][A-Z0-9_]+)'/", $cl, $ck)) { foreach ($ck[1] as $k) { $mm[1][] = $k; } } }
// 1.16.17: tabloların hücreleri tek tanımdan (var STB_RF / STB_KEEP = { … })
preg_match_all("/var STB_(?:RF|KEEP) = \\{([\\s\\S]*?)\\};/", $J, $cm);
foreach ($cm[1] as $cl) { if (preg_match_all("/'([A-Z][A-Z0-9_]+)'/", $cl, $ck)) { foreach ($ck[1] as $k) { $mm[1][] = $k; } } }
foreach (array_unique($mm[1]) as $k) { if (!isset($S[$k]) || !preg_match('/^[0-9]+-[0-9]+$/', $S[$k]['r'])) { $bad($k, 'panel sayı kutusu çiziyor ama şemada aralığı yok'); } }
if (count($mm[1]) < 10) { $bad('ag.js', 'panelde field(\'…\') çağrısı bulunamadı (desen eskidi)'); }

// 4) her ayarın sınamada en az bir örnek değeri var (f dallarının çalıştığı böyle görülür)
$seen = [];
foreach (file($vt, FILE_IGNORE_NEW_LINES) as $l) { $seen[explode("\t", $l, 2)[0]] = 1; }
foreach ($S as $k => $s) { if (strpos($s['f'], 'c') === false && !isset($seen[$k])) { $bad($k, 'sınama değerleri arasında örneği yok'); } }

// 5) belgeler: config.env.example'daki sayı / seçenek ayarları ve README'deki "`ANAHTAR` … default N" şemanın varsayılanı
preg_match_all('/^(?:#\s*)?([A-Z][A-Z0-9_]+)=("[^"]*"|\S*)/m', $X, $mm, PREG_SET_ORDER);
$nx = 0;
foreach ($mm as $x) {
    $k = $x[1]; $v = trim($x[2], '"');
    if (!isset($S[$k]) || $S[$k]['r'] === 'f' || strpos($S[$k]['f'], 'n') !== false) { continue; }
    $nx++;
    if ($v !== $S[$k]['d']) { $bad($k, "config.env.example \"$v\", şema \"{$S[$k]['d']}\""); }
}
if ($nx < 20) { $bad('config.env.example', "yalnız $nx ayar karşılaştırılabildi (desen eskidi)"); }
preg_match_all('/`([A-Z][A-Z0-9_]+)`([^`.;]{0,40}?)\bdefault ([0-9]+)/', preg_replace('/\s+/', ' ', $R), $mm, PREG_SET_ORDER);
$nr = 0;
foreach ($mm as $x) {
    if (!isset($S[$x[1]])) { continue; }
    $nr++;
    if ($x[3] !== $S[$x[1]]['d']) { $bad($x[1], "README \"default {$x[3]}\", şema \"{$S[$x[1]]['d']}\""); }
}
if ($nr < 5) { $bad('README.md', "yalnız $nr varsayılan karşılaştırılabildi (desen eskidi)"); }
if ($out) { echo implode("\n", $out), "\n"; }
