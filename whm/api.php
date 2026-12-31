#!/usr/local/cpanel/3rdparty/bin/php
<?php
/**
 * CSF Auto-Group — WHM eklentisi JSON uçları.
 * Shebang, kurulumda sunucudaki gerçek PHP yoluna göre yeniden yazılır.
 *
 * Her uç: WHM + root + "all" yetkisi (ag_guard) ve POST + CSRF (ag_csrf_check). Tek istisna tempban_check: yalnız okur,
 * GET ve CSRF anahtarsız (gerekçe işlevin başında).
 * Girdiler burada katı desenlerden geçer; script aynı kontrolü ikinci kez yapar.
 */

declare(strict_types=1);

require_once __DIR__ . '/lib.php';

const AG_RE_16   = '/^([0-9]{1,3})\.([0-9]{1,3})$/';
const AG_RE_24   = '/^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/';
// izleme anahtarı: blok öneki (a.b.c) ya da izlenen aralığın CIDR'i (/8 … /23; motorun forget / rewatch denetimiyle aynı)
const AG_RE_WATCH = '/^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3}\/([89]|1[0-9]|2[0-3]))?$/';
const AG_RE_IP   = '/^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/';
const AG_RE_CIDR = '/^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/';
// IPv6 adresi: yalnız karakter ön kapısı (onaltılık, ':' ve gömülü IPv4 için '.'; en az bir ':'). Adresi motor doğrular (ip6_hex)
const AG_RE_IP6  = '/^(?=[0-9A-Fa-f:.]*:)[0-9A-Fa-f:.]{2,45}$/';

/** Desene uyan ve her okteti 0–255 olan girdi mi? */
function ag_valid(string $re, string $v): bool
{
    if (!preg_match($re, $v, $m)) {
        return false;
    }
    for ($i = 1; $i <= 4; $i++) {
        if (isset($m[$i]) && $m[$i] !== '' && (int) $m[$i] > 255) {
            return false;
        }
    }
    return !isset($m[6]) || ((int) $m[6] >= 1 && (int) $m[6] <= 32);
}

/**
 * tempban_check — "bu IP şu an geçici banlı mı" (dışarıdan çağıran: WHMCS CSF Self-Service Unblock eklentisi, sunucu tarafından
 * create_user_session ile açılan root oturumuyla). TEK İSTİSNA: GET ve CSRF anahtarsız. CSRF denetimi durum değiştiren istekler
 * içindir; bu uç yalnız okur (dosyaya yazmaz, kilit almaz, motoru çağırmaz, ag_bootstrap'ı da çağırmaz). Koruma yerinde: WHM'in
 * adresteki cpsess belirteci ve ag_guard (WHM kullanıcısı, root süreç, "all" yetkisi); başka bir site cevabı okuyamaz (CORS yok).
 * Anahtar için index.php'yi açmak (WHM başlığını çizer) her kontrole bir ağır istek eklerdi.
 * Okuma motorun tek okuyucusuyla aynı (csf_autogroup.sh tb_load / tb_cover): satır "zaman|adres|portlar|yön|süre|yorum"; satır
 * dosyada duruyorsa ban da duruyor (lfd satırı kuralıyla birlikte siler; ölçüldü) — süresi geçmiş görünen satır da banlı sayılır.
 * Adres tek IP ya da aralık; IP'yi kapsayan her satır sayılır, port sınırlı satır da. until = en geç biten satırın bitişi.
 * Dosya yoksa ban yok; dosya var ama okunamıyorsa ok:false (çağıran "ban yok" saymasın, kendi yoluna düşsün).
 */
/** IPv6 adresinin 16 baytlık hâli (geçersizse null). Aralık ve IPv4 adresi kabul edilmez. */
function ag_ip6_bin(string $ip): ?string
{
    if (!preg_match(AG_RE_IP6, $ip)) {
        return null;
    }
    $b = @inet_pton($ip);
    return ($b !== false && strlen($b) === 16) ? $b : null;
}

/** $bin (16 bayt) $net/$bits öneğinin içinde mi. */
function ag_in6(string $bin, string $net, int $bits): bool
{
    $full = intdiv($bits, 8);
    $rem = $bits % 8;
    if ($full > 0 && strncmp($bin, $net, $full) !== 0) {
        return false;
    }
    if ($rem === 0) {
        return true;
    }
    $mask = (0xFF << (8 - $rem)) & 0xFF;
    return (ord($bin[$full]) & $mask) === (ord($net[$full]) & $mask);
}

function ag_tempban_check(string $ip): void
{
    // IPv6 (1.19.3): aynı cevap alanları. Satırdaki adres ikili hâliyle karşılaştırılır (elle yazılmış uzun / büyük harfli satır da
    // aynı adrestir); rows[].addr dosyadaki yazımıyla döner. IPv4 sorgusu IPv6 satırını, IPv6 sorgusu IPv4 satırını saymaz
    $b6 = ag_valid(AG_RE_IP, $ip) ? null : ag_ip6_bin($ip);
    if ($b6 === null && !ag_valid(AG_RE_IP, $ip)) {
        ag_json(['ok' => false, 'error' => 'bad_ip'], 400);
    }
    $f = ag_path('CSF_VAR', '/var/lib/csf', 'AG_CSF_VAR') . '/csf.tempban';    // AG_CSF_VAR: yalnız test (HTTP isteği ortam değişkeni kuramaz)
    if (!file_exists($f)) {
        ag_json(['ok' => true, 'blocked' => false, 'until' => null, 'ports' => '', 'rows' => [], 'locked_read' => true]);
    }
    // csf / lfd dosyayı yerinde yeniden yazar (özel kilit + sıfırla + geri yaz; ölçüldü, 1.16.49): okuma onların kilidine uyar (LOCK_SH),
    // yoksa o kısa anda dosya boş okunur ve banlı IP "ban yok" görünür. Kilit alınamazsa yine okunur (lfd'nin eski davranışı)
    $txt = false;
    $lk = false;
    if (is_file($f) && is_readable($f) && ($fh = @fopen($f, 'rb')) !== false) {   // dizin de "okunamıyor" (PHP onu boş okur)
        $lk = @flock($fh, LOCK_SH);
        $txt = stream_get_contents($fh);
        if ($lk) { @flock($fh, LOCK_UN); }
        fclose($fh);
    }
    if ($txt === false) {
        ag_json(['ok' => false, 'error' => 'unreadable'], 500);
    }
    $n = ip2long($ip);
    $rows = [];
    $until = null;
    $ports = [];
    foreach (preg_split('/\R/', $txt) as $line) {
        $p = explode('|', $line, 6);
        if (count($p) < 5 || $p[1] === '') {
            continue;
        }
        $addr = $p[1];
        if ($b6 !== null || strpos($addr, ':') !== false) {
            if ($b6 === null || strpos($addr, ':') === false) {
                continue;
            }
            $q = explode('/', $addr, 2);
            $nb = @inet_pton($q[0]);
            $bits = isset($q[1]) ? (ctype_digit($q[1]) ? (int) $q[1] : -1) : 128;
            if ($nb === false || strlen($nb) !== 16 || $bits < 0 || $bits > 128 || !ag_in6($b6, $nb, $bits)) {
                continue;
            }
        } elseif (strpos($addr, '/') !== false) {
            [$net, $bits] = explode('/', $addr, 2);
            $nl = ip2long($net);
            if ($nl === false || !ctype_digit($bits) || (int) $bits < 0 || (int) $bits > 32) {
                continue;
            }
            $mask = (int) $bits === 0 ? 0 : (~0 << (32 - (int) $bits)) & 0xFFFFFFFF;
            if (($n & $mask) !== ($nl & $mask)) {
                continue;
            }
        } elseif ($addr !== $ip) {
            continue;
        }
        $t = ctype_digit($p[0]) ? (int) $p[0] : 0;
        $s = ctype_digit($p[4]) ? (int) $p[4] : 0;
        $end = $t + $s;
        $until = $until === null ? $end : max($until, $end);
        if ($p[2] !== '') {
            $ports[] = $p[2];
        }
        $rows[] = ['addr' => $addr, 'start' => $t, 'until' => $end, 'ports' => $p[2], 'dir' => $p[3]];
    }
    // ports: port sınırlı satırların portları (virgüllü); bir satır bütün portları kapatıyorsa (portsuz) boş
    $all = false;
    foreach ($rows as $r) {
        $all = $all || $r['ports'] === '';
    }
    ag_json(['ok' => true, 'blocked' => $rows !== [], 'until' => $until,
             'ports' => $all ? '' : implode(',', array_unique($ports)), 'rows' => $rows,
             'locked_read' => $lk]);   // 1.16.49: dosya csf'in paylaşımlı kilidiyle okundu (WHMCS bu yetenekle eski sürümü ayırır)
}

/**
 * runstate — tur şu an çalışıyor mu (panelin "tur çalışıyor" göstergesi, cron tikinden sonra saniyede bir sorulur). Motor tur kilidini
 * alınca /run/csf_autogroup.running'e "PID başlangıç" yazar, bırakırken siler (csf_autogroup.sh RUN_MARK). Burada kilit YOKLANMAZ:
 * kilidi bir an tutan yoklama cron'un flock -n'ine denk gelirse tur atlanır. Motor çağrılmaz (durum çıktısı ~10 sn, tur ~6 sn: durum
 * cevabı geldiğinde tur bitmiş olur). PID yaşamıyorsa (tur yarıda öldü) ya da başka bir sürece geçtiyse çalışmıyor sayılır.
 */
function ag_run_state(): array
{
    $f = ag_path('RUN_MARK', '/run/csf_autogroup.running', 'AG_RUN_MARK');    // AG_RUN_MARK: yalnız test
    $s = is_file($f) ? @file_get_contents($f) : false;
    if ($s === false || !preg_match('/^(\d+) (\d+)\s*$/', $s, $m)) {
        return ['ok' => true, 'running' => false];
    }
    $cmd = @file_get_contents('/proc/' . (int) $m[1] . '/cmdline');
    $on = $cmd !== false && strpos($cmd, 'csf_autogroup') !== false;
    return ['ok' => true, 'running' => $on, 'since' => $on ? (int) $m[2] : null];
}

ag_input_bootstrap();
if (strtoupper(ag_env('REQUEST_METHOD') ?: 'GET') === 'GET' && (string) ($_GET['a'] ?? '') === 'tempban_check') {
    ag_guard();
    ag_tempban_check(trim((string) ($_GET['ip'] ?? '')));
}
/**
 * ip_info — "bu IP'yi şu an ne kapatıyor, kim koydu" (1.16.47; dışarıdan çağıran: WHMCS CSF Self-Service Unblock, yalnız talep açarken ve
 * CSF çıktısında hem izin hem engel izi görünce). tempban_check gibi GET, CSRF'siz, salt okur; motorun tek durum kaydını (--ip-info) verir.
 * Sözleşme: {ok, v, ip, blocked, allowed, allow?{type,src}, by:[{kind, entry, rule, until, source, auto, comment?, lists?}]} — ayrıntı
 * csf_autogroup.sh do_ip_info; bekçi tests/sozlesme ve tests/api-uc. Motor yanıt vermezse ok:false (çağıran bugünkü yoluna düşer).
 */
if (strtoupper(ag_env('REQUEST_METHOD') ?: 'GET') === 'GET' && (string) ($_GET['a'] ?? '') === 'ip_info') {
    ag_guard();
    $ip = trim((string) ($_GET['ip'] ?? ''));
    if (!ag_valid(AG_RE_IP, $ip) && ag_ip6_bin($ip) === null) {       // IPv6 adresi de (1.19.3): motorun IPv6 yolu cevaplar
        ag_json(['ok' => false, 'error' => 'bad_ip'], 400);
    }
    $r = ag_run_json(['--ip-info', $ip], 20);
    ag_json($r, !empty($r['ok']) ? 200 : 500);
}
ag_bootstrap();
ag_guard();
ag_csrf_check();

$a = (string) ($_POST['a'] ?? '');

switch ($a) {

    case 'runstate':
        ag_json(ag_run_state());

    case 'status':
        $d = ag_run_json(['--status', '--json'], 60);
        $d['plugin'] = ag_version();
        $d['user'] = ag_user();
        // "Son ziyaretinden beri yeni": kullanıcı başına son görülme zamanı (seen ucu günceller)
        $seen = AG_STATE . '/seen.' . ag_user();
        $d['last_seen'] = is_file($seen) ? (int) @file_get_contents($seen) : 0;
        ag_json($d);

    case 'seen':
        @file_put_contents(AG_STATE . '/seen.' . ag_user(), (string) time(), LOCK_EX);
        @chmod(AG_STATE . '/seen.' . ag_user(), 0600);
        ag_json(['ok' => true]);

    case 'digest_preview':
        $r = ag_run(['--digest'], 60);
        ag_json(['ok' => $r['rc'] === 0, 'output' => trim($r['out'] . "\n" . $r['err'])]);

    case 'lookup':
        $ip = trim((string) ($_POST['ip'] ?? ''));
        $v6 = (bool) preg_match(AG_RE_IP6, $ip);         // IPv6 adresi: motorun ayrı yolu (tek aşama; hızlı kip yok)
        // IPv6 aralığı (V6b-4, 1.19.11): aralık kartı. Adres ag_ip6_bin ile, genişlik 1–127 (ağ adresine indirmeyi motor yapar)
        if (!$v6 && preg_match('#^([0-9A-Fa-f:.]{2,45})/([0-9]{1,3})$#', $ip, $m6) && ag_ip6_bin($m6[1]) !== null
            && (int) $m6[2] >= 1 && (int) $m6[2] <= 127) {
            $v6 = true;
        }
        if (!$v6 && !ag_valid(AG_RE_IP, $ip)) {
            ag_json(['ok' => false, 'error' => 'bad_ip']);
        }
        // fast=1: kartın ilk aşaması (yalnız karar alanları; panel ardından tam sorguyu ister)
        ag_json(ag_run_json(array_merge(['--lookup', $ip, '--json'], !empty($_POST['fast']) && !$v6 ? ['--fast'] : []), 45));

    case 'abuse_block':                             // aralık kartı düğmesi: AbuseIPDB blok sorgusu (ağ adresiyle /16–/31; motor da denetler)
        $cidr = trim((string) ($_POST['cidr'] ?? ''));
        if (!preg_match('/^([0-9]{1,3}\.){3}[0-9]{1,3}\/(1[6-9]|2[0-9]|3[01])$/', $cidr)) {
            ag_json(['ok' => false, 'error' => 'bad_input']);
        }
        ag_json(ag_run_json(['--abuse-block', $cidr], 30));

    case 'bkl':                                     // CSF blok listesi aç / kapat (Ayarlar → Kaynaklar; motor csf.blocklists satırını değiştirir, csf -ra)
        $n = (string) ($_POST['n'] ?? '');
        $w = (string) ($_POST['w'] ?? '');
        if (!preg_match('/^[A-Za-z0-9_]{1,25}$/', $n) || !in_array($w, ['on', 'off'], true)) {
            ag_json(['ok' => false, 'error' => 'bad_input']);
        }
        ag_json(ag_run_json(['--config', 'blocklist', $n, $w, '--json'], 60));

    case 'netblock':                                // lfd'nin ağ banı (LF_NETBLOCK) kapat / geri aç (Ayarlar → Ban kuralları; csf.conf, lfd yeniden başlar)
        $w = (string) ($_POST['w'] ?? '');
        if (!in_array($w, ['on', 'off'], true)) {
            ag_json(['ok' => false, 'error' => 'bad_input']);
        }
        ag_json(ag_run_json(['--config', 'netblock', $w, '--json'], 60));

    case 'events':                                  // Geçmiş sekmesi: olay kaydından bir sayfa
        $m = (string) ($_POST['m'] ?? 'latest');
        if (!in_array($m, ['latest', 'after', 'before'], true)) {
            ag_json(['ok' => false, 'error' => 'bad_input']);
        }
        $t = max(0, (int) ($_POST['t'] ?? 0));
        $n = max(1, min(1000, (int) ($_POST['n'] ?? 300)));
        // q: Geçmiş araması (1.15.165; motor bütün olay kaydında arar). Tırnak, ters bölü, kontrol karakteri ve baştaki "-" (seçenek
        // sanılmasın) yok; en çok 64 karakter. Motor da aynı denetimi yapar
        $q = trim((string) ($_POST['q'] ?? ''));
        if ($q !== '' && (mb_strlen($q, 'UTF-8') > 64 || !preg_match('/^[^-"\\\\`$\x00-\x1f\x7f][^"\\\\`$\x00-\x1f\x7f]*$/u', $q))) {
            ag_json(['ok' => false, 'error' => 'bad_input']);
        }
        ag_json(ag_run_json($q === '' ? ['--events', $m, (string) $t, (string) $n] : ['--events', $m, (string) $t, (string) $n, $q], 30));

    case 'states':                                  // tek durum kaydı (motor obj_state): Geçmiş'in "şu an" notu; IP ya da CIDR, en çok 300
        // adresler tek tek denetlenir: tek ifadede iç içe grubun 299 kez tekrarı PCRE'de derlenmiyordu ("Internal error"; 1.15.140 canlıda
        // her istek reddedildi)
        $kl = explode(',', trim((string) ($_POST['keys'] ?? '')));
        if (count($kl) < 1 || count($kl) > 300) ag_json(['ok' => false, 'error' => 'bad_input']);
        foreach ($kl as $k) {
            if (!preg_match('/^([0-9]{1,3}\.){3}[0-9]{1,3}(\/([89]|[12][0-9]|3[0-2]))?$/', $k)) ag_json(['ok' => false, 'error' => 'bad_input']);
        }
        ag_json(ag_run_json(array_merge(['--obj-state'], $kl, ['--json']), 45));

    case 'restore_plan':                            // kaldırma penceresi: otomatik blok banı kalkınca geri yüklenecek tekiller (motor restore_plan;
        // kaldırma eylemi aynı işlevden seçer)
        $c = trim((string) ($_POST['c'] ?? ''));
        if (!preg_match('/^([0-9]{1,3}\.){3}[0-9]{1,3}\/([89]|[12][0-9]|3[0-2])$/', $c)) ag_json(['ok' => false, 'error' => 'bad_input']);
        ag_json(ag_run_json(['--restore-plan', $c], 30));

    case 'inside':                                  // elle /16 ya da /24 banının onay penceresi: içindekiler
        $bits = (string) ($_POST['bits'] ?? '');
        $target = trim((string) ($_POST['target'] ?? ''));
        // duyurulan aralık (/8–/23, /16 hariç) ve aralık kartının gösterdiği öteki önekler (/8–/32): hedef tam CIDR'dir
        $pfx = preg_match('/^([89]|1[0-57-9]|2[0-35-9]|3[0-2])$/', $bits) && preg_match('/^([0-9]{1,3}\.){3}[0-9]{1,3}\/' . $bits . '$/', $target);
        if (!$pfx && !($bits === '16' && ag_valid(AG_RE_16, $target)) && !($bits === '24' && ag_valid(AG_RE_24, $target))) {
            ag_json(['ok' => false, 'error' => 'bad_input']);
        }
        // kartta görünecek öteki IP'ler (Kontrol edilecekler satırı, banın / izlemenin dayandığı): şu anki durumları tek durum kaydından
        $ips = trim((string) ($_POST['ips'] ?? ''));
        if ($ips !== '' && !preg_match('/^([0-9]{1,3}\.){3}[0-9]{1,3}(,([0-9]{1,3}\.){3}[0-9]{1,3}){0,299}$/', $ips)) ag_json(['ok' => false, 'error' => 'bad_input']);
        ag_json(ag_run_json(array_merge(['--inside', $pfx ? $target : ($bits === '16' ? $target . '.0.0/16' : $target . '.0/24'), '--json'], $ips !== '' ? ['--states', $ips] : []), 45));

    case 'action':
        $name   = (string) ($_POST['name'] ?? '');
        $target = trim((string) ($_POST['target'] ?? ''));
        $re = [
            'ban1' => AG_RE_IP, 'allow1' => AG_RE_IP, 'unallow1' => AG_RE_IP, 'ban16' => AG_RE_16, 'ban24' => AG_RE_24, 'banpfx' => '/^([0-9]{1,3}\.){3}[0-9]{1,3}\/([89]|1[0-5]|1[7-9]|2[0-3])$/', 'forget' => AG_RE_WATCH,
            'rewatch' => AG_RE_WATCH, 'chttl' => AG_RE_CIDR,
            'unban' => AG_RE_CIDR, 'ignore' => AG_RE_CIDR, 'unignore' => AG_RE_CIDR,
            'expire' => '/^[0-9]{2,4}$/',          // hedef: arayüzün gördüğü "eski" gün sayısı
        ];
        // IPv6 adresi (1.19.7): tek adres için banla / banı kaldır / izin ver / izni kaldır; motorun ayrı yolu (yalnız "Her şey" banı)
        // süreyi değiştir (1.19.10): IPv6 adresi de (geçici ban ya da geçici izin)
        // sustur / susturmayı bitir (1.19.13, V7b): IPv6 adresi de
        $v6 = in_array($name, ['ban1', 'unban', 'allow1', 'unallow1', 'chttl', 'ignore', 'unignore'], true) && strpos($target, ':') !== false && ag_ip6_bin($target) !== null;
        // IPv6 öneki (1.19.9): banpfx yalnız birim genişliğinde (/48 ağ, /56 site, /64 blok), unban her genişlikte (/1–/127; dosyada birebir
        // o aralığın satırı varsa). Adres ag_ip6_bin ile, genişlik sayıyla denetlenir; ağ adresine indirmeyi ve kalan denetimleri motor yapar.
        // chttl (1.19.10) unban gibi her genişlikte; aralığın geçici izni yok (layer allow yalnız tek adres)
        $v6r = false;
        // forget (1.19.12, V7a) / rewatch (1.19.17, V7c): izlenen IPv6 birimi — otomatik kararın birimleri: /64 blok, /56 site, /48 ağ,
        // /16–/47 duyurulan aralık. banpfx de bu genişliklerde (1.19.17: otomatik banlanan duyurulan aralığın Kalıcıya al'ı)
        // sustur / susturmayı bitir (1.19.13, V7b): IPv6 öneki /16–/127 (motorun IPv6 susturma kuralı)
        if (in_array($name, ['banpfx', 'unban', 'chttl', 'forget', 'rewatch', 'ignore', 'unignore'], true) && strpos($target, ':') !== false && preg_match('/^([^\/]+)\/([0-9]{1,3})$/', $target, $m6)
            && ag_ip6_bin($m6[1]) !== null) {
            $b6 = (int) $m6[2];
            $u6 = in_array($b6, [48, 56, 64], true) || ($b6 >= 16 && $b6 <= 47);
            $v6r = in_array($name, ['banpfx', 'forget', 'rewatch'], true) ? $u6 : (in_array($name, ['ignore', 'unignore'], true) ? ($b6 >= 16 && $b6 <= 127) : ($b6 >= 1 && $b6 <= 127));
            if ($name === 'chttl' && ($_POST['layer'] ?? '') === 'allow') { $v6r = false; }
        }
        if (!$v6 && !$v6r && (!isset($re[$name]) || !ag_valid($re[$name], $target))) {
            ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_target']);
        }
        if (($v6 && $name === 'ban1' || $v6r && $name === 'banpfx') && (string) ($_POST['mode'] ?? 'all') !== 'all') {
            ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_mode']);
        }
        // İkinci güvence: arayüz, kullanıcının onayladığı hedefi ayrıca gönderir.
        if ((string) ($_POST['confirm'] ?? '') !== $target) {
            ag_json(['ok' => false, 'code' => 2, 'message' => 'confirm_mismatch']);
        }
        $args = ['--action', $name, $target];
        if ($name === 'ignore') {
            $days = (int) ($_POST['days'] ?? 30);
            $args[] = (string) max(0, min(365, $days));   // 0 = süresiz
        }
        if (($_POST['force'] ?? '') === '1') {
            $args[] = '--force';
        }
        if (($_POST['keep'] ?? '') === '1') {      // "kapsananları kaldır" kapalı
            $args[] = '--keep';
        }
        if ($name === 'unban' && ($_POST['restore'] ?? '') === '1') {   // elle banın kaldırdıklarını geri yükle
            $args[] = '--restore';
        }
        if ($name === 'unban' && ($_POST['singles'] ?? '') === '1') {   // aralığın içindeki tek IP banları da kalksın
            $args[] = '--singles';
        }
        if ($name === 'unban' && in_array($_POST['layer'] ?? '', ['perm', 'temp'], true)) {   // aynı aralıkta iki ban: hangisi
            array_push($args, '--layer', (string) $_POST['layer']);
        }
        if (in_array($name, ['ban1', 'ban16', 'ban24', 'banpfx', 'allow1', 'chttl'], true)) {   // süre (saniye, en çok 30 gün; 0 = kalıcı); banda yalnız "Her şey" ile
            $ttl = (int) ($_POST['ttl'] ?? 0);
            if ($ttl < 0 || $ttl > 2592000) { ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_ttl']); }
            if ($ttl > 0) { array_push($args, '--ttl', (string) $ttl); }
        }
        if ($name === 'chttl' && ($_POST['layer'] ?? '') === 'allow') {   // geçici iznin süresi (yoksa geçici banın)
            array_push($args, '--layer', 'allow');
        }
        if ($name === 'allow1') {                // izin satırının notu (motor da denetler)
            $note = trim((string) ($_POST['note'] ?? ''));
            if ($note !== '') {
                // /u: geçersiz UTF-8'de eşleşmez; 60 karakter (mbstring her PHP'de yok)
                if (!preg_match('/^.{1,60}$/u', $note) || preg_match('/[#|\\\\"\'`$;<>\r\n]/', $note)) {
                    ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_note']);
                }
                array_push($args, '--note', $note);
            }
        }
        if ($name === 'ban16' || $name === 'ban24' || $name === 'banpfx' || $name === 'ban1') {   // ne kapatılsın: all | svc (seçilen servisler) | exc (her şey, seçilenler hariç)
            $mode  = (string) ($_POST['mode'] ?? 'all');
            $svc   = (string) ($_POST['svc'] ?? '');
            $ports = (string) ($_POST['ports'] ?? '');
            if (!in_array($mode, ['all', 'svc', 'exc'], true) || ($svc !== '' && !preg_match('/^[a-z]+(,[a-z]+){0,9}$/', $svc))
                || ($ports !== '' && !preg_match('/^[0-9]{1,5}(-[0-9]{1,5})?(\/(tcp|udp))?(,[0-9]{1,5}(-[0-9]{1,5})?(\/(tcp|udp))?){0,29}$/', $ports))) {
                ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_mode']);
            }
            if (($_POST['replace'] ?? '') === '1') {   // eklentinin kendi banının kipini değiştir
                $args[] = '--replace';
            }
            if ($mode !== 'all') {
                array_push($args, '--mode', $mode);
                if ($svc !== '') { array_push($args, '--svc', $svc); }
                if ($ports !== '') { array_push($args, '--ports', $ports); }
            }
        }
        $args[] = '--json';
        ag_json(ag_run_json($args, 180));   // csf -r büyük listelerde uzun sürebilir

    case 'dry_run':
        // Hiçbir şeyi değiştirmez; çıktı olduğu gibi gösterilir. "Kaydetmeden önce dene" için
        // kaydedilmemiş eşikler --set ile geçer (script yalnız bu anahtarları kabul eder).
        $args = ['--dry-run'];
        // Hangi anahtarın denenebildiğini motorun ayar şeması söyler (t bayrağı; başka anahtar --set'te reddedilir, deneme koşmaz);
        // burada yalnız biçim. Önce motorun CFG_TRY_KEYS'inin elle kopyası vardı: RULE_B24_PERM_WIN eksik kalmış, deneme kayıtlı değerle koşmuştu
        // Değer config_set'in varsayılan ön kapısından geçer; uymayan anahtar reddedilir (1.16.39: önce yalnız sayı geçiyordu, kural
        // ayarlarının warn / ban / temp / perm / csf değerleri sessizce atlanıyor, deneme kayıtlı değerle koşuyordu)
        foreach ((array) ($_POST['set'] ?? []) as $k => $v) {
            $v = trim((string) $v);
            if (!preg_match('/^[A-Z][A-Z0-9_]{1,40}$/', (string) $k) || !preg_match('/^[A-Za-z0-9@._%+*\/:-]{0,254}$/', $v)) {
                ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_value: ' . $k]);
            }
            $args[] = '--set';
            $args[] = $k . '=' . $v;
        }
        $r = ag_run($args, 240);
        ag_json(['ok' => $r['rc'] === 0, 'rc' => $r['rc'], 'output' => trim($r['out'] . "\n" . $r['err'])]);

    case 'config_get':
        ag_json(ag_run_json(['--config', 'get', '--json'], 30));

    case 'abuse_key':                               // AbuseIPDB anahtarı: ayrı dosyaya, standart girdiden (config.env'e ve komut satırına girmez)
        $k = trim((string) ($_POST['key'] ?? ''));
        if (!preg_match('/^[A-Za-z0-9]{0,200}$/', $k)) {
            ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_value: ABUSEIPDB_KEY']);
        }
        $r = ag_run(['--config', 'abuse-key', '--json'], 20, $k);
        $d = json_decode($r['out'], true);
        ag_json(is_array($d) ? $d : ['ok' => $r['rc'] === 0, 'message' => trim($r['out'])]);

    case 'config_set':
        // Anahtarın biçimi ve kaba karakter süzgeci burada; anahtarın geçerliliği, sınırlar ve seçenekler motorun ayar şemasında
        // (CFG_SCHEMA; cfg_check bilinmeyen anahtarı reddeder). Önce burada motorun anahtar listesinin elle kopyası vardı (T-1).
        // listeler virgül, elle eklenen servisler boşluk ve "ad|adres" içerir; diğerleri tek değer. Bu desenler YALNIZ karakter kümesi
        // ön kapısıdır (kabuğa giden değerde beklenmedik karakter olmasın); geçerlilik ve sınırlar motorun cfg_check'inde, tek yerde.
        // Uzunluk üst sınırları motorun kabul edebileceği en uzun değerden büyüktür (1.15.134: CLOUD_EXTRA 6000, SVC_URLS 6000,
        // CLOUD_URLS 3000 idi; motor 50 kendi listesini / bütün kataloğu kabul ederken burada "bad_value" dönüyordu)
        $re = ['SVC_EXTRA' => '/^[A-Za-z0-9._~:\/?#@=%+&|*, -]{0,65000}$/', 'SVC_SOURCES' => '/^[a-z0-9,]{0,300}$/', 'SVC_SKIP' => '/^[a-z0-9,-]{0,400}$/', 'SVC_EXCEPT' => '/^[0-9A-Fa-f:.\/, ]{0,4000}$/', 'SVC_URLS' => '/^[A-Za-z0-9._~:\/?#@=%+&|*, -]{0,65000}$/', 'ASN_LIST' => '/^[A-Za-z0-9, ]{0,800}$/', 
               'CLOUD_TCP' => '/^[0-9,:]{0,600}$/', 'CLOUD_UDP' => '/^[0-9,:]{0,600}$/', 'CLOUD_MODES' => '/^[a-z0-9=:,\/ -]{0,30000}$/',
               'CLOUD_SOURCES' => '/^[a-z0-9,]{0,300}$/', 'OWNER_SOURCES' => '/^[a-z0-9,]{0,200}$/', 'NET_FILES' => '/^[a-z0-9,]{0,40}$/', 'CYMRU_DNS' => '/^[0-9A-Fa-f.:]{0,39}$/', 'CLOUD_URLS' => '/^[A-Za-z0-9._~:\/?#@=%+&|*, -]{0,65000}$/', 'CLOUD_EXTRA' => '/^[A-Za-z0-9._~:\/?#@=%+&|*, -]{0,65000}$/', 'SRC_LABELS' => '/^[A-Za-z0-9._~%:= -]*$/'];
        $args = ['--config', 'set'];
        foreach ((array) ($_POST['v'] ?? []) as $k => $v) {
            $v = trim((string) $v);
            if (!preg_match('/^[A-Z][A-Z0-9_]{1,40}$/', (string) $k) || strlen($v) > 400000 || !preg_match($re[$k] ?? '/^[A-Za-z0-9@._%+*\/:-]{0,254}$/', $v)) {
                ag_json(['ok' => false, 'code' => 2, 'message' => 'bad_value: ' . $k]);
            }
            $args[] = $k . '=' . $v;
        }
        if (count($args) === 2) {
            ag_json(['ok' => false, 'code' => 2, 'message' => 'nothing']);
        }
        $args[] = '--json';
        ag_json(ag_run_json($args, 30));

    case 'prov_apply':                              // sağlayıcı banı / izinli servisler: kaydedilen ayarı CSF'e şimdi uygula
        ag_json(ag_run_json(['--prov-apply', '--json'], 300));

    case 'asn_impact':                              // son 24 saatte bu sağlayıcıdan (ASnnn) ya da kiralık listeden (cl:ad) sitelere gelen istekler
    case 'src_ips':                                 // ayrıntı penceresi: bu sağlayıcıya / kiralık listeye düşen ihlal eden IP'ler
        $key = trim((string) ($_POST['asn'] ?? ''));
        if (preg_match('/^as[0-9]{1,10}$/i', $key)) {
            $key = strtoupper($key);
        } elseif ($a === 'asn_impact' && preg_match('/^net:([0-9]{1,3}\.){3}[0-9]{1,3}\/([89]|[12][0-9]|3[0-2])$/', $key)) {
            // IP / aralık kartı: tek IP (/32) ya da aralık (ağ adresiyle; motor ayrıca denetler)
        } elseif (!preg_match('/^((cl|svc):[a-z0-9-]{1,63}(\+[a-z0-9-]{1,63}){0,30}|bk:[A-Za-z0-9_]{1,25}|cc:[A-Z]{2})$/', $key)) {   // bk: CSF blok listesi, svc: izinli servis kutusu
            ag_json(['ok' => false, 'error' => 'bad_asn']);
        }
        $st = trim((string) ($_POST['states'] ?? ''));   // ölçümdeki IP'lerin yalnız şu anki durumu (eylemden sonra; günlük okunmaz)
        if ($a === 'asn_impact' && $st !== '') {
            if (!preg_match('/^([0-9]{1,3}\.){3}[0-9]{1,3}(,([0-9]{1,3}\.){3}[0-9]{1,3}){0,299}$/', $st)) { ag_json(['ok' => false, 'error' => 'bad_states']); }
            ag_json(ag_run_json(['--asn-impact', $key, '--states', $st, '--json'], 60));
        }
        ag_json($a === 'src_ips' ? ag_run_json(['--src-ips', $key, '--json'], 60) : ag_run_json(['--asn-impact', $key, '--json'], 180));

    case 'config_test_mail':
        ag_json(ag_run_json(['--config', 'test-mail', '--json'], 30));

    case 'config_test_slack':
        ag_json(ag_run_json(['--config', 'test-slack', '--json'], 60));

    case 'run_now':
        $script = ag_script();
        if ($script === null) {
            ag_json(['ok' => false, 'error' => 'no_script']);
        }
        // Bir tur (çoğunlukla cron) zaten çalışıyorsa başlatma: ikinci kopya kilide takılıp yalnız
        // "atlandı" yazardı, kullanıcıya da tur çalışmamış gibi görünürdü.
        if (trim(ag_run(['--busy'], 10)['out']) === 'busy') {
            ag_json(['ok' => false, 'error' => 'busy']);
        }
        // refresh: Ayarlar → Yenileme tablosunun "Şimdi yenile"si — aynı tur, bu kaynağın zamanı gelmiş sayılır (motor --refresh)
        $rf = (string) ($_POST['refresh'] ?? '');
        if ($rf !== '' && !preg_match('/^(cloud|svc|net|own|imu|cdn|bkl)$/', $rf)) {
            ag_json(['ok' => false, 'error' => 'bad_value']);
        }
        @file_put_contents(AG_RUN_LOG, sprintf("[%s] %s: run now%s\n", date('Y-m-d H:i:s'), ag_user(), $rf !== '' ? " (refresh $rf)" : ''));
        @chmod(AG_RUN_LOG, 0600);
        ag_spawn('/bin/bash ' . escapeshellarg($script) . ($rf !== '' ? ' --refresh ' . escapeshellarg($rf) : ''), AG_RUN_LOG);
        ag_json(['ok' => true]);

    case 'run_log':
        ag_json(['ok' => true, 'log' => is_file(AG_RUN_LOG) ? (string) @file_get_contents(AG_RUN_LOG) : '']);

    case 'update_check':
        // fresh=1: Ayarlar'daki "Güncellemeleri denetle" düğmesi — 5 dakikalık önbellek atlanır
        ag_json(ag_update_check(($_POST['fresh'] ?? '') === '1'));

    case 'update_apply':
        $chk = ag_update_check(true);
        if (empty($chk['ok'])) {
            ag_json($chk);
        }
        if (!empty($chk['uptodate'])) {
            ag_json(['ok' => false, 'error' => 'uptodate']);
        }
        if (!empty($chk['dirty']) || !empty($chk['diverged'])) {
            ag_json(['ok' => false, 'error' => !empty($chk['dirty']) ? 'dirty' : 'diverged']);
        }
        if ((string) ($_POST['confirm'] ?? '') !== (string) $chk['latest_commit']) {
            ag_json(['ok' => false, 'error' => 'confirm_mismatch']);
        }
        $repo = ag_version()['repo'];
        // update.sh root olarak çalışır: depo ve çalıştırılan dosyalar root'a ait, başkası yazamaz olmalı.
        foreach (['', '/.git', '/update.sh', '/install.sh', '/csf_autogroup.sh'] as $f) {
            if (!ag_root_safe($repo . $f)) {
                ag_json(['ok' => false, 'error' => 'unsafe_repo', 'message' => 'not root-owned or group/world-writable: ' . $repo . $f]);
            }
        }
        // Aynı anda tek güncelleme: update.sh bu kilidi tutar (çift tıklama, iki yönetici).
        $lk = @fopen($repo . '/.git/csf_autogroup_update.lock', 'c');
        if ($lk !== false) {
            if (!flock($lk, LOCK_EX | LOCK_NB)) {
                ag_json(['ok' => false, 'error' => 'busy']);
            }
            flock($lk, LOCK_UN);
            fclose($lk);
        }
        @file_put_contents(AG_UPDATE_LOG, sprintf("[%s] %s: %s (%s) -> %s (%s)\n", date('Y-m-d H:i:s'),
            ag_user(), $chk['current'], $chk['current_commit'], $chk['latest'], $chk['latest_commit']));
        @chmod(AG_UPDATE_LOG, 0600);
        // update.sh arka planda: kendi dosyalarını değiştiren bir istek yanıt veremeden kesilebilir.
        // Bitişi çıkış koduna bağlı bir işaretle bildirilir, kelime aramaya değil.
        ag_spawn('/bin/bash -c ' . escapeshellarg('bash ' . escapeshellarg($repo . '/update.sh')
            . '; echo "AG-UPDATE-RESULT: $?"'), AG_UPDATE_LOG);
        ag_json(['ok' => true, 'from' => $chk['current'], 'to' => $chk['latest']]);

    case 'update_log':
        ag_json(['ok' => true, 'log' => is_file(AG_UPDATE_LOG) ? (string) @file_get_contents(AG_UPDATE_LOG) : '',
                 'plugin' => ag_version()]);

    default:
        ag_json(['ok' => false, 'error' => 'unknown'], 400);
}
