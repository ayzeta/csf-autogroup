/* CSF Auto-Group — WHM eklentisi arayüzü.
 * Sayfanın tamamı api.php'nin döndürdüğü veriden kurulur; veri csf_autogroup.sh
 * --status --json çıktısıdır (terminaldeki --status ile aynı kaynak).
 * Durum değiştiren her işlem bir onay penceresinden geçer; riskli olanlarda
 * (ör. /16 banı, beyaz listeyi aşmak, "do not delete" kaldırmak) hedef elle yazılır. */

/* Sekme başlığı: WHM::header() verilen adı <title>'a koymuyor; şablon "WHM [sunucu]  - 138.0.13"
 * diye ortada boş bir yuva bırakıyor (CSF'nin kendi sayfası "WHM [lin] ConfigServer Security &
 * Firewall - 136.0.38"). Ad o yuvaya yazılır, sürüm eki yerinde kalır. Ürün adı çevrilmez. */
(function () {
  var ad = 'CSF Auto-Group', t = String(document.title || '');
  if (t.indexOf(ad) >= 0) return;   // yedek kabuk zaten yazdı
  var i = t.lastIndexOf(' - ');
  document.title = i > 0 && /^[0-9.]+$/.test(t.slice(i + 3).trim()) ? (t.slice(0, i).trim() + ' ' + ad + t.slice(i)).trim()
    : (t.trim() ? t.trim() + ' ' + ad : ad);
})();

(function () {
  'use strict';

  var BOOT = window.AG_BOOT || {};
  var $app = document.getElementById('ag-app');
  var S = null;                 // son durum verisi
  var UPD = null;               // güncelleme kontrolü sonucu
  var UPD_T = 0, UPD_BUSY = false; // son denetim zamanı (sn), denetim sürüyor mu
  var LANG = 'en';
  var CLOCK = 0;                // sunucu saati - istemci saati (sn)
  var UI = { gf: 'all', gq: '', ef: 'all', cf: 'all', open: {}, ep: 0, cp: 0, commits: false, st: 'general', gs: 'added', gd: -1, gp: 0, pp: 0, cd: 30, menu: null, at: 'atk',
             tab: location.hash === '#settings' ? 'settings' : location.hash === '#history' ? 'history' : location.hash === '#prov' ? 'prov' : 'overview', asnAll: false };
  var CFG = null, DRAFT = {}, cfgLoading = false;
  var STALE = false;            // işlem bitti, yeni durum gelene kadar ekran eski: eylemler bekletilir
  var WORK_MSG = '', WORK_SUB = '';   // STALE === 'work' iken ortadaki kutu: başlık, ne beklendiği
  var pollTimer = null, wasRunning = false, busy = false, CONN = null, LAST_OK = 0, HIDDEN_DUE = false;
  // BACK: sekmeye / sayfaya eski veriyle dönüldü (tarayıcı gizli sekmeyi uyutur; veri bir saatlik olabilir). Yeni durum gelene
  // kadar Son tur / Tur süresi / Sıradaki eski veriden hesaplanmaz, "güncelleniyor…" yazar: önce eski verinin yaşı
  // ("1 saat önce") gerçek gibi görünüyordu, yeni veri ancak ~15 sn sonra "14 dk önce" diyordu
  var BACK = false;

  /* ── Simgeler (çizgi, 24px ızgara) ─────────────────────────────── */
  function svg(p) { return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + p + '</svg>'; }
  var IC = {
    shield: svg('<path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>'),
    play: svg('<path d="M7 5v14l11-7z"/>'),
    eye: svg('<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>'),
    download: svg('<path d="M12 4v11"/><path d="M7 10l5 5 5-5"/><path d="M5 20h14"/>'),
    alert: svg('<path d="M12 3l9.5 17h-19L12 3z"/><path d="M12 10v4"/><path d="M12 17.5v.01"/>'),
    clock: svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
    ban: svg('<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>'),
    list: svg('<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>'),
    search: svg('<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>'),
    x: svg('<path d="M6 6l12 12M18 6L6 18"/>'),
    check: svg('<path d="M5 12.5l4.5 4.5L19 7.5"/>'),
    plus: svg('<path d="M12 5v14M5 12h14"/>'),
    info: svg('<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.5v.01"/>'),
    copy: svg('<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>'),
    ext: svg('<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>'),
    mute: svg('<path d="M4 9v6h4l5 4V5L8 9H4z"/><path d="M17 9l4 6M21 9l-4 6"/>'),
    sliders: svg('<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>'),
    inbox: svg('<path d="M3 13l3-8h12l3 8v6H3z"/><path d="M3 13h5l1 2h6l1-2h5"/>'),
    hour: svg('<path d="M6 3h12M6 21h12"/><path d="M7 3c0 5 10 5 10 9s-10 4-10 9"/><path d="M17 3c0 5-10 5-10 9"/>'),
    terminal: svg('<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>'),
    dots: svg('<circle cx="5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="19" cy="12" r="1.3"/>'),
    lock: svg('<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'),
    bell: svg('<path d="M6 16V11a6 6 0 1 1 12 0v5l1.5 2h-15L6 16z"/><path d="M10 20a2 2 0 0 0 4 0"/>'),
    chart: svg('<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>'),
    book: svg('<path d="M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2z"/><path d="M4 21V5"/><path d="M8 7h7M8 11h7"/>'),
    globe: svg('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>')
  };

  /* ── Diller ────────────────────────────────────────────────────── */
  var DICT = {
    tr: {
     
      dry: 'Deneme turu', dry_h: 'Hiçbir şeyi değiştirmeden bir turun ban ve bildirim kararlarını gösterir. Liste yenileme ile sağlayıcı ve kiralık liste uygulaması deneme turunda yapılmaz; Kontrol edilecekler bildirimleri (izinli IP ihlali, açık servis, ban altında ihlal) gösterilir ama Geçmiş\'e yazılmaz.', sb_last_h: 'Tur: eklentinin banları tarayıp karar verdiği her çalışma (cron ile düzenli çalışır).', sb_fetched: 'Durum verisinin alındığı saat: {0}.', sb_updating: 'güncelleniyor…', run: 'Şimdi çalıştır', run_log: 'Tur çıktısı',
      upd_avail: '<b>Güncelleme var:</b> v{0} → v{1}', upd_commits: '{0} değişiklik', upd_show: 'Değişiklikleri gör', upd_hide: 'Gizle',
      upd_apply: 'Güncelle', upd_dirty: 'Sunucudaki kopyada yerel değişiklik var; güncelleme SSH üzerinden yapılmalı. Neyin değiştiğini kurulum klasöründe git status gösterir.',
      upd_diverged: 'Sunucudaki kopya GitHub\'dakinden ayrılmış; güncelleme SSH üzerinden yapılmalı. Farkı kurulum klasöründe git status gösterir.',
      k_perm: 'Kalıcı liste', k_temp: 'Geçici liste', k_groups: 'Aktif ban', k_review: 'Kontrol edilecek',
      k_lines: '{0} / {1} satır', k_nolimit: 'limit tanımsız', k_dnd: '{0} tanesi silinmez', k_review_m: 'listede son {0} günün kayıtları', k_rv_win: '{0} {1} kayıt işaretlendi', k_rv_prev: 'Ondan önceki {0} günde işaretlenen: {1}',
      s_review: 'Kontrol edilecekler', s_review_h: 'Eklentinin kendiliğinden banlamayıp karara bıraktıkları. Banlamak ya da susturmak için satırın ⋯ menüsü; satır türleri Terimler\'de.',
      s_groups: 'Aktif banlar', s_events: 'Son işlemler', s_lookup: 'IP sorgula', s_pending: 'İzlenenler',
      s_pending_h: 'Geçici blok banı almış ya da kalıcı banı eklenti dışında kalkmış bloklar; eklentinin otomatik geçici banladığı aralıklar da.', s_ignored: 'Susturulanlar', 
      lookup_ph: '1.2.3.4 ya da 1.2.3.0/24', lookup_btn: 'Sorgula', lookup_hint: 'Hostname, sahip (ASN), duyurulan aralık, kayıt ve CSF listelerindeki durumu. Aralık yazılırsa (ör. 1.2.3.0/24) aralığın kartı açılır. IPv6 adresinde yalnız CSF listelerindeki durum gösterilir.',
      f_all: 'Tümü', f_perm: 'Kalıcı', f_dnd: 'Silinmez', f_temp: 'Geçici', f_manual: 'Elle', g_search: 'CIDR, AS ya da kurum', asn_search: 'AS, ad ya da ülke', ev_search: 'IP, aralık, AS ya da sahip', ev_searching: 'Bütün olay kaydında aranıyor…', ev_q_err: 'Arama yapılamadı ({0}).',
      e_all: 'Tümü', e_bans: 'Banlar', e_warn: 'Şüpheli birimler', e_skip: 'Atlananlar', e_aviol: 'İzinli IP\'den ihlaller', e_po: 'Açık servis', e_ub: 'Ban altında ihlal', e_manual: 'Elle işlemler', e_clean: 'Temizlik', e_health: 'Sorunlar', cf_all: 'Tümü', cf_config: 'Ayar değişiklikleri', cf_test_mail: 'Deneme e-postaları', cf_test_slack: 'Deneme Slack bildirimleri', cf_digest: 'Haftalık özetler',
      ev_add24: 'Blok banı', ev_lfd_netblock: 'lfd ağ banı', evh_lfd_netblock: 'lfd ağ banı: CSF\'in LF_NETBLOCK ayarıyla lfd\'nin kendisi bloğu kalıcı banladı (blokta kısa sürede belirli sayıdan fazla ban olayı). Eklentinin banı değildir; IP\'ler o bloktaki son lfd banlarıdır.', ev_promote: 'Kalıcıya alındı', ev_promote_r: 'Kalıcıya alındı', u_b24: 'blok (/24)', u_pfx: 'duyurulan aralık', u_n16: 'ağ (/16)', u_wid: 'geniş ağ', ev_path: 'sayan yol: {0}', ev_rk: 'izlemede {0}. geçici ban', ev_nb_self: 'otomatik ban konmadı: sunucunun kendi IP\'sini ({0}) içeriyor', ev_nb_wl: 'otomatik ban konmadı: izinli adresi kesecekti ({0})', ev_nb_fail: 'otomatik ban konmadı: csf komutu başarısız', banwid: 'Geniş ağı banla ({0})', banwid_h: 'Sahipten bağımsız sabit boyutlu ağ: {0} adres; birden çok ağı (/16) kapsar.', banpfx_hw: 'Sahibinin internete duyurduğu aralık: {0} adres; birden çok ağı (/16) kapsar.', lv_wid: 'Geniş ağ', wr_rng0: 'İzleme kaydı; birim yeniden otomatik geçici banlanırsa Ban kuralları\'ndaki tekrar ayarı uygulanır.', wr_rng_off: 'Onu banlayan kural ({0}) artık otomatik geçici banlamıyor: izleme süresinde kendiliğinden yeniden banlanmaz.', wr_rng_never: 'Kuralı ({0}): izleme süresinde yeniden otomatik geçici banlansa da kalıcıya alınmaz.', wr_rng_n: 'Kuralı ({0}): izleme süresinde {1}. otomatik geçici banında kalıcı{2} banlanır (şu ana kadar {3}).', kind_perm_h_r: 'Kalıcı aralık banı — {0}: Ayarlar → Ban kuralları\'ndaki otomatik ban ayarıyla eklendi.', kind_temp_h_r: 'Geçici aralık banı — {0}: süresi dolunca kalkar ve birim izlenir; izlenirken yeniden otomatik geçici banlanırsa Ban kuralları\'ndaki tekrar ayarına göre kalıcı olabilir.', kind_promoted_h_r: 'Kalıcıya alındı — {0}: izlenirken Ban kuralları\'ndaki tekrar sayısı kadar yeniden otomatik geçici banlandı; kalıcı banlandı.', evh_promote_r: 'Kalıcıya alındı — {0}: izlenirken, Ayarlar → Ban kuralları\'ndaki tekrar sayısı kadar yeniden otomatik geçici banlandı; kalıcı banlandı.', ev_temp24: 'Geçici blok banı', ev_skip_wl: 'Atlandı', ev_allow_viol: 'İzinli IP\'den ihlal', av_d: '{0} · son 24 saatte {1} kez', ev_part_open: 'Açık servis', ev_under_ban: 'Ban altında ihlal', ub_d: '{0} · {1} yeni IP', ub_n: 'Kapatan: {0} · {1} tarihinden beri yürürlükte', ub_csfr0: '{0} IP\'nin ban anında csf -r çalışıyordu (kurallar yüklenirken güvenlik duvarı kısa süre açık kalır)', ub_csfr: '{0} IP: banından önceki {1} dk içinde CSF yeniden yüklendi (en son {2}); yüklenirken güvenlik duvarı birkaç saniye açık kalır', ub_csfr_cl: '; kiralık liste kuralı yalnız yeni bağlantıyı keser, o arada açılan bağlantı sürer', ub_cdn: '{0} IP: hedeflediği site CDN arkasında: {1}; güvenlik duvarı ziyaretçiyi değil CDN\'i görür, ban bu istekleri kesemez', ub_k_ban: 'aralık banı {0}', ub_k_temp: 'geçici aralık banı {0}', ub_k_part: 'kısmi ban {0}', ub_k_asn: 'sağlayıcı banı {0}', ub_k_cc: 'ülke banı {0}', ub_k_cl: 'kiralık liste {0}', ub_k_bk: 'blok listesi {0}', po_d: '{0} · açık servislere bandan sonra {1} IP ihlal etti', ev_warn16: 'Şüpheli ağ',
      ev_warn16t: 'Şüpheli ağ', ev_clean_temp: 'Geçici ban silindi', clean_d: 'zaten kalıcı listede (tekil ya da blok banı içinde)', ev_manual_ban: 'Elle ban', ev_manual_ban_p: 'Elle kısmi ban', ev_manual_ban_t: 'Elle geçici ban', ev_manual_unban: 'Ban kaldırıldı',
      ev_manual_forget: 'İzlemeden çıkarıldı', ev_manual_ignore: 'Susturuldu', ev_manual_unignore: 'Susturma bitti',
      kind_perm: 'kalıcı', m_asn_how: 'Sağlayıcı banına şu kuralla eklenir: {0}; öteki bağlantılar açık kalır. Kural, Sağlayıcılar sekmesinde sağlayıcının satırından değişir.', m_asn_layer: 'Sağlayıcı banı şu an devre dışı; kaydedince listedeki öteki {0} sağlayıcı da yeniden uygulanır.', m_svcadd_t: '{0} izinli servislere eklensin mi?', m_svcadd_b: 'IP izinli servislere eklenir: CSF ona bütün portlarda, bütün banlardan önce izin verir. Yalnız gerçekten bir servisin (ödeme bildirimi, webhook) adresiyse eklenmeli.', m_svcadd_layer: 'İzinli servisler şu an devre dışı; kaydedince seçili hazır servis listeleri de devreye girer.', pv_cov_csfr: 'Kalıcı ve kısmi banların her biri kaldırılırken CSF yeniden yüklenir ({0} kez): her seferinde birkaç saniye hiçbir ban işlemez.', m_exc_b_r: 'Bu aralık ({1} adres) {0} listesinde olduğu için şu an hiçbir ban onu kesmiyor. Hariç tutulunca aralığın bütün adresleri izni kaybeder ve banlar onları kesmeye başlar.', ld_ip: 'IP', ld_now: 'şu an banlı olanlar', ld_dnd_n: 'banlanırken bu kadar kalıcı tekil ban varsa', ld_watch_n: 'her yeni banla yeniden başlar', ld_off_dep: 'Şu anki seçimle kullanılmıyor', rl_B24: 'Blok (/24)', rl_PFX: 'Duyurulan aralık', rl_N16: 'Ağ (/16)', rl_WID: 'Geniş ağ', rl_chg: 'kaydedilmemiş değişiklik', rl_h_B24: 'Bir blokta (/24) tekil banlar birikince blok banlanır. Servisi zaten kapalı olan (sağlayıcı ya da ülke banı, kiralık liste, kısmi ban) ve ban işlemeyen (izinli) tekiller sayılmaz.', rl_h_PFX: 'Duyurulan aralık, sahibinin internete tek parça duyurduğu ağdır: bloktan geniş, ağdan (/16) dar. Aralık bilgisi sahip önbelleğinden gelir; sahip sorgusu devre dışıyken yeni bloklar sorulmaz. Banlı bloklar alt birim sayılır, tekilleri sayılmaz.', rl_h_N16: 'Bir ağda (/16) aynı sahibin tekil banları sayılır; farklı sahiplerin banları birbirine eklenmez. Alt birim duyurulan aralıktır, aralık bilinmiyorsa blok. Kendi eşiğini aşan duyurulan aralığın tekilleri burada yeniden sayılmaz.', rl_h_WID: 'Geniş ağ, /16\'dan geniş sabit boyutlu bir adres alanıdır; sahibine bakılmaz. Bir sağlayıcının tek bölgesini ya da aynı bölgeyi paylaşan birden çok sağlayıcıyı ele almak için (sağlayıcının tamamı için Sağlayıcılar sekmesi). Alt seviyelerde eşiğini aşan birimlerin tekilleri burada yeniden sayılmaz.', rp_PERM: 'Kalıcı tekil banlar', rp_SAME: 'Aynı anda geçici banlar', rp_SLOW: 'Dağınık geçici banlar', rp_ALL: 'Tekil banlar (türü fark etmeden)', rp_h_PERM: 'Sayılan dönem içinde kalıcı banlanmış tekilleri sayar.', rp_h_SAME: 'Aynı anda süren geçici tekil banları sayar.', rp_h_SLOW: 'Sayılan dönem içinde geçici banlanmış tekilleri sayar; aynı anda olmaları gerekmez.', rp_h_ALL: 'Kalıcı ve geçici tekilleri birlikte sayar: tek başına hiçbir yolun eşiğine ulaşmayan karışık birikimi yakalar.', sm_if: 'Etkin olsaydı:', dsel_turn: 'her turda ({0} arayla)', ld_lfdperm: 'csf.conf\'ta lfd hatalı girişleri kalıcı banlıyor (LF_TRIGGER_PERM ya da servislerin LF_*_PERM değeri 1): aynı anda ve dağınık yollar hatalı girişlerden geçici tekil görmez, yalnız geçici listeye başka yoldan giren banları sayar.', ld_denyold: 'csf.deny dolu ya da dolmak üzere ({0} / {1}), en eski tarihli tekil ban {2}: CSF liste dolunca en eski satırları siler, sayılan dönem fiilen {3}.', x_ge: 'En az {0} olmalı{1}.', x_gt: '{0} değerinden büyük olmalı{1}.', x_le: 'En çok {0} olabilir ({1}).', x_dur: 'Geçici ban süresi ({0}) izleme süresinden ({1}: {2}) kısa olmalı.', xr_all: 'Küçük olursa türü fark etmeden yolu hep önce davranır, öteki yolun kuralı bu birimlerde hiç işlemez.', xr_slow: 'Küçük olursa dağınık yol hep önce davranır, aynı anda yolunun kuralı hiç işlemez.', xr_rep: 'İkinci ban ancak birincisi bitince gelir; izleme o zamana dolmuşsa kalıcıya alma hiç işlemez.', xr_sub1: 'Tek alt birimle otomatik ban, tek bloğa sığan ihlallerde bütün birimi banlar.', xr_subw: 'Bu genişlikteki birimde daha fazla alt birim yok; kural hiç tutmaz.', xr_evwin: 'Yeni tekil denetimi olay kaydına bakar; kayıt dönemden kısa tutulursa aynı eski tekiller birimi yeniden banlatır.', rf_ON: 'Durum', rf_N: 'Eşik', rf_N_s: 'kaç farklı IP', rf_SUB: 'En az alt birim', rf_SUB_s: 'kaç ayrı yerden', rf_WIN: 'Sayılan dönem', rf_WIN_s: 'banlar hangi süre içinde', rf_ACT: 'Eşik aşılınca', rf_BAN: 'Ban türü', rf_DUR: 'Geçici ban süresi', rf_WATCH: 'İzleme süresi', rf_REP: 'İzlemede tekrarlarsa', rf_DND: 'Silinmez işareti', rf_DNDN: 'Silinmez eşiği', ld_su_PFX: 'blok', ld_su_N16: 'alt birim', ld_su_WID: 'ağ', rh_ON: 'Devre dışıyken bu yol bu seviyede sayılmaz; ayarları saklanır.', rh_N: 'Bu yolun saydığı farklı IP sayısı bu eşiğe ulaşınca kural işler.', rh_N_PERM: 'Sayılan dönem içinde kalıcı banlanmış farklı IP sayısı.', rh_N_SAME: 'Aynı anda geçici banlı farklı IP sayısı; iki tur arasında açılıp kapanan banlar da sayılır.', rh_N_SLOW: 'Sayılan dönemde, aynı anda olmasa da geçici banlanmış farklı IP sayısı.', rh_N_ALL: 'Kalıcı (sayılan dönem içinde) ve şu an geçici banlı tekiller birlikte sayılır; her IP bir kez.', rh_SUB: 'Tekil banlar en az bu kadar ayrı alt birimden gelmeli; tek bir alt birimdeki yoğunluk bir alt seviyenin işi.', rh_WIN_PERM: 'Kalıcı tekil banın csf.deny\'deki tarihi bu dönemden eskiyse bu yolda sayılmaz (CSF\'te banlı kalır); tarihsiz satır sayılır. Her seviye ve yol kendi dönemini kullanır; sağlayıcı sıralaması ve ban geçmişinin saklaması en uzununu.', rh_WIN_ALL: 'Kalıcı tekil banlardan bu dönemden eskileri bu yolda sayılmaz (CSF\'te banlı kalır); geçici banlar her zaman sayılır.', rh_WIN_SLOW: 'Aynı anda olmasa da bu süre içinde geçici banlanan farklı IP\'ler sayılır.', rh_WIN_SLOW_B24: 'Aynı anda olmasa da bu süre içinde geçici banlanan farklı IP\'ler sayılır; bloğun son kararından (ban, kaldırma) önceki banlar sayılmaz.', rh_ACT: 'Bildir: birim Kontrol edilecekler\'e ve bildirimlere düşer, karar elle verilir. Otomatik banla: birim banlanır; sunucunun kendi adresini içeriyorsa ya da izinli bir adresi kesecekse banlanmaz, bildirilir.', rh_BAN: 'Geçici ban süresi dolunca kalkar; birim ancak yeni bir tekil ban gelirse yeniden banlanır. Kalıcı ban elle kaldırılana (ya da eski ban kaldırma etkinse yaşı gelene) kadar durur.', rh_BAN_SLOW: 'Geçici ban süresi dolunca kalkar; birim ancak son karardan (ban, kaldırma) sonra eşik kadar yeni IP geçici banlanırsa yeniden banlanır. Kalıcı ban elle kaldırılana (ya da eski ban kaldırma etkinse yaşı gelene) kadar durur.', rh_DUR: 'Geçici ban bu kadar sürer; süresi dolunca CSF kaldırır. CSF ile aynı: lfd\'nin tek IP\'yi geçici banladığı süre (LF_TRIGGER açıkken LF_TRIGGER_PERM). İzleme süresi buna bağlı değil.', rh_WATCH: 'Bu yoldan otomatik geçici banlanan birim bu süre boyunca izlenir (İzlenenler listesinde durur). Her yeni otomatik geçici ban izlemeyi yeniden başlatır; süre, birimi en son geçici banlayan yolunkidir.', rh_REP: 'Birim izlenirken kaçıncı otomatik geçici banında kalıcı banlanır (hangi yoldan banlandığına bakılmaz); "kalıcıya alınmaz" seçilirse izlemede de geçici kalır. Elle kaldırma sayımı sıfırlamaz, İzlemeden çıkar sıfırlar.', rh_DND: 'Bu yoldan kalıcı banlanan birim (doğrudan ya da izlemede kalıcıya alınarak) "do not delete" (silinmez) işareti alır: CSF\'in kalıcı liste sınırı dolunca silinmez, eski ban kaldırma da kaldırmaz. İşaretlenmezse eski ban kaldırma (etkinse) o birimi de yaşı gelince kaldırır.', sm_u_w: 'İzleme süresi {0}; {1}', m_forget_r: 'Aralık izlenmeyen aralık gibi değerlendirilir: sonraki otomatik geçici banı ilk ban sayılır, tekrar sayımı baştan başlar.', col_unit: 'Blok / aralık', rh_DNDN: 'Ban türü kalıcıyken: blok kalıcı banlanırken bu kadar kalıcı tekil ban varsa ban "do not delete" (silinmez) işareti alır; izlenen blok her zaman alır.', sm_off: 'Devre dışı.', sm_none: 'Bu seviyede etkin kural yok: ne bildirilir ne banlanır.', sm_u_PFX: 'Bir duyurulan aralıkta en az {1} ayrı bloktan {2} birikirse aralık {3}.', sm_u_B24: 'Bir blokta {2} birikirse blok {3}.', sm_u_N16: 'Bir ağda (/16) aynı sahibin en az {1} ayrı alt birimden {2} birikirse ağ {3}.', sm_u_WID: 'Bir geniş ağda en az {1} ayrı ağdan {2} birikirse geniş ağ {3}.', sm_k_ALL: '{0} tekil ban (kalıcı ve geçici birlikte)', sm_k_PERM: '{0} kalıcı tekil ban', sm_k_SAME: 'aynı anda {0} geçici tekil ban', sm_k_SLOW: 'aynı anda olmasa da {0} geçici tekil ban', sm_win: '(son {0} içinde)', sm_r_warn: 'bildirilir', sm_r_perm: 'kalıcı{0} banlanır', sm_r_dndn: '; o anda {0} kalıcı tekil ban varsa (ya da blok izleniyorsa) silinmez işareti de alır', sm_r_temp: '{0} geçici banlanır', act_warn: 'Bildir', act_ban: 'Otomatik banla', rb_temp: 'Geçici', rb_perm: 'Kalıcı', rb_w: 'Otomatik ban, eşiği aşan birimin tamamını kapatır ({0} adrese kadar; geniş birimlerde ev ve mobil hatları da bulunabilir). Sunucunun kendi adresini içeren ya da izinli bir adresi kesecek birim banlanmaz, bildirilir. İçindeki tekil banlar yerinde kalır.', k_RULE_WID_BITS: 'Geniş ağın boyutu', h_RULE_WID_BITS: 'Geniş ağ bu boyutta sayılır ve banlanır. Otomatik ban etkinken tek kuralla kapanabilecek adres sayısını bu belirler.', ev_warnwid: 'Şüpheli geniş ağ', ev_warnb24: 'Şüpheli blok', evh_warnwid: 'Şüpheli geniş ağ: bir geniş ağda (boyutu Ban kuralları\'nda seçilir) birçok ağdan tekil ban birikti. Geniş ağ banlanmadı; elle bakılması önerilir.', evh_warnb24: 'Şüpheli blok: blokta (/24) tekil ban eşiği aşıldı. Ayarlar → Ban kuralları\'nda o yol için "Bildir" seçili olduğundan (ya da ban konamadığından) blok banlanmadı; elle bakılması önerilir.', off_v: 'devre dışı', sm_rep: 'izlemede {0}. kez olursa kalıcı{1} banlanır.', sm_rep0: 'izlemede tekrarlansa da kalıcıya alınmaz.', sm_dnd: ' ve silinmez', dnd_1: 'işaretlenir', dnd_0: 'işaretlenmez', kind_lfdnet: 'lfd ağ banı', kind_ext: 'dış satır', m_unban_note: 'Satırın notu: {0}', kind_ext_h: 'Dış satır: CSF\'te duran ama eklentinin koymadığı aralık banı (elle ya da başka bir araçla eklenmiş). Eklenti bu satırı değiştirmez; yalnız gösterir ve istenince kaldırır.', f_ext: 'Dış satır', under_clw: 'kiralık listede · {0}', under_clw_h: '{0} listesi bu aralığı içine alıyor ama yalnız şunu kapatıyor: {1}. Bu ban her şeyi kapatıyor; kaldırılırsa listenin kapatmadığı portlar bu aralığa açılır.', under_asnw: 'sağlayıcı banında · {0}', under_asnw_h: '{0} sağlayıcı banı bu aralığı içine alıyor ama yalnız şunu kapatıyor: {1}. Bu ban her şeyi kapatıyor; kaldırılırsa sağlayıcı banının kapatmadığı portlar bu aralığa açılır.', kind_lfdnet_h: 'lfd ağ banı: CSF\'in LF_NETBLOCK ayarıyla lfd\'nin kendisi koydu (bir blokta kısa sürede birden çok ban olayı). Her zaman kalıcıdır; eklentinin banı değildir.', nb_h: 'lfd\'nin ağ banı (LF_NETBLOCK)', k_CSF_NETBLOCK: 'lfd ağ banı', nb_d: 'lfd bir blokta ({0}) son {2} içindeki ban olayı sayısı eşiği ({1}) aşınca bloğu her zaman kalıcı banlar; aynı IP\'nin tekrarlarını da sayar, içinde izinli IP ya da sunucunun kendi adresi olan bloğu da banlar.', nb_rec: 'Kapatılması önerilir: eklenti aynı işi farklı IP sayarak, önce geçici banla, izinli IP\'yi gözeterek ve dağınık geçici banlari de yakalayarak yapıyor. İkisi birlikte açıkken lfd\'nin kalıcı banı eklentinin geçici kararını ezer; eklenti bir bloğu kaldırsa da lfd\'nin sayacı kalır. Kaydedince csf.conf\'taki LF_NETBLOCK satırı değişir ve lfd yeniden başlar; işlem ayar geçmişine yazılır.', nb_off_mine: 'Eklenti kapattı; buradan yeniden etkinleştirilebilir.', nb_ro: 'csf.conf yazılamıyor', nb_hand: 'Eklenti yalnız kendi kapattığını geri açar', nb_lfdr: 'lfd\'nin ağ banı değişince csf.conf\'taki LF_NETBLOCK satırı değişir ve lfd yeniden başlar.', m_ub_nb: 'lfd\'nin ağ banı açık: lfd bu blok için son {2} içinde {0} ban olayı tutuyor; sayı eşiği ({1}) aşınca bloğu kalıcı banlar. Kaldırma bu sayacı silmez.', kind_promoted: 'kalıcıya alındı', kind_temp: 'geçici', kind_manual: 'elle', kind_perm_h: 'Kalıcı blok banı: blokta yeterince tekil ban (tek IP) birikince, Ayarlar → Ban kuralları\'ndaki ayarla eklendi.', kind_promoted_h: 'Kalıcıya alındı: blok izlenirken (geçici blok banından ya da kalıcı banı eklenti dışında kalktıktan sonra) geçici blok banı Ayarlar → Ban kuralları\'ndaki sayıya ulaştı; kalıcı banlandı.', kind_temp_h: 'Geçici blok banı: süresi dolunca kalkar ve blok izlenir; izleme süresinde tekrarlanırsa ya da blokta kalıcı tekil ban birikirse Ayarlar → Ban kuralları\'ndaki koşulla kalıcı olur.', kind_manual_h: 'Elle: panelden eklendi.', g_hit: 'son deneme: {0} (ban o denemeyi düşürdü)', kind_dnd_h: 'Silinmez (CSF\'in "do not delete" işareti): CSF bu banı liste dolsa da kendiliğinden silmez.', evh_add24: 'Blok banı: blokta (/24) yeterince tekil ban birikince, Ayarlar → Ban kuralları\'ndaki ayarla kalıcı banlandı. Tekil banlar yerinde kalır (1.15.175 öncesindeki banlarda silinirdi).', evh_promote: 'Kalıcıya alındı: izlenen blok, izleme süresinde Ayarlar → Ban kuralları\'ndaki sayıda yeniden geçici banlandı; blok kalıcı banlandı.', evh_temp24: 'Geçici blok banı: blokta yeterince tekil ban birikince geçici banlandı (Ayarlar → Ban kuralları\'ndaki süre kadar) ve izlemeye alındı.', evh_skip_wl: 'Atlandı: ban eşiğine ulaştı ama bir izin listesi kaydıyla ya da sunucunun kendi adresiyle çakıştığı için banlanmadı.', evh_under_ban: 'Ban altında ihlal: bir ban (aralık banı, kısmi ban, sağlayıcı / ülke banı ya da kiralık liste) ihlal edilen servisi kapatırken lfd bu IP\'leri sonradan banladı. Bu IP\'ler blok ve ağ eşiklerine sayılmaz; kayıt ban başına günde bir kez, yalnız yeni IP\'lerle yazılır. Ayrıntı: Terimler.', evh_part_open: 'Açık servis: aralığın kısmi banı yalnız seçilen servisleri kapatıyor; bandan sonra açık kalan servislere blok ya da ağ eşiği kadar IP ihlal etti. Kontrol edilecekler satırı aralık banlanınca ya da sayı eşiğin altına inince kalkar, bu kayıt kalır (aralık başına günde bir).', evh_allow_viol: 'İzinli IP\'den ihlal: izin listesindeki, yoksayılan ya da sunucunun kendi adresinden lfd\'nin ban eşiğine ulaşan denemeler geldi; lfd banlamadı ya da ban işlemedi. Yoksayılan adreste lfd saymaz; eklenti aynı eşiği (CSF\'in LF_TRIGGER ya da servisin LF_ ayarı, LF_INTERVAL penceresinde) uygular, eşiğin altındaki denemeler kayıt açmaz. Kontrol edilecekler satırı kontrol süresi bitince kalkar, bu kayıt kalır (IP başına günde bir).', evh_warn16: 'Şüpheli ağ: ağda (/16) birçok bloktan tekil ban (kalıcı ve geçici) birikti. Ağ banlanmadı; elle bakılması önerilir.', evh_warn16t: 'Şüpheli ağ: ağda (/16) birçok bloktan geçici tekil ban birikti. Ağ banlanmadı; elle bakılması önerilir.', evh_warnpfx: 'Şüpheli aralık: bir duyurulan aralıkta birçok bloktan tekil ban (kalıcı ve geçici) birikti. Duyurulan aralık, sahibinin internete tek parça duyurduğu ağdır; bloktan (/24) geniş, ağdan (/16) dar olanlar bu seviyede ele alınır. Aralık banlanmadı; elle bakılması önerilir.', ev_warnpfx: 'Şüpheli aralık', evh_clean_temp: 'Geçici ban silindi: IP zaten kalıcı listede olduğu için geçici banı gereksizdi.', evh_expire: 'Eski blok kaldırıldı: eski blok banı sınırını geçtiği için kaldırıldı.', evh_manual: 'Elle işlem: panelden biri tarafından yapıldı.', rep_h: 'Bu aralık son {1} günde {0} ayrı gün şüpheli olarak bildirildi.', p_why: 'Geçici blok banı: {0}', p_why_bl: 'Ban geçmişine göre izlemeden önce bu blokta geçici banlananlar: {0}', p_why_none: 'sebebi kayıtlı değil (olay kaydı başlamadan izlemeye alınmış)', cov_why: 'Banın sebebi: {0}', cov_man_in: 'Bu ban elle kondu ({0}). Ban konduğunda blokta duran banlar: {1}', own_why: 'Bu IP\'nin sebebi: {0}', asn_why: 'en sık: {0}',
      ips: 'IP\'ler', hide: 'Gizle', ban16: 'Ağı banla (/16)', ban24: 'Bloğu banla (/24)', mode_h: 'Ne kapatılsın', chg16: 'Banı değiştir (/16)', chg24: 'Banı değiştir (/24)', ban24_full: 'Bloğu tamamen banla (/24)', ban24_full_h: 'Ağda kısmi ban var ({0} kapalı); bu, blok için bütün servisleri kapatır.', ban24_perm: 'Bloğu kalıcı banla (/24)', st_cov: '{0} banının içinde', st_watch: 'izleniyor', st_ign: 'susturuldu ({0} tarihine kadar)', goto: 'Genel bakışta göster', r_mix: '{0} kalıcı · {1} geçici', imp_up: 'Yüksek eşik mevcut banları kaldırmaz; bundan sonra aynı sonuç için daha çok tekil ban gerekir.', imp_try: 'Bu değerin şu anki kayıtlarda neyi değiştireceğini Kaydet çubuğundaki "Kaydetmeden önce dene" gösterir (eklentinin deneme turu).', h_part_sug: 'Bu aralıktan gelen ihlaller yalnız şu servislere: {0}. Aralığın geri kalanını kesmeden, yalnız bunları kapatan kısmi ban da yetebilir.', h_part_rest: 'Ayrıca {0} ihlalin servisi kayıtlı değil (tekrar ban ya da diğer); kısmi ban yalnız seçilen servisleri kapatır.', svc_other: 'diğer', svc_norec: 'sebebi kayıtlı değil', svc_manual: 'elle ban', svc_norec_h: 'Sebebi kayıtlı değil: blok satırının csf.deny yorumunda ihlal sebebi yok, ban olay kaydında da geçmiyor. Yoruma lfd sebebi (ör. sshd, ModSecurity) yazılırsa o servise sayılır.', svc_repeat: 'tekrar banlanan', svc_scan: 'port taraması', ub_info: '{0} konmuş · {1}', ub_info0: '{0} konmuş', ub_since: 'Bu kısmi ban konduktan sonra aynı aralıktan diğer servislere yeni banlar geldi: {0}. Tam ban daha uygun olabilir.', blk_old: 'Bu blokta {0} kalıcı tekil ban {1} günden eski: CSF\'te banlı kalır ama blok eşiğine sayılmaz (Ayarlar → Ban kuralları → Kalıcı tekillerin sayıldığı dönem).', blk_skip: 'Bu blokta {0} tekil ban var ve eşik ({1}) aşıldı, ama blokta izinli bir adres var ({2}): eklenti bloğu banlamıyor, Kontrol edilecekler\'de "atlandı" olarak duruyor.', svc_att_h: '{0} IP bu servise ihlal etmiş (ban sebeplerine göre)', h_no_att: 'Bu aralıkta kayıtlı bir ihlal sebebi yok; kapatılacak servisler seçilmeli.', h_no_ban: 'Bu aralıkta kayıtlı ban sebebi yok.', h_try: 'Günlüklerdeki hatalı girişler (ban sebebi değil) şu servisleri denedi: {0}. Bunlar da işaretlendi.', h_att_all: 'İhlal görülen servisler: {0}.', h_try_all: 'Günlüklerdeki hatalı girişler (ban sebebi değil) şu servisleri denedi: {0}.', h_try_sug: 'Bu aralıkta kayıtlı ban sebebi yok; günlüklerdeki hatalı girişler yalnız şu servisleri denedi: {0}. Yalnız bunları kapatan kısmi ban da yetebilir.', ip_h_no_ban: 'Bu IP\'nin ban geçmişi yok.', ip_h_try_sug: 'Bu IP\'nin ban geçmişi yok; günlüklerdeki hatalı girişler yalnız şu servisleri denedi: {0}. Yalnız bunları kapatmak da yetebilir.', h_att_pre: 'Bu aralıktan ihlal görülen servisler işaretlendi: {0}.', h_scan: 'Bu aralıktan port taraması da kayıtlı ({0} IP); "Her şey" daha uygun olabilir.', h_exc_att: 'Açık kalan servislerden bazılarına bu aralıktan ihlal kayıtlı: {0}.', h_exc_pick: 'Açık kalacak servisler seçilir; ihlal görülen servisler önceden işaretlenmez.', sum_close: 'Kapanır', sum_open: 'Açık kalır', sum_all_close: 'bu aralıktan gelen ve bu aralığa giden her şey', sum_all_open: 'hiçbir şey', sum_svc_close: 'bu aralıktan şunlara gelen bağlantılar: {0}', sum_svc_open: 'diğer her şey; sunucudan bu aralığa giden bağlantılar da', sum_exc_close: 'bu aralıktan gelen ve bu aralığa giden diğer her şey', sum_none: 'henüz seçim yok', sum_dns2: 'DNS (iki yönde)', mode_all: 'Her şey', mode_svc: 'Seçilen servisler', mode_exc: 'Her şey, şunlar hariç', md_all: 'Aralıktan gelen ve aralığa giden bütün bağlantılar kesilir.', md_svc: 'Yalnız seçilen servislere bu aralıktan gelen bağlantılar kapanır; diğer her şey açık kalır. Sunucudan bu aralığa giden bağlantılar (posta, DNS, web istekleri) etkilenmez.', md_exc: 'Aralık tamamen kesilir, seçilen servisler açık kalır. Her servis için CSF\'ye iki yönlü izin satırı eklenir; ban kaldırılınca bu satırlar da kaldırılır.', svc_h_block: 'Kapatılacak servisler', svc_h_in: 'Açık kalsın · bu aralıktan gelen', svc_h_out: 'Açık kalsın · sunucudan bu aralığa giden', svc_sync_s: 'e-posta istemcisi', svc_smtp_s: 'posta gönderme', svc_mread_s: 'posta okuma', svc_min_s: 'gelen posta', svc_web: 'Web', svc_ssh: 'SSH', svc_ftp: 'FTP', svc_cp: 'cPanel · WHM · Webmail', svc_min: 'Gelen posta', svc_sync: 'E-posta istemcisi', svc_smtp: 'Posta gönderme (SMTP)', svc_mread: 'Posta okuma (IMAP/POP)', svc_dns: 'DNS', svc_mout: 'Giden posta', svc_wout: 'Giden web', svc_pasv: 'pasif {0}', svc_ports: 'port {0}', svc_uports: 'UDP {0}', svc_x_svc: 'Başka portlar', svc_x_exc: 'Başka portlar (gelen)', svc_x_ph: 'ör. 8080, 30000-35000, 443/udp', h_dns_mail: 'Posta için DNS de gerekebilir: bu sunucu alan adlarının DNS\'ini de yapıyorsa, karşı posta sunucuları posta teslim etmeden önce MX kaydını, bu sunucudan gelen postayı alırken de SPF, DKIM ve DMARC kayıtlarını buradan sorgulayabilir. DNS kapalı kalırsa posta gecikebilir ya da hiç ulaşmayabilir.', h_dns_web: 'Web için DNS de gerekebilir: bu aralıktaki arama motoru botları ve ziyaretçiler, sitelere bağlanmadan önce alan adlarını bu sunucunun DNS\'inden çözüyor olabilir.', h_cp_exc: 'cpanel.alanadi.com gibi adresler web portundan (443) çalışır; onların da açık kalması için Web de seçilmeli.', h_cp_svc: 'cPanel, WHM ve Webmail\'e cpanel.alanadi.com gibi adreslerle web portundan (443) da girilebilir; tamamen kapatmak için Web de seçilmeli.', h_dns_blk: 'DNS\'i kapatmak, bu sunucu alan adlarının DNS\'ini de yapıyorsa bu aralıktan gelen posta ve ziyaretleri de etkileyebilir.', h_ftp_nopasv: 'FTP\'nin pasif port aralığı bulunamadı; dosya aktarımı da çalışsın diye o aralık "Başka portlar"a eklenmeli (ör. 30000-35000).', h_chg_restore: 'Kısmi bana çevrilince, bu ban konurken kaldırılan {0} kayıt geri yüklenir; kısmi ban aralığı tamamen kapsamaz.', m_svc_t: '{0} için seçilen servisler kapatılsın mı?', m_svc_b16: 'Ağdaki 65.536 adresten seçilen servislere gelen bağlantılar engellenir. Ban silinmez olarak eklenir (CSF\'in "do not delete" işareti): liste dolsa da kendiliğinden kalkmaz.', m_svc_b24: 'Bloktaki 256 adresten seçilen servislere gelen bağlantılar engellenir. Ban silinmez olarak eklenir (CSF\'in "do not delete" işareti): liste dolsa da kendiliğinden kalkmaz.', m_chg_t: 'Banı değiştir · {0}', chg_btn: 'Değiştir', chg: 'Banı değiştir', in_part: 'Kısmi banlar', in_part_repl: 'yenisiyle değiştirilir', in_watch_keep: 'izlenmeye devam eder', kind_partial: 'kısmi', kind_partial_h: 'Kısmi ban: yalnız seçilen servislere bu aralıktan gelen bağlantılar kapalı; diğer her şey açık.', f_partial: 'Kısmi', f_ip: 'Tek IP', l_part_d: '{0} · bu IP\'den gelen; diğer bağlantılar açık', ev_full: 'tam ban', ev_manual_change: 'Ban değiştirildi', ev_manual_change_a: 'İzin değiştirildi', terms: 'Terimler', terms_t: 'Terimler', s_groups_h: 'Şu an CSF\'te duran banlar: CSF\'teki bütün aralık banları (eklentinin koyduğu, panelden elle konan ve eklentinin koymadığı satırlar) ile panelden elle konan tek IP banları. lfd\'nin tek IP banları bu listede değil, IP kartında görünür. Tekil sütunu, aralık banının üzerine konduğu tek IP banlarını sayar. IPv6 adresleri ve aralıkları da listede; sahip ve tekil sayısı onlarda yok.', pv_intro: 'İhlallerin çoğu bulut firmalarının kiraladığı sunuculardan gelir. İlk adım kiralık listeleri etkinleştirmek; yetmezse bir sağlayıcının tamamı banlanır. CSF blok listeleri bilinen kötü ağları kapatır. İzinli servisler hepsinin önüne geçer.', pv_cl_redund: 'Bu sağlayıcının adreslerinin %{0}\'i etkin kiralık listelerde (en çok {1}). Hesapta listelerin kuralı yok: bu sağlayıcı banı listelerin açık bıraktığı servisleri de kapatıyorsa yine gerekir.', pv_cl_part: 'Adreslerinin %{0}\'i etkin kiralık listelerde (en çok {1}).', at_im: 'Imunify360', at_atk_s: 'lfd ve eklentinin banları', at_blk_s: 'csf.deny\'ye elle ya da başka araçla eklenenler', at_im_s: 'Imunify360\'ın kendi engelledikleri', at_ban_s: 'sağlayıcı banında ya da kiralık listede', asn_why0: 'sebebi kayıtlı değil', asn_why0_h: 'Bu sağlayıcının banlarında sebep yazmıyor: csf.deny\'deki tekil ban notlarında, ban geçmişinde ve olay kaydında bu sağlayıcı için sebep yok (blok banı satırı sebep taşımaz).', at_ban: 'Banlı', ban_h: 'Banlanan ya da bütün banları bir kiralık listede kalan sağlayıcılar; En çok engellenenler\'de görünmezler.', ev_grp_n: '{0} kayıt', pv_how: 'Nasıl çalışır?', pv_lay_asn: 'Sağlayıcı banı', pv_lay_cl: 'Kiralık listeler', pv_lay_svc: 'İzinli servisler', pv_u_prov: 'sağlayıcı', pv_u_list: 'liste', pv_u_addr: 'IP / aralık', pv_lay_csf: 'CSF\'te {0} aralık', pv_lay_unl: '{0} sağlayıcının adres listesi boş', pv_lay_rng: '{0} IP / aralık', pv_lay_fail: '{0} liste indirilemiyor', pv_lay_last: 'son indirme {0}', pv_lay_offm: 'devre dışı', pv_sum_asn: 'Bir sağlayıcının bütün adreslerine (ASN) kural uygular: kiraladığı sunucularla birlikte kendi servisleri de kapsama girer. Kiralık listeler yetmezse kullanılır.', pv_sum_cl: 'Bulut firmalarının (Google Cloud, AWS, Azure…) herkese kiraladığı sunucuları kapatır. İhlallerin çoğu buradan gelir; sitelerin ziyaretçileri bu listelerde yok. Firmaların kendi servislerinin çoğu da yok (Google Cloud listesinde Googlebot ve Gmail yok); Azure listesi ise Bingbot\'u ve Microsoft 365 sunucularının bir kısmını içerir.', pv_sum_svc: 'Adreslerini yayımlayan servisleri her banın önüne geçirir: yukarıdaki katmanların hiçbiri onları kesmez.', pv_sec_provs: 'Sağlayıcılar', pv_sec_provs_h: 'en çok 50 · En çok engellenenler listesindeki "Banla…" ile de eklenir', pv_add_ph: 'AS numarası, ör. AS14061', pv_add_btn: 'Ekle ve ölç', pv_rm: 'Listeden çıkar', pv_sec_lists: 'Listeler', pv_sec_srcs: 'Kaynaklar', pv_tile_addr: 'Adres', pv_tile_pot: '{0} ihlal eden IP bu listede', pv_tile_fail: 'indirilemiyor: {1} (ilk hata {0})', fe_http: 'sunucu HTTP {0} döndü', fe_timeout: '{0} sn içinde inmedi (süre aşımı)', fe_toolto: 'indirme aracı süresinde bitmedi', fe_partial: 'aktarım yarıda kesildi', fe_dns: 'adres çözülemedi (DNS)', fe_conn: 'sunucuya bağlanılamadı', fe_tls: 'TLS / sertifika hatası (curl {0})', fe_curl: 'curl hatası {0}', fe_badjson: 'gelen JSON yarım ya da bozuk', fe_nolink: 'sayfada liste bağlantısı bulunamadı', fe_empty: 'indi ama içinde kullanılabilir IPv4 aralığı yok', fe_noflt: 'indi ama süzgeç hiçbir aralık seçmedi', fe_shrink: 'yalnız {0} IP / aralık geldi, öncekinin ({1}) yarısından az', fe_old: 'sebebi kaydedilmemiş (eski sürüm; sonraki denemede yazılır)', fe_noapp: 'indirme aracı çalışamadı (curl, gzip, awk ya da sort eksik, ya da dizin açılamıyor)', fe_badgz: 'sıkıştırılmış dosya yarım ya da bozuk', fe_badfmt: 'dosya beklenen biçimde değil ya da eksik', fe_short: 'dosya beklenenden kısa ({0} kayıt)', pv_ed_t: '{0} · indirme adresi', pv_ed_close: 'Kapat', k_CLOUD_EXTRA: 'Kiralık listeler · elle eklenen listeler', bad_clx: 'Geçersiz satır: {0} (ad|https://adres; ad küçük harf, rakam, tire)', bad_clx_n: 'En çok 50 kaynak', pv_src_microsoft365: 'Microsoft 365', pv_src_microsoft365_d: 'Outlook, Exchange Online (yeni Outlook posta eşitleme ve gönderimi)', cl_m365_w: 'Kiralık listelerde posta gönderme (SMTP) ya da posta okuma (IMAP/POP) kapalı ve Azure seçili: yeni Outlook, IMAP hesaplarının postasını Microsoft 365 sunucuları üzerinden eşitleyip gönderiyor; bu sunucuların bir kısmı Azure listesinde. İzinli servislerde Microsoft 365 açılmalı.', r_pnear: 'İhlal eden IP\'lerin hepsi {0} kapsamında, ama ihlaller {1} servisine geliyor ve kural bu servisi kesmiyor. Kesmek için kurala {2} eklenmeli.', in_cloud: 'Bu aralık {0} listesinde ({1}). Kalanını aralık banı kapatır.', pv_imp_addip: 'İzinli servislere ekle', pv_imp_added: 'İzinli servislere eklendi ({0}); kaydedince geçerli olur.', pv_imp_srcoff: '{0} kaynağı İzinli servislerde devre dışı: etkinleştirilirse izinli olur.', pv_imp_fake: '{0} diyor ama {0}\'un yayımladığı adres listesinde yok: kimliği doğrulanmıyor.', under_cl_h: 'Bu ban {0} listesinin içinde ve kapattığı portları liste de kapatıyor. Kaldırmak listede yer açar; o liste sonra kapatılırsa bu aralık da açılır.', under_cl: 'kiralık listede', pv_cov_t2: 'Gereksizleşen banlar', pv_cov_h2: 'Bu banların kapattığı her şeyi daha geniş bir engel (sağlayıcı banı, ülke banı, kiralık liste ya da /16 banı) zaten kapatıyor; sağlayıcı ve liste için CSF\'in yüklediği aralıklarla doğrulandı. Durmaları zarar vermez, kaldırmak kalıcı listede yer açar. O geniş engel ileride kalkarsa bu aralıklar açılır.', pv_imp_al: 'izinli · {0} — banlanmaz', pv_imp_alp: '{0}/{1} izinli · {2}', p_cl_h: 'Bu banların IP\'leri etkin bir kiralık listede ve listenin kuralı ihlal ettikleri servisi zaten kapatıyor; sıralamada sayılmadı.', k_ENABLED: 'CSF Auto-Group', en_1: 'Çalışıyor', en_0: 'Duraklatıldı', h_ENABLED: 'Duraklatınca yeni ban konmaz, bildirim ve haftalık özet gitmez, listeler yenilenmez. Sağlayıcı banı ve kiralık listeler kaydedince, blok sayacı ve ban koruması sonraki turda kalkar; blok ve tekil banlar kalır.', sb_paused: 'Koruma duraklatıldı', sb_paused_s: 'Yeni ban ve bildirim yok; sağlayıcı banı, kiralık listeler, blok sayacı ve ban koruması kaldırılır', paused_bar: 'CSF Auto-Group duraklatıldı: yeni ban konmuyor, bildirim gitmiyor. Sağlayıcı banı ve kiralık listeler kaldırıldı; blok sayacı ve ban koruması duraklatmadan sonraki ilk turda kalkar. Mevcut blok ve tekil banlar duruyor.', resume: 'Sürdür', resuming: 'Sürdürülüyor…', m_resume_t: 'Eklenti sürdürülsün mü?', m_resume_b: 'Turlar yeniden çalışır. Sağlayıcı banı ve kiralık listeler yeniden kurulur.', pv_ev_add: 'eklendi: {0}', pv_ev_del: 'çıkarıldı: {0}', pv_ev_mv: '{0} → {1}', pv_ev_tot: 'toplam {0} sağlayıcı', pv_ev_take: 'CSF\'in ayarından devralındı: {0}', pv_ev_mig: 'Eklentinin kuralına taşındı, CSF\'in ayarından silindi: {0}', cl_azure: 'Azure', cl_azure_d: 'Azure veri merkezleri', cl_azure_w: 'Azure listesi Azure\'un bütün veri merkezi adreslerini içerir; Bingbot\'un adresleri de bunların içinde. İzinli servislerde Bing açık değilse Bingbot da kesilir.', cl_azure_h: 'Microsoft listeyi her hafta yeni bir dosya adıyla yayımlıyor; adres indirme sayfasıdır, güncel dosya oradan bulunur. Doğrudan bir .json adresi de yazılabilir.', banpfx: 'Duyurulan aralığı banla ({0})', banpfx_h: 'Sahibinin internete duyurduğu aralık: {0} adres. /16\'nın tamamını kapatmadan yalnız bu bölümü banlar.', m_banpfx_t: '{0} kalıcı olarak banlansın mı?', m_banpfx_b: 'Bu, sahibinin duyurduğu aralıktaki {0} adresin tamamını engeller; /16\'nın geri kalanı açık kalır. Ban silinmez olarak eklenir (CSF\'in "do not delete" işareti): liste dolsa da kendiliğinden kalkmaz.', m_banpfx_bw: 'Bu, sahibinin duyurduğu aralıktaki {0} adresin tamamını engeller: {1} ağın (/16) tamamı. CSF\'te tek satır. Ban silinmez olarak eklenir (CSF\'in "do not delete" işareti): liste dolsa da kendiliğinden kalkmaz.', m_svc_bpfx: 'Duyurulan aralıktaki {0} adresten seçilen servislere gelen bağlantılar engellenir. Ban silinmez olarak eklenir (CSF\'in "do not delete" işareti): liste dolsa da kendiliğinden kalkmaz.', k_CLOUD_BAN: 'Kiralık listeler', k_CLOUD_SOURCES: 'Listeler', k_CLOUD_TCP: 'TCP portları', k_CLOUD_UDP: 'UDP portları', k_CLOUD_MODES: 'Kiralık liste kuralı (ne kapatılsın)', cl_t: 'Kiralık listeler', cl_h: 'Bulut firmalarının herkese kiraladığı sanal sunucuların adreslerini (firmaların yayımladığı listelerden) her liste için seçilen kurala göre kapatır: her şey, seçilen servisler ya da seçilenler dışında her şey. İhlallerin çoğu bu kiralık sunuculardan gelir; sitelerin ziyaretçileri (ev ve mobil internet) bu listelerde yoktur. Firmaların kendi servislerinin çoğu da yoktur: örneğin Google Cloud listesinde Googlebot ve Gmail bulunmaz (Azure listesi ise Bingbot\'u ve Microsoft 365 sunucularının bir kısmını içerir), bu yüzden bütün ASN\'i banlamaktan daha dar ve güvenlidir. İzin listesi (csf.allow, izinli servisler) önce gelir; sunucunun bu bulutlara kendi açtığı bağlantılar etkilenmez.', cl_n: 'Güvenlik duvarında yüklü: {0} IP / aralık · son indirme {1}', cl_n0: 'Listeler kaydedince indirilir ve uygulanır.', cl_noset: 'Listeler etkin ama güvenlik duvarında yüklü değil (ag_cloud kümesi yok): bu adresler şu an kapatılmıyor. Sonraki tur kümeyi yeniden kurar.', pv_lay_noset: 'güvenlik duvarında yüklü değil', cl_own: 'Bu bulutlarda çalışıp sitelere bağlanan bir sunucu ya da servisin (izleme, webhook) adresi csf.allow\'a ya da İzinli servisler kartında "Servis ekle" ile eklenir.', cl_err: 'İndirilemedi, önceki liste kullanılıyor: {0}', cl_urls: 'Kaynak adreslerini göster ve düzenle', cl_urls_h: 'Listeler bu adreslerden indirilir. Sağlayıcı adresi değiştirirse yenisi buraya yazılır.', cl_gcp: 'Google Cloud', cl_gcp_d: 'kiralık sunucular (Compute Engine)', cl_aws: 'AWS', cl_aws_d: 'kiralık sunucular (EC2)', cl_oracle: 'Oracle Cloud', cl_oracle_d: 'kiralık sunucular (OCI)', cl_digitalocean: 'DigitalOcean', cl_digitalocean_d: 'kiralık sunucular (Droplet)', cl_linode: 'Linode', cl_linode_d: 'kiralık sunucular (Akamai)', cl_vultr: 'Vultr', cl_vultr_d: 'kiralık sunucular', v_cloud: 'bu IP {0} kiralık listede', ev_cloud_fail: 'Kiralık liste indirilemiyor', clfail_bar: 'Kiralık liste bildirim süresinden uzun süredir indirilemiyor: {0}. Eski liste kullanılıyor; adres Sağlayıcılar → Kiralık listeler\'de denetlenmeli.', under_pv_h: 'Bu ban {0} sağlayıcı banının içinde: CSF o sağlayıcının yüklediği aralıklarla bu banın kapattığı her şeyi zaten kapatıyor. Kaldırmak listede yer açar; sağlayıcı banı sonra kalkarsa bu aralık da açılır.', pv_cov_t: 'Gereksizleşen banlar', pv_cov_h: 'Bu banların kapattığı her şeyi daha geniş bir engel (sağlayıcı banı, kiralık liste ya da /16 banı) zaten kapatıyor; sağlayıcı ve liste için CSF\'in yüklediği aralıklarla doğrulandı. Durmaları zarar vermez, kaldırmak kalıcı listede yer açar. O geniş engel ileride kalkarsa bu aralıklar açılır.', pv_cov_all: 'Hepsini kaldır ({0})', pv_cov_done: 'Toplu kaldırma bitti: {0} kaldırıldı, {1} kaldırılamadı.', pv_cov_m: '{0} ban kaldırılsın mı?', pv_cov_mb: 'Şu banlar daha geniş bir engelin içinde; kaldırıldıktan sonra da o engel onları kapatmaya devam eder. Elle konmuş bir banın kaldırdığı kayıtlar varsa geri yüklenir.', k_prov: '{0} sağlayıcı banı', pv_url_reset: 'Varsayılana dön', pv_url_changed: 'değiştirildi', k_SVC_URLS: 'Kaynak adresleri', bad_svcu: 'Geçersiz adres: {0} (https:// ile başlamalı)', ev_svc_fail: 'İzinli servis listesi indirilemiyor', evh_svc_fail: 'Bir izinli servis listesi bildirim süresinden uzun süredir indirilemiyor; eski liste kullanılıyor.', ev_svcx_fail: 'Birleşik dosya sorunu', ev_health_fail: 'Sorun başladı', evh_health_fail: 'Eklentinin bildirdiği bir sorun başladı (sürdükçe günde bir yazılır): güvenlik duvarı, liste doluluğu, e-posta / Slack gönderimi, durum dizini, tur kilidi, CSF dosyası, DNS ya da uygulanamayan kural. Yenilenemeyen kaynakların kendi kayıtları var.', ev_health_ok: 'Sorun düzeldi', evh_health_ok: 'Süren bir sorun bitti; ne kadar sürdüğü yazılı.', ev_hr_dur: '{0} sürdü', hr_firewall: 'Güvenlik duvarı', hr_listperm: 'Kalıcı liste doluyor', hr_listtemp: 'Geçici liste doluyor', hr_cloudfail: 'Kiralık liste indirilemiyor', hr_svcfail: 'İzinli servis listesi indirilemiyor', hr_geofail: 'ASN verisi yenilenemiyor', hr_ripefail: 'Sağlayıcı listesi tamamlaması yapılamıyor', hr_netfail: 'Ağ verisi indirilemiyor', ev_ripe_fail: 'Sağlayıcı listesi tamamlaması yapılamıyor', ev_net_fail: 'Ağ verisi indirilemiyor', evh_ripe_fail: 'Banlı sağlayıcıların duyurulan önekleri RIPEstat\'tan bildirim süresinden uzun süredir alınamıyor; listeler önceki kayıtla çalışıyor.', evh_net_fail: 'Yerel sahip verisinin dosyaları bildirim süresinden uzun süredir indirilemiyor; eldeki veri kullanılıyor.', hr_ownfail: 'Sahip bilgisi yenilenemiyor', hr_imufail: 'Imunify360 listesi alınamıyor', hr_cdnfail: 'CDN arkasındaki siteler taranamıyor', hr_bklfail: 'CSF blok listesi indirilemiyor', ev_cdn_fail: 'CDN arkasındaki siteler taranamıyor', ev_bkl_fail: 'CSF blok listesi indirilemiyor', evh_cdn_fail: 'CDN arkasındaki sitelerin taraması bildirim süresinden uzun süredir yapılamıyor; son tarama kullanılıyor.', evh_bkl_fail: 'Etkin bir CSF blok listesini lfd bildirim süresinden uzun süredir yenileyemiyor ya da listenin dosyası yok; eski liste koruma vermeye devam eder ama yeni adresleri içermez, dosyası olmayan liste hiçbir adresi kesmez.', ev_cdn_d: '{0} gündür', ev_bkl_d: '{0} gündür', k_CDN_REFRESH_DAYS: 'CDN arkasındaki siteler: yenile', h_CDN_REFRESH_DAYS: 'Web günlüklerindeki siteler bu kadar günde bir taranır: adı sunucunun kendi adresine değil başka bir adrese (CDN, vekil) gidenler ayrılır.', k_CDN_FAIL_DAYS: 'CDN arkasındaki siteler: alınamazsa bildir', h_CDN_FAIL_DAYS: 'Tarama bu kadar gündür yapılamıyorsa seçili kanallarda ve panelde bildirilir; o sürede son tarama kullanılır.', k_BKL_FAIL_DAYS: 'CSF blok listeleri: indirilemezse bildir', h_BKL_FAIL_DAYS: 'Etkin bir CSF blok listesi süresi dolduğu hâlde bu kadar gündür yenilenmemişse ya da dosyası yoksa seçili kanallarda ve panelde bildirilir.', stb_cdn_r: 'CDN arkasındaki siteler', stb_cdn: '{0} ad başka adrese gidiyor', stb_cdn_over: '{0} gündür taranamıyor', stb_bkl_r: 'CSF blok listeleri', stb_bkl: '{0} etkin liste', stb_bkl_over: '{0} gündür indirilemiyor: {1}', stb_bkl_none: 'etkin liste yok', rf_now: 'Şimdi yenile', m_rf_t: '{0} şimdi yenilensin mi?', m_rf_b: 'Bir tur başlatılır ve bu kaynak, yenileme zamanı gelmiş gibi yenilenir; turun öteki işleri her zamanki gibi yapılır.', m_rf_geo: 'ASN verisi yeniden indirilir; sağlayıcıların adres listeleri ve kuralı yeni veriyle kurulur.', m_rf_own: 'Bilinen bloklar da yeniden sorulur; her turda sınırlı sayıda blok sorulur, listelerde duranlar önce gelir.', hr_svcxfail: 'Birleşik dosya sorunu', hr_mailfail: 'E-posta gönderilemiyor', hr_slackfail: 'Slack gönderilemiyor', hr_statefail: 'Durum dizinine yazılamıyor', hr_lockstuck: 'Turlar atlanıyor', hr_csffile: 'CSF dosyası yok', hr_dnsfail: 'DNS sorguları başarısız', hr_rulesfail: 'Kurallar uygulanamıyor', hr_since: 'başlangıç: {0}', dep_hr: 'Sorun', dep_hr_h: 'Süren sorun (sağlık kaydı); düzelince kendiliğinden kalkar.', evh_svcx_fail: 'Birleşik servis dosyası yazılamadı ya da web sunucusu yeniden yüklenemedi; ModSecurity önceki listeyi kullanıyor.', ev_svcx_chk: 'Apache yeni listeyi kabul etmedi, önceki dosya korunuyor', ev_svcx_rl: 'web sunucusu yeniden yüklenemedi (çıkış {0})', svcfail_bar: 'İzinli servis listesi bildirim süresinden uzun süredir indirilemiyor: {0}. Eski liste kullanılıyor; adres Sağlayıcılar → İzinli servisler\'de denetlenmeli.', svcfail_go: 'Kaynak adreslerine bak', srcfail_go: 'Kaynaklar ve yenileme', pv_svc_last: 'Son indirme {0} · csf.allow\'da {1} IP / aralık', pv_svc_never: 'Listeler henüz indirilmedi; kaydedince indirilir.', pv_urls_h: 'Kaynaklar bu adreslerden indirilir. Sağlayıcı adresi değiştirirse yenisi buraya yazılır.', pv_src_t: '{0} IP / aralık · {1}', m_asn_add: 'Sağlayıcı banına ekle', m_asn_go: 'Sağlayıcılar sekmesinde göster', m_asn_in: 'Bu sağlayıcı zaten sağlayıcı banı listesinde.', v_allow: 'Sonuç: erişebilir, {0} içinde. İzin bütün banların önüne geçer.', v_allow_i: 'Sonuç: erişebilir, {0} içinde (gelen yönde).', v_block: 'Sonuç: tamamen banlı, bütün portlar kapalı ({0}).', v_part: 'Sonuç: kısmi banlı · {0}. Diğer bütün bağlantılar açık.', v_self: 'Sonuç: bu sunucunun kendi adresi. lfd kendi adreslerini her zaman yoksayar; eklenti kendi IP\'sini içeren aralığı banlamaz.', v_none: 'Sonuç: banlı değil, bütün bağlantılar açık.', v_wl_lfd: '{0}: bu kayıt yalnız lfd\'nin bu IP\'yi kendiliğinden banlamasını engeller; güvenlik duvarındaki banlar yine geçerlidir.', v_wl_port: '{0}: bu satır yalnız o portu açar; diğer bağlantılar için yukarıdaki sonuç geçerlidir.', v_allow_in: 'İzin yalnız gelen yönde (bütün portlar): yalnız gelen yönü kesen banı aşar, iki yönlü banı aşmaz.', v_wl_port_in: '{0}: yalnız gelen yönü açar; bu IP\'nin banı iki yönlü olduğu için cevaplar düşer, satır bağlantı açmaz (karşı yön satırı da gerekir).', v_wl_port_out: '{0}: yalnız sunucunun bu adrese açtığı bağlantılar için; bu adresi kapsayan bir ban o bağlantıları da keser (cevap gelen yönde düşer).', v_single: 'tekil ban', v_temp: 'geçici ban', dr_covered: 'Bu IP\'nin ağı zaten tamamen kapalı; blok ya da ağ banı ayrıca bir şey değiştirmez.', raw_line: 'CSF satırı', deny_cmt: 'satırdaki not: {0}', h_part_go2: 'Yalnız {0} kapat', h_now: 'Şu an {0}.', chg_same: 'Seçim şu anki banla aynı; değiştirmek için başka bir seçenek seçilmeli.', m_restore_ips: 'Geri yüklenecekler: {0}', under_cc: 'ülke banı içinde', under_asn: 'sağlayıcı banında', cov_under: '{0} banının içinde', under_cc_h: 'Bu blok {0} içinde; ülke ya da sağlayıcı banı onu zaten kapatıyor. Kaldırmak kalıcı listede bir satır boşaltır.', pv_card_nodata: 'Bu sağlayıcının adres listesi boş: ağ verisinde duyurduğu aralık yok ya da veri henüz indirilmedi; kural şu an hiçbir adresi kesmiyor (Sağlayıcılar sekmesi).', tab_prov: 'Sağlayıcılar', pv_add: 'Banla…', pv_add_h: 'Sağlayıcı banı listesine ekler ve etkisini ölçer; kaydetmeden uygulanmaz.', pv_ev_t: 'Sağlayıcı banı olayları', pv_ev_none: 'Henüz sağlayıcı banı olayı yok.', pv_open_tab: 'Sağlayıcılar sekmesinde aç', pv_top_h: 'Banlanacak sağlayıcıda "Banla…" düğmesi: listeye eklenir ve etkisi ölçülür; kaydedince CSF\'e uygulanır.', sum_wl_open: 'yalnız izin listesindeki adresler ({0}): csf.allow bandan önce gelir', pv_busy: 'Bir tur çalışıyor; ayar kaydedildi, bir sonraki turda CSF\'e uygulanır.', bad_svcx_n: 'En çok 50 kayıt', pv_src_uptimerobot: 'UptimeRobot', pv_src_uptimerobot_d: 'site izleme', pv_src_pingdom: 'Pingdom', pv_src_pingdom_d: 'site izleme', pv_src_statuscake: 'StatusCake', pv_src_statuscake_d: 'site izleme', pv_src_monitoring360: '360 Monitoring', pv_src_monitoring360_d: 'site izleme (cPanel / WHM)', pv_src_shortpixel: 'ShortPixel', pv_src_shortpixel_d: 'görsel optimizasyonu', pv_src_quiccloud: 'QUIC.cloud', pv_src_quiccloud_d: 'LiteSpeed CDN ve optimizasyon', old_ASN_ALL: 'Her şeyi kapatılan sağlayıcılar', pv_imp_hide: 'Gizle', pv_imp_again: 'Yeniden ölç', pv_imp_at: 'Ölçüldü: {0}', pv_exp: 'Deneysel', pv_asn_h: 'Bir sağlayıcının bütün adreslerine eklentinin kendi kuralını uygular. Her sağlayıcının kuralı ayrıdır: seçilen servisler, her şey ya da seçilenler dışında her şey. Kural yalnız sağlayıcıdan gelen yeni bağlantıları keser; sunucunun o sağlayıcıya açtığı bağlantılar çalışır. Adresler ağ verisinin duyurulan aralıklarından üretilir (Ayarlar → Kaynaklar ve yenileme → Ağ verisi).', k_ASN_BAN: 'Sağlayıcı banı', k_ASN_LIST: 'Sağlayıcılar', old_ASN_MODE: 'Ortak port listesi', old_ASN_TCP: 'TCP portları', old_ASN_UDP: 'UDP portları', pv_set_n: '{0} aralık yüklü', pv_set_0: 'adres listesi boş', pv_set_new: 'kaydedilince uygulanır', pv_geo_none: 'Ağ verisinin duyurulan aralıkları sunucuda yok: sağlayıcı listeleri kurulamaz.', pv_svc_off_w: 'İzinli servisler devre dışı: Google\'ın botları gibi bu sağlayıcıda çalışan servisler de kesilir.', pv_imp: 'Etkisini ölç', pv_imp_h: 'Banlamadan önce: son 24 saatin web, posta, FTP, cPanel ve SSH günlüklerinde bu sağlayıcıdan gelenler.', pv_imp_hb: 'Son 24 saatin web, posta, FTP, cPanel ve SSH günlükleri; ban konmadan önceki istekler de bu sayılara dahil.', pv_imp_wait: 'Son 24 saatin web, posta, FTP, cPanel ve SSH günlükleri taranıyor; günlükler büyükse biraz sürer.', pv_imp_posts: 'Başarılı POST istekleri (ödeme bildirimi, webhook olabilir)', pv_imp_bots: 'Tarayıcı olmayan istemciler (2xx)', pv_imp_sites: 'En çok başarılı istek alan siteler', pv_imp_none: 'Son 24 saatte bu sağlayıcıdan sitelere istek gelmemiş.', pv_imp_none_cl: 'Son 24 saatte bu listenin adreslerinden sitelere istek gelmemiş.', cc_t: 'Ülke banı', cc_sum: 'CSF\'in ayarındaki ülke banları (CC_DENY: her şey, CC_DENY_PORTS: port listesi). Eklenti ülke kodlarına dokunmaz; burada gösterilir ve ölçülür.', cc_how: 'CSF, CC_DENY\'deki ülkenin bütün adreslerini keser; CC_DENY_PORTS\'takininkileri yalnız CSF\'in port listesinde (CC_DENY_PORTS_TCP / _UDP). Aralıkları lfd ülke verisinden çıkarır. Ülke eklemek ya da kaldırmak CSF\'in kendi ayar sayfasında (csf.conf) yapılır.', cc_sec: 'Ülkeler', cc_sec_h: '{0} ülke', cc_nozone: 'Bu ülkenin adres verisi henüz yok: lfd ülke verisini indirip bölge dosyasını yazınca görünür.', cc_zone_n: 'ülke verisinde {0} aralık', cc_st_all: 'Ülke banı · her şey kapalı (CC_DENY).', cc_st_ports: 'Ülke banı · {0} (CC_DENY_PORTS).', cc_s_all: 'ülke banıyla kapalı (her şey)', cc_s_ports: 'ülke banıyla kapalı (port listesi)', cc_s_open: 'ülke banında · {0} açık', cc_s_in: 'ülke banında · servisi kayıtlı değil', cc_h_all: 'Her şey kapalı: bu ülkeden gelen ihlallerin hepsi kesiliyor.', cc_h_open: 'CSF\'in port listesi şu servisleri kapatmıyor, bu ülkeden onlarda ihlal var: {0}. Liste CSF\'te bütün ülkeler için tektir.', cc_h_ok: 'Port listesi bu ülkeden gelen ihlallerin servislerini kapatıyor.', pv_u_cc: 'ülke', cc_lay_unl: '{0} ülkenin adresleri CSF\'e henüz yüklenmedi',im_lead_cc: 'Son 24 saatte bu ülkenin adreslerinden sunucudaki sitelere {0} istek geldi.', pv_imp_none_cc: 'Son 24 saatte bu ülkeden sitelere istek gelmemiş.', im_aft_h_cc: 'Açık adres: ülkenin, banın kesmesi gereken adresleri (izinli servis, kiralık liste ya da CDN arkasındaki site değil). Ban işliyorsa bunlardan sitelere hiç istek gelmez; ölçüm son 24 saatin site günlüklerine bakar.', im_aft_none_cc: 'Banın ilk görüldüğü an kayıtlı değil; aşağıdaki sayılar son 24 saatin tamamı.', im_aft_ok_cc: 'Ülke banı {0} görüldü; o andan sonra açık adreslerden sitelere istek gelmedi: ban işliyor.', im_aft_ok24_cc: 'Ülke banı {0} görüldü; son 24 saatte açık adreslerden sitelere istek gelmedi: ban işliyor.', im_aft_grace_cc: 'Ülke banı {0} görüldü; açık adreslerden {1} istek geldi, hepsi ilk 2 dakikada. Ondan sonra istek gelmedi: ban işliyor.', im_aft_bad_cc: 'Ülke banı {0} görüldü; ilk 2 dakikadan sonra açık adreslerden {1} istek geldi ({2} IP, sonuncusu {3}): ban bu istekleri kesmedi. Örnekler aşağıda.', im_aft_bad24_cc: 'Ülke banı {0} görüldü; son 24 saatte açık adreslerden {1} istek banı geçti ({2} IP, sonuncusu {3}). Örnekler aşağıda.', pv_imp_nodata: 'Ağ verisinin duyurulan aralıkları sunucuda yok; indirilince ölçüm yapılabilir (Ayarlar → Kaynaklar ve yenileme → Ağ verisi).', pv_imp_nologs: 'Web günlükleri bulunamadı: /var/log/apache2/domlogs, /usr/local/apache/domlogs ve /etc/apache2/logs/domlogs yok. Ölçüm Apache erişim günlüklerini (domlogs) okur; günlükler başka bir dizindeyse config.env\'e DOMLOGS=/yol yazılır.', pv_svc_h: 'Adreslerini kendileri yayımlayan servisler csf.allow\'a yazılır. CSF önce izin listesine baktığı için bu adresler ülke ve sağlayıcı banından geçer; bütün portlarda izinlidir. Google ve OpenAI her ziyaretçi türü için ayrı liste yayımlar; bunlar kutudaki çiplerdir. Çip × ile kaldırılır, "Servis ekle" ile geri gelir; bir kutuya ayrı kaynak da eklenebilir. Bir servisin tek bir adresi ihlal ediyorsa o adres «İzinli servislerden hariç tutulanlar» alanına yazılır: listenin kalanı izinli kalır, o adrese ban işler.', k_SVC_ALLOW: 'İzinli servisler', k_SVC_SOURCES: 'Kaynaklar', k_SVC_EXTRA: 'İzinli servisler · elle eklenen kaynaklar', k_SVC_SKIP: 'İzinli servislerde devre dışı alt listeler', k_SVC_EXCEPT: 'İzinli servislerden hariç tutulanlar', k_CLOUD_URLS: 'Kiralık liste adresleri', pv_src_google: 'Google', pv_src_google_d: 'Googlebot, AdsBot, Gmail resimleri', pv_src_bing: 'Bing', pv_src_bing_d: 'Bingbot', pv_src_apple: 'Apple', pv_src_apple_d: 'Applebot (Siri, Spotlight)', pv_src_duckduckgo: 'DuckDuckGo', pv_src_duckduckgo_d: 'DuckDuckBot', pv_src_openai: 'OpenAI', pv_src_openai_d: 'GPTBot, arama botu, ChatGPT', pv_src_anthropic: 'Anthropic (Claude)', pv_src_anthropic_d: 'ClaudeBot (yapay zeka eğitimi), Claude-SearchBot, Claude-User: tek liste', pv_src_stripe: 'Stripe', pv_src_stripe_d: 'ödeme bildirimleri', pv_src_mollie: 'Mollie', pv_src_mollie_d: 'ödeme bildirimleri', pv_src_n: '{0} IP / aralık', pv_applying: 'Sağlayıcı ayarları CSF\'e uygulanıyor…', pv_applied: 'Sağlayıcı ayarları CSF\'e uygulandı.', ev_provider: 'Sağlayıcı banı', evh_provider: 'Sağlayıcı banının uygulanan listesi ya da kuralı değişti; ayrıntıda o anki sağlayıcılar. CSF\'in ayarından devralma ve oradan silme de burada kaydedilir.', evh_cloud_fail: 'Bir kiralık liste bildirim süresinden uzun süredir indirilemiyor; eski liste kullanılıyor.', evh_config: 'Panelden bir ayar kaydedildi; ayrıntıda eski ve yeni değer, yapan kişi.', evh_test_mail: 'Ayarlar → Bildirim sayfasından deneme e-postası gönderildi.', evh_test_slack: 'Ayarlar → Bildirim sayfasından deneme Slack bildirimi gönderildi.', pv_ev_rm: 'kaldırıldı: {0}', bad_asn_list: 'AS ile başlayan numaralar, virgülle (en çok 50)', bad_cm: 'ad=kip:servisler:portlar (kip svc, all ya da exc; svc\'de servis ya da port); portlar virgüllü, aralık tireyle (8080,30000-35000,443/udp), en çok 50', bad_svcx: 'Geçersiz satır: {0}', bad_svce: 'Geçersiz adres: {0} (IPv4 adres ya da 1.2.3.0/24 gibi aralık olmalı)', syncing: 'İşlem tamam, liste güncelleniyor…', working: 'İşlem yapılıyor…', boot_wait: 'Sunucunun durumu okunuyor: CSF listeleri, olay kaydı ve sağlayıcı kümeleri taranıyor.', w_ban: 'Ban ekleniyor…', w_chg: 'Ban değiştiriliyor…', w_unban: 'Ban kaldırılıyor…', w_expire: 'Eski blok banları kaldırılıyor…', w_forget: 'İzlemeden çıkarılıyor…', w_ignore: 'Susturuluyor…', w_unignore: 'Susturma bitiriliyor…', w_csf: 'csf.deny yazıldı; CSF güvenlik duvarı kurallarını baştan kuruyor (csf -r). Bekleyişin çoğu bu; banı çok sunucuda daha uzun sürer.', w_prov: 'Ayarlar uygulanıyor. Sağlayıcı ve kiralık liste kuralları yeniden kuruluyor; yeni eklenen sağlayıcının adresleri ağ verisinden üretiliyor.', w_prov0: 'Ayarlar uygulanıyor. csf.conf değişmez; izinli servis listesi CSF\'e ilk kez eklenirken ya da LF_IPSET kapalıyken CSF yeniden yüklenir.', w_light: 'Yalnız eklentinin kendi kaydı değişiyor; CSF\'e dokunulmuyor.', working_s: 'CSF güncelleniyor; birkaç saniye sürebilir. Bitince liste kendiliğinden yenilenir.', ev_fix_udp: 'Ban tamamlandı', evh_fix_udp: 'Bu sürümden önce konan kısmi ban ya da istisnada web için UDP 443 satırı yoktu; eklendi. HTTP/3 (QUIC) bu porttan çalışır.', fix_udp_d: 'UDP 443 eklendi (HTTP/3)', r_after: 'yalnız kısmi bandan sonrakiler', ban_btn: 'Banla', m_ban24_t: '{0} kalıcı olarak banlansın mı?', m_ban24_b: 'Bu, bloktaki 256 adresin tamamını engeller. Ban silinmez olarak eklenir (CSF\'in "do not delete" işareti): liste dolsa da kendiliğinden kalkmaz.', in_loading: 'İçindekiler okunuyor…', in_h: 'İçinde şu an', in_blocks: 'Blok ve aralık banları', in_singles: 'Tekil banlar', in_temps: 'Geçici banlar', in_watched: 'İzlenen bloklar ve aralıklar', in_others: 'Başka aralıklar', in_owner: 'Sahip', in_none: 'İçinde başka kayıt yok.', in_watch_end: 'ban sürerken izlenmez', in_oth_keep: 'dokunulmaz', in_cover: 'Bu aralık zaten banlı: {0}. Yeni ban gerekmez. Aralığı ayrı banlamak için önce kapsayan ban kaldırılmalı (Aktif banlar ya da IP kartı).', in_wl_retry: 'Bu aralıkta ülkesi ya da ters DNS adı şu an doğrulanamayan IP var ({0} denetimi yapılamadı). Bir izin kaydı bulunmadı; otomatik ban bu yüzden sonraki tura bırakılır, elle banlamaya engel değil.', in_wl: 'İzin listesiyle çakışıyor:', in_wlp: 'İçindeki izinli kayıtlar banla da geçmeye devam eder: {0}', l_wlp_h: 'Aralık banlansa da bu kayıtlar geçmeye devam eder (izin bandan önce uygulanır).', wlp_d: 'izinli, geçmeye devam eder: {0}', under: '{0} içinde', under_h: 'Bu blok {0} banının içinde; ayrıca gerekmiyor. Kaldırmak kalıcı listede bir satır boşaltır.', under_hp: 'Bu blok {0} banının içinde; izlemenin anlamı kalmadı.', l_port: 'Port sınırlı · {1} kapalı · {2}', l_ccd_diff: 'CSF bu adresi kendi verisinde {0} içinde görüyor ve banı ona göre uyguluyor; Sahip satırı (Team Cymru) {1} diyor.', ev_removed: '{0} kayıt kaldırıldı', r_partial: 'bu ağda kısmi ban var: {0}', m_unban_part: 'Kısmi ban kaldırılır; bu aralıktan seçili servislere gelen bağlantılar yeniden açılır. İçindeki diğer banlar yerinde kalır.', m_unban_part1: 'Kısmi ban kaldırılır; bu IP\'den seçili servislere gelen bağlantılar yeniden açılır.', ev_restored: '{0} kayıt geri yüklendi', m_restore_d: 'Kayıtlar, silinmez ("do not delete") işaretleri de dahil, eski yorum ve tarihleriyle kalıcı listeye döner. İşaretlenmezse bu kayıtların banı da kalkar ve kayıtlar silinir.', m_restore: 'Bu ban konurken kaldırılan {0} kaydı geri yükle', m_restore_sgl: 'Banın dayandığı {0} tekil banı kalıcı tekil ban olarak (bugünün tarihiyle) geri yükle', m_restore_sgl_d: 'Geri yüklenenler normal tekil ban gibi blok eşiğine sayılır. İşaretlenmezse bu IP\'ler blokla birlikte tamamen açılır.', m_restore_sgl_thr: 'Geri yüklenecek {0} tekil ban eşiği ({1}) dolduruyor: blok bir sonraki turda yeniden banlanır.', m_sglout: 'İçindeki {0} tekil ban da kaldırılsın', in_exc_open: 'İçindeki hariç ban(lar)ın açık bıraktığı servisler bu banla da açık kalır: {0} (istisna satırları izin listesinde; CSF izni bandan önce uygular).', m_sglout_d: 'İşaretlenmezse tekil banlar yerinde kalır: blok banı kalkınca her biri yine ayrı ayrı banlıdır.', m_sglout_thr: 'İşaretlenmezse kalan {0} kalıcı tekil ban eşiği ({1}) dolduruyor: blok bir sonraki turda yeniden banlanır.', m_restore_skip: 'Banın dayandığı {0} IP\'den {1} tanesi geri yüklenmez: şu an banlı, başka bir aralık banının içinde ya da izinli.', m_restore_err: 'Geri yüklenecek tekiller okunamadı; ban şimdi kaldırılırsa tekiller geri yüklenmez.', m_restore_sgl_all: 'Banların dayandığı tekil banları geri yükle (kaydı olanlar)', m_unban_noev: 'Bu adresler tamamen açılır.', m_unban_rb: 'Ban kalıcı listeden kaldırılır.', in_sgl_dnd: '{0} silinmez dahil', in_keep: 'kalır', in_rm: 'kaldırılır', dir_in: 'gelen', dir_out: 'giden', in_ports: 'Port sınırlı banlar', in_self: 'Bu aralıkta sunucunun kendi IP\'si var ({0}); banlanamaz.', ban_anyway: 'Yine de banla', ignore: 'Sustur', unban: 'Banı kaldır',
      promote: 'Kalıcıya al', forget: 'İzlemeden çıkar', unignore: 'Susturmayı bitir', show_all: 'Tümünü göster ({0})', 
      n_ip: '{0} IP', n_subnets: '{0} farklı blok', n_u_pfx: '{0} farklı blok', n_u_n16: '{0} farklı alt birim', n_u_wid: '{0} farklı ağ', from_temp: 'geçici banlardan', from_perm: 'kalıcı banlardan',
      until: '{0} tarihine kadar', by: '{0} tarafından', wl: 'izin kaydı: {0}', and_more: '+{0} IP daha',
      no_review: 'Göz atılacak bir şey yok.', no_groups: 'Aktif ban yok.', no_pending: 'İzlenen blok ya da aralık yok.',
      no_events: 'Henüz kayıt yok. İlk turdan sonra burada görünecek.', no_match: 'Eşleşen kayıt yok.', cfg_search: 'Ayar adı ya da değer', rv_rk: 'Önce tekrar edenler',
      c_days: '{0} gün', c_days0: '1 günden az', c_forever: 'Süresiz', ign_change: 'Süreyi değiştir', rewatch: 'İzlemeyi yeniden başlat', m_rewatch_t: '{0} izlemesi yeniden başlasın mı?', m_rewatch_b: 'İzleme süresi bugünden itibaren yeniden sayılır (Ayarlar → Ban kuralları → İzleme süresi kadar).', w_rewatch: 'İzleme yeniden başlatılıyor…', ev_manual_rewatch: 'İzleme yeniden başladı', ign_forever: 'süresiz', ign_who: '{0} susturdu, {1}', ign_forever_l: 'süresiz susturuldu', st_ign_f: 'susturuldu (süresiz)', 
      now: 'az önce', min_ago: '{0} dk önce', h_ago: '{0} sa önce', d_ago: '{0} gün önce', dur_h: '{0} sa {1} dk', dur_h0: '{0} sa', dur_d: '{0} gün', dur_dh: '{0} gün {1} sa', dur_m: '{0} dk', dur_s: '{0} sn',
      cancel: 'Vazgeç', confirm: 'Onayla', close: 'Kapat', reload: 'Sayfayı yenile', type_to_confirm: 'Onay için kutuya {0} yazılır',
      m_ban16_t: '{0} kalıcı olarak banlansın mı?', m_ban16_b: 'Bu, ağdaki 65.536 adresin tamamını engeller. Ban silinmez olarak eklenir (CSF\'in "do not delete" işareti): liste dolsa da kendiliğinden kalkmaz.',
      m_force_t: 'İzin listesine rağmen banlansın mı?', m_force_b: 'Bu blok CSF izin listelerinden biriyle çakışıyor:',
      m_force_n: 'Bütün portlara izinli adresler (csf.allow\'un düz satırları, GLOBAL_ALLOW, geçici izin, DynDNS, izinli servisler) bu ban olsa da erişmeye devam eder. csf.ignore ve öteki yoksayma listelerindekiler ve Imunify\'ın yerel beyaz listesindekiler engellenir.',
      m_promote_t: '{0} şimdi kalıcıya alınsın mı?', m_promote_t2: '{0} şimdi kalıcı banlansın mı?', m_promote_rb: 'Aralık kalıcı listeye eklenir, geçici banı kalkar. Ne kapatılacağı aşağıdan seçilir.', m_ttl_t: 'Süreyi değiştir · {0}', m_ttl_b: 'Geçici ban yeni süreyle yeniden konur; süre şimdiden başlar, kapattığı port ve not aynı kalır.', m_ttl_ab: 'Geçici izin yeni süreyle yeniden konur; süre şimdiden başlar, port ve not aynı kalır.', w_chttl: 'Süre değiştiriliyor…', m_promote1_b: 'IP kalıcı listeye eklenir, geçici banı kalkar. İstenirse bazı servisler açık bırakılır (Her şey, seçilenler hariç).', m_promote_b: 'Blok kalıcı listeye silinmez olarak eklenir (CSF\'in \"do not delete\" işareti). \"Kapsananları kaldır\" işaretliyse izlemeden de çıkarılır, işaretli değilse izleme sürer.',
      m_forget_t: '{0} izlemeden çıkarılsın mı?', m_forget_b: 'Blok izlenmeyen blok gibi değerlendirilir: sonraki otomatik geçici banı ilk ban sayılır, tekrar sayımı baştan başlar.', m_forget_n: 'Blokta şu an {0} kalıcı tekil ban var (kalıcı ban eşiği {1}); son turdan bu yana en çok {2} IP aynı anda geçici banlıydı (geçici eşik {3}).', m_forget_d: 'İzleme {0} gün daha sürer.', m_forget_d0: 'İzlemenin bitmesine bir günden az kaldı.',
      m_unban_t: '{0} banı kaldırılsın mı?', 
      m_unban_dnd: 'Silinmez işaretli: işaret de kaldırılır (csf.deny önce yedeklenir).',
      m_ignore_t: '{0} susturulsun mu?', m_ignore_b: 'Kontrol edilecekler\'den gizlenir, e-posta ve Slack bildirimi gelmez; banlar ve lfd değişmez.<br>Geri almak için: Genel bakış → Susturulanlar.', m_ignore_d: 'Süre', m_ignchg_t: '{0} susturma süresi değişsin mi?', m_ignchg_b: 'Şu anki bitiş: {0}. Yeni süre bugünden sayılır; süresiz seçilirse elle kaldırılana kadar sürer.',
      m_unignore_t: '{0} susturması bitsin mi?', m_unignore_b: 'Kontrol edilecekler\'de yeniden görünür; yeni ihlallerde e-posta ve Slack bildirimi yine gelir. Banlara ve lfd\'ye dokunulmaz.', m_run_t: 'Tur şimdi çalıştırılsın mı?',
      m_run_b: 'Zamanlanmış turun (cron) yaptığının aynısı şimdi yapılır: eşiği geçen bloklar banlanır, bildirimler gönderilir.', m_run_bp: 'Eklenti duraklatıldı: tur ban koymaz, bildirim göndermez; yalnız sağlayıcı banını, kiralık listeleri, blok sayacını ve ban korumasını kaldırır.',
      m_dry_t: 'Deneme turu', m_dry_wait: 'Tur hiçbir şeyi değiştirmeden simüle ediliyor…', 
      m_upd_t: 'v{0} sürümüne güncellensin mi?', m_upd_b: 'update.sh çalıştırılır; config.env ve kayıtlar korunur. Birkaç saniye sürer.',
      m_upd_run: 'Güncelleniyor…', m_upd_ok: 'Güncelleme tamamlandı.', m_upd_fail: 'Güncelleme tamamlanamadı; ayrıntı aşağıdaki çıktıda.',
      t_started: 'Tur başlatıldı.', t_wait_fresh: 'Güncel durum alınıyor; birkaç saniye sonra yeniden denenebilir.', t_done: 'Tur tamamlandı.', t_busy: 'Başka bir tur çalışıyor; birazdan yeniden denenebilir.', t_cron_busy: 'Bir tur zaten çalışıyor (cron ya da başka bir istek başlattı); bitince sonuçlar burada görünecek.',
      t_err: 'İşlem tamamlanamadı: {0}', e_bad_ip: 'geçerli bir IPv4 adresi değil', e_bad_input: 'girilen değer geçersiz', e_bad_asn: 'geçerli bir AS numarası değil (ör. AS16276)', e_busy: 'bir tur ya da işlem sürüyor, bitince yeniden denenebilir', e_confirm_mismatch: 'onay metni eşleşmedi', e_no_script: 'motor dosyası bulunamadı (kurulum denetlenmeli)', e_unknown: 'bilinmeyen istek', e_unsafe_repo: 'kurulum dosyasının sahibi root değil ya da başka kullanıcılar yazabiliyor; güvenlik için arayüzden güncellenmez, SSH ile update.sh çalıştırılmalı', e_uptodate: 'zaten güncel', e_session: 'oturum süresi doldu, sayfa yenilenmeli', e_bad_target: 'hedef geçersiz', e_bad_value: 'ayar değeri geçersiz', session: 'Oturum süresi doldu. Sayfa yenilenmeli.', t_copied: 'Kopyalandı.',
      l_host: 'Hostname', l_fwd: 'ad bu IP\'ye geri çözülüyor (doğrulandı)', l_nofwd: 'ad bu IP\'ye geri çözülmüyor (doğrulanamadı)', l_noptr: 'Ters DNS kaydı yok',
      l_owner: 'Sahip', l_src: 'Veri kaynağı', src_prov: 'sağlayıcı: {0}', src_cc: 'ülke: {0}', src_pfx: 'duyurulan aralık: {0}', src_csf: 'CSF verisi', src_cymru: 'Team Cymru', src_ripestat: 'RIPEstat', src_local: 'Yerel ağ verisi', src_cache: 'önceki sorgu (şu an sorulamadı: {0})', src_pfxc: 'önceki sorgu (şu an sorulamadı: {0})', src_serr: 'sorulamadı ({0})', src_after: '{0} (sorulamayan: {1})', k_OWNER_SOURCES: 'Sahip kaynakları', h_OWNER_SOURCES: 'Duyurulan aralık ve (ağ verisinde yoksa) sağlayıcı bu kaynaklardan yukarıdan aşağı sorulur: kaynak cevap veremezse (zaman aşımı, DNS hatası, HTTP hatası) sıradaki denenir. "Kayıt yok" da cevaptır.', k_CYMRU_DNS: 'Team Cymru çözücüsü', h_CYMRU_DNS: 'Team Cymru sorgularının gideceği DNS çözücüsü (ör. 1.1.1.1). Boşsa sunucunun kendi çözücüsü (/etc/resolv.conf). Yalnız bu sorgular değişir; sunucunun DNS ayarına dokunulmaz.', os_c_on: 'Durum', os_c_ord: 'Sıra', os_c_dns: 'Çözücü', os_up: 'Yukarı al', os_down: 'Aşağı al', os_dns_ph: 'sunucunun çözücüsü', os_ok: 'çalışıyor · son cevap {0}', os_fail: 'hata: {0} · {1}', os_never: 'henüz sorulmadı', os_none: 'Hiçbir kaynak etkin değil: duyurulan aralık sorulmaz, sağlayıcı ve ülke yalnız CSF verisinden.', os_cymru_d: 'DNS ile (origin.asn.cymru.com)', bad_ipaddr: 'boş ya da bir IPv4 / IPv6 adres', os_ripestat_d: 'HTTPS ile (stat.ripe.net), anahtarsız', os_local_d: 'Sunucuya indirilen ağ verisinden okunur; ağa çıkılmaz. Kayıt kurumu ve tahsis tarihi de bu veriden gelir.', src_h: 'Sağlayıcı (ASN) ağ verisinin duyurulan aralıklarından (sağlayıcı banının kullandığı veri), ülke CSF\'in IP konum verisinden; veride yoksa sahip kaynaklarından. Duyurulan aralık (BGP öneki) bu verilerde yok: sahip kaynaklarından gelir (Ayarlar → Kaynaklar ve yenileme → Sahip sorgusu).', l_reg: 'Kayıt kurumu', l_fw: 'Güvenlik duvarı', l_wl: 'İzin listesi', l_lfdign: 'Yoksayma (lfd)', l_lfdign_h: 'lfd bu kayıttaki adresleri banlamaz; güvenlik duvarında izin değildir, konan ban işler.',
      l_pending: 'İzleniyor', l_ign: 'Susturuldu', l_none: 'Yok', l_perm_single: 'Kalıcı (tekil)',
      l_temp: 'Geçici', l_nolookup: 'Sahip ve hostname sorguları devre dışı (Ayarlar → Kaynaklar ve yenileme → Sahip ve hostname sorgusu).',
      l_abuse: 'AbuseIPDB', l_bgp: 'bgp.he.net', l_copy: 'Kopyala', bad_ip: 'Geçerli bir IPv4 ya da IPv6 adresi ya da IPv4 aralığı (ör. 1.2.3.0/24) gerekli.', v6_sub: 'IPv6 adresi', lv6_56: 'Site', v6r_sub: 'IPv6 aralığı', v6r_note: 'IPv6 aralığında CSF dosyalarındaki satırlar gösterilir: aralığın kendi banı, onu kapsayan geniş satırlar ve içindeki kayıtlar. Ban geçmişi yalnız tek adres için tutulur.', v6r_cov: 'Kapsayan kayıtlar', v6r_in: 'İçindeki kayıtlar', v6r_in0: 'Bu aralığın içinde kayıt yok.', v6r_more: 'İlk {0} kayıt gösteriliyor, toplam {1}.', v6r_c_note: 'Not', v6r_c_addr: 'Adres', v6r_self: 'Sunucunun IPv6 adreslerinden biri bu aralıkta: banlanamaz.', v6_note: 'IPv6 adresinde CSF dosyalarındaki durum (ban, izin, lfd yoksayması) ve ban geçmişi gösterilir; tek adrese ban ve izin, bloğa (/64), siteye (/56) ve ağa (/48) ban konabilir.', v6_none: 'Sahip ve kural sayımı IPv6 için henüz yok.', ban6_64: 'Bloğu banla (/64)', ban6_56: 'Siteyi banla (/56)', ban6_48: 'Ağı banla (/48)', lv6_self: 'Sunucunun IPv6 adresi bu aralıkta: banlanamaz.', m_ban6r_t: '{0} banlansın mı?', ip6r_unban_b: 'Bu aralığın {0} kaldırılır.', ip6r_ban_b: 'Aralıktaki bütün adresler, bütün portlar. Kalıcı ban csf.deny\'ye "do not delete" işaretiyle yazılır (CSF\'in liste sınırı dolunca bile silinmez); geçici ban CSF\'in geçici listesine, süre dolunca kalkar. Ban sunucunun bu aralığa açtığı bağlantıları da keser; içindeki tek adres banları yerinde kalır, izinli adresler geçmeye devam eder. IPv6 aralığında servis seçilemez.', m_promote6r_b: 'Aralık csf.deny\'ye "do not delete" işaretiyle kalıcı ban olarak yazılır (CSF\'in liste sınırı dolunca bile silinmez), geçici banı kaldırılır. Bütün portlar kapalı kalır.', ip6_ban_b: 'Yalnız bu adres, bütün portlar. Kalıcı ban csf.deny\'ye "do not delete" işaretiyle yazılır (CSF\'in liste sınırı dolunca bile silinmez); geçici ban CSF\'in geçici listesine, süre dolunca kalkar. IPv6 adresinde servis seçilemez.', m_promote6_b: 'Adres csf.deny\'ye "do not delete" işaretiyle kalıcı ban olarak yazılır (CSF\'in liste sınırı dolunca bile silinmez), geçici banı kaldırılır. Bütün portlar kapalı kalır.', v6_csf0: 'CSF\'te IPv6 kapalı (csf.conf IPV6 = 0): csf.deny ve csf.allow\'daki IPv6 satırları kurala dönüşmez.', v6_cap: 'IPv6 satırlarından ilk {0} tanesi gösteriliyor (toplam {1}).',
      foot: 'CSF Auto-Group v{0} · {1} olarak oturum açıldı',
      tab_overview: 'Genel bakış', tab_settings: 'Ayarlar', tab_history: 'Geçmiş', s_cfglog: 'Ayar geçmişi', ev_loading: 'Yükleniyor…', dr_part_lv: 'Kural sayımları ve izleme kayıtları yükleniyor…', ev_err: 'Olay kaydı okunamadı ({0}); liste yalnız son turların olaylarını gösteriyor. Sayfa kendiliğinden yeniden dener.', singles_s: 'tekil', kd_win: 'son {0} günde', kd_since: '{0} tarihinden beri', kd_lines: 'satır', kd_same: 'değişmedi', kr_warn: 'şüpheli birim', kr_skip: 'atlandı', kr_allow: 'izinli IP\'den ihlal', kr_po: 'açık servis', kr_ub: 'ban altında ihlal', kr_other: 'diğer', st_upd: 'Sürüm ve güncelleme', upd_check: 'Güncellemeleri denetle', upd_checking: 'Denetleniyor…', upd_cur: 'Kurulu sürüm', upd_ok: 'Güncel', upd_new: 'Yeni sürüm var: v{0}', upd_last: 'Son denetim: {0}', upd_never: 'Henüz denetlenmedi', upd_auto: 'Sayfa açıkken yarım saatte bir kendiliğinden de denetlenir; yeni sürüm çıkınca üstte bildirim belirir.', upd_err_not_git: 'Kurulum bir git deposu değil; arayüzden güncelleme yapılamaz (update.sh de çalışmaz).', upd_err_unreachable: 'GitHub\'a ulaşılamadı; biraz sonra yeniden denenebilir.', upd_err_detached: 'Depo bir dala bağlı değil; güncelleme SSH üzerinden yapılmalı.', hc_csf: 'CSF', hc_lfd: 'lfd', hc_cron: 'Cron', hc_csf_ok: 'Güvenlik duvarı kuralları yüklü', hc_csf_off: 'CSF devre dışı (csf.disable)', hc_csf_testing: 'CSF test modunda (TESTING = 1)', hc_csf_norules: 'CSF kuralları yüklü değil', hc_csf_missing: 'CSF bulunamadı (kaldırılmış ya da kurulu değil): banlar uygulanmıyor', hc_csf_unknown: 'Durum okunamadı (iptables yok)', hc_lfd_ok: 'lfd çalışıyor', hc_lfd_down: 'lfd çalışmıyor: yeni ban gelmez', hc_cron_ok: 'Turlar zamanında çalışıyor', hc_cron_late: 'Tur gecikti', hc_cron_none: 'Crontab\'da eklentinin satırı yok ya da dakika alanı okunamadı (*/N ya da tek dakika değil): turların zamanı bilinmiyor; satır yoksa turlar kendiliğinden çalışmaz. Ayarlar → Genel → Tur sıklığı kaydedilince yazılır.', sb_nocron: 'Turlar zamanlanmamış', sb_fw: 'Güvenlik duvarında sorun var', sb_hr: 'Eklentide sorun var', f_old: 'Eski', old_h: '{0} blok banı {1} günden eski.', old_auto: 'Otomatik kaldırma açık; sıradaki turda kaldırılacaklar.', old_manual: 'Otomatik kaldırma devre dışı (Ayarlar → Ban kuralları → Eski banlar).', old_rm: 'Eskileri kaldır ({0})', m_exp_t: '{0} eski blok banı kaldırılsın mı?', m_exp_b: '{1} günden eski {0} otomatik blok banı csf.deny\'den kaldırılır; silinmez işaretliler ve son {2} günde denenenler kalır. Bu bloklardan tekrar ihlal gelirse yeniden banlanırlar. csf.deny önce yedeklenir.', ev_expire: 'Eski blok kaldırıldı', ev_limit_gone: 'Eklenti dışında kalktı, izleniyor', evh_limit_gone: 'Eklentinin bu blok ya da aralık banı eklenti dışında csf.deny dosyasından kalktı: ya kalıcı liste sınırı (CSF ayarı DENY_IP_LIMIT) dolunca CSF en eski işaretsiz satırları sildi ya da elle kaldırıldı; hangisi olduğu kayıtta yok. Birim izlemeye alındı: izleme süresinde Ban kurallarındaki koşullara yeniden ulaşırsa yeniden banlanır. Liste sık doluyorsa DENY_IP_LIMIT değeri artırılmalı.', exp_age: '{0} gün önce eklenmişti', rep_n: 'tekrar · {0} gün', k_BLOCK_EXPIRE_DAYS: 'Eski blok banı sınırı', h_BLOCK_EXPIRE_DAYS: 'Bu süreden eski otomatik blok banları (silinmez işaretliler ve aşağıdaki süre içinde denenenler hariç) Aktif banlar tablosunda \"Eski\" filtresinde toplanır.', k_BLOCK_EXPIRE_AUTO: 'Eski blok banlarını otomatik kaldır', h_BLOCK_EXPIRE_AUTO: 'Etkinse her turda bu süreden eski blok banları kaldırılır; seçili kanallarda ve panelde bildirilir. Yalnız eklentinin otomatik blok banları: elle eklenenlere, silinmez işaretlilere ve yukarıdaki süre içinde denenenlere dokunulmaz.', from_log: 'eski kayıt', sn_server: 'Sunucu', st_deps: 'Sunucu gereksinimleri', st_deps_h: 'Eklentinin kullandığı araçlar ve eksik olduğunda ne olduğu.', dep_ok: 'Var', dep_missing: 'Yok', dep_warn: 'Eksik', dep_opt: 'isteğe bağlı', dep_csf: 'Güvenlik duvarı; banları o uygular.', dep_csf_x: 'Zorunlu: CSF olmadan hiçbir şey çalışmaz.', dep_crontab: 'Turları zamanında çalıştırır.', dep_crontab_x: 'Turlar otomatik çalışmaz; zamanlama Ayarlar\'dan değiştirilemez.', dep_mail: 'Bildirim e-postaları ve haftalık özet.', dep_mail_x: 'Bildirim e-postaları ve haftalık özet gönderilmez.', dep_dns: 'Sahip ve hostname sorguları.', dep_dns_x: 'Sahip ve hostname bilgisi olmaz; CC_IGNORE / CC_ALLOW ve csf.rignore kontrol edilemez: bu listelerle korunan bloklar da banlanır (günlüğe uyarı yazılır).', dep_logrotate: 'Günlük dosyası büyüyünce arşivler (eskisini sıkıştırıp saklar, yeni dosya açar).', dep_logrotate_x: 'Günlükten saklama süresinden eski satırlar silinir (yedek yöntem).', dep_logrotate_w: 'Kurulu ama ayar dosyası yok; günlükten şimdilik saklama süresinden eski satırlar siliniyor. update.sh ya da install.sh ile yeniden kurulmalı.', dep_flock: 'Aynı anda tek tur çalışmasını sağlar.', dep_flock_x: 'Üst üste binen turlara karşı koruma olmaz.', dep_timeout: 'Eklentinin çalıştırdığı komutlara zaman sınırı koyar.', dep_timeout_x: 'Takılan bir komut sayfayı bekletebilir.', dep_git: 'Arayüzden güncelleme.', dep_git_x: 'Güncelleme kontrolü ve Güncelle düğmesi çalışmaz.', dep_modsec: 'cPanel\'in eşleşme kaydı (Uyuşanlar Listesi) var; ban sebeplerinde ModSecurity kuralının mesajı görünür.', dep_modsec_w: 'cPanel eşleşme kaydı yok; mesajlar ModSecurity günlüğü ve kural dosyasından okunuyor (Imunify kuralının mesajı kural dosyasında yoksa yalnız numarası görünür).', dep_modsec_x: 'ModSecurity günlüğü bulunamadı; ban sebeplerinde kurallar yalnız numarayla görünür.', dep_sqlite3: 'ModSecurity eşleşme kaydını okur.', dep_sqlite3_x: 'Eşleşme kaydı okunamaz; mesajlar ModSecurity günlüğü ve kural dosyasından okunur (Imunify kuralının mesajı kural dosyasında yoksa yalnız numarası görünür).', dep_imunify: 'Sağlayıcılar kartındaki Imunify sekmesi; Imunify beyaz listesindeki IP\'lerin bloğu banlanmaz.', dep_imunify_x: 'Imunify sekmesi görünmez; Imunify beyaz listesi kontrol edilmez (CSF listeleri yine kontrol edilir).', k_logfile: 'Durum', log_rot: 'logrotate: {2} MB\'ı geçince arşivlenir, son {3} arşiv saklanır · şu an {0} · {1} arşiv.', k_LOG_ROTATE_MB: 'Günlük boyutu (MB)', h_LOG_ROTATE_MB: 'Günlük bu boyutu geçince arşivlenir: eskisi sıkıştırılıp saklanır, yeni dosya açılır (logrotate günde bir kontrol eder).', k_LOG_ROTATE_KEEP: 'Arşiv sayısı', h_LOG_ROTATE_KEEP: 'Kaç eski günlük arşivinin (sıkıştırılmış) saklanacağı.', log_lines: '{0} satır · en eskisi {1} · {2}', no_cfglog: 'Henüz ayar değişikliği yok.', ev_config: 'Ayar değişti', ev_test_mail: 'Deneme e-postası', ev_test_slack: 'Deneme Slack bildirimi',
      st_notify: 'Bildirim', st_mail: 'Bildirim e-postası adresi', st_mail_h: 'Yukarıda e-postası seçili olaylar buraya gider.',
      st_lang: 'Dil', st_lang_h: 'Günlük, e-posta ve bu panelin dili.', st_test: 'Deneme e-postası gönder', st_test_h: 'Deneme e-postası şu adrese gider:', old_LOG_MAX_LINES: 'Günlük satır sınırı (eski ayar)', old_EVENTS_MAX: 'Geçmiş satır sınırı (eski ayar)', old_RUNS_MAX: 'Tur kaydı sınırı (eski ayar)',
      st_test_dirty: 'Önce yeni adres kaydedilmeli.', mail_whm: 'WHM iletişim adresi', mail_custom: 'Başka adres', mail_whm_h: 'WHM → Basic WebHost Manager Setup\'taki iletişim adresine gider: {0}. Adres WHM\'de değişirse eklenti de ona gönderir.', mail_whm_none: 'WHM\'de iletişim adresi bulunamadı; root@localhost\'a gider.', ic_fw: 'Güvenlik duvarı ve eklenti sorunları', ic_fw_w: 'Güvenlik duvarı, e-posta / Slack gönderimi, durum dizini, tur kilidi, CSF dosyası, DNS, uygulanamayan kural · E-posta: sürdükçe günde bir ve düzelince · Slack: başlayınca ve düzelince birer kez, hemen', ic_list: 'Liste doluyor', ic_list_w: 'E-posta: liste eşiğin (%{0}) üstünde kaldıkça günde bir ve altına inince, eklenti dışında kalkan bloklar o turda · Slack: eşiği aşınca ve altına inince hemen, kalkan bloklar toplu mesajda', ic_run: 'Tur bildirimleri', ic_run_w: 'Banlar, şüpheli aralık ve ağlar, atlananlar, eski ban temizliği · e-postada turun sonunda; Slack\'te toplu, en çok {1} arayla (Slack kartındaki ayar)', ic_source: 'Kaynak sorunları', ic_source_w: 'İndirilemeyen kiralık liste ve izinli servis listeleri, yenilenemeyen ağ verisi, sahip bilgisi, Imunify360 listesi, CDN taraması ve CSF blok listeleri · E-posta: sürdükçe günde bir ve düzelince · Slack: başlayınca ve düzelince birer kez, hemen', k_IE_SOURCE: 'E-posta: kaynak sorunları', k_IC_SOURCE: 'Slack: kaynak sorunları', ic_review: 'İzinli IP\'den ihlal, açık servis, ban altında ihlal', ic_review_w: 'IP, aralık ya da ban başına günde bir kez · susturulanlar gitmez', ic_svcx: 'Birleşik servis dosyası sorunları', ic_svcx_w: 'Apache yeni listeyi reddetti ya da web sunucusu yeniden yüklenemedi · her sorun bir kez, Slack\'e düzelince de', ic_digest: 'Haftalık özet', ic_digest_w: 'Haftada bir, aşağıda seçilen günde', st_events: 'Olaylar ve kanallar', st_mail_c: 'E-posta', k_DIGEST_DAY: 'Gün', h_DIGEST_DAY: 'Özet haftada bir, bu gün gönderilir.', st_digest_off: 'Haftalık özet devre dışı; Olaylar ve kanallar tablosunda etkinleştirilir.', nt_all: 'WHM\'deki tüm kanallar', nt_email: 'Yalnız e-posta', nt_slack: 'Yalnız Slack', nt_h_noslack: 'Slack: WHM\'de tanımlı değil', nt_noslack_s: 'tanımlı değil', k_NOTIFY: 'Bildirim kanalları', ic_test: 'Slack\'e deneme gönder', ic_test_h: 'Ayarlardan bağımsız, WHM\'deki Slack kanalına hemen gönderilir.', k_IC_FIREWALL: 'Slack: güvenlik duvarı ve eklenti sorunları', k_IC_LISTFULL: 'Slack: liste doluyor', k_IC_RUN: 'Slack: tur bildirimleri', k_IC_REVIEW: 'Slack: izinli IP\'den ihlal, açık servis, ban altında ihlal', k_IE_REVIEW: 'E-posta: izinli IP\'den ihlal, açık servis, ban altında ihlal', k_IE_SVCX: 'E-posta: birleşik servis dosyası sorunları', k_IC_SVCX: 'Slack: birleşik servis dosyası sorunları', k_IC_DIGEST: 'Slack: haftalık özet', k_IE_FIREWALL: 'E-posta: güvenlik duvarı ve eklenti sorunları', k_IE_LISTFULL: 'E-posta: liste doluyor', k_IE_RUN: 'E-posta: tur bildirimleri', k_IE_DIGEST: 'E-posta: haftalık özet', st_thr: 'Ban kuralları', st_thr_h: 'Ne zaman ban konacağı ya da bildirim yapılacağı; hepsi tekil (tek IP) ban sayısıyla ölçülür.',
     
     
     
      tb_csf: 'CSF ile aynı', tb_now_csf: 'Şu an: {0} (csf.conf: LF_TRIGGER_PERM = {1}).', tb_now_def: 'Şu an: {0} — CSF\'te tek bir geçici ban süresi yok (LF_TRIGGER kapalı ya da LF_TRIGGER_PERM kalıcı), eklentinin varsayılanı.', tb_now_set: 'Şu an: {0}.', slow_d: 'dağınık geçici banlar: farklı IP\'ler {0} içinde, aynı anda değil', slow_w: '{0} içinde', thr_win: ' Bu sunucuda lfd hatalı giriş banlarını {0} tutuyor (CSF: LF_TRIGGER_PERM ya da LF_*_PERM).', thr_win_0: ' Bu sunucuda lfd geçici ban kullanmıyor (açık tetikleyicilerin LF_*_PERM değeri 1: kalıcı); geçici tekil yalnız elle konan geçici banlardan gelir.',
      st_sched_h: 'Sık tur, eşiği aşan bloğu daha erken banlar; günlük ve tur kayıtları daha hızlı büyür. Sayımı değiştirmez: iki tur arasında açılıp kapanan geçici banlar da sonraki turda sayılır.', cron_5: '5 dk', cron_10: '10 dk', cron_15: '15 dk', cron_30: '30 dk', cron_0: 'Saatte bir',
      k_LOOKUP: 'Sahip ve hostname sorgusu', h_LOOKUP: 'Bildirimlerde ve panelde ASN, kurum ve hostname gösterir; şüpheli aralık ve ağ sayımı da sahibe ve duyurulan aralığa göre yapılır.',
      k_LOOKUP_TIMEOUT: 'DNS zaman aşımı', k_BACKFILL_MAX: 'Tur başına sorulan blok', h_BACKFILL_MAX: 'Her turda en çok bu kadar bloğun sahibi sorulur; önce listelerde duranlar sorulur. Büyük değer turu uzatır.', k_IMUNIFY_BACKFILL: 'Imunify360 için ayrıca', h_IMUNIFY_BACKFILL: 'Imunify360 listesindeki adreslerin blokları için her turda ayrıca bu kadar blok sorulur (0: sorulmaz).', k_DIGEST_HOUR: 'Saat', h_DIGEST_HOUR: 'Sunucunun saatiyle; özet seçilen gün bu saatten sonraki ilk turla gider.', k_SLACK_BATCH_MIN: 'Toplu gönderim aralığı', slack_b0: 'toplamadan, her turda', h_SLACK_BATCH_MIN: 'Tur bildirimleri Slack\'e en çok bu kadar sürede bir, tek mesajda toplanarak gider; sorun bildirimleri hemen gider.', k_LIST_WARN_PCT: 'Doluluk bildirimi', h_LIST_WARN_PCT: 'CSF\'in kalıcı ya da geçici listesi bu kadar dolunca (yüzde) bildirilir; Genel bakış kartı da bu eşikte renk alır.', k_REPEAT16_MIN: 'Tekrar sayısı', h_REPEAT16_MIN: 'Şüpheli ağ listede kalma süresi içinde bu kadar ayrı günde işaretlenirse "tekrar ediyor" sayılır (listede kalma süresinden büyükse o süre kullanılır).', h_LOOKUP_TIMEOUT: 'Her sorgu için bekleme süresi.', st_nodns: 'Sunucuda dig/host yok; sorgular çalışmaz (dnf install bind-utils).',
      on: 'Etkin', off: 'Devre dışı', st_general: 'Genel', st_general_h: 'Eklentinin çalışması: çalışıyor mu duraklatıldı mı, turlar hangi sıklıkla, günlük ve e-postalar hangi dilde.', st_notify_h: 'Hangi olay hangi kanala gider; e-posta adresi, Slack ayarları ve haftalık özetin günü ile saati.', st_server_h: 'Sürüm ve güncelleme, CSF\'in liste sınırları, sunucudaki araçlar, günlük dosyası.', st_hist_h: 'Ayarların kim tarafından, ne zaman, neden neye değiştirildiği.', g_review: 'Kontrol edilecekler', k_CLOUD_REFRESH_DAYS: 'Listeleri yenile', h_CLOUD_REFRESH_DAYS: 'Kiralık listeler bu kadar günde bir yeniden indirilir.', k_CLOUD_FAIL_DAYS: 'İndirilemezse bildir', h_CLOUD_FAIL_DAYS: 'Bir liste bu kadar gün üst üste indirilemezse seçili kanallarda ve panelde bildirilir; o sürede son indirilen liste kullanılır.', k_SVC_REFRESH_DAYS: 'Listeleri yenile', h_SVC_REFRESH_DAYS: 'İzinli servis listeleri bu kadar günde bir yeniden indirilir.', k_SVC_FAIL_DAYS: 'İndirilemezse bildir', h_SVC_FAIL_DAYS: 'Bir liste bu kadar gün üst üste indirilemezse seçili kanallarda ve panelde bildirilir; o sürede son indirilen liste kullanılır.', k_GEO_REFRESH_DAYS: 'ASN verisini yenile', k_REFRESH_HOUR: 'Yenileme saati', h_REFRESH_HOUR: 'İzinli servis listeleri, kiralık listeler ve CDN arkasındaki siteler bu saatten sonraki ilk turda yenilenir (sunucunun saati).', rh_off: 'Saat seçilmedi', k_OWNER_TTL_DAYS: 'Sahip bilgisini yeniden sor', k_ABUSE_ON: 'AbuseIPDB sorgusu', h_ABUSE_ON: 'Devre dışıyken anahtar sunucuda kalır ama hiçbir sorgu gönderilmez; IP ve aralık kartlarında AbuseIPDB satırı görünmez.', k_ABUSE_CACHE_H: 'Sonucu sakla', h_ABUSE_CACHE_H: 'Bir IP\'nin ya da aralığın cevabı bu kadar saat saklanır; bu sürede kart yeniden açılınca AbuseIPDB\'ye sorulmaz. Hata cevabı 10 dakika saklanır.', k_ABUSE_IP_MAX: 'Günlük IP sorgusu sınırı', h_ABUSE_IP_MAX: 'Bugün bu kadar IP sorulunca yenisi sorulmaz, IP kartında sınırın dolduğu yazar; sayaç sunucunun takvim gününde sıfırlanır. Ücretsiz planda günde 1.000.', k_ABUSE_BLK_MAX: 'Günlük blok sorgusu sınırı', h_ABUSE_BLK_MAX: 'Aralık kartının AbuseIPDB sorgusu için aynı sınır: kart açılınca sorulur, sonuç 24 saat saklanır. Ücretsiz planda günde 100; dolunca kart sınırın dolduğunu söyler.', k_ABUSE_MAX_AGE: 'Raporların süresi', h_ABUSE_MAX_AGE: 'Son bu kadar günün raporları sayılır; puan ve bildirim sayısı buna göre hesaplanır. Ücretsiz plan blok sorgusunda en çok 30 gün kabul ettiği için aralık kartında en çok 30 gün kullanılır.', h_OWNER_TTL_DAYS: 'Bir bloğun sağlayıcı, ülke ve duyurulan aralık bilgisi bu kadar gün saklanır; sonra tur yeniden sorar (her turda sınırlı sayıda blok), o zamana kadar eski bilgi kullanılır.', k_IMUNIFY_REFRESH_MIN: 'Imunify360 listesini yenile', h_IMUNIFY_REFRESH_MIN: 'Imunify360\'ın bu sunucudaki kara ve beyaz listesi bu kadar dakikada bir yeniden okunur (beyaz liste blok banı kararında kullanılır: içinde beyaz listeli IP olan blok banlanmaz).', k_BLOCK_ACTIVE_DAYS: 'Denenen blok bu süre eski sayılmaz', h_BLOCK_ACTIVE_DAYS: 'Banlı bloktan bu süre içinde deneme geldiyse eski blok temizliği onu kaldırmaz.', pv_refresh_n: 'Listeler {0} günde bir yenilenir.', pv_stale: 'Son indirme {0}: {1} günlük yenileme süresi geçti. Yenileme turda yapılır; tur durumu Genel bakış\'ta.', pv_to_lists: 'Ayarlar → Kaynaklar ve yenileme', im_q_ban: 'Banlı ({0}). Ban işliyor mu?', im_q_ban2: 'Banlı ({0}). Son 24 saatte ne geldi?', im_q_rule: 'Banlanırsa ne değişir ({0})?', im_aft_ok: '{0} ban konduktan sonra açık adreslerden sitelere istek gelmedi: ban işliyor.', im_aft_grace: '{0} ban kaydedildi; açık adreslerden {1} istek geldi, hepsi kaydın ilk 2 dakikasında. Ondan sonra istek gelmedi: ban işliyor.', im_aft_bad: '{0} ban kaydedildi; kaydın ilk 2 dakikasından sonra açık adreslerden {1} istek geldi ({2} IP, sonuncusu {3}): ban bu istekleri kesmedi. Örnekler aşağıda.', im_aft_none: 'Banın konduğu an olay kaydında yok; aşağıdaki sayılar ban öncesini de içerir.', im_lead: 'Son 24 saatte bu sağlayıcının adreslerinden sunucudaki sitelere {0} istek geldi.', im_lead_cl: 'Son 24 saatte bu listenin adreslerinden sunucudaki sitelere {0} istek geldi.', im_b_op_tcl: 'Geri kalan adresler — şu an açık', im_pt: 'port {0}: {1} istek', im_lead_al: 'Çoğu izinli servislerden; ban onlara dokunmaz.', im_ip_n: '{0} IP', im_req_n: '{0} istek', im_ok_n: '{0} başarılı', svc_mailin: 'Gelen posta (SMTP)', im_sv_col: 'Servis', im_sv_in: 'Gelen', im_sv_ok: 'Başarılı', im_sv_cut: 'Banlanırsa', im_sv_cut_b: 'Ban', im_sv_cut_n: 'Kural', im_sv_al: 'İzinli', im_sv_al_h: 'İzinli adreslerden gelenler: CSF bunlara bandan önce izin verir, ban bunları kesmez.', im_sv_n: '{0} · {1} IP', im_sv_none: 'trafik yok', im_sv_open: 'açık kalır', im_sv_open_h: 'Banın kuralı bu servisin portlarını kapatmıyor: bu servise gelen bağlantılar banla kesilmez.', im_sv_closed: 'kapalı', im_sv_closed_h: 'Banın kuralı bu servisi kapatıyor. Sayılanlar ban konmadan önce ya da izinli adreslerden gelmiş olabilir.', im_sv_cut1: 'kesilir: {0} başarılı', im_sv_cut_h: 'Ban bu servisi kapatır; son 24 saatte bu adreslerden başarılı bağlantı var, ban onları da keser.', im_sv_cut0: 'yalnız hatalı', im_sv_cut0_h: 'Ban bu servisi kapatır; son 24 saatte bu adreslerden yalnız hatalı ya da reddedilen bağlantı var.', im_sv_off: 'Trafik yok: {0}.', im_sv_dh: 'Öteki servislerin ayrıntısı', im_sv_top_mailin: 'Kimden → kime', im_sv_top: 'Hesap', im_sv_ev: '{0} kayıt', im_sv_evc: 'Kayıt',im_b_al_t: 'İzinli adresler — ban etkilemez', im_b_al_d: 'CSF izinli servislere ve csf.allow\'daki izinlere bütün banlardan önce izin verir.', pv_src_csfallow: 'csf.allow (elle verilen izinler)', m_svcban_t: '{0} şu an banlı', m_svcban_b: 'Bu IP izinli servislere eklenirse CSF ona bütün banlardan önce izin verir: bugünkü banı da, bundan sonrakiler de işlemez. Yalnız gerçekten bir servisin (ödeme bildirimi, webhook) adresiyse eklenmeli.', m_svcban_ok: 'Yine de ekle', im_b_cl_t: 'Kiralık listedeki adresler — zaten kapalı', im_b_cl_d: 'Bu istekler kiralık liste kuralının kapattığı porta geliyor ({0}); 80 ve 443 ayrı sayılır.', im_b_cl_seen: 'Son istek: {0}.', im_b_op_t: 'Geri kalan adresler — şu an açık, ban bunları keser', im_b_op_tb: 'Geri kalan adresler', im_b_op_none: 'Bu adreslerden istek gelmedi.', im_b_op_ex: 'En çok: {0}, {1} istek ({2})', im_c_ok: '{0} başarılı', im_c_403: '{0} reddedildi (403)', im_c_404: '{0} bulunamadı (404)', im_c_4: '{0} başka hata (4xx)', im_c_3: '{0} yönlendirildi (3xx)', im_c_5: '{0} sunucu hatası (5xx)', im_v_safe_t: 'Banlamak güvenli görünüyor', im_v_safe: 'Kesilecek {0} isteğin hiçbiri başarılı değil; bilinen bir ziyaretçi ya da entegrasyon kesilmez.', im_v_safe_al: 'İzinli servisler ({0}) çalışmaya devam eder.', im_v_warn_t: 'Dikkat: banlanırsa başarılı istekler de kesilir', im_v_crawl_t: 'Banın keseceği isteklerin çoğu tarama izi taşıyor', im_v_crawl: 'Açık adreslerden gelen isteklerin %{0}\'i tarama izi taşıyan {1} IP\'den: kendini tarama botu diye bildiren, tarama gibi davranan 10 ya da daha çok IP\'yle aynı istemci kimliğini paylaşan ya da 3 ya da daha çok siteye istek atan. Başarılı istek sayısı tek başına gerçek ziyaretçi demek değil; yine de Açık adresler listesinde tanınan bir servis olup olmadığına bakılmalı.', im_v_crawl_p: 'Bu isteklerin %{0}\'i tarama izi taşıyan IP\'lerden (Tarama belirtileri).', cr_t: 'Tarama belirtileri', cr_h: 'Açık adreslerden gelen istekler. Tarama izi: kendini tarama botu diye bildiren istemci (bot, crawler, spider ya da curl, python gibi araç), 10 ya da daha çok IP\'nin paylaştığı ve tarama gibi davranan istemci kimliği (User-Agent: IP başına ortalama en az 5 istek ya da IP\'lerin yarısı 3 ya da daha çok siteyi geziyor; VPN arkasındaki gerçek ziyaretçiler az istek yapar), 3 ya da daha çok siteye istek atan IP.', cr_n: '{0} IP · {1} istek', cr_bots: 'Kendini tarama botu diye bildiren: {0}.', cr_bots_ms: 'Kimlik sabit, IP\'ler değişiyor: ModSecurity\'de bu kimliğe kural yazmak, IP\'ye bağlı olmadığı için bütün sağlayıcıyı banlamaktan daha hedefli.', cr_bots_ms1: 'Kimlik belli: ModSecurity\'de bu kimliğe kural yazmak bütün sağlayıcıyı banlamaktan daha hedefli.', cr_pool: '{0} istemci kimliğinin (User-Agent) her biri {1} farklı IP\'den geliyor:', cr_pool1: 'Bir istemci kimliği (User-Agent) {1} farklı IP\'den geliyor:', cr_multi: '{0} IP 3 ya da daha çok siteye istek attı ({1} istek).', cr_page: '{0} IP yalnız sayfa istedi, hiç dosya (css, js, resim, yazı tipi) istemedi ({1} istek).', cr_api: 'Form ve API uçları: {0}.', im_v_warn: 'Açık adresler listesi isteklerin kimden geldiğini gösterir. Tanınan bir servis (ödeme, kargo, pazaryeri) varsa: adreslerini yayımlıyorsa önce İzinli servislere eklenir, yayımlamıyorsa bu sağlayıcı banlanmamalı.', im_v_none_t: 'Banlamak bir şey değiştirmez', im_v_none: 'Son 24 saatte bu sağlayıcının açık adreslerinden istek gelmedi.', im_h_t: 'Bu sağlayıcıdan gelen ihlaller', im_h_csf: 'CSF içinde bu sağlayıcıdan {0} var.', im_bt_nod: 'tarihi csf.deny\'de ve olay kaydında yok', im_h_bx: '{0} blok banı (başka kaynaktan)', im_h_ev: 'Olay kaydında bu sağlayıcıdan {0} IP geçiyor:', im_h_evl: '{0} · {1} · {2} IP', im_h_why: 'En sık sebep: {0}.', im_h_none: 'Olay kaydında bu sağlayıcıdan IP geçmiyor.', im_d_open: 'Açık adresler: banlanırsa kesilecekler', im_d_open_b: 'Geri kalan adresler', im_d_cloud: 'Kiralık listedeki adresler', im_d_fails: 'Reddedilen istek örnekleri', im_d_acodes: 'İzinli servislerin aldığı cevaplar', im_d_asvc: 'Servise göre istekler', im_d_afails: 'Reddedilen istek örnekleri (en sık)', im_d_acodes_h: 'Bu cevapları sitelerin ya da ModSecurity\'nin izinli botlara verdiği cevaplar oluşturur (ör. yasak sayfa için 403). İhlal değildir; ban bunları değiştirmez.', im_al_h: 'Bu istekler izinli bir servisten geldi: CSF bunlara bütün banlardan önce izin verir.', im_st_alw: 'izinli', im_st_alw_h: 'İzin listesinde: banlar bu adrese işlemez.', im_st_ineff_h: 'Adresi kapatan bir ban var ama izin onun önünde; ban işlemiyor.', im_st_imug: 'Imunify gri listesinde', im_st_imug_h: 'Imunify360 gri listesi: yalnız doğrulama sayfasına (WebShield) ulaşabilir, öteki bağlantılar kapalı.', im_st_tempp: 'geçici kısmi ban · {0} · {1} kaldı', im_st_temp: 'geçici banlı · {0} kaldı', im_st_temp_h: 'lfd geçici banı: süre dolunca kendiliğinden kalkar.', im_st_deny: 'kalıcı banlı', im_st_deny_h: 'Bu IP csf.deny içinde.', im_st_deny24: 'aralık banlı', im_st_cc_h: 'Bu adresin ülkesi CSF\'te banlı (CC_DENY: bütün portlar; CC_DENY_PORTS: yalnız port listesindeki portlar).', im_st_cloud_h: 'Adres etkin bir kiralık listede; Sağlayıcılar → Kiralık listeler bölümünde o liste için seçilen kural (her şey, seçilen servisler ya da seçilenler dışında her şey) uygulanır.', im_st_port: 'kısmi aralık banı · {0}', im_st_port_h: 'csf.deny\'de bu adresi kapsayan bir port satırı var: yalnız yazılı portlar kapalı.', im_st_asn_h: 'Bu adres, sağlayıcı banı olan bir sağlayıcının; kuralın kestiği yanında yazar.', im_st_tempr: 'aralık geçici banlı · {0} kaldı', im_st_tempr_h: 'Bu IP\'yi kapsayan aralığın geçici banı var (eklentinin geçici blok banı ya da elle csf -td); süre dolunca kalkar.', im_st_watch: 'blok izleniyor', im_st_watch_h: 'Bu IP\'nin /24 bloğu izleniyor (geçici blok banı aldı ya da kalıcı banı eklenti dışında kalktı): izleme süresinde bloktan geçici eşik kadar IP aynı anda geçici banlanırsa ya da kalıcı ban eşiği kadar kalıcı tekil birikirse blok kalıcı banlanır.', im_st_watch_uh: 'Bu adresi içine alan {0} izleniyor (eklenti otomatik geçici banlamıştı): izleme süresinde yeniden otomatik geçici banlanırsa Ayarlar → Ban kuralları\'ndaki tekrar ayarı uygulanır.', im_st_watch_u: '{0} izleniyor', im_st_deny24_h: 'Bu IP\'yi kapsayan bir aralık (/24, /16 …) csf.deny içinde.', im_st_imu: 'Imunify kara listesinde', im_st_imu_h: 'Imunify360\'ın bu sunucudaki kara listesinde.', im_st_all: 'Hepsinin şu anki durumu:', im_st_none_h: 'csf.deny, geçici banlar ve Imunify kara listesinde yok.', p_t2: '{0} tekil ban', p_g2: '{0} blok banı', p_last2: 'son ihlal {0}', p_svc: 'Servis: {0}', p_svc_rep: 'tekrar ban (servis kaydı yok) {0}', p_cl3: '+{0} ban {1} listesinde (zaten kapalı)', p_b2: '+{0} blok banı başka kaynaktan', p_b_h: 'csf.deny içinde CSF Auto-Group dışında eklenmiş aralıklar; sıralama ağırlığına girmez, yalnız eşit ağırlıkta sırayı belirler.', pv_inlist2: 'Sağlayıcı banında', pv_inlist_h: 'Bu sağlayıcı Sağlayıcı banı listesinde ve kaydedildi.', pv_inlist_u: 'Ban listesinde · kaydedilmedi', pv_inlist_uh: 'Sağlayıcılar sekmesinde listeye eklendi ama henüz kaydedilmedi; kaydedince kuralı uygulanır.', t_cc: 'Ülke: {0} ({1})', t_asn: '{0}: sağlayıcı numarası (ASN) — bu adresleri internete duyuran kuruluş', t_chipn: 'Bu süzgeçteki kayıt sayısı', im_rsn_n: '{0} IP', imr_CAPTCHA_DOS_ALERT: 'Doğrulama (captcha) sayfasını çok sık isteyen adres: DoS benzeri yük', imr_WAF_BRUTEFORCE: 'Web uygulama güvenlik duvarının yakaladığı şifre denemesi', imr_SMTP_BRUTEFORCE: 'Posta şifresi denemesi', imr_SSH_BRUTEFORCE: 'SSH şifre denemesi', imr_FTP_BRUTEFORCE: 'FTP şifre denemesi', imr_PORT_SCAN: 'Port taraması', imr_DOS_ALERT: 'Aşırı bağlantı (DoS benzeri yük)', imr_other: 'Imunify360\'ın engelleme sebebi: {0}', dnd_s: 'silinmez', dnd_h: 'Silinmez: csf.deny içinde \"do not delete\" işaretli. CSF bu banı liste dolsa da silmez; eklentinin eski blok temizliği de dokunmaz.', st_tip: 'Bu kaydın bugünkü durumu', k_perm_h: 'csf.deny: CSF\'in kalıcı ban listesi. Sınır csf.conf\'taki DENY_IP_LIMIT; dolunca CSF en eski (silinmez olmayan) satırı siler.', k_temp_h: 'CSF\'in geçici ban listesi. Sınır csf.conf\'taki DENY_TEMP_IP_LIMIT.', kd_tip_up: '{0} {1} arttı', kd_tip_dn: '{0} {1} azaldı', from_log_h: 'Olay kaydı başlamadan önceki bir iş: eklentinin günlük dosyasından okundu. IP ve sebep, günlüğe yazılmışsa görünür.', pv_tile_wait: 'kaydedince indirilir', pv_tile_none: 'henüz indirilmedi', pv_tile_off: 'Çıkarılan: {0} (geri gelmesi için Servis ekle)', pv_card_own: 'elle eklenen liste', pv_card_rm: '{0} kutusunu kaldır', pv_sub_rm: '{0} kaynağını kaldır', pv_sub_rm_s: 'Kaldır', pv_src_add: 'Kaynak ekle', pv_add_cl: 'Liste ekle', pv_add_svc: 'Servis ekle', m_add_restore: 'Hazır olanlar', m_add_new: 'Yeni kutu', m_add_src_h: 'Yeni kaynak', m_add_src_t: '{0} kutusuna kaynak ekle', sd_btn: 'Ayrıntı', s_lv: 'Üst seviyeler', l_own: 'Kendi banı', l_part_ip: 'Kısmi (bu IP)', lv_c1: 'Seviye', lv_c2: 'Aralık', lv_c3: 'Durum', lv_24: 'Blok', lv_16: 'Ağ', lv_pfx: 'Duyurulan aralık', lv_cc: 'Ülke', lv_asn: 'Sağlayıcı', lv_cl: 'Kiralık liste', lv_bkl: 'Blok listesi', lv_bkl_st: 'bu IP listede · her şey kapalı (gelen)', bkl_h: 'CSF\'in blok listesi (csf.blocklists): lfd listeyi düzenli indirir, listedeki adreslerden gelen trafik bütün portlarda düşer; izin listesindeki adres geçer.', lv_port: 'CSF port satırı', lv_perm_x: 'kalıcı banlı (eklenti dışı satır)', lv_part: 'kısmi banlı · {0}', lv_under: '{0} banının içinde', lv_also_under: 'ayrıca {0} banının içinde', lv_none: 'banlı değil', rg_l_cnt: 'Kural sayımı', lvt_lead: 'Eklentinin bu birim için saydıkları. Bir satır eşiğine ulaşınca son sütundaki sonuç gerçekleşir.', lvt_ow: 'Ağda (/16) sayım sağlayıcı başına yapılır; bu sayım:', lvt_h_what: 'Sayılan', lvt_h_n: 'Sayı / eşik', lvt_h_su_pfx: 'Ayrı blok / eşik', lvt_h_su_n16: 'Ayrı alt birim / eşik', lvt_h_su_wid: 'Ayrı ağ / eşik', lvt_h_r: 'Eşik dolunca', lvt_p_perm: 'Kalıcı tekil ban', lvt_p_same: 'Aynı anda geçici tekil ban', lvt_p_slow: '{0} içinde geçici banlanan farklı IP', lvt_p_all: 'Tekil ban (kalıcı ve geçici birlikte)', lvt_r1: 'bildirir', lvt_r2: 'geçici banlar', lvt_r3: 'kalıcı banlar', lvt_hit: 'eşik doldu', blk_closed: 'Tekillerin {0} tanesinin servisi zaten kapalı (sağlayıcı, ülke, kiralık liste ya da kısmi ban): blok eşiğine sayılmaz; sayılan {1}/{2}.', tsp_0: 'kalıcıya alınmaz', tsp_n: '{0}. kez kalıcı', m_asn_b0: '{0} sağlayıcısının (ASN) ağından gelen bağlantılara ban konur; neyin kapanacağını aşağıdaki kural belirler.', lv_watch: '{0} tarihinden beri izleniyor', lv_watch_held: 'izleme kaydı ({0} tarihinden) ban kalkarsa sürer', m_ban1_no_t: '{0} banlanamıyor', m_ban1_alw: 'Bu IP izin listesinde ({0}) ve bütün portlara izinli: ban işlemez. Önce izin kaldırılmalı (IP kartı → İzin listesi).', m_ban1_self: 'Bu, sunucunun kendi adresi: banlanmaz.', m_ban1_own: 'Bu IP\'nin zaten kendi banı var; IP kartından değiştirilir ya da kaldırılır.', m_ban1_cov: 'Bu IP zaten daha geniş bir banın içinde ve tamamen kapalı.', rg_own_mix: 'Bu aralığın sahibi bilinen blokları {0} ayrı sağlayıcıya ait: {1}.', lv_pfx_same24: 'Sahibinin duyurduğu aralık bu bloğun kendisi; bloktan geniş bir duyurulan aralık yok.', lv_pfx_same16: 'Sahibinin duyurduğu aralık bu ağın kendisi.', lv_asn_none: 'sağlayıcı banı yok', lv_cc_none: 'ülke banı yok', lv_cl_st: 'bu IP listede · {0}', ip_ban: 'IP\'yi banla', ip_unban: 'Banı kaldır', ip_ban_t: 'IP\'yi banla · {0}', ip_ban_b: 'Yalnız bu IP. Kalıcı ban csf.deny\'ye "do not delete" işaretiyle yazılır (CSF\'in liste sınırı dolunca bile silinmez); geçici ban CSF\'in geçici listesine, süre dolunca kalkar.', ip_ttl_h: 'Süre', ip_in_bkl: 'Bu IP şu an CSF\'in blok listesi {0} içinde: gelen her bağlantı zaten düşüyor. Liste günlük değişir; IP\'nin kendi banı kalıcıdır.',
      ab_t: 'AbuseIPDB', ab_h: 'İsteğe bağlı: IP ve aralık kartlarında, ban pencerelerinde AbuseIPDB itibarı.', ab_d: 'AbuseIPDB\'nin ücretsiz API anahtarıyla IP kartı açıldığında yalnız o IP sorulur (sunucuyla ilgili başka bilgi gönderilmez); aralık kartı (/24 ve daha dar) açılınca o aralıkta bildirilmiş adresler tek sorguyla sorulur. Toplu listeler, turlar, e-posta ve Slack sorgu yapmaz. Anahtar ayarlarla birlikte değil, yalnız root\'un okuyabildiği ayrı bir dosyada saklanır; burada yalnız son 4 karakteri görünür.', ab_d0: 'Anahtar girilmedikçe AbuseIPDB\'ye hiçbir sorgu gitmez. Anahtar abuseipdb.com\'da ücretsiz hesap açılıp Account → API sayfasından alınır; kaydedince açıp kapatma, saklama süresi ve günlük sınır ayarları burada görünür.', ab_set_h: 'Anahtar sunucuda ayrı bir dosyada; panel yalnız son 4 karakterini bilir.',
      bk_t: 'CSF blok listeleri', bk_how: 'Bir listeyi açmak csf.blocklists dosyasında o satırın başındaki #\'i kaldırır ve csf ile lfd\'yi yeniden başlatır (csf -ra); lfd listeyi indirir ve süresi gelince kendisi yeniler. Eklenti hiçbir listeyi kendiliğinden açmaz; yalnız kendi açtığını kapatır, elle açılmış listeye dokunmaz.', bk_sec_h: '{0} / {1} liste açık', bk_none_on: 'Etkin liste yok.', bk_off_n: 'Devre dışı listeler ({0})', bk_p_n: 'kaynakta {0} IP / aralık (yoklama {1})', pv_src_self: 'Sunucunun kendisi (127.0.0.1 ve kendi IP\'leri; CSF denetlemez, hiçbir ban kesmez)', bk_p_v6: 'IPv6 listesi: kaynakta {0} IPv6 satırı (eklenti IPv6 adresleri ölçmüyor)', bk_p_empty: 'kaynak boş: liste hiç adres vermiyor', bk_p_dead: 'kaynak açılmıyor (HTTP {0})', bk_p_dead0: 'kaynağa ulaşılamadı', bk_p_dead_r: 'kaynak alınamadı: {0}', bk_p_priv: 'özel / ayrılmış adres aralıkları içeriyor: bu adreslerden ağ kartıyla gelen bağlantıları keser (ör. aynı özel ağdaki sunucular). Sunucunun kendi içindeki ve kendi IP\'sine yaptığı bağlantılar kesilmez; CSF bunları denetlemez', sd_st_bk: 'Liste açık: listedeki adreslerden gelen yeni bağlantılar her portta düşer (izin listesindekiler hariç).', sd_st_bk0: 'Liste devre dışı. Etkinleştirilirse listedeki adreslerden gelen yeni bağlantılar her portta düşer (izin listesindekiler hariç); aşağıda listedeki ihlal eden IP\'ler ve istenirse son 24 saatin istekleri.', bk_lay: '{0} IP / aralık · {1}', bk_lay_nf: '{0} açık listenin dosyası yok', bk_h: 'CSF\'in kendi listeleri (csf.blocklists): açık listedeki adreslerden gelen trafik bütün portlarda düşer, izin listesindekiler geçer.', bk_n: '{0} IP / aralık yüklü · son indirme {1}', bk_nofile: 'Liste dosyası yok; lfd\'nin bu liste için son kaydı: {0}', bk_nofile0: 'Liste dosyası yok; lfd\'nin günlüğünde bu listeye ait satır yok.', bk_mine: 'panelden açıldı', bk_hand: 'elle açılmış (eklenti kapatmaz)', bk_hand_h: 'Bu liste elle açılmış; eklenti yalnız kendi açtığı listeyi kapatır. Kapatmak için csf.blocklists dosyasında satırın başına # konup csf -ra çalıştırılır.', bk_noipset: 'CSF\'te LF_IPSET kapalı: CSF, uzun listeleri ipset olmadan yüklemenin ağ ve performans sorunu çıkarabileceğini yazıyor (csf.blocklists notu).', bk_ro: 'csf.blocklists dosyası yazılamıyor; listeler yalnız gösterilir.', bk_csfr: 'CSF blok listeleri: kaydedince csf.blocklists\'te listenin satırının başındaki # kaldırılır (kapatınca konur) ve csf -ra çalışır. Yeniden yükleme birkaç saniye sürer (ölçülen 4–5 sn); bu sırada güvenlik duvarı açık kalır. İşlem Ayar geçmişine yazılır.', bk_wait: 'CSF yeniden yükleniyor…', k_ABUSEIPDB_KEY: 'AbuseIPDB anahtarı', k_SVC_EXPORT: 'Birleşik servis dosyası', k_SVC_EXPORT_RELOAD: 'Değişince web sunucusunu yeniden yükle', pv_svcx_bad: 'Son liste {0} Apache denetiminden geçmedi, önceki dosya korunuyor: {1}', pv_svcx_nosvc: 'İzinli servisler Sağlayıcılar sekmesinde devre dışı olduğu için dosya yazılmıyor.', pv_svcx_h: 'İzinli servis listesindeki adresler ModSecurity ve PHP için tek bir dosyaya da yazılır (tek IP\'ler öneksiz). Apache kuruluysa yeni liste yerine konmadan önce Apache\'nin yapılandırma denetiminden geçirilir; geçmezse önceki dosya kalır.', pv_svcx_rl_h: 'ModSecurity dosyayı yalnız açılışta okur: dosya değişince /scripts/restartsrv_httpd --graceful çalışır; değişmeyen günlerde yeniden yükleme olmaz.', pv_svcx_st: '{0} IP / aralık · son yazım {1}', pv_svcx_none: 'Dosya henüz yazılmadı.', pv_svcx_rl: 'son yeniden yükleme {0}', pv_svcx_rlf: 'son yeniden yükleme {0} başarısız (çıkış {1})', pv_svcx_off: 'Devre dışıyken dosya güncellenmez; varsa olduğu gibi diskte kalır, onu okuyan kural eski listeyi kullanmayı sürdürür.', k_bkl: 'CSF blok listesi {0}',
      ab_k: 'API anahtarı', ab_edit: 'Değiştir', ab_lim: 'bugünkü sorgu sınırı doldu ({0}/{1}); sınır Ayarlar → Sunucu → AbuseIPDB\'de', ab_today: 'bugün {0} IP, {1} blok sorgusu',
      ab_b_run: 'AbuseIPDB sorgulanıyor (bugün {0}/{1} blok sorgusu)…',
      ab_b_wide: 'AbuseIPDB\'nin standart planı en çok /24 aralık sorar; içindeki bir blok açılınca o blok sorulur.', ab_b_none: 'Son {0} günde bu aralıktaki hiçbir adres raporlanmamış.',
      ab_b_sum: '{0} adres raporlanmış (son {2} gün) · en yüksek puan {1}/100', ab_b_at: 'sorgu {0}', ab_b_402: 'Bu aralık AbuseIPDB planının sınırını aşıyor (standart plan en çok /24).',
      ab_c_score: 'Puan', ab_c_rep: 'Raporlar', ab_c_repv: '{0} rapor · son {1}', ab_ph: 'abuseipdb.com → Account → API', ab_ph_new: 'değiştirmek için yeni anahtar', ab_clr: 'Anahtarı kaldır', ab_clr_t: 'AbuseIPDB anahtarı kaldırılsın mı?',
      ab_clr_b: 'Anahtar sunucudan silinir; IP ve aralık kartlarında AbuseIPDB satırı görünmez. Saklanan sonuçlar saklama süresi dolunca kendiliğinden silinir.', ab_bad: 'Anahtar yalnız harf ve rakam olmalı (20–200 karakter).',
      ab_err: 'sorgulanamadı (HTTP {0}): {1}', ab_score: 'kötü niyet puanı {0}/100', ab_rep: '{0} rapor ({1} kişi)', ab_rep_w: '{0} rapor ({1} kişi, son {2} günde)', ab_rep0: 'rapor yok', ab_rep0_w: 'son {0} günde rapor yok', ab_lrep: 'son rapor {0}', ip_ttl0: 'Kalıcı', ip_md_all: 'Bu IP\'den gelen ve bu IP\'ye giden bütün bağlantılar kesilir.', ip_md_svc: 'Yalnız seçilen servislere bu IP\'den gelen bağlantılar kapanır; diğer her şey açık kalır. Seçilen servislerle ban kalıcıdır.', ip_sum_all_close: 'bu IP\'den gelen ve bu IP\'ye giden her şey', ip_sum_svc_close: 'bu IP\'den şunlara gelen bağlantılar: {0}', ip_sum_svc_open: 'diğer her şey; sunucudan bu IP\'ye giden bağlantılar da', ip_svc_att_h: 'Bu IP bu servise ihlal etmiş (ban geçmişine göre)', ip_h_att_pre: 'Bu IP\'nin ban geçmişindeki servisler işaretlendi: {0}.', ip_h_no_att: 'Bu IP\'nin ne ban geçmişi ne günlüklerde hatalı girişi var; kapatılacak servisler seçilmeli.', ip_h_scan: 'Bu IP\'den port taraması da kayıtlı; "Her şey" daha uygun olabilir.', ip_h_part_sug: 'Bu IP\'nin ihlalleri yalnız şu servislere: {0}. Yalnız bunları kapatmak da yetebilir.', ip_h_part_rest: 'Ayrıca servisi kayıtlı olmayan ihlali var (tekrar ban ya da diğer); servis seçimi yalnız seçilenleri kapatır.', ip_h_dns_blk: 'DNS\'i kapatmak, bu sunucu alan adlarının DNS\'ini de yapıyorsa bu IP\'den gelen posta ve ziyaretleri de etkileyebilir.', ip_unban_t: 'Banı kaldır · {0}', ip_unban_b: 'Bu IP\'nin {0} kaldırılır.', ip_k_perm: 'kalıcı banı', ip_k_temp: 'geçici banı', ip_k_part: 'kısmi banı (seçilen servisler)', own_none: 'sağlayıcı yok', own_none_h: 'Team Cymru bu adres için sağlayıcı (ASN) döndürmüyor: aralık şu an internette duyurulmuyor. Sahip önbelleğinin süresi dolunca yeniden sorulur.',csfr_note: 'Bu işlem CSF\'i yeniden yükler (csf -r): birkaç saniye boyunca hiçbir ban işlemez.', m_bant_t: '{0} {1} süreyle banlansın mı?', m_bant_b: 'Bu, aralıktaki {0} adresin tamamını {1} boyunca engeller. Süre bitince CSF banı kendisi kaldırır; silinmez işareti konmaz.', al_btn: 'İzin ver…', al_rm: 'İzni kaldır', al_ok: 'İzin ver', al_t: 'İzin ver · {0}', al_ttl0: 'Süresiz',
      al_b: 'IP güvenlik duvarının izin listesine yazılır: bütün portlarda her bandan önce kabul edilir (kendi banı, blok, ağ, sağlayıcı, ülke ve kiralık liste banı). lfd onu yine banlayabilir ama ban işlemez.',
      al_pl: 'Süresiz izin csf.allow\'a yazılır; elle kaldırılana kadar durur.', al_tl: 'Geçici izin CSF\'in geçici izinlerine yazılır; süre bitince CSF kaldırır.',
      al_note: 'Not (isteğe bağlı)', al_note_ph: 'ör. ofis, yedekleme sunucusu', al_note_h: 'Not izin satırına yazılır. En çok 60 karakter; şu işaretler kullanılamaz:',
      al_deny: 'Süresiz izinde bu IP\'nin csf.deny\'deki kalıcı banı da silinir: CSF izin verirken bunu kendisi yapar.', al_deny_t: 'Geçici izinde bu IP\'nin csf.deny\'deki kalıcı banı silinmez: izin sürdükçe işlemez, izin bitince yeniden işler.', al_deny_dnd: 'Bu IP\'nin kalıcı banı silinmez işaretli ("do not delete"): CSF onu csf.deny\'den silmez; satır kalır ama izin önce geldiği için işlemez.', al_temp: 'Geçici banı listede kalır ama işlemez; izin kalkarsa süresi dolmadıysa yeniden işler.',
      ual_t: 'İzni kaldır · {0}', ual_b_perm: 'csf.allow\'daki bu satır silinir:', ual_b_temp: 'Geçici izni (kalan {0}) kaldırılır.', ual_bans: 'Bu IP\'yi kapsayan banlar izin kalkınca yeniden işler.',
      w_allow1: 'İzin veriliyor…', w_unallow1: 'İzin kaldırılıyor…', e_bad_note: 'Not geçersiz: en çok 60 karakter; # | \\ " \' ` $ ; < > kullanılamaz.',
      ev_manual_allow: 'İzin verildi', ev_manual_unallow: 'İzin kaldırıldı', ev_ttl: 'süre: {0}', ev_ttl_new: 'yeni süre: {0}', ev_note: 'not: {0}', ev_undeny: 'kalıcı tekil banı da kalktı', ev_tallow: 'geçici izin',
      rb_ttl_d: 'Geçici banda içindeki banlar, izlemeler ve kısmi banlar yerinde kalır; süre bitince aralık banından önceki hâline döner.',
      m_unban_tm: 'Geçici ban süresi dolmadan kaldırılır. İçindeki banlar zaten yerinde.', m_unban_tb: 'Geçici blok banı süresi dolmadan kaldırılır.',
ip_unban_lfd: 'Bu banı lfd koymuş; kaldırınca lfd aynı ihlali yeniden görürse yine banlar.', cm_mixed: 'Kurallar farklı', rule_svc: 'kapalı: {0}', rule_all: 'her şey kapalı', rule_exc: 'her şey kapalı, açık: {0}', rule_none: 'hiçbir şey kapatılmıyor', lv_asn_s: 'sağlayıcı banı · {0}', lv_cc_s: 'ülke banı · {0}', cm_chg2: 'Kuralı değiştir', cm_t: 'Ne kapatılsın · {0}', cm_ok: 'Uygula', cm_lead: 'Seçim, bu adreslerden sunucuya gelen yeni bağlantılara uygulanır. Sunucunun bu adreslere açtığı bağlantılar (yedek, API, giden posta) hiçbir seçimde kesilmez. Kaydedince geçerli olur.', cm_att_n: 'Rozet: o servise ihlal eden IP sayısı (olay kaydı, csf.deny tekilleri, geçici liste).', cm_att0: 'Bu adreslerden kayıtlı ihlal yok.',
      
      cm_mail25: 'Posta gönderme kapanınca bu adreslerde çalışan posta sunucularından müşterilere gelen e-postalar (port 25) de reddedilir.',
      
      ap_row: 'Kuralın kesmediği serviste ihlal: {0}', ap_row_h: 'Bu sağlayıcının kuralı bu servisi kesmiyor; sağlayıcıdan o servise ihlal geldi. Kural, Sağlayıcılar sekmesinde sağlayıcının satırından ya da menüdeki "Kuralı değiştir" ile değişir; yalnız bu sağlayıcıyı etkiler.',
      
      
      
      
      
      cm_md_all: 'Bu adreslerden gelen her yeni bağlantı kesilir.', cm_md_svc: 'Yalnız seçilen servislere bu adreslerden gelen yeni bağlantılar kapanır; diğer her şey açık kalır.', cm_md_exc: 'Bu adreslerden gelen her yeni bağlantı kesilir, seçilen servisler açık kalır.', cm_svc_h_in: 'Açık kalsın', cm_svc_x_exc: 'Başka portlar (açık kalsın)', cm_sum_all_close: 'bu adreslerden gelen her yeni bağlantı', cm_sum_all_open: 'sunucunun bu adreslere açtığı bağlantılar', cm_sum_svc_close: 'bu adreslerden şunlara gelen yeni bağlantılar: {0}', cm_sum_svc_open: 'diğer her şey; sunucunun bu adreslere açtığı bağlantılar da', cm_sum_exc_close: 'bu adreslerden gelen diğer her yeni bağlantı', cm_sum_dns2: 'DNS', cm_svc_att_h: '{0} IP bu servise ihlal etmiş (ban sebeplerine göre)', cm_h_scan: 'Bu adreslerden port taraması da kayıtlı ({0} IP); "Her şey" daha uygun olabilir.', cm_h_exc_att: 'Açık kalan servislerden bazılarına bu adreslerden ihlal kayıtlı: {0}.', cm_h_part_sug: 'Bu adreslerden gelen ihlaller yalnız şu servislere: {0}. Yalnız bunları kapatmak da yetebilir.', cm_h_part_rest: 'Ayrıca {0} ihlalin servisi kayıtlı değil (tekrar ban ya da diğer); servis seçimi yalnız seçilenleri kapatır.', cm_h_dns_web: 'Web için DNS de gerekebilir: bu listedeki arama motoru botları ve ziyaretçiler, sitelere bağlanmadan önce alan adlarını bu sunucunun DNS\'inden çözüyor olabilir.', cm_h_dns_blk: 'DNS\'i kapatmak, bu sunucu alan adlarının DNS\'ini de yapıyorsa bu adreslerden gelen posta ve ziyaretleri de etkileyebilir.', sd_s_cl_open: 'kiralık listede · {0} açık', sd_s_cl_in: 'kiralık listede · servisi kayıtlı değil', sd_s_asn_open: 'sağlayıcı banında · {0} açık', sd_s_asn_in: 'sağlayıcı banında · servisi kayıtlı değil', sd_h_open_cl: 'Kuralın kapatmadığı servislerde de ihlal var: {0}.', sd_h_ok_cl: 'Kural, ihlal görülen servislerin hepsini kapatıyor.', in_bkl: 'Bu aralığın tamamı CSF\'in blok listesi {0} içinde: gelen her bağlantı şu an zaten düşüyor. Liste günlük değişir; aralığın kendi banı kalıcıdır ve sunucudan bu aralığa giden bağlantıları da keser.', in_cloud_all: 'Bu aralık {0} listesinde: kural buradan gelen her yeni bağlantıyı zaten kapatıyor ({1}). Ban ayrıca sunucudan bu aralığa giden bağlantıları da keser.', sd_t: '{0} · ayrıntı', sd_load: 'İhlal eden IP\'ler okunuyor…', sd_nolist: 'Bu listenin adresleri henüz indirilmedi; ilk indirmeden sonra IP\'ler görünür.', sd_nov4: 'Bu listede IPv4 adresi yok (IPv6 listesi, boş ya da açılmayan kaynak; sebebi listenin satırında yazar). İhlal eden IP tablosu ve Etkisini ölç yalnız IPv4 adresleri ölçer.', sd_n: '{0} ihlal eden IP (olay kaydı, csf.deny tekilleri ve geçici liste)', sd_n0: 'Olay kaydında, csf.deny\'de ve geçici listede bu kaynaktan ihlal eden IP yok.', sd_more: 'En yeni {0} IP gösteriliyor; toplam {1}.', sd_c_last: 'Son kayıt', sd_c_from: 'Kayıt', sd_c_now: 'Şu an', sd_f_deny: 'kalıcı tekil ban', sd_f_temp: 'geçici ban', sd_s_none: 'banlı değil', sd_st_svc: 'İzinli servis listesi: CSF bu adreslere bütün banlardan önce izin verir.', sd_s_svc: 'izinli: ban işlemez', sd_h_svc: 'Bu IP\'lerden gelen ihlal banla kesilmez. Servis gerçekten bu adresleri kullanıyorsa izinli kalır; kötüye kullanılıyorsa adres izinli servisten hariç tutulur (IP kartı → İzinli servislerden hariç tut).', sd_s_alw: 'izinli: ban işlemiyor', sd_s_asn: 'sağlayıcı banıyla kapalı', sd_s_cl: 'kiralık listeyle kapalı', sd_st_new: 'Sağlayıcı banı kaydedilince uygulanır; şu an banlı değil.', sd_st_cl: 'Kiralık liste kuralı açık · {0}.', sd_st_cl0: 'Kiralık liste devre dışı ya da kuralı kaydedilmedi: bu liste şu an hiçbir şeyi kapatmıyor.', sd_st_cl_new: 'Bu liste kaydedilmedi: şu an hiçbir şeyi kapatmıyor (kaydedince {0}).', sd_st_cl_dr: 'Kaydedilmemiş değişiklik ({0}).', sd_w_t: 'Son 24 saatin istekleri ve girişleri', sd_w_h: 'Son 24 saatin web, posta, FTP, cPanel ve SSH günlüklerinde bu kaynaktan gelenler sayılır; büyük günlüklerde bir dakika sürebilir.', m_add_flt: 'Süzgeç', m_add_flt_ph: 'süzgeç (isteğe bağlı) · ör. service=EC2', m_add_lnk: 'Sayfadaki bağlantı', m_add_lnk_ph: 'adres bir sayfaysa bağlantı deseni (isteğe bağlı)', m_add_flt_h: 'Süzgeç boşsa adresteki bütün IPv4 aralıkları alınır. JSON listede alan=değer, birden çok koşul & ile (hazır AWS kutusu service=EC2, Azure name=AzureCloud; bölge için service=EC2&region=eu-north-1); düz metin ya da CSV listede ~metin (yalnız içinde metin geçen satırlar). Adres liste değil de bir sayfaysa "Sayfadaki bağlantı" deseni listenin bağlantısını bulur, * her şey (hazır Azure kutusu: download.microsoft.com/*ServiceTags_Public_*.json).', m_add_flt_ip: 'Süzgeç ve sayfadaki bağlantı yalnız https adresinde kullanılır.', m_add_bad_flt: 'Süzgeç alan=değer (& ile birden çok) ya da ~metin biçiminde olmalı.', m_add_bad_lnk: 'Bağlantı deseni harf, rakam, . _ ~ / : - ve * içerebilir.', m_add_title: 'Kutunun başlığı', m_add_desc: 'Açıklama', m_add_srcs: 'Kaynaklar', m_add_row: 'Kaynak satırı ekle', m_add_sname: 'Kaynağın başlığı', m_add_sname_o: 'Kaynağın başlığı (tek kaynakta boş kalabilir)', m_add_need_t: 'Kutunun başlığı gerekli.', m_add_need_u: 'En az bir kaynağın adresi gerekli.', k_SRC_LABELS: 'Kutu ve kaynak başlıkları', im_aft_ok24: 'Ban {0} kondu; son 24 saatte açık adreslerden sitelere istek gelmedi: ban işliyor.', im_aft_bad24: 'Ban {0} kondu; son 24 saatte açık adreslerden {1} istek banı geçti ({2} IP, sonuncusu {3}). Örnekler aşağıda.', im_aft_h: 'Açık adres: sağlayıcının, banın kesmesi gereken adresleri (izinli servis, kiralık liste ya da CDN arkasındaki site değil). Ban işliyorsa bunlardan sitelere hiç istek gelmez; ölçüm son 24 saatin site günlüklerine bakar.', im_aft_none_l: 'Listenin açıldığı an kayıtlı değil; aşağıdaki sayılar son 24 saatin tamamı.', im_aft_ok_l: 'Liste {0} açık görüldü; o andan sonra listedeki adreslerden sitelere istek gelmedi: liste işliyor.', im_aft_ok24_l: 'Liste {0} açık görüldü; son 24 saatte listedeki adreslerden sitelere istek gelmedi: liste işliyor.', im_aft_grace_l: 'Liste {0} açık görüldü; listedeki adreslerden {1} istek geldi, hepsi ilk 2 dakikada. Ondan sonra istek gelmedi: liste işliyor.', im_aft_bad_l: 'Liste {0} açık görüldü; ilk 2 dakikadan sonra listedeki adreslerden {1} istek geldi ({2} IP, sonuncusu {3}): liste bu istekleri kesmedi. Örnekler aşağıda.', im_aft_bad24_l: 'Liste {0} açık görüldü; son 24 saatte listedeki adreslerden {1} istek listeyi geçti ({2} IP, sonuncusu {3}). Örnekler aşağıda.', im_aft_h_l: 'Listedeki adres: izinli servis, başka bir kiralık liste ya da CDN arkasındaki site değil. Liste işliyorsa bunlardan sitelere hiç istek gelmez; ölçüm son 24 saatin site günlüklerine bakar.', m_add_url: 'Adres', m_add_ok: 'Ekle', m_add_svc_h: 'Adres bir https listesi ya da tek IP / aralık olabilir. Bu adresler her banın önüne geçer.', m_add_long: 'Kutu ve kaynak adı birlikte en çok 60 karakter.', m_add_bad_url: 'Adres https:// ile başlamalı.', m_add_bad_val: 'Adres https:// ile başlayan bir liste ya da IP / aralık olmalı.', pv_tile_pot_h: 'Olay kaydındaki, csf.deny\'deki tekil ve geçici listedeki ihlal eden IP\'lerden {0} tanesi bu listede. Tıklayınca IP\'ler, servisleri ve son kayıtları açılır.', pv_tile_addr_h: 'Listenin indirildiği adresi göster ya da değiştir', st_src: 'Kaynaklar ve yenileme', st_src_h: 'Eklentinin dışarıdan aldığı bilgiler: IP sahipleri, indirilen listeler, ağ verisi ve Imunify360 listesi; ne sıklıkla yenilendikleri.', g_old: 'Eski banlar', k_cron: 'Tur sıklığı', g_blk: 'Otomatik ban kuralları', k_RULE_PFX_WIDEST: 'En geniş duyurulan aralık', h_RULE_PFX_WIDEST: 'Bundan geniş duyurulmuş aralık bu seviyede ele alınmaz; blokları ağ (/16) seviyesinde sayılır. Otomatik ban etkinken tek kuralla kapanabilecek en çok adresi de bu belirler.', wide_v: '/{0} · {1} adres', ev_add24_r: 'Aralık banı', ev_temp24_r: 'Geçici aralık banı', evh_add24_r: 'Aralık banı — {0}: içinde yeterince tekil ban birikince, Ayarlar → Ban kuralları\'ndaki otomatik ban ayarıyla kalıcı banlandı. Tekil banlar yerinde kalır.', evh_temp24_r: 'Geçici aralık banı — {0}: içinde yeterince tekil ban birikince otomatik ban ayarıyla geçici banlandı ve izlemeye alındı. Süresi dolunca kalkar; izlenirken yeniden banlanırsa Ban kuralları\'ndaki tekrar ayarına göre kalıcı olabilir.', k_BANLOG_DAYS: 'Ban geçmişi saklama süresi', h_BANLOG_DAYS: 'Her tekil banın kaydı (geçici ya da kalıcı, ne zaman, ne kadar, neden) ban bittikten sonra da bu kadar gün tutulur: IP ve aralık kartlarında geçmiş, PERMBLOCK\'un önceki servisi, sağlayıcı sıralaması. En az kalıcı tekillerin sayıldığı dönem kadar tutulur.', l_bl: 'Ban geçmişi', bl_c1: 'Başladı', bl_c2: 'Ban', bl_c3: 'Sebep', bl_t: 'Geçici, {0}', bl_p: 'Kalıcı', bl_on: 'sürüyor', bl_end: '{0} bitti', bl_early: '{0} süresi dolmadan kaldırıldı', bl_early_x1: 'süresi dolmadan kaldırıldı (anı kayıtlı değil)', bl_early_xn: 'Kaldırılma anı kayıtlı olmayanlar ban geçmişi kurulmadan önce kalkmış: lfd günlüğünde ve geçici listede o an yok.', bl_rm: '{0} listeden kalktı', bl_rm_cov: '{0} listeden kalktı; şu an bir aralık banı kapsıyor', bl_nod: 'tarih yok', bl_ev: 'Bu tarihte banlıydı (olay kaydından; başlangıcı ve süresi kayıtlı değil)', g_own: 'Sahip sorgusu', g_cl: 'Kiralık listeler', g_svc: 'İzinli servis listeleri', g_log: 'Günlük dosyası', k_lines_full: '{0} / {1} satır dolu', pv_exp_h: 'Deneysel: yeni bir katman. Yanlış ayar bir hizmeti kesebilir; sağlayıcı eklemeden önce Etkisini ölç ile denenmeli.', lay_on_h: 'Etkin: bu katman CSF\'e uygulanıyor.', lay_warn_h: 'Etkin, ama dikkat isteyen bir durum var (ör. liste indirilemiyor ya da adresler CSF\'e henüz yüklenmedi); ayrıntı kartın içinde.', lay_off_h: 'Devre dışı: bu katman CSF\'e uygulanmıyor.', dep_ok_h: 'Sunucuda kurulu ve eklenti kullanabiliyor.', dep_missing_h: 'Sunucuda bulunamadı: yanında yazan işlev çalışmaz.', upd_new_h: 'Depoda daha yeni bir sürüm var; Güncelle ile kurulur.', l_part_h: 'Kısmi ban: yalnız seçilen servisler (portlar) kapalı, diğerleri açık.', terms_h: 'Panelde geçen terimlerin kısa sözlüğü (tekil, blok, ağ, silinmez, kiralık liste…)', p_svc_h: 'Bilinmiyor: lfd bu IP\'leri tekrar banı (PERMBLOCK) olarak kalıcıya aldı; o satır servisi söylemez. Servis ban geçmişindeki önceki geçici bandan ya da PERMBLOCK satırındaki tetikten ([LF_…]) okunur; ikisi de yoksa bilinmez.', 'svs_google-common': 'Googlebot', 'svs_google-common_h': 'Google arama tarayıcısı (Googlebot ve ortak tarayıcılar). Sitelerin Google\'da görünmesi için gerekir.', 'svs_google-special': 'Özel botlar', 'svs_google-special_h': 'AdsBot, Storebot gibi özel Google tarayıcıları (reklam ve alışveriş denetimleri).', 'svs_google-user': 'Kullanıcı istekleri', 'svs_google-user_h': 'Bir kullanıcının tetiklediği Google istekleri (site doğrulama, akış okuyucu…).', 'svs_google-user-google': 'Kullanıcı istekleri (Google)', 'svs_google-user-google_h': 'Google\'ın kendi ağından gelen kullanıcı tetiklemeli istekler.', 'svs_openai-gptbot': 'GPTBot', 'svs_openai-gptbot_h': 'OpenAI\'ın yapay zekâ eğitimi için siteleri tarayan botu. Çok sayıda sayfayı hızla ister; bazı güvenlik araçları ihlal diye raporlar.', 'svs_openai-search': 'Arama botu', 'svs_openai-search_h': 'OAI-SearchBot: sitelerin ChatGPT aramasında görünmesi için gerekir.', 'svs_openai-user': 'ChatGPT kullanıcı istekleri', 'svs_openai-user_h': 'ChatGPT-User: bir kullanıcı ChatGPT\'ye bir sayfayı açtırınca gelen istek. Herkes istediği adrese yönlendirebilir.', pv_ex_except: 'İzinli servislerden hariç tutulanlar', h_SVC_EXCEPT: 'Bu adresler izinli servis listelerinde olsa da izinli sayılmaz; csf.deny\'deki banları çalışır. Satır başına bir IP ya da aralık (ör. 74.7.241.35).', v_allow_ban: 'CSF\'teki banı da işlemiyor.', dr_exc_btn: 'İzinli servislerden hariç tut', dr_exc_h: 'IP izinli servis listesinden çıkarılır; banı çalışmaya başlar. Servisin diğer adresleri izinli kalır.', dr_wl_csfallow: 'İzin csf.allow içindeki bir satırdan geliyor; o satır kalkarsa banlar çalışır.', l_who: 'Kim', m_exc_t: '{0} izinli servislerden hariç tutulsun mu?', m_exc_b: 'Bu adres {0} listesinde olduğu için şu an hiçbir ban onu kesmiyor. Hariç tutulunca izinli servis listesi bu adres olmadan yeniden yazılır ve adres CSF\'in izin kümesinden çıkarılır (LF_IPSET kapalıysa CSF yeniden yüklenir); adresin banları çalışır. Servisin diğer adresleri izinli kalır. Geri almak için: Sağlayıcılar → İzinli servisler → İzinli servislerden hariç tutulanlar.', t_exc_ok: '{0} izinli servislerden hariç tutuldu.', im_bt: 'Bu adreslerdeki banlar (CSF içinde, şu an)', im_bn: 'Bu adreslerde {0} ban var: {1}.', im_bl: 'Sonuncusu {0}.', im_bk_p: '{0} kısmi ban', im_bo: '{0} tanesi başka bir katmanın kapatmadığı servisleri kapatıyor: bu banlar iş görüyor.', im_bc: '{0} tanesinin ihlal ettiği servisi kiralık liste ({1}) zaten kapatıyor.', im_ba: '{0} tanesi izinli adreste ({1}): bu banlar etkisiz, çünkü CSF izni bandan önce uygular. İzinli servis adresini IP kartından \"İzinli servislerden hariç tut\" ile, csf.allow\'da elle verilen izin o satır kaldırılarak kesilir.', im_bs: 'İhlal edilen servisler: {0}', im_bd: 'Banlar tek tek', im_bd_n: 'en yeni {0} / {1}', im_bi_open: 'ban işliyor', im_bi_open_h: 'Bu banın kapattığı servisi başka bir katman kapatmıyor (adres bir kiralık listede olsa da o listenin kuralı bu servisi kapatmıyor).', im_bi_cloud_h: 'Adres kiralık listede ve listenin kuralı bu banın servisini zaten kapatıyor.', im_bi_allow: 'izinli ({0}) · etkisiz', im_bi_allow_h: 'Bu adres izinli (izinli servis ya da csf.allow\'da elle verilen izin): CSF izni bandan önce uyguladığı için ban işlemiyor.', im_v_hist_t: 'Şu an kesilecek trafik yok, ama bu sağlayıcıdan ihlal geliyordu', im_v_hist: 'Son 24 saatte açık adreslerinden istek gelmedi; ama {0} adresi ayrı ayrı banlanmış (sonuncusu {1}). Banlanırsa yeni adreslerinden gelecek ihlaller de baştan kapanır; izinli servisler etkilenmez.', col_net: 'Adres', col_why: 'Neden', col_marked: 'İşaretlendi', col_marked_h: 'Şüpheli ağ ve atlanan birimde eklentinin aralığı en son işaretlediği zaman; izinli / yoksayılan / sunucu IP\'si satırında kontrol süresindeki ilk kayıt (son kayıt not satırında); açık serviste bandan sonraki ilk ihlal. Satır en çok kontrol süresi kadar listede kalır; artık geçerli değilse daha önce düşer.', col_ip: 'IP', col_until: 'Susturma bitişi', col_alw_until: 'İzin bitişi', col_by: 'Susturan', col_req: 'İstek', col_now: 'Şu an', col_find: 'Bulgu', now_ban: 'banlı', now_tb: 'geçici banlı', pg_size: 'Sayfa başına', pg_size_h: 'Bu listede sayfa başına satır (bu tarayıcıda hatırlanır)', now_part: 'kısmi banlı', now_alw: 'izinli', now_none: 'banlı değil', now_in: '{0} içinde', dr_find: 'Açık bulgular', dr_rules: 'Kapsayanlar ve kurallar', dr_hist: 'Geçmiş', dr_inside: 'Aralığın içi', col_ban: 'Ban', col_banned: 'Konduğu zaman · sebep', s_ignored_h: 'Kontrol edilecekler\'den susturulan aralıklar ve IP\'ler. Bitiş günü dahil listede görünmezler; süre bitince hâlâ geçerliyse kontrol süresindeki kayıtlarıyla (susturma sırasındakiler dahil) yeniden görünürler.', l_perm_single_h: 'Bu IP\'nin kendisi csf.deny\'de kalıcı banlı (tekil ban): bütün portlar kapalı. CSF\'teki satır altta.', evh_digest: 'Eklentinin haftalık özet e-postasını / bildirimini gönderdiği an. İçeriği Ayarlar → Bildirim\'deki "Özeti önizle" ile görülür.', r_svc_unk: 'servis sebeplerde geçmiyor', rg_k16: 'Ağ (/16) · 65.536 adres', rg_k24: 'Blok (/24) · 256 adres', rg_kp: 'Duyurulan aralık ({0}) · {1} adres', rg_kw: 'Geniş ağ ({0}) · {1} adres', rg_kn: 'Aralık ({0}) · {1} adres', rg_mix_s: 'en az {0} sağlayıcı', rg_ip_own: 'Bu IP\'lerin sağlayıcısı:', rg_part: 'Bu aralığın kısmi banı · {0}', rg_layers: 'Aralığa uygulanan banlar', rg_by_part: 'bu aralığın kısmi banı', rg_v_full: 'Sonuç: aralığın tamamı banlı ({0}). İçinden gelen her bağlantı kapalı.', rg_v_part0: 'Sonuç: aralık kısmi banlı. Aşağıdaki engellerin portları bütün aralık için kapalı; öteki servisler açık.', rg_v_part: 'Sonuç: aralık kısmi banlı. Aşağıdaki engellerin portları bütün aralık için kapalı; diğer servisler yalnız tek tek banlı IP\'lere kapalı.', rg_v_none: 'Sonuç: aralığın kendisi banlı değil; yalnız içindeki banlar kapalı. Aralıktan yeni bir IP bütün servislere ulaşabilir.', rg_v_none0: 'Sonuç: aralık banlı değil ve içinde ban yok: aralıktan her IP bütün servislere ulaşabilir.', rg_last_ban: 'son ban: {0}', rg_muted: 'Susturuldu ({0}): {1} tarihine kadar · {2}', in_accts: 'Bu aralıktaki {0} IP\'nin günlüklerdeki denemeleri — {1}.', in_accts_c: 'Bir müşterinin kendi hesabıysa ban onu da keser.', rg_unbanned: 'Bu aralığın banı {0} tarihinde elle kaldırılmıştı · {1}', rg_c_svcwhy: 'Servis · sebep', rg_q_full: 'Kontrol edilecek bir şey yok.', rg_q_noatt: 'Bu aralıktan kayıtlı ihlal yok.', rg_q_open: 'Aralığın geneline açık: {0}.', rg_q_closed: 'İhlal edilen servislerin hepsi aralığın tamamı için zaten {0}.', rg_q_closed_p: 'Aralığın tamamı için {0}.', rg_in: 'Aralıktaki diğer banlar ve kurallar', rg_ips: 'Aralıktaki IP\'ler', rg_st_blk: 'blok banıyla kapalı', rg_st_cover: 'aralık banıyla kapalı', rg_st_cover2: '{0} ile kapalı', rg_n_none: '{0} banlı değil', rg_n_part: '{0} kısmi kapalı', rg_n_rpart: '{0} tanesi aralığın kısmi banında', rg_st_rpart: 'aralık kısmi banlı', rg_rv_n: 'Satırda {0} IP var.', rg_n_alw: '{0} izinli ya da yoksayılan', rg_n_temp: '{0} geçici', rg_n_perm: '{0} kalıcı', rg_n_blk: '{0} tanesi blok banıyla kapalı', rg_n_cover: '{0} tanesi aralık banıyla kapalı', rg_n_cover2: '{0} tanesi {1} ile kapalı', rg_in_blk: '{0} blok / aralık banı', rg_in_oth: '{0} başka CSF satırı (aralık banı)', rg_in_wat: '{0} izlenen blok / aralık', rg_in_part: '{0} kısmi ban (daha dar aralıklarda)', rg_in_port: '{0} adreste port sınırlı ban (csf.deny)', rg_rv: '{0} olarak işaretli ({1}).', rg_self_l: 'Sunucunun kendisi', rg_cloud: 'Aralık {0} kiralık listede · {1}', rg_cloud_h: 'Bu aralığın tamamı bu kiralık listede; listedeki portlar aralığın her adresi için kapalı.', rg_ccp: 'Sağlayıcı banı ({0}) · {1}', rg_ccp_h: 'Aralığın tamamı, bazı portları kesilen bir ülkenin ya da sağlayıcının adreslerinde; o portlar her adres için kesik.', rg_own: 'Ban: {0}', rg_added: '{0} eklendi ({1})', rg_gn: '{0} tekil ban üzerine konmuş', rg_q_noatt_old: 'IP\'ler kayıtlı değil: olay kaydı {0} tarihinde başladı, bu ban / izleme ondan önce başlamış.', rg_watch: '{0} tarihinden beri izleniyor · {1} gün kaldı', rg_watch0: '{0} tarihinden beri izleniyor · bitmesine bir günden az kaldı', rg_watch_held: '{0} tarihinden beri süren izleme kaydı duruyor ({1} gün kaldı). Banlı olduğu için sonucu yok; ban o süre içinde kalkarsa izleme kaldığı yerden sürer.', rg_q_full_att: 'Yukarıdaki ihlallerin hepsi kesiliyor; yapılacak bir şey yok.', rg_q_full_ub: 'Aralık banlı; yine de aşağıdaki IP\'ler ban başladıktan sonra ihlalden banlandı (yukarıdaki Kontrol edilecekler kaydı).', v_wl_svc: 'izinli servis {0} ({1})', ab_b: 'Ban işlemiyor', ab_i: 'lfd yoksaydı', ab_g: 'İzinli aralık', ab_b_h: 'Ban işlemiyor: lfd bu IP\'yi banladı ama IP bütün portlarda izinli (csf.allow ve Include ettiği dosyalar, GLOBAL_ALLOW, geçici izin ya da DynDNS). CSF izni bandan önce uyguladığı için IP sunucuya ulaşıyor. lfd, CSF\'in IGNORE_ALLOW ayarı 0 (varsayılan) iken izinli IP\'yi de banlar; izin bandan sonra verildiyse de ban listede kalır ama işlemez. Ayrıntı: Terimler.', ab_i_h: 'lfd yoksaydı: lfd bu IP\'nin başarısız denemelerini gördü ama banlamadı, çünkü IP izin listesinde ve CSF\'in IGNORE_ALLOW ayarı 1. Elle banlansa da izin bandan önce gelir. Ayrıntı: Terimler.', ab_g_h: 'İzinli aralık: aynı izin kaydının içinden birden çok IP ihlal ediyor; karar tek tek IP\'ler değil o kayıt hakkında. İzinli servisse aralık hariç tutulabilir. Ayrıntı: Terimler.', ab_b_n: 'İzin kaydı: {0}', ab_i_n: 'İzin / yoksayma: {0}', ab_g_n: 'İzin kaydı: {0}', ab_own: 'Bu izin elle eklenmiş: banın işlemesi için {0} dosyasından kaldırılmalı.', ab_y_n0: 'Yoksayan: {0}', ab_src_none_s: 'kaynak bulunamadı', ab_src_none: 'kaynak bulunamadı — IP sunucunun adreslerinde, csf.allow, csf.ignore, GLOBAL_IGNORE, CC_IGNORE, RELAYHOSTS ve csf.rignore\'da değil', ab_s: 'Sunucu IP\'si', ab_s_h: 'Sunucunun kendi IP\'si: lfd bu adresten gelen başarısız denemeleri gördü ama banlamadı, çünkü adres sunucunun kendi IP\'lerinden biri; lfd kendi adreslerini her zaman yoksayar (ignoreip, ayardan bağımsız). Denemeler sunucunun içinden geliyor; günlüklerde denenen hesaplar (posta, SSH, FTP, cPanel…) görünüyorsa satırda yazar. Bu IP banlanamaz. Ayrıntı: Terimler.', ab_s_n: 'Bu sunucunun adresi · lfd yoksayar, banlanamaz', l_acct: 'Denemeler', l_acct_h: 'Bu IP\'nin günlüklerde yanlış şifreyle denediği hesaplar ve ModSecurity\'nin engellediği web adresleri, deneme sayısıyla; lfd\'nin saydığı satırlardan. Kaynak csf.conf\'taki SMTPAUTH_LOG, POP3D_LOG, IMAPD_LOG, SSHD_LOG, FTPD_LOG, CPANEL_LOG, HTACCESS_LOG ve MODSEC_LOG dosyaları; yalnız Kontrol edilecekler süresi içindeki satırlar.', ac_mail: 'denenen posta hesapları: {0}', ac_ssh: 'denenen SSH kullanıcıları: {0}', ac_ftp: 'denenen FTP hesapları: {0}', ac_cp: 'denenen cPanel/WHM girişleri: {0}', ac_htp: 'denenen web şifresi kullanıcıları: {0}', ac_web: 'hedef: {0}', ac_n: '{0} hatalı giriş', ac_nw: '{0} engellendi', ac_nip: '{0} IP', ac_more: 've {0} tane daha', pb_svc: 'önceki ban: {0}', why_pb_s: 'Tekrar ban (PERMBLOCK)', why_pb_n: 'Tekrar ban (PERMBLOCK): son {0} içinde en az {1} geçici ban aldı, kalıcıya alındı', why_pb: 'Tekrar ban (PERMBLOCK): lfd LF_PERMBLOCK_INTERVAL içinde LF_PERMBLOCK_COUNT\'tan fazla geçici ban alan IP\'yi kalıcıya aldı', ab_cnt: '{0} kez', asn_bar_atk: 'Çubuk: sıralama ağırlığı (eklentinin otomatik blok banları ×4 + tekil ban; elle konan blok banı ağırlık almaz); açık renkli bölüm csf.deny\'ye eklenti dışında eklenen aralıklar.', asn_bar_blk: 'Çubuk: csf.deny\'deki aralık sayısı.', asn_bar_im: 'Çubuk: Imunify360\'ın engellediği IP sayısı.', asn_hint_h: 'Eklentinin (elle konanlar dahil) en az 5 blok banı olan ve sağlayıcı banında olmayan sağlayıcıda gösterilir.', dot_bad: 'Hatalı alan var; düzeltilmeden kaydedilemez.', dot_warn: 'Eksik araç var (Sunucu bölümünde).', dot_dirty: 'Kaydedilmemiş değişiklik var.', dot_upd: 'Yeni sürüm var.', save_bad_in: 'hata: {0}', dry_s_act: 'Bu tur şunları yapardı', dry_s_none: 'Bu tur hiçbir ban koymaz, kaldırmaz.', dry_s_mail: 'Gönderilecek bildirimler', dry_s_prob: 'Sorunlar', dry_s_round: 'Tur özeti', dry_s_raw: 'Ham çıktı', pv_imp_cancel: 'Vazgeç', pv_imp_cancel_h: 'Bekleme kapanır; ölçüm sunucuda en çok bir dakika daha sürer, sonucu gösterilmez.', r_aa: '{0} tanesi izin ya da yoksayma listesinde: lfd banlamadı ya da banı işlemiyor (IP listesinde işaretli)', po: 'Açık servis', po_h: 'Açık servis: bu aralığın kısmi banı yalnız seçilen servisleri kapatıyor; ban konduktan sonra (kontrol süresi içinde) açık kalan servislere blok eşiği (/24 ve daha dar) ya da ağ eşiği (daha geniş) kadar IP ihlal etti. Ayrıntı: Terimler.', po_n: 'Kısmi ban yalnız {0} kapatıyor; Neden sütunundaki servislere ban konduktan sonra ihlal geldi. Ban değiştirilip bu servisler de kapatılabilir.', ab_y: 'Yoksayılıyor', ab_y_h: 'Yoksayılıyor: lfd bu IP\'nin başarısız denemelerini gördü ama banlamadı, çünkü IP yoksayılanlarda (csf.ignore, GLOBAL_IGNORE, csf.rignore, CC_IGNORE ya da RELAYHOSTS; satırda hangisi olduğu yazar). Yoksayma güvenlik duvarında izin değildir: csf.ignore\'daki IP\'yi CSF elle de banlamaz, öteki kaynaklardaki IP elle banlanabilir; içinde olduğu blok banlanırsa IP kesilir (ölçüldü). Ayrıntı: Terimler.', ab_y_n: 'Yoksayan: {0}', ab_y_own: 'lfd\'nin bu IP\'yi kendiliğinden banlaması için {0} dosyasından kaldırılmalı.', dr_rv_cnt: 'Son {1} günde {0} kez.', rg_aa: 'Bu aralıkta izinli ama ihlal eden {0} IP var (ban işlemiyor ya da lfd yoksaydı); Kontrol edilecekler\'de görünür.', ab_last: 'Son kayıt: {0} · {1}', rv_drop_try: 'Yeni deneme gelmezse listeden {0} tarihinde düşer.', rv_drop_warn: 'Listeden {0} tarihinde düşer. Banlanırsa ya da tekil sayısı eşiğin altına inerse bu tarihten önce düşer.', rv_drop_ub: 'Listeden {0} tarihinde düşer (son ban + kontrol süresi). Kapatan ban kalkarsa ya da IP\'nin banı biterse bu tarihten önce düşer.', rv_drop_viol: 'Listeden {0} tarihinde düşer. Banlanırsa ya da açık servislere ihlal eden IP sayısı eşiğin altına inerse bu tarihten önce düşer.', im_b_cdn_t: 'CDN arkasındaki sitelere — ban etkilemez', im_b_cdn_d: 'Bu siteler (ya da www adları) {0} üzerinden geliyor: güvenlik duvarı bu isteklerin ziyaretçisini değil CDN\'i görür, ban onları kesmez. Kesmek için {1} panelinde IP ya da ASN engeli gerekir.', im_cdn_other: 'başka adres', im_v_cdn: 'CDN arkasındaki sitelere gelen {0} istek bu karardan bağımsız: güvenlik duvarı onları görmez.', im_n_h_ip: 'Son 24 saatte bu IP\'den gelenler (web, posta, FTP, cPanel, SSH): kaçı başarılı, hangi sitelere ve hesaplara, banlansa ne kesilir. Günlükler taranır; birkaç saniye sürebilir.', im_n_h_rg: 'Son 24 saatte bu aralığın adreslerinden gelenler (web, posta, FTP, cPanel, SSH): kaçı başarılı, hangi sitelere ve hesaplara, banlansa ne kesilir. Günlükler taranır; birkaç saniye sürebilir.', im_q_n: '{0} banlanırsa ne değişir?', im_q_nb: '{0} banlı. Ban işliyor mu?', im_q_nc: '{0} daha geniş bir banın içinde. Son 24 saatte ne geldi?', im_lead_ni: 'Son 24 saatte bu adresten sunucudaki sitelere {0} istek geldi.', im_lead_nr: 'Son 24 saatte bu aralığın adreslerinden sunucudaki sitelere {0} istek geldi.', pv_imp_none_ni: 'Son 24 saatte bu adresten sitelere istek gelmemiş.', pv_imp_none_nr: 'Son 24 saatte bu aralıktan sitelere istek gelmemiş.', im_b_op_tn: 'İzinli servis ve CDN dışındakiler — şu an açık, ban bunları keser', im_b_op_tnb: 'İzinli servis ve CDN dışındakiler', im_v_none_n: 'Son 24 saatte banın keseceği bir istek gelmedi.', im_v_warn_n: 'Aşağıdaki liste isteklerin kimden geldiğini gösterir. Tanınan bir servisse (ödeme, kargo, pazaryeri) banlanmamalı; adreslerini yayımlıyorsa İzinli servislere eklenir.', im_cov_arch: '{0} sitenin boşaltılmış günlüğü arşivden okundu', im_cov_short: '{0} / {1} sitede son 24 saatin tamamı ölçülemedi: en kısa kapsam son {2}', im_cov_h: 'cPanel site günlüğünü istatistik işleminde (yaklaşık günde bir) boşaltıp kullanıcının logs dizinindeki aylık arşive ekler. Ölçüm eksik saatleri arşivden okur; arşiv yoksa ya da doğrulanamıyorsa o site için pencere kısalır.', im_cov_r_noarch: 'günlüğü arşivlenmiyor: kullanıcının logs dizininde arşiv dosyası yok, cPanel boşalttığı saatler okunamıyor', im_cov_r_bad: 'arşiv doğrulanamadı', im_cov_r_owner: 'arşiv başka kullanıcıya ait', im_cov_r_nouser: 'günlüğün sahibi bulunamadı', im_cov_r_nohdr: 'arşiv biçimi tanınmadı', im_cov_r_noprev: 'önceki ayın arşivi yok', im_cov_r_time: 'arşivleri okumaya ayrılan süre yetmedi', pv_imp_hn: 'Banlamadan önce: son 24 saatin web, posta, FTP, cPanel ve SSH günlükleri.', im_aft_none_n: 'Banın konduğu an kayıtlı değil; aşağıdaki sayılar son 24 saatin tamamı.', im_aft_ok_n: 'Ban {0} kondu; o andan sonra sitelere istek gelmedi: ban işliyor.', im_aft_ok24_n: 'Ban {0} kondu; son 24 saatte sitelere istek gelmedi: ban işliyor.', im_aft_grace_n: 'Ban {0} kondu; {1} istek geldi, hepsi ilk 2 dakikada. Ondan sonra istek gelmedi: ban işliyor.', im_aft_bad_n: 'Ban {0} kondu; ilk 2 dakikadan sonra {1} istek geldi ({2} IP, sonuncusu {3}): ban bu istekleri kesmedi. Örnekler aşağıda.', im_aft_bad24_n: 'Ban {0} kondu; son 24 saatte {1} istek banı geçti ({2} IP, sonuncusu {3}). Örnekler aşağıda.', im_aft_h_n: 'İzinli servislerden ve CDN arkasındaki sitelere gelenler dışındaki istekler sayılır. Ban işliyorsa bunlardan sitelere hiç istek gelmez; ölçüm son 24 saatin site günlüklerine bakar.', pd_l: 'Dönem', pd_h: 'Kutulardaki değişim (▲ ▼) ve etkinlik grafiği bu döneme göre.', asc_kind: 'Sağlayıcı', asc_open: 'sağlayıcı kartını açar', asc_none: 'sağlayıcı banı yok', asc_none_h: 'Bu sağlayıcı CSF\'te banlı değil; tek tek IP\'leri ve blokları eklentinin kurallarıyla banlanır.', asc_ban_h: 'Bu sağlayıcının adreslerine eklentinin kuralı uygulanıyor; kuralın kestiği yanında yazar. Yalnız sağlayıcıdan gelen yeni bağlantılar kesilir.', asc_cl: 'bütün banları kiralık liste {0} içinde', asc_cl_h: 'Sağlayıcı banı yok; ihlal eden adreslerinin hepsini etkin bir kiralık liste kapatıyor.', asc_ban: 'Sağlayıcıyı banla…', pv_src_wide: '{1} sınırından geniş {0} aralık alınmadı', pv_src_wide_h: 'Listedeki bu aralıklar çok geniş olduğu için alınmadı: bozuk ya da yanlış bir liste çok sayıda adresi birden açmasın ya da kapatmasın. Sınır kiralık listelerde /10, izinli servislerde /16 (Microsoft 365 /12).', acct_age: 'Günlüklerden {0} okundu.', im_age: 'Liste {0} alındı.', pv_lay_geo: 'ağ verisi indirilemiyor', bk_lay_fail: 'indirilemeyen liste var', asc_rule: 'Kuralı değiştir…', asc_clr: 'Kiralık listenin kuralını değiştir…', asc_hist: 'Sağlayıcı banı kayıtları', asc_rm: 'Sağlayıcı banını kaldır…', s_allows: 'Elle izinler', s_allows_h: 'Panelden verilen izinler: CSF bu adreslere bütün banlardan önce izin verir.', al_left: '{0} kaldı', asc_rm_ok: 'Listeden çıkar', m_asnrm_t: '{0} sağlayıcı banından çıkarılsın mı?', m_asnrm_b: 'Sağlayıcılar sekmesinde listeden çıkarılır; kaydedince kuralı kalkar. Kaydedene kadar hiçbir şey değişmez.', asc_viol: 'İhlaller', asc_ips: 'İhlal eden IP\'ler', kg_groups: 'Aktif banlar\'a git', kg_review: 'Kontrol edilecekler\'e git', ch_go: 'Bu dönemin kayıtlarını Geçmiş\'te göster', ch_clear: 'Süzgeci kaldır (bütün kayıtlar)', st_change: 'Değiştir', ch_flt: '{0} · son {1} gün', sd_s_same: 'sürüyor', k_WATCH_DAYS: 'Genel izleme süresi',
      h_WATCH_DAYS: 'Kalıcı banı eklenti dışında kalkmış blok ve elle yeniden başlatılan izleme bu süreyle izlenir. Geçici blok banı almış blokta süre, onu en son banlayan yolun kendi izleme süresidir (Otomatik ban kuralları tablosu). Otomatik geçici banlanan aralık da aynı biçimde, kendi kuralının izleme süresiyle izlenir.', k_REVIEW_DAYS: 'Listede kalma süresi',
      h_REVIEW_DAYS: 'Kontrol edilecekler listesindeki bir satırın, son kaydından sonra en çok kaç gün kalacağı: şüpheli aralık ve ağlar, atlanan birimler, izinli / yoksayılan / sunucu IP\'si satırları, açık servisler ve ban altında ihlaller. Bu sürede yeni kayıt gelmezse satır kendiliğinden düşer; satırlar bugünkü veriyle yeniden sınandığı için artık geçerli olmayan satır daha önce düşer.', k_LOG_KEEP_DAYS: 'Günlük saklama süresi', h_LOG_KEEP_DAYS: 'Logrotate yoksa günlükte bu kadar günden eski satırlar silinir.', k_EVENTS_DAYS: 'Geçmiş saklama süresi', h_EVENTS_DAYS: 'Banlar, bildirimler, elle işlemler ve ayar değişiklikleri bu kadar gün tutulur. Süren aralık banlarının ve izlenen blokların kayıtları süre dolsa da tutulur (banın sebebi buradan okunur); kısaltınca yalnız kalkmış banların eski kayıtları silinir.', k_RUN_DAYS: 'Tur kayıtları saklama süresi', h_RUN_DAYS: 'Her turun kaydı (süre, liste doluluğu) bu kadar gün tutulur. Özet kartlarının 7 gün önceyle karşılaştırması ve haftalık özetteki tur sayımı buradan okunur; en az 31 gün.', g_keep: 'Kayıt saklama',
      st_csf: 'CSF liste sınırları', st_csf_h: 'Bunlar CSF\'in kendi ayarları; buradan değil CSF\'ten değiştirilir.',
      csf_deny: 'Kalıcı liste (DENY_IP_LIMIT)', csf_temp: 'Geçici liste (DENY_TEMP_IP_LIMIT)', csf_open: 'CSF ayarlarını aç',
      default_v: 'varsayılan {0}', k_IMUNIFY_FAIL_DAYS: 'Imunify360 listesi: alınamazsa bildir', h_IMUNIFY_FAIL_DAYS: 'Imunify360 listesi bu kadar gündür alınamıyorsa seçili kanallarda ve panelde bildirilir; o sürede son alınan liste kullanılır.', ev_imu_fail: 'Imunify360 listesi alınamıyor', evh_imu_fail: 'Imunify360\'ın listeleri bildirim süresinden uzun süredir alınamıyor; son alınan liste kullanılıyor (izin listesi ban kararında okunur).', ev_imu_d: '{0} gündür', stb_imu: '{0} adres', stb_imu_over: '{0} gündür alınamıyor', k_GEO_FAIL_DAYS: 'ASN verisi: alınamazsa bildir', k_OWNER_FAIL_DAYS: 'Sahip bilgisi: alınamazsa bildir', h_OWNER_FAIL_DAYS: 'Sahip bilgisi yenileme süresi dolduktan sonra bu kadar gün yenilenemezse seçili kanallarda ve panelde bildirilir; o sürede eski bilgi kullanılır.', ev_geo_fail: 'ASN verisi yenilenemiyor', evh_geo_fail: 'ASN verisi yenileme süresi dolduğu hâlde bildirim süresinden uzun süredir yenilenemiyor; sağlayıcı banı eski adreslerle çalışıyor.', ev_own_fail: 'Sahip bilgisi yenilenemiyor', evh_own_fail: 'Listelerdeki blokların sahip bilgisi yenileme süresi dolduğu hâlde bildirim süresinden uzun süredir yenilenemiyor; eski bilgi kullanılıyor.', ev_geo_d: 'veri {0} günlük', ev_own_d: '{0} blok', stb_own_over: '{0} bloğun bilgisi yenilenemiyor', stb_lst_over: '{0} liste alınamıyor', more_h: 'Ayrıntı', svcx_on: 'Dosyayı yaz', h_LOOKUP_d: 'Devre dışıysa yeni blokların sahibi sorulmaz (önbellektekiler kullanılır, sahibi bilinmeyen bloklar birlikte sayılır) ve CC_IGNORE, CC_ALLOW ve csf.rignore denetlenmez: bu listelerle korunan bloklar da banlanır.', h_REFRESH_HOUR_d: 'Listeler indirildiği için o tur her zamankinden uzun sürer; Tur süresi grafiğinde o turun ipucunda yazar. Saat seçilmezse listeler son yenilemeden tam gün sayısı kadar sonra, CDN arkasındaki siteler 23 saatte bir yenilenir.', stb_src: 'Kaynak', stb_ref: 'Yenile', stb_fail: 'Alınamazsa bildir', stb_now: 'Şu an', stb_rec: 'Kayıt', stb_keep: 'Sakla', stb_ref_h: 'Kaynak bu kadar sürede bir yeniden alınır.', stb_fail_h: 'İlk başarısız denemeden bu yana bu kadar gün geçtiği hâlde kaynak alınamıyorsa seçili kanallarda ve panelde bildirilir; sorun sürdükçe günde bir yinelenir. O sürede son alınan veri kullanılır.', stb_keep_h: 'Bu süreden eski kayıtlar silinir.', stb_off: 'devre dışı', stb_lists: '{0} liste', stb_last: 'son yenileme {0}', stb_never: 'henüz yenilenmedi', stb_own: '{0} blok önbellekte', stb_own_r: 'Sahip bilgisi', stb_imu_r: 'Imunify360 listesi', stb_ev_r: 'Geçmiş (olaylar)', stb_run_r: 'Tur kayıtları', stb_bl_r: 'Ban geçmişi', stb_log_r: 'Günlük dosyası', stb_ev_now: '{0} olay · en eskisi {1} · {2}', stb_run_now: '{0} kayıt · en eskisi {1}', stb_bl_now: '{0} kayıt · en eskisi {1} · {2} ban sürüyor · {3}', stb_rf_lead: 'Her kaynak kendi satırında: ne sıklıkla yenilenir, alınamazsa ne zaman bildirilir, şu an ne durumda.', stb_keep_lead: 'Her kaydın saklama süresi ve bugünkü boyutu aynı satırda.', how_h: 'Nasıl işler', stb_how_lst: 'Yenileme süresi dolunca listeler indirilir (yenileme saati ayarlıysa o saatten sonraki ilk turda). İnemeyen liste saatte bir yeniden denenir; bu sürede son indirilen liste kullanılır. Bir liste ilk hatasından bu yana bildirim süresinden uzun süredir inemiyorsa bildirilir.', stb_how_own: 'Bir bloğun sahip bilgisi bu süreden eskiyse yeniden sorulur: her turda en çok {0} blok, Sahip sorgusu tablosundaki kaynak sırasıyla. O sürede eski bilgi gösterilir. Bir blok, sorulduğu hâlde bildirim süresinden uzun süredir yenilenemiyorsa bildirilir.', stb_how_imu: 'Liste turun sonunda imunify360-agent\'tan alınır; süre dolmadıysa o tur alınmaz. Alınamazsa önceki liste kalır ve saatte bir yeniden denenir (yenileme süresi daha kısaysa o sürede). İlk hatadan bu yana bildirim süresi geçtiyse bildirilir.', stb_how_cdn: 'Yenileme süresi dolunca siteler yeniden taranır (yenileme saati ayarlıysa o saatten sonraki ilk turda). Tarama olmazsa saatte bir yeniden denenir; bu sürede önceki sonuç kullanılır. İlk başarısız taramadan bu yana bildirim süresi geçtiyse bildirilir.', stb_how_bkl: 'Listeleri lfd indirir: süresi csf.blocklists\'te her listenin kendi satırında yazar, eklentinin ayarı değildir. İndiremezse lfd 5 dakikada bir yeniden dener (Spamhaus listelerinde 2 saatte bir); o sürede eski liste kullanılır. Eklenti her turda dosyanın yaşına bakar: süresi dolduğu hâlde yenilenmemişse ya da dosya yoksa / boşsa, o andan bu yana bildirim süresi geçince her seçili kanalda bildirir; sorun sürdükçe günde bir yinelenir, düzelince bir kez bildirilir.', stb_how_ev: 'Her turda denetlenir: süreden bir günden fazla eski olay varsa dosya kırpılır (en çok günde bir). Şu an duran bir banın ya da izlemenin olayları süreden bağımsız kalır. Olay kaydı başlamadan önceki işler (eklentinin günlüğünden bir kez çıkarılan, en çok 1000 kayıt) bu süreye bağlı değildir.', stb_how_run: 'Tur kayıtları olaylarla aynı dosyada, kendi süresiyle kırpılır. 30 günlük grafik ve haftalık özet bunlardan okunur; bu yüzden en az 31 gün.', stb_how_bl: 'Her turda güncellenir: bu süreden önce biten banlar silinir, süren banlar kalır. Ban kurallarında daha uzun bir kalıcı tekil dönemi varsa o kadar tutulur.', stb_how_log: 'Sunucuda logrotate yokken kullanılır: her turda bu süreden eski satırlar silinir.', stb_how_cymru: 'Her blok için bir DNS sorgusu (seçilen çözücüye; boşsa sunucunun çözücüsüne). Sorgu başına en çok DNS zaman aşımı kadar beklenir, yinelenmez. Bir turda art arda 3 hata olursa kaynak o tur kapanır ve sorular sıradakine gider; sonraki turda yeniden denenir.', stb_how_ripestat: 'Her blok için bir HTTPS isteği. İstek başına en çok DNS zaman aşımı + 3 saniye beklenir, yinelenmez. Bir turda art arda 3 hata olursa kaynak o tur kapanır ve sorular sıradakine gider; sonraki turda yeniden denenir.', stb_how_local: 'Her blok için sunucudaki dizinde bir arama; ağa çıkılmaz, beklenmez. Veri henüz indirilmediyse ya da perl yoksa kaynak atlanır ve sorular sıradakine gider. Verinin yenilenmesi Yenileme tablosunun «Ağ verisi» satırında.', g_rf: 'Yenileme', g_svcx: 'Birleşik servis dosyası', svcx_file: 'Dosya', svcx_state: 'Durum', cron_none_h: 'Sunucuda eklentinin cron satırı yok: turlar kendiliğinden çalışmıyor. Bir sıklık seçip kaydedince satır kurulur.', range_v: '{0}–{1} arası bir tam sayı', mail_bad: 'Geçerli bir e-posta adresi gerekli.',
      rule_dnd: 'Silinmez ban eşiği, kalıcı ban eşiğinden küçük olamaz.', dirty_n: '{0} değişiklik kaydedilmedi', sv_wait: 'Kaydediliyor…', discard: 'Vazgeç',
      try_save: 'Kaydetmeden önce dene', save: 'Kaydet', m_save_t: 'Ayarlar kaydedilsin mi?', m_save_b: 'Şu değişiklikler kaydedilecek (önceki ayar yedeklenir). Sağlayıcı ayarları hemen, diğerleri bir sonraki turda uygulanır:',
      m_try_t: 'Yeni eşiklerle deneme turu', m_try_b: 'Kaydedilmemiş ayarlarla; hiçbir şey değişmez.',
      auto: 'otomatik', focus_gone: '{0} artık listede değil; güncel durumu gösteriliyor.',
      new_badge: 'Son ziyaretten beri yeni', new_rec: 'Son ziyaretten beri yeni kayıt ({0}); İşaretlendi sütunu satırın kendi zamanını gösterir.', actions: 'İşlemler', overdue: 'Tur gecikti · son tur {0} (beklenen aralık {1})',
      since_visit: 'Son ziyaretten beri ({0}):', sn_add: '{0} blok / aralık banı', sn_temp: '{0} geçici blok / aralık banı', sn_warn: '{0} şüpheli birim',
      sn_skip: '{0} atlanan birim', sn_fail: '{0} sorun', sn_aviol: '{0} izinli IP\'den ihlal kaydı', sn_po: '{0} açık servis kaydı', sn_ub: '{0} ban altında ihlal kaydı', sn_gone: '{0} eklenti dışında kaldırılan blok banı', show_new: 'Göster', e_new: 'Son ziyaretten beri', ch_total: '{0} olay', ch_title_n: 'Son {0} gün', ch_d: '{0} gün', sb_ok: 'Koruma çalışıyor', sb_run: 'Tur çalışıyor', sb_late: 'Turlar zamanında çalışmıyor', sb_every: 'Cron her {0}', sb_24: 'son 24 saatte {0}/{1} tur', sb_none: 'henüz tur yok', sb_last: 'Son tur', sb_dur: 'Tur süresi', sb_avg: 'ort. {0}', sb_next: 'Sıradaki', sb_now: 'şimdi', sb_spark: 'Son {0} turun süresi', rj_svc: 'izinli servis listeleri', rj_cloud: 'kiralık listeler', rj_cdn: 'CDN arkasındaki siteler', rj_imu: 'Imunify360 listesi (imunify360-agent)', rj_geo: 'ASN verisi', rj_ripe: 'sağlayıcı listesi tamamlaması (RIPEstat)', rj_net: 'ağ verisi', k_ASN_RIPE: 'Sağlayıcı listesini RIPEstat ile tamamla', pv_geo_ris: 'Sağlayıcı listeleri ağ verisindeki duyurulan aralıklardan kurulur; veri {0} indirildi.', stb_net_r: 'Ağ verisi', stb_net: '{0} kayıt · son indirme {1}', stb_net_over: '{0} gündür indirilemiyor: {1}', stb_net_bad: 'indirilemeyen: {0}', stb_net_none: 'dosya seçilmedi', stb_how_net: 'Seçilen dosyalar (duyurulan aralıklar, tahsis kayıtları, AS adları) yenileme süresi dolunca indirilir: yenileme saati ayarlıysa o saatten sonraki ilk turda. İndirilemeyen dosya saatte bir yeniden denenir; o arada eldeki veri kullanılır. Bildirim süresi ilk başarısız denemeden sayılır.', net_f_ris: 'Duyurulan aralıklar', net_f_ris6: 'Duyurulan aralıklar (IPv6)', net_f_nro: 'Tahsis kayıtları', net_f_names: 'AS adları', k_NET_REFRESH_DAYS: 'Ağ verisi yenileme süresi', h_NET_REFRESH_DAYS: 'Duyurulan aralıklar, tahsis kayıtları ve AS adları bu kadar günde bir yeniden indirilir.', k_NET_FAIL_DAYS: 'Ağ verisi bildirim süresi', h_NET_FAIL_DAYS: 'Bir dosya bu kadar gündür indirilemiyorsa bildirilir.', k_NET_RIS_PEERS: 'Duyuru eşiği (gözlem noktası)', h_NET_RIS_PEERS: 'Bir aralık en az bu kadar gözlem noktasında (RIPE RIS eşi) görülüyorsa duyurulmuş sayılır; daha az görülen dar aralık sayılmaz, adres onu kapsayan aralığa düşer. Değişiklik sonraki indirmede uygulanır.', k_NET_FILES: 'İndirilen ağ verisi', h_NET_FILES: 'Duyurulan aralıklar: adresin sağlayıcısı ve duyurulan aralığı; sağlayıcı ban listeleri bundan kurulur. Duyurulan aralıklar (IPv6): sağlayıcı listelerinin IPv6 ikizi. Tahsis kayıtları: kayıt kurumu, ülke ve tahsis tarihi. AS adları: sağlayıcının adı. Seçilmeyen dosya indirilmez, eldeki dizini silinir.', k_ASN_RIPE_DAYS: 'Sağlayıcı listesi tamamlaması: yenile', k_ASN_RIPE_FAIL_DAYS: 'Sağlayıcı listesi tamamlaması: alınamazsa bildir', rj_bkl: 'CSF blok listeleri (yoklama)', rj_done: '{0} yenilendi', rj_fail: '{0} indirilemedi (önceki liste korundu)', rj_part: '{0}: {1}/{2} yenilendi, {3} indirilemedi', rj_csfr: 'csf -r {0}× ({1})', rj_csfr_t: 'csf -r {0}× (izinli servis aracı)', rj_lfd: 'lfd yeniden başlatıldı', rs_long: 'uzun süren adımlar: {0}', rs_start: 'başlangıç (listelerin okunması)', rs_plim: 'kalıcı liste denetimi', rs_tlim: 'geçici liste denetimi', rs_enforce: 'güvenlik duvarı denetimi ve kuralların bakımı', rs_b24: 'blok banları', rs_tread: 'geçici banların okunması', rs_t24: 'geçici blok banları', rs_w16: 'şüpheli ağ (bildirim metni, IP sorguları)', rs_aviol: 'izinli IP ihlalleri ve açık servisler', rs_skip: 'atlanan birimler', rs_expire: 'eski blok temizliği', rs_health: 'sağlık denetimi', rs_notify: 'bildirim gönderimi (e-posta, Slack)', rs_counter: 'sayaç ve günlük bakımı', rs_enrich: 'sahip ve Imunify sorguları', rs_other: 'diğer', pg_prev: 'Önceki sayfa', pg_next: 'Sonraki sayfa', dirty_leave: '{0} değişiklik kaydedilmedi', dirty_leave_b: 'Sekme değiştirilirse kaydedilmemiş değişiklikler kaybolur. Kalıp Kaydet ile saklanabilir ya da vazgeçip devam edilebilir.', dirty_go: 'Kaydetmeden geç', conn_net: 'Sunucuya ulaşılamıyor; gösterilenler {0} alındı. Yeniden deneniyor…', conn_session: 'Oturumun süresi doldu.', ver_stale: 'Eklenti v{0} sürümüne güncellendi; bu sayfa v{1} dosyalarıyla açık. Yeni sürümün ekranı için sayfayı yenile.', upd_busy: 'Bir güncelleme zaten çalışıyor.', sec: '{0} sn', lk_recent: 'Son bakılanlar',
      ch_add: 'Blok / aralık banı', ch_promote: 'Kalıcıya alındı', ch_temp: 'Geçici blok / aralık banı', ch_warn: 'Şüpheli birim', ch_skip: 'Atlandı',
      ch_empty: 'Son {0} günde kayıt yok; grafik olay kaydı biriktikçe dolacak.', ipcard: 'IP kartı', col_owner: 'Sahip', col_since: 'Başlangıç', col_left: 'Kalan izleme', left_short: '{0} kaldı',
      col_singles: 'Tekil', col_added: 'Eklendi', sort_by: 'Sırala', of_n: '{0}–{1} / {2}', of_n_more: '{0}–{1} / {2}+', s_asn: 'En çok engellenen sağlayıcılar', s_asn_ban: 'Banlı sağlayıcılar',
      s_asn_h: 'lfd\'nin sayılan dönemdeki kalıcı tekil banları (süresi dolan geçici banlar dahil) ve eklentinin blok banları, sağlayıcıya göre (sahibi sorgulanmış {0} bloktan sayılır)', p_g: '{0} blok', p_t: '{0} tekil ban', p_bn: '{0} blok',
      at_atk: 'İhlaller', at_blk: 'Elle / başka araçla', blk_h: 'csf.deny\'ye eklenti dışında eklenmiş aralıklar (elle ya da başka bir araçla eklenen), sağlayıcıya göre. Bu aralıklar zaten banlı; sağlayıcının geri kalanı açık.',
      blk_empty: 'csf.deny\'de CSF Auto-Group\'un eklemediği aralık yok (ya da sahipleri henüz bilinmiyor).',
      im_h: 'Imunify360\'ın bu sunucuda kendi engellediği IP\'ler (merkezi liste değil), sağlayıcıya göre; sahibi sorgulanmış {1} / {0} IP\'den sayılır. Imunify360\'ın listesi değiştirilmez.',
      im_n: '{0} IP', im_empty: 'Imunify360 yerel kara listesi boş.', asn_pban: 'Kuralın açık bıraktığı servislere ihlal sürüyor.', asn_pban_h: 'Bu sağlayıcının kuralı her şeyi kesmiyor; burada sayılan ihlaller kuralın açık bıraktığı servislere. Sürerse kurala o servisler eklenir ya da her şey kesilir.',
      asn_hint: 'Sağlayıcı banı önerisi', asn_filling: 'Sahip bilgileri toplanıyor; her turda bir bölümü sorgulanır.',
      asn_nolookup: 'Sahip sorgusu devre dışı (Ayarlar → Kaynaklar ve yenileme).', m_asn_t: 'AS{0} sağlayıcısını toptan banlamak',
      m_asn_b: '{1} sağlayıcısında {0} ayrı blok banı var (eklentinin kendiliğinden ve elle koyduğu). İhlal sürekli bu sağlayıcıdan geliyorsa sağlayıcının (ASN) tamamını banlamak, blokları tek tek banlamaktan daha kalıcı olur.',
      m_asn_w: 'Bu, o sağlayıcıdaki meşru kullanıcıları da (ör. orada çalışan ödeme ya da izleme servislerini) engelleyebilir. Önce etkisi ölçülmeli; adreslerini yayımlayan servisler İzinli servislerden açık tutulabilir.',
      m_asn_s: 'Sağlayıcılar sekmesinde listeye eklenir ve son 24 saatte bu sağlayıcıdan sitelere gelen istekler ölçülür. Kaydedene kadar hiçbir şey uygulanmaz.',
      st_digest: 'Haftalık özet',
      st_digest_h: 'İçeriği: yeni blok banları, en çok engellenen sağlayıcılar, izlemesi bitecek bloklar.',
      st_digest_day: 'Gönderim günü', d1: 'Pzt', d2: 'Sal', d3: 'Çar', d4: 'Per', d5: 'Cum', d6: 'Cmt', d7: 'Paz',
      digest_prev: 'Özeti önizle', m_digest_t: 'Haftalık özet önizlemesi', ev_digest: 'Haftalık özet'
    },
    en: {
     
      dry: 'Dry run', dry_h: 'Shows a run\'s ban and notification decisions without changing anything. List refreshes and applying the provider and rented-server bans are skipped in a dry run; the Needs review notices (allowed-IP violations, open services, violations under a ban) are shown but not written to History.', sb_last_h: 'Run: each time the plugin scans the bans and acts on them (on a cron schedule).', sb_fetched: 'Status data fetched at {0}.', sb_updating: 'updating…', run: 'Run now', run_log: 'Run output',
      upd_avail: '<b>Update available:</b> v{0} → v{1}', upd_commits: '{0} changes', upd_show: 'View changes', upd_hide: 'Hide',
      upd_apply: 'Update', upd_dirty: 'The server copy has local changes; update over SSH. Run git status in the install folder to see what changed.',
      upd_diverged: 'The server copy has diverged from GitHub; update over SSH. Run git status in the install folder to see the state.',
      k_perm: 'Permanent list', k_temp: 'Temp list', k_groups: 'Active bans', k_review: 'Needs review',
      k_lines: '{0} / {1} lines', k_nolimit: 'no limit set', k_dnd: '{0} marked do not delete', k_review_m: 'the list holds the last {0} days', k_rv_win: '{1} flagged {0}', k_rv_prev: 'Flagged in the {0} days before: {1}',
      s_review: 'Needs review', s_review_h: 'What the plugin did not ban on its own and leaves for a decision. Ban or mute it from the row\'s ⋯ menu; the row types are in the Glossary.',
      s_groups: 'Active bans', s_events: 'Recent actions', s_lookup: 'Look up an IP', s_pending: 'Watched',
      s_pending_h: 'Blocks that got a temp block ban, or whose permanent ban was removed outside the plugin; and ranges the plugin temp-banned automatically.', s_ignored: 'Muted', 
      lookup_ph: '1.2.3.4 or 1.2.3.0/24', lookup_btn: 'Look up', lookup_hint: 'Hostname, owner (ASN), announced range, registry and status in the CSF lists. A range (e.g. 1.2.3.0/24) opens the range card. For an IPv6 address only its state in the CSF lists is shown.',
      f_all: 'All', f_perm: 'Permanent', f_dnd: 'Do not delete', f_temp: 'Temp', f_manual: 'Manual', g_search: 'CIDR, AS or org', asn_search: 'AS, name or country', ev_search: 'IP, range, AS or owner', ev_searching: 'Searching the whole event log…', ev_q_err: 'The search failed ({0}).',
      e_all: 'All', e_bans: 'Bans', e_warn: 'Suspicious units', e_skip: 'Skipped', e_aviol: 'Allowed-IP violations', e_po: 'Open service', e_ub: 'Violation under a ban', e_manual: 'Manual', e_clean: 'Cleanup', e_health: 'Problems', cf_all: 'All', cf_config: 'Settings changes', cf_test_mail: 'Test emails', cf_test_slack: 'Test Slack messages', cf_digest: 'Weekly summaries',
      ev_add24: 'Block ban', ev_lfd_netblock: 'lfd network ban', evh_lfd_netblock: 'lfd network ban: lfd itself banned the block permanently through CSF\'s LF_NETBLOCK setting (more than a set number of bans in the block within a short time). Not a plugin ban; the IPs are the last lfd bans in that block.', ev_promote: 'Made permanent', ev_promote_r: 'Made permanent', u_b24: 'block (/24)', u_pfx: 'announced range', u_n16: 'network (/16)', u_wid: 'wide network', ev_path: 'counted by: {0}', ev_rk: 'temp ban no. {0} while watched', ev_nb_self: 'no automatic ban: it contains the server\'s own IP ({0})', ev_nb_wl: 'no automatic ban: it would cut an allowed address ({0})', ev_nb_fail: 'no automatic ban: the csf command failed', banwid: 'Ban wide network ({0})', banwid_h: 'A fixed-size network regardless of owner: {0} addresses; it spans several networks (/16).', banpfx_hw: 'The range its owner announces on the internet: {0} addresses; it spans several networks (/16).', lv_wid: 'Wide network', wr_rng0: 'A watch record; if the unit is temp-banned automatically again, the repeat setting under Ban rules applies.', wr_rng_off: 'The rule that banned it ({0}) no longer temp-bans automatically: it will not be banned again by itself while watched.', wr_rng_never: 'Its rule ({0}): being temp-banned automatically again while watched never makes it permanent.', wr_rng_n: 'Its rule ({0}): at automatic temp ban no. {1} while watched it is banned permanently{2} ({3} so far).', kind_perm_h_r: 'Permanent range ban — {0}: added by the automatic ban setting under Settings → Ban rules.', kind_temp_h_r: 'Temp range ban — {0}: lifted when it expires and the unit is watched; if it is temp-banned automatically again while watched, the repeat setting under Ban rules may make it permanent.', kind_promoted_h_r: 'Made permanent — {0}: while watched it was temp-banned automatically again as many times as the repeat count under Ban rules; it was banned permanently.', evh_promote_r: 'Made permanent — {0}: while watched it was temp-banned automatically again as many times as the repeat count under Settings → Ban rules; it was banned permanently.', ev_temp24: 'Temp block ban', ev_skip_wl: 'Skipped', ev_allow_viol: 'Violation from allowed IP', av_d: '{0} · {1} times in the last 24 hours', ev_part_open: 'Open service', ev_under_ban: 'Violation under a ban', ub_d: '{0} · {1} new IPs', ub_n: 'Closed by: {0} · in force since {1}', ub_csfr0: 'csf -r was running when {0} of these IPs were banned (the firewall is open briefly while rules reload)', ub_csfr: '{0} IPs: CSF was reloaded in the {1} min before their ban (last at {2}); the firewall is open for a few seconds while it reloads', ub_csfr_cl: '; the rented-server rule cuts new connections only, so a connection opened meanwhile stays up', ub_cdn: '{0} IPs: the site they hit is behind a CDN: {1}; the firewall sees the CDN, not the visitor, so the ban cannot cut these requests', ub_k_ban: 'range ban {0}', ub_k_temp: 'temporary range ban {0}', ub_k_part: 'partial ban {0}', ub_k_asn: 'provider ban {0}', ub_k_cc: 'country ban {0}', ub_k_cl: 'rented-server list {0}', ub_k_bk: 'blocklist {0}', po_d: '{0} · {1} IPs hit the open services since the ban', ev_warn16: 'Suspicious network',
      ev_warn16t: 'Suspicious network', ev_clean_temp: 'Temp ban removed', clean_d: 'already in the permanent list (single or inside a block ban)', ev_manual_ban: 'Manual ban', ev_manual_ban_p: 'Manual partial ban', ev_manual_ban_t: 'Manual temp ban', ev_manual_unban: 'Ban removed',
      ev_manual_forget: 'Unwatched', ev_manual_ignore: 'Muted', ev_manual_unignore: 'Unmuted',
      kind_perm: 'permanent', m_asn_how: 'The provider is added to the provider ban with this rule: {0}; other connections stay open. The rule is changed from the provider\'s line on the Providers tab.', m_asn_layer: 'Provider ban is off right now; saving applies the other {0} providers in the list again too.', m_svcadd_t: 'Add {0} to the allowed services?', m_svcadd_b: 'The IP is added to the allowed services: CSF lets it through on every port, before every ban. Add it only if it really is a service address (payment notice, webhook).', m_svcadd_layer: 'Allowed services are off right now; saving turns the selected ready-made service lists on too.', pv_cov_csfr: 'CSF is reloaded each time a permanent or partial ban is removed ({0} times): for a few seconds each time, no ban works.', m_exc_b_r: 'This range ({1} addresses) is in the {0} list, so no ban cuts it right now. Once excluded, every address in the range loses the allow and bans start cutting them.', ld_ip: 'IPs', ld_now: 'banned right now', ld_dnd_n: 'if this many permanent single bans when banned', ld_watch_n: 'restarts with every new ban', ld_off_dep: 'Not used with the current choice', rl_B24: 'Block (/24)', rl_PFX: 'Announced range', rl_N16: 'Network (/16)', rl_WID: 'Wide network', rl_chg: 'unsaved change', rl_h_B24: 'When single bans pile up in a block (/24), the block is banned. Singles whose service is already closed (provider or country ban, rented-server list, partial ban) and singles whose ban does not work (allowed) do not count.', rl_h_PFX: 'An announced range is a network its owner announces on the internet as one piece: wider than a block, narrower than a network (/16). The range comes from the owner cache; with owner lookups off new blocks are not looked up. Banned blocks count as sub-units, their singles do not.', rl_h_N16: 'In a network (/16) the single bans of the same owner are counted; bans of different owners are not added together. A sub-unit is the announced range, or the block when the range is not known. The singles of an announced range that reached its own threshold are not counted again here.', rl_h_WID: 'A wide network is a fixed-size address space wider than a /16; its owner is not looked at. It is for one region of a provider, or for several providers sharing a region (for a whole provider use the Providers tab). The singles of units that reached their threshold at the levels below are not counted again here.', rp_PERM: 'Permanent single bans', rp_SAME: 'Temp bans at the same time', rp_SLOW: 'Spread-out temp bans', rp_ALL: 'Single bans of any kind', rp_h_PERM: 'Counts single IPs banned permanently within the counted period.', rp_h_SAME: 'Counts single temp bans running at the same time.', rp_h_SLOW: 'Counts single IPs temp-banned within the counted period; they need not overlap.', rp_h_ALL: 'Counts permanent and temp single bans together: catches a mix that reaches no other path\'s threshold on its own.', sm_if: 'If it were on:', dsel_turn: 'every run ({0} apart)', ld_lfdperm: 'In csf.conf lfd bans failed logins permanently (LF_TRIGGER_PERM or the services\' LF_*_PERM is 1): the same-time and spread-out paths see no temp single bans from failed logins, only bans that enter the temp list another way.', ld_denyold: 'csf.deny is full or nearly full ({0} / {1}) and its oldest dated single ban is from {2}: CSF removes the oldest lines when the list is full, so the counted period is in effect {3}.', x_ge: 'Must be at least {0}{1}.', x_gt: 'Must be greater than {0}{1}.', x_le: 'Can be at most {0} ({1}).', x_dur: 'The temp ban duration ({0}) must be shorter than the watch period ({1}: {2}).', xr_all: 'If lower, the any-kind path always acts first and the other path\'s rule never applies to these units.', xr_slow: 'If lower, the spread-out path always acts first and the same-time path\'s rule never applies.', xr_rep: 'A second ban only comes after the first one ends; if the watch has expired by then, making it permanent never happens.', xr_sub1: 'With a single sub-unit, an automatic ban bans the whole unit for violations that fit in one block.', xr_subw: 'A unit this wide has no more sub-units; the rule can never match.', xr_evwin: 'The new-single check reads the event log; if the log is kept shorter than the period, the same old single bans ban the unit again.', rf_ON: 'State', rf_N: 'Threshold', rf_N_s: 'how many different IPs', rf_SUB: 'From at least', rf_SUB_s: 'how many separate places', rf_WIN: 'Counted period', rf_WIN_s: 'bans within', rf_ACT: 'When reached', rf_BAN: 'Kind of ban', rf_DUR: 'Temp ban duration', rf_WATCH: 'Watch period', rf_REP: 'If it repeats while watched', rf_DND: 'Do not delete mark', rf_DNDN: 'Do not delete at', ld_su_PFX: 'blocks', ld_su_N16: 'sub-units', ld_su_WID: 'networks', rh_ON: 'While off, this path is not counted at this level; its settings are kept.', rh_N: 'The rule fires when the number of different IPs this path counts reaches this threshold.', rh_N_PERM: 'The number of different IPs banned permanently within the counted period.', rh_N_SAME: 'The number of different IPs temp-banned at the same time; bans that started and ended between two runs count too.', rh_N_SLOW: 'The number of different IPs temp-banned within the counted period, even if never at the same time.', rh_N_ALL: 'Permanent singles (within the counted period) and singles temp-banned right now are counted together; each IP once.', rh_SUB: 'The single bans must come from at least this many different sub-units; a pile-up in one sub-unit is the job of the level below.', rh_WIN_PERM: 'A permanent single ban whose date in csf.deny is older than this period does not count on this path (it stays banned in CSF); a line without a date counts. Each level and path uses its own period; the provider ranking and the ban history retention use the longest one.', rh_WIN_ALL: 'Permanent single bans older than this period do not count on this path (they stay banned in CSF); temporary bans always count.', rh_WIN_SLOW: 'Different IPs temp-banned within this time count even if never at the same time.', rh_WIN_SLOW_B24: 'Different IPs temp-banned within this time count even if never at the same time; bans before the block\'s last decision (ban, removal) do not.', rh_ACT: 'Report: the unit goes to Needs review and to the notifications, the decision is made by hand. Ban automatically: the unit is banned; when it contains one of the server\'s own addresses or its ban would cut an allowed address, it is reported instead.', rh_BAN: 'A temp ban ends on its own; the unit is banned again only once a new single ban arrives. A permanent ban stays until it is removed by hand (or, with old-ban removal on, until it is old enough).', rh_BAN_SLOW: 'A temp ban ends on its own; the unit is banned again only once as many new IPs as the threshold have been temp-banned since its last decision (ban, removal). A permanent ban stays until it is removed by hand (or, with old-ban removal on, until it is old enough).', rh_DUR: 'How long the temp ban lasts; CSF removes it when it is up. Same as CSF: the time lfd temp-bans a single IP for (LF_TRIGGER_PERM while LF_TRIGGER is on). The watch period does not depend on it.', rh_WATCH: 'A unit temp-banned automatically through this path is watched for this long (it stays in the Watched list). Every new automatic temp ban restarts the watch; the period is that of the path that temp-banned the unit last.', rh_REP: 'Which automatic temp ban of the unit, while it is watched, makes it permanent (whichever path banned it); with "never" it stays temp while watched too. A manual removal does not reset the count, Stop watching does.', rh_DND: 'A unit banned permanently through this path (directly, or made permanent while watched) gets the "do not delete" mark: it is not deleted when CSF\'s permanent list fills up, and old-ban removal does not remove it. When not marked, old-ban removal (if on) removes it too once it is old enough.', sm_u_w: 'Watch period {0}; {1}', m_forget_r: 'The range is treated like any unwatched range: its next automatic temp ban counts as the first, the repeat count starts over.', col_unit: 'Block / range', rh_DNDN: 'With the permanent kind of ban: when this many permanent single bans are there as the block is banned permanently, the ban gets the "do not delete" mark; a watched block always does.', sm_off: 'Off.', sm_none: 'No rule is on at this level: nothing is reported or banned.', sm_u_PFX: 'When {2} from at least {1} different blocks pile up in an announced range, the range is {3}.', sm_u_B24: 'When {2} pile up in a block, the block is {3}.', sm_u_N16: 'When {2} of the same owner from at least {1} different sub-units pile up in a network (/16), the network is {3}.', sm_u_WID: 'When {2} from at least {1} different networks pile up in a wide network, the wide network is {3}.', sm_k_ALL: '{0} single bans (permanent and temp together)', sm_k_PERM: '{0} permanent single bans', sm_k_SAME: '{0} single bans temp-banned at the same time', sm_k_SLOW: '{0} temp single bans, even if never at the same time,', sm_win: '(within the last {0})', sm_r_warn: 'reported', sm_r_perm: 'banned permanently{0}', sm_r_dndn: '; with {0} permanent single bans at that moment (or when the block is watched) it is also marked do not delete', sm_r_temp: 'temp-banned for {0}', act_warn: 'Report', act_ban: 'Ban automatically', rb_temp: 'Temp', rb_perm: 'Permanent', rb_w: 'An automatic ban closes the whole unit that reached the threshold (up to {0} addresses; wide units may include home and mobile lines). A unit that contains one of the server\'s own addresses, or whose ban would cut an allowed address, is not banned; it is reported. The single bans inside stay.', k_RULE_WID_BITS: 'Size of a wide network', h_RULE_WID_BITS: 'Wide networks are counted and banned at this size. With automatic bans on, this sets how many addresses one rule can close.', ev_warnwid: 'Suspicious wide network', ev_warnb24: 'Suspicious block', evh_warnwid: 'Suspicious wide network: single bans piled up across several networks of a wide network (its size is chosen in Ban rules). The wide network was not banned; worth a look.', evh_warnb24: 'Suspicious block: the single-ban threshold was reached in the block (/24). Because that path is set to "Report" under Settings → Ban rules (or the ban could not be placed), the block was not banned; worth a look.', off_v: 'off', sm_rep: 'at ban {0} while watched it is banned permanently{1}.', sm_rep0: 'repeating while watched never makes it permanent.', sm_dnd: ' and marked do not delete', dnd_1: 'marked', dnd_0: 'not marked', kind_lfdnet: 'lfd network ban', kind_ext: 'external', m_unban_note: 'Line note: {0}', kind_ext_h: 'External line: a range ban in CSF that the plugin did not place (added by hand or by another tool). The plugin does not change this line; it only shows it and removes it when asked.', f_ext: 'External', under_clw: 'in a rented-server list · {0}', under_clw_h: 'The {0} list covers this range but only blocks: {1}. This ban blocks everything; if it is removed, the ports the list leaves open open up for this range.', under_asnw: 'in a provider ban · {0}', under_asnw_h: 'The {0} provider ban covers this range but only blocks: {1}. This ban blocks everything; if it is removed, the ports the provider ban leaves open open up for this range.', kind_lfdnet_h: 'lfd network ban: lfd added it itself through CSF\'s LF_NETBLOCK setting (several bans in a block within a short time). Always permanent; not a plugin ban.', nb_h: 'lfd\'s network ban (LF_NETBLOCK)', k_CSF_NETBLOCK: 'lfd network ban', nb_d: 'When lfd sees more than {1} bans in a block ({0}) within {2}, it always bans the block permanently; it counts repeat bans of the same IP too, and also bans a block with an allowed IP or this server\'s own address inside.', nb_rec: 'Turning it off is recommended: the plugin does the same job counting different IPs, with a temp ban first, keeping allowed IPs through and catching spread-out temp bans too. With both on, lfd\'s permanent ban overrides the plugin\'s temp decision, and lfd\'s counter stays even when the plugin lifts a block. Saving changes the LF_NETBLOCK line in csf.conf and restarts lfd; it is written to the settings history.', nb_off_mine: 'Turned off by the plugin; it can be turned back on here.', nb_ro: 'csf.conf is not writable', nb_hand: 'The plugin only turns back on what it turned off', nb_lfdr: 'Changing lfd\'s network ban changes the LF_NETBLOCK line in csf.conf and restarts lfd.', m_ub_nb: 'lfd\'s network ban is on: lfd keeps {0} bans for this block within {2}; when the count goes over {1}, it bans the block permanently. Removing the ban does not clear that counter.', kind_promoted: 'made permanent', kind_temp: 'temp', kind_manual: 'manual', kind_perm_h: 'Permanent block ban: added by the settings under Settings → Ban rules once enough single bans (single IPs) had piled up in the block.', kind_promoted_h: 'Made permanent: while the block was watched (after a temp block ban, or after its permanent ban was removed outside the plugin), its temp block bans reached the count under Settings → Ban rules; it was banned permanently.', kind_temp_h: 'Temp block ban: lifted when it expires and the block is watched; if it repeats within the watch period, or permanent single bans pile up in it, it becomes permanent on the terms under Settings → Ban rules.', kind_manual_h: 'Manual: added from the plugin.', g_hit: 'last attempt: {0} (the ban dropped it)', kind_dnd_h: 'do not delete: CSF keeps this ban even when the list is full.', evh_add24: 'Block ban: enough single bans piled up in the block (/24) and, by the settings under Settings → Ban rules, it was banned permanently. The single bans stay (bans before 1.15.175 removed them).', evh_promote: 'Made permanent: the watched block was temp-banned again within the watch period as many times as set under Settings → Ban rules; the block was banned permanently.', evh_temp24: 'Temp block ban: enough single bans piled up in the block and it was temp-banned (for the time set under Settings → Ban rules) and put on watch.', evh_skip_wl: 'Skipped: reached the ban threshold but overlaps an allow list entry or this server\'s own address, so it was not banned.', evh_under_ban: 'Violation under a ban: lfd banned these IPs later although a ban (range ban, partial ban, provider / country ban or rented-server list) already closed the service they hit. They do not count towards the block and network thresholds; the record is written once per ban per day, with new IPs only. Details: Glossary.', evh_part_open: 'Open service: the range\'s partial ban closes only the chosen services; since it went in, as many IPs as the block or network threshold hit the services left open. The review row goes when the range is banned or the count falls below the threshold; this record stays (one per range per day).', evh_allow_viol: 'Violation from allowed IP: attempts from an allowed, ignored or server-own address reached lfd\'s ban threshold; lfd did not ban it or the ban did not apply. lfd does not count an ignored address; the plugin applies the same threshold (CSF\'s LF_TRIGGER or the service\'s LF_ setting, within LF_INTERVAL), and attempts below it open no record. The review row goes when the review period ends; this record stays (one per IP per day).', evh_warn16: 'Suspicious network: single bans (permanent and temp) piled up across several blocks of the network (/16). The network was not banned; worth a look.', evh_warn16t: 'Suspicious network: temp single bans piled up across several blocks of the network (/16). The network was not banned; worth a look.', evh_warnpfx: 'Suspicious range: single bans (permanent and temp) piled up across several blocks of an announced range. An announced range is a network its owner announces on the internet as one piece; those wider than a block (/24) and narrower than a network (/16) are handled at this level. The range was not banned; worth a look.', ev_warnpfx: 'Suspicious range', evh_clean_temp: 'Temp ban removed: the IP was already in the permanent list, so its temp ban was redundant.', evh_expire: 'Old block removed: it was older than the old block ban limit.', evh_manual: 'Manual action: done by someone from the plugin.', rep_h: 'This range was flagged as suspicious on {0} separate days in the last {1} days.', p_why: 'Temp block ban: {0}', p_why_bl: 'Temp bans in this block before the watch, from the ban history: {0}', p_why_none: 'reason not recorded (watched since before the event log started)', cov_why: 'Ban reason: {0}', cov_man_in: 'This ban was added manually ({0}). Bans inside the block at that time: {1}', own_why: 'This IP: {0}', asn_why: 'most often: {0}',
      ips: 'IPs', hide: 'Hide', ban16: 'Ban network (/16)', ban24: 'Ban block (/24)', mode_h: 'What to block', chg16: 'Change ban (/16)', chg24: 'Change ban (/24)', ban24_full: 'Ban the whole block (/24)', ban24_full_h: 'The network has a partial ban ({0} blocked); this blocks every service for the block.', ban24_perm: 'Ban the block permanently (/24)', st_cov: 'inside the {0} ban', st_watch: 'watched', st_ign: 'muted (until {0})', goto: 'Show in Overview', r_mix: '{0} permanent · {1} temp', imp_up: 'A higher threshold doesn\'t remove existing bans; from now on more single bans are needed for the same result.', imp_try: 'To see what this value would change for the current entries, use "Try before saving" in the save bar (a dry run of the plugin).', h_part_sug: 'Violations from this range only target: {0}. A partial ban that blocks just these, without cutting the rest of the range, may be enough.', h_part_rest: 'Also {0} violations have no service on record (repeat ban or other); a partial ban closes only the selected services.', svc_other: 'other', svc_norec: 'reason not recorded', svc_manual: 'manual ban', svc_norec_h: 'Reason not recorded: the block line in csf.deny has no violation reason in its comment and the ban is not in the event log. A comment with an lfd reason (e.g. sshd, ModSecurity) counts it under that service.', svc_repeat: 'banned repeatedly', svc_scan: 'port scan', ub_info: 'added {0} · {1}', ub_info0: 'added {0}', ub_since: 'Since this partial ban was added, new bans came from the same range to other services: {0}. A full ban may fit better.', blk_old: '{0} permanent single bans in this block are older than {1} days: they stay banned in CSF but do not count toward the block threshold (Settings → Ban rules → Period permanent singles count for).', blk_skip: 'This block has {0} single bans, over the threshold ({1}), but an allowed address is in it ({2}): the plugin does not ban the block; it is in Needs review as skipped.', svc_att_h: '{0} IPs hit this service (from ban reasons)', h_no_att: 'No violation reasons are recorded for this range; pick the services to block.', h_no_ban: 'No ban reasons are recorded for this range.', h_try: 'Failed logins in the logs (not a ban reason) tried these services: {0}. They are selected too.', h_att_all: 'Services with violations: {0}.', h_try_all: 'Failed logins in the logs (not a ban reason) tried these services: {0}.', h_try_sug: 'No ban reasons are recorded for this range; failed logins in the logs only tried: {0}. A partial ban that blocks just these may be enough.', ip_h_no_ban: 'This IP has no ban history.', ip_h_try_sug: 'This IP has no ban history; its failed logins in the logs only tried: {0}. Blocking just these may be enough.', h_att_pre: 'Services this range hit are selected: {0}.', h_scan: 'Port scans from this range are recorded too ({0} IPs); "Everything" may fit better.', h_exc_att: 'Some of the services kept open were hit from this range: {0}.', h_exc_pick: 'Pick the services to keep open; services hit are not preselected.', sum_close: 'Blocked', sum_open: 'Stays open', sum_all_close: 'everything from and to this range', sum_all_open: 'nothing', sum_svc_close: 'connections from this range to: {0}', sum_svc_open: 'everything else, including connections from this server to the range', sum_exc_close: 'everything else from and to this range', sum_none: 'nothing selected yet', sum_dns2: 'DNS (both directions)', mode_all: 'Everything', mode_svc: 'Selected services', mode_exc: 'Everything except', md_all: 'All connections from and to the range are cut.', md_svc: 'Only connections from the range to the selected services are blocked; everything else stays open. Connections from this server to the range (mail, DNS, web requests) are not affected.', md_exc: 'The range is cut completely and the selected services stay open. Two-way allow lines are added to CSF for each; they are removed with the ban.', svc_h_block: 'Services to block', svc_h_in: 'Keep open · from this range', svc_h_out: 'Keep open · from this server to the range', svc_sync_s: 'mail client', svc_smtp_s: 'mail sending', svc_mread_s: 'mail reading', svc_min_s: 'incoming mail', svc_web: 'Web', svc_ssh: 'SSH', svc_ftp: 'FTP', svc_cp: 'cPanel · WHM · Webmail', svc_min: 'Incoming mail', svc_sync: 'Mail client', svc_smtp: 'Mail sending (SMTP)', svc_mread: 'Mail reading (IMAP/POP)', svc_dns: 'DNS', svc_mout: 'Outgoing mail', svc_wout: 'Outgoing web', svc_pasv: 'passive {0}', svc_ports: 'port {0}', svc_uports: 'UDP {0}', svc_x_svc: 'Other ports', svc_x_exc: 'Other ports (inbound)', svc_x_ph: 'e.g. 8080, 30000-35000, 443/udp', h_dns_mail: 'Mail may also need DNS: if this server also hosts the DNS for its domains, other mail servers may look up the MX record here before delivering, and the SPF, DKIM and DMARC records when receiving mail from this server. With DNS closed, mail may be delayed or not arrive at all.', h_dns_web: 'Web may also need DNS: crawlers and visitors in this range may resolve the domains on this server\'s DNS before connecting.', h_cp_exc: 'Addresses like cpanel.example.com work through the web port (443); select Web too to keep them open.', h_cp_svc: 'cPanel, WHM and Webmail can also be reached through the web port (443) via addresses like cpanel.example.com; select Web too to block them completely.', h_dns_blk: 'Blocking DNS may also affect mail and visits from this range if this server hosts the DNS for its domains.', h_ftp_nopasv: 'FTP\'s passive port range wasn\'t found; add it to "Other ports" (e.g. 30000-35000) so transfers work too.', h_chg_restore: 'Switching to a partial ban restores the {0} entries removed when this ban was added, since a partial ban doesn\'t cover the whole range.', m_svc_t: 'Block the selected services for {0}?', m_svc_b16: 'Connections from the 65,536 addresses in the network to the selected services are blocked. The ban is added as "do not delete" and is kept even when the list is full.', m_svc_b24: 'Connections from the 256 addresses in the block to the selected services are blocked. The ban is added as "do not delete" and is kept even when the list is full.', m_chg_t: 'Change ban · {0}', chg_btn: 'Change', chg: 'Change ban', in_part: 'Partial bans', in_part_repl: 'replaced', in_watch_keep: 'still watched', kind_partial: 'partial', kind_partial_h: 'Partial ban: only connections from this range to the selected services are blocked; everything else is open.', f_partial: 'Partial', f_ip: 'Single IP', l_part_d: '{0} · from this IP; other connections open', ev_full: 'full ban', ev_manual_change: 'Ban changed', ev_manual_change_a: 'Allow changed', terms: 'Terms', terms_t: 'Terms', s_groups_h: 'Bans in CSF now: every range ban in CSF (added by the plugin, by hand from the panel, or not by the plugin) and the single-IP bans added by hand from the panel. lfd\'s single-IP bans are not in this list; they show on the IP card. The Singles column counts the one-IP bans each range ban was placed on. IPv6 addresses and ranges are listed too, without an owner or a singles count.', pv_intro: 'Most violations come from servers cloud companies rent out. Turn on rented-server lists first; if that isn\'t enough, ban a provider\'s whole network. CSF blocklists block known bad networks. Allowed services come before all of them.', pv_cl_redund: '{0}% of this provider\'s addresses are in the active rented-server lists (most in {1}). The lists\' rules are not taken into account: if this provider ban also closes services the lists leave open, it is still needed.', pv_cl_part: '{0}% of its addresses are in the active rented-server lists (most in {1}).', at_im: 'Imunify360', at_atk_s: 'lfd\'s and the plugin\'s bans', at_blk_s: 'added to csf.deny by hand or another tool', at_im_s: 'what Imunify360 blocked itself', at_ban_s: 'in the provider ban or a rented-server list', asn_why0: 'no reason recorded', asn_why0_h: 'The bans of this provider carry no reason: none in the single-ban notes in csf.deny, the ban history or the event log (a block ban line carries no reason).', at_ban: 'Banned', ban_h: 'Providers banned by hand, or whose bans all fall in a rented-server list; they are not shown under Most blocked.', ev_grp_n: '{0} entries', pv_how: 'How it works', pv_lay_asn: 'Provider ban', pv_lay_cl: 'Rented-server lists', pv_lay_svc: 'Allowed services', pv_u_prov: 'providers', pv_u_list: 'lists', pv_u_addr: 'IPs / ranges', pv_lay_csf: '{0} ranges in CSF', pv_lay_unl: '{0} providers have an empty address list', pv_lay_rng: '{0} IPs / ranges', pv_lay_fail: '{0} lists not downloading', pv_lay_last: 'last download {0}', pv_lay_offm: 'off', pv_sum_asn: 'Applies a rule to all of a provider\'s addresses (ASN): its own services are covered along with the servers it rents out. Use it when the rented-server lists are not enough.', pv_sum_cl: 'Blocks the servers cloud companies (Google Cloud, AWS, Azure…) rent out to anyone. Most violations come from them; site visitors aren\'t in these lists. Most of the companies\' own services aren\'t either (no Googlebot or Gmail in the Google Cloud list); the Azure list does hold Bingbot and part of Microsoft 365\'s servers.', pv_sum_svc: 'Lets services that publish their addresses through every ban: none of the layers above blocks them.', pv_sec_provs: 'Providers', pv_sec_provs_h: 'up to 50 · also added with "Ban…" in the Most blocked list', pv_add_ph: 'AS number, e.g. AS14061', pv_add_btn: 'Add and measure', pv_rm: 'Remove from the list', pv_sec_lists: 'Lists', pv_sec_srcs: 'Sources', pv_tile_addr: 'Address', pv_tile_pot: '{0} offending IPs are in this list', pv_tile_fail: 'not downloading: {1} (first failure {0})', fe_http: 'the server returned HTTP {0}', fe_timeout: 'did not download within {0} s (timeout)', fe_toolto: 'the download tool did not finish in time', fe_partial: 'the transfer was cut off', fe_dns: 'the address did not resolve (DNS)', fe_conn: 'could not connect to the server', fe_tls: 'TLS / certificate error (curl {0})', fe_curl: 'curl error {0}', fe_badjson: 'the JSON received is cut off or broken', fe_nolink: 'no list link found on the page', fe_empty: 'downloaded, but it holds no usable IPv4 range', fe_noflt: 'downloaded, but the filter picked no range', fe_shrink: 'only {0} IPs / ranges came, less than half of the previous {1}', fe_old: 'reason not recorded (older version; written on the next try)', fe_noapp: 'the download tool could not run (curl, gzip, awk or sort is missing, or the directory cannot be created)', fe_badgz: 'the compressed file is incomplete or damaged', fe_badfmt: 'the file is not in the expected format or is incomplete', fe_short: 'the file is shorter than expected ({0} records)', pv_ed_t: '{0} · download address', pv_ed_close: 'Close', k_CLOUD_EXTRA: 'Rented-server lists · lists added by hand', bad_clx: 'Invalid line: {0} (name|https://url; name lowercase letters, digits, dash)', bad_clx_n: 'At most 50 sources', pv_src_microsoft365: 'Microsoft 365', pv_src_microsoft365_d: 'Outlook, Exchange Online (new Outlook mail sync and sending)', cl_m365_w: 'Mail sending (SMTP) or mail reading (IMAP/POP) is blocked by rented-server lists and Azure is selected: the new Outlook syncs and sends IMAP accounts\' mail through Microsoft 365 servers, some of which are in the Azure list. Turn Microsoft 365 on in Allowed services.', r_pnear: 'Every offending IP is covered by {0}, but the violations hit {1}, which the rule does not cut. To cut them, add {2} to the rule.', in_cloud: 'This range is in the {0} list ({1}). A range ban closes the rest too.', pv_imp_addip: 'Add to allowed services', pv_imp_added: 'Added to allowed services ({0}); applies on save.', pv_imp_srcoff: 'The {0} source is off in Allowed services: turn it on to allow it.', pv_imp_fake: 'Says {0} but isn\'t in the address list {0} publishes: its identity doesn\'t check out.', under_cl_h: 'This ban is inside the {0} list and the list blocks its ports too. Removing it frees a line; if that list is turned off later, this range opens.', under_cl: 'in a rented-server list', pv_cov_t2: 'Bans no longer needed', pv_cov_h2: 'A wider block (the provider ban, a country ban, a rented-server list or a /16 ban) already blocks everything these bans block; provider and list are checked against the ranges CSF loaded. Keeping them does no harm; removing them frees lines in the permanent list. If that wider block is removed later, these ranges open.', pv_imp_al: 'allowed · {0} — not blocked', pv_imp_alp: '{0}/{1} allowed · {2}', p_cl_h: 'These bans\' IPs are in an active rented-server list whose rule already closes the service they hit, so they aren\'t counted here.', k_ENABLED: 'CSF Auto-Group', en_1: 'Running', en_0: 'Paused', h_ENABLED: 'While paused no new bans are added, no notifications or weekly summary are sent and the lists are not refreshed. The provider and rented-server bans are lifted on save, the block counter and the ban guard on the next run; block and single bans stay.', sb_paused: 'Protection is paused', sb_paused_s: 'No new bans or notifications; the provider and rented-server bans, the block counter and the ban guard are removed', paused_bar: 'CSF Auto-Group is paused: no new bans, no notifications. The provider and rented-server bans are removed; the block counter and the ban guard go on the first run after pausing. Existing block and single bans stay.', resume: 'Resume', resuming: 'Resuming…', m_resume_t: 'Resume the plugin?', m_resume_b: 'Runs start again. The provider ban and the rented-server lists are set up again.', pv_ev_add: 'added: {0}', pv_ev_del: 'removed: {0}', pv_ev_mv: '{0} → {1}', pv_ev_tot: '{0} providers in all', pv_ev_take: 'Taken over from the CSF settings: {0}', pv_ev_mig: 'Moved to the plugin\'s rule, removed from the CSF settings: {0}', cl_azure: 'Azure', cl_azure_d: 'Azure datacenters', cl_azure_w: 'The Azure list holds all Azure datacenter addresses, Bingbot\'s included. Unless Bing is on in Allowed services, Bingbot is blocked too.', cl_azure_h: 'Microsoft publishes the list weekly under a new file name; the address is the download page, where the current file is found. A direct .json address works too.', banpfx: 'Ban announced range ({0})', banpfx_h: 'The range its owner announces on the internet: {0} addresses. Bans only this part instead of the whole /16.', m_banpfx_t: 'Permanently ban {0}?', m_banpfx_b: 'This blocks all {0} addresses in the range its owner announces; the rest of the /16 stays open. The ban is added as "do not delete" and is kept even when the list is full.', m_banpfx_bw: 'This blocks all {0} addresses in the range its owner announces: {1} whole networks (/16). One line in CSF. The ban is added as "do not delete" and is kept even when the list is full.', m_svc_bpfx: 'Connections from the {0} addresses in the announced range to the selected services are blocked. The ban is added as "do not delete" and is kept even when the list is full.', k_CLOUD_BAN: 'Rented-server lists', k_CLOUD_SOURCES: 'Lists', k_CLOUD_TCP: 'TCP ports', k_CLOUD_UDP: 'UDP ports', k_CLOUD_MODES: 'Rented-server rule (what to block)', cl_t: 'Rented-server lists', cl_h: 'Blocks the addresses of the virtual servers cloud companies rent out to anyone (from the lists they publish), by the rule chosen for each list: everything, the selected services, or everything but the selected ones. Most violations come from these rented servers; site visitors (home and mobile internet) aren\'t in these lists. Most of the companies\' own services aren\'t either: the Google Cloud list has no Googlebot or Gmail (the Azure list does hold Bingbot and part of Microsoft 365\'s servers), so it is narrower and safer than banning the whole ASN. The allow list (csf.allow, allowed services) comes first; connections this server opens to these clouds are not affected.', cl_n: 'Loaded in the firewall: {0} IPs / ranges · last download {1}', cl_n0: 'The lists are downloaded and applied on save.', cl_noset: 'The lists are on but not loaded in the firewall (no ag_cloud set): these addresses are not closed right now. The next run sets it up again.', pv_lay_noset: 'not loaded in the firewall', cl_own: 'If a server or service running in these clouds connects to the sites (monitoring, webhooks), add its address to csf.allow or with "Add service" on the Allowed services card.', cl_err: 'Not downloaded, using the previous list: {0}', cl_urls: 'Show and edit source addresses', cl_urls_h: 'The lists are downloaded from these addresses. If a provider changes its address, type the new one here.', cl_gcp: 'Google Cloud', cl_gcp_d: 'rented servers (Compute Engine)', cl_aws: 'AWS', cl_aws_d: 'rented servers (EC2)', cl_oracle: 'Oracle Cloud', cl_oracle_d: 'rented servers (OCI)', cl_digitalocean: 'DigitalOcean', cl_digitalocean_d: 'rented servers (Droplets)', cl_linode: 'Linode', cl_linode_d: 'rented servers (Akamai)', cl_vultr: 'Vultr', cl_vultr_d: 'rented servers', v_cloud: 'this IP is in the {0} rented-server list', ev_cloud_fail: 'Rented-server list not downloading', clfail_bar: 'A rented-server list hasn\'t downloaded for longer than the notification period: {0}. The old list is used; check its address under Providers → Rented-server lists.', under_pv_h: 'This ban is inside the {0} provider ban: CSF already blocks everything it blocks with the ranges it loaded for that provider. Removing it frees a line; if the provider ban is removed later, this range opens too.', pv_cov_t: 'Bans no longer needed', pv_cov_h: 'A wider block (the provider ban, a rented-server list or a /16 ban) already blocks everything these bans block; provider and list are checked against the ranges CSF loaded. Keeping them does no harm; removing them frees lines in the permanent list. If that wider block is removed later, these ranges open.', pv_cov_all: 'Remove all ({0})', pv_cov_done: 'Bulk removal finished: {0} removed, {1} failed.', pv_cov_m: 'Remove {0} bans?', pv_cov_mb: 'These bans are inside a wider block, which keeps blocking them after they are removed. Entries a manual ban removed are restored.', k_prov: '{0} provider bans', pv_url_reset: 'Reset to default', pv_url_changed: 'changed', k_SVC_URLS: 'Source addresses', bad_svcu: 'Invalid address: {0} (must start with https://)', ev_svc_fail: 'Allowed-service list not downloading', evh_svc_fail: 'An allowed service list hasn\'t downloaded for longer than the notification period; the old list is used.', ev_svcx_fail: 'Combined file problem', ev_health_fail: 'Problem started', evh_health_fail: 'A problem the plugin reports has started (written once a day while it lasts): firewall, list filling up, email / Slack delivery, state directory, run lock, CSF files, DNS or a rule that cannot be applied. Sources that can\'t be refreshed have their own entries.', ev_health_ok: 'Problem resolved', evh_health_ok: 'An ongoing problem has ended; how long it lasted is shown.', ev_hr_dur: 'lasted {0}', hr_firewall: 'Firewall', hr_listperm: 'Permanent list filling up', hr_listtemp: 'Temp list filling up', hr_cloudfail: 'Rented-server list not downloading', hr_svcfail: 'Allowed-service list not downloading', hr_geofail: 'ASN data not refreshing', hr_ripefail: 'Provider lists not completed', hr_netfail: 'Network data not downloading', ev_ripe_fail: 'Provider lists not completed', ev_net_fail: 'Network data not downloading', evh_ripe_fail: 'The announced prefixes of the banned providers have not been received from RIPEstat for longer than the notification period; the lists work with the previous record.', evh_net_fail: 'The files of the local owner data have not been downloaded for longer than the notification period; the data at hand is used.', hr_ownfail: 'Owner data not refreshing', hr_imufail: 'Imunify360 list not fetched', hr_cdnfail: 'Sites behind a CDN not scanned', hr_bklfail: 'CSF blocklist not downloading', ev_cdn_fail: 'Sites behind a CDN not scanned', ev_bkl_fail: 'CSF blocklist not downloading', evh_cdn_fail: 'The scan of sites behind a CDN has not run for longer than the notification period; the last scan is used.', evh_bkl_fail: 'lfd has not refreshed an enabled CSF blocklist for longer than the notification period, or the list has no file; an old list still protects but lacks new addresses, a list with no file blocks nothing.', ev_cdn_d: 'for {0} days', ev_bkl_d: 'for {0} days', k_CDN_REFRESH_DAYS: 'Sites behind a CDN: refresh', h_CDN_REFRESH_DAYS: 'The sites in the web logs are scanned this often: those whose name points to another address (CDN, proxy) instead of this server are told apart.', k_CDN_FAIL_DAYS: 'Sites behind a CDN: notify if it fails', h_CDN_FAIL_DAYS: 'When the scan has not run for this many days, it is reported in the selected channels and in the panel; the last scan is used meanwhile.', k_BKL_FAIL_DAYS: 'CSF blocklists: notify if not downloaded', h_BKL_FAIL_DAYS: 'When an enabled CSF blocklist has not been refreshed for this many days after its time was up, or it has no file, it is reported in the selected channels and in the panel.', stb_cdn_r: 'Sites behind a CDN', stb_cdn: '{0} names point elsewhere', stb_cdn_over: 'not scanned for {0} days', stb_bkl_r: 'CSF blocklists', stb_bkl: '{0} lists on', stb_bkl_over: 'not downloaded for {0} days: {1}', stb_bkl_none: 'no list on', rf_now: 'Refresh now', m_rf_t: 'Refresh {0} now?', m_rf_b: 'A run is started and this source is refreshed as if its time had come; the rest of the run works as usual.', m_rf_geo: 'The ASN data is downloaded again; the providers\' address lists and the rule are rebuilt from the new data.', m_rf_own: 'Known blocks are asked again too; a limited number per run, listed ones first.', hr_svcxfail: 'Combined file problem', hr_mailfail: 'Email cannot be sent', hr_slackfail: 'Slack cannot be sent', hr_statefail: 'State directory not writable', hr_lockstuck: 'Runs skipped', hr_csffile: 'CSF file missing', hr_dnsfail: 'DNS lookups failing', hr_rulesfail: 'Rules cannot be applied', hr_since: 'started {0}', dep_hr: 'Problem', dep_hr_h: 'Ongoing problem (health record); clears by itself when resolved.', evh_svcx_fail: 'The combined services file could not be written or the web server could not be reloaded; ModSecurity uses the previous list.', ev_svcx_chk: 'Apache did not accept the new list, the previous file is kept', ev_svcx_rl: 'the web server could not be reloaded (exit {0})', svcfail_bar: 'An allowed service list hasn\'t downloaded for longer than the notification period: {0}. The old list is used; check its address under Providers → Allowed services.', svcfail_go: 'Check source addresses', srcfail_go: 'Sources and refresh', pv_svc_last: 'Last download {0} · {1} IPs / ranges in csf.allow', pv_svc_never: 'Not downloaded yet; they are downloaded on save.', pv_urls_h: 'The sources are downloaded from these addresses. If a provider changes its address, type the new one here.', pv_src_t: '{0} IPs / ranges · {1}', m_asn_add: 'Add to provider ban', m_asn_go: 'Show on the Providers tab', m_asn_in: 'This provider is already in the provider ban list.', v_allow: 'Result: gets through, it is in {0}. The allow comes before every ban.', v_allow_i: 'Result: gets through, it is in {0} (incoming direction).', v_block: 'Result: fully banned, every port closed ({0}).', v_part: 'Result: partially banned · {0}. All other connections are open.', v_none: 'Result: not banned, all connections are open.', v_wl_lfd: '{0}: this entry only stops lfd from banning the IP by itself; firewall bans still apply.', v_self: 'Result: this is the server\'s own address. lfd always ignores its own addresses; the plugin never bans a range that contains the server\'s IP.', v_wl_port: '{0}: this line only opens that port; the result above applies to other connections.', v_allow_in: 'The allow covers the incoming direction only (every port): it passes a ban that cuts only incoming traffic, not a two-way ban.', v_wl_port_in: '{0}: opens the incoming direction only; this IP\'s ban covers both directions, so replies are dropped and the line opens nothing (a matching outgoing line is also needed).', v_wl_port_out: '{0}: covers only connections the server makes to this address; a ban covering it cuts those too (replies are dropped on the way in).', v_single: 'single ban', v_temp: 'temp ban', dr_covered: 'This IP\'s network is already fully blocked; a block or network ban changes nothing.', raw_line: 'CSF line', deny_cmt: 'note on the line: {0}', h_part_go2: 'Block only {0}', h_now: 'Now {0}.', chg_same: 'The selection matches the current ban; pick something else to change it.', m_restore_ips: 'To restore: {0}', under_cc: 'inside a country ban', under_asn: 'in a provider ban', cov_under: 'inside the {0} ban', under_cc_h: 'This block is inside {0}; the country or provider ban already blocks it. Removing it frees a line in the permanent list.', pv_card_nodata: 'This provider\'s address list is empty: the network data has no announced range for it or the data has not been downloaded yet; the rule cuts no address right now (Providers tab).', tab_prov: 'Providers', pv_add: 'Ban…', pv_add_h: 'Adds it to the provider ban list and measures the impact; nothing is applied until saved.', pv_ev_t: 'Provider ban events', pv_ev_none: 'No provider ban events yet.', pv_open_tab: 'Open in the Providers tab', pv_top_h: 'Press "Ban…" on the provider to ban: it is added to the list and its impact measured; saving applies it to CSF.', sum_wl_open: 'only the allowed addresses ({0}): csf.allow comes before the ban', pv_busy: 'A run is in progress; the setting is saved and will be applied to CSF on the next run.', bad_svcx_n: 'At most 50 entries', pv_src_uptimerobot: 'UptimeRobot', pv_src_uptimerobot_d: 'site monitoring', pv_src_pingdom: 'Pingdom', pv_src_pingdom_d: 'site monitoring', pv_src_statuscake: 'StatusCake', pv_src_statuscake_d: 'site monitoring', pv_src_monitoring360: '360 Monitoring', pv_src_monitoring360_d: 'site monitoring (cPanel / WHM)', pv_src_shortpixel: 'ShortPixel', pv_src_shortpixel_d: 'image optimization', pv_src_quiccloud: 'QUIC.cloud', pv_src_quiccloud_d: 'LiteSpeed CDN and optimization', old_ASN_ALL: 'Providers with everything blocked', pv_imp_hide: 'Hide', pv_imp_again: 'Measure again', pv_imp_at: 'Measured {0}', pv_exp: 'Experimental', pv_asn_h: 'Applies the plugin\'s own rule to all of a provider\'s addresses. Every provider has a rule of its own: the selected services, everything, or everything except the selected ones. The rule cuts only new connections coming from the provider; connections this server opens to the provider keep working. The addresses are generated from the announced ranges of the network data (Settings → Sources and refresh → Network data).', k_ASN_BAN: 'Provider ban', k_ASN_LIST: 'Providers', old_ASN_MODE: 'Shared port list', old_ASN_TCP: 'TCP ports', old_ASN_UDP: 'UDP ports', pv_set_n: '{0} ranges loaded', pv_set_0: 'address list empty', pv_set_new: 'applied when saved', pv_geo_none: 'The announced ranges of the network data are not on the server: provider lists cannot be built.', pv_svc_off_w: 'Allowed services are off: services running at this provider, such as Google\'s crawlers, are cut too.', pv_imp: 'Measure impact', im_cov_arch: 'the emptied log of {0} sites was read from the archive', im_cov_short: 'the full 24 hours could not be measured for {0} of {1} sites: the shortest coverage is the last {2}', im_cov_h: 'cPanel empties each site log during its statistics run (about once a day) and appends it to the monthly archive in the user\'s logs folder. The measurement reads the missing hours from the archive; without an archive, or when it cannot be verified, the window for that site is shorter.', im_cov_r_noarch: 'log not archived: no archive file in the user\'s logs directory, so the hours cPanel emptied cannot be read', im_cov_r_bad: 'archive could not be verified', im_cov_r_owner: 'archive belongs to another user', im_cov_r_nouser: 'owner of the log not found', im_cov_r_nohdr: 'archive format not recognised', im_cov_r_noprev: 'no archive for the previous month', im_cov_r_time: 'the time set aside for reading archives ran out', pv_imp_h: 'Before banning: what came from this provider in the last 24 hours of web, mail, FTP, cPanel and SSH logs.', pv_imp_hb: 'The last 24 hours of web, mail, FTP, cPanel and SSH logs; requests from before the ban are included in these numbers.', pv_imp_wait: 'Reading the last 24 hours of web, mail, FTP, cPanel and SSH logs; this takes a while when the logs are large.', pv_imp_posts: 'Successful POST requests (may be payment notifications, webhooks)', pv_imp_bots: 'Non-browser clients (2xx)', pv_imp_sites: 'Sites with the most successful requests', pv_imp_none: 'No requests from this provider to the sites in the last 24 hours.', pv_imp_none_cl: 'No requests reached the sites from this list\'s addresses in the last 24 hours.', cc_t: 'Country ban', cc_sum: 'Country bans in CSF\'s settings (CC_DENY: everything, CC_DENY_PORTS: port list). The plugin does not change country codes; they are shown and measured here.', cc_how: 'CSF cuts every address of a country in CC_DENY, and a country in CC_DENY_PORTS only on CSF\'s port list (CC_DENY_PORTS_TCP / _UDP). lfd takes the ranges from the country data. Countries are added or removed on CSF\'s own settings page (csf.conf).', cc_sec: 'Countries', cc_sec_h: '{0} countries', cc_nozone: 'No address data for this country yet: it shows once lfd downloads the country data and writes the zone file.', cc_zone_n: '{0} ranges in the country data', cc_st_all: 'Country ban · everything closed (CC_DENY).', cc_st_ports: 'Country ban · {0} (CC_DENY_PORTS).', cc_s_all: 'closed by the country ban (everything)', cc_s_ports: 'closed by the country ban (port list)', cc_s_open: 'in the country ban · {0} open', cc_s_in: 'in the country ban · no service on record', cc_h_all: 'Everything is closed: every violation from this country is cut.', cc_h_open: 'CSF\'s port list does not close these services, where this country has violations: {0}. CSF has one list for all countries.', cc_h_ok: 'The port list closes the services used by this country\'s violations.', pv_u_cc: 'countries', cc_lay_unl: '{0} countries\' addresses not loaded into CSF yet',im_lead_cc: 'In the last 24 hours this country\'s addresses sent {0} requests to the sites.', pv_imp_none_cc: 'No requests from this country to the sites in the last 24 hours.', im_aft_h_cc: 'Open address: an address of the country the ban should cut (not an allowed service, a rented-server list or a site behind a CDN). If the ban works, none of these reach the sites; the measurement reads the last 24 hours of site logs.', im_aft_none_cc: 'When the ban was first seen is not recorded; the numbers below cover the whole last 24 hours.', im_aft_ok_cc: 'The country ban was seen {0}; since then no request reached the sites from open addresses: the ban works.', im_aft_ok24_cc: 'The country ban was seen {0}; in the last 24 hours no request reached the sites from open addresses: the ban works.', im_aft_grace_cc: 'The country ban was seen {0}; {1} requests came from open addresses, all in the first 2 minutes. None after that: the ban works.', im_aft_bad_cc: 'The country ban was seen {0}; after the first 2 minutes {1} requests came from open addresses ({2} IPs, last {3}): the ban did not cut them. Examples below.', im_aft_bad24_cc: 'The country ban was seen {0}; in the last 24 hours {1} requests from open addresses got past the ban ({2} IPs, last {3}). Examples below.', pv_imp_nodata: 'The announced ranges of the network data are not on the server; measure once they are downloaded (Settings → Sources and refresh → Network data).', pv_imp_nologs: 'Web logs not found: none of /var/log/apache2/domlogs, /usr/local/apache/domlogs and /etc/apache2/logs/domlogs exists. The measurement reads the Apache access logs (domlogs); if they live elsewhere, set DOMLOGS=/path in config.env.', pv_svc_h: 'Services that publish their own addresses are written to csf.allow. CSF checks the allow list first, so these addresses pass country and provider bans; they are allowed on every port. Google and OpenAI publish a separate list for each kind of visitor; these are the chips on the box. A chip is removed with × and comes back with "Add service"; a box can take an extra source too. If one address of a service violates, add it to “Excluded from allowed services”: the rest of the list stays allowed and bans work on that address.', k_SVC_ALLOW: 'Allowed services', k_SVC_SOURCES: 'Sources', k_SVC_EXTRA: 'Allowed services · sources added by hand', k_SVC_SKIP: 'Allowed services: sub-lists turned off', k_SVC_EXCEPT: 'Excluded from allowed services', k_CLOUD_URLS: 'Rented server list addresses', pv_src_google: 'Google', pv_src_google_d: 'Googlebot, AdsBot, Gmail images', pv_src_bing: 'Bing', pv_src_bing_d: 'Bingbot', pv_src_apple: 'Apple', pv_src_apple_d: 'Applebot (Siri, Spotlight)', pv_src_duckduckgo: 'DuckDuckGo', pv_src_duckduckgo_d: 'DuckDuckBot', pv_src_openai: 'OpenAI', pv_src_openai_d: 'GPTBot, search bot, ChatGPT', pv_src_anthropic: 'Anthropic (Claude)', pv_src_anthropic_d: 'ClaudeBot (AI training), Claude-SearchBot, Claude-User: one list', pv_src_stripe: 'Stripe', pv_src_stripe_d: 'payment notifications', pv_src_mollie: 'Mollie', pv_src_mollie_d: 'payment notifications', pv_src_n: '{0} IPs / ranges', pv_applying: 'Applying provider settings to CSF…', pv_applied: 'Provider settings applied to CSF.', ev_provider: 'Provider ban', evh_provider: 'The applied list or rule of the provider ban changed; the details show the providers at that moment. Taking codes over from the CSF settings and removing them there is recorded here too.', evh_cloud_fail: 'A rented-server list has not downloaded for longer than the notification period; the old list is used.', evh_config: 'A setting was saved from the panel; the details show the old and new value and who changed it.', evh_test_mail: 'A test email was sent from Settings → Notifications.', evh_test_slack: 'A test Slack message was sent from Settings → Notifications.', pv_ev_rm: 'removed: {0}', bad_asn_list: 'numbers starting with AS, comma separated (at most 50)', bad_cm: 'name=mode:services:ports (mode svc, all or exc; svc needs a service or a port); ports comma separated, ranges with a dash (8080,30000-35000,443/udp), at most 50', bad_svcx: 'Invalid line: {0}', bad_svce: 'Invalid address: {0} (write an IPv4 address or a range like 1.2.3.0/24)', syncing: 'Done, updating the list…', working: 'Working…', boot_wait: 'Reading the server\'s state: CSF lists, the event log and the provider sets.', w_ban: 'Adding the ban…', w_chg: 'Changing the ban…', w_unban: 'Removing the ban…', w_expire: 'Removing old block bans…', w_forget: 'Stopping the watch…', w_ignore: 'Muting…', w_unignore: 'Unmuting…', w_csf: 'csf.deny is written; CSF is rebuilding its firewall rules (csf -r). That is most of the wait; it takes longer on servers with many bans.', w_prov: 'Applying the settings. The provider and rented-server list rules are being rebuilt; the addresses of a newly added provider are generated from the network data.', w_prov0: 'Applying the settings. csf.conf does not change; CSF reloads only when the allowed-service list is first added to it or LF_IPSET is off.', w_light: 'Only the plugin\'s own record changes; CSF is not touched.', working_s: 'CSF is being updated; this can take a few seconds. The list refreshes by itself when it is done.', ev_fix_udp: 'Ban completed', evh_fix_udp: 'Partial bans and exceptions added before this version had no UDP 443 line for the web; it was added. HTTP/3 (QUIC) runs on this port.', fix_udp_d: 'UDP 443 added (HTTP/3)', r_after: 'only bans after the partial ban', ban_btn: 'Ban', m_ban24_t: 'Permanently ban {0}?', m_ban24_b: 'This blocks all 256 addresses in the block. The ban is added as "do not delete" and is kept even when the list is full.', in_loading: 'Reading what is inside…', in_h: 'Inside right now', in_blocks: 'Block and range bans', in_singles: 'Single bans', in_temps: 'Temp bans', in_watched: 'Watched blocks and ranges', in_others: 'Other ranges', in_owner: 'Owner', in_none: 'Nothing else inside.', in_watch_end: 'not watched while banned', in_oth_keep: 'left as they are', in_cover: 'Already banned: {0}. No new ban is needed. To ban this range on its own, remove the covering ban first (Active bans or the IP card).', in_wl_retry: 'Some IPs in this range could not be checked right now: their country or reverse DNS name is unknown ({0} check). No allow entry was found; the automatic ban waits for the next run because of this, a manual ban is not blocked.', in_wl: 'Overlaps an allow list entry:', in_wlp: 'The allowed entries inside keep getting through under the ban: {0}', l_wlp_h: 'Even with the range banned, these entries keep getting through (allows apply before bans).', wlp_d: 'allowed, still let through: {0}', under: 'inside {0}', under_h: 'This block is inside the {0} ban and no longer needed. Removing it frees a line in the permanent list.', under_hp: 'This block is inside the {0} ban; watching it no longer matters.', l_port: 'Port-limited · {1} blocked · {2}', l_ccd_diff: 'CSF\'s own data puts this address in {0} and applies the ban by it; the Owner line (Team Cymru) says {1}.', ev_removed: '{0} entries removed', r_partial: 'this network has a partial ban: {0}', m_unban_part: 'The partial ban is removed; connections from this range to the selected services are allowed again. Other bans inside stay in place.', m_unban_part1: 'The partial ban is removed; connections from this IP to the selected services are allowed again.', ev_restored: '{0} entries restored', m_restore_d: 'They go back to the permanent list with their original comments and dates, "do not delete" markers included. If this is left unchecked, these entries are unbanned too and discarded.', m_restore: 'Restore the {0} entries removed when this ban was added', m_restore_sgl: 'Restore the {0} single bans this ban rests on as permanent single bans (dated today)', m_restore_sgl_d: 'Restored ones count towards the block threshold like any single ban. If this is left unchecked, these IPs are fully unblocked with the block.', m_restore_sgl_thr: 'The {0} single bans to restore meet the threshold ({1}): the block is banned again on the next run.', m_sglout: 'Also lift the {0} single bans inside', in_exc_open: 'The services left open by the exception ban(s) inside stay open under this ban too: {0} (their exception lines are in the allow list; CSF applies allows before bans).', m_sglout_d: 'If this is left unchecked, the single bans stay: once the block ban is lifted, each of them is still banned on its own.', m_sglout_thr: 'If this is left unchecked, the {0} permanent single bans left meet the threshold ({1}): the block is banned again on the next run.', m_restore_skip: '{1} of the {0} IPs this ban rests on are not restored: they are banned now, inside another range ban or allowed.', m_restore_err: 'The singles to restore could not be read; if the ban is removed now, no singles are restored.', m_restore_sgl_all: 'Restore the single bans these bans rest on (where recorded)', m_unban_noev: 'These addresses are fully unblocked.', m_unban_rb: 'The ban is removed from the permanent list.', in_sgl_dnd: 'incl. {0} do not delete', in_keep: 'kept', in_rm: 'removed', dir_in: 'inbound', dir_out: 'outbound', in_ports: 'Port-limited bans', in_self: 'This range contains this server\'s own IP ({0}); it can\'t be banned.', ban_anyway: 'Ban anyway', ignore: 'Mute', unban: 'Remove ban',
      promote: 'Make permanent', forget: 'Stop watching', unignore: 'Unmute', show_all: 'Show all ({0})', 
      n_ip: '{0} IPs', n_subnets: '{0} distinct blocks', n_u_pfx: '{0} distinct blocks', n_u_n16: '{0} distinct sub-units', n_u_wid: '{0} distinct networks', from_temp: 'from temp bans', from_perm: 'from permanent bans',
      until: 'until {0}', by: 'by {0}', wl: 'allow entry: {0}', and_more: '+{0} more IPs',
      no_review: 'Nothing to review.', no_groups: 'No active bans.', no_pending: 'No watched blocks or ranges.',
      no_events: 'Nothing recorded yet. Runs will show up here.', no_match: 'No matching entries.', cfg_search: 'Setting name or value', rv_rk: 'Repeating first',
      c_days: '{0} days', c_days0: 'under a day', c_forever: 'Indefinitely', ign_change: 'Change duration', rewatch: 'Restart the watch', m_rewatch_t: 'Restart the watch on {0}?', m_rewatch_b: 'The watch period starts again from today (the watch period under Settings → Ban rules → Watching).', w_rewatch: 'Restarting the watch…', ev_manual_rewatch: 'Watch restarted', ign_forever: 'no end date', ign_who: '{0} muted it {1}', ign_forever_l: 'muted indefinitely', st_ign_f: 'muted (indefinitely)', 
      now: 'just now', min_ago: '{0} min ago', h_ago: '{0} h ago', d_ago: '{0} d ago', dur_h: '{0} h {1} min', dur_h0: '{0} h', dur_d: '{0} d', dur_dh: '{0} d {1} h', dur_m: '{0} min', dur_s: '{0} s',
      cancel: 'Cancel', confirm: 'Confirm', close: 'Close', reload: 'Reload page', type_to_confirm: 'Type {0} to confirm',
      m_ban16_t: 'Permanently ban {0}?', m_ban16_b: 'This blocks all 65,536 addresses in the network. The ban is added as "do not delete" and is kept even when the list is full.',
      m_force_t: 'Ban despite the allow list?', m_force_b: 'This block overlaps a CSF allow list entry:',
      m_force_n: 'Addresses allowed on all ports (plain csf.allow lines, GLOBAL_ALLOW, temporary allows, DynDNS, allowed services) keep getting through even with this ban. Those in csf.ignore and the other ignore lists, and in Imunify\'s local whitelist, are blocked.',
      m_promote_t: 'Make {0} permanent now?', m_promote_t2: 'Ban {0} permanently now?', m_promote_rb: 'The range is added to the permanent list and its temporary ban is lifted. Choose below what to block.', m_ttl_t: 'Change duration · {0}', m_ttl_b: 'The temporary ban is set again with the new duration; it counts from now, the port it blocks and its note stay.', m_ttl_ab: 'The temporary allow is set again with the new duration; it counts from now, its port and note stay.', w_chttl: 'Changing the duration…', m_promote1_b: 'The IP is added to the permanent list and its temporary ban is lifted. Some services can stay open (Everything except).', m_promote_b: 'The block is added to the permanent list as \"do not delete\". With \"Remove covered entries\" on it is no longer watched; with it off watching goes on.',
      m_forget_t: 'Stop watching {0}?', m_forget_b: 'The block is treated like any unwatched block: its next automatic temp ban counts as the first, the repeat count starts over.', m_forget_n: 'The block has {0} permanent single bans now (permanent ban threshold {1}); since the last run at most {2} IPs were temp-banned at the same time (temp threshold {3}).', m_forget_d: 'Watching lasts {0} more days.', m_forget_d0: 'Less than a day of watching is left.',
      m_unban_t: 'Remove the ban on {0}?', 
      m_unban_dnd: 'Marked do not delete: the marker is removed too (csf.deny is backed up first).',
      m_ignore_t: 'Mute {0}?', m_ignore_b: 'Hidden from Needs review, with no email or Slack message; bans and lfd do not change.<br>To undo: Overview → Muted.', m_ignore_d: 'For', m_ignchg_t: 'Change how long {0} is muted?', m_ignchg_b: 'Current end: {0}. The new period counts from today; Forever lasts until removed by hand.',
      m_unignore_t: 'Stop muting {0}?', m_unignore_b: 'It shows up in Needs review again, and new violations send email and Slack messages again. Bans and lfd do not change.', m_run_t: 'Run now?',
      m_run_b: 'Does exactly what the scheduled (cron) run would: blocks over the threshold get banned and notifications are sent.', m_run_bp: 'The plugin is paused: the run adds no bans and sends no notifications; it only removes the provider and rented-server bans, the block counter and the ban guard.',
      m_dry_t: 'Dry run', m_dry_wait: 'Simulating a run without changing anything…', 
      m_upd_t: 'Update to v{0}?', m_upd_b: 'Runs update.sh; config.env and records are kept. Takes a few seconds.',
      m_upd_run: 'Updating…', m_upd_ok: 'Update complete.', m_upd_fail: 'The update did not complete; see the output.',
      t_started: 'Run started.', t_wait_fresh: 'Fetching the current status; try again in a few seconds.', t_done: 'Run finished.', t_busy: 'Another run is in progress, try again shortly.', t_cron_busy: 'A run is already in progress (started by cron or another request); results will show up here when it finishes.',
      t_err: 'Could not complete: {0}', e_bad_ip: 'not a valid IPv4 address', e_bad_input: 'the value is not valid', e_bad_asn: 'not a valid AS number (e.g. AS16276)', e_busy: 'a run or action is in progress; try again when it finishes', e_confirm_mismatch: 'the confirmation text did not match', e_no_script: 'engine file not found (check the install)', e_unknown: 'unknown request', e_unsafe_repo: 'an install file is not owned by root or is writable by others; for safety it is not updated from the panel, run update.sh over SSH', e_uptodate: 'already up to date', e_session: 'the session expired; reload the page', e_bad_target: 'invalid target', e_bad_value: 'invalid setting value', session: 'Session expired. Reload the page.', t_copied: 'Copied.',
      l_host: 'Hostname', l_fwd: 'the name resolves back to this IP (confirmed)', l_nofwd: 'the name does not resolve back to this IP (not confirmed)', l_noptr: 'No reverse DNS',
      l_owner: 'Owner', l_src: 'Data source', src_prov: 'provider: {0}', src_cc: 'country: {0}', src_pfx: 'announced range: {0}', src_csf: 'CSF data', src_cymru: 'Team Cymru', src_ripestat: 'RIPEstat', src_local: 'Local network data', src_cache: 'earlier lookup (could not be asked now: {0})', src_pfxc: 'earlier lookup (could not be asked now: {0})', src_serr: 'could not be asked ({0})', src_after: '{0} (not answering: {1})', k_OWNER_SOURCES: 'Owner sources', h_OWNER_SOURCES: 'The announced range and (when the network data has none) the provider are asked from these sources top to bottom: when a source cannot answer (timeout, DNS error, HTTP error) the next one is tried. "No record" is an answer too.', k_CYMRU_DNS: 'Team Cymru resolver', h_CYMRU_DNS: 'The DNS resolver Team Cymru lookups go to (e.g. 1.1.1.1). Empty: the server\'s own resolver (/etc/resolv.conf). Only these lookups change; the server\'s DNS settings are not touched.', os_c_on: 'State', os_c_ord: 'Order', os_c_dns: 'Resolver', os_up: 'Move up', os_down: 'Move down', os_dns_ph: 'server\'s resolver', os_ok: 'working · last answer {0}', os_fail: 'error: {0} · {1}', os_never: 'not asked yet', os_none: 'No source is enabled: the announced range is not asked, provider and country come from CSF data only.', os_cymru_d: 'over DNS (origin.asn.cymru.com)', bad_ipaddr: 'empty or one IPv4 / IPv6 address', os_ripestat_d: 'over HTTPS (stat.ripe.net), no key', os_local_d: 'Read from the network data downloaded to the server; no network request. The registry and allocation date also come from this data.', src_h: 'The provider (ASN) comes from the announced ranges of the network data (what the provider ban uses), the country from CSF\'s IP location data; from the owner sources when the data has no entry. The announced range (BGP prefix) is not in this data: it comes from the owner sources (Settings → Sources and refresh → Owner lookups).', l_reg: 'Registry', l_fw: 'Firewall', l_wl: 'Allow list', l_lfdign: 'Ignore (lfd)', l_lfdign_h: 'lfd does not ban addresses in this entry; it is not a firewall allow, a ban that is set still works.',
      l_pending: 'Watched', l_ign: 'Muted', l_none: 'None', l_perm_single: 'Permanent (single)',
      l_temp: 'Temp', l_nolookup: 'Owner and hostname lookups are off (Settings → Sources and refresh → Owner and hostname lookups).',
      l_abuse: 'AbuseIPDB', l_bgp: 'bgp.he.net', l_copy: 'Copy', bad_ip: 'Enter a valid IPv4 or IPv6 address, or an IPv4 range (e.g. 1.2.3.0/24).', v6_sub: 'IPv6 address', lv6_56: 'Site', v6r_sub: 'IPv6 range', v6r_note: 'For an IPv6 range the lines in the CSF files are shown: the range\'s own ban, the wider lines covering it and the records inside it. Ban history is kept for single addresses only.', v6r_cov: 'Covering records', v6r_in: 'Records inside', v6r_in0: 'No records inside this range.', v6r_more: 'First {0} records shown out of {1}.', v6r_c_note: 'Note', v6r_c_addr: 'Address', v6r_self: 'One of this server\'s IPv6 addresses is in this range: it cannot be banned.', v6_note: 'For an IPv6 address its state in the CSF files (ban, allow, lfd ignore) and its ban history are shown; a single address can be banned or allowed, and its block (/64), site (/56) and network (/48) can be banned.', v6_none: 'Owner and rule counts are not available for IPv6 yet.', ban6_64: 'Ban block (/64)', ban6_56: 'Ban site (/56)', ban6_48: 'Ban network (/48)', lv6_self: 'This server\'s IPv6 address is in this range: it cannot be banned.', m_ban6r_t: 'Ban {0}?', ip6r_unban_b: 'This range\'s {0} is removed.', ip6r_ban_b: 'Every address in the range, every port. A permanent ban is written to csf.deny marked "do not delete"; a temporary one goes to CSF\'s temp list and ends on its own. The ban also cuts connections this server opens to the range; single-address bans inside stay in place and allowed addresses keep passing. Services cannot be picked for an IPv6 range.', m_promote6r_b: 'The range is written to csf.deny as a permanent ban marked "do not delete" (kept even when CSF\'s list limit is reached) and its temporary ban is removed. Every port stays closed.', ip6_ban_b: 'Only this address, every port. A permanent ban is written to csf.deny marked "do not delete"; a temporary one goes to CSF\'s temp list and ends on its own. Services cannot be picked for an IPv6 address.', m_promote6_b: 'The address is written to csf.deny as a permanent ban marked "do not delete" (kept even when CSF\'s list limit is reached) and its temporary ban is removed. Every port stays closed.', v6_csf0: 'IPv6 is off in CSF (csf.conf IPV6 = 0): IPv6 lines in csf.deny and csf.allow are not turned into rules.', v6_cap: 'Showing the first {0} IPv6 entries (of {1}).',
      foot: 'CSF Auto-Group v{0} · signed in as {1}',
      tab_overview: 'Overview', tab_settings: 'Settings', tab_history: 'History', s_cfglog: 'Settings history', ev_loading: 'Loading…', dr_part_lv: 'Rule counts and watch records are loading…', ev_err: 'The event log could not be read ({0}); the list shows only the latest runs. The page retries by itself.', singles_s: 'singles', kd_win: 'in the last {0} days', kd_since: 'since {0}', kd_lines: 'lines', kd_same: 'no change', kr_warn: 'suspicious unit', kr_skip: 'skipped', kr_allow: 'violation from allowed IP', kr_po: 'open service', kr_ub: 'violation under a ban', kr_other: 'other', st_upd: 'Version and updates', upd_check: 'Check for updates', upd_checking: 'Checking…', upd_cur: 'Installed version', upd_ok: 'Up to date', upd_new: 'New version available: v{0}', upd_last: 'Last checked: {0}', upd_never: 'Not checked yet', upd_auto: 'While the page is open it also checks every half hour; a notice appears at the top when a new version is out.', upd_err_not_git: 'The install is not a git checkout; it can\'t be updated from the plugin (update.sh won\'t work either).', upd_err_unreachable: 'Could not reach GitHub; try again in a moment.', upd_err_detached: 'The repository is not on a branch; update over SSH.', hc_csf: 'CSF', hc_lfd: 'lfd', hc_cron: 'Cron', hc_csf_ok: 'Firewall rules are loaded', hc_csf_off: 'CSF is disabled (csf.disable)', hc_csf_testing: 'CSF is in testing mode (TESTING = 1)', hc_csf_norules: 'CSF rules are not loaded', hc_csf_missing: 'CSF not found (removed or not installed): no bans are applied', hc_csf_unknown: 'Status unknown (no iptables)', hc_lfd_ok: 'lfd is running', hc_lfd_down: 'lfd is not running: no new bans will arrive', hc_cron_ok: 'Runs happen on schedule', hc_cron_late: 'A run is overdue', hc_cron_none: 'The plugin\'s line is not in the crontab or its minute field can\'t be read (not */N or a single minute): run timing is unknown; with no line, runs do not start by themselves. It is written when Settings → General → Run frequency is saved.', sb_nocron: 'Runs are not scheduled', sb_fw: 'There is a problem with the firewall', sb_hr: 'There is a problem with the plugin', f_old: 'Old', old_h: '{0} block bans are older than {1} days.', old_auto: 'Automatic removal is on; they will be removed on the next run.', old_manual: 'Automatic removal is off (Settings → Ban rules → Old bans).', old_rm: 'Remove old ones ({0})', m_exp_t: 'Remove {0} old block bans?', m_exp_b: '{0} automatic block bans older than {1} days are removed from csf.deny; ones marked do not delete and ones tried in the last {2} days stay. If violations come from them again they are banned again. csf.deny is backed up first.', ev_expire: 'Old block removed', ev_limit_gone: 'Removed outside the plugin, watched', evh_limit_gone: 'This block or range ban of the plugin left csf.deny without the plugin: either CSF deleted its oldest unmarked lines when the permanent list reached its limit (CSF setting DENY_IP_LIMIT), or it was removed by hand; the record does not say which. The unit is now watched: if it meets the conditions of the Ban rules again within the watch period, it is banned again. If the list fills up often, raise DENY_IP_LIMIT.', exp_age: 'added {0} days ago', rep_n: 'repeat · {0} days', k_BLOCK_EXPIRE_DAYS: 'Old block ban limit', h_BLOCK_EXPIRE_DAYS: 'Automatic block bans older than this (except ones marked do not delete and ones tried within the period below) are grouped under the \"Old\" filter in the Active bans table.', k_BLOCK_EXPIRE_AUTO: 'Remove old block bans automatically', h_BLOCK_EXPIRE_AUTO: 'When on, block bans older than this are removed on every run and reported in the selected channels and in the panel. Only the plugin\'s automatic block bans: manual bans, ones marked do not delete and ones tried within the period above are left alone.', from_log: 'old entry', sn_server: 'Server', st_deps: 'Server requirements', st_deps_h: 'Tools the plugin uses and what happens when one is missing.', dep_ok: 'Found', dep_missing: 'Missing', dep_warn: 'Incomplete', dep_opt: 'optional', dep_csf: 'The firewall; it applies the bans.', dep_csf_x: 'Required: nothing works without CSF.', dep_crontab: 'Runs the job on schedule.', dep_crontab_x: 'Runs don\'t happen automatically; the schedule can\'t be changed from Settings.', dep_mail: 'Notification emails and the weekly summary.', dep_mail_x: 'No notification emails or weekly summary are sent.', dep_dns: 'Owner and hostname lookups.', dep_dns_x: 'No owner or hostname info; CC_IGNORE / CC_ALLOW and csf.rignore can\'t be checked, so blocks these lists would protect are banned too (a warning goes to the log).', dep_logrotate: 'Archives the log file when it grows (compresses the old one, starts a new file).', dep_logrotate_x: 'Log lines older than the keeping period are removed instead (fallback).', dep_logrotate_w: 'Installed, but the plugin\'s config file is missing; log lines older than the keeping period are removed for now. Re-run update.sh or install.sh.', dep_flock: 'Makes sure only one run happens at a time.', dep_flock_x: 'No protection against overlapping runs.', dep_timeout: 'Puts a time limit on commands the plugin runs.', dep_timeout_x: 'A stuck command can keep the page waiting.', dep_git: 'Updating from the plugin.', dep_git_x: 'The update check and the Update button don\'t work.', dep_modsec: 'cPanel\'s hit log (Hits List) is available; ban reasons show the ModSecurity rule\'s message.', dep_modsec_w: 'No cPanel hit log; messages are read from the ModSecurity log and rule files (an Imunify rule shows only its number when its message is not in the rule files).', dep_modsec_x: 'ModSecurity log not found; ban reasons show rules by number only.', dep_sqlite3: 'Reads the ModSecurity hit log.', dep_sqlite3_x: 'The hit log can\'t be read; messages come from the ModSecurity log and rule files (an Imunify rule shows only its number when its message is not in the rule files).', dep_imunify: 'The Imunify tab in the providers card; blocks containing Imunify-whitelisted IPs are not banned.', dep_imunify_x: 'The Imunify tab is hidden; the Imunify whitelist isn\'t checked (CSF\'s lists still are).', k_logfile: 'Status', log_rot: 'logrotate: archived past {2} MB, the last {3} archives are kept · now {0} · {1} archives.', k_LOG_ROTATE_MB: 'Log size (MB)', h_LOG_ROTATE_MB: 'Once the log grows past this size it is archived: the old one is compressed and kept, a new file is started (logrotate checks daily).', k_LOG_ROTATE_KEEP: 'Archives kept', h_LOG_ROTATE_KEEP: 'How many old log archives (compressed) are kept.', log_lines: '{0} lines · oldest {1} · {2}', no_cfglog: 'No settings changes yet.', ev_config: 'Settings changed', ev_test_mail: 'Test email', ev_test_slack: 'Test Slack message',
      st_notify: 'Notifications', st_mail: 'Notification email address', st_mail_h: 'The events with email ticked above go here.',
      st_lang: 'Language', st_lang_h: 'Language of the log, emails and this panel.', st_test: 'Send test email', st_test_h: 'The test email goes to:', old_LOG_MAX_LINES: 'Log line limit (old setting)', old_EVENTS_MAX: 'History line limit (old setting)', old_RUNS_MAX: 'Run record limit (old setting)',
      st_test_dirty: 'Save the new address first.', mail_whm: 'WHM contact address', mail_custom: 'Other address', mail_whm_h: 'Goes to the contact address in WHM → Basic WebHost Manager Setup: {0}. If it changes in WHM, the plugin follows.', mail_whm_none: 'No contact address found in WHM; emails go to root@localhost.', ic_fw: 'Firewall and plugin problems', ic_fw_w: 'Firewall, email / Slack delivery, state directory, run lock, CSF files, DNS, rules that cannot be applied · Email: once a day while it lasts and when resolved · Slack: once when it starts and once when resolved, right away', ic_list: 'List filling up', ic_list_w: 'Email: once a day while the list stays above {0}% and when it is back below, blocks removed outside the plugin in that run · Slack: right away when it goes above and back below {0}%, removed blocks in the batched message', ic_run: 'Run notices', ic_run_w: 'Bans, suspicious ranges and networks, skips, old-ban removal · by email at the end of the run; on Slack batched, at most every {1} (the setting on the Slack card)', ic_source: 'Source problems', ic_source_w: 'Rented-server and allowed-service lists that can\'t be downloaded; network data, owner data, the Imunify360 list, the CDN scan and CSF blocklists that can\'t be refreshed · Email: once a day while it lasts and when resolved · Slack: once when it starts and once when resolved, right away', k_IE_SOURCE: 'Email: source problems', k_IC_SOURCE: 'Slack: source problems', ic_review: 'Allowed-IP violations, open services, violations under a ban', ic_review_w: 'Once a day per IP, range or ban · not for muted ones', ic_svcx: 'Combined services file problems', ic_svcx_w: 'Apache rejected the new list or the web server could not be reloaded · once per problem, to Slack also when it is fixed', ic_digest: 'Weekly summary', ic_digest_w: 'Once a week, on the day chosen below', st_events: 'Events and channels', st_mail_c: 'Email', k_DIGEST_DAY: 'Day', h_DIGEST_DAY: 'The summary goes once a week, on this day.', st_digest_off: 'Weekly summary is off; turn it on in the Events and channels table.', nt_all: 'All channels set in WHM', nt_email: 'Email only', nt_slack: 'Slack only', nt_h_noslack: 'Slack: not set in WHM', nt_noslack_s: 'not set up', k_NOTIFY: 'Notification channels', ic_test: 'Send a Slack test', ic_test_h: 'Sent to the Slack channel set in WHM right away, whatever the settings.', k_IC_FIREWALL: 'Slack: firewall and plugin problems', k_IC_LISTFULL: 'Slack: list filling up', k_IC_RUN: 'Slack: run notices', k_IC_REVIEW: 'Slack: allowed-IP violations, open services, violations under a ban', k_IE_REVIEW: 'Email: allowed-IP violations, open services, violations under a ban', k_IE_SVCX: 'Email: combined services file problems', k_IC_SVCX: 'Slack: combined services file problems', k_IC_DIGEST: 'Slack: weekly summary', k_IE_FIREWALL: 'Email: firewall and plugin problems', k_IE_LISTFULL: 'Email: list filling up', k_IE_RUN: 'Email: run notices', k_IE_DIGEST: 'Email: weekly summary', st_thr: 'Ban rules', st_thr_h: 'When a ban is placed or a notification is sent; all counted in single (one-IP) bans.',
     
     
     
      tb_csf: 'Same as CSF', tb_now_csf: 'Now: {0} (csf.conf: LF_TRIGGER_PERM = {1}).', tb_now_def: 'Now: {0} — CSF has no single temp ban time (LF_TRIGGER off, or LF_TRIGGER_PERM permanent), the plugin\'s default.', tb_now_set: 'Now: {0}.', slow_d: 'spread-out temp bans: different IPs within {0}, not at the same time', slow_w: 'within {0}', thr_win: ' On this server lfd keeps login-failure bans for {0} (CSF: LF_TRIGGER_PERM or LF_*_PERM).', thr_win_0: ' lfd uses no temp bans on this server (LF_*_PERM of the enabled triggers is 1: permanent); temp singles come only from manual temp bans.',
      st_sched_h: 'More frequent runs ban a block that crosses the threshold sooner; the log and run records grow faster. Counting does not change: temp bans that start and end between two runs are counted on the next run.', cron_5: '5 min', cron_10: '10 min', cron_15: '15 min', cron_30: '30 min', cron_0: 'Hourly',
      k_LOOKUP: 'Owner and hostname lookups', h_LOOKUP: 'Shows ASN, organisation and hostname in notifications and here; suspicious range and network counts also go by owner and announced range.',
      k_LOOKUP_TIMEOUT: 'DNS timeout', k_BACKFILL_MAX: 'Blocks asked per run', h_BACKFILL_MAX: 'At most this many blocks have their owner asked each run; listed ones first. A large value makes runs longer.', k_IMUNIFY_BACKFILL: 'For Imunify360 as well', h_IMUNIFY_BACKFILL: 'This many more blocks are asked each run for the addresses in the Imunify360 list (0: none).', k_DIGEST_HOUR: 'Hour', h_DIGEST_HOUR: 'Server time; the summary goes with the first run after this hour on the chosen day.', k_SLACK_BATCH_MIN: 'Batch interval', slack_b0: 'no batching, every run', h_SLACK_BATCH_MIN: 'Run notices go to Slack at most once in this time, gathered in one message; problem notices go right away.', k_LIST_WARN_PCT: 'Usage notification', h_LIST_WARN_PCT: 'When CSF\'s permanent or temporary list is this full (percent) it is reported; the Overview card takes its colour at this threshold too.', k_REPEAT16_MIN: 'Repeat count', h_REPEAT16_MIN: 'A suspicious network marked on this many different days within the review period counts as "repeating" (if larger than the review period, that period is used).', h_LOOKUP_TIMEOUT: 'How long to wait for each query.', st_nodns: 'Neither dig nor host is installed; lookups won\'t work (dnf install bind-utils).',
      on: 'On', off: 'Off', st_general: 'General', st_general_h: 'How the plugin runs: on or paused, how often, and the language of the log and the emails.', st_notify_h: 'Which event goes to which channel; the email address, the Slack settings and the day and hour of the weekly summary.', st_server_h: 'Version and update, CSF\'s list limits, the tools on the server, the log file.', st_hist_h: 'Who changed which setting, when, from what to what.', g_review: 'Needs review', k_CLOUD_REFRESH_DAYS: 'Refresh lists every', h_CLOUD_REFRESH_DAYS: 'The rented-server lists are downloaded again this often.', k_CLOUD_FAIL_DAYS: 'Notify if not downloaded for', h_CLOUD_FAIL_DAYS: 'A list that fails to download for this many days in a row is reported in the selected channels and in the panel; the last downloaded list is used meanwhile.', k_SVC_REFRESH_DAYS: 'Refresh lists every', h_SVC_REFRESH_DAYS: 'The allowed-service lists are downloaded again this often.', k_SVC_FAIL_DAYS: 'Notify if not downloaded for', h_SVC_FAIL_DAYS: 'A list that fails to download for this many days in a row is reported in the selected channels and in the panel; the last downloaded list is used meanwhile.', k_GEO_REFRESH_DAYS: 'Refresh the ASN data', k_REFRESH_HOUR: 'Refresh hour', h_REFRESH_HOUR: 'Allowed-service lists, rented-server lists and the sites behind a CDN are refreshed in the first run after this hour (server time).', rh_off: 'No set hour', k_OWNER_TTL_DAYS: 'Look owners up again after', k_ABUSE_ON: 'AbuseIPDB lookups', h_ABUSE_ON: 'While off the key stays on the server but no lookup is sent; the IP and range cards show no AbuseIPDB line.', k_ABUSE_CACHE_H: 'Keep answers for', h_ABUSE_CACHE_H: 'An IP\'s or a range\'s answer is kept this many hours; opening the card again within that time does not ask AbuseIPDB. An error answer is kept for 10 minutes.', k_ABUSE_IP_MAX: 'Daily IP lookup limit', h_ABUSE_IP_MAX: 'Once this many IPs were asked today no new one is asked and the IP card says the limit is reached; the counter resets on the server\'s calendar day. The free plan allows 1,000 a day.', k_ABUSE_BLK_MAX: 'Daily block lookup limit', h_ABUSE_BLK_MAX: 'The same limit for the range card\'s AbuseIPDB check: it is asked when the card opens and the answer is kept for 24 hours. The free plan allows 100 a day; when they are used up the card says so.', k_ABUSE_MAX_AGE: 'Report period', h_ABUSE_MAX_AGE: 'Reports from this many last days count; the score and the number of reports follow it. The free plan accepts at most 30 days for a block lookup, so the range card uses at most 30.', h_OWNER_TTL_DAYS: 'A block\'s provider, country and announced range are kept this long; then a run looks them up again (a limited number of blocks per run), and until then the old info is used.', k_IMUNIFY_REFRESH_MIN: 'Refresh the Imunify360 list every', h_IMUNIFY_REFRESH_MIN: 'Imunify360\'s block list and whitelist on this server are read again this often (the whitelist is used when deciding a block ban: a block holding a whitelisted IP is not banned).', k_BLOCK_ACTIVE_DAYS: 'A tried block is not old for', h_BLOCK_ACTIVE_DAYS: 'If a banned block had an attempt within this time, old-block removal keeps it.', pv_refresh_n: 'Lists are refreshed every {0} days.', pv_stale: 'Last download {0}: the {1}-day refresh period is over. Refreshing happens in runs; see the run status on Overview.', pv_to_lists: 'Settings → Sources and refresh', im_q_ban: 'Banned ({0}). Is the ban working?', im_q_ban2: 'Banned ({0}). What came in the last 24 hours?', im_q_rule: 'What changes if banned ({0})?', im_aft_ok: 'Since the ban was set {0}, no requests reached the sites from open addresses: the ban is working.', im_aft_grace: 'The ban was saved {0}; {1} requests came from open addresses, all in the first 2 minutes after saving. None came after that: the ban is working.', im_aft_bad: 'The ban was saved {0}; {1} requests came from open addresses after the first 2 minutes ({2} IPs, the last {3}): the ban did not stop them. Examples below.', im_aft_none: 'The moment the ban was set is not in the event log; the numbers below include requests from before it.', im_lead: 'In the last 24 hours this provider\'s addresses sent {0} requests to the sites.', im_lead_cl: 'In the last 24 hours this list\'s addresses sent {0} requests to the sites.', im_b_op_tcl: 'All other addresses — open now', im_pt: 'port {0}: {1} requests', im_lead_al: 'Most came from allowed services; a ban does not touch them.', im_ip_n: '{0} IPs', im_req_n: '{0} requests', im_ok_n: '{0} successful', svc_mailin: 'Incoming mail (SMTP)', im_sv_col: 'Service', im_sv_in: 'Incoming', im_sv_ok: 'Successful', im_sv_cut: 'If banned', im_sv_cut_b: 'Ban', im_sv_cut_n: 'Rule', im_sv_al: 'Allowed', im_sv_al_h: 'From allowed addresses: CSF lets them in before any ban, a ban does not cut them.', im_sv_n: '{0} · {1} IPs', im_sv_none: 'no traffic', im_sv_open: 'stays open', im_sv_open_h: 'The ban rule does not close the ports of this service: connections to it are not cut by the ban.', im_sv_closed: 'closed', im_sv_closed_h: 'The ban rule closes this service. What is counted may have come before the ban or from allowed addresses.', im_sv_cut1: 'cut: {0} successful', im_sv_cut_h: 'The ban closes this service; there were successful connections from these addresses in the last 24 hours, the ban cuts them too.', im_sv_cut0: 'failures only', im_sv_cut0_h: 'The ban closes this service; in the last 24 hours these addresses had only failed or rejected connections.', im_sv_off: 'No traffic: {0}.', im_sv_dh: 'Other services in detail', im_sv_top_mailin: 'From → to', im_sv_top: 'Account', im_sv_ev: '{0} entries', im_sv_evc: 'Entries',im_b_al_t: 'Allowed addresses — not affected by a ban', im_b_al_d: 'CSF lets allowed services and csf.allow entries through before any ban.', pv_src_csfallow: 'csf.allow (entries added by hand)', m_svcban_t: '{0} is banned now', m_svcban_b: 'If this IP is added to the allowed services, CSF lets it through before every ban: today\'s ban and any later ones stop working. Add it only if it really is a service\'s address (payment notice, webhook).', m_svcban_ok: 'Add anyway', im_b_cl_t: 'Addresses in a rented-server list — already closed', im_b_cl_d: 'These requests come to a port the rented-server rule closes ({0}); 80 and 443 are counted separately.', im_b_cl_seen: 'Last request: {0}.', im_b_op_t: 'All other addresses — open now, a ban cuts these', im_b_op_tb: 'All other addresses', im_b_op_none: 'No requests from these addresses.', im_b_op_ex: 'Most: {0}, {1} requests ({2})', im_c_ok: '{0} successful', im_c_403: '{0} refused (403)', im_c_404: '{0} not found (404)', im_c_4: '{0} other errors (4xx)', im_c_3: '{0} redirected (3xx)', im_c_5: '{0} server errors (5xx)', im_v_safe_t: 'Banning looks safe', im_v_safe: 'None of the {0} requests that would be cut succeeded, so no known visitor or integration is cut.', im_v_safe_al: 'Allowed services ({0}) keep working.', im_v_warn_t: 'Careful: banning also cuts successful requests', im_v_crawl_t: 'Most requests a ban would cut look like crawling', im_v_crawl: '{0}% of the requests from open addresses come from {1} IPs that look like crawling: a user agent that says it is a crawler, a user agent shared by 10 or more IPs that behave like crawling, or requests to 3 or more sites. A count of successful requests alone does not mean real visitors; still check the open addresses list for a known service.', im_v_crawl_p: '{0}% of these requests come from IPs that look like crawling (Crawl signs).', cr_t: 'Crawl signs', cr_h: 'Requests from open addresses. Crawl signs: a user agent that says it is a crawler (bot, crawler, spider, or a tool such as curl or python), a user agent shared by 10 or more IPs that behave like crawling (at least 5 requests per IP on average, or half of the IPs visit 3 or more sites; real visitors behind a VPN make few requests), an IP that sent requests to 3 or more sites.', cr_n: '{0} IPs · {1} requests', cr_bots: 'Says it is a crawler: {0}.', cr_bots_ms: 'The user agent stays the same while the IPs change: a ModSecurity rule on that user agent does not depend on IPs and is more targeted than banning the whole provider.', cr_bots_ms1: 'The user agent names itself: a ModSecurity rule on it is more targeted than banning the whole provider.', cr_pool: 'Each of {0} user agents comes from {1} different IPs:', cr_pool1: 'One user agent comes from {1} different IPs:', cr_multi: '{0} IPs sent requests to 3 or more sites ({1} requests).', cr_page: '{0} IPs asked only for pages, never for files (css, js, images, fonts) ({1} requests).', cr_api: 'Form and API endpoints: {0}.', im_v_warn: 'Check who sent them in the open addresses list. If it is a known service (payments, shipping, marketplace): add it to Allowed services first if it publishes its addresses; otherwise don\'t ban this provider.', im_v_none_t: 'Banning changes nothing', im_v_none: 'No requests from this provider\'s open addresses in the last 24 hours.', im_h_t: 'Violations from this provider', im_h_csf: 'CSF holds {0} from this provider.', im_bt_nod: 'no date in csf.deny or the event log', im_h_bx: '{0} block bans (other sources)', im_h_ev: 'The event log mentions {0} IPs from this provider:', im_h_evl: '{0} · {1} · {2} IPs', im_h_why: 'Most common reason: {0}.', im_h_none: 'The event log mentions no IPs from this provider.', im_d_open: 'Open addresses: what a ban would cut', im_d_open_b: 'All other addresses', im_d_cloud: 'Addresses in a rented-server list', im_d_fails: 'Refused request examples', im_d_acodes: 'Responses allowed services got', im_d_asvc: 'Requests by service', im_d_afails: 'Refused request examples (most frequent)', im_d_acodes_h: 'The sites or ModSecurity gave these responses to allowed bots (e.g. 403 for a forbidden page). They are not violations, and a ban does not change them.', im_al_h: 'These requests came from an allowed service: CSF lets them through before any ban.', im_st_temp: 'banned temporarily · {0} left', im_st_temp_h: 'lfd temporary ban: lifted by itself when it expires.', im_st_deny: 'banned permanently', im_st_deny_h: 'This IP is in csf.deny.', im_st_deny24: 'range banned', im_st_cc_h: 'This address\'s country is banned in CSF (CC_DENY: every port; CC_DENY_PORTS: only the ports on the port list).', im_st_cloud_h: 'The address is on an active rented-server list; the rule chosen for that list under Providers → Rented-server lists (everything, the selected services, or everything but the selected ones) applies.', im_st_port: 'partial range ban · {0}', im_st_port_h: 'A port line in csf.deny covers this address: only the listed ports are closed.', im_st_asn_h: 'This address belongs to a provider with a provider ban; what the rule cuts is written next to it.', im_st_tempr: 'range banned temporarily · {0} left', im_st_tempr_h: 'A temp ban covers a range this IP is in (the plugin\'s temp block ban or a manual csf -td); it lifts when it expires.', im_st_watch: 'block watched', im_st_watch_h: 'This IP\'s /24 block is watched (it had a temp block ban, or its permanent ban was removed outside the plugin): if, within the watch period, as many of its IPs as the temp threshold are temp-banned at the same time, or permanent singles reach the permanent ban threshold, the block is banned for good.', im_st_watch_uh: '{0}, which contains this address, is watched (the plugin had temp-banned it automatically): if it is temp-banned automatically again within the watch period, the repeat setting under Settings → Ban rules applies.', im_st_watch_u: '{0} watched', im_st_deny24_h: 'A range this IP is in (/24, /16 …) is in csf.deny.', im_st_imu: 'on the Imunify360 block list', im_st_imu_h: 'On Imunify360\'s block list on this server.', im_st_all: 'All of them now:', im_st_none_h: 'Not in csf.deny, temp bans or the Imunify360 block list.', im_st_alw: 'allowed', im_st_alw_h: 'On the allow list: bans do not apply to this address.', im_st_ineff_h: 'A ban covers this address, but the allow entry comes first; the ban does not work.', im_st_imug: 'on the Imunify grey list', im_st_imug_h: 'Imunify360 grey list: it can only reach the verification page (WebShield); other connections are closed.', im_st_tempp: 'temp partial ban · {0} · {1} left', p_t2: '{0} single bans', p_g2: '{0} block bans', p_last2: 'last violation {0}', p_svc: 'Services: {0}', p_svc_rep: 'repeat bans (no service record) {0}', p_cl3: '+{0} bans in the {1} list (already closed)', p_b2: '+{0} block bans from other sources', p_b_h: 'Ranges in csf.deny not added by CSF Auto-Group; they carry no ranking weight and only break ties.', pv_inlist2: 'Provider-banned', pv_inlist_h: 'This provider is on the provider ban list and saved.', pv_inlist_u: 'On the ban list · not saved', pv_inlist_uh: 'Added to the list on the Providers tab but not saved yet; its rule is applied on save.', t_cc: 'Country: {0} ({1})', t_asn: '{0}: provider number (ASN) — the organisation announcing these addresses', t_chipn: 'Entries under this filter', im_rsn_n: '{0} IPs', imr_CAPTCHA_DOS_ALERT: 'Asked for the captcha page too often: DoS-like load', imr_WAF_BRUTEFORCE: 'Password guessing caught by the web application firewall', imr_SMTP_BRUTEFORCE: 'Mail password guessing', imr_SSH_BRUTEFORCE: 'SSH password guessing', imr_FTP_BRUTEFORCE: 'FTP password guessing', imr_PORT_SCAN: 'Port scan', imr_DOS_ALERT: 'Too many connections (DoS-like load)', imr_other: 'Imunify360 block reason: {0}', dnd_s: 'kept', dnd_h: 'Marked \"do not delete\" in csf.deny: CSF does not remove this ban even when the list is full, and the plugin\'s old-block removal leaves it alone.', st_tip: 'The current state of this entry', k_perm_h: 'csf.deny: CSF\'s permanent ban list. The limit is DENY_IP_LIMIT in csf.conf; when full, CSF removes the oldest line not marked do not delete.', k_temp_h: 'CSF\'s temporary ban list. The limit is DENY_TEMP_IP_LIMIT in csf.conf.', kd_tip_up: '{0}: up {1}', kd_tip_dn: '{0}: down {1}', from_log_h: 'Work from before the event log started, read from the plugin\'s log file. IP and reason show when the log has them.', pv_tile_wait: 'downloaded on save', pv_tile_none: 'not downloaded yet', pv_tile_off: 'Removed: {0} (Add service brings it back)', pv_card_own: 'list added by hand', pv_card_rm: 'Remove the {0} box', pv_sub_rm: 'Remove the {0} source', pv_sub_rm_s: 'Remove', pv_src_add: 'Add source', pv_add_cl: 'Add list', pv_add_svc: 'Add service', m_add_restore: 'Built-in', m_add_new: 'New box', m_add_src_h: 'New source', m_add_src_t: 'Add a source to {0}', sd_btn: 'Details', s_lv: 'Wider levels', l_own: 'Its own ban', l_part_ip: 'Partial (this IP)', lv_c1: 'Level', lv_c2: 'Range', lv_c3: 'State', lv_24: 'Block', lv_16: 'Network', lv_pfx: 'Announced range', lv_cc: 'Country', lv_asn: 'Provider', lv_cl: 'Rented-server list', lv_bkl: 'Blocklist', lv_bkl_st: 'this IP is in the list · everything closed (incoming)', bkl_h: 'A CSF blocklist (csf.blocklists): lfd downloads the list regularly and drops incoming traffic from its addresses on every port; an address on the allow list still passes.', lv_port: 'CSF port line', lv_perm_x: 'banned permanently (line not added by the plugin)', lv_part: 'partially banned · {0}', lv_under: 'inside the {0} ban', lv_also_under: 'also inside the {0} ban', lv_none: 'not banned', rg_l_cnt: 'Rule count', lvt_lead: 'What the plugin counts for this unit. When a row reaches its threshold, the result in the last column happens.', lvt_ow: 'In a network (/16) the count is per provider; this count is for:', lvt_h_what: 'Counted', lvt_h_n: 'Count / threshold', lvt_h_su_pfx: 'Separate blocks / threshold', lvt_h_su_n16: 'Separate sub-units / threshold', lvt_h_su_wid: 'Separate networks / threshold', lvt_h_r: 'When reached', lvt_p_perm: 'Permanent single bans', lvt_p_same: 'Temp single bans at the same time', lvt_p_slow: 'Different IPs temp-banned within {0}', lvt_p_all: 'Single bans (permanent and temp together)', lvt_r1: 'notifies', lvt_r2: 'bans temporarily', lvt_r3: 'bans permanently', lvt_hit: 'threshold reached', blk_closed: 'The service of {0} of the singles is already blocked (provider, country, rented list or partial ban): they do not count toward the block threshold; counted {1}/{2}.', tsp_0: 'never', tsp_n: 'permanent at ban {0}', m_asn_b0: 'Connections from the network (ASN) of {0} are banned; the rule below decides what closes.', lv_watch: 'watched since {0}', lv_watch_held: 'watch record (since {0}) goes on if the ban is removed', m_ban1_no_t: '{0} cannot be banned', m_ban1_alw: 'This IP is on the allow list ({0}) and allowed on every port: a ban does not work. Remove the allow first (IP card → Allow list).', m_ban1_self: 'This is the server\'s own address: it is not banned.', m_ban1_own: 'This IP already has its own ban; change or remove it from the IP card.', m_ban1_cov: 'This IP is already inside a wider ban and fully closed.', rg_own_mix: 'The blocks of this range with a known owner belong to {0} providers: {1}.', lv_pfx_same24: 'The range its owner announces is this block itself; there is no wider announced range.', lv_pfx_same16: 'The range its owner announces is this network itself.', lv_asn_none: 'no provider ban', lv_cc_none: 'no country ban', lv_cl_st: 'this IP is in the list · {0}', ip_ban: 'Ban IP', ip_unban: 'Remove ban', ip_ban_t: 'Ban IP · {0}', ip_ban_b: 'Only this IP. A permanent ban is written to csf.deny marked "do not delete" (not removed even when CSF\'s list limit is reached); a temporary one goes to CSF\'s temp list and ends on its own.', ip_ttl_h: 'Duration', ip_in_bkl: 'This IP is in CSF\'s blocklist {0} right now: every incoming connection is already dropped. The list changes daily; the IP\'s own ban stays.',
      ab_t: 'AbuseIPDB', ab_h: 'Optional: AbuseIPDB reputation in the IP and range cards and the ban windows.', ab_d: 'With a free AbuseIPDB API key, opening an IP card asks about that IP only (nothing else about this server is sent); opening a range card (/24 or narrower) asks for its reported addresses in one check. Lists, runs, emails and Slack never query. The key is not kept with the settings but in a separate file only root can read; only its last 4 characters show here.', ab_d0: 'Nothing is sent to AbuseIPDB without a key. Get one from a free account on abuseipdb.com (Account → API); once it is saved, the switch, the cache time and the daily limits show here.', ab_set_h: 'The key is in a separate file on the server; the panel only knows its last 4 characters.',
      bk_t: 'CSF blocklists', bk_how: 'Turning a list on removes the # at the start of its line in csf.blocklists and restarts csf and lfd (csf -ra); lfd downloads the list and refreshes it itself when it is due. The plugin never turns a list on by itself; it only turns off lists it turned on and leaves lists turned on by hand alone.', bk_sec_h: '{0} of {1} lists on', bk_none_on: 'No list is on.', bk_off_n: 'Lists that are off ({0})', bk_p_n: '{0} IPs / ranges at the source (checked {1})', pv_src_self: 'The server itself (127.0.0.1 and its own IPs; CSF does not filter them, no ban cuts them)', bk_p_v6: 'IPv6 list: {0} IPv6 lines at the source (the plugin does not measure IPv6 addresses)', bk_p_empty: 'source empty: the list gives no addresses', bk_p_dead: 'source does not open (HTTP {0})', bk_p_dead0: 'source could not be reached', bk_p_dead_r: 'source could not be fetched: {0}', bk_p_priv: 'contains private / reserved ranges: it cuts connections from these addresses arriving over the network card (for example servers on the same private network). Connections inside the server and to its own IP are not cut; CSF does not filter them', sd_st_bk: 'The list is on: new connections from its addresses are dropped on every port (allowed addresses excepted).', sd_st_bk0: 'The list is off. If turned on, new connections from its addresses are dropped on every port (allowed addresses excepted); below are the offending IPs in the list and, on request, the last 24 hours of requests.', bk_lay: '{0} IPs / ranges · {1}', bk_lay_nf: '{0} enabled lists have no file', bk_h: 'CSF\'s own lists (csf.blocklists): traffic from addresses in a list that is on is dropped on every port; allowed addresses pass.', bk_n: '{0} IPs / ranges loaded · last download {1}', bk_nofile: 'No list file; lfd\'s last line for this list: {0}', bk_nofile0: 'No list file; lfd\'s log has no line for this list.', bk_mine: 'turned on from the panel', bk_hand: 'turned on by hand (the plugin does not turn it off)', bk_hand_h: 'This list was turned on by hand; the plugin only turns off lists it turned on. To turn it off, put # at the start of its line in csf.blocklists and run csf -ra.', bk_noipset: 'LF_IPSET is off in CSF: CSF notes that long lists loaded without ipset can cause network and performance problems (csf.blocklists).', bk_ro: 'csf.blocklists can not be written; the lists are only shown.', bk_csfr: 'CSF blocklists: on save the # at the start of the list\'s line in csf.blocklists is removed (added when turning off) and csf -ra runs. Reloading takes a few seconds (4–5 s measured); the firewall is open meanwhile. The change is written to the settings history.', bk_wait: 'Reloading CSF…', k_ABUSEIPDB_KEY: 'AbuseIPDB key', k_SVC_EXPORT: 'Combined services file', k_SVC_EXPORT_RELOAD: 'Reload the web server when it changes', pv_svcx_bad: 'The last list {0} failed the Apache test, the previous file is kept: {1}', pv_svcx_nosvc: 'The file is not written because allowed services are off on the Providers tab.', pv_svcx_h: 'The addresses on the allowed services list are also written to a single file for ModSecurity and PHP (single IPs without a prefix). If Apache is installed, the new list is run through Apache\'s configuration test before it replaces the file; if it fails, the previous file stays.', pv_svcx_rl_h: 'ModSecurity reads the file only when it starts: when the file changes, /scripts/restartsrv_httpd --graceful runs; there is no reload on days it does not change.', pv_svcx_st: '{0} IPs / ranges · last written {1}', pv_svcx_none: 'The file has not been written yet.', pv_svcx_rl: 'last reload {0}', pv_svcx_rlf: 'last reload {0} failed (exit {1})', pv_svcx_off: 'While off the file is not updated; if it exists it stays on disk as it is, and a rule reading it keeps using the old list.', k_bkl: 'CSF blocklist {0}',
      ab_k: 'API key', ab_edit: 'Change', ab_lim: 'today\'s query limit is reached ({0}/{1}); the limit is in Settings → Server → AbuseIPDB', ab_today: '{0} IP and {1} block checks today',
      ab_b_run: 'Checking AbuseIPDB ({0} of {1} block checks used today)…',
      ab_b_wide: 'AbuseIPDB\'s standard plan checks ranges up to /24; a block inside this range is checked when its card opens.', ab_b_none: 'No address in this range was reported in the last {0} days.',
      ab_b_sum: '{0} addresses reported (last {2} days) · highest score {1}/100', ab_b_at: 'checked {0}', ab_b_402: 'This range is beyond the AbuseIPDB plan\'s limit (the standard plan checks up to /24).',
      ab_c_score: 'Score', ab_c_rep: 'Reports', ab_c_repv: '{0} reports · last {1}', ab_ph: 'abuseipdb.com → Account → API', ab_ph_new: 'type a new key to change it', ab_clr: 'Remove key', ab_clr_t: 'Remove the AbuseIPDB key?',
      ab_clr_b: 'The key is deleted from the server; the IP and range cards no longer show AbuseIPDB. Saved answers expire when the cache time is up.', ab_bad: 'The key must be letters and digits only (20–200 characters).',
      ab_err: 'could not query (HTTP {0}): {1}', ab_score: 'abuse score {0}/100', ab_rep: '{0} reports ({1} users)', ab_rep_w: '{0} reports ({1} users, last {2} days)', ab_rep0: 'no reports', ab_rep0_w: 'no reports in the last {0} days', ab_lrep: 'last report {0}', ip_ttl0: 'Permanent', ip_md_all: 'All connections from and to this IP are cut.', ip_md_svc: 'Only connections from this IP to the selected services are blocked; everything else stays open. A ban on selected services is permanent.', ip_sum_all_close: 'everything from and to this IP', ip_sum_svc_close: 'connections from this IP to: {0}', ip_sum_svc_open: 'everything else; connections from this server to the IP too', ip_svc_att_h: 'This IP hit this service (from its ban history)', ip_h_att_pre: 'Services in this IP\'s ban history are selected: {0}.', ip_h_no_att: 'This IP has no ban history and no failed logins in the logs; pick the services to block.', ip_h_scan: 'Port scans from this IP are recorded too; "Everything" may fit better.', ip_h_part_sug: 'This IP\'s violations only target: {0}. Blocking just these may be enough.', ip_h_part_rest: 'It also has violations with no service on record (repeat ban or other); a service choice blocks only the selected ones.', ip_h_dns_blk: 'Blocking DNS may also affect mail and visits from this IP if this server hosts the DNS for its domains.', ip_unban_t: 'Remove ban · {0}', ip_unban_b: 'This IP\'s {0} is removed.', ip_k_perm: 'permanent ban', ip_k_temp: 'temporary ban', ip_k_part: 'partial ban (selected services)', own_none: 'no provider', own_none_h: 'Team Cymru returns no provider (ASN) for this address: the range is not announced on the internet right now. It is asked again when the owner cache expires.',csfr_note: 'This reloads CSF (csf -r): for a few seconds no ban works.', m_bant_t: 'Ban {0} for {1}?', m_bant_b: 'This blocks all {0} addresses in the range for {1}. CSF lifts the ban itself when the time is up; it is not marked "do not delete".', al_btn: 'Allow…', al_rm: 'Remove allow', al_ok: 'Allow', al_t: 'Allow · {0}', al_ttl0: 'No end',
      al_b: 'The IP is written to the firewall\'s allow list: accepted on every port before every ban (its own ban, block, network, provider, country and rented-server bans). lfd can still ban it, but the ban does not work.',
      al_pl: 'An allow with no end goes to csf.allow and stays until removed by hand.', al_tl: 'A temporary allow goes to CSF\'s temporary allows; CSF removes it when the time is up.',
      al_note: 'Note (optional)', al_note_ph: 'e.g. office, backup server', al_note_h: 'The note is written on the allow line. At most 60 characters; these characters can not be used:',
      al_deny: 'With an allow with no end, this IP\'s permanent ban in csf.deny is deleted too: CSF does that itself when allowing.', al_deny_t: 'With a temporary allow this IP\'s permanent ban stays in csf.deny: it does not work while the allow lasts and works again when it ends.', al_deny_dnd: 'This IP\'s permanent ban is marked "do not delete": CSF does not delete it from csf.deny; the line stays but does not work, because the allow comes first.', al_temp: 'Its temporary ban stays listed but does not work; if the allow is removed before it expires, it works again.',
      ual_t: 'Remove allow · {0}', ual_b_perm: 'This line is deleted from csf.allow:', ual_b_temp: 'The temporary allow ({0} left) is removed.', ual_bans: 'The bans covering this IP work again once the allow is gone.',
      w_allow1: 'Allowing…', w_unallow1: 'Removing the allow…', e_bad_note: 'Invalid note: at most 60 characters; # | \\ " \' ` $ ; < > can not be used.',
      ev_manual_allow: 'Allowed', ev_manual_unallow: 'Allow removed', ev_ttl: 'for {0}', ev_ttl_new: 'new duration: {0}', ev_note: 'note: {0}', ev_undeny: 'its permanent single ban was lifted too', ev_tallow: 'temporary allow',
      rb_ttl_d: 'A temporary ban leaves the bans, watches and partial bans inside in place; when the time is up the range is back to how it was before.',
      m_unban_tm: 'The temporary ban is lifted before it ends. The bans inside are still in place.', m_unban_tb: 'The temp block ban is lifted before it ends.',
ip_unban_lfd: 'lfd set this ban; if lfd sees the same violation again after removal it bans again.', cm_mixed: 'The rules differ', rule_svc: 'closed: {0}', rule_all: 'everything closed', rule_exc: 'everything closed, open: {0}', rule_none: 'nothing closed', lv_asn_s: 'provider ban · {0}', lv_cc_s: 'country ban · {0}', cm_chg2: 'Change the rule', cm_t: 'What to block · {0}', cm_ok: 'Apply', cm_lead: 'The choice applies to new connections from these addresses to this server. Connections this server opens to these addresses (backups, APIs, outgoing mail) are never cut. Takes effect when saved.', cm_att_n: 'Badge: IPs that hit that service (event log, single bans in csf.deny, temp list).', cm_att0: 'No violations recorded from these addresses.',
      
      cm_mail25: 'With mail sending closed, mail from mail servers on these addresses to the hosted domains (port 25) is refused too.',
      
      ap_row: 'Violations on a service the rule does not cut: {0}', ap_row_h: 'This provider\'s rule does not cut this service, and the provider hit it. The rule is changed from the provider\'s line on the Providers tab or with "Change the rule" in the menu; it affects this provider only.',
      
      
      
      
      
      cm_md_all: 'Every new connection from these addresses is cut.', cm_md_svc: 'Only new connections from these addresses to the selected services are blocked; everything else stays open.', cm_md_exc: 'Every new connection from these addresses is cut; the selected services stay open.', cm_svc_h_in: 'Keep open', cm_svc_x_exc: 'Other ports (keep open)', cm_sum_all_close: 'every new connection from these addresses', cm_sum_all_open: 'connections this server opens to these addresses', cm_sum_svc_close: 'new connections from these addresses to: {0}', cm_sum_svc_open: 'everything else; connections this server opens to these addresses too', cm_sum_exc_close: 'every other new connection from these addresses', cm_sum_dns2: 'DNS', cm_svc_att_h: '{0} IPs hit this service (from ban reasons)', cm_h_scan: 'Port scans from these addresses are recorded too ({0} IPs); "Everything" may fit better.', cm_h_exc_att: 'Some of the services kept open were hit from these addresses: {0}.', cm_h_part_sug: 'Violations from these addresses only target: {0}. Blocking just these may be enough.', cm_h_part_rest: 'Also {0} violations have no service on record (repeat ban or other); a service choice blocks only the selected ones.', cm_h_dns_web: 'Web may also need DNS: crawlers and visitors in this list may resolve the domains on this server\'s DNS before connecting.', cm_h_dns_blk: 'Blocking DNS may also affect mail and visits from these addresses if this server hosts the DNS for its domains.', sd_s_cl_open: 'in the rented-server list · {0} open', sd_s_cl_in: 'in the rented-server list · no service on record', sd_s_asn_open: 'in the provider ban · {0} open', sd_s_asn_in: 'in the provider ban · no service on record', sd_h_open_cl: 'There are violations on services the rule does not block: {0}.', sd_h_ok_cl: 'The rule blocks every service that was hit.', in_bkl: 'This whole range is in CSF\'s blocklist {0}: every incoming connection is already dropped. The list changes daily; the range\'s own ban stays and also cuts connections from this server to the range.', in_cloud_all: 'This range is in the {0} list: the rule already blocks every new connection from it ({1}). A ban also cuts connections from this server to the range.', sd_t: '{0} · details', sd_load: 'Reading the offending IPs…', sd_nolist: 'This list has not been downloaded yet; the IPs show after the first download.', sd_nov4: 'This list has no IPv4 addresses (an IPv6 list, an empty source or one that does not open; the row says which). The offending IP table and Measure impact only measure IPv4 addresses.', sd_n: '{0} offending IPs (event log, single bans in csf.deny and the temporary list)', sd_n0: 'No offending IP from this source in the event log, csf.deny or the temporary list.', sd_more: 'The newest {0} IPs are shown; {1} in all.', sd_c_last: 'Last record', sd_c_from: 'Record', sd_c_now: 'Now', sd_f_deny: 'permanent single ban', sd_f_temp: 'temporary ban', sd_s_none: 'not banned', sd_st_svc: 'Allowed-service list: CSF allows these addresses before any ban.', sd_s_svc: 'allowed: bans do not work', sd_h_svc: 'Violations from these IPs are not cut by a ban. If the service really uses these addresses they stay allowed; if one is abused, exclude it from the allowed service (IP card → Exclude from allowed services).', sd_s_alw: 'allowed: bans do not apply', sd_s_asn: 'closed by the provider ban', sd_s_cl: 'closed by the rented-server list', sd_st_new: 'The provider ban applies when saved; not banned now.', sd_st_cl: 'The rented-server rule is on · {0}.', sd_st_cl0: 'The rented-server rule is off or not saved: this list closes nothing now.', sd_st_cl_new: 'This list is not saved: it closes nothing right now (once saved: {0}).', sd_st_cl_dr: 'Unsaved change ({0}).', sd_w_t: 'Requests and logins in the last 24 hours', sd_w_h: 'Counts what came from this source in the last 24 hours of web, mail, FTP, cPanel and SSH logs; with large logs this can take a minute.', m_add_flt: 'Filter', m_add_flt_ph: 'filter (optional) · e.g. service=EC2', m_add_lnk: 'Link on the page', m_add_lnk_ph: 'link pattern if the address is a page (optional)', m_add_flt_h: 'With no filter every IPv4 range at the address is taken. In a JSON list field=value, several conditions with & (the built-in AWS box uses service=EC2, Azure name=AzureCloud; for one region service=EC2&region=eu-north-1); in plain text or CSV ~text (only lines containing the text). If the address is a page rather than a list, the "Link on the page" pattern finds the list\'s link, * matches anything (built-in Azure box: download.microsoft.com/*ServiceTags_Public_*.json).', m_add_flt_ip: 'The filter and the page link only apply to an https address.', m_add_bad_flt: 'The filter must be field=value (several with &) or ~text.', m_add_bad_lnk: 'The link pattern can hold letters, digits, . _ ~ / : - and *.', m_add_title: 'Box title', m_add_desc: 'Description', m_add_srcs: 'Sources', m_add_row: 'Add a source row', m_add_sname: 'Source title', m_add_sname_o: 'Source title (may stay empty with one source)', m_add_need_t: 'Type the box title.', m_add_need_u: 'Type the address of at least one source.', k_SRC_LABELS: 'Box and source titles', im_aft_ok24: 'The ban was set {0}; in the last 24 hours no requests reached the sites from open addresses: the ban is working.', im_aft_bad24: 'The ban was set {0}; in the last 24 hours {1} requests from open addresses got past it ({2} IPs, the last {3}). Examples below.', im_aft_h: 'Open address: an address of the provider the ban should cut (not an allowed service, a rented-server list or a site behind a CDN). If the ban works, none of these reach the sites; the measurement reads the last 24 hours of site logs.', im_aft_none_l: 'When the list was turned on is not recorded; the numbers below cover the whole last 24 hours.', im_aft_ok_l: 'The list was seen on {0}; since then no request reached the sites from its addresses: the list works.', im_aft_ok24_l: 'The list was seen on {0}; in the last 24 hours no request reached the sites from its addresses: the list works.', im_aft_grace_l: 'The list was seen on {0}; {1} requests came from its addresses, all in the first 2 minutes. None after that: the list works.', im_aft_bad_l: 'The list was seen on {0}; after the first 2 minutes {1} requests came from its addresses ({2} IPs, last {3}): the list did not cut them. Examples below.', im_aft_bad24_l: 'The list was seen on {0}; in the last 24 hours {1} requests from its addresses got past it ({2} IPs, last {3}). Examples below.', im_aft_h_l: 'Listed address: not an allowed service, another rented-server list or a site behind a CDN. If the list works, no request reaches the sites from them; the check reads the last 24 hours of site logs.', m_add_url: 'Address', m_add_ok: 'Add', m_add_svc_h: 'The address can be an https list or a single IP / range. These addresses pass before every ban.', m_add_long: 'Box and source name together: at most 60 characters.', m_add_bad_url: 'The address must start with https://.', m_add_bad_val: 'The address must be an https:// list or an IP / range.', pv_tile_pot_h: '{0} of the offending IPs in the event log, the single bans in csf.deny and the temporary list fall in this list. Click to see the IPs, their services and last records.', pv_tile_addr_h: 'Show or change the address the list is downloaded from', st_src: 'Sources and refresh', st_src_h: 'Information the plugin gets from outside: IP owners, downloaded lists, network data and the Imunify360 list, and how often each is refreshed.', g_old: 'Old bans', k_cron: 'Run frequency', g_blk: 'Automatic ban rules', k_RULE_PFX_WIDEST: 'Widest announced range', h_RULE_PFX_WIDEST: 'A range announced wider than this is not handled at this level; its blocks count at the network (/16) level. With automatic bans on, this also sets the most addresses one rule can close.', wide_v: '/{0} · {1} addresses', ev_add24_r: 'Range ban', ev_temp24_r: 'Temp range ban', evh_add24_r: 'Range ban — {0}: enough single bans piled up in it, and the automatic ban setting under Settings → Ban rules banned it permanently. The single bans stay.', evh_temp24_r: 'Temp range ban — {0}: enough single bans piled up in it, and the automatic ban setting temp-banned it; it is now watched. It ends on its own; if it is banned again while watched, the repeat setting under Ban rules may make it permanent.', k_BANLOG_DAYS: 'Ban history kept for', h_BANLOG_DAYS: 'Every single ban (temp or permanent, when, how long, why) is kept this many days after it ends: history on the IP and range cards, the service behind a PERMBLOCK, the provider ranking. Kept at least as long as the counted period of permanent singles.', l_bl: 'Ban history', bl_c1: 'Started', bl_c2: 'Ban', bl_c3: 'Reason', bl_t: 'Temp, {0}', bl_p: 'Permanent', bl_on: 'in place', bl_end: 'ended {0}', bl_early: 'removed before its time {0}', bl_early_x1: 'removed before its time (when is not recorded)', bl_early_xn: 'Bans without a removal time were removed before the ban history started: neither lfd\'s log nor the temp list records when.', bl_rm: 'left the list {0}', bl_rm_cov: 'left the list {0}; a range ban covers it now', bl_nod: 'no date', bl_ev: 'Banned at this time (from the event log; start and length not recorded)', g_own: 'Owner lookups', g_cl: 'Rented-server lists', g_svc: 'Allowed-service lists', g_log: 'Log file', k_lines_full: '{0} / {1} lines used', pv_exp_h: 'Experimental: a new layer. A wrong setting can cut a service; use Measure impact before adding a provider.', lay_on_h: 'On: this layer is applied in CSF.', lay_warn_h: 'On, but something needs attention (e.g. a list fails to download or addresses are not loaded into CSF yet); details are in the card.', lay_off_h: 'Off: this layer is not applied in CSF.', dep_ok_h: 'Installed on the server and usable by the plugin.', dep_missing_h: 'Not found on the server: the function next to it does not work.', upd_new_h: 'A newer version is in the repository; Update installs it.', l_part_h: 'Partial ban: only the chosen services (ports) are closed, the rest stay open.', terms_h: 'A short glossary of the words the panel uses (single, block, network, kept, rented-server list…)', p_svc_h: 'Unknown: lfd made these IPs permanent as repeat bans (PERMBLOCK); that line does not name the service. The service is read from the earlier temp ban in the ban history or from the trigger on the PERMBLOCK line ([LF_…]); with neither, it is unknown.', 'svs_google-common': 'Googlebot', 'svs_google-common_h': 'Google\'s search crawler (Googlebot and common crawlers). Needed for the sites to appear in Google.', 'svs_google-special': 'Special bots', 'svs_google-special_h': 'Special Google crawlers like AdsBot and Storebot (ads and shopping checks).', 'svs_google-user': 'User requests', 'svs_google-user_h': 'Google requests triggered by a user (site verification, feed reader…).', 'svs_google-user-google': 'User requests (Google)', 'svs_google-user-google_h': 'User-triggered requests from Google\'s own network.', 'svs_openai-gptbot': 'GPTBot', 'svs_openai-gptbot_h': 'OpenAI\'s crawler for AI training. It asks for many pages quickly; some security tools report it as an violation.', 'svs_openai-search': 'Search bot', 'svs_openai-search_h': 'OAI-SearchBot: needed for the sites to appear in ChatGPT search.', 'svs_openai-user': 'ChatGPT user requests', 'svs_openai-user_h': 'ChatGPT-User: requests made when someone asks ChatGPT to open a page. Anyone can point it at any address.', pv_ex_except: 'Excluded from allowed services', h_SVC_EXCEPT: 'These addresses are not allowed even if an allowed-service list contains them; their bans in csf.deny work. One IP or range per line (e.g. 74.7.241.35).', v_allow_ban: 'Its ban in CSF does not work either.', dr_exc_btn: 'Exclude from allowed services', dr_exc_h: 'The IP is taken out of the allowed-service list and its ban starts working. The service\'s other addresses stay allowed.', dr_wl_csfallow: 'The allow comes from a line in csf.allow; remove that line for the bans to work.', l_who: 'Who', m_exc_t: 'Exclude {0} from allowed services?', m_exc_b: 'This address is in the {0} list, so no ban cuts it now. Once excluded, the allowed-service list is rewritten without it and the address is taken out of CSF\'s allow set (CSF reloads if LF_IPSET is off); the address\'s bans work. The service\'s other addresses stay allowed. To undo: Providers → Allowed services → Excluded from allowed services.', t_exc_ok: '{0} excluded from allowed services.', im_bt: 'Bans on these addresses (in CSF, now)', im_bn: 'These addresses have {0} bans: {1}.', im_bl: 'The last one {0}.', im_bk_p: '{0} partial bans', im_bo: '{0} close services no other layer closes: these bans do the work.', im_bc: '{0} hit a service that a rented-server list ({1}) already closes.', im_ba: '{0} are on allowed addresses ({1}): these bans do not work, because CSF applies allows before bans. Cut an allowed-service address with \"Exclude from allowed services\" in the IP card, and a csf.allow entry by removing that line.', im_bs: 'Services hit: {0}', im_bd: 'Bans one by one', im_bd_n: 'newest {0} / {1}', im_bi_open: 'ban works', im_bi_open_h: 'No other layer closes the service this ban closes (even if the address is in a rented-server list, that list\'s rule does not close this service).', im_bi_cloud_h: 'The address is in a rented-server list whose rule already closes this ban\'s service.', im_bi_allow: 'allowed ({0}) · no effect', im_bi_allow_h: 'This address is allowed (an allowed service or a csf.allow entry): CSF applies allows before bans, so the ban does not work.', im_v_hist_t: 'Nothing to cut right now, but this provider kept violating', im_v_hist: 'No requests from its open addresses in the last 24 hours; but {0} of its addresses were banned one by one (the last {1}). Banning it closes violations from its new addresses up front; allowed services are not affected.', col_net: 'Address', col_why: 'Why', col_marked: 'Flagged', col_marked_h: 'For suspicious networks and skipped units, when the plugin last flagged the range; for allowed, ignored and own-IP rows, the first record in the review window (the last one is in the note); for an open service, the first violation after the ban. The row stays at most for the review period; it drops out earlier when it no longer applies.', col_ip: 'IP', col_until: 'Muted until', col_alw_until: 'Allowed until', col_by: 'Muted by', col_req: 'Requests', col_now: 'Now', col_find: 'Finding', now_ban: 'banned', now_tb: 'banned temporarily', pg_size: 'Per page', pg_size_h: 'Rows per page in this list (remembered in this browser)', now_part: 'partially banned', now_alw: 'allowed', now_none: 'not banned', now_in: 'inside {0}', dr_find: 'Open findings', dr_rules: 'Covering bans and rules', dr_hist: 'History', dr_inside: 'Inside the range', col_ban: 'Ban', col_banned: 'When · reason', s_ignored_h: 'Ranges and IPs muted in Needs review. They stay hidden through the end date; after that, if they still apply, they show again with the records of the review period (including those from while muted).', l_perm_single_h: 'This IP itself is permanently banned in csf.deny (single ban): every port is closed. Its CSF line is below.', evh_digest: 'When the plugin sent the weekly summary. Preview its content with "Preview summary" under Settings → Notifications.', r_svc_unk: 'service not in the reasons', rg_k16: 'Network (/16) · 65,536 addresses', rg_k24: 'Block (/24) · 256 addresses', rg_kp: 'Announced range ({0}) · {1} addresses', rg_kw: 'Wide network ({0}) · {1} addresses', rg_kn: 'Range ({0}) · {1} addresses', rg_mix_s: 'at least {0} providers', rg_ip_own: 'Provider of these IPs:', rg_part: 'Partial ban on this range · {0}', rg_layers: 'Bans on this range', rg_by_part: 'this range\'s partial ban', rg_v_full: 'Result: the whole range is banned ({0}). Every connection from it is closed.', rg_v_part0: 'Result: the range is partially banned. The ports of the blocks below are closed for the whole range; other services are open.', rg_v_part: 'Result: the range is partially banned. The ports of the blocks below are closed for the whole range; other services are closed only to the IPs banned one by one.', rg_v_none: 'Result: the range itself is not banned; only the bans inside it are closed. A new IP from the range can reach every service.', rg_v_none0: 'Result: the range is not banned and has no bans inside: every IP from the range can reach every service.', rg_last_ban: 'last ban: {0}', rg_muted: 'Muted ({0}): until {1} · {2}', in_accts: 'What {0} IPs in this range tried, from the logs — {1}.', in_accts_c: 'If one is a customer\'s own account, the ban cuts them too.', rg_unbanned: 'This range\'s ban was removed by hand on {0} · {1}', rg_c_svcwhy: 'Service · reason', rg_q_full: 'Nothing to check.', rg_q_noatt: 'No recorded violations from this range.', rg_q_open: 'Open for the range as a whole: {0}.', rg_q_closed: 'Every service hit is already {0} for the whole range.', rg_q_closed_p: 'For the whole range: {0}.', rg_in: 'Other bans and rules in the range', rg_ips: 'IPs in the range', rg_st_blk: 'closed by a block ban', rg_st_cover: 'closed by the range ban', rg_st_cover2: 'closed by {0}', rg_n_none: '{0} not banned', rg_n_part: '{0} partly closed', rg_n_rpart: '{0} under the range\'s partial ban', rg_st_rpart: 'range partly banned', rg_rv_n: 'The row has {0} IPs.', rg_n_alw: '{0} allowed or ignored', rg_n_temp: '{0} temp', rg_n_perm: '{0} permanent', rg_n_blk: '{0} closed by a block ban', rg_n_cover: '{0} closed by the range ban', rg_n_cover2: '{0} closed by {1}', rg_in_blk: '{0} block / range bans', rg_in_oth: '{0} other CSF lines (range bans)', rg_in_wat: '{0} watched blocks / ranges', rg_in_part: '{0} partial bans (narrower ranges)', rg_in_port: 'Port-limited bans (csf.deny) on {0} addresses', rg_rv: 'Flagged as {0} ({1}).', rg_self_l: 'This server', rg_cloud: 'Range is in the {0} rented-server list · {1}', rg_cloud_h: 'This whole range is in this rented-server list; its ports are closed for every address in the range.', rg_ccp: 'Provider ban ({0}) · {1}', rg_ccp_h: 'The whole range lies in the addresses of a country or provider with some ports cut; those ports are cut for every address.', rg_own: 'Ban: {0}', rg_added: 'added {0} ({1})', rg_gn: 'put on {0} single bans', rg_q_noatt_old: 'The IPs are not recorded: the event log started on {0}, this ban / watch is older.', rg_watch: 'Watched since {0} · {1} days left', rg_watch0: 'Watched since {0} · less than a day left', rg_watch_held: 'The watch record started on {0} is kept ({1} days left). It is banned, so the record has no effect; if the ban is removed within that time, watching goes on.', rg_q_full_att: 'Every violation above is cut; nothing to do.', rg_q_full_ub: 'The range is banned; even so the IPs below were banned for violations after the ban began (the Needs review record above).', v_wl_svc: 'the allowed service {0} ({1})', ab_b: 'Ban not working', ab_i: 'lfd ignored', ab_g: 'Allowed range', ab_b_h: 'Ban not working: lfd banned this IP but it is allowed on all ports (csf.allow or a file it includes, GLOBAL_ALLOW, a temporary allow or DynDNS). CSF applies allows before bans, so the IP reaches the server. lfd bans allowed IPs too when CSF\'s IGNORE_ALLOW is 0 (the default); when the allow came after the ban, the ban also stays listed but does not work. Details: Glossary.', ab_i_h: 'lfd ignored: lfd saw this IP\'s failed attempts but did not ban, because the IP is in the allow list and CSF\'s IGNORE_ALLOW is 1. A manual ban would not work either; the allow comes first. Details: Glossary.', ab_g_h: 'Allowed range: several IPs from inside one allow entry are violating; the decision is about that entry, not the single IPs. For an allowed service the range can be excluded. Details: Glossary.', ab_b_n: 'Allow entry: {0}', ab_i_n: 'Allowed / ignored by: {0}', ab_g_n: 'Allow entry: {0}', ab_own: 'This allow was added by hand: remove it from {0} for the ban to work.', ab_y_n0: 'Ignored by: {0}', ab_src_none_s: 'source not found', ab_src_none: 'source not found — the IP is not in the server\'s addresses, csf.allow, csf.ignore, GLOBAL_IGNORE, CC_IGNORE, RELAYHOSTS or csf.rignore', ab_s: 'Server\'s IP', ab_s_h: 'Server\'s own IP: lfd saw the failed attempts from this address but did not ban, because the address is one of the server\'s own IPs; lfd always ignores its own addresses (ignoreip, regardless of settings). The attempts come from inside the server; when the logs show which accounts were tried (mail, SSH, FTP, cPanel…), the row says so. This IP can not be banned. Details: Glossary.', ab_s_n: 'This server\'s address · lfd ignores it, it cannot be banned', l_acct: 'Attempts', l_acct_h: 'Accounts this IP tried with a wrong password and web addresses ModSecurity blocked for it, with the number of tries; from the lines lfd counts. Read from SMTPAUTH_LOG, POP3D_LOG, IMAPD_LOG, SSHD_LOG, FTPD_LOG, CPANEL_LOG, HTACCESS_LOG and MODSEC_LOG in csf.conf; only lines within the Needs review period.', ac_mail: 'mail accounts tried: {0}', ac_ssh: 'SSH users tried: {0}', ac_ftp: 'FTP accounts tried: {0}', ac_cp: 'cPanel/WHM logins tried: {0}', ac_htp: 'web password users tried: {0}', ac_web: 'targets: {0}', ac_n: '{0} failed', ac_nw: '{0} blocked', ac_nip: '{0} IPs', ac_more: 'and {0} more', pb_svc: 'earlier ban: {0}', why_pb_s: 'Repeat ban (PERMBLOCK)', why_pb_n: 'Repeat ban (PERMBLOCK): in the last {0}, at least {1} temp bans, made permanent', why_pb: 'Repeat ban (PERMBLOCK): lfd made the IP permanent after more than LF_PERMBLOCK_COUNT temp bans within LF_PERMBLOCK_INTERVAL', ab_cnt: '{0} times', asn_bar_atk: 'Bar: ranking weight (the plugin\'s automatic block bans ×4 + single bans; a block ban placed by hand carries no weight); the lighter part is ranges added to csf.deny outside the plugin.', asn_bar_blk: 'Bar: number of ranges in csf.deny.', asn_bar_im: 'Bar: number of IPs Imunify360 blocked.', asn_hint_h: 'Shown for a provider with at least 5 block bans by the plugin (manual ones included) that is not in the provider ban.', dot_bad: 'A field has an error; it can not be saved until fixed.', dot_warn: 'A tool is missing (Server section).', dot_dirty: 'Unsaved changes.', dot_upd: 'A newer version is available.', save_bad_in: 'error: {0}', dry_s_act: 'This run would do', dry_s_none: 'This run would place or remove no ban.', dry_s_mail: 'Notifications that would be sent', dry_s_prob: 'Problems', dry_s_round: 'Run summary', dry_s_raw: 'Raw output', pv_imp_cancel: 'Cancel', pv_imp_cancel_h: 'Closes the wait; the measurement runs on the server for at most another minute and its result is not shown.', r_aa: '{0} of them are in an allow or ignore list: lfd did not ban them or their ban does not work (marked in the IP list)', po: 'Open service', po_h: 'Open service: this range\'s partial ban closes only the chosen services; since it went in (within the review period), as many IPs as the block threshold (/24 and narrower) or the network threshold (wider) hit the services left open. Details: Glossary.', po_n: 'The partial ban closes only {0}; the services in the Why column were hit after the ban. Change the ban to close them too.', ab_y: 'Ignored', ab_y_h: 'Ignored: lfd saw this IP\'s failed attempts but did not ban, because the IP is ignored (csf.ignore, GLOBAL_IGNORE, csf.rignore, CC_IGNORE or RELAYHOSTS; the row says which). Ignoring is not a firewall allow: CSF refuses a manual ban only for an IP in csf.ignore, an IP in the other sources can be banned by hand, and a ban on its block cuts it (measured). Details: Glossary.', ab_y_n: 'Ignored by: {0}', ab_y_own: 'Remove it from {0} for lfd to ban this IP on its own.', dr_rv_cnt: '{0} times in the last {1} days.', rg_aa: '{0} allowed IPs in this range are violating (ban not working or ignored by lfd); they show in Needs review.', ab_last: 'Last record: {0} · {1}', rv_drop_try: 'Leaves the list on {0} if no new attempt comes.', rv_drop_warn: 'Leaves the list on {0}. It leaves earlier if it gets banned or its singles fall below the threshold.', rv_drop_ub: 'Leaves the list on {0} (last ban + review period). It leaves earlier if the closing ban is removed or the IP\'s ban ends.', rv_drop_viol: 'Leaves the list on {0}. It leaves earlier if it gets banned or the IPs hitting the open services fall below the threshold.', im_b_cdn_t: 'To sites behind a CDN — a ban does not affect them', im_b_cdn_d: 'These sites (or their www names) come through {0}: the firewall sees the CDN, not the visitor, so a ban does not cut these requests. To cut them, use an IP or ASN block in the {1} panel.', im_cdn_other: 'another address', im_v_cdn: 'The {0} requests to sites behind a CDN are outside this decision: the firewall does not see them.', im_n_h_ip: 'Requests and logins from this IP in the last 24 hours (web, mail, FTP, cPanel, SSH): how many succeeded, which sites and accounts, what a ban would stop. The logs are scanned; this can take a few seconds.', im_n_h_rg: 'Requests and logins from the addresses of this range in the last 24 hours (web, mail, FTP, cPanel, SSH): how many succeeded, which sites and accounts, what a ban would stop. The logs are scanned; this can take a few seconds.', im_q_n: 'What changes if {0} is banned?', im_q_nb: '{0} is banned. Is the ban working?', im_q_nc: '{0} is inside a wider ban. What came in the last 24 hours?', im_lead_ni: 'In the last 24 hours this address sent {0} requests to the sites.', im_lead_nr: 'In the last 24 hours the addresses of this range sent {0} requests to the sites.', pv_imp_none_ni: 'No requests from this address reached the sites in the last 24 hours.', pv_imp_none_nr: 'No requests from this range reached the sites in the last 24 hours.', im_b_op_tn: 'Not from an allowed service or a CDN — open now, a ban would stop these', im_b_op_tnb: 'Not from an allowed service or a CDN', im_v_none_n: 'No request a ban would stop came in the last 24 hours.', im_v_warn_n: 'Check who sent them in the list below. If it is a known service (payments, shipping, a marketplace), do not ban it; if it publishes its addresses, add it to Allowed services.', pv_imp_hn: 'Before banning: the last 24 hours of web, mail, FTP, cPanel and SSH logs.', im_aft_none_n: 'The moment of the ban is not recorded; the numbers below cover the whole last 24 hours.', im_aft_ok_n: 'Banned {0}; no request reached the sites after that: the ban works.', im_aft_ok24_n: 'Banned {0}; no request reached the sites in the last 24 hours: the ban works.', im_aft_grace_n: 'Banned {0}; {1} requests came, all within the first 2 minutes. None after that: the ban works.', im_aft_bad_n: 'Banned {0}; {1} requests came after the first 2 minutes ({2} IPs, last {3}): the ban did not stop them. Examples below.', im_aft_bad24_n: 'Banned {0}; {1} requests got past the ban in the last 24 hours ({2} IPs, last {3}). Examples below.', im_aft_h_n: 'Counts requests that are not from allowed services and not to sites behind a CDN. If the ban works, none of them reaches the sites; the check reads the last 24 hours of site logs.', pd_l: 'Period', pd_h: 'The change in the boxes (▲ ▼) and the activity chart follow this period.', asc_kind: 'Provider', asc_open: 'opens the provider card', asc_none: 'no provider ban', asc_none_h: 'This provider is not banned in CSF; its IPs and blocks are banned one by one by the plugin\'s rules.', asc_ban_h: 'The plugin\'s rule is applied to this provider\'s addresses; what the rule cuts is written next to it. Only new connections coming from the provider are cut.', asc_cl: 'all its bans inside the rented-server list {0}', asc_cl_h: 'No provider ban; all its offending addresses are inside a closed rented-server list.', asc_ban: 'Ban provider…', pv_src_wide: '{0} ranges wider than {1} not taken', pv_src_wide_h: 'These ranges in the list were not taken because they are too wide: a broken or wrong list must not open or close a huge number of addresses at once. The limit is /10 for rented-server lists and /16 for allowed services (Microsoft 365 /12).', acct_age: 'Read from the logs {0}.', im_age: 'List fetched {0}.', pv_lay_geo: 'network data is not downloading', bk_lay_fail: 'a list fails to download', asc_rule: 'Change the rule…', asc_clr: 'Change the rented-server list\'s rule…', asc_hist: 'Provider ban records', asc_rm: 'Remove provider ban…', s_allows: 'Manual allows', s_allows_h: 'Allows given from the panel: CSF lets these addresses through before every ban.', al_left: '{0} left', asc_rm_ok: 'Remove from list', m_asnrm_t: 'Remove {0} from the provider ban?', m_asnrm_b: 'It is taken off the list on the Providers tab; saving lifts its rule. Nothing changes until it is saved.', asc_viol: 'Violations', asc_ips: 'Offending IPs', kg_groups: 'Go to Active bans', kg_review: 'Go to Needs review', ch_go: 'Show this period\'s records in History', ch_clear: 'Clear the filter (all records)', st_change: 'Change', ch_flt: '{0} · last {1} days', sd_s_same: 'still on', k_WATCH_DAYS: 'General watch period',
      h_WATCH_DAYS: 'A block whose permanent ban was removed outside the plugin, and a watch restarted by hand, are watched for this long. For a block that got a temp block ban, the period is the watch period of the path that banned it last (Automatic ban rules table). An automatically temp-banned range is watched the same way, with the watch period of its own rule.', k_REVIEW_DAYS: 'Time kept in the list',
      h_REVIEW_DAYS: 'How many days at most a Needs review row stays after its last record: suspicious ranges and networks, skipped units, allowed / ignored / server-IP rows, open services and violations under a ban. With no new record in that time the row drops out by itself; rows are re-checked against today\'s data, so one that no longer applies drops out earlier.', k_LOG_KEEP_DAYS: 'Log kept for', h_LOG_KEEP_DAYS: 'Log lines older than this many days are removed (only when logrotate is missing).', k_EVENTS_DAYS: 'History kept for', h_EVENTS_DAYS: 'Bans, notifications, manual actions and setting changes are kept this many days. Records of range bans still in place and of watched blocks are kept past this period (a ban\'s reason is read from them); a shorter period only drops old records of bans that are gone.', k_RUN_DAYS: 'Run records kept for', h_RUN_DAYS: 'Each run\'s record (duration, list usage) is kept this many days. The summary cards\' comparison with 7 days ago and the run count in the weekly summary are read from here; at least 31 days.', g_keep: 'Record keeping',
      st_csf: 'CSF list limits', st_csf_h: 'These are CSF\'s own settings; change them in CSF, not here.',
      csf_deny: 'Permanent list (DENY_IP_LIMIT)', csf_temp: 'Temp list (DENY_TEMP_IP_LIMIT)', csf_open: 'Open CSF settings',
      default_v: 'default {0}', k_IMUNIFY_FAIL_DAYS: 'Imunify360 list: notify if it fails', h_IMUNIFY_FAIL_DAYS: 'When the Imunify360 list has not been fetched for this many days, it is reported in the selected channels and in the panel; the last fetched list is used meanwhile.', ev_imu_fail: 'Imunify360 list not fetched', evh_imu_fail: 'Imunify360\'s lists have not been fetched for longer than the notification period; the last fetched list is used (the allow list is read for ban decisions).', ev_imu_d: 'for {0} days', stb_imu: '{0} addresses', stb_imu_over: 'not fetched for {0} days', k_GEO_FAIL_DAYS: 'ASN data: notify if it fails', k_OWNER_FAIL_DAYS: 'Owner data: notify if it fails', h_OWNER_FAIL_DAYS: 'When owner data is still not refreshed this many days after its refresh time, it is reported in the selected channels and in the panel; the old data is used meanwhile.', ev_geo_fail: 'ASN data not refreshing', evh_geo_fail: 'The ASN data is past its refresh time and has not refreshed for longer than the notification period; the provider ban works with old addresses.', ev_own_fail: 'Owner data not refreshing', evh_own_fail: 'The owner data of listed blocks is past its refresh time and has not refreshed for longer than the notification period; the old data is used.', ev_geo_d: 'data is {0} days old', ev_own_d: '{0} blocks', stb_own_over: 'the data of {0} blocks is not refreshing', stb_lst_over: '{0} lists cannot be fetched', more_h: 'Details', svcx_on: 'Write the file', h_LOOKUP_d: 'When off, new blocks are not looked up (cached owners are still used; blocks with no known owner are counted together) and CC_IGNORE, CC_ALLOW and csf.rignore are not checked: blocks these lists would protect are banned too.', h_REFRESH_HOUR_d: 'That run takes longer than usual because the lists are downloaded; the Run time chart says so in that run\'s tooltip. With no hour chosen, lists are refreshed a whole number of days after the last refresh and the sites behind a CDN every 23 hours.', stb_src: 'Source', stb_ref: 'Refresh', stb_fail: 'Notify if it fails', stb_now: 'Now', stb_rec: 'Record', stb_keep: 'Keep', stb_ref_h: 'The source is fetched again this often.', stb_fail_h: 'When the source still cannot be fetched this many days after the first failed attempt, it is reported in the selected channels and in the panel; while it lasts the report is repeated once a day. The last fetched data is used meanwhile.', stb_keep_h: 'Records older than this are deleted.', stb_off: 'off', stb_lists: '{0} lists', stb_last: 'last refresh {0}', stb_never: 'not refreshed yet', stb_own: '{0} blocks cached', stb_own_r: 'Owner data', stb_imu_r: 'Imunify360 list', stb_ev_r: 'History (events)', stb_run_r: 'Run records', stb_bl_r: 'Ban history', stb_log_r: 'Log file', stb_ev_now: '{0} events · oldest {1} · {2}', stb_run_now: '{0} records · oldest {1}', stb_bl_now: '{0} records · oldest {1} · {2} bans still active · {3}', stb_rf_lead: 'One row per source: how often it is refreshed, when a failure is reported, and its state now.', stb_keep_lead: 'How long each record is kept and its size today, on one row.', how_h: 'How it works', stb_how_lst: 'When the refresh period is over the lists are downloaded (in the first run after the refresh hour, when one is set). A list that fails is tried again every hour; the last downloaded list is used meanwhile. A list that has not downloaded for longer than the notification period since its first failure is reported.', stb_how_own: 'A block\'s owner data is asked again when it is older than this: at most {0} blocks per run, in the source order of the owner lookup table. The old data is shown meanwhile. A block that is still not refreshed for longer than the notification period although it was asked is reported.', stb_how_imu: 'The list is fetched from imunify360-agent at the end of a run; not before its period is over. When it cannot be fetched the previous list stays and it is tried again every hour (sooner when the refresh period is shorter). When the notification period has passed since the first failure, it is reported.', stb_how_cdn: 'When the refresh period is over the sites are scanned again (in the first run after the refresh hour, when one is set). When the scan does not happen it is tried again every hour; the previous result is used meanwhile. When the notification period has passed since the first failed scan, it is reported.', stb_how_bkl: 'lfd downloads the lists: the time is set on each list\'s own line in csf.blocklists, not by the plugin. When the download fails lfd tries again every 5 minutes (every 2 hours for the Spamhaus lists); the old list is used meanwhile. Every run the plugin checks the file\'s age: when it was not refreshed after its time was up, or the file is missing / empty, it is reported in every selected channel once the notification period has passed since then; repeated once a day while the problem lasts, and once when it is fixed.', stb_how_ev: 'Checked every run: when an event is more than a day past the period, the file is trimmed (at most once a day). Events of a ban or a watch that still stands are kept regardless of the period. Work from before History started (read once from its log, at most 1000 records) does not follow this period.', stb_how_run: 'Run records share the file with the events and are trimmed by their own period. The 30-day chart and the weekly summary read them, hence at least 31 days.', stb_how_bl: 'Updated every run: bans that ended before this period are deleted, bans still in place stay. When a ban rule has a longer permanent-single window, records are kept that long.', stb_how_log: 'Used when the server has no logrotate: every run deletes the lines older than this.', stb_how_cymru: 'One DNS query per block (to the chosen resolver; when empty, to the server\'s resolver). Each query waits at most the DNS timeout and is not repeated. After 3 failures in a row the source is closed for that run and the questions go to the next one; the next run tries again.', stb_how_ripestat: 'One HTTPS request per block. Each request waits at most the DNS timeout + 3 seconds and is not repeated. After 3 failures in a row the source is closed for that run and the questions go to the next one; the next run tries again.', stb_how_local: 'One lookup per block in the index on the server; no network request, no waiting. When the data has not been downloaded yet or perl is missing, the source is skipped and the questions go to the next one. Refreshing the data is in the «Network data» row of the Refresh table.', g_rf: 'Refresh', g_svcx: 'Combined service file', svcx_file: 'File', svcx_state: 'State', cron_none_h: 'The server has no cron line for the plugin: runs do not start by themselves. Choose a frequency and save to install the line.', range_v: 'a whole number from {0} to {1}', mail_bad: 'Enter a valid email address.',
      rule_dnd: 'The do not delete threshold can\'t be lower than the permanent ban threshold.', dirty_n: '{0} unsaved changes', sv_wait: 'Saving…', discard: 'Discard',
      try_save: 'Try before saving', save: 'Save', m_save_t: 'Save settings?', m_save_b: 'These changes will be saved (the previous settings are backed up). Provider settings apply right away, the others on the next run:',
      m_try_t: 'Dry run with the new thresholds', m_try_b: 'Uses the unsaved settings; nothing is changed.',
      auto: 'automatic', focus_gone: '{0} is no longer on the list; showing its current state.',
      new_badge: 'New since the last visit', new_rec: 'New record since the last visit ({0}); the Flagged column shows the row\'s own time.', actions: 'Actions', overdue: 'Run overdue · last run {0} (expected every {1})',
      since_visit: 'Since the last visit ({0}):', sn_add: '{0} block / range bans', sn_temp: '{0} temp block / range bans', sn_warn: '{0} suspicious units',
      sn_skip: '{0} skipped units', sn_fail: '{0} problems', sn_aviol: '{0} allowed-IP violation records', sn_po: '{0} open-service records', sn_ub: '{0} violation-under-a-ban records', sn_gone: '{0} block bans removed outside the plugin', show_new: 'Show', e_new: 'Since last visit', ch_total: '{0} events', ch_title_n: 'Last {0} days', ch_d: '{0} days', sb_ok: 'Protection is running', sb_run: 'A run is in progress', sb_late: 'Runs are not on schedule', sb_every: 'Cron every {0}', sb_24: '{0}/{1} runs in the last 24 h', sb_none: 'no runs yet', sb_last: 'Last run', sb_dur: 'Run time', sb_avg: 'avg {0}', sb_next: 'Next', sb_now: 'now', sb_spark: 'Last {0} run times', rj_svc: 'allowed-service lists', rj_cloud: 'rented-server lists', rj_cdn: 'sites behind a CDN', rj_imu: 'Imunify360 list (imunify360-agent)', rj_geo: 'ASN data', rj_ripe: 'provider list completion (RIPEstat)', rj_net: 'network data', k_ASN_RIPE: 'Complete provider lists with RIPEstat', pv_geo_ris: 'Provider lists are built from the announced ranges in the network data; the data was downloaded {0}.', stb_net_r: 'Network data', stb_net: '{0} records · last download {1}', stb_net_over: 'not downloaded for {0} days: {1}', stb_net_bad: 'not downloaded: {0}', stb_net_none: 'no file selected', stb_how_net: 'The selected files (announced ranges, allocation records, AS names) are downloaded when the refresh period is over: in the first run after the refresh hour when one is set. A file that could not be downloaded is tried again every hour; the data at hand is used meanwhile. The notification period counts from the first failed try.', net_f_ris: 'Announced ranges', net_f_ris6: 'Announced ranges (IPv6)', net_f_nro: 'Allocation records', net_f_names: 'AS names', k_NET_REFRESH_DAYS: 'Network data refresh period', h_NET_REFRESH_DAYS: 'The announced ranges, allocation records and AS names are downloaded again this often.', k_NET_FAIL_DAYS: 'Network data notification period', h_NET_FAIL_DAYS: 'A file that could not be downloaded for this many days is reported.', k_NET_RIS_PEERS: 'Announcement threshold (observation points)', h_NET_RIS_PEERS: 'A range counts as announced when at least this many observation points (RIPE RIS peers) see it; a narrower range seen by fewer is left out and the address falls into the range around it. A change applies at the next download.', k_NET_FILES: 'Network data downloaded', h_NET_FILES: 'Announced ranges: the provider and announced range of an address; the provider ban lists are built from it. Announced ranges (IPv6): the IPv6 twin of the provider lists. Allocation records: the registry, country and allocation date. AS names: the provider name. A file not selected is not downloaded, and its index on the server is deleted.', k_ASN_RIPE_DAYS: 'Provider list completion: refresh', k_ASN_RIPE_FAIL_DAYS: 'Provider list completion: notify if it fails', rj_bkl: 'CSF blocklists (check)', rj_done: '{0} refreshed', rj_fail: '{0} could not be downloaded (previous lists kept)', rj_part: '{0}: {1}/{2} refreshed, {3} could not be downloaded', rj_csfr: 'csf -r {0}× ({1})', rj_csfr_t: 'csf -r {0}× (allowed-services tool)', rj_lfd: 'lfd restarted', rs_long: 'long steps: {0}', rs_start: 'start (reading the lists)', rs_plim: 'permanent list check', rs_tlim: 'temp list check', rs_enforce: 'firewall check and rule upkeep', rs_b24: 'block bans', rs_tread: 'reading temp bans', rs_t24: 'temp block bans', rs_w16: 'suspicious network (message, IP lookups)', rs_aviol: 'allowed IP violations and open services', rs_skip: 'skipped units', rs_expire: 'old block cleanup', rs_health: 'health check', rs_notify: 'sending notifications (email, Slack)', rs_counter: 'counter and log upkeep', rs_enrich: 'owner and Imunify lookups', rs_other: 'other', pg_prev: 'Previous page', pg_next: 'Next page', dirty_leave: '{0} unsaved changes', dirty_leave_b: 'Switching tabs discards the unsaved changes. Stay and Save to keep them, or continue without saving.', dirty_go: 'Leave without saving', conn_net: 'Can\'t reach the server; the data shown was fetched {0}. Retrying…', conn_session: 'The session has expired.', ver_stale: 'The plugin was updated to v{0}; this page is still running the v{1} files. Reload the page to use the new version.', upd_busy: 'An update is already running.', sec: '{0} s', lk_recent: 'Recently viewed',
      ch_add: 'Block / range ban', ch_promote: 'Made permanent', ch_temp: 'Temp block / range ban', ch_warn: 'Suspicious unit', ch_skip: 'Skipped',
      ch_empty: 'Nothing in the last {0} days; the chart fills as the event log grows.', ipcard: 'IP card', col_owner: 'Owner', col_since: 'Since', col_left: 'Watch left', left_short: '{0} left',
      col_singles: 'Singles', col_added: 'Added', sort_by: 'Sort', of_n: '{0}–{1} of {2}', of_n_more: '{0}–{1} of {2}+', s_asn: 'Most blocked providers', s_asn_ban: 'Banned providers',
      s_asn_h: 'lfd\'s single bans within the counted period of permanent singles (expired temp bans included) and the plugin\'s block bans, by provider (counted from the {0} blocks whose owner has been looked up)', p_g: '{0} blocks', p_t: '{0} single bans', p_bn: '{0} blocks',
      at_atk: 'Violations', at_blk: 'By hand / other tools', blk_h: 'Ranges in csf.deny the plugin didn\'t add (added by hand or by another tool), by provider. These ranges are already banned; the rest of the provider is open.',
      blk_empty: 'No ranges in csf.deny that CSF Auto-Group did not add (or their owners aren\'t known yet).',
      im_h: 'IPs Imunify360 blocked on this server itself (not its central list), by provider; counted from the {1} of {0} IPs whose owner has been looked up. Imunify360\'s list is not changed.',
      im_n: '{0} IPs', im_empty: 'The Imunify360 block list on this server is empty.', asn_pban: 'Violations continue on the services the rule leaves open.', asn_pban_h: 'This provider\'s rule does not cut everything; the violations counted here are on the services the rule leaves open. If they continue, add those services to the rule or cut everything.',
      asn_hint: 'Provider ban suggestion', asn_filling: 'Collecting owner info; a part of the blocks is looked up on each run.',
      asn_nolookup: 'Owner lookups are off (Settings → Sources and refresh).', m_asn_t: 'Ban all of AS{0}',
      m_asn_b: '{1} has {0} separate block bans (added by the plugin on its own or by hand). If violations keep coming from this provider, banning the whole provider (ASN) lasts longer than banning blocks one by one.',
      m_asn_w: 'This can also block legitimate users of that provider (e.g. payment or monitoring services running there). Measure the impact first; services that publish their addresses can stay open through Allowed services.',
      m_asn_s: 'It is added to the list on the Providers tab and its requests to the sites over the last 24 hours are measured. Nothing is applied until saved.',
      st_digest: 'Weekly summary',
      st_digest_h: 'Contents: new block bans, most blocked providers, watched blocks about to expire.',
      st_digest_day: 'Day', d1: 'Mon', d2: 'Tue', d3: 'Wed', d4: 'Thu', d5: 'Fri', d6: 'Sat', d7: 'Sun',
      digest_prev: 'Preview summary', m_digest_t: 'Weekly summary preview', ev_digest: 'Weekly summary'
    }
  };
  function t(k) {
    var s = (DICT[LANG] && DICT[LANG][k] !== undefined) ? DICT[LANG][k] : (DICT.en[k] !== undefined ? DICT.en[k] : k);
    for (var i = 1; i < arguments.length; i++) { s = s.split('{' + (i - 1) + '}').join(arguments[i]); }
    return s;
  }
  function tErr(s) {   // "İşlem tamamlanamadı: …" — sunucunun kısa hata kodu (bad_input, busy…) cümleye çevrilir; motorun iletisi olduğu gibi
    return t('t_err', s && DICT[LANG]['e_' + s] !== undefined ? t('e_' + s) : s);
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  /* Durum rozeti: aynı durum her ekranda aynı renk. Renk sınıfı yalnız burada (tests/tek-kaynak denetler).
     Veri durumları: perm kalıcı ban · temp geçici ban · prom kalıcıya alınmış · part kısmi (servis/port, kiralık liste) · allow izinli /
     yoksayılan / susturulan · watch izleniyor · warn şüpheli, uyarı · leak ban altında ihlal (kapalı servise ulaşıldı: koyu, dolu) · n nötr. Arayüz durumları: ok, uwarn, bad, acc, none (renksiz). */
  /* Durum / önem adı → görünüm: TEK TABLO (görsel dil standardı, 1.15.145). Durum çipi: perm / temp / prom engelli (kırmızı dolu), part
     kısmen engelli (kırmızı çerçeve), allow izinli (yeşil), none / n banlı değil ya da bilgi (renksiz). Önem: warn / uwarn dikkat (amber),
     leak / bad ciddi (koyu turuncu dolu). ok (sağlık tamam) ve watch (izleniyor, ek) renksiz; acc yalnız arayüz (tıklanacak güncelleme).
     Önce allow pembe (izinli de bulgu da aynı renk), temp turkuaz, prom mor, part mavi, watch turkuazdı: renk 4 ayrı şeyi boyuyordu */
  var ST_CLS = { perm: 'ag-pill-ban', temp: 'ag-pill-temp', prom: 'ag-pill-prom', part: 'ag-pill-part', allow: 'ag-pill-ok', watch: 'ag-pill-n',
    warn: 'ag-pill-dw', leak: 'ag-pill-leak', n: 'ag-pill-n', ok: 'ag-pill-n', uwarn: 'ag-pill-warn', bad: 'ag-pill-bad', acc: 'ag-pill-acc', none: '' };
  // Geçmiş simgesi aynı adın rengini taşır (işlem olayları 'n': renksiz)
  var ST_ICO = { perm: 'd-ban', temp: 'd-temp', prom: 'd-prom', part: 'd-part', allow: 'ok', watch: 'n', warn: 'd-warn', leak: 'd-leak', n: 'n', acc: 'n', ok: 'n', uwarn: 'warn', bad: 'd-leak', none: 'n' };
  function stOf(st) { return Object.prototype.hasOwnProperty.call(ST_CLS, st) ? st : 'n'; }
  function stCls(st) { var c = ST_CLS[stOf(st)]; return 'ag-pill' + (c ? ' ' + c : ''); }
  // st durum, text düz metin (kaçırılır), title ipucu, cls ek sınıflar ("ag-pill-xs" gibi). İçi HTML olan rozet: stAttr
  function stAttr(st, cls, title) { return 'class="' + stCls(st) + (cls ? ' ' + cls : '') + '" data-st="' + stOf(st) + '"' + (title ? ' title="' + esc(title) + '"' : ''); }
  function statePill(st, text, title, cls) { return '<span ' + stAttr(st, cls, title) + '>' + esc(text) + '</span>'; }
  function addrPill(st, text, title, cls, self) { return '<span ' + stAttr(st, cls, title) + '>' + addrHtml(text, self) + '</span>'; }   // metninde adres / AS geçen rozet: adres kartını açar
  // grubun geçici katmanı — TEK TANIM (1.16.57): kalan süresi olan ban (otomatik geçici, elle geçici, eklenti dışı geçici aralık banı).
  // Önce sekiz yerde "temp || manual && ttl" elle yazılıydı; eklenti dışı geçici satır eklenince hepsi ayrı ayrı güncellenecekti
  function gTemp(g) { return !!g && g.kind !== 'partial' && g.ttl > 0; }
  // blok / aralık banının durumu (Aktif banlar, aralık kartı, IP kartı seviye tablosu aynı)
  function grpSt(g) {
    if (!g) return 'n';
    return g.kind === 'partial' ? 'part' : g.kind === 'promoted' ? 'prom' : gTemp(g) ? 'temp' : g.kind === 'perm' || g.kind === 'manual' || g.kind === 'lfdnet' || g.kind === 'ext' ? 'perm' : 'n';
  }
  function num(n) { return Number(n || 0).toLocaleString(LANG === 'tr' ? 'tr-TR' : 'en-US'); }
  function nowSec() { return Date.now() / 1000 + CLOCK; }
  // KALAN SÜRE TEK SAAT (1.16.73): bitiş anı da, anlık görüntüdeki kalan saniye de sunucu saatine göre (nowSec) ve çizim anında
  // hesaplanır. Önce bir yer tarayıcının saatini (Date.now), öteki sunucununkini kullanıyordu; listedeki kalan süre durum verisinin
  // alındığı andaki sayıydı, aynı karttaki "Şu an" çipi ise canlı sayıyordu
  function endLeft(end) { return Math.max(1, Math.round(+end - nowSec())); }
  function leftNow(sec, at) { return Math.max(1, Math.round((+sec || 0) - Math.max(0, at ? nowSec() - at : 0))); }
  function cardAt(dr) { return dr && dr._t ? dr._t / 1000 + CLOCK : 0; }   // kart verisinin istendiği an (sunucu saati)
  function rel(ts) {
    var d = Math.max(0, nowSec() - ts);
    if (d < 60) return t('now');
    if (d < 3600) return t('min_ago', Math.floor(d / 60));
    if (d < 86400) return t('h_ago', Math.floor(d / 3600));
    return t('d_ago', Math.floor(d / 86400));
  }
  /* Saatler sunucu saatiyle (durumun "tz" adı ya da "tzo" farkı): mail, eklenti günlüğü, csf.deny yorumları, lfd satırları ve cron da
     sunucu saatinde. Önce tarayıcının saat dilimiyle yazılıyordu: farklı dilimde aynı kartta ham satır 13:29, panel 14:29 diyebilir,
     "Sıradaki tur" sayacı cron dakikasını, grafik gün etiketlerini kaydırabilirdi. Saat yalnız bu işlevlerden okunur. */
  var TZN = '', TZO = 0, TZP = null;
  function tzSet(d) {
    TZN = ''; TZO = +(d && d.tzo) || 0;
    if (d && d.tz) { try { new Intl.DateTimeFormat('en-US', { timeZone: d.tz }); TZN = d.tz; } catch (e) {} }   // tarayıcı adı tanımıyorsa sabit fark
  }
  function tzD(ts) { return new Date((TZN ? ts : ts + TZO) * 1000); }   // biçimlenecek an: ad varsa gerçek an, yoksa farkla kaydırılmış (UTC olarak okunur)
  function tzO(o) { o = Object.assign({}, o || {}); o.timeZone = TZN || 'UTC'; return o; }
  function fmtDT(ts, o) { return tzD(ts).toLocaleString(loc(), tzO(o)); }
  function fmtD(ts, o) { return tzD(ts).toLocaleDateString(loc(), tzO(o)); }
  function fmtT(ts, o) { return tzD(ts).toLocaleTimeString(loc(), tzO(o)); }
  function tparts(ts) {           // sunucu saatinde { y, mo, d, h, mi, s }
    var z = TZN || 'UTC';
    if (!TZP || TZP.z !== z) TZP = { z: z, f: new Intl.DateTimeFormat('en-US', { timeZone: z, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' }) };
    var o = {}; TZP.f.formatToParts(tzD(ts)).forEach(function (x) { o[x.type] = +x.value; });
    return { y: o.year, mo: o.month, d: o.day, h: (o.hour || 0) % 24, mi: o.minute, s: o.second };
  }
  function relT(ts) { return '<span title="' + esc(fmtDT(ts)) + '">' + rel(ts) + '</span>'; }
  function stamp(ts) {            // "05.10 14:20"; başka yıldan kayıtta yıl da ("05.10.2025 14:20")
    var d = tparts(ts), oy = d.y !== tparts(nowSec()).y;
    function p(n) { return (n < 10 ? '0' : '') + n; }
    if (LANG !== 'tr') return fmtDT(ts, oy ? { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false } : { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
    return p(d.d) + '.' + p(d.mo) + (oy ? '.' + d.y : '') + ' ' + p(d.h) + ':' + p(d.mi);
  }
  // Sunucu saatiyle yazılmış anahtar ("YYYYAAGGSSDD…", motorun günlük zamanı) → stamp ile aynı biçim (1.16.72, TUTARLILIK Z2: Etkisini ölç
  // saatleri elle "gg.aa ss:dd" kuruluyordu, İngilizce panelde de)
  function stampKey(k) {
    k = String(k || ''); if (k.length < 12) return '';
    var y = +k.slice(0, 4), mo = +k.slice(4, 6), d = +k.slice(6, 8), h = +k.slice(8, 10), mi = +k.slice(10, 12), oy = y !== tparts(nowSec()).y;
    if (LANG !== 'tr') { var o = { timeZone: 'UTC', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false }; if (oy) o.year = 'numeric'; return new Date(Date.UTC(y, mo - 1, d, h, mi)).toLocaleString(loc(), o); }
    return k.slice(6, 8) + '.' + k.slice(4, 6) + (oy ? '.' + y : '') + ' ' + k.slice(8, 10) + ':' + k.slice(10, 12);
  }
  // Susturma kaydı "hedef → 2026-12-17" (motorun sorgu alanı; süresizde "→ süresiz"): gün panelin biçimiyle (Z1)
  function ignTxt(s) { var m = /^(.* → )(\d{4}-\d{2}-\d{2})$/.exec(String(s || '')); return m ? m[1] + dayStr(m[2]) : String(s || ''); }
  function dayStr(ymd) {          // "2026-10-05" (ya da epoch saniye) → "5 Eki 2026" (motorun gün biçimi panelin diliyle)
    if (typeof ymd === 'number' && ymd > 0) return fmtD(ymd, { day: 'numeric', month: 'short', year: 'numeric' });
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(ymd || ''));   // takvim günü: saat diliminden bağımsız
    return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], 12)).toLocaleDateString(loc(), { timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric' }) : String(ymd || '');
  }
  var DEP_NAMES = { csf: 'CSF', crontab: 'cron', mail: 'mail', dns: 'dig / host', logrotate: 'logrotate', flock: 'flock', timeout: 'timeout', git: 'git', imunify: 'Imunify360', modsec: 'ModSecurity', sqlite3: 'sqlite3' };
  function updCard() {
    var u = UPD, has = u && u.ok && !u.uptodate, blocked = has && (u.dirty || u.diverged);
    var state = !u ? '<span class="ag-muted">' + t('upd_never') + '</span>'
      : !u.ok ? '<span class="ag-upd-bad">' + esc(t('upd_err_' + u.error) !== 'upd_err_' + u.error ? t('upd_err_' + u.error) : tErr(u.error || '?')) + '</span>'
      : u.uptodate ? statePill('ok', t('upd_ok'))
      : statePill('acc', t('upd_new', u.latest), t('upd_new_h'));
    var commits = has ? '<ul class="ag-commits ag-upd-commits">' + (u.commits || []).map(function (c) { return '<li><code>' + esc(c.hash) + '</code> ' + esc(c.subject) + '</li>'; }).join('') + '</ul>' : '';
    var acts = '<button class="ag-btn" data-act="updcheck"' + (UPD_BUSY ? ' disabled' : '') + '>' + (UPD_BUSY ? '<span class="ag-spin ag-spin-sm"></span> ' + t('upd_checking') : IC.download + t('upd_check')) + '</button>' +
      (has && !blocked ? '<button class="ag-btn ag-btn-primary" data-act="update">' + t('upd_apply') + '</button>' : '');
    return '<section class="ag-card" id="ag-updcard"><div class="ag-card-h"><h2>' + IC.download + t('st_upd') + '</h2></div><div class="ag-upd">' +
      '<div class="ag-upd-row"><div><div class="ag-upd-l">' + t('upd_cur') + '</div><div class="ag-upd-v">v' + esc(S.version) + (BOOT.commit ? ' <span class="ag-muted ag-mono">' + esc(BOOT.commit) + '</span>' : '') + '</div></div>' +
      '<div class="ag-upd-st">' + state + '</div></div>' + commits +
      (blocked ? '<div class="ag-warnbox">' + esc(u.dirty ? t('upd_dirty') : t('upd_diverged')) + '</div>' : '') +
      '<div class="ag-upd-f"><div class="ag-upd-acts">' + acts + '</div><span class="ag-sub">' + (UPD_T ? esc(t('upd_last', rel(UPD_T))) + ' · ' : '') + esc(t('upd_auto')) + '</span></div></div></section>';
  }
  // AbuseIPDB (Ayarlar → Sunucu): anahtar yazılır, gösterilmez (motor ayrı dosyada tutar, panel yalnız son 4 karakteri görür)
  // Kart Ayarlar'ın ortak kartı (card) ve alanı (.ag-field) ile. Alan type="password" DEĞİL: tarayıcının parola yöneticisi sayfayı giriş
  // formu sanıp kayıtlı kullanıcı adını üstteki WHM arama kutusuna yazıyordu (kullanıcı ekranı, Edge); gizleme CSS ile (.ag-secret).
  // AbuseIPDB kartı (Ayarlar → Sunucu): anahtar kutusu (kayıtlıysa maskeli, salt okunur: "Değiştir" ile yeni anahtar yazılır) ve beş ayar
  // (ABUSE_ON, önbellek, günlük sınırlar, rapor penceresi; Kaydet çubuğuyla). Kapalıyken ayarlar soluk: anahtar kalır, sorgu gitmez.
  function abuseCard(card) {
    var A = (CFG && CFG.abuse) || {}, errs = cfgErrors(), on = String(cv('ABUSE_ON')) === '1', edit = !A.set || UI.abEdit;
    var inp = edit
      ? '<input type="text" id="ag-abkey" name="ag-abuseipdb" class="ag-input ag-mono ag-secret" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-form-type="other" spellcheck="false" maxlength="200" placeholder="' + esc(t(A.set ? 'ab_ph_new' : 'ab_ph')) + '">' +
        '<button type="button" class="ag-btn ag-btn-sm" data-act="abusekey">' + esc(t('save')) + '</button>' +
        (A.set ? '<button type="button" class="ag-btn ag-btn-sm ag-btn-ghost" data-act="abuseedit" data-v="0">' + esc(t('discard')) + '</button>' : '')
      : '<input type="text" id="ag-abkey" class="ag-input ag-mono" readonly tabindex="-1" value="' + esc('••••••••' + (A.tail || '')) + '" title="' + esc(t('ab_set_h')) + '" aria-label="' + esc(t('ab_k')) + '">' +
        '<button type="button" class="ag-btn ag-btn-sm" data-act="abuseedit" data-v="1">' + esc(t('ab_edit')) + '</button>' +
        '<button type="button" class="ag-btn ag-btn-sm ag-btn-ghost" data-act="abuseclr">' + esc(t('ab_clr')) + '</button>';
    return card('shield', t('ab_t'), t('ab_h'),
      '<div class="ag-field ag-ab-f"><div class="ag-field-l"><label for="ag-abkey">' + esc(t('ab_k')) + '</label>' +
        (A.set ? '<span class="ag-sub">' + esc(t('ab_today', num(A.today || 0), num(A.btoday || 0))) + '</span>' : '') + '</div>' +
        '<div class="ag-addrow">' + inp + '</div>' +
        '<div class="ag-field-h">' + esc(t(A.set ? 'ab_d' : 'ab_d0')) + '</div></div>' +
      (A.set ? '<div class="ag-field' + (String(cv('ABUSE_ON')) !== String(CFG.values.ABUSE_ON) ? ' changed' : '') + '"><div class="ag-field-l"><label>' + esc(t('k_ABUSE_ON')) + '</label></div>' +
        seg('ABUSE_ON', [['1', t('on')], ['0', t('off')]]) + '<div class="ag-field-h">' + esc(t('h_ABUSE_ON')) + '</div></div>' +
        '<div class="ag-bagli' + (on ? '' : ' off') + '">' + field('ABUSE_CACHE_H', errs) + field('ABUSE_IP_MAX', errs) + field('ABUSE_BLK_MAX', errs) + field('ABUSE_MAX_AGE', errs) + '</div>' : ''));
  }
  // IP kartı ve IP ban penceresi: AbuseIPDB satırı (motorun lookup'ındaki "abuse"; anahtar yoksa alan yok)
  // bildirim sayısı tek metin (IP kartı, ban penceresi): sayı sorgu penceresini (a.w gün) sayar; sıfırsa "0 bildirim (0 kişi)" değil
  // "son 90 günde bildirim yok" (1.15.150, canlı: "0 bildirim (0 kişi) · son bildirim 24 Tem" çelişkili okunuyordu)
  function abRep(a) {
    if (!(+a.r)) return a.w ? t('ab_rep0_w', num(a.w)) : t('ab_rep0');
    return a.w ? t('ab_rep_w', num(a.r), num(a.u || 0), num(a.w)) : t('ab_rep', num(a.r), num(a.u || 0));
  }
  function abuseLine(a) {
    if (!a) return '';
    if (a.err !== undefined) return t('ab_err', String(a.code || 0), a.err || '—');
    if (a.lim !== undefined) return t('ab_lim', num(a.n || 0), num(a.lim));
    var L = [t('ab_score', num(a.s || 0)), abRep(a)];
    if (a.l) L.push(t('ab_lrep', dayStr(String(a.l).slice(0, 10))));
    if (a.ut) L.push(a.ut);
    if (a.tor) L.push('Tor');
    return L.join(' · ');
  }
  // puanın tek görünümü (IP kartı, aralık kartının puan sütunu): renk puandan — 0 gri, 1–49 turuncu, 50 ve üstü kırmızı (Terimler'de)
  function abScore(s, txt) {
    s = +s || 0;
    return statePill(s >= 50 ? 'bad' : s > 0 ? 'uwarn' : 'n', txt || num(s) + '/100', '', 'ag-pill-xs ag-ab-sc');   // rozet tek kaynak (stAttr)
  }
  // IP kartı: puan rozeti ve bildirimler bir satırda, ayrıntı (son bildirim, kullanım türü) altında; AbuseIPDB sayfası kartın altındaki
  // düğmede (ikinci bağlantı yok). Ban penceresi tek satırlık notu (abuseLine) kullanır
  function abuseHtml(a) {
    if (!a) return '';
    if (a.err !== undefined || a.lim !== undefined) return esc(abuseLine(a));
    var D = [];
    if (a.l) D.push(t('ab_lrep', dayStr(String(a.l).slice(0, 10))));
    if (a.ut) D.push(a.ut);
    if (a.tor) D.push('Tor');
    // sayı sorgu penceresini sayar (a.w gün), son bildirim daha eski olabilir: pencere yazılmazsa "0 bildirim · son bildirim 15 May" çelişkili
    // okunuyordu (1.15.149, canlıda)
    return '<div>' + abScore(a.s, t('ab_score', num(a.s || 0))) + ' ' + esc(abRep(a)) + '</div>' +
      (D.length ? '<div class="ag-muted" style="margin-top:3px">' + esc(D.join(' · ')) + '</div>' : '');
  }
  // Aralık kartı: AbuseIPDB blok sorgusu (motorun --abuse-block / inside "abuse"). Kart açılınca sorulmaz (günde 100 blok sorgusu);
  // önbellekte sonuç varsa o, yoksa düğme. Standart plan en çok /24 sorar (daha genişte düğme yok, açıklama var). Bloğun kendi puanı
  // yok: bildirilmiş adreslerin sayısı, en yüksek puan ve adres tablosu (her IP kendi kartına bağlı)
  function abuseBlkSum(a) {
    if (!a) return '';
    if (a.err !== undefined) return a.code === 402 ? t('ab_b_402') : t('ab_err', String(a.code || 0), a.err || '—');
    if (a.lim !== undefined) return t('ab_lim', num(a.n || 0), num(a.lim));
    return a.n ? t('ab_b_sum', num(a.n), num(a.mx || 0), num(a.d || 30)) : t('ab_b_none', num(a.d || 30));
  }
  function abuseBlkHtml(d, bits) {
    if (!d.abk) return '';
    var a = d.abuse;
    // /24 ve dar aralıkta kart açılınca kendiliğinden sorulur (kullanıcı 2026-11-28: "fazladan bir adım"; önce düğmeyle). Bekleme sırasında
    // yazı; günlük sınır dolunca motor {lim} döner (abuseBlkSum "sınır doldu"), kartın altındaki AbuseIPDB düğmesi siteyi açar
    if (!a) return bits < 24 ? '<span class="ag-muted">' + esc(t('ab_b_wide')) + '</span>'
      : '<span class="ag-muted"><span class="ag-spin ag-spin-sm"></span> ' + esc(t('ab_b_run', num(d.abt || 0), num(d.abm || 100))) + '</span>';
    var h = '<div>' + esc(abuseBlkSum(a)) + (a.t ? ' <span class="ag-muted">· ' + esc(t('ab_b_at', rel(a.t))) + '</span>' : '') + '</div>';
    var L = a.ips || [], MAX = 12;
    if (a.err === undefined && a.lim === undefined && L.length) {
      h += '<div class="ag-tscroll"><table class="ag-im-t ag-ab-t"><thead><tr><th>' + esc(t('col_ip')) + '</th><th>' + esc(t('ab_c_score')) + '</th><th>' + esc(t('ab_c_rep')) + '</th></tr></thead><tbody>' +
        L.map(function (x, i) {
          return '<tr' + (i >= MAX ? ' class="ag-ab-more" hidden' : '') + '><td>' + cidrLink(x.ip) + '</td><td>' + abScore(x.s, num(x.s || 0)) + '</td><td>' + esc(t('ab_c_repv', num(x.r || 0), x.l ? dayStr(String(x.l).slice(0, 10)) : '—')) + '</td></tr>';
        }).join('') + '</tbody></table></div>' +
        (L.length > MAX ? '<button type="button" class="ag-link" data-dr="aball">' + esc(t('show_all', num(L.length))) + '</button>' : '') +
        (a.n > L.length ? '<div class="ag-muted">' + esc(t('and_more', num(a.n - L.length))) + '</div>' : '');
    }
    return h;
  }
  // CSF blok listeleri: Sağlayıcılar sekmesinin bir katmanı (kiralık listeler ve sağlayıcı banı gibi geniş engel; kart pc ile, özet kutusu
  // provLayers'ta). csf.blocklists'teki bütün listeler, açık mı, kaç adres, son indirme. Aç / kapa öteki katmanlarla AYNI bileşen
  // (kullanıcı 2026-11-24: "sağlayıcılar sayfasında bir sürü aç-kapa anahtarı var, blok listelerini farklı yapmışsın"): seg çipi taslağa
  // "CSF_BLOCKLIST:<ad>" yazar, Kaydet çubuğunun onay penceresi değişeni ve csf -ra'yı söyler, kayıt motorun --config blocklist'iyle
  // (Geçmiş'e yazılır). Eklenti yalnız kendi açtığını kapatır: elle açılmış listede ve dosya yazılamıyorsa çipler kapalı.
  function bklOf() { return (CFG && CFG.bkl) || []; }
  function bklKey(n) { return 'CSF_BLOCKLIST:' + n; }
  function bklInit(c) { ((c && c.bkl) || []).forEach(function (x) { c.values[bklKey(x.n)] = x.on ? '1' : '0'; });   // kayıtlı değer = listenin şimdiki durumu
    if (c && c.netblock) c.values.CSF_NETBLOCK = c.netblock.on ? '1' : '0'; }   // lfd'nin ağ banı (LF_NETBLOCK): kayıtlı değer = csf.conf'taki durum
  function bklBody() {
    var B = bklOf();
    function row(x) {
      var k = bklKey(x.n), dOn = String(cv(k)) === '1';
      var desc = esc(x.d || '') + (x.on ? '<br>' + esc(x.c ? t('bk_n', num(x.c), rel(x.t)) : x.lm ? t('bk_nofile', x.lm) : t('bk_nofile0')) : '') + bklProbe(x);
      var lock = !CFG.bkl_file ? t('bk_ro') : x.on && !x.mine ? t('bk_hand_h') : '';
      var sw = seg(k, [['1', t('on')], ['0', t('off')]]);
      if (lock) sw = sw.replace(/<button /g, '<button disabled title="' + esc(lock) + '" ');
      var det = detBtn('bk:' + x.n);
      return depRow(dOn ? 'ok' : 'n', dOn ? IC.check : IC.shield, x.n, x.on ? t(x.mine ? 'bk_mine' : 'bk_hand') : '', desc, sw, det);
    }
    // açık listeler doğrudan, kapalılar katlanmış (kiralık listeler kartı da yalnız eklenmiş listeleri gösterir; 15 satır kartı uzatıyordu).
    // Taslakta açılan kapalı liste katlı bölümde kalır (yeri kayıtlı duruma göre): tıklanan satır yerinden oynamaz
    var on = B.filter(function (x) { return x.on; }), off = B.filter(function (x) { return !x.on; });
    var warn = (String(CFG.bkl_ipset) !== '1' ? '<div class="ag-warnbox">' + esc(t('bk_noipset')) + '</div>' : '') +
      (!CFG.bkl_file ? '<div class="ag-warnbox">' + esc(t('bk_ro')) + '</div>' : '');
    var offOpen = off.some(function (x) { return DRAFT[bklKey(x.n)] !== undefined || UI.srcd === 'bk:' + x.n; });
    // ayrıntı penceresi (sağlayıcı ve kiralık listeyle aynı): açık listede her port kapalı; kapalıda açılırsa ne kesilir
    // tıklanan satırın hemen altında (kiralık liste kutusu ve sağlayıcı satırıyla aynı yer; önce listenin sonundaydı)
    function rowD(x) {
      return row(x) + (UI.srcd === 'bk:' + x.n ? srcDetailHtml(UI.srcd, x.n, { bk: true, isAll: true, banned: x.on, state: t(x.on ? 'sd_st_bk' : 'sd_st_bk0'), srcState: function () { return t('sd_s_none'); } }) : '');
    }
    return warn + (on.length ? '<div class="ag-deps ag-deps-1 ag-bkl">' + on.map(rowD).join('') + '</div>' : '<div class="ag-muted">' + esc(t('bk_none_on')) + '</div>') +
      (off.length ? '<details class="ag-more2"' + (offOpen ? ' open' : '') + '><summary>' + esc(t('bk_off_n', num(off.length))) + '</summary><div class="ag-deps ag-deps-1 ag-bkl">' + off.map(rowD).join('') + '</div></details>' : '');
  }
  // yoklama (motor bkl_probe, günde bir): kaynak ne veriyor — açılmıyor, boş, kaç adres, özel / ayrılmış aralık. Açık listede adres sayısı
  // CSF'in dosyasından zaten yazıyor; yalnız uyarılar eklenir
  function bklProbe(x) {
    if (!x.pt) return '';
    var w = [], n = '';
    if (+x.ph !== 200) w.push(x.ph ? t('bk_p_dead', String(x.ph)) : (x.pe ? t('bk_p_dead_r', x.pe) : t('bk_p_dead0')));
    else if (!x.pc && x.p6) n = t('bk_p_v6', num(x.p6));
    else if (!x.pc) w.push(t('bk_p_empty'));
    else if (!x.on) n = t('bk_p_n', num(x.pc), rel(x.pt));
    if (x.pp) w.push(t('bk_p_priv'));
    return (n ? '<br>' + esc(n) : '') + (w.length ? '<br><span class="ag-warn-t">' + esc(w.join(' · ')) + '</span>' : '');
  }
  function abuseSave(k) {
    api('abuse_key', { key: k }).then(function (r) {
      if (!r || !r.ok) { toast(tErr((r && (r.message || r.error)) || '?'), 'bad'); return; }
      toast(r.message || '', 'ok'); UI.abEdit = false; CFG = null; render();
    }).catch(function (e) { jsErr(e); toast(tErr(e.message), 'bad'); });
  }
  // durum satırı (simge · ad + ek · açıklama · durum rozeti · isteğe bağlı ⋯ menüsü): Sunucu gereksinimleri ve CSF blok listeleri aynı satır
  function depRow(ic, icon, name, sub, desc, pill, menuH) {
    return '<div class="ag-dep"><div class="ag-dep-ic ' + ic + '">' + icon + '</div>' +
      '<div class="ag-dep-m"><div class="ag-dep-t"><b>' + esc(name) + '</b>' + (sub ? '<span class="ag-muted">' + esc(sub) + '</span>' : '') + '</div>' +
      '<div class="ag-dep-d">' + desc + '</div></div>' + pill + (menuH || '') + '</div>';
  }
  function depsCard() {
    var D = (CFG && CFG.deps) || [], H = (S && S.hrec) || [];
    if (!D.length && !H.length) return '';
    var rows = H.map(function (x) {   // sağlık kaydı (1.16.18): bant ile aynı kayıt
      return depRow(x.s === 'bad' ? 'bad' : 'n', IC.alert, hrName(x.k), t('hr_since', rel(x.t0)), esc(hrDet(x.k, x.m)), statePill(x.s === 'bad' ? 'bad' : 'uwarn', t('dep_hr'), t('dep_hr_h')));
    }).join('') + D.map(function (d) {
      var ok = d.s === 'ok', warn = d.s === 'warn', opt = d.k === 'imunify' || d.k === 'modsec' || d.k === 'sqlite3';
      var wk = 'dep_' + d.k + '_w', txt = ok ? t('dep_' + d.k) : warn && t(wk) !== wk ? t(wk) : t('dep_' + d.k + '_x');   // uyarı metni olmayan araçta eksik metni (ham anahtar görünmesin)
      var pill = ok ? 'ok' : opt ? 'n' : warn ? 'uwarn' : (d.k === 'csf' ? 'bad' : 'uwarn');
      return depRow(ok ? 'ok' : opt ? 'n' : 'bad', ok ? IC.check : IC.alert, DEP_NAMES[d.k] || d.k, opt ? t('dep_opt') : '', esc(txt),
        statePill(pill, t('dep_' + (ok ? 'ok' : warn ? 'warn' : 'missing')), t(ok ? 'dep_ok_h' : 'dep_missing_h')));
    }).join('');
    return '<section class="ag-card ag-depcard"><div class="ag-card-h"><h2>' + IC.shield + t('st_deps') + '</h2><span class="ag-hint">' + t('st_deps_h') + '</span></div>' +
      '<div class="ag-deps">' + rows + '</div></section>';
  }
  function bytes(n) { n = +n || 0; return n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(0) + ' KB' : (n / 1048576).toLocaleString(loc(), { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + ' MB'; }
  function loc() { return LANG === 'tr' ? 'tr-TR' : 'en-US'; }
  // süre yazımının tek işlevi (motorun dur_text'iyle aynı biçim): gün / gün+sa / sa / sa+dk / dk. Önce gün bilmiyordu ("168 sa"),
  // seçilecek süre (ttlName) ve Etkisini ölç (impDur, yuvarlayarak) ayrı yazıyordu
  function dur(s) {
    s = Math.max(0, s | 0);
    var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return nb(d > 0 ? (h ? t('dur_dh', d, h) : t('dur_d', d)) : h > 0 ? (m ? t('dur_h', h, m) : t('dur_h0', h)) : m > 0 ? t('dur_m', m) : t('dur_s', s));   // 60 sn altı saniyeyle (motorun dur_text'i gibi)
  }
  // sayı ile birimi arasında bölünmez boşluk: dar satırda "süre: 1 / sa" diye ikiye ayrılıyordu (telefonda Geçmiş)
  function nb(s) { return String(s).replace(/(\d) (?=\S)/g, '$1 '); }
  function pfx(cidr) { return String(cidr).replace(/\.0\/24$/, '').replace(/\.0\.0\/16$/, ''); }

  /* ── API ───────────────────────────────────────────────────────── */
  function api(a, params, again) {
    var body = new URLSearchParams();
    body.set('a', a); body.set('csrf', BOOT.csrf || '');
    Object.keys(params || {}).forEach(function (k) { body.set(k, params[k]); });
    return fetch('api.php', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body.toString()
    }).then(function (r) {
      return r.text().then(function (tx) {
        var j = null;
        try { j = JSON.parse(tx); } catch (e) { j = null; }
        // JSON değilse: WHM giriş sayfası = oturum bitti; başka bir şey = sunucu hatası
        return j || { ok: false, error: /<html|<form/i.test(tx) ? 'session' : 'http', message: 'HTTP ' + r.status };
      });
    }, function () { return { ok: false, error: 'network' }; }).then(function (j) {
      // sayfa 12 saatten uzun açık kaldı, anahtarın süresi geçti ama WHM oturumu açık: yeni anahtarla bir kez yinele
      // (önce "Oturumun süresi doldu" deyip yoklamayı durduruyordu; Son tur günlerce eski kalıyordu)
      if (j && j.error === 'csrf_stale' && j.csrf && !again) { BOOT.csrf = j.csrf; return api(a, params, true); }
      if (j && j.error === 'session') setConn('session');
      // PHP'nin kodlu hatası (session, unsafe_repo…) İngilizce iletiyle gelir: panelin dilindeki cümle yazılır, ayrıntı (yol) korunur
      if (j && j.error && DICT[LANG]['e_' + j.error] !== undefined) {
        var dt = /: (\/\S+)$/.exec(j.message || '');
        j.message = t('e_' + j.error) + (dt ? ' (' + dt[1] + ')' : '');
      }
      return j || { ok: false, error: 'empty' };
    });
  }

  /* Bağlantı çubuğu: sayfa eski veriyi "güncel" gibi göstermesin */
  var $conn = null;
  function setConn(k) {
    if (CONN === 'session' && k === 'net') return;
    if (CONN === k && k !== 'net') return;               // kesinti sürdükçe "… önce" her denemede yeniden yazılır (donmasın)
    CONN = k;
    if (k === 'session') clearTimeout(pollTimer);          // oturum yoksa yoklamanın anlamı yok
    if (!$conn) { $conn = document.createElement('div'); $conn.className = 'ag-app ag-connwrap'; $app.parentNode.insertBefore($conn, $app); }
    $conn.innerHTML = !k ? '' : '<div class="ag-conn' + (k === 'session' ? ' bad' : '') + '">' + IC.alert + '<span>' +
      esc(k === 'session' ? t('conn_session') : t('conn_net', LAST_OK ? rel(LAST_OK) : '—')) + '</span>' +
      '<button class="ag-btn ag-btn-sm" onclick="location.reload()">' + esc(t('reload')) + '</button></div>';
  }

  /* ── Sahip bilgisi: script'in önbelleği (S.owners) + olay kaydı ─── */
  /* ── Olay kaydı: durum çıktısında olaylar IP'siz gelir (sayaçlar için yeter); IP'li kayıtlar
     --events ile sayfa sayfa yüklenir. EVL: yüklenenler (eskiden yeniye), EVK: tekrar ayıklama
     anahtarları (sınır saniyesi iki sayfada da gelir), EVMORE: olay kaydında daha eskisi var mı ── */
  var EVL = null, EVK = {}, EVMORE = false, EVBUSY = false, EVERR = '';
  function evMerge(list) {
    var added = 0;
    (list || []).forEach(function (e) { var k = JSON.stringify(e); if (EVK[k]) return; EVK[k] = 1; EVL.push(e); added++; });
    if (added) EVL.sort(function (a, b) { return a.t - b.t; });
    return added;
  }
  function evLoad() {   // ilk seferde son 300 olay; sonra yalnız yeniler (son olaydan birkaç saniye geriden; tekrarlar ayıklanır)
    if (EVBUSY) return Promise.resolve(0);
    var first = !EVL || !EVL.length, last = first ? 0 : EVL[EVL.length - 1].t;
    EVBUSY = true;
    return api('events', first ? { m: 'latest', t: 0, n: 300 } : { m: 'after', t: Math.max(0, last - 5), n: 1000 }).then(function (r) {
      EVBUSY = false;
      if (!r || !r.ok) { EVERR = (r && (r.message || r.error)) || '?'; return 0; }
      EVERR = '';
      if (!first && r.more) { EVL = null; return evLoad(); }      // arada çok olay birikmiş: baştan yükle
      if (first) { var had = EVL ? EVL.length : -1; EVL = []; EVK = {}; EVMORE = !!r.more; return evMerge(r.events) || (had < 0 ? 1 : 0); }
      return evMerge(r.events);
    });
  }
  function evOlder() {  // "Daha fazla": bir önceki sayfa (sınır saniyesi dahil, tekrarlar ayıklanır)
    if (EVBUSY || !EVL || !EVL.length || !EVMORE) return Promise.resolve(0);
    EVBUSY = true;
    return api('events', { m: 'before', t: EVL[0].t, n: 300 }).then(function (r) {
      EVBUSY = false;
      if (!r || !r.ok) { toast(tErr((r && r.error) || '?'), 'bad'); return 0; }
      var n = evMerge(r.events);
      EVMORE = !!r.more && n > 0;
      return n;
    });
  }
  // Geçmiş, ayar geçmişi ve IP/sebep isteyen yerler için kaynak: yüklendiyse IP'li sayfalar; olay kaydının
  // başına varıldıysa günlükten çıkarılan eski işler (hepsinden eski) de eklenir
  function evList() {
    if (!EVL) return S.events || [];
    return EVMORE ? EVL : (S.events || []).filter(function (e) { return e.src === 'log'; }).concat(EVL);
  }
  /* Geçmiş araması (1.15.165; kullanıcı: "arama olması lazım"): motor bütün olay kaydında arar (--events … Q: metin; Q bir IP ya da
     aralıksa onunla kesişen her olay, 1.2.3.4 → 1.2.3.0/24 banı). Sonuç kendi listesinde (EVQ: L eskiden yeniye, K tekrar anahtarları,
     more daha eski eşleşme var mı); sayfa çubuğu ve süzgeç çipleri aynı çalışır, son sayfanın "›"si daha eski eşleşmeleri getirir.
     Yalnız panelin yüklediği olaylarda aramaz: olay kaydı uzunsa onlar son sayfalardır. Arama kutusu ortak ltSearch ('ev') */
  var EVQ = null, EVQ_T = 0;
  function evqQ() { return String(LS('ev').q || '').trim(); }
  function evqOn() { return !!(EVQ && EVQ.q && EVQ.q === evqQ()); }
  function evqMerge(list) {
    (list || []).forEach(function (e) { var k = JSON.stringify(e); if (EVQ.K[k]) return; EVQ.K[k] = 1; EVQ.L.push(e); });
    EVQ.L.sort(function (a, b) { return a.t - b.t; });
  }
  function evqRender() { render(); }   // odak ve imleç yerini render korur (FKEYS data-l)
  function evSearch() {       // yazmayı bitirince (350 ms) bir istek; eski isteğin geç gelen cevabı yok sayılır
    clearTimeout(EVQ_T);
    var q = evqQ();
    if (!q) { if (EVQ) { EVQ = null; UI.ep = 0; evqRender(); } return; }
    EVQ_T = setTimeout(function () {
      EVQ = { q: q, L: [], K: {}, more: false, busy: true, err: '' }; UI.ep = 0; evqRender();
      api('events', { m: 'latest', t: 0, n: 300, q: q }).then(function (r) {
        if (!EVQ || EVQ.q !== q) return;
        EVQ.busy = false;
        if (!r || !r.ok) EVQ.err = (r && (r.message || r.error)) || '?'; else { evqMerge(r.events); EVQ.more = !!r.more; }
        evqRender();
      });
    }, 350);
  }
  function evqOlder() {       // son sayfada "›": daha eski eşleşmeler
    if (!EVQ || EVQ.busy || !EVQ.more || !EVQ.L.length) return Promise.resolve(0);
    var q = EVQ.q, n0 = EVQ.L.length; EVQ.busy = true;
    return api('events', { m: 'before', t: EVQ.L[0].t, n: 300, q: q }).then(function (r) {
      if (!EVQ || EVQ.q !== q) return 0;
      EVQ.busy = false;
      if (!r || !r.ok) { toast(tErr((r && r.error) || '?'), 'bad'); return 0; }
      evqMerge(r.events); EVQ.more = !!r.more && EVQ.L.length > n0;
      return EVQ.L.length - n0;
    });
  }

  function grpN(g) {          // blok banının tekil sayısı: olay kaydındaki liste tamsa farklı IP sayısı, değilse csf.deny yorumundaki
    var ev = g && (OWNERS[g.cidr] || {}).ev;
    if (ev && ev.ips && ev.ips.length && ev.ips.length >= (ev.total || ev.n || 0) && ev.ips.length < (g.n || 0)) return ev.ips.length;
    return g ? g.n : 0;
  }
  function normEv(e) {
    if (!e || !e.ips || !e.ips.length || e._norm) return e;
    var seen = {}, u = e.ips.filter(function (x) { if (!x || seen[x.ip]) return false; seen[x.ip] = 1; return true; });
    if (u.length < e.ips.length) {
      var full = e.ips.length >= (e.total || e.n || 0);
      e.ips = u; if (full) { if (e.n != null) e.n = u.length; if (e.total != null) e.total = u.length; }
    }
    e._norm = 1; return e;
  }
  // Banı koyduran olay türleri: motorun EV_BAN_TYPES'ı ile aynı küme (tests/tek-kaynak karşılaştırır). Banın IP'leri yalnız bunlardan
  // ve banın IP'lerini kopyalayan kaldırma kayıtlarından okunur; aynı aralığa sonradan yazılan ban altında ihlal / açık servis /
  // izinli IP'den ihlal kaydının IP'leri banın değildir (1.15.134: Kaldır penceresi ihlal eden IP'leri "geri yüklenecek" diye
  // listeliyordu, satır ve kartlar banın IP'leri yerine onları gösteriyordu)
  // olay türü kümeleri motordan (durum çıktısı "evtypes", T-3 1.15.160): panelde liste yazılmaz. evIn('ban'|'ips'|'warn'|'new', tür)
  function evIn(set, ty) { var v = ((S && S.evtypes) || {})[set]; return !!v && ('|' + v + '|').indexOf('|' + ty + '|') >= 0; }
  var OWNERS = {};
  function indexOwners() {
    OWNERS = {};
    (S.review || []).forEach(normEv);
    // evx: aktif ve izlenen blokların ban kaydı (yüklü sayfalara girmeyen eskiler); önce gelir, yeni olaylar üzerine yazar
    (S.evx || []).concat(evList()).forEach(function (e) {
      if (!e.cidr) return;
      normEv(e);
      var o = OWNERS[e.cidr] || (OWNERS[e.cidr] = {});
      if (e.owner) { o.owner = e.owner; o.asn = e.asn; o.cc = e.cc; }
      if (e.ips && e.ips.length && evIn('ips', e.type)) o.ev = e;
    });
  }
  function prefixOf(cidr) { var p = String(cidr).split('/')[0].split('.'); return p[0] + '.' + p[1] + '.' + p[2]; }
  function shortOwner(s) { var m = /^(AS\d+)\s+(.*)$/.exec(String(s || '')); return m ? m[1] + ' ' + shortName(m[2]) : shortName(s); }   // "AS15169 GOOGLE - Google LLC, US" → "AS15169 Google LLC"
  // "AMAZON-02 - Amazon.com, Inc." / "AS28126 - BRISANET …" / "AS47007 AS4-COLOAM - Colocation …, US" → kurum adı. 1.15.149: önce ASN
  // silinip sonra "tanıtıcı - " aranıyordu; Cymru'nun "AS28126 - BRISANET" biçiminde ekranda "- BRISANET" kalıyordu (canlıda görüldü)
  // CSF'in ASN verisinde tanıtıcı tiresiz gelir: "M247 M247 Europe SRL" (tanıtıcı adın başında yineleniyor), "TELLCOM-AS Superonline …"
  // (-AS ile biten tanıtıcı) — ikisi de atılır (1.15.150, canlı Sağlayıcılar: "Clouvider Clouvider Limited"). Sınama: gerçek ham adlarla
  function shortName(n) { return String(n || '').replace(/^(?:AS\d+\s+)?(?:[^ ]+\s+)?-\s+/, '').replace(/^AS\d+\s+/, '').replace(/,\s*[A-Z]{2}$/, '')
    .replace(/^([^ ]+) (?=\1)/i, '').replace(/^[A-Z0-9]+(?:-[A-Z0-9]+)*-AS\d*(?:-[A-Z]{2})?\s+(?=\S)/i, ''); }
  // sahip hücresindeki kurum adı: "AS47007 AS4-COLOAM - Colocation America Corporation, US" → "Colocation America Corporation"
  // (ASN ve ülke yanında rozet olarak durur; her sahip hücresi bunu kullanır)
  function ownName(s) { return shortName(s); }
  // /24'TEN GENİŞ ARALIĞIN SAHİBİ — TEK KURAL (1.16.62; canlıda 129.121.0.0/16: sayılan on IP'nin onu da Oracle, satır "Unified Layer"
  // yazıyordu — sahip aralığın İLK bloğundan alınıyordu; duyurulan aralık, ağ ve geniş ağ satırlarının hepsinde). Sıra: 1) satırın
  // IP'leri varsa onların çoğunluğu (her IP kendi bloğunun sahibiyle), 2) yoksa aralığın sahibi bilinen blokları tek sağlayıcıya aitse o,
  // 3) birden çok sağlayıcıya aitse "N ayrı sağlayıcı" (mix; asn yok: ilk blok sahip sanılmaz). pfx eskisi gibi: aralığın kendisi
  // duyurulan aralıksa kendisi, değilse ilk bloğun duyurulan aralığı (widLv / lvOffer buna bakar)
  var WOWN = { s: null, m: {} };
  // sahibin ülkesiz kopyası: IP'leri ayrı ülkelerde olan ortak sağlayıcı satırında ülke yazılmaz (ülke tek bloğun kaydıdır; canlıda
  // 129.121.0.0/16 satırında Oracle "BR", kartında "IN" çıkıyordu)
  function noCc(o) { var r = {}; Object.keys(o || {}).forEach(function (k) { if (k !== 'cc') r[k] = o[k]; }); return r; }
  function wideOwner(cidr, ips) {
    var c0 = (S.owners || {})[prefixOf(cidr)] || [], fb = c0[3] || '', C = {}, best = null;
    if (WOWN.s !== S) { WOWN.s = S; WOWN.m = {}; }
    var R = WOWN.m[cidr] || (WOWN.m[cidr] = rgOwners(cidr)), pf = R.an ? cidr : fb;
    function fin(o) { var r = {}; Object.keys(o).forEach(function (k) { r[k] = o[k]; }); r.pfx = pf; return r; }
    (ips || []).forEach(function (i) {
      var ip = i && i.ip ? i.ip : i; if (!/^\d+\.\d+\.\d+\.\d+$/.test(String(ip))) return;
      // bloğu sahip haritasında yoksa IP'nin olaydaki kendi sahibi (Geçmiş: canlıda aynı ağ Kontrol edilecekler'de "Oracle", Geçmiş'te
      // "en az 2 sağlayıcı" yazıyordu — olayın IP'lerinin blokları haritada değildi)
      var o = ownerOf(ip + '/32'); if (!o.asn && i && i.asn) o = ownerOfIp(i); if (!o.asn) return;
      C[o.asn] = C[o.asn] || { o: o, n: 0 }; if (++C[o.asn].n > (best ? C[best].n : 0)) best = o.asn;
      if ((o.cc || '') !== (C[o.asn].o.cc || '')) C[o.asn].mx = 1;      // IP'ler ayrı ülkelerde: ortak satırda ülke yazılmaz
    });
    // sağlayıcının bilinen blokları ayrı ülkelerdeyse de yazılmaz (asnCc ile aynı kural): satırın ve kartın IP kümeleri farklı olunca
    // aynı ağ bir yerde ülkesiz, öbüründe "IN" görünüyordu (canlı 1.16.64, 129.121.0.0/16)
    Object.keys(C).forEach(function (a) { if (C[a].mx || asnInfo(a).multi) C[a].o = noCc(C[a].o); });
    if (best) {      // IP'ler birden çok sağlayıcıdansa HEPSİ listelenir (all: çoktan aza, her biri IP sayısıyla); nesnenin kendisi ilki
      var r = fin(C[best].o), K = Object.keys(C).sort(function (x, y) { return C[y].n - C[x].n || x - y; });
      if (K.length > 1) r.all = K.map(function (a) { return { o: C[a].o, n: C[a].n }; });
      return r;
    }
    if (R.L.length === 1) return fin(R.L[0]);
    if (R.L.length > 1) return { mix: R.L.length, label: R.L.map(function (o) { return 'AS' + o.asn + ' ' + shortName(o.name); }).join(', '), pfx: pf };
    if (c0[0] === '-') return { none: true, label: t('own_none_h') };
    return pf ? { pfx: pf } : {};
  }
  function ownerOf(cidr, ips) {    // → {asn, cc, name, label} ya da {}; ips: satırın saydığı IP'ler (yalnız /24'ten geniş aralıkta okunur)
    if (/\//.test(String(cidr)) && bitsOf(cidr) < 24) return wideOwner(cidr, ips);
    var c = (S.owners || {})[prefixOf(cidr)], o = OWNERS[cidr] || {};
    // Cymru kurum adı ülkeyle bitiyor ("OVH, FR"); bayrak zaten gösterildiği için tabloda atılır.
    if (c && c[0] === '-') return { none: true, label: t('own_none_h') };   // sorgulandı, sağlayıcı yok (aralık duyurulmuyor)
    if (c) return { asn: c[0], cc: c[1], name: ownName(c[2]), label: 'AS' + c[0] + ' ' + (c[2] || ''), pfx: c[3] || '' };
    if (o.owner) return { asn: o.asn, cc: o.cc, name: ownName(o.owner), label: o.owner };
    return {};
  }
  // sağlayıcının adı ve ülkesi her listede aynı kaynaktan: sahip haritasında (Team Cymru) bu ASN'in bir bloğu varsa onun adı, yoksa
  // verilen ad (CSF'in ASN verisi). Önce Banlı sağlayıcılar ve sağlayıcı banı listesi CSF verisindeki adı ("CLOUVIDER Clouvider -
  // Global ASN") yazıyordu, öteki listeler Cymru adını ("Clouvider Limited")
  var ASNM = { s: null, m: {} };
  var ASN_SEEN = {};   // 'AS123' → ad: rozet (asnB) adı bildiği her yerde yazar; sahip haritasında olmayan sağlayıcının adı buradan
  function asnInfo(asn, fb) {
    if (ASNM.s !== S) { ASNM.s = S; ASNM.m = {}; var O = (S && S.owners) || {}; Object.keys(O).forEach(function (k) { var c = O[k]; if (!c || !c[0] || c[0] === '-') return; var e = ASNM.m[c[0]]; if (!e) ASNM.m[c[0]] = { name: c[2] || '', cc: c[1] || '' }; else if (c[1] && e.cc !== c[1]) { if (e.cc || e.multi) { e.cc = ''; e.multi = 1; } else e.cc = c[1]; } }); }
    var n = String(asn).replace(/^AS/i, ''), x = ASNM.m[n];
    return x && x.name ? x : { name: fb || ASN_SEEN['AS' + n] || '', cc: x ? x.cc : '', multi: x ? x.multi : 0 };
  }
  // SAĞLAYICININ ÜLKESİ — TEK KURAL (1.16.64; canlıda AS31898 Oracle üç yerde üç ülkeyle: US / BR / IN): ülke bloğun kaydıdır, sağlayıcının
  // değil. Sağlayıcı satırı ve kartı ülkeyi yalnız bilinen bütün blokları aynı ülkedeyse yazar; fb = motorun verdiği (sahip haritasında
  // bloğu olmayan sağlayıcı için)
  function asnCc(asn, fb) { var i = asnInfo(asn); return i.multi ? '' : i.cc || fb || ''; }
  // sahip yoksa: sorgulanıp sağlayıcı çıkmadıysa "duyurulmuyor" (ipucuyla), henüz sorulmadıysa "—"
  // sahip gösteriminin tek bileşeni: bayrak + AS rozeti (ipucunda tam ad) + kısa kurum adı (ipucunda tam etiket). Önce 9 yerde ayrı
  // yazılıyordu: kimi rozet ipucunda adı vermiyor, kimi adı kısaltmıyor, IP listesinde rozetsiz düz metindi. o = {asn, cc, name, label}
  // noAsn: yanında kapsayan ban etiketi varken AS rozeti yer kaplamasın (numara ad ipucunda)
  function ownerHtml(o, none, noAsn, slot, ccFull) {   // ccFull: kart başlığı (ülke adıyla)   // slot: ülke yokken bayrağın yeri boş ayrılır (alt alta sağlayıcı satırları aynı hizada)
    if (o && o.mix) return '<span class="ag-org ag-own-mix" title="' + esc(o.label || '') + '">' + esc(t('rg_mix_s', num(o.mix))) + '</span>';   // karışık sahipli geniş aralık
    // satırın IP'leri birden çok sağlayıcıdan: her sağlayıcı kendi satırında, IP sayısıyla (saldıranların hepsi; çoğunluk seçilmez)
    if (o && o.all && o.all.length > 1) return o.all.map(function (x) { return '<span class="ag-own-l">' + ownerHtml(x.o, none, noAsn, slot, ccFull) + ' <span class="ag-muted ag-own-c">' + esc(t('n_ip', num(x.n))) + '</span></span>'; }).join('');
    if (!o || !o.asn) return none === false ? '' : ownNone(o);
    var nm = shortName(o.name || '');
    return (o.cc ? (ccFull ? ccTag(o.cc) : flag(o.cc)) : slot ? '<span class="ag-flag ag-flag-0" aria-hidden="true">--</span>' : '') + (noAsn ? '' : asnB(o.asn, o.name || '')) + '<span class="ag-org" title="' + esc(o.label || o.name || '') + '">' + esc(nm) + '</span>';
  }
  // motorun sahip metni ("AS9121 Turk Telekom, TR") → sahip nesnesi; aralık kartı başlığı ve ban penceresinin "İçinde" kutusu aynı bileşenle
  // çizer (1.15.187: kutu ham metin yazıyordu, AS rozeti tıklanmıyordu)
  function ownOfText(s) { var m = /^AS(\d+)\s*(.*?)(?:,\s*([A-Z]{2}))?$/.exec(String(s || '')); return m ? { asn: m[1], cc: m[3] || '', name: m[2], label: s } : {}; }
  function ownerOfIp(i) { return i && i.asn ? { asn: i.asn, cc: i.cc, name: ownName(i.owner), label: i.owner } : {}; }   // IP satırının sahibi (olay / durum JSON'u)
  function ownNone(o) { return o && o.none ? '<span class="ag-muted ag-own-none" title="' + esc(t('own_none_h')) + '">' + esc(t('own_none')) + '</span>' : '<span class="ag-muted ag-own-none">—</span>'; }
  function ipSummary(ips, total) {   // "3 IP · (sshd) Failed SSH login" — en sık ban sebebi
    var c = {}, best = '';
    (ips || []).forEach(function (i) { var w = whyText(i.why); if (w) { c[w] = (c[w] || 0) + 1; if (!best || c[w] > c[best]) best = w; } });
    return t('n_ip', num(total || (ips || []).length)) + (best ? ' · ' + best : '');
  }
  function ownerOfIps(ips) {       // /16 uyarısı: IP'lerin çoğunluk sahibi
    var c = {}, best = null;
    (ips || []).forEach(function (i) { if (i.owner) { c[i.owner] = (c[i.owner] || 0) + 1; if (!best || c[i.owner] > c[best]) best = i.owner; } });
    var n = Object.keys(c).length;
    return best ? best + (n > 1 ? ' +' + (n - 1) : '') : '';
  }
  var SEEN0 = null;                // bu oturumun "son ziyaret" zamanı (sayfa açıkken sabit kalır)
  function isNew(ts) { return SEEN0 > 0 && ts > SEEN0; }
  function overdue() {
    if (!S.last_run || !(S.cron_interval > 0)) return false;
    // eldeki durum verisi eskiyse (sekme arka planda kaldı, yenileme bekleniyor) "son tur" saati şimdiki saatle kıyaslanınca
    // yanlış gecikme çıkar: karar taze veriyi bekler. Gerçek gecikme taze veride yine görünür.
    if (LAST_OK && nowSec() - LAST_OK > 120) return false;
    return nowSec() - S.last_run.t > Math.max(3 * S.cron_interval, 2700);
  }

  /* ── Parçalar ──────────────────────────────────────────────────── */
  // .catch içinde yakalanan programlama hatası (ReferenceError, TypeError…) ekrana ileti olarak yazılır; konsola da yazılır ki
  // kart sessizce bozulmasın (sunucu hataları api() içinde nesneye çevrilir, düz Error ile gelir ve konsola yazılmaz)
  function jsErr(e) { if (e && e.name && e.name !== 'Error' && window.console) console.error(e); return e || {}; }
  function empty(icon, text) { return '<div class="ag-empty">' + (IC[icon] || '') + esc(text) + '</div>'; }
  function ccName(cc) { try { return new Intl.DisplayNames([LANG === 'tr' ? 'tr' : 'en'], { type: 'region' }).of(String(cc).toUpperCase()) || cc; } catch (e) { return cc; } }
  function flag(cc) { return cc ? '<span class="ag-flag" title="' + esc(t('t_cc', ccName(cc), cc)) + '">' + esc(cc) + '</span>' : ''; }
  // kartlarda ülke kodu adıyla ("MY Malezya"; 1.15.150, kullanıcı: "MY ne" — kartın başlığında ve Ülke satırında yalnız kod vardı)
  function ccTag(cc) { return cc ? flag(cc) + '<span class="ag-ccn">' + esc(ccName(cc)) + '</span>' : ''; }
  // AS rozeti tek kaynak; her yerde sağlayıcı kartını açar (IP / aralık bağlantısı gibi: nesne her yerde aynı yere açılır)
  function asnB(n, name) { n = String(n || '').replace(/^AS/i, ''); if (name && n) ASN_SEEN['AS' + n] = name; return '<span class="ag-asn ag-asn-l" role="button" tabindex="0" data-act="asncard" data-v="AS' + esc(n) + '" data-n="' + esc(name || '') + '" title="' + esc(t('t_asn', 'AS' + n) + (name ? ' — ' + name : '') + ' · ' + t('asc_open')) + '">AS' + esc(n) + '</span>'; }
  function newDot(ts) { return isNew(ts) ? '<span class="ag-newdot" title="' + esc(t('new_badge')) + '"></span>' : ''; }
  // Kontrol edilecekler satırı ne zaman kendiliğinden düşer: son kaydı + Listede kalma süresi (REVIEW_DAYS). İzinli /
  // yoksayılan / sunucu IP'si: son deneme (ips[].t); açık servis: son ihlal (e.last); şüpheli ağ / atlandı: son uyarı (e.t)
  // İzinli IP'li satırlarda (allow_*, izinli + izinsiz karışık şüpheli ağ / atlandı) düşme anını motor verir ("drop": en son kayıt +
  // REVIEW_DAYS; satırı listede tutan ölçütün kendisi) — önce karışık satırda ilk kayıttan hesaplanıyordu
  // Kontrol edilecekler satırının listeden düşme tarihi: MOTORDAN (satırın "drop" alanı; P15, 1.15.143). Panel yalnız metni seçer
  // (satır türüne göre neyin önce düşüreceği). Önce panel tarihi kendisi hesaplıyordu (izinli satırda motorun alanı, ötekilerde son
  // kayıt + kontrol süresi)
  function rvDrop(e) {
    var k = /^allow_(ban|grp)$/.test(e.type) ? 'rv_drop_try' : e.type === 'part_open' ? 'rv_drop_viol' : e.type === 'under_ban' ? 'rv_drop_ub' : 'rv_drop_warn';
    return e.drop ? t(k, dayStr(+e.drop)) : '';      // gün her yerde dayStr (Z2; önce yılsız "17 Ara")
  }
  // Kontrol edilecekler satırı: satırın zamanı ilk kayıttır (izinli IP günlerdir kayıt alıyor olabilir); son ziyaretten beri
  // o IP'ye / aralığa yeni kayıt geldiyse de "yeni" — son ziyaret çubuğunun saydığı ve "Göster"in götürdüğü satır bu
  function rvDot(e, noT) {
    if (!noT && isNew(e.t)) return newDot(e.t);
    var k = {}, m = 0; k[e.cidr] = 1; (e.ips || []).forEach(function (x) { if (x.ip) k[x.ip] = 1; });
    (S.events || []).forEach(function (v) { if (k[v.cidr] && evIn('new', v.type) && v.t > m) m = v.t; });
    return isNew(m) ? '<span class="ag-newdot" title="' + esc(t('new_rec', rel(m))) + '"></span>' : '';
  }
  function menu(key, items) {      // "⋯" menüsü; items: [{act, label, attrs, danger}]
    var open = UI.menu === key;
    return '<div class="ag-menu-wrap"><button class="ag-iconbtn' + (open ? ' on' : '') + '" data-act="menu" data-key="' + esc(key) + '" aria-label="' + esc(t('actions')) + '" aria-expanded="' + open + '">' + IC.dots + '</button>' +
      (open ? '<div class="ag-menu" role="menu">' + items.map(function (it) {
        return '<button role="menuitem" class="ag-menu-i' + (it.danger ? ' bad' : '') + '" data-act="' + it.act + '" ' + (it.attrs || '') + '>' + (it.icon ? IC[it.icon] : '') + esc(it.label) + '</button>';
      }).join('') + '</div>' : '') + '</div>';
  }

  // sayfa açıkken eklenti güncellendiyse (başka sekmeden, panelden ya da sunucuda) bu sekme eski ag.js / ag.css ile çalışır: başlık sunucunun
  // sürümünü yazıyor, ekran eski sürümün. 1.15.152: kullanıcı sekmesi 1.15.149 öncesi dosyalarla açık kaldı, nabız görünmedi (Ctrl+F5 ile geldi)
  function verStale() {
    return BOOT.version && S.version && BOOT.version !== S.version ? '<div class="ag-conn ag-verstale">' + IC.alert + '<span>' + esc(t('ver_stale', S.version, BOOT.version)) + '</span>' +
      '<button class="ag-btn ag-btn-sm" onclick="location.reload()">' + esc(t('reload')) + '</button></div>' : '';
  }
  function head() {
    var run = isRun();
    return verStale() + '<div class="ag-head"><div class="ag-mark">' + IC.shield + '</div>' +
      '<div class="ag-title"><h1>CSF Auto-Group</h1><div class="ag-sub">' + esc(location.hostname) + ' · v' + esc(S.version) + '</div></div>' +
      '<div class="ag-tabs" role="tablist">' + ['overview', 'history', 'prov', 'settings'].map(function (k) {
        return '<button class="ag-tab' + (UI.tab === k ? ' on' : '') + '" role="tab" aria-selected="' + (UI.tab === k) + '" data-act="tab" data-tab="' + k + '">' + t('tab_' + k) + '</button>';
      }).join('') + '</div>' +
      '<div class="ag-head-actions">' +
      '<button class="ag-btn ag-head-help" data-act="terms" title="' + esc(t('terms_h')) + '">' + IC.book + esc(t('terms')) + '</button>' +
      (UI.ranOnce ? '<button class="ag-btn" data-act="runlog">' + IC.terminal + t('run_log') + '</button>' : '') +
      '<button class="ag-btn" data-act="dry" title="' + esc(t('dry_h')) + '">' + IC.eye + t('dry') + '</button>' +
      '<button class="ag-btn ag-btn-primary" data-act="run"' + (run ? ' disabled' : '') + '>' + IC.play + t('run') + '</button>' +
      '</div></div>';
  }

  /* Durum bandı: koruma çalışıyor mu, son tur, süre, sıradaki tur, son turların süreleri */
  function sec(s) { s = Math.max(0, Math.round(s || 0)); return s < 60 ? t('sec', s) : dur(s); }
  function nextLeft() {          // sıradaki cron tikine kaç saniye var (-1: bilinmiyor / duraklatılmış)
    if (S.enabled === false) return -1;                     // duraklatılmış: tur çalışsa da iş yapmaz, geri sayım yanıltır
    var cm = String(S.cron_min || ''), d = tparts(nowSec()), m = d.mi, s = d.s, x, left;   // cron sunucu saatiyle çalışır
    if ((x = /^\*\/(\d+)$/.exec(cm)) && +x[1] > 0) { var n = +x[1]; left = (Math.min(60, (Math.floor(m / n) + 1) * n) - m) * 60 - s; }
    else if (/^\d+(,\d+)*$/.test(cm)) {                     // "0" ya da "5,35": en yakın sonraki dakika
      left = Math.min.apply(null, cm.split(',').map(function (v) { return (((+v - m + 60) % 60) || 60) * 60 - s; }));
    }
    else return -1;
    return Math.max(0, left);
  }
  function nextIn() { var left = nextLeft(); return left < 0 ? '' : Math.floor(left / 60) + ':' + ('0' + (left % 60)).slice(-2); }
  // tur zamanı geldi mi: tik 2 dakikadan yeni ve son tur olayı tikten önce → tur bitince hemen görünsün diye sık yoklanır
  function runDue() {
    var left = nextLeft(), iv = S.cron_interval || 0, lr = S.last_run;
    if (left < 0 || !(iv > 0) || isRun()) return false;
    var since = iv - left;
    return since >= 0 && since < 120 && (!lr || nowSec() - lr.t > since);
  }
  // sağlık kaydı (1.16.18): motorun süren arızaları (durum çıktısı "hrec"; panel hesaplamaz). Güvenlik duvarı kaydı CSF / lfd çiplerinde
  // canlı ölçümle gösterilir, ayrıca çizilmez. hrName: arızanın adı (anahtar → hr_<anahtar>)
  function hrName(k) { var x = 'hr_' + String(k || '').toLowerCase(); return DICT[LANG][x] !== undefined ? t(x) : String(k || ''); }
  // arızanın ayrıntısı: motorun konusu çoğu kaynakta adla başlar ("CSF blok listesi indirilemiyor: AGESKI"); ad yanında yazıldığı her yerde
  // baştaki ad atılır — önce çubuk "CSF blok listesi indirilemiyor: CSF blok listesi indirilemiyor: AGESKI" diyordu (1.16.40)
  function hrDet(k, m) { var n = hrName(k); m = String(m || ''); if (n && m.toLowerCase().indexOf(n.toLowerCase()) === 0) m = m.slice(n.length).replace(/^[\s:·]+/, ''); return m; }
  function hrLine(k, m) { var d = hrDet(k, m); return hrName(k) + (d ? (/^\(/.test(d) ? ' ' : ': ') + d : ''); }
  function hrList() { return ((S && S.hrec) || []).filter(function (x) { return x.k !== 'Firewall'; }); }
  function healthChips(HL, late, noCron) {
    function chip(name, cls, tip) { return '<span class="ag-hc ' + cls + '" title="' + esc(tip) + '">' + (cls === 'ok' ? IC.check : IC.alert) + esc(name) + '</span>'; }
    var c = HL.csf || 'unknown', l = HL.lfd || 'down';
    return '<div class="ag-hchips">' +
      chip(t('hc_csf'), c === 'ok' ? 'ok' : c === 'testing' ? 'warn' : 'bad', t('hc_csf_' + c)) +
      chip(t('hc_lfd'), l === 'ok' ? 'ok' : 'bad', t('hc_lfd_' + l)) +
      chip(t('hc_cron'), late ? 'bad' : noCron ? 'warn' : 'ok', t(late ? 'hc_cron_late' : noCron ? 'hc_cron_none' : 'hc_cron_ok')) +
      hrList().map(function (x) { return chip(hrName(x.k), x.s === 'bad' ? 'bad' : 'warn', (x.m || '') + ' · ' + t('hr_since', rel(x.t0))); }).join('') + '</div>';
  }
  function statusBand() {
    var lr = S.last_run, run = isRun(), late = !run && overdue(), iv = S.cron_interval || 0;
    var R = S.runs || {}, L = R.list || [], ds = L.map(function (x) { return x[1] || 0; });
    var avg = ds.length ? Math.round(ds.reduce(function (a, b) { return a + b; }, 0) / ds.length) : 0;
    var exp = iv > 0 && R.first ? Math.max(1, Math.round(Math.min(86400, nowSec() - R.first) / iv)) : 0;
    exp = Math.max(exp, R.n24 || 0);
    var HL = S.health || {}, fwBad = HL.lfd === 'down' || HL.csf === 'off' || HL.csf === 'norules' || HL.csf === 'missing' || HL.csf === 'testing' || HL.csf === 'unknown';
    var hrBad = hrList().filter(function (x) { return x.s === 'bad'; });   // sağlık kaydının ciddi arızaları (e-posta, durum dizini, kilit, CSF dosyası, kurallar, liste)
    var paused = S.enabled === false, noCron = !paused && !(iv > 0);
    var st = run ? 'run' : (late || fwBad || hrBad.length || paused || noCron) ? 'bad' : 'ok';
    var sub = paused && !run ? t('sb_paused_s') : noCron && !run ? t('hc_cron_none') : fwBad && !run ? [HL.csf !== 'ok' ? t('hc_csf_' + HL.csf) : '', HL.lfd === 'down' ? t('hc_lfd_down') : ''].filter(Boolean).join(' · ')
      : hrBad.length && !run ? hrBad.map(function (x) { return hrName(x.k); }).join(' · ')
      : late ? t('overdue', lr ? rel(lr.t) : '?', dur(iv))
      : !lr ? t('sb_none') : [iv ? t('sb_every', dur(iv)) : '', exp ? t('sb_24', num(R.n24 || 0), num(exp)) : ''].filter(Boolean).join(' · ');
    var sorted = ds.slice().sort(function (a, b) { return a - b; }), med = sorted.length ? sorted[Math.floor(sorted.length / 2)] : 0;
    var mx = Math.max.apply(null, ds.concat([1]));
    // tur kaydı [zaman, süre, işler, csf -r sayısı, csf -r ms, lfd yeniden başlatma, izinli servis aracının csf -r'si]: turu uzatan
    // işler ipucunda. İş "tür:indirilen/toplam" (motor araçların her liste sonucundan sayar; çağrıldı diye "yenilendi" yazılmaz) ya da "tür"
    function why(x) {
      var out = [];
      String(x[2] || '').split(',').forEach(function (s) {
        var p = s.split(':'), k = p[0], c = (p[1] || '').split('/'), ok = +c[0], n = +c[1];
        if (!k || /^(done|fail|part|csfr|csfr_t|lfd)$/.test(k) || DICT.en['rj_' + k] === undefined) return;   // iş adı sözlükten: motorun yazdığı her iş (RF_JOBS) rj_<iş> ile; bilinmeyen atlanır
        if (p.length < 2) { out.push(t('rj_done', t('rj_' + k))); return; }
        out.push(!(ok > 0) ? t('rj_fail', t('rj_' + k)) : ok < n ? t('rj_part', t('rj_' + k), num(ok), num(n), num(n - ok)) : t('rj_done', t('rj_' + k)));
      });
      if (x[3] > 0) out.push(t('rj_csfr', num(x[3]), sec(Math.max(1, Math.round((x[4] || 0) / 1000)))));
      if (x[6] > 0) out.push(t('rj_csfr_t', num(x[6])));
      if (x[5] > 0) out.push(t('rj_lfd'));
      // 2 saniyeyi aşan bölümler (motorun ölçtüğü; en uzun üçü): yenileme işi olmayan uzun tur da sebebini söylesin
      var st = String(x[7] || '').split(',').map(function (s) { var p = s.split(':'); return [p[0], +p[1]]; })
        .filter(function (p) { return p[0] && p[1] > 0; }).sort(function (a, b) { return b[1] - a[1]; }).slice(0, 3);
      if (st.length) out.push(t('rs_long', st.map(function (p) { return t('rs_' + p[0]) + ' ' + sec(p[1]); }).join(', ')));
      return out;
    }
    var spark = L.map(function (x) {
      var h = Math.max(12, Math.round((x[1] || 0) * 100 / mx));
      return '<i' + (med && x[1] > med * 2 ? ' class="l"' : '') + ' style="height:' + h + '%" title="' + esc([stamp(x[0]) + ' · ' + sec(x[1])].concat(why(x)).join(' · ')) + '"></i>';
    }).join('');
    function m(label, big, small, id, tip) {
      return '<div class="ag-band-m"' + (tip ? ' title="' + esc(tip) + '"' : '') + '><small>' + label + '</small><b' + (id ? ' id="' + id + '"' : '') + '>' + big + '</b>' + (small ? '<span>' + small + '</span>' : '') + '</div>';
    }
    return '<section class="ag-band st-' + st + '"><div class="ag-band-s"><span class="ag-pulse"><i></i></span><div><b>' +
      t(run ? 'sb_run' : paused ? 'sb_paused' : fwBad ? 'sb_fw' : hrBad.length ? 'sb_hr' : late ? 'sb_late' : noCron ? 'sb_nocron' : 'sb_ok') + '</b><span>' + esc(sub) + '</span>' + healthChips(HL, late, noCron) + '</div></div>' +
      m(t('sb_last'), BACK ? backTxt() : lr ? esc(rel(lr.t)) : '—', '', 'ag-last', t('sb_last_h') + ' ' + t('sb_fetched', fmtT(LAST_OK))) +
      m(t('sb_dur'), BACK ? '…' : ds.length ? esc(sec(ds[ds.length - 1])) : '—', !BACK && ds.length > 1 ? esc(t('sb_avg', sec(avg))) : '', 'ag-dur') +
      m(t('sb_next'), BACK ? '…' : run ? t('sb_now') : (nextIn() || '—'), '', 'ag-next') +
      (L.length > 1 ? '<div class="ag-band-g"><small>' + t('sb_spark', L.length) + '</small><div class="ag-spark">' + spark + '</div></div>' : '<div></div>') +
      '</section>';
  }

  // sürüm numarası aynıysa (yalnız test / belge değişikliği, VERSION artmadı) commit kısa adıyla: "v1.15.19 (318cba4)"
  function updV(v, c) { return UPD.current === UPD.latest && c ? v + ' (' + c + ')' : v; }
  function banner() {
    if (!UPD || !UPD.ok || UPD.uptodate) return '';
    var blocked = UPD.dirty ? t('upd_dirty') : (UPD.diverged ? t('upd_diverged') : '');
    var list = UI.commits ? '<ul class="ag-commits">' + (UPD.commits || []).map(function (c) {
      return '<li><code>' + esc(c.hash) + '</code> ' + esc(c.subject) + '</li>';
    }).join('') + '</ul>' : '';
    return '<div class="ag-banner">' + IC.download +
      '<div class="ag-grow">' + t('upd_avail', esc(updV(UPD.current, UPD.current_commit)), esc(updV(UPD.latest, UPD.latest_commit))) + ' · ' + t('upd_commits', (UPD.commits || []).length) +
      (blocked ? '<div class="ag-sub" style="color:#92400e">' + esc(blocked) + '</div>' : '') + '</div>' +
      '<button class="ag-btn ag-btn-sm" data-act="commits">' + (UI.commits ? t('upd_hide') : t('upd_show')) + '</button>' +
      (blocked ? '' : '<button class="ag-btn ag-btn-sm ag-btn-primary" data-act="update">' + t('upd_apply') + '</button>') +
      list + '</div>';
  }

  function sinceBar() {
    if (!(SEEN0 > 0)) return '';
    // her olay türü kendi adıyla sayılır (günlük kontrol kayıtları ve eklenti dışında kalkan banlar şüpheli ağ değildir)
    // "yeni" sayılan her tür (motorun EV_NEW_TYPES'ı) burada bir sayaca girer — tests/tek-kaynak denetler (1.16.27: lfd ağ banı ve arızalar
    // "yeni" noktası alıp şeritte sayılmıyordu: iki gösterge çelişiyordu); arıza başlangıçları motorun "fail" kümesinden
    var c = { add: 0, temp: 0, warn: 0, skip: 0, aviol: 0, po: 0, ub: 0, gone: 0, fail: 0 };
    var SN = { add24: 'add', promote: 'add', manual_ban: 'add', lfd_netblock: 'add', temp24: 'temp', warnpfx: 'warn', warn16: 'warn', warn16t: 'warn', skip_wl: 'skip', allow_viol: 'aviol', part_open: 'po', under_ban: 'ub', limit_gone: 'gone' };
    (S.events || []).forEach(function (e) { var k = SN[e.type] || (evIn('fail', e.type) ? 'fail' : ''); if (isNew(e.t) && k) c[k]++; });
    var parts = [];
    ['add', 'temp', 'warn', 'skip', 'aviol', 'po', 'ub', 'gone', 'fail'].forEach(function (k) { if (c[k]) parts.push(t('sn_' + k, c[k])); });
    if (!parts.length) return '';
    return '<div class="ag-since">' + IC.bell + '<span><b>' + t('since_visit', rel(SEEN0)) + '</b> ' + parts.join(' · ') + '</span>' +
      '<button class="ag-btn ag-btn-sm ag-btn-ghost" data-act="shownew">' + t('show_new') + '</button></div>';
  }

  function ring(p, cls) {
    var c = 2 * Math.PI * 15, v = Math.max(0, Math.min(100, p)) * c / 100;
    // etiket "%0" yazarken (ör. 4 / 1.000) yuvarlak uç bir nokta çiziyordu (1.15.149, canlıda görüldü): yuvarlanmış değer 0 ise yay yok
    return '<svg class="ag-ring ' + cls + '" viewBox="0 0 36 36" aria-hidden="true"><circle cx="18" cy="18" r="15"></circle>' +
      (Math.round(p) > 0 ? '<circle cx="18" cy="18" r="15" stroke-dasharray="' + v.toFixed(1) + ' ' + c.toFixed(1) + '" transform="rotate(-90 18 18)"></circle>' : '') + '</svg>';
  }
  /* Dönem (1.15.130): Genel bakış'ta TEK seçici, özet kutularının ve grafiğin üstünde; ikisi de ona bağlı. Kutulardaki değişim
     neye göre olduğunu yazar ("▲ 2 · son 7 günde"). Önce seçici grafiğin içindeydi: kutulara bağlanınca bu anlaşılmıyordu, sonra
     kutular sabit 7 güne alınıp değişim yalnız ipucunda açıklanmıştı. ▲ arttı, ▼ azaldı; renksiz (1.15.149: değişim iyi / kötü değil). Blok banı ve
     Kontrol edilecek olay kaydından (kayıt dönemden yeniyse başladığı gün yazılır), liste doluluğu tur kaydından (dönem başında
     kayıt yoksa ok gösterilmez: motor -1) */
  function per() { return UI.cd === 30 ? 30 : 7; }
  function winLbl() {
    var days = per(), f = S.ev_start || 0;
    return f && f > nowSec() - days * 86400 ? t('kd_since', dayStr(f)) : t('kd_win', days);
  }
  function delta(d, unit) {      // unit: sayının birimi ("satır"), boş olabilir
    if (d == null) return '';
    var wl = winLbl(), wlU = wl.charAt(0).toUpperCase() + wl.slice(1), w = '';   // dönem kutularda yinelenmez: seçicinin yanında bir kez (ipucunda tam cümle)
    if (!d) return '<span class="ag-kpi-d eq">— <span class="ag-kpi-dl">' + esc(t('kd_same')) + '</span>' + w + '</span>';
    return '<span class="ag-kpi-d ' + (d > 0 ? 'up' : 'dn') + '" title="' + esc(t(d > 0 ? 'kd_tip_up' : 'kd_tip_dn', wlU, num(Math.abs(d)) + (unit ? ' ' + t(unit) : ''))) + '">' + (d > 0 ? '▲' : '▼') + ' ' + num(Math.abs(d)) +
      (unit ? '<span class="ag-kpi-dl"> ' + esc(t(unit)) + '</span>' : '') + w + '</span>';
  }
  function periodBar() {          // özet kutularının üstündeki dönem çubuğu: "Dönem  [7 gün] [30 gün]"
    var days = per();
    return '<div class="ag-period" title="' + esc(t('pd_h')) + '"><span class="ag-period-l">' + esc(t('pd_l')) + '</span>' +
      '<div class="ag-chips">' + [7, 30].map(function (d) {
        return '<button type="button" class="ag-chip' + (days === d ? ' on' : '') + '" data-act="cd" data-d="' + d + '" aria-pressed="' + (days === d) + '">' + t('ch_d', d) + '</button>';
      }).join('') + '</div></div>';
  }
  /* Kart: [simge] [başlık / sayı + değişim / açıklama] [halka] — telefonda: [simge + başlık] / [sayı ··· halka] / [açıklama] */
  function kpi(icon, tone, label, value, dl, meta, rg, tip, ltip) {
    return '<div class="ag-kpi"><div class="ag-kpi-ic ' + tone + '">' + IC[icon] + '</div>' +
      '<div class="ag-kpi-l"' + (ltip ? ' title="' + esc(ltip) + '"' : '') + '>' + esc(label) + '</div>' +
      '<div class="ag-kpi-v">' + value + dl + '</div>' +
      '<div class="ag-kpi-m">' + meta + '</div>' +
      '<div class="ag-kpi-g"' + (tip ? ' title="' + esc(tip) + '"' : '') + '>' + (rg || '') + '</div></div>';
  }
  // sayaç tıklanır: kutunun saydığı liste (Genel bakış'taki bölüm) açılır. Boş listede düğme yok
  function kpiGo(html, sec, n) {
    return n ? '<button type="button" class="ag-kpi-go" data-act="gosec" data-sec="' + sec + '" title="' + esc(t('kg_' + sec)) + '">' + html + '</button>' : html;
  }
  function fillCls(p) { var w = +((S && S.config) || {}).lwarn || 80; return p >= Math.max(90, w) ? 'bad' : p >= w ? 'warn' : ''; }   // liste doluluğu: turuncu LIST_WARN_PCT, kırmızı en az %90
  function usageKpi(icon, label, pair, before) {
    var used = pair[0], lim = pair[1], p = lim > 0 ? Math.round(used * 100 / lim) : 0;
    var cls = fillCls(p);
    return kpi(icon, 'n', label, lim > 0 ? (LANG === 'tr' ? '%' + p : p + '%') : num(used), before >= 0 ? delta(used - before, 'kd_lines') : '',
      lim > 0 ? t('k_lines_full', num(used), num(lim)) : t('k_nolimit'), lim > 0 ? ring(p, cls) : '', lim > 0 ? t('k_lines', num(used), num(lim)) : '', t(icon === 'list' ? 'k_perm_h' : 'k_temp_h'));
  }
  function kpis() {
    // Aktif ban sayısı listenin satır sayısıyla aynı kaynaktan (gTotal, gKindN: IPv6 satırları dahil; 1.19.8)
    var days = per(), n = gTotal(), wk = nowSec() - days * 86400;
    var dnd = gKindN('dnd');
    // blok banı: seçilen dönemde eklenen − kaldırılan (elle ya da eski olduğu için)
    var addF = function (g) { return g.added && g.added >= wk && g.kind !== 'ext'; };
    var added = S.groups.filter(addF).length + g6All().filter(addF).length;
    // kaldırılan: eklenenle aynı küme (her tür blok/ağ banı; yalnız /24 değil)
    var removed = (S.events || []).filter(function (e) { return e.t >= wk && (e.type === 'manual_unban' || e.type === 'expire' || e.type === 'limit_gone') && /\//.test(e.cidr || ''); }).length;
    // kontrol edilecek: büyük sayı listede ŞU AN duran satır; dönemde işaretlenen farklı kayıt AYRI ölçü → ok değil, adıyla yazılır
    // (1.17.16; önce "2 ▲6": listenin 6 arttığı gibi okunuyordu). Önceki dönemin sayısı ipucunda, yalnız olay kaydı o dönemi kapsıyorsa
    var rwn = (S.review_win || {})[days], rv = S.review.length, rvOld = (S.ev_start || 0) > nowSec() - days * 86400;
    var rwin = rwn ? '<span' + (rvOld ? '' : ' title="' + esc(t('k_rv_prev', days, num(rwn[1]))) + '"') + '>' + esc(t('k_rv_win', winLbl(), num(rwn[0]))) + '</span>' : '';
    // alt satır: türe göre döküm, yalnız sıfır olmayanlar (şüpheli ağ / atlandı / izinli saldıran / açık servis)
    var rk = { warn: 0, skip: 0, allow: 0, po: 0, ub: 0 };
    S.review.forEach(function (e) { rk[/^warn/.test(e.type) ? 'warn' : e.type === 'skip_wl' ? 'skip' : e.type === 'part_open' ? 'po' : e.type === 'under_ban' ? 'ub' : /^allow_/.test(e.type) ? 'allow' : 'skip']++; });
    // kart dar: en fazla iki parça (önce şüpheli ağ, sonra en kalabalık tür; gerisi "N diğer"), türlerin tamamı ipucunda
    var rks = ['warn', 'skip', 'allow', 'po', 'ub'].filter(function (k) { return rk[k]; });
    var rfirst = rks.slice(0, 1), rrest = rks.slice(1).sort(function (a, b) { return rk[b] - rk[a]; });
    if (rrest.length === 1) { rfirst.push(rrest[0]); rrest = []; }
    var rpart = function (k) { return '<b' + (k === 'warn' ? ' class="ag-kpi-mw"' : '') + '>' + num(rk[k]) + '</b> ' + esc(t('kr_' + k)); };
    var rsub = '<span title="' + esc(rks.map(function (k) { return num(rk[k]) + ' ' + t('kr_' + k); }).join(', ')) + '">' +
      rfirst.map(rpart).join(' · ') + (rrest.length ? ' · <b>' + num(rrest.reduce(function (a, k) { return a + rk[k]; }, 0)) + '</b> ' + esc(t('kr_other')) : '') + '</span>';
    var R7 = S.runs || {};
    return '<div class="ag-kpis">' +
      kpi('ban', 'acc', t('k_groups'), kpiGo(num(n), 'groups', n), delta(added - removed, ''), esc(t('k_dnd', num(dnd))) +
        ((S.asn_banned || []).filter(function (b) { return b.how !== 'cloud'; }).length ? '<br><button class="ag-link" data-act="tab" data-tab="prov">' + esc(t('k_prov', num(S.asn_banned.filter(function (b) { return b.how !== 'cloud'; }).length))) + '</button>' : ''),
        '', '') +
      kpi('alert', rv ? 'warn' : 'ok', t('k_review'), kpiGo('<span' + (rv ? ' class="warn"' : '') + '>' + num(rv) + '</span>', 'review', rv), '',
        (rv ? rsub : esc(t('k_review_m', num(S.config.review_days)))) + (rwin ? '<br>' + rwin : ''),
        '', '') +
      usageKpi('list', t('k_perm'), S.usage.perm, R7['p' + days] == null ? -1 : R7['p' + days]) +
      usageKpi('clock', t('k_temp'), S.usage.temp, R7['t' + days] == null ? -1 : R7['t' + days]) + '</div>';
  }

  /* Etkinlik: yığılmış çubuklar; üzerine gelince o günün dökümü, sağda dönem toplamları */
  var SERIES = [['A', 'ch_add', 'var(--ag-d-ban)'], ['P', 'ch_promote', 'var(--ag-d-prom)'], ['T', 'ch_temp', 'var(--ag-d-temp)'], ['W', 'ch_warn', 'var(--ag-d-warn)'], ['S', 'ch_skip', 'var(--ag-d-skip)']];
  function activity() {
    var D = S.daily || {}, days = per(), off = 30 - days, max = 0, tot = 0, sums = {}, cols = [], i;
    var loc = LANG === 'tr' ? 'tr-TR' : 'en-US', H = 128;
    SERIES.forEach(function (s) { sums[s[0]] = 0; });
    for (i = off; i < 30; i++) {
      var sum = 0, vals = SERIES.map(function (s) { var v = (D[s[0]] || [])[i] || 0; sum += v; sums[s[0]] += v; return v; });
      max = Math.max(max, sum); tot += sum; cols.push({ i: i, vals: vals, sum: sum });
    }
    // eksen: 3–4 "yuvarlak" çizgi (1, 2, 5 × 10ⁿ adımı); çubuk boyu bu tepeye göre
    var step = 1, raw = Math.max(1, max) / 3, mag = Math.pow(10, Math.floor(Math.log(raw) / Math.LN10));
    [1, 2, 5, 10].some(function (m) { step = m * mag; return step >= raw; }); step = Math.max(1, Math.round(step));
    var top = Math.max(step, Math.ceil(Math.max(1, max) / step) * step), grid = '', yax = '';
    for (var gv = 0; gv <= top; gv += step) {
      var gy = (gv / top * H).toFixed(1);
      if (gv) grid += '<div class="ag-grid-l" style="bottom:' + gy + 'px"></div>';
      yax += '<span style="bottom:' + gy + 'px">' + num(gv) + '</span>';
    }
    var bars = cols.map(function (c, j) {
      var dts = D.start + c.i * 86400 + 43200;   // günün ortası: yaz saati geçişinde de aynı gün
      var segs = c.vals.map(function (v, k) {
        return v ? '<i style="height:' + Math.max(2, Math.round(v / top * H) - 1) + 'px;background:' + SERIES[k][2] + '"></i>' : '';
      }).join('');
      var tip = c.sum ? '<div class="ag-tip"><b>' + esc(fmtD(dts, { day: 'numeric', month: 'long', weekday: 'long' })) + '</b>' +
        c.vals.map(function (v, k) { return v ? '<div><i style="background:' + SERIES[k][2] + '"></i>' + esc(t(SERIES[k][1])) + '<em>' + num(v) + '</em></div>' : ''; }).join('') + '</div>' : '';
      // baloncuk çubuğun yanında açılır: sol yarıda sağa, sağ yarıda sola (kartın dışına taşmaz)
      var edge = j >= days * 2 / 3 ? ' r' : j < days / 3 ? ' lft' : ' mid';
      return '<div class="ag-c' + edge + (c.sum ? ' has' : '') + '">' + segs + tip + '</div>';
    }).join('');
    var xstep = days === 7 ? 1 : 7, ax = '';
    for (i = 0; i < days; i += xstep) {
      // sağ kenara yakın etiket sağa yaslanır: telefonda son tarih kartın kenarında kesiliyordu (390 px canlı, "26 Kas")
      ax += '<span style="' + (i * 100 / days > 80 ? 'right:0' : 'left:' + (i * 100 / days).toFixed(2) + '%') + '">' + esc(fmtD(D.start + (off + i) * 86400 + 43200, { day: 'numeric', month: 'short' })) + '</span>';
    }
    // toplam tıklanır: Geçmiş o türe ve bu döneme süzülür (grafikle aynı sınıflandırma ve aynı gün tekilleştirmesi: sayı aynı)
    var totals = SERIES.map(function (s) {
      var inner = '<i style="background:' + s[2] + '"></i>' + esc(t(s[1])) + '<b>' + num(sums[s[0]]) + '</b>';
      return sums[s[0]] ? '<button type="button" class="ag-tot" data-act="chf" data-s="' + s[0] + '" title="' + esc(t('ch_go')) + '">' + inner + '</button>' : '<div class="z">' + inner + '</div>';
    }).join('');
    return '<section class="ag-card ag-activity"><div class="ag-card-h"><h2>' + IC.chart + t('ch_title_n', days) + '</h2>' + countBadge(t('ch_total', num(tot))) + '</div>' +
      (tot ? '<div class="ag-chart2"><div class="ag-plot"><div class="ag-yax" style="height:' + H + 'px">' + yax + '</div><div class="ag-bars" style="height:' + H + 'px">' + grid + bars + '</div><div class="ag-axis">' + ax + '</div></div>' +
        '<div class="ag-totals">' + totals + '</div></div>'
        : '<div class="ag-empty ag-empty-sm">' + t('ch_empty', num(per())) + '</div>') + '</section>';
  }

  // ban sebebi: "lfd - (mod_security) mod_security (id:1302) triggered" → "ModSecurity 1302: <kuralın mesajı>"
  // (mesaj cPanel'in ModSecurity eşleşme kaydından, durum çıktısındaki "modsec" alanında; eski kayıtlar da düzelir)
  // izin kaynağının türü: lfd'nin yoksayma listeleri (banlamayı durdurur, güvenlik duvarında izin değil) ↔ izin listesi (CSF banın önünde)
  function wlKind(s) { return /^(csf\.ignore|csf\.rignore|GLOBAL_IGNORE|CC_IGNORE|RELAYHOSTS|DYNDNS_IGNORE|GLOBAL_DYNDNS_IGNORE)\b/.test(String(s || '')) ? 'ign' : 'alw'; }
  // Bir IP sorgusunun lfd yoksayma kaynakları — TEK OKUYUCU (1.16.75): izin kaydı yoksayma türündeyse o, ters DNS eşleşmesi (rig),
  // lfd'nin listeleri (lig: CC_IGNORE, relay). Kart satırı, sonuç cümlesi ve ban penceresi aynı listeden; önce ikisi yalnız
  // csf.ignore / GLOBAL_IGNORE'a bakıyordu.
  function lfdIgn(d) { return [d.wl && wlKind(d.wl) === 'ign' ? d.wl : '', d.rig ? 'csf.rignore: ' + d.rig : '', d.lig || ''].filter(Boolean); }
  function wlAlw(d) { return d.wl && wlKind(d.wl) === 'alw' ? d.wl : ''; }
  function whyText(w) {
    w = String(w || '').replace(/^lfd\s*[-:]\s*/, '');   // lfd günlüğü "lfd - …", csf.deny yorumu "lfd: …" (kaynak ayrıntısında ham satır görünüyordu)
    // eklentinin kendi csf.deny yorumu: "csf_autogroup: elle tekil ban (root) - do not delete" → "elle tekil ban (root)" (1.15.149; IP kartının
    // ban geçmişinde ham yorum görünüyordu). Silinmez bilgisi ayrı rozette
    w = w.replace(/^csf_autogroup:\s*/, '').replace(/\s+-\s+do not delete\s*$/i, '');
    // CSF'in sona eklediği tarih (" - Mon Dec  7 12:00:26 2026") sebebin parçası değil: zaman satırın kendi sütununda (1.16.60; sağlayıcı
    // sıralamasında "en sık" sebebin sonunda görünüyordu)
    w = w.replace(/\s*-\s*(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} \d\d:\d\d:\d\d \d{4}\s*$/, '');
    // "IP (TR/Turkey/-) sebep" (lfd'nin port satırı yorumu): adres ve ülke satırda zaten var (önce yalnız portWhy atıyordu)
    w = w.replace(/^\d+\.\d+\.\d+\.\d+(\/\d+)? \([^)]*\) /, '');
    // lfd'nin ham PERMBLOCK satırı (csf.deny yorumu): motorun short_reason'ı ile aynı cümle (M_PERMB; 1.16.70 — önce yalnız "Tekrar ban
    // (PERMBLOCK)", olay kaydından gelen aynı ban ise tam cümleydi)
    var pbm = /^\s*\(PERMBLOCK\).*?more than (\d+) temp blocks in the last (\d+) secs(.*)$/.exec(w);
    if (pbm) return t('why_pb_n', dur(+pbm[2]).replace(/\u00a0/g, ' '), String(+pbm[1] + 1)) + pbm[3];
    // kayda eski sürümün cümlesiyle geçmiş tekrar ban ("son 72 saat içinde", "in the last 72 hour(s)"): süre bugünkü biçimde
    // (1.16.71; motorun short_reason işlevi aynısını yapar)
    var pbo = /^(.*\(PERMBLOCK\):[^0-9]*)(\d+) (saat|dakika|saniye|hour\(s\)|minute\(s\)|second\(s\))(.*)$/.exec(w);
    if (pbo) return pbo[1] + dur(+pbo[2] * (/^(saat|hour)/.test(pbo[3]) ? 3600 : /^(dakika|minute)/.test(pbo[3]) ? 60 : 1)).replace(/ /g, ' ') + pbo[4];
    if (/^\s*\(PERMBLOCK\)\s*$/.test(w)) return t('why_pb');   // eski kayıtlar: motor nedeni kesiyordu (1.15.5 öncesi)
    if (/^\s*\(PERMBLOCK\)\s+\d/.test(w)) return t('why_pb_s');   // lfd'nin ham satırı (IP, ülke, sayı); ayrıntı Terimler'de
    var m = w.match(/mod_security \(id:(\d+)\)/);
    if (!m) return w;
    var msg = (S.modsec || {})[m[1]];
    return 'ModSecurity ' + m[1] + (msg ? ': ' + msg : '');
  }
  // Günlüklerde denenenler (motorun acct_all'ı: posta, SSH, FTP, cPanel/WHM, web şifresi, web hedefi), servis başına bir parça.
  // Sebepte ModSecurity kural numarası varsa (lfd "id:1302", kısa sebep "ModSecurity 1302") web hedefleri yalnız o kuralınkiler;
  // web en çok 5, çoktan aza. Motorun mail ve Slack satırıyla (acct_text) aynı.
  var AC_ORD = ['mail', 'cp', 'ssh', 'ftp', 'htp', 'web'];
  // max (1.16.66): servis başına en çok o kadar kayıt (IP tablolarının satırı AC_ROW; motorun bildirim satırı ACCT_ROW, aynı sayı).
  // Verilmezse bütün kayıtlar (IP kartının Denemeler'i). Gösterilen gerçek toplamdan azsa sona "ve N tane daha": toplam, motorun
  // grubun ilk öğesine yazdığı "of" (önbellek sınırından fazlaysa), yoksa kayıt sayısı. Birden çok IP'nin birleşik listesinde (x.ip)
  // gerçek toplam bilinmez: ek yazılmaz
  var AC_ROW = 3;
  function acctParts(a, why, max) {
    if (!a || !a.length) return [];
    var m = /(?:id:|ModSecurity )(\d+)/.exec(why || ''), rid = m ? m[1] : '', G = {}, U = {}, T = {}, multi = false;
    a.forEach(function (x) {
      var s = x.s || 'mail';
      if (s === 'web' && rid && x.i !== rid) return;
      if (x.ip) multi = true;
      var tk = s + '|' + (x.i || ''); T[tk] = T[tk] || { s: s, c: 0, of: 0 }; T[tk].c++; if (+x.of > 0) T[tk].of = +x.of;
      // aynı hesap (servis + ad; web'de kural + hedef) birden çok IP'den gelince tek satır, sayılar toplanır (aralık penceresi
      // IP'lerin listelerini art arda ekliyordu: "aliakbulut@… (262), …, aliakbulut@… (20)")
      var k = s + '|' + (x.i || '') + '|' + x.u;
      if (U[k]) { U[k].n += +x.n || 0; if (x.ip) U[k].ips[x.ip] = 1; return; }
      U[k] = { s: s, i: x.i, u: x.u, n: +x.n || 0, ips: {} }; if (x.ip) U[k].ips[x.ip] = 1;
      (G[s] = G[s] || []).push(U[k]);
    });
    // sayı ne demek yazılır (önce yalnız "(282)"): hesapta hatalı giriş, web'de ModSecurity'nin reddettiği istek; aralık penceresinde
    // birden çok IP'den geldiyse kaç IP (motor acct_text aynı sözcükler: M_ACCT_N / M_ACCT_NW)
    return AC_ORD.filter(function (s) { return G[s]; }).map(function (s) {
      var lim = s === 'web' ? 5 : 10; if (max > 0 && max < lim) lim = max;
      var L = G[s].slice().sort(function (p, q) { return q.n - p.n; }).slice(0, lim), tot = 0;
      Object.keys(T).forEach(function (k) { if (T[k].s === s) tot += Math.max(T[k].of, T[k].c); });
      var more = !multi && tot > L.length ? t('ac_more', num(tot - L.length)) : '';
      function one(x, u) { var ni = Object.keys(x.ips).length; return u + ' (' + t(s === 'web' ? 'ac_nw' : 'ac_n', num(x.n)) + (ni > 1 ? ', ' + t('ac_nip', num(ni)) : '') + ')'; }
      if (s !== 'web') return t('ac_' + s, L.map(function (x) { return one(x, x.u); }).join(', ') + (more ? ', ' + more : ''));
      // B7: web hedefinde site her yolda yinelenmez ("a.com /x, a.com /y, b.com /z" → "a.com: /x, /y; b.com: /z"); sıra en çok istek alan siteden
      var H = {}, HO = [];
      L.forEach(function (x) { var m = /^([^\/\s]\S*)\s+(\/.*)$/.exec(x.u), h = m ? m[1] : '', p = m ? m[2] : x.u; if (!H[h]) { H[h] = []; HO.push(h); } H[h].push(one(x, p)); });
      return t('ac_' + s, HO.map(function (h) { return (h ? h + ': ' : '') + H[h].join(', '); }).join('; ') + (more ? '; ' + more : ''));
    });
  }
  // İhlal eden IP'nin "Servis · sebep" hücresi — IP listeleri (Kontrol edilecekler, Geçmiş), aralık kartı ve kaynak ayrıntısı aynı
  // işlevi kullanır: 1) servis (tekrar banda önceki banın servisi), 2) lfd'nin sebep metni, 3) denenen hesaplar, sonra çağıranın ek
  // satırları. Önce dört tablo dört ayrı biçimde yazıyordu (biri servisi hiç yazmıyor, biri sebebi yalnız "diğer"de gösteriyordu)
  function ipWhyCell(x, accts, extra) {
    var s0 = svcOfReason(x.why), sv = x.svc && x.svc !== 'other' ? x.svc : s0;
    // sebebi de servisi de olmayan satır (olay kaydından önceki işler: günlükte yalnız IP var) "Diğer" değil "sebebi kayıtlı değil"
    if (!x.why && !x.svc) sv = 'norec';
    // eklentinin elle tekil banı (yorumu "csf_autogroup: elle …"): servisi yok, "diğer" değil "elle ban" (1.15.149; motorun sınıfı "other"
    // kalır, öneri oranlarına girmez — yalnız gösterim)
    if (/^csf_autogroup:/.test(x.why || '') && (!sv || sv === 'other')) sv = 'manual';
    var L = [esc(s0 === 'repeat' && sv !== 'repeat' && sv !== 'other' ? svcLabel('repeat') + ' · ' + t('pb_svc', String(sv).split(',').map(svcLabel).join(', ')) : svcLabel(sv || 'other'))];
    // tekrar banda sebep metni "Tekrar ban (PERMBLOCK): …" diye başlar; servis satırı zaten "tekrar banlanan" dediği için yalnız devamı
    // yazılır (mailde ve tabloda "tekrar banlanan · Tekrar ban (PERMBLOCK)" aynı şeyi iki kez söylüyordu). Kayıttaki metin değişmez.
    var wt = whyText(x.why); if (s0 === 'repeat') wt = wt.replace(/^(Tekrar ban|Repeat ban) \(PERMBLOCK\)\s*[:–-]?\s*/, '');
    if (wt) L.push('<div class="ag-muted">' + addrHtml(wt, x.ip) + '</div>');   // sebepteki başka adres kartını açar, satırın kendi IP'si düz
    var ac = acctParts(accts, x.why, AC_ROW).join(' · ');   // satırda ilk AC_ROW kayıt; tamamı IP kartının Denemeler'inde
    if (ac) L.push('<div class="ag-muted">' + esc(ac) + '</div>');
    (extra || []).forEach(function (e) { if (e) L.push('<div class="ag-muted">' + e + '</div>'); });
    return L.join('');
  }
  function ipTable(ips, total, id) {   // id: açılan satırın anahtarı (sayfa durumu LS('ipt:' + id))
    if (!ips || !ips.length) return '';
    // KARARLAR 7 (1.16.30, bulgu 94): uzun tablo öteki listelerin sayfa çubuğuyla (12'şer); her IP'nin bugünkü hâli "Şu an" sütununda
    // (kaynak ayrıntısı tablosuyla aynı tek durum kaydı ve söz, stText). Önce sütun yoktu, 256 IP'lik olay tek tabloda açılıyordu
    var all = ips, IPG = ltPage('ipt:' + (id || (ips[0].ip + ':' + ips.length)), all, 'card'); ips = IPG.shown;
    nowFetch(ips.map(function (i) { return i.ip; }));
    // kaydı gelmiş ama banı olmayan IP "banlı değil" (kaynak ayrıntısı tablosuyla aynı söz); kayıt henüz yoksa boş (1.16.31: "—" yazıyordu)
    var nows = ips.map(function (i) { var r = nowRec(i.ip); return r ? stText(r) || t('sd_s_none') : ''; });
    var nowSame = nows.every(function (x) { return x === nows[0]; }), nowCol = !nowSame || nows[0];
    var owns = ips.map(function (i) {
      // sahip satırda yoksa (blok banı olaylarında IP'ler sahipsiz yazılır: hepsi aynı blokta; 40'tan sonraki IP'ler) sahip haritasından:
      // önce bu tablolarda sütun boş kalıyordu, aynı IP başka olayın tablosunda sahibiyle görünürken
      var oi = i.asn ? ownerOfIp(i) : i.owner ? null : ownerOf(i.ip);
      return oi && oi.asn ? '<span class="ag-own-s">' + ownerHtml(oi) + '</span>' : i.owner ? esc(shortOwner(i.owner)) : (i.res === 'kept' ? statePill('n', t('dnd_s'), t('dnd_h')) : '');
    });
    // B6: satırların ortak bilgisi tablonun üstünde bir kez (bütün satırların sahibi aynıysa sütun yok); satırda yalnız farklı olan
    var same = owns.every(function (o) { return o === owns[0]; }), oneOwn = same && ips.length > 1 && owns[0];
    var rows = ips.map(function (i, k) {
      var ak = abKind(i);
      var alp = i.al != null && i.bk ? statePill('warn', t('ab_' + ak), t('ab_' + ak + (ak === 'y' && !i.al ? '_n0' : '_n'), ak === 's' ? i.ip : i.al || t('ab_src_none')), 'ag-pill-xs') + ' ' : '';
      return '<tr><td>' + cidrLink(i.ip) + (i.host ? '<div class="ag-muted ag-ip-host" title="' + esc(i.host) + '">' + esc(i.host) + '</div>' : '') + '</td>' +
        (oneOwn ? '' : '<td>' + owns[k] + '</td>') +
        '<td>' + alp + (i.ub ? ubPillXs() + ' ' : '') + ipWhyCell(i, i.acct || (S.accts || {})[i.ip]) + '</td>' +
        (nowCol ? '<td class="ag-ipt-now">' + esc(nows[k] || '—') + '</td>' : '') + '</tr>';
    }).join('');
    var more = total && total > ips.length ? '<div class="ag-muted ag-ip-more">' + esc(t('and_more', num(total - ips.length))) + '</div>' : '';
    return '<div class="ag-ips">' + (oneOwn ? '<div class="ag-ip-own"><span class="ag-muted">' + esc(t('col_owner')) + ':</span> ' + owns[0] + '</div>' : '') +
      '<table class="ag-im-t ag-ip-t' + (oneOwn ? ' own1' : '') + '"><thead><tr><th>' + esc(t('col_ip')) + '</th>' + (oneOwn ? '' : '<th>' + esc(t('col_owner')) + '</th>') + '<th>' + esc(t('rg_c_svcwhy')) + '</th>' +
      (nowCol ? '<th class="ag-ipt-now">' + esc(t('col_now')) + '</th>' : '') + '</tr></thead><tbody>' +
      rows + '</tbody></table>' + IPG.pager + more + '</div>';
  }

  // Kontrol edilecekler satırının (şüpheli ağ, atlandı) bilgisi: Neden sütunu (meta), not satırları (det), sağlayıcı notu (pnote),
  // daraltma önerileri. Tablo ve aralık kartı aynı işlevi kullanır — ikisi her zaman aynı şeyi söyler. nIp: IP sayısının yazımı
  // (tabloda IP listesini açan bağlantı, kartta düz metin).
  function rvParts(e, nIp, card) {
    var is16 = /\/16$/.test(e.cidr), isNet = is16 || (e.type === 'warnpfx' && uLv(e.cidr, e.lv) !== 'b24'), hasIps = e.ips && e.ips.length;
    var meta = e.n == null ? [] : [nIp];   // olay kaydından önceki uyarıda IP sayısı bilinmeyebilir
    var det = [];                // satırın altındaki notlar (uzun açıklamalar sütunu daraltmasın)
    if (isNet && e.n) det.push(esc(subTxt(e)));
    if (isNet && e.n !== 0 && !e.aa && !card) {
      // dağılım ve sayan yol Geçmiş'in satırıyla aynı kuraldan (mixTxt + pathTxt; 1.16.74): önce satır kalıcı / geçici dağılımını yol
      // fark etmeden yazıyor, hangi yolun saydığını söylemiyordu
      var mx = e.perm != null ? [mixTxt(e), pathTxt(e)].filter(Boolean).join(' · ') : t(e.type === 'warn16t' ? 'from_temp' : 'from_perm');
      if (mx) det.push(esc(mx));
    }
    // sıra önemli: satır tek satıra sığmayınca sondaki kesilir — karar için gereken bilgi önde, sahip adı en sonda
    // daraltma önerisi yok: eşiği aşan duyurulan aralık kendi satırında (şüpheli aralık) bildirilir ve tekilleri /16 satırına girmez
    // (motor, 1.15.94); blok da kendi eşiğinde kendiliğinden banlanır
    if (isNet && hasIps) {
      var sv = {};
      e.ips.forEach(function (x) { var k = x.svc || svcOfReason(x.why); sv[k] = (sv[k] || 0) + 1; });
      var known = Object.keys(sv).filter(function (k) { return k !== 'other' && k !== 'repeat'; });
      if (card) { /* servisler kartın IP tablosunda */ }
      else if (known.length && known.length <= 3) meta.push(esc(countList(sv)));
      else if (!known.length) meta.push('<span title="' + esc(t('p_svc_h')) + '">' + esc(t('r_svc_unk')) + '</span>');
    }
    if (e.partial) det.push(esc(t('r_partial', e.partial + (e.partial_svc ? ' · ' + ruleText('svc', svcNames(e.partial_svc)) : '')) + (e.after ? ' · ' + t('r_after') : '')));
    var pnote = '';
    if (e.pnear) {               // saldıranlar banlı sağlayıcıda / bulut listesinde ama port kapalı değil: karar notu, kesilmesin diye ayrı satırda
      var pks = String(e.pnsvc || '').split(',').filter(Boolean);
      pnote = '<div class="ag-row-n">' + esc(t('r_pnear', e.pnear, pks.map(svcLabel).join(', '), pks.map(function (k) { return svcPorts(k, null, false); }).filter(Boolean).join(', '))) + '</div>';
    }
    if (e.wl && !card) det.push('<span title="' + esc(e.wl) + '">' + esc(t('wl', wlShort(e.wl) + (e.wlc ? ' (' + e.wlc + ')' : ''))) + '</span>');   // yorumuyla, öteki satırlarla aynı
    if (e.aa) det.push(esc(t('r_aa', num(e.aa))));
    return { meta: meta, det: det, pnote: pnote };
  }
  // Ban altında ihlal kaydında kapatan ban: adı ve kapattığı (motorun alanları: ck tür, cn ad, cm kip, tcp / udp). Kontrol edilecekler
  // satırı, Geçmiş ve aralık kartı aynı metni buradan alır; mail motorun cov_text'iyle aynı bilgiyi yazar
  // Kapsayan geniş banın adı — TEK YAZIM: "sağlayıcı banı AS47007", "ülke banı VN", "kiralık liste AWS". IP kartının sonuç cümlesi
  // ve ban altında ihlal notu aynı sözcükleri kullanır; ham CSF ayar adı (CC_DENY, CC_DENY_PORTS) yalnız ipuçlarında. Önce sonuç
  // cümlesi "Web (CC_DENY_PORTS AS47007)", aynı kartın sağlayıcı satırı "sağlayıcı banı: port listesi (Web)" diyordu
  function covName(c) { var w = String(c.what || ''); return c.kind === 'cloud' ? t('ub_k_cl', clName(w)) : c.kind === 'bkl' ? t('ub_k_bk', w)
      : c.kind === 'ban' || c.kind === 'temp' || c.kind === 'part' ? t('ub_k_' + c.kind, w) : c.kind === 'asn' || /^AS\d/i.test(w) ? t('ub_k_asn', w) : t('ub_k_cc', w); }
  function ubCover(e) {
    var nm = e.ck === 'cl' ? clName(e.cn) : String(e.cn || '');
    // kapsayan adı + kural: motorun cov_text'i (mail / Slack) ile aynı "sağlayıcı banı AS1 · kapalı: Web" (önce "(her şey, açık kalan: Web)")
    var cl = e.ck === 'ban' || e.ck === 'temp' ? '' : ruleText(e.cm === 'all' ? 'all' : e.cm === 'exc' ? 'exc' : 'svc', portsName(e.tcp, e.udp));
    return t('ub_k_' + (e.ck || 'ban'), nm) + (cl ? ' · ' + cl : '');
  }
  // Aynı adresin başka türden satırı varsa (şüpheli ağ, açık servis…) motor ikinci satır açmaz, kaydı o satıra "ub" olarak ekler
  // (satır = adres: Sustur, satıra git, IP kartı araması adresle çalışır). ubOf: satırın ban altında ihlal kaydı (kendisi ya da eki)
  function ubOf(e) { return !e ? null : e.type === 'under_ban' ? e : e.ub || null; }
  function ubAdd(e) { return e && e.type !== 'under_ban' && e.ub ? e.ub : null; }
  function ubNote(e, noHead) {   // not satırları; ek kayıtta başında adı ve IP sayısı (noHead: rozet zaten yanında)
    var u = ubOf(e); if (!u) return [];
    var a = ubAdd(e), L = [(a ? (noHead ? '' : t('ev_under_ban') + ': ') + t('n_ip', num(u.n || 0)) + ' · ' : '') + t('ub_n', ubCover(u), stamp(+u.since || 0))];
    return L.concat(ubCause(u));
  }
  // ban altında ihlalin ölçülen sebepleri (motor: csfr_hit, cdn_hit; mail M_UNDER_CSFR / M_UNDER_CDN aynı alanlardan): banın lfd sayım
  // penceresinde CSF yeniden yüklendi; hedeflenen site CDN arkasında. Eski kayıtlarda (cr_t yok) yalnız "ban anında csf -r" sayısı.
  function ubCause(u) {
    var L = [];
    if (u.csfr > 0) L.push(u.cr_t > 0 ? t('ub_csfr', num(u.csfr), num(u.cr_iv || 60), stamp(u.cr_t)) + (u.ck === 'cl' ? t('ub_csfr_cl') : '') : t('ub_csfr0', num(u.csfr)));
    if (u.cdn > 0) L.push(t('ub_cdn', num(u.cdn), String(u.cdn_s || '').replace(/\(other\)/g, '(' + t('im_cdn_other') + ')')));
    return L;
  }
  function ubPillXs() { return statePill('leak', t('ev_under_ban'), evTip('under_ban'), 'ag-pill-xs'); }
  function poAdd(e) { return e && e.type !== 'part_open' && e.po ? e.po : null; }     // başka türden satıra eklenmiş açık servis kaydı
  /* Satırın durumları — TEK KURAL (1.15.94). Bir adresin birden çok durumu olabilir: ana durum (şüpheli ağ, atlandı, izinli…),
     tekrar ediyor, ban altında ihlal, açık servis. Hepsi rozettir ve her ekranda aynı sırayla bu işlevden gelir: Kontrol edilecekler'in
     Durum sütununda alt alta, IP kartında ve aralık kartında yan yana (küçük). Not satırları yalnız açıklamadır, rozet taşımaz.
     Önce her ikinci durum ayrı çözülmüştü: tekrar ediyor notta rozet, açık servis hiç görünmüyor (motor atlıyordu), kartlarda
     yalnız bir kısmı. Yeni bir ikinci durum buraya eklenir; arayüz testi notta rozet bırakmaz. main: ana durumun rozeti (HTML) */
  function rvStates(e, main, xs) {
    var c = xs ? 'ag-pill-xs' : '', L = main ? [main] : [];
    if ((e.rep || 0) >= (S.repeat_min || 3)) L.push(statePill('warn', t('rep_n', num(e.rep)), t('rep_h', num(e.rep), num((S.config || {}).review_days || 7)), c));
    if (ubAdd(e)) L.push(statePill('leak', t('ev_under_ban'), evTip('under_ban'), c));
    if (poAdd(e)) L.push(statePill('warn', t('po'), t('po_h'), c));
    return L;
  }
  // ek durumların açıklama satırları (rozetsiz; hangi durumun açıklaması olduğu başında yazar)
  function poNote(e) { var p = poAdd(e); return p ? [t('po') + ': ' + countList(p.since || {}) + ' · ' + t('po_n', svcNames(p.svc, p.extra) || '?')] : []; }
  function xNotes(e) { return (ubAdd(e) ? ubNote(e) : []).concat(poNote(e)); }
  function xLines(e) { return xNotes(e).map(function (x) { return '<div class="ag-ub-l">' + addrHtml(x, e.cidr) + '</div>'; }).join(''); }
  // açılan IP listesi: ek kaydın IP'leri de aynı tabloda, satırlarında rozetle
  function ubIps(e) {
    var a = ubAdd(e); if (!a) return e.ips;
    return (e.ips || []).concat((a.ips || []).map(function (i) { var o = {}, k; for (k in i) o[k] = i[k]; o.ub = 1; return o; }));
  }
  function ubTotal(e) { var a = ubAdd(e); return a ? (e.total || (e.ips || []).length) + (a.total || a.n || 0) : e.total; }
  function review() {
    if (!S.review.length) {
      return '<div class="ag-okbar">' + IC.check + '<b>' + t('no_review') + '</b><span>' + t('k_review_m', num(S.config.review_days)) + '</span></div>';
    }
    // İzinli ama banlandı: lfd banlamış, ama IP bir izin listesinde olduğu için ban işlemiyor. Karar: izinli kalsın mı?
    // izin kaydının kaynağı ve kim kaldırır: izinli servis (eklenti, "hariç tut"), yoksa hangi dosya (sizin kararınız)
    function wlSrc(wl) {
      var sm = /services\.allow \(([^)]+)\)/.exec(wl || '');
      if (sm) return { svc: sm[1] };
      var f = String(wl || '').replace(/ → .*$/, '').replace(/[: ].*$/, '');
      if (/^(CC_IGNORE|CC_ALLOW|RELAYHOSTS)$/.test(f)) f = 'csf.conf (' + f + ')';   // ayar, dosya değil
      return { file: f || '' };
    }
    function rvOwner(e, x) {
      var o = x && x.asn ? { asn: x.asn, cc: x.cc, name: ownName(x.owner), label: x.owner } : ownerOf(/\//.test(e.cidr) ? e.cidr : e.cidr + '/32', e.ips);
      return { o: o, h: ownerHtml(o, false) };   // sahip yoksa hücre boş (telefonda tek "—" satırı olmasın)
    }
    // ortak satır: aynı sütunlar (Ağ/blok · Durum · Neden · Sahip · İşaretlendi · düğme · menü) + not satırı + açılır IP listesi
    function rvRow(e, pill, whyH, note, ips) {
      var key = 'r:' + e.cidr, open = UI.open[key], ow = rvOwner(e, (e.ips || [])[0]);
      var mitems = (ips ? [MI.toggle(key, open)] : []).concat(objActs(itemState(e.cidr)), [MI.ipcard(firstIp(e.cidr, e.ips))]);
      return '<div class="ag-item" data-row="' + esc(e.cidr) + '"><div class="ag-tr ag-tr-r">' +
        '<div class="ag-td ag-td-main">' + rvDot(e) + cidrLink(e.cidr) + '</div>' +
        '<div class="ag-td ag-td-state">' + rvStates(e, pill).join('') + '</div>' + rvNow(e) +
        '<div class="ag-td ag-td-why">' + (whyH || '<span class="ag-muted">—</span>') + '</div>' +
        '<div class="ag-td ag-td-own" title="' + esc(ow.o.label || '') + '">' + ow.h + '</div>' +
        '<div class="ag-td ag-when">' + relT(e.t) + '</div>' +
        '<div class="ag-td ag-td-act">' + menu('rm:' + e.cidr, mitems) + '</div></div>' +
        '<div class="ag-tr-note">' + (ow.o.asn ? '<span class="ag-own-n">' + ow.h + '</span>' : '') + (note ? '<div>' + note + '</div>' : '') + xLines(e) +
          (rvDrop(e) ? '<div class="ag-muted">' + esc(rvDrop(e)) + '</div>' : '') + '</div>' +   // ne zaman kendiliğinden düşer
        (open && ips ? ipTable(ubIps(e), ubTotal(e), key) : '') + '</div>';
    }
    // İzinli ama saldırıyor: tek IP (ban işlemiyor / lfd yoksaydı) ya da bir izin kaydının aralığından birden çok IP
    function abRow(e) {
      var x = (e.ips || [])[0] || {}, src = wlSrc(e.wl), grp = e.type === 'allow_grp';
      // i + tam izin değil = csf.ignore / csf.rignore: yalnız lfd'yi durdurur, güvenlik duvarında izin vermez (elle ban işler)
      var bk = grp ? 'g' : abKind(e);
      // ne yapılır (izni kim kaldırır) satırda değil, rozetin ipucunda: not iki kısa satır (kaynak · son kayıt)
      var how = src.svc || !e.wl ? '' : t(bk === 'y' ? 'ab_y_own' : 'ab_own', src.file || '?');
      var pill = statePill('warn', t('ab_' + bk), t('ab_' + bk + '_h') + (how ? ' ' + how : ''));
      var key = 'r:' + e.cidr, sv = {};
      (e.ips || []).forEach(function (i) { var k = i.svc || svcOfReason(i.why); sv[k] = (sv[k] || 0) + 1; });
      var whyH = grp ? '<button class="ag-link" data-act="toggle" data-key="' + esc(key) + '">' + esc(t('n_ip', num(e.n))) + '</button> · ' + esc(countList(sv))
        : esc([x.svc && x.svc !== 'other' ? svcLabel(x.svc) : whyText(x.why), e.cnt > 1 ? t('ab_cnt', num(e.cnt)) : ''].filter(Boolean).join(' · '));
      // izin kaynağı + satırdaki yorum ("csf.allow: 1.2.3.4 (ofis)"); kaynak bulunamadıysa nerelere bakıldığı; dosyadan kaldırma notu yalnız dosya kaynaklarında
      var wlT = e.wl ? wlShort(e.wl) + (e.wlc ? ' (' + e.wlc + ')' : '') : t('ab_src_none_s');
      var L = [bk === 's' ? addrHtml(t('ab_s_n', e.cidr), e.cidr)
        : '<span title="' + esc(e.wl || t('ab_src_none')) + '">' + addrHtml(t('ab_' + bk + (bk === 'y' && !e.wl ? '_n0' : '_n'), wlT), e.cidr) + '</span>'];   // kaynak yokken nerelere bakıldığı ipucunda
      // günlüklerde denenenler (IP kartının Denemeler'i): tek IP'lik her satırda — önce yalnız sunucu IP'si satırında; izinli / yoksayılan
      // IP'nin denediği hesaplar e-postada vardı, panel satırında yoktu (1.16.67)
      var acS = !grp ? acctParts((S.accts || {})[e.cidr], x.why, AC_ROW).join(' · ') : '';
      if (acS) L.push(esc(acS.charAt(0).toUpperCase() + acS.slice(1)));
      if (!grp && x.why) L.push(esc(t('ab_last', whyText(x.why), rel(x.t))));   // satırın İşaretlendi sütunu ilk kayıt, burada son kayıt ve zamanı
      var note = L.join('</div><div>');      // rvRow her satırı kendi div'inde gösterir
      return rvRow(e, pill, whyH, note, grp);   // menü: actsAllow (öteki listeler ve Geçmiş ile aynı)
    }
    // Kısmi banı yetmiyor: kısmi bandan sonra kapalı olmayan servislere gelen saldırılar blok/ağ eşiğine ulaştı
    function poRow(e) {
      var pill = statePill('warn', t('po'), t('po_h'));
      return rvRow(e, pill, esc(countList(e.since || {})), esc(t('po_n', svcNames(e.svc, e.extra) || '?')), false);   // menü: actsPo
    }
    // Ban altında ihlal: bir ban servisi kapatırken sonradan banlanan IP'ler (aralık banında aralık, geniş kapsamada IP başına satır)
    function ubRow(e) {
      var key = 'r:' + e.cidr, sv = {};
      (e.ips || []).forEach(function (i) { var k = i.svc || svcOfReason(i.why); sv[k] = (sv[k] || 0) + 1; });
      var whyH = '<button class="ag-link" data-act="toggle" data-key="' + esc(key) + '" aria-expanded="' + !!UI.open[key] + '">' + esc(t('n_ip', num(e.n))) + '</button> · ' + esc(countList(sv));
      return rvRow(e, evPill(e), whyH, ubNote(e).map(esc).join('</div><div>'), true);   // menü: actsUb
    }
    // KARARLAR 7 (1.16.28): Aktif banlar ile aynı liste bileşeni — bulgu türü çipi (Geçmiş'in süzgeç adlarıyla), arama, sıralanır başlık,
    // dar ekran seçimi; aramada yalnız gövde ve sayı yeniden çizilir (LT_BODY / LT_CNT). Önce sıra sabitti, arama ve süzgeç yoktu.
    // Uzun listede 20'şer sayfa; ilk sıra en önemliler önde (tekrar edenler, sonra en yeni)
    function body() {
    var RL = reviewList();
    if (!RL.length) return empty('inbox', t('no_match'));
    var RP = ltPage('rv', RL, 'main');
    var items = RP.shown.map(function (e) {
      if (e.type === 'allow_ban' || e.type === 'allow_grp') return abRow(e);
      if (e.type === 'part_open') return poRow(e);
      if (e.type === 'under_ban') return ubRow(e);
      var key = 'r:' + e.cidr, open = UI.open[key], is16 = /\/16$/.test(e.cidr), hasIps = e.ips && e.ips.length;
      var pill = evPill(e);   // Geçmiş'teki olay rozetiyle aynı
      // IP sayısı tıklanınca IP listesi açılır (ayrı "IP'ler" düğmesi yerine)
      var nIp = e.n == null ? '' : hasIps ? '<button class="ag-link" data-act="toggle" data-key="' + esc(key) + '" aria-expanded="' + !!open + '">' + esc(t('n_ip', num(e.n))) + '</button>' : esc(t('n_ip', num(e.n)));
      var P = rvParts(e, nIp), meta = P.meta, det = P.det, pnote = P.pnote;
      var owner = shortOwner(e.owner || ownerOfIps(e.ips) || (function (o) { return o.asn ? o.label : ''; })(ownerOf(e.cidr)));   // "sağlayıcı yok" ipucu sahip sanılmasın
      var first = firstIp(e.cidr, hasIps ? e.ips : null);
      // eylemler öteki listelerdeki gibi yalnız ⋯ menüsünde ve tek kaynaktan (actsReview: ban önerileri en dar önce, izinli servis
      // istisnası, Sustur); Geçmiş'in menüsü de aynı işlevi kullanır
      var mitems = (hasIps ? [MI.toggle(key, open)] : []).concat(objActs(itemState(e.cidr)), [MI.ipcard(first)]);   // actsRv: satırın ek durumunun eylemi de (Geçmiş ile aynı işlev)
      // sahip: olaydaki IP'lerden ya da sahip önbelleğinden; bayrak + AS + ad (Aktif blok banları ile aynı)
      var o = ownerOf(e.cidr, e.ips), i0 = hasIps ? e.ips[0] : null;
      if (!o.asn && i0 && i0.asn) o = { asn: i0.asn, cc: i0.cc, name: ownName(i0.owner), label: i0.owner };
      // olayın sahip metni de aynı bileşenle (rozet + ad); önce düz yazı basılıyordu (1.16.69)
      if (!o.asn && !o.mix) { var otx = ownOfText(e.owner || ''); if (otx.asn) o = otx; }
      var ownH = o.asn || o.mix ? ownerHtml(o) : owner ? '<span class="ag-org">' + esc(owner) + '</span>' : '';   // sahip yoksa boş
      return '<div class="ag-item" data-row="' + esc(e.cidr) + '"><div class="ag-tr ag-tr-r">' +
        '<div class="ag-td ag-td-main">' + rvDot(e, e.hist) + cidrLink(e.cidr) + '</div>' +
        '<div class="ag-td ag-td-state">' + rvStates(e, pill).join('') + '</div>' + rvNow(e) +
        '<div class="ag-td ag-td-why">' + (meta.length ? meta.join(' · ') : '<span class="ag-muted">—</span>') + '</div>' +
        '<div class="ag-td ag-td-own" title="' + esc(o.label || owner || '') + '">' + ownH + '</div>' +
        '<div class="ag-td ag-when">' + relT(e.t) + '</div>' +
        '<div class="ag-td ag-td-act">' + menu('rm:' + e.cidr, mitems) + '</div></div>' +
        // notlar: Durum sütunu hizasından başlar; dar kartta sahip de burada (sahip sütunu gizlenir). Rozet yok: satırın bütün
        // durumları ("Tekrar ediyor" dahil) Durum sütununda (rvStates); önce o rozet burada, ondan önce ağ sütunundaydı
        '<div class="ag-tr-note">' +
          (o.asn || owner ? '<span class="ag-own-n">' + ownH + '</span>' : '') + (det.length ? '<div>' + det.join(' · ') + '</div>' : '') + pnote + xLines(e) +
          (rvDrop(e) ? '<div class="ag-muted">' + esc(rvDrop(e)) + '</div>' : '') + '</div>' +
        (open ? ipTable(ubIps(e), ubTotal(e), key) : '') + '</div>';
    }).join('');
    nowFetch(RP.shown.map(function (e) { return e.cidr; }));   // durum çıktısında kaydı olmayan satırlar için tek durum kaydı (Geçmiş gibi)
    // Bulgu sütunu (önce "Durum": satırın bulgusu, nesnenin durumu değil) · Şu an sütunu (nowChip; Faz B)
    var head = '<div class="ag-thead ag-tr-r">' + ltTh('rv', 'cidr', t('col_net'), 'ag-td-main') + ltTh('rv', 'find', t('col_find')) +
      '<span class="ag-th ag-td-now">' + esc(t('col_now')) + '</span>' +
      '<span class="ag-th">' + esc(t('col_why')) + '</span>' + ltTh('rv', 'owner', t('col_owner'), 'ag-td-own') +
      ltTh('rv', 't', t('col_marked'), 'ag-when', -1, t('col_marked_h')) + '<span></span></div>';
    return head + items + RP.pager;
    }
    LT_BODY.rv = body; LT_CNT.rv = reviewCount;
    var chips = RV_F.map(function (f) {
      var n = S.review.filter(function (e) { return f === 'all' || rvKind(e) === f; }).length;
      if (f !== 'all' && (!n || n === S.review.length) && UI.rf !== f) return '';   // boş ya da Tümü ile aynı süzgeç görünmez (Aktif banlar kuralı)
      return '<button class="ag-chip' + (rvF() === f ? ' on' : '') + (n ? '' : ' zero') + '" data-act="rvf" data-f="' + f + '">' + t('e_' + f) +
        '<span class="ag-chip-n" title="' + esc(t('t_chipn')) + '">' + num(n) + '</span></button>';
    }).join('');
    if (chips.split('data-act="rvf"').length <= 2) chips = '';   // tek tür: çip satırı yok
    var tools = (chips ? '<div class="ag-chips">' + chips + '</div>' : '') + (S.review.length > pgSize('rv', 'main') ? ltSearch('rv', t('g_search')) +
      ltSel('rv', [['rk', -1, t('rv_rk')], ['t', -1, t('col_marked') + ' ↓'], ['t', 1, t('col_marked') + ' ↑'], ['cidr', 1, t('col_net')], ['find', 1, t('col_find')], ['owner', 1, t('col_owner')]]) : '');
    return '<section class="ag-card" id="ag-sec-review"><div class="ag-card-h"><h2>' + IC.alert + t('s_review') + '</h2>' +
      countBadge(reviewCount(), 'warn', 'ag-lc-rv') +
      '<span class="ag-hint ag-hint-l">' + t('s_review_h') + '</span>' + (tools ? '<div class="ag-tools">' + tools + '</div>' : '') + '</div>' +
      '<div class="ag-card-b ag-tbl" id="ag-lb-rv">' + body() + '</div></section>';
  }
  function repOf(e) { return (e.rep || 0) >= (S.repeat_min || 3) ? 1 : 0; }
  function rvNow(e) { return '<div class="ag-td ag-td-now">' + (nowChip(e.cidr, itemState(e.cidr)) || '<span class="ag-muted">—</span>') + '</div>'; }
  // bulgu türü: Geçmiş'in süzgeç grupları ve adlarıyla (e_warn, e_skip, e_aviol, e_po, e_ub)
  var RV_F = ['all', 'warn', 'skip', 'aviol', 'po', 'ub'];
  function rvKind(e) { return /^warn/.test(e.type) ? 'warn' : e.type === 'skip_wl' ? 'skip' : /^allow_/.test(e.type) ? 'aviol' : e.type === 'part_open' ? 'po' : e.type === 'under_ban' ? 'ub' : 'skip'; }
  function rvF() { return RV_F.indexOf(UI.rf) > 0 ? UI.rf : 'all'; }
  var RV_SORT = { rk: function (e) { return repOf(e) * 1e11 + (e.t || 0); }, t: function (e) { return e.t || 0; }, cidr: function (e) { return ipNum(e.cidr); },
                  find: function (e) { return RV_F.indexOf(rvKind(e)); }, owner: function (e) { return ownKey(/\//.test(e.cidr) ? e.cidr : e.cidr + '/32', e.ips); } };
  function reviewList() {
    var f = rvF();
    return ltSort('rv', ltFind('rv', S.review.filter(function (e) { return f === 'all' || rvKind(e) === f; }), function (e) {
      return ownHay(/\//.test(e.cidr) ? e.cidr : e.cidr + '/32', e.ips) + ' ' + (e.owner || '') + ' ' + (e.ips || []).map(function (i) { return i.ip + ' ' + (i.owner || ''); }).join(' '); }), RV_SORT);
  }
  function reviewCount() { return ltCount(reviewList().length, S.review.length); }

  /* Aktif grup banları: sıralanabilir, sayfalı tablo */
  /* SAYFA BOYU TEK TANIM (1.16.57; kullanıcı: "orada standart yok mu"): boy listenin YERİNDEN gelir — tam sekme (Geçmiş, ayar
     geçmişi) 20, ana sütun (Kontrol edilecekler, Aktif banlar, İzlenenler, Sağlayıcılar sıralaması) 10, yan sütun kartı 5, kart ve
     pencere içi tablo 10. Bakan kişi sayfa çubuğundan 5 / 10 / 20 / 50 seçer; seçim TARAYICIDA liste başına hatırlanır (ekran tercihi:
     telefon ve masaüstü ayrı; sunucuya yazılmaz). Önce her liste kendi sayısını taşıyordu (3, 5, 10, 12, 20): yan yana iki kart 5 ve
     10 satır gösteriyordu. Bekçi: tests/tek-kaynak (ltPage'e sayı verilmez) */
  var PG_DEF = { full: 20, main: 10, side: 5, card: 10 }, PG_OPT = [5, 10, 20, 50];
  function pgKey(id) { var m = /^(ipt|sd|asnev):/.exec(String(id)); return m ? m[1] : String(id); }   // kart içi tablolar türce tek seçim
  function pgMap() { try { return JSON.parse(localStorage.getItem('ag-pg') || '{}') || {}; } catch (e) { return {}; } }
  function pgSize(id, role) { var v = +pgMap()[pgKey(id)]; return PG_OPT.indexOf(v) >= 0 ? v : PG_DEF[role] || PG_DEF.main; }
  // otomatik eklenmiş ve "eski" gün sınırını geçmiş blok banı: kararı motor verir (blk_old — expire_blocks'un ölçütü: do not delete
  // değil, son BLOCK_ACTIVE_DAYS içinde denenmemiş, BLOCK_EXPIRE_DAYS'ten eski). Panel yeniden hesaplamaz.
  function isOld(g) { return !!g.old; }
  function kindMatch(g, f) {
    if (f === 'perm') return g.kind === 'perm' || g.kind === 'promoted' || g.kind === 'lfdnet' || g.kind === 'ext' && !gTemp(g);
    if (f === 'dnd') return g.dnd;
    if (f === 'temp') return gTemp(g);   // elle süreli ban hem "elle" hem "geçici"
    if (f === 'ext') return g.kind === 'ext';   // CSF'te duran ama eklentinin koymadığı aralık banı (1.16.57)
    if (f === 'manual') return g.kind === 'manual' || g.kind === 'partial';
    if (f === 'partial') return g.kind === 'partial';
    if (f === 'old') return isOld(g);
    if (f === 'ip') return !/\//.test(g.cidr) || /\/32$/.test(g.cidr);   // panelden konan tek IP banı (tam ya da kısmi); 1.15.149
    return true;
  }
  // adresin, sahibin (AS, ad) ve ülkenin aranacak metni: Aktif aralık banları, İzlenenler aynı (ltSearch)
  // ips: satırın sahip hücresine verilen IP'ler (hücreyle AYNI sahip aranır / sıralanır; 1.16.68: önce IP'siz soruluyordu — geniş aralıkta
  // hücre çoğunluğu yazarken arama ve sıralama ilk bloğun sahibine bakıyordu)
  function evIps(c) { var ev = (OWNERS[c] || {}).ev; return ev && ev.ips; }
  function ownHay(cidr, ips) {
    var o = ownerOf(cidr, ips), L = o.all ? o.all.map(function (x) { return x.o; }) : [o];
    return cidr + ' ' + L.map(function (x) { return (x.label || '') + ' ' + (x.cc || ''); }).join(' ');
  }
  function groupMatches(g) { return kindMatch(g, UI.gf); }
  var KIND_ORD = { manual: 1, partial: 1, promoted: 2, perm: 3, lfdnet: 3, temp: 4, ext: 5 };
  function ipNum(c) { var p = String(c).split('/')[0].split('.'); return ((+p[0] * 256 + +p[1]) * 256 + +p[2]) * 256 + +p[3]; }
  // Sahip sütununun sıralaması ekranda görünen kısa adla (ownerHtml'in yazdığı); önce "AS13335 …" etiketiyle AS numarasının metin sırasına
  // diziliyordu (1.16.61). Sahibi bilinmeyen sonda
  function ownKey(c, ips) { var o = ownerOf(c, ips), n = o.name ? shortName(o.name) : ''; return n ? '0' + n.toLocaleLowerCase('tr') : '1'; }
  var G_SORT = { cidr: function (g) { return ipNum(g.cidr); }, owner: function (g) { return ownKey(g.cidr, evIps(g.cidr)); }, n: function (g) { return g.n || 0; },
                 kind: function (g) { return KIND_ORD[g.kind] || 9; }, added: function (g) { return g.added || 0; } };
  // IPv6 satırları (g6All) IPv4 listesinden ayrı süzülür / sıralanır, sonra aynı sıralamayla birleşir (ltMerge; adres sıralamasında IPv4'ün
  // arkasında). Sayı ve süzgeç çipleri ikisinin toplamı (gTotal, gKindN)
  function groupSorted() {
    var L4 = ltSort('g', ltFind('g', S.groups.filter(groupMatches), function (g) { return ownHay(g.cidr, evIps(g.cidr)); }), G_SORT);
    return ltMerge('g', L4, ltSort('g', ltFind('g', g6All().filter(groupMatches), g6Hay), G6_SORT), G_SORT, G6_SORT, 'cidr');
  }
  function gTotal() { return S.groups.length + g6All().length; }
  function gKindN(f) { var m = function (g) { return kindMatch(g, f); }; return S.groups.filter(m).length + g6All().filter(m).length; }
  function groupRows() {
    var list = groupSorted();
    if (!list.length) return empty('inbox', gTotal() ? t('no_match') : t('no_groups'));
    var GP = ltPage('g', list, 'main'), from = GP.from, shown = GP.shown;
    var rows = shown.map(function (g) {
      if (g.v6) return g6Row(g);
      var ev = (OWNERS[g.cidr] || {}).ev, o = ownerOf(g.cidr, ev && ev.ips), key = 'g:' + g.cidr, open = UI.open[key];
      // kısmi banda kapalı servisler, istisnalı tam banda açık bırakılanlar
      // geçici banın kalan süresi rozetin içinde değil altında (dar sütunda kesiliyordu)
      var gnote = grpRule(g);
      // rozette kısa hâli (satır tek satır kalsın): "kısmi · Web", "geçici · 5 sa", "elle · açık: SSH"; uzun açıklama rozetin ipucunda
      var gshort = gnote;
      var first = firstIp(g.cidr, ev && ev.ips);
      var when = g.added ? relT(g.added) : '—';
      // eylemler tek kaynaktan (actsGroup; Geçmiş'in menüsü de aynı)
      var items = (ev && ev.ips && ev.ips.length ? [MI.toggle(key, open)] : []).concat(objActs(itemState(g.cidr)), [MI.ipcard(first)]);
      var gc = grpCov(g), gtag = !gc ? (g.pcovw ? pcovwNote(g.pcovw) : '') : gc.k === 'under' ? underPill(gc.a) : gc.k === 'geo' ? ccPill(g.cidr) : pcovNote(gc.a);
      if (g.note) gshort = [gshort, whyText(g.note)].filter(Boolean).join(' · ');   // eklenti dışı satırın csf.deny / csf.tempban notu (1.16.57)
      return '<div class="ag-item" data-row="' + esc(g.cidr) + '"><div class="ag-tr">' +
        '<div class="ag-td ag-td-main">' + newDot(g.added) + cidrLink(g.cidr) + '</div>' +
        // ŞU AN sütunu (Faz B nesne satırı): banın durum çipi (tür), altında kural düz yazı ("kapalı: Web"), kapsayan geniş ban çipin eki
        // ("/16 banının içinde", sağlayıcı / ülke / kiralık liste). Önce kural rozetin içindeydi, kapsayan Sahip sütununda gri etiketti
        '<div class="ag-td ag-td-state"><span ' + stAttr(grpSt(g), '', kindTip(g) + (g.dnd ? ' ' + t('kind_dnd_h') : '') + (gnote ? ' · ' + gnote : '') + (g.hit ? ' · ' + t('g_hit', rel(g.hit)) : '')) + '>' + (g.dnd ? IC.lock : '') +
          '<span class="ag-pill-t">' + esc(t('kind_' + g.kind)) + '</span></span>' + (gshort ? '<span class="ag-rule-t">' + esc(gshort) + '</span>' : '') + gtag + '</div>' +
        '<div class="ag-td ag-td-own">' + (o.asn || o.mix ? ownerHtml(o, true) : ownNone(o)) + '</div>' +
        '<div class="ag-td ag-num-c' + (g.n ? '' : ' ag-num-0') + '">' + (g.n ? num(grpN(g)) + '<span class="ag-mob"> ' + esc(t('singles_s')) + (g.added ? ' · ' + when : '') + '</span>' : '—') + '</div>' +
        // tarihsiz satır (eklenti dışı aralık banı): masaüstünde sütun hizası için "—", telefonda tek başına tire satırı yok (1.16.58)
        '<div class="ag-td ag-when' + (g.added ? '' : ' ag-when-0') + '">' + when + '</div>' +
        '<div class="ag-td ag-td-act">' + menu('gm:' + g.cidr, items) + '</div></div>' +
        (open && ev ? ipTable(ev.ips, ev.total, key) : '') + '</div>';
    }).join('');
    return '<div class="ag-thead">' + ltTh('g', 'cidr', t('col_unit'), 'ag-td-main') + ltTh('g', 'kind', t('col_now')) + ltTh('g', 'owner', t('col_owner'), 'ag-td-own') +
      ltTh('g', 'n', t('col_singles'), 'ag-num-c ag-th-r', -1) + ltTh('g', 'added', t('col_added'), 'ag-when', -1) + '<span></span></div>' + rows + GP.pager;
  }
  function oldBar() {
    if (UI.gf !== 'old') return '';
    var n = S.groups.filter(isOld).length, E = S.expire || {};
    if (!n) return '';
    return '<div class="ag-oldbar">' + IC.hour + '<span>' + esc(t('old_h', num(n), num(E.days || 365))) + ' ' + esc(t(E.auto ? 'old_auto' : 'old_manual')) + '</span>' +
      '<button class="ag-btn ag-btn-sm ag-btn-danger" data-act="expireall" data-n="' + n + '">' + t('old_rm', num(n)) + '</button></div>';
  }
  function groupCount() { return ltCount(groupSorted().length, gTotal()); }
  function groups() {
    var chips = ['all', 'perm', 'dnd', 'temp', 'manual', 'partial', 'ip', 'ext', 'old'].map(function (f) {
      var n = gKindN(f);
      if (f !== 'all' && (!n || n === gTotal()) && UI.gf !== f) return '';   // boş ya da Tümü ile aynı süzgeç görünmez (seçiliyse kalır)
      return '<button class="ag-chip' + (UI.gf === f ? ' on' : '') + (n ? '' : ' zero') + '" data-act="gf" data-f="' + f + '">' + t('f_' + f) +
        '<span class="ag-chip-n" title="' + esc(t('t_chipn')) + '">' + num(n) + '</span></button>';
    }).join('');
    LT_BODY.g = groupRows; LT_CNT.g = groupCount;
    return '<section class="ag-card" id="ag-sec-groups"><div class="ag-card-h"><h2>' + IC.ban + t('s_groups') + '</h2>' +
      countBadge(groupCount(), '', 'ag-lc-g') + '<span class="ag-hint ag-hint-l">' + esc(t('s_groups_h')) + '</span><div class="ag-tools"><div class="ag-chips">' + chips + '</div>' +
      (gTotal() > pgSize('g', 'main') ? ltSearch('g', t('g_search')) : '') +   // arama yalnız liste bir sayfadan uzunsa (öteki listelerle aynı kural)
      ltSel('g',[['added', -1, t('col_added') + ' ↓'], ['added', 1, t('col_added') + ' ↑'], ['n', -1, t('col_singles') + ' ↓'], ['cidr', 1, t('col_unit')], ['kind', 1, t('col_now')], ['owner', 1, t('col_owner')]]) +
      '</div></div>' + oldBar() + '<div class="ag-card-b ag-tbl" id="ag-lb-g">' + groupRows() + '</div>' + v6Cap() + '</section>';
  }
  // durum çıktısı IPv6 satırlarını en çok V6_ROWS_MAX kadar taşır ("n" toplamı söyler; V6b-3, 1.19.10): sınır aşılınca listenin altında bir kez
  function v6Cap() {
    var v = (S && S.v6) || {}, k = (v.rows || []).length;
    return +v.n > k ? '<p class="ag-im-note ag-v6-cap">' + esc(t('v6_cap', num(k), num(v.n))) + '</p>' : '';
  }

  // olay türünün durumu (rozet ve simge rengi ST_CLS / ST_ICO'dan); listede olmayan tür nötr
  // Geçmiş rozeti — görsel dil standardı (1.15.145): işlem ve olağan sistem olayları (ban, kalıcıya alma, izin, sağlayıcı banı, UDP onarımı,
  // ayar) renksiz, simge + yazıyla; tespit olayları önem işaretiyle: dikkat (şüpheli aralık / ağ, atlandı, izinli IP'den ihlal, açık servis,
  // inemeyen liste, eklenti dışında kalkan ban), ciddi (ban altında ihlal). Nesnenin şu anki hâli satırdaki "şu an" notunda
  var EV_ST = {
    skip_wl: 'warn', warnpfx: 'warn', warn16: 'warn', warn16t: 'warn', allow_viol: 'warn', part_open: 'warn', under_ban: 'leak',
    svc_fail: 'warn', cloud_fail: 'warn', svcx_fail: 'warn', geo_fail: 'warn', ripe_fail: 'warn', net_fail: 'warn', own_fail: 'warn', imu_fail: 'warn', cdn_fail: 'warn', bkl_fail: 'warn', limit_gone: 'warn',
    health_fail: 'warn'      // sağlık kaydı (1.16.18): ciddi arıza (s: bad) koyu turuncu — evSt; "düzeldi" (health_ok) olağan olay, renksiz
  };
  var EV_GROUP = {
    bans: ['add24', 'promote', 'temp24', 'manual_ban', 'lfd_netblock'], warn: ['warnpfx', 'warn16', 'warn16t'], skip: ['skip_wl'], aviol: ['allow_viol'], po: ['part_open'], ub: ['under_ban'],
    manual: ['manual_ban', 'manual_change', 'manual_unban', 'manual_allow', 'manual_unallow', 'manual_forget', 'manual_rewatch', 'manual_ignore', 'manual_unignore', 'provider'], clean: ['clean_temp', 'expire', 'fix_udp', 'limit_gone']
  };
  // Etkinlik grafiğinin sınıfı: motorun AWK_EVC evcls'iyle aynı (A blok banı — elle ban yalnız aralıksa —, P kalıcıya alma, T geçici blok
  // banı, W1/W2 şüpheli ağ / aralık, S atlandı). Grafik toplamından açılan Geçmiş süzgeci bunu kullanır; tests/tek-kaynak ikisini karşılaştırır
  // IPv6 aralığının elle banı da IPv4 kuralıyla sayılır (V6b-4, 1.19.11): elle ban yalnız aralıksa blok banı, tek adres sayılmaz. Motorun
  // okuyucusu olayın adresini IPv6 yazımıyla da alır (grafik, haftalık özetin sayısı ve listesi aynı kural; tekilleştirme sınıf + adres + gün)
  function evCls(e) {
    var ty = e.type, c = e.cidr || '';
    return (ty === 'add24' || ty === 'lfd_netblock' || (ty === 'manual_ban' && c.indexOf('/') >= 0)) ? 'A' : ty === 'promote' ? 'P' : ty === 'temp24' ? 'T' :
      (ty === 'warn16' || ty === 'warnpfx') ? 'W1' : ty === 'warn16t' ? 'W2' : ty === 'skip_wl' ? 'S' : '';
  }
  // grafikten gelen süzgecin çipi: tür · dönem başı · sayı; tıklanınca süzgeç kalkar (Tümü)
  function chChip(n) {
    var s = UI.ef.slice(3), sr = SERIES.filter(function (x) { return x[0] === s; })[0];
    return '<button class="ag-chip on" data-act="ef" data-f="all" title="' + esc(t('ch_clear')) + '"><i class="ag-chip-dot" style="background:' + (sr ? sr[2] : '') + '"></i>' +
      esc(t('ch_flt', sr ? t(sr[1]) : s, UI.ewd || per())) + '<span class="ag-chip-n">' + num(n) + '</span><span class="ag-chip-x" aria-hidden="true">' + IC.x + '</span></button>';
  }
  // olay rozeti açıklaması (üzerine gelince); elle işlemler tek açıklamayı paylaşır
  function evTip(type, e) {    // e verilirse birimin adı ({0}: aralık olaylarının ipucu "— duyurulan aralık / ağ (/16) / geniş ağ" der)
    var k = 'evh_' + (/^manual_/.test(type) ? 'manual' : type), v = t(k, e ? uW(uLv(e.cidr, e.lv)) : '');
    return v === k ? '' : v;
  }
  /* BİRİM TÜRÜ — TEK TANIM (1.16.5; motorda unit_lv / unit_word). b24 blok (/24) · pfx duyurulan aralık · n16 ağ (/16) · wid geniş ağ
     (/8 … /15). Olayda / izleme satırında "lv" varsa o; yoksa genişlikten. "Blok" sözcüğü yalnız blok için yazılır: rozet adı, ipucu,
     menü etiketi ve kart satırı türü buradan alır. Önce aralığın kalıcıya alınması "izlenen blok", geniş ağ "duyurulan aralık" görünüyordu. */
  function uLv(c, lv) {
    if (/^(b24|pfx|n16|wid)$/.test(lv || '')) return lv;
    var b = bitsOf(c); return b === 24 ? 'b24' : b === 16 ? 'n16' : b >= 8 && b < 16 ? 'wid' : 'pfx';
  }
  function uW(lv) { return t('u_' + lv); }
  // ban türünün ipucu: blokta blok metni, öteki birimlerde aralık metni birimin adıyla (elle / kısmi / lfd banlarının metni birimden bağımsız)
  function kindTip(g) {
    var u = uLv(g.cidr, g.lv), k = 'kind_' + g.kind + '_h';
    return u !== 'b24' && DICT[LANG][k + '_r'] ? t(k + '_r', uW(u)) : t(k);
  }
  // sağlayıcı banı olayı: bir önceki sağlayıcı banı olayına göre ne değişti (yoksa boş → listenin tamamı yazılır)
  function provDiff(e) {
    function m(x) { var o = {}; String(x.asn || '').split(',').filter(Boolean).forEach(function (a) { o[a] = 'p'; }); String(x.all || '').split(',').filter(Boolean).forEach(function (a) { o[a] = 'a'; }); return o; }
    if (e.op) return '';      // devralma / taşıma kaydı (op): durum dizisine girmez, kendi sözü evDetail'de
    var prev = evList().filter(function (x) { return x.type === 'provider' && !x.op && x.t < e.t; }).sort(function (a, b) { return b.t - a.t; })[0];
    if (!prev) return '';
    var A = m(prev), B = m(e), add = [], del = [], mv = [], out = [];
    Object.keys(B).forEach(function (k) { if (!A[k]) add.push(k); else if (A[k] !== B[k]) mv.push(t('pv_ev_mv', k, B[k] === 'a' ? t('now_ban') : t('now_part'))); });
    Object.keys(A).forEach(function (k) { if (!B[k]) del.push(k); });
    // AS numarasının yanında adı (öteki listelerle aynı kaynak): "eklendi: AS47007 Colocation America Corporation"
    function nm(a) { var b = (S.asn_banned || []).filter(function (x) { return 'AS' + x.asn === a || x.asn === a; })[0], n = ownName(asnInfo(a, b && b.name).name); return n ? a + ' ' + n : a; }
    if (add.length) out.push(t('pv_ev_add', add.map(nm).join(', ')));
    if (del.length) out.push(t('pv_ev_del', del.map(nm).join(', ')));
    out = out.concat(mv);
    if (!out.length) return '';
    return out.join(' · ') + ' · ' + t('pv_ev_tot', num(Object.keys(B).length));
  }
  // Olay × kanal tablosu: dört olay sınıfı, e-posta IE_* ve Slack IC_* anahtarları. Eski NOTIFY (all/email/slack) ve DIGEST
  // anahtarlarının etkisi hücrelere çevrilir: NOTIFY=email → Slack sütunu kapalı, NOTIFY=slack → e-posta sütunu kapalı,
  // DIGEST=0 → özet satırı kapalı. Tabloya dokunulunca (evchip) etkin değerler anahtarlara yazılır, NOTIFY=all ve DIGEST=1 olur.
  var EV_KINDS = ['FIREWALL', 'LISTFULL', 'RUN', 'SOURCE', 'REVIEW', 'SVCX', 'DIGEST'];   // SOURCE (1.16.18): yenilenemeyen kaynaklar
  function chEff(k) {
    var nt = String(cv('NOTIFY') || 'all'), v = cv(k);
    if (nt === 'email' && k.indexOf('IC_') === 0) return '0';
    if (nt === 'slack' && k.indexOf('IE_') === 0) return '0';
    if (/_DIGEST$/.test(k) && String(cv('DIGEST')) === '0') return '0';
    return v == null || v === '' ? '1' : String(v);
  }
  // Ayar adı ve değeri insan diliyle (kaydetme penceresi ve Ayar geçmişi aynı yazar; ham anahtar / "1 → 0" görünmez)
  function cfgLabel(k) {
    var m = { ALERT_MAIL: 'st_mail', MSG_LANG: 'st_lang', CRON_MIN: 'k_cron', DIGEST: 'st_digest', DIGEST_DAY: 'st_digest_day' };
    if (/^CSF_BLOCKLIST:/.test(k)) return t('k_bkl', k.slice(14));   // panelden açılıp kapatılan CSF blok listesi
    if (rParse(k)) return kName(k);   // kural hücresi: seviye · yol · alan
    return m[k] ? t(m[k]) : DICT[LANG]['k_' + k] ? t('k_' + k) : DICT[LANG]['old_' + k] ? t('old_' + k) : k;
  }
  function cfgShow(k, v) {
    v = v == null ? '' : String(v);
    if (v === '') return '';
    if (k === 'ALERT_MAIL' && v === 'whm') return t('mail_whm');
    if (k === 'NOTIFY') return t('nt_' + v);
    if (/^I[EC]_|^(ASN_BAN|SVC_ALLOW|CLOUD_BAN|LOOKUP|DIGEST|BLOCK_EXPIRE_AUTO|SVC_EXPORT|SVC_EXPORT_RELOAD|CSF_NETBLOCK)$|^CSF_BLOCKLIST:/.test(k)) return v === '1' ? t('on') : t('off');
    if (k === 'ENABLED') return t('en_' + (v === '0' ? 0 : 1));
    if (k === 'CLOUD_MODES') return v.split(/\s+/).filter(Boolean).map(function (e) {   // "aws=svc::443,443/udp" → "AWS: Kapalı: port 443, UDP 443"
      var i = e.indexOf('='), p = e.slice(i + 1).split(':');
      return clName(e.slice(0, i)) + ' · ' + clPolText({ mode: p[0], svc: String(p[1] || '').split(',').filter(Boolean), x: p[2] || '' });
    }).join(' · ');
    if (k === 'MSG_LANG') return v === 'en' ? 'English' : 'Türkçe';
    if (k === 'DIGEST_DAY' && /^[1-7]$/.test(v)) return t('d' + v);
    if (k === 'REFRESH_HOUR') return hourName(v);
    // kural ayarları (RULE_<SEVİYE>_<YOL>_<ALAN>): değer alanın türüne göre — her seviye ve yolda aynı (1.16.0'da yalnız aynı anda yolunun
    // süresi ve silinmez işareti çevriliyordu; dağınık yolunkiler ham "csf" / "1" görünürdü)
    var rf = /^RULE_[A-Z0-9]+_[A-Z]+_([A-Z]+)$/.exec(k);
    if (rf && rf[1] === 'ON') return v === '0' ? t('off') : t('on');
    if (rf && rf[1] === 'DUR') return tbName(v);
    if (rf && rf[1] === 'REP') return tspName(v);
    if (rf && rf[1] === 'DND') return dndName(v);
    if (rf && rf[1] === 'ACT') return t(v === 'ban' ? 'act_ban' : 'act_warn');
    if (rf && rf[1] === 'BAN') return t(v === 'perm' ? 'rb_perm' : 'rb_temp');
    if (k === 'RULE_PFX_WIDEST') return t('wide_v', v, num(Math.pow(2, 32 - Number(v))));
    if (dselOf(k)) return dselName(k, v);
    if (k === 'CRON_MIN') { var c = { '*/5': 'cron_5', '*/10': 'cron_10', '*/15': 'cron_15', '*/30': 'cron_30', '0': 'cron_0' }[v]; return c ? t(c) : v; }
    return v;
  }
  function dayLong(v) { try { return new Intl.DateTimeFormat(LANG === 'tr' ? 'tr-TR' : 'en-GB', { weekday: 'long' }).format(new Date(2024, 0, +v)); } catch (e) { return t('d' + v); } }   // 1 = Pazartesi (1 Ocak 2024 pazartesi)
  function hourName(v) { return /^\d{1,2}$/.test(String(v)) ? ('0' + v).slice(-2) + ':00' : t('rh_off'); }
  // seçim listesi alanı — TEK BİLEŞEN (1.15.179): değerleri sayı kutusuna sığmayan ayarlar (REFRESH_HOUR "off", RULE_B24_SAME_DUR "csf"). nm: değer → ad,
  // note: yardım metninin altına eklenen satır (ör. şu an geçerli değer)
  // ayarın açıklaması: kısa cümle görünür; uzun kısmı (h_<K>_d varsa) "Ayrıntı" altında
  function hintMore(k) { return t('h_' + k) + (DICT[LANG]['h_' + k + '_d'] ? ' <details class="ag-hd"><summary>' + esc(t('more_h')) + '</summary>' + t('h_' + k + '_d') + '</details>' : ''); }
  function selField(k, opts, nm, note) {
    var v = String(cv(k)), changed = v !== String(CFG.values[k]);
    return '<div class="ag-field' + (changed ? ' changed' : '') + '"><div class="ag-field-l"><label for="ag-f-' + k + '">' + t('k_' + k) + '</label>' +
      '<span class="ag-sub">' + t('default_v', esc(nm(CFG.defaults[k]))) + '</span></div>' +
      '<select class="ag-input ag-sel" id="ag-f-' + k + '" data-cfg="' + k + '">' + opts.map(function (o) {
        return '<option value="' + o + '"' + (o === v ? ' selected' : '') + '>' + esc(nm(o)) + '</option>'; }).join('') + '</select>' +
      '<div class="ag-field-h">' + hintMore(k) + (note ? ' ' + esc(note) : '') + '</div></div>';
  }
  function hourField() {   // REFRESH_HOUR: 24 saat + "saat yok" (sayı kutusu değil: "off" da bir değer)
    return selField('REFRESH_HOUR', ['off'].concat(Array.apply(null, Array(24)).map(function (_, i) { return String(i); })), hourName);
  }
  // seçenek adları (blok banı tablosu ve kayıt penceresi aynı adı yazar): RULE_B24_SLOW_REP kaçıncı yavaş banda kalıcı; RULE_B24_SAME_DUR geçici blok
  // banının süresi ("csf" = CSF ile aynı; şu anki çözülmüş süre ve kaynağı config "tblk", temp_block_sec)
  function tspName(v) { return String(v) === '0' ? t('tsp_0') : t('tsp_n', v); }
  function dndName(v) { return t('dnd_' + (String(v) === '0' ? '0' : '1')); }               // RULE_B24_SAME_DND
  function tbName(v) { return String(v) === 'csf' ? t('tb_csf') : dur(Number(v) * 3600); }
  function cfgListDiff(k, a, b) {   // liste ayarı → ["eklendi: …", "çıkarıldı: …"]; liste değilse null
    if (!/^(SVC_SOURCES|CLOUD_SOURCES|ASN_LIST|SVC_EXTRA|CLOUD_EXTRA|SVC_URLS|CLOUD_URLS|SVC_SKIP|SVC_EXCEPT)$/.test(k)) return null;
    var sp = function (v) { return String(v || '').split(/[\s,]+/).filter(Boolean); }, A0 = sp(a), B0 = sp(b);
    var ad = B0.filter(function (x) { return A0.indexOf(x) < 0; }), rm = A0.filter(function (x) { return B0.indexOf(x) < 0; }), o = [];
    var pre = /^SVC_(SOURCES|SKIP)$/.test(k) ? 'pv_src_' : k === 'CLOUD_SOURCES' ? 'cl_' : '';
    function nm(x) {
      if (k === 'ASN_LIST') { var ai = asnInfo(x); return x + (ai.name ? ' ' + shortName(ai.name) : '') + (B0.indexOf(x) >= 0 ? ' (' + clPolText(clPol('as' + x.slice(2))) + ')' : ''); }
      if (/_(EXTRA|URLS)$/.test(k) && x.indexOf('|') > 0) { var q = x.split('|'); return q[0].replace(/--/, ' · ') + ' (' + q[1] + ')'; }   // "ad|adres|süzgeç|desen"
      return pre && DICT[LANG][pre + x] ? t(pre + x) : x;
    }
    if (ad.length) o.push(t('pv_ev_add', ad.map(nm).join(', ')));
    if (rm.length) o.push(t('pv_ev_del', rm.map(nm).join(', ')));
    return o.length ? o : null;
  }
  // tmHtml: telefonda görünen saat (.ag-ev-tm2) metnin hemen ardından, rozetlerden önce — önce rozetler arada kalıyor,
  // saat tek başına bir satıra düşüyordu
  // Birim olayının alt birim sayısı ve sayan yolu — TEK YER (Geçmiş satırı, Kontrol edilecekler notu; otomatik ban ve bildirim aynı söz).
  // u: kuralın saydığı farklı alt birim (motor cnt_text; seviyeye göre blok / alt birim / ağ); u'suz eski kayıtta IP'lerin blok sayısı
  function subTxt(e) { return e.u != null && e.lv && e.lv !== 'b24' && DICT[LANG]['n_u_' + e.lv] ? t('n_u_' + e.lv, num(e.u)) : t('n_subnets', num(e.subnets)); }
  function pathTxt(e) {
    var k = 'rp_' + String(e.path || '').toUpperCase();
    return e.path && DICT[LANG][k] ? t('ev_path', t(k)) + (e.slow ? ' (' + t('slow_w', dur(e.slow * 3600)) + ')' : '') : '';
  }
  // kalıcı / geçici dağılımı yalnız iki türü birlikte sayan yolda (ALL) ya da yolu kayıtlı olmayan eski kayıtta: öteki yolların adı türü
  // zaten söylüyor (önce her yolda "0 kalıcı · 5 geçici" yazılıyordu; mail / Slack yalnız ALL'da yazar — motor cnt_text M_CNT_ALL)
  function mixTxt(e) { return e.perm != null && (!e.path || e.path === 'all') ? t('r_mix', num(e.perm), num(e.temp || 0)) : ''; }
  function evDetail(e, noteHtml, tmHtml, noOwn) {   // noOwn: grup başlığı (ilk olayın sahibi grubun sahibi sanılmasın)
    var d = [];
    if (e.type === 'add24' || e.type === 'promote' || e.type === 'temp24' || e.type === 'lfd_netblock') {
      if (+e.n > 0) d.push(t('n_ip', num(e.n)));
      // otomatik aralık banı (lv + path; 1.16.1+): kaç bloktan, kalıcı / geçici dağılımı, hangi yol saydı, izlemede kaçıncı ban — mailin
      // satırındaki alanlar (önce yalnız IP sayısı yazılıyordu; dağınık yol hiç görünmüyordu)
      if (e.lv) {
        if (e.lv !== 'b24' && (e.subnets != null || e.u != null)) d.push(subTxt(e));
        if (e.lv !== 'b24' || e.path === 'all') d.push(mixTxt(e));
        if (pathTxt(e)) d.push(pathTxt(e));
      }
      if (e.type === 'promote' && e.rk) d.push(t('ev_rk', num(e.rk)));
    }
    var wPath = /^warn/.test(e.type) ? pathTxt(e) : '';
    if (e.type === 'warnpfx' && uLv(e.cidr, e.lv) === 'b24') d.push(t('n_ip', num(e.n)), mixTxt(e));
    else if (e.type === 'warnpfx' || e.type === 'warn16' || e.type === 'warn16t') d.push(t('n_ip', num(e.n)), subTxt(e), e.perm != null ? mixTxt(e) : t(e.type === 'warn16t' ? 'from_temp' : 'from_perm'));
    if (wPath) d.push(wPath);
    if (e.nb && DICT[LANG]['ev_nb_' + e.nb]) d.push(t('ev_nb_' + e.nb, e.nb === 'wl' ? wlShort(e.nbw || '') : e.nbw || ''));   // otomatik ban seçiliydi, konamadı: neden (mailin satırı)
    if (e.type === 'skip_wl') { if (e.n != null) d.push(t('n_ip', num(e.n))); if (e.wl) d.push(t('wl', wlShort(e.wl))); }
    if (e.type === 'temp24' && e.slow && !e.path) d.push(t('slow_d', dur(e.slow * 3600)));   // dağınık geçici banlar tetiği (1.15.177; mailin M_TB24_SLOW satırı)
    if (e.wlp) d.push(t('wlp_d', wlShort(e.wlp)));   // ban konduğunda içindeki izinliler geçmeye devam eder (1.15.176; mailin M_WLP satırı)
    // izinli IP'den ihlal: tür (ban işlemiyor / lfd yoksaydı / yoksayılıyor / sunucu IP'si) · servis · son 24 saatte kaç kez · izin kaydı
    // izin kaydı: sunucunun kendi IP'sinde tür ("Sunucu IP'si") zaten kaynağı söylüyor, yinelenmez
    if (e.type === 'allow_viol') { d.push(t('ab_' + (e.kind || 'b')), t('av_d', svcNames(e.svc || 'other'), num(e.n || 0))); if (e.src && e.kind !== 's') d.push(t('wl', wlShort(e.src).replace(': ' + String(e.cidr || '').replace(/\/32$/, ''), ''))); }
    if (e.type === 'part_open') d.push(t('po_d', ruleText('svc', svcNames(e.svc, e.extra)), num(e.n || 0)));
    if (e.type === 'under_ban') { d.push(t('ub_d', ubCover(e), num(e.n || 0))); d.push.apply(d, ubCause(e)); }
    // olayda sahip yoksa (elle ban anında önbellekte değildi, kaldırma olayı sahip taşımaz) aralığın bugün bilinen sahibi: önce otomatik
    // banlarda sahip satırı vardı, elle ban / kaldırmada yoktu
    // sahip listelerle AYNI kaynaktan ve aynı kısa adla (1.15.149): önce bugünkü sahip haritası, yoksa olaydaki sahip. Önce olaydaki eski metin
    // ham basılıyordu: aynı aralık Geçmiş'te "3xK Tech GmbH, DE", listede "Drei-K-Tech-GmbH 3xK Tech GmbH" (canlıda görüldü)
    var oc = /^\d/.test(e.cidr || '') ? ownerOf(/\//.test(e.cidr) ? e.cidr : e.cidr + '/32', e.ips) : {};
    var owner = oc.all ? oc.all.map(function (x) { return 'AS' + x.o.asn + ' ' + x.o.name + ' (' + t('n_ip', num(x.n)) + ')'; }).join(' · ') : oc.asn ? 'AS' + oc.asn + ' ' + oc.name : oc.mix ? t('rg_mix_s', num(oc.mix)) : shortOwner(e.owner || ownerOfIps(e.ips) || '');
    if (e.changes) e.changes.forEach(function (c) {
      var dl = cfgListDiff(c.key, c.from, c.to);
      d.push(cfgLabel(c.key) + ': ' + (dl ? dl.join(' · ') : (cfgShow(c.key, c.from) || '—') + ' → ' + (cfgShow(c.key, c.to) || '—')));
    });
    if (e.to) d.push(e.to);
    if (e.by) d.push(t('by', e.by));
    if (e.removed) { var rn = (e.removed.ranges || 0) + (e.removed.singles || 0) + (e.removed.partials || 0) + (e.removed.temps || 0); if (rn) d.push(t('ev_removed', num(rn))); }
    if (e.restored) d.push(t('ev_restored', num(e.restored)));
    if (e.mode === 'svc' && (e.type === 'manual_ban' || e.type === 'manual_change')) d.push(ruleText('svc', svcNames(e.svc, e.extra) || t('svc_ports', String(e.ports || '').replace(/_/g, '–'))));
    if (e.mode === 'exc') d.push(ruleText('exc', svcNames(e.open, e.extra)));
    if (e.type === 'manual_change' && e.mode === 'all') d.push(t('ev_full'));
    if ((e.type === 'manual_ban' || e.type === 'manual_allow') && e.ttl > 0) d.push(t('ev_ttl', dur(e.ttl)));   // süreli ban / izin
    if (e.type === 'manual_change' && e.what === 'ttl' && e.ttl > 0) d.push(t('ev_ttl_new', dur(e.ttl)));        // Süreyi değiştir: yeni süre (şimdiden)
    if (e.type === 'manual_allow' && e.note) d.push(t('ev_note', e.note));
    if (e.type === 'manual_allow' && e.undeny) d.push(t('ev_undeny'));
    if (e.type === 'manual_unallow' && e.kind === 'temp') d.push(t('ev_tallow'));
    if (e.type === 'clean_temp') { d.push(t('clean_d')); if (e.why && !noOwn) d.push(t('own_why', whyText(e.why))); }   // grup başlığında (noOwn) ilk olayın sebebi grubun sebebi gibi yazılmaz (1.16.70)   // kaldırılan geçici banın kendi sebebi
    if (e.type === 'fix_udp') d.push(t('fix_udp_d'));
    if ((e.type === 'svc_fail' || e.type === 'cloud_fail') && (e.r || e.names)) d.push(e.r || e.names);   // r: görünen ad + sebep (1.16.40; eski kayıtta iç ad)
    if (e.type === 'geo_fail' && e.days) d.push(t('ev_geo_d', num(e.days)));
    if (e.type === 'imu_fail' && e.days) d.push(t('ev_imu_d', num(e.days)));
    if (e.type === 'bkl_fail') d.push(t('ev_bkl_d', num(e.days || 0)) + (e.names ? ': ' + e.names : ''));
    if (e.type === 'ripe_fail') d.push(t('ev_cdn_d', num(e.days || 0)) + (e.names ? ': ' + e.names : ''));
    if (e.type === 'net_fail') d.push(t('ev_cdn_d', num(e.days || 0)) + (e.names ? ': ' + e.names : ''));
    if (e.type === 'cdn_fail') d.push(t('ev_cdn_d', num(e.days || 0)) + (e.err ? ': ' + e.err : ''));
    if (e.type === 'own_fail') d.push(t('ev_own_d', num(e.n || 0)) + (e.names ? ': ' + e.names : ''));
    // sağlık kaydı: arızanın adı (anahtardan) ve motorun konusu; düzeldiğinde ne kadar sürdüğü
    if (e.type === 'health_fail' || e.type === 'health_ok') { d.push(hrName(e.k)); if (e.type === 'health_fail' && hrDet(e.k, e.m)) d.push(hrDet(e.k, e.m)); if (e.type === 'health_ok' && e.dur != null) d.push(t('ev_hr_dur', dur(e.dur))); }
    if (e.type === 'svcx_fail') d.push(t(e.k === 'rl' ? 'ev_svcx_rl' : 'ev_svcx_chk', e.rc || '?') + (e.err ? ': ' + e.err : ''));
    if (e.type === 'provider' && e.op) d.push(t(e.op === 'take' ? 'pv_ev_take' : 'pv_ev_mig', e.asn || '—'));
    else if (e.type === 'provider' && provDiff(e)) d.push(provDiff(e));
    else if (e.type === 'provider') d.push(e.asn || e.all ? [e.asn ? e.asn + ' · ' + t('now_part') : '', e.all ? e.all + ' · ' + t('now_ban') : ''].filter(Boolean).join(' · ') : t('pv_ev_rm', e.removed || '—'));
    if (e.after) d.push(t('r_after'));
    var fromLog = e.src === 'log';                         // olay kaydından önceki iş: rozet + açıklama
    if (e.until) d.push(e.until >= '9999' ? t('ign_forever_l') : t('until', dayStr(e.until)));   // panelin tarih biçimiyle
    if (e.type === 'expire' && e.age != null) d.push(t('exp_age', num(e.age)));
    // önünde metin olmayan saat ayırıcısız (nosep); CSS ":first-child" metin düğümünü saymıyor, metnin ardındaki saati de ayırıcısız bırakıyordu
    var dt = addrHtml(d.filter(Boolean).join(' · '), e.cidr), tmA = dt ? (tmHtml || '') : '', tmZ = dt ? '' : String(tmHtml || '').replace('class="ag-ev-tm2"', 'class="ag-ev-tm2 nosep"');   // metin yoksa saat eskisi gibi sonda
    return dt + tmA + (noteHtml || '') + (fromLog ? ' ' + statePill('n', t('from_log'), t('from_log_h'), 'ag-pill-xs') : '') + (e.dnd && (e.type === 'add24' || e.type === 'promote' || e.type === 'temp24') ? ' ' + statePill('n', t('dnd_s'), t('dnd_h'), 'ag-pill-xs') : '') +
      (owner && !noOwn ? '<div class="ag-ev-o">' + addrHtml(owner) + '</div>' : '') + tmZ;
  }
  var EV_ICON = {
    add24: 'ban', lfd_netblock: 'ban', manual_ban: 'ban', manual_change: 'sliders', promote: 'lock', temp24: 'clock', warnpfx: 'alert', warn16: 'alert', warn16t: 'alert',
    manual_allow: 'check', skip_wl: 'check', allow_viol: 'alert', part_open: 'sliders', under_ban: 'alert', fix_udp: 'sliders', provider: 'globe', svc_fail: 'alert', cloud_fail: 'alert', svcx_fail: 'alert', geo_fail: 'alert', ripe_fail: 'alert', net_fail: 'alert', own_fail: 'alert', cdn_fail: 'alert', bkl_fail: 'alert', imu_fail: 'alert', health_fail: 'alert', health_ok: 'check', limit_gone: 'alert', clean_temp: 'x', expire: 'hour', config: 'sliders', test_mail: 'inbox', test_slack: 'inbox', digest: 'inbox'
  };
  // olayın durumu: türüne göre; kısmi elle ban kısmi, süreli elle ban geçici (Aktif banlar'daki gibi), kaldırılan sağlayıcı banı nötr
  function evSt(e) { return e.type === 'health_fail' && e.s === 'bad' ? 'bad' : EV_ST[e.type] || 'n'; }   // banın türü rozetin yazısında (evName), renkte değil
  // rozetin yazısı banın türünü de söyler (renk zaten söylüyordu: kalıcı kırmızı, kısmi mavi, süreli yeşil; üçünde de yalnız "Elle ban"
  // yazınca renk tek başına okunmuyordu). Otomatik banlarla aynı adlandırma: Blok banı / Geçici blok banı
  function evName(e) {
    if (e.type === 'manual_ban') { var st = evSt(e); return t(st === 'part' ? 'ev_manual_ban_p' : st === 'temp' ? 'ev_manual_ban_t' : 'ev_manual_ban'); }
    // değişiklik katmana göre (1.19.11): geçici iznin süresi değişince "İzin değiştirildi" (layer allow; IPv4 ve IPv6 chttl). Kipi değişen
    // ban (mode) ve geçici banın süresi "Ban değiştirildi"
    if (e.type === 'manual_change' && e.layer === 'allow') return t('ev_manual_change_a');
    return t('ev_' + evKey(e));
  }
  // olayın sözlük anahtarı: otomatik ban / geçici ban / kalıcıya alma blok dışı birimde "_r" (aralık metinleri); geniş ağ bildirimi
  // "warnwid", blok bildirimi "warnb24" (lv yoksa genişlikten: sayaçtan gelen eski satır)
  function evKey(e) {
    if (!/^(add24|temp24|promote|warnpfx)$/.test(e.type)) return e.type;
    var u = uLv(e.cidr, e.lv);
    return e.type === 'warnpfx' ? (u === 'wid' ? 'warnwid' : u === 'b24' ? 'warnb24' : 'warnpfx') : u !== 'b24' ? e.type + '_r' : e.type;
  }
  function evPill(e) { return statePill(evSt(e), evName(e), evTip(evKey(e), e)); }
  function evIcon(e) { return [EV_ICON[e.type] || (/^manual_/.test(e.type) ? 'sliders' : 'list'), ST_ICO[evSt(e)] || 'n']; }
  /* Geçmiş sekmesi: eklentinin işleri · Ayarlar sekmesi (cfg): ayar değişiklikleri, test maili, özet */
  /* Geçmiş satırı TEK İŞLEV (KARARLAR 7, 1.16.30): Geçmiş ve Sağlayıcılar olay kartı aynı satırı çizer — yeni noktası, adres, rozet, Şu an,
     menü, açılır IP tablosu, telefonda saat metnin sonunda. Önce Sağlayıcılar kartı satırı elle kuruyordu (menü, IP listesi, yeni noktası yoktu).
     o.cfg: ayar geçmişi; o.seen: Şu an notu adresin yalnız en yeni satırında (çağıranın tek nesnesi) */
  function evRowHtml(e, i, o) {
    o = o || {}; o.seen = o.seen || {};
    // geniş kapsamanın (sağlayıcı / ülke / kiralık liste) ban altında ihlali aralık taşımaz, IP'leri ips'te: tek IP satırın adresi olur
    // (1.15.149; önce satır adressiz ve menüsüzdü — canlıda Oracle kiralık liste satırı)
    if (!e.cidr && e.type === 'under_ban' && e.ips && e.ips.length === 1 && e.ips[0].ip) e = Object.assign({}, e, { cidr: e.ips[0].ip });
    var key = 'e:' + e.t + ':' + e.type + ':' + (e.cidr || i);
    var open = UI.open[key], has = e.ips && e.ips.length;
    // bugünkü durum ve eylemler: kayıt eski olsa da öğenin şu anki hâline göre (not yalnız en yeni satırda)
    // "Şu an" alanı (nowChip) adresin en yeni satırında, olay rozetinin ardında kendi yerinde (Faz B)
    // IPv6 öğesi (V6b-3, 1.19.10): durum ve eylemler S.v6 satırlarından (v6Now / v6Items); IPv4 durum kaydı ve menüsü IPv6 bilmez
    var v6 = !o.cfg && /:/.test(e.cidr || '');
    var st = !o.cfg && e.cidr && !v6 ? itemState(e.cidr) : null, now = '';
    if (!o.cfg && e.cidr && !o.seen[e.cidr]) { o.seen[e.cidr] = 1; now = v6 ? nowChip(e.cidr, null, v6Now(e.cidr)) : nowChip(e.cidr, st); }
    var mitems = v6 ? v6Items(e.cidr) : st ? itemMenu(e.cidr, e, st) : null;
    var ic = evIcon(e);
    // zaman ve aç/kapa, başlık satırının sağında (rozetin yanında): ayrı sütun telefonda satırı bir satır uzatıyordu
    // telefonda (ag-ev-tm2) ayrıntının sonunda metin olarak: başlıkta sığmayınca tek başına satıra düşüyordu
    // aç/kapa işaretinin yeri her satırda ayrılır (IP listesi yoksa boş): tarih rakamları satırdan satıra kaymasın
    var tmi = stamp(e.t) + '<span class="ag-chev">' + (has ? (open ? '▾' : '▸') : '') + '</span>', tmt = ' title="' + esc(fmtDT(e.t)) + '"';
    var tm = '<span class="ag-ev-time"' + tmt + '>' + tmi + '</span>', tm2 = '<span class="ag-ev-tm2"' + tmt + '>' + tmi + '</span>';
    return '<div class="ag-item"><div class="ag-ev' + (has ? ' clickable" data-act="toggle" aria-expanded="' + !!open + '" data-key="' + esc(key) : '') + '">' +
      '<div class="ag-ev-ic ' + ic[1] + '">' + IC[ic[0]] + '</div>' +
      '<div class="ag-ev-b"><div class="ag-ev-t">' + newDot(evIn('new', e.type) ? e.t : 0) +
      // adres de IP kartını açsın (diğer tablolar gibi): tek IP kendisi, blok/ağ için ilk kayıtlı IP ya da ağın .1'i
      (e.cidr ? cidrLink(e.cidr) : '') + evPill(e) + now + tm + '</div>' +
      '<div class="ag-ev-d">' + evDetail(e, '', tm2) + '</div></div>' +
      '<div class="ag-ev-m">' + (mitems && mitems.length ? menu('hm:' + key, mitems) : '<span class="ag-ev-m0"></span>') + '</div></div>' +   // menüsüz (ya da öğesiz menülü) satırda yer tutucu: zaman sütunu kaymasın
      (open ? ipTable(e.ips, e.total, key) : '') + '</div>';
  }
  var CFG_TYPES = ['config', 'test_mail', 'test_slack', 'digest'];
  function cfgHay(e) {
    return (JSON.stringify(e) + ' ' + (e.changes || []).map(function (c) { var k = 'k_' + c.key; return DICT[LANG][k] ? t(k) : ''; }).join(' ')).toLowerCase();
  }
  function events(cfg) {
    var srch = !cfg && evqOn();   // arama sonucu (motorun bütün olay kaydında); ayar geçmişi panelde aranır (cfgHay)
    var MORE = srch ? EVQ.more : !!(EVL && EVMORE), BUSY = srch ? EVQ.busy : EVBUSY;
    var all = (srch ? EVQ.L : evList()).slice().reverse().filter(function (e) { return (CFG_TYPES.indexOf(e.type) >= 0) === !!cfg; });
    // "son ziyaretten beri": o zamandan beri olan bütün işler — bir banı gösterip kaldırılışını saklamasın
    function match(e, f) {
      if (/^ch:/.test(f)) return evCls(e).charAt(0) === f.slice(3) && e.t >= (UI.ew || 0);   // grafik toplamından gelen süzgeç
      return f === 'all' ? true : f === 'new' ? isNew(e.t) : f === 'health' ? evIn('health', e.type) : (EV_GROUP[f] || []).indexOf(e.type) >= 0;   // sorunlar: motorun EV_HEALTH_TYPES'ı
    }
    function cmatch(e, f) { return f === 'all' || e.type === f; }
    var list = all.filter(function (e) { return cfg ? cmatch(e, UI.cf) : match(e, UI.ef); });
    // KARARLAR 7 (1.16.29): ayar geçmişi de aranır — ayar kayıtları az ve panelde: ayar adı, okunur adı, eski / yeni değer, kim
    var cq = cfg ? String(LS('cev').q || '').trim().toLowerCase() : '';
    if (cq) list = list.filter(function (e) { return cfgHay(e).indexOf(cq) >= 0; });
    if (!cfg && /^ch:/.test(UI.ef)) {   // grafikle aynı tekilleştirme: tür + adres + gün bir kez (sayı grafiktekiyle aynı)
      var D0 = (S.daily || {}).start || 0, seenK = {};
      list = list.filter(function (e) { var k = evCls(e) + '|' + (e.cidr || '') + '|' + Math.floor((e.t - D0) / 86400); if (seenK[k]) return false; seenK[k] = 1; return true; });
    }
    // sayfalı (Genel bakış listeleri gibi 20'şer): "Daha fazla" listeyi uzatıp sayfayı aşağı itiyordu. Son sayfada olay kaydında daha
    // eski kayıt varsa "›" onu yükler
    var pk = cfg ? 'cp' : 'ep', EVP = pgSize(pk, 'full'), pages = Math.max(1, Math.ceil(list.length / EVP));
    if (UI[pk] > pages - 1 && !MORE) UI[pk] = pages - 1;
    var from = UI[pk] * EVP, shown = list.slice(from, from + EVP);
    // ayar geçmişinde de Geçmiş sekmesindeki filtreler: ayar değişiklikleri / test mailleri / haftalık özetler
    var chips = cfg ? '<div class="ag-chips">' + ['all'].concat(CFG_TYPES).map(function (f) {
      var n = all.filter(function (e) { return cmatch(e, f); }).length;
      if (!n && f !== 'all' && f !== UI.cf) return '';
      return '<button class="ag-chip' + (UI.cf === f ? ' on' : '') + '" data-act="cf" data-f="' + f + '">' + t('cf_' + f) + '<span class="ag-chip-n" title="' + esc(t('t_chipn')) + '">' + num(n) + '</span></button>';
    }).join('') + '</div>'
      : '<div class="ag-chips">' + (SEEN0 > 0 ? ['all', 'new'] : ['all']).concat(['bans', 'warn', 'skip', 'aviol', 'po', 'ub', 'manual', 'clean', 'health']).map(function (f) {
      var n = all.filter(function (e) { return match(e, f); }).length;
      if (!n && f !== 'all' && f !== UI.ef) return '';
      return '<button class="ag-chip' + (UI.ef === f ? ' on' : '') + '" data-act="ef" data-f="' + f + '">' + t('e_' + f) + '<span class="ag-chip-n" title="' + esc(t('t_chipn')) + '">' + num(n) + '</span></button>';
    }).join('') + (/^ch:/.test(UI.ef) ? chChip(list.length) : '') + '</div>';
    var seenC = {};
    // aynı dakikada art arda gelen aynı tür temizlik olayları (geçici ban silindi, eski blok, UDP 443) tek satır
    var GRP = ['clean_temp', 'expire', 'fix_udp'], comp = [];
    shown.forEach(function (e) {
      var last = comp[comp.length - 1];
      if (!cfg && last && GRP.indexOf(e.type) >= 0 && last[0].type === e.type && Math.floor(last[0].t / 60) === Math.floor(e.t / 60)) last.push(e);
      else comp.push([e]);
    });
    function ipOf(e) { return firstIp(e.cidr, e.ips); }
    function grpRow(g) {
      var e = g[0], key = 'eg:' + e.t + ':' + e.type, open = UI.open[key], ic = evIcon(e), cs = g.map(function (x) { return x.cidr || ''; }).filter(Boolean);
      return '<div class="ag-item"><div class="ag-ev clickable" data-act="toggle" aria-expanded="' + !!open + '" data-key="' + esc(key) + '">' +
        '<div class="ag-ev-ic ' + ic[1] + '">' + IC[ic[0]] + '</div><div class="ag-ev-b"><div class="ag-ev-t"><span class="ag-ev-n">' + esc(t('ev_grp_n', num(g.length))) + '</span>' +
        evPill(e) +
        '<span class="ag-ev-time" title="' + esc(fmtDT(e.t)) + '">' + stamp(e.t) + '<span class="ag-chev">' + (open ? '▾' : '▸') + '</span></span></div>' +
        '<div class="ag-ev-d"><span class="ag-mono">' + esc(cs.slice(0, 3).join(', ')) + '</span>' + (cs.length > 3 ? ' +' + num(cs.length - 3) : '') + ' · ' + evDetail(e, '',
        '<span class="ag-ev-tm2" title="' + esc(fmtDT(e.t)) + '">' + stamp(e.t) + '<span class="ag-chev">' + (open ? '▾' : '▸') + '</span></span>', true) + '</div></div>' +
        '<div class="ag-ev-m"><span class="ag-ev-m0"></span></div></div>' +
        (open ? '<div class="ag-grp-l">' + g.map(function (x) {
          if (!x.cidr) return '';
          var x6 = /:/.test(x.cidr), st = x6 ? null : itemState(x.cidr), mi = x6 ? v6Items(x.cidr) : st ? itemMenu(x.cidr, x, st) : null;   // tek olay satırıyla aynı: Şu an + öğenin menüsü (KARARLAR 7; IPv6 S.v6'dan)
          return '<div class="ag-grp-r">' + cidrLink(x.cidr) + ((x6 ? nowChip(x.cidr, null, v6Now(x.cidr)) : nowChip(x.cidr, st)) || '') + (mi && mi.length ? menu('hg:' + key + ':' + x.cidr, mi) : '') + '</div>';
        }).join('') + '</div>' : '') + '</div>';
    }
    if (!cfg) nowFetch([].concat.apply([], comp.map(function (g) {
      return g.length === 1 ? [g[0].cidr] : UI.open['eg:' + g[0].t + ':' + g[0].type] ? g.map(function (x) { return x.cidr || ''; }) : [];
    })));
    var rows = comp.map(function (g, i) { return g.length > 1 ? grpRow(g) : evRow(g[0], i); }).join('');
    function evRow(e, i) { return evRowHtml(e, i, { cfg: cfg, seen: seenC }); }   // satır tek işlevde (Sağlayıcılar olay kartı da)
    var hasNext = from + EVP < list.length || MORE;
    var more = UI[pk] > 0 || hasNext || list.length > PG_OPT[0] ? pagerHtml('evpage', pk, from, shown.length, list.length, UI[pk] > 0, hasNext && !BUSY, MORE, BUSY, EVP) : '';
    // arama kutusu: öteki listelerle aynı kural (liste bir sayfadan uzunsa ya da arama sürüyorsa)
    var sbox = !cfg ? (evList().length > EVP || evqQ() ? ltSearch('ev', t('ev_search')) : '') : (all.length > EVP || cq ? ltSearch('cev', t('cfg_search')) : '');
    var qErr = srch && EVQ.err ? EVQ.err : '';
    return '<section class="ag-card" id="' + (cfg ? 'ag-cfglog' : 'ag-events') + '"><div class="ag-card-h"><h2>' + (cfg ? IC.sliders + t('s_cfglog') : IC.list + t('s_events')) + '</h2>' +
      (chips || sbox ? '<div class="ag-tools">' + chips + sbox + '</div>' : '') + '</div>' +
      // olay kaydı okunamadıysa liste yalnız durum çıktısındaki son olaylardan: eksik olabileceği söylenir
      (EVERR || qErr ? '<div class="ag-oldbar ag-svcfail">' + IC.alert + '<span>' + esc(qErr ? t('ev_q_err', qErr) : t('ev_err', EVERR)) + '</span></div>' : '') +
      '<div class="ag-card-b">' + (rows || (srch && BUSY ? '<div class="ag-empty ag-empty-sm">' + esc(t('ev_searching')) + '</div>' :
        empty('inbox', all.length || srch ? t('no_match') : t(cfg ? 'no_cfglog' : 'no_events')))) + '</div>' + more + '</section>';
  }

  function recentGet() { try { var r = JSON.parse(localStorage.getItem('ag-recent') || '[]'); return Array.isArray(r) ? r : []; } catch (e) { return []; } }
  function recentAdd(ip) {
    try { var r = recentGet().filter(function (x) { return x !== ip; }); r.unshift(ip); localStorage.setItem('ag-recent', JSON.stringify(r.slice(0, 5))); } catch (e) { /* tarayıcı depolaması kapalı */ }
  }
  function lookupCard() {
    var rec = recentGet();
    return '<section class="ag-card ag-lkcard"><div class="ag-card-h"><h2>' + IC.search + t('s_lookup') + '</h2></div>' +
      '<div class="ag-lookup"><form id="ag-lk"><input class="ag-input ag-mono" id="ag-lk-ip" inputmode="url" autocomplete="off" value="' + esc(UI.lk || '') + '" placeholder="' + esc(t('lookup_ph')) + '">' +
      '<button class="ag-btn ag-btn-primary" type="submit">' + t('lookup_btn') + '</button></form>' +
      (rec.length ? '<div class="ag-recent"><span>' + t('lk_recent') + '</span>' + rec.map(function (ip) { return '<button class="ag-rc" data-ip="' + esc(ip) + '">' + esc(ip) + '</button>'; }).join('') + '</div>'
        : '<p>' + t('lookup_hint') + '</p>') + '</div></section>';
  }

  /* En çok engellenen sağlayıcılar: üç sekme — CSF / csf.deny'deki diğer bloklar / Imunify */
  /* Sağlayıcı satırı tek bileşen (En çok engellenen sağlayıcılar, Banlı sağlayıcılar): sahip, varsa oran çubuğu, alt satırlar, varsa
     eylem. Sıra numarası yok (1.15.87): sıralama başlıkta ve satır sırasında belli; numara dar sütunda adı 30 px kısaltıyor, iki kartın
     satırları farklı hizada başlıyordu. Banlı sağlayıcılar önce kendi kopyasıyla çiziliyordu. w == null: çubuk yok. Eylem: Sağlayıcılar sekmesinin
     sıralamasında düzenleyicinin Banla… düğmesi, öteki yerlerde öğenin menüsü (asnItems; mk menünün anahtar öneki) */
  function asnRow(i, a, w, sub, w2, mk) {   // mk: menünün anahtar öneki (sayfada aynı AS iki listede olabilir)
    var name = shortName(a.name);
    return '<div class="ag-asn-r"><div class="ag-asn-m">' +
      '<div class="ag-asn-t">' + ownerHtml({ asn: a.asn, cc: asnCc(a.asn, a.cc), name: a.name, label: a.name }, undefined, false, true) + '</div>' +
      (w == null ? '' : '<div class="ag-asn-b" title="' + esc(t(UI.at === 'blk' ? 'asn_bar_blk' : UI.at === 'im' ? 'asn_bar_im' : 'asn_bar_atk')) + '"><i style="width:' + w + '%"></i>' + (w2 ? '<i class="o" style="width:' + w2 + '%"></i>' : '') + '</div>') + '<div class="ag-sub">' + sub + '</div></div>' +
      (!a.asn ? '' : ASN_ROW_ACT && !mk ? asnAddBtn('AS' + a.asn) : menu((mk || 'at:' + UI.at) + ':' + a.asn, asnItems(a.asn, a.name))) + '</div>';
  }
  var ASN_ROW_ACT = false;      // Sağlayıcılar sekmesinde sağlayıcı satırlarına "Banla…" düğmesi
  function asnAddBtn(a) {
    var inl = CFG && (',' + String(cv('ASN_LIST') || '') + ',').indexOf(',' + a + ',') >= 0 && String(cv('ASN_BAN')) === '1';
    var saved = CFG && (',' + String(CFG.values.ASN_LIST || '') + ',').indexOf(',' + a + ',') >= 0 && String(CFG.values.ASN_BAN) === '1';
    return inl ? statePill('perm', t(saved ? 'pv_inlist2' : 'pv_inlist_u'), t(saved ? 'pv_inlist_h' : 'pv_inlist_uh'), 'ag-asn-act')
      : '<button class="ag-btn ag-btn-sm ag-btn-danger ag-asn-act" data-act="asnadd" data-v="' + esc(a) + '" title="' + esc(t('pv_add_h')) + '">' + esc(t('pv_add')) + '</button>';
  }
  /* LİSTE DÜZENİ TEK BİLEŞEN (1.15.164, kullanıcı kararı 2026-11-28): uzun her liste aynı sayfa çubuğuyla (ltPage → pagerHtml 'lpage');
     arama gereken listede aynı arama kutusu (ltSearch, ltFind), sıralama gereken listede aynı başlık düğmesi (ltTh) ve dar ekran seçimi
     (ltSel). Durum UI.L[ad] = { q, s, d, p }; liste gövdesi #ag-lb-<ad>, sayı rozeti #ag-lc-<ad> (aramada yalnız onlar yeniden çizilir,
     kutu odağını kaybetmez; LT_BODY / LT_CNT). Önce iki ayrı yöntem vardı: sayfa düğmeleri (Aktif aralık banları, İzlenenler) ve
     "Daha fazla / Hepsini göster / Daralt" (Kontrol edilecekler, Susturulanlar, sağlayıcı listeleri, kart içi listeler); arama ve sıralama
     yalnız Aktif aralık banlarında, kendi kopyasıyla. Sayfa boyu listenin yerine göre (yan sütun kartı kısa), çubuk ve davranış aynı. */
  var LT_BODY = {}, LT_CNT = {};
  var LT_DEF = { g: ['added', -1], p: ['left', 1], rv: ['rk', -1] };   // sıralanan listelerin ilk sıralaması (durum hangi yoldan oluşursa oluşsun)
  function LS(id) { UI.L = UI.L || {}; var d = LT_DEF[id] || ['', -1]; return UI.L[id] || (UI.L[id] = { q: '', s: d[0], d: d[1], p: 0 }); }
  function ltFind(id, list, hay) {
    var q = String(LS(id).q || '').trim().toLowerCase();
    return q ? list.filter(function (x) { return String(hay(x) || '').toLowerCase().indexOf(q) >= 0; }) : list;
  }
  function ltCmp(x, y, d) {
    // metin anahtarı Türkçe harf sırasıyla (ç ı ö ş ü yerlerinde; kod noktası sırası onları z'den sonraya atıyordu)
    if (typeof x === 'string' && typeof y === 'string') return x.localeCompare(y, 'tr') * d;
    return x < y ? -d : x > y ? d : 0;
  }
  function ltSort(id, list, keys) {
    var st = LS(id), f = keys[st.s];
    return f ? list.slice().sort(function (a, b) { return ltCmp(f(a), f(b), st.d); }) : list;
  }
  // iki ayrı sıralanmış listeyi aynı sıralamayla birleştirir (IPv6 satırları, V6b-1 1.19.8: IPv4 listesine karışmadan aynı listede).
  // ka / kb iki listenin anahtarları; sep anahtarında (adres) ya da anahtarı olmayan sıralamada B listesi A'nın arkasında
  function ltMerge(id, A, B, ka, kb, sep) {
    var st = LS(id), fa = ka[st.s], fb = kb[st.s], out = [], i = 0, j = 0;
    if (!B.length) return A;
    if (!fa || !fb || st.s === sep) return A.concat(B);
    while (i < A.length && j < B.length) out.push(ltCmp(fa(A[i]), fb(B[j]), st.d) <= 0 ? A[i++] : B[j++]);
    return out.concat(A.slice(i), B.slice(j));
  }
  function ltPage(id, list, role) {   // role: full | main | side | card (PG_DEF); boy pgSize'dan
    var st = LS(id), n = pgSize(id, role), pages = Math.max(1, Math.ceil(list.length / n));
    if (st.p >= pages) st.p = pages - 1;
    if (st.p < 0) st.p = 0;
    var from = st.p * n, shown = list.slice(from, from + n);
    // sayfa çubuğu liste en küçük boydan uzunsa (tek sayfaya sığsa da: boy seçimi geri alınabilsin)
    return { shown: shown, from: from, n: n, pager: list.length > PG_OPT[0] ? pagerHtml('lpage', id, from, shown.length, list.length, st.p > 0, st.p < pages - 1, false, false, n) : '' };
  }
  function ltGo(id, listFn, match, role) {   // satıra git: aramayı temizler, o satırın sayfasını açar (listFn arama temizlendikten sonra)
    var st = LS(id), i; st.q = ''; i = listFn().findIndex(match); if (i >= 0) st.p = Math.floor(i / pgSize(id, role));
  }
  function ltTh(id, key, label, cls, d0, tip) {   // sıralanabilir başlık; d0: ilk tıklamada yön (-1 büyükten küçüğe); tip: başlığın ipucu
    var st = LS(id), on = st.s === key;
    return '<button class="ag-th' + (on ? ' on' : '') + (cls ? ' ' + cls : '') + '"' + (tip ? ' title="' + esc(tip) + '"' : '') + ' data-act="lsort" data-k="' + esc(id) + '" data-s="' + esc(key) + '" data-d0="' + (d0 || 1) + '"><span class="ag-th-l">' + esc(label) + '</span>' +
      '<span class="ag-sort">' + (on ? (st.d > 0 ? '↑' : '↓') : '') + '</span></button>';
  }
  function ltSearch(id, ph) {
    return '<input class="ag-input ag-gq ag-lq" type="search" data-l="' + esc(id) + '" placeholder="' + esc(ph) + '" aria-label="' + esc(ph) + '" value="' + esc(LS(id).q) + '">';
  }
  function ltSel(id, opts) {   // dar ekranda başlık gizli: aynı sıralamalar bu seçimde. opts: [[anahtar, yön, etiket]]
    var st = LS(id), cur = st.s + ':' + st.d;
    return '<select class="ag-input ag-msort ag-lsel" data-l="' + esc(id) + '" aria-label="' + esc(t('sort_by')) + '">' + opts.map(function (o) {
      var v = o[0] + ':' + o[1];
      return '<option value="' + v + '"' + (v === cur ? ' selected' : '') + '>' + esc(t('sort_by') + ': ' + o[2]) + '</option>';
    }).join('') + '</select>';
  }
  function ltCount(n, total) { return n === total ? num(n) : num(n) + ' / ' + num(total); }
  /* Sayfa çubuğu tek bileşen (Aktif banlar, İzlenenler, Geçmiş, ayar geçmişi): "1–20 / 1.234" sayıları num() ile. Önce üç kopyaydı;
     yalnız Geçmiş'inki sayıları biçimliyordu (1234 ↔ 1.234). more: toplam henüz tam yüklenmedi ("+"), busy: yükleniyor */
  // kart başlığındaki sayı rozeti tek bileşen; sayı çağıranda num() ile biçimli metin (önce üç kartta ham sayıydı: 1234 ↔ 1.234)
  function countBadge(text, cls, id) { return '<span class="ag-count' + (cls ? ' ' + cls : '') + '"' + (id ? ' id="' + id + '"' : '') + '>' + esc(text) + '</span>'; }
  function pagerHtml(act, k, from, n, total, hasPrev, hasNext, more, busy, size) {
    var dk = k ? ' data-k="' + esc(k) + '"' : '';
    // sayfa boyu seçimi (size verilen listelerde): seçili boy vurgulu; tarayıcıda liste başına hatırlanır (pgsize)
    var sz = size ? '<span class="ag-pg-sz" title="' + esc(t('pg_size_h')) + '">' + esc(t('pg_size')) + PG_OPT.map(function (o) {
      return '<button class="ag-pg-n' + (o === size ? ' on' : '') + '" data-act="pgsize" data-k="' + esc(k) + '" data-n="' + o + '"' + (o === size ? ' aria-pressed="true"' : '') + '>' + o + '</button>'; }).join('') + '</span>' : '';
    var one = size && total <= size && !hasPrev && !hasNext;   // tek sayfa: yalnız boy seçimi (sayı ve oklar yok)
    return '<div class="ag-pager">' + sz + (one ? '' : '<span>' + esc(busy ? t('ev_loading') : t(more ? 'of_n_more' : 'of_n', num(total ? from + 1 : 0), num(from + n), num(total))) + '</span>' +
      '<button class="ag-iconbtn" data-act="' + act + '"' + dk + ' data-d="-1"' + (hasPrev ? '' : ' disabled') + ' aria-label="' + esc(t('pg_prev')) + '">‹</button>' +
      '<button class="ag-iconbtn" data-act="' + act + '"' + dk + ' data-d="1"' + (hasNext ? '' : ' disabled') + ' aria-label="' + esc(t('pg_next')) + '">›</button>') + '</div>';
  }
  function pct(v, max) { return v ? Math.max(4, Math.round(v * 100 / Math.max(1, max))) : 0; }
  function asnAttack(P) {          // sıralama: kendi grup banlarımız + tekiller (saldırı kanıtı)
    var list = S.asn_top || [], max = 0, WHY = {};
    evList().forEach(function (e) {   // ASN → sebep sayıları (Imunify sekmesindeki gibi sebep görünsün)
      if (!e.asn || !e.ips) return;
      var c = WHY[e.asn] || (WHY[e.asn] = {});
      e.ips.forEach(function (i) { var w = whyText(i.why); if (w) c[w] = (c[w] || 0) + 1; });
    });
    function topWhy(asn) { var c = WHY[asn] || {}, b = ''; Object.keys(c).forEach(function (w) { if (!b || c[w] > c[b]) b = w; }); return b; }
    function wt(a) { return a.w != null ? +a.w : a.groups * 4 + a.singles; }   // motorun sıralama ağırlığı (elle konan blok banı ağırlık almaz)
    list.forEach(function (a) { max = Math.max(max, wt(a) + (a.blocks || 0) * 4); });
    return P.shown.map(function (a, i) { i += P.from;   // sıra numarası sayfadan bağımsız
      var name = String(a.name || '').replace(/,\s*[A-Z]{2}$/, ''), L = [];
      // her bilgi kendi satırında: ban sayısı ve son saldırı / saldırılan servisler / sayılmayanlar
      var head = [];
      if (a.singles) head.push('<b>' + esc(t('p_t2', num(a.singles))) + '</b>');
      if (a.groups) head.push('<b>' + esc(t('p_g2', num(a.groups))) + '</b>');
      L.push(head.join(', ') + (a.last > 0 ? ' <span class="ag-muted">· ' + esc(t('p_last2', rel(a.last))) + '</span>' : ''));
      if (a.svc) L.push('<span' + (/(^|,)repeat:/.test(a.svc) ? ' title="' + esc(t('p_svc_h')) + '"' : '') + '>' + esc(t('p_svc', svcList(a.svc))) + '</span>');
      if (a.cloud) L.push('<span class="ag-muted" title="' + esc(t('p_cl_h')) + '">' + esc(t('p_cl3', num(a.cloud), a.cs ? clName(a.cs) : t('pv_lay_cl'))) + '</span>');
      if (a.blocks) L.push('<span class="ag-muted" title="' + esc(t('p_b_h')) + '">' + esc(t('p_b2', num(a.blocks))) + '</span>');
      var tw = topWhy(String(a.asn)) || (a.why ? whyText(a.why) : '');
      var whyl = '<div class="ag-asn-w" title="' + esc(tw || t('asn_why0_h')) + '">' + esc(tw ? t('asn_why', tw) : t('asn_why0')) + '</div>';
      // Öneri: en az 5 kendi grup banı (≥15 saldırgan, 5 ayrı blok) ve CC_DENY'de değilse.
      // port listesiyle banlı sağlayıcı: sıralamada yalnız açık servislere saldırı sürdüğü için var
      // ŞU AN (Faz B, asnNow → nowHtml): sağlayıcının bugünkü hâli her satırda aynı çip; bulgu (açık servislere ihlal) ayrı satırda.
      // Önce yalnız port listesiyle banlıda "Web banlı; açık servislere ihlal sürüyor" rozeti (durum ve bulgu bir arada)
      var ab = asnBan(a.asn);
      var tail = '<div>' + asnNow(a.asn) + '</div>' + (ab && (ab.how === 'ports' || ab.how === 'exc') ? '<div class="ag-muted" title="' + esc(t('asn_pban_h')) + '">' + esc(t('asn_pban')) + '</div>'
        : !ab && a.groups >= 5 ? '<div><button class="ag-link" data-act="asnhint" data-asn="' + esc(a.asn) + '" data-name="' + esc(name) + '" data-g="' + num(a.groups) + '" title="' + esc(t('asn_hint_h')) + '">' + t('asn_hint') + '</button></div>' : '');
      return asnRow(i, a, pct(wt(a), max), '<div class="ag-asn-ls">' + L.map(function (x) { return '<div>' + x + '</div>'; }).join('') + '</div>' + tail + whyl, a.blocks ? pct(a.blocks * 4, max) : 0);
    }).join('');
  }
  function asnBlocks(P) {          // csf.deny'deki başka kaynaklı aralıklar
    var list = S.blocks_top || [], max = 0;
    list.forEach(function (a) { max = Math.max(max, a.blocks); });
    return P.shown.map(function (a, i) { i += P.from;
      var parts = [t('p_bn', num(a.blocks))];
      if (a.groups) parts.push('<span class="ag-muted">' + t('p_g', num(a.groups)) + '</span>');
      if (a.singles) parts.push('<span class="ag-muted">' + t('p_t', num(a.singles)) + '</span>');
      return asnRow(i, a, pct(a.blocks, max), parts.join(' · ') + '<div>' + asnNow(a.asn) + '</div>');   // Faz B: önce yalnız banlıda "CSF'te zaten banlı" rozeti
    }).join('');
  }
  function imReason(k) { var v = t('imr_' + k); return v === 'imr_' + k ? t('imr_other', k) : v; }   // Imunify360 sebep kodu → açıklama
  function asnImunify(P) {         // Imunify360'ın bu sunucudaki kendi kara listesi
    var im = S.imunify || {}, list = im.top || [], max = 0;
    list.forEach(function (a) { max = Math.max(max, a.count); });
    return P.shown.map(function (a, i) { i += P.from;
      var rs = (a.reasons || []).map(function (r) { return '<span class="ag-reason" title="' + esc(imReason(r[0]) + ' · ' + t('im_rsn_n', num(r[1]))) + '">' + esc(r[0]) + ' <b>' + num(r[1]) + '</b></span>'; }).join('');
      return asnRow(i, a, pct(a.count, max), '<b class="ag-imc">' + t('im_n', num(a.count)) + '</b>' + (rs ? '<span class="ag-reasons">' + rs + '</span>' : '') + '<div>' + asnNow(a.asn) + '</div>');
    }).join('');
  }
  function topAsn() {
    var im = S.imunify || {}, tabs = [['atk', t('at_atk')], ['blk', t('at_blk')]];
    if (im.present) tabs.push(['im', t('at_im')]);       // banlılar sıralamaya girmez: ayrı kart (bannedAsn)
    if (!tabs.some(function (x) { return x[0] === UI.at; })) UI.at = 'atk';
    var chips = '<div class="ag-chips ag-chips-full">' + tabs.map(function (x) {
      return '<button class="ag-chip' + (UI.at === x[0] ? ' on' : '') + '" data-act="at" data-t="' + x[0] + '">' + esc(x[1]) + (x[2] ? '<span class="ag-chip-n" title="' + esc(t('t_chipn')) + '">' + num(x[2]) + '</span>' : '') + '</button>';
    }).join('') + '</div>';
    var hint = UI.at === 'blk' ? t('blk_h') : UI.at === 'im' ? t('im_h', num(im.total || 0), num(im.known || 0)) + (im.t > 0 ? ' ' + t('im_age', rel(im.t)) : '') : t('s_asn_h', num(Object.keys(S.owners || {}).length));
    var nAll = (UI.at === 'blk' ? S.blocks_top : UI.at === 'im' ? im.top : S.asn_top) || [];
    // arama yalnız Sağlayıcılar sekmesinde (bütün liste sayfalı); Genel bakış'ta kısa sıralama (5'er sayfa, aramasız)
    var pv = ASN_ROW_ACT, at = UI.at;
    function hay(a) { return 'AS' + a.asn + ' ' + (a.name || '') + ' ' + (a.cc || ''); }
    function list() { return pv ? ltFind('asn', nAll, hay) : nAll; }
    function rows() {
      var keep = ASN_ROW_ACT; ASN_ROW_ACT = pv;    // arama kutusundan yeniden çizimde de sekmenin satır eylemleri
      var L = list(), P = ltPage('asn:' + at + (pv ? ':pv' : ''), L, pv ? 'main' : 'side');
      var b = at === 'blk' ? asnBlocks(P) : at === 'im' ? asnImunify(P) : asnAttack(P);
      ASN_ROW_ACT = keep;
      if (!b) b = '<div class="ag-empty ag-empty-sm">' + (nAll.length ? t('no_match') : at === 'blk' ? t('blk_empty') : at === 'im' ? (im.total ? t('asn_filling') : t('im_empty')) :
        (S.config.lookup ? t('asn_filling') : t('asn_nolookup'))) + '</div>';
      return b + P.pager;
    }
    var tabLink = pv ? '' : '<button class="ag-link" data-act="tab" data-tab="prov">' + esc(t('pv_open_tab')) + '</button>';
    if (pv) { hint = esc(t('pv_top_h')) + ' ' + hint; LT_BODY.asn = rows; LT_CNT.asn = function () { return ltCount(list().length, nAll.length); }; }
    return '<section class="ag-card"><div class="ag-card-h"><h2>' + IC.globe + t('s_asn') + '</h2>' + countBadge(pv ? LT_CNT.asn() : num(nAll.length), '', pv ? 'ag-lc-asn' : '') + tabLink + chips +
      (pv && nAll.length > pgSize('asn:' + at + ':pv', 'main') ? '<div class="ag-tools">' + ltSearch('asn', t('asn_search')) + '</div>' : '') +
      // Sağlayıcılar'da uzun açıklama; Genel bakış'ta tek satır (sekmenin ne gösterdiği)
      '<span class="ag-hint" style="width:100%">' + (pv ? hint : esc(t('at_' + at + '_s'))) + '</span></div><div class="ag-card-b"' + (pv ? ' id="ag-lb-asn"' : '') + '>' + rows() + '</div></section>';
  }
  // Banlı sağlayıcılar: sağlayıcı banında ya da bütün banları bir kiralık sunucu listesinde kalanlar — sıralama değil, şu anki
  // durum (nasıl kapalı, CSF kümeyi yükledi mi); o yüzden sıralama kartının sekmesi değil, kendi kartı. Banlı yoksa kart yok.
  function bannedAsn() {
    var BN = S.asn_banned || [];
    if (!BN.length) return '';
    var BP = ltPage('asn:ban', BN, 'side');
    var body = BP.shown.map(function (b, i) { i += BP.from;
      var ai = asnInfo(b.asn, b.name), nm = ownName(ai.name);
      // Şu an çipi (sağlayıcı listelerinin hepsinde aynı, asnNow) + kural düz yazı (Aktif aralık banlarının satırı gibi); kuralın açıklaması ipucunda
      var rl = b.how === 'cloud' ? '' : cpText(b.how, b.tcp, b.udp);      // sağlayıcının kendi kuralı (motorun uyguladığı)
      var how = asnNow(b.asn) + (rl ? ' <span class="ag-rule-t" title="' + esc(t('asc_ban_h')) + '">' + esc(rl) + '</span>' : '');
      // kuralının kapatmadığı servislere bu sağlayıcıdan gelen ihlaller: not ilgili satırda, eylem satırın menüsünde (Kuralı değiştir)
      var gn = b.how !== 'all' && b.how !== 'cloud' ? asnGapNote(asnGap('AS' + b.asn, asnPol(b.asn)), 'ag-warn-t') : '';
      var ld = b.how === 'cloud' ? '' : b.n === 0 ? ' · <span class="ag-warn-t" title="' + esc(t('pv_card_nodata')) + '">' + esc(t('pv_set_0')) + '</span>' : b.n > 0 ? ' · ' + esc(t('pv_set_n', num(b.n))) : '';
      // sıralama kartıyla aynı satır bileşeni (asnRow): çubuk yok (bu bir sıralama değil), "listede" rozeti yok (zaten banlı)
      return asnRow(i, { asn: b.asn, cc: ai.cc, name: ai.name || nm }, null, how + ld + gn, 0, 'ab');
    }).join('') + BP.pager;
    var tabLink = ASN_ROW_ACT ? '' : '<button class="ag-link" data-act="tab" data-tab="prov">' + esc(t('pv_open_tab')) + '</button>';
    return '<section class="ag-card"><div class="ag-card-h"><h2>' + IC.globe + t('s_asn_ban') + '</h2>' + countBadge(num(BN.length)) + tabLink +
      '<span class="ag-hint" style="width:100%">' + esc(t('ban_h')) + '</span></div><div class="ag-card-b">' + body + '</div></section>';
  }

  /* İzlenenler: bir kez geçici banlanmış /24'ler; grup tablosuyla aynı biçimde, sayfalı */
  // izlenen birim: blok (/24; anahtar önek "a.b.c") ya da otomatik geçici banlanmış aralık (anahtar CIDR; 1.16.5). pKey = eylemlerin hedefi
  function pCidr(p) { return p.cidr || p.prefix + '.0/24'; }
  function pKey(p) { return p.prefix || p.cidr; }
  // İZLEME KURALI — TEK CÜMLE, her birimde (blok dahil; 1.16.8): satır onu en son otomatik geçici banlayan hücreyi taşır (lv, path, rep, dnd,
  // auto, k). Önce blokta ayrı işlev (watchRule) üç yolun sabit koşullarını yazıyordu
  function watchRuleR(p) {
    if (!p || !p.lv || !p.path) return t('wr_rng0');
    var nm = t('rl_' + String(p.lv).toUpperCase()) + ' · ' + t('rp_' + String(p.path).toUpperCase());
    if (!p.auto) return t('wr_rng_off', nm);
    return +p.rep > 0 ? t('wr_rng_n', nm, num(p.rep), p.dnd ? t('sm_dnd') : '', num(p.k || 0)) : t('wr_rng_never', nm);
  }
  function pOf(c) { return (S.pending || []).filter(function (o) { return pCidr(o) === c; })[0] || null; }
  var P_SORT = { left: function (p) { return p.days_left; }, since: function (p) { return p.since || 0; },
                 now: function (p) { var g = (itemState(pCidr(p)) || {}).g; return g ? (KIND_ORD[g.kind] || 9) : 10; },   // banlı önce, banlı olmayan sonda
                 cidr: function (p) { return ipNum(pCidr(p).split('/')[0]); }, owner: function (p) { return ownKey(pCidr(p), evIps(pCidr(p))); } };
  function pendingSorted() { return ltSort('p', ltFind('p', S.pending, function (p) { return ownHay(pCidr(p), evIps(pCidr(p))); }), P_SORT); }
  function pendingCount() { return ltCount(pendingSorted().length, S.pending.length); }
  function pendingRows() {
    var list = pendingSorted();
    if (!list.length) return S.pending.length ? empty('inbox', t('no_match')) : empty('check', t('no_pending'));
    var PP = ltPage('p', list, 'main'), shown = PP.shown;
    var rows = shown.map(function (p) {
      var cidr = pCidr(p), ev = (OWNERS[cidr] || {}).ev, o = ownerOf(cidr, ev && ev.ips), key = 'p:' + cidr, open = UI.open[key];
      // neden izleniyor: geçici blok banının IP'leri ve sebepleri (olay kaydından)
      var pitems = ev && ev.ips && ev.ips.length ? [MI.toggle(key, open)] : [];
      var left = Math.max(0, p.days_left), ret = p.w || S.config.retention || 180, pct = Math.max(0, Math.min(100, left * 100 / ret));
      var urg = left < 30 ? ' warn' : '';   // izleme bitiyor: dikkat (amber); kırmızı yalnız engel, koyu turuncu ciddi sorun
      var first = firstIp(cidr, ev && ev.ips);
      return '<div class="ag-item" data-row="' + esc(cidr) + '"><div class="ag-tr ag-tr-p">' +
        '<div class="ag-td ag-td-stack">' + newDot(p.since) + cidrLink(cidr) + '</div>' +
        // ŞU AN sütunu (Faz B, nowChip): geçici blok banı kalan süresiyle, kapsayan geniş ban, ya da banlı değil. Önce adresin altında
        // "geçici ban · 5 sa kaldı" yazısı ve kapsayan etiketi. "izleniyor" eki yok (liste zaten izlenenler)
        '<div class="ag-td ag-td-now">' + (nowChip(cidr, Object.assign({}, itemState(cidr) || {}, { p: null })) || '<span class="ag-muted">—</span>') + '</div>' +
        '<div class="ag-td ag-td-own">' + ownerHtml(o) + '</div>' +
        // telefonda başlık satırı yok: başlangıç kendi satırında, etiketiyle (1.16.55; önce kalan günün yanındaydı, sığmayınca solu kesiliyordu)
        '<div class="ag-td ag-when ag-td-since">' + (p.since ? '<span class="ag-mob">' + esc(t('col_since')) + ' </span>' : '') + esc(dayStr(p.since)) + '</div>' +
        '<div class="ag-td ag-td-left"><div class="ag-left' + urg + '"><div class="ag-days"><i style="width:' + pct + '%"></i></div><span>' + (left > 0 ? '<span class="ag-dsk">' + esc(t('c_days', num(left))) + '</span><span class="ag-mob">' + esc(t('left_short', t('c_days', num(left)))) + '</span>' : t('c_days0')) + '</span></div></div>' +   // "0 gün" bitmiş gibi okunuyordu
        '<div class="ag-td ag-td-act">' + menu('pm:' + pKey(p), pitems.concat(objActs(itemState(cidr)), [MI.ipcard(first)])) + '</div></div>' +
        (open && ev ? ipTable(ev.ips, ev.total, key) : '') + '</div>';
    }).join('');
    nowFetch(shown.map(pCidr));   // tek durum kaydı (durum çıktısında yoksa)
    return '<div class="ag-thead ag-tr-p">' + ltTh('p', 'cidr', t('col_unit')) + ltTh('p', 'now', t('col_now'), 'ag-td-now') + ltTh('p', 'owner', t('col_owner')) +
      ltTh('p', 'since', t('col_since'), 'ag-td-since', -1) + ltTh('p', 'left', t('col_left'), 'ag-th-r') + '<span></span></div>' + rows + PP.pager;
  }
  function pending() {
    LT_BODY.p = pendingRows; LT_CNT.p = pendingCount;
    // arama ve sıralama yalnız liste bir sayfadan uzunsa (kısa listede boş araç çubuğu kalabalık)
    var tools = S.pending.length > pgSize('p', 'main') ? '<div class="ag-tools">' + ltSearch('p', t('g_search')) +
      ltSel('p', [['left', 1, t('col_left') + ' ↑'], ['since', -1, t('col_since') + ' ↓'], ['cidr', 1, t('col_unit')], ['now', 1, t('col_now')], ['owner', 1, t('col_owner')]]) + '</div>' : '';
    return '<section class="ag-card"><div class="ag-card-h"><h2>' + IC.hour + t('s_pending') + '</h2>' + countBadge(pendingCount(), '', 'ag-lc-p') + tools +
      '<span class="ag-hint" style="width:100%">' + esc(t('s_pending_h')) + '</span></div>' +
      '<div class="ag-card-b ag-tbl" id="ag-lb-p">' + pendingRows() + '</div></section>';
  }

  var IGN_SORT = { cidr: function (g) { return ipNum(g.cidr); }, until: function (g) { return String(g.until || ''); } };
  var ALW_SORT = { cidr: function (g) { return ipNum(g.ip); }, until: function (g) { return g.k === 'temp' ? (g.left || 0) : 1e12; } };   // süresiz en sonda
  function ignored() {
    if (!S.ignored.length) return '';
    // kart dar sütunda: satır başına iki satır (aralık ····· Yoksaymayı kaldır / bitiş · yoksayan); dört sütunlu düzen
    // kartın dışına taşıp düğmeyi gizliyordu
    // KARARLAR 7 (1.16.28): öteki listelerle aynı bileşen — arama (bir sayfadan uzunsa), sıralanır başlık; önce yalnız sayfalıydı
    function body() {
    var L = ltSort('ign', ltFind('ign', S.ignored, function (g) { return ownHay(/\//.test(g.cidr) ? g.cidr : g.cidr + '/32') + ' ' + (g.by || ''); }), IGN_SORT);
    if (!L.length) return empty('inbox', t('no_match'));
    var IP = ltPage('ign', L, 'side');
    var rows = IP.shown.map(function (g) {   // uzun listede 10'ar sayfa
      var until = ignUntil(g);
      // işlemler ⋯ menüsünde (öteki kartlarla aynı): iki düğme dar sütuna sığmıyordu. Öğeler öğenin menüsüyle aynı (objItems)
      var items = objItems(g.cidr);
      return '<div class="ag-item" data-row="' + esc(g.cidr) + '"><div class="ag-tr ag-tr-i"><div class="ag-td ag-td-main">' + cidrLink(g.cidr) +
        '</div>' +
        '<div class="ag-td ag-td-until"><span title="' + esc(t('col_until')) + '">' + esc(until) + '</span> · <span title="' + esc(t('col_by')) + (g.since ? ' · ' + fmtDT(g.since) : '') + '">' +
          esc(g.since ? t('ign_who', g.by, rel(g.since)) : g.by) + '</span></div>' +
        '<div class="ag-td ag-td-act">' + menu('im:' + g.cidr, items) + '</div>' +
        // sahip satırın altında, kart genişliğinde kendi sırasında (1.15.59'da adres hücresinin içindeydi: ilk sütun max-content
        // olduğu için kırılmayan ad sütunu kart kadar genişletti, bitiş ve ⋯ menüsü kartın dışına itildi)
        (function () { var o = ownerOf(/\//.test(g.cidr) ? g.cidr : g.cidr + '/32'); return o.asn || o.mix ? '<div class="ag-td ag-own-s">' + ownerHtml(o) + '</div>' : ''; })() +
        // ŞU AN (Faz B, nowChip): susturulan adresin bugünkü hâli kendi satırında; "susturuldu" eki yok (liste zaten susturulanlar)
        (function () { var c = nowChip(g.cidr, Object.assign({}, itemState(g.cidr) || {}, { ig: null })); return c ? '<div class="ag-td ag-td-now">' + c + '</div>' : ''; })() +
        '</div></div>';
    }).join('');
    nowFetch(IP.shown.map(function (g) { return g.cidr; }));   // tek durum kaydı (durum çıktısında yoksa)
    var head = '<div class="ag-thead ag-tr-i">' + ltTh('ign', 'cidr', t('col_net')) + ltTh('ign', 'until', t('col_until')) + '<span></span></div>';
    return head + rows + IP.pager;
    }
    LT_BODY.ign = body; LT_CNT.ign = function () { return ltCount(ltFind('ign', S.ignored, function (g) { return ownHay(/\//.test(g.cidr) ? g.cidr : g.cidr + '/32') + ' ' + (g.by || ''); }).length, S.ignored.length); };
    return '<section class="ag-card"><div class="ag-card-h"><h2>' + IC.mute + t('s_ignored') + '</h2>' + countBadge(LT_CNT.ign(), '', 'ag-lc-ign') +
      (S.ignored.length > pgSize('ign', 'side') ? '<div class="ag-tools">' + ltSearch('ign', t('g_search')) + '</div>' : '') +
      '<span class="ag-hint" style="width:100%">' + esc(t('s_ignored_h')) + '</span></div>' +
      '<div class="ag-card-b ag-tbl" id="ag-lb-ign">' + body() + '</div></section>';
  }

  // ELLE İZİNLER (1.16.24): panelden verilen izinler (durum çıktısı "allows"; csf.allow ve csf.tempallow'daki eklenti satırları). Önce hiçbir
  // listede yoktu: verilen izin yalnız o IP'nin kartından görülüyordu
  function allows() {
    // IPv6 izinleri (a6All) ayrı süzülür / sıralanır, aynı listede IPv4'ün arkasında (ltMerge); sayı ikisinin toplamı
    var A = S.allows || [], A6 = a6All(), NA = A.length + A6.length; if (!NA) return '';
    function hay(g) { return ownHay(g.ip + '/32') + ' ' + (g.note || '') + ' ' + (g.by || ''); }
    function found() { return ltMerge('alw', ltSort('alw', ltFind('alw', A, hay), ALW_SORT), ltSort('alw', ltFind('alw', A6, g6Hay), ALW6_SORT), ALW_SORT, ALW6_SORT, 'cidr'); }
    function body() {
    var L = found();
    if (!L.length) return empty('inbox', t('no_match'));
    var AP = ltPage('alw', L, 'side');
    var rows = AP.shown.map(function (g) {
      if (g.v6) return a6Row(g.v6);
      var items = (g.k === 'temp' ? [MI.chttla(g.ip)] : []).concat([MI.unallow(g.ip), MI.ipcard(g.ip)]);
      return '<div class="ag-item" data-row="' + esc(g.ip) + '"><div class="ag-tr ag-tr-i"><div class="ag-td ag-td-main">' + cidrLink(g.ip) + '</div>' +
        '<div class="ag-td ag-td-until"><span title="' + esc(t('col_alw_until')) + '">' + esc(g.k === 'temp' ? t('al_left', dur(leftNow(g.left || 0, S && S.now))) : t('ign_forever')) + '</span> · <span title="' + esc(t('col_by')) + '">' + esc(g.by || '') + '</span></div>' +
        '<div class="ag-td ag-td-act">' + menu('al:' + g.ip, items) + '</div>' +
        (g.note ? '<div class="ag-td ag-own-s">' + esc(g.note) + '</div>' : '') +
        (function () { var o = ownerOf(g.ip + '/32'); return o.asn ? '<div class="ag-td ag-own-s">' + ownerHtml(o) + '</div>' : ''; })() +
        '</div></div>';
    }).join('');
    var head = '<div class="ag-thead ag-tr-i">' + ltTh('alw', 'cidr', t('col_net')) + ltTh('alw', 'until', t('col_alw_until')) + '<span></span></div>';
    return head + rows + AP.pager;
    }
    LT_BODY.alw = body; LT_CNT.alw = function () { return ltCount(found().length, NA); };
    return '<section class="ag-card" id="ag-sec-allows"><div class="ag-card-h"><h2>' + IC.check + t('s_allows') + '</h2>' + countBadge(LT_CNT.alw(), '', 'ag-lc-alw') +
      (NA > pgSize('alw', 'side') ? '<div class="ag-tools">' + ltSearch('alw', t('g_search')) + '</div>' : '') +
      '<span class="ag-hint" style="width:100%">' + esc(t('s_allows_h')) + '</span></div>' +
      '<div class="ag-card-b ag-tbl" id="ag-lb-alw">' + body() + '</div></section>';
  }

  // IPv6 SATIRLARI ANA LİSTELERDE (V6b-1, 1.19.8): durum çıktısının "v6" satırları (motorun v6_scan okuyucusu — adres kartının okuduğu
  // satırların aynısı) Aktif banlar ve Elle izinler listelerine AYRI çiziciyle girer (g6Row, a6Row). S.groups / S.allows dizilerine
  // KARIŞTIRILMAZ: onları okuyan IPv4 hesapları (ipNum, ownerOf, itemState …) IPv6 adresini bilmez. Hangi satırın gireceği IPv4 listelerinin
  // ölçütüyle: tek adres yalnız eklentinin kendi banıysa ("k":"manual"; lfd'nin ve eklenti dışı tekiller listede değil, adres kartında),
  // aralık banlarının hepsi (tek adresin gelişmiş satırı değil); izinlerde eklentinin kendi izni (csf.allow düz satırı, geçici izin).
  // CSF'te IPV6 kapalıyken csf.deny / csf.allow satırı kural değildir (ölçüldü): listeye girmez, geçici liste girer. csf.ignore ve Include
  // edilen dosyalar hiçbir listede yok (IPv4'te de). Durum sözü IPv4'teki TEK kaynaktan (v6RowState → tokText)
  // ban satırının kural sözü (Aktif banlar): adresin kendi durum sözünün ("geçici kısmi ban · kapalı: SSH · 49 dk kaldı") durum adından
  // sonraki kısmı ("kapalı: SSH · 49 dk kaldı"); durum adı satırda IPv4 satırının tür rozetiyle. Söz IPv4'ün TEK kaynağından (tokText)
  function v6RowState(g, csf6) {
    if (!csf6 && g.t !== 'temp') return '';      // CSF'te IPv6 kapalıyken yalnız geçici liste kuraldır (liste o satırları almaz)
    var o = {}; Object.keys(g).forEach(function (x) { o[x] = g[x]; }); o.a = ''; if (o.t === 'cidr') o.t = 'ip';
    var r = tokText(keyTok(o)), i = r ? r.s.indexOf(' · ') : -1;
    return i >= 0 ? r.s.slice(i + 3) : '';
  }
  function g6On() { return !!(S.v6 || {}).csf6; }
  function g6Rng(r) { return /\//.test(String(r.a || '')); }
  function v6Unit(u) { return /\/(48|56|64)$/.test(String(u || '')); }   // banlanabilen IPv6 birimi (motor banpfx yalnız bu genişlikleri kabul eder; Kalıcıya al da)
  // satırın liste nesnesi: süzgeç çiplerinin ve sıralamanın okuduğu alanlar (kindMatch: tür, silinmez, geçici). IPv4 nesnesi değil
  function g6G(r) {
    var kind = r.t === 'port' ? 'partial' : r.k === 'manual' ? 'manual' : r.k === 'lfd' ? 'lfdnet' : 'ext';
    return { v6: r, cidr: r.a, kind: kind, dnd: /do not delete/i.test(String(r.cm || '')), n: 0, added: r.ts || 0, ttl: r.t === 'temp' && r.end > nowSec() ? endLeft(r.end) : 0 };
  }
  function g6All() {
    var on = g6On();
    return ((S.v6 || {}).rows || []).filter(function (r) {
      if (r.t === 'temp') return g6Rng(r) || r.k === 'manual';
      if (!on) return false;
      if (r.t === 'ip') return r.k === 'manual';
      return r.t === 'cidr' || r.t === 'port' && g6Rng(r);
    }).map(g6G);
  }
  function a6All() {
    var on = g6On();
    return ((S.v6 || {}).rows || []).filter(function (r) {
      if (r.k !== 'manual') return false;
      return r.t === 'tallow' || on && r.t === 'allow' && r.m === 'all' && r.src === 'csf.allow';
    }).map(function (r) { return { v6: r, cidr: r.a, ttl: r.t === 'tallow' && r.end > nowSec() ? endLeft(r.end) : 0 }; });
  }
  function g6Hay(g) { return (g.v6.a || '') + ' ' + whyText(g.v6.cm || ''); }
  // sıralama anahtarları IPv4 listelerininkiyle aynı adlar; sahip ve tekil sayısı IPv6'da yok (sahibi bilinmeyen gibi sonda)
  var G6_SORT = { cidr: function (g) { return String(g.cidr); }, owner: function () { return '1'; }, n: function () { return 0; },
                  kind: function (g) { return KIND_ORD[g.kind] || 9; }, added: function (g) { return g.added || 0; } };
  var ALW6_SORT = { cidr: function (g) { return String(g.cidr); }, until: function (g) { return g.ttl || 1e12; } };
  // satırın eylemleri (menü öğeleri MI'den): tek adresin kalıcı banı Banı kaldır, geçici banı Kalıcıya al + Banı kaldır, IP kartı. Aralık
  // (V6b-2, 1.19.9): kalıcı satır Banı kaldır, geçici satır (bütün portlar) Kalıcıya al + Banı kaldır — katmanıyla (aynı aralığın kalıcı ve
  // geçici satırı ayrı satırlar, her biri kendi katmanını kaldırır); port satırının (gelişmiş satır) eylemi yok, aralığın kartı yok.
  // CSF'te IPv6 kapalıyken motor IPv6 eylemi yapmaz: yalnız IP kartı (aralıkta hiçbiri)
  function g6Items(r) {
    if (g6Rng(r)) {
      if (!g6On() || r.t === 'port') return [];
      if (r.t === 'cidr') return [MI.unban6(r.a, 'perm')];
      var perm = ((S.v6 || {}).rows || []).some(function (x) { return x.t === 'cidr' && x.a === r.a; });   // kalıcısı da varsa Kalıcıya al yok
      if (r.t === 'temp') return (r.m === 'all' && !perm && v6Unit(r.a) ? [MI.promote6(r.a)] : []).concat([MI.chttl(r.a), MI.unban6(r.a, 'temp')]);
      return [];
    }
    if (!g6On()) return [MI.ipcard(r.a)];
    if (r.t === 'ip') return [MI.unban6(r.a, 'perm'), MI.ipcard(r.a)];
    // geçici ban: Kalıcıya al ve Süreyi değiştir (V6b-3, 1.19.10; IPv4 satırının actsGroup sırası: kalıcıya al, süre, kaldır)
    if (r.t === 'temp') return [MI.promote6(r.a), MI.chttl(r.a), MI.unban6(r.a, 'temp'), MI.ipcard(r.a)];
    return [MI.ipcard(r.a)];
  }
  // GEÇMİŞ SATIRININ "ŞU AN"I VE MENÜSÜ (V6b-3, 1.19.10): IPv6 öğesinin (tek adres ya da aralık) bugünkü durumu S.v6 satırlarından — IPv4'ün
  // durum kaydıyla aynı biçimde ({e, k}; motorun do_lookup6 st'si gibi: öğeyi bütünüyle kapsayan satırlar). Tam ban (bütün portlar) > kısmi
  // > yok; bütün portlara izin "alw". CSF'te IPv6 kapalıyken csf.deny / csf.allow satırı kural değildir (yalnız geçici liste sayılır). Çip
  // IPv4'ün nowChip'i (kapsayan aralık "… banının içinde", kendi geçici banı kalan süresiyle); menü öğenin kendi satırlarının eylemleri
  // (g6Items: Aktif banlar / Elle izinler satırlarıyla aynı), öğesi yoksa menü düğmesi çizilmez. Satırlar V6_ROWS_MAX ile sınırlı: sınırın
  // ötesindeki kayıt bilinmez (Aktif banlar bunu yazar)
  function v6Hex(s) {          // IPv6 adresi → 32 haneli küçük harf onaltılık ya da '' (motorun ip6_hex'i; gömülü IPv4 yazımı da)
    s = String(s || '').toLowerCase();
    if (!/^[0-9a-f:.]+$/.test(s) || (s.match(/::/g) || []).length > 1) return '';
    var m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
    if (m) { var q = m[2].split('.').map(Number); if (q.some(function (x) { return x > 255; })) return '';
      s = m[1] + ((q[0] << 8) | q[1]).toString(16) + ':' + ((q[2] << 8) | q[3]).toString(16); }
    var h = s.split('::'), L = h[0] ? h[0].split(':') : [], R = h.length > 1 && h[1] ? h[1].split(':') : [];
    var n = h.length > 1 ? 8 - L.length - R.length : 0;
    if (h.length === 1 && L.length !== 8 || h.length > 1 && n < 1) return '';
    var G = L.concat(Array(n + 1).join('0').split(''), R);
    if (G.length !== 8 || G.some(function (g) { return !/^[0-9a-f]{1,4}$/.test(g); })) return '';
    return G.map(function (g) { return ('000' + g).slice(-4); }).join('');
  }
  function v6Span(a) {         // "adres[/n]" → [alt, üst] (32 hane) ya da null
    var p = String(a || '').split('/'), h = v6Hex(p[0]), b = p.length > 1 ? +p[1] : 128;
    if (!h || !(b >= 1 && b <= 128)) return null;
    var lo = '', hi = '';
    for (var i = 0; i < 32; i++) {
      var k = Math.max(0, Math.min(4, b - i * 4)), v = parseInt(h.charAt(i), 16), mk = (0xF << (4 - k)) & 0xF;
      lo += (v & mk).toString(16); hi += ((v & mk) | (~mk & 0xF)).toString(16);
    }
    return [lo, hi];
  }
  function v6Now(c) {
    var sp = v6Span(c); if (!sp || !S || !S.v6) return null;
    var on = g6On(), now = nowSec(), k = [], ban = 0, part = 0, alw = 0;
    (S.v6.rows || []).forEach(function (r) {
      var rs = v6Span(r.a); if (!rs || rs[0] > sp[0] || rs[1] < sp[1]) return;   // satır öğeyi bütünüyle kapsamıyor
      if (r.t === 'ip' || r.t === 'cidr' || r.t === 'port' || r.t === 'temp') {
        if (!on && r.t !== 'temp') return;
        k.push({ t: r.t, a: r.a, m: r.m, tcp: r.tcp, udp: r.udp, end: r.end || 0 });
        if (r.m === 'all') ban = 1; else part = 1;
      } else if (r.m === 'all' && (r.t === 'tallow' && r.end > now || r.t === 'allow' && on)) alw = 1;
    });
    return { e: alw ? 'alw' : ban ? 'ban' : part ? 'part' : 'none', k: k };
  }
  // öğenin kendi ban satırlarının eylemleri (birleşim, sıra korunur); tek adreste sonda IP kartı. İzinli öğede izin eylemi yok: IPv4'ün
  // Geçmiş menüsü de izinli IP'ye yalnız IP kartını sunar (izin Elle izinler listesinde ve kartta)
  function v6Items(c) {
    var seen = {}, A = [], own = ((S && S.v6 && S.v6.rows) || []).filter(function (r) { return r.a === c && /^(ip|cidr|temp)$/.test(r.t); });
    var perm = own.some(function (r) { return r.t !== 'temp'; });     // kalıcısı da varsa Kalıcıya al yok (motor reddeder)
    own.forEach(function (r) {
      g6Items(r).forEach(function (x) { var q = x.act + '|' + x.attrs; if (!seen[q] && x.act !== 'ipcard' && !(perm && x.act === 'promote6')) { seen[q] = 1; A.push(x); } });
    });
    return /\//.test(c) ? A : A.concat([MI.ipcard(c)]);
  }
  function g6Addr(r) { return cidrLink(r.a); }   // tek adres IPv6 adres kartını, aralık aralık kartını açar (1.19.11)
  function g6Row(g) {
    // Şu an: IPv4 satırıyla aynı tür rozeti (grpSt + tür adı, silinmez kilidi), altında kural sözü (v6RowState) ve satırın notu (eklentinin
    // kendi banında not yok: türü rozet söylüyor; eklenti dışı / lfd satırında notu, eklenti dışı IPv4 satırı gibi)
    var r = g.v6, items = g6Items(r), rule = [v6RowState(r, g6On()), r.k === 'manual' ? '' : whyText(r.cm || '')].filter(Boolean).join(' · ');
    return '<div class="ag-item" data-row="' + esc(r.a) + '" data-fam="6"><div class="ag-tr">' +
      '<div class="ag-td ag-td-main">' + newDot(r.ts) + g6Addr(r) + '</div>' +
      '<div class="ag-td ag-td-state"><span ' + stAttr(grpSt(g), '', t('kind_' + g.kind + '_h') + (g.dnd ? ' ' + t('kind_dnd_h') : '')) + '>' + (g.dnd ? IC.lock : '') +
        '<span class="ag-pill-t">' + esc(t('kind_' + g.kind)) + '</span></span>' + (rule ? '<span class="ag-rule-t">' + esc(rule) + '</span>' : '') + '</div>' +
      '<div class="ag-td ag-td-own">' + ownNone(null) + '</div>' +
      '<div class="ag-td ag-num-c ag-num-0">—</div>' +
      '<div class="ag-td ag-when' + (r.ts ? '' : ' ag-when-0') + '">' + (r.ts ? relT(r.ts) : '—') + '</div>' +
      '<div class="ag-td ag-td-act">' + (items.length ? menu('g6:' + r.t + ':' + r.a, items) : '') + '</div></div></div>';
  }
  // eklentinin izin yorumu "csf_autogroup: elle (geçici) izin (kim) - not": IPv4 satırındaki kim / not (motor IPv4'te aynı kalıbı okur)
  function a6By(cm) {
    var m = /csf_autogroup: (?:elle (?:geçici )?izin|manual (?:temporary )?allow) \(([^)]*)\)(?: - (.*))?/.exec(String(cm || ''));
    return m ? { by: m[1], note: whyText(m[2] || '') } : { by: '', note: '' };
  }
  function a6Row(r) {
    // geçici izinde Süreyi değiştir (V6b-3, 1.19.10; IPv4 satırıyla aynı öğe ve sıra)
    var w = a6By(r.cm), items = g6Rng(r) ? [] : g6On() ? (r.t === 'tallow' ? [MI.chttla(r.a)] : []).concat([MI.unallow(r.a), MI.ipcard(r.a)]) : [MI.ipcard(r.a)];
    return '<div class="ag-item" data-row="' + esc(r.a) + '" data-fam="6"><div class="ag-tr ag-tr-i"><div class="ag-td ag-td-main">' + g6Addr(r) + '</div>' +
      '<div class="ag-td ag-td-until"><span title="' + esc(t('col_alw_until')) + '">' + esc(r.t === 'tallow' ? t('al_left', dur(endLeft(r.end))) : t('ign_forever')) + '</span>' +
        (w.by ? ' · <span title="' + esc(t('col_by')) + '">' + esc(w.by) + '</span>' : '') + '</div>' +
      '<div class="ag-td ag-td-act">' + (items.length ? menu('al6:' + r.a, items) : '') + '</div>' +
      (w.note ? '<div class="ag-td ag-own-s">' + esc(w.note) + '</div>' : '') + '</div></div>';
  }

  /* ── Ayarlar sekmesi ───────────────────────────────────────────── */
  // Sayı sınırları, seçenekler ve deneme anahtarları motorun ayar şemasından (CFG_SCHEMA → --config get --json: schema). Panelde elle
  // yazılmaz: önce burada (RANGES, TRY_KEYS), api.php'de ve motorda üç kopya vardı (tests/ayar-tutarliligi kopyayı yasaklar)
  function cfgSch(k) { return (CFG && CFG.schema && CFG.schema[k]) || {}; }
  function cfgRange(k) { return cfgSch(k).r || null; }
  function cfgTry(k) { return !!cfgSch(k).t; }
  // geçici eşiğin açıklamasına bu sunucudaki lfd geçici ban süresi (csf.conf: LF_TRIGGER_PERM ya da LF_*_PERM)
  function thrWin(k) {
    if (k !== 'RULE_B24_SAME_N' || !CFG || !CFG.csf) return '';
    var tb = CFG.csf.tban || [0, 0];
    return !tb[1] ? t('thr_win_0') : t('thr_win', tb[0] === tb[1] ? dur(tb[0]) : dur(tb[0]) + ' – ' + dur(tb[1]));
  }
  function cv(k) { return DRAFT[k] !== undefined ? DRAFT[k] : (CFG ? CFG.values[k] : ''); }
  function setNorm(k, v) {      // ASN ve kaynak listeleri küme gibi karşılaştırılır
    if (['ASN_LIST', 'SVC_SOURCES'].indexOf(k) < 0) return String(v == null ? '' : v);
    var a = String(v || '').toUpperCase().replace(/\s/g, '').split(',').filter(Boolean);
    return a.filter(function (x, i) { return a.indexOf(x) === i; }).sort().join(',');
  }
  function changedKeys() { return Object.keys(DRAFT).filter(function (k) { return setNorm(k, DRAFT[k]) !== setNorm(k, CFG.values[k]); }); }
  function cfgErrors() {
    var e = {};
    Object.keys((CFG && CFG.schema) || {}).forEach(function (k) {
      var v = String(cv(k)), r = cfgRange(k);
      if (!r) return;
      if (!/^\d{1,6}$/.test(v) || +v < r[0] || +v > r[1]) e[k] = t('range_v', r[0], r[1]);
    });
    // Yerel adresler de geçerli ("root", "root@localhost"); kural script'teki cfg_check ile aynı.
    // motorun cfg_check'iyle aynı desen ve 254 karakter sınırı (tests/ayar-tutarliligi karşılaştırır)
    if (String(cv('ALERT_MAIL')) !== 'whm' && (!/^[A-Za-z0-9._%+-]+(@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?$/.test(String(cv('ALERT_MAIL'))) || String(cv('ALERT_MAIL')).length > 254)) e.ALERT_MAIL = t('mail_bad');
    if (!e.RULE_B24_PERM_N && !e.RULE_B24_PERM_DNDN && +cv('RULE_B24_PERM_DNDN') < +cv('RULE_B24_PERM_N')) e.RULE_B24_PERM_DNDN = t('rule_dnd');
    // BİRBİRİNİ BOZAN AYARLAR — motorun tablosu (CFG.cross, cfg_cross): aynı satırlar, aynı koşullar; hata A ayarının yanında, sebebiyle
    ((CFG && CFG.cross) || []).forEach(function (r) {
      var p = String(r).split('|'), ty = p[0], a = p[1], b = p[2], sb = String(p[4] || ''), why = t('xr_' + sb.replace(/^\d+:/, ''));
      if (e[a] || !(CFG.schema || {})[a]) return;
      var ok = String(p[3] || '').split(',').filter(Boolean).every(function (c) {
        var ne = c.indexOf('!=') >= 0, kv = c.split(ne ? '!=' : '='); if (!(CFG.schema || {})[kv[0]]) return true;
        var v = String(cv(kv[0])); return ne ? v !== kv[1] : v === kv[1]; });
      if (!ok) return;
      var num0 = /^\d+$/.test(b), a1 = String(cv(a)), b1 = num0 ? b : String(cv(b)), nb = num0 ? '' : ' (' + kName(b) + ')';
      if (ty === 'ge' && /^\d+$/.test(a1) && /^\d+$/.test(b1) && +a1 < +b1) e[a] = t('x_ge', b1, nb) + ' ' + why;
      if (ty === 'gt' && /^\d+$/.test(a1) && /^\d+$/.test(b1) && +a1 <= +b1) e[a] = t('x_gt', b1, nb) + ' ' + why;
      if (ty === 'subw') { var h = Math.pow(2, Number(sb.split(':')[0]) - Number(b1)); if (+a1 > h) e[a] = t('x_le', h, kName(b) + ': /' + b1) + ' ' + why; }
      if (ty === 'durw') { var sec = /^\d+$/.test(a1) && +a1 > 0 ? +a1 * 3600 : +CFG.cross_csf || 0; if (sec >= +b1 * 86400) e[a] = t('x_dur', dur(sec), kName(b), dur(+b1 * 86400)) + ' ' + why; }
    });
    var cd = String(cv('CYMRU_DNS') || '');
    if (cd && !(/^\d{1,3}(\.\d{1,3}){3}$/.test(cd) && cd.split('.').every(function (o) { return +o <= 255; })) && !(/^[0-9A-Fa-f:]{2,39}$/.test(cd) && cd.split(':').length > 2)) e.CYMRU_DNS = t('bad_ipaddr');
    ['ASN_LIST'].forEach(function (k) { if (!/^(AS\d{1,10}(,AS\d{1,10}){0,49})?$/.test(String(cv(k) || '').toUpperCase().replace(/\s/g, ''))) e[k] = t('bad_asn_list'); });
    // motorun cfg_check deseniyle aynı (tests/senaryo/ayar-deseni.js de sınar)
    var cmSv = '(web|ssh|ftp|cp|smtp|mread|min|sync|dns)', cmRe = new RegExp('^[a-z0-9-]{1,66}=(svc|all|exc):(' + cmSv + '(,' + cmSv + '){0,8})?:(\\d{1,5}(-\\d{1,5})?(/(tcp|udp))?(,\\d{1,5}(-\\d{1,5})?(/(tcp|udp))?){0,49})?$');
    if (String(cv('CLOUD_MODES') || '').split(/\s+/).filter(Boolean).some(function (x) { return !cmRe.test(x) || /=svc::$/.test(x) || portsOk(x.slice(x.lastIndexOf(':') + 1)) === null; })) e.CLOUD_MODES = t('bad_cm');
    var cu = String(cv('CLOUD_URLS') || '').split(/\s+/).filter(Boolean).filter(function (x) { return !/^[a-z0-9-]{1,40}\|https:\/\/[A-Za-z0-9._~:\/?#@=%+&-]{4,255}(\|(-|[jt]:[A-Za-z0-9%._~=&:-]{1,600})(\|(-|[A-Za-z0-9._~\/*:-]{3,300}))?)?$/.test(x); });
    if (cu.length) e.CLOUD_URLS = t('bad_svcu', cu[0].replace(/^[^|]*\|/, ''));
    var bx = String(cv('SVC_EXTRA') || '').split(/\s+/).filter(Boolean).filter(function (x) { return !/^[A-Za-z0-9._-]{1,60}\|(https:\/\/[A-Za-z0-9._~:\/?#@=%+&-]{4,255}(\|(-|[jt]:[A-Za-z0-9%._~=&:-]{1,600})(\|(-|[A-Za-z0-9._~\/*:-]{3,300}))?)?|\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?)$/.test(x); });
    // hariç tutulanlar: motorla aynı kural (IPv4 adres ya da /8–/32 aralık); hatalı satır kaydetmeden önce görünür
    var ex = String(cv('SVC_EXCEPT') || '').split(/[\s,]+/).filter(Boolean).filter(function (x) { return !/^\d{1,3}(\.\d{1,3}){3}(\/([89]|[12]\d|3[0-2]))?$/.test(x); });
    if (ex.length) e.SVC_EXCEPT = t('bad_svce', ex[0]);
    if (bx.length) e.SVC_EXTRA = t('bad_svcx', bx[0]);
    else if (String(cv('SVC_EXTRA') || '').split(/\s+/).filter(Boolean).length > 50) e.SVC_EXTRA = t('bad_svcx_n');
    var bu = String(cv('SVC_URLS') || '').split(/\s+/).filter(Boolean).filter(function (x) { return !/^[a-z0-9-]{1,40}\|https:\/\/[A-Za-z0-9._~:\/?#@=%+&-]{4,255}(\|(-|[jt]:[A-Za-z0-9%._~=&:-]{1,600})(\|(-|[A-Za-z0-9._~\/*:-]{3,300}))?)?$/.test(x); });
    if (bu.length) e.SVC_URLS = t('bad_svcu', bu[0].replace(/^[^|]*\|/, ''));
    var cx = String(cv('CLOUD_EXTRA') || '').split(/\s+/).filter(Boolean);
    var cxb = cx.filter(function (x) { return !/^[a-z0-9-]{1,60}\|https:\/\/[A-Za-z0-9._~:\/?#@=%+&-]{4,255}(\|(-|[jt]:[A-Za-z0-9%._~=&:-]{1,600})(\|(-|[A-Za-z0-9._~\/*:-]{3,300}))?)?$/.test(x); });
    if (cxb.length) e.CLOUD_EXTRA = t('bad_clx', cxb[0]); else if (cx.length > 50) e.CLOUD_EXTRA = t('bad_clx_n');
    return e;
  }
  function cfgReload() {      // kayıttan sonra: ayarlar motordan sessizce yeniden okunur (motorun yazdığı değer esas), taslak korunur
    api('config_get').then(function (d) { if (d && d.ok) { CFG = d; bklInit(CFG); render(); } }, function () {});
  }
  function loadCfg() {
    if (cfgLoading) return;
    cfgLoading = true;
    api('config_get').then(function (d) {
      cfgLoading = false;
      if (!d || !d.ok) { toast(tErr((d && (d.message || d.error)) || '?'), 'bad'); return; }
      CFG = d; bklInit(CFG); DRAFT = {}; UI.asnRaw = null; render();
      if (UI.pendingProv && UI.tab === 'prov') { var pf = UI.pendingProv; UI.pendingProv = null; pf(); }   // provGo: ayarlar yüklenince taslağa uygulanır
    }).catch(function (e) { jsErr(e); cfgLoading = false; toast(tErr(e.message), 'bad'); });
  }
  // GİRİŞ TEK TİP (1.15.181; kullanıcı: "birinde kez, birinde saat — çeşit çeşit"): sayı (IP, kez) hep numBox (− / + kutusu), süre hep durSel
  // (insan diliyle seçim listesi). Hangi ayarın süre olduğu ve birimi TEK TABLODA (DSEL: [birimin saniyesi, öneri değerleri]); field() süreyi
  // kendiliğinden seçim listesiyle çizer. Kayıtlı değer önerilerde yoksa o da listede durur: ayar kaybolmaz, sınırlar şemada (cfgRange)
  var DSEL = {
    WATCH_DAYS: [86400, [30, 60, 90, 180, 365, 730]], REVIEW_DAYS: [86400, [1, 3, 7, 14, 30, 90]],
    BLOCK_EXPIRE_DAYS: [86400, [30, 90, 180, 365, 730, 1825, 3650]], BLOCK_ACTIVE_DAYS: [86400, [1, 7, 30, 90, 365]],
    LOOKUP_TIMEOUT: [1, [1, 2, 3, 5, 10]], OWNER_TTL_DAYS: [86400, [1, 7, 14, 30, 60, 90, 180]],
    CLOUD_REFRESH_DAYS: [86400, [1, 2, 3, 7, 14, 30]], CLOUD_FAIL_DAYS: [86400, [1, 2, 3, 7, 14, 30]], NET_REFRESH_DAYS: [86400, [1, 2, 3, 7, 14, 30]], NET_FAIL_DAYS: [86400, [1, 2, 3, 7, 14, 30]], IMUNIFY_FAIL_DAYS: [86400, [1, 2, 3, 7, 14, 30]], CDN_REFRESH_DAYS: [86400, [1, 2, 3, 7, 14, 30]], CDN_FAIL_DAYS: [86400, [1, 2, 3, 7, 14, 30]], BKL_FAIL_DAYS: [86400, [1, 2, 3, 7, 14, 30]], OWNER_FAIL_DAYS: [86400, [1, 2, 3, 7, 14, 30]], SVC_REFRESH_DAYS: [86400, [1, 2, 3, 7, 14, 30]],
    SVC_FAIL_DAYS: [86400, [1, 2, 3, 7, 14, 30]], EVENTS_DAYS: [86400, [30, 90, 180, 365, 730]], RUN_DAYS: [86400, [31, 60, 90, 180, 365]],
    BANLOG_DAYS: [86400, [30, 60, 90, 180, 365, 730]], LOG_KEEP_DAYS: [86400, [1, 7, 14, 30, 90, 180, 365]],
    IMUNIFY_REFRESH_MIN: [60, [10, 15, 30, 60, 120, 360, 720, 1440], '', 'turn'], SLACK_BATCH_MIN: [60, [0, 5, 15, 30, 60, 120, 360, 720, 1440], 'slack_b0', 'turn'], ABUSE_CACHE_H: [3600, [1, 6, 12, 24, 48, 72, 168]], ABUSE_MAX_AGE: [86400, [1, 7, 30, 90, 180, 365]] };
  function dselName(k, v) { var u = dselOf(k); return !u ? String(v) : String(v) === '0' ? t(u[2] || 'off_v') : dur(Number(v) * u[0]); }   // u[2]: 0'ın adı ('kapalı' değilse)
  function durSel(k) {
    var u = dselOf(k), v = String(cv(k)), r = cfgRange(k) || [0, 1e9];
    var o = u[1].filter(function (x) { return x >= r[0] && x <= r[1]; }).map(String); if (o.indexOf(v) < 0 && /^\d+$/.test(v)) o.push(v);
    o.sort(function (a, b) { return a - b; });
    return '<select class="ag-input ag-sel" id="ag-f-' + k + '" data-cfg="' + k + '">' + o.map(function (x) {
      // yalnız turda işlenen süre (u[3] 'turn'): tur aralığından kısa seçenek tur aralığıyla aynı sonucu verir — adı bunu söyler (1.16.51)
      var tn = u[3] === 'turn' && +x > 0 && S && S.cron_interval > 0 && +x * u[0] < S.cron_interval ? ' · ' + t('dsel_turn', dur(S.cron_interval)) : '';
      return '<option value="' + x + '"' + (x === v ? ' selected' : '') + '>' + esc(dselName(k, x) + tn) + '</option>'; }).join('') + '</select>';
  }
  // AYAR TABLOSU — aynı türden ayarın birden çok nesnede yinelendiği yerlerde (kaynakların yenileme süreleri, kayıtların saklama süreleri)
  // TEK BİLEŞEN: satır = nesne, sütun = ayar, son sütun "Şu an" (ölçülen durum). Hücre ayarın kendi girişi (durSel / numBox); açıklama
  // sütun başlığının ipucunda, varsayılan yalnız değer ondan farklıyken hücrenin altında. Dar kapta satır başına blok, alanlar etiketli.
  // Önce her nesne kendi kartında aynı iki alanı yineliyordu, durum da "Durum" adlı sahte bir alanda tek cümleydi.
  // setTable(heads [[ad, ipucu]…], rows [{name, off, cells: [anahtar | null …], now}], errs)
  function stbCell(k, lbl, errs) {
    // satıra özel denetim (sahip kaynaklarının sırası, çözücü). key verilirse ayar kutusu gibi: varsayılandan farklıyken "varsayılan …" notu
    // (dflt: varsayılanın okunur adı; boş varsayılan "sunucunun çözücüsü" gibi) — önce özel hücrede yoktu, öteki hücrelerde vardı
    if (k && typeof k === 'object') return '<div class="ag-stb-c' + (k.ch ? ' changed' : '') + (k.bad ? ' bad' : '') + '" data-l="' + esc(lbl) + '">' + k.html +
      (k.key && !errs[k.key] && String(cv(k.key)) !== String(CFG.defaults[k.key]) ? '<div class="ag-ld-n">' + esc(t('default_v', k.dflt != null ? k.dflt : CFG.defaults[k.key])) + '</div>' : '') + '</div>';
    if (!k) return '<div class="ag-stb-c na" data-l="' + esc(lbl) + '" aria-hidden="true">—</div>';   // o nesnede bu ayar yok: Ban kuralları tablosundaki gibi "—" ("ayarı yok" yazısı eksik bir şey varmış gibi okunuyordu)
    var ch = CFG && String(cv(k)) !== String(CFG.values[k]), df = dselOf(k) ? dselName(k, CFG.defaults[k]) : CFG.defaults[k];
    return '<div class="ag-stb-c' + (ch ? ' changed' : '') + (errs[k] ? ' bad' : '') + '" data-l="' + esc(lbl) + '" title="' + esc(t('h_' + k).replace(/<[^>]+>/g, '') + ' · ' + t('default_v', df)) + '">' +
      (dselOf(k) ? durSel(k) : numBox(k)) + (errs[k] ? '<div class="ag-field-h">' + esc(errs[k]) + '</div>' : String(cv(k)) !== String(CFG.defaults[k]) ? '<div class="ag-ld-n">' + esc(t('default_v', df)) + '</div>' : '') + '</div>';
  }
  // SAHİP KAYNAKLARI (1.16.20; kullanıcı: "hangi servisi isterse öncelikli, diğerini yedek; istediğini açıp kapatabilsin"): satır = kaynak,
  // sütunlar Durum · Sıra · Çözücü · Şu an (ortak ayar tablosu). Kaynakların listesi ve son durumları motordan (config get rf.own.src; katalog
  // OWN_SRC_CATALOG); taslak OWNER_SOURCES'a etkin olanlar sırayla yazılır. Yeni kaynak = motorda bir satır + src_<ad> / os_<ad>_d metni
  function osOrder() {
    var L = (((CFG || {}).rf || {}).own || {}).src || [], on = String(cv('OWNER_SOURCES') || '').split(',').filter(Boolean);
    return { on: on, all: on.concat(L.map(function (x) { return x.k; }).filter(function (k) { return on.indexOf(k) < 0; })), st: L.reduce(function (a, x) { a[x.k] = x; return a; }, {}) };
  }
  function osTable(errs) {
    var O = osOrder(), ch = String(cv('OWNER_SOURCES')) !== String(CFG.values.OWNER_SOURCES), dch = String(cv('CYMRU_DNS')) !== String(CFG.values.CYMRU_DNS);
    var rows = O.all.map(function (k) {
      var i = O.on.indexOf(k), en = i >= 0, x = O.st[k] || {}, bad = en && (x.f || 0) > (x.ok || 0);
      var onc = '<div class="ag-chips">' + [['1', t('on')], ['0', t('off')]].map(function (o) {
        return '<button type="button" class="ag-chip' + ((o[0] === '1') === en ? ' on' : '') + '" data-act="osrc" data-v="' + esc(k) + '" data-d="' + o[0] + '">' + esc(o[1]) + '</button>'; }).join('') + '</div>';
      var ord = !en ? '' : '<div class="ag-os-ord"><span class="ag-os-n">' + (i + 1) + '.</span>' +
        '<button type="button" class="ag-btn ag-btn-ghost ag-btn-sm" data-act="osrc" data-v="' + esc(k) + '" data-d="up"' + (i === 0 ? ' disabled' : '') + ' aria-label="' + esc(t('os_up')) + '" title="' + esc(t('os_up')) + '">↑</button>' +
        '<button type="button" class="ag-btn ag-btn-ghost ag-btn-sm" data-act="osrc" data-v="' + esc(k) + '" data-d="down"' + (i === O.on.length - 1 ? ' disabled' : '') + ' aria-label="' + esc(t('os_down')) + '" title="' + esc(t('os_down')) + '">↓</button></div>';
      var dns = k !== 'cymru' ? null : { ch: dch, bad: !!errs.CYMRU_DNS, key: 'CYMRU_DNS', dflt: CFG.defaults.CYMRU_DNS || t('os_dns_ph'), html: '<input class="ag-input ag-os-dns" id="ag-f-CYMRU_DNS" data-cfg="CYMRU_DNS" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="' + esc(t('os_dns_ph')) + '" value="' + esc(cv('CYMRU_DNS')) + '">' + (errs.CYMRU_DNS ? '<div class="ag-field-h">' + esc(errs.CYMRU_DNS) + '</div>' : '') };
      return { name: t('src_' + k), sub: t('os_' + k + '_d'), how: t('stb_how_' + k), off: !en, warn: bad,
        cells: [{ ch: ch, html: onc }, en ? { ch: ch, html: ord } : null, dns],
        now: !en || String(cv('LOOKUP')) === '0' ? t('stb_off') : bad ? t('os_fail', x.e || '?', rel(x.f)) : x.ok ? t('os_ok', rel(x.ok)) : t('os_never') };
    });
    return '<p class="ag-stb-lead">' + esc(t('h_OWNER_SOURCES')) + '</p>' +
      setTable([[t('stb_src'), ''], [t('os_c_on'), ''], [t('os_c_ord'), ''], [t('os_c_dns'), t('h_CYMRU_DNS')], [t('stb_now'), '']], rows, errs) +
      (O.on.length ? '' : '<div class="ag-note">' + esc(t('os_none')) + '</div>');
  }
  // YEREL AĞ VERİSİNİN DOSYALARI (1.18.0): NET_FILES çok seçimli — ayar satırı (ag-field) + çipler (LOOKUP / SVC_EXPORT alanlarının
  // bileşeni); çip seçimi taslağa motorun sırasıyla yazılır (NET_CAT = motorun NET_CATALOG'u; tests/tek-kaynak eşitliği denetler)
  var NET_CAT = ['ris', 'ris6', 'nro', 'names'];
  function netFilesField(errs) {
    var on = String(cv('NET_FILES') || '').split(',').filter(Boolean), ch = String(cv('NET_FILES')) !== String(CFG.values.NET_FILES);
    return '<div class="ag-field' + (errs.NET_FILES ? ' bad' : '') + (ch ? ' changed' : '') + '"><div class="ag-field-l"><label>' + t('k_NET_FILES') + '</label></div>' +
      '<div class="ag-chips">' + NET_CAT.map(function (k) { var o = on.indexOf(k) >= 0;
        return '<button type="button" class="ag-chip' + (o ? ' on' : '') + '" data-act="netf" data-v="' + k + '" aria-pressed="' + o + '">' + esc(t('net_f_' + k)) + '</button>'; }).join('') + '</div>' +
      '<div class="ag-field-h">' + (errs.NET_FILES ? esc(errs.NET_FILES) : t('h_NET_FILES')) + '</div></div>';
  }
  // SATIRIN İŞLEYİŞİ (1.16.38; kullanıcı: "yenileme 25 gün, bildirim 3 gün; her gün mü deniyor, oraları anlamadım"): ayar tablosunun her
  // satırı ne zaman denendiğini, alınamazsa ne olduğunu ve bildirimin ne zaman başladığını kendi açılırında söyler (Ayrıntı'nın .ag-hd
  // bileşeni: telefonda dokununca açılır, masaüstünde üstüne gelince de ipucu). Yeni satır how vermeden çizilmez (arayüz testi)
  function howTip(x) { return x ? '<details class="ag-hd ag-how"><summary title="' + esc(x) + '">' + esc(t('how_h')) + '</summary>' + esc(x) + '</details>' : ''; }
  function setTable(heads, rows, errs) {
    var n = heads.length - 2;
    return '<div class="ag-stb" style="--n:' + n + '">' + heads.map(function (h, i) { return '<div class="ag-stb-h"' + (h[1] ? ' title="' + esc(h[1]) + '"' : '') + '>' + esc(h[0]) + '</div>'; }).join('') +
      rows.map(function (r) {
        return '<div class="ag-stb-r' + (r.off ? ' off' : '') + '">' + esc(r.name) + (r.sub ? '<span class="ag-sub">' + esc(r.sub) + '</span>' : '') + howTip(r.how) + '</div>' + r.cells.map(function (k, i) { return stbCell(k, heads[i + 1][0], errs).replace('class="ag-stb-c', 'class="ag-stb-c' + (r.off ? ' off' : '')); }).join('') +
          '<div class="ag-stb-n' + (r.off ? ' off' : '') + (r.warn ? ' warn' : '') + '" data-l="' + esc(heads[heads.length - 1][0]) + '">' + esc(r.now || '') + (r.act ? '<div class="ag-stb-act">' + r.act + '</div>' : '') + '</div>';
      }).join('') + '</div>';
  }
  function numBox(k) {     // sayı kutusu: − / + düğmeleriyle (tarayıcının küçük oklarına bağımlı değil), dar; sınırlar şemadan (cfgRange)
    var r = cfgRange(k) || ['', ''];
    return '<div class="ag-numwrap"><button type="button" class="ag-numbtn" data-act="numstep" data-k="' + k + '" data-d="-1" tabindex="-1" aria-label="−">−</button>' +
      '<input class="ag-input ag-num" id="ag-f-' + k + '" data-cfg="' + k + '" type="number" inputmode="numeric" min="' + r[0] + '" max="' + r[1] + '" step="1" value="' + esc(cv(k)) + '">' +
      '<button type="button" class="ag-numbtn" data-act="numstep" data-k="' + k + '" data-d="1" tabindex="-1" aria-label="+">+</button></div>';
  }
  function field(k, errs) {
    var changed = CFG && String(cv(k)) !== String(CFG.values[k]);
    return '<div class="ag-field' + (errs[k] ? ' bad' : '') + (changed ? ' changed' : '') + '"><div class="ag-field-l"><label for="ag-f-' + k + '">' + t('k_' + k) + '</label>' +
      '<span class="ag-sub">' + t('default_v', esc(dselOf(k) ? dselName(k, CFG.defaults[k]) : CFG.defaults[k])) + '</span></div>' + (dselOf(k) ? durSel(k) : numBox(k)) +
      '<div class="ag-field-h">' + (errs[k] ? esc(errs[k]) : t('h_' + k) + esc(thrWin(k))) + '</div><div class="ag-field-i">' + esc(thrImpact(k)) + '</div></div>';
  }
  // BLOK BANI KARŞILAŞTIRMA TABLOSU (1.15.181; kullanıcı: "ban kuralları en sade, en net; birbirini etkileyenler işleyişi bozamayacak şekilde"):
  // üç yol sütunda, aynı sorular satırda; anahtarlar AYRI kalır (birleştirme yok). Üstte ayarlardan kurulan canlı özet (thrSummary; yazarken
  // refreshSaveBar günceller). Hücreler ayarın kendi girişi (numBox / durSel / seçim alanı); açıklama hücrenin ipucunda (h_*)
  // ── BAN KURALLARI: TEK BİLEŞEN (1.16.3) ────────────────────────────────────────────────────────────────────────────────────────────
  // Kural modeli seviye × yol × alan; ayar adı RULE_<SEVİYE>_<YOL>_<ALAN> (motorun şeması). Sıra motordan (config "rule": lv / pt / fd),
  // bir hücrede hangi alanın olduğu ŞEMADAN (anahtar şemada varsa o alan o hücrede vardır): yeni seviye, yol ya da alan panelde kod
  // istemez. Her seviye aynı tabloyla çizilir (masaüstünde yollar sütun, dar kapta yol başına blok); etiket ve açıklamalar ayar başına
  // değil seviye (rl_), yol (rp_) ve alan (rf_, rh_) adlarından kurulur — Kaydet penceresi ve Ayar geçmişi de aynı addan.
  // Önce /24 elle yazılmış bir tablo, üst seviyeler ayrı düz kartlardı; her yeni ayar bir metin çifti ve bir kod satırıydı
  function rk(L, P, F) { return 'RULE_' + L + '_' + P + '_' + F; }
  function rHas(k) { return !!(CFG && CFG.schema && CFG.schema[k]); }
  function rParse(k) { var m = /^RULE_([A-Z0-9]+)_([A-Z]+)_([A-Z]+)$/.exec(k); return m && DICT[LANG]['rf_' + m[3]] && DICT[LANG]['rp_' + m[2]] ? { L: m[1], P: m[2], F: m[3] } : null; }
  function rOrd(n) { return (CFG && CFG.rule && CFG.rule[n]) || []; }
  function rPaths(L) { return rOrd('pt').filter(function (P) { return rHas(rk(L, P, 'ON')); }); }
  function rFields(L) { var P = rPaths(L); return rOrd('fd').filter(function (F) { return P.some(function (p) { return rHas(rk(L, p, F)); }); }); }
  function rOn(L, P) { return String(cv(rk(L, P, 'ON'))) !== '0'; }
  var RULE_LK = { PFX: ['RULE_PFX_WIDEST'], WID: ['RULE_WID_BITS'], B24: ['WATCH_DAYS'] };   // seviyenin hücre dışı ayarları
  function rKeysOf(L) {    // seviyenin bütün ayarları (değişti işareti, hata notları)
    var a = []; rPaths(L).forEach(function (P) { rOrd('fd').forEach(function (F) { if (rHas(rk(L, P, F))) a.push(rk(L, P, F)); }); });
    return a.concat(RULE_LK[L] || []);
  }
  function rKeys() { var a = []; rOrd('lv').forEach(function (L) { a = a.concat(rKeysOf(L)); }); return a; }
  // ayarın adı ve açıklaması: hücre ayarında seviye · yol · alan; öteki ayarlarda kendi metni (k_ / h_)
  function kName(k) { var r = rParse(k); return r ? t('rl_' + r.L) + ' · ' + t('rp_' + r.P) + ' · ' + t('rf_' + r.F) : t('k_' + k); }
  function kHint(k) { var r = rParse(k), D = DICT[LANG]; if (!r) return t('h_' + k);
    var a = 'rh_' + r.F + '_' + r.P + '_' + r.L, b = 'rh_' + r.F + '_' + r.P;
    return t(D[a] ? a : D[b] ? b : 'rh_' + r.F); }
  // hücre şu anki seçimle kullanılmıyor mu (soluk): yol devre dışı; ban türü ve süresi yalnız otomatik banda, süre yalnız geçici banda
  function ldOff(k) {
    var r = rParse(k); if (!r || r.F === 'ON') return false;
    if (!rOn(r.L, r.P)) return true;
    var act = rk(r.L, r.P, 'ACT'), ban = rk(r.L, r.P, 'BAN'), isBan = !rHas(act) || String(cv(act)) === 'ban';
    if (/^(BAN|DUR|WATCH|REP|DND|DNDN)$/.test(r.F) && !isBan) return true;      // yalnız bildiren hücrede banın ayarları kullanılmaz
    if (!rHas(ban)) return false;
    var pm = String(cv(ban)) === 'perm';
    if (r.F === 'DUR' || r.F === 'WATCH' || r.F === 'REP') return pm;            // süre, izleme ve tekrar yalnız geçici banda
    if (r.F === 'DNDN') return !pm;                                              // silinmez eşiği yalnız doğrudan kalıcı banda
    // silinmez işareti: kalıcı banda (hücrenin silinmez eşiği yoksa) ve kalıcıya alma açıkken
    if (r.F === 'DND') return pm ? rHas(rk(r.L, r.P, 'DNDN')) : String(cv(rk(r.L, r.P, 'REP'))) === '0';
    return false;
  }
  function ldTip(k) { return ldOff(k) ? t('ld_off_dep') : kHint(k).replace(/<[^>]+>/g, ''); }
  function rSize(L) { return L === 'N16' ? 65536 : L === 'PFX' ? Math.pow(2, 32 - Number(cv('RULE_PFX_WIDEST'))) : L === 'WID' ? Math.pow(2, 32 - Number(cv('RULE_WID_BITS'))) : 256; }
  // süre ayarının birimi ve önerileri hücre alanında alanın türünden (WIN: kalıcı sayan yollarda gün, dağınık yolda saat; WATCH gün)
  function dselOf(k) {
    if (DSEL[k]) return DSEL[k];
    var r = rParse(k); if (!r) return null;
    if (r.F === 'WIN') return r.P === 'SLOW' ? [3600, [24, 48, 72, 120, 168, 336, 720]] : [86400, [30, 60, 90, 180, 365]];
    return r.F === 'WATCH' ? [86400, [30, 60, 90, 180, 365, 730]] : null;
  }
  // kuralın cümlesi (yol başına bir cümle; değişen değer vurgulu): tablonun üstündeki özet ve dar kapta yolun bloğunun başı
  function rSentence(L, P) {
    function V(k, x) { return '<b' + (CFG && String(cv(k)) !== String(CFG.values[k]) ? ' class="ag-chg"' : '') + '>' + esc(x) + '</b>'; }
    function K(F) { return rk(L, P, F); }
    function dd() { var k = K('DUR'), v = String(cv(k)), b = CFG.tblk || {}; return V(k, v === 'csf' && b.csf ? dur(b.csf) : tbName(v)); }
    // her seviyede aynı kurucu (1.16.8; önce bloğun üç ayrı cümlesi vardı): sayılan (yolun sözü + varsa dönemi) → sonuç → otomatik geçici
    // banda izleme ve tekrar. Blokta "eşik aşılınca" seçimi yok: sonuç ban türünden. Kalıcı ban seçiliyken hücrenin silinmez eşiği
    // (DNDN) varsa işaret ona, yoksa silinmez işaretine (DND) bağlı
    var act = !rHas(K('ACT')) || String(cv(K('ACT'))) === 'ban', pm = String(cv(K('BAN'))) === 'perm', dn = rHas(K('DND')) && String(cv(K('DND'))) !== '0';
    var res = !act ? V(K('ACT'), t('sm_r_warn')) : !pm ? t('sm_r_temp', dd()) : rHas(K('DNDN')) ? V(K('BAN'), t('sm_r_perm', '')) + t('sm_r_dndn', V(K('DNDN'), num(cv(K('DNDN'))))) : V(K('BAN'), t('sm_r_perm', dn ? t('sm_dnd') : ''));
    var kp = t('sm_k_' + P, V(K('N'), num(cv(K('N'))))) + (rHas(K('WIN')) ? ' ' + t('sm_win', V(K('WIN'), dselName(K('WIN'), cv(K('WIN'))))) : '');
    var u = t('sm_u_' + L, '', rHas(K('SUB')) ? V(K('SUB'), num(cv(K('SUB')))) : '', kp, res);
    // otomatik geçici ban: birim izlenir; izlemede tekrarı
    if (act && !pm && rHas(K('WATCH'))) u += ' ' + t('sm_u_w', V(K('WATCH'), dselName(K('WATCH'), cv(K('WATCH')))),
      String(cv(K('REP'))) === '0' ? V(K('REP'), t('sm_rep0')) : t('sm_rep', V(K('REP'), String(cv(K('REP')))), dn ? V(K('DND'), t('sm_dnd')) : ''));
    // devre dışı yol da ne yapacağını söyler (2026-12-05, kullanıcı: "panele bakan anlamıyor"): önce yalnız "X devre dışı." yazıyordu,
    // masaüstünde o da görünmüyordu — kapalı yolun ne saydığı hiçbir yerde okunmuyordu
    return rOn(L, P) ? u : esc(t('sm_off')) + ' ' + esc(t('sm_if')) + ' ' + u;
  }
  // özet her yolu yazar, her cümlenin başında yolun adı (sütun başlığıyla aynı; kullanıcı: "hangi satır hangi ayardan anlaşılmıyor"):
  // etkinler önce, devre dışılar soluk (açılınca ne yapacağıyla); hiçbiri etkin değilse önce bunu söyler. Dar kapta cümle zaten
  // yolun başlığının altında (ag-ld-bs), orada ad yinelenmez
  function rSum(L) {
    var P = rPaths(L), on = P.filter(function (x) { return rOn(L, x); }), off = P.filter(function (x) { return !rOn(L, x); });
    function one(x, c) { return '<p' + c + '><span class="ag-ld-sp">' + esc(t('rp_' + x)) + '</span> ' + rSentence(L, x) + '</p>'; }
    return (on.length ? '' : '<p>' + esc(t('sm_none')) + '</p>') + on.map(function (x) { return one(x, ''); }).join('') +
      off.map(function (x) { return one(x, ' class="ag-muted"'); }).join('');
  }
  function ruleTable(L, errs) {
    var PT = rPaths(L), onOff = [['1', t('on')], ['0', t('off')]];
    function C(inner, k, x) { var ch = k && CFG && String(cv(k)) !== String(CFG.values[k]);
      return '<div class="ag-ld-c' + (x || '') + (ch ? ' changed' : '') + (k && errs[k] ? ' bad' : '') + (k && ldOff(k) ? ' off' : '') + '"' + (k ? ' data-k="' + k + '" title="' + esc(ldTip(k)) + '"' : '') + '>' + inner + '</div>'; }
    // DAR KAP (1.15.187; kullanıcı: "telefonda sütunlar birbiriyle karışıyor"): tablo yol başına bloğa döner — yolun adı, kendi cümlesi
    // (ag-ld-bs), altında yalnız o yolun ayarları; satır adı hücrenin üstünde (data-r). DOM masaüstü tablosunun sırasında kalır, dar kapta
    // CSS order (--o = yol × 100 + 10 + satır) hücreleri yola göre dizer: giriş kutuları tek yerde, kopya yok
    var RW = 0;
    function row(F, cs) { RW++; var lab = t('rf_' + F), sub = DICT[LANG]['rf_' + F + '_s'];
      return '<div class="ag-ld-r">' + esc(lab) + (sub ? '<small>' + esc(t('rf_' + F + '_s')) + '</small>' : '') + '</div>' + cs.map(function (h, i) {
        return h.replace(/^<div /, '<div style="--o:' + ((i + 1) * 100 + 10 + RW) + '" data-r="' + esc(lab) + '" '); }).join(''); }
    function unit(x) { return ' <span class="ag-unit">' + esc(x) + '</span>'; }
    function nt(x) { return '<div class="ag-ld-n">' + esc(x) + '</div>'; }
    function sel(k, nm) {   // seçenekleri şemadan (CFG_SCHEMA o:) gelen ayarın seçim listesi; adı cfgShow ile aynı işlev
      var v = String(cv(k));
      return '<select class="ag-input ag-sel" id="ag-f-' + k + '" data-cfg="' + k + '">' + (cfgSch(k).o || [v]).map(String).map(function (o) {
        return '<option value="' + o + '"' + (o === v ? ' selected' : '') + '>' + esc(nm(o)) + '</option>'; }).join('') + '</select>';
    }
    function ctl(P, F) {   // alanın girişi — türü alandan: her seviyede ve yolda aynı
      var k = rk(L, P, F), b = CFG.tblk || {};
      if (F === 'ON') return seg(k, onOff);
      if (F === 'N') return numBox(k) + unit(t('ld_ip'));
      if (F === 'SUB') return numBox(k) + unit(t('ld_su_' + L));
      if (F === 'WIN' || F === 'WATCH') return durSel(k) + (F === 'WATCH' ? nt(t('ld_watch_n')) : '');
      if (F === 'DNDN') return numBox(k) + nt(t('ld_dnd_n'));
      if (F === 'DUR') return sel(k, tbName) + (b.csf && String(cv(k)) === 'csf' ? nt(t('tb_now_' + (b.csrc || 'def'), dur(b.csf), b.tp)) : '');
      return sel(k, function (v) { return cfgShow(k, v); });   // ACT, BAN, REP, DND: değerin adı Kaydet penceresiyle aynı işlevden
    }
    return '<div class="ag-ld-sum" id="ag-ld-sum">' + rSum(L) + '</div>' +
      '<div class="ag-ladder" role="table" data-lv="' + L + '" style="--ld-n:' + PT.length + '">' +
      '<div class="ag-ld-h ag-ld-h0"></div>' + PT.map(function (P, i) { return '<div class="ag-ld-h" style="--o:' + ((i + 1) * 100) + '">' + esc(t('rp_' + P)) + '<small>' + esc(t('rp_h_' + P)) + '</small></div>'; }).join('') +   // yolun ne saydığı başlığın altında (her genişlikte)
      PT.map(function (P, i) { return '<div class="ag-ld-bs" data-p="' + P + '" style="--o:' + ((i + 1) * 100 + 5) + '">' + rSentence(L, P) + '</div>'; }).join('') +
      rFields(L).map(function (F) { return row(F, PT.map(function (P) {
        if (rHas(rk(L, P, F))) return C(ctl(P, F), rk(L, P, F));
        // ayarsız bilgi hücresi de yolun durumunu izler (devre dışı yolda soluk; dar kapta gizli) — data-on="SEVİYE:YOL"
        return F === 'WIN' && P === 'SAME' ? C('<span class="ag-muted">' + esc(t('ld_now')) + '</span>', '', rOn(L, P) ? '' : ' off').replace('<div ', '<div data-on="' + L + ':' + P + '" ') : C('<span class="ag-muted">—</span>', '', ' na'); })); }).join('') +
      '</div><div class="ag-ld-notes" id="ag-ld-notes">' + ldNotes(errs, L) + '</div>';
  }
  // tablonun altındaki notlar: hatalı değer, eşik değişince deneme turu yönlendirmesi (thrImpact), otomatik ban seçiliyse kapsamı ve
  // banlanmayan durumlar; yazarken refreshSaveBar yeniler
  function ldNotes(errs, L) {
    var KS = rKeysOf(L), ban = L !== 'B24' && rPaths(L).some(function (P) { return rHas(rk(L, P, 'ACT')) && rOn(L, P) && String(cv(rk(L, P, 'ACT'))) === 'ban'; });
    var er = KS.filter(function (k) { return errs[k]; }).map(function (k) { return '<div class="ag-warn-t">' + esc(kName(k) + ': ' + errs[k]) + '</div>'; }).join('');
    // CSF'e bağlı sınırlar (1.16.51; motor config get): lfd hatalı girişleri hep kalıcı banlıyorsa geçici tekil sayan yollar boşa durur;
    // csf.deny dolu ve en eski tarihli tekil sayılan dönemden yeniyse dönem fiilen o tarihe kadar gider (CSF liste dolunca en eskiyi siler)
    var cs = '', on = function (P) { return rPaths(L).indexOf(P) >= 0 && rOn(L, P); };
    if (CFG.lfd_perm === 1 && (on('SAME') || on('SLOW'))) cs += '<div class="ag-field-i">' + esc(t('ld_lfdperm')) + '</div>';
    var dAge = CFG.deny_old > 0 ? Math.floor((nowSec() - CFG.deny_old) / 86400) : -1, dFull = CFG.deny_lim > 0 && CFG.deny_n >= CFG.deny_lim * 0.9;
    var wMax = ['PERM', 'ALL'].filter(on).map(function (P) { return +cv(rk(L, P, 'WIN')) || 0; }).reduce(function (a, b) { return Math.max(a, b); }, 0);
    if (dFull && dAge >= 0 && wMax > dAge) cs += '<div class="ag-field-i">' + esc(t('ld_denyold', num(CFG.deny_n), num(CFG.deny_lim), dayStr(CFG.deny_old), dur(dAge * 86400))) + '</div>';
    return er + cs + (ban ? '<div class="ag-warn-t">' + esc(t('rb_w', num(rSize(L)))) + '</div>' : '') +
      KS.map(function (k) { return errs[k] ? '' : thrImpact(k); }).filter(Boolean).filter(function (x, i, a) { return a.indexOf(x) === i; }).map(function (x) { return '<div class="ag-field-i">' + esc(x) + '</div>'; }).join('');
  }
  // seviye seçici + seçili seviyenin kuralları. Değişikliği olan seviye işaretli (görünmeyen seviyedeki taslak gözden kaçmasın)
  function rulesHtml(errs) {
    var LV = rOrd('lv').filter(function (L) { return rPaths(L).length; }), L = LV.indexOf(UI.rl) >= 0 ? UI.rl : LV[0];
    function chg(x) { return rKeysOf(x).some(function (k) { return String(cv(k)) !== String(CFG.values[k]) || errs[k]; }); }
    function bits(k) { var r = cfgRange(k) || [0, -1], o = []; for (var i = r[0]; i <= r[1]; i++) o.push(String(i)); return o; }
    var wide = function (v) { return t('wide_v', v, num(Math.pow(2, 32 - Number(v)))); };
    return '<div class="ag-chips ag-rl" role="tablist">' + LV.map(function (x) {
        return '<button type="button" class="ag-chip' + (x === L ? ' on' : '') + '" role="tab" aria-selected="' + (x === L) + '" data-act="rulelv" data-v="' + x + '">' + esc(t('rl_' + x)) +
          (chg(x) ? '<i class="ag-rl-dot" title="' + esc(t('rl_chg')) + '"></i>' : '') + '</button>'; }).join('') + '</div>' +
      '<p class="ag-sec-lead ag-rl-lead">' + esc(t('rl_h_' + L)) + '</p>' +
      (L === 'PFX' ? selField('RULE_PFX_WIDEST', bits('RULE_PFX_WIDEST'), wide) : L === 'WID' ? selField('RULE_WID_BITS', bits('RULE_WID_BITS'), wide) : '') +
      ruleTable(L, errs) + (L === 'B24' ? field('WATCH_DAYS', errs) : '');
  }
  // Eşiğin etkisi panelde hesaplanmaz: hangi bloğun banlanacağını turun kararı belirler (izin kaydı, ülke / sağlayıcı kapsaması, sunucu
  // IP'si, susturma…). Önce panel blok eşiği için tekil sayısından "yaklaşık N blok" diyordu; tur o blokların bir kısmını banlamazdı.
  // Tam sonuç: Kaydet çubuğundaki "Kaydetmeden önce dene" (motorun deneme turu, kaydedilmemiş eşiklerle). Ağ eşiğinde 1.15.75'ten beri böyle.
  function thrImpact(k) {
    if (!CFG || String(cv(k)) === String(CFG.values[k]) || !(+cv(k) > 0) || !cfgTry(k) || !/^RULE_[A-Z0-9]+_[A-Z]+_N$/.test(k)) return '';
    return t(+cv(k) > +CFG.values[k] ? 'imp_up' : 'imp_try');
  }
  function seg(k, opts) {
    return '<div class="ag-chips">' + opts.map(function (o) {
      return '<button type="button" class="ag-chip' + (String(cv(k)) === String(o[0]) ? ' on' : '') + '" data-act="cfgchip" data-k="' + k + '" data-v="' + esc(o[0]) + '">' + esc(o[1]) + '</button>';
    }).join('') + '</div>';
  }
  function saveBar() {
    if (!CFG) return '';
    var ch = changedKeys(), errs = cfgErrors(), bad = Object.keys(errs).length > 0;
    if (!ch.length) return '';
    if (UI.saving) return '<div class="ag-savebar"><span><span class="ag-spin"></span> ' + esc(t('sv_wait')) + '</span></div>';

    var canTry = ch.some(function (k) { return cfgTry(k); });
    // hata varsa hangi bölümde olduğu yazılır (Kaydet o yüzden kapalı)
    var badIn = bad ? settingsSections().filter(function (x) { return x.keys.some(function (k) { return errs[k]; }); }).map(function (x) { return x.label; }) : [];
    return '<div class="ag-savebar"><span>' + t('dirty_n', ch.length) + (badIn.length ? ' · <span class="ag-warn-t">' + esc(t('save_bad_in', badIn.join(', '))) + '</span>' : '') + '</span><div class="ag-grow"></div>' +
      '<button class="ag-btn" data-act="cfgdiscard">' + t('discard') + '</button>' +
      (canTry ? '<button class="ag-btn" data-act="cfgtry"' + (bad ? ' disabled' : '') + '>' + IC.eye + t('try_save') + '</button>' : '') +
      '<button class="ag-btn ag-btn-primary" data-act="cfgsave"' + (bad ? ' disabled' : '') + '>' + t('save') + '</button></div>';
  }
  function settingsView() {
    if (!CFG) { loadCfg(); return '<div class="ag-card" style="padding:40px;text-align:center"><span class="ag-spin"></span></div>'; }
    var errs = cfgErrors(), mailDirty = String(cv('ALERT_MAIL')) !== String(CFG.values.ALERT_MAIL);
    function card(icon, title, hint, inner) {
      return '<section class="ag-card"><div class="ag-card-h"><h2>' + IC[icon] + esc(title) + '</h2>' + (hint ? '<span class="ag-hint">' + esc(hint) + '</span>' : '') + '</div>' +
        '<div class="ag-form">' + inner + '</div></section>';
    }
    var isWhm = String(cv('ALERT_MAIL')) === 'whm';
    // olay × kanal tablosu (EV_KINDS, chEff); bir kanalın kartı (e-posta adresi / Slack denemesi) yalnız o kanala en az bir olay gidiyorsa çizilir
    var EVK = EV_KINDS.map(function (x) { return [x, 'ic_' + { FIREWALL: 'fw', LISTFULL: 'list', RUN: 'run', SOURCE: 'source', REVIEW: 'review', SVCX: 'svcx', DIGEST: 'digest' }[x]]; });
    var mOn = EV_KINDS.some(function (x) { return chEff('IE_' + x) === '1'; }), sOn = EV_KINDS.some(function (x) { return chEff('IC_' + x) === '1'; });
    var evKeys = ['NOTIFY', 'DIGEST'].concat(EVK.map(function (x) { return 'IE_' + x[0]; }), EVK.map(function (x) { return 'IC_' + x[0]; }));
    var evChanged = evKeys.some(function (k) { return DRAFT[k] !== undefined && String(DRAFT[k]) !== String(CFG.values[k]); });
    var ntCh = '<div class="ag-field w' + (evChanged ? ' changed' : '') + '">' +
      '<table class="ag-evm"><thead><tr><th></th><th>' + esc(t('st_mail_c')) + '</th><th>Slack' + (CFG.slack ? '' : '<div class="ag-muted ag-evm-na" title="' + esc(t('nt_h_noslack')) + '">' + esc(t('nt_noslack_s')) + '</div>') + '</th></tr></thead><tbody>' +
      EVK.map(function (x) { return '<tr><td>' + esc(t(x[1])) + '<div class="ag-evm-w">' + esc(t(x[1] + '_w', num(cv('LIST_WARN_PCT') || 80), dur((+cv('SLACK_BATCH_MIN') || 60) * 60))) + '</div></td>' + ['IE_', 'IC_'].map(function (p) { var k = p + x[0], on = chEff(k) === '1', na = p === 'IC_' && !CFG.slack;
        return '<td><button type="button" class="ag-chk' + (on ? ' on' : '') + (na ? ' na' : '') + '"' + (na ? ' disabled title="' + esc(t('nt_h_noslack')) + '"' : '') + ' data-act="evchip" data-k="' + k + '" aria-pressed="' + on + '" aria-label="' + esc(t(x[1]) + ' · ' + (p === 'IE_' ? t('st_mail_c') : 'Slack')) + '">' + (on ? IC.check : '') + '</button></td>'; }).join('') + '</tr>'; }).join('') +
      '</tbody></table></div>';
    var ntMail = (mOn ? '<div class="ag-field' + (errs.ALERT_MAIL ? ' bad' : '') + (mailDirty ? ' changed' : '') + '"><div class="ag-field-l"><label for="ag-f-mail">' + t('st_mail') + '</label></div>' +
      '<div class="ag-fstack ag-mailst">' +
      '<div class="ag-chips"><button type="button" class="ag-chip' + (isWhm ? ' on' : '') + '" data-act="mailmode" data-v="whm">' + t('mail_whm') + '</button>' +
      '<button type="button" class="ag-chip' + (isWhm ? '' : ' on') + '" data-act="mailmode" data-v="custom">' + t('mail_custom') + '</button></div>' +
      (isWhm ? '' : '<input class="ag-input" id="ag-f-mail" data-cfg="ALERT_MAIL" type="email" autocomplete="off" style="width:100%;max-width:380px" value="' + esc(cv('ALERT_MAIL')) + '">') + '</div>' +
      '<div class="ag-field-h">' + (errs.ALERT_MAIL ? esc(errs.ALERT_MAIL) : isWhm ? (CFG.whm_contact && CFG.whm_contact !== 'root@localhost' ? esc(t('mail_whm_h', CFG.whm_contact)) : t('mail_whm_none')) : t('st_mail_h')) + '</div></div>' : '');
    var ntLang = '<div class="ag-field"><div class="ag-field-l"><label>' + t('st_lang') + '</label></div>' + seg('MSG_LANG', [['tr', 'Türkçe'], ['en', 'English']]) +
      '<div class="ag-field-h">' + t('st_lang_h') + '</div></div>';   // Genel bölümünde (günlük, mail ve panel dili bildirimden geniş)
    var dgOn = chEff('IE_DIGEST') === '1' || chEff('IC_DIGEST') === '1';   // özet açık mı: Olaylar tablosundaki satırından (ayrı anahtar yok)
    var ntDg = '<p class="ag-stb-lead">' + (dgOn ? esc(t('st_digest_h')) : '<span style="color:var(--ag-warn)">' + esc(t('st_digest_off')) + '</span>') +
      ' <button class="ag-link" data-act="digestprev">' + t('digest_prev') + '</button></p>' +
      selField('DIGEST_DAY', ['1', '2', '3', '4', '5', '6', '7'], dayLong) +
      selField('DIGEST_HOUR', Array.apply(null, Array(24)).map(function (_, i) { return String(i); }), hourName);
    var ntMt = (mOn ? '<div class="ag-field"><button class="ag-btn" data-act="cfgtest"' + (mailDirty ? ' disabled' : '') + '>' + IC.inbox + t('st_test') + '</button>' +
      '<div class="ag-field-h">' + (mailDirty ? t('st_test_dirty') : t('st_test_h') + ' ' + esc(CFG.values.ALERT_MAIL === 'whm' ? (CFG.whm_contact || 'root@localhost') : CFG.values.ALERT_MAIL)) + '</div></div>' : '');
    var ntSt = (sOn ? field('SLACK_BATCH_MIN', errs) + '<div class="ag-field"><button class="ag-btn" data-act="ictest"' + (CFG.slack ? '' : ' disabled') + '>' + IC.bell + t('ic_test') + '</button>' +
      '<div class="ag-field-h">' + (CFG.slack ? t('ic_test_h') : esc(t('nt_h_noslack'))) + '</div></div>' : '');
    // kartlar sınıfına göre: hangi olay hangi kanala → kanalların kendisi (e-posta, Slack) → haftalık özetin günü
    var notify = card('list', t('st_events'), '', ntCh) + (mOn ? card('inbox', t('st_mail_c'), '', ntMail + ntMt) : '') + (sOn ? card('bell', 'Slack', '', ntSt) : '') +
      card('clock', t('st_digest'), '', ntDg);
    // grup kartı: her ayar grubu kendi kartında (bölüm içi büyük harfli alt başlık yerine); bölümün açıklaması kartların üstünde tek satır
    function gc(icon, k, inner, hint) { return card(icon, t(k), hint || '', inner); }
    function lead(txt) { return '<p class="ag-sec-lead">' + esc(txt) + '</p>'; }
    var thr = gc('ban', 'g_blk', rulesHtml(errs)) + (function () {
      // lfd'nin ağ banı (LF_NETBLOCK; 1.15.178): açıksa kapatma önerisi, eklenti kapattıysa geri açma. Aç / kapa öteki anahtarlarla AYNI
      // bileşen (seg çipi → taslak "CSF_NETBLOCK" → Kaydet çubuğu onayı → motor --config netblock); kapalı ve eklentinin değilse kart yok
      var N = CFG.netblock; if (!N || !(N.on || N.mine)) return '';
      var k = 'CSF_NETBLOCK', lock = !N.w ? t('nb_ro') : !N.on && !N.mine ? t('nb_hand') : '';
      var sw = seg(k, [['1', t('on')], ['0', t('off')]]); if (lock) sw = sw.replace(/<button /g, '<button disabled title="' + esc(lock) + '" ');
      return gc('alert', 'nb_h', '<div class="ag-field' + (String(cv(k)) !== String(CFG.values[k]) ? ' changed' : '') + '"><div class="ag-field-l"><label>' + esc(t('k_CSF_NETBLOCK')) + '</label></div>' + sw +
        '<div class="ag-field-h">' + esc(t('nb_d', N.cls === 'B' ? '/16' : N.cls === 'A' ? '/8' : '/24', num(N.cnt), dur(N.int))) + '</div></div>' +
        (N.on ? '<div class="ag-warnbox">' + esc(t('nb_rec')) + '</div>' : '<div class="ag-note">' + esc(t('nb_off_mine')) + '</div>'));
    })();
    var cronCur = String(CFG.values.CRON_MIN || '');
    // sunucuda olmayan araca ait ayar gösterilmez ya da kilitli: crontab yoksa zamanlama, Imunify yoksa onun yenilemesi
    var depS = function (k) { var d = (CFG.deps || []).filter(function (x) { return x.k === k; })[0]; return d ? d.s : 'ok'; };
    var sched = '<div class="ag-field' + (String(cv('ENABLED')) !== String(CFG.values.ENABLED) ? ' changed' : '') + '"><div class="ag-field-l"><label>' + t('k_ENABLED') + '</label></div>' +
      seg('ENABLED', [['1', t('en_1')], ['0', t('en_0')]]) + '<div class="ag-field-h">' + esc(t('h_ENABLED')) + '</div></div>' +
      '<div class="ag-field"><div class="ag-field-l"><label>' + t('k_cron') + '</label></div>' +
      (depS('crontab') === 'ok' ? seg('CRON_MIN', [['*/5', t('cron_5')], ['*/10', t('cron_10')], ['*/15', t('cron_15')], ['*/30', t('cron_30')], ['0', t('cron_0')]]) +
        '<div class="ag-field-h">' + (cronCur ? '' : '<span style="color:var(--ag-warn)">' + esc(t('cron_none_h')) + '</span> ') + t('st_sched_h') + (cronCur && ['*/5', '*/10', '*/15', '*/30', '0'].indexOf(cronCur) < 0 ? ' (' + esc(cronCur) + ')' : '') + '</div>'
        : '<div class="ag-field-h"><span style="color:var(--ag-warn)">' + esc(t('dep_crontab_x')) + '</span></div>') + '</div>';
    // birleşik dosya (SVC_EXPORT): CSF'e giden izinli servis listesi tek dosyada, ModSecurity / PHP için; yazılınca isteğe bağlı web sunucusu
    // yeniden yüklemesi (SVC_EXPORT_RELOAD). Ayarlar → Dışarıdan alınan bilgiler → İzinli servis listeleri kartında (listenin nasıl işlediği;
    // listenin kendisi Sağlayıcılar'da). Kaydedince PROV_KEYS üzerinden hemen uygulanır (dosya sonraki turu beklemez).
    function svcxFields() {
      var X = CFG.svcx || {}, xOn = String(cv('SVC_EXPORT')) === '1', sOn = String(cv('SVC_ALLOW')) === '1';
      function bool(k, lbl, h) {
        return '<div class="ag-field' + (String(cv(k)) !== String(CFG.values[k]) ? ' changed' : '') + '"><div class="ag-field-l"><label>' + esc(lbl) + '</label></div>' +
          seg(k, [['1', t('on')], ['0', t('off')]]) + '<div class="ag-field-h">' + esc(h) + '</div></div>';
      }
      var st = X.n ? t('pv_svcx_st', num(X.n), rel(X.t)) : t('pv_svcx_none');
      if (X.rt) st += ' · ' + t(X.rc === '0' ? 'pv_svcx_rl' : 'pv_svcx_rlf', rel(X.rt), X.rc) + (X.rc !== '0' && X.re ? ': ' + X.re : '');
      return bool('SVC_EXPORT', t('svcx_on'), t('pv_svcx_h')) +
        '<div class="ag-bagli' + (xOn ? '' : ' off') + '">' + bool('SVC_EXPORT_RELOAD', t('k_SVC_EXPORT_RELOAD'), t('pv_svcx_rl_h')) + '</div>' +
        '<dl class="ag-kv ag-svcx-kv" style="padding:0">' + (X.f ? '<dt>' + esc(t('svcx_file')) + '</dt><dd class="ag-mono" style="word-break:break-all">' + esc(X.f) + '</dd>' : '') +
        '<dt>' + esc(t('svcx_state')) + '</dt><dd>' + esc(st) + '</dd></dl>' +
        (X.cr && X.ct >= (X.t || 0) ? '<div class="ag-warn-t">' + esc(t('pv_svcx_bad', rel(X.ct), X.ce || '')) + '</div>' : '') +
        (xOn && !sOn ? '<div class="ag-note">' + esc(t('pv_svcx_nosvc')) + '</div>' : '') +
        (!xOn && X.n ? '<div class="ag-note">' + esc(t('pv_svcx_off')) + '</div>' : '');
    }
    var src = gc('search', 'g_own', '<div class="ag-field"><div class="ag-field-l"><label>' + t('k_LOOKUP') + '</label></div>' + seg('LOOKUP', [['1', t('on')], ['0', t('off')]]) +
      '<div class="ag-field-h">' + (CFG.dns_tool ? hintMore('LOOKUP') : '<span style="color:var(--ag-warn)">' + t('st_nodns') + '</span>') + '</div></div>' +
      '<div class="ag-bagli' + (String(cv('LOOKUP')) === '0' ? ' off' : '') + '">' + field('LOOKUP_TIMEOUT', errs) + field('BACKFILL_MAX', errs) + field('IMUNIFY_BACKFILL', errs) + osTable(errs) + '</div>' + netFilesField(errs) + field('NET_RIS_PEERS', errs)) +
      (function () {
        var RF = CFG.rf || {}, lkOff = String(cv('LOOKUP')) === '0';
        function lst(o) { return !o || !o.on ? t('stb_off') : (o.n ? t('stb_lists', num(o.n)) + ' · ' : '') + (o.over ? t('stb_lst_over', num(o.over)) : o.t ? t('stb_last', rel(o.t)) : t('stb_never')); }
        // yerel ağ verisi (1.18.0; tools/net-data.sh): kendi satırı — kayıt sayısı, en eski son indirme, indirilemeyen dosya ve sebebi (motorun net_json'ı)
        function netNow(f) {
          var a = [f.over ? t('stb_net_over', num(f.over), f.e || '') : f.t ? t('stb_net', num(f.n || 0), rel(f.t)) : t('stb_never')];
          if (f.e && !f.over) a.push(t('stb_net_bad', f.e));
          return a.join(' · ');
        }
        function lstBad(o) { return !!(o && o.on && o.over); }   // motorun ölçütü (lst_over: …_FAIL_DAYS), bildirimle aynı
        var rows = [{ rf: 'cloud', name: t('g_cl'), how: t('stb_how_lst'), cells: STB_RF.cloud, now: lst(RF.cloud), off: !(RF.cloud || {}).on && String(cv('CLOUD_BAN')) !== '1', warn: lstBad(RF.cloud) },
          { rf: 'svc', name: t('g_svc'), how: t('stb_how_lst'), cells: STB_RF.svc, now: lst(RF.svc), off: !(RF.svc || {}).on && String(cv('SVC_ALLOW')) !== '1', warn: lstBad(RF.svc) },
          (function (f) { var on = String(cv('NET_FILES') || '') !== '';
            return { rf: on && f.on ? 'net' : '', name: t('stb_net_r'), how: t('stb_how_net'), cells: STB_RF.net, off: !on, now: on ? netNow(f) : t('stb_net_none'), warn: on && !!(f.over || f.e) }; })(RF.net || {}),
          { rf: 'own', name: t('stb_own_r'), how: t('stb_how_own', cv('BACKFILL_MAX')), cells: STB_RF.own, now: lkOff ? t('stb_off') : (RF.own || {}).over ? t('stb_own_over', num(RF.own.over)) : t('stb_own', num((RF.own || {}).n || 0)), off: lkOff, warn: !lkOff && !!(RF.own || {}).over }];
        if (depS('imunify') === 'ok') rows.push({ rf: 'imu', name: t('stb_imu_r'), how: t('stb_how_imu'), cells: STB_RF.imu, warn: !!(RF.imu || {}).over,
          now: (RF.imu || {}).over ? t('stb_imu_over', num(RF.imu.over)) : (RF.imu || {}).t ? t('stb_imu', num(RF.imu.n || 0)) + ' · ' + t('stb_last', rel(RF.imu.t)) : t('stb_never') });
        var CD = RF.cdn || {};
        rows.push({ rf: 'cdn', name: t('stb_cdn_r'), how: t('stb_how_cdn'), cells: STB_RF.cdn, warn: !!CD.over,
          now: CD.over ? t('stb_cdn_over', num(CD.over)) + (CD.e ? ': ' + CD.e : '') : CD.t ? t('stb_cdn', num(CD.n || 0)) + ' · ' + t('stb_last', rel(CD.t)) : t('stb_never') });
        // CSF blok listeleri: indirmeyi lfd yapar (süre listenin csf.blocklists satırında: hücre "—", Nasıl işler söyler), "Şimdi yenile" yok; ölçüm motorun
        // bkl_over'ı (bildirimle aynı)
        var BK = RF.bkl || {};
        rows.push({ rf: '', name: t('stb_bkl_r'), how: t('stb_how_bkl'), cells: STB_RF.bkl,
          off: !BK.n, warn: !!BK.over, now: !BK.n ? t('stb_bkl_none') : BK.over ? t('stb_bkl_over', num(BK.over), BK.bad || '') : t('stb_bkl', num(BK.n)) + (BK.t ? ' · ' + t('stb_last', rel(BK.t)) : '') });
        rows.forEach(function (r) { if (r.rf && !r.off) r.act = '<button type="button" class="ag-btn ag-btn-ghost ag-btn-sm" data-act="rfnow" data-v="' + r.rf + '" data-n="' + esc(r.name) + '">' + esc(t('rf_now')) + '</button>'; });
        return gc('clock', 'g_rf', '<p class="ag-stb-lead">' + esc(t('stb_rf_lead')) + '</p>' +
          setTable([[t('stb_src'), ''], [t('stb_ref'), t('stb_ref_h')], [t('stb_fail'), t('stb_fail_h')], [t('stb_now'), '']], rows, errs) + hourField());
      })() +
      gc('check', 'g_svcx', svcxFields());
    var LG = CFG.log || {}, rot = !!LG.rotate;
    var old = gc('clock', 'g_old', field('BLOCK_EXPIRE_DAYS', errs) + field('BLOCK_ACTIVE_DAYS', errs) +
      '<div class="ag-field"><div class="ag-field-l"><label>' + t('k_BLOCK_EXPIRE_AUTO') + '</label></div>' + seg('BLOCK_EXPIRE_AUTO', [['1', t('on')], ['0', t('off')]]) +
      '<div class="ag-field-h">' + t('h_BLOCK_EXPIRE_AUTO') + '</div></div>');
    var rvc = gc('list', 'g_review', field('REVIEW_DAYS', errs) + field('REPEAT16_MIN', errs));      // Ban kuralları'nda: listede kalma süresi kuralların çıktısına ait
    var EV = CFG.ev || {};
    // günlük: logrotate yönetiyorsa iki ayarı (boyut, arşiv sayısı) kendi kartında; yönetmiyorsa süre öteki kayıtlarla aynı tabloda
    var logc = !rot ? '' : gc('terminal', 'g_log', ['LOG_ROTATE_MB', 'LOG_ROTATE_KEEP'].map(function (k) { return field(k, errs); }).join('') +
      '<div class="ag-field"><div class="ag-field-l"><label>' + t('k_logfile') + '</label></div><div class="ag-loginfo">' +
      t('log_rot', esc(bytes(LG.bytes)), num(LG.archives), num(CFG.values.LOG_ROTATE_MB || 1), num(CFG.values.LOG_ROTATE_KEEP || 5)) + '</div></div>');
    var keepc = gc('list', 'g_keep', '<p class="ag-stb-lead">' + esc(t('stb_keep_lead')) + '</p>' + setTable([[t('stb_rec'), ''], [t('stb_keep'), t('stb_keep_h')], [t('stb_now'), '']],
      [{ name: t('stb_ev_r'), how: t('stb_how_ev'), cells: STB_KEEP.ev, now: t('stb_ev_now', num(EV.n || 0), EV.oldest ? rel(EV.oldest) : '—', bytes(EV.bytes || 0)) },
       { name: t('stb_run_r'), how: t('stb_how_run'), cells: STB_KEEP.run, now: t('stb_run_now', num(EV.runs || 0), EV.runs_oldest ? rel(EV.runs_oldest) : '—') },
       { name: t('stb_bl_r'), how: t('stb_how_bl'), cells: STB_KEEP.bl, now: t('stb_bl_now', num(EV.bl_n || 0), EV.bl_oldest ? rel(EV.bl_oldest) : '—', num(EV.bl_on || 0), bytes(EV.bl_bytes || 0)) }]
        .concat(rot ? [] : [{ name: t('stb_log_r'), how: t('stb_how_log'), cells: STB_KEEP.log, now: t('log_lines', num(LG.lines), LG.oldest ? rel(LG.oldest) : '—', bytes(LG.bytes || 0)) }]), errs));
    // sınırın yanında doluluk: Genel bakıştaki kartlarla aynı veri (S.usage) ve aynı eşik (fillCls: LIST_WARN_PCT turuncu, en az %90 kırmızı)
    function fill(pair, limit) {
      var used = (pair || [])[0] || 0, lim = (pair || [])[1] || limit || 0;
      if (!lim) return '—';
      var p = Math.round(used * 100 / lim), cls = fillCls(p) ? ' ' + fillCls(p) : '';
      return '<div class="ag-left ag-fill' + cls + '"><span>' + esc(t('k_lines', num(used), num(lim))) + ' · ' + (LANG === 'tr' ? '%' + p : p + '%') + '</span>' +
        '<div class="ag-days"><i style="width:' + Math.min(100, p) + '%"></i></div></div>';
    }
    var U = (S && S.usage) || {};
    var csf = '<dl class="ag-kv" style="padding:0">' +
      '<dt>' + t('csf_deny') + '</dt><dd>' + fill(U.perm, CFG.csf.deny_limit) + '</dd>' +
      '<dt>' + t('csf_temp') + '</dt><dd>' + fill(U.temp, CFG.csf.temp_limit) + '</dd></dl>' +
      '<a class="ag-btn ag-btn-sm" href="../configserver/csf.cgi" target="_top">' + IC.ext + t('csf_open') + '</a>' + field('LIST_WARN_PCT', errs);
    var secs = settingsSections(), cur = secs.filter(function (x) { return x.k === UI.st; })[0] || secs[0];
    // bölüm sırası önceliğe göre: önce eklentinin kendisi (çalışıyor mu, ne sıklıkla, hangi dilde), sonra kurallar, bildirim, kaynaklar, sunucu
    // her bölüm aynı kalıpla açılır: tek satır açıklama + kartlar (bazısında açıklama olmayınca bölümler arası geçişte içerik kayıyordu)
    var body = cur.k === 'general' ? lead(t('st_general_h')) + card('play', t('st_general'), '', sched + ntLang)   // tek grup: bölümle aynı adlı tek kart
      : cur.k === 'thr' ? lead(t('st_thr_h')) + thr + rvc + old                 // eski banlar ve listede kalma süresi de ban kuralı
      : cur.k === 'notify' ? lead(t('st_notify_h')) + notify
      : cur.k === 'src' ? lead(t('st_src_h')) + src
      : cur.k === 'server' ? lead(t('st_server_h')) + updCard() + card('shield', t('st_csf'), t('st_csf_h'), csf) + depsCard() + abuseCard(card) + keepc + logc   // günlük dosyası sunucu işi
      : lead(t('st_hist_h')) + events(true);
    var nav = secs.map(function (x) {
      return '<button class="ag-setnav-i' + (x.k === cur.k ? ' on' : '') + '" data-act="st" data-s="' + x.k + '"' + (x.k === cur.k ? ' aria-current="page"' : '') + '>' +
        IC[x.icon] + '<span>' + esc(x.label) + '</span><i class="ag-setnav-dot' + secState(x) + '" title="' + esc(dotTitle(secState(x), x)) + '"></i></button>';
    }).join('');
    return '<div class="ag-setwrap"><nav class="ag-setnav" aria-label="' + esc(t('tab_settings')) + '">' + nav + '</nav>' +
      '<div class="ag-setmain ag-setform">' + body + '</div></div>' +
      '<div id="ag-savebar-slot">' + saveBar() + '</div>';
  }
  function pausedBar() {         // genel anahtar kapalı: tek tıkla sürdür
    return S.enabled === false ? '<div class="ag-oldbar ag-svcfail">' + IC.alert + '<span>' + esc(t('paused_bar')) + '</span>' +
      '<button class="ag-btn ag-btn-sm ag-btn-primary" data-act="resume"' + (busy ? ' disabled' : '') + '>' + esc(t('resume')) + '</button></div>' : '';
  }
  // liste uyarı süresinden (…_FAIL_DAYS, gün) uzun süredir indirilemiyor mu — motorun lst_over'ıyla aynı ölçüt; şerit (svcFailBar) ve
  // Sağlayıcılar katman kartı buradan. Önce katman kartı kiralık listede her hatayı, izinli serviste kendi kopyasını sayıyordu
  function failOld(days) { var now = nowSec(); return function (x) { return !!(x.e && x.f > 0 && now - x.f > (days || 3) * 86400); }; }
  function svcFailBar() {        // izinli servis listesi uyarı süresinden uzun süredir indirilemiyorsa (motor da bildirim gönderir)
    var sv = (S.prov || {}).svc || {}, cl = (S.prov || {}).cloud || {};
    var bad = sv.on ? (sv.src || []).filter(failOld((S.config || {}).svc_fail)).map(function (x) { return svName(x.n) + ' (' + feText(x.e) + ')'; }) : [];
    var cbad = cl.on ? (cl.src || []).filter(failOld((S.config || {}).cloud_fail)).map(function (x) { return clName(x.n) + ' (' + feText(x.e) + ')'; }) : [];
    function bar(msg) { return '<div class="ag-oldbar ag-svcfail">' + IC.alert + '<span>' + esc(msg) + '</span><button class="ag-btn ag-btn-sm" data-act="tab" data-tab="prov">' + esc(t('svcfail_go')) + '</button></div>'; }
    // öteki kaynaklar (ASN verisi, sahip bilgisi, Imunify360 listesi, CDN taraması, birleşik dosya) sağlık kaydından: aynı çubuk, düğme
    // ayarın yerine (Ayarlar → Kaynaklar ve yenileme). Önce yalnız iki liste çubuk alıyordu; ötekiler bant çipinin ipucunda kalıyordu
    // (telefonda ipucu yok). KARARLAR 7, bulgu 96
    function bar2(x) { return '<div class="ag-oldbar ag-svcfail">' + IC.alert + '<span>' + esc(hrLine(x.k, x.m) + ' · ' + t('hr_since', rel(x.t0))) + '</span>' +
      '<button class="ag-btn ag-btn-sm" data-act="tab" data-tab="settings" data-s="src">' + esc(t('srcfail_go')) + '</button></div>'; }
    return (bad.length ? bar(t('svcfail_bar', bad.join(', '))) : '') + (cbad.length ? bar(t('clfail_bar', cbad.join(', '))) : '') +
      hrList().filter(function (x) { return /^(NetFail|OwnFail|ImuFail|CdnFail|BklFail|SvcxFail)$/.test(x.k); }).map(bar2).join('');
  }
  function cfgTab() { return UI.tab === 'settings' || UI.tab === 'prov'; }   // ayar taslağı tutan sekmeler
  /* Sağlayıcılar sekmesi: kim saldırıyor → etkisi ne → banla, tek ekranda */
  function provTab() {
    if (!CFG) { loadCfg(); return '<div class="ag-card" style="padding:40px;text-align:center"><span class="ag-spin"></span></div>'; }
    var errs = cfgErrors();
    function card(icon, title, hint, inner) {
      return '<section class="ag-card ag-setform"' + (icon === 'globe' ? ' id="ag-prov-card"' : '') + '><div class="ag-card-h"><h2>' + IC[icon] + esc(title) + '</h2>' + (hint ? '<span class="ag-hint">' + esc(hint) + '</span>' : '') + '</div>' +
        '<div class="ag-form">' + inner + '</div></section>';
    }
    ASN_ROW_ACT = true; var top = topAsn(); ASN_ROW_ACT = false;
    var evAll = evList().filter(function (e) { return e.type === 'provider' || e.type !== 'health_fail' && evIn('fail', e.type); }).sort(function (a, b) { return b.t - a.t; });
    var EP = ltPage('pev', evAll, 'side');
    var pseen = {}, ev = EP.shown.map(function (e, i) { return evRowHtml(e, 'pev' + i, { seen: pseen }); }).join('');   // Geçmiş satırıyla aynı işlev
    var evc = '<section class="ag-card"><div class="ag-card-h"><h2>' + IC.list + esc(t('pv_ev_t')) + '</h2>' + (evAll.length ? countBadge(num(evAll.length)) : '') + '</div><div class="ag-card-b">' +
      (ev || '<div class="ag-empty ag-empty-sm">' + esc(t('pv_ev_none')) + '</div>') + EP.pager + '</div></section>';
    var cov = (S.groups || []).filter(grpCov);   // daha geniş aralık banı, sağlayıcı, kiralık liste ya da ülke banının içinde (tek karar)
    function provName(a) {        // "DIGITALOCEAN-ASN - DigitalOcean, LLC, US" → "DigitalOcean, LLC"; bulut listesi → liste adı
      if (/^cloud:/.test(a)) return t('v_cloud', clName(a.slice(6)));
      var b = (S.asn_banned || []).filter(function (x) { return 'AS' + x.asn === a; })[0], n = String((b && b.name) || '');
      return shortName(n);
    }
    var ccl = true;               // başlık ve açıklama üç engeli birden anar
    var CP = ltPage('cov', cov, 'side');   // önce aynı çizimde iki kez çağrılıyordu
    var covc = cov.length ? '<section class="ag-card"><div class="ag-card-h"><h2>' + IC.shield + esc(t(ccl ? 'pv_cov_t2' : 'pv_cov_t')) + '</h2>' + countBadge(num(cov.length)) +
      '<span class="ag-hint" style="width:100%">' + esc(t(ccl ? 'pv_cov_h2' : 'pv_cov_h')) + '</span></div><div class="ag-card-b">' +
      CP.shown.map(function (g) {
        var what = g.kind === 'partial' ? t('kind_partial') + ' · ' + grpRule(g) : t('kind_' + g.kind);
        var gc = grpCov(g), an = g.pcov ? provName(g.pcov) : '', first = firstIp(g.cidr);
        // aralık kartını, AS rozeti sağlayıcı kartını açar (her yerdeki gibi)
        // eylemler öğenin menüsünde (öteki listelerle aynı objActs; önce yalnız tek "Banı kaldır" düğmesi vardı)
        return '<div class="ag-cov-r">' + cidrLink(g.cidr) +
          menu('cv:' + g.cidr, objActs(itemState(g.cidr)).concat([MI.ipcard(first)])) +
          '<div class="ag-cov-m"><span>' + esc(what) + (g.dnd ? ' · ' + t('dnd_s') : '') + '</span>' +
          (gc.k === 'geo' ? '<span class="ag-cov-a"><span class="ag-org">' + esc(gc.a) + '</span></span>' :
          !g.pcov ? '<span class="ag-cov-a"><span class="ag-org">' + addrHtml(t('cov_under', g.under)) + '</span></span>' :
          /^cloud:/.test(g.pcov) ? '<span class="ag-cov-a"><span class="ag-org">' + esc(an) + '</span></span>' :
          '<span class="ag-cov-a">' + asnB(g.pcov, an) + (an ? '<span class="ag-org">' + esc(an) + '</span>' : '') + '</span>') + '</div></div>';
      }).join('') +
      CP.pager + (cov.length > 1 ? '<div class="ag-card-f"><button class="ag-btn ag-btn-sm ag-btn-danger" data-act="pcovall">' + esc(t('pv_cov_all', num(cov.length))) + '</button></div>' : '') + '</div></section>' : '';
    return provLayers() + '<div class="ag-grid ag-provtab"><div class="ag-col">' + provView(errs) + '</div><div class="ag-col">' + top + covc + evc + '</div></div>' +
      '<div id="ag-savebar-slot">' + saveBar() + '</div>';
  }
  /* Ayarlar → Sağlayıcı banı: ASN banı ve izinli servisler. İstenen durum ayarlarda; motor her turda CSF'te kurar */
  var PROV_KEYS = ['ASN_BAN', 'ASN_LIST', 'SVC_ALLOW', 'SVC_SOURCES', 'SVC_EXTRA', 'SVC_URLS', 'SVC_SKIP', 'SVC_EXCEPT', 'CLOUD_BAN', 'CLOUD_SOURCES', 'CLOUD_TCP', 'CLOUD_UDP', 'CLOUD_MODES', 'CLOUD_URLS', 'CLOUD_EXTRA', 'SRC_LABELS', 'ENABLED', 'SVC_EXPORT', 'SVC_EXPORT_RELOAD'];
  var CLOUD_CAT = ['gcp', 'aws', 'azure', 'oracle', 'digitalocean', 'linode', 'vultr'];
  var SVC_CAT = ['google', 'bing', 'microsoft365', 'apple', 'duckduckgo', 'openai', 'anthropic', 'stripe', 'mollie', 'uptimerobot', 'pingdom', 'statuscake', 'monitoring360', 'shortpixel', 'quiccloud'];
  // Kendi kutu ve kaynaklarınızın görünen başlıkları SRC_LABELS'ta: "tür:ad=başlık" ve "tür:kutu:d=açıklama" (başlık
  // encodeURIComponent ile; ayar boşlukla ayrılır). İç ad (kutu--kaynak) başlıktan üretilir, kullanıcı görmez.
  function srcLabels(g) {
    var m = {};
    String((g || cv)('SRC_LABELS') || '').split(/\s+/).forEach(function (e) { var i = e.indexOf('='); if (i > 0) { try { m[e.slice(0, i)] = decodeURIComponent(e.slice(i + 1)); } catch (x) { /* bozuk kod: yok sayılır */ } } });
    return m;
  }
  function encLbl(v) { return encodeURIComponent(v).replace(/[!'()*]/g, function (c) { return '%' + c.charCodeAt(0).toString(16).toUpperCase(); }); }
  function setLabels(L, key, v) { L = L.filter(function (e) { return e && e.slice(0, e.indexOf('=')) !== key; }); if (v) L.push(key + '=' + encLbl(v)); return L; }
  // Kaynak satırı "adres[|süzgeç[|desen]]" (motor ve araçlarla aynı). Süzgeç ayarda kodlu: "j:alan=değer&…" (JSON nesneleri) ya da
  // "t:metin" (satırlar), "-" = süzgeçsiz; ekranda "alan=değer&…" ve "~metin". Desen: adres bir sayfaysa listenin bağlantısı (* her şey)
  function fltShow(f) {
    f = String(f || ''); var dc = function (x) { try { return decodeURIComponent(x); } catch (e) { return x; } };
    if (f.indexOf('t:') === 0) return '~' + dc(f.slice(2));
    if (f.indexOf('j:') === 0) return f.slice(2).split('&').map(function (c) { var i = c.indexOf('='); return i < 0 ? dc(c) : dc(c.slice(0, i)) + '=' + dc(c.slice(i + 1)); }).join('&');
    return '';
  }
  function fltEnc(v) {           // ekrandaki süzgeç → ayardaki biçim; '' = süzgeç yok; null = hatalı
    v = String(v || '').trim(); if (!v) return '';
    if (v.charAt(0) === '~') return v.length > 1 ? 't:' + encLbl(v.slice(1)) : null;
    var parts = v.split('&').map(function (c) { var i = c.indexOf('='); return i > 0 ? encLbl(c.slice(0, i).trim()) + '=' + encLbl(c.slice(i + 1).trim()) : null; });
    return parts.some(function (x) { return x === null; }) ? null : 'j:' + parts.join('&');
  }
  function srcParts(rest) { var a = String(rest || '').split('|'); return { u: a[0] || '', f: a.length > 1 ? a[1] : null, l: a.length > 2 ? a[2] : null }; }
  function slugOf(v) {           // başlık → iç ad parçası: Türkçe harf sadeleşir, küçük harf, rakam ve tek tire
    var tr = { 'ç': 'c', 'ğ': 'g', 'ı': 'i', 'ö': 'o', 'ş': 's', 'ü': 'u', 'Ç': 'c', 'Ğ': 'g', 'İ': 'i', 'Ö': 'o', 'Ş': 's', 'Ü': 'u' };
    return String(v || '').replace(/[çğıöşüÇĞİÖŞÜ]/g, function (c) { return tr[c]; }).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 28).replace(/-+$/, '');
  }
  // Liste adları her ekranda tek biçimde: hazır liste kendi adıyla, kendi kutunuz başlığıyla, kutu altındaki kaynak "Kutu · kaynak"
  function clName(n) {           // kiralık liste: "aws", "x-hetzner", "x-aws--us-east-2"
    n = String(n || ''); var LB = srcLabels();
    if (/^as\d+$/.test(n)) { var ai = asnInfo('AS' + n.slice(2)); return 'AS' + n.slice(2) + (ai.name ? ' ' + shortName(ai.name) : ''); }   // sağlayıcının kuralı ("as<N>")
    function one(k) { var key = 'cl_' + k, v = t(key); return LB['cl:' + k] || (v === key ? k : v); }
    if (n.indexOf('x-') !== 0) return one(n);
    var r = n.slice(2), i = r.indexOf('--');
    return i < 0 ? one(r) : one(r.slice(0, i)) + ' · ' + (LB['cl:' + r] || r.slice(i + 2));
  }
  // liste indirilemedi sebebi: durum dosyasının hata kodu (tools/cloud-ban.sh fetch_to, FETCH_CODE) → metin; motorun fe_text'iyle aynı eşleme
  function feText(code) {
    var p = String(code || '').split(':'), k = p[0];
    if (k === 'timeout') return p[1] ? t('fe_timeout', p[1]) : t('fe_toolto');
    if (k === 'http' || k === 'tls' || k === 'curl' || k === 'shrink' || k === 'short') return t('fe_' + k, num(+p[1] || 0), num(+p[2] || 0));
    return /^(partial|dns|conn|badjson|nolink|empty|noflt|badgz|badfmt|noapp)$/.test(k) ? t('fe_' + k) : t('fe_old');
  }
  // IP kartı "Kim": sağlayıcının, ülkenin ve duyurulan aralığın kaynağı (motorun owner_resolve'u: asrc / csrc / psrc; serr = sorulamayan
  // sahip kaynakları ve sebepleri, 1.16.20). Kaynak adı src_<ad> (csf, local, cymru, ripestat, cache)
  function ownSrc(d) {
    var nm = function (x) { return x === 'cache' ? t('src_cache', d.serr || '—') : t('src_' + x); }, p = [];
    if (d.asn && d.asrc) p.push(t('src_prov', nm(d.asrc)));
    if (d.cc && d.csrc) p.push(t('src_cc', nm(d.csrc)));
    if (d.pfx) p.push(t('src_pfx', d.pfxc ? t('src_pfxc', d.serr || '—') : !d.psrc ? nm('cymru') : d.serr ? t('src_after', nm(d.psrc), d.serr) : nm(d.psrc)));
    else if (d.serr) p.push(t('src_pfx', t('src_serr', d.serr)));
    return p.length ? fact(t('l_src'), '<span title="' + esc(t('src_h')) + '">' + esc(p.join(' · ')) + '</span>') : '';
  }
  function svName(n) {           // izinli servis kaynağı: "google-common", "extra-odeme", "extra-google--yeni"
    n = String(n || ''); var LB = srcLabels();
    function one(k) { var v = t('pv_src_' + k); if (LB['svc:' + k]) return LB['svc:' + k]; if (v !== 'pv_src_' + k) return v;
      var c = /^([a-z0-9]+)-(.+)$/.exec(k), w = c && t('pv_src_' + c[1]); return c && w !== 'pv_src_' + c[1] ? w + ' · ' + c[2] : k; }   // hazır kaynağın alt listesi: "google-common" → "Google · common" (motorun sv_one'ı)
    if (n.indexOf('extra-') === 0) { var r = n.slice(6), i = r.indexOf('--'); return i < 0 ? one(r) : one(r.slice(0, i)) + ' · ' + (LB['svc:' + r] || r.slice(i + 2)); }
    var v = t('svs_' + n); return v !== 'svs_' + n ? v : one(n);
  }
  // Kutular: hazır gelenler yalnız başlangıç; her kutu ad + bir ya da daha çok kaynak (adres). Ayar anahtarları aynı:
  // hazır kutu *_SOURCES'ta, kapatılan hazır kaynak SVC_SKIP'te, değiştirilmiş adres *_URLS'te, kendi kaynaklarınız *_EXTRA'da
  // "ad|adres" ("kutu--kaynak|adres" o kutunun kaynağı). Kutuda duran kaynak etkindir; × kaldırır, "Ekle" geri getirir.
  function srcCards(kind, vals) {
    var cl = kind === 'cl', P = (S && S.prov) || {}, D = (cl ? P.cloud : P.svc) || {}, CAT = cl ? CLOUD_CAT : SVC_CAT;
    var g = vals ? function (k) { return vals[k]; } : cv;
    var on = String(g(cl ? 'CLOUD_SOURCES' : 'SVC_SOURCES') || '').split(',').filter(Boolean);
    var skip = cl ? [] : String(g('SVC_SKIP') || '').split(',').filter(Boolean);
    var ov = String(g(cl ? 'CLOUD_URLS' : 'SVC_URLS') || '').split(/\s+/).filter(Boolean);
    function over(nm) { var x = ov.filter(function (e) { return e.indexOf(nm + '|') === 0; })[0]; return x ? x.slice(nm.length + 1) : ''; }
    function lab(k) { return cl ? clName(k) : t('pv_src_' + k); }
    var cards = {}, order = [], restore = [], LB = srcLabels(g);
    function card(k) { if (!cards[k]) { cards[k] = { k: k, subs: [], builtin: CAT.indexOf(k) >= 0 }; order.push(k); } return cards[k]; }
    CAT.forEach(function (k) {
      var defs = cl ? [k + '|' + ((D.cat || {})[k] || '')] : String((D.cat || {})[k] || '').split(' ').filter(Boolean);
      if (on.indexOf(k) < 0) { restore.push({ t: 'card', k: k, label: lab(k), pot: cl ? +((D.pot || {})[k] || 0) : 0 }); return; }
      defs.forEach(function (e) {
        var nm = e.slice(0, e.indexOf('|')), def = e.slice(e.indexOf('|') + 1), sl = t('svs_' + nm);
        var o = srcParts(over(nm)), fd = cl ? (D.fcat || {})[k] || '' : '', ld = cl ? (D.lcat || {})[k] || '' : '';
        var s = { id: 'b:' + nm, nm: nm, src: nm, def: def, url: o.u || def, builtin: true, label: cl || sl === 'svs_' + nm ? lab(k) : sl,
          fdef: fd, ldef: ld, flt: o.f === null ? fd : o.f === '-' ? '' : o.f, lnk: o.l === null ? ld : o.l === '-' ? '' : o.l };
        // çıkarılan alt liste kutuda da söylenir (1.15.149): açıklama kataloğun metni ("GPTBot, arama botu, ChatGPT"), GPTBot çıkarılınca da
        // anıyordu (canlıda görüldü)
        if (skip.indexOf(nm) >= 0) { restore.push({ t: 'sub', k: k, nm: nm, label: lab(k) + ' · ' + s.label }); (card(k).off = card(k).off || []).push(s.label); }
        else card(k).subs.push(s);
      });
    });
    String(g(cl ? 'CLOUD_EXTRA' : 'SVC_EXTRA') || '').split(/\s+/).filter(Boolean).forEach(function (e) {
      var i = e.indexOf('|'), n = e.slice(0, i), j = n.indexOf('--'), o = srcParts(e.slice(i + 1));
      card(j < 0 ? n : n.slice(0, j)).subs.push({ id: 'x:' + n, nm: n, src: (cl ? 'x-' : 'extra-') + n, url: o.u, builtin: false, own: j >= 0,
        flt: o.f && o.f !== '-' ? o.f : '', lnk: o.l && o.l !== '-' ? o.l : '',
        label: LB[kind + ':' + n] || (j < 0 ? LB[kind + ':' + n] || n : n.slice(j + 2)) });
    });
    var src = D.src || [];
    var list = order.map(function (k) {
      var c = cards[k]; if (!c.subs.length) return null;
      c.label = c.builtin ? lab(k) : LB[kind + ':' + k] || k;
      c.desc = c.builtin ? t((cl ? 'cl_' : 'pv_src_') + k + '_d') : LB[kind + ':' + k + ':d'] || t('pv_card_own');
      c.n = 0; c.last = 0; c.fail = null; c.pot = 0; c.wide = 0; c.wm = 0;
      c.subs.forEach(function (s) {
        var x = src.filter(function (y) { return y.n === s.src; })[0];
        s.n = x ? x.c || 0 : 0; c.n += s.n;
        if (x && x.w > 0) { c.wide += x.w; c.wm = x.wm || c.wm; }   // sınırdan geniş olduğu için alınmayan aralıklar (araç sayar, 1.16.45)
        if (x) { c.last = Math.max(c.last, x.t || 0); if (x.e && !c.fail) { c.fail = x; c.failSub = s; } }
        if (cl) c.pot += +((D.pot || {})[s.src] || 0);
      });
      return c;
    }).filter(Boolean);
    return { cards: list, restore: restore };
  }
  // kutudaki bir kaynağı (alt listeyi) kaldırma: kutudaki çip ve adres düzenleyicisinin satırı aynı eylem ve metin
  // (1.15.132: düzenleyicide satır kaldırılamıyordu, yalnız çipte × vardı)
  function subRm(kind, s, cls, body) { return '<button type="button" class="' + cls + '" data-act="srcrm" data-v="' + kind + '|' + esc(s.id) + '" title="' + esc(t('pv_sub_rm', s.label)) + '" aria-label="' + esc(t('pv_sub_rm', s.label)) + '">' + body + '</button>'; }
  function srcCardHtml(kind, c, saved) {
    var ed = UI.urlEdit === kind + ':' + c.k;
    var line = c.fail ? t('pv_tile_fail', c.fail.f ? rel(c.fail.f) : '—', (c.subs.length > 1 ? c.failSub.label + ': ' : '') + feText(c.fail.e)) : c.n ? t('pv_src_t', num(c.n), c.last ? rel(c.last) : '—') : '';
    var sv = saved ? saved.cards.filter(function (x) { return x.k === c.k; })[0] : null;
    var unsaved = !sv || c.subs.some(function (s) { return !sv.subs.some(function (y) { return y.id === s.id && y.url === s.url; }); });
    var subs = c.subs.length > 1 ? '<div class="ag-tile-subs">' + c.subs.map(function (s) {
      var h = s.builtin ? t('svs_' + s.nm + '_h') : '';
      return '<span class="ag-chip ag-chip-xs on"' + (h && h !== 'svs_' + s.nm + '_h' ? ' title="' + esc(h) + '"' : '') + '>' + esc(s.label) + (s.n ? ' <span class="ag-muted">' + num(s.n) + '</span>' : '') +
        subRm(kind, s, 'ag-chip-x', IC.x) + '</span>';
    }).join('') + '</div>' : '';
    return '<div class="ag-tile on' + (ed ? ' ed' : '') + '"><div class="ag-tile-m"><b>' + esc(c.label) + '</b><small title="' + esc(c.desc) + '">' + esc(c.desc) + '</small>' +
      (line ? '<em' + (c.fail ? ' class="bad"' : '') + '>' + esc(line) + (c.wide > 0 ? ' · <span title="' + esc(t('pv_src_wide_h')) + '">' + esc(t('pv_src_wide', num(c.wide), '/' + (c.wm || 16))) + '</span>' : '') + '</em>' : '<em class="ag-muted">' + esc(t(unsaved ? 'pv_tile_wait' : 'pv_tile_none')) + '</em>') +
      (c.off && c.off.length ? '<em class="ag-muted ag-tile-off">' + esc(t('pv_tile_off', c.off.join(', '))) + '</em>' : '') +
      (kind === 'cl' ? (c.pot ? '<em class="pot" title="' + esc(t('pv_tile_pot_h', num(c.pot))) + '">' + esc(t('pv_tile_pot', num(c.pot))) + '</em>' : '') + clTileMode(c.subs.map(function (x) { return clPol(x.src); }), srcKey(c), c.label) +
        '<div class="ag-tile-det">' + detBtn(srcKey(c)) + '</div>' : kind === 'svc' && c.n ? '<div class="ag-tile-det">' + detBtn(srcKey(c, 'svc')) + '</div>' : '') + '</div>' +
      '<div class="ag-tile-acts"><button type="button" class="ag-tile-ed" data-act="srcedit" data-v="' + kind + ':' + esc(c.k) + '" aria-expanded="' + ed + '" title="' + esc(t('pv_tile_addr_h')) + '">' + IC.sliders + esc(t('pv_tile_addr')) + '</button>' +
      '<button type="button" class="ag-tile-rm" data-act="srcrm" data-v="' + kind + '|card:' + esc(c.k) + '" title="' + esc(t('pv_card_rm', c.label)) + '" aria-label="' + esc(t('pv_card_rm', c.label)) + '">' + IC.x + '</button></div>' + subs + '</div>';
  }
  // açık kutunun adres düzenleyicisi (kutuların altında): her kaynak ayrı satır; hazır kaynakta değiştirilmişse "Varsayılana dön"
  function srcEditor(kind, c) {
    var cl = kind === 'cl', own = false;
    var rows = c.subs.map(function (s) {
      var ch = s.builtin && (s.url !== s.def || s.flt !== s.fdef || s.lnk !== s.ldef); if (!s.builtin) own = true;
      var attr = 'data-f="u"';
      var fx = '<div class="ag-url-x"><input class="ag-input ag-mono" data-f="f" spellcheck="false" placeholder="' + esc(t('m_add_flt_ph')) + '" value="' + esc(fltShow(s.flt)) + '" aria-label="' + esc(t('m_add_flt')) + '" title="' + esc(t('m_add_flt')) + '">' +
        '<input class="ag-input ag-mono" data-f="l" spellcheck="false" placeholder="' + esc(t('m_add_lnk_ph')) + '" value="' + esc(s.lnk) + '" aria-label="' + esc(t('m_add_lnk')) + '" title="' + esc(t('m_add_lnk')) + '"></div>';
      var nameIn = !s.builtin && (c.subs.length > 1 || s.own) ? '<input class="ag-input ag-url-lbl" data-lbl="' + kind + '|' + esc(s.nm) + '" maxlength="60" spellcheck="false" placeholder="' + esc(t('m_add_sname')) + '" value="' + esc(s.label) + '" aria-label="' + esc(t('m_add_sname')) + '">' : '';
      return '<div class="ag-urled-r" data-src="' + kind + '|' + (s.builtin ? 'b' : 'x') + '|' + esc(s.nm) + '"' + (s.builtin ? ' data-def="' + esc(s.def) + '" data-fdef="' + esc(s.fdef) + '" data-ldef="' + esc(s.ldef) + '"' : '') + '>' +
        (c.subs.length > 1 ? '<div class="ag-urled-rh">' + (!nameIn ? '<span class="ag-muted">' + esc(s.label) + '</span>' : '<span></span>') + subRm(kind, s, 'ag-link', esc(t('pv_sub_rm_s'))) + '</div>' : '') +
        '<div class="ag-url-in">' + nameIn + '<input class="ag-input ag-mono" ' + attr + ' spellcheck="false" value="' + esc(s.url) + '" aria-label="' + esc(t('m_add_url')) + '">' +
        (ch ? statePill('warn', t('pv_url_changed')) + '<button type="button" class="ag-link" data-act="' + (cl ? 'cloudurlreset' : 'svcurlreset') + '" data-k="' + esc(s.nm) + '">' + esc(t('pv_url_reset')) + '</button>' : '') + '</div>' + fx + '</div>';
    }).join('');
    var LB = srcLabels(), head = c.builtin ? '' : '<div class="ag-urled-r ag-urled-meta"><label>' + esc(t('m_add_title')) + '<input class="ag-input" data-lbl="' + kind + '|' + esc(c.k) + '" maxlength="60" spellcheck="false" value="' + esc(LB[kind + ':' + c.k] || c.k) + '"></label>' +
      '<label>' + esc(t('m_add_desc')) + '<input class="ag-input" data-lbl="' + kind + '|' + esc(c.k) + ':d" maxlength="120" spellcheck="false" placeholder="' + esc(t('pv_card_own')) + '" value="' + esc(LB[kind + ':' + c.k + ':d'] || '') + '"></label></div>';
    return '<div class="ag-urled"><div class="ag-urled-h"><b>' + esc(t('pv_ed_t', c.label)) + '</b><button type="button" class="ag-link" data-act="srcedit" data-v="">' + esc(t('pv_ed_close')) + '</button></div>' + head + rows +
      '<div class="ag-urled-add"><button type="button" class="ag-btn ag-btn-sm" data-act="srcadd" data-v="' + kind + '|' + esc(c.k) + '">' + IC.plus + esc(t('pv_src_add')) + '</button></div>' +
      '<div class="ag-muted">' + esc(t(cl ? 'cl_urls_h' : 'pv_urls_h') + ' ' + t('m_add_flt_h')) + '</div>' +
      (cl && c.k === 'azure' ? '<div class="ag-note">' + esc(t('cl_azure_h')) + '</div>' : '') + '</div>';
  }
  // Kaynak ayrıntısı: sağlayıcı (ASnnn) ve kiralık liste kutusu (cl:ad[+ad…]) için aynı bölüm. Özet ve ihlal eden IP tablosu hemen
  // (motorun --src-ips çıktısı: kutudaki sayıyla aynı kaynaklar), son 24 saatin istekleri düğmeyle (Etkisini ölç, aynı anahtarla).
  // Değiştirilebilen durum (B1, 1.15.131): durumun kendisi tıklanır ("Kapalı: Web ⚙"), yanında ayrı "Ne kapatılsın" / "Değiştir" yok.
  // Kiralık liste kutusu, ortak port listesi ve sonradan eklenen her "durum + değiştir" bu bileşenden (tests/tek-kaynak)
  // Kaynak ayrıntısı düğmesi (B2, 1.15.131): sağlayıcı satırı, kiralık liste kutusu ve CSF blok listesi aynı düğme ("Ayrıntı" / açıkken "Gizle")
  function detBtn(key) { var sd = UI.srcd === key; return '<button type="button" class="ag-btn ag-btn-sm" data-act="srcinfo" data-v="' + esc(key) + '" aria-expanded="' + sd + '">' + (sd ? IC.x + esc(t('pv_imp_hide')) : IC.search + esc(t('sd_btn'))) + '</button>'; }
  function stLink(text, attrs) { return '<button type="button" class="ag-stlink" ' + attrs + ' title="' + esc(t('st_change')) + '">' + esc(text) + IC.sliders + '</button>'; }
  function clTileMode(P, key, label) {   // kuralı gösteren ve değiştiren bağlantı: kurallar aynıysa onu, değilse "farklı" yazar; tıklanınca kural penceresi
    var same = P.every(function (p) { return clPolKey(p) === clPolKey(P[0]); });
    return '<em class="cm">' + stLink(same ? ucf(clPolText(P[0])) : t('cm_mixed'), 'data-act="clmode" data-v="' + esc(key) + '" data-n="' + esc(label) + '"') + '</em>';
  }
  function srcKey(c, kind) { return (kind === 'svc' ? 'svc:' : 'cl:') + c.subs.map(function (s) { return s.src; }).join('+'); }   // svc: izinli servis kutusu (1.16.31)
  function loadSrcIps(k, force) {
    UI.srcip = UI.srcip || {};
    var d = UI.srcip[k]; if (d && d !== 'wait' && !force && nowSec() - (d._at || 0) < 60) return;
    UI.srcip[k] = 'wait';
    api('src_ips', { asn: k }).then(function (r) { if (r) r._at = nowSec(); UI.srcip[k] = r; render(); });
  }
  function svcKnown(k) { return SVC_IN.indexOf(k) >= 0; }
  // her şeyi kapatmayan kuralla banlı sağlayıcının, kuralının kapatmadığı servislerdeki ihlal eden IP'leri: { servis: [IP…] } ya da null.
  // Kaynak ayrıntısının verisi (--src-ips); Sağlayıcılar sekmesinde yüklenir, Genel bakış yalnız yüklenmişi gösterir (her açılışta bütün
  // sağlayıcılar için istek açılmasın). pol: hangi kurala göre (Sağlayıcılar sekmesi taslağın kuralıyla clPol, Genel bakış uygulananla asnPol)
  function asnGap(a, pol) {
    var D = (UI.srcip || {})[a];
    if (!D && UI.tab === 'prov') { loadSrcIps(a); return null; }
    if (!D || D === 'wait' || !D.ok) return null;
    var by = {}; pol = pol || asnPol(a);
    (D.ips || []).forEach(function (r) { var k = r[1]; if (!svcKnown(k) || polCloses(pol, k)) return; var L = by[k] = by[k] || []; if (L.indexOf(r[0]) < 0) L.push(r[0]); });
    return Object.keys(by).length ? by : null;
  }
  function asnGapNote(gp, cls) {   // satır notu: hangi serviste kaç IP, ilk üç adres (bağlantı: IP kartı); ipucu iki seçeneği anlatır
    return gp ? '<div class="' + cls + '" title="' + esc(t('ap_row_h')) + '">' + esc(t('ap_row', Object.keys(gp).map(function (k) { return t('svc_' + k) + ' ' + t('im_ip_n', num(gp[k].length)); }).join(', '))) + ' · ' +
      Object.keys(gp).reduce(function (x, k) { return x.concat(gp[k]); }, []).filter(function (v, j, X) { return X.indexOf(v) === j; }).slice(0, 3).map(cidrLink).join(', ') + '</div>' : '';
  }
  // Sağlayıcılar sekmesine geçip (ayarlar yüklenince) taslağa bir işlem uygular: kartlardan ekleme / kaldırma / kural değiştirme tek yol
  function provGo(op) {
    if (UI.tab === 'prov' && CFG) { if (op) op(); return; }
    UI.pendingProv = op || null; UI.tab = 'prov'; history.replaceState(null, '', '#prov'); CFG = null; DRAFT = {}; UI.asnRaw = null; render(); window.scrollTo(0, 0);
  }
  function asnPol(a) {              // sağlayıcının kuralı: banlıysa motorun UYGULADIĞI (S.asn_banned: how + tcp / udp; ayarlar yüklü olmayan
    // ekranlarda da doğru), değilse ayardaki kuralı (kaydı yoksa web). Düzenleme (taslak) clPol('as<N>') ile, durum bununla
    var n = String(a || '').replace(/^AS/i, ''), b = asnBan(n);
    if (b && b.how !== 'cloud') return b.how === 'all' ? { mode: 'all', svc: [], x: '' } : { mode: b.how === 'exc' ? 'exc' : 'legacy', svc: [], x: '', tcp: String(b.tcp || ''), udp: String(b.udp || '') };
    return clPol('as' + n);
  }
  function ccPol(all) { var dp = S.dports || []; return all ? { mode: 'all', svc: [], x: '' } : { mode: 'legacy', svc: [], x: '', tcp: String(dp[0] || ''), udp: String(dp[1] || '') }; }
  function srcDetailHtml(k, label, ctx) {
    var D = (UI.srcip || {})[k];
    // ctx.card: sağlayıcı kartının içinde (başlık ve kapat bağlantısı kartın kendisinde)
    var h = ctx.card ? '<div class="ag-srcd ag-srcd-card">' : '<div class="ag-srcd" id="ag-srcd"><div class="ag-srcd-h"><b>' + esc(t('sd_t', label)) + '</b><button type="button" class="ag-link" data-act="srcinfo" data-v="' + esc(k) + '">' + esc(t('pv_ed_close')) + '</button></div>';
    if (!ctx.card) h += '<p>' + esc(ctx.state) + '</p>';   // kartta durum kartın Güvenlik duvarı satırında (bir kez)
    if (!D || D === 'wait') h += '<p class="ag-muted"><span class="ag-spin ag-spin-sm"></span> ' + esc(t('sd_load')) + '</p>';
    else if (!D.ok) h += '<p class="ag-muted">' + esc(D.error === 'no_asn_data' ? t(ctx.cc ? 'cc_nozone' : 'pv_imp_nodata') : D.error === 'no_list' ? t('sd_nolist') : D.error === 'no_v4' ? t('sd_nov4') : tErr(D.message || D.error || '?')) + '</p>';
    else {
      var L = D.ips || [], sv = {}; L.forEach(function (r) { sv[r[1]] = (sv[r[1]] || 0) + 1; });
      h += '<p>' + esc(D.n ? t('sd_n', num(D.n)) + ' · ' + countList(sv) : t('sd_n0')) + '</p>';
      var known = Object.keys(sv).filter(function (x) { return x !== 'repeat' && x !== 'other' && x !== 'norec' && x !== 'scan'; });
      if (ctx.cl) {                   // kiralık liste ve sağlayıcı: öneri kuralın kendisine göre — kapatmadığı servislerde ihlal var mı.
        // "Kuralı değiştir" yalnız Sağlayıcılar sekmesinde (ayarlar yüklü, taslağa yazılır); kartta aynı işlem kartın düğmesinden
        var open2 = known.filter(function (x) { return !polCloses(ctx.pol, x); });
        if (known.length && (open2.length || ctx.banned)) h += '<p class="ag-muted">' + esc(open2.length ? t('sd_h_open_cl', open2.map(svcLabel).join(', ')) : t('sd_h_ok_cl')) +
          (open2.length && !ctx.card ? ' <button type="button" class="ag-link" data-act="clmode" data-v="' + esc(k) + '" data-n="' + esc(label) + '">' + esc(t('cm_chg2')) + '</button>' : '') + '</p>';
      } else if (ctx.svc) h += known.length ? '<p class="ag-muted">' + esc(t('sd_h_svc')) + '</p>' : '';
      else if (ctx.cc) {              // ülke banı: CSF'in ayarı (eklenti değiştirmez) — öneri yalnız söz; ortak port listesi sağlayıcı banıyla aynı
        var open3 = ctx.isAll ? [] : known.filter(function (x) { return !polCloses(ctx.pol, x); });
        if (known.length) h += '<p class="ag-muted">' + esc(ctx.isAll ? t('cc_h_all') : open3.length ? t('cc_h_open', open3.map(svcLabel).join(', ')) : t('cc_h_ok')) + '</p>';
      }
      if (L.length) {
        var SP = ltPage('sd:' + k, L, 'card');
        h += '<table class="ag-im-t ag-sd-t"><thead><tr><th>' + esc(t('col_ip')) + '</th><th>' + esc(t('rg_c_svcwhy')) + '</th><th>' + esc(t('sd_c_last')) + '</th><th class="ag-sd-f">' + esc(t('sd_c_from')) + '</th><th class="ag-sd-st">' + esc(t('sd_c_now')) + '</th></tr></thead><tbody>' +
          SP.shown.map(function (r) {
            var from = r[4] === 'deny' ? t('sd_f_deny') : r[4] === 'temp' ? t('sd_f_temp') : (t('ev_' + r[4]) === 'ev_' + r[4] ? r[4] : t('ev_' + r[4]));
            // şu anki durum tek durum kaydından (motor obj_state; IP kartı, Etkisini ölç ile aynı kayıt)
            var st = r[5], mk = st && st.e !== 'alw' ? stMain(st) : null, now = st && typeof st === 'object' ? stText(st) || t('sd_s_none') : ctx.banned ? ctx.srcState(r[1]) : t('sd_s_none');
            if (mk && ((r[4] === 'deny' && mk.t === 'ip') || (r[4] === 'temp' && mk.t === 'temp' && !/\//.test(mk.a) && mk.m === 'all'))) now = t('sd_s_same');   // B8: kayıt türüyle aynı durum yinelenmez ("kalıcı tekil ban · kalıcı banlı")
            return '<tr><td>' + cidrLink(r[0]) + '</td><td>' + ipWhyCell({ ip: r[0], svc: r[1], why: r[2] }, (D.accts || {})[r[0]] || (S.accts || {})[r[0]]) + '<span class="ag-sd-m">' + esc(from) + ' · ' + esc(now) + '</span></td>' +
              '<td>' + esc(r[3] ? rel(r[3]) : '—') + '</td><td class="ag-sd-f">' + esc(from) + '</td><td class="ag-sd-st">' + esc(now) + '</td></tr>';
          }).join('') + '</tbody></table>' + SP.pager +
          (D.n > L.length ? '<p class="ag-muted">' + esc(t('sd_more', num(L.length), num(D.n))) + '</p>' : '');
      }
    }
    // sağlayıcı kartında ölçüm kendi bölümünde (drSecs "Etkisini ölç"); Sağlayıcılar sekmesindeki ayrıntıda tablonun altında
    if (!ctx.card) h += '<div class="ag-srcd-w"><h4>' + esc(t('sd_w_t')) + '</h4>' + srcImpBody(k, label, ctx) + '</div>';
    return h + '</div>';
  }
  function srcImpBody(k, label, ctx) {
    var im = (UI.impact || {})[k];
    return im ? impactHtml(im, k, !!ctx.isAll, label, true)
      : '<p class="ag-muted">' + esc(t('sd_w_h')) + '</p><button type="button" class="ag-btn ag-btn-sm" data-act="asnimpact" data-v="' + esc(k) + '">' + IC.search + esc(t('pv_imp')) + '</button>';
  }
  function srcGrid(kind) {
    var R = srcCards(kind), saved = CFG ? srcCards(kind, CFG.values) : null;
    var ek = (UI.urlEdit || '').indexOf(kind + ':') === 0 ? UI.urlEdit.slice(kind.length + 1) : '';
    var dc = R.cards.filter(function (x) { return srcKey(x, kind) === UI.srcd; })[0] || null;
    // kutudan açılan pencere (adres düzenleyicisi, kiralık listenin ayrıntısı) tıklanan kutunun HEMEN ALTINDA, ızgarada tam genişlik
    // satır (.ag-tile-x): önce bütün kutuların altında açılıyordu, telefonda sayfanın sonuna kaydırmak gerekiyordu
    function under(c) {
      var h = c.k === ek ? srcEditor(kind, c) : '';
      // izinli servis kutusu (1.16.31, KARARLAR 7): listedeki adreslerden ihlal edenler — bu adreslere CSF bütün banlardan önce izin verir,
      // banları işlemez (önce yalnız kiralık listede ve sağlayıcıda vardı; "hangi izinli servis aralığından ihlal geliyor" sorusu cevapsızdı)
      if (dc === c && kind === 'svc') h += srcDetailHtml(UI.srcd, dc.label, { svc: true, banned: false, state: t('sd_st_svc'), srcState: function () { return t('sd_s_svc'); } });
      if (dc === c && kind === 'cl') {                 // kiralık liste: kural açık ve kutu kayıtlıysa listedeki her IP kapalı (kapatılan portlarda)
        // kural ancak kaydedilmiş (sunucuda uygulanan) listede ve kaydedilmiş hâliyle açık sayılır: taslakta geri getirilen liste ya da
        // kaydedilmemiş kural değişikliği "açık" görünmesin (kaydedilmemiş AWS "Kapalı: Web" diyordu)
        var sv0 = dc.subs.every(function (x) { return clSaved(x.src); }), on = String(savedV('CLOUD_BAN') || '') === '1' && sv0;
        var dp = clPol(dc.subs[0].src, on ? savedV : cv), dd = clPolKey(clPol(dc.subs[0].src)) !== clPolKey(clPol(dc.subs[0].src, savedV));
        h += srcDetailHtml(UI.srcd, dc.label, { cl: true, banned: on, pol: dp,
          state: on ? t('sd_st_cl', clPolText(dp)) + (dd ? ' ' + t('sd_st_cl_dr', clPolText(clPol(dc.subs[0].src))) : '') : t(sv0 ? 'sd_st_cl0' : 'sd_st_cl_new', clPolText(dp)),
          srcState: function (k) { return polCloses(dp, k) ? t('sd_s_cl') : svcKnown(k) ? t('sd_s_cl_open', svcLabel(k)) : t('sd_s_cl_in'); } });
      }
      return h ? '<div class="ag-tile-x">' + h + '</div>' : '';
    }
    return '<div class="ag-tiles">' + R.cards.map(function (c) { return srcCardHtml(kind, c, saved) + under(c); }).join('') +
      '<button type="button" class="ag-tile ag-tile-add" data-act="srcadd" data-v="' + kind + '">' + IC.plus + esc(t(kind === 'cl' ? 'pv_add_cl' : 'pv_add_svc')) + '</button></div>';
  }
  // *_URLS içinde yalnız bu kaynağın satırı değişir (önce ekrandaki bütün kutular okunuyordu: başka kutunun değiştirilmiş adresi siliniyordu)
  function setOver(k, nm, v, def) {
    var L = String(cv(k) || '').split(/\s+/).filter(function (e) { return e && e.indexOf(nm + '|') !== 0; });
    if (v && v !== def) L.push(nm + '|' + v);
    return L.join(' ');
  }
  function provView(errs) {
    var P = (S && S.prov) || { svc: {}, asn: {} }, PA = P.asn || {}, PS = P.svc || {}, PC = P.cloud || {};
    var aOn = String(cv('ASN_BAN')) === '1', sOn = String(cv('SVC_ALLOW')) === '1', cOn = String(cv('CLOUD_BAN')) === '1';
    function asnSplit(v) { return String(v || '').toUpperCase().replace(/\s/g, '').split(',').filter(Boolean); }
    // ASN_LIST: banlanan sağlayıcılar; her birinin kuralı CLOUD_MODES'ta "as<N>" adıyla (kaydı yoksa web) — clPol / kural penceresi
    var union = asnSplit(cv('ASN_LIST')).filter(function (a) { return /^AS\d{1,10}$/.test(a); });
    var savedAll = asnSplit(CFG.values.ASN_LIST), savedOn = String(CFG.values.ASN_BAN) === '1';
    function err(k) { return errs[k] ? '<div class="ag-warnbox">' + esc(errs[k]) + '</div>' : ''; }
    function sec(title, hint, inner) { return '<div class="ag-sec"><div class="ag-sec-h"><b>' + esc(title) + '</b>' + (hint ? '<span>' + esc(hint) + '</span>' : '') + '</div>' + inner + '</div>'; }
    // her katman aynı kalıpta: başlıkta aç/kapat, tek cümlelik özet, uzun açıklama katlı, sonra bölümler
    // katman kartı (Sağlayıcılar sekmesinin tek kart bileşeni). key yoksa katmanın tek bir aç / kapa ayarı yok (CSF blok listeleri: her liste
    // kendi satırında, işlemle açılır)
    function pc(id, icon, title, exp, key, sum, how, body) {
      var changed = !!key && String(cv(key)) !== String(CFG.values[key]);
      return '<section class="ag-card ag-pc' + (changed ? ' changed' : '') + '" id="' + id + '"><div class="ag-card-h"><h2>' + IC[icon] + esc(title) + '</h2>' + (exp ? '<span class="ag-tag" title="' + esc(t('pv_exp_h')) + '">' + esc(t('pv_exp')) + '</span>' : '') +
        '<div class="ag-grow"></div>' + (key ? seg(key, [['1', t('on')], ['0', t('off')]]) : '') + '</div>' +
        '<div class="ag-pc-sum">' + sum + '</div><details class="ag-how"><summary>' + esc(t('pv_how')) + '</summary><p>' + esc(how) + '</p></details>' + body + '</section>';
    }
    function toLists() { return '<button type="button" class="ag-link" data-act="tab" data-tab="settings" data-s="src">' + esc(t('pv_to_lists')) + '</button>'; }
    // ── sağlayıcı banı ──
    var names = {}; [].concat(S.asn_top || [], S.blocks_top || []).forEach(function (a) { if (a.name) names['AS' + a.asn] = a.name; });
    (S.asn_banned || []).forEach(function (b) { if (b.name && !names['AS' + b.asn]) names['AS' + b.asn] = b.name; });
    Object.keys(names).forEach(function (a) { names[a] = asnInfo(a, names[a]).name; });   // her listede aynı ad (Cymru varsa)
    var sets = {}, setTot = 0, cpct = {}; (PA.sets || []).forEach(function (x) { sets[x.a] = x.n; cpct[x.a] = x; if (x.n > 0) setTot += x.n; if (x.d && !names[x.a]) names[x.a] = x.d; });
    var rows = union.map(function (a) {
      // kural: taslak (dp) satırda gösterilir ve kural penceresiyle değişir; kayıtlı (sp) ayrıntının durumu
      var an = 'as' + a.slice(2), dp = clPol(an), sd = UI.srcd === a, on = savedOn && savedAll.indexOf(a) >= 0;
      var sp = clPol(an, on ? savedV : cv), dd = on && clPolKey(dp) !== clPolKey(sp), lbl = a + (names[a] ? ' ' + shortName(names[a]) : '');
      var st = !on ? '<span class="ag-muted">' + esc(t('pv_set_new')) + '</span>'
        : sets[a] > 0 ? '<span class="ag-muted">' + esc(t('pv_set_n', num(sets[a]))) + '</span>'
        : sets[a] === 0 ? '<span class="ag-warn-t" title="' + esc(t('pv_card_nodata')) + '">' + esc(t('pv_set_0')) + '</span>' : '';
      var md = '<div class="ag-chips">' + clTileMode([dp], a, lbl) + '</div>';
      return '<div class="ag-prow" id="ag-prow-' + esc(a) + '"><div class="ag-prow-nm">' + ownerHtml({ asn: a, cc: asnCc(a), name: names[a] || '', label: names[a] || '' }, undefined, false, true) + '</div>' +
        '<div class="ag-prow-st">' + st + '</div>' + md +
        detBtn(a) +
        '<button class="ag-iconbtn" data-act="asnrm" data-v="' + esc(a) + '" title="' + esc(t('pv_rm')) + '" aria-label="' + esc(t('pv_rm')) + '">' + IC.x + '</button>' +
        (cpct[a] && cpct[a].cl >= 90 && cpct[a].cls ? '<div class="ag-prow-x ag-prow-n">' + esc(t('pv_cl_redund', num(cpct[a].cl), clName(cpct[a].cls))) + '</div>'
          : cpct[a] && cpct[a].cl >= 10 && cpct[a].cls ? '<div class="ag-prow-x ag-prow-m">' + esc(t('pv_cl_part', num(cpct[a].cl), clName(cpct[a].cls))) + '</div>' : '') +
        // kuralın (taslak) kapatmadığı servislere bu sağlayıcıdan gelen ihlaller: not satırda, seçenek satırın kural bağlantısı
        (dp.mode === 'all' ? '' : asnGapNote(asnGap(a, dp), 'ag-prow-x ag-prow-m')) +
        (sd ? '<div class="ag-prow-x">' + srcDetailHtml(a, lbl, { cl: true, banned: on, pol: sp,
          state: on ? ucf(t('lv_asn_s', clPolText(sp))) + '.' + (dd ? ' ' + t('sd_st_cl_dr', clPolText(dp)) : '') : t('sd_st_new'),
          srcState: function (k) { return polCloses(sp, k) ? t('sd_s_asn') : svcKnown(k) ? t('sd_s_asn_open', svcLabel(k)) : t('sd_s_asn_in'); } }) + '</div>' : '') + '</div>';
    }).join('');
    var asnBody = '';
    if (aOn) {
      asnBody = sec(t('pv_sec_provs'), t('pv_sec_provs_h'),
          '<div class="ag-addrow"><input class="ag-input ag-mono" id="ag-asn-add" placeholder="' + esc(t('pv_add_ph')) + '" autocomplete="off" spellcheck="false"><button type="button" class="ag-btn ag-btn-sm" data-act="asnaddin">' + esc(t('pv_add_btn')) + '</button></div>' +
          (rows ? '<div class="ag-prows">' + rows + '</div>' : '') + err('ASN_LIST') + (!cOn || /\bas\d+=/.test(String(cv('CLOUD_MODES') || '')) ? err('CLOUD_MODES') : '') +
          '<div class="ag-note">' + esc(PA.ris && PA.geo_t ? t('pv_geo_ris', rel(PA.geo_t)) : t('pv_geo_none')) + ' ' + toLists() + '</div>' +
          '') +
        (UI.provMsg ? '<div class="ag-sec"><div class="ag-warnbox">' + esc(UI.provMsg) + '</div></div>' : '') +
        (!sOn ? '<div class="ag-sec"><div class="ag-warnbox">' + esc(t('pv_svc_off_w')) + '</div></div>' : '');
    }

    // ── bulut listeleri ──
    var csrc = PC.src || [], cpick = String(cv('CLOUD_SOURCES') || '').split(',').filter(Boolean), pot = PC.pot || {};
    function cOf(k) { return csrc.filter(function (x) { return x.n === k; })[0]; }
    function cOver(k) { var x = String(cv('CLOUD_URLS') || '').split(/\s+/).filter(function (e) { return e.indexOf(k + '|') === 0; })[0]; return x ? x.slice(k.length + 1) : ''; }
    var azp = clPol('azure');
    var clBody = '';
    var picked = String(cv('SVC_SOURCES') || '').split(',').filter(Boolean);
    if (cOn) {
      var clast = csrc.reduce(function (a, x) { return Math.max(a, x.t || 0); }, 0);
      clBody = sec(t('pv_sec_lists'), PC.n > 0 ? t('cl_n', num(PC.n), clast ? rel(clast) : '—') : PC.n === -2 && PC.on ? t('cl_noset') : t('cl_n0'),
          srcGrid('cl') + err('CLOUD_URLS') + err('CLOUD_EXTRA')) +
        '<div class="ag-sec"><div class="ag-note">' + esc(t('cl_own')) + '</div>' + err('CLOUD_MODES') +
          (cpick.indexOf('azure') >= 0 && polCloses(azp, 'web') && !(sOn && picked.indexOf('bing') >= 0) ? '<div class="ag-warnbox">' + esc(t('cl_azure_w')) + '</div>' : '') +
          (cpick.indexOf('azure') >= 0 && (polCloses(azp, 'smtp') || polCloses(azp, 'mread')) && !(sOn && picked.indexOf('microsoft365') >= 0) ? '<div class="ag-warnbox">' + esc(t('cl_m365_w')) + '</div>' : '') + '</div>' +
        '<div class="ag-sec"><div class="ag-note">' + esc(t('pv_refresh_n', num(cv('CLOUD_REFRESH_DAYS') || 1))) + ' ' + toLists() + '</div>' + staleN(clast, +cv('CLOUD_REFRESH_DAYS') || 1, cOn) + '</div>';
    }

    // ── izinli servisler ──
    var src = PS.src || [];
    function mine(k) { return src.filter(function (x) { return x.n === k || x.n.indexOf(k + '-') === 0; }); }
    function urlOver(nm) { var x = String(cv('SVC_URLS') || '').split(/\s+/).filter(function (e) { return e.indexOf(nm + '|') === 0; })[0]; return x ? x.slice(nm.length + 1) : ''; }
    var svcBody = '';
    if (sOn) {
      var tot = src.reduce(function (a, x) { return a + (x.c || 0); }, 0), last = src.reduce(function (a, x) { return Math.max(a, x.t || 0); }, 0);
      svcBody = sec(t('pv_sec_srcs'), tot ? t('pv_svc_last', last ? rel(last) : '—', num(tot)) : t('pv_svc_never'),
        srcGrid('svc') + err('SVC_URLS') + err('SVC_EXTRA') +
        (function () { var xe = String(cv('SVC_EXCEPT') || '').split(/\s+/).filter(Boolean);
          return '<details class="ag-more2"' + (xe.length || errs.SVC_EXCEPT ? ' open' : '') + '><summary>' + esc(t('pv_ex_except')) + (xe.length ? ' (' + num(xe.length) + ')' : '') + '</summary>' +
            '<textarea class="ag-input ag-ta" data-cfg="SVC_EXCEPT" rows="2" spellcheck="false" placeholder="74.7.241.35">' + esc(xe.join('\n')) + '</textarea>' +
            '<div class="ag-note">' + esc(t('h_SVC_EXCEPT')) + '</div>' + err('SVC_EXCEPT') + '</details>'; })()) +
        '<div class="ag-sec"><div class="ag-note">' + esc(t('pv_refresh_n', num(cv('SVC_REFRESH_DAYS') || 1))) + ' ' + toLists() + '</div>' +
        staleN((PS.src || []).reduce(function (a, x) { return Math.max(a, x.t || 0); }, 0), +cv('SVC_REFRESH_DAYS') || 1, sOn) + '</div>';
    }
    function staleN(last, days, on) {
      return on && last && nowSec() - last > (days + 1) * 86400 ? '<div class="ag-warn-t">' + esc(t('pv_stale', rel(last), num(days))) + '</div>' : '';
    }

    // ── ülke banı (1.16.34, salt okunur: CSF'in CC_DENY / CC_DENY_PORTS ayarı; aç / kapa yok) ──
    var CC = P.cc || [];
    var ccBody = CC.length ? sec(t('cc_sec'), t('cc_sec_h', num(CC.length)), '<div class="ag-deps ag-deps-1">' + CC.map(function (x) {
      var k = 'cc:' + x.c, all = x.m === 'all', pol = ccPol(all), lbl = ccName(x.c) + ' (' + x.c + ')';
      var desc = esc(x.n > 0 ? t('pv_set_n', num(x.n)) : x.z < 0 ? t('cc_nozone') : x.n === 0 ? t('pv_set_0') : t('cc_zone_n', num(x.z)));
      return depRow(x.n === 0 || x.z < 0 ? 'bad' : 'ok', IC.globe, lbl, all ? ruleText('all') : ruleText('svc', portsName((S.dports || [])[0], (S.dports || [])[1])), desc, '', detBtn(k)) +
        (UI.srcd === k ? srcDetailHtml(k, lbl, { cc: true, isAll: all, banned: true, pol: pol,
          state: all ? t('cc_st_all') : t('cc_st_ports', ruleText('svc', portsName((S.dports || [])[0], (S.dports || [])[1]))),
          srcState: function (s) { return all ? t('cc_s_all') : polCloses(pol, s) ? t('cc_s_ports') : svcKnown(s) ? t('cc_s_open', svcLabel(s)) : t('cc_s_in'); } }) : '');
    }).join('') + '</div>') : '';
    // katman sırası (özet kutularıyla aynı): önce kesenler, en sonda geçirenler
    return pc('ag-cloud-card', 'shield', t('pv_lay_cl'), true, 'CLOUD_BAN', esc(t('pv_sum_cl')), t('cl_h'), clBody) +
      pc('ag-prov-card', 'globe', t('pv_lay_asn'), true, 'ASN_BAN', esc(t('pv_sum_asn')), t('pv_asn_h'), asnBody) +
      (CC.length ? pc('ag-cc-card', 'globe', t('cc_t'), false, '', esc(t('cc_sum')), t('cc_how'), ccBody) : '') +
      (bklOf().length ? pc('ag-bkl-card', 'list', t('bk_t'), false, '', esc(t('bk_h')), t('bk_how'), sec(t('pv_sec_lists'), t('bk_sec_h', num(bklOf().filter(function (x) { return x.on; }).length), num(bklOf().length)), bklBody())) : '') +
      pc('ag-svc-card', 'check', t('pv_lay_svc'), false, 'SVC_ALLOW', esc(t('pv_sum_svc')), t('pv_svc_h'), svcBody);
  }
  // Sağlayıcılar sekmesinin üstü: koruma katmanları (kiralık liste, sağlayıcı banı, CSF blok listeleri, izinli servisler), ne açık, ne kadar kapsıyor, sorun var mı — tek bakışta
  // WHM'nin üstte sabit duran başlığı kartın üstünü örtmesin: sayfada sabit/yapışkan en alt kenar kadar pay bırak
  // Listeyi değiştiren düğme (sayfa çubuğu, "Daha az") kartın altındadır: yeniden çizimden sonra kartın başı ekranın üstünde kaldıysa
  // kart başına kaydırılır — yeni sayfa / kısalan liste elle kaydırmadan görünür (1.15.133; önce yalnız Geçmiş'in sayfası kaydırıyordu,
  // Aktif banlar, İzlenenler ve sağlayıcı listesinde kullanıcı sayfanın altında boşlukta kalıyordu). Kart, çizimden önceki
  // sırasıyla bulunur (yeniden çizim aynı kartları aynı sırada kurar). Tek kaynak: sayfa / kısaltma eylemleri bunu çağırır
  function cardTop(el) {
    var sec = el && el.closest('section.ag-card'), L = Array.prototype.slice.call(document.querySelectorAll('section.ag-card')), i = L.indexOf(sec);
    return function () {
      var c = i >= 0 ? document.querySelectorAll('section.ag-card')[i] : null;
      if (c && c.getBoundingClientRect().top < 0) scrollToEl(c);
    };
  }
  // öğe ekranın dışındaysa (üstünde ya da altında) ona kaydırır; görünüyorsa dokunmaz (gereksiz sıçrama yok)
  function seeEl(el) { if (!el) return; var r = el.getBoundingClientRect(); if (r.top < 0 || r.top > window.innerHeight - 40) scrollToEl(el); }
  function scrollToEl(el) {
    if (!el) return;
    var top = 0;
    document.querySelectorAll('body *').forEach(function (n) {
      if (n === el || n.contains(el) || !n.getBoundingClientRect) return;
      var cs = window.getComputedStyle(n);
      if (cs.position !== 'fixed' && cs.position !== 'sticky') return;
      var r = n.getBoundingClientRect();
      if (r.top <= 0 + 2 && r.bottom > 0 && r.height < window.innerHeight / 3 && r.width > window.innerWidth / 2) top = Math.max(top, r.bottom);
    });
    // scroll-margin-top: öğe hangi kapsayıcıda kayarsa kaysın (pencere ya da WHM'nin içerik alanı) başlığın altında kalır
    el.style.scrollMarginTop = (top + 12) + 'px';
    el.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }
  function provLayers() {
    var P = (S && S.prov) || {}, PA = P.asn || {}, PC = P.cloud || {}, PS = P.svc || {}, now = nowSec();
    function st(on, warn) { return '<span class="ag-st ' + (!on ? 'off' : warn ? 'warn' : 'on') + '" title="' + esc(t(!on ? 'lay_off_h' : warn ? 'lay_warn_h' : 'lay_on_h')) + '"><i></i>' + esc(on ? t('on') : t('off')) + '</span>'; }
    function lay(id, icon, tone, label, v, unit, meta, on, warn) {
      return '<button type="button" class="ag-lay-i" data-act="laygo" data-v="' + id + '"><div class="ag-kpi"><div class="ag-kpi-ic ' + tone + '">' + IC[icon] + '</div><div class="ag-kpi-l">' + esc(label) + '</div>' +
        '<div class="ag-kpi-v">' + v + ' <small>' + esc(unit) + '</small></div><div class="ag-kpi-m">' + meta + '</div><div class="ag-kpi-g">' + st(on, warn) + '</div></div></button>';
    }
    var aList = String(PA.list || '').split(',').filter(Boolean);
    // sağlayıcıların kuralı motorun uyguladığından (ayarlar yüklü olmayabilir): hepsi aynıysa o, değilse "farklı" (kiralık liste kutusuyla aynı söz)
    var aP = (S.asn_banned || []).filter(function (b) { return b.how !== 'cloud'; }).map(function (b) { return asnPol(b.asn); });
    var aRule = !aP.length ? '' : aP.every(function (q) { return clPolKey(q) === clPolKey(aP[0]); }) ? ucf(clPolText(aP[0])) : t('cm_mixed');
    var setTot = (PA.sets || []).reduce(function (a, x) { return a + (x.n > 0 ? x.n : 0); }, 0), unloaded = (PA.sets || []).filter(function (x) { return x.n === 0; }).length;
    var csrc = PC.src || [], clast = csrc.reduce(function (a, x) { return Math.max(a, x.t || 0); }, 0), cbad = csrc.filter(failOld((S.config || {}).cloud_fail)).length;
    // kiralık listelerin kaydedilmiş kuralları (1.15.50'den beri liste başına; eski ortak CLOUD_TCP/UDP'ye bakan özet "Yalnız web"
    // diyordu, kutularda AWS'nin kuralı farklıyken)
    var cP = (CFG ? srcCards('cl', CFG.values).cards : []).reduce(function (a, c) { return a.concat(c.subs.map(function (s) { return clPol(s.src, savedV); })); }, []);
    var cRule = !cP.length ? '' : cP.every(function (p) { return clPolKey(p) === clPolKey(cP[0]); }) ? ucf(clPolText(cP[0])) : t('cm_mixed');
    var ssrc = PS.src || [], stot = ssrc.reduce(function (a, x) { return a + (x.c || 0); }, 0), slast = ssrc.reduce(function (a, x) { return Math.max(a, x.t || 0); }, 0);
    var sbad = ssrc.filter(failOld((S.config || {}).svc_fail)).length;
    var nlist = String(PC.sources || '').split(',').filter(Boolean).length + String(PC.extra || '').split(/\s+/).filter(Boolean).length;
    // süren kaynak arızası (sağlık kaydı; şerit ve Ayarlar → Yenileme ile aynı kayıt): kutu da uyarı rengini alır (bulgu 29; önce yalnız
    // yüklenmemiş küme / dosyası olmayan liste sayılıyordu, ASN verisinin ya da blok listesinin yenilenememesi katmanda görünmüyordu)
    var HK = {}; hrList().forEach(function (x) { HK[x.k] = x; });
    var geoW = PA.on && HK.NetFail ? ' · <span class="ag-kpi-mw">' + esc(t('pv_lay_geo')) + '</span>' : '';
    return '<p class="ag-intro">' + esc(t('pv_intro')) + '</p><div class="ag-lay">' +
      lay('ag-cloud-card', 'shield', 'acc', t('pv_lay_cl'), num(nlist), t('pv_u_list'),
        PC.on ? (PC.n === -2 ? '<span class="ag-kpi-mw">' + esc(t('pv_lay_noset')) + '</span>' : esc(t('pv_lay_rng', num(PC.n || 0)))) + (cRule ? ' · ' + esc(cRule) : '') + (cbad ? ' · <span class="ag-kpi-mw">' + esc(t('pv_lay_fail', num(cbad))) + '</span>' : clast ? ' · ' + esc(rel(clast)) : '') : esc(t('pv_lay_offm')), PC.on, cbad > 0) +
      lay('ag-prov-card', 'globe', 'acc', t('pv_lay_asn'), num(aList.length), t('pv_u_prov'),
        PA.on ? (aRule ? esc(aRule) + ' · ' : '') + (unloaded ? '<span class="ag-kpi-mw">' + esc(t('pv_lay_unl', num(unloaded))) + '</span>' : esc(t('pv_lay_rng', num(setTot)))) + geoW : esc(t('pv_lay_offm')), PA.on, unloaded > 0 || !!geoW) +
      // ülke banı (salt okunur): kaç ülke, CSF'in yüklediği aralık; verisi yüklenmemiş ülke uyarı. Sıra kartlarla aynı (sağlayıcı banının yanında)
      (function () { var CC = P.cc || []; if (!CC.length) return ''; var u = CC.filter(function (x) { return x.n === 0 || x.z < 0; }).length,
          ad = CC.reduce(function (a, x) { return a + (x.n > 0 ? x.n : 0); }, 0);
        return lay('ag-cc-card', 'globe', 'acc', t('cc_t'), num(CC.length), t('pv_u_cc'),
          u ? '<span class="ag-kpi-mw">' + esc(t('cc_lay_unl', num(u))) + '</span>' : esc(t('pv_lay_csf', num(ad))), true, u > 0); })() +
      // CSF blok listeleri: açık liste sayısı, yüklü adres, son indirme; açık listenin dosyası yoksa uyarı (katman kartıyla aynı veri)
      (function () { var BK = bklOf(); if (!BK.length) return ''; var on = BK.filter(function (x) { return x.on; }), nf = on.filter(function (x) { return !x.c; }).length;
        var ad = on.reduce(function (a, x) { return a + (x.c || 0); }, 0), lt = on.reduce(function (a, x) { return Math.max(a, x.t || 0); }, 0);
        return lay('ag-bkl-card', 'list', 'acc', t('bk_t'), num(on.length), t('pv_u_list'),
          on.length ? (nf ? '<span class="ag-kpi-mw">' + esc(t('bk_lay_nf', num(nf))) + '</span>' : HK.BklFail ? '<span class="ag-kpi-mw">' + esc(t('bk_lay_fail')) + '</span>' : esc(t('bk_lay', num(ad), lt ? rel(lt) : '—'))) : esc(t('pv_lay_offm')), on.length > 0, nf > 0 || !!(on.length && HK.BklFail)); })() +
      lay('ag-svc-card', 'check', 'ok', t('pv_lay_svc'), num(stot), t('pv_u_addr'),
        PS.on ? (sbad ? '<span class="ag-kpi-mw">' + esc(t('pv_lay_fail', num(sbad))) + '</span>' : esc(slast ? t('pv_lay_last', rel(slast)) : t('pv_svc_never'))) : esc(t('pv_lay_offm')), PS.on, sbad > 0) +
      '</div>';
  }
  // sağlayıcının engelleme geçmişi (olay kaydı + CSF'teki banlar), cümle olarak
  // sağlayıcının CSF'teki banları: kaçı kiralık listede (zaten kapalı), kaçı izinli serviste (etkisiz), kaçı iş görüyor
  function impBans(B) {
    if (!B || !B.n) return '';
    var kinds = [B.s ? t('p_t2', num(B.s)) : '', B.b ? t('p_g2', num(B.b)) : '', B.p ? t('im_bk_p', num(B.p)) : ''].filter(Boolean).join(', ');
    function names(o, pre) { return Object.keys(o || {}).map(function (k) { var L = t(pre + k); return L === pre + k ? k : L; }).join(', '); }
    var rows = [];
    if (B.open) rows.push(['ok', t('im_bo', num(B.open))]);
    if (B.cloud) rows.push(['c', t('im_bc', num(B.cloud), Object.keys(B.csrc || {}).map(clName).join(', '))]);
    if (B.allow) rows.push(['w', t('im_ba', num(B.allow), Object.keys(B.asvc || {}).map(svName).join(', '))]);
    var sv = Object.keys(B.svc || {}).sort(function (x, y) { return B.svc[y] - B.svc[x]; }).map(function (k) { return k === 'repeat' ? t('p_svc_rep', num(B.svc[k])) : svcShort(k) + ' ' + num(B.svc[k]); }).join(', ');   // En çok engellenenler kartıyla aynı söz (svcList)
    var stc = (B.items || []).map(function (x) { return String(x[3] || ''); }).filter(function (v, i, A) { return A.indexOf(v) === i; }).length > 1;
    var items = (B.items || []).map(function (x) {
      var cv = String(x[3] || ''), cvh = cv === 'open' ? statePill('perm', t('im_bi_open'), t('im_bi_open_h'), 'ag-pill-xs')
        : /^cloud:/.test(cv) ? statePill('part', covName({ kind: 'cloud', what: cv.slice(6) }), t('im_bi_cloud_h'), 'ag-pill-xs')
        : statePill('allow', t('im_bi_allow', cv.slice(6)), t('im_bi_allow_h'), 'ag-pill-xs');
      var bt = x[1] || (evList().filter(function (e) { return e.cidr === x[0] && /^(add24|temp24|promote|manual_ban)$/.test(e.type); })
        .sort(function (p2, q2) { return p2.t - q2.t; })[0] || {}).t;
      return '<tr><td>' + cidrLink(x[0]) + '</td><td>' + (bt ? esc(rel(bt)) : '<span class="ag-muted">' + esc(t('im_bt_nod')) + '</span>') + '<div class="ag-muted ag-im-ex">' + esc(whyText(x[5])) + '</div></td>' + (stc ? '<td class="ag-im-st">' + cvh + '</td>' : '') + '</tr>';
    }).join('');
    return '<div class="ag-im-hist"><h4>' + esc(t('im_bt')) + '</h4><p>' + esc(t('im_bn', num(B.n), kinds)) + (B.last ? ' ' + esc(t('im_bl', rel(B.last))) : '') + '</p>' +
      '<ul class="ag-im-bl">' + rows.map(function (r) { return '<li class="' + r[0] + '">' + esc(r[1]) + '</li>'; }).join('') + '</ul>' +
      (sv ? '<p class="ag-muted"' + ((B.svc || {}).norec ? ' title="' + esc(t('svc_norec_h')) + '"' : '') + '>' + esc(t('im_bs', sv)) + '</p>' : '') +
      (items ? '<details class="ag-im-more"><summary><span class="ag-im-mt">' + esc(t('im_bd')) + '</span><span class="ag-im-ms">' + esc(t('im_bd_n', num((B.items || []).length), num(B.n))) + '</span></summary><div class="ag-im-mb"><table class="ag-im-t"><thead><tr><th>' + esc(t('col_ban')) + '</th><th>' + esc(t('col_banned')) + '</th>' + (stc ? '<th class="ag-im-st">' + esc(t('col_now')) + '</th>' : '') + '</tr></thead><tbody>' + items + '</tbody></table></div></details>' : '') + '</div>';
  }
  function impHist(a, noCsf) {
    var n = a.replace(/^AS/, ''), R = {}, V = {}, seen = {}, cnt = 0, G = {};
    evList().forEach(function (e) {
      (e.ips || []).forEach(function (i) {
        // IP kendi sağlayıcısına sayılır: olaydaki kendi sahibi, yoksa bugünkü sahip haritası; olayın sahibi yalnız blokta (/24 ve dar)
        // IP'nin de sahibidir — geniş aralık olayında o alan çoğunluk sağlayıcıdır, öteki sağlayıcıların IP'leri ona sayılmaz (1.16.68)
        var ia = i.asn || ownerOf(i.ip + '/32').asn || (/\//.test(e.cidr || '') && bitsOf(e.cidr) < 24 ? '' : e.asn);
        if (String(ia || '') !== n || seen[i.ip]) return;
        seen[i.ip] = 1; cnt++;
        var gk = e.type + ' ' + dayStr(e.t); if (!G[gk]) G[gk] = { t: e.t, type: e.type, n: 0 }; G[gk].n++;
        var w = whyText(i.why); if (w) R[w] = (R[w] || 0) + 1;
        var k = i.svc || svcOfReason(i.why); if (k !== 'other' && k !== 'repeat') V[k] = (V[k] || 0) + 1;
      });
    });
    var top = [].concat(S.asn_top || [], S.blocks_top || []).filter(function (x) { return 'AS' + x.asn === a; })[0], parts = [];
    if (top && top.singles) parts.push(t('p_t', num(top.singles)));
    if (top && top.groups) parts.push(t('p_g', num(top.groups)));
    if (top && top.blocks) parts.push(t('im_h_bx', num(top.blocks)));
    var p = [];
    if (parts.length && !noCsf) p.push(t('im_h_csf', parts.join(', ')));
    if (cnt) {
      var rs = Object.keys(R).sort(function (x, y) { return R[y] - R[x]; });
      p.push(t('im_h_ev', num(cnt)));
      Object.keys(G).map(function (k) { return G[k]; }).sort(function (x, y) { return y.t - x.t; }).slice(0, 5)
        .forEach(function (g) { p.push(t('im_h_evl', dayStr(g.t), t('ev_' + g.type) === 'ev_' + g.type ? g.type : t('ev_' + g.type), num(g.n))); });
      if (rs.length) p.push(t('im_h_why', rs[0]));
      var other = Object.keys(V).filter(function (k) { return k !== 'scan' && SVC_IN.indexOf(k) >= 0 && !polCloses(asnPol(a), k); });
      if (Object.keys(V).length) p.push(other.length ? t('sd_h_open_cl', other.map(svcLabel).join(', ')) : t('sd_h_ok_cl'));
    }
    if (!p.length) p.push(t('im_h_none'));
    return '<div class="ag-im-hist"><h4>' + esc(t('im_h_t')) + '</h4>' + p.map(function (x) { return '<p>' + esc(x) + '</p>'; }).join('') + '</div>';
  }
  // IP kartı: ban geçmişi (motorun banlog'u): ne zaman, geçici mi kalıcı mı, ne kadar, sürüyor mu, neden
  function blHist(L, cov) {      // cov: IP şu an bir aralık banının içinde (listeden kalkan kalıcı tekil blok banına katılmış)
    if (!L || !L.length) return '';
    var now = nowSec(), early = 0;
    function tm(x) { return x ? stamp(x) : t('bl_nod'); }      // an her yerde stamp (Z3; önce "5 Ara 14:20", Geçmiş "05.12 14:20")
    return '<table class="ag-im-t ag-bl-t"><thead><tr><th>' + esc(t('bl_c1')) + '</th><th>' + esc(t('bl_c2')) + '</th><th>' + esc(t('bl_c3')) + '</th></tr></thead><tbody>' +
      L.map(function (x) {
        var k = x[0], s0 = +x[1] || 0, e = +x[2] || 0, ne = +x[4] || e, st;
        if (x[5]) return '<tr><td>' + esc(tm(s0)) + '</td><td>' + esc(t('bl_ev')) + '</td><td>' + esc(whyText(x[3]) || x[3] || '') + '</td></tr>';   // olay kaydından
        // erken kaldırılan: kaldırıldığı tur; ban geçmişi kurulmadan önce kaldırılmışsa (bitiş = başlangıç) anı kayıtlı değil
        if (k === 't') st = t('bl_t', dur(Math.max(60, ne - s0))) + ' · ' + (e > now ? t('bl_on') : ne > e + 60 ? (e === s0 ? (early++, t('bl_early_x1')) : t('bl_early', tm(e))) : t('bl_end', tm(e)));
        else st = t('bl_p') + ' · ' + (e ? t(cov ? 'bl_rm_cov' : 'bl_rm', tm(e)) : t('bl_on'));
        return '<tr><td>' + esc(tm(s0)) + '</td><td>' + esc(st) + '</td><td>' + esc(whyText(x[3]) || x[3] || '') + '</td></tr>';
      }).join('') + '</tbody></table>' + (early ? '<div class="ag-muted" style="margin-top:4px">' + esc(t('bl_early_xn')) + '</div>' : '');
  }
  // Etkisini ölç: tarama belirtileri (motor: crawl). Her satır yalnız veri varsa; ölçütler başlığın ipucunda
  function crawlHtml(C) {
    var L = [];
    function ad(x) { return x[0] + ' (' + t('cr_n', num(x[1]), num(x[2])) + ')'; }
    if ((C.bots || []).length) L.push(esc(t('cr_bots', C.bots.map(ad).join(', '))) + '<br><span class="ag-muted">' + esc(t(C.bots.some(function (x) { return x[1] > 1; }) ? 'cr_bots_ms' : 'cr_bots_ms1')) + '</span>');
    if ((C.pool || []).length) {
      var lo = Math.min.apply(null, C.pool.map(function (x) { return x[1]; })), hi = Math.max.apply(null, C.pool.map(function (x) { return x[1]; }));
      L.push(esc(t(C.pool.length === 1 ? 'cr_pool1' : 'cr_pool', num(C.pool.length), lo === hi ? num(lo) : num(lo) + '–' + num(hi))) + '<br><span class="ag-muted ag-im-ex">' +
        C.pool.map(function (x) { return esc(x[0]) + ' · ' + esc(t('cr_n', num(x[1]), num(x[2]))); }).join('<br>') + '</span>');
    }
    if ((C.multi || [])[0]) L.push(esc(t('cr_multi', num(C.multi[0]), num(C.multi[1]))));
    if ((C.pageonly || [])[0]) L.push(esc(t('cr_page', num(C.pageonly[0]), num(C.pageonly[1]))));
    if ((C.api || []).length) L.push(esc(t('cr_api', C.api.map(function (x) { return x[0] + ' (' + num(x[1]) + ')'; }).join(', '))));
    return L.length ? '<div class="ag-im-hist ag-im-crawl"><h4 title="' + esc(t('cr_h')) + '">' + esc(t('cr_t')) + '</h4>' + L.map(function (x) { return '<p>' + x + '</p>'; }).join('') + '</div>' : '';
  }
  function impWait(a) { UI.impact[a] = 'wait'; render(); }
  function impTk(k) { return stampKey(k); }
  // Tek durum kaydı (motor obj_state: {e, k:[kapatanlar], al, w, ig}) → rozet sözcükleri. Panel durumu HESAPLAMAZ: sözcükler kaydın
  // alanlarının adıdır (Etkisini ölç tablosu bütün satırlarda ortak olanı sözcük üstünden bir kez yazar). Eski biçim (virgüllü metin)
  // de okunur: eylemden sonra gelen ara cevaplar için
  // kapatanın kuralı sözcükte: "kip|tcp|udp" (port listesi ';' ile — sözcükler ',' ile birleşip bölünür; önce virgüllü port listesi
  // sözcüğü bölüyordu). tokRule → ruleText; port listesi yoksa (eski sözcük, sağlayıcı / ülke port listesi) dflt = [tcp, udp]
  function tokR(k) {    // tek durum kaydındaki kapatan → kural sözcüğü. Hariç kuralında motor port listesini "exc:" önekiyle verir (açık kalanlar)
    var x = /^exc:/.test(k.tcp || '') || /^exc:/.test(k.udp || ''), f = function (v) { return String(v || '').replace(/^exc:/, '').replace(/,/g, ';'); };
    return (k.m === 'all' ? 'all' : k.m === 'exc' || x ? 'exc' : 'ports') + '|' + f(k.tcp) + '|' + f(k.udp);
  }
  function tokRule(r, dflt) {
    var p = String(r || '').split('|'), tc = (p[1] || '').replace(/;/g, ','), ud = (p[2] || '').replace(/;/g, ',');
    if (p[0] === 'all') return ruleText('all');
    if (!tc && !ud && dflt) { tc = dflt[0] || ''; ud = dflt[1] || ''; }
    return ruleText(p[0] === 'exc' ? 'exc' : 'svc', portsName(tc, ud));
  }
  function covRule(k) { return tokRule(tokR(k), k.t === 'cc' ? S.dports : null); }   // ortak port listesi (S.dports) yalnız ülke banında; sağlayıcı kendi portlarını taşır
  // DURUM ADI (P4, 1.15.159): bir kapatanın metni tek yerden — rozet (impState) ve tablo hücresi (stText) aynı sözü yazar; önce aynı kayıt
  // hücrede "aralık banı (X)", rozette "aralık banlı" ya da hücrede "geçici banlı", rozette "geçici banlı · 5 sa kaldı" yazıyordu.
  // IP'nin kendi banı durum sözüyle ("kalıcı banlı", "geçici banlı · 5 sa kaldı", "kısmi banlı · kapalı: Web"), kapsayan ban adıyla
  // ("aralık banı 1.2.3.0/24", "geçici aralık banı … · 5 sa kaldı", "sağlayıcı banı AS1 · kapalı: Web") — motorun cov_text'i (mail) ile aynı.
  function keyTok(k) {
    var left = k.end ? endLeft(k.end) : 0;
    if (k.t === 'ip') return 'deny';
    if (k.t === 'cidr') return 'deny24:' + (k.a || '');
    if (k.t === 'temp') return k.m === 'ports' ? 'tempp:' + left + ':' + tokR(k) : /\//.test(k.a) ? 'tempr:' + left + ':' + k.a : 'temp:' + left;
    if (k.t === 'port') return 'port:' + (k.a || '') + ':' + tokR(k);
    if (k.t === 'asn') return 'asn:' + (k.a || '') + ':' + tokR(k);
    if (k.t === 'cc') return 'cc:' + k.a + ':' + tokR(k);
    if (k.t === 'cl') return 'cloud:' + k.a + ':' + tokR(k);
    if (k.t === 'bk') return 'bkl:' + k.a;
    if (k.t === 'imu') return k.ws ? 'imunifyg' : 'imunify';
    return '';
  }
  // sözcük → { c: renk sınıfı, s: metin, h: ipucu }. Eski sözcükler de okunur ("deny24", "asn:all", "cc:FR:ports", "cloud:aws",
  // "port:<kural>"): motorun --states çıktısı ve eylemden sonra gelen ara cevaplar
  function tokText(x) {
    var m;
    if (/^alw:/.test(x)) return { c: 'allow', s: t('im_st_alw'), h: x.slice(4) || t('im_st_alw_h') };
    if (x === 'ineff') return { c: 'warn', s: t('ab_b'), h: t('im_st_ineff_h') };
    if (x === 'imunifyg') return { c: 'part', s: t('im_st_imug'), h: t('im_st_imug_h') };
    if (x === 'imunify') return { c: 'perm', s: t('im_st_imu'), h: t('im_st_imu_h') };
    if (x === 'deny') return { c: 'perm', s: t('im_st_deny'), h: t('im_st_deny_h') };
    if (x === 'watch') return { c: 'watch', s: t('im_st_watch'), h: t('im_st_watch_h') };
    // adresi içine alan izlenen ARALIK (duyurulan aralık, ağ, geniş ağ): birimin adıyla
    if ((m = /^watch:(.+)$/.exec(x))) return { c: 'watch', s: t('im_st_watch_u', uW(uLv(m[1]))), h: t('im_st_watch_uh', m[1]) };
    if ((m = /^deny24(?::(.+))?$/.exec(x))) return { c: 'perm', s: m[1] ? covName({ kind: 'ban', what: m[1] }) : t('im_st_deny24'), h: t('im_st_deny24_h') };
    if ((m = /^temp:(\d+)$/.exec(x))) return { c: 'temp', s: t('im_st_temp', dur(m[1])), h: t('im_st_temp_h') };
    if ((m = /^tempr:(\d+)(?::(.+))?$/.exec(x))) return { c: 'temp', s: m[2] ? covName({ kind: 'temp', what: m[2] }) + ' · ' + t('left_short', dur(m[1])) : t('im_st_tempr', dur(m[1])), h: t('im_st_tempr_h') };
    if ((m = /^tempp:(\d+):(.*)$/.exec(x))) return { c: 'part', s: t('im_st_tempp', tokRule(m[2]), dur(m[1])), h: t('im_st_temp_h') };
    if ((m = /^port:(?:([0-9.\/]+):)?(.*)$/.exec(x))) {   // csf.deny port satırı: aralığın kısmi banı ya da IP'nin kendi kısmi banı
      var pr = tokRule(m[2]);
      return { c: 'part', s: !m[1] ? t('im_st_port', pr) : /\//.test(m[1]) ? covName({ kind: 'part', what: m[1] }) + ' · ' + pr : t('lv_part', pr), h: t('im_st_port_h') };
    }
    if ((m = /^asn:(?:(AS\d+|):)?(.*)$/.exec(x))) { var ar = /^(all|ports|exc)/.test(m[2]) ? m[2] : 'ports';
      return { c: /^all/.test(ar) ? 'perm' : 'part', s: covName({ kind: 'asn', what: m[1] || '' }).trim() + ' · ' + tokRule(ar), h: t('im_st_asn_h') }; }
    if ((m = /^cc:([A-Z]{2}):(.*)$/.exec(x))) return { c: /^all/.test(m[2]) ? 'perm' : 'part', s: covName({ kind: 'cc', what: m[1] }) + ' · ' + tokRule(m[2], S.dports), h: t('im_st_cc_h') };
    if ((m = /^cloud:([^:]+)(?::(.*))?$/.exec(x))) { var cp = clPol(m[1], savedV);
      return { c: (m[2] ? /^all/.test(m[2]) : cp.mode === 'all') ? 'perm' : 'part', s: covName({ kind: 'cloud', what: m[1] }) + ' · ' + (m[2] ? tokRule(m[2]) : clPolText(cp)), h: t('im_st_cloud_h') }; }
    if (/^bkl:/.test(x)) return { c: 'perm', s: covName({ kind: 'bkl', what: x.slice(4) }) + ' · ' + ruleText('all'), h: t('bkl_h') };   // CSF blok listesi: her port
    return null;
  }
  function stToks(v) {
    if (!v || typeof v !== 'object') return String(v || '').split(',').filter(Boolean);
    var o = [], ks = v.k || [];
    if (v.e === 'alw') o.push('alw:' + ((v.al || {}).src || '')); else ks.forEach(function (k) { var x = keyTok(k); if (x) o.push(x); });
    if (v.e === 'alw' && ks.length) o.push('ineff');          // izin banın önünde: kapatan var ama işlemiyor (bulgu)
    if (v.w && v.e !== 'ban') o.push(v.wc ? 'watch:' + v.wc : 'watch');
    return o;
  }
  // tek durum kaydının kısa metni (tablo hücresi): izin önce, sonra en güçlü kapatan (tekil, geçici, aralık, liste…); kapatan yoksa ""
  function stMain(v) {
    // kalıcı aralık satırı geçiciden önce: aynı /24'te elle geçici ban ve lfd NETBLOCK'un kalıcı satırı birlikteyken "Şu an" yalnız
    // "geçici · 52 dk kaldı" diyordu, oysa süre bitince aralık kalıcı satırla kapalı kalır (WSL CSF 16.33, 2026-11-29)
    var ks = (v && v.k) || [], ord = ['ip', 'cidr', 'temp', 'bk', 'imu', 'cl', 'asn', 'cc', 'port'], b = null;
    ks.forEach(function (k) { if (k.m === 'all' && (!b || ord.indexOf(k.t) < ord.indexOf(b.t))) b = k; });
    if (!b) ks.forEach(function (k) { if (!b || ord.indexOf(k.t) < ord.indexOf(b.t)) b = k; });
    return b;
  }
  // aralık kartının "Aralığa uygulanan banlar"ında eklentinin kendi satırı (g, S.groups) dışında kalan tam ban: aralığın kendi adresindeki
  // csf.deny satırı ya da geçici ban, en çok bir tane. Eklentinin banı varsa onun katmanı (kalıcı / geçici) dışındaki satır yine yazılır:
  // aynı /24'te elle geçici ban ve lfd NETBLOCK'un kalıcı satırı birlikteyken kart yalnız "elle · 53 dk kaldı" diyordu (WSL CSF 16.33,
  // 2026-11-29); kısmi ban (kipi ports) tam banı saymaz
  function rgOther(cidr, g, st) {
    var gTmp = gTemp(g);
    return ((st && st.k) || []).filter(function (k) { return k.m === 'all' && k.a === cidr && (k.t === 'cidr' || k.t === 'temp') && !k.own &&
      (!g || g.kind === 'partial' || (k.t === 'temp') !== gTmp); }).slice(0, 1);
  }
  // kapatanın kısa adı (kartın "tamamı kapalı: …" cümlesi): aralık, liste ya da kod
  function stName(b) {
    if (!b) return '';
    if (b.t === 'cidr' || b.t === 'temp' || b.t === 'port' || b.t === 'ip') return b.a;
    if (b.t === 'bk') return covName({ kind: 'bkl', what: b.a });
    if (b.t === 'cl') return clName(b.a);
    if (b.t === 'asn' || b.t === 'cc') return covName({ kind: b.t, what: b.a });
    return stText({ e: 'ban', k: [b] });
  }
  function stText(v) {
    if (!v || typeof v !== 'object') return '';
    if (v.e === 'alw') return t('sd_s_alw');
    var b = stMain(v), r = b ? tokText(keyTok(b)) : null;
    return r ? r.s : '';
  }
  // IP'nin şu anki durumu (tek durum kaydı ya da onun sözcükleri) → rozetler, her biri açıklamalı (metin tokText'ten)
  function impState(st) {
    var o = stToks(st).map(function (x) { var r = tokText(x); return r ? statePill(r.c, r.s, r.h) : ''; }).join(' ');
    return o || statePill('none', t('now_none'), t('im_st_none_h'));
  }
  // cevap kodlarını sözle: "3 başarılı · 27 reddedildi (403) · 23 yönlendirildi"
  function impCodes(o) {
    o = o || {}; var g = { ok: 0, r3: 0, f403: 0, f404: 0, f4: 0, f5: 0 };
    Object.keys(o).forEach(function (c) { var n = +o[c] || 0;
      if (/^2/.test(c)) g.ok += n; else if (/^3/.test(c)) g.r3 += n; else if (c === '403') g.f403 += n; else if (c === '404') g.f404 += n; else if (/^4/.test(c)) g.f4 += n; else g.f5 += n; });
    return [['ok', 'im_c_ok'], ['f403', 'im_c_403'], ['f404', 'im_c_404'], ['f4', 'im_c_4'], ['r3', 'im_c_3'], ['f5', 'im_c_5']]
      .filter(function (x) { return g[x[0]]; }).map(function (x) { return t(x[1], num(g[x[0]])); }).join(' · ');
  }
  /* ETKİSİNİ ÖLÇ SERVİS ÖZETİ (1.16.59): web dışı servisler de (motor svc_impact: gelen posta, posta gönderme, posta okuma, FTP, cPanel,
     SSH). Kullanıcı: "yalnız web günlüklerine bakıyor; başarılı posta alışverişi var mı, kimden kime"; "bunlar eklenince çok karışık olur,
     tasarımsal çözüm gerekir" → üstte servis başına tek satır (gelen · başarılı · banın kestiği · izinli), ayrıntı yalnız tıklanan serviste.
     "Banlanırsa" hücresi banın kuralıyla: şu an banlıysa o kural, değilse sorulan ban (her şey / port listesi). Servis → port eşlemesi
     polCloses'in (gelen posta SMTP portları). */
  var IMSV = ['mailin', 'smtp', 'mread', 'ftp', 'cp', 'ssh'];
  function imSvPol(d, a, isAll, ctx) {   // ölçülen anahtarı kesen (ya da kesecek) kural; null: kural yok (izinli servis) ya da kapsayan daha geniş ban
    if (/^svc:/.test(a) || (ctx && ctx.cov)) return null;
    if (/^cl:/.test(a)) { var L = a.slice(3).split('+'); return { cl: L.map(function (x) { return clPol(x, savedV); }) }; }
    if (/^bk:/.test(a) || /^net:/.test(a)) return { mode: 'all', svc: [], x: '' };
    if (/^cc:/.test(a)) return ccPol(d.ban ? d.ban === 'all' : true);
    return d.ban ? asnPol(a) : clPol('as' + String(a).replace(/^AS/i, ''));     // banlıysa uygulanan kural, değilse eklenince geçerli olacak (kaydı yoksa web)
  }
  function imSvCut(P, k) { var s = k === 'mailin' ? 'smtp' : k; return !!P && (P.cl ? P.cl.some(function (p) { return polCloses(p, s); }) : polCloses(P, s)); }
  function imSvCell(d, P, k, n, ok) {
    if (!n) return statePill('n', t('im_sv_none'));
    if (!P) return '<span class="ag-muted">—</span>';
    if (!imSvCut(P, k)) return statePill('n', t('im_sv_open'), t('im_sv_open_h'));
    if (d.ban) return statePill('perm', t('im_sv_closed'), t('im_sv_closed_h'));
    return ok ? statePill('uwarn', t('im_sv_cut1', num(ok)), t('im_sv_cut_h')) : statePill('n', t('im_sv_cut0'), t('im_sv_cut0_h'));
  }
  function imSvName(k) { return t(k === 'mailin' ? 'svc_mailin' : 'svc_' + k); }
  function imSvTable(d, a, isAll, ctx) {
    var V = d.svcs; if (!V) return '';   // eski motorun cevabı: servis özeti yok, ekran eskisi gibi
    var P = imSvPol(d, a, isAll, ctx), tot = d.total || 0, al = d.areq || 0;
    var rows = [['web', tot, d.ok2xx || 0, d.ips || 0, al]].concat(IMSV.map(function (k) { var x = V[k] || {}; return [k, x.n || 0, x.ok || 0, x.ips || 0, x.al || 0]; }));
    var on = rows.filter(function (r) { return r[1]; }), off = rows.filter(function (r) { return !r[1]; });
    function tr(r) {
      var nm = esc(imSvName(r[0])), lk = r[0] === 'web' || !r[1] ? nm : '<button type="button" class="ag-link" data-act="imsv" data-k="' + r[0] + '">' + nm + '</button>';
      // telefonda satır kart olur: sayı hücreleri sütun adıyla (data-l), boş olanı gizli
      function nc(v, l) { return '<td class="ag-num-c' + (v ? '' : ' ag-imsv-0') + '" data-l="' + esc(t(l)) + '">' + (v || '—') + '</td>'; }
      return '<tr><td class="ag-imsv-n">' + lk + '</td>' + nc(esc(t('im_sv_n', num(r[1]), num(r[3]))), 'im_sv_in') + nc(r[2] ? num(r[2]) : '', 'im_sv_ok') +
        '<td class="ag-imsv-c">' + imSvCell(d, P, r[0], r[1], r[2]) + '</td>' + nc(r[4] ? num(r[4]) : '', 'im_sv_al') + '</tr>';
    }
    return '<table class="ag-im-t ag-imsv"><thead><tr><th>' + esc(t('im_sv_col')) + '</th><th class="ag-num-c">' + esc(t('im_sv_in')) + '</th><th class="ag-num-c">' + esc(t('im_sv_ok')) +
      '</th><th>' + esc(t(d.ban ? 'im_sv_cut_b' : P ? 'im_sv_cut' : 'im_sv_cut_n')) + '</th><th class="ag-num-c" title="' + esc(t('im_sv_al_h')) + '">' + esc(t('im_sv_al')) + '</th></tr></thead><tbody>' +
      on.map(tr).join('') + '</tbody></table>' +
      (off.length ? '<p class="ag-im-note">' + esc(t('im_sv_off', off.map(function (r) { return imSvName(r[0]); }).join(', '))) + '</p>' : '');
  }
  function imSvDets(d) {   // servis başına açılır ayrıntı: kimden → kime ya da hesaplar, sonra adresler (şu anki durumlarıyla)
    var V = d.svcs || {};
    return IMSV.filter(function (k) { return V[k] && V[k].n; }).map(function (k) {
      var x = V[k];
      var top = (x.top || []).map(function (r) { return '<li><span>' + esc(k === 'mailin' ? String(r[0]).replace(' > ', ' → ') : r[0]) + '</span><b>' + num(r[1]) + (r[2] ? ' · ' + esc(t('im_ok_n', num(r[2]))) : '') + '</b></li>'; }).join('');
      var ips = (x.ex || []).map(function (r) { return '<tr><td>' + cidrLink(r[0]) + '</td><td>' + esc(t('im_sv_ev', num(r[1]))) + (r[2] ? ' · ' + esc(t('im_ok_n', num(r[2]))) : '') + '</td><td class="ag-im-st">' + impState(r[3]) + '</td></tr>'; }).join('');
      return '<details class="ag-im-more" id="ag-imsv-' + k + '"><summary><span class="ag-im-mt">' + esc(imSvName(k)) + '</span></summary><div class="ag-im-mb">' +   // sayı üstteki servis tablosunda: başlıkta yinelenmez
        (top ? '<p class="ag-im-note"><b>' + esc(t(k === 'mailin' ? 'im_sv_top_mailin' : 'im_sv_top')) + '</b></p><ul class="ag-im-l">' + top + '</ul>' : '') +
        (ips ? '<table class="ag-im-t"><thead><tr><th>' + esc(t('col_ip')) + '</th><th>' + esc(t('im_sv_evc')) + '</th><th class="ag-im-st">' + esc(t('col_now')) + '</th></tr></thead><tbody>' + ips + '</tbody></table>' : '') +
        '</div></details>';
    }).join('');
  }
  // a: ASnnn (sağlayıcı), cl: / bk: (liste) ya da net:CIDR (IP / aralık kartı; ctx.cov = adres daha geniş bir tam banın içinde)
  function impactHtml(d, a, isAll, nm, inDet, ctx) {
    // liste dili (soru ve ban önerisi yok, "bu listenin adreslerinden"): kiralık liste, blok listesi ve izinli servis kutusu (svc:, 1.16.33 —
    // 1.16.32 canlıda sağlayıcı diliyle "banlanırsa ne değişir" diyordu)
    // ülke banı (cc:XX, 1.16.34): sağlayıcı gibi ban dili ama ülkenin sözüyle; olay geçmişi sağlayıcıya göre tutulur (ülkede yok)
    var isCl = /^(cl|bk|svc):/.test(a), isSvc = /^svc:/.test(a), isCc = /^cc:/.test(a), isNet = /^net:/.test(a), isIp = /\/32$/.test(a), addr = a.slice(4).replace(/\/32$/, '');
    var hasB = !!(d && d.bans && d.bans.n), hist = inDet ? '' : (hasB ? impBans(d.bans) : '') + (isCl || isNet || isCc ? '' : impHist(a, hasB));
    var who = inDet ? '' : '<span class="ag-im-who">' + esc(a) + (nm ? ' · ' + esc(shortName(nm)) : '') + '</span>';
    if (d === 'wait') return '<div class="ag-impact ag-im"><span class="ag-spin ag-spin-sm"></span> ' + esc(t('pv_imp_wait')) +
      ' <button class="ag-btn ag-btn-sm ag-btn-ghost" data-act="impcancel" data-v="' + esc(a) + '" title="' + esc(t('pv_imp_cancel_h')) + '">' + esc(t('pv_imp_cancel')) + '</button></div>';
    if (!d.ok) return '<div class="ag-impact ag-im"><p class="ag-muted">' + esc(d.error === 'no_asn_data' ? t(isCc ? 'cc_nozone' : 'pv_imp_nodata') : d.error === 'no_logs' ? t('pv_imp_nologs') : d.error === 'no_list' ? t('sd_nolist') : d.error === 'no_v4' ? t('sd_nov4') : tErr(d.message || d.error || '?')) + '</p>' + hist + '</div>';
    var C = d.cloud || {}, O = d.open || { req: Math.max(0, (d.total || 0) - (d.areq || 0)), ips: Math.max(0, (d.ips || 0) - (d.aips || 0)), ok: 0, codes: d.ocodes || {}, top: [] };
    var D = d.cdn || {}, tot = d.total || 0, al = d.areq || 0, cl = C.req || 0, op = O.req || 0, cd = D.req || 0;
    var q = isNet ? t(d.ban ? 'im_q_nb' : ctx && ctx.cov ? 'im_q_nc' : 'im_q_n', addr)
      : isCl ? '' : d.ban ? t((d.after || {}).web ? 'im_q_ban' : 'im_q_ban2', clPolText(asnPol(a))) : isCc ? '' : t('im_q_rule', clPolText(clPol('as' + String(a).replace(/^AS/i, ''))));
    var h = '<div class="ag-impact ag-im">' + (q ? '<p class="ag-im-q">' + who + addrHtml(q, isNet ? addr : '') + '</p>' : '');
    // servis özeti (1.16.59): önce bütün servisler tek tabloda, sonra web ayrıntısı kendi başlığıyla, en altta öteki servislerin ayrıntısı
    var svt = imSvTable(d, a, isAll, ctx), svd = imSvDets(d);
    // Web başlığı altına bir şey yazılınca çizilir (webH): istek yoksa ve ban denetimi de yoksa Web yalnız tablonun "Trafik yok" satırında (1.16.60)
    var webH = ''; if (svt) { h += svt; webH = '<p class="ag-imsv-h">' + esc(t('svc_web')) + '</p>'; }
    svd = svd ? '<p class="ag-imsv-h">' + esc(t('im_sv_dh')) + '</p><div class="ag-im-dets">' + svd + '</div>' : '';
    var A = d.after || {};
    if (d.ban && A.web) {          // ban işliyor mu: ban konduktan sonra açık adreslerden gelenler (motor: after; yalnız ban web portlarını kapatıyorsa)
      var ok2 = A.since && !A.req, grace = A.since && A.req && !A.late;   // bandan sonraki istekler yalnız kaydın ilk 2 dakikasında
      // ölçüm son 24 saatin günlükleri: ban daha eskiyse pencerenin tamamı ban sonrası (sızıntı denetimi), metin bunu söyler
      var old = A.since && nowSec() - A.since > 86400;
      // liste (kiralık / CSF blok listesi): aynı sonuç, liste diliyle (anahtarlar açık yazılı: ölü metin denetimi görsün)
      var AK = isNet ? { h: 'im_aft_h_n', none: 'im_aft_none_n', ok: 'im_aft_ok_n', ok24: 'im_aft_ok24_n', grace: 'im_aft_grace_n', bad: 'im_aft_bad_n', bad24: 'im_aft_bad24_n' }
        : isCl ? { h: 'im_aft_h_l', none: 'im_aft_none_l', ok: 'im_aft_ok_l', ok24: 'im_aft_ok24_l', grace: 'im_aft_grace_l', bad: 'im_aft_bad_l', bad24: 'im_aft_bad24_l' }
        : isCc ? { h: 'im_aft_h_cc', none: 'im_aft_none_cc', ok: 'im_aft_ok_cc', ok24: 'im_aft_ok24_cc', grace: 'im_aft_grace_cc', bad: 'im_aft_bad_cc', bad24: 'im_aft_bad24_cc' }
        : { h: 'im_aft_h', none: 'im_aft_none', ok: 'im_aft_ok', ok24: 'im_aft_ok24', grace: 'im_aft_grace', bad: 'im_aft_bad', bad24: 'im_aft_bad24' };
      h += webH; webH = '';
      h += '<div class="ag-im-v ' + (!A.since ? 'none' : ok2 ? 'safe' : 'warn') + '"><p title="' + esc(t(AK.h)) + '">' + esc(!A.since ? t(AK.none)
        : ok2 ? t(old ? AK.ok24 : AK.ok, rel(A.since)) : grace ? t(AK.grace, rel(A.since), num(A.req))
        : t(old ? AK.bad24 : AK.bad, rel(A.since), num(A.late), num(A.ips), impTk(A.last))) + '</p>' +
        ((A.ex || []).length ? '<ul class="ag-im-l">' + A.ex.map(function (x) { return '<li><span>' + esc(impTk(x[0])) + ' · <span class="ag-mono ag-iplink" data-ip="' + esc(x[1]) + '">' + esc(x[1]) + '</span> · ' + esc(x[2] + ' · ' + x[3]) + '</span><b>' + esc(x[4]) + '</b></li>'; }).join('') + '</ul>' : '') + '</div>';
    }
    if (!tot) return h + (svt ? '' : '<p class="ag-im-lead">' + esc(t(isNet ? (isIp ? 'pv_imp_none_ni' : 'pv_imp_none_nr') : isCl ? 'pv_imp_none_cl' : isCc ? 'pv_imp_none_cc' : 'pv_imp_none')) + '</p>') + svd + hist + impAgain(a) + '</div>';
    h += webH + '<p class="ag-im-lead">' + esc(t(isNet ? (isIp ? 'im_lead_ni' : 'im_lead_nr') : isCl ? 'im_lead_cl' : isCc ? 'im_lead_cc' : 'im_lead', num(tot))) + (al * 2 > tot && !isSvc ? ' ' + esc(t('im_lead_al')) : '') + '</p>';   // izinli serviste hepsi izinli: cümle yinelenmez
    function pc(n) { return tot ? Math.max(n ? 0.8 : 0, n * 100 / tot) : 0; }
    h += '<div class="ag-im-bar" aria-hidden="true"><i class="d" style="width:' + pc(cd) + '%"></i><i class="g" style="width:' + pc(al) + '%"></i><i class="c" style="width:' + pc(cl) + '%"></i><i class="o" style="width:' + pc(op) + '%"></i></div>';
    // izinli servisler: hangi servis kaç istek (aynı kaynağın alt listeleri toplanır)
    var sv = {}; Object.keys(d.asvc || {}).forEach(function (k) { var b0 = k.split('-')[0]; sv[b0] = (sv[b0] || 0) + d.asvc[k]; });
    var svs = Object.keys(sv).sort(function (x, y) { return sv[y] - sv[x]; }).map(function (k) { var L = t('pv_src_' + k); return (L === 'pv_src_' + k ? k : L) + ': ' + t('im_req_n', num(sv[k])); });
    function bk(cls, tt, dd, n, ips) {
      return '<div class="ag-im-bk ' + cls + '"><span class="ag-im-dot"></span><div><div class="ag-im-bt">' + esc(tt) + '</div><div class="ag-im-bd">' + dd + '</div></div>' +
        '<div class="ag-im-bn"><b>' + num(n) + '</b><span>' + esc(t('im_ip_n', num(ips || 0))) + '</span></div></div>';
    }
    h += '<div class="ag-im-bks">';
    if (cd) {                      // CDN arkasındaki siteler: hangi site, hangi CDN; kesmenin yeri CDN'in paneli
      var ds = D.sites || {}, dk = Object.keys(ds).sort(function (x, y) { return ds[y][0] - ds[x][0]; });
      var cdns = dk.map(function (k) { return ds[k][1] === 'other' ? t('im_cdn_other') : ds[k][1]; }).filter(function (v, i, A) { return A.indexOf(v) === i; });
      h += bk('d', t('im_b_cdn_t'), esc(t('im_b_cdn_d', dk.slice(0, 4).map(function (k) { return k + ' (' + (ds[k][1] === 'other' ? t('im_cdn_other') : ds[k][1]) + ')'; }).join(', '), cdns.join(', '))), cd, D.ips);
    }
    if (al) h += bk('g', t('im_b_al_t'), esc(svs.slice(0, 4).join(' · ') + (svs.length ? '. ' : '') + t('im_b_al_d')), al, d.aips);
    function ptl(P) { var k = Object.keys(P || {}).sort(); return k.length ? '<br><span class="ag-im-pt">' + esc(k.map(function (p) { return t('im_pt', p, num(P[p])); }).join(' · ')) + '</span>' : ''; }
    if (C.web && cl) h += bk('c', t('im_b_cl_t'), esc(t('im_b_cl_d', String(C.lists || '').split(' ').filter(Boolean).map(function (x) { return clName(x); }).join(', '))) + (cl ? ' ' + esc(t('im_b_cl_seen', impTk(C.last))) : '') + ptl(C.pt), cl, C.ips);
    var oc = impCodes(O.codes), ex = (O.top || [])[0];
    var od = op ? esc(oc || '') + (ex ? '<br>' + addrHtml(t('im_b_op_ex', ex[0], num(ex[1]), ex[3])) : '') + ptl(O.pt) : esc(t('im_b_op_none'));
    h += bk('o' + (op ? ' on' : ''), t(isNet ? (d.ban || (ctx && ctx.cov) ? 'im_b_op_tnb' : 'im_b_op_tn') : d.ban ? 'im_b_op_tb' : isCl ? 'im_b_op_tcl' : 'im_b_op_t'), od, op, O.ips) + '</div>';
    // tarama belirtileri (açık adresler): başarılı istek gerçek ziyaretçi demek değil; kendini bildiren tarayıcılar ModSecurity'de
    // kimliğe göre kesilebilir (IP'leri değişse de)
    var Cw = d.crawl || {}, cf = Cw.flag || [0, 0, 0], cpct = op ? Math.round((cf[1] || 0) * 100 / op) : 0;
    if (op && Cw.bots) h += crawlHtml(Cw);
    // karar
    if (!d.ban && !isCl && !isCc && !(ctx && ctx.cov)) {   // daha geniş banın içindeki adreste "banlarsanız" kararı yok; ülkeyi eklenti banlamaz
      var Bh = d.bans || {};
      // adres (IP / aralık): sağlayıcıya özgü "ayrı ayrı banlanmış adresleri" kararı yok, metinler adresin diliyle
      var vk = !op && Bh.open && !isNet ? ['safe', t('im_v_hist_t'), t('im_v_hist', num(Bh.open), Bh.last ? rel(Bh.last) : '—')]
        : !op ? ['none', t('im_v_none_t'), t(isNet ? 'im_v_none_n' : 'im_v_none')] : !O.ok ? ['safe', t('im_v_safe_t'), t('im_v_safe', num(op)) + (al ? ' ' + t('im_v_safe_al', svs.slice(0, 3).map(function (x) { return x.replace(/: .*$/, ''); }).join(', ')) : '')]
        : cpct >= 50 ? ['warn', t('im_v_crawl_t'), t('im_v_crawl', num(cpct), num(cf[0]))]
        : ['warn', t('im_v_warn_t'), t(isNet ? 'im_v_warn_n' : 'im_v_warn', num(op), num(O.ok)) + (cpct >= 10 ? ' ' + t('im_v_crawl_p', num(cpct)) : '')];
      if (cd) vk[2] += ' ' + t('im_v_cdn', num(cd));   // CDN üzerinden gelenler banla da kesilmez
      h += '<div class="ag-im-v ' + vk[0] + '"><b>' + esc(vk[1]) + '</b><p>' + esc(vk[2]) + '</p></div>';
    }
    h += hist;
    // ayrıntılar: ham listeler kapalı başlıklarda, başlıkta özet sayı
    function det(title, sum, body) { return body ? '<details class="ag-im-more"><summary><span class="ag-im-mt">' + esc(title) + '</span><span class="ag-im-ms">' + esc(sum) + '</span></summary><div class="ag-im-mb">' + body + '</div></details>' : ''; }
    function iprows(L) {
      // bütün satırlarda ortak durumlar (ör. hepsi banlı sağlayıcıdan, hepsi izlenen bir bloktan) her satırda yinelenmez: tablonun üstünde
      // bir kez; satırda yalnız o IP'ye özgü olanlar kalır
      function toks(x) { return stToks(x[4]); }
      var hepL = (L || []).length > 1 ? toks(L[0]).filter(function (k) { return L.every(function (x) { return toks(x).indexOf(k) >= 0; }); }) : [];
      var hep = hepL.join(',');
      L = (L || []).map(function (x) { return hep ? x.slice(0, 4).concat([toks(x).filter(function (k) { return hepL.indexOf(k) < 0; }).join(',')]) : x; });
      var st = L.some(function (x) { return toks(x).length; });
      return (L || []).length ? (hep ? '<p class="ag-im-note">' + esc(t('im_st_all')) + ' ' + impState(hep) + '</p>' : '') + '<table class="ag-im-t"' + (hep ? ' data-hepsi="' + esc(hep) + '"' : '') + '><thead><tr><th>' + esc(t('col_ip')) + '</th><th>' + esc(t('col_req')) + '</th>' + (st ? '<th class="ag-im-st">' + esc(t('col_now')) + '</th>' : '') + '</tr></thead><tbody>' + L.map(function (x) {
        return '<tr><td>' + cidrLink(x[0]) + '</td><td>' + esc(t('im_req_n', num(x[1]))) + (x[2] ? ' · ' + esc(t('im_ok_n', num(x[2]))) : '') + '<div class="ag-muted ag-im-ex">' + esc(x[3] || '') + '</div>' +
          (st && (x[4] || !hep) ? '<div class="ag-im-stm">' + impState(x[4]) + '</div>' : '') + '</td>' +   // telefonda durum istek metninin altında (ayrı sütun metni harf harf bölüyordu)
          (st ? '<td class="ag-im-st">' + (x[4] || !hep ? impState(x[4]) : '') + '</td>' : '') + '</tr>';   // ortak durum üstte yazılıysa özgü durumu olmayan satır boş ("banlı değil" değil)
      }).join('') + '</tbody></table>' : '';
    }
    function lst(a2, extra) { return (a2 || []).length ? '<ul class="ag-im-l">' + a2.map(function (x) { return '<li><span>' + esc(x[0]) + (extra ? extra(x) : '') + '</span><b>' + num(x[1]) + '</b></li>'; }).join('') + '</ul>' : ''; }
    var BOTS = [[/googlebot|google-inspectiontool|adsbot-google|storebot-google|googleother/i, 'google'], [/bingbot|msnbot|adidxbot/i, 'bing'], [/duckduckbot|duckassist/i, 'duckduckgo'],
      [/applebot/i, 'apple'], [/gptbot|chatgpt-user|oai-searchbot/i, 'openai'], [/uptimerobot/i, 'uptimerobot'], [/pingdom/i, 'pingdom'], [/statuscake/i, 'statuscake'], [/monitoring360/i, 'monitoring360'], [/shortpixel/i, 'shortpixel'], [/stripe/i, 'stripe'], [/mollie/i, 'mollie'], [/microsoft office|outlook|exchange/i, 'microsoft365']];
    var svcOn = String(cv('SVC_ALLOW')) === '1', svcPick = String(cv('SVC_SOURCES') || '').split(',');
    function allow(x) { return x[2] >= x[1] && x[2] > 0 ? ' ' + statePill('allow', t('pv_imp_al', x[3]), t('im_al_h')) : x[2] > 0 ? ' ' + statePill('allow', t('pv_imp_alp', num(x[2]), num(x[1]), x[3])) : ''; }
    function botNote(x) {
      if (x[2] >= x[1]) return '';
      var m = BOTS.filter(function (b2) { return b2[0].test(x[0]); })[0]; if (!m) return '';
      var nm = t('pv_src_' + m[1]);
      return '<div class="ag-muted ag-im-ex">' + esc(!svcOn || svcPick.indexOf(m[1]) < 0 ? t('pv_imp_srcoff', nm) : t('pv_imp_fake', nm)) + '</div>';
    }
    // izin listesine eklemeden önce IP'nin şu anki durumu (banlıysa ekleyince ban işlemez; pencere bunu sorar)
    function postAct(x) { var st = stToks(x[5]).join(',');
      return x[4] && x[2] < x[1] ? (st ? ' ' + impState(st) : '') + ' <button type="button" class="ag-link" data-act="svcaddip" data-ip="' + esc(x[4]) + '" data-n="' + esc(String(x[0]).split(' · ')[0]) + '" data-st="' + esc(st) + '">' + esc(t('pv_imp_addip')) + '</button>' : ''; }
    h += '<div class="ag-im-dets">' +
      det(t(d.ban ? 'im_d_open_b' : 'im_d_open'), t('im_ip_n', num(O.ips || 0)), iprows(O.top)) +
      (cl ? det(t('im_d_cloud'), t('im_ip_n', num(C.ips || 0)), iprows(C.ex)) : '') +
      det(t('im_d_fails'), num((d.fails || []).reduce(function (s2, x) { return s2 + x[1]; }, 0)), lst(d.fails, function (x) { return x[4] ? ' · <span class="ag-mono ag-iplink" data-ip="' + esc(x[4]) + '">' + esc(x[4]) + '</span>' : ''; })) +
      // izinli servislerin aldığı cevaplar: sayıların altında reddedilen isteklerin örnekleri (kod · site · istek ×N · servis · örnek IP)
      // gövde başlıktaki sayının dökümünü verir (kod başına, servis başına); önce yalnız reddedilen örnekler vardı, hepsi başarılıyken
      // gövde boş kalıyordu (kullanıcı: "istatistik veriyor ama veri yok")
      (al ? det(t('im_d_acodes'), impCodes(d.acodes), '<p class="ag-im-note">' + esc(t('im_d_acodes_h')) + '</p>' +
        lst(Object.keys(d.acodes || {}).sort(function (x, y) { return d.acodes[y] - d.acodes[x] || x - y; }).map(function (c) { return ['HTTP ' + c, d.acodes[c]]; })) +
        (Object.keys(sv).length ? '<p class="ag-im-note"><b>' + esc(t('im_d_asvc')) + '</b></p>' + lst(Object.keys(sv).sort(function (x, y) { return sv[y] - sv[x]; }).map(function (k) { var L = t('pv_src_' + k); return [L === 'pv_src_' + k ? k : L, sv[k]]; })) : '') +
        ((d.afails || []).length ? '<p class="ag-im-note"><b>' + esc(t('im_d_afails')) + '</b></p>' + lst(d.afails, function (x) {
          var nm = x[3] ? (t('pv_src_' + x[3]) === 'pv_src_' + x[3] ? x[3] : t('pv_src_' + x[3])) : '';
          return (nm ? ' <span class="ag-muted">· ' + esc(nm) + '</span>' : '') + (x[4] ? ' <span class="ag-mono ag-muted">' + esc(x[4]) + '</span>' : ''); }) : '')) : '') +
      det(t('pv_imp_posts'), num((d.posts || []).length), lst(d.posts, function (x) { return allow(x) + (x[4] ? ' · <span class="ag-mono ag-iplink" data-ip="' + esc(x[4]) + '">' + esc(x[4]) + '</span>' : '') + postAct(x) + botNote(x); })) +
      det(t('pv_imp_bots'), num((d.bots || []).length), lst(d.bots, function (x) { return allow(x) + botNote(x); })) +
      det(t('pv_imp_sites'), num((d.sites || []).length), lst(d.sites)) + '</div>' + svd +
      impAgain(a) + '</div>';
    return h;
  }
  // ölçümün gerçek kapsamı (motor "cov"): cPanel site günlüğünü her istatistik çalışmasında boşaltıp arşive taşır; eksik saatler
  // arşivden okunur. Okunamayan sitelerde pencere kısalır — ekran bunu sebebiyle söyler, "son 24 saat" diye göstermez
  function impCov(d) {
    var c = d && d.cov; if (!c || !c.n) return '';
    var L = [];
    if (c.a) L.push(t('im_cov_arch', num(c.a)));
    if (c.s) {
      var rs = Object.keys(c.r || {}).map(function (k) { return t('im_cov_r_' + k) === 'im_cov_r_' + k ? k : t('im_cov_r_' + k); });
      L.push(t('im_cov_short', num(c.s), num(c.n), c.from ? dur(Math.max(60, nowSec() - c.from)) : '?') + (rs.length ? ' (' + rs.join(', ') + ')' : ''));
    }
    return L.length ? '<p class="ag-im-note' + (c.s ? ' ag-im-cov-s' : '') + '" title="' + esc(t('im_cov_h')) + '">' + esc(L.join(' · ')) + '</p>' : '';
  }
  function impAgain(a) { var d = UI.impact && UI.impact[a]; return impCov(d) + '<p class="ag-im-foot">' + (d && d._at ? esc(t('pv_imp_at', rel(d._at))) + ' · ' : '') + '<button class="ag-link" data-act="asnimpact" data-v="' + esc(a) + '" data-again="1">' + esc(t('pv_imp_again')) + '</button>' + (/^(cl|bk):/.test(a) || (d && d.ban && !(d.after && d.after.since && nowSec() - d.after.since < 86400)) ? '' : ' · ' + esc(t(d && d.ban ? 'pv_imp_hb' : /^net:/.test(a) ? 'pv_imp_hn' : 'pv_imp_h'))) + '</p>'; }   // alt not: kiralık listede yok (kural kutuda); banlı sağlayıcıda yalnız ban 24 saatten yeniyse (pencerede bandan önceki istek olabilir)
  /* AYAR TABLOLARININ SATIRLARI — TEK TANIM: Kaynaklar → Yenileme ve Sunucu → Kayıt saklama tabloları (setTable) hücrelerini buradan
     çizer, Ayarlar bölüm listesi (settingsSections) bölümün anahtarlarını buradan alır. Önce bölüm listesi elle yazılıydı: tabloya eklenen
     GEO_FAIL_DAYS, OWNER_FAIL_DAYS, IMUNIFY_FAIL_DAYS listede yoktu (değişince / hatalıyken bölüm noktası yanmıyordu) */
  var STB_RF = { cloud: ['CLOUD_REFRESH_DAYS', 'CLOUD_FAIL_DAYS'], svc: ['SVC_REFRESH_DAYS', 'SVC_FAIL_DAYS'], net: ['NET_REFRESH_DAYS', 'NET_FAIL_DAYS'],
    own: ['OWNER_TTL_DAYS', 'OWNER_FAIL_DAYS'], imu: ['IMUNIFY_REFRESH_MIN', 'IMUNIFY_FAIL_DAYS'], cdn: ['CDN_REFRESH_DAYS', 'CDN_FAIL_DAYS'], bkl: [null, 'BKL_FAIL_DAYS'] };
  var STB_KEEP = { ev: ['EVENTS_DAYS'], run: ['RUN_DAYS'], bl: ['BANLOG_DAYS'], log: ['LOG_KEEP_DAYS'] };
  function stbKeys(T) { return Object.keys(T).reduce(function (a, k) { return a.concat(T[k].filter(Boolean)); }, []); }   // null: ayarı olmayan hücre
  /* Ayarlar bölümleri: hangi anahtar hangi bölümde (kaydedilmemiş değişiklik noktası için) */
  function settingsSections() {
    return [
      { k: 'general', icon: 'play', label: t('st_general'), keys: ['ENABLED', 'CRON_MIN', 'MSG_LANG'] },
      { k: 'thr', icon: 'sliders', label: t('st_thr'), keys: rKeys().concat(['CSF_NETBLOCK', 'REVIEW_DAYS', 'REPEAT16_MIN', 'BLOCK_EXPIRE_DAYS', 'BLOCK_ACTIVE_DAYS', 'BLOCK_EXPIRE_AUTO']) },
      { k: 'notify', icon: 'inbox', label: t('st_notify'), keys: ['NOTIFY', 'ALERT_MAIL', 'DIGEST', 'DIGEST_DAY', 'DIGEST_HOUR', 'SLACK_BATCH_MIN', 'IE_FIREWALL', 'IE_LISTFULL', 'IE_RUN', 'IE_REVIEW', 'IE_SVCX', 'IE_DIGEST', 'IC_FIREWALL', 'IC_LISTFULL', 'IC_RUN', 'IC_REVIEW', 'IC_SVCX', 'IC_DIGEST'] },
      { k: 'src', icon: 'globe', label: t('st_src'), keys: ['LOOKUP', 'LOOKUP_TIMEOUT', 'BACKFILL_MAX', 'IMUNIFY_BACKFILL', 'OWNER_SOURCES', 'CYMRU_DNS', 'NET_FILES', 'NET_RIS_PEERS', 'SVC_EXPORT', 'SVC_EXPORT_RELOAD', 'REFRESH_HOUR'].concat(stbKeys(STB_RF)) },
      { k: 'server', icon: 'shield', label: t('sn_server'), keys: stbKeys(STB_KEEP).concat(['LIST_WARN_PCT', 'LOG_ROTATE_MB', 'LOG_ROTATE_KEEP', 'LOG_KEEP_DAYS', 'ABUSE_ON', 'ABUSE_CACHE_H', 'ABUSE_IP_MAX', 'ABUSE_BLK_MAX', 'ABUSE_MAX_AGE']) },
      { k: 'hist', icon: 'list', label: t('s_cfglog'), keys: [] }
    ];
  }
  // menü noktasının anlamı (ipucu): kaydedilmemiş değişiklik / güncelleme var / eksik araç / hatalı alan
  function dotTitle(st, x) {
    if (st === ' bad') return t('dot_bad');
    if (st === ' warn') return t('dot_warn');
    if (st === ' dirty') return x.k === 'server' && UPD && UPD.ok && !UPD.uptodate && !x.keys.some(function (k) { return changedKeys().indexOf(k) >= 0; }) ? t('dot_upd') : t('dot_dirty');
    return '';
  }
  function secState(x) {       // '' | ' dirty' (kaydedilmemiş) | ' bad' (hatalı alan ya da eksik zorunlu araç)
    var errs = cfgErrors(), ch = changedKeys();
    if (x.keys.some(function (k) { return errs[k]; })) return ' bad';
    if (x.k === 'server' && ((S && S.hrec) || []).length) return ' warn';   // süren arıza (sağlık kaydı)
    if (x.k === 'server' && ((CFG && CFG.deps) || []).some(function (d) { return d.s !== 'ok' && ['imunify', 'modsec', 'sqlite3'].indexOf(d.k) < 0; })) return ' warn';
    if (x.k === 'server' && UPD && UPD.ok && !UPD.uptodate) return ' dirty';
    return x.keys.some(function (k) { return ch.indexOf(k) >= 0; }) ? ' dirty' : '';
  }
  function refreshSaveBar() {
    document.querySelectorAll('#ag-app .ag-setnav-i').forEach(function (b) {
      var x = settingsSections().filter(function (s) { return s.k === b.getAttribute('data-s'); })[0];
      var dot = b.querySelector('.ag-setnav-dot'); if (x && dot) dot.className = 'ag-setnav-dot' + secState(x);
    });
    // Kaydet çubuğu: her tuşta baştan çizilirse belirme animasyonu her harfte yeniden oynar ("zıplar").
    // Çubuk zaten görünüyorsa yalnız içi güncellenir; yalnız ilk görünüş/kayboluşta yeniden çizilir.
    var slot = document.getElementById('ag-savebar-slot');
    if (slot) {
      var html = saveBar();
      if (slot._h !== html) {
        var cur = slot.querySelector('.ag-savebar'), tmp = document.createElement('div'); tmp.innerHTML = html;
        var nb = tmp.querySelector('.ag-savebar');
        if (cur && nb) cur.innerHTML = nb.innerHTML; else slot.innerHTML = html;
        slot._h = html;
      }
    }
    // alan hata/değişti işaretleri: yeniden çizmeden güncelle (yazarken odak kaybolmasın)
    var errs = cfgErrors();
    document.querySelectorAll('#ag-app [data-cfg]').forEach(function (inp) {
      var k = inp.getAttribute('data-cfg'), f = inp.closest('.ag-field, .ag-ld-c'); if (!f) return;
      if (f.classList.contains('ag-ld-c')) { f.classList.toggle('bad', !!errs[k]); f.classList.toggle('changed', String(cv(k)) !== String(CFG.values[k])); return; }
      f.classList.toggle('bad', !!errs[k]);
      f.classList.toggle('changed', String(cv(k)) !== String(CFG.values[k]));
      var h = f.querySelector('.ag-field-h');
      if (h) h.textContent = errs[k] ? errs[k] : (k === 'ALERT_MAIL' ? t('st_mail_h') : t('h_' + k) + thrWin(k));
    });
    // blok banı tablosu: canlı özet ve bağımlı ayarın soluklaşması (yeniden çizmeden; yazarken odak kaybolmasın)
    var ltab = document.querySelector('#ag-app .ag-ladder[data-lv]'), rlv = ltab && ltab.getAttribute('data-lv');
    if (rlv && CFG) {
      var lsum = document.getElementById('ag-ld-sum'); if (lsum) lsum.innerHTML = rSum(rlv);
      ltab.querySelectorAll('.ag-ld-bs[data-p]').forEach(function (x) { x.innerHTML = rSentence(rlv, x.getAttribute('data-p')); });
      var lnot = document.getElementById('ag-ld-notes'); if (lnot) lnot.innerHTML = ldNotes(errs, rlv);
    }
    document.querySelectorAll('#ag-app .ag-ld-c[data-k]').forEach(function (c) { var k = c.getAttribute('data-k'); c.classList.toggle('off', ldOff(k)); c.title = ldTip(k); });
    document.querySelectorAll('#ag-app .ag-ld-c[data-on]').forEach(function (c) { var a = c.getAttribute('data-on').split(':'); c.classList.toggle('off', !rOn(a[0], a[1])); });
    // eşik etkisi: bir eşik değişince /24 ve /16 sayıları birlikte değişir, hepsi güncellenir
    document.querySelectorAll('#ag-app .ag-field-i').forEach(function (x) {
      var inp = x.parentNode.querySelector('[data-cfg]'); if (inp) x.textContent = errs[inp.getAttribute('data-cfg')] ? '' : thrImpact(inp.getAttribute('data-cfg'));
    });
  }

  function detKey(d) {
    var c = d.closest('[id]'), sm = d.querySelector('summary');
    return (c ? c.id : '') + '|' + (sm ? sm.textContent.replace(/[0-9.,+\s]+/g, ' ').trim() : '');
  }
  /* Konum (C4, 1.15.131): yeniden çizimde kaydırma değeri değil, bakılan öğenin ekrandaki yeri korunur. Önce yalnız window.scrollY geri
     konuyordu: üstte bir şey uzayınca / kısalınca (güncelleniyor şeridi, açılan ölçüm, telefonda farklı sıra) bakılan yer kayıyor, kullanıcı
     ölçüm sonrası yerini bulamıyordu. Çapa: son tıklanan öğe görünürse o, değilse görünür alanın tepesindeki ilk tekil kimlikli öğe */
  var LAST_CLICK = null;
  function scroller(el) {
    for (var n = el && el.parentElement; n && n !== document.body; n = n.parentElement) {
      var oy = window.getComputedStyle(n).overflowY;
      if ((oy === 'auto' || oy === 'scroll') && n.scrollHeight > n.clientHeight + 1) return n;
    }
    return null;   // pencere
  }
  function anchorPick() {
    function uniq(el) { var s = focusSel(el); return s && $app.querySelectorAll(s).length === 1 ? s : ''; }
    function inView(el) { var r = el.getBoundingClientRect(); return r.height > 0 && r.bottom > 0 && r.top < window.innerHeight; }
    var c = LAST_CLICK && $app.contains(LAST_CLICK) && inView(LAST_CLICK) ? LAST_CLICK : null, sel = c ? uniq(c) : '';
    if (!sel) {
      var L = $app.querySelectorAll('[id], [data-act][data-v], [data-ip]');
      for (var i = 0; i < L.length && !sel; i++) { var r = L[i].getBoundingClientRect(); if (r.height > 0 && r.top >= 0 && r.top < window.innerHeight) { sel = uniq(L[i]); c = L[i]; } }
    }
    return sel ? { sel: sel, top: c.getBoundingClientRect().top } : null;
  }
  function anchorKeep(a) {
    if (!a) return;
    var el = $app.querySelector(a.sel); if (!el) return;
    var d = el.getBoundingClientRect().top - a.top; if (Math.abs(d) < 2) return;
    var sc = scroller($app); if (sc) sc.scrollTop += d; else window.scrollBy(0, d);
  }
  function render() {
    if (!S) return;
    indexOwners();
    var anc = $app.firstChild ? anchorPick() : null;
    var dOpen = {}; $app.querySelectorAll('details').forEach(function (d) { dOpen[detKey(d)] = d.open; });
    var y = window.scrollY, ae = document.activeElement, fsel = ae && $app.contains(ae) ? focusSel(ae) : '', s0 = null, s1 = null;
    var mw = fsel && ae.closest ? ae.closest('.ag-menu-wrap') : null, fmenu = mw ? focusSel(mw.querySelector('[data-act="menu"]')) : '';   // menü kapanırsa odak düğmesine
    try { if (fsel && ae.selectionStart != null) { s0 = ae.selectionStart; s1 = ae.selectionEnd; } } catch (e) { s0 = null; }
    var body = UI.tab === 'settings' ? settingsView()
      : UI.tab === 'prov' ? provTab()
      : UI.tab === 'history' ? '<div class="ag-history">' + events() + '</div>'
      : statusBand() + pausedBar() + svcFailBar() + sinceBar() + periodBar() + kpis() + activity() + '<div class="ag-grid"><div class="ag-col">' + review() + groups() + pending() + '</div>' +
        '<div class="ag-col">' + lookupCard() + ignored() + allows() + topAsn() + bannedAsn() + '</div></div>';   // yoksayılanlar Kontrol edilecekler'in uzantısı: sağlayıcı özetinden önce
    $app.innerHTML = '<div class="ag-wrap' + (STALE ? ' ag-stale' : '') + '">' + head() + '<div id="ag-bnr">' + banner() + '</div>' +
      (STALE && STALE !== 'work' ? '<div class="ag-sync" role="status"><span class="ag-spin ag-spin-sm"></span>' + esc(t('syncing')) + '</div>' : '') + body +
      '<div class="ag-foot">' + esc(t('foot', S.version + (BOOT.commit ? ' (' + BOOT.commit + ')' : ''), BOOT.user || 'root')) + '</div></div>';
    $app.setAttribute('aria-busy', 'false');
    waitLayer(); impBoxes();
    $app.querySelectorAll('details').forEach(function (d) { var k = detKey(d); if (k in dOpen) d.open = dOpen[k]; });
    window.scrollTo(0, y); anchorKeep(anc);
    keyboardable($app);
    if (fsel) {
      var fe = refocus(fsel) || refocus(fmenu);
      if (fe && s0 !== null) { try { fe.setSelectionRange(s0, s1); } catch (e) { /* bu alan türü imleç desteklemiyor */ } }
    }
    if (UI.menu) {
      var mn = $app.querySelector('.ag-menu');
      if (mn) {   // aşağıda yer yoksa (kartın ya da pencerenin altı) ve yukarıda varsa yukarı açılır
        var mr = mn.getBoundingClientRect(), cd = mn.closest('.ag-card'), cr = cd ? cd.getBoundingClientRect() : null;
        var lim = Math.min(window.innerHeight, cr ? cr.bottom : window.innerHeight), top = Math.max(0, cr ? cr.top : 0);
        if (mr.bottom > lim - 4 && mr.top - mr.height - 40 > top) mn.classList.add('ag-menu-up');
      }
      var mi = $app.querySelector('.ag-menu .ag-menu-i'); if (mi && (!fsel || /data-act="menu"/.test(fsel))) mi.focus({ preventScroll: true });
    }
    if (UI.tab === 'settings' && UI.st === 'server') freshCheckIfStale();
  }

  /* Odak: öğe yeniden çizilince aynı niteliklerle bulunup odak geri verilir */
  var FKEYS = ['data-act', 'data-key', 'data-f', 'data-t', 'data-d', 'data-c', 'data-k', 'data-tab', 'data-ip', 'data-v', 'data-s', 'data-l'];   // data-l: ortak liste arama kutusu (ltSearch; kimliği yok — 1.15.164'te dakikalık yenileme odağı düşürüyordu)
  function focusSel(el) {
    if (!el || el === document.body || !el.getAttribute) return '';
    if (el.id) return '#' + CSS.escape(el.id);
    var s = '';
    FKEYS.forEach(function (a) { var v = el.getAttribute(a); if (v !== null) s += '[' + a + '="' + CSS.escape(v) + '"]'; });
    return s;
  }
  function refocus(sel) {
    if (!sel) return null;
    var el = null;
    try { el = $app.querySelector(sel) || document.querySelector(sel); } catch (e) { el = null; }
    if (el) el.focus({ preventScroll: true });
    return el;
  }
  /* Tıklanabilir ama düğme olmayan öğeler (IP, olay satırı, grafik günü) klavyeyle de ulaşılsın */
  function keyboardable(box) {
    box.querySelectorAll('[data-ip]:not(button):not(a), .ag-ev.clickable, .ag-c.has').forEach(function (e) {
      e.tabIndex = 0;
      if (!e.classList.contains('ag-c') && !e.getAttribute('role')) e.setAttribute('role', 'button');
    });
  }
  /* Pencere ve yan panel: Tab odak içinde döner */
  function trap(box) {
    box.addEventListener('keydown', function (ev) {
      if (ev.key !== 'Tab') return;
      var f = Array.prototype.filter.call(box.querySelectorAll('button:not([disabled]),input:not([disabled]),select,textarea,a[href],[tabindex]:not([tabindex="-1"])'),
        function (e) { return e.offsetParent !== null; });
      if (!f.length) return;
      var a = f[0], z = f[f.length - 1];
      if (ev.shiftKey && document.activeElement === a) { ev.preventDefault(); z.focus(); }
      else if (!ev.shiftKey && document.activeElement === z) { ev.preventDefault(); a.focus(); }
    });
  }

  /* ── Durum / yoklama ───────────────────────────────────────────── */
  // Eski veriyle (sekmeye dönüş ya da işlem sonrası) yalnız durum değiştiren eylemler bekler: sekme, menü, süzgeç, sayfa, kart,
  // aç/kapa, ölçüm ve taslak düzenleme hemen çalışır. Önce bütün eylemler bekliyordu: durum isteği sunucuda 5-7 sn sürünce sekmeye
  // dönen kullanıcı sayfayı donmuş sanıyordu. Listede olmayan eylem bekler (yeni eklenen bir eylem güvenli tarafta kalsın)
  function startRun(p, after) {    // tur başlatma tek yerde: Şimdi çalıştır ve Şimdi yenile (meşgulse kullanıcıya söyler, durum yoklanır)
    api('run_now', p).then(function (r) {
      if (!r.ok && r.error === 'busy') { wasRunning = true; toast(t('t_cron_busy'), 'ok'); refresh(); return; }
      if (!r.ok) { toast(tErr(r.error || '?'), 'bad'); return; }
      UI.ranOnce = true; wasRunning = true; toast(t('t_started'), 'ok'); if (after) after();
      setTimeout(refresh, 1200);
    });
  }
  var READ_ACTS = ' tab gosec chf abuseedit lpage pgsize imsv lsortat st rulelv ef cf cd menu shownew asnhint digestprev toggle gf evpage commits goto runlog terms ' +
    'impcancel asnimpact srcinfo asnadd asnaddin asnrm clmode srcedit laygo srcrm srcadd cloudurlreset svcurlreset evchip cfgchip ' +
    'numstep cfgdiscard updcheck dry ipcard asncard osrc netf ';
  // dr: eylem bir karttan (IP / aralık) geldiyse kart. Kartın verisi sayfa eskidikten SONRA istendiyse (STALE_T: son eylemin bitişi ya da
  // sekmeye dönüş) karar o taze veriyle verilmiştir: beklemez. Önce banladıktan sonra yeniden açılan kartta bir sonraki düğme de sayfanın
  // durumu yenilenene kadar (sunucuda ~8 sn) "biraz bekleyin" diyordu
  var STALE_T = 0, S_AT = 0;          // S_AT: sayfadaki durum verisinin isteğinin gönderildiği an (Date.now; kartın dr._t ile karşılaştırılır)
  function waitFresh(name, dr) {     // true: eylem bekletildi
    if (READ_ACTS.indexOf(' ' + name + ' ') >= 0) return false;
    if (dr && dr._sync) { toast(t('t_wait_fresh'), 'ok'); return true; }   // kartın sayfa verisi yenileniyor (drSync)
    if (!(STALE || BACK)) return false;
    if (dr && dr._t && dr._t >= STALE_T && STALE !== 'work') return false;
    toast(t('t_wait_fresh'), 'ok'); return true;
  }
  function backTxt() { return '<span class="ag-spin ag-spin-sm"></span> <span class="ag-back-t">' + esc(t('sb_updating')) + '</span>'; }
  function goBack() {             // eski veriyle dönüş: sayıları kaldır, eylemleri beklet (ekran yeniden çizilmez: açık form kalır)
    BACK = true; STALE_T = Date.now();
    var lb = document.getElementById('ag-last'); if (lb) lb.innerHTML = backTxt();
    ['ag-dur', 'ag-next'].forEach(function (id) {
      var e = document.getElementById(id); if (!e) return;
      e.textContent = '…'; if (e.nextElementSibling) e.nextElementSibling.textContent = '';
    });
    var wr = $app.querySelector('.ag-wrap'); if (wr) wr.classList.add('ag-stale');
  }
  // Süren durum isteği varken: dönüş / yoklama (light) onun sonucunu kullanır; eylemden sonraki yenileme onu bekler, sonra YENİ veriyi
  // ister (eylemden önce başlamış istek eski veri getirir), bekleyenler tek istekte birleşir. Önce sekmeye dönüşte iki "görünür" olayı
  // iki ayrı istek açıyordu (canlıda ölçüldü 2026-11-25: aynı saniyede iki durum isteği, ikisi de ~11 sn)
  var REF_P = null, REF_NEXT = null, NET_FAIL = 0;
  function refresh(light) {       // light: sekmeye / sayfaya dönüşte; veri eskiyse sayılar yeni durum gelene kadar gösterilmez
    if (light && LAST_OK && nowSec() - LAST_OK > 70) goBack();
    if (REF_P) {
      if (light) return REF_P;
      if (!REF_NEXT) { var go = function () { REF_NEXT = null; return refresh(false); }; REF_NEXT = REF_P.then(go, go); }
      return REF_NEXT;
    }
    var p = REF_P = refreshNow(light), done = function () { if (REF_P === p) REF_P = null; };
    p.then(done, done);
    return p;
  }
  function refreshNow(light) {
    // sunucu saati farkı isteğin GÖNDERİLDİĞİ ana göre: motor d.now'u isteğin başında ölçer, cevap ~10 sn sonra gelir. Cevap anına göre
    // hesaplanınca panel sunucuyu ~10 sn geride sanıyor, tur anı yoklamasını geç yapıyor ve 6 sn'lik turu hiç yakalamıyordu (canlı 20:00
    // ölçümü: sunucu 20:00:01–07 running=true, panel hep yeşil)
    // Gönderim anı cevap anından geçen süre (performance.now, saat ayarından etkilenmez) çıkarılarak bulunur
    var p0 = performance.now(), w0 = Date.now();
    return api('status').then(function (d) {
      if (!d || d.ok === false) { throw new Error((d && (d.message || d.error)) || 'status'); }
      var sent = Date.now() / 1000 - (performance.now() - p0) / 1000;
      // tur sırasında sorulan durum tur bittikten sonra gelir: runWatch bitişi gördüyse eski "çalışıyor" mavisi geri gelmesin
      if (d.running && RUN_END && w0 < RUN_END) d.running = false;
      S = d; S_AT = w0; BACK = false; if (STALE !== 'work') STALE = false; LANG = d.lang === 'tr' ? 'tr' : 'en'; try { localStorage.setItem('ag-lang', LANG); } catch (e) {} CLOCK = d.now - sent; LAST_OK = d.now; tzSet(d); setConn(null); NET_FAIL = 0;
      if (SEEN0 === null) { SEEN0 = d.last_seen || 0; setTimeout(function () { api('seen').catch(function () {}); }, 1500); }
      document.documentElement.lang = LANG;
      if (wasRunning && !d.running) toast(t('t_done'), 'ok');
      wasRunning = d.running;
      schedule(d.running ? 3000 : runDue() ? 5000 : 60000);
      // açık kartlar da yeni sayfa verisiyle (kendi sorgu verileriyle) yeniden çizilir: önce yalnız eylemden sonra (refreshStates)
      // çiziliyordu, yoklama ile gelen yeni durum kartın eylemlerine / satırlarına hiç yansımıyordu. Değişmeyen kart dokunulmaz (body._h)
      drRedraw();
      if (!busy && !(cfgTab() && CFG && changedKeys().length)) render();
      else if (!STALE) {          // çizilemedi (kaydedilmemiş ayar): bekleme görünümü yine de kalkmalı
        var wr = $app.querySelector('.ag-wrap.ag-stale'); if (wr) wr.classList.remove('ag-stale');
        var sy = $app.querySelector('.ag-sync'); if (sy) sy.remove();
      }
      evLoad().then(function (n) { if (n && !busy && !(cfgTab() && CFG && changedKeys().length)) render(); });
    }).catch(function (e) {
      // tek ağ hatası uyarı değil: telefon tarayıcısı arka plandaki sekmenin bağlantısını keser, dönüşte o istek düşer (kullanıcı yalnız
      // telefonda 5-6 sn "Sunucuya ulaşılamıyor" gördü). İlk hatada 2 sn sonra (sekme gizliyse dönüşte) yeniden denenir; uyarı art arda
      // ikinci hatada. Oturum ve sunucu hataları (JSON değil, HTTP kodu) beklemez
      if (S && e && e.message === 'network' && NET_FAIL === 0) {
        NET_FAIL = 1;
        if (document.hidden) { clearTimeout(pollTimer); HIDDEN_DUE = true; } else schedule(2000);
        return;
      }
      NET_FAIL++;
      jsErr(e);
      if (BACK) { BACK = false; render(); }   // yenilenemedi: bağlantı uyarısı son verinin yaşını söyler
      if (STALE) { STALE = false; render(); }
      if (!S) $app.innerHTML = '<div class="ag-wrap">' + empty('alert', String(e.message || e)) + '</div>';
      else if (CONN !== 'session') setConn('net');
      schedule(60000);
    });
  }
  // cron tiki geçti mi: nextLeft tikte 0 olmaz, son saniyeden (1) doğrudan bir sonraki tura kalan süreye (ör. 900) atlar — 1.15.154'e
  // kadar "left === 0" aranıyordu, tur anı yoklaması hiç çalışmadı (canlıda 00:15 ölçüldü). Atlama aranır (sekme saniye kaçırsa da).
  function tickPassed(prev, left) { return prev >= 0 && prev <= 5 && left > prev; }
  var PREV_LEFT = -1;
  setInterval(function () {
    if (document.hidden || !S || BACK) { PREV_LEFT = -1; return; }
    var el = document.getElementById('ag-next'); if (el && !isRun()) el.textContent = nextIn() || '—';
    var left = nextLeft(), tick = tickPassed(PREV_LEFT, left); PREV_LEFT = left;
    if (tick) runWatch();
  }, 1000);
  // "Tur çalışıyor" (1.15.156): durum çıktısı ~10 sn sürer, cron turu ~6 sn — durumun running'i cevap geldiğinde hep eskimiştir (ya
  // turu hiç göstermez ya tur bittikten sonra gösterir). Tikten sonra hafif runstate ucu (motorun tur işaretini okur, kilit almaz)
  // saniyede bir sorulur: işaret durdukça mavi (LIVE), kalkınca tam durum istenir. 40 sn'de tur başlamadıysa bırakılır.
  var LIVE = false, RW = false, RUN_END = 0;
  function isRun() { return !!(S && (S.running || LIVE)); }
  function redrawBand() {
    var b = $app.querySelector('.ag-band'); if (b) b.outerHTML = statusBand();
    var rb = $app.querySelector('.ag-head [data-act="run"]'); if (rb) rb.disabled = isRun();
  }
  function runWatch() {
    if (RW) return;
    RW = true; var t0 = Date.now(), seen = false;
    function stop(live) { RW = false; if (LIVE) { LIVE = false; RUN_END = Date.now(); } redrawBand(); if (live) { if (REF_P) refreshNow(); else refresh(); } }   // yoldaki istek turdan önce sorulmuştur: beklenmez
    (function poll() {
      if (document.hidden) { stop(false); HIDDEN_DUE = true; return; }
      api('runstate').then(function (r) {
        if (!r || r.ok === false) { stop(false); return; }
        if (r.running) { seen = true; if (!LIVE) { LIVE = true; redrawBand(); } }
        else if (seen || Date.now() - t0 > 40000) { stop(seen); return; }
        if (Date.now() - t0 > 900000) { stop(true); return; }      // 15 dk'dan uzun tur: tam duruma bırak
        setTimeout(poll, 1000);
      });
    })();
  }
  function schedule(ms) {
    clearTimeout(pollTimer);
    if (CONN === 'session') return;
    // Sekme görünmüyorsa sunucuyu yorma: vakti gelen yoklama sekmeye dönülünce yapılır
    pollTimer = setTimeout(function () { if (document.hidden) { HIDDEN_DUE = true; return; } refresh(); }, ms);
  }
  document.addEventListener('visibilitychange', function () {
    if (document.hidden || !S || CONN === 'session') return;
    if (HIDDEN_DUE || nowSec() - LAST_OK > 30) { HIDDEN_DUE = false; refresh(true); }
  });
  window.addEventListener('pageshow', function (e) { if (e.persisted && S && CONN !== 'session') refresh(true); });   // tarayıcının geri/ileri önbelleğinden dönüş: eski ekran yenilenir

  /* ── Toast ─────────────────────────────────────────────────────── */
  var $toasts = null;
  function toast(msg, kind) {
    if (!$toasts) { $toasts = document.createElement('div'); $toasts.className = 'ag-toasts'; document.body.appendChild($toasts); }
    var el = document.createElement('div');
    el.className = 'ag-toast ' + (kind || 'ok');
    el.innerHTML = (kind === 'bad' ? IC.alert : IC.check) + '<div>' + esc(msg) + '</div>';
    $toasts.appendChild(el);
    setTimeout(function () { el.remove(); }, Math.max(kind === 'bad' ? 7000 : 3500, String(msg).length * 55));   // uzun metin okunacak kadar kalır
  }

  /* ── Modal ─────────────────────────────────────────────────────── */
  var layerStack = [];
  function closeTop() { var l = layerStack.pop(); if (l) l(); }
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape' && layerStack.length) closeTop(); });

  /* opts: {icon, tone, title, html, typed, days, okText, okClass, wide, noCancel} → Promise<{ok, days}> */
  var MODAL_N = 0;
  function modal(opts) {
    // menü öğesinden açıldıysa öğe menüyle birlikte kaybolur: odak menünün düğmesine döner
    var oa = document.activeElement, ow = oa && oa.closest ? oa.closest('.ag-menu-wrap') : null;
    var opener = focusSel(ow ? ow.querySelector('[data-act="menu"]') : oa), hid = 'ag-mh-' + (++MODAL_N);
    return new Promise(function (resolve) {
      var scrim = document.createElement('div'); scrim.className = 'ag-scrim';
      var wrap = document.createElement('div'); wrap.className = 'ag-modal-wrap ag-app'; wrap.style.cssText = 'background:transparent;margin:0;padding:20px;min-height:0';
      var days = opts.days ? '<label>' + t('m_ignore_d') + '</label><div class="ag-chips" id="ag-days">' + [7, 30, 90, 0].map(function (d, i) {   // 0 = süresiz
        return '<button type="button" class="ag-chip' + (i === 1 ? ' on' : '') + '" data-d="' + d + '">' + (d ? t('c_days', d) : t('c_forever')) + '</button>';
      }).join('') + '</div>' : '';
      var typed = opts.typed ? '<label>' + t('type_to_confirm', '<span class="ag-target">' + esc(opts.typed) + '</span>') + '</label>' +
        '<input class="ag-input ag-mono" id="ag-typed" autocomplete="off" spellcheck="false">' : '';
      wrap.innerHTML = '<div class="ag-modal' + (opts.wide ? ' wide' : '') + (opts.cls ? ' ' + opts.cls : '') + '" role="dialog" aria-modal="true" aria-labelledby="' + hid + '">' +
        '<div class="ag-modal-h">' + (opts.icon ? '<div class="ag-modal-ic ' + (opts.tone || 'acc') + '">' + IC[opts.icon] + '</div>' : '') +
        '<h3 id="' + hid + '" style="padding-top:' + (opts.icon ? '7px' : '0') + '">' + opts.title + '</h3></div>' +
        '<div class="ag-modal-b">' + (opts.html || '') + days + typed + '</div>' +
        '<div class="ag-modal-f">' + (opts.noCancel ? '' : '<button class="ag-btn" data-m="no">' + (opts.cancelText || t('cancel')) + '</button>') +
        (opts.okText === null ? '' : '<button class="ag-btn ' + (opts.okClass || 'ag-btn-primary') + '" data-m="ok">' + (opts.okText || t('confirm')) + '</button>') + '</div></div>';
      document.body.appendChild(scrim); document.body.appendChild(wrap);
      var ok = wrap.querySelector('[data-m="ok"]'), inp = wrap.querySelector('#ag-typed'), chosen = 30;
      if (inp && ok) { ok.disabled = true; inp.addEventListener('input', function () { ok.disabled = inp.value.trim() !== opts.typed; }); setTimeout(function () { inp.focus(); }, 30); }
      else if (ok) setTimeout(function () { ok.focus(); }, 30);
      else setTimeout(function () { var c0 = wrap.querySelector('[data-m="no"]'); if (c0) c0.focus(); }, 30);
      trap(wrap);
      var dz = wrap.querySelector('#ag-days');
      if (dz) dz.addEventListener('click', function (ev) {
        var b = ev.target.closest('[data-d]'); if (!b) return;
        chosen = +b.getAttribute('data-d');
        dz.querySelectorAll('.ag-chip').forEach(function (c) { c.classList.toggle('on', c === b); });
      });
      function done(v) {
        scrim.remove(); wrap.remove(); var i = layerStack.indexOf(cancel); if (i >= 0) layerStack.splice(i, 1);
        resolve({ ok: v, days: chosen, el: wrap });
        setTimeout(function () { if (!layerStack.length && (document.activeElement === document.body || !document.activeElement)) refocus(opener); }, 0);
      }
      function cancel() { done(false); }
      layerStack.push(cancel);
      wrap.addEventListener('click', function (ev) {
        var m = ev.target.closest('[data-m]');
        if (m) { if (m.getAttribute('data-m') === 'ok' && !m.disabled) done(true); else if (m.getAttribute('data-m') === 'no') done(false); }
        else if (ev.target === wrap) done(false);
      });
      if (opts.onOpen) opts.onOpen(wrap, done);
    });
  }

  /* ── İşlemler ──────────────────────────────────────────────────── */
  function workStart(title, sub) {   // ortadaki bekleme kutusu: ne yapılıyor, ne bekleniyor; süre saniyede bir yazılır
    WORK_MSG = title || ''; WORK_SUB = sub || '';
  }
  // Bekleme kutusu sayfa gövdesinde, IP / aralık kartının ve pencerelerin ÜSTÜNDE (kartlar gibi body'ye eklenir). Önce sayfanın içinde
  // çiziliyordu (z-index 1000 < kart 99991): kart açıkken ban sürerken hiçbir şey görünmüyordu
  function waitLayer() {
    var w = document.getElementById('ag-wait-l');
    if (STALE !== 'work') { if (w) w.remove(); return; }
    if (!w) { w = document.createElement('div'); w.id = 'ag-wait-l'; w.className = 'ag-wait ag-app'; w.setAttribute('role', 'status'); w.setAttribute('aria-live', 'polite'); document.body.appendChild(w); }
    w.innerHTML = '<div class="ag-wait-b"><span class="ag-spin"></span><b>' + esc(WORK_MSG || t('working')) + '</b><span>' + esc(WORK_SUB || t('working_s')) + '</span></div>';
  }
  function workText(name, extra) {
    if (/^ban/.test(name)) return [t(extra && extra.replace ? 'w_chg' : 'w_ban'), t('w_csf')];
    if (name === 'unban' || name === 'expire' || name === 'allow1' || name === 'unallow1' || name === 'chttl') return [t('w_' + name), t('w_csf')];
    if (name === 'forget' || name === 'rewatch' || name === 'ignore' || name === 'unignore') return [t('w_' + name), t('w_light')];
    return [t('working'), t('working_s')];
  }
  /* Eylemden sonra ekranda saklanan "şu an" durumları tazelenir (eklenti genelinde): açık Etkisini ölç sonuçlarındaki IP'lerin durumu
     motordan yeniden alınır (ölçümle aynı hesap, günlük okunmaz; istek sayıları değişmez), kaynak ayrıntılarının IP listesi yeniden
     yüklenir. Önce ban konunca ölçüm "banlı değil" demeye devam ediyordu; sayfayı yenileyip yeniden ölçmek gerekiyordu. */
  function refreshStates() {
    drRedraw();                                 // açık IP / aralık kartları yeni durumla (kendi sorgu verileriyle)
    var I = UI.impact || {};
    Object.keys(I).forEach(function (k) {
      var d = I[k]; if (!d || d === 'wait' || !d.ok) return;
      var ips = {};
      function add(L, j) { (L || []).forEach(function (x) { if (x && /^\d+\.\d+\.\d+\.\d+$/.test(x[j] || '')) ips[x[j]] = 1; }); }
      add((d.open || {}).top, 0); add((d.cloud || {}).ex, 0); add(d.posts, 4);
      var list = Object.keys(ips).slice(0, 300); if (!list.length) return;
      api('asn_impact', { asn: k, states: list.join(',') }).then(function (r) {
        var D = (UI.impact || {})[k]; if (!r || !r.ok || !r.st || !D || D === 'wait') return;
        function put(L, j, si) { (L || []).forEach(function (x) { if (x && r.st[x[j]] != null) x[si] = r.st[x[j]]; }); }
        put((D.open || {}).top, 0, 4); put((D.cloud || {}).ex, 0, 4); put(D.posts, 4, 5);
        render();
      });
    });
    // yalnız açık kaynak ayrıntısı (UI.srcd) yeniden istenir. UI.srcip görünmeyen kaynakların da önbelleği (port listesi rozetleri asnAtt
    // ile doldurur): hepsini istemek her eylemden sonra N ağır --src-ips çağrısıydı, IP kartının yeniden açılışını arkasında bekletiyordu
    // (arayüz testinde 4 istek ~25 sn, kart sorgusu 48 sn'de gelmedi; ölçüldü 2026-11-25). Ötekiler açılınca loadSrcIps'in 60 sn kuralıyla
    var sk = UI.srcd, sx = sk && (UI.srcip || {})[sk]; if (sx && sx !== 'wait') loadSrcIps(sk, true);
  }
  function doAction(name, target, extra) {
    var p = { name: name, target: target, confirm: target };
    Object.keys(extra || {}).forEach(function (k) { p[k] = extra[k]; });
    var wt = workText(name, extra); workStart(wt[0], wt[1]);
    busy = true; STALE = 'work'; render();          // sunucudaki işlem sürerken de eylemler bekler
    return api('action', p).then(function (r) {
      busy = false;
      // sonuç eylem biter bitmez döner; sayfanın durumu ARKADA yenilenir (r.fresh: yenileme bitince). Yeniden açılan IP / aralık kartı
      // kendi sorgusuyla (lookup; kilit tutmaz, durum isteğiyle aynı anda çalışır) yeni banı görür. Önce sonuç bütün durum yenilendikten
      // sonra dönüyordu: sunucuda ~8 sn kart "banlı değil" demeye devam ediyordu
      if (r.ok) {
        toast(r.message, 'ok'); STALE = true; STALE_T = Date.now(); render();
        r.fresh = refresh().then(refreshStates, refreshStates);
        return r;
      }
      STALE = false; render();
      if (r.code === 3) toast(t('t_busy'), 'bad');
      else if (r.code !== 4) toast(tErr(r.message || r.error || '?'), 'bad');
      return r;
    }).catch(function (e) { jsErr(e); busy = false; STALE = false; render(); toast(tErr(e.message), 'bad'); return { ok: false }; });
  }
  function banName(bits) { return bits === 16 || bits === 24 ? 'ban' + bits : 'banpfx'; }   // /17–/23: duyurulan aralık
  function forceBan(bits, target, cidr, wl, extra, name) {
    return modal({
      icon: 'alert', tone: 'bad', title: t('m_force_t'), typed: cidr, okText: t('ban_anyway'), okClass: 'ag-btn-danger-solid',
      html: '<p>' + t('m_force_b') + '</p><div class="ag-warnbox">' + esc(wl) + '</div><p>' + t('m_force_n') + '</p>'
    }).then(function (m) {
      if (!m.ok) return;
      var x = {}; Object.keys(extra || {}).forEach(function (k) { x[k] = extra[k]; }); x.force = '1';   // seçim kaybolmasın
      return doAction(name || banName(bits), target, x);
    });
  }
  /* Tek IP banı (IP kartı): "Her şey" kalıcı ya da geçici, "Seçilen servisler" kalıcı kısmi satır. Aralık banıyla aynı bileşen
     (pickerKit); ihlal rozetleri IP'nin ban geçmişindeki sebeplerden. Motor: --action ban1 (denetimler aralık banıyla aynı). */
  function ipOwnBan(ip, d) {      // IP'nin kendi banı: 'perm' (csf.deny satırı), 'temp' (geçici liste), 'part' (kısmi satır) ya da ''
    if (d.st) {                   // tek durum kaydı (motor obj_state): kapatanlardan adresi IP'nin kendisi olanlar
      var mine = (d.st.k || []).filter(function (k) { return k.a === ip || k.a === ip + '/32'; });
      var has = function (tp) { return mine.some(function (k) { return k.t === tp; }); };
      return has('ip') ? 'perm' : has('temp') ? 'temp' : has('port') ? 'part' : '';
    }
    if (d.deny) return 'perm';
    if (d.temp) return 'temp';
    return (d.covers || []).some(function (c) { return c.kind === 'port' && (c.cidr === ip || c.cidr === ip + '/32'); }) ? 'part' : '';
  }
  // Tek IP banlanabilir mi — TEK KARAR (IP kartının düğmesi ve menüdeki "IP'yi banla"): '' = evet; değilse sebep: self sunucunun
  // kendi adresi, own zaten kendi banı var, cov daha geniş tam banın içinde (mb ≤ 32), alw bütün portlara izinli (ban işlemez)
  function ipCanBan(ip, d, mb) {
    if (d.self) return 'self';
    if (ipOwnBan(ip, d)) return 'own';
    if (!(mb > 32)) return 'cov';
    if (fullAllow(d)) return 'alw';
    return '';
  }
  function ipBan(ip, d, cur, o) {    // cur: değiştirilen kısmi ban { mode, svc, extra } (Aktif banlar → Banı değiştir; motor ban1 --replace)
    o = o || {};                  // o.promote: geçici banı kalıcıya al (süre yok; motor ban1 --replace geçici katmanı kaldırır)
    var M = { mode: 'all', clean: false, extra: { svc: '', exc: '' }, sel: { svc: {}, exc: {} } }, A = {}, ttl = 0, W = null, TT = [0, 3600, 21600, 86400, 604800];
    // ihlal edilen servisler motorun TEK cevabından (sorgunun "att" alanı: ban geçmişinin sebepleri + günlükteki denemeler; aralık
    // penceresinin "attacks"ı ile aynı iki kaynak). Önce panel ban geçmişini kendi sınıflıyordu ve denemeleri hiç okumuyordu: hiç
    // banlanmamış IP'nin kartı "denenen posta hesapları" gösterirken pencere "kayıtlı ihlal sebebi yok" diyordu (1.16.61)
    Object.keys(d.att || {}).forEach(function (k) { if (SVC_IN.indexOf(k) >= 0) A[k] = 1; });
    var TR = {}; Object.keys(d['try'] || {}).forEach(function (k) { if (SVC_IN.indexOf(k) >= 0) TR[k] = 1; });   // günlükteki denemeler (ihlal değil)
    var n0 = cur ? selNorm(cur.svc, String(cur.extra || '').replace(/_/g, '-')) : null;   // eski anahtarlar yeni çiplere (aynı portlar)
    if (cur) { M.mode = cur.mode; M.sel.svc = n0.sel; M.extra.svc = n0.extra; }
    else SVC_IN.forEach(function (k) { if (A[k] || TR[k]) M.sel.svc[k] = 1; });   // ön seçim: ban geçmişindeki ve günlükte denenen servisler
    function same() {
      if (!cur || M.mode !== cur.mode) return false;
      return K.picked().slice().sort().join(',') === Object.keys(n0.sel).sort().join(',') &&
        String(portsOk(M.extra.svc) || '') === String(portsOk(n0.extra) || '');
    }
    var K = pickerKit({ M: M, att: function (k) { return +(A[k] || 0); }, attAll: function () { return A; }, tries: function (k) { return +(TR[k] || 0); }, pfx: 'ip_', out: false, pre: function () { return true; },
      d: function () { var C = (S.prov || {}).cloud || {}; return { ssh: C.ssh || '22', ftp_pasv: C.ftp_pasv || '' }; } });
    function draw() {
      if (!W) return;
      W.querySelectorAll('[data-mode]').forEach(function (b) { var on = b.getAttribute('data-mode') === M.mode; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
      W.querySelectorAll('[data-ttl]').forEach(function (b) { var on = +b.getAttribute('data-ttl') === ttl; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
      var tb = W.querySelector('#ag-ttl'); if (tb) tb.style.display = M.mode === 'all' ? '' : 'none';   // seçilen servislerle ban kalıcı
      var md = W.querySelector('#ag-md'); if (md) md.textContent = K.T('md_' + M.mode);
      var sb = W.querySelector('#ag-svcbox'); if (sb) sb.innerHTML = K.svcBox();
      hints();
    }
    function hints() {
      var sm = W.querySelector('#ag-sum'); if (sm) sm.innerHTML = K.summary();
      var h = []; if (M.mode === 'all' && !cur) { var sg = K.suggest(); if (sg) h.push(sg); } K.hints(h);
      if (cur) h.unshift(t('h_now', ruleText('svc', svcNames(cur.svc, cur.extra) || cur.extra)));
      if (cur && same()) h.push(t('chg_same'));
      if (M.mode !== 'all' || cur) h.push(t('csfr_note'));   // tek IP kısmi satırı csf.deny'ye yazılır, csf -r ile yüklenir; değiştirmede eski kurallar da csf -r ile kalkar
      var hb = W.querySelector('#ag-hints'); if (hb) { hb.innerHTML = hintsHtml(h); hb.style.display = h.length ? '' : 'none'; }
      var xp = W.querySelector('#ag-xports'), xv = xp ? portsOk(xp.value) : portsOk(M.extra[M.mode]);
      if (xp) xp.parentNode.classList.toggle('bad', xv === null);
      var ok = W.querySelector('[data-m="ok"]'); if (ok) ok.disabled = !K.modeOk(xv) || (cur && same());
    }
    var wl = wlAlw(d);
    return modal({ icon: cur ? 'sliders' : 'ban', tone: 'bad', title: cur ? t('m_chg_t', '<span class="ag-mono">' + esc(ip) + '</span>') : o.promote ? t('m_promote_t', '<span class="ag-mono">' + esc(ip) + '</span>') : t('ip_ban_t', ip),
      okText: t(cur ? 'chg_btn' : o.promote ? 'promote' : 'ban_btn'), okClass: 'ag-btn-danger-solid',
      html: (wl ? '<div class="ag-warnbox">' + esc(t('in_wl')) + ' <b>' + esc(wlShort(wl)) + '</b></div>' : '') +
        // CSF blok listesinde: bilgi (ban engellenmez — liste günlük değişir, kendi ban kalıcı ve giden bağlantıyı da keser)
        ((d.covers || []).filter(function (c) { return c.kind === 'bkl'; }).map(function (c) { return '<div class="ag-infobox">' + esc(t('ip_in_bkl', c.what)) + '</div>'; })[0] || '') +
        (d.abuse && d.abuse.err === undefined ? '<div class="ag-note">AbuseIPDB: ' + esc(abuseLine(d.abuse)) + '</div>' : '') +   // karar anında itibar (IP kartıyla aynı satır)
        '<p>' + esc(t(o.promote ? 'm_promote1_b' : 'ip_ban_b')) + '</p>' + pickerHtml(o.promote ? ['all', 'exc'] : ['all', 'svc', 'exc']) + (o.promote ? '' : ttlHtml(TT)),
      onOpen: function (w) {
        W = w; draw();
        w.addEventListener('click', function (ev) {
          var mb = ev.target.closest('[data-mode]'); if (mb) { M.mode = mb.getAttribute('data-mode'); draw(); return; }
          var tb = ev.target.closest('[data-ttl]'); if (tb) { ttl = +tb.getAttribute('data-ttl'); draw(); return; }
          var sv = ev.target.closest('[data-svc]');
          if (sv) { var k = sv.getAttribute('data-svc'), st = M.sel[M.mode]; st[k] = !st[k]; sv.classList.toggle('on', !!st[k]); sv.setAttribute('aria-pressed', String(!!st[k])); hints(); }
        });
        w.addEventListener('input', function (ev) { if (ev.target.id === 'ag-xports') { M.extra[M.mode] = ev.target.value; hints(); } });
      }
    }).then(function (m) {
      if (!m.ok) return null;
      var extra = {};
      if (M.mode !== 'all') { extra.mode = M.mode; extra.svc = K.picked().join(','); var xv = portsOk(M.extra[M.mode]); if (xv) extra.ports = xv; }
      else if (ttl && !o.promote) extra.ttl = String(ttl);
      if (wl) extra.force = '1';                                   // çakışma pencerede gösterildi
      if (cur || o.promote) extra.replace = '1';
      return doAction('ban1', ip, extra).then(function (r) { return r && r.code === 4 ? forceBan(32, ip, ip, r.message, extra, 'ban1') : r; });
    });
  }
  // IPv6 adresi banı (V6a, 1.19.7): yalnız "Her şey" — kalıcı (csf.deny) ya da geçici (süre). Motor: ban1'in IPv6 yolu (do_action6).
  // Aynı pencere IPv6 birimi (blok /64, site /56, ağ /48; V6b-2, 1.19.9) için: hedef önekse motor banpfx (do_action6r). İzin kaydıyla
  // çakışırsa (kod 4) IPv4'teki onay penceresi (forceBan: izin kaynağı gösterilir, hedef yazdırılarak onaylanır)
  function ipBan6(ip) {
    var ttl = 0, r6 = /\//.test(ip), nm = r6 ? 'banpfx' : 'ban1';
    return modal({ icon: 'ban', tone: 'bad', title: r6 ? t('m_ban6r_t', '<span class="ag-mono">' + esc(ip) + '</span>') : t('ip_ban_t', ip), okText: t('ban_btn'), okClass: 'ag-btn-danger-solid',
      html: '<p>' + esc(t(r6 ? 'ip6r_ban_b' : 'ip6_ban_b')) + '</p>' + ttlHtml(TTL_CH),
      onOpen: function (w) { ttlMark(w, ttl); w.addEventListener('click', function (ev) { var b = ev.target.closest('[data-ttl]'); if (b) { ttl = +b.getAttribute('data-ttl'); ttlMark(w, ttl); } }); }
    }).then(function (m) {
      if (!m.ok) return null;
      var extra = ttl ? { ttl: String(ttl) } : {};
      return doAction(nm, ip, extra).then(function (r) { return r && r.code === 4 ? forceBan(r6 ? +ip.split('/')[1] : 128, ip, ip, r.message, extra, nm) : r; });
    });
  }
  // süre seçimi (tek IP banı, aralık banı, izin): 0 = kalıcı / süresiz; seçili olan data-ttl düğmesi .on (ttlMark)
  var TTL_CH = [0, 3600, 21600, 86400, 604800];
  function ttlHtml(TT, zero, d) {
    return '<div class="ag-mode" id="ag-ttl"><div class="ag-mode-h">' + esc(t('ip_ttl_h')) + '</div><div class="ag-chips">' +
      (TT || TTL_CH).map(function (x) { return '<button type="button" class="ag-chip" data-ttl="' + x + '">' + esc(x ? dur(x) : t(zero || 'ip_ttl0')) + '</button>'; }).join('') +
      '</div>' + (d ? '<div class="ag-mode-d" id="ag-ttl-d"></div>' : '') + '</div>';
  }
  // geçici ban / geçici izin: yeni süre, şimdiden (motor --action chttl; aynı port, yön ve not). 0 yok: kalıcı yapmak Kalıcıya al
  function ttlChange(c, layer) {
    var TT = TTL_CH.filter(function (x) { return x > 0; }), v = TT[0];
    return modal({ icon: 'clock', tone: 'acc', title: t('m_ttl_t', '<span class="ag-mono">' + esc(c) + '</span>'), okText: t('ign_change'),
      html: '<p>' + esc(t(layer === 'allow' ? 'm_ttl_ab' : 'm_ttl_b')) + '</p>' + ttlHtml(TT),
      onOpen: function (w) { ttlMark(w, v); w.addEventListener('click', function (ev) { var b = ev.target.closest('[data-ttl]'); if (b) { v = +b.getAttribute('data-ttl'); ttlMark(w, v); } }); }
    }).then(function (m) { return m.ok ? doAction('chttl', c, layer === 'allow' ? { ttl: String(v), layer: 'allow' } : { ttl: String(v) }) : null; });
  }
  function ttlMark(W, ttl) {
    W.querySelectorAll('[data-ttl]').forEach(function (b) { var on = +b.getAttribute('data-ttl') === ttl; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
  }
  /* IP'ye izin (IP kartı → Beyaz liste): süresiz csf.allow satırı ya da süreli geçici izin, isteğe bağlı not. Motor: --action allow1
     (CSF IP'nin kalıcı tekil banını da siler — ölçüldü; kiralık liste ve ban koruması izinle hemen yenilenir). */
  var NOTE_BAD = /[#|\\"'`$;<>]/;
  function ipAllow(ip, d) {
    var ttl = 0, W = null;
    function draw() {
      ttlMark(W, ttl);
      var td = W.querySelector('#ag-ttl-d'); if (td) td.textContent = ttl ? t('al_tl') : t('al_pl');
      // süresiz izin (csf -a) kalıcı tekil satırı siler; süreli izin (csf -ta) csf.deny'ye dokunmaz (CSF 16.33 dotempallow, okundu)
      var dw = W.querySelector('#ag-al-deny'); if (dw) dw.textContent = t(ttl ? 'al_deny_t' : 'al_deny');
      var nb = W.querySelector('#ag-al-note'), bad = nb && (nb.value.length > 60 || NOTE_BAD.test(nb.value));
      if (nb) nb.parentNode.classList.toggle('bad', !!bad);
      var ok = W.querySelector('[data-m="ok"]'); if (ok) ok.disabled = !!bad;
    }
    // ölçüldü (CSF 16.33): csf -a IP'nin kalıcı satırını siler, "do not delete" işaretli satırı silmez (kalır, işlemez)
    var dnd = /do not delete/i.test(String(d.deny));
    var warn = (d.deny ? '<div class="ag-warnbox"' + (dnd ? '' : ' id="ag-al-deny"') + '>' + esc(t(dnd ? 'al_deny_dnd' : 'al_deny')) + '</div>' : '') + (d.temp ? '<div class="ag-note">' + esc(t('al_temp')) + '</div>' : '');
    return modal({ icon: 'check', tone: 'acc', title: t('al_t', ip), okText: t('al_ok'),
      html: '<p>' + esc(t('al_b')) + '</p>' + warn + ttlHtml(TTL_CH, 'al_ttl0', true) +
        '<div class="ag-svc-x"><label for="ag-al-note">' + esc(t('al_note')) + '</label><input class="ag-input" id="ag-al-note" maxlength="60" autocomplete="off" placeholder="' + esc(t('al_note_ph')) + '"></div>' +
        '<div class="ag-muted ag-al-nh">' + esc(t('al_note_h')) + ' <span class="ag-mono ag-al-ch">' + esc('#  |  \\  "  \'  `  $  ;  <  >') + '</span></div>',
      onOpen: function (w) {
        W = w; draw();
        w.addEventListener('click', function (ev) { var tb = ev.target.closest('[data-ttl]'); if (tb) { ttl = +tb.getAttribute('data-ttl'); draw(); } });
        w.addEventListener('input', function (ev) { if (ev.target.id === 'ag-al-note') draw(); });
      }
    }).then(function (m) {
      if (!m.ok) return null;
      var x = {}, nv = (m.el.querySelector('#ag-al-note') || {}).value || '';
      if (ttl) x.ttl = String(ttl);
      if (nv.trim()) x.note = nv.trim();
      return doAction('allow1', ip, x);
    });
  }
  function ipUnallow(ip, d) {
    var a = d.alw || {};
    return modal({ icon: 'shield', tone: 'bad', title: t('ual_t', ip), okText: t('al_rm'), okClass: 'ag-btn-danger-solid',
      html: '<p>' + esc(a.k === 'temp' ? t('ual_b_temp', dur(leftNow(a.left || 0, S && S.now))) : t('ual_b_perm')) + '</p>' + (a.line ? rawLine(a.line) : '') +
        ((d.covers || []).length || d.deny || d.temp ? '<div class="ag-warnbox">' + esc(t('ual_bans')) + '</div>' : '')
    }).then(function (m) { return m.ok ? doAction('unallow1', ip) : null; });
  }
  function ipUnban(ip, d) {
    var k = ipOwnBan(ip, d);
    return modal({ icon: 'shield', tone: 'acc', title: t('ip_unban_t', ip), okText: t('unban'),
      html: '<p>' + esc(t('ip_unban_b', t('ip_k_' + k))) + '</p>' + (k === 'perm' && /lfd/.test(String(d.deny)) ? '<p class="ag-muted">' + esc(t('ip_unban_lfd')) + '</p>' : '') +
        (k === 'temp' || /:/.test(ip) ? '' : '<div class="ag-note">' + esc(t('csfr_note')) + '</div>')   // kalıcı / kısmi kaldırma csf -r (IPv6 kalıcı satırı kümeden çıkarılır)
    }).then(function (m) { return m.ok ? doAction('unban', ip, { layer: k === 'temp' ? 'temp' : 'perm' }) : null; });
  }
  /* Elle /24 ya da /16 banı: önce içindekiler okunur (motorun --inside taraması; ban eylemi aynı hesabı
     kullanır), pencere neyin kapsanacağını, beyaz liste çakışmasını ve "kapsananları kaldır"ı gösterir. */
  function p16(c) { var a = String(c).split('.'); return a[0] + '.' + a[1]; }
  function bitsOf(c) { var m = /\/(\d+)$/.exec(String(c || '')); return m ? +m[1] : 32; }
  // Ban sebebinden servis — motordaki AWK_CLS ile aynı kural (csf_autogroup.sh); birini değiştirirsen ötekini de değiştir
  function svcOfReason(r) {
    r = String(r || '').toLowerCase().replace(/ \([a-z][a-z]\/[^)]*\)/g, '');   // ülke ve rDNS servis değildir (motorla aynı)
    if (/permblock/.test(r)) return 'repeat';
    if (/mod_?security|lf_modsec/.test(r)) return 'web';          // ModSecurity yalnız web trafiğinde çalışır
    if (/port ?scan|ps_limit|lf_distattack/.test(r)) return 'scan';
    if (/failed ssh login/.test(r)) return 'ssh';                 // lfd "yoksayıldı" satırı ön ek yazmaz (motorla aynı)
    if (/failed smtp auth/.test(r)) return 'smtp';
    if (/failed (pop3|imap) login/.test(r)) return 'mread';
    if (/failed ftp login/.test(r)) return 'ftp';
    if (/sshd|lf_sshd/.test(r)) return 'ssh';
    if (/ftpd|lf_ftpd|lf_distftp/.test(r)) return 'ftp';
    if (/cpanel|cpaneld|whm|webmail|lf_cpanel|webmin|lf_webmin|directadmin/.test(r)) return 'cp';
    if (/smtpauth|lf_smtpauth|lf_distsmtp|sasl/.test(r)) return 'smtp';
    if (/imapd|pop3d|lf_pop3d|lf_imapd|dovecot|courier/.test(r)) return 'mread';
    if (/exim|lf_eximsyntax/.test(r)) return 'smtp';
    if (/named|lf_dns/.test(r)) return 'dns';
    if (/htpasswd|lf_htaccess|lf_apache|apache|nginx|litespeed|wordpress|wp-|xmlrpc|joomla|login\.php/.test(r)) return 'web';   // yazılım adı web söyler
    // iki anlamlı sözcükler yalnız lfd satırında servis söyler (motorla aynı): elle yazılmış "spam" açıklaması "diğer"
    var lf = /lfd|lf_[a-z]|\([a-z0-9_]+\)/.test(r);
    if (lf && /smtp|relay|spam/.test(r)) return 'smtp';
    if (lf && /dns/.test(r)) return 'dns';
    if (lf && /http|404/.test(r)) return 'web';
    return 'other';
  }
  function svcList(sv) {         // "repeat:28,sync:1,other:2" → "28'inin servisi bilinmiyor, posta eşitleme 1, diğer 2" (hepsi)
    return String(sv).split(',').filter(Boolean).map(function (x) { var p = x.split(':'), n = num(+p[1] || 0);
      return p[0] === 'repeat' ? t('p_svc_rep', n) : svcShort(p[0]) + ' ' + n; }).join(', ');
  }
  function svcSplit(sv) {        // "web:28,ssh:3" → "Web 28, SSH 3" (en çok üç servis)
    return String(sv).split(',').filter(Boolean).slice(0, 3).map(function (x) { var p = x.split(':'); return svcShort(p[0]) + ' ' + num(+p[1] || 0); }).join(', ');
  }
  function svcShort(k) { return k === 'cp' ? 'cPanel' : t('svc_' + k + '_s') !== 'svc_' + k + '_s' ? t('svc_' + k + '_s') : svcLabel(k); }
  function svcLabel(k) { return k === 'other' ? t('svc_other') : k === 'norec' ? t('svc_norec') : k === 'scan' ? t('svc_scan') : k === 'repeat' ? t('svc_repeat') : t('svc_' + k); }
  function countList(o) { return Object.keys(o || {}).sort(function (a, b) { return o[b] - o[a]; }).map(function (k) { return svcLabel(k) + ' ' + num(o[k]); }).join(', '); }   // B9: "ad sayı" (her listede aynı; "SSH (1)" yok)
  // Servis seçimi iki kipte aynı liste; "giden" servisler yalnız "hariç" kipinde (diğer kip yalnız gelen bağlantıları kapatır)
  var SVC_IN = ['web', 'ssh', 'ftp', 'cp', 'smtp', 'mread', 'dns'], SVC_OUT = ['mout', 'wout'];
  function svcPorts(k, d, exc) {
    // SSH portu sunucudan (svcTcp: durum JSON svcp.ssh); önce d verilmeyince sabit '22' yazıyordu (Kontrol notu, SSH'si 22 olmayan sunucuda)
    if (k === 'ssh') return (d && d.ssh ? String(d.ssh).split(',') : svcTcp('ssh')).join(', ');
    if (k === 'ftp') return portRuns(svcTcp('ftp')) + (exc && d && d.ftp_pasv ? ' · ' + t('svc_pasv', String(d.ftp_pasv).replace('_', '–')) : '');
    // bütün servisler motorun listesinden (durum JSON svcp = svc_ports; 1.17.11 S4): önce web, FTP, cPanel, DNS ve eski anahtarların
    // portları burada sabit metindi — motorun listesi değişse çipin yazdığı port eski kalırdı. cPanel listesinde 2081, 2084–2085,
    // 2088–2094 yok: portRuns yalnız ardışık portları aralık yazar
    return portRuns(svcTcp(k));
  }
  function svcNames(keys, extra) {   // "web,ssh" + "8080,443/udp" → "Web, SSH, port 8080, UDP 443"
    var a = String(keys || '').split(',').filter(Boolean).map(function (k) { return t('svc_' + k); });
    var X = String(extra || '').split(',').filter(Boolean), tp = X.filter(function (x) { return !/\/udp$/.test(x); }).map(function (x) { return x.replace(/\/tcp$/, ''); }),
      up = X.filter(function (x) { return /\/udp$/.test(x); }).map(function (x) { return x.replace(/\/udp$/, ''); });
    if (tp.length) a.push(t('svc_ports', tp.join(', ').replace(/_/g, '–')));
    if (up.length) a.push(t('svc_uports', up.join(', ').replace(/_/g, '–')));
    return a.join(', ');
  }
  // eklentinin kısmi ban satırındaki ek portlar (yorumdaki ";ports=…"): IP kartının satırı ve sonuç cümlesi aynı okuyucudan (1.16.74;
  // sonuç cümlesi ek portları düşürüyordu)
  function partX(c) { return (/;ports=([0-9a-z,\/_-]+)/.exec((c && c.line) || '') || [])[1] || ''; }
  function xTcp(extra) {           // ek portların TCP olanları ("/udp" son ekliler dışında): servis kapalı mı hesapları TCP'ye bakar
    return String(extra || '').split(',').filter(function (x) { return x && !/\/udp$/.test(x); }).map(function (x) { return x.replace(/\/tcp$/, ''); }).join(',');
  }
  function portsOk(v) {             // "8080, 30000-35000, 443/udp" → "8080,30000-35000,443/udp"; boşsa ""; geçersizse null. Son eksiz TCP
    v = String(v || '').replace(/\s+/g, '').toLowerCase();
    if (!v) return '';
    if (!/^\d{1,5}(-\d{1,5})?(\/(tcp|udp))?(,\d{1,5}(-\d{1,5})?(\/(tcp|udp))?)*$/.test(v)) return null;
    var bad = v.split(',').some(function (x) { var q = x.replace(/\/(tcp|udp)$/, '').split('-').map(Number); return q[0] < 1 || q[q.length - 1] > 65535 || (q.length === 2 && q[0] >= q[1]); });
    return bad ? null : v;
  }
  /* Elle /24 ya da /16 banı: önce içindekiler okunur (motorun --inside taraması; ban eylemi aynı hesabı kullanır).
     Pencere neyin kapsanacağını, beyaz liste çakışmasını, "Ne kapatılsın" seçimini ve "kapsananları kaldır"ı gösterir.
     Eklentinin kendi banı için açılırsa (Banı değiştir) seçim banın şu anki hâliyle başlar. */
  /* "Ne kapatılsın" seçimi: aralık banı penceresi ve kiralık liste kuralı ortak kullanır — kipler, servis çipleri ve ihlal rozeti,
     ek portlar, özet, öneri ve bağımlılık ipuçları tek yerde. o: M (durum: mode, sel, extra), att(k) (o servise ihlal eden IP sayısı),
     d() (ssh / ftp_pasv bilgisi), pfx (metin öneki: kiralık listede 'cm_' — "bu aralıktan / bu aralığa" yerine "bu listeden"; öneki
     olmayan metin ortak), out (giden servisler gösterilsin mi: kiralık liste kuralı yalnız gelen yeni bağlantıya uygulanır), allOpen()
     ("her şey" kipinde açık kalan), pre() (servis kipinde çipler ihlallerden mi işaretlendi) */
  function pickerKit(o) {
    var M = o.M;
    function T(k) { var a = [].slice.call(arguments); if (o.pfx && t(o.pfx + k) !== o.pfx + k) a[0] = o.pfx + k; return t.apply(null, a); }
    function att(k) { return o.att(k); }
    // günlüklerdeki hatalı girişler (o.tries): İHLAL DEĞİL (lfd banlamamış), rozet almaz; ipucunda ayrı satır, ön seçime ve — ban
    // sebebi hiç yoksa — öneriye girer (1.16.63; 1.16.61 ikisini tek sayıya katıyordu)
    function tr(k) { return o.tries ? +(o.tries(k) || 0) : 0; }
    function tryList(keys) { return keys.map(function (k) { return t('svc_' + k) + (tr(k) > 1 ? ' ' + num(tr(k)) : ''); }).join(', '); }
    function attList(keys) { return keys.map(function (k) { return t('svc_' + k) + ' ' + num(att(k)); }).join(', '); }
    function picked() {
      var s = M.sel[M.mode] || {};
      return Object.keys(s).filter(function (k) { return s[k] && ((M.mode === 'exc' && o.out) || SVC_IN.indexOf(k) >= 0); });
    }
    function chip(k, on) {          // ihlal görülen serviste kaç IP'nin ihlal ettiği rozetle görünür
      var n = att(k);
      return '<button type="button" class="ag-svc' + (on ? ' on' : '') + '" data-svc="' + k + '" aria-pressed="' + !!on + '">' + esc(t('svc_' + k)) +
        ' <small>' + esc(svcPorts(k, o.d(), M.mode === 'exc')) + '</small>' +
        (n ? '<span class="ag-svc-n" title="' + esc(T('svc_att_h', num(n))) + '">' + num(n) + '</span>' : '') + '</button>';
    }
    function svcBox() {
      if (M.mode === 'all') return '';
      var s = M.sel[M.mode], ex = M.mode === 'exc';
      var h = '<div class="ag-svc-h">' + esc(T(ex ? 'svc_h_in' : 'svc_h_block')) + '</div><div class="ag-svcs">' + SVC_IN.map(function (k) { return chip(k, s[k]); }).join('') + '</div>';
      if (ex && o.out) h += '<div class="ag-svc-h">' + esc(T('svc_h_out')) + '</div><div class="ag-svcs">' + SVC_OUT.map(function (k) { return chip(k, s[k]); }).join('') + '</div>';
      return h + '<div class="ag-svc-x"><label for="ag-xports">' + esc(T(ex ? 'svc_x_exc' : 'svc_x_svc')) + '</label>' +
        '<input class="ag-input ag-mono" id="ag-xports" autocomplete="off" spellcheck="false" placeholder="' + esc(t('svc_x_ph')) + '" value="' + esc(M.extra[M.mode]) + '"></div>';
    }
    function summary() {           // işaretlerin anlamı kipten kipe değişir: sonucu düz cümleyle söyle
      var xv = portsOk(M.extra[M.mode]) || '', names = picked().map(function (k) { return k === 'dns' && M.mode === 'exc' ? T('sum_dns2') : t('svc_' + k); });
      if (xv) names.push(svcNames('', xv));
      var list = names.length ? names.join(', ') : t('sum_none');
      var cl = M.mode === 'all' ? T('sum_all_close') : M.mode === 'svc' ? T('sum_svc_close', list) : T('sum_exc_close');
      var op = M.mode === 'all' ? (o.allOpen ? o.allOpen() : T('sum_all_open')) : M.mode === 'svc' ? T('sum_svc_open') : list;
      return '<div class="ag-sum-r"><span class="ag-sum-k bad">' + esc(t('sum_close')) + '</span><span>' + esc(cl) + '</span></div>' +
        '<div class="ag-sum-r"><span class="ag-sum-k ok">' + esc(t('sum_open')) + '</span><span>' + esc(op) + '</span></div>';
    }
    function suggest() {           // "her şey" kipindeyken ihlaller bir-iki servisteyse yalnız onları kapatma önerisi
      var hit = SVC_IN.filter(function (k) { return att(k) > 0; });
      var tot = Object.keys(o.attAll ? o.attAll() : {}).reduce(function (a, k) { return a + att(k); }, 0);
      var th = SVC_IN.filter(function (k) { return tr(k) > 0; });
      if (!tot && th.length && th.length <= 2) return { text: T('h_try_sug', tryList(th)), mode: 'svc', label: T('h_part_go2', svcNames(th.join(','), '')), btn: true };
      if (!(hit.length && hit.length <= 2 && !att('scan') && att('other') <= tot * 0.2)) return null;
      // servisi belli olmayan ihlaller (tekrar ban, diğer) öneriye girmez: "yalnız" sözü onları yok saymasın, sayısı söylenir
      var r = tot - hit.reduce(function (a, k) { return a + att(k); }, 0);
      return { text: T('h_part_sug', attList(hit)) + (r > 0 ? ' ' + T('h_part_rest', num(r)) : ''), mode: 'svc', label: T('h_part_go2', svcNames(hit.join(','), '')), btn: true };
    }
    function hints(h) {            // ortak ipuçları (öneri gerekçesi, servisler arası bağımlılıklar; ayrıntı: README → Manual bans)
      var s = M.sel[M.mode] || {}, hit = SVC_IN.filter(function (k) { return att(k) > 0; });
      var th = SVC_IN.filter(function (k) { return tr(k) > 0; });
      // her şey kipinde öneri çıkmadıysa (ihlal üç ve daha çok serviste) bilgi yine görünür: kip değiştirmeden karar verilebilsin
      if (M.mode === 'all' && !h.length) { if (hit.length) h.push(T('h_att_all', attList(hit))); if (th.length) h.push(T('h_try_all', tryList(th))); }
      if (M.mode === 'svc' && (!o.pre || o.pre())) { h.push(hit.length ? T('h_att_pre', attList(hit)) : T(th.length ? 'h_no_ban' : 'h_no_att')); if (th.length) h.push(T('h_try', tryList(th))); }
      if (M.mode === 'svc' && att('scan')) h.push(T('h_scan', num(att('scan'))));
      if (M.mode === 'exc') {
        if (!picked().length && !portsOk(M.extra.exc)) h.push(T('h_exc_pick'));
        var bad = picked().filter(function (k) { return att(k) > 0; });
        if (bad.length) h.push(T('h_exc_att', attList(bad)));
        if ((s.smtp || s.mread || (o.out && s.mout)) && !s.dns) h.push(T('h_dns_mail'));
        if (s.web && !s.dns) h.push(T('h_dns_web'));
        if (s.cp && !s.web) h.push(T('h_cp_exc'));
        if (s.ftp && !(o.d() && o.d().ftp_pasv)) h.push(T('h_ftp_nopasv'));
      } else if (M.mode === 'svc') {
        if (s.dns) h.push(T('h_dns_blk'));
        if (s.cp && !s.web) h.push(T('h_cp_svc'));
      }
      // posta sunucularından gelen mail (TCP 25): yalnız geniş kapsamlı kurallarda (ortak port listesi, kiralık liste) o.mail metniyle;
      // aralık banı ihlal edenleri hedefler, her şey kipinde her seferinde uyarmak gürültü olur
      if (o.mail) { var r25 = selPorts(picked(), portsOk(M.extra[M.mode]) || ''); if (cpClosed(M.mode, r25.tcp, r25.udp, [25], [])) h.push({ warn: t(o.mail) }); }
      return h;
    }
    function modeOk(xv) { return M.mode === 'all' || (xv !== null && (picked().length > 0 || !!xv)); }
    return { T: T, picked: picked, svcBox: svcBox, summary: summary, suggest: suggest, hints: hints, modeOk: modeOk };
  }
  function pickerHtml(modes) {     // kip düğmeleri ve bileşenin yerleri (hepsi aynı kimliklerle: #ag-md, #ag-svcbox, #ag-sum, #ag-hints)
    return '<div class="ag-mode"><div class="ag-mode-h">' + esc(t('mode_h')) + '</div><div class="ag-chips">' + (modes || ['all', 'svc', 'exc']).map(function (m) {
      return '<button type="button" class="ag-chip" data-mode="' + m + '">' + esc(t('mode_' + m)) + '</button>';
    }).join('') + '</div><div class="ag-mode-d" id="ag-md"></div><div id="ag-svcbox"></div><div class="ag-sum" id="ag-sum"></div>' +
      '<div class="ag-mode-hint" id="ag-hints" style="display:none"></div></div>';
  }
  function hintsHtml(h) {
    return h.map(function (x) {
      return typeof x === 'string' ? '<div>' + esc(x) + '</div>' : x.warn ? '<div class="ag-warn-t">' + esc(x.warn) + '</div>'
        : '<div>' + esc(x.text) + (x.btn ? '<div class="ag-hint-act"><button type="button" class="ag-btn ag-btn-sm ag-btn-primary" data-mode="' + x.mode + '">' + esc(x.label) + '</button></div>'
          : ' <button type="button" class="ag-link" data-mode="' + x.mode + '">' + esc(x.label) + '</button>') + '</div>';
    }).join('');
  }
  function rangeBan(bits, target, o) {
    o = o || {};
    // duyurulan aralık (/8–/23, /16 ve /24 dışı): hedef tam CIDR. Önce yalnız /17–/23 tanınıyordu: 1.15.88'de açılan /12 kart düğmesi
    // pencereyi "35.80.0.0/12.0/24 … bloktaki 256 adres" diye açıyordu (canlıda görüldü, onaylanmadan kapatıldı)
    var pfx = bits !== 16 && bits !== 24;
    var cidr = bits === 16 ? target + '.0.0/16' : pfx ? target : target + '.0/24', D = null, W = null;
    function ttl() { return pfx ? t('m_banpfx_t', cIn()) : t(bits === 16 ? 'm_ban16_t' : 'm_ban24_t', cIn()); }
    function lead0() { return pfx ? (bits < 16 ? t('m_banpfx_bw', num(Math.pow(2, 32 - bits)), num(Math.pow(2, 16 - bits))) : t('m_banpfx_b', num(Math.pow(2, 32 - bits)))) : t(bits === 16 ? 'm_ban16_b' : 'm_ban24_b'); }   // /16'dan geniş: birkaç ağın tamamı
    var M = { mode: 'all', extra: { svc: '', exc: '' }, sel: { svc: {}, exc: {} } }, TTL = 0;
    // süreli ban yalnız "Her şey" ve yeni banda (değiştirmede değil); içindekilere dokunulmaz (motor: csf -td, temizlik yok)
    function timed() { return TTL > 0 && M.mode === 'all' && !changing() && !o.noTtl; }   // o.noTtl: Kalıcı yap (izlenen blok kalıcıya alınır, süre seçeneği çelişir)
    function att(k) { return D && D.attacks ? +(D.attacks[k] || 0) : 0; }
    function cIn() { return '<span class="ag-mono">' + esc(cidr) + '</span>'; }
    function changing() { return !!D && (D.own_full || (D.own_partial || []).indexOf(cidr) >= 0); }
    var K = pickerKit({ M: M, att: att, attAll: function () { return D && D.attacks || {}; }, tries: function (k) { return D && D.tries ? +(D.tries[k] || 0) : 0; }, d: function () { return D; }, pfx: '', out: true,
      allOpen: function () { return D && D.wl ? t('sum_wl_open', wlShort(D.wl)) : t('sum_all_open'); }, pre: function () { return !changing(); } });
    var picked = K.picked, svcBox = K.svcBox, summary = K.summary;
    function curBan() {            // değiştirilen banın şu anki hâli: kip, servisler, ek portlar
      var g = (S.groups || []).filter(function (x) { return x.cidr === cidr; })[0];
      if (!g) return null;
      if (g.kind === 'partial') return { mode: 'svc', svc: String(g.svc || ''), extra: String(g.extra || '') };
      if (g.open || g.open_extra) return { mode: 'exc', svc: String(g.open || ''), extra: String(g.open_extra || '') };
      return { mode: 'all', svc: '', extra: '' };
    }
    function nowDesc() {
      var c = curBan(); if (!c) return '';
      return ruleText(c.mode, svcNames(c.svc, c.extra) || c.extra);
    }
    function sameAsNow() {
      var c = curBan(); if (!c || c.mode !== M.mode) return false;
      if (M.mode === 'all') return true;
      var a = picked().slice().sort().join(','), b = c.svc.split(',').filter(Boolean).sort().join(',');
      return a === b && String(portsOk(M.extra[M.mode]) || '') === String(c.extra || '');
    }
    function hints() {             // ortak ipuçları bileşenden; banı değiştirirken şu anki hâl ve geri yüklenecekler buradan
      var h = [];
      if (M.mode === 'all' && !changing()) { var sg = K.suggest(); if (sg) h.push(sg); }
      if (changing() && nowDesc()) h.unshift(t('h_now', nowDesc()));
      if (changing() && sameAsNow()) h.push(t('chg_same'));
      K.hints(h);
      if (M.mode === 'svc' && D && D.own_full && D.restore) h.push(t('h_chg_restore', num(D.restore)));
      // csf -r gerektiren yollar (motor: kısmi ban, hariç kipi, banı değiştirme, içindeki kalıcı kayıtları kaldırma); süreli ban csf -td
      if (!timed() && (M.mode !== 'all' || changing())) h.push(t('csfr_note'));
      return h;
    }
    function drawHints() {
      var sm = W.querySelector('#ag-sum'); if (sm) sm.innerHTML = summary();
      var hb = W.querySelector('#ag-hints'); if (!hb) return;
      var h = hints();
      hb.innerHTML = hintsHtml(h);
      hb.style.display = h.length ? '' : 'none';
    }
    function okState() {
      var ok = W.querySelector('[data-m="ok"]'); if (!ok) return;
      var blocked = !D || !!D.self || (!!D.cover && !D.own_full);
      var inp = W.querySelector('#ag-typed2'), typedOk = !inp || inp.value.trim() === cidr;
      var xp = W.querySelector('#ag-xports'), xv = xp ? portsOk(xp.value) : '';
      if (xp) xp.parentNode.classList.toggle('bad', xv === null);
      var modeOk = K.modeOk(xv);
      ok.disabled = blocked || !typedOk || !modeOk || (changing() && sameAsNow());
      ok.textContent = changing() ? t('chg_btn') : D && D.wl ? t('ban_anyway') : t('ban_btn');
    }
    function refresh() {           // seçim değişince: başlık, açıklama, servisler, ipuçları, temizlik, akıbetler, düğme
      if (!W || !D) return;
      var h3 = W.querySelector('.ag-modal-h h3'), lead = W.querySelector('#ag-lead');
      // süre seçilince başlık ve açıklama da süreli bandan söz eder (önce "kalıcı olarak banlansın mı? … silinmez" kalıyordu)
      if (h3) h3.innerHTML = changing() ? t('m_chg_t', cIn()) : M.mode === 'svc' ? t('m_svc_t', cIn()) : timed() ? t('m_bant_t', cIn(), esc(dur(TTL))) : (o.title || ttl());
      if (lead) lead.innerHTML = M.mode === 'svc' ? (pfx ? t('m_svc_bpfx', num(Math.pow(2, 32 - bits))) : t(bits === 16 ? 'm_svc_b16' : 'm_svc_b24')) : timed() ? esc(t('m_bant_b', num(Math.pow(2, 32 - bits)), dur(TTL))) : (o.body || lead0());
      W.querySelectorAll('[data-mode]').forEach(function (b) { var on = b.getAttribute('data-mode') === M.mode; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
      var md = W.querySelector('#ag-md'); if (md) md.textContent = t('md_' + M.mode);
      var sb = W.querySelector('#ag-svcbox'); if (sb) sb.innerHTML = svcBox();
      drawHints();
      // içindekiler her kipte yerinde kalır (1.15.175: "Kapsananları kaldır" kalktı); kısmi kipte satırların akıbeti "part" sınıfıyla
      var tbl = W.querySelector('.ag-in');
      if (tbl) { tbl.classList.toggle('part', M.mode === 'svc'); tbl.classList.toggle('keep', M.mode !== 'svc'); }
      var tb = W.querySelector('#ag-ttl'); if (tb) tb.style.display = M.mode === 'all' && !changing() && !o.noTtl ? '' : 'none';   // süre yalnız "Her şey"de
      ttlMark(W, TTL);
      var tdd = W.querySelector('#ag-ttl-d'); if (tdd) tdd.textContent = TTL ? t('rb_ttl_d') : '';
      okState();
    }
    return modal({
      icon: 'ban', tone: 'bad', okText: t('ban_btn'), okClass: 'ag-btn-danger-solid',
      title: o.title || ttl(),
      html: '<p id="ag-lead">' + (o.body || lead0()) + '</p><div id="ag-in"><div class="ag-in"><div class="ag-in-h">' + esc(t('in_loading')) + '</div>' +
        '<div class="ag-in-r"><div class="ag-skel" style="width:70%"></div></div></div></div>',
      onOpen: function (w) {
        W = w;
        var ok = w.querySelector('[data-m="ok"]'); if (ok) ok.disabled = true;
        api('inside', { bits: bits, target: target }).then(function (r) {
          var box = w.querySelector('#ag-in'); if (!box || !ok) return;
          if (!r || !r.ok) { box.innerHTML = '<div class="ag-warnbox">' + esc(tErr((r && (r.message || r.error)) || '?')) + '</div>'; return; }
          D = r;
          SVC_IN.forEach(function (k) { if (att(k) > 0 || +((D.tries || {})[k] || 0) > 0) M.sel.svc[k] = 1; });   // öneri: bu aralıktan saldırı görülen servisler
          if (r.own_full) {                                      // kendi tam banımız: şu anki açık servislerle başla
            M.mode = r.open || r.open_extra ? 'exc' : 'all';
            if (r.open || r.open_extra) { var n1 = selNorm(r.open, r.open_extra); M.sel.exc = n1.sel; M.extra.exc = n1.extra; }
            else M.extra.exc = '';
          } else if ((r.own_partial || []).indexOf(cidr) >= 0) { // kendi kısmi banımız: seçili servislerle başla
            M.mode = 'svc'; M.sel.svc = {};
            var n2 = selNorm(r.partial_svc, r.partial_extra); M.sel.svc = n2.sel;
            M.extra.svc = n2.extra;
          }
          // karar anında itibar: aralık kartında sorulmuşsa önbellekteki sonuç (IP ban penceresiyle aynı not; burada sorgu yapılmaz)
          box.innerHTML = (r.abuse && r.abuse.err === undefined ? '<div class="ag-note">AbuseIPDB: ' + esc(abuseBlkSum(r.abuse)) + '</div>' : '') + insideHtml(r, bits, cidr);
          if ((r.cover && !r.own_full) || r.self) return;        // başkasının banı ya da sunucunun kendi IP'si: yapılacak bir şey yok
          box.addEventListener('click', function (ev) {
            var mb = ev.target.closest('[data-mode]');
            if (mb) { M.mode = mb.getAttribute('data-mode'); refresh(); return; }
            var tb = ev.target.closest('[data-ttl]');
            if (tb) { TTL = +tb.getAttribute('data-ttl'); refresh(); return; }
            var sv = ev.target.closest('[data-svc]');
            if (sv) {
              var k = sv.getAttribute('data-svc'), st = M.sel[M.mode]; st[k] = !st[k];
              sv.classList.toggle('on', !!st[k]); sv.setAttribute('aria-pressed', String(!!st[k])); drawHints(); okState();
            }
          });
          box.addEventListener('input', function (ev) {
            if (ev.target.id === 'ag-xports') { M.extra[M.mode] = ev.target.value; okState(); drawHints(); }
            if (ev.target.id === 'ag-typed2') okState();
          });
          refresh();
          var inp = box.querySelector('#ag-typed2'); (inp || ok).focus();
        });
      }
    }).then(function (m) {
      if (!m.ok || !D || (D.cover && !D.own_full) || D.self) return null;
      var extra = {};
      if (D.wl) extra.force = '1';                               // çakışma pencerede gösterildi ve yazılarak onaylandı
      if (timed()) extra.ttl = String(TTL);
      if (changing()) extra.replace = '1';
      if (M.mode !== 'all') { extra.mode = M.mode; extra.svc = picked().join(','); var xv = portsOk(M.extra[M.mode]); if (xv) extra.ports = xv; }
      return doAction(banName(bits), target, extra).then(function (r) {
        if (r && r.code === 4) return forceBan(bits, target, cidr, r.message, extra);   // beyaz liste pencere açıkken değişti (seçim korunur)
        return r;
      });
    });
  }
  // karar anında gereken öteki bilgiler (aralık kartı ve ban penceresi): aralık ya da onu kapsayan aralık susturulmuş mu, banı daha
  // önce elle kaldırılmış mı
  function rangeCtx(cidr) {
    var bits = bitsOf(cidr), rlo = ipNum(cidr), rhi = rlo + Math.pow(2, 32 - bits) - 1;
    var mut = (S.ignored || []).filter(function (o) { var l = ipNum(o.cidr), b = bitsOf(o.cidr); return l <= rlo && l + Math.pow(2, 32 - b) - 1 >= rhi; })[0];
    var unb = evList().filter(function (e) { return e.type === 'manual_unban' && e.cidr === cidr; }).sort(function (a, b) { return b.t - a.t; })[0];
    return (mut ? '<div class="ag-note">' + addrHtml(t('rg_muted', mut.cidr, mut.until >= '9999' ? t('ign_forever') : dayStr(mut.until), mut.by || ''), cidr) + '</div>' : '') +
      (unb ? '<div class="ag-note">' + esc(t('rg_unbanned', dayStr(unb.t), unb.by || '')) + '</div>' : '');
  }
  function insideHtml(d, bits, cidr) {
    if (d.cover && !d.own_full) return '<div class="ag-warnbox">' + esc(t('in_cover', d.cover)) + '</div>';
    var clw = d.cloud ? '<div class="ag-infobox">' + esc(t(d.cloud_mode === 'all' ? 'in_cloud_all' : 'in_cloud', clName(d.cloud), cpText(d.cloud_mode, d.cloud_tcp, d.cloud_udp))) + '</div>' : '';
    // CSF blok listesi aralığın tamamını kapsıyor: bilgi (ban engellenmez — liste günlük değişir, kendi ban kalıcı ve giden bağlantıyı da keser)
    if (d.bkl) clw += '<div class="ag-infobox">' + esc(t('in_bkl', d.bkl)) + '</div>';
    if (d.self) return '<div class="ag-warnbox">' + esc(t('in_self', d.self)) + '</div>';
    function lst(a) { return a.length ? '<span class="ag-mono">' + esc(a.slice(0, 3).join(', ')) + '</span>' + (a.length > 3 ? ' +' + num(a.length - 3) : '') : ''; }
    function row(l, n, v) { return n ? '<div class="ag-in-r"><div class="ag-in-l">' + esc(l) + '</div><div class="ag-in-n">' + num(n) + '</div><div class="ag-in-v">' + v + '</div></div>' : ''; }
    function sep(a) { return a ? a + ' · ' : ''; }
    // akıbet: "Kapsananları kaldır" ve "Ne kapatılsın"a göre sınıflar değişir (keep, part), metin yeniden yazılmaz
    var fate = '<span class="ag-fate"><span class="ag-fate-rm">' + esc(t('in_rm')) + '</span><span class="ag-fate-keep">' + esc(t('in_keep')) + '</span></span>';
    var op = d.own_partial || [], ownL = bitsOf(cidr) < 24 ? rgOwners(cidr).L : [];
    var rows = row(t('in_blocks'), d.blocks.length, sep(lst(d.blocks)) + fate) +
      row(t('in_others'), d.others.length, sep(lst(d.others)) + fate) +
      row(t('in_singles'), d.singles + d.singles_dnd, sep(d.singles_dnd ? esc(t('in_sgl_dnd', num(d.singles_dnd))) : '') + fate) +
      row(t('in_temps'), d.temps, fate) +
      row(t('in_watched'), d.watched.length, sep(lst(d.watched)) + '<span class="ag-fate"><span class="ag-fate-wend">' + esc(t('in_watch_end')) + '</span><span class="ag-fate-wkeep">' + esc(t('in_watch_keep')) + '</span></span>') +
      row(t('in_part'), op.length, sep(lst(op)) + '<span class="ag-fate"><span class="ag-fate-pfull">' + esc(t('in_rm')) + '</span><span class="ag-fate-prt">' +
        esc(op.indexOf(cidr) >= 0 ? t('in_part_repl') : t('in_keep')) + '</span></span>') +
      row(t('in_ports'), portGroups(d).length, sep(lst(portGroups(d).map(function (g) { return g.c; }))) + '<span class="ag-fate">' + esc(t('in_oth_keep')) + '</span>');   // adres başına (satır başına değil)
    var h = '<div class="ag-in' + (d.own_full ? ' chg' : '') + '"><div class="ag-in-h">' + esc(t('in_h')) + '</div>' + (rows || '<div class="ag-in-r"><div class="ag-in-v">' + esc(t('in_none')) + '</div></div>') +
      (ownL.length || d.owner ? '<div class="ag-in-r"><div class="ag-in-l">' + esc(t('in_owner')) + '</div><div class="ag-in-v ag-in-o">' + (ownL.length ? ownL.map(function (o) { return '<span class="ag-own-s ag-own-f">' + ownerHtml(o) + '</span>'; }).join(' ') : ownOfText(d.owner).asn ? '<span class="ag-own-s ag-own-f">' + ownerHtml(ownOfText(d.owner)) + '</span>' : esc(d.owner)) + '</div></div>' : '') + '</div>';
    // wl_retry: ülke ya da ters DNS bilinmediği için CC_IGNORE / csf.rignore denetimi yapılamadı; bu bir izin kaydı değil (motor otomatik
    // banı sonraki tura bırakır). Önce gerçek bir izin çakışması gibi gösterilip yazarak onay isteniyordu
    var wlReal = d.wl && !d.wl_retry;
    if (d.wl && d.wl_retry) h += '<div class="ag-note">' + esc(t('in_wl_retry', wlShort(d.wl))) + '</div>';
    if (wlReal) h += '<div class="ag-warnbox">' + esc(t('in_wl')) + ' <b title="' + esc(d.wl) + '">' + esc(wlShort(d.wl)) + '</b><br>' + esc(t('m_force_n')) + '</div>';
    // izni ban altında da geçen izinliler (motor wl_cut, 1.15.176): ban engellenmez, onlar geçmeye devam eder
    else if (d.wlp) h += '<div class="ag-note">' + addrHtml(t('in_wlp', wlShort(d.wlp)), cidr) + '</div>';
    // ban penceresi: susturma / elle kaldırma ve aralıktaki IP'lerin denediği hesaplar (bir müşterinin kendi hesabıysa ban onu da keser)
    var ac = []; Object.keys(d.accts || {}).forEach(function (ip) { (d.accts[ip] || []).forEach(function (x) { ac.push({ s: x.s, u: x.u, n: x.n, i: x.i, ip: ip }); }); });
    // "müşterinin kendi hesabıysa" yalnız hesap denemesinde (web hedefi bir adres, hesap değil)
    var acAcc = ac.some(function (x) { return (x.s || 'mail') !== 'web'; });
    h = clw + rangeCtx(cidr) + (ac.length ? '<div class="ag-note">' + esc(t('in_accts', num(Object.keys(d.accts).length), acctParts(ac).join(' · ')) + (acAcc ? ' ' + t('in_accts_c') : '') + (d.accts_t > 0 ? ' ' + t('acct_age', rel(d.accts_t)) : '')) + '</div>' : '') + h;
    h += pickerHtml() + (d.own_full ? '' : ttlHtml(TTL_CH, 'ip_ttl0', true));
    // içindekilere dokunulmaz (1.15.175; "Kapsananları kaldır" kalktı): içteki "hariç" banların istisna satırları izin listesinde kalır,
    // CSF izni bandan önce uyguladığı için o servisler bu banla da açık kalır (gerçek trafikle ölçüldü, 2026-11-29)
    var lo = ipNum(cidr), hi = lo + Math.pow(2, 32 - bits) - 1;
    var exIn = (S.groups || []).filter(function (g) { var a = ipNum(g.cidr); return g.open && g.cidr !== cidr && a >= lo && a <= hi; }).map(function (g) { return g.cidr; });
    if (!d.own_full && exIn.length) h += '<div class="ag-note">' + esc(t('in_exc_open', exIn.join(', '))) + '</div>';
    if (bits < 24 || wlReal) h += '<label>' + t('type_to_confirm', '<span class="ag-target">' + esc(cidr) + '</span>') + '</label>' +
      '<input class="ag-input ag-mono" id="ag-typed2" autocomplete="off" spellcheck="false">';
    return h;
  }
  // Kısmi ban varken ban düğmeleri ne yapacaklarını söylesin: aynı aralığın kısmi banı varsa "Banı değiştir" (pencere
  // mevcut banla açılır), daha geniş bir kısmi banın içindeki blokta "Bloğu tamamen banla" (o blok için bütün servisler)
  function partialAt(c) { return (S.groups || []).filter(function (g) { return g.kind === 'partial' && g.cidr === c; })[0]; }
  function partialOver(c) { return (S.groups || []).filter(function (g) { return g.kind === 'partial' && g.cidr !== c && covers(g, c); })[0]; }
  function lbl16(a) { return partialAt(a + '.0.0/16') ? t('chg16') : t('ban16'); }
  function tempAt(c) { return (S.groups || []).some(function (g) { return g.kind === 'temp' && g.cidr === c; }); }
  function lbl24(a) { var c = a + '.0/24'; return partialAt(c) ? t('chg24') : tempAt(c) ? t('ban24_perm') : partialOver(c) ? t('ban24_full') : t('ban24'); }
  function tip24(a) { var o = partialOver(a + '.0/24'); return o && !partialAt(a + '.0/24') ? ' title="' + esc(t('ban24_full_h', svcNames(o.svc, o.extra) || o.ports)) + '"' : ''; }
  // kapsayan ban etiketi ("/16 içinde", "ülke banında", "sağlayıcı banında", "kiralık listede"): her listede aynı bileşen
  function coverTag(text, title, cls) { return '<span class="ag-ctag' + (cls ? ' ' + cls : '') + '" title="' + esc(title) + '">' + esc(text) + '</span>'; }
  // BU BAN GEREKSİZ Mİ — TEK KARAR (1.15.144): Aktif banlar satır etiketi, Sağlayıcılar → Gereksizleşen banlar kartı, toplu kaldırma
  // ve kaldırma penceresi aynı işlevden. under: daha geniş aralık banı (motor), pcov: sağlayıcı / kiralık liste (motor, CSF'in yüklediği
  // kümeyle doğrulanmış; kısmi banda portlar da), yoksa tek durum kaydından ülke ya da sağlayıcı "her şey" banı. Önce satır "ülke banı
  // içinde" derken kart ve toplu kaldırma ülke banını bilmiyordu
  function grpCov(g) {
    if (!g) return null;
    if (g.under) return { k: 'under', a: g.under };
    if (g.pcov) return { k: /^cloud:/.test(g.pcov) ? 'cl' : 'asn', a: g.pcov };
    var o = g.kind === 'partial' ? null : nowCov(g.cidr);
    return o && (o.kind === 'cc' || o.kind === 'asn') ? { k: 'geo', a: o.cidr, gk: o.kind } : null;
  }
  function ccPill(c) {          // ülke ya da sağlayıcı banının (CC_DENY) içinde kalan blok: tek durum kaydından
    var o = nowCov(c);
    return o && (o.kind === 'cc' || o.kind === 'asn') ? coverTag(t(o.kind === 'asn' ? 'under_asn' : 'under_cc'), t('under_cc_h', o.cidr)) : '';
  }
  function pcovNote(a) {        // sağlayıcı banının ya da bulut listesinin (CSF'in yüklediği aralıklarla doğrulanmış) içinde kalan ban
    var cl = /^cloud:/.test(a);
    return coverTag(t(cl ? 'under_cl' : 'under_asn'), cl ? t('under_cl_h', clName(a.slice(6))) : t('under_pv_h', a));
  }
  // aralığı içine alan ama bu banın kapattığı her şeyi kapatmayan liste / sağlayıcı banı (motor pcovw): "kiralık listede · kapalı: Web" (1.16.57)
  function pcovwInfo(v) {       // v = "cloud:AD|kip|TCP|UDP" ya da "ASnnn|svc|TCP|UDP" (kuralı motor verir: ayarlar yüklü olmasa da yazılır)
    var p = String(v).split('|'), a = p[0], cl = /^cloud:/.test(a), m = p[1] || 'svc';
    var r = ruleText(m === 'all' ? 'all' : m === 'exc' ? 'exc' : 'svc', portsName(p[2] || '', p[3] || ''));
    return { tag: t(cl ? 'under_clw' : 'under_asnw', r), h: t(cl ? 'under_clw_h' : 'under_asnw_h', cl ? clName(a.slice(6)) : a, r) };
  }
  function pcovwNote(v) { var i = pcovwInfo(v); return coverTag(i.tag, i.h); }   // satır etiketi; kaldırma penceresi aynı metni (pcovwInfo)
  function underPill(u, hp) {   // daha geniş bir banın içinde kalan blok (Aktif banlar ve İzlenenler aynı etiket)
    return coverTag(t('under', '/' + bitsOf(u)), t(hp ? 'under_hp' : 'under_h', u), hp ? 'ag-under' : '');
  }

  var TERMS = { tr: [['§','Banlar'],['İhlal / ihlal eden IP','lfd\'nin ban sebebi saydığı olay (art arda hatalı giriş, ModSecurity eşleşmesi, port taraması…) ve geldiği adres. Şifresini unutan bir kullanıcı da ihlal üretir.'],['Tekil','Tek bir IP\'nin banı; çoğunu lfd koyar. Kalıcı ya da geçici olabilir.'],['Blok (/24)','256 adreslik blok. İçinde yeterince tekil birikince eklenti bloğun tamamını banlar.'],['Ağ (/16)','65.536 adreslik ağ. Aynı sahibin birçok alt biriminden ihlal gelirse "şüpheli ağ" diye bildirilir ya da (kural öyleyse) banlanır.'],['Duyurulan aralık','Bir sağlayıcının internete ilan ettiği adres aralığı (ör. /18). İhlaller tek aralıktaysa bütün ağ yerine o aralık banlanabilir.'],['Tam / kısmi','Tam ban aralıktan gelen her bağlantıyı kapatır; kısmi ban yalnız seçilen servisleri (ör. Web).'],['Kalıcı / geçici','Kalıcı banın süresi yoktur; geçici ban süresi bitince kalkar. Eklentinin otomatik geçici banladığı birim izlemeye alınır.'],['İzlenen','Eklentinin otomatik geçici banladığı ya da kalıcı banı eklenti dışında kalkmış («Eklenti dışında kalktı, izleniyor») blok veya aralık. İzleme süresinde yeniden banlanırsa kurala göre kalıcıya alınır.'],['Kalıcıya alındı','İzlenen birim, izleme süresinde kuralın tekrar sayısı kadar yeniden banlandığı için kalıcı banlandı.'],['lfd ağ banı','CSF\'in LF_NETBLOCK ayarı açıkken lfd\'nin kendisinin koyduğu kalıcı blok banı. Eklentinin banı değildir; kapatılması önerilir.'],['Dış satır','CSF\'te duran ama eklentinin koymadığı aralık banı (elle ya da başka bir araçla eklenmiş). Aktif banlar listesinde notuyla görünür; eklenti değiştirmez, yalnız istenince kaldırır.'],['Elle','Panelden konan ban. Eklenti kendiliğinden kaldırmaz; süre seçildiyse süre bitince CSF kaldırır.'],['Silinmez (do not delete)','csf.deny\'de bu işareti taşıyan ban, liste dolunca CSF\'in sildiği satırlara girmez; eski ban temizliği de onu kaldırmaz.'],['Eski','Ayarlardaki gün sınırından eski otomatik blok banı. Son {AD} günde bağlantı denemesi gelen ve silinmez işaretli bloklar eski sayılmaz.'],['Aralık banı','Tek IP yerine bir adres aralığını kapatan ban: blok, duyurulan aralık, ağ, geniş ağ ya da kısmi ban.'],['Aktif banlar','Eklentinin aralık banları ve panelden konan tek IP banları. lfd\'nin tekil banları burada değil, IP kartında görünür.'],['Gereksizleşen ban','Daha geniş bir engelin (sağlayıcı, ülke, kiralık liste, /16 banı) zaten kapattığı ban; kaldırmak listede yer açar.'],['§','Sağlayıcı ve listeler'],['Sağlayıcı (ASN)','İnternette adres aralıklarını duyuran şirket ya da kurum; AS numarasıyla tanınır (ör. AS14061 DigitalOcean).'],['Sağlayıcı banı','Bir sağlayıcının bütün ağını kapatır: port listesindeki servisleri ya da her şeyi. En geniş engeldir; sağlayıcının kendi servisleri de kapanır.'],['Kiralık listeler','Bulut firmalarının (Google Cloud, AWS, Azure…) kiraladığı sunucuların adres listeleri; her liste kendi kuralıyla kapatılır. Firmaların kendi servislerinin çoğu bu listelerde yoktur.'],['Blok listesi','CSF\'in indirdiği hazır kötü adres listeleri (Spamhaus DROP, DShield…); listedeki adreslerden gelen trafik düşer. Eklenti yalnız kendi açtığı listeyi kapatır.'],['AbuseIPDB','IP\'lerin kötüye kullanım bildirimlerini toplayan dış hizmet. Anahtar girildiyse IP ve aralık kartında güven puanı (0–100) ve bildirimler görünür. Puan ban kararına girmez.'],['İzinli servisler','Adreslerini yayımlayan servisler (Googlebot, Bing, ödeme bildirimleri…); izin listesine yazılır, her banın önüne geçer.'],['CDN arkasındaki site','Alan adı sunucuya değil bir CDN\'e yönleniyor; ziyaretçisini CSF görmez, ban onu kesmez (kesmenin yeri CDN\'in paneli).'],['§','İzin ve yoksayma (CSF)'],['İzin listesi','csf.allow ve Include ettiği dosyalar. CSF izni bandan önce uygular: izinli adres banlansa da sunucuya ulaşır. Tek yönlü izin satırı ban altında bir şey geçirmez.'],['Yoksayma','csf.ignore, csf.rignore ve GLOBAL_IGNORE, CC_IGNORE, RELAYHOSTS. Yalnız lfd\'nin banlamasını durdurur; güvenlik duvarında izin değildir.'],['IGNORE_ALLOW','CSF ayarı. 0 ise lfd izinli IP\'yi de banlar ama ban işlemez ("Ban işlemiyor"); 1 ise hiç banlamaz ("lfd yoksaydı").'],['§','Kontrol edilecekler'],['Kontrol edilecekler','Eklentinin banlamayıp karara bıraktığı durumlar. Satır son kaydından {RD} gün sonra ya da durum geçersizleşince kendiliğinden düşer.'],['Şüpheli blok','Tekilleri eşiğe ulaşmış ama kuralı "bildir" olan (ya da banlanamamış) blok.'],['Şüpheli aralık','Duyurulan bir aralıkta tekiller eşiğe yeterince farklı bloktan ulaşmış; otomatik ban seçilmediyse bildirilir.'],['Şüpheli ağ','Bir ağda (/16) aynı sahibin tekilleri eşiğe yeterince farklı alt birimden ulaşmış; otomatik ban seçilmediyse bildirilir.'],['Geniş ağ','Ağdan (/16) geniş, sahipten bağımsız sabit boyutlu adres alanı; boyutu Ban kuralları\'nda seçilir.'],['Şüpheli geniş ağ','Bir geniş ağda tekiller eşiğe yeterince farklı ağdan (/16) ulaşmış.'],['Atlandı','Eşiği aşan blok ya da aralık, bir izin ya da yoksayma kaydıyla ya da sunucunun kendi adresiyle çakıştığı için banlanmadı.'],['Yenilenemeyen kaynak','Bir kaynak bildirim süresinden uzun yenilenemedi. Türleri: «İzinli servis listesi indirilemiyor», «Kiralık liste indirilemiyor», «ASN verisi yenilenemiyor», «Sağlayıcı listesi tamamlaması yapılamıyor», «Ağ verisi indirilemiyor», «Sahip bilgisi yenilenemiyor», «Imunify360 listesi alınamıyor», «CDN arkasındaki siteler taranamıyor», «CSF blok listesi indirilemiyor», «Birleşik dosya sorunu».'],['Ban işlemiyor','lfd IP\'yi banladı ama IP bütün portlarda izinli; ban işlemez, IP sunucuya ulaşır.'],['lfd yoksaydı','lfd denemeleri gördü ama IP izinli ve IGNORE_ALLOW = 1 olduğu için banlamadı.'],['Yoksayılıyor','lfd denemeleri gördü ama IP yoksayılanlarda olduğu için banlamadı.'],['Sunucu IP\'si (kendi adresi)','Denemeler sunucunun kendi adresinden geliyor; lfd kendi adresini hiç banlamaz.'],['İzinli aralık','Aynı izin kaydının içinden birden çok IP ihlal ediyor; karar o kayıt hakkında.'],['Ban altında ihlal','Bir ban bir servisi kapatırken lfd o servise ihlalden yeni bir IP banladı: ban beklenen işi yapmıyor olabilir.'],['Açık servis','Kısmi banlı aralıkta, ban konduktan sonra açık bırakılan servislere ihlal geldi.'],['Tekrar ediyor','Aynı aralık ya da ağ son {RD} günde en az {RM} ayrı gün şüpheli bildirildi.'],['Susturulan','Elle susturulan satır: süre boyunca listede görünmez ve bildirilmez. Banları ve lfd\'yi değiştirmez.'],['§','Araçlar'],['Tur','Eklentinin cron ile düzenli çalışması: CSF listelerini okur, kararları verir, bildirimleri gönderir.'],['Deneme turu','Hiçbir şeyi değiştirmeden bir turun ne yapacağını gösterir.'],['Sorun başladı / sorun düzeldi','Eklentinin bildirdiği bir arızanın (güvenlik duvarı, liste doluluğu, gönderim, yenilenemeyen kaynak…) başladığı ve bittiği an.'],['ModSecurity','Web uygulaması güvenlik duvarı; tetiklenen kural lfd\'de "mod_security" sebebiyle ban olur.'],['Imunify360','CloudLinux\'un güvenlik paketi; kendi kara ve gri listesi CSF\'ten önce çalışır. Eklenti engellediklerini ayrı sekmede gösterir.'],['Ters DNS / ileri doğrulama','IP\'den ada ve addan yeniden IP\'ye çözüm; ad ancak iki yön tutarlıysa geçerli sayılır.'],['Sahip sorgusu','IP\'nin sağlayıcısını (ASN), ülkesini ve duyurulan aralığını eklentinin sorduğu açık servisler (Team Cymru, RIPEstat); cevaplar önbellekte tutulur.'],['CSF','ConfigServer Security & Firewall, sunucunun güvenlik duvarı. Banları o uygular.'],['lfd','CSF\'in günlükleri izleyen parçası; tekil banları o koyar.'],['§','Renkler'],['Kırmızı (dolu)','Engelli: bu adresten gelen bağlantılar kapalı (kalıcı ya da geçici; geçici banda kalan süre yazar). Kırmızı yalnız engel demektir.'],['Kırmızı çerçeve','Kısmen engelli: yalnız yazan servisler kapalı, diğer bağlantılar açık.'],['Yeşil','İzinli ya da iyi. Adreste: izin listesi banın önündedir, ban varsa işlemez. Başka yerde: koruma çalışıyor, CSF / lfd / cron sağlıklı, katman açık, bakılacak bulgu yok, banlamak güvenli.'],['Amber','Dikkat: karar bekleyen bulgu (şüpheli aralık / ağ, izinli IP\'den ihlal, ban işlemiyor, açık servis, atlandı, yenilenemeyen kaynak, eklenti dışında kalkan ban) ya da AbuseIPDB puanı 1–49.'],['Koyu turuncu (dolu)','Ciddi: ban altında ihlal, güvenlik duvarı sorunu, dolan liste ya da AbuseIPDB puanı 50 ve üstü.'],['Renksiz','Banlı değil ya da yalnız bilgi. İşlemler (ban, kaldırma, izin, susturma, ayar) ve olağan olaylar Geçmiş\'te renk almaz, simge ve yazıyla görünür; adresin şu anki hâli satırdaki «Şu an» alanında. Miktar çubukları ve liste doluluk halkaları gri; liste dolarken amber, dolunca koyu turuncu.'],['İndigo','Arayüz: tıklanabilir öğe ve seçim. Veri anlamı yoktur.']], en: [['§','Bans'],['Violation / offending IP','An event lfd counts as a reason to ban (repeated failed logins, a ModSecurity match, a port scan…) and the address it came from. A user who forgot a password causes violations too.'],['Single','A ban on one IP; lfd places most of them. It can be permanent or temporary.'],['Block (/24)','A block of 256 addresses. When enough single bans pile up inside, the plugin bans the whole block.'],['Network (/16)','A network of 65,536 addresses. When violations come from many sub-units of the same owner it is reported as a "suspicious network" or (if the rule says so) banned.'],['Announced range','An address range a provider announces on the internet (e.g. /18). When the violations sit in one range, that range can be banned instead of the whole network.'],['Full / partial','A full ban closes every connection from the range; a partial ban only the chosen services (e.g. Web).'],['Permanent / temporary','A permanent ban has no end; a temporary ban is lifted when its time runs out. A unit the plugin temp-bans automatically is put on watch.'],['Watched','A block or range the plugin temp-banned automatically, or whose permanent ban was removed outside the plugin («Removed outside the plugin, watched»). If it is banned again within the watch period, the rule decides whether it becomes permanent.'],['Made permanent','A watched unit was banned again as many times as the rule\'s repeat count within the watch period, so it was banned permanently.'],['lfd network ban','A permanent block ban lfd places itself when CSF\'s LF_NETBLOCK setting is on. It is not the plugin\'s ban; turning it off is recommended.'],['External line','A range ban in CSF that the plugin did not place (added by hand or by another tool). It appears in the Active bans list with its note; the plugin does not change it, it only removes it when asked.'],['Manual','A ban placed from the panel. The plugin never lifts it on its own; if a duration was chosen, CSF lifts it when it ends.'],['Kept (do not delete)','A ban with this mark in csf.deny is not among the lines CSF deletes when the list is full, and the old-ban removal leaves it too.'],['Old','An automatic block ban older than the day limit in Settings. Blocks with a connection attempt in the last {AD} days and blocks marked do not delete are not old.'],['Range ban','A ban that closes an address range instead of one IP: block, announced range, network, wide network or partial ban.'],['Active bans','The plugin\'s range bans and the single-IP bans placed from the panel. lfd\'s single bans are not here; they show on the IP card.'],['Ban no longer needed','A ban that a wider block (provider, country, rented-server list, /16 ban) already covers; removing it frees room in the list.'],['§','Providers and lists'],['Provider (ASN)','A company or organisation that announces address ranges on the internet; known by its AS number (e.g. AS14061 DigitalOcean).'],['Provider ban','Closes a provider\'s whole network: the services in the port list or everything. It is the widest block; the provider\'s own services are closed too.'],['Rented-server lists','Address lists of servers that cloud companies (Google Cloud, AWS, Azure…) rent out; each list is closed with its own rule. Most of the companies\' own services are not in these lists.'],['Blocklist','Ready-made lists of bad addresses CSF downloads (Spamhaus DROP, DShield…); traffic from listed addresses is dropped. The plugin only turns off lists it turned on.'],['AbuseIPDB','An outside service that collects abuse reports about IPs. With a key set, the IP and range cards show the confidence score (0–100) and the reports. The score does not count in ban decisions.'],['Allowed services','Services that publish their addresses (Googlebot, Bing, payment notifications…); they go into the allow list and come before every ban.'],['Site behind a CDN','The domain points to a CDN instead of the server; CSF does not see its visitors and a ban cannot stop them (the CDN\'s panel can).'],['§','Allows and ignores (CSF)'],['Allow list','csf.allow and the files it includes. CSF applies the allow before the ban: an allowed address reaches the server even when banned. A one-way allow line lets nothing through under a ban.'],['Ignore','csf.ignore, csf.rignore and GLOBAL_IGNORE, CC_IGNORE, RELAYHOSTS. It only stops lfd from banning; it is not an allow in the firewall.'],['IGNORE_ALLOW','A CSF setting. With 0 lfd bans an allowed IP too but the ban does not work ("Ban not working"); with 1 it does not ban at all ("lfd ignored").'],['§','Needs review'],['Needs review','What the plugin did not ban and leaves for a decision. A row drops out by itself {RD} days after its last record, or when it no longer applies.'],['Suspicious block','A block whose single bans reached the threshold but whose rule is "report" (or that could not be banned).'],['Suspicious range','Single bans in an announced range reached the threshold from enough distinct blocks; reported unless automatic ban is chosen.'],['Suspicious network','Single bans of one owner in a network (/16) reached the threshold from enough distinct sub-units; reported unless automatic ban is chosen.'],['Wide network','A fixed-size address space wider than a network (/16), independent of the owner; its size is chosen under Ban rules.'],['Suspicious wide network','Single bans in a wide network reached the threshold from enough distinct networks (/16).'],['Skipped','A block or range over the threshold was not banned because it overlaps an allow or ignore entry or the server\'s own address.'],['Source not refreshing','A source has not refreshed for longer than its notification period. Kinds: «Allowed-service list not downloading», «Rented-server list not downloading», «ASN data not refreshing», «Provider lists not completed», «Network data not downloading», «Owner data not refreshing», «Imunify360 list not fetched», «Sites behind a CDN not scanned», «CSF blocklist not downloading», «Combined file problem».'],['Ban not working','lfd banned the IP but the IP is allowed on every port; the ban does not work and the IP reaches the server.'],['lfd ignored','lfd saw the attempts but did not ban, because the IP is allowed and IGNORE_ALLOW = 1.'],['Ignored','lfd saw the attempts but did not ban, because the IP is on an ignore list.'],['Server\'s IP (its own address)','The attempts come from the server\'s own address; lfd never bans its own address.'],['Allowed range','Several IPs inside the same allow entry commit violations; the decision is about that entry.'],['Violation under a ban','While a ban closes a service, lfd banned a new IP for a violation on that service: the ban may not be doing its job.'],['Open service','In a partially banned range, violations came to the services left open after the ban was placed.'],['Repeating','The same range or network was reported as suspicious on at least {RM} separate days in the last {RD} days.'],['Muted','A row muted by hand: hidden and not notified for the chosen time. It does not change bans or lfd.'],['§','Tools'],['Run','The plugin\'s regular run from cron: it reads CSF\'s lists, makes the decisions and sends the notifications.'],['Dry run','Shows what a run would do without changing anything.'],['Problem started / problem resolved','When a problem the plugin reports (firewall, list filling up, sending, source not refreshing…) began and ended.'],['ModSecurity','A web application firewall; a rule it triggers becomes a ban in lfd with the reason "mod_security".'],['Imunify360','CloudLinux\'s security suite; its own block and grey lists act before CSF. The plugin shows what it blocks on a separate tab.'],['Reverse DNS / forward check','Resolving an IP to a name and the name back to the IP; a name counts only when both directions agree.'],['Owner lookups','Public services the plugin asks for an IP\'s provider (ASN), country and announced range (Team Cymru, RIPEstat); the answers are cached.'],['CSF','ConfigServer Security & Firewall, the server\'s firewall. It applies the bans.'],['lfd','The part of CSF that watches the logs; it places the single bans.'],['§','Colours'],['Red (filled)','Blocked: connections from this address are closed (permanently or for a time; a temporary ban shows the time left). Red only ever means blocked.'],['Red outline','Partly blocked: only the services shown are closed, other connections stay open.'],['Green','Allowed or fine. On an address: the allow list comes before any ban; a ban on it does not work. Elsewhere: protection is running, CSF / lfd / cron are healthy, a layer is on, nothing needs review, banning is safe.'],['Amber','Attention: a finding that needs a decision (suspicious range / network, violation from an allowed IP, ban not working, open service, skipped, source not refreshing, ban removed outside the plugin) or an AbuseIPDB score of 1–49.'],['Dark orange (filled)','Serious: violation under a ban, a firewall problem, a full list or an AbuseIPDB score of 50 and above.'],['Plain','Not banned, or information only. Actions (ban, remove, allow, mute, settings) and routine events carry no colour in History, only an icon and text; the address\'s state now is in the row\'s «Now» field. Amount bars and list rings are grey; a list ring turns amber as it fills and dark orange when full.'],['Indigo','Interface: something to click, and the current selection. It carries no data meaning.']] };
  var ACTIONS = {
    abuseedit: function (el) { UI.abEdit = el.getAttribute('data-v') === '1'; render(); var i = UI.abEdit && document.getElementById('ag-abkey'); if (i) i.focus(); },
    abusekey: function () {       // AbuseIPDB anahtarını kaydet (ayrı dosyaya; Kaydet çubuğundaki ayarlardan bağımsız, hemen)
      var el = document.getElementById('ag-abkey'), k = el ? String(el.value || '').trim() : '';
      if (!/^[A-Za-z0-9]{20,200}$/.test(k)) { toast(t('ab_bad'), 'bad'); return; }
      abuseSave(k);
    },
    abuseclr: function () {
      modal({ icon: 'alert', tone: 'bad', title: t('ab_clr_t'), html: '<p>' + esc(t('ab_clr_b')) + '</p>', okText: t('ab_clr') })
        .then(function (m) { if (m.ok) abuseSave(''); });
    },
    terms: function () {          // ilk kez bakan için kısa sözlük
      modal({ icon: 'list', tone: 'acc', title: t('terms_t'), noCancel: true, okText: t('close'), cls: 'ag-modal-terms',
        html: '<dl class="ag-terms">' + (TERMS[LANG] || TERMS.tr).map(function (x) {   // '§' = bölüm başlığı
          // ayarlanabilir sayılar sunucudaki değerle: {RD} Kontrol edilecekler günü, {T16} şüpheli ağ eşiği, {TPX} şüpheli aralık eşiği, {SPX} / {S16} üst seviyelerin alt birim eşiği, {TT24} geçici
          // eşik, {AD} denenen blok günü, {RM} "tekrar ediyor" rozetinin gün sayısı
          var C = S.config || {}, d = String(x[1]).replace(/\{(RD|T16|TPX|SPX|S16|TT24|T24|AD|RM)\}/g, function (_, k) { return num(k === 'SPX' ? C.spfx || 2 : k === 'S16' ? C.s16 || 2 : k === 'RD' ? C.review_days || 7 : k === 'T16' ? C.t16 || 5 : k === 'TPX' ? C.tpfx || 4 : k === 'TT24' ? C.tt24 || 3 : k === 'T24' ? C.t24 || 3 : k === 'RM' ? S.repeat_min || 3 : C.active_days || 30); });   // {T24} blok eşiği
          return x[0] === '§' ? '<dt class="ag-terms-h">' + esc(x[1]) + '</dt>' : '<dt>' + esc(x[0]) + '</dt><dd>' + esc(d) + '</dd>';
        }).join('') + '</dl>' });
    },
    resume: function () {         // ENABLED=1 kaydet, sağlayıcı / bulut banını CSF'e şimdi yeniden yaz
      modal({ icon: 'play', tone: 'acc', title: t('m_resume_t'), html: '<p>' + esc(t('m_resume_b')) + '</p>', okText: t('resume') })
        .then(function (m) {
          if (!m.ok) return;
          workStart(t('resuming'), t('w_prov')); busy = true; STALE = 'work'; render();   // sağlayıcı banı açıksa csf.conf değişir
          api('config_set', { 'v[ENABLED]': '1' }).then(function (r) {
            if (!r.ok) { busy = false; STALE = false; render(); toast(tErr(r.message || r.error || '?'), 'bad'); return; }
            api('prov_apply').then(function () { busy = false; STALE = false; CFG = null; refresh().then(refreshStates, refreshStates); }, function () { busy = false; STALE = false; CFG = null; refresh(); });
          });
        });
    },
    pcovall: function () {        // sağlayıcı banının içinde kalan banları sırayla kaldırır (her biri ayrı işlem, aynı kurallar)
      var L = (S.groups || []).filter(grpCov);   // kartla aynı liste (tek karar)
      if (!L.length) return;
      // tek tek kaldırmadaki kural: silinmez, elle ya da kısmi ban varsa yazarak onay (burada adet, Eskileri kaldır gibi)
      var prot = L.some(function (g) { return g.dnd || g.kind === 'manual' || g.kind === 'partial'; });
      var nR = L.filter(function (g) { return !gTemp(g); }).length;
      modal({
        icon: 'alert', tone: 'bad', title: t('pv_cov_m', num(L.length)), okText: t('pv_cov_all', num(L.length)), okClass: 'ag-btn-danger-solid',
        typed: prot ? String(L.length) : null,
        html: '<p>' + esc(t('pv_cov_mb')) + '</p><div class="ag-warnbox ag-mono">' + L.map(function (g) { return esc(g.cidr) + (g.dnd ? ' · ' + t('dnd_s') : ''); }).join('<br>') + '</div>' +
          (nR ? '<div class="ag-note">' + esc(t('pv_cov_csfr', num(nR))) + '</div>' : '') +   // tek kaldırmadaki csfr_note gibi; toplu kaldırma her kalıcı / kısmi ban için ayrı csf -r
          '<label class="ag-clean"><input type="checkbox" id="ag-restore" checked><div><b>' + esc(t('m_restore_sgl_all')) + '</b><span>' + esc(t('m_restore_sgl_d')) + '</span></div></label>'
      }).then(function (m) {
        if (!m.ok) return;
        var ok = 0, bad = 0, rs = m.el.querySelector('#ag-restore'), rsOn = !rs || rs.checked;
        L.reduce(function (pr, g) { return pr.then(function () { return doAction('unban', g.cidr, { restore: rsOn ? '1' : '', layer: gTemp(g) ? 'temp' : 'perm' }).then(function (r) { if (r && r.ok) ok++; else bad++; }); }); }, Promise.resolve())
          .then(function () { if (L.length > 1) toast(t('pv_cov_done', num(ok), num(bad)), bad ? 'bad' : 'ok'); });
      });
    },
    tab: function (el) {
      var k = el.getAttribute('data-tab');
      if (k === UI.tab && !el.getAttribute('data-s')) return;
      var ds = el.getAttribute('data-s');
      function go() {
        UI.tab = k; history.replaceState(null, '', k === 'overview' ? '#' : '#' + k);
        if (ds) UI.st = ds;
        if (k === 'settings' || k === 'prov') { CFG = null; DRAFT = {}; UI.asnRaw = null; }
        render(); window.scrollTo(0, 0);
      }
      // kaydedilmemiş değişiklik varken: tarayıcının kutusu yerine uygulamanın penceresi
      if (k !== UI.tab && cfgTab() && CFG && changedKeys().length) {
        modal({ icon: 'alert', tone: 'warn', title: t('dirty_leave', changedKeys().length), html: '<p>' + esc(t('dirty_leave_b')) + '</p>', okText: t('dirty_go') })
          .then(function (m) { if (m.ok) go(); });
        return;
      }
      go();
    },
    pgsize: function (el) {     // sayfa boyu seçimi: tarayıcıda liste başına (ag-pg); liste ilk sayfasına döner
      var k = el.getAttribute('data-k'), m = pgMap(); m[pgKey(k)] = +el.getAttribute('data-n');
      try { localStorage.setItem('ag-pg', JSON.stringify(m)); } catch (e) {}
      if (k === 'ep' || k === 'cp') UI[k] = 0; else LS(k).p = 0;
      var go = cardTop(el); render(); go();
    },
    lpage: function (el) { var go = cardTop(el), st = LS(el.getAttribute("data-k")); st.p = Math.max(0, st.p + (+el.getAttribute("data-d"))); render(); go(); },   // ortak sayfa çubuğu (ltPage)
    lsort: function (el) {        // ortak sıralama başlığı (ltTh): aynı sütun yönü çevirir, yeni sütun kendi ilk yönüyle
      var st = LS(el.getAttribute("data-k")), s = el.getAttribute("data-s");
      if (st.s === s) st.d = -st.d; else { st.s = s; st.d = +el.getAttribute("data-d0") || 1; }
      st.p = 0; render();
    },
    at: function (el) { UI.at = el.getAttribute('data-t'); render(); },
    st: function (el) { UI.st = el.getAttribute('data-s'); render(); window.scrollTo(0, 0); },
    rulelv: function (el) { UI.rl = el.getAttribute('data-v'); render(); },   // Ban kuralları seviye seçici
    expireall: function (el) {
      var n = +el.getAttribute('data-n'), d = String((S.expire && S.expire.days) || 365);
      modal({ icon: 'alert', tone: 'bad', title: t('m_exp_t', num(n)), html: '<p>' + esc(t('m_exp_b', num(n), d, num((S.config || {}).active_days || 30))) + '</p>',
        typed: String(n), okText: t('old_rm', num(n)), okClass: 'ag-btn-danger-solid' })
        .then(function (m) { if (m.ok) doAction('expire', d); });
    },
    updcheck: function () { checkUpdate(true); },
    ef: function (el) { UI.ef = el.getAttribute('data-f'); UI.ew = 0; UI.ep = 0; render(); },
    // grafik toplamı → Geçmiş o türe ve grafiğin dönemine süzülü (dönem başı: grafiğin ilk günü, yerel gece yarısı)
    chf: function (el) {
      var D = S.daily || {}, days = per();
      UI.ef = 'ch:' + el.getAttribute('data-s'); UI.ew = (D.start || 0) + (30 - days) * 86400; UI.ewd = days; UI.ep = 0;
      UI.tab = 'history'; history.replaceState(null, '', '#history'); render(); window.scrollTo(0, 0);
    },
    // özet kutusunun sayısı → Genel bakış'taki listesi
    gosec: function (el) { scrollToEl(document.getElementById('ag-sec-' + el.getAttribute('data-sec'))); },
    cf: function (el) { UI.cf = el.getAttribute('data-f'); UI.cp = 0; render(); },
    cd: function (el) { UI.cd = +el.getAttribute('data-d'); render(); },
    menu: function (el) { var k = el.getAttribute('data-key'); UI.menu = UI.menu === k ? null : k; render(); },
    shownew: function () {
      var cs = {};
      (S.events || []).forEach(function (e) { if (isNew(e.t) && evIn('new', e.type) && e.cidr) cs[e.cidr] = 1; });
      var one = Object.keys(cs), st = one.length === 1 ? itemState(one[0]) : null;
      if (st && (st.r || st.g || st.p) && focusRow(one[0])) return;   // tek öğe, eylemleriyle birlikte Genel bakış'ta
      UI.ef = 'new'; UI.ep = 0; UI.tab = 'history'; history.replaceState(null, '', '#history'); render(); window.scrollTo(0, 0);
    },
    asnhint: function (el) {      // çok blok banı alan sağlayıcı: sağlayıcı banına ekle (Sağlayıcılar sekmesi), etkisi ölçülür
      var n = el.getAttribute('data-asn'), asn = 'AS' + n, name = el.getAttribute('data-name'), g = el.getAttribute('data-g');
      var P = (S.prov || {}).asn || {}, inl = P.on && (',' + (P.list || '') + ',').indexOf(',' + asn + ',') >= 0;
      var oth0 = String(P.list || '').split(',').filter(function (x) { return x && x !== asn; }).length;   // katman kapalıyken listede kalanlar
      modal({
        icon: 'globe', tone: 'warn', title: esc(t('m_asn_t', n)), okText: inl ? t('m_asn_go') : t('m_asn_add'),
        html: '<p>' + esc(g ? t('m_asn_b', g, name, num((S.config || {}).t24 || 3)) : t('m_asn_b0', name)) + '</p>' + (inl ? '' : '<p>' + esc(t('m_asn_how', clPolText(clPol('as' + n)))) + '</p>') +
          (!inl && !P.on && oth0 ? '<p class="ag-warn-t">' + esc(t('m_asn_layer', num(oth0))) + '</p>' : '') + '<div class="ag-warnbox">' + esc(t('m_asn_w')) + '</div><p class="ag-muted">' + esc(inl ? t('m_asn_in') : t('m_asn_s')) + '</p>'
      }).then(function (m) {
        if (!m.ok) return;
        provGo(inl ? null : function () { ACTIONS.asnadd({ getAttribute: function () { return asn; } }); });   // listeye eklenir ve ölçülür
      });
    },
    // banlı sağlayıcının kartı: kaldır ya da kuralı değiştir (1.16.24; önce kartta yalnız "Sağlayıcılar sekmesinde aç" vardı). Ekleme gibi
    // taslağa yazılır, Sağlayıcılar sekmesi Kaydet çubuğuyla açılır; kaydedene kadar CSF değişmez
    asnop: function (el) {
      var a = 'AS' + el.getAttribute('data-asn'), op = el.getAttribute('data-op'), nm = shortName(el.getAttribute('data-name') || '') || a;   // kısa ad: öteki ekranlarla aynı
      if (op === 'rule') return provGo(function () { ACTIONS.clmode({ getAttribute: function (k) { return k === 'data-v' ? a : nm; } }); });
      if (op === 'cl') { var src = el.getAttribute('data-src') || ''; return provGo(function () { ACTIONS.clmode({ getAttribute: function (k) { return k === 'data-v' ? 'cl:' + src : clName(src); } }); }); }
      modal({ icon: 'globe', tone: 'warn', title: esc(t('m_asnrm_t', nm)), okText: t('asc_rm_ok'), html: '<p>' + esc(t('m_asnrm_b')) + '</p>' }).then(function (m) {
        if (!m.ok) return;
        provGo(function () { ACTIONS.asnrm({ getAttribute: function () { return a; } }); });
      });
    },
    digestprev: function () {
      modal({
        icon: 'inbox', tone: 'acc', title: t('m_digest_t'), wide: true, okText: null, cancelText: t('close'),
        html: '<pre class="ag-out" id="ag-dg"><span class="ag-spin ag-spin-sm"></span></pre>',
        onOpen: function (wrap) {
          api('digest_preview').then(function (r) { var pre = wrap.querySelector('#ag-dg'); if (pre) pre.textContent = r.output || r.error || ''; });
        }
      });
    },
    osrc: function (el) {        // sahip kaynağı: etkin / devre dışı (sona eklenir) ya da sıra; taslak OWNER_SOURCES = etkinler sırayla
      var k = el.getAttribute('data-v'), d = el.getAttribute('data-d'), on = osOrder().on.slice(), i = on.indexOf(k);
      if (d === '1' && i < 0) on.push(k); else if (d === '0' && i >= 0) on.splice(i, 1);
      else if ((d === 'up' && i > 0) || (d === 'down' && i >= 0 && i < on.length - 1)) { var w = d === 'up' ? i - 1 : i + 1; on[i] = on[w]; on[w] = k; }
      DRAFT.OWNER_SOURCES = on.join(','); if (DRAFT.OWNER_SOURCES === String(CFG.values.OWNER_SOURCES)) delete DRAFT.OWNER_SOURCES; render();
    },
    netf: function (el) {        // ağ verisi dosyası seç / bırak; taslak NET_FILES motorun sırasıyla (NET_CAT)
      var k = el.getAttribute('data-v'), on = String(cv('NET_FILES') || '').split(',').filter(Boolean), i = on.indexOf(k);
      if (i >= 0) on.splice(i, 1); else on.push(k);
      DRAFT.NET_FILES = NET_CAT.filter(function (x) { return on.indexOf(x) >= 0; }).join(',');
      if (DRAFT.NET_FILES === String(CFG.values.NET_FILES)) delete DRAFT.NET_FILES; render();
    },
    cfgchip: function (el) { DRAFT[el.getAttribute('data-k')] = el.getAttribute('data-v'); UI.asnRaw = null; if (/^ASN_/.test(el.getAttribute('data-k'))) UI.provMsg = ''; render(); },
    asnadd: function (el) {
      var a = el.getAttribute('data-v'), lp = String(cv('ASN_LIST') || '').split(',').filter(Boolean);
      if (lp.indexOf(a) < 0) lp.push(a);
      DRAFT.ASN_LIST = lp.join(','); DRAFT.ASN_BAN = '1'; UI.asnRaw = null; UI.impact = {}; UI.srcd = a; loadSrcIps(a); impWait(a);
      // o sağlayıcının satırına (altında ölçüm penceresi) kaydırır; kartın üstüne kaydırınca pencere ekran dışında kalıyordu
      scrollToEl(document.getElementById('ag-prow-' + a) || document.getElementById('ag-prov-card'));
      api('asn_impact', { asn: a }).then(function (r) { if (r) r._at = nowSec(); UI.impact[a] = r; render(); });
    },
    numstep: function (el) {     // sayı kutusunun − / + düğmesi: sınır içinde bir adım, sonra kutunun kendi input olayı (taslak, doğrulama)
      var inp = document.getElementById('ag-f-' + el.getAttribute('data-k')); if (!inp) return;
      var v = parseInt(inp.value, 10), mn = parseInt(inp.getAttribute('min'), 10), mx = parseInt(inp.getAttribute('max'), 10);
      if (isNaN(v)) v = isNaN(mn) ? 0 : mn; v += +el.getAttribute('data-d');
      if (!isNaN(mn) && v < mn) v = mn; if (!isNaN(mx) && v > mx) v = mx;
      inp.value = String(v); inp.dispatchEvent(new Event('input', { bubbles: true }));
    },
    asnaddin: function () {      // kutuya yazılan AS numarasını ekle ve etkisini ölç (sağdaki "Banla…" ile aynı)
      var inp = document.getElementById('ag-asn-add'), v = String(inp ? inp.value : '').toUpperCase().replace(/\s/g, ''), m = /^(AS)?(\d{1,10})$/.exec(v);
      if (!m) { if (inp) inp.classList.add('bad'); return; }
      ACTIONS.asnadd({ getAttribute: function () { return 'AS' + m[2]; } });
    },
    asnrm: function (el) {       // listeden çıkar (kaydedince kuralı kalkar); kayıtlı kuralı da silinir
      var a = el.getAttribute('data-v');
      DRAFT.ASN_LIST = String(cv('ASN_LIST') || '').split(',').filter(function (x) { return x && x !== a; }).join(',');
      var rn = 'as' + String(a).slice(2) + '=', cm0 = String(cv('CLOUD_MODES') || ''), cm1 = cm0.split(/\s+/).filter(function (e) { return e && e.indexOf(rn) !== 0; }).join(' ');
      if (cm1 !== cm0.trim()) DRAFT.CLOUD_MODES = cm1;
      if (UI.impact) delete UI.impact[a]; if (UI.srcd === a) UI.srcd = ''; render();
    },
    clmode: function (el) {       // kiralık liste kutusunun kuralı: "Ne kapatılsın" (aralık banıyla aynı bileşen); kaydedince geçerli
      var k = el.getAttribute('data-v') || '', label = el.getAttribute('data-n') || '';
      var names = /^AS\d+$/.test(k) ? ['as' + k.slice(2)] : k.slice(3).split('+').filter(Boolean);     // sağlayıcı ("AS<N>") ya da kiralık liste kutusu ("cl:ad+ad")
      if (!names.length) return;
      var p0 = clPol(names[0]), M = { mode: 'svc', clean: false, extra: { svc: '', exc: '' }, sel: { svc: {}, exc: {} } }, A = {}, W = null;
      if (p0.mode === 'legacy') {          // eski ortak port listesi: web portlarıysa Web, değilse portlar ek port kutusunda
        if (p0.tcp === '80,443' && p0.udp === '443') M.sel.svc.web = 1; else M.extra.svc = p0.tcp.replace(/:/g, '-');
      } else if (p0.mode === 'all') M.mode = 'all';
      else { M.mode = p0.mode; var n3 = selNorm(p0.svc.join(','), p0.x); M.sel[p0.mode] = n3.sel; M.extra[p0.mode] = n3.extra; }
      var K = pickerKit({ M: M, att: function (x) { return +(A[x] || 0); }, attAll: function () { return A; }, pfx: 'cm_', out: false, mail: 'cm_mail25',
        d: function () { var C = (S.prov || {}).cloud || {}; return { ssh: C.ssh || '22', ftp_pasv: C.ftp_pasv || '' }; }, pre: function () { return false; } });
      function draw() {
        if (!W) return;
        W.querySelectorAll('[data-mode]').forEach(function (b) { var on = b.getAttribute('data-mode') === M.mode; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
        var md = W.querySelector('#ag-md'); if (md) md.textContent = K.T('md_' + M.mode);
        var sb = W.querySelector('#ag-svcbox'); if (sb) sb.innerHTML = K.svcBox();
        hintsOnly();
      }
      function hintsOnly() {
        var sm = W.querySelector('#ag-sum'); if (sm) sm.innerHTML = K.summary();
        var h = []; if (M.mode === 'all') { var sg = K.suggest(); if (sg) h.push(sg); } K.hints(h);
        var hb = W.querySelector('#ag-hints'); if (hb) { hb.innerHTML = hintsHtml(h); hb.style.display = h.length ? '' : 'none'; }
        var xp = W.querySelector('#ag-xports'), xv = xp ? portsOk(xp.value) : portsOk(M.extra[M.mode]);
        if (xp) xp.parentNode.classList.toggle('bad', xv === null);
        var ok = W.querySelector('[data-m="ok"]'); if (ok) ok.disabled = !K.modeOk(xv);
      }
      function atts() {                    // ihlal rozeti: ayrıntıyla aynı veri (olay kaydı, csf.deny tekilleri, geçici liste)
        var D = (UI.srcip || {})[k]; if (!D || D === 'wait' || !D.ok) return false;
        A = {}; (D.ips || []).forEach(function (r) { A[r[1]] = (A[r[1]] || 0) + 1; }); return true;
      }
      modal({ icon: 'sliders', tone: 'acc', title: t('cm_t', label), okText: t('cm_ok'),
        html: '<p>' + esc(t('cm_lead')) + '</p>' + pickerHtml() + '<div class="ag-muted" id="ag-cm-att">' + esc(t('sd_load')) + '</div>',
        onOpen: function (w) {
          W = w; draw();
          function att0() { var n = w.querySelector('#ag-cm-att'); if (atts()) { if (n) n.textContent = Object.keys(A).length ? t('cm_att_n') : t('cm_att0'); draw(); return true; } return false; }
          if (!att0()) { loadSrcIps(k); var tries = 0, iv = setInterval(function () { if (att0() || ++tries > 120 || !document.body.contains(w)) clearInterval(iv); }, 500); }
          w.addEventListener('click', function (ev) {
            var mb = ev.target.closest('[data-mode]'); if (mb) { M.mode = mb.getAttribute('data-mode'); draw(); return; }
            var sv = ev.target.closest('[data-svc]');
            if (sv) { var x = sv.getAttribute('data-svc'), st = M.sel[M.mode]; st[x] = !st[x]; sv.classList.toggle('on', !!st[x]); sv.setAttribute('aria-pressed', String(!!st[x])); hintsOnly(); }
          });
          w.addEventListener('input', function (ev) { if (ev.target.id === 'ag-xports') { M.extra[M.mode] = ev.target.value; hintsOnly(); } });
        }
      }).then(function (m) {
        if (!m.ok) return;
        var xv = M.mode === 'all' ? '' : portsOk(M.extra[M.mode]) || '';
        var v = M.mode + ':' + (M.mode === 'all' ? '' : K.picked().join(',')) + ':' + xv;
        var cur = String(cv('CLOUD_MODES') || '').split(/\s+/).filter(function (e) { return e && names.indexOf(e.slice(0, e.indexOf('='))) < 0; });
        names.forEach(function (n) { if (!(/^as\d+$/.test(n) && v === 'svc:web:')) cur.push(n + '=' + v); });   // sağlayıcının varsayılanı (web) yazılmaz
        DRAFT.CLOUD_MODES = cur.join(' ');
        render();
      });
    },
    srcedit: function (el) { var v = el.getAttribute('data-v') || ''; UI.urlEdit = UI.urlEdit === v ? '' : v; render(); },
    laygo: function (el) { scrollToEl(document.getElementById(el.getAttribute('data-v'))); },
    svcurlreset: function (el) {   // değiştirilmiş kaynak adresini varsayılana döndür
      var k = el.getAttribute('data-k');
      DRAFT.SVC_URLS = String(cv('SVC_URLS') || '').split(/\s+/).filter(function (e) { return e && e.indexOf(k + '|') !== 0; }).join(' '); render();
    },
    svcaddip: function (el) {      // ölçümdeki bir IP'yi İzinli servisler → Ek adresler'e (kaydedince geçerli)
      var ip = el.getAttribute('data-ip'), st = el.getAttribute('data-st') || '';
      // her zaman sorulur (1.15.182; önce yalnız IP banlıyken): tam izin (bütün portlar, bütün banlardan önce) ve katman kapalıysa açılacağı
      if (!el.getAttribute('data-ok')) {
        var lay = String(cv('SVC_ALLOW')) !== '1' ? '<p class="ag-warn-t">' + esc(t('m_svcadd_layer')) + '</p>' : '';
        return modal({ icon: 'alert', tone: 'warn', title: st ? t('m_svcban_t', ip) : t('m_svcadd_t', ip), okText: t('m_svcban_ok'),
          html: (st ? '<p>' + esc(t('m_svcban_b')) + '</p><p>' + impState(st) + '</p>' : '<p>' + esc(t('m_svcadd_b')) + '</p>') + lay
        }).then(function (m) { if (m.ok) { el.setAttribute('data-ok', '1'); ACTIONS.svcaddip(el); el.removeAttribute('data-ok'); } });
      }
      var nm = ('webhook-' + String(el.getAttribute('data-n') || 'ip')).replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 40);
      var cur = String(cv('SVC_EXTRA') || '').split(/\s+/).filter(Boolean);
      if (!cur.some(function (e) { return e.slice(e.indexOf('|') + 1) === ip; })) cur.push(nm + '|' + ip);
      DRAFT.SVC_EXTRA = cur.join(' '); DRAFT.SVC_ALLOW = '1'; toast(t('pv_imp_added', ip), 'ok'); render();
    },
    cloudurlreset: function (el) {
      var k = el.getAttribute('data-k');
      DRAFT.CLOUD_URLS = String(cv('CLOUD_URLS') || '').split(/\s+/).filter(function (e) { return e && e.indexOf(k + '|') !== 0; }).join(' '); render();
    },
    srcrm: function (el) {         // kutu ya da kaynak kaldır (kaydedince geçerli): hazır kaynak *_SOURCES / SVC_SKIP'ten, kendi kaynağınız *_EXTRA'dan
      var v = el.getAttribute('data-v') || '', i = v.indexOf('|'), cl = v.slice(0, i) === 'cl', id = v.slice(i + 1);
      var SK = cl ? 'CLOUD_SOURCES' : 'SVC_SOURCES', XK = cl ? 'CLOUD_EXTRA' : 'SVC_EXTRA', CAT = cl ? CLOUD_CAT : SVC_CAT;
      var on = String(cv(SK) || '').split(',').filter(Boolean), ex = String(cv(XK) || '').split(/\s+/).filter(Boolean);
      var skip = cl ? [] : String(cv('SVC_SKIP') || '').split(',').filter(Boolean);
      function subsOf(k) { return cl ? [k] : String((((S.prov || {}).svc || {}).cat || {})[k] || '').split(' ').filter(Boolean).map(function (e) { return e.slice(0, e.indexOf('|')); }); }
      function cardOf(e) { var n = e.slice(0, e.indexOf('|')), j = n.indexOf('--'); return j < 0 ? n : n.slice(0, j); }
      function dropCard(k) { var sb = subsOf(k); on = on.filter(function (x) { return x !== k; }); skip = skip.filter(function (x) { return sb.indexOf(x) < 0; }); }
      if (id.indexOf('card:') === 0) { var k = id.slice(5); dropCard(k); ex = ex.filter(function (e) { return cardOf(e) !== k; }); if (UI.urlEdit === (cl ? 'cl:' : 'svc:') + k) UI.urlEdit = ''; }
      else if (id.indexOf('x:') === 0) { var n = id.slice(2); ex = ex.filter(function (e) { return e.slice(0, e.indexOf('|')) !== n; }); }
      else if (id.indexOf('b:') === 0) {
        var nm = id.slice(2);
        if (cl) dropCard(nm);
        else {
          if (skip.indexOf(nm) < 0) skip.push(nm);
          var k2 = CAT.filter(function (k) { return subsOf(k).indexOf(nm) >= 0; })[0];
          if (k2 && subsOf(k2).every(function (x) { return skip.indexOf(x) >= 0; })) dropCard(k2);   // son hazır kaynağı da gitti: kutu da gider
        }
      }
      DRAFT[SK] = CAT.filter(function (x) { return on.indexOf(x) >= 0; }).join(','); DRAFT[XK] = ex.join(' ');
      if (!cl) DRAFT.SVC_SKIP = skip.join(',');
      var names = ex.map(function (e) { return e.slice(0, e.indexOf('|')); }), cards = names.map(function (n) { var j = n.indexOf('--'); return j < 0 ? n : n.slice(0, j); });
      var pre = (cl ? 'cl' : 'svc') + ':';
      if (cl) {                    // artık olmayan listenin kuralı gider (motorun adı: hazır ad ya da x-kendi_ad)
        var live = String(DRAFT.CLOUD_SOURCES || '').split(',').filter(Boolean).concat(names.map(function (n) { return 'x-' + n; }));
        DRAFT.CLOUD_MODES = String(cv('CLOUD_MODES') || '').split(/\s+/).filter(function (e) { return e && (live.indexOf(e.slice(0, e.indexOf('='))) >= 0 || /^as\d+=/.test(e)); }).join(' ');   // sağlayıcıların kuralı ("as<N>=") kiralık liste değildir: kalır
      }
      DRAFT.SRC_LABELS = String(cv('SRC_LABELS') || '').split(/\s+/).filter(function (e) {   // artık olmayan kutu / kaynağın başlığı gider
        if (!e || e.indexOf(pre) !== 0) return !!e;
        var key = e.slice(pre.length, e.indexOf('=')).replace(/:d$/, '');
        return names.indexOf(key) >= 0 || cards.indexOf(key) >= 0;
      }).join(' ');
      render();
    },
    srcadd: function (el) {        // "Ekle": silinmiş hazır kutu / kaynak geri gelir, ya da yeni kutu (başlık, açıklama, kaynak satırları);
      // kutunun içinden: o kutuya yeni kaynak. İç adlar başlıklardan üretilir (görünmez), başlıklar SRC_LABELS'ta
      var v = (el.getAttribute('data-v') || '').split('|'), kind = v[0], cl = kind === 'cl', ck = v[1] || '', R = srcCards(kind);
      var tc = ck ? R.cards.filter(function (c) { return c.k === ck; })[0] : null, rest = ck ? [] : R.restore, pick = {};
      var XK = cl ? 'CLOUD_EXTRA' : 'SVC_EXTRA', SK = cl ? 'CLOUD_SOURCES' : 'SVC_SOURCES', CAT = cl ? CLOUD_CAT : SVC_CAT;
      var uph = cl ? 'https://ornek.com/liste.txt' : 'https://ornek.com/ips.txt · 203.0.113.10';
      function row(i) {
        return '<div class="ag-addrow2" data-row="' + i + '"><input class="ag-input" data-f="t" maxlength="60" spellcheck="false" placeholder="' + esc(t(ck ? 'm_add_sname' : 'm_add_sname_o')) + '" aria-label="' + esc(t('m_add_sname')) + '">' +
          '<input class="ag-input ag-mono" data-f="u" autocomplete="off" spellcheck="false" placeholder="' + esc(uph) + '" aria-label="' + esc(t('m_add_url')) + '">' +
          '<input class="ag-input ag-mono" data-f="f" autocomplete="off" spellcheck="false" placeholder="' + esc(t('m_add_flt_ph')) + '" aria-label="' + esc(t('m_add_flt')) + '">' +
          '<input class="ag-input ag-mono" data-f="l" autocomplete="off" spellcheck="false" placeholder="' + esc(t('m_add_lnk_ph')) + '" aria-label="' + esc(t('m_add_lnk')) + '"></div>';
      }
      var html = (rest.length ? '<div class="ag-svc-h">' + esc(t('m_add_restore')) + '</div><div class="ag-svcs">' + rest.map(function (r, i) {
          return '<button type="button" class="ag-svc" data-ri="' + i + '" aria-pressed="false">' + esc(r.label) + (r.pot ? '<span class="ag-svc-n" title="' + esc(t('pv_tile_pot_h', num(r.pot))) + '">' + num(r.pot) + '</span>' : '') + '</button>';
        }).join('') + '</div>' : '') +
        '<div class="ag-svc-h">' + esc(t(ck ? 'm_add_src_h' : 'm_add_new')) + '</div>' +
        (ck ? '' : '<div class="ag-addform"><label>' + esc(t('m_add_title')) + '<input class="ag-input" id="ag-an" maxlength="60" spellcheck="false" placeholder="' + esc(cl ? 'Hetzner' : 'Ödeme servisleri') + '"></label>' +
          '<label>' + esc(t('m_add_desc')) + '<input class="ag-input" id="ag-ad" maxlength="120" spellcheck="false" placeholder="' + esc(t('pv_card_own')) + '"></label></div>' +
          '<div class="ag-svc-h ag-svc-h2">' + esc(t('m_add_srcs')) + '</div>') +
        '<div id="ag-rows">' + row(0) + '</div>' +
        (ck ? '' : '<button type="button" class="ag-btn ag-btn-sm" id="ag-addrow">' + IC.plus + esc(t('m_add_row')) + '</button>') +
        '<div class="ag-warn-t" id="ag-aerr"></div><div class="ag-note">' + esc((cl ? '' : t('m_add_svc_h') + ' ') + t('m_add_flt_h')) + '</div>';
      var names = String(cv(XK) || '').split(/\s+/).filter(Boolean).map(function (e) { return e.slice(0, e.indexOf('|')); });
      var taken = R.cards.map(function (c) { return c.k; }).concat(CAT, names.map(function (n) { var j = n.indexOf('--'); return j < 0 ? n : n.slice(0, j); }));
      var ure = cl ? /^https:\/\/[A-Za-z0-9._~:\/?#@=%+&-]{4,255}$/ : /^(https:\/\/[A-Za-z0-9._~:\/?#@=%+&-]{4,255}|\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?)$/;
      function uniq(base, used) { var x = base, i = 2; while (used.indexOf(x) >= 0) x = base + '-' + (i++); return x; }
      function check(w) {           // → { box, title, desc, srcs: [{ full, url, title }] } ya da hata metni; hiç giriş yoksa null
        var T = ck ? '' : w.querySelector('#ag-an').value.trim(), Dd = ck ? '' : w.querySelector('#ag-ad').value.trim();
        var rows = Array.prototype.map.call(w.querySelectorAll('[data-row]'), function (r) { var q = function (f) { return r.querySelector('[data-f="' + f + '"]').value.trim(); };
            return { t: q('t'), u: q('u'), f: q('f'), l: q('l') }; })
          .filter(function (r) { return r.t || r.u || r.f || r.l; });
        if (!T && !Dd && !rows.length) return null;
        if (!ck && !T) return t('m_add_need_t');
        if (!rows.length) return t('m_add_need_u');
        for (var i = 0; i < rows.length; i++) {
          var at = rows.length > 1 ? ' (' + (rows[i].t || '#' + (i + 1)) + ')' : '';
          if (!ure.test(rows[i].u)) return t(cl ? 'm_add_bad_url' : 'm_add_bad_val') + at;
          if ((rows[i].f || rows[i].l) && !/^https:/.test(rows[i].u)) return t('m_add_flt_ip') + at;
          if (fltEnc(rows[i].f) === null) return t('m_add_bad_flt') + at;
          if (rows[i].l && !/^[A-Za-z0-9._~\/*:-]{3,300}$/.test(rows[i].l)) return t('m_add_bad_lnk') + at;
        }
        var box = ck || uniq(slugOf(T) || (cl ? 'liste' : 'servis'), taken), used = [], srcs = [];
        rows.forEach(function (r, i) {
          var single = !ck && rows.length === 1 && !r.t;
          var sub = single ? '' : uniq(slugOf(r.t) || 'kaynak-' + (i + 1), used.concat(names.filter(function (n) { return n.indexOf(box + '--') === 0; }).map(function (n) { return n.slice(box.length + 2); })));
          used.push(sub);
          var fe = fltEnc(r.f);
          srcs.push({ full: single ? box : box + '--' + sub, url: r.u + (fe || r.l ? '|' + (fe || '-') : '') + (r.l ? '|' + r.l : ''), title: r.t });
        });
        if (srcs.some(function (x) { return x.full.length > 60; })) return t('m_add_long');
        return { box: box, title: T, desc: Dd, srcs: srcs };
      }
      modal({ icon: 'list', tone: 'acc', okText: t('m_add_ok'), html: html, wide: !ck,
        title: esc(ck ? t('m_add_src_t', tc ? tc.label : ck) : t(cl ? 'pv_add_cl' : 'pv_add_svc')),
        onOpen: function (w) {
          var ok = w.querySelector('[data-m="ok"]'), eb = w.querySelector('#ag-aerr'), n = 1;
          function upd() {
            var r = check(w), any = Object.keys(pick).some(function (k) { return pick[k]; });
            eb.textContent = typeof r === 'string' ? r : '';
            ok.disabled = typeof r === 'string' || !(any || r);
          }
          w.addEventListener('click', function (ev) {
            if (ev.target.closest('#ag-addrow')) { w.querySelector('#ag-rows').insertAdjacentHTML('beforeend', row(n++)); var L = w.querySelectorAll('[data-row] [data-f="t"]'); L[L.length - 1].focus(); upd(); return; }
            var b = ev.target.closest('[data-ri]'); if (!b) return;
            var i = b.getAttribute('data-ri'); pick[i] = !pick[i];
            b.classList.toggle('on', !!pick[i]); b.setAttribute('aria-pressed', String(!!pick[i])); upd();
          });
          w.addEventListener('input', upd);
          upd(); setTimeout(function () { var f = w.querySelector(rest.length ? '[data-ri]' : ck ? '[data-f="t"]' : '#ag-an'); if (f) f.focus(); }, 40);
        }
      }).then(function (m) {
        if (!m.ok) return;
        var on = String(cv(SK) || '').split(',').filter(Boolean), skip = cl ? [] : String(cv('SVC_SKIP') || '').split(',').filter(Boolean);
        var ex = String(cv(XK) || '').split(/\s+/).filter(Boolean), L = String(cv('SRC_LABELS') || '').split(/\s+/).filter(Boolean);
        rest.forEach(function (r, i) {
          if (!pick[i]) return;
          if (on.indexOf(r.k) < 0) on.push(r.k);
          if (r.t === 'sub') skip = skip.filter(function (x) { return x !== r.nm; });
        });
        var r = check(m.el);
        if (r && typeof r === 'object') {
          if (!ck) { L = setLabels(L, kind + ':' + r.box, r.title); L = setLabels(L, kind + ':' + r.box + ':d', r.desc); }
          r.srcs.forEach(function (x) { ex.push(x.full + '|' + x.url); if (x.title && x.full !== r.box) L = setLabels(L, kind + ':' + x.full, x.title); });
        }
        DRAFT[SK] = CAT.filter(function (x) { return on.indexOf(x) >= 0; }).join(','); DRAFT[XK] = ex.join(' '); DRAFT.SRC_LABELS = L.join(' ');
        if (!cl) DRAFT.SVC_SKIP = skip.join(',');
        render();
      });
    },
    srcinfo: function (el) {      // ayrıntı aç / kapat (aynı anda tek)
      var k = el.getAttribute('data-v'); UI.srcd = UI.srcd === k ? '' : k;
      if (UI.srcd) loadSrcIps(k);
      render();
      // açılınca pencere, kapanınca açan satır / kutu ekranda kalır (1.15.133: pencerenin altındaki "Gizle" ile kapanınca satır ekranın
      // çok üstünde kalıyordu, kullanıcı boşlukta kalıp elle yukarı kaydırıyordu)
      setTimeout(function () {
        var o = Array.prototype.filter.call(document.querySelectorAll('[data-act="srcinfo"]'), function (b) { return b.getAttribute('data-v') === k; })[0];
        seeEl(UI.srcd ? document.getElementById('ag-srcd') : o && (o.closest('.ag-prow, .ag-tile, .ag-dep') || o));
      }, 30);
    },
    asncard: function (el) { openAsn(el.getAttribute('data-v'), el.getAttribute('data-n') || ''); },
    asnimpact: function (el) {
      var a = el.getAttribute('data-v'); UI.impact = UI.impact || {};
      if (UI.impact[a] && UI.impact[a] !== 'wait' && !el.getAttribute('data-again')) { delete UI.impact[a]; render(); return; }   // açıkken: gizle
      Object.keys(UI.impact).forEach(function (k) { if (k !== a) delete UI.impact[k]; });          // aynı anda tek pencere
      impWait(a);
      // vazgeçilirse (impcancel) cevap geldiğinde yok sayılır: her başlatma kendi numarasını taşır
      UI.impTok = UI.impTok || {}; var tok = UI.impTok[a] = (UI.impTok[a] || 0) + 1;
      api('asn_impact', { asn: a }).then(function (r) { if (UI.impTok[a] !== tok || UI.impact[a] !== 'wait') return; if (r) r._at = nowSec(); UI.impact[a] = r; render(); });
    },
    impcancel: function (el) {
      var a = el.getAttribute('data-v'); UI.impTok = UI.impTok || {}; UI.impTok[a] = (UI.impTok[a] || 0) + 1;
      if (UI.impact) delete UI.impact[a]; render();
    },
    imsv: function (el) {     // Etkisini ölç servis özeti: servisin ayrıntısını aç ve göster (aynı ölçüm kutusunda; yeniden çizim yok)
      var box = el.closest('.ag-impact'), dt = box && box.querySelector('#ag-imsv-' + el.getAttribute('data-k'));
      if (!dt) return; dt.open = true; scrollToEl(dt);
    },
    evchip: function (el) {   // olay × kanal hücresi: etkin tablo anahtarlara yazılır (eski NOTIFY/DIGEST etkisi dahil), tıklanan hücre tersine döner
      var k = el.getAttribute('data-k'), eff = {};
      EV_KINDS.forEach(function (x) { eff['IE_' + x] = chEff('IE_' + x); eff['IC_' + x] = chEff('IC_' + x); });
      eff[k] = eff[k] === '1' ? '0' : '1'; eff.NOTIFY = 'all'; eff.DIGEST = '1';
      Object.keys(eff).forEach(function (x) { if (String(CFG.values[x] == null ? '' : CFG.values[x]) === eff[x]) delete DRAFT[x]; else DRAFT[x] = eff[x]; });
      render();
    },
    mailmode: function (el) {
      var cur = String(cv('ALERT_MAIL'));
      if (el.getAttribute('data-v') === 'whm') { if (cur !== 'whm') UI.mailCustom = cur; DRAFT.ALERT_MAIL = 'whm'; render(); return; }
      if (cur !== 'whm') return;
      DRAFT.ALERT_MAIL = UI.mailCustom || (CFG.values.ALERT_MAIL !== 'whm' ? CFG.values.ALERT_MAIL : '');
      render(); var i = document.getElementById('ag-f-mail'); if (i) i.focus();
    },
    ictest: function (el) {
      el.disabled = true;
      api('config_test_slack').then(function (r) {
        el.disabled = false;
        toast(r.ok ? r.message : tErr(r.message || r.error || '?'), r.ok ? 'ok' : 'bad');
      });
    },
    cfgdiscard: function () { DRAFT = {}; UI.asnRaw = null; render(); },
    cfgtest: function (el) {
      el.disabled = true;
      api('config_test_mail').then(function (r) {
        el.disabled = false;
        toast(r.ok ? r.message : tErr(r.message || r.error || '?'), r.ok ? 'ok' : 'bad');
        if (r.ok) refresh();
      });
    },
    cfgtry: function () {
      var p = {};
      changedKeys().forEach(function (k) { if (cfgTry(k)) p['set[' + k + ']'] = String(cv(k)); });
      modal({
        icon: 'eye', tone: 'acc', title: t('m_try_t'), wide: true, okText: null, cancelText: t('close'),
        html: '<p>' + t('m_try_b') + '</p><pre class="ag-out" id="ag-try"><span class="ag-spin ag-spin-sm"></span>  ' + esc(t('m_dry_wait')) + '</pre>',
        onOpen: function (wrap) {
          api('dry_run', p).then(function (r) {
            var pre = wrap.querySelector('#ag-try'); if (!pre) return;
            pre.outerHTML = drySummary(r.output || r.message || r.error || '');
          });
        }
      });
    },
    cfgsave: function () {
      var ch = changedKeys();
      var list = '<ul class="ag-changes">' + ch.map(function (k) {
        var label = cfgLabel(k), dl = cfgListDiff(k, CFG.values[k], cv(k));
        // listelerde (kaynaklar, sağlayıcılar, ek adresler) bütün liste değil, eklenen ve çıkarılan yazılır: uzun listeler pencereye sığsın
        if (dl) return '<li><b>' + esc(label) + '</b>' + dl.map(function (x) { return '<span class="ag-chg-l">' + esc(x) + '</span>'; }).join('') + '</li>';
        return '<li><b>' + esc(label) + '</b><span class="ag-mono">' + esc(cfgShow(k, CFG.values[k]) || '—') + '</span> → <span class="ag-mono">' + esc(cfgShow(k, cv(k)) || (PROV_KEYS.indexOf(k) >= 0 ? '—' : t('auto'))) + '</span></li>';
      }).join('') + '</ul>';
      // sağlayıcı banı CSF ayarıdır: uygulamak csf -r ister (ölçüldü: yeniden yükleme sırasında birkaç saniye banlar işlemez)
      // ENABLED da: duraklatma sağlayıcı banını csf.conf'tan kaldırır, devam ettirme geri yazar (motorun prov kipi, asn_enforce)
      // (motorun asn_enforce'u csf -r'ı yalnız CC_DENY satırları değişince yapar: sağlayıcı banı kapalı ya da listesi boşsa duraklatma CSF'e dokunmaz)
      // izinli servisler (tools/services-allow.sh): csf.allow'a Include satırını ilk kez eklerken csf -r; sonra fark izin kümesine canlı
      // uygulanır, csf -r yalnız küme yoksa (LF_IPSET kapalı). Önce bu pencere ilk açılışta da csf -r demiyordu
      var svcR = (String(CFG.values.SVC_ALLOW) !== '1' && String(cv('SVC_ALLOW')) === '1') ||
        (ch.some(function (k) { return /^SVC_(ALLOW|SOURCES|EXTRA|SKIP|URLS|EXCEPT)$/.test(k); }) && ((S.prov || {}).asn || {}).ipset === false);
      var enCh = ch.indexOf('ENABLED') >= 0, csfCh = svcR;      // sağlayıcı banı eklentinin kuralıyla uygulanır: CSF yeniden yüklenmez
      var bk = ch.filter(function (k) { return /^CSF_BLOCKLIST:/.test(k); }), nbw = ch.indexOf('CSF_NETBLOCK') >= 0, cf = ch.filter(function (k) { return bk.indexOf(k) < 0 && k !== 'CSF_NETBLOCK'; });
      // duraklatma / sürdürmenin etkisi başlıktaki Sürdür penceresiyle aynı metinle (önce burada yalnız "Çalışıyor → Duraklatıldı" yazıyordu)
      var rl = (enCh ? '<div class="ag-note">' + esc(t(String(cv('ENABLED')) === '0' ? 'h_ENABLED' : 'm_resume_b')) + '</div>' : '') + (csfCh ?'<div class="ag-note">' + esc(t('csfr_note')) + '</div>' : '') + (bk.length ? '<div class="ag-note">' + esc(t('bk_csfr')) + '</div>' : '') + (nbw ? '<div class="ag-note">' + esc(t('nb_lfdr')) + '</div>' : '');
      modal({ icon: 'sliders', tone: 'acc', title: t('m_save_t'), html: '<p>' + t('m_save_b') + '</p>' + list + rl, okText: t('save') }).then(function (m) {
        if (!m.ok) return;
        var p = {}, bv = bk.map(function (k) { return [k.slice(14), String(cv(k)) === '1' ? 'on' : 'off']; });
        cf.forEach(function (k) { p['v[' + k + ']'] = String(cv(k)); });
        // blok listeleri sırayla (her biri csf -ra); biri düşerse kalanlar yapılmaz, hata gösterilir
        function bklRun(i) {
          if (i >= bv.length) return Promise.resolve({ ok: true });
          return api('bkl', { n: bv[i][0], w: bv[i][1] }).then(function (r) { return r && r.ok ? bklRun(i + 1) : r || { ok: false, error: '?' }; });
        }
        // kayıt sürerken çubuk "Kaydediliyor…" der (düğmeler kapalı): önce pencere kapanınca hiçbir şey değişmiyordu
        UI.saving = true; refreshSaveBar();
        (cf.length ? api('config_set', p) : Promise.resolve({ ok: true, message: '' })).then(function (r) {
          if (!r.ok) return r;
          if (bv.length) toast(t('bk_wait'), 'ok');
          return bklRun(0).then(function (b) { return !b.ok ? b : !nbw ? r : api('netblock', { w: String(cv('CSF_NETBLOCK')) === '1' ? 'on' : 'off' }).then(function (x) { return x && x.ok ? r : x || { ok: false, error: '?' }; }); });
        }).then(function (r) {
          UI.saving = false;
          if (!r || !r.ok) { CFG = null; DRAFT = {}; toast(tErr((r && (r.message || r.error)) || '?'), 'bad'); refresh(); return; }
          if (r.message) toast(r.message, 'ok'); else if (bv.length) toast(t('pv_applied'), 'ok');
          if (!ch.some(function (k) { return PROV_KEYS.indexOf(k) >= 0; })) {
            // kaydedilen değerler hemen kayıtlı sayılır ve ekran çizilir; ayarlar motordan (cfgReload) ve durum arkada yenilenir. Önce
            // CFG silinip durum isteği (sunucuda 8–11 sn) beklendiği için "kaydedilmedi" çubuğu o kadar duruyordu
            ch.forEach(function (k) { CFG.values[k] = String(cv(k)); });
            DRAFT = {}; render(); cfgReload(); refresh();           // dil değiştiyse panel de yeni dile geçer
            return;
          }
          CFG = null; DRAFT = {};
          if (ch.some(function (k) { return PROV_KEYS.indexOf(k) >= 0; })) {
            // CSF'e şimdi yaz (sonraki turu beklemeden): ayar CSF'e yazılır, csf ve lfd yeniden başlar
            workStart(t('pv_applying'), t(csfCh ? 'w_prov' : 'w_prov0')); STALE = 'work'; busy = true; UI.provMsg = ''; UI.asnRaw = null; render();
            api('prov_apply').then(function (x) {
              var a = x && x.prov && x.prov.asn;
              UI.provMsg = a && (a.state === 'self' || a.state === 'noipset' || a.state === 'nodata') ? a.msg : '';
              if (x && x.code === 3) toast(t('pv_busy'), 'ok');           // tur sürüyor: ayar kayıtlı, tur uygular
              else toast(x && x.ok ? (UI.provMsg || t('pv_applied')) : tErr((x && (x.message || x.error)) || '?'), x && x.ok && !UI.provMsg ? 'ok' : 'bad');
              // ayarlar uygulama bittikten sonra yeniden okunur: kaydın hemen ardındaki okuma uygulamanın yazdıklarını (birleşik dosyanın
              // son yazımı vb.) henüz görmüyordu, kart sayfa yenilenene kadar eski kalıyordu
              busy = false; STALE = false; CFG = null; refresh().then(refreshStates, refreshStates);
            }, function () { busy = false; STALE = false; CFG = null; refresh(); });
          }
        }).catch(function (e) { UI.saving = false; jsErr(e); toast(tErr(e.message), 'bad'); refreshSaveBar(); });
      });
    },
    toggle: function (el) { var k = el.getAttribute('data-key'); UI.open[k] = !UI.open[k]; render(); },
    gf: function (el) { UI.gf = el.getAttribute('data-f'); LS("g").p = 0; render(); },
    rvf: function (el) { UI.rf = el.getAttribute('data-f'); LS('rv').p = 0; render(); },
    evpage: function (el) {      // Geçmiş / ayar geçmişi sayfası; gerekirse olay kaydından bir önceki parça yüklenir, liste başına kaydırılır
      var k = el.getAttribute('data-k'), d = +el.getAttribute('data-d');
      UI[k] = Math.max(0, UI[k] + d);
      var top = cardTop(el);
      var q = k === 'ep' && evqOn();   // arama sürüyorsa daha eski eşleşmeler motordan
      if (d > 0 && (q ? EVQ.more : EVL && EVMORE)) { var p = q ? evqOlder() : evOlder(); render(); p.then(function () { render(); top(); }); } else { render(); top(); }
    },
    commits: function () { UI.commits = !UI.commits; render(); },
    // IP'yi banla (menüden): IP önce sorgulanır (IP kartının açılırken yaptığı sorgu) ve kartla aynı işlev karar verir. Banlanamıyorsa
    // tek pencerede sebebi ve yapılacak şey söylenir (izinli IP'de motor banı reddeder, CSF izinli adrese kalıcı ban yazmaz: iki
    // onay penceresinden sonra çıkmaza giden yol yerine). Durum çıktısına yük binmez, karar taze veriyle verilir
    ban1: function (el) {
      var ip = String(el.getAttribute('data-c') || '').replace(/\/32$/, '');
      return api('lookup', { ip: ip }).then(function (d) {
        if (!d || !d.ok) { toast((d && (d.error || d.message)) || t('bad_ip'), 'bad'); return null; }
        var why = ipCanBan(ip, d, coverBits(d));
        if (!why) return ipBan(ip, d);
        return modal({ icon: 'shield', tone: 'warn', title: t('m_ban1_no_t', '<span class="ag-mono">' + esc(ip) + '</span>'),
          html: '<p>' + esc(t('m_ban1_' + why, why === 'alw' ? wlShort(d.wl || '') : '')) + '</p>', okText: t('ipcard') })
          .then(function (m) { if (m.ok) openDrawer(ip); return null; });
      });
    },
    ban16: function (el) { return rangeBan(16, el.getAttribute('data-t')); },
    banpfx: function (el) { var c = el.getAttribute('data-c'); return rangeBan(bitsOf(c), c); },
    goto: function (el) { UI.menu = null; if (!focusRow(el.getAttribute('data-c'))) toast(t('focus_gone', el.getAttribute('data-c')), 'ok'); },
    ban24: function (el) { return rangeBan(24, el.getAttribute('data-t')); },
    chg: function (el) {
      var c = el.getAttribute('data-c'), b = bitsOf(c);
      if (b === 32) {                // tek IP kısmi banı: IP banı penceresi, şu anki seçim işaretli (motor ban1 --replace)
        var ip = c.replace(/\/32$/, ''), g = (S.groups || []).filter(function (x) { return x.cidr === c || x.cidr === ip || x.cidr === ip + '/32'; })[0];
        if (g && g.kind === 'partial') return ipBan(ip, {}, { mode: 'svc', svc: String(g.svc || ''), extra: String(g.extra || '') });
      }
      return rangeBan(b, b === 16 ? p16(c) : b === 24 ? pfxOf(c.split('/')[0]) : c);
    },
    banforce: function (el) { return rangeBan(24, el.getAttribute('data-t')); },
    svcexc: function (el) { svcExclude(el.getAttribute('data-t'), el.getAttribute('data-n')); },
    promote: function (el) {
      var tg = el.getAttribute('data-t');
      if (/\//.test(tg)) {   // blok dışı aralık: ban penceresi o genişlikte, süresiz (motor kalıcıyı ekler, geçici katmanı kaldırır)
        var b = bitsOf(tg);
        return rangeBan(b, b === 16 ? p16(tg) : b === 24 ? pfxOf(tg.split('/')[0]) : tg, { title: t(tempAt(tg) ? 'm_promote_t' : 'm_promote_t2', '<span class="ag-mono">' + esc(tg) + '</span>'), body: t('m_promote_rb'), noTtl: true });
      }
      return rangeBan(24, tg, { title: t(tempAt(tg + '.0/24') ? 'm_promote_t' : 'm_promote_t2', '<span class="ag-mono">' + esc(tg) + '.0/24</span>'), body: t('m_promote_b'), noTtl: true });
    },
    chttl: function (el) { return ttlChange(el.getAttribute('data-c'), ''); },
    chttla: function (el) { return ttlChange(el.getAttribute('data-c'), 'allow'); },
    unallow: function (el) {   // elle izinler listesi: IP kartının "İzni kaldır" penceresiyle aynı (kayıt sorgudan)
      var ip = el.getAttribute('data-c');
      return api('lookup', { ip: ip }).then(function (d) { if (!d || !d.ok) { toast((d && (d.error || d.message)) || t('bad_ip'), 'bad'); return null; } return ipUnallow(ip, d); });
    },
    // IPv6 satırının Banı kaldır (Aktif banlar): IPv6 kartının penceresiyle aynı (ipUnban; kayıt sorgudan). Pencere satırın katmanını
    // kaldırır (aynı adresin hem kalıcı hem geçici banı varsa öteki yerinde kalır): sorgunun kayıtlarından yalnız o katman verilir
    unban6: function (el) {
      var ip = el.getAttribute('data-c'), ly = el.getAttribute('data-layer');
      // aralık (V6b-2): sorgu tek adres içindir; pencere katmanı söyler, motor aralığın o katmandaki satırını kaldırır (unban --layer)
      if (/\//.test(ip)) return modal({ icon: 'shield', tone: 'acc', title: t('ip_unban_t', ip), okText: t('unban'),
        html: '<p>' + esc(t('ip6r_unban_b', t(ly === 'temp' ? 'ip_k_temp' : 'ip_k_perm'))) + '</p>' }).then(function (m) { return m.ok ? doAction('unban', ip, { layer: ly === 'temp' ? 'temp' : 'perm' }) : null; });
      return api('lookup', { ip: ip }).then(function (d) {
        if (!d || !d.ok) { toast((d && (d.error || d.message)) || t('bad_ip'), 'bad'); return null; }
        var a = d.ip || ip, st = d.st || { e: 'none', k: [] };
        var k = (st.k || []).filter(function (x) { return x.a !== a || (ly === 'perm' ? x.t === 'ip' : x.t === 'temp'); });
        return ipUnban(a, Object.assign({}, d, { st: Object.assign({}, st, { k: k }), deny: ly === 'perm' ? d.deny : '', temp: ly === 'temp' ? d.temp : '' }));
      });
    },
    promote6: function (el) {   // IPv6 geçici banı kalıcıya: kalıcı ban eklenir, geçici kalkar (motor ban1 --replace; IPv6'da kip yok, bütün portlar)
      var ip = el.getAttribute('data-c'), r = /\//.test(ip);       // aralık (V6b-2): motor banpfx --replace
      return modal({ icon: 'ban', tone: 'bad', title: t('m_promote_t', '<span class="ag-mono">' + esc(ip) + '</span>'), okText: t('promote'), okClass: 'ag-btn-danger-solid',
        html: '<p>' + esc(t(r ? 'm_promote6r_b' : 'm_promote6_b')) + '</p>' }).then(function (m) { return m.ok ? doAction(r ? 'banpfx' : 'ban1', ip, { replace: '1' }) : null; });
    },
    ban6: function (el) { return ipBan6(el.getAttribute('data-c')); },   // IPv6 birimi (kartın birim satırı)
    promote1: function (el) {   // tek IP'nin geçici banı kalıcıya: IP ban penceresi (süresiz; Her şey ya da seçilenler hariç)
      var ip = el.getAttribute('data-t');
      return api('lookup', { ip: ip }).then(function (d) {
        if (!d || !d.ok) { toast((d && (d.error || d.message)) || t('bad_ip'), 'bad'); return null; }
        return ipBan(ip, d, null, { promote: true });
      });
    },
    forget: function (el) {
      var tg = el.getAttribute('data-t');
      // blokta şu an kaç tekil var, eşiğe ne kadar kaldı: eşiğe yakın bir bloğu unutmak bir sonraki ihlalde kalıcı ban yerine yine geçici ban demek
      var rng = /\//.test(tg), nm = rng ? tg : tg + '.0/24', pw = pOf(nm) || {}, C = S.config || {};
      if (rng) return modal({ icon: 'hour', tone: 'warn', title: t('m_forget_t', '<span class="ag-mono">' + esc(nm) + '</span>'), html: '<p>' + esc(t('m_forget_r')) + '</p>', okText: t('forget') })
        .then(function (m) { if (m.ok) doAction('forget', tg); });
      var nH = pw.s != null ? '<p>' + esc(t('m_forget_n', num(pw.s || 0), num(C.t24 || 3), num(pw.t || 0), num(C.tt24 || 3)) + ' ' +
        (pw.days_left > 0 ? t('m_forget_d', num(pw.days_left)) : t('m_forget_d0')) + ' ' + watchRuleR(pw)) + '</p>' : '';
      modal({ icon: 'hour', tone: 'warn', title: t('m_forget_t', '<span class="ag-mono">' + esc(tg) + '.0/24</span>'), html: '<p>' + t('m_forget_b', num(C.tt24 || 3), num(C.t24 || 3)) + '</p>' + nH, okText: t('forget') })
        .then(function (m) { if (m.ok) doAction('forget', tg); });
    },
    unban: function (el) {
      var c0 = el.getAttribute('data-c'), k0 = el.getAttribute('data-kind'), r0 = +el.getAttribute('data-restore') || 0, e0 = (OWNERS[c0] || {}).ev;
      // otomatik kalıcı blok banı: geri yüklenecek tekiller MOTORDAN (restore_plan; P13, 1.15.143). Önce pencere olay kaydındaki IP'lerin
      // hepsini gösteriyordu, motor ise şu an banlı / başka aralık banının içindeki / izinli olanları atlıyordu (fazla sayı, yanlış eşik uyarısı)
      // aralığın içinde şu an duran tek IP banları da aynı uçtan ("in"; motor sgl_inside — kaldırma eyleminin --singles listesi). Kapsanan
      // tekiller 1.15.175'ten beri silinmiyor: blok kalkınca yerinde kalırlar; pencere "onları da kaldır" seçeneğini sunar
      if (/\//.test(c0)) return api('restore_plan', { c: c0 }).then(function (r) { ACTIONS.unban2(el, r && r.ok ? r : null); }, function () { ACTIONS.unban2(el, null); });
      return ACTIONS.unban2(el, { ips: [], in: [] });
    },
    unban2: function (el, plan) {  // plan: motorun --restore-plan cevabı {ips: geri yüklenecekler, in: içindeki tek IP banları}; null okunamadı
      var c = el.getAttribute('data-c'), dnd = el.getAttribute('data-dnd') === '1', kind = el.getAttribute('data-kind'), rn = +el.getAttribute('data-restore') || 0;
      // neyi kaldırdığını bilerek karar verilsin: ne zaman ve neden konmuştu; kısmi bandan sonra başka servislere saldırı geldiyse
      var g = (S.groups || []).filter(function (x) { return x.cidr === c; })[0] || {}, ev = (OWNERS[c] || {}).ev;
      var why = ev && ev.ips && ev.ips.length ? ipSummary(ev.ips, ev.total) : '';
      // otomatik kalıcı blok banı (kopya dosyası yok): banın yerini aldığı tekiller olay kaydından geri yüklenebilir. Geçici blok banını
      // motor yalnız csf -tr ile kaldırır, geri yükleme seçeneğini okumaz: geçici blokta kutu yok
      // lfd'nin ağ banı (lfdnet) geri yüklenecek tekil taşımaz: IP'leri lfd'nin kısa geçici banları (motor restore_plan aynı karar)
      var auto = !rn && kind !== 'partial' && kind !== 'manual' && kind !== 'temp' && kind !== 'lfdnet' && kind !== 'ext', sl = auto && plan ? plan.ips || [] : [], evn = auto && ev && ev.ips ? ev.ips.length : 0;
      // içindeki tek IP banları (1.15.175'ten beri blok banı bunları silmiyor): işaretlenirse onlar da kalkar; işaretlenmezse yerinde kalır
      // ve kalıcılar blok eşiğini dolduruyorsa blok sonraki turda yeniden banlanır (geri yükle seçeneğiyle aynı kural, 1.15.27)
      var inn = plan && plan.in ? plan.in : [], inP = inn.filter(function (x) { return x.k === 'p'; }).length, t24 = (S.config || {}).t24 || 3;
      function rsList(L) {
        return L.slice(0, 10).map(function (x) { return '<span class="ag-rs-l" title="' + esc(whyText(x.why)) + '"><span class="ag-mono">' + esc(x.ip) + '</span> ' + esc(whyText(x.why)) + '</span>'; }).join('') +
          (L.length > 10 ? '<span class="ag-rs-l">' + esc(t('and_more', L.length - 10)) + '</span>' : '');
      }
      var info = g.added ? '<p class="ag-muted">' + (why ? t('ub_info', relT(g.added), esc(why)) : t('ub_info0', relT(g.added))) + '</p>' : '';   // relT HTML döner
      // sebebi bilinmeyen eski ban: aralık kartıyla aynı söz (olay kaydından önce konmuş)
      if (!why && g.added && S.ev_start && g.added < S.ev_start) info += '<p class="ag-muted">' + esc(t('rg_q_noatt_old', dayStr(S.ev_start))) + '</p>';
      // daha geniş bir ban, sağlayıcı banı ya da kiralık liste bu banın kapattığını zaten kapatıyorsa (satırdaki etiketin ipucu, pencerede de)
      var gcv = grpCov(g);
      if (kind === 'ext') info += '<p class="ag-muted">' + esc(t('kind_ext_h')) + (g.note ? ' ' + esc(t('m_unban_note', whyText(g.note))) : '') + '</p>';
      if (!gcv && g.pcovw) info += '<div class="ag-warnbox">' + esc(pcovwInfo(g.pcovw).h) + '</div>';
      if (gcv) info += '<div class="ag-note">' + addrHtml(gcv.k === 'under' ? t('under_h', gcv.a) : gcv.k === 'cl' ? t('under_cl_h', clName(gcv.a.slice(6))) : gcv.k === 'geo' ? t('under_cc_h', gcv.a) : t('under_pv_h', gcv.a)) + '</div>';
      var since = g.since && Object.keys(g.since).length ? '<div class="ag-warnbox">' + esc(t('ub_since', countList(g.since))) +
        ' <button type="button" class="ag-link" data-ub="chg">' + esc(t('chg')) + '</button></div>' : '';
      modal({
        icon: 'alert', tone: 'bad', title: t('m_unban_t', '<span class="ag-mono">' + esc(c) + '</span>'),
        onOpen: function (w, done) {
          var b = w.querySelector('[data-ub="chg"]');
          if (b) b.addEventListener('click', function () { done(false); ACTIONS.chg({ getAttribute: function () { return c; } }); });
        },
        html: '<p>' + t(kind === 'partial' ? (bitsOf(c) === 32 ? 'm_unban_part1' : 'm_unban_part') : kind === 'manual' && g.ttl > 0 ? 'm_unban_tm' : kind === 'temp' ? 'm_unban_tb' : rn || kind === 'manual' || sl.length || inn.length ? 'm_unban_rb' : 'm_unban_noev') + '</p>' + info + since + (dnd ? '<div class="ag-warnbox">' + t('m_unban_dnd') + '</div>' : '') +
          (sl.length ? '<label class="ag-clean"><input type="checkbox" id="ag-restore" checked><div><b>' + esc(t('m_restore_sgl', num(sl.length))) + '</b><span>' + esc(t('m_restore_sgl_d')) + '</span>' +
            rsList(sl) + '</div></label>' +
            (bitsOf(c) === 24 && sl.length >= t24 ? '<div class="ag-warnbox">' + esc(t('m_restore_sgl_thr', num(sl.length), num(t24))) + '</div>' : '') : '') +
          (inn.length ? '<label class="ag-clean"><input type="checkbox" id="ag-sglout"><div><b>' + esc(t('m_sglout', num(inn.length))) + '</b><span>' + esc(t('m_sglout_d')) + '</span>' +
            rsList(inn) + '</div></label>' +
            (bitsOf(c) === 24 && !gcv && kind !== 'partial' && inP >= t24 ? '<div class="ag-warnbox">' + esc(t('m_sglout_thr', num(inP), num(t24))) + '</div>' : '') : '') +
          (plan && plan.nb && plan.nb.n > 0 ? '<div class="ag-warnbox">' + esc(t('m_ub_nb', num(plan.nb.n), num(plan.nb.c), dur((plan.nb.h || 0) * 3600))) + '</div>' : '') +
          (plan && evn > sl.length ? '<div class="ag-note">' + esc(t('m_restore_skip', num(evn), num(evn - sl.length))) + '</div>' : '') +
          (auto && evn && !plan ? '<div class="ag-warnbox">' + esc(t('m_restore_err')) + '</div>' : '') +
          (rn ? '<label class="ag-clean"><input type="checkbox" id="ag-restore" checked><div><b>' + esc(t('m_restore', num(rn))) + '</b><span>' + esc(t('m_restore_d')) +
            (g.rips ? '<br>' + esc(t('m_restore_ips', g.rips.split(',').join(', ') + (rn > g.rips.split(',').length ? ' …' : ''))) : '') + '</span></div></label>' : '') +
          // geçici ban csf -tr ile kalkar; kalıcı ve kısmi ban kaldırma csf -r çalıştırır
          (gTemp(g) ? '' : '<div class="ag-note">' + esc(t('csfr_note')) + '</div>'),
        typed: dnd || kind === 'manual' || kind === 'partial' ? c : null, okText: t('unban'), okClass: 'ag-btn-danger-solid'
      }).then(function (m) {
        if (!m.ok) return;
        var rb = m.el.querySelector('#ag-restore'), so = m.el.querySelector('#ag-sglout'), o = rb && rb.checked ? { restore: '1' } : {};
        if (so && so.checked) o.singles = '1';
        // hangi ban: aynı aralıkta kalıcı satır (eklentinin ya da lfd NETBLOCK gibi başkasının) ve geçici ban birlikte olabilir; motor
        // katmansız istekte ikisi de varsa hiçbirini kaldırmaz (önce kalıcı satırı silip pencerenin gösterdiği geçici banı bırakıyordu)
        o.layer = gTemp(g) ? 'temp' : 'perm';
        doAction('unban', c, o);
      });
    },
    ignore: function (el) {
      var c = el.getAttribute('data-c'), chg = el.getAttribute('data-chg') === '1';   // chg: Yoksayılanlar → Süreyi değiştir (aynı işlem, başlık ve metin değişikliğe göre)
      modal({ icon: chg ? 'clock' : 'mute', tone: 'acc', title: t(chg ? 'm_ignchg_t' : 'm_ignore_t', '<span class="ag-mono">' + esc(c) + '</span>'),
              html: '<p>' + (chg ? t('m_ignchg_b', esc(el.getAttribute('data-until') || '')) : t('m_ignore_b')) + '</p>', days: true, okText: t(chg ? 'ign_change' : 'ignore') })
        .then(function (m) { if (m.ok) doAction('ignore', c, { days: String(m.days) }); });
    },
    rewatch: function (el) {
      var p = el.getAttribute('data-t');
      var rng = /\//.test(p);   // hedef aralıkta CIDR, blokta önek
      modal({ icon: 'clock', tone: 'acc', title: t('m_rewatch_t', '<span class="ag-mono">' + esc(rng ? p : p + '.0/24') + '</span>'), html: '<p>' + esc(t('m_rewatch_b') + ' ' + watchRuleR(pOf(rng ? p : p + '.0/24'))) + '</p>', okText: t('rewatch') })
        .then(function (m) { if (m.ok) doAction('rewatch', p); });
    },
    unignore: function (el) {
      var c = el.getAttribute('data-c');
      modal({ icon: 'mute', tone: 'acc', title: t('m_unignore_t', '<span class="ag-mono">' + esc(c) + '</span>'), html: '<p>' + t('m_unignore_b') + '</p>', okText: t('unignore') })
        .then(function (m) { if (m.ok) doAction('unignore', c); });
    },
    run: function () {
      modal({ icon: 'play', tone: 'acc', title: t('m_run_t'), html: '<p>' + t(S.enabled === false ? 'm_run_bp' : 'm_run_b') + '</p>', okText: t('run') }).then(function (m) {
        if (m.ok) startRun({});
      });
    },
    rfnow: function (el) {       // Yenileme tablosu: kaynağı şimdi yenile = tur, bu kaynağın zamanı gelmiş sayılır (motor --refresh)
      var k = el.getAttribute('data-v'), nm = el.getAttribute('data-n') || k;
      modal({ icon: 'clock', tone: 'acc', title: esc(t('m_rf_t', nm)), okText: t('rf_now'),
        html: '<p>' + esc(t('m_rf_b')) + '</p>' + (k === 'geo' ? '<p class="ag-warn-t">' + esc(t('m_rf_geo')) + '</p>' : '') +
          (k === 'own' ? '<p class="ag-muted">' + esc(t('m_rf_own')) + '</p>' : '') }).then(function (m) {
        if (m.ok) startRun({ refresh: k }, function () { CFG = null; });
      });
    },
    runlog: function () {
      var timer = null;
      modal({
        icon: 'terminal', tone: 'acc', title: t('run_log'), wide: true, okText: null, cancelText: t('close'),
        html: '<pre class="ag-out" id="ag-rl"><span class="ag-spin ag-spin-sm"></span></pre>',
        onOpen: function (wrap) {
          function pull() {
            api('run_log').then(function (r) {
              var pre = wrap.querySelector('#ag-rl'); if (!pre) return;
              pre.innerHTML = colorize(r.log || '');
              pre.scrollTop = pre.scrollHeight;
              if (S && S.running) timer = setTimeout(pull, 2000);
            });
          }
          pull();
        }
      }).then(function () { clearTimeout(timer); });
    },
    dry: function () {
      modal({
        icon: 'eye', tone: 'acc', title: t('m_dry_t'), wide: true, okText: null, cancelText: t('close'),
        html: '<pre class="ag-out" id="ag-dry"><span class="ag-spin ag-spin-sm"></span>  ' + esc(t('m_dry_wait')) + '</pre>',
        onOpen: function (wrap) {
          api('dry_run').then(function (r) {
            var pre = wrap.querySelector('#ag-dry'); if (!pre) return;
            pre.outerHTML = drySummary(r.output || r.message || r.error || '');
          }).catch(function (e) { jsErr(e); var pre = wrap.querySelector('#ag-dry'); if (pre) pre.textContent = e.message; });
        }
      });
    },
    update: function () {
      if (!UPD) return;
      modal({ icon: 'download', tone: 'acc', title: t('m_upd_t', esc(updV(UPD.latest, UPD.latest_commit))), html: '<p>' + t('m_upd_b') + '</p>', okText: t('upd_apply') }).then(function (m) {
        if (!m.ok) return;
        api('update_apply', { confirm: UPD.latest_commit }).then(function (r) {
          if (!r.ok) { toast(r.error === 'busy' ? t('upd_busy') : tErr(r.message || r.error || '?'), 'bad'); return; }
          var timer = null, finished = false;
          modal({
            icon: 'download', tone: 'acc', title: t('m_upd_run'), wide: true, okText: t('reload'), noCancel: true,
            html: '<pre class="ag-out" id="ag-up"><span class="ag-spin ag-spin-sm"></span></pre><p id="ag-up-st" class="ag-sub" style="margin-top:10px"></p>',
            onOpen: function (wrap) {
              var okb = wrap.querySelector('[data-m="ok"]'); okb.disabled = true;
              function pull() {
                api('update_log').then(function (u) {
                  var pre = wrap.querySelector('#ag-up'); if (!pre) return;
                  var log = u.log || '', mm = log.match(/AG-UPDATE-RESULT: (\d+)/);
                  pre.innerHTML = colorize(log.replace(/^AG-UPDATE-RESULT:.*$/m, '')); pre.scrollTop = pre.scrollHeight;
                  if (mm) {
                    finished = true; okb.disabled = false;
                    wrap.querySelector('#ag-up-st').textContent = mm[1] === '0' ? t('m_upd_ok') : t('m_upd_fail');
                  } else timer = setTimeout(pull, 1500);
                }).catch(function (e) { jsErr(e); timer = setTimeout(pull, 2500); });   // güncelleme sırasında cpsrvd yeniden başlayabilir
              }
              pull();
            }
          }).then(function () { clearTimeout(timer); if (finished) location.reload(); });
        });
      });
    }
  };

  // Deneme turu çıktısı: önce özet (yapılacaklar, bildirimler, sorunlar, tur satırları), ham çıktı açılır bölümde
  function drySummary(out) {
    var acts = [], mails = [], probs = [], rounds = [];
    String(out || '').split('\n').forEach(function (l) {
      var m;
      if ((m = /\[dry-run\]\s*(.*)$/.exec(l))) acts.push(m[1].trim());
      else if ((m = /\[(gönderilmeyecek mail|email not sent)\]\s*(.*)$/.exec(l))) mails.push(m[2].trim());
      else if ((m = /\]\s*(SORUN|PROBLEM):\s*(.*)$/.exec(l))) probs.push(m[2].trim());
      else if (/turu bitti\.|round done\.|round finished\./.test(l)) rounds.push(l.replace(/^\[[^\]]*\]\s*/, '').trim());
    });
    function sec(title, items, cls) {
      return '<div class="ag-dry-s"><div class="ag-dr-sub">' + esc(title) + '</div><ul class="ag-dry-l' + (cls ? ' ' + cls : '') + '">' + items.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></div>';
    }
    return '<div class="ag-dry">' +
      (acts.length ? sec(t('dry_s_act'), acts) : '<div class="ag-dry-s ag-verdict">' + esc(t('dry_s_none')) + '</div>') +
      (mails.length ? sec(t('dry_s_mail'), mails) : '') +
      (probs.length ? sec(t('dry_s_prob'), probs, 'bad') : '') +
      (rounds.length ? sec(t('dry_s_round'), rounds) : '') +
      '<details class="ag-dry-raw"><summary>' + esc(t('dry_s_raw')) + '</summary><pre class="ag-out">' + colorize(out) + '</pre></details></div>';
  }
  function colorize(txt) {
    return esc(txt).split('\n').map(function (l) {
      if (/\[dry-run\]/.test(l)) return '<span class="d">' + l + '</span>';
      if (/^\s*│/.test(l)) return '<span class="q">' + l + '</span>';
      if (/(\[gönderilmeyecek mail\]|\[email not sent\])/.test(l)) return '<span class="m">' + l + '</span>';
      return l;
    }).join('\n');
  }

  /* ── IP kartı (sağ panel) ──────────────────────────────────────── */
  function fact(label, value) { return value ? '<div class="ag-fact"><div class="ag-fact-l">' + esc(label) + '</div><div class="ag-fact-v">' + value + '</div></div>' : ''; }
  /* KART BÖLÜM SIRASI TEK KAYNAK (Faz B, görsel dil standardı; kullanıcı onayı 2026-11-28): IP kartı ve aralık kartı aynı sırada, aynı
     başlıklarla. DR_SEC sırası: Şu an (tek hüküm + işlemler) → Açık bulgular → Kapsayanlar ve kurallar → Geçmiş / içindekiler →
     Etkisini ölç (kendi başlığıyla, impSec) → Kim. İçi boş bölümün başlığı çizilmez. Önce IP kartında "Bu IP" altında sonuç, izin,
     susturma, Kontrol edilecekler, ban geçmişi ve ölçüm karışıktı; aralık kartında hiç bölüm başlığı yoktu */
  var DR_SEC = ['now', 'find', 'rules', 'hist', 'imp', 'who'];
  function drSecs(p) {   // p: { now, find, rules, hist, imp, who } HTML parçaları; hist başlığı p.histT (aralık kartında "İçindekiler")
    var T = { now: t('col_now'), find: t('dr_find'), rules: t('dr_rules'), hist: p.histT || t('dr_hist'), imp: '', who: t('l_who') };
    // 1.16.55: "Şu an" başlığı yalnız bir başlıktı, altında durum yazmıyordu (canlı, 104.28.0.0/16): başlık nesnenin durum çipidir
    return DR_SEC.map(function (k) { return p[k] ? (k === 'now' && p.nowC ? '<div class="ag-dr-sec ag-dr-sec-now">' + p.nowC + '</div>' : T[k] ? '<div class="ag-dr-sec">' + esc(T[k]) + '</div>' : '') + p[k] : ''; }).join('');
  }
  // eylem bitince kartı yeni durumla yeniden aç — YALNIZ kart hâlâ açıksa. İstek sunucuda saniyeler sürebilir (csf -ta, csf -r); kullanıcı
  // o arada kartı kapatıp başka IP'ye geçtiyse eski kart yeniden açılmaz (önce açılıyordu: arka arkaya izin verirken bir önceki IP'nin
  // kartı yenisinin üstüne geliyordu). IP kartı, aralık kartı ve kart içi bütün eylem yolları bunu kullanır
  function drRefresh(dr, close, reopen) { if (!dr.isConnected) return; close(); reopen(); }
  // eylemden sonra sayfanın durumu arkada yenilenince açık kartlar (IP / aralık) kendi sorgu verileriyle yeniden çizilir: kartın durumdan
  // okuduğu satırlar (aktif banlar, Kontrol edilecekler, izlenenler) da yeni hâli gösterir; yeni istek açılmaz
  /* IP / aralık kartında Etkisini ölç: sağlayıcı ve liste ölçümüyle aynı motor işlevi (anahtar net:CIDR) ve aynı pencere (impactHtml).
     Yalnız tıklanınca ölçer; sonuç UI.impact'ta, kart kutusu (data-impbox) her çizimde değiştiyse yenilenir (açık ayrıntı kapanmasın) */
  function impKey(c) { return 'net:' + (/\//.test(c) ? c : c + '/32'); }
  function impBox(k, cov) {
    var d = (UI.impact || {})[k];
    if (d) return impactHtml(d, k, true, '', true, { cov: cov });
    return '<p class="ag-muted">' + esc(t(/\/32$/.test(k) ? 'im_n_h_ip' : 'im_n_h_rg')) + '</p><button type="button" class="ag-btn ag-btn-sm" data-act="asnimpact" data-v="' + esc(k) + '">' + IC.search + esc(t('pv_imp')) + '</button>';
  }
  function impSec(c, cov) {
    var k = impKey(c), h = impBox(k, cov);
    return '<div class="ag-dr-sec">' + esc(t('pv_imp')) + '</div><div class="ag-dr-imp" data-impbox="' + esc(k) + '"' + (cov ? ' data-cov="1"' : '') + '>' + h + '</div>';
  }
  function impBoxes() {
    document.querySelectorAll('[data-impbox]').forEach(function (el) {
      var h = impBox(el.getAttribute('data-impbox'), el.getAttribute('data-cov') === '1');
      if (el._h !== h) { el.innerHTML = h; el._h = h; }
    });
    document.querySelectorAll('.ag-drawer[data-asncard]').forEach(function (dr) { if (dr._draw) dr._draw(); });   // sağlayıcı kartı
  }
  function drRedraw() { document.querySelectorAll('.ag-drawer').forEach(function (dr) { if (dr._draw && dr._d) dr._draw(dr._d); }); }
  /* KARTIN İKİ KAYNAĞI AYNI ANA AİT OLMALI. Kart hükmünü kendi taze sorgusundan (lookup / inside: tek durum kaydı d.st) çizer, eylemlerini
     ve satırlarını (aktif banlar, Kontrol edilecekler, izlenenler, susturulanlar) sayfanın durum verisinden (S). Sayfa verisi karttan
     eskiyse (sekme gizliyken yoklama durur; arada tur ya da lfd ban koydu / kaldırdı) ikisi çelişir: 2026-12-05 canlıda tur 07:18'de
     koyduğu geçici /24'ün kartı "aralığın tamamı banlı" deyip "Bloğu banla" sunuyordu, "Banı kaldır" yoktu. Ölçüt eklentinin kendi
     banı: kayıtta eklentinin satırı (own) ile sayfanın listesi (S.groups) aynı türü söylemiyorsa sayfa verisi yenilenir, o sürede kartın
     durum değiştiren eylemleri bekler (waitFresh), yenilenince kart yeniden çizilir (refreshNow → drRedraw). Kart başına bir kez: veri
     kartın sorgusundan yeniyse yeniden istenmez (S_AT ≥ dr._t) */
  function ownKinds(st, a) {
    return ((st && st.k) || []).filter(function (k) { return k.own && (k.a === a || k.a === a + '/32'); })
      .map(function (k) { return k.t === 'temp' ? 'temp' : k.t === 'port' ? 'port' : 'deny'; });
  }
  function grpKind(g) { return !g ? '' : g.kind === 'partial' ? 'port' : gTemp(g) ? 'temp' : 'deny'; }
  function stDisagree(st, a) {
    var f = ownKinds(st, a), gk = grpKind((S.groups || []).filter(function (o) { return o.cidr === a && o.kind !== 'ext'; })[0]);
    return gk ? f.indexOf(gk) < 0 : f.length > 0;
  }
  function drSync(dr, st, a) {
    if (dr._sync || !dr._t || S_AT >= dr._t || !stDisagree(st, a)) return;
    dr._sync = 1;
    var hd = dr.querySelector('.ag-drawer-h > div');
    if (hd && !hd.querySelector('.ag-dr-sync')) { var n = document.createElement('div'); n.className = 'ag-dr-sync ag-muted'; n.innerHTML = backTxt(); hd.appendChild(n); }
    var fin = function () { dr._sync = 0; var x = dr.querySelector('.ag-dr-sync'); if (x) x.remove(); };
    refresh().then(fin, fin);
  }
  function drAct(ev, close, reopen) {   // kart içindeki data-act düğmesi → ACTIONS (kart sayfa gövdesinde, $app dinleyicisinin dışında)
    var a = ev.target.closest('[data-act]');
    if (!a || a.disabled || !ACTIONS[a.getAttribute('data-act')]) return false;
    ev.preventDefault(); if (waitFresh(a.getAttribute('data-act'), a.closest('.ag-drawer'))) return true;
    var name = a.getAttribute('data-act');
    // ban penceresi açan eylemler (ban, kalıcı yap, banı değiştir): kart açık kalır, pencere üstünde açılır; vazgeçilirse kart olduğu
    // gibi durur, eylem başarıyla bittiyse kart yeni durumla yeniden açılır (kapsama satırı, kalan eylemler). Ötekiler eskisi gibi:
    // kart kapanır, eylem çalışır
    // IPv6 birim eylemleri (ban6, unban6, promote6; IPv6 kartı) da kartı açık tutar: pencere üstte, başarıda kart yeniden açılır
    if (BAN_ACT.test(name) || name === 'chg' || /^(ban6|unban6|promote6)$/.test(name)) {
      var r = ACTIONS[name](a);
      var dr0 = a.closest('.ag-drawer');
      if (r && typeof r.then === 'function') r.then(function (x) { if (x && x.ok && dr0) drRefresh(dr0, close, reopen); });
      return true;
    }
    // kartın kendi içindeki ölçüm (Etkisini ölç, Vazgeç, Yeniden ölç): kart açık kalır, sonuç kartın kutusuna yazılır
    if (name === 'asnimpact' || name === 'impcancel' || name === 'imsv') { ACTIONS[name](a); return true; }   // imsv: servis ayrıntısını aç (1.16.59)
    close(); ACTIONS[name](a);
    return true;
  }
  function openDrawer(ip) {
    ip = String(ip || '').trim();
    // IPv6 aralığı (V6b-4, 1.19.11): /1–/127 aralık kartı, /128 adres kartı. IPv4'ün "/32 = tek IP" kısaltması IPv6'ya uygulanmaz
    // (2001:db8::/32 bir aralıktır)
    var m6 = /^([0-9a-f:.]{2,45})\/(\d{1,3})$/i.exec(ip);
    if (m6 && /:/.test(m6[1]) && v6Hex(m6[1])) {
      if (+m6[2] === 128) { openDrawer6(m6[1]); return; }
      if (+m6[2] >= 1 && +m6[2] <= 127) { recentAdd(ip); openRange6(ip); return; }
    }
    if (!/:/.test(ip)) ip = ip.replace(/\/32$/, '');
    if (RANGE_RE.test(ip)) { recentAdd(ip); openRange(ip); return; }   // IP sorgula'ya yazılan aralık (172.94.9.0/24) → aralık kartı
    if (/:/.test(ip) && IP6_RE.test(ip)) { openDrawer6(ip); return; }   // IPv6 adresi: kendi kartı (V2)
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) { toast(t('bad_ip'), 'bad'); return; }
    recentAdd(ip);
    var scrim = document.createElement('div'); scrim.className = 'ag-scrim';
    var dr = document.createElement('aside'); dr.className = 'ag-drawer ag-app'; dr.style.cssText = 'margin:0;padding:0;min-height:0;background:#fff';
    var dOpener = focusSel(document.activeElement);
    dr.setAttribute('role', 'dialog'); dr.setAttribute('aria-modal', 'true'); dr.setAttribute('aria-label', ip);
    dr.innerHTML = '<div class="ag-drawer-h"><div><h3>' + esc(ip) + '</h3><div class="ag-sub" id="ag-dr-sub">&nbsp;</div></div>' +
      '<button class="ag-x" data-dr="x" aria-label="' + esc(t('close')) + '">' + IC.x + '</button></div>' +
      '<div class="ag-drawer-b" id="ag-dr-b">' + [1, 2, 3, 4, 5].map(function () {
        return '<div class="ag-fact"><div class="ag-skel" style="width:30%"></div><div class="ag-skel" style="width:75%;margin-top:8px"></div></div>';
      }).join('') + '</div>' +
      '<div class="ag-drawer-f">' + abLink(ip) +
      '<span id="ag-dr-bgp"></span><button class="ag-btn ag-btn-sm ag-btn-ghost" data-dr="copy">' + IC.copy + t('l_copy') + '</button></div>';
    document.body.appendChild(scrim); document.body.appendChild(dr);
    trap(dr); setTimeout(function () { var x = dr.querySelector('[data-dr="x"]'); if (x) x.focus(); }, 30);
    function close() {
      scrim.remove(); dr.remove(); var i = layerStack.indexOf(close); if (i >= 0) layerStack.splice(i, 1);
      if (!layerStack.length) refocus(dOpener);
    }
    layerStack.push(close);
    scrim.addEventListener('click', close);
    dr.addEventListener('click', function (ev) {
      if (drAct(ev, close, function () { openDrawer(ip); })) return;
      var b = ev.target.closest('[data-dr]'), ipEl = ev.target.closest('[data-ip]');
      if (ipEl && !b && ipEl.getAttribute('data-ip') !== ip) { close(); openDrawer(ipEl.getAttribute('data-ip')); return; }
      if (b && b.getAttribute('data-dr') === 'x') close();
      if (b && b.getAttribute('data-dr') === 'copy' && navigator.clipboard) navigator.clipboard.writeText(ip).then(function () { toast(t('t_copied'), 'ok'); });
      // banlandıysa kart yeniden açılır: yeni kapsama satırı görünsün
      if (b && /^(svcexc|ban1|unban1|allow1|unallow1|chttl_a)$/.test(b.getAttribute('data-dr')) && waitFresh(b.getAttribute('data-dr'), dr)) return;
      if (b && /^(ban1|unban1|allow1|unallow1|chttl_a)$/.test(b.getAttribute('data-dr')) && dr._d) {
        var dk = b.getAttribute('data-dr');
        ({ ban1: ipBan, unban1: ipUnban, allow1: ipAllow, unallow1: ipUnallow, chttl_a: function (x) { return ttlChange(x, 'allow'); } })[dk](ip, dr._d).then(function (r) { if (r && r.ok) drRefresh(dr, close, function () { openDrawer(ip); }); });
      }   // IP kartının ban ve izin düğmeleri de bekler
      if (b && b.getAttribute('data-dr') === 'svcexc') svcExclude(ip, b.getAttribute('data-n')).then(function (ok) { if (ok) drRefresh(dr, close, function () { openDrawer(ip); }); });
    });
    // çizim adlandırılmış: sayfanın durumu yenilenince (eylemden sonra arkada) açık kart kendi sorgu verisiyle yeniden çizilir (drRedraw)
    dr._draw = draw;
    // KART İKİ AŞAMADA (1.18.2): önce hızlı sorgu (yalnız karar alanları: kim, ne kapatıyor, izin, susturma, üst seviyelerin durumu),
    // ardından tam sorgu (ban geçmişi, denemeler, kural sayımları, AbuseIPDB). İki istek birlikte gider; tam cevap gelince kart yeniden
    // çizilir, hızlı cevap ondan sonra gelirse yok sayılır. Hızlı çizimde eksik bölümler "yükleniyor" der (boş / "yok" demez).
    // window.AG_NOFAST: yalnız tam sorgu (arayüz testinin kart denetimleri tam kartı bekler; iki aşama kendi kuralıyla sınanır)
    var t0 = Date.now(), gotFull = false;
    if (!window.AG_NOFAST) api('lookup', { ip: ip, fast: 1 }).then(function (d) { if (gotFull || !d || !d.ok || d.part !== 'fast' || !dr.isConnected) return; dr._t = t0; draw(d); }).catch(function () {});
    api('lookup', { ip: ip }).then(function (d) { gotFull = true; dr._t = t0; draw(d); }).catch(function (e) { jsErr(e); var body = dr.querySelector('#ag-dr-b'); if (body) body.innerHTML = empty('alert', e.message); });
    function draw(d) {
      var body = dr.querySelector('#ag-dr-b'); if (!body) return;
      dr._d = d; d.ip = d.ip || ip;                   // tek IP banı / kaldırma penceresi kartın verisiyle açılır
      var part = d.part === 'fast';                    // hızlı aşama: geçmiş, denemeler ve sayımlar henüz gelmedi
      dr.setAttribute('data-part', part ? 'fast' : 'full');
      if (!d.ok) { body.innerHTML = empty('alert', d.error === 'bad_ip' ? t('bad_ip') : (d.error || d.message || '?')); return; }
      var host = d.host ? '<span class="ag-mono">' + esc(d.host) + '</span> ' + statePill(d.fwd ? 'ok' : 'n', d.fwd ? t('l_fwd') : t('l_nofwd'))
        : '<span class="ag-muted">' + t('l_noptr') + '</span>';
      var mb = coverBits(d);                                         // IP'yi kapsayan en geniş tam ban (ban düğmeleri buna göre)
      function ccDiff(w) {
        var as = /^AS/.test(w), cy = as ? (d.asn ? 'AS' + d.asn : '') : (d.cc || '');
        return cy && cy !== w ? '<div class="ag-muted" style="margin-top:4px">' + esc(t('l_ccd_diff', w, cy)) + '</div>' : '';
      }
      /* Kart düzeni: Bu IP (sonuç, kendi banı, işlem, Kontrol edilecekler, izin listesi, susturma) · Üst seviyeler (blok, ağ, duyurulan
         aralık, ülke, sağlayıcı, kiralık liste; her seviye bir satır, kendi durumu ve ban düğmesiyle) · Geçmiş · Kim. Önce bütün
         kapsamalar tek listedeydi ve yalnız bloğun eşiği yazıyordu ("blok geçici banlanır" IP'nin kendisi sanılıyordu). */
      var own = [];                  // IP'nin kendi banı: kalıcı tekil, geçici, kısmi satır (kim koyduysa)
      if (d.deny) own.push(statePill('perm', t('l_perm_single'), t('l_perm_single_h')) + rawLine(d.deny));
      // kalan süre rozetin yanında (1.15.150; önce yalnız açılır CSF satırının içindeydi, ban geçmişi "sürüyor" diyordu)
      if (d.temp) own.push(statePill('temp', t('l_temp')) + (d.tleft > 0 ? ' <span class="ag-muted">· ' + esc(t('left_short', dur(leftNow(d.tleft, cardAt(dr))))) + '</span>' : '') + rawLine(d.temp));
      (d.covers || []).forEach(function (c) {
        if (c.kind === 'port' && c.own && (c.cidr === ip || c.cidr === ip + '/32')) {
          var opx = partX(c);
          own.push(statePill('part', t('l_part_ip'), t('l_part_h')) + rawLine(c.line) + '<div class="ag-muted" style="margin-top:2px">' + esc(t('l_part_d', ruleText('svc', svcNames(c.svc, opx) || c.ports))) + '</div>');
        }
      });
      // izin listesi yalnız izin kayıtları; lfd'nin yoksayma kaynakları (csf.ignore, csf.rignore, CC_IGNORE…) ayrı satırda (wlKind, aralık kartıyla aynı)
      // kayıt okunur biçimde (wlShort: Include yolu yok, izinli servis görünen adıyla); önce ham metin, aralık kartı ve ban penceresi okunur biçimdi
      var wl = [wlAlw(d)].filter(Boolean).map(function (x) { return '<span title="' + esc(x) + '">' + addrHtml(wlShort(x), ip) + '</span>'; }).join('<br>');
      var wlIg = lfdIgn(d).map(function (x) { return addrHtml(x, ip); }).join('<br>');
      var rvI = (function () {                     // Kontrol edilecekler'deki kaydı (aralık kartıyla aynı bilgi)
          var row = null, hit = null;
          (S.review || []).forEach(function (e) {
            if (row) return;
            var x = (e.ips || []).concat((e.ub || {}).ips || []).filter(function (i) { return i.ip === ip; })[0];   // eklenmiş kaydın IP'leri de
            if (x || e.cidr === ip) { row = e; hit = x || null; }
          });
          if (!row) (S.review || []).forEach(function (e) {
            if (row || !/\//.test(e.cidr)) return;
            var lo = ipNum(e.cidr), v = ipNum(ip);
            if (v >= lo && v < lo + Math.pow(2, 32 - bitsOf(e.cidr))) row = e;
          });
          if (!row) return { h: '', btn: '' };
          // satırın aralığı yalnız kartın IP'sinden farklıysa (ağ /16, blok /24) yazılır; aynıysa IP üç kez görünüyordu
          var h = esc(t('rg_rv', rvLabel(row), rel(row.t))) + (row.cidr === ip ? '' : ' ' + cidrLink(row.cidr));
          var xs = rvStates(row, '', true); if (xs.length) h += ' ' + xs.join(' ');   // satırın öteki durumları (tablodaki Durum sütunuyla aynı)
          if (hit && hit.bk) {
            // tablodaki satırla aynı veri, kısa satırlar hâlinde: son kayıt ve zamanı + sayı (kendi IP'nin denemeleri Denemeler'de); izin
            // kaynağı yalnız kartın Beyaz liste bölümünde yoksa (kendi IP'de kaynak ve "banlanamaz" cümlesi de orada)
            var ak = abKind(hit), ls = [];
            var cntT = hit.cnt > 1 ? t('dr_rv_cnt', num(hit.cnt), num((S.config || {}).review_days || 7)) : '';
            if (hit.why) ls.push(t('ab_last', whyText(hit.why), rel(hit.t)) + (cntT ? '. ' + cntT : '')); else if (cntT) ls.push(cntT);   // iki cümle: "… 1 sa önce. Son 7 günde 3 kez."
            if (ak !== 's' && !wl) ls.push(t('ab_' + ak + (ak === 'y' && !hit.al ? '_n0' : '_n'), hit.al || t('ab_src_none')));
            ls.forEach(function (l) { h += '<div class="ag-muted" style="margin-top:3px">' + esc(l) + '</div>'; });
          }
          // ban altında ihlal (satırın kendisi ya da eki): tablodaki satırla aynı notlar (kapatan ban ve başlangıcı, csf -r)
          (row.type === 'under_ban' ? ubNote(row) : []).concat(xNotes(row)).forEach(function (l) { h += '<div class="ag-muted" style="margin-top:3px">' + addrHtml(l) + '</div>'; });
          if (rvDrop(row)) h += '<div class="ag-muted" style="margin-top:3px">' + esc(rvDrop(row)) + '</div>';   // tablodaki satırla aynı düşme tarihi
          // Yoksay buradan da: satır menüsündeki ile aynı pencere (yoksayılmışsa kaldırma düğmesi aşağıdaki Yoksayılıyor satırında)
          return { h: h, btn: d.ign ? '' : '<button class="ag-btn ag-btn-sm" data-act="ignore" data-c="' + esc(row.cidr) + '">' + esc(t('ignore')) + '</button>' };
        })();
      // ── Üst seviyeler ──
      var p24c = pfxOf(ip) + '.0/24', p16c = p16(ip) + '.0.0/16', pb = d.pfx ? bitsOf(d.pfx) : 0, lv = [];
      function lvBan(cidr, bits) { return lvBanOf(d, ip, cidr, bits); }   // seviyenin kendi banı ya da onu kapsayan geniş ban; yoksa null
      var BT = ipCardBtns(ip, mb, d);
      // seviyenin sayım cümlesi: lvPaths (her seviyede ve aralık kartında aynı çizici; motorun lv_pp listesi)
      function lvNone(lv, o) { return { s: t('lv_none'), k: '', x: [], html: lvPaths(lv, (o || {}).pp, false, true) }; }   // sayım satırın altında tablo
      // IP'yi içine alan izlenen aralık (otomatik geçici banlanmış): o seviyenin satırı söyler (blok satırındaki lv_watch ile aynı söz)
      function lvWat(r, c) {
        var w = (d.pendr || []).filter(function (x) { return x.cidr === c; })[0];
        if (w) r.x.unshift(t(watchHeld(c) ? 'lv_watch_held' : 'lv_watch', dayStr(w.since)));
        return r;
      }
      (function () {                 // blok (/24): banı, yoksa iki eşik (kalıcı tekil, aynı anda geçici), izleme
        var r = lvBan(p24c, 24), b = d.blk || {}, x = [];
        if (!r) {
          var sk = (S.review || []).filter(function (e) { return e.type === 'skip_wl' && e.cidr === p24c; })[0];
          if (b.o > 0) x.push(t('blk_old', num(b.o), num(b.pw || 90)));
          if (b.e != null && b.e < b.s) x.push(t('blk_closed', num(b.s - b.e), num(b.e), num(b.ts || 0)));   // turun sayımı: servisi zaten kapalı tekil eşiğe girmez
          if (sk && b.s >= b.ts) x.push(t('blk_skip', num(b.s), num(b.ts), wlShort(sk.wl) + (sk.wlc ?' (' + sk.wlc + ')' : '')));
          if (d.pend) {
            var pe = (OWNERS[p24c] || {}).ev;
            x.push(pe && pe.ips && pe.ips.length ? t('p_why', ipSummary(pe.ips, pe.total)) : d.pbl && d.pbl.length ? t('p_why_bl', ipSummary(d.pbl)) : t('p_why_none'));
          }
          var cs = lvPaths('b24', b.pp, false, true);        // yalnız etkin yollar, sıfır sayaç yazılmaz
          if (d.pend && pOf(p24c)) x.push(watchRuleR(pOf(p24c)));
          r = { s: d.pend ? t('lv_watch', dayStr(d.pend)) : t('lv_none'), k: d.pend ? 'watch' : '', x: x, html: cs };
        } else if (d.pend) r.x.unshift(t(watchHeld(pfxOf(ip)) ? 'lv_watch_held' : 'lv_watch', dayStr(d.pend)));   // kısmi / kapsayan banlı blok da izlenebilir: satırın düğmeleri izlemeyi sunuyor, metin söylemiyordu (1.15.149)
        if (d.pfx === p24c) r.x.push(t('lv_pfx_same24'));     // sahibinin duyurduğu aralık bu blok: ayrı "Duyurulan aralık" satırı yok
        r.btn = BT.b24;
        lv.push([t('lv_24'), cidrLink(p24c), r]);
      })();
      if (pb > 16 && pb < 24) {     // duyurulan aralık blok ile ağ arasındaysa kendi satırı
        // banlı değilse şüpheli aralık sayımı (turla aynı: d.pnet, motorun net_count'u)
        var pn = d.pnet && d.pnet.p === d.pfx ? d.pnet : {};
        var rp = lvWat(lvBan(d.pfx, pb) || lvNone('pfx', pn), d.pfx);
        rp.btn = BT.pfx;
        lv.push([t('lv_pfx'), cidrLink(d.pfx), rp]);   // ülke kendi satırında (yalnız bu satırda rozet vardı)
      }
      (function () {                 // ağ (/16): banı, yoksa şüpheli ağ sayımı (turla aynı)
        var r = lvBan(p16c, 16), n = d.net || {};
        // bu IP'nin sahibinin tekilleri ve alt birimleri (duyurulan aralık ya da blok); farklı sahiplerin banları eklenmez
        if (!r) r = lvNone('n16', n);   // sayılan ban yoksa yalnız "banlı değil"
        lvWat(r, p16c);
        if (d.pfx === p16c) r.x.push(t('lv_pfx_same16'));
        r.btn = BT.b16;
        lv.push([t('lv_16'), cidrLink(p16c), r]);
      })();
      // /16'dan geniş duyurulan aralık: ağ satırının altında, kendi ban düğmesiyle (1.15.88; önce düğme yoktu, kullanıcı sordu: sağlayıcı
      // banlanabilirken onun dar bir parçası neden banlanamıyor). /16'ya eşitse ağ satırıyla aynı aralık, satır bilgi
      if (pb && pb < 16) { var rw = lvBan(d.pfx, pb) || { s: t('lv_none'), k: '', x: [] }; rw.btn = BT.pfx; lv.push([t('lv_pfx'), cidrLink(d.pfx), rw]); }
      // geniş ağ (1.16.5): yalnız seviyede etkin yol varken (motor wnet'i o zaman verir); duyurulan aralık aynı adresse satırı o
      if (d.wnet && d.wnet.p && d.wnet.p !== d.pfx) { var wc = d.wnet.p, rwn = lvWat(lvBan(wc, bitsOf(wc)) || lvNone('wid', d.wnet), wc);
        rwn.btn = BT.wid; lv.push([t('lv_wid'), cidrLink(wc), rwn]); }   // /16 ise Ağ satırı o aralıktır (notu orada)
      // adresi içine alan izlenen aralık yukarıdaki satırlardan biri değilse (bloğun duyurulan aralığı önbellekte yok: sahip sorgusu kapalı
      // ya da henüz sorulmamış) kendi satırıyla: önce kart o izlemeyi hiç söylemiyordu (gerçek CSF'te görüldü, 2026-12-01)
      (d.pendr || []).forEach(function (w) {
        if (lv.some(function (r) { return r[1].indexOf('>' + w.cidr + '<') >= 0 || r[1].indexOf('"' + w.cidr + '"') >= 0; })) return;
        var LK = { pfx: 'lv_pfx', n16: 'lv_16', wid: 'lv_wid', b24: 'lv_24' };
        lv.push([t(LK[uLv(w.cidr)] || 'lv_pfx'), cidrLink(w.cidr), lvWat(lvBan(w.cidr, bitsOf(w.cidr)) || { s: t('lv_none'), k: '', x: [] }, w.cidr)]);
      });
      var ccC = (d.covers || []).filter(function (c) { return (c.kind === 'cc' || c.kind === 'ccport') && !/^AS/.test(c.what); })[0];
      if (ccC) lv.push([t('lv_cc'), ccTag(ccC.what), { s: t('lv_cc_s', ccC.kind === 'cc' ? ruleText('all') : ruleText('svc', portsName(ccC.tcp, ccC.udp))), k: ccC.kind === 'cc' ? 'perm' : 'part', x: [] }]);
      else if (d.cc) lv.push([t('lv_cc'), ccTag(d.cc), { s: t('lv_cc_none'), k: '', x: [] }]);   // sağlayıcı satırı gibi: ban yokken de seviye görünür
      var po = ipOwner(ip, d);   // başlıkla aynı sağlayıcı (sorgu, yoksa sahip haritası)
      if (po.asn || (d.covers || []).some(function (c) { return /^AS/.test(c.what || ''); })) {
        var aC = (d.covers || []).filter(function (c) { return (c.kind === 'asn' || c.kind === 'ccport') && /^AS/.test(c.what || ''); })[0];
        var ar = aC ? { s: t('lv_asn_s', aC.kind === 'asn' ? ruleText('all') : cpText(aC.exc ? 'exc' : 'svc', aC.tcp, aC.udp)), k: aC.kind === 'asn' ? 'perm' : 'part', x: [] } : { s: t('lv_asn_none'), k: '', x: [] };
        if (aC) ar.html = ccDiff(aC.what) + asnNoData(aC.what);
        // sağlayıcının eylemleri kartındakiyle aynı liste (asnItems): banlı değilse banla, banlıysa kural / port listesi / kaldır
        if (po.asn && !d.self) ar.btn = asnItems(po.asn, po.name).map(function (x) { return miBtn(x); }).join('');
        lv.push([t('lv_asn'), po.asn ? ownerHtml(noCc(po)) : esc(aC.what), ar]);   // ülke kendi satırında
      }
      // eklentinin olmayan port satırları adres + yön başına tek satır (lfd AUTHRELAY bir IP'yi her posta portuna ayrı satırla yazar;
      // önce her port ayrı satırdı, sebep ve tarih yoktu): servisler, satır yorumundan sebep ve tarih, ham satırlar birlikte
      (d.covers || []).forEach(function (c) {
        if (c.kind === 'cloud') lv.push([t('lv_cl'), esc(clName(c.what)), { s: t('lv_cl_st', cpText(c.mode, c.tcp, c.udp)), k: 'part', x: [],
          btn: '<button class="ag-btn ag-btn-sm" data-act="tab" data-tab="prov">' + esc(t('pv_open_tab')) + '</button>' }]);   // kuralı değiştirmek için (önce satırda işlem yoktu)
        // CSF blok listesi (csf.blocklists): CSF yönetir, eklentide işlem yok
        if (c.kind === 'bkl') lv.push([t('lv_bkl'), esc(c.what), { s: t('lv_bkl_st'), k: 'perm', x: [t('bkl_h')] }]);
      });
      portCovGroups(d.covers).forEach(function (g) {
        var c = g.c, pw = portWhy(g.cm);
        lv.push([t('lv_port'), cidrLink(c.cidr), { s: t('l_port', '', g.name, c.dir === 'in' || c.dir === 'out' ? t('dir_' + c.dir) : c.dir), k: 'part',
          x: [[pw.why, pw.dt].filter(Boolean).join(' · ')].filter(Boolean), line: g.lines.join('\n') }]);
      });
      // hiyerarşi (C2): adresli seviyeler kapsadıkları büyüklüğe göre dardan genişe (/30 port satırı /24'ten önce, /16'dan geniş duyurulan
      // aralık /16'dan sonra); boyutsuz katmanlar (ülke, sağlayıcı, kiralık liste, blok listesi) sonda, eklendikleri sırayla
      lv = lv.map(function (r, i) { var m = /data-ip="([^"]+)"/.exec(r[1]); return { r: r, b: m ? (/\//.test(m[1]) ? bitsOf(m[1]) : 32) : -1, i: i }; })
        .sort(function (a, b) { return a.b !== b.b ? b.b - a.b : a.i - b.i; }).map(function (o) { return o.r; });
      var lvT = '<table class="ag-im-t ag-lv-t"><thead><tr><th>' + esc(t('lv_c1')) + '</th><th>' + esc(t('lv_c2')) + '</th><th>' + esc(t('lv_c3')) + '</th></tr></thead><tbody>' +
        lv.map(function (r) {
          var o = r[2];
          return '<tr><td>' + esc(r[0]) + '</td><td class="ag-lv-c">' + r[1] + '</td><td><span class="ag-lv-st' + (o.k ? ' ' + o.k + '" data-st="' + o.k : '') + '">' + addrHtml(o.s) + '</span>' +
            (o.x || []).map(function (l) { return '<div class="ag-muted ag-lv-x">' + esc(l) + '</div>'; }).join('') + (o.html || '') + rawLine(o.line || '') +
            (o.btn ? '<div class="ag-lv-act">' + o.btn + '</div>' : '') + '</td></tr>';
        }).join('') + '</tbody></table>' + (part ? '<p class="ag-im-note ag-dr-wait">' + esc(t('dr_part_lv')) + '</p>' : '');
      // ── Bu IP: işlem (kendi banı varsa kaldır, yoksa banla; kapsayan tam ban varsa düğme yok) + Kontrol edilecekler'deki Sustur ──
      var ipBtn = BT.ip;
      var ipActs = ipBtn || rvI.btn ? '<div class="ag-dr-acts">' + ipBtn + rvI.btn + '</div>' : '';
      var hist = part ? fact(t('l_bl'), '<span class="ag-muted ag-dr-wait">' + esc(t('ev_loading')) + '</span>') :
        fact(t('l_bl'), blHist(d.bl, (d.covers || []).length > 0)) + fact(t('l_acct'), acctParts(d.acct).length ? '<span title="' + esc(t('l_acct_h')) + '">' + acctParts(d.acct).map(esc).join('<br>') + '</span>' + (d.acct_t > 0 ? '<div class="ag-muted">' + esc(t('acct_age', rel(d.acct_t))) + '</div>' : '') : '');
      // üç bölüm: Bu IP (sonuç kutusu bölüm başlığının altında, ayrıca "Güvenlik duvarı" etiketi yok; ban geçmişi ve denemeler de IP'nin
      // bilgisi olduğu için burada) · Üst seviyeler · Kim
      // bölümler ortak sırada (drSecs): Şu an · Açık bulgular (Kontrol edilecekler, susturma) · Kapsayanlar ve kurallar (izin kaydı,
      // lfd yoksayması, üst seviyeler tablosu) · Geçmiş (ban geçmişi, denenen hesaplar) · Etkisini ölç · Kim
      var bh = drSecs({
        nowC: nowChip(ip, itemState(ip), d.st),
        now: '<div class="ag-fact ag-fact-top">' + verdict(d, mb) + (own.length ? '<div class="ag-dr-sub">' + esc(t('l_own')) + '</div>' + own.join('<div style="height:8px"></div>') : '') + ipActs + '</div>',
        find: fact(t('s_review'), rvI.h) +
          fact(t('l_ign'), d.ign ? esc(ignTxt(d.ign)) +(d.ign_by ? '<span class="ag-muted" title="' + esc(d.ign_t ? fmtDT(d.ign_t) : '') + '"> · ' + esc(d.ign_t ? t('ign_who', d.ign_by, rel(d.ign_t)) : d.ign_by) + '</span>' : '') + (function () { var ig = (S.ignored || []).filter(function (o) { return o.cidr === String(d.ign).split(' → ')[0]; })[0];   // öğenin susturma eylemleri (actsIgn)
            return (ig ? actsIgn(ig) : [MI.unignore(String(d.ign).split(' → ')[0])]).map(function (x) { return ' ' + miBtn(x, 'ag-btn-ghost'); }).join(''); })() : ''),
        rules: fact(t('l_wl'), (wl || '<span class="ag-muted">' + t('l_none') + '</span>') + (d.alw && d.alw.k === 'temp' ? ' <span class="ag-muted">· ' + esc(t('left_short', dur(leftNow(d.alw.left || 0, cardAt(dr))))) + '</span>' : '') + alwBtn(d)) +
          (wlIg ? fact(t('l_lfdign'), wlIg + '<div class="ag-muted">' + esc(t('l_lfdign_h')) + '</div>') : '') +
          '<div class="ag-dr-sub">' + esc(t('s_lv')) + '</div>' + (mb <= 16 && !d.self ? '<div class="ag-muted ag-dr-note">' + esc(t('dr_covered')) + '</div>' : '') + lvT,
        hist: hist,
        imp: impSec(ip, !ipOwnBan(ip, d) && !(mb > 32)),   // son 24 saatte bu IP'den gelen istekler (yalnız tıklanınca)
        who: (d.lookup ? '' : '<div class="ag-fact ag-muted">' + t('l_nolookup') + '</div>') +
          (d.lookup ? fact(t('l_host'), host) : '') + ownSrc(d) +   // sahip (ya da "sağlayıcı yok") kartın başlığında (drSub)
          fact(t('l_reg'), d.reg ? esc(String(d.reg).toUpperCase()) + (d.alloc ? ' · ' + esc(/^\d{4}-\d\d-\d\d$/.test(d.alloc) ? dayStr(d.alloc) : d.alloc) : '') : '') +
          // AbuseIPDB itibarı (anahtar tanımlıysa; motor IP başına 24 saat önbellekte tutar)
          fact('AbuseIPDB', abuseHtml(d.abuse)) || '<div class="ag-fact ag-muted">' + esc(t('l_none')) + '</div>'   // sayfası kartın altındaki AbuseIPDB düğmesinde
      });
      if (body._h !== bh) { body.innerHTML = bh; body._h = bh; }   // her yoklamada yeniden çizilir (drRedraw): değişmeyen kart dokunulmaz
      drSync(dr, d.st, ip);
      // başlıkta sahip listelerle aynı bileşenle (bayrak · AS · kısa ad; 1.15.149 — önce "AS28126 · BR": ad yok, ülke ham kod)
      var sub = dr.querySelector('#ag-dr-sub');
      if (sub) sub.innerHTML = drSub('ip', ip, d);   // başlık tek kurucudan (aralık ve sağlayıcı kartıyla aynı)
      // bgp.he.net başlıktaki sağlayıcıya (sorgu ASN vermese de sahip haritasında varsa; önce yalnız sorgunun ASN'iyle)
      var bga = ipOwner(ip, d).asn;   // başlıkla aynı öncelik (ipOwner)
      if (bga) dr.querySelector('#ag-dr-bgp').innerHTML = '<a class="ag-btn ag-btn-sm" target="_blank" rel="noopener noreferrer" href="https://bgp.he.net/AS' + encodeURIComponent(bga) + '">' + IC.ext + t('l_bgp') + '</a>';
    }
  }
  // ── IPv6 adres kartı (V2, 1.19.1) ─────────────────────────────────────
  // IPv6 YENİ YOL: IPv4 kartının hesaplarına (pfxOf, ipNum, coverBits, ipCardBtns, itemState) girilmez. Motorun --lookup <IPv6> cevabını
  // çizer: şu anki durum (tek durum kaydı d.st), adresin kendi kayıtları, izin / lfd yoksayması, üst birimler (/64 blok, /56 site,
  // /48 ağ; d.lvs). Sahip, ban geçmişi, sayım ve eylem IPv6 için henüz yok: kart bunu söyler, boş bölüm çizmez.
  var IP6_RE = /^(?=[0-9a-f:.]*:)[0-9a-f:.]{2,45}$/i;
  // kapatanın sözü IPv4'teki TEK kaynaktan (keyTok → tokText). Sözcük biçimi ":" ile ayrıldığı için IPv6 adresi sözcüğe yer tutucuyla
  // girer, metinde gerçek adresle değişir
  function tokText6(k) {
    var a = String(k.a || ''), ph = '192.0.2.0' + (/\//.test(a) ? '/' + a.split('/')[1] : '');
    var o = {}; Object.keys(k).forEach(function (x) { o[x] = k[x]; }); o.a = ph;
    var r = tokText(keyTok(o));
    return r ? { c: r.c, s: r.s.split(ph).join(a), h: r.h } : null;
  }
  // IPv6 ARALIĞININ EYLEMLERİ — TEK KAYNAK (V6b-2 → V6b-4, 1.19.11): adres kartının birim satırı ve aralık kartı (menü öğeleri MI'den,
  // düğme miBtn). u: aralık (ağ adresiyle), s: aralığın durum kaydı ({e, k, self}), d: kartın sorgusu (csf6, self). CSF'te IPv6 açık ve
  // aralıkta sunucunun adresi yokken. Aralığın KENDİ banı (kapatan kaydın adresi aralığın kendisi) varsa Banı kaldır (katmanıyla; geçici
  // bütün-port banında Kalıcıya al da), geçici banında Süreyi değiştir; yoksa aralık ne tam banlı (kendi ya da kapsayan) ne bütün portlara
  // izinliyse Banla. Banla ve Kalıcıya al yalnız birimlerde (/64, /56, /48: motor banpfx); kaldırma ve süre her genişlikte. İçinde izinli
  // adres varsa motor onay ister (kod 4)
  function u6Items(u, s, d) {
    if (!d.csf6 || d.self || s.self) return [];
    var mine = (s.k || []).filter(function (k) { return k.a === u; });
    var pm = mine.some(function (k) { return k.t === 'cidr'; }), tp = mine.filter(function (k) { return k.t === 'temp'; })[0];
    if (pm || tp) return (pm ? [MI.unban6(u, 'perm')] : tp.m === 'all' && v6Unit(u) ? [MI.promote6(u)] : []).concat(tp ? [MI.chttl(u), MI.unban6(u, 'temp')] : []);
    return mine.length || s.e === 'ban' || s.e === 'alw' || !v6Unit(u) ? [] : [MI.ban6(u)];
  }
  function openDrawer6(ip) {
    recentAdd(ip);
    var scrim = document.createElement('div'); scrim.className = 'ag-scrim';
    var dr = document.createElement('aside'); dr.className = 'ag-drawer ag-app'; dr.style.cssText = 'margin:0;padding:0;min-height:0;background:#fff';
    var dOpener = focusSel(document.activeElement);
    dr.setAttribute('role', 'dialog'); dr.setAttribute('aria-modal', 'true'); dr.setAttribute('aria-label', ip); dr.setAttribute('data-fam', '6');
    dr.innerHTML = '<div class="ag-drawer-h"><div><h3 class="ag-v6-h">' + esc(ip) + '</h3><div class="ag-sub" id="ag-dr-sub">' + esc(t('v6_sub')) + '</div></div>' +
      '<button class="ag-x" data-dr="x" aria-label="' + esc(t('close')) + '">' + IC.x + '</button></div>' +
      '<div class="ag-drawer-b" id="ag-dr-b">' + [1, 2, 3].map(function () {
        return '<div class="ag-fact"><div class="ag-skel" style="width:30%"></div><div class="ag-skel" style="width:75%;margin-top:8px"></div></div>';
      }).join('') + '</div>' +
      '<div class="ag-drawer-f"><button class="ag-btn ag-btn-sm ag-btn-ghost" data-dr="copy">' + IC.copy + t('l_copy') + '</button></div>';
    document.body.appendChild(scrim); document.body.appendChild(dr);
    trap(dr); setTimeout(function () { var x = dr.querySelector('[data-dr="x"]'); if (x) x.focus(); }, 30);
    function close() {
      scrim.remove(); dr.remove(); var i = layerStack.indexOf(close); if (i >= 0) layerStack.splice(i, 1);
      if (!layerStack.length) refocus(dOpener);
    }
    layerStack.push(close);
    scrim.addEventListener('click', close);
    dr.addEventListener('click', function (ev) {
      // birim satırının düğmeleri (V6b-2: data-act, MI öğeleri): ACTIONS; kart açık kalır, başarıda yeni durumla yeniden açılır (drAct)
      if (drAct(ev, close, function () { openDrawer6((dr._d || {}).ip || ip); })) return;
      var b = ev.target.closest('[data-dr]'), ipEl = ev.target.closest('[data-ip]');
      if (ipEl && !b) { close(); openDrawer(ipEl.getAttribute('data-ip')); return; }   // birim satırının aralığı → aralık kartı (1.19.11)
      if (b && b.getAttribute('data-dr') === 'x') close();
      if (b && b.getAttribute('data-dr') === 'copy' && navigator.clipboard) navigator.clipboard.writeText((dr._d || {}).ip || ip).then(function () { toast(t('t_copied'), 'ok'); });
      // eylemler (V6a): IPv4 kartının pencereleri; ban penceresi IPv6'nınki (yalnız "Her şey"). Başarıda kart yeniden açılır
      var dk = b ? b.getAttribute('data-dr') : '';
      // chttl_a: geçici iznin süresi (V6b-3, 1.19.10; IPv4 kartının düğmesi ve penceresi)
      if (/^(ban1|unban1|allow1|unallow1|chttl_a)$/.test(dk) && dr._d && dr._d.ok) {
        if (waitFresh(dk, dr)) return;
        var a6 = dr._d.ip || ip;
        ({ ban1: ipBan6, unban1: ipUnban, allow1: ipAllow, unallow1: ipUnallow, chttl_a: function (x) { return ttlChange(x, 'allow'); } })[dk](a6, dr._da || dr._d).then(function (r) { if (r && r.ok) drRefresh(dr, close, function () { openDrawer6(a6); }); });
      }
    });
    var t0 = Date.now();
    api('lookup', { ip: ip }).then(function (d) { dr._t = t0; draw(d); }).catch(function (e) { jsErr(e); var body = dr.querySelector('#ag-dr-b'); if (body) body.innerHTML = empty('alert', e.message); });
    function draw(d) {
      var body = dr.querySelector('#ag-dr-b'); if (!body) return;
      dr._d = d;
      if (!d.ok) { body.innerHTML = empty('alert', d.error === 'bad_ip' ? t('bad_ip') : (d.error || d.message || '?')); return; }
      var a = d.ip || ip, st = d.st || { e: 'none', k: [] };
      var h3 = dr.querySelector('.ag-v6-h'); if (h3) h3.textContent = a;     // motorun tek yazımı (RFC 5952)
      dr.setAttribute('aria-label', a);
      // adresin kendi kayıtları (kapatan kaydın adresi adresin kendisi); kapsayan aralıklar üst birim satırlarında
      var own = [];
      (st.k || []).forEach(function (k) {
        if (k.a !== a) return;
        var left = k.end > nowSec() ? ' <span class="ag-muted">· ' + esc(t('left_short', dur(endLeft(k.end)))) + '</span>' : '';
        if (k.t === 'ip') own.push(statePill('perm', t('l_perm_single'), t('l_perm_single_h')) + rawLine(d.deny));
        else if (k.t === 'temp') own.push(statePill(k.m === 'all' ? 'temp' : 'part', t('l_temp')) + left + (k.m === 'all' ? '' : '<div class="ag-muted" style="margin-top:2px">' + esc(tokRule(tokR(k))) + '</div>') + rawLine(d.temp));
        else if (k.t === 'port') own.push(statePill('part', t('l_part_ip'), t('l_part_h')) + '<div class="ag-muted" style="margin-top:2px">' + esc(tokRule(tokR(k))) + '</div>');
      });
      // üst birimler: /64 blok, /56 site, /48 ağ (motorun d.lvs sırası); her satır birimi bütünüyle kapsayan kayıtların sözleriyle
      var LB = { 64: t('lv_24'), 56: t('lv6_56'), 48: t('lv_16') };
      var rows = Object.keys(d.lvs || {}).map(function (u) {
        var s = d.lvs[u] || {}, ks = s.k || [], cell, ub = u6Items(u, s, d).map(function (x) { return miBtn(x); }).join('');
        if (s.e === 'alw') cell = '<span class="ag-lv-st allow" data-st="allow">' + esc(t('now_alw')) + '</span>' + ((s.al || {}).src ? '<div class="ag-muted ag-lv-x">' + esc(wlShort(s.al.src)) + '</div>' : '');
        else if (!ks.length) cell = '<span class="ag-lv-st">' + esc(t('lv_none')) + '</span>';
        else cell = ks.map(function (k) { var r = tokText6(k); return r ? '<div><span class="ag-lv-st ' + r.c + '" data-st="' + r.c + '">' + esc(r.s) + '</span></div>' : ''; }).join('');
        // birimde sunucunun adresi (adresin kendisi değilken): satır neden ban sunmadığını söyler
        var sf = s.self && !d.self && s.e !== 'alw' ? '<div class="ag-muted ag-lv-x">' + esc(t('lv6_self')) + '</div>' : '';
        return '<tr' + (s.self ? ' data-self="1"' : '') + '><td>' + esc(LB[u.split('/')[1]] || '') + '</td><td class="ag-lv-c">' + cidrLink(u) + '</td><td>' + cell + sf +
          (ub ? '<div class="ag-lv-act">' + ub + '</div>' : '') + '</td></tr>';
      }).join('');
      var lvT = rows ? '<table class="ag-im-t ag-lv-t"><thead><tr><th>' + esc(t('lv_c1')) + '</th><th>' + esc(t('lv_c2')) + '</th><th>' + esc(t('lv_c3')) + '</th></tr></thead><tbody>' + rows + '</tbody></table>' : '';
      // işlem (V6a): kendi kalıcı / geçici banı varsa kaldır, yoksa banla — IPv4 kartının kararı (ipOwnBan, ipCanBan); kapsayan kalıcı
      // aralık, tam izin, sunucunun kendi adresi ya da CSF'te IPv6 kapalıyken ban düğmesi yok
      var ownK = ipOwnBan(a, d), covP = (st.k || []).some(function (k) { return k.a !== a && k.t === 'cidr' && k.m === 'all'; });
      // kendi geçici banında Süreyi değiştir de (V6b-3, 1.19.10; IPv4 kartı gibi menü öğesi: miBtn)
      var ipBtn = !d.csf6 || d.self ? '' : (ownK === 'perm' || ownK === 'temp') ? (ownK === 'temp' ? miBtn(MI.chttl(a)) : '') + '<button class="ag-btn ag-btn-sm" data-dr="unban1">' + esc(t('ip_unban')) + '</button>'
        : !ownK && !ipCanBan(a, d, covP ? 0 : 33) ? '<button class="ag-btn ag-btn-sm ag-btn-danger" data-dr="ban1">' + esc(t('ip_ban')) + '</button>' : '';
      // pencereler adresin KENDİ satırlarını ister (izin penceresinin "kalıcı satır silinir" notu kapsayan aralık için yazılmasın)
      dr._da = Object.assign({}, d, { deny: ownK === 'perm' ? d.deny : '', temp: ownK === 'temp' ? d.temp : '' });
      var nowB = (d.self ? '<div>' + esc(t('v_self')) + '</div>' : '') +
        (own.length ? '<div class="ag-dr-sub">' + esc(t('l_own')) + '</div>' + own.join('<div style="height:8px"></div>') : rawLine(d.deny) + rawLine(d.temp)) +   // kapsayan kaydın ham satırı
        (ipBtn ? '<div class="ag-dr-acts">' + ipBtn + '</div>' : '') +
        (d.csf6 ? '' : '<div class="ag-warn-t">' + esc(t('v6_csf0')) + '</div>');
      var bh = drSecs({
        nowC: nowChip(a, null, st),
        // söylenecek ek yoksa kutu gizli (bölüm başlığı = durum çipi yine çizilir; boş kutu çizgisiyle boşluk bırakıyordu)
        now: '<div class="ag-fact ag-fact-top"' + (nowB ? '' : ' style="display:none"') + '>' + nowB + '</div>',
        rules: fact(t('l_wl'), (d.wl ? '<span title="' + esc(d.wl) + '">' + esc(wlShort(d.wl)) + '</span>' : '<span class="ag-muted">' + t('l_none') + '</span>') +
          (d.alw && d.alw.k === 'temp' ? ' <span class="ag-muted">· ' + esc(t('left_short', dur(leftNow(d.alw.left || 0, cardAt(dr))))) + '</span>' : '') + alwBtn(d, true)) +
          (d.lig ? fact(t('l_lfdign'), esc(d.lig) + '<div class="ag-muted">' + esc(t('l_lfdign_h')) + '</div>') : '') +
          (lvT ? '<div class="ag-dr-sub">' + esc(t('s_lv')) + '</div>' + lvT : ''),
        hist: fact(t('l_bl'), blHist(d.bl, false)),      // IPv4 kartının tablosu (aynı alan biçimi); kayıt yoksa bölüm çizilmez
        imp: '<p class="ag-im-note ag-v6-note">' + esc(t('v6_note') + ' ' + t('v6_none')) + '</p>'
      });
      body.innerHTML = bh;
    }
  }
  // ── IPv6 aralık kartı (V6b-4, 1.19.11) ─────────────────────────────
  // IPv4 aralık kartının çerçevesi ve bileşenleriyle: bölüm sırası drSecs (Şu an · Kapsayanlar · Aralığın içi · not), durum çipi nowChip
  // (kartın kendi kaydı d.st), satırların durum sözü IPv4'ün tek kaynağından (tokText6 → keyTok / tokText), eylemler u6Items (MI öğeleri,
  // miBtn; adres kartının birim satırıyla aynı), tablolar başlıklı, adres tıklanınca kendi kartı (cidrLink → openDrawer). Veri motorun
  // --lookup <IPv6 önek> cevabı (do_lookup6r): aralığın kendi satırları (own), onu kapsayan geniş satırlar (cov), içindekiler (in, in_n).
  // Sahip, ban geçmişi, kural sayımı ve Etkisini ölç IPv6 aralığında yok: kart bunu adres kartının sözüyle (v6_none) yazar
  // hücre IPv4 aralık kartının IP tablosu gibi küçük durum rozeti (statePill, ag-pill-xs): renk durumdan (ST_CLS), her ekranda aynı
  function v6Cell(r) {         // satırın "Şu an" hücresi: ban satırı tokText6 rozeti, izin rozeti (+ kaynak, geçicide kalan süre), lfd yoksayması
    var left = r.end > nowSec() ? '<div class="ag-muted ag-lv-x">' + esc(t('left_short', dur(endLeft(r.end)))) + '</div>' : '';
    if (r.t === 'allow' || r.t === 'tallow') return statePill('allow', t('now_alw'), '', 'ag-pill-xs') +   // tek portluk izinde port kaynak metninde ("csf.allow (tcp in 22)")
      (r.src ? '<div class="ag-muted ag-lv-x">' + esc(r.src) + '</div>' : '') + (r.t === 'tallow' ? left : '');   // kaynak (adres ilk sütunda)
    if (r.t === 'lign') return statePill('n', t('l_lfdign'), t('l_lfdign_h'), 'ag-pill-xs');
    // sözde satırın kendi adresi yinelenmez (adres ilk sütunda); geçicinin kalan süresi sözün içinde (tokText)
    var x = tokText6(r);
    return x ? statePill(x.c, x.s.split(' ' + r.a).join(''), '', 'ag-pill-xs') : '';
  }
  function v6Tbl(L, max, c1) {  // L: satırlar (motorun v6_rowj biçimi); max: ilk kaç satır görünür (kalanı "Tümünü göster")
    if (!L.length) return '';
    var body = L.map(function (r, i) {
      return '<tr' + (max && i >= max ? ' class="ag-rg-more" hidden' : '') + '><td>' + cidrLink(r.a) + '</td><td>' + v6Cell(r) + '</td><td>' + esc(whyText(r.cm || '')) + '</td></tr>';
    }).join('');
    return '<div class="ag-tscroll"><table class="ag-im-t ag-v6r-t"><thead><tr><th>' + esc(t(c1)) + '</th><th>' + esc(t('col_now')) + '</th><th>' + esc(t('v6r_c_note')) + '</th></tr></thead><tbody>' + body + '</tbody></table></div>' +
      (max && L.length > max ? '<button type="button" class="ag-link" data-dr="ipall">' + esc(t('show_all', num(L.length))) + '</button>' : '');
  }
  function openRange6(c) {
    var scrim = document.createElement('div'); scrim.className = 'ag-scrim';
    var dr = document.createElement('aside'); dr.className = 'ag-drawer ag-app'; dr.style.cssText = 'margin:0;padding:0;min-height:0;background:#fff';
    var dOpener = focusSel(document.activeElement);
    dr.setAttribute('role', 'dialog'); dr.setAttribute('aria-modal', 'true'); dr.setAttribute('aria-label', c); dr.setAttribute('data-fam', '6'); dr.setAttribute('data-v6r', '1');
    dr.innerHTML = '<div class="ag-drawer-h"><div><h3 class="ag-v6-h">' + esc(c) + '</h3><div class="ag-sub" id="ag-dr-sub">' + esc(t('v6r_sub')) + '</div></div>' +
      '<button class="ag-x" data-dr="x" aria-label="' + esc(t('close')) + '">' + IC.x + '</button></div>' +
      '<div class="ag-drawer-b" id="ag-dr-b">' + [1, 2, 3].map(function () {
        return '<div class="ag-fact"><div class="ag-skel" style="width:30%"></div><div class="ag-skel" style="width:75%;margin-top:8px"></div></div>';
      }).join('') + '</div>' +
      '<div class="ag-drawer-f"><button class="ag-btn ag-btn-sm ag-btn-ghost" data-dr="copy">' + IC.copy + t('l_copy') + '</button></div>';
    document.body.appendChild(scrim); document.body.appendChild(dr);
    trap(dr); setTimeout(function () { var x = dr.querySelector('[data-dr="x"]'); if (x) x.focus(); }, 30);
    function close() {
      scrim.remove(); dr.remove(); var i = layerStack.indexOf(close); if (i >= 0) layerStack.splice(i, 1);
      if (!layerStack.length) refocus(dOpener);
    }
    layerStack.push(close);
    scrim.addEventListener('click', close);
    dr.addEventListener('click', function (ev) {
      // eylemler (MI öğeleri): ban penceresi açanlar kartı açık tutar, başarıda kart yeni durumla yeniden açılır (drAct; IPv4 kartı gibi)
      if (drAct(ev, close, function () { openRange6((dr._d || {}).ip || c); })) return;
      var b = ev.target.closest('[data-dr]'), ipEl = ev.target.closest('[data-ip]');
      if (ipEl && !b) { close(); openDrawer(ipEl.getAttribute('data-ip')); return; }   // satırdaki adres / aralık → kendi kartı
      if (!b) return;
      var k = b.getAttribute('data-dr');
      if (k === 'x') close();
      if (k === 'copy' && navigator.clipboard) navigator.clipboard.writeText((dr._d || {}).ip || c).then(function () { toast(t('t_copied'), 'ok'); });
      if (k === 'ipall') { dr.querySelectorAll('.ag-rg-more').forEach(function (r) { r.hidden = false; }); b.remove(); }
    });
    dr._draw = draw;                 // durum yenilenince kendi verisiyle yeniden çizilir (drRedraw)
    var t0 = Date.now();
    api('lookup', { ip: c }).then(function (d) { dr._t = t0; draw(d); }).catch(function (e) { jsErr(e); var body = dr.querySelector('#ag-dr-b'); if (body) body.innerHTML = empty('alert', e.message); });
    function draw(d) {
      var body = dr.querySelector('#ag-dr-b'); if (!body) return;
      dr._d = d;
      if (!d.ok) { body.innerHTML = empty('alert', d.error === 'bad_ip' ? t('bad_ip') : (d.error || d.message || '?')); return; }
      var a = d.ip || c, st = d.st || { e: 'none', k: [] };
      var h3 = dr.querySelector('.ag-v6-h'); if (h3) h3.textContent = a;     // motorun tek yazımı (ağ adresiyle)
      dr.setAttribute('aria-label', a);
      var own = d.own || [], cov = d.cov || [], inn = d.in || [];
      var acts = u6Items(a, st, d).map(function (x) { return miBtn(x); }).join('');
      var ownH = own.map(function (r) { return '<div>' + v6Cell(r) + (r.cm ? '<div class="ag-muted ag-lv-x">' + esc(whyText(r.cm)) + '</div>' : '') + '</div>'; }).join('<div style="height:6px"></div>');
      var nowB = (own.length ? '<div class="ag-dr-sub">' + esc(t('l_own')) + '</div>' + ownH : '') + rawLine(d.deny) +
        (acts ? '<div class="ag-dr-acts">' + acts + '</div>' : '') +
        (d.self ? '<div class="ag-muted">' + esc(t('v6r_self')) + '</div>' : '') +
        (d.csf6 ? '' : '<div class="ag-warn-t">' + esc(t('v6_csf0')) + '</div>');
      var inH = inn.length ? v6Tbl(inn, 12, 'v6r_c_addr') + (d.in_n > inn.length ? '<div class="ag-muted">' + esc(t('v6r_more', num(inn.length), num(d.in_n))) + '</div>' : '')
        : '<span class="ag-muted">' + esc(t('v6r_in0')) + '</span>';
      body.innerHTML = drSecs({
        nowC: nowChip(a, null, st),
        now: '<div class="ag-fact ag-fact-top"' + (nowB ? '' : ' style="display:none"') + '>' + nowB + '</div>',
        rules: fact(t('l_wl'), d.wl ? '<span title="' + esc(d.wl) + '">' + esc(wlShort(d.wl)) + '</span>' : '<span class="ag-muted">' + t('l_none') + '</span>') +
          (d.lig ? fact(t('l_lfdign'), esc(d.lig) + '<div class="ag-muted">' + esc(t('l_lfdign_h')) + '</div>') : '') +
          (cov.length ? '<div class="ag-dr-sub">' + esc(t('v6r_cov')) + '</div>' + v6Tbl(cov, 0, 'lv_c2') : ''),
        histT: t('dr_inside'), hist: fact(t('v6r_in'), inH),
        imp: '<p class="ag-im-note ag-v6-note">' + esc(t('v6r_note') + ' ' + t('v6_none')) + '</p>'
      });
    }
  }
  // ── Aralık kartı ──────────────────────────────────────────────────
  // Tıklanan aralığın kendisi: aralık banlı mı (tam / kısmi / değil), saldırılan servisler kapalı mı açık mı, içindeki banlar,
  // Kontrol edilecekler'deki kaydı, sahibi. Veri: --inside (ban penceresinin taramasıyla aynı).
  var RANGE_RE = /^(\d{1,3}\.){3}\d{1,3}\/([89]|[12]\d|3[01])$/;   // /8–/31 aralık kartı (tıklanan aralık neyse kart o); /32 tek IP → IP kartı
  // servis → port haritası MOTORDAN (T-2, 1.15.148): durum JSON svcp (TCP; motorun svc_ports'u) ve svcpu (kısmi banın yazdığı UDP; svc_wudp).
  // Önce panelin kendi port tablosu (TCP ve UDP) vardı, elle eşit tutuluyordu: bir kez cPanel 6, posta eşitleme 4 portla eksik kalmıştı
  function portsOf(v) { return v ? String(v).split(',').filter(Boolean).map(Number) : []; }
  function svcUdp(k) { return portsOf((S.svcpu || {})[k]); }
  // "servis kapalı mı" kararının istediği UDP portları — motorun svc_uports'u ile aynı kural, panelde TEK yer (1.15.134): DNS 53; web 443
  // yalnız sunucu HTTP/3 dinliyorsa (durum JSON svcp.quic = motorun web_quic'i). Önce polCloses ve aralık kartının closedBy'ı ayrı
  // yazıyordu: closedBy QUIC'e bakmadan UDP 443 istiyor, DNS'in UDP 53'ünü hiç istemiyordu (aynı kural kart ile ayrıntıda farklı karar)
  // 1.17.11 (S4): kuralın kendisi de motordan (durum JSON svclu = svc_uports); panelde sabit port yok
  function svcLiveUdp(k) { return k === 'mout' || k === 'wout' ? [] : portsOf((S.svclu || {})[k]); }
  // port listesi → okunur metin: ardışık üç ve daha çok port aralık olarak ("2077–2080, 2082, 2083")
  function portRuns(a) {
    var o = [], i = 0, j;
    while (i < a.length) { j = i; while (j + 1 < a.length && a[j + 1] === a[j] + 1) j++;
      if (j - i >= 2) { o.push(a[i] + '–' + a[j]); i = j + 1; } else { o.push(String(a[i])); i++; } }
    return o.join(', ');
  }
  // CSF port listesi → okunur ad ("80,443" + "443" → "Web"; "22,80,443" → "Web, SSH"; kalanlar "port 8080, UDP 53"): her ekran aynı adı yazsın
  // csf.deny'nin port sınırlı satırları (eklentinin olmayanlar; --inside "ports" = "adres proto portlar", "portc" = satırın yorumu) adres
  // başına: lfd AUTHRELAY gibi bir banı posta portlarına ayrı satırlarla yazar; "4 port kuralı" bir IP'nin tek banıydı
  function portGroups(d) {
    var G = {}, L = [];
    (d.ports || []).forEach(function (x, i) {
      var m = /^(\S+) (\S+) (\S+)$/.exec(x); if (!m) return;
      var g = G[m[1]]; if (!g) { g = G[m[1]] = { c: m[1], tcp: [], udp: [], cm: String((d.portc || [])[i] || '') }; L.push(g); }
      (m[2] === 'udp' ? g.udp : g.tcp).push(m[3].replace(/_/g, '-'));
    });
    return L;
  }
  function portWhy(cm) {          // csf.deny satır yorumu → { why: "lfd: AUTHRELAY limit exceeded", dt: "26 Haz 2026" } (aralık ve IP kartı ortak)
    var why = String(cm || ''), dt = '', md = / - ([A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d \d{4})\s*$/.exec(why);
    if (md) { why = why.slice(0, md.index); var ep = Date.parse(md[1]); if (ep) dt = dayStr(Math.floor(ep / 1000)); }
    return { why: whyText(why), dt: dt };   // sebep her yerdeki tek işlevden (1.16.70; önce burada üçüncü bir ayrıştırıcı vardı ve "lfd:" ön eki kalıyordu)
  }
  // IP sorgusunun eklentiye ait olmayan port satırları (covers kind=port, own yok) adres + yön başına bir grup: lfd AUTHRELAY bir IP'yi
  // her posta portuna ayrı satırla yazar; her ekran (IP kartı sonucu, Üst seviyeler tablosu) bunu tek satır gösterir. name: servis adları
  function portCovGroups(covers) {
    var G = {}, L = [];
    (covers || []).forEach(function (c) {
      if (c.kind !== 'port' || c.own) return;
      var k = c.cidr + '|' + (c.dir || ''), g = G[k];
      if (!g) { g = G[k] = { c: c, tcp: [], udp: [], any: [], lines: [], cm: /#/.test(c.line || '') ? String(c.line).replace(/^[^#]*#\s*/, '') : '' }; L.push(g); }
      if (c.ports) String(c.ports).split(',').forEach(function (p) { var a = c.proto === 'udp' ? g.udp : g.tcp; if (p && a.indexOf(p) < 0) a.push(p); });
      else if (g.any.indexOf((c.proto || 'tcp') + ' *') < 0) g.any.push((c.proto || 'tcp') + ' *');
      if (c.line) g.lines.push(c.line);
    });
    L.forEach(function (g) { g.name = [g.tcp.length || g.udp.length ? portsName(g.tcp.join(','), g.udp.join(',')) : ''].concat(g.any).filter(Boolean).join(', '); });
    return L;
  }
  function portGroupLine(g) {     // "176.88.140.244 · Posta gönderme (SMTP) (25, 26, 465, 587) · lfd: AUTHRELAY limit exceeded · 26 Haz 2026"
    var pw = portWhy(g.cm), why = pw.why, dt = pw.dt;
    function pn0(a, b) { return parseInt(a, 10) - parseInt(b, 10); }
    var tcp = g.tcp.filter(function (p) { return p !== '*'; }), raw = g.tcp.slice().sort(pn0).concat(g.udp.slice().sort(pn0).map(function (p) { return p + '/udp'; })).join(', ');
    var pn = tcp.length || g.udp.length ? portsName(tcp.join(','), g.udp.join(',')) : '';
    // adı çıkmayan port kaldıysa portsName onu "port N" diye zaten yazıyor: ham liste yalnız her port bir servis adına girdiğinde
    var allNamed = pn && !portsSel(tcp.join(','), g.udp.join(',')).extra;
    return cidrLink(g.c) + ' · ' + esc(pn ? (allNamed && pn !== raw ? pn + ' (' + raw + ')' : pn) : raw) +
      (why ? ' · ' + esc(why) : '') + (dt ? ' · ' + esc(dt) : '');
  }
  function portsName(tcp, udp) {
    var s = portsSel(String(tcp || '').replace(/\s/g, ''), String(udp || '').replace(/\s/g, ''));
    return svcNames(SVC_IN.filter(function (k) { return s.sel[k]; }).join(','), s.extra);
  }
  // port listesi → servis çipleri: bir servis bütün TCP ve UDP portları listedeyse seçili; kalan girdiler "Başka portlar"
  function portsSel(tcp, udp) {
    var T = String(tcp || '').split(',').filter(Boolean), U = String(udp || '').split(',').filter(Boolean), sel = {}, uT = {}, uU = {};
    SVC_IN.forEach(function (k) {
      var P = svcTcp(k).map(String), Q = svcUdp(k).map(String);
      if (P.length && P.every(function (p) { return T.indexOf(p) >= 0; }) && Q.every(function (p) { return U.indexOf(p) >= 0; })) {
        sel[k] = 1; P.forEach(function (p) { uT[p] = 1; }); Q.forEach(function (p) { uU[p] = 1; });
      }
    });
    var x = T.filter(function (p) { return !uT[p]; }).map(function (p) { return p.replace(':', '-'); })
      .concat(U.filter(function (p) { return !uU[p]; }).map(function (p) { return p.replace(':', '-') + '/udp'; }));
    return { sel: sel, extra: x.join(',') };
  }
  // kayıtlı seçim → bileşen: eski anahtarlar (min 25, sync 465/587/IMAP/POP; 1.15.70 öncesi) çip listesinde yok — portlarına açılıp
  // yeni çiplere (smtp, mread: sunucunun portları) yeniden eşlenir, tam kapsanmayan kalan "Başka portlar"a. Eski anahtar yoksa dokunulmaz.
  function selNorm(keys, extra) {
    var K = String(keys || '').split(',').filter(Boolean), sel = {}, x = String(extra || '');
    if (!K.some(function (k) { return k === 'min' || k === 'sync'; })) { K.forEach(function (k) { sel[k] = 1; }); return { sel: sel, extra: x }; }
    var r = selPorts(K.filter(function (k) { return SVC_OUT.indexOf(k) < 0; }), x.replace(/_/g, '-')), s = portsSel(r.tcp, r.udp);
    K.forEach(function (k) { if (SVC_OUT.indexOf(k) >= 0) s.sel[k] = 1; });
    return s;
  }
  function selPorts(keys, extra) { // servisler + ek portlar → CSF listeleri ("80,443,30000:35000"), sıralı ve tekrarsız
    var T = [], U = [];
    keys.forEach(function (k) { T = T.concat(svcTcp(k).map(String)); U = U.concat(svcUdp(k).map(String)); });
    String(extra || '').split(',').filter(Boolean).forEach(function (x) { var p = x.replace(/\/(tcp|udp)$/, '').replace('-', ':'); (/\/udp$/.test(x) ? U : T).push(p); });
    function srt(L) { return L.filter(function (p, i) { return L.indexOf(p) === i; }).sort(function (a, b) { return parseInt(a, 10) - parseInt(b, 10) || a.length - b.length; }).join(','); }
    return { tcp: srt(T), udp: srt(U) };
  }
  function portsAny(list, ports) {     // listedeki bir port ya da aralık bu portlardan birini içeriyor mu
    var L = String(list || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean);
    return ports.some(function (p) { return L.some(function (x) { var m = /^(\d+)[:-](\d+)$/.exec(x); return m ? p >= +m[1] && p <= +m[2] : +x === p; }); });
  }
  /* Kiralık liste kuralı: liste başına ne kapatılır (CLOUD_MODES "ad=kip:servisler:portlar"; ayarı olmayan liste eski ortak
     CLOUD_TCP / CLOUD_UDP ile, "legacy"). Motorun cl_pol'üyle aynı anlam: kural yalnız gelen yeni bağlantıya uygulanır. */
  // g: değer okuyucu — varsayılan taslak (cv); kaydedilmiş hâl için savedV (sunucuda şu an uygulanan)
  function savedV(k) { return ((CFG && CFG.values) || {})[k]; }
  function clModes(g) {
    var o = {}; String((g || cv)('CLOUD_MODES') || '').split(/\s+/).filter(Boolean).forEach(function (e) { var i = e.indexOf('='); if (i > 0) o[e.slice(0, i)] = e.slice(i + 1); });
    return o;
  }
  function clSaved(n) {          // liste kaydedilmiş mi (sunucuda etkin listelerden): hazır ad CLOUD_SOURCES'ta, kendi listesi (x-ad) CLOUD_EXTRA'da
    if (/^x-/.test(n)) return String(savedV('CLOUD_EXTRA') || '').split(/\s+/).some(function (e) { return e.slice(0, e.indexOf('|')) === n.slice(2); });
    return String(savedV('CLOUD_SOURCES') || '').split(',').indexOf(n) >= 0;
  }
  function clPol(n, g) {
    g = g || cv;
    var e = clModes(g)[n];
    if (!e && /^as\d+$/.test(n)) e = 'svc:web:';     // sağlayıcının kaydı yoksa web: kiralık listelerin eski CLOUD_TCP yedeğine düşmez (motor cl_pol)
    if (!e) return { mode: 'legacy', svc: [], x: '', tcp: String(g('CLOUD_TCP') || '').replace(/\s/g, ''), udp: String(g('CLOUD_UDP') || '').replace(/\s/g, '') };
    var p = e.split(':'); return { mode: p[0], svc: String(p[1] || '').split(',').filter(Boolean), x: p[2] || '' };
  }
  function clPolKey(p) { return p.tcp != null ? p.mode + ':' + p.tcp + ':' + p.udp : p.mode + ':' + p.svc.join(',') + ':' + p.x; }
  // KURAL METNİ (P4, 1.15.157) — bir banın / listenin neyi kapattığı her ekranda bu işlevden: "kapalı: Web" · "her şey kapalı" ·
  // "her şey kapalı, açık: SSH". mode svc | all | exc; list görünen ad listesi (svcNames / portsName). Durumla birlikte kalıp
  // "<durum> · <kural> · <kalan süre>"; sözlükte "kapalı:" yalnız rule_* anahtarlarında (bekçi tek-kaynak). Blok başında ucf().
  function ruleText(mode, list) {
    return mode === 'all' || (mode === 'exc' && !list) ? t('rule_all') : mode === 'exc' ? t('rule_exc', list) : list ? t('rule_svc', list) : t('rule_none');
  }
  // aralık banının kuralı ve kalan süresi (liste satırı rozeti ve ipucu, sağlayıcı satırı): "kapalı: Web · 5 sa kaldı"
  function grpRule(g) {
    var r = g.kind === 'partial' ? ruleText('svc', svcNames(g.svc, g.extra) || t('svc_ports', String(g.ports || '').replace(/_/g, '–')))
      : (g.open || g.open_extra) ? ruleText('exc', svcNames(g.open, g.open_extra)) : '';
    return [r, gTemp(g) ? t('left_short', dur(leftNow(g.ttl, S && S.now))) : ''].filter(Boolean).join(' · ');
  }
  function ucf(s) { s = String(s || ''); return s ? s.charAt(0).toLocaleUpperCase(LANG === 'tr' ? 'tr-TR' : 'en') + s.slice(1) : s; }
  function clPolText(p) {          // kutuda ve ayrıntıda: kuralın kapattığı
    if (p.tcp != null) return cpText(p.mode, p.tcp, p.udp);     // port listesi taşıyan kural (eski ortak liste, motordan okunan sağlayıcı kuralı)
    return ruleText(p.mode === 'all' ? 'all' : p.mode === 'exc' ? 'exc' : 'svc', svcNames(p.svc.join(','), p.x));
  }
  // servisin TCP portları motordan (svcp; ssh / smtp / mread sunucudan okunur: sshd -T, Exim / Dovecot'un dinlediği portlar)
  function svcTcp(k) { return portsOf((S.svcp || {})[k]); }
  function polCloses(p, k) {       // politika servisin bütün TCP portlarını kapatıyor mu (giden servisler hiç; servisi belli olmayan yalnız "her şey"de)
    if (p.mode === 'all') return true;
    if (k === 'mout' || k === 'wout') return false;
    var P = svcTcp(k); if (!P.length) return false;
    // motorun cl_svc_closed'ı gibi UDP de: DNS 53; web 443 yalnız sunucu HTTP/3 dinliyorsa (durum JSON svcp.quic = motorun web_quic'i).
    // Önce yalnız TCP'ye bakıyordu: HTTP/3 dinleyen sunucuda yalnız TCP 80,443'ü kapatan kurala panel "Web kapalı", motor "açık" diyordu
    var U = svcLiveUdp(k);
    if (p.tcp != null) return p.mode === 'exc' ? !portsAny(p.tcp, P) && !(U.length && portsAny(p.udp, U)) : portsIn(p.tcp, P) && (!U.length || portsIn(p.udp, U));
    var own = p.svc.reduce(function (a, s2) { return a.concat(svcTcp(s2)); }, []).join(',') + (xTcp(p.x) ? ',' + xTcp(p.x) : '');
    var ownU = p.svc.reduce(function (a, s2) { return a.concat(svcUdp(s2)); }, []).concat(xUdp(p.x) ? [xUdp(p.x)] : []).join(',');
    return p.mode === 'exc' ? !portsAny(own, P) && !(U.length && portsAny(ownU, U)) : portsIn(own, P) && (!U.length || portsIn(ownU, U));
  }
  function xUdp(extra) {           // ek portların UDP olanları ("443/udp" → "443")
    return String(extra || '').split(',').filter(function (x) { return /\/udp$/.test(x); }).map(function (x) { return x.replace(/\/udp$/, ''); }).join(',');
  }
  function cpText(m, tcp, udp) {   // motorun verdiği kapsama (IP kartı, aralık penceresi) → kural metni
    return ruleText(m === 'all' ? 'all' : m === 'exc' ? 'exc' : 'svc', portsName(tcp, udp));
  }
  // aralık kartında kısmi kapatan ülke / sağlayıcının port listesi: sağlayıcının "hariç" kuralında motor "exc:" önekiyle verir (açık kalanlar)
  function ccpM(d) { return /^exc:/.test(d.ccp_tcp || '') || /^exc:/.test(d.ccp_udp || '') ? 'exc' : 'svc'; }
  function ccpL(v) { return String(v || '').replace(/^exc:/, ''); }
  function cpClosed(m, tcp, udp, P, U) {   // kiralık liste kuralı bu portları (P TCP, U UDP) kapatıyor mu
    if (m === 'all') return true;
    if (m === 'exc') return !portsAny(tcp, P) && !portsAny(udp, U);
    return portsIn(tcp, P) && (!U.length || portsIn(udp, U));
  }
  function portsIn(list, ports) {      // "80,443,30000:35000" listesi bu portların hepsini içeriyor mu
    var L = String(list || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean);
    return ports.length > 0 && ports.every(function (p) {
      return L.some(function (x) { var m = /^(\d+)[:-](\d+)$/.exec(x); return m ? p >= +m[1] && p <= +m[2] : +x === p; });
    });
  }
  function rvLabel(e) {
    if (e.type === 'allow_grp') return t('ab_g');
    if (e.type === 'allow_ban') return t('ab_' + abKind(e));
    if (e.type === 'part_open') return t('po');
    return t(e.type === 'skip_wl' ? 'ev_skip_wl' : 'ev_' + evKey(e));   // geniş ağ "Şüpheli geniş ağ" (rozetle aynı anahtar)
  }
  // Aralık kartının Kontrol edilecekler bölümü: tablodaki satırla aynı bilgi (rvParts) — Neden, notlar (her biri kendi satırında),
  // tekrar, düşme tarihi, satırdaki IP'ler sebepleriyle, satır menüsündeki daraltma banları ve Yoksay
  // aralık kartındaki Kontrol edilecekler kaydı: IP'ler ve sayıları kartın IP tablosunda; burada yalnız işaretlenme, karar notları,
  // düşme tarihi. Daraltma ban düğmeleri ve Yoksay kartın üstündeki işlem satırına gider.
  function rvCard(rv) {
    var h = esc(t('rg_rv', rvLabel(rv), rel(rv.t)) + (rv.n ? ' ' + t('rg_rv_n', num(rv.n)) : ''));
    var xs = rvStates(rv, '', true); if (xs.length) h += ' ' + xs.join(' ');   // satırın öteki durumları (tablodaki Durum sütunuyla aynı)
    var L = [];
    if (rv.type === 'part_open') L.push(esc(t('po_n', svcNames(rv.svc, rv.extra) || '?')));
    else if (rv.type === 'under_ban') { /* notları aşağıda: kendi kaydı ve başka satıra eklenmiş kayıt aynı işlevden */ }
    else if (rv.type !== 'allow_ban' && rv.type !== 'allow_grp') {
      var P = rvParts(rv, '', true);
      P.det.forEach(function (x) { L.push(x); });
      if (P.pnote) L.push(P.pnote);
    }
    (rv.type === 'under_ban' ? ubNote(rv) : []).concat(xNotes(rv)).forEach(function (x) { L.push(addrHtml(x, rv.cidr)); });
    if (rvDrop(rv)) L.push('<span class="ag-muted">' + esc(rvDrop(rv)) + '</span>');
    L.forEach(function (x) { h += '<div style="margin-top:3px">' + x + '</div>'; });
    return { h: h };   // eylemler kartın işlem satırında (objItems: satır menüsüyle aynı)
  }
  // AbuseIPDB sitesindeki sayfa (IP kartı ve aralık kartı tek kaynak): tek IP /check/IP, aralık /check-block/CIDR. Aralık sayfası
  // kullanıcının tarayıcısında /24 için ölçüldü (2026-11-28, "AbuseIPDB » 1.1.1.0/24", rapor edilen IP sayısı); panelin kendiliğinden
  // sorduğu kapsamla aynı (/24 ve dar), daha geniş aralıkta bağlantı yok
  function abLink(c) {
    c = String(c || '').replace(/\/32$/, '');
    var b = /\//.test(c) ? bitsOf(c) : 32;
    if (b < 24) return '';
    return '<a class="ag-btn ag-btn-sm" target="_blank" rel="noopener noreferrer" href="https://www.abuseipdb.com/' + (b === 32 ? 'check/' + encodeURIComponent(c) : 'check-block/' + c.split('/').map(encodeURIComponent).join('/')) + '">' + IC.ext + t('l_abuse') + '</a>';
  }
  function openRange(cidr) {
    var bits = bitsOf(cidr), base = cidr.replace(/\/\d+$/, '');
    var target = bits === 16 ? base.split('.').slice(0, 2).join('.') : bits === 24 ? base.split('.').slice(0, 3).join('.') : cidr;
    var scrim = document.createElement('div'); scrim.className = 'ag-scrim';
    var dr = document.createElement('aside'); dr.className = 'ag-drawer ag-app'; dr.style.cssText = 'margin:0;padding:0;min-height:0;background:#fff';
    var dOpener = focusSel(document.activeElement);
    dr.setAttribute('role', 'dialog'); dr.setAttribute('aria-modal', 'true'); dr.setAttribute('aria-label', cidr);
    dr.innerHTML = '<div class="ag-drawer-h"><div><h3>' + esc(cidr) + '</h3><div class="ag-sub" id="ag-dr-sub">' + drSub('rg', cidr) + '</div></div>' +
      '<button class="ag-x" data-dr="x" aria-label="' + esc(t('close')) + '">' + IC.x + '</button></div>' +
      '<div class="ag-drawer-b" id="ag-dr-b">' + [1, 2, 3, 4].map(function () {
        return '<div class="ag-fact"><div class="ag-skel" style="width:30%"></div><div class="ag-skel" style="width:75%;margin-top:8px"></div></div>';
      }).join('') + '</div>' +
      '<div class="ag-drawer-f">' + abLink(cidr) + '<span id="ag-dr-bgp"></span><button class="ag-btn ag-btn-sm ag-btn-ghost" data-dr="copy">' + IC.copy + t('l_copy') + '</button></div>';
    document.body.appendChild(scrim); document.body.appendChild(dr);
    trap(dr); setTimeout(function () { var x = dr.querySelector('[data-dr="x"]'); if (x) x.focus(); }, 30);
    function close() {
      scrim.remove(); dr.remove(); var i = layerStack.indexOf(close); if (i >= 0) layerStack.splice(i, 1);
      if (!layerStack.length) refocus(dOpener);
    }
    layerStack.push(close);
    scrim.addEventListener('click', close);
    dr.addEventListener('click', function (ev) {
      if (drAct(ev, close, function () { openRange(cidr); })) return;
      var b = ev.target.closest('[data-dr]'), ipEl = ev.target.closest('[data-ip]');
      if (ipEl && !b) { close(); openDrawer(ipEl.getAttribute('data-ip')); return; }   // listedeki IP → IP kartı
      if (!b) return;
      var k = b.getAttribute('data-dr');
      if (k === 'x') close();
      if (k === 'copy' && navigator.clipboard) navigator.clipboard.writeText(cidr).then(function () { toast(t('t_copied'), 'ok'); });
      if (k === 'ipall') { dr.querySelectorAll('.ag-rg-more').forEach(function (r) { r.hidden = false; }); b.remove(); }
      if (k === 'aball') { dr.querySelectorAll('.ag-ab-more').forEach(function (r) { r.hidden = false; }); b.remove(); }
    });
    // AbuseIPDB blok sorgusu: kart açılınca bir kez, önbellekte (24 saat) yoksa. Sonuç kartın verisine yazılır: durum yenilenince kart
    // yeniden çizilse de (drRedraw) yeniden sorulmaz
    function abQuery(d) {
      if (dr._abq || !d || !d.abk || d.abuse || bits < 24) return;
      dr._abq = true;
      api('abuse_block', { cidr: cidr }).then(function (r) {
        var a = r && r.ok ? r.abuse : { err: (r && (r.message || r.error)) || '?', code: 0 };
        if (dr._d) dr._d.abuse = a;
        var box = dr.querySelector('#ag-ab-blk'); if (box) box.innerHTML = abuseBlkHtml({ abk: true, abuse: a }, bits);
      }).catch(function (e) { jsErr(e); var box = dr.querySelector('#ag-ab-blk'); if (box) box.innerHTML = abuseBlkHtml({ abk: true, abuse: { err: e.message, code: 0 } }, bits); });
    }
    dr._draw = draw;                             // IP kartı gibi: durum yenilenince kendi verisiyle yeniden çizilir (drRedraw)
    // kartta görünecek öteki IP'ler (Kontrol edilecekler satırı, banın / izlemenin olay kaydındaki IP'leri): şu anki durumları motorun
    // tek durum kaydından (--states) gelir; kart durumu kendisi hesaplamaz
    var exIps = [];
    [(S.review || []).filter(function (e) { return e.cidr === cidr; })[0], (OWNERS[cidr] || {}).ev].forEach(function (e) {
      ((e && e.ips) || []).forEach(function (x) { if (x && /^\d+\.\d+\.\d+\.\d+$/.test(x.ip) && exIps.indexOf(x.ip) < 0 && exIps.length < 300) exIps.push(x.ip); }); });
    var t0 = Date.now(); api('inside', { bits: String(bits), target: target, ips: exIps.join(',') }).then(function (d) { dr._t = t0; draw(d); }).catch(function (e) { jsErr(e); var body = dr.querySelector('#ag-dr-b'); if (body) body.innerHTML = empty('alert', e.message); });
    function draw(d) {
      var body = dr.querySelector('#ag-dr-b'); if (!body) return;
      dr._d = d;
      if (!d.ok) { body.innerHTML = empty('alert', d.error === 'bad_input' ? t('bad_ip') : (d.error || d.message || '?')); return; }
      // aralığın tamamını kapatan katmanlar
      var own = (d.own_partial || []).indexOf(cidr) >= 0, psv = own ? String(d.partial_svc || '').split(',').filter(Boolean) : [];
      var lay = [];
      // aralığın kendi banı (eklentinin listesinde): türü, ne zaman, silinmez mi, kaç tekille; dayandığı saldırılar olay kaydında
      var g = (S.groups || []).filter(function (x) { return x.cidr === cidr; })[0], gev = (OWNERS[cidr] || {}).ev;
      if (g && g.kind !== 'partial') {
        lay.push(statePill(grpSt(g), t('rg_own', t('kind_' + g.kind)), kindTip(g) + (g.dnd ? ' ' + t('kind_dnd_h') : '')) +
          '<div class="ag-muted" style="margin-top:3px">' + esc([g.added ? t('rg_added', dayStr(g.added), rel(g.added)) : '',
            g.n ? t('rg_gn', num(grpN(g))) : '', (g.kind === 'temp' || g.kind === 'manual') && g.ttl > 0 ? t('left_short', dur(leftNow(g.ttl, S && S.now))) : '', g.dnd ? t('dnd_s') : ''].filter(Boolean).join(' · ')) + '</div>');
      }   // kapsayan ban (d.cover) yalnız sonuç satırında yazılır; katman listesinde ve soruda yinelenmez
      // aralığın eklenti dışı kendi satırı (csf.deny'ye elle / başka araçla yazılmış): durum kaydından (1.15.149; 104.28.0.0/16 kartı
      // "tamamı banlı" deyip banın ne olduğunu hiç söylemiyordu — IP kartının seviye satırı "kalıcı banlı (eklenti dışı satır)" diyordu)
      rgOther(cidr, g, d.st).forEach(function (k) {
        lay.push(statePill(k.t === 'temp' ? 'temp' : 'perm', t(k.t === 'temp' ? 'l_temp' : 'lv_perm_x')) + (k.end > 0 ? ' <span class="ag-muted">· ' + esc(t('left_short', dur(Math.max(0, k.end - nowSec())))) + '</span>' : ''));
      });
      if (own) lay.push(statePill('part', t('rg_part', ruleText('svc', svcNames(d.partial_svc, d.partial_extra) || '?')), t('l_part_h')));
      if (d.cloud) lay.push(statePill('part', t('rg_cloud', clName(d.cloud), cpText(d.cloud_mode, d.cloud_tcp, d.cloud_udp)), t('rg_cloud_h')));
      if (d.ccport) lay.push(addrPill('part', t('rg_ccp', d.ccport, cpText(ccpM(d), ccpL(d.ccp_tcp), ccpL(d.ccp_udp))), t('rg_ccp_h')));
      // saldırılan servis kapalı mı: aralığın tam banı, kendi kısmi banı, kiralık liste ya da sağlayıcının port listesi
      // aralığın kendi tam banı da tamamını kapatır: kalıcı, kalıcıya alınmış, elle ya da süresi dolmamış geçici blok banı
      // (önce yalnız kapsayan kalıcı ban — d.cover — sayılıyordu; geçici blok banlı aralık "kısmi banlı, SSH açık" görünüyordu)
      // aralığın tamamını kapatan: tek durum kaydından (aralığın kendi banı — süreli dahil —, kapsayan aralık banı, kiralık listenin
      // her şey kipi, ülke / sağlayıcı banı, CSF blok listesi). Önce kart yalnız csf.deny ve kendi grubuna bakıyordu
      var rst = d.st || { e: 'none', k: [] }, rmk = rst.e === 'ban' ? stMain(rst) : null, coverL = rmk ? stName(rmk) : '';
      function closedBy(k) {
        if (coverL) return coverL;
        if (psv.indexOf(k) >= 0) return t('rg_by_part');
        var P = svcTcp(k), U = svcLiveUdp(k);   // polCloses ile aynı port kuralı (SSH portu sunucudan, UDP svcLiveUdp)
        if (d.cloud && cpClosed(d.cloud_mode, d.cloud_tcp, d.cloud_udp, P, U)) return clName(d.cloud);
        if (d.ccport && cpClosed(ccpM(d), ccpL(d.ccp_tcp), ccpL(d.ccp_udp), P, U)) return d.ccport;
        return '';
      }
      var A = d.attacks || {};
      if (!Object.keys(A).length && gev && gev.ips) gev.ips.forEach(function (x) { var k = x.svc || svcOfReason(x.why); A[k] = (A[k] || 0) + 1; });
      // elle ban ihlal değil: aralıkta yalnız elle tekil ban varken "yukarıdaki ihlallerin hepsi kesiliyor" deniyordu (1.15.150, canlı
      // 104.207.40.0/24). Motor eklentinin elle tekil banını "other" sınıfıyla sayar; ölçüt ipWhyCell'in "elle ban"ıyla aynı (sebep
      // "csf_autogroup:" ile başlar): bir servisin bütün IP'leri elle ban ise o servis ihlal sayılmaz
      function manualOnly(k) { var L = (d.attack_ips || {})[k] || []; return k === 'manual' || (L.length > 0 && L.every(function (x) { return /^csf_autogroup:/.test(x.why || ''); })); }
      var keys = Object.keys(A).filter(function (k) { return !manualOnly(k); }), openSv = [], closedSv = [];
      keys.forEach(function (k) {
        if (k === 'other' || k === 'repeat' || k === 'scan') return;
        var by = closedBy(k);
        if (by) closedSv.push(svcLabel(k) + ' (' + by + ')'); else openSv.push(svcLabel(k));
      });
      var pw = pOf(cidr), watchH = '';
      var pev = pw ? (OWNERS[cidr] || {}).ev : null;
      if (pw && watchHeld(pKey(pw))) watchH = esc(t('rg_watch_held', dayStr(pw.since), num(Math.max(0, pw.days_left))));
      else if (pw) watchH = esc(pw.days_left > 0 ? t('rg_watch', dayStr(pw.since), num(pw.days_left)) : t('rg_watch0', dayStr(pw.since))) +
        '<div class="ag-muted" style="margin-top:3px">' + esc(watchRuleR(pw)) + '</div>';
      // kaydı olmayan eski ban / izleme: "kayıtlı ihlal yok" ihlal olmadığı sanılmasın
      var oldRec = S.ev_start && ((g && !(gev && gev.ips && gev.ips.length) && g.added && g.added < S.ev_start) ||
        (pw && !pev && (Date.parse(pw.since) / 1000) < S.ev_start));
      var full = !!coverL;
      var inAny = (d.singles || 0) + (d.temps || 0) + (d.blocks || []).length + (d.others || []).length + (d.ports || []).length + (d.own_partial || []).length > 0;
      // içinde tek IP banı yoksa "diğer servisler tek tek banlı IP'lere kapalı" demez (o IP'ler yok): öteki servisler açık
      var vtxt = full ? ['bad', t('rg_v_full', coverL)] : lay.length ? ['part', t((d.singles || 0) + (d.temps || 0) > 0 ? 'rg_v_part' : 'rg_v_part0')] : ['', t(inAny ? 'rg_v_none' : 'rg_v_none0')];
      // tam banlı aralıkta ban altında ihlal kaydı varsa "hepsi kesiliyor, yapılacak bir şey yok" denmez: kayıt tam tersini söylüyor
      // (gerçek CSF denemesinde aynı kartta alt alta çıktı)
      var ask = full ? (ubOf((S.review || []).filter(function (e) { return e.cidr === cidr; })[0]) ? t('rg_q_full_ub') : keys.length ? t('rg_q_full_att') : oldRec ? t('rg_q_noatt_old', dayStr(S.ev_start)) : t('rg_q_full')) : !keys.length ? (oldRec ? t('rg_q_noatt_old', dayStr(S.ev_start)) : t('rg_q_noatt')) : '';
      var askL = ask ? [ask] : [];
      // "aralığın geneline açık" yalnız aralığı kısmen kapatan bir katman varken anlamlı: hiç ban yokken sonuç zaten "bütün servislere
      // ulaşabilir" diyor, satır yalnız o servis açıkmış gibi okunuyordu
      if (!ask && openSv.length && lay.length) askL.push(t('rg_q_open', openSv.join(', ')));
      if (!ask && closedSv.length) askL.push(t(openSv.length ? 'rg_q_closed_p' : 'rg_q_closed', ruleText('svc', closedSv.join(', '))));
      var ctxH = rangeCtx(cidr);
      var covN = d.cover_line && !(S.groups || []).some(function (x) { return x.cidr === d.cover && x.kind !== 'ext'; }) ? denyNote(d.cover_line) : '';
      var verdictH = '<div class="ag-verdict ' + vtxt[0] + '">' + addrHtml(vtxt[1], cidr) + '</div>' +
        (covN ? '<div class="ag-muted" style="margin-top:4px">' + esc((d.cover !== cidr ? d.cover + ': ' : '') + covN) + '</div>' : '') + ctxH +
        (lay.length ? '<div class="ag-dr-sub">' + esc(t('rg_layers')) + '</div>' + lay.join('<div style="height:6px"></div>') : '');
      // Kontrol edilecekler'deki kaydı
      var rv = (S.review || []).filter(function (e) { return e.cidr === cidr; })[0], rc = rv ? rvCard(rv) : null;
      // aralıktaki IP'ler tek tabloda, her biri bir kez ve şu anki durumuyla: tekil / geçici banlar, ihlal edenler,
      // Kontrol edilecekler satırının ve banın / izlemenin dayandığı IP'ler
      var R = {}, order = [];
      function addIp(x, svc, st, left, hist) {   // hist: IP ban geçmişinden geliyor (x.t son banının zamanı)
        if (!x || !x.ip) return;
        var r = R[x.ip]; if (!r) { r = R[x.ip] = { ip: x.ip }; order.push(x.ip); }
        if (!r.svc && svc && svc !== 'other') r.svc = svc;
        if (!r.why && x.why) r.why = x.why;
        // "son ban" yalnız ban geçmişinden gelen zamanla yazılır: Kontrol edilecekler satırının IP'sinde t lfd'nin son kaydıdır (izinli /
        // yoksayılan IP hiç banlanmamış olabilir), önce o da "son ban" diye görünüyordu
        if (hist && !r.t && x.t) r.t = x.t;
        if (st && !r.st) { r.st = st; r.left = left; }
        if (x.bk && !r.bk) { r.bk = x.bk; r.full = x.full; r.al = x.al; }   // izinli / yoksayılan / sunucu IP'si (Kontrol edilecekler satırından)
      }
      (d.sgl || []).forEach(function (x) { addIp(x, x.svc, x.temp != null ? 'temp' : 'perm', x.temp != null ? leftNow(x.temp, cardAt(dr)) : null); });
      Object.keys(d.attack_ips || {}).forEach(function (k) { (d.attack_ips[k] || []).forEach(function (x) { addIp(x, k, null, null, true); }); });
      [rv, gev, pev].forEach(function (e) { ((e && e.ips) || []).forEach(function (x) { addIp(x, x.svc || svcOfReason(x.why)); }); });
      var rngs = (d.blocks || []).concat(d.others || []).filter(function (c) { return /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(c); });
      function inR(ip) { var v = ipNum(ip); return rngs.some(function (c) { var lo = ipNum(c); return v >= lo && v < lo + Math.pow(2, 32 - bitsOf(c)); }); }
      // tekil banı olmayan IP: tam kapsayan ban; izin / yoksayma (banlanmaz); kısmi kapsama (aralığın kendi kısmi banı, kiralık liste,
      // sağlayıcı ya da ülke port listesi, IP'yi kapsayan port satırı: IP kartıyla aynı); hiçbiri yoksa banlı değil
      function partOf(ip) {
        // IP'yi kapsayan port satırları tek öğe (aralık kartının "port sınırlı ban" satırı ve IP kartıyla aynı servis adları)
        var v = ipNum(ip), T = [], U = [];
        (d.ports || []).forEach(function (x) { var m = /^(\S+) (\S+) (\S+)$/.exec(x); if (!m) return; var lo2 = ipNum(m[1]), b2 = /\//.test(m[1]) ? bitsOf(m[1]) : 32;
          if (v >= lo2 && v < lo2 + Math.pow(2, 32 - b2)) { var a = m[2] === 'udp' ? U : T, p = m[3].replace(/_/g, '-'); if (a.indexOf(p) < 0) a.push(p); } });
        var tn = T.filter(function (p) { return p !== '*'; });
        return T.length || U.length ? [t('im_st_port', ruleText('svc', [tn.length || U.length ? portsName(tn.join(','), U.join(',')) : '', T.indexOf('*') >= 0 ? 'tcp *' : ''].filter(Boolean).join(', ')))] : [];
      }
      var rWide = own || !!d.ccport || !!d.cloud;     // aralığın tamamına uygulanan kısmi ban (kendi kısmi banı, sağlayıcı / ülke port listesi, kiralık liste)
      var SO = { none: 0, part: 1, rpart: 2, alw: 3, temp: 4, perm: 5, rec: 5, blk: 6, cover: 7 }, cnt = {};
      order.forEach(function (ip) { var r = R[ip], rc = (d.ipst || {})[ip];
        if (rc) {                                  // tek durum kaydı (motor obj_state): kartın hesabı yok
          var mk = stMain(rc); r.pl = []; r.st = '';
          if (rc.e === 'alw') { r.st = 'alw'; if (!r.bk) { r.bk = 'csf'; r.full = true; r.al = (rc.al || {}).src || ''; } }
          else if (rc.e === 'ban') {
            if (mk.t === 'ip') r.st = 'perm';
            else if (mk.t === 'temp' && mk.a === ip) { r.st = 'temp'; r.left = mk.end ? endLeft(mk.end) : null; }
            else if ((mk.t === 'cidr' || mk.t === 'temp') && bitsOf(mk.a) <= bits) r.st = 'cover';
            else if (mk.t === 'cidr' || mk.t === 'temp') { r.st = 'blk'; r.rt = stText(rc); }
            else if (coverL) r.st = 'cover';
            else { r.st = 'rec'; r.rt = stText(rc); }
          } else if (rc.e === 'part') { r.pl = [stText(rc)]; r.st = mk && /\//.test(mk.a) && bitsOf(mk.a) <= bits || mk && /^(cl|asn|cc)$/.test(mk.t) && rWide ? 'rpart' : 'part'; }
          else r.st = r.bk ? 'alw' : 'none';
        } else if (!r.st) { r.pl = partOf(ip); r.st = coverL ? 'cover' : inR(ip) ? 'blk' : r.bk ? 'alw' : r.pl.length ? 'part' : rWide ? 'rpart' : 'none'; }
        cnt[r.st] = (cnt[r.st] || 0) + 1; });
      order.sort(function (a, b) { var x = R[a], y = R[b]; return SO[x.st] - SO[y.st] || svcLabel(x.svc || 'other').localeCompare(svcLabel(y.svc || 'other')) || ipNum(a) - ipNum(b); });
      var MAXR = 12;
      // B6: bütün satırların durumu aynı ve özet cümlesi onu zaten söylüyorsa ("7 IP · 7 aralık banıyla kapalı") Şu an sütunu yok
      var ck = Object.keys(cnt), oneSt = ck.length === 1 && /^(cover|blk|none|rpart)$/.test(ck[0]);
      var ipRows = order.map(function (ip, i) {
        var r = R[ip];
        var st = r.st === 'temp' ? statePill('temp', r.left != null ? t('im_st_temp', dur(r.left)) : t('kind_temp'), '', 'ag-pill-xs')
          : r.st === 'perm' ? statePill('perm', t('im_st_deny'), '', 'ag-pill-xs')
          // tam izin (csf.allow, sunucu IP'si) banı etkisiz kılar; csf.ignore yalnız lfd'yi durdurur: aralığın kısmi banı ona da uygulanır
          : r.st === 'alw' ? statePill('allow', t('ab_' + abKind(r)), r.al || '', 'ag-pill-xs') +
            (!r.full ? r.pl.map(function (x) { return ' ' + statePill('part', x, '', 'ag-pill-xs'); }).join('') + (!r.pl.length && rWide ? '<div class="ag-muted">' + esc(t('rg_st_rpart')) + '</div>' : '') : '')
          : r.st === 'part' ? r.pl.map(function (x) { return statePill('part', x, '', 'ag-pill-xs'); }).join(' ')
          : r.st === 'rec' ? statePill('perm', r.rt, '', 'ag-pill-xs')
          : '<span class="' + (r.st === 'none' ? 'ag-rg-open' : 'ag-muted') + '">' + esc(r.st === 'blk' && r.rt ? r.rt : r.st === 'cover' && coverL && coverL !== cidr ? t('rg_st_cover2', coverL) : t(r.st === 'none' ? 'now_none' : 'rg_st_' + r.st)) + '</span>';
        return '<tr' + (i >= MAXR ? ' class="ag-rg-more" hidden' : '') + '><td>' + cidrLink(ip) + '</td>' + (oneSt ? '' : '<td class="ag-im-st">' + st + '</td>') +
          '<td>' + ipWhyCell(r.ip ? r : Object.assign({ ip: ip }, r), d.accts && d.accts[ip], [r.t && r.st !== 'temp' && r.st !== 'perm' ? esc(t('rg_last_ban', stamp(+r.t))) : '']) + '</td></tr>';
      }).join('');
      var lost = gev && gev.total > (gev.ips || []).length ? gev.total - gev.ips.length : 0;   // olayda listelenmeyen IP'ler
      var sumL = [t('n_ip', num(order.length + lost))].concat(['none', 'part', 'rpart', 'alw', 'temp', 'perm', 'rec', 'blk', 'cover'].filter(function (k) { return cnt[k]; }).map(function (k) {
        // kapatan aralığın kendi banı değilse adı yazılır (blok listesi, ülke, sağlayıcı, kiralık liste, daha geniş aralık): 1.15.149'dan önce
        // SPAMDROP'un kapattığı IP'ler "aralık banıyla kapalı" deniyordu
        if (k === 'cover' && coverL && coverL !== cidr) return t('rg_n_cover2', num(cnt[k]), coverL);
        return t('rg_n_' + (k === 'rec' ? 'perm' : k), num(cnt[k])); }));
      // geniş aralıkta (/24'ten geniş) tablodaki IP'lerin sağlayıcıları, IP sayısıyla (wideOwner; liste satırıyla aynı işlev). Başlık
      // aralığın sahiplerini yazar (129.121.0.0/16: "en az 2 sağlayıcı"), tablodaki 9 IP'nin hepsi tek sağlayıcıdandı (1.16.63)
      var ipo = bitsOf(cidr) < 24 && order.length ? wideOwner(cidr, order) : null;
      var ipH = (order.length ? '<div>' + esc(sumL.join(' · ')) + '</div>' : '') +
        (ipo && ipo.asn ? '<div class="ag-rg-ipo"><span class="ag-muted">' + esc(t('rg_ip_own')) + '</span> ' + ownerHtml(ipo, false, false, false, true) + '</div>' : '') +
        askL.map(function (x) { return '<div class="ag-muted" style="margin-top:3px">' + esc(x) + '</div>'; }).join('') +
        (order.length ? '<div class="ag-tscroll"><table class="ag-im-t ag-rg-ipt"><thead><tr><th>' + esc(t('col_ip')) + '</th>' + (oneSt ? '' : '<th>' + esc(t('col_now')) + '</th>') + '<th>' + esc(t('rg_c_svcwhy')) + '</th></tr></thead><tbody>' + ipRows + '</tbody></table></div>' +
          (order.length > MAXR ? '<button type="button" class="ag-link" data-dr="ipall">' + esc(t('show_all', num(order.length))) + '</button>' : '') +
          (lost ? '<div class="ag-muted">' + esc(t('and_more', num(lost))) + '</div>' : '') : '');
      // tablonun dışında kalan banlar ve kurallar (bloklar, aralık satırları, izlenen bloklar, kısmi banlar, port kuralları)
      // aralığın kendisi banlıyken kendi eski izleme kaydı (sayaç) anlamsız: listede gösterilmez
      var wat = (d.watched || []).filter(function (x) { return !((d.cover || pw) && x === cidr); });
      function lst(a) { return a.length ? ' ' + a.slice(0, 3).map(function (x) { return cidrLink(x); }).join(', ') + (a.length > 3 ? ' <span class="ag-muted">+' + num(a.length - 3) + '</span>' : '') : ''; }
      var opart = (d.own_partial || []).filter(function (x) { return x !== cidr; });
      var inH = [
        d.blocks.length ? t('rg_in_blk', num(d.blocks.length)) + lst(d.blocks) : '',
        d.others.length ? t('rg_in_oth', num(d.others.length)) + lst(d.others) : '',
        wat.length ? t('rg_in_wat', num(wat.length)) + lst(wat) : '',
        opart.length ? t('rg_in_part', num(opart.length)) : '',
        (function (pg) { return pg.length ? t('rg_in_port', num(pg.length)) + pg.map(function (g) { return '<div class="ag-muted">' + portGroupLine(g) + '</div>'; }).join('') : ''; })(portGroups(d))
      ].filter(Boolean).map(function (r) { return '<div>' + r + '</div>'; }).join('');
      // aralıktaki izinli ihlal edenler (Kontrol edilecekler'in bir satırında, tek ya da grup)
      var lo = ipNum(cidr), hi = lo + Math.pow(2, 32 - bits) - 1, aaN = 0;
      (S.review || []).forEach(function (e) { if (e === rv) return; (e.ips || []).forEach(function (x) { if (x.bk) { var v = ipNum(x.ip); if (v >= lo && v <= hi) aaN++; } }); });
      var rvH = (rc ? rc.h : '') + (aaN ? (rc ? '<div style="margin-top:3px">' : '<div>') + esc(t('rg_aa', num(aaN))) + '</div>' : '');
      // bütün işlemler tek satırda, sonucun hemen altında. TEK KAYNAK (objItems → itemMenu): aralık kartı, satırın ⋯ menüsü ve Geçmiş
      // menüsü aynı öğeleri sunar. Önce kart kendi düğmelerini kuruyordu: geçici blok banında yalnız "Kaldır" vardı (menüde Kalıcı yap ve
      // Ağı banla), izlenen blokta "İzlemeyi yeniden başlat" yoktu, kısmi banda "Banı değiştir" yoktu. Aralık sunucunun kendi
      // adresini içeriyorsa ban önerilmez (motor da reddeder)
      if (d.st && !nowRec(cidr)) NOWST[cidr] = d.st;     // eklenti dışı satırın kaydı durum çıktısında yok: kartın taze kaydı
      if (d.cover === cidr && /do not delete/i.test(d.cover_line || '')) EXT_DND[cidr] = 1;
      var acts = objItems(cidr, rv ? rv.ips : null).filter(function (x) { return !(d.self && BAN_ACT.test(x.act)); }).map(miBtn);
      // blokları birden çok sağlayıcıya ait aralıkta başlık tek sağlayıcı yazmaz (173.46.80.0/20: başlık AS212238, Sahip satırı "2 ayrı
      // sağlayıcı"); sağlayıcılar yalnız Sahip satırında
      var mixH = rangeMix(cidr);
      var oo = ownerOf(cidr), oa = mixH ? null : oo.asn ? [0, String(oo.asn)] : /^AS(\d+)/.exec(d.owner || '');
      // bölümler IP kartıyla aynı sırada (drSecs): Şu an (hüküm, işlemler, izleme) · Açık bulgular · Kapsayanlar ve kurallar (izin kaydı,
      // lfd yoksayması, sunucu IP'si) · İçindekiler (aralığın IP'leri ve içindeki banlar) · Etkisini ölç · Kim
      var bh = drSecs({
        nowC: nowChip(cidr, itemState(cidr), d.st),
        now: fact(t('l_fw'), verdictH + (acts.length ? '<div class="ag-dr-acts">' + acts.join('') + '</div>' : '')) + (watchH ? fact(t('l_pending'), watchH) : '') + (!full && lvPaths((d.lvp || {}).lv, (d.lvp || {}).pp) ? fact(t('rg_l_cnt'), lvPaths(d.lvp.lv, d.lvp.pp, true)) : ''),
        find: fact(t('s_review'), rvH),
        // 1.15.149: "doğrulanamadı" ara sonucu (wl_retry: ters DNS / ülke sorgusu cevapsız) ve lfd'nin yoksayma listeleri "İzin listesi"
        // diye basılıyordu (canlıda 103.47.145.0/24 "İzin listesi: csf.rignore" — aralık csf.rignore'da değil, DNS cevap vermemişti)
        rules: (function () {
          var rr = d.wl && d.wl_retry, ri = d.wl && !rr && wlKind(d.wl) === 'ign';
          // izni ban altında da geçen izinliler (wl_cut, 1.15.176): aralık banını engellemez; önce kart bunları gösteriyordu, karar
          // değişince "Yok" yazmasın
          return fact(t('l_wl'), (d.wl && !rr && !ri ? addrHtml(wlShort(d.wl), cidr) : d.wlp ? addrHtml(wlShort(d.wlp), cidr) + '<div class="ag-muted">' + esc(t('l_wlp_h')) + '</div>' : '<span class="ag-muted">' + t('l_none') + '</span>') +
              (rr ? '<div class="ag-muted">' + esc(t('in_wl_retry', wlShort(d.wl))) + '</div>' : '')) +
            (ri ? fact(t('l_lfdign'), addrHtml(d.wl, cidr) + '<div class="ag-muted">' + esc(t('l_lfdign_h')) + '</div>') : '');
        })() + (d.self ? fact(t('rg_self_l'), esc(t('in_self', d.self))) : ''),
        histT: t('dr_inside'), hist: fact(t('rg_ips'), ipH) + fact(t('rg_in'), inH),
        imp: impSec(cidr, !!(coverL && coverL !== cidr)),   // IP kartıyla aynı bölüm: son 24 saatte bu aralıktan gelen istekler
        // listelerle aynı biçim (bayrak · AS rozeti · kurum); sahip haritasında yoksa motorun verdiği metin, sorgulanıp yoksa "sağlayıcı yok"
        who: (d.abk ? fact('AbuseIPDB', '<div id="ag-ab-blk">' + abuseBlkHtml(d, bits) + '</div>') : '') +
          // sahip kartın başlığında (drSub; tek sahip, karışık sahip ya da "sağlayıcı yok"); burada yalnız karışık sahipli aralığın dökümü
          fact(t('l_owner'), mixH)
      });
      if (body._h !== bh) { body.innerHTML = bh; body._h = bh; }   // IP kartı gibi: değişmeyen kart yoklamada dokunulmaz
      drSync(dr, rst, cidr);                      // eylemler sayfa verisinden: kayıtla çelişiyorsa sayfa verisi yenilenir
      abQuery(d);                                // AbuseIPDB: önbellekte yoksa şimdi sorulur (kutu "sorgulanıyor" yazar)
      // başlık tek kurucudan (IP ve sağlayıcı kartıyla aynı): sahip haritasında olmayan aralıkta (/16 ve genişi) motorun sahip metni
      var sub = dr.querySelector('#ag-dr-sub');
      if (sub) sub.innerHTML = drSub('rg', cidr, d);
      if (oa) dr.querySelector('#ag-dr-bgp').innerHTML = '<a class="ag-btn ag-btn-sm" target="_blank" rel="noopener noreferrer" href="https://bgp.he.net/AS' + encodeURIComponent(oa[1]) + '">' + IC.ext + t('l_bgp') + '</a>';
    }
  }
  /* Sağlayıcı kartı (1.15.130): IP ve aralık kartıyla aynı çerçeve; her AS rozeti açar (asnB). İçerik yeni hesap değil: durum
     S.asn_banned'dan (Banlı sağlayıcılar kartı), ihlal özeti S.asn_top satırından (En çok engellenenler), ihlal eden IP'ler ve Etkisini
     ölç Sağlayıcılar sekmesindeki ayrıntının kendisi (srcDetailHtml; card: başlıktaki kapat bağlantısı yok). Kart, sayfa her
     çizildiğinde (IP listesi ya da ölçüm gelince) kendi gövdesini değiştiyse yeniler. */
  function asnCardBody(a) {
    var n = a.replace(/^AS/i, ''), b = (S.asn_banned || []).filter(function (x) { return String(x.asn) === n; })[0];
    var top = (S.asn_top || []).filter(function (x) { return String(x.asn) === n; })[0], info = asnOf(a);   // başlıkla aynı ad (drSub)
    var isAll = !!(b && b.how === 'all'), banned = !!(b && b.how !== 'cloud');
    var st = b ? (b.how === 'cloud' ? statePill('part', t('asc_cl', clName(b.src || '')), t('asc_cl_h'))
        : statePill(isAll ? 'perm' : 'part', t('lv_asn_s', cpText(b.how, b.tcp, b.udp)), t('asc_ban_h')) + (b.n ? ' <span class="ag-muted">· ' + esc(t('pv_set_n', num(b.n))) + '</span>' : ''))
      : statePill('none', t('asc_none'), t('asc_none_h'));
    var sum = '';
    if (top) {
      var L = [];
      if (top.singles) L.push(t('p_t2', num(top.singles)));
      if (top.groups) L.push(t('p_g2', num(top.groups)));
      // servis dağılımı burada yok: aşağıdaki "İhlal eden IP'ler" özetinde bir kez (1.15.150, canlı AS9121: iki döküm farklı sayıyordu —
      // ban başına "posta okuma 5, tekrar ban 5", IP başına "tekrar banlanan 9, posta okuma 2")
      sum = esc(L.join(', ')) + (top.last > 0 ? ' <span class="ag-muted">· ' + esc(t('p_last2', rel(top.last))) + '</span>' : '');
    }
    var acts = '<div class="ag-dr-acts">' + asnItems(n, info.name).map(function (x) { return miBtn(x); }).join('') + '</div>';
    var PE = ltPage('asnev:' + n, asnEvs(n), 'card'), pseen = {};
    var hev = PE.shown.length ? fact(t('asc_hist'), PE.shown.map(function (e, i) { return evRowHtml(e, 'aev' + i, { seen: pseen }); }).join('') + PE.pager) : '';
    var cpol = asnPol(a);      // uygulanan kural (banlı değilse eklenince geçerli olacak)
    var ctx = { cl: true, banned: banned, card: true, state: banned ? ucf(t('lv_asn_s', clPolText(cpol))) + '.' : t('sd_st_new'), pol: cpol,
      srcState: function (k) { return !banned ? t('sd_s_none') : polCloses(cpol, k) ? t('sd_s_asn') : svcKnown(k) ? t('sd_s_asn_open', svcLabel(k)) : t('sd_s_asn_in'); } };
    // bölümler IP ve aralık kartıyla aynı sırada (drSecs): Şu an (sağlayıcı banı, işlem) · Geçmiş (ihlal özeti ve ihlal eden IP'ler) ·
    // Etkisini ölç (kendi bölümü; önce "İhlal eden IP'ler ve etkisi" başlığının altında tablonun dibindeydi). Kim yok: ad ve ülke kart
    // başlığında (aralık kartı da başlıkta sahip varken Sahip satırı çizmez)
    return drSecs({
      nowC: asnNow(n),     // listelerdeki sağlayıcı "Şu an"ı ile aynı çip (1.16.55: IP ve aralık kartıyla birlikte)
      now: fact(t('l_fw'), st + acts),
      hist: (sum ? fact(t('asc_viol'), sum) : '') + hev + fact(t('asc_ips'), srcDetailHtml(a, a, ctx)),
      imp: '<div class="ag-dr-sec">' + esc(t('pv_imp')) + '</div><div class="ag-dr-imp">' + srcImpBody(a, a, ctx) + '</div>'
    });
  }
  function openAsn(a, nm) {
    a = 'AS' + String(a || '').replace(/^AS/i, '');
    if (nm) ASN_SEEN[a] = nm;   // kartın kendi içinden yeniden açılışta (drAct reopen) ad kaybolmasın
    var scrim = document.createElement('div'); scrim.className = 'ag-scrim';
    var dr = document.createElement('aside'); dr.className = 'ag-drawer ag-app'; dr.style.cssText = 'margin:0;padding:0;min-height:0;background:#fff';
    var dOpener = focusSel(document.activeElement);
    dr.setAttribute('role', 'dialog'); dr.setAttribute('aria-modal', 'true'); dr.setAttribute('aria-label', a); dr.setAttribute('data-asncard', a);
    // başlık tek kurucudan (drSub; IP ve aralık kartıyla aynı). Kopyala da öteki kartlar gibi (AS numarası CSF'in CC_DENY listesine yazılır)
    dr.innerHTML = '<div class="ag-drawer-h"><div><h3>' + esc(a) + '</h3><div class="ag-sub" id="ag-dr-sub">' + drSub('asn', a, { nm: nm }) + '</div></div>' +
      '<button class="ag-x" data-dr="x" aria-label="' + esc(t('close')) + '">' + IC.x + '</button></div>' +
      '<div class="ag-drawer-b" id="ag-dr-b"></div>' +
      '<div class="ag-drawer-f"><a class="ag-btn ag-btn-sm" target="_blank" rel="noopener noreferrer" href="https://bgp.he.net/' + encodeURIComponent(a) + '">' + IC.ext + t('l_bgp') + '</a>' +
      '<button class="ag-btn ag-btn-sm ag-btn-ghost" data-act="tab" data-tab="prov">' + esc(t('pv_open_tab')) + '</button>' +
      '<button class="ag-btn ag-btn-sm ag-btn-ghost" data-dr="copy">' + IC.copy + t('l_copy') + '</button></div>';
    document.body.appendChild(scrim); document.body.appendChild(dr);
    trap(dr); setTimeout(function () { var x = dr.querySelector('[data-dr="x"]'); if (x) x.focus(); }, 30);
    function close() {
      scrim.remove(); dr.remove(); var i = layerStack.indexOf(close); if (i >= 0) layerStack.splice(i, 1);
      if (!layerStack.length) refocus(dOpener);
    }
    layerStack.push(close);
    scrim.addEventListener('click', close);
    dr.addEventListener('click', function (ev) {
      var x = ev.target.closest('[data-act]');
      // kartın kendi içindeki ölçüm / liste düğmeleri kartı kapatmaz; ötekiler (sekmeye git, ban penceresi) drAct gibi
      if (x && /^(asnimpact|impcancel|imsv|lpage|lsort)$/.test(x.getAttribute('data-act'))) { ev.preventDefault(); ACTIONS[x.getAttribute('data-act')](x); return; }
      if (drAct(ev, close, function () { openAsn(a); })) return;
      var b = ev.target.closest('[data-dr]'), ipEl = ev.target.closest('[data-ip]');
      if (ipEl && !b) { close(); openDrawer(ipEl.getAttribute('data-ip')); return; }
      if (b && b.getAttribute('data-dr') === 'x') close();
      if (b && b.getAttribute('data-dr') === 'copy' && navigator.clipboard) navigator.clipboard.writeText(a).then(function () { toast(t('t_copied'), 'ok'); });
    });
    loadSrcIps(a);
    dr._draw = function () {
      var body = dr.querySelector('#ag-dr-b'), sub = dr.querySelector('#ag-dr-sub'); if (!body) return;
      var h = asnCardBody(a); if (body._h !== h) { body.innerHTML = h; body._h = h; }
      dr._t = S_AT;   // kartın bütün verisi sayfanınki: verinin yaşı sayfa verisinin yaşıdır (eskiyken eylemler waitFresh ile bekler)
      var s = drSub('asn', a, { nm: nm }); if (sub && sub._h !== s) { sub.innerHTML = s; sub._h = s; }   // durum yenilenince ad gelebilir
    };
    dr._d = 1; dr._draw();
  }
  // adres bağlantısının tek biçimi: tıklanan ne yazıyorsa o açılır (IP → IP kartı, aralık → aralık kartı; openDrawer yönlendirir).
  // Önce aralık yazan bağlantıların data-ip'si aralığın ilk IP'siydi: ana sayfa metne bakıp aralığı açıyordu, kartların içindeki
  // işleyiciler data-ip'yi açıyordu (aynı öğe yere göre başka kart açıyordu)
  // aralığın sahibi bilinen blokları birden çok sağlayıcıya aitse (geniş duyurulan aralık, ör. bir /20'nin içinde iki ayrı ASN'in
  // /24'leri) Sahip bölümü bunu yazar: başlıktaki ve satırdaki tek sahip aralığın ilk bloğununkidir
  // aralığın bloklarının sağlayıcıları (sahip haritasından); ikiden çoksa aralık tek sağlayıcıya ait değil
  // aralığın içindeki sahibi bilinen blokların sağlayıcıları, her sağlayıcı bir kez (sahip haritasından): [{asn, cc, name, label, pfx}]
  // ve aralığın içinde duyurulan aralığı kendisi olan blok var mı (an). /24 ve dar aralıkta bloğun kendi sahibi
  function rgOwners(cidr) {
    var b = bitsOf(cidr), L = [], seen = {}, an = false, known = false;
    function add(o) { if (!o || !o.asn) return; known = true; if (o.pfx === cidr) an = true; if (!seen[o.asn]) { seen[o.asn] = 1; L.push(o); } }
    if (b >= 24) add(ownerOf(cidr));
    else {
      var lo = ipNum(cidr), hi = lo + Math.pow(2, 32 - b) - 1;
      Object.keys(S.owners || {}).forEach(function (k) {
        var v = ipNum(k + '.0'), o = S.owners[k];
        if (v >= lo && v <= hi && o && o[0] && o[0] !== '-') add({ asn: o[0], cc: asnCc(o[0], o[1]), name: ownName(o[2] || ''), label: 'AS' + o[0] + ' ' + (o[2] || ''), pfx: o[3] || '' });
      });
    }
    return { L: L, an: an, known: known };
  }
  function rangeOwners(cidr) { return bitsOf(cidr) < 24 ? rgOwners(cidr).L.map(function (o) { return 'AS' + o.asn + ' ' + shortName(o.name); }) : []; }
  function rangeMix(cidr) {
    var L = rangeOwners(cidr);
    return L.length > 1 ? addrHtml(t('rg_own_mix', num(L.length), L.join(', '))) : '';
  }
  /* KART BAŞLIĞI TEK KURUCU (1.16.19): IP kartı, aralık kartı (her birim türü) ve sağlayıcı kartı başlığın alt satırını bu işlevle kurar —
     tür ve büyüklük · ülke (bayrak + ad) · AS rozeti · sağlayıcının adı; blokları birden çok sağlayıcıya ait aralıkta ortak ülke + "N ayrı
     sağlayıcı" + her birinin AS rozeti; sorgulanıp sağlayıcı çıkmadıysa "sağlayıcı yok". Önce her kart kendi başlığını kuruyordu: sağlayıcı
     kartında ad yalnız tıklanan rozetin taşıdığı addan geliyordu (metin bağlantısından açılınca yoktu) ve ayraçlar satır sonunda tek kalıyordu,
     karışık sahipli aralığın başlığı boştu, IP kartı "sağlayıcı yok"u hiç söylemiyordu, /25–/31 dar aralık "Duyurulan aralık" yazıyordu,
     /17–/23 ve /8–/15 aralıklarda adres sayısı yoktu. kind: 'ip' | 'rg' | 'asn'; d: kartın sorgu verisi (yoksa {}) */
  function rgKind(c) {
    var b = bitsOf(c), n = num(Math.pow(2, 32 - b)), ro;
    if (b === 24) return t('rg_k24');
    if (b === 16) return t('rg_k16');
    if (widLv(c)) return t('rg_kw', '/' + b, n);
    // duyurulan aralık yalnız gerçekten öyleyse (içindeki bilinen blokların duyurulan aralığı bu aralığın kendisi); dar aralık hiç değil.
    // İçinde sahibi bilinen blok yoksa eski söz kalır (birim türü uLv de 'pfx' der)
    ro = b > 24 ? null : rgOwners(c);
    return t(b > 24 || (ro.known && !ro.an) ? 'rg_kn' : 'rg_kp', '/' + b, n);
  }
  function asnOf(a, nm) {   // sağlayıcının adı ve ülkesi: sahip haritası, yoksa verilen ad, açılış adı, En çok engellenenler, Banlı sağlayıcılar
    var n = String(a || '').replace(/^AS/i, ''), f = function (L) { return (L || []).filter(function (x) { return String(x.asn) === n; })[0] || {}; };
    var top = f(S.asn_top), b = f(S.asn_banned), i = asnInfo(n, nm || top.name || b.name || '');
    return { name: i.name || '', cc: asnCc(n, top.cc) };
  }
  // IP'NİN SAĞLAYICISI — TEK ÖNCELİK (1.16.68): kartın sorgusu (en taze: motor o an sordu), yoksa sahip haritası. Kart başlığı, Sağlayıcı
  // satırı ve sağlayıcı eylemleri bunu okur; önce başlık haritaya, satır sorguya bakıyordu (harita eskiyken iki ayrı AS görünebiliyordu)
  function ipOwner(ip, d) {
    d = d || {};
    if (d.asn) return { asn: d.asn, cc: d.cc, name: ownName(d.asname), label: 'AS' + d.asn + ' ' + (d.asname || '') };
    return ownerOf(ip + '/32');
  }
  function drSub(kind, c, d) {
    d = d || {};
    var k = '', o = {}, mix = [], h = '';
    if (kind === 'asn') { var ai = asnOf(c, d.nm); k = t('asc_kind'); o = { me: 1, cc: ai.cc, name: ai.name }; }
    else if (kind === 'ip') {
      o = ipOwner(c, d);
      if (!o.asn && !o.none && d.cc) o = { cc: d.cc };   // sahibi bilinmiyor, ülkesi biliniyor
    } else {
      k = rgKind(c);
      var ro = rgOwners(c);
      if (ro.L.length > 1) mix = ro.L;
      else {
        o = ownerOf(c);
        var tx = ownOfText(d.owner);   // sahip haritasında olmayan aralık (/16 ve genişi): motorun sahip metni
        if (!o.asn && tx.asn) o = Object.assign({ cc: '', name: '', label: d.owner }, tx);
        else if (!o.asn && !o.none && d.owner) o = { txt: shortOwner(d.owner) };
      }
    }
    if (mix.length) {
      var ccs = mix.map(function (x) { return x.cc; }).filter(function (x, i, A) { return x && A.indexOf(x) === i; });
      h = (ccs.length === 1 && mix.every(function (x) { return x.cc; }) ? ccTag(ccs[0]) : '') +
        '<span class="ag-org" title="' + esc(rangeOwners(c).join(', ')) + '">' + esc(t('rg_mix_s', num(mix.length))) + '</span>' +
        mix.slice(0, 3).map(function (x) { return asnB(x.asn, x.label); }).join('') + (mix.length > 3 ? '<span class="ag-muted">+' + num(mix.length - 3) + '</span>' : '');
    } else if (o.me) h = (o.cc ? ccTag(o.cc) : '') + (o.name ? '<span class="ag-org" title="' + esc(o.name) + '">' + esc(shortName(o.name)) + '</span>' : '');
    else if (o.asn) h = ownerHtml(o, null, false, false, true);
    else if (o.none) h = ownNone(o);
    else if (o.cc) h = ccTag(o.cc);
    else if (o.txt) h = '<span class="ag-org">' + esc(o.txt) + '</span>';
    return esc(k) + (h ? '<span class="ag-own-s">' + h + '</span>' : '');
  }
  // IPv6 aralığı da bağlantı (V6b-4, 1.19.11): aralık kartını açar (openDrawer → openRange6); önce kartı yoktu, düz yazılıyordu
  function cidrLink(c) { return '<span class="ag-cidr" data-ip="' + esc(c) + '">' + esc(c) + '</span>'; }
  // metin içindeki her IP / aralık tıklanır (kart açar); "self" (bulunulan kartın / pencerenin kendi adresi) bağlantı olmaz, işaretlenir.
  // Düz yazı adres bırakan yeni bir metin bu işlevden geçer (ekran taraması K1 düz adresi yakalar).
  function addrHtml(s, self) {
    var sf = String(self || '').replace(/\/32$/, '');
    return esc(s).replace(/\b(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?\b/g, function (a) {
      return a.replace(/\/32$/, '') === sf ? '<span class="ag-addr-self">' + a + '</span>' : cidrLink(a);
    }).replace(/\b(AS\d{3,}),(?=AS\d{3,}\b)/g, '$1, ')   // boşluksuz kod listesi (olay kaydı "AS1,AS2,…"): satır kodun ortasından bölünüyordu
      .replace(/\bAS(\d{3,})\b/g, function (a, n) {   // metindeki sağlayıcı (A1): rozetle aynı yere, sağlayıcı kartına açılır
      return a === sf ? a : '<span class="ag-asn-x" role="button" tabindex="0" data-act="asncard" data-v="' + a + '" title="' + esc(t('asc_open')) + '">' + a + '</span>';
    });
  }
  // aralığın "IP kartı" için temsilci IP: kayıtlı ilk ihlal eden IP, yoksa tek IP'nin kendisi, yoksa aralığın .1'i (10 kopya vardı)
  function firstIp(c, ips) {
    if (ips && ips[0] && ips[0].ip) return ips[0].ip;
    c = String(c || ''); return /\//.test(c) && !/\/32$/.test(c) ? c.replace(/\/\d+$/, '').replace(/\.0$/, '.1') : c.replace(/\/32$/, '');
  }
  function pfxOf(ip) { return ip.split('.').slice(0, 3).join('.'); }
  function svcExclude(target, svc) {   // IP ya da aralık izinli servis listelerinden hariç tutulur; banları çalışmaya başlar
    var cur = String(((S && S.prov && S.prov.svc) || {}).except || '').split(/\s+/).filter(Boolean);
    if (cur.indexOf(target) >= 0) { toast(t('t_exc_ok', target), 'ok'); return Promise.resolve(true); }
    return modal({ icon: 'ban', tone: 'warn', title: esc(t('m_exc_t', target)), html: '<p>' + esc(/\//.test(target) ? t('m_exc_b_r', svc || '?', num(Math.pow(2, 32 - (+target.split('/')[1] || 32)))) : t('m_exc_b', svc || '?')) + '</p>', okText: t('dr_exc_btn'), okClass: 'ag-btn-danger' }).then(function (m) {
      if (!m.ok) return false;
      cur.push(target);
      // yalnız SVC_EXCEPT: csf.conf değişmez (services-allow farkı izin kümesine uygular)
      workStart(t('pv_applying'), t('w_prov0')); STALE = 'work'; busy = true; render();
      return api('config_set', { 'v[SVC_EXCEPT]': cur.join(' ') }).then(function (r) {
        if (!r.ok) { busy = false; STALE = false; toast(tErr(r.message || r.error || '?'), 'bad'); render(); return false; }
        return api('prov_apply').then(function (x) {
          busy = false; STALE = false; CFG = null;
          toast(x && x.ok ? t('t_exc_ok', target) : tErr((x && (x.message || x.error)) || '?'), x && x.ok ? 'ok' : 'bad');
          STALE = true; STALE_T = Date.now(); render();                 // doAction gibi: sonuç hemen, durum arkada (kart kendi sorgusuyla hemen yenilenir)
          refresh().then(refreshStates, refreshStates);
          return !!(x && x.ok);
        }, function () { busy = false; STALE = false; CFG = null; refresh(); return false; });   // istek düşerse panel "çalışıyor"da kalmasın
      });
    });
  }

  /* ── Olay bağlama (tek dinleyici) ──────────────────────────────── */
  var NOHOVER = window.matchMedia && window.matchMedia('(hover: none)').matches;
  $app.addEventListener('click', function (ev) {
    var act = ev.target.closest('[data-act]'), ipEl = ev.target.closest('[data-ip]');
    LAST_CLICK = act || ipEl || ev.target;   // yeniden çizimde konum bu öğeye göre tutulur (C4)
    // dokunmatik ekranda ipucu (title) hiç görünmez: eylemsiz bir rozete / kısaltmaya dokununca açıklaması bildirimde
    if (NOHOVER && !act && !ipEl && !ev.target.closest('a,button,input,select,textarea,label,summary')) {
      var tip = ev.target.closest('[title]');
      if (tip && tip.getAttribute('title')) { toast(tip.getAttribute('title'), 'ok'); return; }
    }
    // Açık menü, menüyü açıp kapatan düğme dışındaki her tıklamada kapanır — işlemden ÖNCE,
    // yoksa açılan onay penceresinin arkasında (ve pencere kapanınca da) menü açık kalıyordu.
    if (UI.menu && !(act && act.getAttribute('data-act') === 'menu')) {
      UI.menu = null; render();
      if (!act && !(ipEl && ipEl.getAttribute('data-ip'))) return;
    }
    if (ipEl && ipEl.getAttribute('data-ip')) {
      ev.preventDefault();
      openDrawer(ipEl.getAttribute('data-ip'));   // aralık ise openDrawer aralık kartını açar
      return;
    }
    var el = act;
    if (!el || el.disabled) return;
    var fn = ACTIONS[el.getAttribute('data-act')];
    if (fn && waitFresh(el.getAttribute('data-act'))) { ev.preventDefault(); return; }
    if (fn) { ev.preventDefault(); fn(el); }
  });
  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape' && UI.menu && !layerStack.length) {
      var mk = UI.menu; UI.menu = null; render();
      refocus('[data-act="menu"][data-key="' + CSS.escape(mk) + '"]');
      return;
    }
    var tg = ev.target;
    if (ev.key === 'Enter' && tg.id === 'ag-asn-add') { ev.preventDefault(); ACTIONS.asnaddin(); return; }   // Sağlayıcılar: AS numarası kutusu
    if ((ev.key === 'ArrowDown' || ev.key === 'ArrowUp') && tg.closest && tg.closest('.ag-menu')) {
      var items = Array.prototype.slice.call(tg.closest('.ag-menu').querySelectorAll('.ag-menu-i')), ix = items.indexOf(tg);
      if (items.length) { ev.preventDefault(); items[(ix + (ev.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length].focus(); }
      return;
    }
    if ((ev.key === 'Enter' || ev.key === ' ') && tg.matches && tg.matches('[data-ip]:not(button):not(a), .ag-ev.clickable') && $app.contains(tg)) {
      ev.preventDefault(); tg.click();
    }
  });
  $app.addEventListener('submit', function (ev) {
    if (ev.target.id === 'ag-lk') { ev.preventDefault(); openDrawer((document.getElementById('ag-lk-ip').value || '').trim()); }
  });
  $app.addEventListener('input', function (ev) {
    var ck = ev.target.getAttribute && ev.target.getAttribute('data-cfg');
    var srow = ev.target.closest && ev.target.closest('.ag-urled-r[data-src]');
    if (srow && ev.target.getAttribute('data-f') && CFG) {   // kaynağın adresi, süzgeci ya da deseni: ayar satırı bu üçünden yeniden kurulur
      var sp = srow.getAttribute('data-src').split('|'), skind = sp[0], sb = sp[1] === 'b', snm = sp.slice(2).join('|');
      var fv = function (f) { var x = srow.querySelector('[data-f="' + f + '"]'); return x ? x.value.trim() : ''; };
      var su = fv('u'), sf = fltEnc(fv('f')), sl = fv('l');
      srow.querySelector('[data-f="f"]').classList.toggle('bad', sf === null);
      if (sf === null) { refreshSaveBar(); return; }
      if (sb) {                      // hazır kaynak: varsayılandan ayrılan alanlar *_URLS'e ("ad|adres[|süzgeç[|desen]]"; "-" = yok)
        var dk = skind === 'cl' ? 'CLOUD_URLS' : 'SVC_URLS', def = srow.getAttribute('data-def'), fd = srow.getAttribute('data-fdef') || '', ld = srow.getAttribute('data-ldef') || '';
        var L0 = String(cv(dk) || '').split(/\s+/).filter(function (e) { return e && e.indexOf(snm + '|') !== 0; });
        su = su || def;
        if (su !== def || sf !== fd || sl !== ld) L0.push(snm + '|' + su + (sf !== fd || sl !== ld ? '|' + (sf || '-') + (sl !== ld ? '|' + (sl || '-') : '') : ''));
        DRAFT[dk] = L0.join(' ');
      } else {                       // kendi kaynağınız: *_EXTRA'da yalnız o satır
        var xk = skind === 'cl' ? 'CLOUD_EXTRA' : 'SVC_EXTRA';
        DRAFT[xk] = String(cv(xk) || '').split(/\s+/).filter(Boolean).map(function (e) {
          return e.slice(0, e.indexOf('|')) === snm ? snm + '|' + su + (sf || sl ? '|' + (sf || '-') : '') + (sl ? '|' + sl : '') : e; }).join(' ');
      }
      refreshSaveBar(); return;
    }
    if (ck && CFG) { DRAFT[ck] = ck === 'SVC_EXTRA' || ck === 'CLOUD_EXTRA' || ck === 'SVC_EXCEPT' ? ev.target.value.split(/\s+/).filter(Boolean).join(' ') : ev.target.value.trim(); refreshSaveBar(); return; }
    if (ev.target.id === 'ag-lk-ip') { UI.lk = ev.target.value; return; }
    // ortak liste araçları (ltSearch / ltSel): yalnız listenin gövdesi ve sayısı yeniden çizilir, kutu odağını kaybetmez
    var lid = ev.target.getAttribute && ev.target.getAttribute('data-l');
    if (lid === 'ev') { LS('ev').q = ev.target.value; evSearch(); return; }   // Geçmiş: motor bütün olay kaydında arar
    if (lid && /(^| )ag-l(q|sel)( |$)/.test(ev.target.className)) {
      var lst = LS(lid);
      if (/ag-lsel/.test(ev.target.className)) { var sv = String(ev.target.value).split(':'); lst.s = sv[0]; lst.d = +sv[1] || 1; }   // dar ekran: başlık gizli
      else lst.q = ev.target.value;
      lst.p = 0;
      var lb = document.getElementById('ag-lb-' + lid); if (lb && LT_BODY[lid]) lb.innerHTML = LT_BODY[lid](); else { if (lid === 'cev') UI.cp = 0; render(); return; }
      var lc = document.getElementById('ag-lc-' + lid); if (lc && LT_CNT[lid]) lc.textContent = LT_CNT[lid]();
    }
  });

  /* ── Öğenin bugünkü durumu (Geçmiş satırındaki not ve eylemler buna göre; kayıt eski olsa da eylem güncel) ── */
  // csf.deny satırının yorumu (neden / kim) ve CSF'in eklediği tarih: eklenti dışı satırda kartın bildiği tek şey bu (1.16.55)
  function denyNote(line) {
    var m = /#\s*(.+)$/.exec(line || ''); if (!m) return '';
    var c = m[1].trim(), d = '', dm = /\s*-\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+(\d{4})\s*$/.exec(c);
    if (dm) { var ep = Date.parse(dm[1] + ' ' + dm[2] + ', ' + dm[4] + ' ' + dm[3]) / 1000; c = c.slice(0, dm.index).trim(); if (ep > 0) d = t('rg_added', dayStr(ep), rel(ep)); }
    return [c ? t('deny_cmt', c) : '', d].filter(Boolean).join(' · ');
  }
  function rawLine(x) { return x ? '<details class="ag-raw"><summary>' + esc(t('raw_line')) + '</summary><div class="ag-mono">' + esc(x).replace(/\n/g, '<br>') + '</div></details>' : ''; }
  function asnNoData(w) {       // CSF sağlayıcının adres setini henüz doldurmadıysa kural etkisiz olabilir
    var x = (((S.prov || {}).asn || {}).sets || []).filter(function (z) { return z.a === w; })[0];
    return x && x.n === 0 ? '<div class="ag-warn-t">' + esc(t('pv_card_nodata')) + '</div>' : '';
  }
  // IP kartının en üstünde: sonuçta bu IP erişebilir mi, neyle engelli (birden çok kural varken hangisi geçerli)
  // izin kaydının kısa adı: "izinli servis openai-gptbot (74.7.241.0/25)", yoksa dosya ve kayıt ("csf.allow: 203.0.113.5");
  // tam yol (csf.allow → csf_autogroup.services.allow …) ipucunda ve IP kartının Beyaz liste bölümünde
  // İzinli / yoksayılan saldırgan türü: b = ban işlemiyor, i = lfd yoksaydı (tam izin), y = yoksayılıyor, s = sunucunun kendi IP'si.
  // En dış kapsamda: Kontrol edilecekler satırı, IP listesi, IP kartı ve olay etiketi aynı işlevi kullanır.
  function abKind(x) { return x.bk === 'i' ? (x.full === 2 ? 's' : x.full ? 'i' : 'y') : 'b'; }
  // izin kaydının okunur hâli — TEK YER, bütün kayıtlarla (1.16.62). Motor birden çok kaydı " · " ile birleştirir; önce yalnız ilki
  // çevriliyordu (ban penceresi iki izinli adresten birini yazıyordu) ve aralık kartı metni hiç çevirmeden basıyordu
  // ("csf.allow → csf_autogroup.services.allow (monitoring360): …" — pencere aynı kayda "izinli servis 360 Monitoring" diyordu)
  function wlShort(wl) {
    return String(wl || '').split(' · ').map(function (x) {
      var wm = /services\.allow \(([^)]+)\): ([0-9.\/]+)/.exec(x);
      return wm ? t('v_wl_svc', svName(wm[1]), wm[2]) : x.replace(/ → [^:]*/, '');
    }).join(' · ');
  }
  function verdict(d, mb) {
    var cv0 = d.covers || [], full = '', part = [];
    if (d.self) return '<div class="ag-verdict ok">' + esc(t('v_self')) + '</div>';   // kendi adresi: izin değil, banlanamaz
    // csf.ignore / GLOBAL_IGNORE yalnız lfd'nin banlamasını engeller; tek port açan allow satırı yalnız o portu açar
    var wlLfd = lfdIgn(d)[0] || '', wlPort = d.wl && /\((tcp|udp) (in|out) /.test(d.wl);
    // sonuçta yalnız kaynağın adı (csf.allow, csf.ignore, izinli servisin adı); kaydın kendisi (IP, yorum) Beyaz liste bölümünde, bir kez
    var wsv = (/services\.allow \(([^)]+)\)/.exec(d.wl || '') || [])[1];
    // kaynak adı "ad: adres (yorum)" ayracından kesilir: ilk ":"de kesmek "csf.allow (tcp in d=1:65535)"i "csf.allow (tcp in d=1" yapıyordu
    // (1.15.149, canlıda 95.14.230.11)
    var wsrc = wsv ? t('v_wl_svc', svName(wsv), '').replace(/ \(\)$/, '') : String(d.wl || '').replace(/: .*$/, '').replace(/ → .*$/, '');
    // hüküm tek durum kaydından (motor obj_state; Etkisini ölç, aralık kartı, kaynak ayrıntısı aynı kayıt). Önce kart kendisi karar
    // veriyordu: kiralık listenin her şey kipini kısmi, süreli aralık banını kapsayan saymıyordu, Imunify kara listesini görmüyordu
    var st = d.st || { e: 'none', k: [] }, mk = stMain(st);
    if (st.e === 'alw') {
      // izinli IP'yi kapsayan ban işlemez (CSF izin listesini önce uygular; blok listesi zinciri de ALLOWIN'den sonra — ölçüldü)
      var banned = (st.k || []).some(function (k) { return k.m === 'all' || k.own; });
      var sm = /services\.allow \(([^)]+)\)/.exec(d.wl || ''), how = '';
      if (banned) how = sm ? '<div class="ag-verdict-a"><button class="ag-btn ag-btn-sm ag-btn-danger" data-dr="svcexc" data-n="' + esc(sm[1]) + '" title="' + esc(t('dr_exc_h')) + '">' + esc(t('dr_exc_btn')) + '</button>' +
          '<span class="ag-muted">' + esc(t('dr_exc_h')) + '</span></div>' : '<div class="ag-muted">' + esc(t('dr_wl_csfallow')) + '</div>';
      // kısa ad: "izinli servis openai-gptbot (74.7.241.0/25)" ya da "csf.allow"; tam yol aşağıdaki Beyaz liste bölümünde
      // yalnız gelen yönde izin (wfin) "bütün banların önüne geçer" demez: alttaki not iki yönlü banı aşmadığını söylüyordu (çelişki)
      return '<div class="ag-verdict ok">' + esc(t(d.wfin ? 'v_allow_i' : 'v_allow', wsrc)) + (banned ? ' ' + esc(t('v_allow_ban')) : '') + '</div>' + (d.wfin ? '<div class="ag-muted">' + esc(t('v_allow_in')) + '</div>' : '') + how;
    }
    var wn = (wlLfd ? '<div class="ag-muted">' + esc(t('v_wl_lfd', wlLfd.replace(/: .*$/, '').replace(/ → .*$/, ''))) + '</div>' : '') + (!wlPort ? '' : '<div class="ag-muted">' + esc(t({ in_x: 'v_wl_port_in', out: 'v_wl_port_out' }[d.wle] || 'v_wl_port', wlShort(d.wl))) + '</div>');
    if (st.e === 'ban') {
      // en geniş tam kapatan: aralık banı (süreli dahil) en geniş olanı; yoksa sırayla (stMain)
      var wide = (st.k || []).filter(function (k) { return k.m === 'all' && /\//.test(k.a) && (k.t === 'cidr' || k.t === 'temp'); }).sort(function (a, b) { return bitsOf(a.a) - bitsOf(b.a); })[0];
      var geo = (st.k || []).filter(function (k) { return k.m === 'all' && (k.t === 'cc' || k.t === 'asn'); })[0];
      var b = geo || wide || mk;
      full = b.t === 'ip' ? t('v_single') : b.t === 'temp' && b.a === d.ip ? t('v_temp') : stName(b);
    }
    if (full) return '<div class="ag-verdict bad">' + addrHtml(t('v_block', full), d.ip) + '</div>' + wn;
    cv0.forEach(function (c) {
      if (c.kind === 'port' && c.own) part.push(ruleText('svc', svcNames(c.svc, partX(c)) || c.ports) + ' (' + c.cidr + ')');
      if (c.kind === 'ccport') part.push(cpText(c.exc ? 'exc' : 'svc', c.tcp, c.udp) + ' (' + covName(c) + ')');
      if (c.kind === 'cloud') part.push(cpText(c.mode, c.tcp, c.udp) + ' (' + covName(c) + ')');
    });
    portCovGroups(cv0).forEach(function (g) { part.push(ruleText('svc', g.name) + ' (' + g.c.cidr + ')'); });   // eklentinin olmayan port satırları adres başına bir kez
    // kayıtta olup covers'ta olmayan kısmi kapatanlar: portlu geçici satır, Imunify gri listesi
    (st.k || []).forEach(function (k) { if (k.m === 'ports' && (k.t === 'temp' || k.t === 'imu')) part.push(stText({ e: 'part', k: [k] })); });
    if (st.e === 'part' && !part.length) part.push(stText(st));
    return (st.e === 'part' && part.length ? '<div class="ag-verdict part">' + addrHtml(t('v_part', part.join(' · ')), d.ip) + '</div>' : '<div class="ag-verdict">' + esc(t('v_none')) + '</div>') + wn;
  }
  // IP'yi kapsayan en geniş tam ban: /bit; ülke/ASN banı 0 (her şeyi kapsar), yoksa 99. Kısmi banlar (kind port) sayılmaz.
  function coverBits(d) {
    var mb = 99, st = d.st;
    if (!st) return mb;
    (st.k || []).forEach(function (k) {
      if (k.m !== 'all') return;
      if ((k.t === 'cidr' || k.t === 'temp') && /\//.test(k.a)) mb = Math.min(mb, bitsOf(k.a));   // süreli aralık banı da kapsar
      // ülke/ASN banı bloğu kesin kapsar; ağı (/16) yalnız duyurulan önek bütün ağı içeriyorsa
      else if (k.t === 'cc' || k.t === 'asn') mb = Math.min(mb, d.pfx && bitsOf(d.pfx) <= 16 ? 0 : 24);
    });
    return mb;
  }
  /* IP kartının ban düğmeleri tek yerde: { ip: IP'yi banla / Banı kaldır, b24, pfx, b16 } (her biri ilgili satırda). mb = coverBits():
     kapsayan tam ban hangi düzeydeyse ondan dar düzeylerin düğmesi yok; ülke / sağlayıcı "her şey" banı (mb ≤ 16) hepsini kapatır.
     drActs: düğmelerin hepsi birlikte (durum tablosu testi her ban durumunda kartın ne sunduğunu buradan okur) */
  function ipCardBtns(ip, mb, d) {
    d = d || {};
    var o = { ip: '', b24: '', pfx: '', b16: '', wid: '' }, ap = d.pfx, pb = ap ? bitsOf(ap) : 0;
    if (d.self) return o;
    var own = ipOwnBan(ip, d);
    // tam izinli IP'ye ban düğmesi yok: CSF kalıcı banı reddeder, geçici ban işlemez (önce izin kaldırılır; Beyaz liste satırında)
    o.ip = own ? '<button class="ag-btn ag-btn-sm" data-dr="unban1">' + esc(t('ip_unban')) + '</button>'
      : !ipCanBan(ip, d, mb) ? '<button class="ag-btn ag-btn-sm ag-btn-danger" data-dr="ban1">' + esc(t('ip_ban')) + '</button>' : '';
    if (own) o.ip = selfItems(ip).filter(function (x) { return x.act === 'chg'; }).map(miBtn).join('') + o.ip;   // kendi kısmi banı: Banı değiştir (menüyle aynı)
    // kendi geçici banı (lfd'nin ya da elle), daha geniş tam ban yokken: Kalıcıya al ve Süreyi değiştir — menünün (objItems) aynı öğeleri
    // (1.16.60; kart yalnız "Banı kaldır" sunuyordu, aynı IP'nin Geçmiş / liste menüsü ikisini de sunuyordu)
    if (own === 'temp' && !(mb < 32)) o.ip = [MI.promote1(ip), MI.chttl(ip)].map(miBtn).join('') + o.ip;
    // üst seviyeler: her seviye satırı o öğenin KENDİ eylemlerini sunar (selfItems: öğenin liste / Geçmiş menüsüyle aynı öğeler —
    // geçici blokta Kalıcı yap ve Kaldır, izlenen blokta Kalıcı yap / İzlemeyi yeniden başlat / Unut, kısmi banda Banı değiştir).
    // Ban / kalıcı yap önerisi yalnız lvOffer o seviyeyi sunuyorsa (kapsayan tam ban kartın taze verisinden: mb)
    var LV = {}; lvOffer(ip, mb, ap).forEach(function (x) { LV[x.k] = x; });
    // only: seviye sunulmasa da kalan tek eylem — blok YALNIZ kendi geçici banıyla kapalıyken (tek durum kaydı; daha geniş tam ban yok)
    // "Kalıcı yap" yeni ban değil, aynı banın türünü değiştirir
    function lvBtns(c, off, only) { return selfItems(c).filter(function (x) { return off || !BAN_ACT.test(x.act) || x.act === only; }).map(miBtn).join(''); }
    if (pb >= 8 && pb < 24 && pb !== 16) o.pfx = lvBtns(ap, LV.pfx);
    var b24c = pfxOf(ip) + '.0/24', ownT = mb === 24 && d.st && (d.st.k || []).some(function (k) { return k.t === 'temp' && k.m === 'all' && k.a === b24c; });
    o.b24 = lvBtns(b24c, LV.b24, ownT ? 'promote' : '');
    o.b16 = lvBtns(p16(ip) + '.0.0/16', LV.b16);
    if (LV.wid) o.wid = lvBtns(LV.wid.t, LV.wid) || miBtn(MI.banpfx(LV.wid.t, 'wid'));   // listede olmayan geniş ağ: o seviyenin banı
    return o;
  }
  // IP kartı → Beyaz liste: kendi izni varsa (csf.allow satırı ya da geçici izin) "İzni kaldır", bütün portlara izin yoksa "İzin ver…".
  // Include edilen dosyadaki (izinli servisler, Imunify360…) izin burada kaldırılmaz; sunucunun kendi IP'si için düğme yok.
  function alwBtn(d, v6) {
    if (d.self || (v6 && !d.csf6)) return '';
    if (d.alw) return '<div class="ag-dr-acts">' + (d.alw.k === 'temp' ? '<button class="ag-btn ag-btn-sm" data-dr="chttl_a">' + esc(t('ign_change')) + '</button>' : '') +
      '<button class="ag-btn ag-btn-sm" data-dr="unallow1">' + esc(t('al_rm')) + '</button></div>';
    return fullAllow(d) ? '' : '<div class="ag-dr-acts"><button class="ag-btn ag-btn-sm" data-dr="allow1">' + esc(t('al_btn')) + '</button></div>';
  }
  // bütün portlara izinli (csf.allow ve Include'ları, geçici izin…; csf.ignore / tek portluk satır değil): ban işlemez
  // izin bütün portları açıyor mu: motorun kararı (lookup "wfull", wl_full_idx); panel etiketten tahmin etmez
  function fullAllow(d) { return d.st ? d.st.e === 'alw' && !d.st.self : d.wfull === 1; }   // izin banın önünde mi: tek durum kaydı
  function drActs(ip, mb, ap, wl, d) { var o = ipCardBtns(ip, mb, Object.assign({ pfx: ap }, d || {})); return o.ip + o.b24 + o.pfx + o.b16; }
  function covers(g, x) {        // g aralığı x'i (IP ya da daha dar aralık) kapsıyor mu
    var bg = bitsOf(g.cidr), bx = bitsOf(x);
    if (bg > bx || bg < 1) return false;
    var d = Math.pow(2, 32 - bg);
    return Math.floor(ipNum(g.cidr) / d) === Math.floor(ipNum(x) / d);
  }
  // aralığın kendi tam banı tek durum kaydında var ama eklentinin ban listesinde (S.groups) yok: eklenti dışı satır
  var EXT_DND = {};   // kartın okuduğu satırda "do not delete" (kaldırma penceresi uyarır)
  function extOwn(c) {
    if (!/\//.test(c) || (S.groups || []).some(function (g) { return g.cidr === c; })) return null;
    var r = nowRec(c); if (!r || r.e !== 'ban') return null;
    return (r.k || []).filter(function (k) { return k.a === c && k.m === 'all' && (k.t === 'cidr' || k.t === 'temp'); })[0] || null;
  }
  function itemState(c) {
    if (!c || !S) return null;
    var x = /\//.test(c) ? c : c + '/32';
    var g = (S.groups || []).filter(function (o) { return o.cidr === c; })[0];
    return {
      r: (S.review || []).filter(function (o) { return o.cidr === c; })[0],
      g: g,
      p: pOf(c),
      ig: (S.ignored || []).filter(function (o) { return o.cidr === c; })[0],
      cov: g ? null : nowCov(c) || (S.groups || []).filter(function (o) { return o.kind !== 'partial' && o.cidr !== c && covers(o, x); })[0] || null
    };
  }
  // öğeyi tamamen kapatan başka ban: tek durum kaydı geldiyse ondan (öğenin kendi banı değil, kapsayan)
  // kind: cc / asn (ülke / sağlayıcı), temp (süreli aralık banı), wide (başka bir tam aralık banı), ya da kapatanın türü (liste vb.);
  // under: kapatan aralık (menüler kapsayandan geniş seviyeleri sunar; geçici ban kalıcıya alınabilir)
  // nesnenin KENDİSİ dışındaki en geniş tam ban: önce ülke / sağlayıcı, sonra en geniş aralık banı, sonra öteki (liste, Imunify).
  // Nesnenin kendi tekil banı da varsa onu değil kapsayanı söyler (ilk sürüm en güçlü kapatana bakıyordu: kendi tekil banı olan ve /16
  // ya da ülke banının içinde kalan IP'ye menü "Bloğu banla" sunuyordu)
  function nowCov(c) { return recCov(nowRec(c), c); }
  function recCov(rec, c) {      // kayıt (rec) ve öğe (c) → kapsayan (nowCov; IP kartının seviye satırı da: lvBanOf)
    if (!rec || (rec.e !== 'ban' && rec.e !== 'alw')) return null;
    var own = function (k) { return k.a === c || k.a + '/32' === c; };
    var all = (rec.k || []).filter(function (k) { return k.m === 'all' && !own(k); });
    var mk = all.filter(function (k) { return k.t === 'cc' || k.t === 'asn'; })[0] ||
      all.filter(function (k) { return /\//.test(k.a) && (k.t === 'cidr' || k.t === 'temp'); }).sort(function (a, b) { return bitsOf(a.a) - bitsOf(b.a); })[0] || all[0];
    if (rec.e === 'alw') return null;
    // kapsayan başka ban yok ama öğenin kendisi (eklentinin listesi dışında) tam banlı: menü kendisini yeniden banlamayı sunmaz
    if (!mk) return (rec.k || []).some(function (k) { return k.m === 'all' && own(k); }) ? { self: true, cidr: c, kind: 'wide', bits: bitsOf(c), under: c } : null;
    var rng = /\//.test(mk.a) && (mk.t === 'cidr' || mk.t === 'temp');
    return { cidr: stName(mk), kind: mk.t === 'temp' ? 'temp' : rng ? 'wide' : mk.t, bits: rng ? bitsOf(mk.a) : (mk.t === 'cc' || mk.t === 'asn') ? 0 : 99, under: rng ? mk.a : c };
  }
  function covBits(cv) { return cv.bits != null ? cv.bits : bitsOf(cv.cidr); }
  // IP kartının seviye satırı (blok, duyurulan aralık, ağ): kapalı mı, neyin içinde — tek durum kaydından (motor lookup "lvs").
  // Açıklamalar (eklenme tarihi, banın sebebi, açık servisler, CSF satırı) eklentinin grubundan ve kapsama kaydından. Önce karar da
  // onlardan çıkarılıyordu: ülke banı, kiralık liste ya da CSF blok listesi bloğu kapatırken satır "banlı değil" diyordu (aynı kartın
  // Ülke satırı "ülke banı" derken). Kayıt yoksa (eski motor cevabı) eski yol
  // BİRİMİN KURAL SAYIMI — TEK ÇİZİCİ (IP kartının her seviye satırı ve aralık kartı): motorun lv_pp listesi (etkin yollar) → sonuca göre
  // gruplanmış cümle: "otomatik kalıcı ban için: kalıcı tekil 2/3 · bildirim için: …". Sıfır sayaç yazılmaz; üst seviyelerde alt birim
  // (u / su) yolun yanında. Önce blok kendi dökümünü, üst seviyeler tek yolun cümlesini (lv_pnet / lv_net / lv_wnet) yazıyordu
  // KURAL SAYIMI TABLOSU (1.16.62; önce tek cümleydi: "bildirim için: kalıcı tekil 1/5 (bu sağlayıcıdan, 1/3 ayrı alt birimde), aynı anda
  // geçici 6/5 (…)" — kullanıcı: "kimse okumaz, ne anlattığı da anlaşılmıyor"). Satır = eklentinin saydığı şey (etkin yol), sütunlar:
  // sayı / eşik, üst seviyede ayrı alt birim / eşik, eşik dolunca ne olur; eşiği dolan satır işaretli. Sıfır sayaçlı yol yazılmaz.
  // lead: başlık altı açıklama (aralık kartı); ağda (/16) sayım sağlayıcı başına: hangi sağlayıcı sayıldığı adıyla (motor "ow")
  function lvPaths(lv, pp, lead, st) {
    var NM = { perm: 'lvt_p_perm', same: 'lvt_p_same', slow: 'lvt_p_slow', all: 'lvt_p_all' };
    var v = (pp || []).filter(function (q) { return q.n > 0 && NM[q.p]; });
    if (!v.length) return '';
    var su = lv !== 'b24' && v.some(function (q) { return q.su > 1; });
    var ow = lv === 'n16' ? (v.filter(function (q) { return q.ow; })[0] || {}).ow : '';
    function frac(n, t, hit) { return '<b' + (hit ? ' class="ag-lvt-hit"' : '') + '>' + num(n) + '</b> / ' + num(t); }
    // div ızgarası (tablo değil): IP kartında seviye tablosunun hücresine girer; iç içe <table> o tablonun telefon düzenini (satır = ızgara) alırdı
    // l: sütun başlığı (dar düzende hücrenin önünde yazılır: ag.css .ag-lvt.st / telefon)
    function c(h, cls, l) { return '<div class="ag-lvt-c' + (cls ? ' ' + cls : '') + '"' + (l ? ' data-l="' + esc(l) + '"' : '') + '>' + h + '</div>'; }
    var hn = t('lvt_h_n'), hs = su ? t('lvt_h_su_' + lv) : '', hr = t('lvt_h_r');
    return (lead ? '<div class="ag-muted ag-lvt-l">' + esc(t('lvt_lead')) + '</div>' : '') +
      (lv === 'n16' ? '<div class="ag-muted ag-lvt-l">' + esc(t('lvt_ow')) + (ow ? ' ' + ownerHtml({ asn: ow, name: asnInfo(ow).name }, false) : '') + '</div>' : '') +
      '<div class="ag-lvt' + (su ? ' su' : '') + (st ? ' st' : '') + '" role="table">' +
      c(esc(t('lvt_h_what')), 'h') + c(esc(t('lvt_h_n')), 'h') + (su ? c(esc(t('lvt_h_su_' + lv)), 'h') : '') + c(esc(t('lvt_h_r')), 'h') +
      v.map(function (q) {
        var on = q.hit ? ' on' : '';
        return c(esc(q.p === 'slow' ? t(NM.slow, dur((q.h || 0) * 3600)) : t(NM[q.p])), 'w' + on) + c(frac(q.n, q.t, q.n >= q.t), on.trim(), hn) +
          (su ? c(q.su > 1 ? frac(q.u || 0, q.su, (q.u || 0) >= q.su) : '', on.trim(), hs) : '') +
          c(esc(t('lvt_r' + q.r)) + (q.hit ? ' <span class="ag-lvt-hit">· ' + esc(t('lvt_hit')) + '</span>' : ''), ('r' + on), hr);   // r: satırın son hücresi (dar düzende ardına ayraç konmaz)
      }).join('') + '</div>';
  }
  function lvBanOf(d, ip, cidr, bits) {
    // aynı aralıkta iki ban (kısmi + tam; 1.16.75): satır tam banı söyler, kısmi ek not. Önce listedeki ilk kayıt alınıyordu: kısmi ban
    // + otomatik geçici blok banında satır "kısmi banlı", aynı kartın sonucu "tamamen banlı" diyordu (denetim buldu)
    var gs = (S.groups || []).filter(function (o) { return o.cidr === cidr; });
    var g = gs.filter(function (o) { return o.kind !== 'partial'; })[0] || gs[0], gp = gs.filter(function (o) { return o.kind === 'partial'; })[0];
    var c = (d.covers || []).filter(function (o) { return o.kind === 'cidr' && o.cidr === cidr; })[0];
    var p = (d.covers || []).filter(function (o) { return o.kind === 'port' && o.own && o.cidr === cidr; })[0];
    var rec = (d.lvs || {})[cidr], x = [];
    if (rec) {
      var cv = recCov(rec, cidr);
      // seviyenin kendi banı varsa satır önce onu söyler, daha geniş kapsayan ek not (1.15.149: 103.47.145.0/24'ün kendi kalıcı banı
      // vardı, satır yalnız "SPAMDROP banının içinde" diyordu)
      if (cv && !cv.self && (c || g || p)) x.push(t('lv_also_under', cv.cidr));
      else if (cv && !cv.self) return { s: t('lv_under', cv.cidr), k: cv.kind === 'temp' ? 'temp' : 'perm', x: x };
      if (rec.e === 'none') return null;
    } else {
      var wide = (d.covers || []).filter(function (o) { return o.kind === 'cidr'; }).sort(function (a, b) { return bitsOf(a.cidr) - bitsOf(b.cidr); })[0];
      if (wide && bitsOf(wide.cidr) < bits) return { s: t('lv_under', wide.cidr), k: 'perm', x: x };
    }
    if (c || (g && g.kind !== 'partial')) {
      var ce = (OWNERS[cidr] || {}).ev;
      if (g && g.added) x.push(t('rg_added', dayStr(g.added), rel(g.added)) + (g.dnd ? ' · ' + t('dnd_s') : ''));
      if (ce && ce.ips && ce.ips.length) {
        // elle banın sebebi kullanıcının kararı: olaydaki IP'ler yalnız ban anında blokta duran banlar ("Banın sebebi: 1 IP · elle
        // tekil ban" diyordu, canlı 104.207.40.0/24); otomatik banda IP'ler banın sebebidir
        x.push(ce.type === 'manual_ban' ? t('cov_man_in', ce.by || '?', ipSummary(ce.ips, ce.total)) : t('cov_why', ipSummary(ce.ips, ce.total)));
        var mine = ce.ips.filter(function (z) { return z.ip === ip; })[0]; if (mine && mine.why) x.push(t('own_why', whyText(mine.why)));
      }
      if (c && !g && denyNote(c.line)) x.push(denyNote(c.line));
      if (c && (c.open || c.open_extra)) x.push(ruleText('exc', svcNames(c.open, c.open_extra)));
      if (p || gp) x.push(t('lv_part', ruleText('svc', svcNames(p ? p.svc : gp.svc, p ? partX(p) : gp.extra) || (p ? p.ports : gp.ports))));
      return { s: gTemp(g) ? t('im_st_temp', dur(leftNow(g.ttl, S && S.now))) : c && !g ? t('lv_perm_x') : t('im_st_deny'), k: g ? grpSt(g) : 'perm', x: x, line: c ? c.line : '' };
    }
    if (p || (g && g.kind === 'partial')) {
      var ppx = p ? partX(p) : g.extra;
      return { s: t('lv_part', ruleText('svc', svcNames(p ? p.svc : g.svc, ppx) || (p ? p.ports : g.ports))), k: 'part', x: x, line: p ? p.line : '' };
    }
    if (!rec || rec.e === 'alw') return null;
    // kaydın kendi kapatanı eklentinin listesinde ve kapsama kaydında yok (lfd / CSF'in geçici aralık banı, eklenti dışı satır) ya da
    // seviye bir genişin kısmi banının içinde (üst aralığın port satırı, kiralık listenin port kuralı)
    var mk = stMain(rec);
    if (rec.e === 'ban') return { s: mk && mk.t === 'temp' && mk.end ? t('im_st_temp', dur(endLeft(mk.end))) : t('lv_perm_x'), k: mk && mk.t === 'temp' ? 'temp' : 'perm', x: x };
    return { s: t('lv_part', mk && mk.t === 'port' ? covRule(mk) : stText(rec)), k: 'part', x: x };
  }
  // Geçmiş "şu an" notu tek durum kaydından (motor obj_state; IP kartı, aralık kartı, Etkisini ölç aynı kayıt). Kayıt gelene kadar not
  // yazılmaz (tahmin yok): önce panel kendisi hesaplıyordu, lfd'nin geçici banladığı IP için "artık banlı değil" diyordu, kart "banlı"
  var NOWST = {}, NOWST_T = 0, NOWST_P = null;
  function nowFetch(keys) {
    var ks = keys.filter(function (k, i) { return k && /^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(k) && keys.indexOf(k) === i; }).slice(0, 300);
    if (NOWST_P || !ks.length) return;
    var stale = Date.now() - NOWST_T > 60000, ask = stale ? ks : ks.filter(function (k) { return !(k in NOWST); });
    if (!ask.length) return;
    ask.forEach(function (k) { if (!(k in NOWST)) NOWST[k] = null; });   // istenmiş: cevapsız kalırsa yeniden istenmez
    NOWST_P = api('states', { keys: ask.join(',') }).then(function (r) {
      NOWST_P = null; if (!r || !r.ok) return;
      Object.keys(r.st || {}).forEach(function (k) { NOWST[k] = r.st[k]; }); NOWST_T = Date.now(); render();
    }, function () { NOWST_P = null; });
  }
  // durum çıktısındaki "sts" (listeler ve üstleri; "now" sunucunun saatidir) ya da Geçmiş için istenen kayıt (NOWST)
  function nowRec(c) { var r = S && S.sts && S.sts[c]; return r || NOWST[c] || null; }
  // "şu an" notunun rengi = durum çipi (görsel dil, 1.15.146): tek durum kaydının etkin hâli. Olay rozeti renksiz olduğundan nesnenin
  // şu anki hâli yalnız burada renklenir; kayıt yoksa ya da banlı / izinli değilse renksiz
  function recSt(r) { return !r ? 'n' : r.e === 'ban' ? 'perm' : r.e === 'part' ? 'part' : r.e === 'alw' ? 'allow' : 'n'; }
  function noteSt(c) { return recSt(nowRec(c)); }
  /* "ŞU AN" ALANI TEK BİLEŞEN (Faz B, görsel dil standardı; kullanıcı onayı 2026-11-28): nesnenin bugünkü koruma hâli tek çip, satırda
     kendi yerinde ("Şu an [banlı]"). Geçmiş satırı ve Kontrol edilecekler aynı işlev. Değerler: banlı (kırmızı) · kısmi banlı (çerçeve) ·
     izinli (yeşil) · banlı değil (renksiz); ekler: kapsayan ban, izleniyor, susturuldu. Bulgu (Kontrol edilecekler'de, şüpheli aralık…)
     burada değil, kendi sütununda. Tek durum kaydı gelmeden çizilmez (tahmin yok). Önce Geçmiş'te açıklama metninin sonunda "şu an banlı"
     notuydu (stateNote), Kontrol edilecekler'de hiç yoktu */
  function nowChip(c, st, rec0) {   // rec0: kartın kendi taze kaydı (d.st); yoksa sayfanın kaydı
    var rec = rec0 || (c ? nowRec(c) : null);
    if (!rec) return '';
    var txt, sub = '';
    if (rec.e === 'ban' || rec.e === 'part') {
      var mk = stMain(rec), own = !!(st && st.g) || !!(mk && (mk.a === c || mk.a + '/32' === c));
      // geçici ban kalan süresiyle (IP kartının seviye satırıyla aynı söz: lv_temp)
      // kapsayan aralıksa "1.2.3.0/16 banının içinde"; liste / sağlayıcı / ülkeyse adı zaten türünü söyler: "blok listesi SPAMDROP
      // içinde" (önce "… SPAMDROP banının içinde", canlıda görüldü)
      txt = rec.e === 'part' ? t('now_part') : !own ? t(mk && /^(cidr|temp|ip|port)$/.test(mk.t) ? 'st_cov' : 'now_in', stName(mk)) :
        mk && mk.t === 'temp' && mk.end ? t('now_tb') : t('now_ban');
      // kalan süre çipin içinde değil altında, düz yazı (Aktif banlar'ın kural satırıyla aynı; 1.16.57: dar sütunda "geçici banlı · 11 sa
      // 50 dk kaldı" çipi üç satırlık bir kütleye dönüyordu, canlı Kontrol edilecekler)
      if (own && rec.e === 'ban' && mk && mk.t === 'temp' && mk.end) sub = t('left_short', dur(endLeft(mk.end)));
    } else if (rec.e === 'alw') txt = t('now_alw');
    else txt = t('now_none') + (st && st.p ? ' · ' + t('st_watch') : '') +
      (st && st.ig ? ' · ' + (st.ig.until >= '9999' ? t('st_ign_f') : t('st_ign', dayStr(st.ig.until))) : '');
    if (rec0 && /:/.test(String(c))) return nowHtml(recSt(rec0), txt, c, sub);   // IPv6 adresinin sayfada kaydı yok: renk kartın kendi kaydından
    return nowHtml(noteSt(c), txt, c, sub);
  }
  function nowHtml(st, txt, self, sub) {   // sub: çipin altında düz yazı (geçici banın kalan süresi)
    return '<span class="ag-now"><span class="ag-now-l">' + esc(t('col_now')) + '</span>' + addrPill(st, txt, t('st_tip'), 'ag-pill-xs ag-ev-st', self) +
      (sub ? '<span class="ag-rule-t ag-now-s">' + esc(sub) + '</span>' : '') + '</span>';
  }
  // sağlayıcının "şu an"ı (sağlayıcı listeleri; aynı bileşen): kayıt Banlı sağlayıcılar kartının verisi (S.asn_banned) — sağlayıcı
  // kartının Güvenlik duvarı satırıyla aynı kaynak. Her şey → banlı, port listesi → kısmi banlı, bütün banları kiralık listede → "… içinde"
  function asnBan(asn) { var n = String(asn || '').replace(/^AS/i, ''); return (S.asn_banned || []).filter(function (x) { return String(x.asn) === n; })[0] || null; }
  function asnNow(asn) {
    var b = asnBan(asn);
    if (!b) return nowHtml('n', t('now_none'));
    if (b.how === 'cloud') return nowHtml('part', t('now_in', covName({ kind: 'cloud', what: b.src })));
    return nowHtml(b.how === 'all' ? 'perm' : 'part', t(b.how === 'all' ? 'now_ban' : 'now_part'));
  }
  /* SAĞLAYICI EYLEMLERİ TEK KAYNAK (1.16.42, bulgu 55 / 95): sağlayıcı kartı, Banlı sağlayıcılar satırı, Genel bakış sıralaması ve IP
     kartının sağlayıcı satırı aynı listeden. Önce kart düğmeleri elle kuruyordu, Banlı sağlayıcılar satırında eylem yoktu, IP kartı banlı
     sağlayıcıda yalnız "Sağlayıcılar sekmesinde aç" diyordu; port listesi ve kiralık liste kuralı yalnız Sağlayıcılar sekmesindeydi.
     Sağlayıcılar sekmesindeki düzenleyici (çipler, ×, Banla…) ayarın kendisi: taslağa doğrudan yazar, bu liste orada da aynı işlemleri yapar */
  function asnItems(asn, nm) {
    var n = String(asn || '').replace(/^AS/i, ''), b = asnBan(n), name = nm || (b && b.name) || asnOf('AS' + n).name || '';
    if (!n) return [];
    if (!b || b.how === 'cloud') return [MI.asnban(n, name)].concat(b && b.src ? [MI.asnop(n, name, 'cl', b.src)] : []);
    return [MI.asnop(n, name, 'rule'), MI.asnop(n, name, 'rm')];      // kuralı değiştir (kiralık listelerin kural penceresi), sağlayıcı banından çıkar
  }
  // sağlayıcının kendi sağlayıcı banı kayıtları: o AS'nin eklendiği, kuralının değiştiği, çıkarıldığı olaylar (provDiff'in karşılaştırmasıyla)
  function asnEvs(asn) {
    var a = 'AS' + String(asn || '').replace(/^AS/i, ''), prev = null, out = [];
    function m(x) { var o = {}; String(x.asn || '').split(',').filter(Boolean).forEach(function (k) { o[k] = 'p'; }); String(x.all || '').split(',').filter(Boolean).forEach(function (k) { o[k] = 'a'; }); return o; }
    evList().filter(function (e) { return e.type === 'provider'; }).sort(function (x, y) { return x.t - y.t; }).forEach(function (e) {
      // devralma / taşıma kaydı (op) durum dizisine girmez; bu sağlayıcıyı anıyorsa kendi satırıyla listelenir
      if (e.op) { if ((',' + (e.asn || '') + ',').indexOf(',' + a + ',') >= 0) out.push(e); return; }
      var B = m(e), A = prev ? m(prev) : {};
      if (A[a] !== B[a]) out.push(e);
      prev = e;
    });
    return out.reverse();
  }
  /* Satır eylemleri tek kaynak (standartlaştırma G6): her liste öğesi türünün karar eylemleri bir işlevde; Genel bakış satırları ve
     Geçmiş'in ⋯ menüsü (itemMenu) aynı işlevi çağırır. Önce dört yerde ayrı yazılıydı: Geçmiş şüpheli aralık satırına "Yine de banla"
     (ilk /24) veriyordu, liste "Duyurulan aralığı banla"; geçici blok banında "Kalıcı yap" iki ayrı koşula bağlıydı.
     Menü sırası: IP'ler → karar eylemleri (dar → geniş ban, değiştir, kaldır) → Sustur → IP kartı → satıra git. */
  var MI = {
    toggle: function (key, open) { return { act: 'toggle', label: open ? t('hide') : t('ips'), icon: 'list', attrs: 'data-key="' + esc(key) + '"' }; },
    ipcard: function (ip) { return { act: 'ipcard', label: t('ipcard'), icon: 'search', attrs: 'data-ip="' + esc(ip) + '"' }; },
    goto: function (c) { return { act: 'goto', label: t('goto'), icon: 'search', attrs: 'data-c="' + esc(c) + '"' }; },
    ignore: function (c) { return { act: 'ignore', label: t('ignore'), icon: 'mute', attrs: 'data-c="' + esc(c) + '"' }; },
    // susturulan öğe: süresini değiştir (aynı Sustur penceresi, başlığı değişiklik) / susturmayı bitir — Susturulanlar listesi, Geçmiş,
    // aralık kartı ve IP kartı aynı öğeler (actsIgn)
    ignchg: function (c, until) { return { act: 'ignore', label: t('ign_change'), icon: 'clock', attrs: 'data-c="' + esc(c) + '" data-chg="1" data-until="' + esc(until) + '"' }; },
    unignore: function (c) { return { act: 'unignore', label: t('unignore'), icon: 'x', attrs: 'data-c="' + esc(c) + '"' }; },
    chg: function (c) { return { act: 'chg', label: t('chg'), icon: 'sliders', attrs: 'data-c="' + esc(c) + '"' }; },
    // tek IP banı: menüde de (Geçmiş), IP kartındaki düğmeyle aynı ad. Banlanabilir mi kararı tıklanınca verilir (ACTIONS.ban1)
    ban1: function (ip) { return { act: 'ban1', label: t('ip_ban'), icon: 'ban', danger: true, attrs: 'data-c="' + esc(ip) + '"' }; },
    ban16: function (v) { return { act: 'ban16', label: lbl16(v), icon: 'ban', danger: true, attrs: 'data-t="' + esc(v) + '"' }; },
    ban24: function (p24) { return { act: 'ban24', label: lbl24(p24), icon: 'ban', danger: true, attrs: 'data-t="' + esc(p24) + '"' + tip24(p24) }; },
    // lv 'wid' = geniş ağ (sahipten bağımsız birim; İzlenenler / Kontrol edilecekler satırı ve IP kartının geniş ağ satırı verir); yoksa duyurulan aralık
    banpfx: function (c, lv) { var b = bitsOf(c), w = lv === 'wid', n = num(Math.pow(2, 32 - b));
      return { act: 'banpfx', label: t(w ? 'banwid' : 'banpfx', '/' + b), icon: 'ban', danger: true, attrs: 'data-c="' + esc(c) + '" title="' + esc(t(w ? 'banwid_h' : b < 16 ? 'banpfx_hw' : 'banpfx_h', n)) + '"' }; },
    banforce: function (p24, wl) { return { act: 'banforce', label: t('ban_anyway'), icon: 'ban', danger: true, attrs: 'data-t="' + esc(p24) + '" data-wl="' + esc(wl || '') + '"' }; },
    // izinli servisten hariç tut: hedef satırın kendisi değilse (izin kaydının aralığı) etikette yazılır
    svcexc: function (target, svc, row) { return { act: 'svcexc', label: t('dr_exc_btn') + (target !== row ? ' (' + target + ')' : ''), icon: 'ban', danger: true, attrs: 'data-t="' + esc(target) + '" data-n="' + esc(svc) + '" title="' + esc(t('dr_exc_h')) + '"' }; },
    // geçici banı varsa "Kalıcı yap"; yalnız izleniyorsa ortada ban yok: "Bloğu kalıcı banla (/24)" (1.15.150, canlı: izlenen blokta "Kalıcı yap")
    // hedef: blokta önek (a.b.c; izleme kaydıyla aynı anahtar), öteki genişliklerde CIDR (1.16.23: her geçici aralık banında)
    promote: function (t3) { var cid = /\//.test(t3) ? t3 : t3 + '.0/24'; return { act: 'promote', label: tempAt(cid) ? t('promote') : t('ban24_perm'), icon: 'ban', attrs: 'data-t="' + esc(t3) + '"' }; },
    unallow: function (ip) { return { act: 'unallow', label: t('al_rm'), icon: 'x', attrs: 'data-c="' + esc(ip) + '"' }; },
    chttla: function (ip) { return { act: 'chttla', label: t('ign_change'), icon: 'clock', attrs: 'data-c="' + esc(ip) + '"' }; },   // geçici izin
    chttl: function (c) { return { act: 'chttl', label: t('ign_change'), icon: 'clock', attrs: 'data-c="' + esc(c) + '"' }; },   // geçici ban: süreyi değiştir (1.16.23)
    promote1: function (ip) { return { act: 'promote1', label: t('promote'), icon: 'ban', attrs: 'data-t="' + esc(ip) + '"' }; },
    // IPv6 adresinin kendi banı (Aktif banlar satırı, 1.19.8): IPv6 kartının pencereleri (ipUnban; kalıcıya alma motor ban1 --replace)
    unban6: function (a, layer) { return { act: 'unban6', label: t('ip_unban'), icon: 'x', danger: true, attrs: 'data-c="' + esc(a) + '" data-layer="' + esc(layer) + '"' }; },
    promote6: function (a) { return { act: 'promote6', label: t('promote'), icon: 'ban', attrs: 'data-c="' + esc(a) + '"' }; },
    // IPv6 birimini banla (V6b-2, 1.19.9): blok /64, site /56, ağ /48 — IPv6 kartının birim satırı (motor banpfx; yalnız "Her şey")
    ban6: function (u) { return { act: 'ban6', label: t('ban6_' + String(u).split('/')[1]), icon: 'ban', danger: true, attrs: 'data-c="' + esc(u) + '"' }; },
    rewatch: function (pfx3) { return { act: 'rewatch', label: t('rewatch'), icon: 'clock', attrs: 'data-t="' + esc(pfx3) + '"' }; },
    forget: function (pfx3) { return { act: 'forget', label: t('forget'), icon: 'x', attrs: 'data-t="' + esc(pfx3) + '"' }; },
    // sağlayıcı (1.16.42): banla (pencere) ya da taslağa yazan işlem (asnop: kural / port listesi / kiralık liste kuralı / kaldır; Sağlayıcılar sekmesinde)
    asnban: function (n, nm) { return { act: 'asnhint', label: t('asc_ban'), icon: 'ban', danger: true, attrs: 'data-asn="' + esc(n) + '" data-name="' + esc(nm || '') + '" data-g=""' }; },
    asnop: function (n, nm, op, src) { var L = { rule: 'asc_rule', cl: 'asc_clr', rm: 'asc_rm' };
      return { act: 'asnop', label: t(L[op]), icon: op === 'rm' ? 'x' : 'sliders', attrs: 'data-asn="' + esc(n) + '" data-op="' + op + '" data-name="' + esc(nm || '') + '"' + (src ? ' data-src="' + esc(src) + '"' : '') }; },
    unban: function (g) { return { act: 'unban', label: t('ip_unban'), icon: 'x', danger: true, attrs: 'data-c="' + esc(g.cidr) + '" data-dnd="' + (g.dnd ? 1 : 0) + '" data-kind="' + esc(g.kind) + '" data-restore="' + (g.restore || 0) + '"' }; }
  };
  /* Üst seviye banları tek karar (G6 devamı, 1.15.90): IP kartının düğmeleri ve bütün liste menüleri (Aktif banlar, İzlenenler,
     Geçmiş) bunu kullanır. Hedefin (c) daha geniş seviyeleri — blok /24, duyurulan aralık (/8–/23, /16 hariç), ağ /16 — kapsayan tam ban
     (mb, bit; yoksa 32) o seviyeden darsa sunulur; sıra dar → geniş. Önce IP kartı ile menüler ayrı kurallardı: menüde duyurulan aralık
     hiç yoktu (kullanıcı fark etti). pfx: duyurulan aralık (IP kartında sorgudan, listede motorun sahip haritasından; ikisi de Cymru) */
  function lvOffer(c, mb, pfx) {
    var cb = bitsOf(c), pb = pfx && /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(pfx) ? bitsOf(pfx) : 0, ip = String(c).split('/')[0], L = [];
    if (cb > 24 && mb > 24) L.push({ k: 'b24', bits: 24, t: pfxOf(ip) });
    if (pb >= 8 && pb < 24 && pb !== 16 && pb < cb && mb > pb) L.push({ k: 'pfx', bits: pb, t: pfx });
    if (cb > 16 && mb > 16) L.push({ k: 'b16', bits: 16, t: p16(ip) });
    var wb = +((S && S.config) || {}).widb || 0;             // geniş ağ: yalnız seviyede etkin yol varken (motor 0 verir: önerilmez)
    if (wb >= 8 && wb < 16 && cb > wb && mb > wb && pb !== wb) L.push({ k: 'wid', bits: wb, t: widOf(ip, wb) });
    return L.sort(function (a, b) { return b.bits - a.bits; });
  }
  // üst seviye önerisi o seviyenin kendi menüsündeki eylemle aynıdır: eklentinin geçici blok banı ya da izlenen blok için "Kalıcı yap"
  // (kendi satırında öyle sunulur), ötekilerde o seviyenin banı. Önce alttan bakınca "Bloğu kalıcı banla", kendi satırında "Kalıcı yap"tı
  // (aynı kural her tür için: atlanan blokta "Yine de banla", kısmi banlı aralıkta "Banı değiştir"). Öğenin kendi menüsünde karar
  // eylemi yoksa (listede değil) o seviyenin banı
  function widOf(ip, b) { var n = ipNum(ip), m = b ? (0xFFFFFFFF << (32 - b)) >>> 0 : 0, a = (n & m) >>> 0;   // IP'nin içinde olduğu geniş ağ (motor wid_unit)
    return [a >>> 24, a >>> 16 & 255, a >>> 8 & 255, a & 255].join('.') + '/' + b; }
  // öğe geniş ağ birimi mi (genişliği seviyenin ayarı, sahibinin duyurduğu aralık değil) → 'wid': ban eyleminin adı her ekranda aynı
  // ("Geniş ağı banla"). Önce listede olmayan geniş ağın kendi eylemi "Duyurulan aralığı banla" diye çıkıyordu (gerçek CSF'te görüldü)
  function widLv(c) { var wb = +((S && S.config) || {}).widb || 0; return wb >= 8 && wb < 16 && bitsOf(c) === wb && ownerOf(c).pfx !== c ? 'wid' : ''; }
  function lvItem(x) {
    var c = x.k === 'b24' ? x.t + '.0/24' : x.k === 'b16' ? x.t + '.0.0/16' : x.t;
    var own = selfItems(c).filter(function (i) { return BAN_ACT.test(i.act) || i.act === 'chg'; })[0], st = itemState(c) || {};
    if (own) return own;
    // öğenin kendi satırı var ama ban kararı sunmuyor (ör. izinli aralık: ban yok, önce izin kalkar): alttan da önerilmez
    if (st.r || st.g || st.p) return null;
    return x.k === 'b24' ? MI.ban24(x.t) : x.k === 'b16' ? MI.ban16(x.t) : MI.banpfx(x.t, x.k === 'wid' ? 'wid' : '');
  }
  function lvItems(c, mb) {
    // eklentinin listesinde olmayan kapsayan ban da (başka kaynaklı geniş aralık, ülke / sağlayıcı "her şey" banı): IP kartının coverBits'i gibi
    var oc = nowCov(c); if (oc && oc.kind !== 'temp') mb = Math.min(mb, covBits(oc));   // tek durum kaydı (süreli ban kalıcıya alınabilir)
    return lvOffer(c, mb, ownerOf(c).pfx).map(lvItem).filter(Boolean);
  }
  /* BİR ÖĞENİN EYLEMLERİ — TEK KAYNAK (1.15.95). Öğe: IP, blok (/24), duyurulan aralık, ağ (/16). Her ekran aynı işlevden okur:
       objItems(c)   öğenin bütün eylemleri = itemMenu (liste ⋯ menüsü, Geçmiş ⋯ menüsü, ARALIK KARTI)
       selfItems(c)  yalnız öğenin kendisini hedefleyenler (IP KARTININ seviye satırı; Sustur kartın Kontrol edilecekler bölümünde)
       lvItem(x)     daha dar bir öğenin menüsünde bu öğe için öneri (üst seviye)
     Önce aralık kartı ve IP kartı düğmelerini kendileri kuruyordu: aynı geçici blok banı menüde "Kalıcı yap · Ağı banla · Kaldır",
     aralık kartında yalnız "Kaldır", IP kartında "Bloğu kalıcı banla" sunuyordu. Bekçiler: tests/tek-kaynak (öğe eylemi düğmesi
     elle yazılmaz: yalnız MI.* + miBtn), durum tablosu K4 / K7 / K8 (IP kartı = Geçmiş = liste menüsü, bütün köklerde). */
  var BAN_ACT = /^(ban16|ban24|banpfx|banforce|promote)$/;
  function objItems(c, ips) {
    var st = itemState(c); if (!st) return [];
    return itemMenu(c, { ips: ips || [] }, st).filter(function (x) { return !/^(toggle|ipcard|goto)$/.test(x.act); });
  }
  function miTarget(x) {     // menü öğesinin hedefi, CIDR olarak
    var c = /data-c="([^"]*)"/.exec(x.attrs || ''), m = /data-t="([^"]*)"/.exec(x.attrs || '');
    if (c) return c[1]; if (!m) return '';
    if (/\//.test(m[1])) return m[1];                       // izleme eylemi (rewatch / forget) aralıkta: hedef CIDR (önce ".0/24" ekleniyordu: IP kartının aralık satırında düğme çıkmıyordu)
    return x.act === 'ban16' ? m[1] + '.0.0/16' : /^(ban24|banforce|promote|rewatch|forget)$/.test(x.act) ? m[1] + '.0/24' : m[1];
  }
  function selfItems(c) { return objItems(c).filter(function (x) { return miTarget(x) === c && !/^(ignore|unignore)$/.test(x.act); }); }   // susturma kartın kendi satırında
  // menü öğesi → düğme (kartlar ve tek eylemli listeler); cls verilirse görünüm sınıfı odur (ör. "Artık gerekmeyen banlar"da sade düğme)
  function miBtn(x, cls) { return '<button class="ag-btn ag-btn-sm ' + (cls || (x.danger ? 'ag-btn-danger' : '')) + '" data-act="' + x.act + '" ' + (x.attrs || '') + '>' + esc(x.label) + '</button>'; }
  var SVC_WL_RE = /services\.allow \(([^)]+)\): ([0-9.\/]+)/;     // izinli servis listesi kaydı: (servis, aralık)
  // Kontrol edilecekler: şüpheli ağ / aralık, atlandı — ban önerileri (en dar önce), izinli servis istisnası, Sustur
  function actsReview(e) {
    var A = [], swl = SVC_WL_RE.exec(e.wl || '');
    if (/\/16$/.test(e.cidr)) A.push(MI.ban16(pfx(e.cidr)));
    else if (e.type === 'warnpfx' && uLv(e.cidr, e.lv) === 'b24') A.push(MI.ban24(pfx(e.cidr)));
    else if (e.type === 'warnpfx') A.push(MI.banpfx(e.cidr, uLv(e.cidr, e.lv)));
    else if (e.type === 'skip_wl' && bitsOf(e.cidr) !== 24) A.push(MI.banpfx(e.cidr, uLv(e.cidr, e.lv)));
    else A.push(MI.banforce(pfx(e.cidr), e.wl));
    if (swl) A.push(MI.svcexc(swl[2], swl[1], e.cidr));
    A.push(MI.ignore(e.cidr));
    return A;
  }
  // izinli / yoksayılan / sunucu IP'si ihlal satırı: ban yok (izin önce kalkar); izinli servis kaydıysa o IP hariç tutulur
  function actsAllow(e) {
    var sm = /services\.allow \(([^)]+)\)/.exec(e.wl || ''), self = e.type === 'allow_ban' && abKind(e) === 's';
    return (sm && !self ? [MI.svcexc(e.cidr, sm[1], e.cidr)] : []).concat([MI.ignore(e.cidr)]);
  }
  function actsPo(e) { return [MI.chg(e.cidr), MI.ignore(e.cidr)]; }   // kısmi banı yetmiyor: banı değiştir
  function actsUb(e) { return [MI.ignore(e.cidr)]; }                   // ban altında ihlal: servis zaten kapalı, karar yok — Sustur
  function ignUntil(ig) { return ig.until >= '9999' ? t('ign_forever') : dayStr(ig.until); }
  function actsIgn(ig) { return [MI.ignchg(ig.cidr, ignUntil(ig)), MI.unignore(ig.cidr)]; }   // susturulan öğe
  // aktif aralık / IP banı
  function actsGroup(g) {
    var A = [], b = bitsOf(g.cidr), ip = g.cidr.replace(/\/\d+$/, '');
    // her geçici banda Kalıcıya al (1.16.23; önce yalnız otomatik geçici /24): otomatik ya da elle, her genişlikte, tek IP
    if ((g.kind === 'temp' || g.kind === 'manual' && g.ttl > 0) && !g.under) A.push(b === 32 ? MI.promote1(ip) : MI.promote(b === 24 ? pfxOf(ip) : g.cidr), MI.chttl(g.cidr));
    // genişlik sınırı motorun aralık banıyla aynı (/8–/24; banpfx /8–/23): önce /16'dan genişte yoktu, ACTIONS.chg ve motor kabul ederken
    if ((g.kind === 'manual' && !(g.ttl > 0) || g.kind === 'partial') && b >= 8 && b <= 24 || g.kind === 'partial' && b === 32) A.push(MI.chg(g.cidr));
    // üst seviyeler (blok, duyurulan aralık, ağ) IP kartıyla aynı kararla: kapsayan tam ban = kendi tam banı ya da üstündeki geniş ban
    A = A.concat(lvItems(g.cidr, Math.min(g.kind === 'partial' ? 32 : b, bitsOf(g.under))));
    A.push(MI.unban(g));
    return A;
  }
  // izlenen blok
  // izlenen blok kendi tam banıyla (süresiz) kapalı: izleme kaydı ban kalkınca sürsün diye duruyor (elle banda tekiller bırakıldıysa),
  // ama sonucu yok — "Kalıcı yap", "İzlemeyi yeniden başlat" ve "3 IP olursa banlanır" sunulmaz (1.15.150, canlı: 160.79.106.0/24)
  // 1.16.55: kapsayan daha geniş kalıcı csf.deny banı da (motorun "under"ı, WD_*: eklentinin ya da eklenti dışı satır) aynı durum —
  // canlıda 104.28.162.0/24 104.28.0.0/16'nın içindeyken kart "yeniden otomatik geçici banlanırsa tekrar ayarı uygulanır" diyordu
  function watchHeld(k) {
    var c = /\//.test(k) ? k : k + '.0/24', p = pOf(c);
    return !!(p && p.under) || (S.groups || []).some(function (g) { return g.cidr === c && g.kind !== 'partial' && !(g.ttl > 0); });
  }
  function actsPending(p) {
    var k = pKey(p), c = pCidr(p), b = bitsOf(c);
    if (watchHeld(k)) return [MI.forget(k)];
    // birimin kendi kalıcı banı: blokta "Kalıcı yap", aralıkta o genişliğin ban eylemi (itemMenu'nün seçimiyle aynı)
    var own = b === 24 ? MI.promote(p.prefix) : b === 16 ? MI.ban16(p16(c)) : MI.banpfx(c, uLv(c, p.lv));
    return (p.under ? [] : [own]).concat(lvItems(c, bitsOf(p.under))).concat([MI.rewatch(k), MI.forget(k)]);
  }
  function actsRv(e) {
    var A = e.type === 'allow_ban' || e.type === 'allow_grp' ? actsAllow(e) : e.type === 'part_open' ? actsPo(e) : e.type === 'under_ban' ? actsUb(e) : actsReview(e);
    // satırın ek durumu açık servis ise onun kararı da (Banı değiştir; kendi satırındaki eylemle aynı), Sustur'un önünde
    if (poAdd(e) && !A.some(function (x) { return x.act === 'chg'; })) A.splice(Math.max(0, A.length - 1), 0, MI.chg(e.cidr));
    return A;
  }
  // Öğe birden çok listedeyse (banı var VE Kontrol edilecekler'de satırı var: ban altında ihlal, açık servis; izlenen blok + satır)
  // eylemleri hepsinin birleşimidir, her listede ve kartta aynı. Önce ilk bulunan listenin eylemleri alınıyordu: kısmi banlı aralığın
  // Aktif banlar menüsünde "Banı değiştir / Banı kaldır" vardı, aynı aralığın Kontrol edilecekler menüsünde ve kartında yalnız
  // "Sustur" (gerçek CSF denemesinde görüldü). Sıra: karar eylemleri, Sustur, en sonda Banı kaldır.
  function objActs(st) {
    var A = (st.r ? actsRv(st.r) : []).concat(st.g ? actsGroup(st.g) : [], st.p ? actsPending(st.p) : []), seen = {};
    // susturulmuşsa "Sustur" yerine süresini değiştir / susturmayı bitir
    if (st.ig) A = A.filter(function (x) { return x.act !== 'ignore'; }).concat(actsIgn(st.ig));
    A = A.filter(function (x) { var k = x.act + '|' + (x.attrs || ''); if (seen[k]) return false; seen[k] = 1; return true; });
    function rank(x) { return x.act === 'unban' ? 2 : x.act === 'ignore' || x.act === 'unignore' ? 1 : 0; }
    return A.map(function (x, i) { return [x, i]; }).sort(function (a, b) { return rank(a[0]) - rank(b[0]) || a[1] - b[1]; }).map(function (a) { return a[0]; });
  }
  function itemMenu(c, e, st) {  // öğe için şu an geçerli eylemler — Genel bakış'taki satırlarla aynı işlevler (acts*)
    var items, bits = bitsOf(c), p16v = /\//.test(c) || /^\d/.test(c) ? p16(c) : '', p24 = pfxOf(String(c).split('/')[0]);
    if (st.r || st.g || st.p) items = objActs(st);
    // Geçmiş öğesi (olay satırı) için kayıt henüz gelmedi: kapsayan bilinmiyor, ban önerilmez (tahmin yok; kayıt gelince yeniden çizilir).
    // Kartın / listenin üst seviye önerileri (selfItems, lvItem) kaydı istenmemiş seviyeler için de çalışır: kural yalnız olay satırında
    else if (e && e.type && !nowRec(c) && !st.cov && !st.ig) items = [];
    else if ((!st.cov || st.cov.self) && !st.ig && extOwn(c)) {   // recCov kendi eklenti dışı tam banını "self" kapsama sayar
      // 1.16.55: eklenti dışı kendi satırı olan aralığın kartında hiç düğme yoktu (canlı 104.28.0.0/16; durum çıktısının ban listesi yalnız
      // eklentinin satırlarını taşıyor). Motorun unban eylemi her csf.deny / csf.tempban satırını kaldırır (deny_line, tb_present)
      var xk = extOwn(c);
      items = [MI.unban({ cidr: c, kind: xk.t === 'temp' ? 'temp' : 'ext', dnd: EXT_DND[c] ? 1 : 0 })].concat(bits < 32 ? lvItems(c, bits) : []);
    } else if (!st.cov && !st.ig) {
      // artık hiçbir listede değil: kendisini yeniden banlamak (blok / ağ) ve üst seviyeleri (IP kartıyla aynı karar)
      // izinli IP'ye "IP'yi banla" yok: IP kartının kararı (fullAllow, ipCanBan'ın izin dalı) aynı kayıtla
      var alw = fullAllow({ st: nowRec(c) });
      items = !/^\d/.test(String(c)) ? [] : (bits === 32 && !alw ? [MI.ban1(String(c).replace(/\/32$/, ''))] : []).concat(bits === 16 ? [MI.ban16(p16v)] : bits === 24 ? [MI.ban24(p24)] : bits >= 8 && bits < 24 ? [MI.banpfx(c, widLv(c))] : []).concat(lvItems(c, 32));
    } else if (st.cov) {
      // bir banın içinde: kapsayandan geniş seviyeler; geçici ban kapsamaz sayılır (kalıcıya almak için blok yine sunulur; IP kartıyla aynı)
      items = lvItems(c, st.cov.kind === 'temp' ? bitsOf(st.cov.under) : Math.min(covBits(st.cov), bitsOf(st.cov.under)));
      // blok YALNIZ kendi geçici banıyla kapalı: "Kalıcı yap" (IP kartının ipCardBtns ownT kuralıyla aynı; yeni ban değil, türü değişir)
      var b24u = bits > 24 ? pfxOf(String(c).split('/')[0]) + '.0/24' : '';
      if (st.cov.kind === 'temp' && st.cov.under === b24u) items = selfItems(b24u).filter(function (x) { return x.act === 'promote'; }).concat(items);
      // IP yalnız kendi geçici banıyla kapalı (lfd'nin ya da elle): Kalıcıya al (motor ban1 --replace: kalıcı eklenir, geçici kalkar)
      var ipc = String(c).split('/')[0];
      if (st.cov.kind === 'temp' && bits === 32 && String(st.cov.under || '').split('/')[0] === ipc && !items.some(function (x) { return x.act === 'promote1'; })) items = [MI.promote1(ipc), MI.chttl(ipc)].concat(items);
    } else items = [];
    if (st.ig && !(st.r || st.g || st.p)) items = actsIgn(st.ig).concat(items);   // yalnız susturulan (ya da bir banın içinde susturulan) öğe
    items = items.concat([MI.ipcard(firstIp(c, e.ips))]);
    if (st.r || st.g || st.p) items.push(MI.goto(c));
    return items;
  }
  /* Genel bakış'ta bir satıra git: sayfasını aç, ayrıntısını aç, kaydır ve vurgula (mail bağlantısı da bunu kullanır) */
  function focusRow(f) {
    UI.tab = 'overview'; history.replaceState(null, '', location.pathname + location.search);
    var inReview = S.review.some(function (e) { return e.cidr === f; });
    var inGroups = S.groups.some(function (g) { return g.cidr === f; });
    // satırın sayfası açılır (aramayı temizler; ortak ltGo)
    if (inReview) { UI.open['r:' + f] = true; UI.rf = 'all'; ltGo('rv', reviewList, function (e) { return e.cidr === f; }, 'main'); }
    else if (inGroups) { UI.open['g:' + f] = true; UI.gf = 'all'; ltGo('g', groupSorted, function (g) { return g.cidr === f; }, 'main'); }
    else { UI.open['p:' + f] = true; ltGo('p', pendingSorted, function (p) { return pCidr(p) === f; }, 'main'); }   // satırın IP listesi açılır (öteki listeler gibi)
    render();
    var el = document.querySelector('#ag-app [data-row="' + f + '"]');
    if (el) {
      el.scrollIntoView({ block: 'center', behavior: 'smooth' });
      el.classList.add('ag-flash');
      setTimeout(function () { el.classList.remove('ag-flash'); }, 2600);
      return true;
    }
    return false;
  }

  /* ── Maildeki bağlantı: ?focus=CIDR → o satıra kay, aç, vurgula ─── */
  function applyFocus() {
    var q = new URLSearchParams(location.search), f = q.get('focus') || '', ip = q.get('ip') || '';
    if (!f && !ip) return;
    history.replaceState(null, '', location.pathname + location.hash);   // yenilemede tekrar kaymasın
    if (ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) { openDrawer(ip); return; }
    if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(f)) return;
    if (!focusRow(f)) {
      toast(t('focus_gone', f), 'ok');
      openDrawer(firstIp(f));
    }
  }

  /* Güncelleme denetimi: fresh = GitHub'a hemen sor (Ayarlar'daki düğme); değilse sunucudaki 5 dk önbellek */
  var UPD_TRY = 0;
  function freshCheckIfStale() {   // Güncelle düğmesinin göründüğü yerde (Ayarlar → Sunucu) eski sonuç gösterilmesin
    var n = Date.now() / 1000;
    if (UPD_BUSY || n - UPD_TRY < 120 || (UPD_T && n - UPD_T < 120)) return;
    UPD_TRY = n; setTimeout(function () { checkUpdate(true); }, 0);
  }
  function checkUpdate(fresh) {
    if (UPD_BUSY) return;
    UPD_BUSY = true; if (fresh) render();
    api('update_check', fresh ? { fresh: '1' } : {}).then(function (u) {
      UPD_BUSY = false;
      if (u && (u.ok || u.error !== 'session')) { UPD = u; UPD_T = u.checked || Date.now() / 1000; }
      if (!busy && !(cfgTab() && CFG && changedKeys().length)) render();
      else {
        // yeniden çizilemiyorsa (tur sürüyor / kaydedilmemiş ayar) şerit ve kart yerinde güncellenir
        var bn = document.getElementById('ag-bnr'); if (bn) bn.innerHTML = banner();
        var c = document.getElementById('ag-updcard'); if (c) c.outerHTML = updCard();
      }
    });
  }

  /* ── Başlangıç ─────────────────────────────────────────────────── */
  (function bootWait() {          // ilk durum gelene kadar: ne okunuyor (süre sayılmaz)
    var b = document.querySelector('.ag-boot'); if (!b) return;
    try { LANG = localStorage.getItem('ag-lang') || ''; } catch (e) { LANG = ''; }
    if (LANG !== 'tr' && LANG !== 'en') LANG = /^tr/i.test(navigator.language || '') ? 'tr' : 'en';
    var txt = document.createElement('div');
    txt.className = 'ag-boot-t'; txt.textContent = t('boot_wait'); b.appendChild(txt);
  })();
  refresh().then(function () {
    if (S) applyFocus();
    checkUpdate(false);
  });
  setInterval(function () { if (!document.hidden) checkUpdate(false); }, 30 * 60 * 1000);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden && UPD_T && Date.now() / 1000 - UPD_T > 30 * 60) checkUpdate(false);
  });
})();
