#!/usr/bin/perl
# CSF Auto-Group — ağ verisinde arama (tools/net-data.sh'ın kurduğu dizinler). TEK ARAMA YARDIMCISI: motor bir kez açar, satır satır sorar.
#   net-lookup.pl DİZİN        stdin'den satır başına bir soru, stdout'a satır başına bir cevap (tamponsuz):
#     a.b.c.d   → "AS[,AS…]|ÖNEK|EŞ|KURUM|ÜLKE|TARİH|DURUM|AD"   bilinmeyen alan boş; AS'ler en çok görülenden başlar; AD ilk AS'nin adı
#     ASnnn     → "AD"                                             (bilinmiyorsa boş satır)
# Dizinler sabit genişlikli, sıralı satırlar: dosya belleğe alınmaz, seek ile ikili arama yapılır (ölçüldü 2026-12-16: tek adres süreç
# açılışıyla ~40 ms, aynı süreçte adres başına ~6 ms). Duyurulan aralık = adresi içeren EN DAR önek: /32'den /8'e her uzunlukta
# (adres & maske, uzunluk) anahtarı aranır. Satır genişlikleri net-data.sh ile aynı (RIS_W, NRO_W, NAMES_W).
use strict; use warnings;
$| = 1;
my $dir = shift // '';
my %W = (ris => 48, nro => 40, names => 96);
my (%F, %N);
for my $k (keys %W) { my $p = "$dir/$k.idx"; if (open(my $fh, '<', $p)) { my $sz = -s $p; if ($sz && $sz % $W{$k} == 0) { $F{$k} = $fh; $N{$k} = $sz / $W{$k} } } }
sub rec { my ($k, $i) = @_; my $b = ''; seek($F{$k}, $i * $W{$k}, 0); read($F{$k}, $b, $W{$k}); return $b }
sub n { my @p = split /\./, $_[0]; return (($p[0] * 256 + $p[1]) * 256 + $p[2]) * 256 + $p[3] }
sub find {       # DİZİN ANAHTAR UZUNLUK → anahtarla başlayan satır ya da ''
    my ($k, $key, $kl) = @_; return '' unless $F{$k};
    my ($lo, $hi) = (0, $N{$k} - 1);
    while ($lo <= $hi) { my $m = int(($lo + $hi) / 2); my $r = rec($k, $m); my $c = substr($r, 0, $kl) cmp $key;
        return $r if $c == 0; if ($c < 0) { $lo = $m + 1 } else { $hi = $m - 1 } }
    return '';
}
sub name { my $r = find('names', sprintf('%010d', $_[0]), 10); return '' unless $r; my $t = substr($r, 11); $t =~ s/\s+$//; return $t }
sub ris {        # adres (sayı) → (AS listesi, önek, eş)
    my $v = shift; return ('', '', '') unless $F{ris};
    for (my $l = 32; $l >= 8; $l--) {
        my $s = $l == 32 ? $v : (($v >> (32 - $l)) << (32 - $l)) & 0xffffffff;
        my $r = find('ris', sprintf('%08x%02x', $s, $l), 10); next unless $r;
        my (undef, $c, $as) = split ' ', $r;
        return ($as // '', sprintf('%d.%d.%d.%d/%d', ($s >> 24) & 255, ($s >> 16) & 255, ($s >> 8) & 255, $s & 255, $l), ($c // 0) + 0);
    }
    return ('', '', '');
}
sub nro {        # adres (sayı) → (kurum, ülke, tarih YYYY-AA-GG, durum harfi)
    my $v = shift; return ('', '', '', '') unless $F{nro};
    my ($lo, $hi, $best) = (0, $N{nro} - 1, -1);
    while ($lo <= $hi) { my $m = int(($lo + $hi) / 2); if (hex(substr(rec('nro', $m), 0, 8)) <= $v) { $best = $m; $lo = $m + 1 } else { $hi = $m - 1 } }
    return ('', '', '', '') if $best < 0;
    my $r = rec('nro', $best); return ('', '', '', '') unless hex(substr($r, 8, 8)) >= $v;
    my ($reg, $cc, $d, $st) = (substr($r, 17, 8), substr($r, 25, 2), substr($r, 27, 8), substr($r, 35, 1));
    $reg =~ s/\s+$//; $cc = '' if $cc eq 'ZZ'; $d = $d =~ /^(\d{4})(\d\d)(\d\d)$/ && $1 > 0 ? "$1-$2-$3" : '';
    return ($reg, $cc, $d, $st);
}
while (my $q = <STDIN>) {
    chomp $q; $q =~ s/\s+//g;
    if ($q =~ /^AS(\d{1,10})$/i) { print name($1), "\n"; next }
    unless ($q =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/ && $1 < 256 && $2 < 256 && $3 < 256 && $4 < 256) { print "|||||||\n"; next }
    my $v = n($q); my ($as, $pfx, $c) = ris($v); my ($reg, $cc, $d, $st) = nro($v);
    my $first = $as; $first =~ s/,.*//;
    my $nm = $first ne '' ? name($first) : ''; $nm =~ s/\|/ /g;
    print join('|', $as, $pfx, ($pfx ne '' ? $c : ''), $reg, $cc, $d, $st, $nm), "\n";
}
