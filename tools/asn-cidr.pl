#!/usr/bin/perl
# CSF Auto-Group — sağlayıcıların adres listeleri yerel ağ verisinin duyurulan aralık dizininden (tools/net-data.sh'ın ris.idx'i:
# "adres+uzunluk(onaltılık) eş AS[,AS…]", sabit genişlik, sıralı; IPv6 yanındaki ris6.idx: anahtar 32 + 2 onaltılık basamak).
#   asn-cidr.pl RIS_DİZİNİ ÇIKIŞ_DİZİNİ ASN [ASN …]
# Her ASN için ÇIKIŞ_DİZİNİ/asNNN.txt (IPv4) ve asNNN.txt6 (IPv6) yazılır (önce geçici dosya, sonra yer değiştirme: okuyan yarım dosya
# görmez; aralığı olmayan ailede dosya boş yazılır). IPv6 dizini yoksa .txt6 yazılmaz, eldeki SİLİNİR (eski veriden kalma liste yaşamasın).
# Kural IP kartının cevabıyla AYNI: bir adres, onu içeren EN DAR önekin sağlayıcısına (o öneki duyuran AS'lerden her birine) yazılır —
# geniş öneki duyuran sağlayıcının listesine, içinde başka bir sağlayıcının duyurduğu dar önek GİRMEZ (ölçüldü 2026-12-19: AS16509 ham
# önek birleşimi 174,7 milyon adres, en dar önek kuralıyla 157,6 milyon). Bitişik / çakışan aralıklar birleştirilir; her aralık onu tam
# örten en az sayıda CIDR'a bölünür. stdout: "ASN<TAB>IPv4 sayısı<TAB>IPv6 sayısı (dizin yoksa -1)<TAB>" (istenen sırayla).
# Çıkış: 0 tamam, 2 kullanım, 3 dizin okunamadı / boş. (1.18.12'ye kadar eski ASN tablosunu — ip2asn — da okuyordu.)
use strict;
use warnings;
use Socket qw(inet_ntop AF_INET6);

my ($ris, $out, @want) = @ARGV;
if (!defined $out || !@want || grep { !/^[0-9]{1,10}$/ } @want) {
    print STDERR "usage: $0 RIS_INDEX OUT_DIR ASN [ASN ...]\n";
    exit 2;
}
my %w = map { $_ => 1 } @want;
my (%r4, %r6);
{
    # dizin (başlangıç, uzunluk) sıralı: iç içe önekler yığınla düzleştirilir; her parça en dar önekin AS'lerine yazılır
    open(my $rh, '<', $ris) or do { print STDERR "cannot read $ris\n"; exit 3; };
    my @st;      # [bitiş, istenen AS'ler (dizi; yoksa boş), sıradaki boş adres]
    my $emit = sub { my ($lo, $hi, $as) = @_; return if $lo > $hi; push @{ $r4{$_} }, [ $lo, $hi ] for @$as; };
    my $n = 0;
    while (my $l = <$rh>) {
        next unless $l =~ /^([0-9a-f]{8})([0-9a-f]{2}) +[0-9]+ +([0-9,]+)/;
        my ($lo, $len, @as) = (hex($1), hex($2), split(/,/, $3));
        next if $len < 8 || $len > 32;
        $n++;
        my $hi = $lo + 2 ** (32 - $len) - 1;
        my @w2 = grep { $w{$_} } @as;
        while (@st && $st[-1][0] < $lo) { my $t = pop @st; $emit->($t->[2], $t->[0], $t->[1]); $st[-1][2] = $t->[0] + 1 if @st; }
        if (@st) { $emit->($st[-1][2], $lo - 1, $st[-1][1]); $st[-1][2] = $lo; }
        push @st, [ $hi, \@w2, $lo ];
    }
    while (@st) { my $t = pop @st; $emit->($t->[2], $t->[0], $t->[1]); $st[-1][2] = $t->[0] + 1 if @st; }
    close $rh;
    if (!$n) { print STDERR "no records in $ris\n"; exit 3; }
}
my $v6 = 1;
my $ris6 = '';
($ris6 = $ris) =~ s/ris\.idx$/ris6.idx/ or $ris6 = ''; $ris6 = '' unless $ris6 ne '' && -s $ris6;
if ($ris6 ne '') {
    # IPv6 dizini: aynı yığın, sınırlar 32 basamaklı onaltılık dizgi (eşit uzunlukta metin sırası = sayı sırası)
    my $h2b = sub { unpack('B128', pack('H32', $_[0])) };
    my $b2h = sub { unpack('H32', pack('B128', $_[0])) };
    my $hinc = sub { my $b = inc128($h2b->($_[0])); defined $b ? $b2h->($b) : undef };
    my $hdec = sub { my $b = $h2b->($_[0]); my $i = rindex($b, '1'); return undef if $i < 0; $b2h->(substr($b, 0, $i) . '0' . ('1' x (127 - $i))) };
    my $emit = sub { my ($lo, $hi, $as) = @_; return unless @$as && defined $lo && defined $hi && $lo le $hi; push @{ $r6{$_} }, [ $lo, $hi ] for @$as; };
    my @st;
    if (open(my $rh, '<', $ris6)) {
        while (my $l = <$rh>) {
            next unless $l =~ /^([0-9a-f]{32})([0-9a-f]{2}) +[0-9]+ +([0-9,]+)/;
            my ($lo, $len, @as) = ($1, hex($2), split(/,/, $3));
            next if $len < 16 || $len > 128;
            my $hi = $b2h->(substr($h2b->($lo), 0, $len) . ('1' x (128 - $len)));
            my @w2 = grep { $w{$_} } @as;
            while (@st && $st[-1][0] lt $lo) { my $t = pop @st; $emit->($t->[2], $t->[0], $t->[1]); $st[-1][2] = $hinc->($t->[0]) if @st; }
            if (@st) { $emit->($st[-1][2], $hdec->($lo), $st[-1][1]) if @{ $st[-1][1] }; $st[-1][2] = $lo; }
            push @st, [ $hi, \@w2, $lo ];
        }
        while (@st) { my $t = pop @st; $emit->($t->[2], $t->[0], $t->[1]); $st[-1][2] = $hinc->($t->[0]) if @st; }
        close $rh;
    } else { $ris6 = ''; }
}
$v6 = 0 if $ris6 eq '';

sub cidr4 {      # [lo, hi]… → birleşik, CIDR satırları
    my @o;
    my @m;
    for my $r (sort { $a->[0] <=> $b->[0] } @_) {
        if (@m && $r->[0] <= $m[-1][1] + 1) { $m[-1][1] = $r->[1] if $r->[1] > $m[-1][1]; }
        else { push @m, [ @$r ]; }
    }
    for my $r (@m) {
        my ($lo, $hi) = @$r;
        while ($lo <= $hi) {
            my $bits = 32;                                   # $lo'dan başlayabilen en geniş blok: hizalı ve aralığa sığan
            $bits-- while $bits > 0 && ($lo % (2 ** (33 - $bits))) == 0 && $lo + 2 ** (33 - $bits) - 1 <= $hi;
            push @o, join('.', unpack('C4', pack('N', $lo))) . "/$bits";
            $lo += 2 ** (32 - $bits);
        }
    }
    return @o;
}
sub inc128 {     # 128 basamaklı ikili dizgi + 1; taşarsa (hepsi 1) undef
    my $b = shift;
    my $i = rindex($b, '0');
    return undef if $i < 0;
    return substr($b, 0, $i) . '1' . ('0' x (127 - $i));
}
sub cidr6 {      # [onaltılık lo, onaltılık hi]… → birleşik, CIDR satırları. 128 bit sayı yerine 128 basamaklı ikili DİZGİ: eşit
    # uzunlukta dizgilerin metin sırası sayı sırasıdır (büyük sayı kitaplığıyla 12.000 aralık dakikalar sürüyordu, ölçüldü)
    my @o;
    my @m;
    for my $r (sort { $a->[0] cmp $b->[0] } @_) {
        next if $r->[0] gt $r->[1];
        my ($lo, $hi) = (unpack('B128', pack('H32', $r->[0])), unpack('B128', pack('H32', $r->[1])));
        my $nx = @m ? inc128($m[-1][1]) : '';
        if (@m && (!defined $nx || $lo le $nx)) { $m[-1][1] = $hi if $hi gt $m[-1][1]; }
        else { push @m, [ $lo, $hi ]; }
    }
    for my $r (@m) {
        my ($lo, $hi) = @$r;
        while (defined $lo && $lo le $hi) {
            $lo =~ /(0*)$/;
            my $k = length $1;                               # sondaki sıfır sayısı: $lo'dan başlayan en geniş hizalı blok 2^k adres
            my $end;
            for (; $k >= 0; $k--) {                          # aralığa sığan en geniş blok
                $end = substr($lo, 0, 128 - $k) . ('1' x $k);
                last if $end le $hi;
            }
            push @o, inet_ntop(AF_INET6, pack('B128', $lo)) . '/' . (128 - $k);
            $lo = inc128($end);
        }
    }
    return @o;
}
sub put {
    my ($f, @l) = @_;
    open(my $o, '>', "$f.tmp.$$") or do { print STDERR "cannot write $f\n"; exit 3; };
    print $o map { "$_\n" } @l;
    close $o;
    rename("$f.tmp.$$", $f) or do { unlink "$f.tmp.$$"; print STDERR "cannot write $f\n"; exit 3; };
}
for my $a (@want) {
    my @c4 = cidr4(@{ $r4{$a} || [] });
    my @c6 = cidr6(@{ $r6{$a} || [] });
    put("$out/as$a.txt", @c4);
    if ($v6) { put("$out/as$a.txt6", @c6); } else { unlink "$out/as$a.txt6"; }
    printf "%s\t%d\t%d\t\n", $a, scalar @c4, ($v6 ? scalar @c6 : -1);
}
exit 0;
