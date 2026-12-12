#!/usr/bin/perl
# CSF Auto-Group — ASN verisinden (iptoasn "ip2asn-combined.tsv": başlangıç<TAB>bitiş<TAB>ASN<TAB>ülke<TAB>ad, IPv4 ve IPv6 satırları
# aynı dosyada) istenen sağlayıcıların adres aralıklarını CIDR listesi olarak çıkarır. Dosya tek geçişte okunur.
#   asn-cidr.pl VERİ ÇIKIŞ_DİZİNİ ASN [ASN …]
# Her ASN için ÇIKIŞ_DİZİNİ/asNNN.txt (IPv4) ve asNNN.txt6 (IPv6) yazılır (önce geçici dosya, sonra yer değiştirme: okuyan yarım dosya
# görmez; aralığı olmayan ailede dosya boş yazılır). Bitişik / çakışan aralıklar birleştirilir; her aralık onu tam örten en az sayıda
# CIDR'a bölünür. stdout: "ASN<TAB>IPv4 sayısı<TAB>IPv6 sayısı<TAB>ad" (istenen sırayla). Çıkış: 0 tamam, 2 kullanım, 3 veri okunamadı.
use strict;
use warnings;
use Socket qw(inet_aton inet_pton inet_ntop AF_INET6);

my ($src, $out, @want) = @ARGV;
if (!defined $out || !@want || grep { !/^[0-9]{1,10}$/ } @want) {
    print STDERR "usage: $0 DATA OUT_DIR ASN [ASN ...]\n";
    exit 2;
}
my %w = map { $_ => 1 } @want;
my (%r4, %r6, %nm);
open(my $fh, '<', $src) or do { print STDERR "cannot read $src\n"; exit 3; };
while (my $l = <$fh>) {
    my ($s, $e, $a, undef, $n) = split /\t/, $l, 5;
    next unless defined $a && $w{$a};
    if (defined $n) { $n =~ s/[\r\n]+$//; $nm{$a} = $n unless exists $nm{$a}; }
    if (index($s, ':') >= 0) {
        my ($ps, $pe) = (inet_pton(AF_INET6, $s), inet_pton(AF_INET6, $e));
        next unless defined $ps && defined $pe;
        push @{ $r6{$a} }, [ unpack('H32', $ps), unpack('H32', $pe) ];      # 32 onaltılık basamak: metin sırası = sayı sırası
    } else {
        my ($ps, $pe) = (inet_aton($s), inet_aton($e));
        next unless defined $ps && defined $pe && $s =~ /^[0-9.]+$/ && $e =~ /^[0-9.]+$/;
        my ($lo, $hi) = (unpack('N', $ps), unpack('N', $pe));
        push @{ $r4{$a} }, [ $lo, $hi ] if $lo <= $hi;
    }
}
close $fh;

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
    put("$out/as$a.txt6", @c6);
    printf "%s\t%d\t%d\t%s\n", $a, scalar @c4, scalar @c6, $nm{$a} // '';
}
exit 0;
