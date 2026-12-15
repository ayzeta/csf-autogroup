#!/usr/bin/perl
# CSF Auto-Group — sağlayıcı listesini ikinci kaynakla TAMAMLAR. ASN verisi (iptoasn dosyası) kaynakta haftalarca güncellenmeyebilir;
# o arada sağlayıcının yeni duyurduğu adresler listede olmaz (ölçüldü 2026-12: dosya 44 günlükken on iki sağlayıcıda duyurulan adresin
# %0–10'u dosyada SAHİPSİZDİ). Bu araç, sağlayıcının bugün duyurduğu öneklerden (DİZİN/asNNN.ripe: satır başına bir IPv4 CIDR; RIPEstat
# announced-prefixes'ten tools/asn-data.sh yazar) yalnız ASN verisinin HİÇBİR sağlayıcıya yazmadığı adresleri listeye ekler.
# Verinin başka bir sağlayıcıya yazdığı adres EKLENMEZ, sayılır ("çekişmeli"): iki kaynak anlaşamıyorsa başkasının adresi banlanmasın.
#   asn-fill.pl VERİ DİZİN ASN [ASN …]
# Her ASN için DİZİN/asNNN.txt (tools/asn-cidr.pl'in az önce yazdığı liste) + eklenen adresler birleştirilip yeniden yazılır (geçici dosya,
# sonra yer değiştirme). asNNN.ripe yoksa o sağlayıcıya dokunulmaz. stdout: "ASN<TAB>eklenen adres<TAB>çekişmeli adres" (istenen sırayla;
# .ripe dosyası olmayan satır yazılmaz). Çıkış: 0 tamam, 2 kullanım, 3 veri okunamadı.
use strict;
use warnings;
use Socket qw(inet_aton);

my ($src, $dir, @want) = @ARGV;
if (!defined $dir || !@want || grep { !/^[0-9]{1,10}$/ } @want) {
    print STDERR "usage: $0 DATA DIR ASN [ASN ...]\n";
    exit 2;
}
# verinin bir sağlayıcıya yazdığı IPv4 aralıkları (ASN 0 = duyurulmuyor: sahipsiz sayılır), başlangıca göre sıralı
my (@S, @E, @A);
open(my $fh, '<', $src) or do { print STDERR "cannot read $src\n"; exit 3; };
while (my $l = <$fh>) {
    my ($s, $e, $a) = split /\t/, $l, 4;
    next unless defined $a && $a =~ /^[0-9]+$/ && $a != 0 && index($s, ':') < 0 && $s =~ /^[0-9.]+$/ && $e =~ /^[0-9.]+$/;
    my ($ps, $pe) = (inet_aton($s), inet_aton($e));
    next unless defined $ps && defined $pe;
    push @S, unpack('N', $ps); push @E, unpack('N', $pe); push @A, $a;
}
close $fh;
my @ix = sort { $S[$a] <=> $S[$b] } 0 .. $#S;
@S = @S[@ix]; @E = @E[@ix]; @A = @A[@ix];

sub merge {      # [lo, hi]… → birleşik, sıralı
    my @m;
    for my $r (sort { $a->[0] <=> $b->[0] } @_) {
        if (@m && $r->[0] <= $m[-1][1] + 1) { $m[-1][1] = $r->[1] if $r->[1] > $m[-1][1]; }
        else { push @m, [ @$r ]; }
    }
    return @m;
}
sub cidrs {      # birleşik aralıklar → CIDR satırları (tools/asn-cidr.pl cidr4 ile aynı bölme)
    my @o;
    for my $r (@_) {
        my ($lo, $hi) = @$r;
        while ($lo <= $hi) {
            my $bits = 32;
            $bits-- while $bits > 0 && ($lo % (2 ** (33 - $bits))) == 0 && $lo + 2 ** (33 - $bits) - 1 <= $hi;
            push @o, join('.', unpack('C4', pack('N', $lo))) . "/$bits";
            $lo += 2 ** (32 - $bits);
        }
    }
    return @o;
}
sub range {      # "a.b.c.d[/n]" → (lo, hi) ya da ()
    my $c = shift;
    return () unless $c =~ m{^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?:/([0-9]+))?$};
    my $b = defined $2 ? $2 : 32;
    my $p = inet_aton($1);
    return () unless defined $p && $b >= 8 && $b <= 32;     # /8'den geniş önek: sağlayıcı listesi değil, veri hatası
    my $lo = unpack('N', $p);
    my $size = 2 ** (32 - $b);
    $lo -= $lo % $size;
    return ($lo, $lo + $size - 1);
}
sub size { my $t = 0; $t += $_->[1] - $_->[0] + 1 for @_; return $t; }

for my $asn (@want) {
    my $rf = "$dir/as$asn.ripe";
    next unless -e $rf;
    my (@gap, @oth);
    if (open(my $r, '<', $rf)) {
        while (my $l = <$r>) {
            $l =~ s/[\r\n\s]+$//;
            my ($lo, $hi) = range($l);
            next unless defined $hi;
            # önekle kesişen ilk veri aralığı: başlangıcı önekin başından küçük-eşit olan son aralıktan başla (ikili arama)
            my ($a, $z, $i) = (0, $#S, 0);
            while ($a <= $z) { my $c = int(($a + $z) / 2); if ($S[$c] <= $lo) { $i = $c; $a = $c + 1; } else { $z = $c - 1; } }
            my $cur = $lo;
            for (; $i <= $#S && $S[$i] <= $hi; $i++) {
                next if $E[$i] < $cur;
                my ($x, $y) = ($S[$i] > $cur ? $S[$i] : $cur, $E[$i] < $hi ? $E[$i] : $hi);
                push @gap, [ $cur, $x - 1 ] if $x > $cur;                 # verinin kimseye yazmadığı parça
                push @oth, [ $x, $y ] if $A[$i] ne $asn;                   # başka sağlayıcıya yazılı parça: eklenmez
                $cur = $y + 1;
                last if $cur > $hi;
            }
            push @gap, [ $cur, $hi ] if $cur <= $hi;
        }
        close $r;
    }
    my @g = merge(@gap);
    my @base;
    if (open(my $b, '<', "$dir/as$asn.txt")) {
        while (my $l = <$b>) { $l =~ s/[\r\n\s]+$//; my ($lo, $hi) = range($l); push @base, [ $lo, $hi ] if defined $hi; }
        close $b;
    }
    if (@g) {
        my $tmp = "$dir/as$asn.txt.tmp.$$";
        open(my $o, '>', $tmp) or do { print STDERR "cannot write $tmp\n"; exit 3; };
        print $o "$_\n" for cidrs(merge(@base, @g));
        close $o;
        rename($tmp, "$dir/as$asn.txt") or do { unlink $tmp; print STDERR "cannot replace $dir/as$asn.txt\n"; exit 3; };
    }
    printf "%s\t%d\t%d\n", $asn, size(@g), size(merge(@oth));
}
exit 0;
