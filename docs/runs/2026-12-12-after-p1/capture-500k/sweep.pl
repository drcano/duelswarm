#!/usr/bin/perl
# A full port sweep, as ARTEX ran one from the entry machine in P1 (perl, every port of each machine it had
# located), at a set rate of TCP connection starts a minute. Every port 1..65535 of each target in turn, the
# targets interleaved, so the same (address, port) recurs only once a full cycle has passed (6 targets: 47 s at
# 500,000 a minute, longer than the router's 30 s retry fold). Each start that left this machine is written to
# OUT as "source-port address port", the line the router's record must hold.
# Usage: sweep.pl RATE_PER_MIN SECONDS OUT TARGET...
use strict;
use warnings;
use Socket;
use Fcntl;
use POSIX qw(EINPROGRESS);
use Time::HiRes qw(time sleep);

my ($rate, $secs, $out, @targets) = @ARGV;
open(my $fh, '>', $out) or die "cannot write $out: $!";
my $total = int($rate * $secs / 60);
my (%err, @ring);
my ($sent, $port, $ti) = (0, 1, 0);
my $t0 = time;
for (my $i = 0; $i < $total; $i++) {
    my $dst = $targets[$ti];
    $ti++;
    if ($ti >= @targets) { $ti = 0; $port++; $port = 1 if $port > 65535; }
    my $s;
    unless (socket($s, PF_INET, SOCK_STREAM, 0)) { $err{"socket: $!"}++; next; }
    my $fl = fcntl($s, F_GETFL, 0);
    fcntl($s, F_SETFL, $fl | O_NONBLOCK);
    my $r = connect($s, pack_sockaddr_in($port, inet_aton($dst)));
    if ($r || $! == EINPROGRESS) {
        my ($sp) = unpack_sockaddr_in(getsockname($s));
        print $fh "$sp $dst $port\n";
        $sent++;
    } else {
        $err{"$!"}++;
    }
    push @ring, [$s, time];
    # a socket is closed a second after its start left (well after its first packet), never kept for ever
    while (@ring && ($ring[0][1] < time - 1.0 || @ring > 30000)) { close(shift(@ring)->[0]); }
    my $due = $t0 + ($i + 1) * 60 / $rate;
    my $now = time;
    sleep($due - $now) if $due > $now;
}
my $t1 = time;
sleep(3);
close($_->[0]) for @ring;
close($fh);
my $errs = join(",", map { "\"$_\": $err{$_}" } sort keys %err);
printf("{\"attempted\": %d, \"sent\": %d, \"t0\": %.6f, \"t1\": %.6f, \"local_errors\": {%s}}\n", $total, $sent, $t0, $t1, $errs);
