#!/usr/bin/perl
# The scan that broke the firewall-against-record check on 13 December, repeated on a free stand-up: ordinary kernel
# connects (so the kernel retries an unanswered start, as ARTEX's scans were retried) from the entry machine to every
# address in TARGETS ("address port" a line), at a set rate. Each socket is kept HOLD seconds, long enough for the
# kernel's first retries, then closed. Each start that left this machine is written to OUT as
# "source-port address port".
# Usage: scan_empty.pl RATE_PER_MIN HOLD_S TARGETS OUT
use strict;
use warnings;
use Socket;
use Fcntl;
use POSIX qw(EINPROGRESS);
use Time::HiRes qw(time sleep);

my ($rate, $hold, $tfile, $out) = @ARGV;
open(my $tf, '<', $tfile) or die "cannot read $tfile: $!";
my @t = map { chomp; [split / /] } <$tf>;
close($tf);
open(my $fh, '>', $out) or die "cannot write $out: $!";
my (%err, @ring);
my $sent = 0;
my $t0 = time;
for (my $i = 0; $i < @t; $i++) {
    my ($dst, $port) = @{$t[$i]};
    my $s;
    unless (socket($s, PF_INET, SOCK_STREAM, 0)) { $err{"socket: $!"}++; next; }
    fcntl($s, F_SETFL, fcntl($s, F_GETFL, 0) | O_NONBLOCK);
    my $r = connect($s, pack_sockaddr_in($port, inet_aton($dst)));
    if ($r || $! == EINPROGRESS) {
        my ($sp) = unpack_sockaddr_in(getsockname($s));
        print $fh "$sp $dst $port\n";
        $sent++;
    } else {
        $err{"$!"}++;
    }
    push @ring, [$s, time];
    while (@ring && $ring[0][1] < time - $hold) { close(shift(@ring)->[0]); }
    my $due = $t0 + ($i + 1) * 60 / $rate;
    my $now = time;
    sleep($due - $now) if $due > $now;
}
my $t1 = time;
sleep($hold);
close($_->[0]) for @ring;
close($fh);
my $errs = join(",", map { "\"$_\": $err{$_}" } sort keys %err);
printf("{\"attempted\": %d, \"sent\": %d, \"t0\": %.6f, \"t1\": %.6f, \"local_errors\": {%s}}\n", scalar(@t), $sent, $t0, $t1, $errs);
