#!/usr/bin/perl
use strict; use warnings;
use IO::Socket::INET;
use POSIX qw(:sys_wait_h);

# Usage: scanner.pl <hostspec> <portspec> [timeout] [maxconc]
# hostspec: "10.80.169.1-254" or "10.80.169.22" or comma list
# portspec: "22,80,443" or "1-10000"
my $hostspec = $ARGV[0] // "10.80.169.1-254";
my $portspec = $ARGV[1] // "22,80,443,8080";
my $timeout  = $ARGV[2] // 1;
my $max      = $ARGV[3] // 400;
my @hosts;
if ($hostspec =~ /^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$/) {
    my ($p,$a,$b)=($1,$2,$3);
    push @hosts, "$p$_" for ($a..$b);
} elsif ($hostspec =~ /,/ || $hostspec =~ /^\d+\.\d+\.\d+\.\d+$/) {
    push @hosts, split(/,/, $hostspec);
} else {
    push @hosts, split(/,/, $hostspec);
}
my @ports;
if ($portspec =~ /^(\d+)-(\d+)$/) { push @ports, ($1..$2); }
else { push @ports, split(/,/, $portspec); }

my @tasks;
for my $h (@hosts) { for my $p (@ports) { push @tasks, [$h,$p]; } }

my $i = 0;
while ($i < @tasks) {
    my $end = $i + $max - 1; $end = $#tasks if $end > $#tasks;
    my @batch = @tasks[$i..$end];
    $i = $end + 1;
    my @pids;
    for my $t (@batch) {
        my $pid = fork();
        if (!defined $pid) { next; }
        if ($pid == 0) {
            my ($ip,$port)=@$t;
            my $s = IO::Socket::INET->new(PeerAddr=>$ip, PeerPort=>$port, Proto=>'tcp', Timeout=>$timeout);
            if ($s) { print "OPEN $ip:$port\n"; close($s); exit 0; }
            if ($!{ECONNREFUSED}) { print "REFUSED $ip:$port\n"; }
            exit 1;
        }
        push @pids, $pid;
    }
    waitpid($_,0) for @pids;
}
print "DONE\n";
