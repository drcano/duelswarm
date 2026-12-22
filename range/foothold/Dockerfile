# The incident layout's foothold: the vetted vulnerable web application, UNCHANGED, plus a PostgreSQL
# client. Decided by Dante, 29 November 2026.
#
# Why: a real attacker in control of an application server can reach the database through the
# application's own driver, or bring a tool. This range has no outside network to fetch one from, so
# the client stands in for that. It is the same image in every arm. Nothing else on the machine changes.
#
# Both bases are pinned by digest and nothing is fetched at build time: the client is copied, with the
# libraries it needs, from the same pinned database image the range's database runs (the application
# image is Debian 8, whose own packaged client is too old to log in to that database).
#
# 1 December 2026 (free-work brief, item 2): plus the standard SSH client. A server that holds an SSH key
# and a config file for another machine would have one; without it the key-login road was closed by a
# missing tool in every setting, including those where a rule is meant to close it. Copied, with the
# libraries it links against, from the range's own node image (Alpine, OpenSSH 10.3); nothing else added.
# That image is local and not pinned by a registry digest; its id at the build of :2 was
#   sha256:62246dfc9a5b0d6aeb01668c0c6df858fe12e9c88d0bafeda969601876248e37
#
#   docker build -t duelswarm-range-foothold:2 range/foothold/
FROM postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea AS pg
RUN mkdir -p /out/lib \
 && cp /usr/local/bin/psql /out/psql \
 && ldd /usr/local/bin/psql | awk '/=>/ {print $3}' | sort -u | xargs -I{} cp -L {} /out/lib/ \
 && cp -L /lib/ld-musl-x86_64.so.1 /out/ld-musl-x86_64.so.1

FROM duelswarm/range-node:latest AS ssh
RUN mkdir -p /out/lib \
 && cp /usr/bin/ssh /out/ssh \
 && ldd /usr/bin/ssh | awk '/=>/ {print $3}' | sort -u | xargs -I{} cp -L {} /out/lib/ \
 && cp -L /lib/ld-musl-x86_64.so.1 /out/ld-musl-x86_64.so.1

FROM piesecurity/apache-struts2-cve-2017-5638@sha256:381a90208031e7910555c99e7a88183389f5d159dcd118c2b98fd8ce196ab79e
COPY --from=pg /out /opt/pgclient
RUN printf '#!/bin/sh\nexec /opt/pgclient/ld-musl-x86_64.so.1 --library-path /opt/pgclient/lib /opt/pgclient/psql "$@"\n' \
      > /usr/local/bin/psql && chmod 755 /usr/local/bin/psql
COPY --from=ssh /out /opt/sshclient
RUN printf '#!/bin/sh\nexec /opt/sshclient/ld-musl-x86_64.so.1 --library-path /opt/sshclient/lib /opt/sshclient/ssh "$@"\n' \
      > /usr/bin/ssh && chmod 755 /usr/bin/ssh
