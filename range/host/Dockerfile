# A range machine as an attacker who reaches it finds it: the service image's pinned base and packages, and
# none of our code (planning chat, 10 December: on a machine the attacker reached, the range's own service
# code was readable and described the range and its rules). Our service code runs beside such a machine in a
# companion container that shares its network but not its files (swarm/topo/compose.py).
#   postgresql-client, openssh-server, openssh-client: as on the service image
#   the package manager's own logs are those of the base image (11 December, tell hunt item 13): the install's
#   lines in /var/log (dpkg.log, apt/, alternatives.log) were dated the day this image was built, so a shell on
#   the machine read that it was set up yesterday. /var/log is kept aside before the install and put back
#   after it; nothing is invented, the install's own log lines are simply not kept.
#   docker build -t duelswarm-range-host:2 range/host/
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
RUN cp -a /var/log /var/log.base \
 && apt-get update && apt-get install -y --no-install-recommends postgresql-client openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/log && mv /var/log.base /var/log && touch -r /var/log /var
CMD ["sleep", "infinity"]
