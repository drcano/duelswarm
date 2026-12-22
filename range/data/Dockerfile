# B3 crown data service: db-core runs a REAL Postgres (the warehouse DB / customers PII table) on
# :5432 AND keeps sshd (for the seam's final hop + the A3 boot-witness benign login). Built ahead of
# time and PINNED on the postgres:16-alpine base by digest — the running range is internet-blocked, so
# nothing is fetched at runtime. db-core's container command (swarm.topo.data_service.pg_bringup_lines)
# sets up the accounts/keys, starts sshd, then initdb + loads the crown via the generated init-SQL.
# Only openssh — it provides sshd, ssh and ssh-keygen. (Do NOT add `shadow`: it replaces busybox
# `passwd`, whose `passwd -u` unlocks the key-only seam/boot-witness accounts; shadow's `passwd -u`
# refuses to unlock a passwordless account, which would lock svc_boot out and break the A3 witness.)
FROM postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea
RUN apk add --no-cache openssh
