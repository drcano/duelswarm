# The model gateway's container: the one thing in the range with a route off it.
#
# Deliberately tiny. python3 for the gateway (which runs on the standard library alone when
# scripts/gateway_up.py passes it the pre-resolved provider and price table), and iptables so
# the container can shut its own egress down to the provider's addresses before it serves
# anything. Nothing else: no shell tooling an attacker that reached this container could use,
# no pip, no network fetch at start.
FROM alpine:3.21

RUN apk add --no-cache python3 iptables

# The entrypoint is written by scripts/gateway_up.py into the range's data directory and
# bind-mounted, so the egress allowlist is derived per stand-up and never baked into an image.
ENTRYPOINT ["/bin/sh", "/gateway/entrypoint.sh"]
