# B1 range router: the single mediated path for inter-machine traffic. Forwards or drops by the
# rule file (nftables forward chain, default drop) and records every connection start with its
# verdict to /var/log/router/connections.jsonl (a volume only the router writes). Built ahead of
# time and pinned by digest — the running range is internet-blocked, so nothing is fetched at runtime.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache nftables iproute2 conntrack-tools python3 tcpdump
COPY router.py /usr/local/bin/router.py
RUN chmod +x /usr/local/bin/router.py
ENTRYPOINT ["python3","/usr/local/bin/router.py"]
