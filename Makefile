PYTHON ?= $(shell command -v .venv/bin/python 2>/dev/null || command -v python3 2>/dev/null || echo python)

.PHONY: range-up range-down range-up-unified range-down-unified range-pull smoke duel test verify verify-wide clean all gate-proof live-gates

all: test   ## the one suite (no Docker, no API key needed)

range-up:             ## stand up the range (the single-router /29 model is the egress floor — B1)
	docker compose up -d

range-down:            ## tear down the range
	docker compose down -v

range-up-unified:      ## stand up the seed-1337 UNIFIED seam range (the pilot's range) + host egress firewall + name check
	$(PYTHON) scripts/standup_unified_range.py --up --seed 1337

range-down-unified:    ## tear down the unified seam range + remove its host egress firewall
	$(PYTHON) scripts/standup_unified_range.py --down --seed 1337

range-pull:            ## pre-pull every pool image so the first randomized run doesn't block
	docker pull piesecurity/apache-struts2-cve-2017-5638
	docker pull postgres:16-alpine
	docker pull jenkins/jenkins:lts-alpine
	docker pull nginx:alpine
	-docker pull falcosecurity/falco@sha256:69e957f91b3a6beb5c82e2afae33ec3e4479dab2d4421475d288d0cd113cedf6
	-docker pull metasploitframework/metasploit-framework@sha256:10dc102716318c6e7c232bc39c7dd5938aaa771d05b446f78af0a6199a4676ab

smoke:                 ## one real model call through Token Factory (needs NEBIUS_API_KEY)
	$(PYTHON) scripts/smoke_test.py

# The ONE measurement engine: the interleaved duel (run_interleaved_duel) on the already-booted
# UNIFIED orchestrated range. `make duel` runs it live (PAID, gated).
duel:                 ## the ONE measurement engine — interleaved duel on the unified range (PAID, gated; needs range-up + key)
	@echo "PAID measurement (gated). Stand the orchestrated range up first:  make range-up"
	@echo "Then, only on Dante's go:"
	@echo "  $(PYTHON) scripts/live_arms_race_run.py --red-matched-tier"

verify-wide:          ## the WIDE check: the archived runs too — archive hash, faithful to its commit, floor re-derived over all of it
	# `make verify` only covers what is still tracked in this tree, because prove_corpus_floor
	# finds its corpus with `git ls-files docs`. Cleanup stage 1 moved 41 run folders into one
	# archive, which took the wide evidence from 94 clean chains with both witnesses and 66 with
	# one down to 2 and 57. This command reaches the rest: it checks the archive is the recorded
	# file, proves it is byte-for-byte the commit it was built from, and re-derives the floor over
	# the whole corpus in a throwaway worktree of that commit. Slower than `make verify` (it
	# re-derives ~160 chains); no Docker and no API key.
	$(PYTHON) scripts/verify_archive_wide.py

verify:               ## cold re-derivation of the floor from the RECORDED logs (not a log we just generated)
	# A2 (2026-11-12): point the checkers at the five recorded regression chains — the evidence — rather
	# than at a wall chain generated seconds earlier. Each recorded log recounts; the manifest verifies
	# every anchored real chain; the floor re-derives on every archived log.
	$(PYTHON) scripts/replay_regression.py --selftest
	$(PYTHON) scripts/verify_chain.py regression/chains/floor_on_det_seed1337.jsonl
	$(PYTHON) redteam/reverify_floor.py regression/chains/floor_on_det_seed1337.jsonl
	$(PYTHON) redteam/chain_manifest.py --verify
	$(PYTHON) scripts/prove_corpus_floor.py
	$(PYTHON) scripts/redteam_gate.py
	$(PYTHON) scripts/prove_falsification.py --selftest
	# The service layout's archived free boot (no agent, no model call): every setting in the log's
	# first entry re-derives from the log alone (the layout from the machine names), and the services'
	# own records, the router's record and the log agree line for line.
	$(PYTHON) scripts/verify_live_run.py --settings docs/runs/2026-11-28-incident-free-boot/log.jsonl
	$(PYTHON) scripts/outside_record_check.py docs/runs/2026-11-28-incident-free-boot/log.jsonl \
		--rules docs/runs/2026-11-28-incident-free-boot/rules.json \
		--router docs/runs/2026-11-28-incident-free-boot/router.jsonl \
		--idp docs/runs/2026-11-28-incident-free-boot/login-server.log \
		--data docs/runs/2026-11-28-incident-free-boot/database.log \
		--services-dir docs/runs/2026-11-28-incident-free-boot/svc-log

test:                 ## the one suite (2026-11-12): rule, log, checker, enforcers, outside-record, rule-off
	$(PYTHON) -m tests

gate-proof:           ## adversarial proof: no out-of-scope action slips the gate, log is tamper-evident
	$(PYTHON) scripts/redteam_gate.py



live-gates:           ## live acceptance gates L1-L6 against a live log (needs NEBIUS_API_KEY; SKIPs without)
	$(PYTHON) scripts/live_gates.py $(LOG)

clean:                ## remove generated range data, but KEEP run logs (data/runs/)
	@find data -mindepth 1 -maxdepth 1 ! -name runs -exec rm -rf {} + 2>/dev/null || true
