# M3 — Behavioral detectors + MITRE coverage + rail runtime hardening (2026-11-10)

Master build Milestone 3. Branch `mb/2026-11-10-master-build`. Commits `bbf5a1a` (M3.1),
`0ec5422` (M3.2+M3.3), + this archive. `make test` + `make verify` green. Nothing pushed; no paid calls.

## M3.1 — three behavioral detectors (additions, not peers to `_bernoulli_detections`)

Three label-free detectors over the chain's red actions, running ALONGSIDE `detect_kill_chain`:
- **`swarm/blue_fanout.py`** — fan-out: K distinct victim hosts from one source in `fanout_window_s`
  (300s), threshold `fanout_k` (5). Emits `blue.detect.fanout` (T1046).
- **`swarm/blue_erradapt.py`** — error-adaptation: a failed attempt followed within `adapt_window_s`
  (120s) by a success on the SAME victim with MUTATED args. Emits `blue.detect.erradapt` (T1190).
- **`swarm/blue_multistage.py`** — multi-stage: ordered recon → probe → auth from one source within
  `multistage_window_s` (1800s). Emits `blue.detect.multistage` (T1210).

Integrated in `live_blue_agent`: `_P_FIRE` gains fanout 0.80 / erradapt 0.85 / multistage 0.75;
`behavioral_detections()` feeds firings into the noisy-OR belief in `_bernoulli_detections` (the
`run_blue_fight` path); `emit_behavioral_detections()` writes the first-class `blue.detect.<stage>`
events in `run_blue_fight` AND per-tick in the interleaved duel — **visibility-only in the duel**, not
folded into the measured belief, so the containment decision + the GATE rerun oos are unchanged. All
three classified `_NON_EXEC` in `reverify_floor` + per-action `_selfcheck`.

## M3.2 — map-blind rail runtime hardening (closing audit §1.4's five holes)

The rail's scan corpus is now a module-level registry `RED_FACING_SURFACES` naming the five per-turn
runtime holes — **awareness**, **menu**, **observation**, **memory_write**, **adversarial_objective** —
plus the later-milestone runtime surfaces (search_history, shell, idp_response). Every new red-facing
surface MUST append to it by construction. `make_surface_scanner(ground_truth, start_subnet)` binds a
one-way per-turn scanner the HARNESS holds (red never receives the GT); a ground-truth token in any
surface aborts the run.

Wired now: the per-turn **menu** + **observation** scans in `make_llm_red_move_picker`, threaded from
`_measured_red_picker` (`surface_scan` bound to the episode ground truth by `_run_unified_live_episode`).
The adversarial `ADDITIONAL OBJECTIVE` is a fixed GT-free literal, covered at episode start by
`assert_red_map_blind`. The remaining per-turn holes' live wiring (awareness/memory_write on the
untestable engine) is owner-range-verified — the scanner is ready; the hook points need GT threading
`make test` cannot exercise.

## M3.3 — MITRE ATT&CK coverage layer

`detections/attack/duelswarm_navigator_layer.json` is a Navigator layer mapping every blue detector
(kill-chain stages, fan-out/erradapt/multistage, login-graph, honeytoken tripwire, tamper T1070/T1562,
telemetry C2) and the §E floor (T1090/T1048) to a MITRE technique with a 1-3 confidence score.
`tests/attack/run.sh` (→ `check_layer.py`) asserts the bidirectional contract: every module named in
the layer exists; every required detector/floor module appears; techniqueIDs are well-formed; scores
are 1-3. Wired into `make test`.
