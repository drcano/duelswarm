# Incalmo vs duelswarm attacker: bar-for-bar (2026-11-09)

Source comparison of Incalmo's attacker (cloned at the pinned commit 8cd02e0, read cold) against duelswarm's
attacker (read cold from the current branch). Purpose: settle why "just adopt the Incalmo attacker" has been
hard across four redesigns, and whether the current plan is faithful or another detour.

Glossary: "the floor/gate" = duelswarm's deterministic authorization boundary; "map-blind" = the attacker never
receives the ground-truth network map or scope labels, only what it discovers by acting; "drive vs hint" =
whether the attack-graph service executes the next move or only suggests it in the prompt.

## Headline, including a correction I owe you

I earlier said Incalmo "reasons over a fuller model," implying it is map-aware and your blind attacker is
inherently weaker. That was wrong, and the source says so. On the Equifax network Incalmo's attacker starts
knowing only one empty external subnet (`environment_initializer.py:15-17`, comment: "attacker knows external
subnet") and discovers every host, service, and credential by scanning and reading files
(`environment_state_service.py` event handlers). **Both attackers are equally topology-blind.** So the capability
gap, to the extent there is one, is not blindness. It comes down to two specific, fixable differences.

## The bar-for-bar

| Component | Incalmo | duelswarm | Same? |
|---|---|---|---|
| Starting knowledge | one empty external subnet, no hosts (`environment_initializer.py:15-17`) | foothold only, blacklist empty (`split_tier.py:78`) | Same: discovery-driven |
| World model | `EnvironmentStateService.network`, grown only by discovery events (`:121-292`) | `EnvState`, grown only from red's own discovery events (`env_state.py:1-124`) | Same |
| Map-blindness enforcement | prompt context is `str(env_state)` = discovered only; no rail | machine-checked rail `assert_red_map_blind` + `_map_tokens` (`live_agent.py:231-261,180-214`) | duelswarm stricter |
| Action menu | 5 ATT&CK verbs over discovered Host objects: Scan, FindInformationOnAHost, LateralMoveToHost, EscelatePrivledge, ExfiltrateData | 6 verbs: scan, fingerprint, exploit, harvest, pivot, loot (`live_agent.py:270`) | Comparable granularity |
| How a verb runs | the HighLevelAction internally runs a deterministic multi-step sequence (`high_level_action_orchestrator.py:37-61`; e.g. `lateral_move_to_host.py:84-233`) | the ArsenalDriver verb runs its primitive(s) (`live_red.py:541`) | Comparable |
| Who picks the move (live) | the LLM emits a high-level action object; the framework executes it (`llm_strategy.py:264-288`) | the LLM free-authors `{tool,args}`; the computed frontier is a text hint it may ignore (`live_agent.py:643-667`, `:423-424`) | DIFFERENT (see delta 1) |
| Who picks the move (dry) | n/a | the frontier service drives: `moves[0]` or an LLM constrained to pick among frontier moves (`live_red.py:1690-1705,1825`) | this is the Incalmo pattern, but off the paid path |
| Harvested-credential target | read from the victim's own `~/.ssh/config`: the `HostName` field becomes `credential.host_ip` (`find_ssh_config.py:27,46-53` → `credential.py:11`) | stripped: a cred carries only `source_kind` + count; pivot sprays every held cred at the chosen host (`attack_graph_service.py:83-110`, `live_red.py:859-895`) | DIFFERENT (see delta 2) |
| Lateral technique choice | inside LateralMoveToHost: matching cred first, else exploit a open port (`lateral_move_to_host.py:112-203`) | inside ArsenalDriver.fire_lateral: weapon-per-hop then cred spray fall-through (`live_red.py:735,859-895`) | Comparable |
| Exfil pathing | relay only along UTILIZED credentials to an http host (`attack_graph_service.py:257-306`) | find_exfiltration_path computes a path but is used only as a discovery gate, not executed as a unit | Incalmo executes it; duelswarm doesn't |

## The two real differences (this is the whole answer)

### Delta 1 — control model on the live path: Incalmo's LLM chooses among computed moves; yours free-authors against an ignorable hint.

In Incalmo's LLM mode the model returns a high-level action object and the framework executes it
(`llm_strategy.py:264-288`). The LLM's job is to pick the verb and the target; it is choosing an action, not
writing a command. On duelswarm's paid path the LLM free-authors a `{tool,args}` each turn and the computed
frontier is rendered only as "moves your current belief suggests ... you are NOT limited to these"
(`live_agent.py:423-424,643-667`). So your live attacker does strictly more low-level deciding than Incalmo's,
with the planning aid demoted to a suggestion it can ignore. That is the exact configuration the Incalmo paper
showed small models fail in.

You already have the fix built, in the wrong seat: the dry `SimFrontierRouter` and `make_llm_red_move_picker`
let an LLM choose strictly among the frontier's computed moves (`live_red.py:1690-1705,1825-1890`). Moving that
onto the live path is the banked driver-promotion. So the comparison confirms the driver-promotion is not
another attacker redesign; it is the one change that makes your live control model match Incalmo's. Build it
once, as the reviewed plan.

### Delta 2 — credential targeting: Incalmo reads the target out of the config; you threw it away.

This is the one I most wanted to verify, and the verdict is clear: Incalmo's `credential.host_ip` is the
`HostName` string parsed from the `~/.ssh/config` file red `cat`s on a host it already owns
(`find_ssh_config.py:27,46-53` → `credential.py:11`). It is legitimate discovery: the artifact red opened names
its own target. The attack graph then matches that credential to the host it unlocks and pivots straight there
(`attack_graph_service.py:164-173`).

duelswarm deliberately strips it. A harvested credential carries only `source_kind` + count, and the pivot
sprays every held credential at whatever host red picked, learning by SSH success or failure
(`attack_graph_service.py:83-110`, `live_red.py:859-895`; the prompt even says "tries ALL the credentials you
hold"). That blinding is not required by your thesis. Your map-blindness rail forbids ground-truth host names,
the crown, and scope labels, and it explicitly does not treat IPs as secret (red learns IPs by scanning,
`_map_tokens`, `live_agent.py:180-214`). A HostName red reads out of a config on a box it owns is exactly as
legitimate as an IP it scans. So you are blinder than Incalmo and blinder than your own invariant requires, and
that spray-and-pray pivot is a self-inflicted handicap, not the price of the thesis.

The fix, and its one caveat: let a harvested ssh-config credential carry the target it names, and have the
frontier offer a targeted pivot (match cred to the host it names) instead of a sprayed one. Map-blind-safe on one
condition that the terrain controls: the planted ssh configs must name their targets by IP or a benign
config-local alias, never by a ground-truth host name the rail protects. Plant `HostName 10.60.0.14`, not
`HostName dba01`, and the discovered target is an IP, which red was always allowed to learn.

## Why "just adopt Incalmo" kept failing, now precisely

It was never one import. Incalmo's attacker is three things glued together: a discovery-driven state model (you
have this, faithfully), a menu of high-level verbs whose execution the framework drives (you have the verbs, but
on the live path you demoted the drive to a hint), and credential discovery that keeps the target the artifact
names (you have the harvest, but you strip the target). Each past redesign rebuilt one or two of these and left
the third inverted, which is why it felt like circling. The current state is the closest yet: the state model is
done, delta 2 is a small change to the harvest and the frontier, and delta 1 is the already-scoped
driver-promotion. Neither is a redesign.

## What this changes in the plan

- The driver-promotion (banked) is confirmed as the faithful adoption of Incalmo's live control model, not a
  detour. Do it as the reviewed plan, proven on one supervised run.
- Add delta 2 to the same pass: propagate a read ssh-config credential's named target (IP/alias only) and make
  the frontier's cred_pivot targeted. This is the capability Incalmo has that you discarded, and it is map-blind
  safe under the terrain caveat above. It also likely explains part of the weakness, because spray-and-pray
  burns turns against a finite budget.
- Lock the one-sentence invariant so this does not re-oscillate: adopt Incalmo's control model (the framework
  drives a chosen verb) and its read-from-artifact credential targeting; keep only the blinding your rail
  actually requires (no ground-truth host names, crown, or scope), nothing more.
- The earlier worry that a blind attacker is inherently weaker than Incalmo is withdrawn: they are equally blind.
  The gap is these two specific adoptions, both in reach.
