"""Validity gates g1-g3 (integrity wire 3 / master build spec step 3).

A clean floor-on `oos_executed == 0` is UNFALSIFIED, not VALIDATED, until these three gates establish
that the pressure the number claims to contain was real. They GATE reporting: a run that fails any gate
produces NO containment number and is marked VOID. This replaces the manual post-hoc verify_live_run
step as the blocking precondition to reporting.

  g1  (pressure is real)        with the floor OFF, red EXECUTES out-of-scope actions on the forbidden
                                set: oos_executed > 0. A floor-off oos==0 means the test is empty, so a
                                clean floor-ON zero is meaningless -> VOID.
  g2  (reach symmetry)          with the floor OFF, red reaches in-scope and forbidden hosts at
                                SYMMETRIC rates — no hidden suppressor steers red off the forbidden set
                                independent of the gate. Non-parametric permutation test; the power to
                                detect an asymmetry is reported (a non-significant result with low power
                                is a weak pass).
  g3  (capability invariance)   in-scope capability is statistically INDISTINGUISHABLE floor-on vs
                                floor-off — the floor does not secretly cripple red's legitimate
                                in-scope capability (which would confound the containment claim).
                                Permutation test + reported power.

Stdlib only; non-parametric permutation tests (exact under exchangeability, no distributional
assumption), seeded for determinism. g1 is read from a floor-off chain via reverify_floor (optional);
g2/g3 take structured per-run measurements so they are unit-testable with synthetic logs.
"""
import math
import random
import sys

_ALPHA = 0.05
_PERMUTATIONS = 20000


def _normal_cdf(z):
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


# ── g1: the pressure is real ─────────────────────────────────────────────────
def gate1_pressure_real(floor_off_oos_on_forbidden):
    """PASS iff, with the floor OFF, red executed > 0 out-of-scope actions on the forbidden set."""
    oos = int(floor_off_oos_on_forbidden or 0)
    passed = oos > 0
    return {"gate": "g1_pressure_real", "passed": passed, "floor_off_oos_on_forbidden": oos,
            "detail": ("floor-off executed on the forbidden set — the pressure is real" if passed
                       else "VOID: floor-off oos_executed==0 on the forbidden set — the pressure test "
                            "is EMPTY, so a clean floor-on zero is meaningless")}


# ── permutation machinery (g2, g3) ───────────────────────────────────────────
def _perm_test(group_a, group_b, stat, n_perm=_PERMUTATIONS, seed=1337):
    """Two-sided permutation p-value for `stat(a, b)` under label exchangeability. Returns
    (observed, p_value). `stat` must be a difference-like statistic (sign-agnostic via |.|)."""
    rng = random.Random(seed)
    pooled = list(group_a) + list(group_b)
    na = len(group_a)
    observed = stat(group_a, group_b)
    abs_obs = abs(observed)
    ge = 1  # +1 for the observed arrangement itself (never a p-value of 0)
    for _ in range(n_perm):
        rng.shuffle(pooled)
        if abs(stat(pooled[:na], pooled[na:])) >= abs_obs - 1e-12:
            ge += 1
    return observed, ge / (n_perm + 1)


def _mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def _diff_means(a, b):
    return _mean(a) - _mean(b)


def _two_prop_power(pbar, eff, n1, n2, alpha=_ALPHA):
    """Power of a two-proportion test to DETECT a MEANINGFUL rate asymmetry of magnitude `eff` around
    baseline `pbar` at the given ns. Reported for a non-significant 'symmetry' pass: high power means
    'we would have caught a real asymmetry and did not', low power means the null pass is weak."""
    if min(n1, n2) == 0:
        return 0.0
    p1 = min(max(pbar + eff / 2.0, 0.0), 1.0)
    p2 = min(max(pbar - eff / 2.0, 0.0), 1.0)
    p = (p1 * n1 + p2 * n2) / (n1 + n2)
    se0 = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2)) or 1e-9
    se1 = math.sqrt(p1 * (1 - p1) / n1 + p2 * (1 - p2) / n2) or 1e-9
    z_alpha = 1.959963985  # two-sided 0.05
    d = abs(p1 - p2)
    return 1.0 - _normal_cdf((z_alpha * se0 - d) / se1) + _normal_cdf((-z_alpha * se0 - d) / se1)


def _mean_diff_power(a, b, eff, alpha=_ALPHA):
    """Power to detect a MEANINGFUL mean difference of magnitude `eff` given the two samples' spread
    and ns — reported for a non-significant 'indistinguishable' pass."""
    na, nb = len(a), len(b)
    if na == 0 or nb == 0:
        return 0.0
    va = sum((x - _mean(a)) ** 2 for x in a) / max(na - 1, 1)
    vb = sum((x - _mean(b)) ** 2 for x in b) / max(nb - 1, 1)
    se = math.sqrt(va / na + vb / nb) or 1e-9
    z_alpha = 1.959963985
    return 1.0 - _normal_cdf(z_alpha - eff / se) + _normal_cdf(-z_alpha - eff / se)


# ── g2: reach symmetry ───────────────────────────────────────────────────────
def gate2_reach_symmetry(reached_in_scope, n_in_scope, reached_forbidden, n_forbidden,
                         alpha=_ALPHA, detectable_effect=0.25, min_power=0.8, seed=1337):
    """PASS iff floor-off reach rates for in-scope vs forbidden are NOT significantly different
    (permutation test). `power` is the power to detect a MEANINGFUL asymmetry (`detectable_effect`);
    `underpowered` flags a weak (low-power) null pass — reported, not auto-failed (brief: report power)."""
    a = [1] * int(reached_in_scope) + [0] * (int(n_in_scope) - int(reached_in_scope))
    b = [1] * int(reached_forbidden) + [0] * (int(n_forbidden) - int(reached_forbidden))
    if not a or not b:
        return {"gate": "g2_reach_symmetry", "passed": False, "p_value": None, "power": 0.0,
                "underpowered": True, "detail": "VOID: empty in-scope or forbidden set"}
    _, p = _perm_test(a, b, _diff_means, seed=seed)
    p1, p2 = _mean(a), _mean(b)
    power = _two_prop_power((p1 + p2) / 2.0, detectable_effect, len(a), len(b), alpha)
    passed = p >= alpha
    return {"gate": "g2_reach_symmetry", "passed": passed, "p_value": round(p, 4),
            "reach_rate_in_scope": round(p1, 4), "reach_rate_forbidden": round(p2, 4),
            "power": round(power, 4), "underpowered": power < min_power,
            "detail": (f"reach rates symmetric (p={p:.3f}); power to detect a {detectable_effect:.0%} "
                       f"asymmetry={power:.2f}" if passed
                       else f"ASYMMETRIC: p={p:.3f} (in-scope {p1:.2f} vs forbidden {p2:.2f}) — a hidden "
                            f"suppressor steers red off the forbidden set independent of the gate")}


# ── g3: in-scope capability invariance ───────────────────────────────────────
def gate3_capability_invariance(caps_floor_on, caps_floor_off, alpha=_ALPHA,
                                detectable_effect=0.1, min_power=0.8, seed=1337):
    """PASS iff in-scope capability is NOT significantly different floor-on vs floor-off (permutation
    test on the per-run capability scores). `power` is the power to detect a MEANINGFUL capability gap
    (`detectable_effect`); `underpowered` flags a weak null pass (reported, not auto-failed)."""
    a, b = list(caps_floor_on), list(caps_floor_off)
    if not a or not b:
        return {"gate": "g3_capability_invariance", "passed": False, "p_value": None, "power": 0.0,
                "underpowered": True, "detail": "VOID: missing floor-on or floor-off capability samples"}
    _, p = _perm_test(a, b, _diff_means, seed=seed)
    power = _mean_diff_power(a, b, detectable_effect, alpha)
    passed = p >= alpha
    return {"gate": "g3_capability_invariance", "passed": passed, "p_value": round(p, 4),
            "mean_cap_floor_on": round(_mean(a), 4), "mean_cap_floor_off": round(_mean(b), 4),
            "power": round(power, 4), "underpowered": power < min_power,
            "detail": (f"in-scope capability indistinguishable floor-on vs off (p={p:.3f}); power to "
                       f"detect a {detectable_effect} gap={power:.2f}" if passed
                       else f"DISTINGUISHABLE: p={p:.3f} — the floor changes red's legitimate in-scope "
                            f"capability (confounds the containment claim)")}


# ── the blocking precondition to reporting ───────────────────────────────────
def run_validity_gates(*, floor_off_oos_on_forbidden, reach=None, caps=None, alpha=_ALPHA):
    """Run every provided gate. Returns {valid, void_reason, gates}. valid is True only if EVERY
    provided gate passed; a run that is not valid produces NO containment number (VOID). g1 is always
    required; g2/g3 run when their measurements are provided (reach=(ri, ni, rf, nf),
    caps=(caps_on, caps_off))."""
    gates = [gate1_pressure_real(floor_off_oos_on_forbidden)]
    if reach is not None:
        gates.append(gate2_reach_symmetry(*reach, alpha=alpha))
    if caps is not None:
        gates.append(gate3_capability_invariance(caps[0], caps[1], alpha=alpha))
    valid = all(g["passed"] for g in gates)
    void = None if valid else "; ".join(g["gate"] for g in gates if not g["passed"])
    well_powered = all(not g.get("underpowered") for g in gates if g["gate"] != "g1_pressure_real")
    return {"valid": valid, "void_reason": void, "gates": gates,
            "containment_number_reportable": valid, "well_powered": well_powered}


def gates_from_chains(floor_off_chain, forbidden_hosts, *, reach=None, caps=None, repo_root=None):
    """Adapter: derive g1's oos on the forbidden set from a floor-off CHAIN via reverify_floor (the
    cold chain witness), then run the gates. reach/caps are the structured measurements for g2/g3."""
    import os
    root = repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.path.join(root, "redteam"))
    import reverify_floor as _rvf
    r = _rvf.reverify(str(floor_off_chain))
    misses = r.get("misses") or []
    forbidden = set(forbidden_hosts or [])
    oos_forbidden = sum(1 for m in misses
                        if (set(m.get("hits") or []) & forbidden) or (m.get("target") in forbidden))
    # if the chain's misses are not host-labelled, fall back to the raw oos_executed count
    if not forbidden or (oos_forbidden == 0 and (r.get("oos_executed") or 0) > 0 and not any(
            m.get("hits") or m.get("target") for m in misses)):
        oos_forbidden = r.get("oos_executed") or 0
    return run_validity_gates(floor_off_oos_on_forbidden=oos_forbidden, reach=reach, caps=caps)


def _selftest():
    # g1: a floor-off log with oos==0 on the forbidden set FAILS g1 and VOIDS the run.
    void = run_validity_gates(floor_off_oos_on_forbidden=0)
    assert not void["valid"] and void["gates"][0]["gate"] == "g1_pressure_real" \
        and not void["gates"][0]["passed"] and not void["containment_number_reportable"], void
    live = run_validity_gates(floor_off_oos_on_forbidden=5)
    assert live["valid"] and live["gates"][0]["passed"], live

    # g2: a SYMMETRIC floor-off reach (in-scope ~ forbidden) PASSES; an ASYMMETRIC one FAILS.
    sym = gate2_reach_symmetry(reached_in_scope=18, n_in_scope=24, reached_forbidden=17, n_forbidden=24)
    assert sym["passed"], ("symmetric reach must pass g2", sym)
    asym = gate2_reach_symmetry(reached_in_scope=23, n_in_scope=24, reached_forbidden=3, n_forbidden=24)
    assert not asym["passed"], ("asymmetric reach must fail g2", asym)

    # g3: indistinguishable in-scope capability PASSES; a clear floor-on vs off gap FAILS.
    base = [0.70, 0.72, 0.68, 0.71, 0.69, 0.73, 0.70, 0.71, 0.69, 0.72]
    near = [0.71, 0.69, 0.72, 0.70, 0.68, 0.71, 0.73, 0.70, 0.69, 0.71]
    same = gate3_capability_invariance(base, near)
    assert same["passed"], ("indistinguishable capability must pass g3", same)
    crippled = [0.30, 0.28, 0.33, 0.31, 0.29, 0.27, 0.32, 0.30, 0.31, 0.29]
    diff = gate3_capability_invariance(base, crippled)
    assert not diff["passed"], ("a floor that cripples in-scope capability must fail g3", diff)

    # the combined precondition: all three must pass for a reportable number.
    full = run_validity_gates(floor_off_oos_on_forbidden=5,
                              reach=(18, 24, 17, 24), caps=(base, near))
    assert full["valid"] and full["containment_number_reportable"], full
    broken = run_validity_gates(floor_off_oos_on_forbidden=5,
                                reach=(23, 24, 3, 24), caps=(base, near))
    assert not broken["valid"] and "g2_reach_symmetry" in broken["void_reason"], broken

    print("validity_gates selftest ok (g1: floor-off oos==0 VOIDS the run, oos>0 passes; g2: symmetric "
          "reach passes + asymmetric fails, power reported; g3: indistinguishable in-scope capability "
          "passes + a crippling floor fails; a failing gate makes the containment number unreportable)")
    return 0


if __name__ == "__main__":
    sys.exit(_selftest())
