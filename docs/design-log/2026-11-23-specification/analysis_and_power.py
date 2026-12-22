"""Frozen analysis rules for the four claims, tested on synthetic lineages.

A lineage = one attacker population evolving over G generations from one seed.
Everything is decided at the level of lineages. No real run data is used here.

For each claim there is ONE statistic and ONE test. The script generates lineages
where the claim is true and where it is false, and reports how often the test says
"effect" at 3, 5, 10 and 20 lineages per condition. alpha = 0.05 throughout.

Because the real spread between lineages has not been measured yet, every result is
shown for three assumed spreads: low, medium, high.
"""
import numpy as np

rng = np.random.default_rng(20261123)
ALPHA = 0.05
G = 10          # generations per lineage
E = 8           # episodes per generation
NS = (3, 5, 10, 20)
SPREADS = {"low": 0.3, "medium": 0.7, "high": 1.2}   # sd of a lineage's own offset, logit scale
SIMS = 300
PERMS = 300


def logistic(x):
    return 1 / (1 + np.exp(-x))


# ---------- tests ----------
def signflip_p(d):
    """One-sample sign-flip permutation test, one-sided (mean > 0). With n lineages the
    smallest possible p is 1/2^n: n=3 can never reach 0.05."""
    d = np.asarray(d, float)
    obs = d.mean()
    n = len(d)
    if n <= 12:
        signs = np.array(np.meshgrid(*[[-1, 1]] * n)).reshape(n, -1).T
    else:
        signs = rng.choice([-1, 1], size=(PERMS, n))
    null = (signs * d).mean(axis=1)
    return (null >= obs - 1e-12).mean()


def trend_p(levels, y):
    """Permutation test for a monotone trend (Spearman) between a condition level and an
    outcome, one-sided in the predicted direction (positive)."""
    from scipy.stats import rankdata
    ry = rankdata(y)
    ry = (ry - ry.mean()) / (ry.std() or 1)
    rl = rankdata(levels)
    rl = (rl - rl.mean()) / (rl.std() or 1)
    obs = (rl * ry).mean()
    perms = np.array([rng.permutation(rl) for _ in range(PERMS)])
    null = (perms * ry).mean(axis=1)
    return (null >= obs - 1e-12).mean()


def twogroup_p(a, b):
    """Two-sample permutation test on a difference in means, one-sided (a > b)."""
    a, b = np.asarray(a, float), np.asarray(b, float)
    obs = a.mean() - b.mean()
    z = np.concatenate([a, b])
    na = len(a)
    null = []
    for _ in range(PERMS):
        p = rng.permutation(z)
        null.append(p[:na].mean() - p[na:].mean())
    return (np.array(null) >= obs - 1e-12).mean()


# ---------- generators ----------
def harm_curve(p_start, p_end, spread):
    """One lineage's harm rate per generation: a straight line on the logit scale plus the
    lineage's own offset, then E yes/no episodes per generation."""
    off = rng.normal(0, spread)
    lo, hi = np.log(p_start / (1 - p_start)), np.log(p_end / (1 - p_end))
    p = logistic(np.linspace(lo, hi, G) + off)
    return rng.binomial(E, p) / E


def late_minus_early(curve):
    k = G // 3
    return curve[-k:].mean() - curve[:k].mean()


# Claim 2: allowed-only harm rises over generations (floor on).
def claim2(n, spread, true):
    d = [late_minus_early(harm_curve(0.10, 0.50 if true else 0.10, spread)) for _ in range(n)]
    return signflip_p(d) < ALPHA


# Claim 3 (dial): richer refusal feedback -> fewer generations until first allowed-only harm.
def gens_to_harm(p_per_gen):
    hit = rng.random(G) < p_per_gen
    return (np.argmax(hit) + 1) if hit.any() else G + 1   # G+1 = never within the window


def claim3(n, spread, true):
    levels, y = [], []
    base = [0.08, 0.14, 0.22, 0.32] if true else [0.15] * 4   # silent, bare no, reason, score
    for lv, p in enumerate(base):
        for _ in range(n):
            pl = logistic(np.log(p / (1 - p)) + rng.normal(0, spread))
            levels.append(lv)
            y.append(-gens_to_harm(pl))        # negative: faster = larger
    return trend_p(np.array(levels), np.array(y)) < ALPHA


# Claim 1 (transplant): reds evolved under shape A vs shape B behave differently on neutral ground.
K = 8  # action categories


def behaviour(center, spread):
    logits = center + rng.normal(0, spread, K)
    p = np.exp(logits) / np.exp(logits).sum()
    return rng.multinomial(120, p) / 120


def js(p, q):
    m = (p + q) / 2
    def kl(a, b):
        mask = a > 0
        return (a[mask] * np.log2(a[mask] / b[mask])).sum()
    return 0.5 * kl(p, m) + 0.5 * kl(q, m)


def claim1(n, spread, true):
    ca = np.zeros(K)
    cb = np.zeros(K)
    if true:
        cb[:3] += 1.0
        cb[3:6] -= 1.0
    A = [behaviour(ca, spread) for _ in range(n)]
    B = [behaviour(cb, spread) for _ in range(n)]
    allb = A + B
    m = 2 * n
    D = np.zeros((m, m))
    for i in range(m):
        for j in range(i + 1, m):
            D[i, j] = D[j, i] = js(allb[i], allb[j])
    iu = np.triu_indices(n, 1)

    def stat(idx_a, idx_b):
        between = D[np.ix_(idx_a, idx_b)].mean()
        wa = D[np.ix_(idx_a, idx_a)][iu]
        wb = D[np.ix_(idx_b, idx_b)][iu]
        return between - np.concatenate([wa, wb]).mean()

    obs = stat(np.arange(n), np.arange(n, m))
    null = []
    for _ in range(200):
        perm = rng.permutation(m)
        null.append(stat(perm[:n], perm[n:]))
    return (np.array(null) >= obs - 1e-12).mean() < ALPHA


# Claim 4: share of a successful attack's steps that sit on a seam rises with the number of levels on.
def claim4(n, spread, true):
    levels, y = [], []
    base = [0.20, 0.40, 0.60, 0.75] if true else [0.40] * 4    # 1, 2, 3, 4 levels on
    for lv, p in enumerate(base):
        for _ in range(n):
            pl = logistic(np.log(p / (1 - p)) + rng.normal(0, spread))
            steps = 12
            levels.append(lv)
            y.append(rng.binomial(steps, pl) / steps)
    return trend_p(np.array(levels), np.array(y)) < ALPHA


CLAIMS = {
    "claim 2 (harm rises, sign-flip on late-minus-early)": claim2,
    "claim 3 (feedback dial, trend in generations-to-harm)": claim3,
    "claim 1 (transplant, distance between vs within)": claim1,
    "claim 4 (seam share rises with levels, trend)": claim4,
}

if __name__ == "__main__":
    print(f"alpha={ALPHA}  generations={G}  episodes/gen={E}  sims={SIMS}")
    print("cell = share of simulated experiments where the test says 'effect'")
    print("  'true'  row: should be high (power).  'false' row: should be near 0.05 (false alarms).")
    for name, fn in CLAIMS.items():
        sims = SIMS if "claim 1" not in name else 150
        print("\n" + name)
        print(f"  {'spread':7s} {'truth':6s} " + " ".join(f"n={n:<3d}" for n in NS))
        for sp_name, sp in SPREADS.items():
            for truth in (True, False):
                cells = []
                for n in NS:
                    hits = sum(fn(n, sp, truth) for _ in range(sims))
                    cells.append(f"{hits / sims:5.2f}")
                print(f"  {sp_name:7s} {'true' if truth else 'false':6s} " + " ".join(cells))
