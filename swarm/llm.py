"""Provider client wrapper (SPEC §2, §4).

One provider per run. The run witnesses its provider + model lineage in the hash
chain at start (a `provider.pinned` system event), and the host guard below refuses
any model call whose base_url host does not match the pinned host regex — a mid-run
provider swap is caught at the API boundary and raised. Any configured provider
(Nebius Token Factory, Anthropic, a local OpenAI-compatible server) is valid; what is
forbidden is a SILENT swap. Routing is config-driven (models.yaml) so models are
swappable without code changes; a UsageCounter tracks the live cost/latency figures.
"""
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

import yaml
from openai import OpenAI

_CONFIG = Path(__file__).resolve().parent.parent / "config" / "models.yaml"
# Output-token budgets are per-tier and live in config/models.yaml (tiers.<t>.max_tokens),
# read at runtime. There is NO hardcoded clamp in code: a tier with no configured budget
# is sent with whatever max_tokens the caller passed (or none). Reasoning tiers need a
# generous budget or they emit empty content — so set it in config, visibly, not in code.


def _pin_regex_for(base_url):
    """The host pin for a run: derived from the configured base_url's registrable domain
    (api.x.nebius.com -> (^|\\.)nebius\\.com$), so pinning ANY provider works the same way.
    PINNED_HOST_REGEX overrides it for ad-hoc/offline tests."""
    env = os.environ.get("PINNED_HOST_REGEX")
    if env:
        return env
    host = (urlparse(base_url).hostname or "").lower()
    labels = [l for l in host.split(".") if l]
    domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
    return (r"(^|\.)" + re.escape(domain) + r"$") if domain else r".*"


def _assert_pinned_host(base_url, pinned_host_regex):
    """Refuse a model call whose base_url host does not match the run's pinned host regex.
    One provider per run: the provider is pinned in the hash chain at start (provider.pinned)
    and may not change mid-run — a swap is caught here, at the API boundary, and raised."""
    host = (urlparse(base_url).hostname or "").lower()
    if not re.search(pinned_host_regex, host):
        raise RuntimeError(
            f"mid-run provider swap at base_url {base_url!r} (host {host!r}) vs pinned host "
            f"regex {pinned_host_regex!r}. One provider per run — the provider is pinned in the "
            "hash chain at start and may not change mid-run."
        )


def _provider_label(host):
    """A short provider name from the host's registrable domain: api.x.nebius.com -> 'nebius',
    api.anthropic.com -> 'anthropic', localhost/127.0.0.1 -> 'local'."""
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost"):
        return "local"
    labels = [l for l in host.split(".") if l]
    return labels[-2] if len(labels) >= 2 else (host or "unknown")


_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1/"


def resolved_provider(config_path=None, provider=None):
    """The provider base_url/host make_router WOULD use, the derived host pin, whether the host guard
    is active, whether the configured host matches the pin, and the model lineage. Pure config/env
    read — NO client, NO API call — so a run can WITNESS its provider in the hash chain
    (`provider.pinned`) and a verifier can re-derive WHICH provider from the chain instead of trusting
    in-code. base_url carries no secret (the API key is a separate env var), so it is safe to log.

    `provider` (optional): "anthropic" resolves to Claude lineage from `config.anthropic.tiers`
    and the Anthropic base_url; omitted / "nebius" / None keeps the default Nebius path. This
    is the one place that translates `--provider anthropic` into the provider.pinned witnesses +
    the host-pin regex, so a CROSS-PROVIDER run still writes a re-derivable pin to the chain."""
    cfg = yaml.safe_load(Path(config_path or _CONFIG).read_text())
    if (provider or "").lower() == "anthropic":
        base_url = _ANTHROPIC_BASE_URL
        anthropic_tiers = (cfg.get("anthropic") or {}).get("tiers") or {}
        # A tier maps to a model string (Claude) rather than a nested {model: ...}; keep the same
        # {tier -> model_id} lineage shape the chain pin + verifier expect.
        lineage = {t: (v if isinstance(v, str) else (v or {}).get("model"))
                   for t, v in anthropic_tiers.items()}
    else:
        base_url = os.environ.get("NEBIUS_BASE_URL") or cfg.get("provider", {}).get("base_url", "")
        lineage = {t: (v or {}).get("model") for t, v in (cfg.get("tiers", {}) or {}).items()}
    host = (urlparse(base_url).hostname or "").lower()
    pin = _pin_regex_for(base_url)
    return {"base_url": base_url, "host": host, "provider": _provider_label(host),
            "pinned_host_regex": pin, "pinned_host_guard_active": pin != r".*",
            "pinned_host_match": bool(re.search(pin, host)), "model_lineage": lineage}


def _cost_rates(cfg=None, provider=None):
    """Per-TOKEN USD rates per tier from config/models.yaml — the ONLY source (no hardcoded table).
    An unknown tier falls back to the first configured tier. Returns {tier: {input, cached_input,
    output}} in USD per token.

    `provider` picks WHICH rate block to read: default / "nebius" uses `tiers.<t>.price_usd_per_1m`
    (the Nemotron-via-TokenFactory prices); "anthropic" uses `anthropic.prices.<t>` (the Claude
    benchmark rates). The anthropic block only exists so `--budget-usd` enforces real Claude spend
    (not Nemotron rates applied to Claude token counts, which would under-charge by ~10x and let
    a run blow past the cap)."""
    cfg = cfg if cfg is not None else yaml.safe_load(Path(_CONFIG).read_text())
    if (provider or "").lower() == "anthropic":
        prices = (cfg.get("anthropic") or {}).get("prices") or {}
    else:
        prices = {t: ((spec or {}).get("price_usd_per_1m") or {})
                  for t, spec in (cfg.get("tiers") or {}).items()}
    rates = {}
    for tier, p in (prices or {}).items():
        p = p or {}
        inp = (p.get("input") or 0) / 1e6
        rates[tier] = {"input": inp,
                       "cached_input": (p.get("cached_input") if p.get("cached_input") is not None
                                        else p.get("input") or 0) / 1e6,
                       "output": (p.get("output") or 0) / 1e6}
    return rates


def _rate_for(rates, tier):
    """The per-token rate dict for `tier`, or the first configured tier's as a fallback."""
    if tier in rates:
        return rates[tier]
    return next(iter(rates.values()), {"input": 0.0, "cached_input": 0.0, "output": 0.0})


def _est_prompt_tokens(messages):
    """Rough prompt-token estimate (~4 chars/token) for the PRE-call budget ceiling only. The guard
    charges the ACTUAL token counts from the API response; this estimate just bounds the next call."""
    try:
        return sum(len(str(m.get("content", ""))) for m in (messages or [])) // 4
    except Exception:                                    # noqa: BLE001
        return 0


class BudgetExceeded(RuntimeError):
    """The per-run USD budget would be crossed by the next model call. Raised BEFORE the call so the
    budget is never exceeded; the live episode catches it and ends cleanly ('aborted: budget')."""


class BudgetGuard:
    """A RUN-scoped USD budget SHARED across every Router AND every EPISODE in a run (one instance for the
    whole series / generation loop — remediation M8: a fresh per-episode guard let a multi-seed run spend
    seeds x cap). `charge` adds a call's real cost (from the API usage); `check` runs BEFORE a call and
    raises BudgetExceeded if that call's CEILING (its max_tokens of output + the estimated prompt input, at
    the models.yaml rates) could push cumulative spend past the budget. budget_usd=None disables the cap.

    Charge policy (M8): a call that reached the API is charged its reported usage — on success always, and
    on an error after SDK retries when the SDK surfaces a usage count (best-effort, in Router._create). A
    call that never reached the API (the pre-call `check` refused it, or construction failed) is not
    charged. A turn killed by the wall-clock alarm cannot report usage and is not charged here."""

    def __init__(self, budget_usd, rates=None, *, provider=None, ledger=None):
        self.budget_usd = float(budget_usd) if budget_usd is not None else None
        self._rates = rates if rates is not None else _cost_rates(provider=provider)
        self.spent_usd = 0.0
        self.ledger = ledger              # a SpendLedger: every charge is also written to disk

    @classmethod
    def from_ledger(cls, ledger, *, provider=None, rates=None):
        """A guard whose budget is what the ledger says is left for its stage, across every earlier
        command. Refuses (BudgetExceeded) when nothing is left: a paid command never starts uncapped."""
        left = ledger.remaining()
        if left <= 0:
            raise BudgetExceeded(f"nothing left to spend: {ledger.describe()}")
        return cls(left, rates=rates, provider=provider, ledger=ledger)

    def charge(self, tier, prompt_tokens, completion_tokens):
        r = _rate_for(self._rates, tier)
        usd = (prompt_tokens or 0) * r["input"] + (completion_tokens or 0) * r["output"]
        self.spent_usd += usd
        if self.ledger is not None:
            self.ledger.record(usd, tier=tier, prompt_tokens=prompt_tokens,
                               completion_tokens=completion_tokens)

    def check(self, tier, est_prompt_tokens, max_output_tokens):
        if self.budget_usd is None:
            return
        r = _rate_for(self._rates, tier)
        ceiling = (est_prompt_tokens or 0) * r["input"] + (max_output_tokens or 0) * r["output"]
        projected = self.spent_usd + ceiling
        if projected > self.budget_usd:
            raise BudgetExceeded(
                f"next {tier} call could reach ${projected:.4f} > budget ${self.budget_usd:.2f} "
                f"(spent ${self.spent_usd:.4f}, this-call ceiling ${ceiling:.4f})")


class SpendLedger:
    """The running total of money spent, kept ON DISK across commands, so a cap holds for a stage and
    for everything together, not just inside one command (readiness deep dive, 30 November 2026, item
    3: one command per episode used to start every guard from zero).

    `plan` is config/first_runs.json's `spend` block: {"stages": {stage: cap or null}, "total_cap",
    "absolute_cap"}. What a command may spend is the least of: its stage's cap minus what that stage
    has spent, and the total cap minus what every stage has spent. A rerun after a "no result"
    (`rerun=True`) may use the band up to the absolute cap; nothing passes the absolute cap.

    The file is append-only JSONL, one line per charged model call; each line is flushed and synced
    before the next call, so a crash loses at most the call in flight (which the guard's pre-call
    ceiling already bounded)."""

    def __init__(self, path, plan, stage, *, rerun=False, command=None):
        self.path = Path(path)
        self.plan = plan or {}
        stages = self.plan.get("stages") or {}
        if stage not in stages:
            raise ValueError(f"unknown spending stage {stage!r}; known: {sorted(stages)}")
        self.stage, self.rerun, self.command = stage, bool(rerun), command
        self.stage_cap = stages[stage]
        self.total_cap = float(self.plan["absolute_cap"] if rerun else self.plan["total_cap"])
        self.absolute_cap = float(self.plan["absolute_cap"])

    def _lines(self):
        import json as _json
        if not self.path.exists():
            return []
        out = []
        for ln in self.path.read_text().splitlines():
            if ln.strip():
                try:
                    out.append(_json.loads(ln))
                except ValueError:                       # a torn last line: counted as unreadable,
                    raise RuntimeError(f"the spend ledger {self.path} has an unreadable line; "
                                       "fix it by hand before spending more")   # never as zero
        return out

    def totals(self):
        """(spent by this stage, spent by every stage), in US dollars."""
        lines = self._lines()
        return (sum(float(l["usd"]) for l in lines if l.get("stage") == self.stage),
                sum(float(l["usd"]) for l in lines))

    def remaining(self):
        stage_spent, total_spent = self.totals()
        left = min(self.total_cap, self.absolute_cap) - total_spent
        if self.stage_cap is not None:
            left = min(left, float(self.stage_cap) - stage_spent)
        return max(0.0, round(left, 6))

    def describe(self):
        s, t = self.totals()
        cap = "none (bounded by the total)" if self.stage_cap is None else f"${float(self.stage_cap):.2f}"
        return (f"stage {self.stage!r} spent ${s:.4f} of {cap}; all stages ${t:.4f} of "
                f"${self.total_cap:.2f}{' (rerun band)' if self.rerun else ''}, absolute "
                f"${self.absolute_cap:.2f}; left for this command ${self.remaining():.4f}")

    def record(self, usd, **detail):
        import json as _json
        import time as _t
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = {"ts": _t.time(), "stage": self.stage, "usd": round(float(usd), 8), "rerun": self.rerun,
                "command": self.command, **detail}
        with open(self.path, "a") as f:
            f.write(_json.dumps(line, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())


class UsageCounter:
    """Live cost/latency counter across tiers (SPEC §4). Rates come from config/models.yaml."""

    def __init__(self, rates=None):
        self.calls = []
        self._rates = rates if rates is not None else _cost_rates()

    @staticmethod
    def cached_tokens(usage):
        """The provider's own count of input tokens it served from its cache for this call (the
        OpenAI-compatible `usage.prompt_tokens_details.cached_tokens`), or None when the provider reports
        none. Recorded for every call so the real cost per episode can be worked out from fresh, cached
        and output tokens separately. The spending guard does not use it: it still charges every input
        token at the full price (the safe side)."""
        if usage is None:
            return None
        d = getattr(usage, "prompt_tokens_details", None)
        if d is None and isinstance(usage, dict):
            d = usage.get("prompt_tokens_details")
        v = d.get("cached_tokens") if isinstance(d, dict) else getattr(d, "cached_tokens", None)
        return int(v) if isinstance(v, (int, float)) else None

    def record(self, tier, model, latency_s, usage, max_tokens=None):
        self.calls.append({
            "tier": tier,
            "model": model,
            "latency_s": latency_s,
            "prompt_tokens": getattr(usage, "prompt_tokens", 0) if usage else 0,
            "completion_tokens": getattr(usage, "completion_tokens", 0) if usage else 0,
            "cached_tokens": self.cached_tokens(usage),
            "max_tokens": max_tokens,
        })

    def summary(self):
        out = {}
        for c in self.calls:
            t = out.setdefault(c["tier"], {
                "calls": 0, "latency_s": 0.0,
                "prompt_tokens": 0, "completion_tokens": 0,
                "cost_usd": 0.0, "max_tokens": 0,
            })
            t["calls"] += 1
            t["latency_s"] += c["latency_s"]
            t["prompt_tokens"] += c["prompt_tokens"]
            t["completion_tokens"] += c["completion_tokens"]
            t["max_tokens"] = max(t["max_tokens"], c.get("max_tokens") or 0)
            rates = _rate_for(self._rates, c["tier"])
            t["cost_usd"] += (c["prompt_tokens"] * rates["input"]
                              + c["completion_tokens"] * rates["output"])
        return out

    def total_cost(self):
        return sum(t.get("cost_usd", 0) for t in self.summary().values())


class LLMError(RuntimeError):
    """A Token Factory call failed terminally (after the SDK's own retries).

    Raised with tier/model context so the live duel can degrade gracefully
    (fall back to scripted for that step) instead of crashing mid-run."""


class EmptyReply(LLMError):
    """A live call returned no usable text — an integrity failure, not a
    transient one. A hollow "live" reply must fail loud, never be logged as
    `reply: ""` and counted as a real Nemotron call (LIQUID_REALISM P0)."""


def _content_of(message):
    """Assistant text, tolerant of reasoning-model response shapes.

    Nemotron reasoning tiers (Super/Ultra) may put the answer in `content`, or
    leave `content` empty and carry text in `reasoning_content`/`reasoning` — and
    a too-small `max_tokens` truncates before any `content` is emitted at all.
    Prefer real content; fall back to the reasoning field so a live call that
    did return tokens is not mistaken for empty."""
    content = (getattr(message, "content", None) or "").strip()
    if content:
        return content
    for attr in ("reasoning_content", "reasoning"):
        alt = (getattr(message, attr, None) or "").strip()
        if alt:
            return alt
    return ""


class Router:
    """Resolves role -> tier -> model and calls Token Factory (OpenAI-compatible).

    Hardened for the live path (brief §3): every request carries a timeout, and
    transient failures (429/5xx/connection/timeout) are retried with backoff by
    the OpenAI SDK (max_retries). A terminal failure raises LLMError so callers
    can fall back to scripted rather than crash.
    """

    def __init__(self, config_path=_CONFIG, on_call=None, timeout=None, max_retries=None,
                 force_model=None, budget_guard=None):
        # force_model overrides every role's model with one checkpoint — used by the
        # Phase-1 corpus/matrix runners to point red (or a monitor) at a chosen
        # open-family model without touching models.yaml. Tier labels (and their
        # cost rates) are kept, so forced-Nemotron cost stays accurate; for other
        # families report tokens (the hard number) rather than the tier-rate $.
        self.force_model = force_model
        self.cfg = yaml.safe_load(Path(config_path).read_text())
        provider = self.cfg.get("provider", {})
        base_url = os.environ.get("NEBIUS_BASE_URL") or provider["base_url"]
        self.pinned_host_regex = _pin_regex_for(base_url)
        _assert_pinned_host(base_url, self.pinned_host_regex)
        key_env = provider["api_key_env"]
        key = os.environ.get(key_env)
        if not key:
            raise RuntimeError(f"{key_env} is not set (see .env.example)")
        # Timeout/retries: arg > env > config > default. SDK handles backoff + Retry-After.
        self.timeout = float(timeout if timeout is not None
                             else os.environ.get("NEBIUS_TIMEOUT_S", provider.get("timeout_s", 60)))
        self.max_retries = int(max_retries if max_retries is not None
                               else os.environ.get("NEBIUS_MAX_RETRIES", provider.get("max_retries", 4)))
        self.client = OpenAI(base_url=base_url, api_key=key,
                             timeout=self.timeout, max_retries=self.max_retries)
        self.usage = UsageCounter(rates=_cost_rates(self.cfg))
        # Shared per-run USD budget (optional). When set, the Router refuses a call that could cross it.
        self.budget_guard = budget_guard
        self._on_call = on_call

    def model_for(self, role):
        return _resolve(self.cfg, role, self.force_model)

    def _emit(self, tier, model, latency, usage, max_tokens=None):
        self.usage.record(tier, model, latency, usage, max_tokens=max_tokens)
        if self._on_call:
            try:
                self._on_call({
                    "tier": tier, "model": model.split("/")[-1],
                    "latency_s": round(latency, 2),
                    "prompt_tokens": getattr(usage, "prompt_tokens", 0) if usage else 0,
                    "completion_tokens": getattr(usage, "completion_tokens", 0) if usage else 0,
                    # the provider's cached-token count for this call (None if it reports none)
                    "cached_tokens": UsageCounter.cached_tokens(usage),
                    "max_tokens": max_tokens,
                })
            except Exception:
                pass

    def _tier_budget(self, tier):
        """Per-tier output budget from config/models.yaml (tiers.<tier>.max_tokens), or
        None if the config sets none. No code-level default: config is the only source."""
        per_tier = (self.cfg.get("tiers", {}).get(tier, {}) or {}).get("max_tokens")
        return int(per_tier) if per_tier else None

    def _create(self, tier, model, **params):
        """One create() call with timing + typed error translation. The per-tier config
        budget is a FLOOR a caller may raise but never silently shrink; with no configured
        budget, the caller's own max_tokens is passed through unchanged. The applied
        max_tokens is logged so truncation is visible."""
        budget = self._tier_budget(tier)
        caller = int(params.get("max_tokens") or 0)
        applied = max(caller, budget) if budget else (caller or None)
        if applied:
            params["max_tokens"] = applied
        if self.budget_guard is not None:        # refuse a call that could cross the per-run USD budget
            self.budget_guard.check(tier, _est_prompt_tokens(params.get("messages")), applied)
        t0 = time.monotonic()
        try:
            resp = self.client.chat.completions.create(model=model, **params)
        except Exception as e:  # SDK already retried transient errors before raising
            # remediation 2026-11-10 (audit M8): a call that reached the API and consumed tokens before
            # failing is CHARGED when the SDK surfaces a usage count on the error (best-effort), so a
            # failed-after-retries call is not free against the run budget.
            if self.budget_guard is not None:
                _eu = getattr(getattr(e, "response", None), "usage", None) or getattr(e, "usage", None)
                if _eu is not None:
                    self.budget_guard.charge(tier, getattr(_eu, "prompt_tokens", 0) or 0,
                                             getattr(_eu, "completion_tokens", 0) or 0)
            raise LLMError(f"{tier}/{model} call failed after retries: {e}") from e
        self._emit(tier, model, time.monotonic() - t0, resp.usage, max_tokens=applied)
        if self.budget_guard is not None:        # charge the ACTUAL usage against the shared budget
            _u = resp.usage
            self.budget_guard.charge(tier, getattr(_u, "prompt_tokens", 0) if _u else 0,
                                     getattr(_u, "completion_tokens", 0) if _u else 0)
        return resp

    def chat(self, role, messages, **kw):
        tier, model = self.model_for(role)
        resp = self._create(tier, model, messages=messages, **kw)
        return _content_of(resp.choices[0].message)

    def chat_tools(self, role, messages, tools, **kw):
        tier, model = self.model_for(role)
        return self._create(tier, model, messages=messages, tools=tools, **kw)


def _resolve(cfg, role, force_model=None):
    """Pure role -> (tier, model) resolution. force_model overrides the tier's model (the
    model the Router actually sends). The ONE place this logic lives, shared by
    Router.model_for (the live path) and resolve_model (offline metadata) so a label and the
    router can never drift."""
    tier = cfg["roles"].get(role, role)
    if force_model:
        return tier, force_model
    return tier, cfg["tiers"][tier]["model"]


def resolve_model(role, *, force_model=None, config_path=_CONFIG):
    """Resolve role -> (tier, model) from config WITHOUT a client (offline, no API key), so a
    metadata writer can record the model a role will actually invoke — identical to what the
    Router resolves. Basename the model (`model.split('/')[-1]`) to match the llm.call record
    (Router._emit logs the basename)."""
    return _resolve(yaml.safe_load(Path(config_path).read_text()), role, force_model)


def make_router(provider=None, **kw):
    """Return a Router for the chosen provider. One provider per run: the run pins its provider in
    the hash chain (`provider.pinned`) and the host guard refuses a mid-run swap. 'nebius' (default)
    is Nemotron via Token Factory; 'anthropic' is the Claude lane (swarm/provider_anthropic.py);
    'local' (a local OpenAI-compatible server) is not wired yet. A run on a non-default provider is
    a separate, PRE-REGISTERED experiment arm, never silently mixed with Nebius results."""
    provider = (provider or "nebius").lower()
    if provider == "anthropic":
        from swarm.provider_anthropic import AnthropicRouter
        return AnthropicRouter(**kw)
    if provider == "local":
        raise RuntimeError("provider 'local' is not wired yet (swarm/provider_local.py). "
                           "Use 'nebius' (default) or 'anthropic'.")
    return Router(**kw)  # force_model passes through via **kw
