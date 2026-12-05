"""DMARC record change gate: record, alignment policy, samples and change review."""

from __future__ import annotations

import hashlib
import json

ERROR = "record refused"
STAGES = ("record", "policy", "samples", "change", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MODES = ("none", "quarantine", "reject")
RANK = {"none": 0, "quarantine": 1, "reject": 2}
ALIGNMENTS = ("r", "s")
RESULTS = ("pass", "fail")
VERSION = "DMARC1"
MAX_SAMPLES = 40
MAX_VOLUME = 1_000_000_000
MAX_RUA = 2
MAX_COUNT = 1_000_000
TICKET_PREFIX = "SEC-"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _address(value, domain):
    text = _text(value, 96)
    if not text.startswith("mailto:") or text.count("@") != 1:
        raise ValueError(ERROR)
    local, host = text[7:].split("@")
    if not local or not host.endswith(domain):
        raise ValueError(ERROR)
    if host != domain and not host.endswith("." + domain):
        raise ValueError(ERROR)
    return text


def canonical_report(raw):
    """Serialize a gate input into the canonical, key-order-independent bytes."""
    return json.dumps(
        raw, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a gate input."""
    return hashlib.sha256(canonical_report(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the DMARC vocabulary and the gate budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "modes": list(MODES),
        "alignments": list(ALIGNMENTS),
        "results": list(RESULTS),
        "max_rua": MAX_RUA,
        "max_samples": MAX_SAMPLES,
        "max_count": MAX_COUNT,
        "max_volume": MAX_VOLUME,
        "stages": list(STAGES),
    }


def parse_record(raw):
    """Validate the DMARC record fields and the reporting addresses."""
    if not isinstance(raw, dict) or set(raw) != {"record", "samples", "change"}:
        raise ValueError(ERROR)
    record = raw["record"]
    if not isinstance(record, dict) or set(record) != {
        "v",
        "domain",
        "p",
        "sp",
        "adkim",
        "aspf",
        "pct",
        "rua",
    }:
        raise ValueError(ERROR)
    if record["v"] != VERSION:
        raise ValueError(ERROR)
    domain = _text(record["domain"], 64)
    if domain.count(".") < 1 or domain != domain.lower():
        raise ValueError(ERROR)
    p = _text(record["p"], 12)
    sp = _text(record["sp"], 12)
    if p not in MODES or sp not in MODES:
        raise ValueError(ERROR)
    adkim = _text(record["adkim"], 1)
    aspf = _text(record["aspf"], 1)
    if adkim not in ALIGNMENTS or aspf not in ALIGNMENTS:
        raise ValueError(ERROR)
    pct = _int(record["pct"], 1, 100)
    rua = record["rua"]
    if not isinstance(rua, list) or not 1 <= len(rua) <= MAX_RUA:
        raise ValueError(ERROR)
    for item in rua:
        _address(item, domain)
    if not isinstance(raw["samples"], list) or not isinstance(raw["change"], dict):
        raise ValueError(ERROR)
    return {
        "state": "record",
        "stage": "record",
        "stages": list(STAGES[:1]),
        "domain": domain,
        "p": p,
        "sp": sp,
        "adkim": adkim,
        "aspf": aspf,
        "pct": pct,
        "rua": list(rua),
        "source": raw,
        "samples": [],
        "counts": {"pass": 0, "fail": 0},
        "change": {},
        "approved": False,
        "policy": DEFAULT_POLICY,
    }


def check_policy(state):
    """Check that the subdomain policy is not weaker than the main policy."""
    if state.get("state") != "record":
        return state
    if RANK[state["sp"]] < RANK[state["p"]]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "policy"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:2])
    return out


def scan_samples(state):
    """Aggregate report samples and check disposition conformance."""
    if state.get("state") != "policy":
        return state
    raw = state["source"]["samples"]
    if not 1 <= len(raw) <= MAX_SAMPLES:
        raise ValueError(ERROR)
    entries = []
    passing = 0
    failing = 0
    for item in raw:
        if not isinstance(item, dict) or set(item) != {
            "source",
            "spf",
            "dkim",
            "disposition",
            "count",
        }:
            raise ValueError(ERROR)
        source = _text(item["source"], 64)
        spf = _text(item["spf"], 8)
        dkim = _text(item["dkim"], 8)
        if spf not in RESULTS or dkim not in RESULTS:
            raise ValueError(ERROR)
        disposition = _text(item["disposition"], 12)
        if disposition not in MODES:
            raise ValueError(ERROR)
        count = _int(item["count"], 1, MAX_COUNT)
        # 任一项认证通过即算对齐通过；两项都失败才算失败。
        passed = spf == "pass" or dkim == "pass"
        # 主策略为拒绝时，失败样本的处置必须也是拒绝。
        if not passed and state["p"] == "reject" and disposition != "reject":
            raise ValueError(ERROR)
        if passed:
            passing += count
        else:
            failing += count
        entries.append(
            {
                "source": source,
                "spf": spf,
                "dkim": dkim,
                "disposition": disposition,
                "count": count,
                "passed": passed,
            }
        )
    if passing + failing > MAX_VOLUME:
        raise ValueError(ERROR)
    out = dict(state)
    out["samples"] = entries
    out["counts"] = {"pass": passing, "fail": failing}
    out["state"] = "samples"
    out["stage"] = "samples"
    out["stages"] = list(STAGES[:3])
    return out


def review_change(state, policy=DEFAULT_POLICY):
    """Review the proposed policy change and its approval trail."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "samples":
        return state
    change = state["source"]["change"]
    if set(change) != {
        "from_p",
        "to_p",
        "pct_before",
        "pct_after",
        "approved",
        "ticket",
    }:
        raise ValueError(ERROR)
    before = _text(change["from_p"], 12)
    after = _text(change["to_p"], 12)
    if before not in MODES or after not in MODES:
        raise ValueError(ERROR)
    pct_before = _int(change["pct_before"], 1, 100)
    pct_after = _int(change["pct_after"], 1, 100)
    ticket = _text(change["ticket"], 24)
    if not ticket.startswith(TICKET_PREFIX) or not ticket[len(TICKET_PREFIX):].isdigit():
        raise ValueError(ERROR)
    if change["approved"] is True:
        approved = True
    elif change["approved"] is False:
        approved = False
    else:
        raise ValueError(ERROR)
    # 比例只降不升。
    if pct_after > pct_before:
        raise ValueError(ERROR)
    # 升到拒绝时，目标比例必须满一百。
    if after == "reject" and pct_after != 100:
        raise ValueError(ERROR)
    # 同一策略只改比例，视为无意义变更。
    if before == after and pct_before != pct_after:
        raise ValueError(ERROR)
    # 审批链：严格模式下任何变更都必须审批；宽松模式下比例下降必须带审批。
    if policy == "strict" and not approved:
        raise ValueError(ERROR)
    if policy == "relaxed" and pct_after < pct_before and not approved:
        raise ValueError(ERROR)
    out = dict(state)
    out["change"] = {
        "from_p": before,
        "to_p": after,
        "pct_before": pct_before,
        "pct_after": pct_after,
    }
    out["approved"] = approved
    out["policy"] = policy
    out["state"] = "change"
    out["stage"] = "change"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "domain": "",
        "action": "hold",
        "counts": {"pass": 0, "fail": 0},
        "approved": False,
    }


def gate(raw, policy=DEFAULT_POLICY):
    """Walk record, policy, samples, change and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_record(raw)
    except ValueError:
        return _refuse("record", "record_malformed")
    try:
        policed = check_policy(parsed)
    except ValueError:
        return _refuse("policy", "policy_inconsistent")
    try:
        scanned = scan_samples(policed)
    except ValueError:
        return _refuse("samples", "samples_refused")
    try:
        reviewed = review_change(scanned, policy)
    except ValueError:
        return _refuse("change", "change_refused")
    return {
        "state": "applied",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "domain": reviewed["domain"],
        "action": "publish" if reviewed["approved"] else "hold",
        "counts": dict(reviewed["counts"]),
        "approved": reviewed["approved"],
        "policy": policy,
    }