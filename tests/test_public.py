"""Public tests for the DMARC change gate."""

from __future__ import annotations

import hashlib

import pytest

from dmarcgate import (
    STAGES,
    canonical_report,
    check_policy,
    digest_of,
    gate,
    parse_record,
    profile,
    review_change,
    scan_samples,
)

TICKET = "SEC-41"


def record(p="quarantine", sp="reject", pct=100, rua=None, domain="example.com", adkim="s", aspf="r"):
    return {
        "v": "DMARC1",
        "domain": domain,
        "p": p,
        "sp": sp,
        "adkim": adkim,
        "aspf": aspf,
        "pct": pct,
        "rua": ["mailto:dmarc@example.com"] if rua is None else list(rua),
    }


def sample(spf="pass", dkim="fail", disposition="none", count=5, source="203.0.113.9"):
    return {
        "source": source,
        "spf": spf,
        "dkim": dkim,
        "disposition": disposition,
        "count": count,
    }


def change(
    from_p="none",
    to_p="quarantine",
    pct_before=100,
    pct_after=100,
    approved=True,
    ticket=TICKET,
):
    return {
        "from_p": from_p,
        "to_p": to_p,
        "pct_before": pct_before,
        "pct_after": pct_after,
        "approved": approved,
        "ticket": ticket,
    }


def document(record_value=None, samples=None, change_value=None):
    return {
        "record": record() if record_value is None else dict(record_value),
        "samples": [sample()] if samples is None else list(samples),
        "change": change() if change_value is None else dict(change_value),
    }


def scanned(raw):
    return scan_samples(check_policy(parse_record(raw)))


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["modes"] == ["none", "quarantine", "reject"]
    assert front["max_rua"] == 2
    assert front["max_samples"] == 40
    assert canonical_report({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_record(document())
    assert parsed["state"] == "record" and parsed["stages"] == ["record"]
    assert digest_of(document()) == hashlib.sha256(canonical_report(document())).hexdigest()
    with pytest.raises(ValueError):
        profile("lenient")


def test_record_fields_and_reporting_addresses():
    with pytest.raises(ValueError):
        parse_record(document(record(pct=0)))
    with pytest.raises(ValueError):
        parse_record(document(record(pct=101)))
    with pytest.raises(ValueError):
        parse_record(
            document(
                record(
                    rua=[
                        "mailto:a@example.com",
                        "mailto:b@example.com",
                        "mailto:c@example.com",
                    ]
                )
            )
        )
    with pytest.raises(ValueError):
        parse_record(document(record(domain="Example.com")))
    with pytest.raises(ValueError):
        parse_record(document(record(rua=["mailto:dmarc@elsewhere.net"])))
    with pytest.raises(ValueError):
        parse_record(document(record(adkim="x")))

    kept = parse_record(document(record(p= "none", sp="none", pct=1)))
    assert kept["p"] == "none" and kept["pct"] == 1
    assert kept["rua"] == ["mailto:dmarc@example.com"]


def test_subdomain_policy_monotonicity():
    with pytest.raises(ValueError):
        check_policy(parse_record(document(record(p="reject", sp="none"))))
    strict = check_policy(parse_record(document(record(p="none", sp="reject"))))
    assert strict["state"] == "policy" and strict["stages"] == list(STAGES[:2])
    equal = check_policy(parse_record(document(record(p="quarantine", sp="quarantine"))))
    assert equal["sp"] == equal["p"]


def test_sample_alignment_and_disposition():
    counted = scanned(document(samples=[sample(spf="fail", dkim="pass")]))
    assert counted["counts"] == {"pass": 5, "fail": 0}

    mixed = scanned(
        document(
            samples=[
                sample(spf="pass", dkim="fail", count=2),
                sample(spf="fail", dkim="fail", count=3),
            ]
        )
    )
    assert mixed["counts"] == {"pass": 2, "fail": 3}

    with pytest.raises(ValueError):
        scanned(
            document(
                record_value=record(p="reject", sp="reject"),
                samples=[sample(spf="fail", dkim="fail", disposition="none")],
            )
        )
    kept = scanned(
        document(
            record_value=record(p="reject", sp="reject"),
            samples=[sample(spf="fail", dkim="fail", disposition="reject")],
        )
    )
    assert kept["stages"] == list(STAGES[:3])


def test_change_review_and_verdict():
    increase = document(change_value=change(pct_before=50, pct_after=80))
    with pytest.raises(ValueError):
        review_change(scanned(increase))

    unapproved_drop = document(change_value=change(pct_before=100, pct_after=25, approved=False))
    with pytest.raises(ValueError):
        review_change(scanned(unapproved_drop), "relaxed")

    unapproved = document(change_value=change(approved=False))
    with pytest.raises(ValueError):
        review_change(scanned(unapproved), "strict")
    held = review_change(scanned(unapproved), "relaxed")
    assert held["approved"] is False and held["stages"] == list(STAGES[:4])

    out = gate(document(), "strict")
    assert out["state"] == "applied" and out["stages"] == list(STAGES)
    assert out["action"] == "publish" and out["approved"] is True

    loose = gate(unapproved, "relaxed")
    assert loose["state"] == "applied" and loose["action"] == "hold"

    malformed = document(record(pct=0))
    out = gate(malformed, "relaxed")
    assert out["stage"] == "record" and out["stages"] == ["record"]
    out = gate(document(change_value=change(approved=False)), "strict")
    assert out["stage"] == "change" and out["stages"] == list(STAGES[:4])
    assert out["domain"] == "" and out["action"] == "hold"