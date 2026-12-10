"""Regression checks for client-facing output. No network: DNS results are built by hand.

Run: python tests/test_regressions.py   (pytest also collects it)
"""

import io
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rich.console import Console

from dmarc_agent.models import (
    AnalysisResult,
    DkimResult,
    DmarcPolicy,
    DmarcResult,
    RiskLevel,
    SpfQualifier,
    SpfResult,
)
from dmarc_agent.record_generator import RecordGenerator
from dmarc_agent.report_text import TextReporter
from dmarc_agent.risk_classifier import RiskClassifier

D = "example.com"
SPF_HARD = SpfResult(domain=D, present=True, raw_record="v=spf1 -all", all_qualifier=SpfQualifier.FAIL)
DKIM_UNCHECKED = DkimResult(domain=D, selector=None, checked=False, present=False, raw_record=None)
DKIM_OK = DkimResult(domain=D, selector="selector1", checked=True, present=True, raw_record="v=DKIM1; p=MIIB")


def dmarc(policy):
    return DmarcResult(domain=D, present=True, raw_record="v=DMARC1", policy=policy,
                       rua=["mailto:a@" + D], ruf=["mailto:a@" + D])


def analyze(spf, dkim, dm):
    risk = RiskClassifier().classify(spf, dkim, dm)
    gen = RecordGenerator()
    return AnalysisResult(domain=D, analyzed_at=datetime.utcnow(), spf=spf, dkim=dkim, dmarc=dm, risk=risk,
                          remediation=gen.generate(D, spf, dkim, dm),
                          client_explanation=gen.generate_client_explanation(risk, D, dm))


def render(result):
    console = Console(record=True, width=300, file=io.StringIO())
    TextReporter(console).render(result)
    return console.export_text()


def test_enforced_domain_is_not_told_spoofs_get_through():
    # A p=reject domain with no DKIM selector supplied rates MEDIUM, but telling that client
    # "spoofed emails are not blocked" is false and pushes them toward DNS changes they don't need.
    r = analyze(SPF_HARD, DKIM_UNCHECKED, dmarc(DmarcPolicy.REJECT))
    assert r.risk.level == RiskLevel.MEDIUM
    assert "not blocked" not in r.client_explanation
    assert "not yet enforced" not in r.client_explanation
    assert "block" in r.client_explanation


def test_monitoring_only_domain_still_warned():
    # p=none really does let spoofs through; the enforced-domain wording must not leak here.
    r = analyze(SPF_HARD, DKIM_OK, dmarc(DmarcPolicy.NONE))
    assert r.risk.level == RiskLevel.MEDIUM
    assert "not blocked" in r.client_explanation


def test_terminal_report_keeps_dns_name_placeholders():
    # Rich parsed "[selector]" / "[domain]" as markup and printed "._domainkey.." — a DNS name
    # the client cannot act on.
    out = render(analyze(SPF_HARD, DKIM_UNCHECKED, dmarc(DmarcPolicy.REJECT)))
    assert "[selector]._domainkey.[domain]" in out
    assert "._domainkey.." not in out


def test_fully_configured_domain_is_low():
    r = analyze(SPF_HARD, DKIM_OK, dmarc(DmarcPolicy.REJECT))
    assert r.risk.level == RiskLevel.LOW


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok ", name)
