"""Tests for A9 post-assessment (baseline vs retest diff)."""
import tempfile
from pathlib import Path

from rt.audit import open_audit
from rt.scope import Scope
from rt import _ed25519
from rt.store import Store
from rt.postassess import classify, render_section


def _store(tmp):
    scope = Scope(engagement_id="E", allowed_cidrs=["10.0.0.0/24"])
    scope.sign("esmadi", _ed25519.generate_seed().hex())
    scope.save(Path(tmp) / "scope.json")
    s = Store(Path(tmp) / ".rt", audit=open_audit(str(Path(tmp) / ".rt" / "audit.db")))
    s.init(engagement_id="E", objective="o", scope_ref=str(Path(tmp) / "scope.json"))
    return s


def _vuln(s, name, target, phase):
    s.add_finding(f"{name} on {target}", creator="ciscat", kind="vuln",
                  data={"name": name, "severity": "high", "phase": phase, "tool": "ciscat"},
                  target=target, title=name)


def test_classify_resolved_open_and_new():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        # baseline: two issues on the host
        _vuln(s, "rule_A", "10.0.0.20", "baseline")
        _vuln(s, "rule_B", "10.0.0.20", "baseline")
        # retest: rule_A fixed (absent), rule_B still there, rule_C new
        _vuln(s, "rule_B", "10.0.0.20", "post")
        _vuln(s, "rule_C", "10.0.0.20", "post")

        r = classify(s)
        resolved = { _name(f) for f in r.resolved }
        still = { _name(f) for f in r.still_open }
        new = { _name(f) for f in r.new_in_post }
        assert resolved == {"rule_A"}
        assert still == {"rule_B"}
        assert new == {"rule_C"}


def test_render_section_empty_without_retest():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        _vuln(s, "rule_A", "10.0.0.20", "baseline")
        assert render_section(s) == ""  # no post-phase findings yet


def test_render_section_appears_after_retest():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        _vuln(s, "rule_A", "10.0.0.20", "baseline")
        _vuln(s, "rule_A", "10.0.0.20", "post")  # still open
        section = render_section(s)
        assert "Post-Assessment Verification" in section
        assert "Still open after hardening: 1" in section


def _name(f):
    return (f.get("data") or {}).get("name")
