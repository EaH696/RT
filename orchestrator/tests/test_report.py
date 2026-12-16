"""Tests for the A16 governed report (HexaLab reporting governance)."""
import tempfile
from pathlib import Path

from rt.audit import open_audit
from rt.scope import Scope
from rt import _ed25519
from rt.store import Store
from rt.report import render_report, PROVIDER


def _store(tmp):
    scope = Scope(engagement_id="JPN-SPA", allowed_cidrs=["10.0.0.0/24"])
    scope.sign("esmadi", _ed25519.generate_seed().hex())
    scope.save(Path(tmp) / "scope.json")
    s = Store(Path(tmp) / ".rt", audit=open_audit(str(Path(tmp) / ".rt" / "audit.db")))
    s.init(engagement_id="JPN-SPA", objective="SPA for JPN", scope_ref=str(Path(tmp) / "scope.json"))
    return s


def test_report_has_governance_structure_and_cover():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        s.add_finding("Exposed .env disclosing secrets", creator="web", kind="vuln",
                      data={"severity": "critical", "cvss": "9.8",
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "owasp": "OWASP A05:2021", "cwe": "CWE-538",
                            "impact": "Full compromise.", "affected": "http://app/.env",
                            "remediation": "Remove .env from web root; rotate secrets."},
                      target="10.0.0.5", title="Exposed .env file")
        s.add_finding("CIS control failed: disable cramfs", creator="ciscat", kind="vuln",
                      data={"severity": "high", "benchmark": "CIS_Ubuntu_22.04",
                            "name": "rule_1.1.1", "tool": "ciscat"},
                      target="10.0.0.5", title="Ensure cramfs module unavailable")

        r = render_report(s, client="Jabatan Pendaftaran Negara", report_date="06 January 2027")

        # cover / governance
        assert "CONFIDENTIAL" in r
        assert PROVIDER["reg"] in r
        assert "Jabatan Pendaftaran Negara" in r
        assert "Document Approval" in r
        assert PROVIDER["approver"] in r
        # numbered sections in order
        for h in ["## 1. Executive Summary", "## 2. Findings Overview",
                  "## 3. Scope & Methodology", "## 4. Detailed Findings",
                  "## 5. Prioritised Remediation Roadmap", "## 6. Conclusion",
                  "## Appendix — Assurance & Disclaimer"]:
            assert h in r, f"missing section {h}"
        # overall rating is the highest severity present
        assert "Overall risk rating: CRITICAL" in r
        # severity-ordered IDs: critical finding is RT-01
        assert "### RT-01 Exposed .env file" in r
        # CVSS vector rendered for the manual finding
        assert "CVSS:3.1/AV:N" in r
        # counts line
        assert "1 Critical, 1 High" in r


def test_report_empty_graph_is_valid():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        r = render_report(s)
        assert "No vulnerabilities confirmed" in r
        assert "## 1. Executive Summary" in r


def test_post_phase_excluded_from_detailed_sections():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        s.add_finding("baseline issue", creator="ciscat", kind="vuln",
                      data={"severity": "high", "name": "rule_X", "phase": "baseline"},
                      target="10.0.0.5", title="Baseline Issue X")
        s.add_finding("retest issue", creator="ciscat", kind="vuln",
                      data={"severity": "high", "name": "rule_Y", "phase": "post"},
                      target="10.0.0.5", title="Retest Only Y")
        r = render_report(s, client="JPN")
        assert "Baseline Issue X" in r              # baseline shown
        assert "### RT-" in r and "Retest Only Y" not in r.split("## Appendix")[0].split("Post-Assessment")[0]
        assert "Post-Assessment Verification" in r  # retest reflected in A9 section
