"""Tests for the closed assessment loop (rt.assess) with a fake sandbox client."""
import tempfile
from pathlib import Path

from rt.assess import run_and_ingest, ingest_output
from rt.audit import open_audit
from rt.scope import Scope
from rt import _ed25519
from rt.store import Store
from rt.transport import ToolResult

CISCAT_XML = """<?xml version="1.0"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="CIS_X">
  <Rule id="r1" severity="high"><title>Disable cramfs</title><fixtext>blacklist cramfs</fixtext></Rule>
  <TestResult id="t"><score>80</score>
    <rule-result idref="r1"><result>fail</result></rule-result>
  </TestResult>
</Benchmark>"""


class FakeClient:
    """Stands in for the sandbox: returns a canned ToolResult, records the call."""
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, **kw):
        self.calls.append(kw)
        return self.result


def _store(tmp):
    scope = Scope(engagement_id="E", allowed_cidrs=["10.0.0.0/24"])
    scope.sign("esmadi", _ed25519.generate_seed().hex())
    scope.save(Path(tmp) / "scope.json")
    s = Store(Path(tmp) / ".rt", audit=open_audit(str(Path(tmp) / ".rt" / "audit.db")))
    s.init(engagement_id="E", objective="o", scope_ref=str(Path(tmp) / "scope.json"))
    return s


def test_run_and_ingest_writes_findings_from_sandbox_stdout():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        client = FakeClient(ToolResult(exit_code=0, stdout=CISCAT_XML))
        r = run_and_ingest(s, client, tool="ciscat", target="10.0.0.20",
                           args={"benchmark": "CIS_X", "cred_ref": "k", "user": "auditor"})
        assert r.vulns == 1
        assert r.findings_added >= 2  # vuln + summary note
        # the client was called with the authorized target and tier
        assert client.calls[0]["target"] == "10.0.0.20"
        assert client.calls[0]["tier"] == "analysis"
        # findings really landed in the graph
        vulns = [f for f in s.list_findings() if f.get("kind") == "vuln"]
        assert vulns and vulns[0]["data"]["severity"] == "high"
        assert vulns[0]["creator"] == "ciscat"


def test_run_and_ingest_raises_on_sandbox_error():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        client = FakeClient(ToolResult(err="DENIED by policy-gate: out of scope"))
        try:
            run_and_ingest(s, client, tool="ciscat", target="10.9.9.9",
                           args={"benchmark": "CIS_X", "cred_ref": "k", "user": "a"})
        except RuntimeError as e:
            assert "DENIED" in str(e)
        else:
            raise AssertionError("a sandbox error must propagate")


def test_ingest_output_shared_path():
    with tempfile.TemporaryDirectory() as tmp:
        s = _store(tmp)
        specs = ingest_output(s, tool="ciscat", stdout=CISCAT_XML, target="10.0.0.5")
        assert any(x["kind"] == "vuln" for x in specs)
