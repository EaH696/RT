"""Tests for rt.parsers — deterministic CIS-CAT / Lynis -> findings ingest."""
from rt.parsers import parse_ciscat_xml, parse_lynis_report, parse_report

# Minimal XCCDF results doc with a namespace, two rules, three results.
CISCAT_XML = """<?xml version="1.0"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="CIS_Ubuntu_22.04">
  <Rule id="xccdf_org.cis_rule_1.1.1" severity="high">
    <title>Ensure cramfs kernel module is not available</title>
    <fixtext>Run: echo "install cramfs /bin/true" &gt;&gt; /etc/modprobe.d/cramfs.conf</fixtext>
  </Rule>
  <Rule id="xccdf_org.cis_rule_5.2.1" severity="medium">
    <title>Ensure permissions on /etc/ssh/sshd_config are configured</title>
    <fixtext>chmod 600 /etc/ssh/sshd_config</fixtext>
  </Rule>
  <TestResult id="run-1">
    <score system="urn:xccdf:scoring:default">72.5</score>
    <rule-result idref="xccdf_org.cis_rule_1.1.1"><result>fail</result></rule-result>
    <rule-result idref="xccdf_org.cis_rule_5.2.1"><result>pass</result></rule-result>
  </TestResult>
</Benchmark>
"""

LYNIS_DAT = """# lynis report
lynis_version=3.0.9
hostname=jpn-db-01
hardening_index=58
warning[]=SSH-7408|SSH root login is permitted|-|Set PermitRootLogin to no
suggestion[]=AUTH-9230|Configure password hashing rounds|-|-
suggestion[]=KRNL-5820|Disable core dumps|-|-
"""


def test_ciscat_fail_becomes_vuln_with_severity_and_remediation():
    specs = parse_ciscat_xml(CISCAT_XML, target="10.0.0.5")
    vulns = [s for s in specs if s["kind"] == "vuln"]
    assert len(vulns) == 1  # only the failed rule
    v = vulns[0]
    assert v["data"]["severity"] == "high"
    assert v["data"]["name"] == "xccdf_org.cis_rule_1.1.1"
    assert v["data"]["host"] == "10.0.0.5"
    assert v["data"]["status"] == "fail"
    assert "cramfs" in v["title"]
    assert v["doc"] and "modprobe.d" in v["doc"]  # remediation carried as evidence


def test_ciscat_summary_note_has_counts_and_score():
    specs = parse_ciscat_xml(CISCAT_XML, target="10.0.0.5")
    notes = [s for s in specs if s["kind"] == "note"]
    assert len(notes) == 1
    data = notes[0]["data"]
    assert data["failed"] == "1" and data["passed"] == "1"
    assert data["score"] == "72.5"
    assert data["benchmark"] == "CIS_Ubuntu_22.04"


def test_ciscat_bad_xml_degrades_to_note():
    specs = parse_ciscat_xml("<not-xml", target="10.0.0.9")
    assert len(specs) == 1 and specs[0]["kind"] == "note"
    assert specs[0]["data"]["status"] == "parse_error"


def test_lynis_warning_is_vuln_suggestion_is_note():
    specs = parse_lynis_report(LYNIS_DAT, target="10.0.0.7")
    vulns = [s for s in specs if s["kind"] == "vuln"]
    notes = [s for s in specs if s["kind"] == "note"]
    assert len(vulns) == 1
    assert vulns[0]["data"]["name"] == "SSH-7408"
    assert "root login" in vulns[0]["title"].lower()
    # two suggestions + one summary note
    assert len(notes) == 3
    summary = [n for n in notes if n["title"] == "Lynis summary"][0]
    assert summary["data"]["hardening_index"] == "58"
    assert summary["data"]["warnings"] == "1"


def test_parse_report_dispatch_and_unknown():
    assert parse_report("lynis", LYNIS_DAT, "10.0.0.7")
    try:
        parse_report("nessus", "x")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown tool must raise ValueError")


NMAP_XML = ('<?xml version="1.0"?><nmaprun><host>'
            '<address addr="10.0.0.5" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="22"><state state="open"/>'
            '<service name="ssh" product="OpenSSH" version="8.9"/></port>'
            '<port protocol="tcp" portid="80"><state state="closed"/></port>'
            '</ports></host></nmaprun>')

def test_nmap_open_ports_become_services():
    from rt.parsers import parse_nmap_xml
    specs = parse_nmap_xml(NMAP_XML, target="10.0.0.5")
    svcs = [s for s in specs if s["kind"] == "service"]
    assert len(svcs) == 1
    assert svcs[0]["data"]["port"] == "22" and svcs[0]["data"]["service"] == "ssh"
    assert all(s["kind"] != "vuln" for s in specs)   # open ports are surface, not vulns
    assert any(s["kind"] == "note" for s in specs)


NUCLEI_JSONL = (
    '{"template-id":"CVE-2021-44228","info":{"name":"Log4j RCE",'
    '"severity":"critical","tags":["cve","owasp-a06"],'
    '"classification":{"cwe-id":["CWE-502"],"cve-id":["CVE-2021-44228"],"cvss-score":10.0}},'
    '"matched-at":"https://app.acme.com/x","host":"app.acme.com"}\n'
    '{"template-id":"tech-detect","info":{"name":"Tech detect","severity":"info","tags":["tech"]},'
    '"matched-at":"https://app.acme.com"}\n'
)

def test_nuclei_vuln_and_info():
    from rt.parsers import parse_nuclei_jsonl
    specs = parse_nuclei_jsonl(NUCLEI_JSONL, target="app.acme.com")
    vulns = [s for s in specs if s["kind"] == "vuln"]
    notes = [s for s in specs if s["kind"] == "note"]
    assert len(vulns) == 1 and len(notes) == 1
    v = vulns[0]
    assert v["data"]["severity"] == "critical"
    assert v["data"]["cvss"] == "10.0"
    assert "CWE-502" in v["data"]["references"] and "CVE-2021-44228" in v["data"]["references"]
    assert "OWASP-A06" in v["data"]["references"]
