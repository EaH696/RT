"""
rt.report — A16 client deliverable in HexaLab's reporting governance.

Renders the engagement graph as the HexaLab-standard assessment report:
a CONFIDENTIAL cover with document approval, then

    1. Executive Summary            (overall risk rating + narrative)
    2. Findings Overview            (ID | Finding | Severity | CVSS 3.1 + counts)
    3. Scope & Methodology          (CVSS 3.1, OWASP Top 10 2021, CWE)
    4. Detailed Findings            (Severity, CVSS vector, Affected asset,
                                     References, Description, Impact, Evidence,
                                     Remediation)
    5. Prioritised Remediation Roadmap
    6. Conclusion
    [Post-Assessment Verification]  (A9, when a retest exists)
    Appendix — Assurance & Disclaimer

Fields are read from each vuln finding's data with graceful fallbacks, so a
manual finding (with cvss_vector/impact/references) renders in full, while an
automated CIS-CAT/Lynis finding renders with what it has (severity, benchmark
reference, remediation). Markdown out — convert to the client PDF downstream.
"""
from __future__ import annotations

from datetime import date

from .findings import SEVERITY_ORDER, collect_vulns, summary_counts
from .store import Store

# HexaLab provider identity (reporting governance constants).
PROVIDER = {
    "name": "HexaLab Technologies",
    "reg": "202503076391 / 003710641-P",
    "address": "No. 91-B, Jalan Diplomatik, Presint 15, 62000 Putrajaya, W.P. Putrajaya, Malaysia",
    "contact": "esmadi@hexalab.my · +60 11-1934 1828",
    "approver": "Esmadi Abdul Hamid, Founder & CEO",
}

_SEV_RANK = ["critical", "high", "medium", "low", "info"]


def _d(f: dict) -> dict:
    return f.get("data") or {}


def _sev(f: dict) -> str:
    return _d(f).get("severity", "info").lower()


def _asset(f: dict) -> str:
    d = _d(f)
    a = d.get("affected") or f.get("target") or d.get("host") or "n/a"
    return a + (f":{d['port']}" if d.get("port") else "")


def _refs(f: dict) -> str:
    d = _d(f)
    if d.get("references"):
        return d["references"]
    parts = []
    if d.get("owasp"):
        parts.append(d["owasp"])
    if d.get("cwe"):
        parts.append(d["cwe"])
    if d.get("benchmark"):
        parts.append(f"CIS {d['benchmark']}")
    if d.get("name") and d["name"] not in parts:
        parts.append(d["name"])
    return "; ".join(parts) or "—"


def _cvss_cell(f: dict) -> str:
    d = _d(f)
    return str(d.get("cvss") or d.get("cvss_score") or "—")


def _overall_rating(vulns: list[dict]) -> str:
    present = {_sev(v) for v in vulns}
    for s in _SEV_RANK:
        if s in present:
            return s.upper()
    return "LOW"


def _title_of(f: dict) -> str:
    return f.get("title") or f.get("description", "")[:70]


def render_report(store: Store, *, client: str | None = None,
                  title: str | None = None, report_date: str | None = None) -> str:
    p = store.load_project()
    eng = p.get("engagement_id", "engagement")
    client = client or p.get("client") or "(Client)"
    title = title or "Security Posture Assessment Report"
    rdate = report_date or date.today().strftime("%d %B %Y")
    # Sections 2/4/5 reflect the BASELINE assessment; a retest (phase=post) is
    # summarised only in the A9 Post-Assessment Verification section below.
    vulns = [v for v in collect_vulns(store) if (v.get('data') or {}).get('phase') != 'post']
    counts = summary_counts(store)
    rating = _overall_rating(vulns)

    # stable report IDs in severity order
    ids = {id(v): f"RT-{i:02d}" for i, v in enumerate(vulns, 1)}

    L: list[str] = []
    # ---- cover ----
    L += [
        f"# {title}", f"### {p.get('objective') or eng}", f"#### Engagement {eng}",
        "", "**CONFIDENTIAL**", "",
        "| | |", "|---|---|",
        f"| Prepared for | {client} |",
        f"| Prepared by | {PROVIDER['name']} ({PROVIDER['reg']}) |",
        f"| Provider address | {PROVIDER['address']} |",
        f"| Provider contact | {PROVIDER['contact']} |",
        f"| Engagement ID | {eng} |",
        f"| Report date | {rdate} |",
        "| Classification | Confidential — distribute on a need-to-know basis |",
        "| Authorization | Per signed Rules of Engagement (on file) |",
        "",
        "### Document Approval", "",
        "| Role | Name / Designation | Date |",
        "|---|---|---|",
        f"| Prepared by | HexaLab Security Assessment Team | {rdate} |",
        "| Reviewed by | | |",
        f"| Approved by | {PROVIDER['approver']} | |",
        "",
        f"> This document contains confidential information about the security posture of "
        f"{client}. It is intended solely for the Client and may not be copied or distributed "
        f"without the written consent of {PROVIDER['name']} and the Client.",
        "", "---", "",
    ]

    # ---- 1. Executive Summary ----
    n = len(vulns)
    cnt = ", ".join(f"{summary_sev(vulns, s)} {s.capitalize()}"
                    for s in _SEV_RANK if summary_sev(vulns, s))
    L += [
        "## 1. Executive Summary", "",
        f"{PROVIDER['name']} performed an authorized security posture assessment of {client} "
        f"under engagement {eng}. Testing was conducted within a signed scope, with exploitation "
        f"actions gated behind explicit operator approval, and every action recorded to a "
        f"tamper-evident audit log.", "",
        f"**Overall risk rating: {rating}.** The assessment identified "
        f"{n} issue{'s' if n != 1 else ''}" + (f" ({cnt})." if cnt else "."),
        "",
    ]
    if vulns:
        top = vulns[0]
        L += [f"The most serious finding is **{ids[id(top)]} {_title_of(top)}** "
              f"({_sev(top).capitalize()}), affecting `{_asset(top)}`. Immediate remediation "
              f"of the highest-severity items is recommended, followed by a retest to confirm closure.",
              ""]

    # ---- 2. Findings Overview ----
    L += ["## 2. Findings Overview", "",
          "| ID | Finding | Severity | CVSS 3.1 |", "|---|---|---|---|"]
    for v in vulns:
        L.append(f"| {ids[id(v)]} | {_title_of(v)} | {_sev(v).capitalize()} | {_cvss_cell(v)} |")
    if not vulns:
        L.append("| — | No vulnerabilities confirmed | — | — |")
    sev_line = ", ".join(f"{summary_sev(vulns, s)} {s.capitalize()}"
                         for s in _SEV_RANK if summary_sev(vulns, s))
    L += ["", f"Severity counts: {sev_line or 'none'}.", ""]

    # ---- 3. Scope & Methodology ----
    L += [
        "## 3. Scope & Methodology", "",
        "Testing was limited to the assets authorized in the signed Rules of Engagement and "
        "enforced technically by RT's signed-scope policy gate; out-of-scope hosts were refused "
        "at the network layer. The assessment followed a standard methodology:", "",
        "- Reconnaissance and enumeration of exposed content and endpoints.",
        "- Vulnerability analysis and manual verification of each candidate issue.",
        "- Controlled exploitation — only to prove impact, and only after explicit operator "
        "confirmation of each exploit-level action.",
        "- Authenticated host configuration review against CIS Benchmarks where in scope.",
        "- Evidence collection into the engagement graph and the tamper-evident audit log.", "",
        f"Scope reference: `{p.get('scope_ref', '')}`. Findings are rated using CVSS 3.1 and "
        "mapped to the OWASP Top 10 (2021) and CWE. No denial-of-service or destructive "
        "techniques were used.", "",
    ]

    # ---- 4. Detailed Findings ----
    L += ["## 4. Detailed Findings", ""]
    if not vulns:
        L += ["_No vulnerabilities were confirmed during the test window._", ""]
    for v in vulns:
        d = _d(v)
        L += [f"### {ids[id(v)]} {_title_of(v)}", "",
              "| | |", "|---|---|",
              f"| Severity | {_sev(v).capitalize()} |",
              f"| CVSS 3.1 | {_cvss_cell(v)}"
              + (f" ({d['cvss_vector']})" if d.get("cvss_vector") else "") + " |",
              f"| Affected asset | {_asset(v)} |",
              f"| References | {_refs(v)} |", ""]
        if v.get("description"):
            L += [f"**Description.** {v['description']}", ""]
        if d.get("impact"):
            L += [f"**Impact.** {d['impact']}", ""]
        if d.get("evidence"):
            L += ["**Evidence.**", "", "```", d["evidence"], "```", ""]
        remediation = d.get("remediation") or v.get("doc")
        if remediation:
            L += ["**Remediation.**", "", remediation, ""]

    # ---- 5. Remediation Roadmap ----
    L += ["## 5. Prioritised Remediation Roadmap", "",
          "| Priority | Action | Addresses |", "|---|---|---|"]
    bands = [("Immediate", ("critical",)), ("Short term", ("high", "medium")),
             ("Ongoing", ("low", "info"))]
    for label, sevs in bands:
        items = [v for v in vulns if _sev(v) in sevs]
        if not items:
            continue
        addresses = ", ".join(ids[id(v)] for v in items)
        action = "; ".join(_title_of(v) for v in items[:4]) + ("; …" if len(items) > 4 else "")
        L.append(f"| {label} | Remediate: {action} | {addresses} |")
    if not vulns:
        L.append("| — | Maintain current controls; schedule periodic reassessment | — |")
    L.append("")

    # ---- 6. Conclusion ----
    L += ["## 6. Conclusion", "",
          f"{client} currently carries **{rating.lower()}** risk based on the findings above. "
          "HexaLab recommends addressing the immediate and short-term items without delay and "
          "retesting to confirm closure.", ""]

    # ---- A9 verification (only if a retest exists) ----
    from .postassess import render_section
    section = render_section(store)
    if section:
        L += [section]

    # ---- Appendix ----
    L += [
        "## Appendix — Assurance & Disclaimer", "",
        "All testing was authorized under a signed Rules of Engagement and confined to the agreed "
        "scope, enforced by RT's signed-scope policy gate. Exploitation actions were individually "
        "approved by the operator and recorded in a tamper-evident, hash-chained audit log, "
        "available to the Client on request. This report reflects the state of the target during "
        "the test window and is not a guarantee of the absence of other vulnerabilities.", "",
        "---",
        f"{PROVIDER['name']} ({PROVIDER['reg']}) · {PROVIDER['address']} · {PROVIDER['contact']}",
    ]
    return "\n".join(L)


def summary_sev(vulns: list[dict], sev: str) -> int:
    return sum(1 for v in vulns if _sev(v) == sev)
