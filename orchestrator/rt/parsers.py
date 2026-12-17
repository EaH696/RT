"""
rt.parsers — deterministic ingest of host-assessment tool output into typed
findings.

The network executors let the agent read tool output and call `rt finding`.
Benchmark output (CIS-CAT XCCDF, Lynis reports) is large, structured, and
regular — parsing it with an LLM is wasteful and lossy. These parsers turn a
report into finding specs deterministically, so A6/A7 (Host Security
Assessment to CIS Benchmark) feed the graph and the VAPT report the same way
every other finding does.

A "finding spec" is a plain dict matching Store.add_finding's shape:
    {kind, title, description, target, data{...}, doc}

Mapping chosen to fit rt.findings.render_markdown (which sorts `vuln` findings
by data["severity"] and reads host/port/name/status/doc):
  * a FAILED control            -> kind="vuln"  (severity from the benchmark)
  * a per-run summary           -> kind="note"  (counts + score / hardening idx)
  * Lynis suggestions           -> kind="note"  (hardening advice, not a vuln)

stdlib-only (xml.etree), matching the appliance's no-dependency design. Input
is our own scanner's output produced inside the sandbox; parsing is wrapped so
malformed output degrades to a note rather than crashing the executor.
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET

# XCCDF rule @severity -> our report severity vocabulary. A failed control with
# no stated severity is treated as medium (a benchmark failure is not "info").
_SEV = {"critical": "critical", "high": "high", "medium": "medium",
        "low": "low", "info": "info", "informational": "info", "unknown": "medium"}

_MAXLEN = 1200  # keep descriptions report-friendly


def _local(tag: str) -> str:
    """Strip an XML namespace, so XCCDF 1.1/1.2 and CIS-CAT variants all match."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _text(elem) -> str:
    return " ".join("".join(elem.itertext()).split()).strip()


def _clip(s: str) -> str:
    return s if len(s) <= _MAXLEN else s[:_MAXLEN - 1] + "…"


# --------------------------------------------------------------------------- #
# CIS-CAT  (XCCDF results XML, as written by `ciscat` adapter with -x)
# --------------------------------------------------------------------------- #
def parse_ciscat_xml(xml_text: str, target: str | None = None) -> list[dict]:
    """Parse an XCCDF results document into finding specs.

    Each <rule-result> with result "fail" becomes a `vuln`; a single `note`
    summarizes pass/fail/error counts and the benchmark score.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return [{"kind": "note", "title": "CIS-CAT report unparseable",
                 "description": f"Could not parse CIS-CAT XML: {e}",
                 "target": target, "data": {"tool": "ciscat", "status": "parse_error"}}]

    # Rule metadata (id -> title, severity, remediation) and the benchmark id.
    rules: dict[str, dict] = {}
    benchmark = ""
    for elem in root.iter():
        lt = _local(elem.tag)
        if lt == "Benchmark" and elem.get("id"):
            benchmark = elem.get("id")
        elif lt == "Rule":
            rid = elem.get("id") or ""
            if not rid:
                continue
            title, remediation = "", ""
            for child in elem:
                clt = _local(child.tag)
                if clt == "title":
                    title = _text(child)
                elif clt in ("fixtext", "fix", "rationale") and not remediation:
                    remediation = _text(child)
            rules[rid] = {"title": title,
                          "severity": _SEV.get((elem.get("severity") or "").lower(), ""),
                          "remediation": remediation}

    specs: list[dict] = []
    counts = {"pass": 0, "fail": 0, "error": 0, "other": 0}
    score = ""
    for elem in root.iter():
        lt = _local(elem.tag)
        if lt == "score" and not score:
            score = _text(elem)
            continue
        if lt != "rule-result":
            continue
        idref = elem.get("idref") or ""
        result = ""
        for child in elem:
            if _local(child.tag) == "result":
                result = _text(child).lower()
                break
        if result == "pass":
            counts["pass"] += 1
            continue
        if result in ("fail",):
            counts["fail"] += 1
            meta = rules.get(idref, {})
            sev = meta.get("severity") or "medium"
            title = meta.get("title") or idref
            remediation = meta.get("remediation", "")
            desc = f"CIS Benchmark control failed: {title}"
            if remediation:
                desc += f"\n\nRemediation: {remediation}"
            specs.append({
                "kind": "vuln",
                "title": _clip(title),
                "description": _clip(desc),
                "target": target,
                "data": {"severity": sev, "host": target or "", "name": idref,
                         "status": "fail", "benchmark": benchmark, "tool": "ciscat",
                         "rule_id": idref},
                "doc": _clip(remediation) if remediation else None,
            })
        elif result in ("error", "unknown"):
            counts["error"] += 1
        elif result:
            counts["other"] += 1

    summary = (f"CIS-CAT assessment of {target or 'host'} against "
               f"{benchmark or 'benchmark'}: {counts['fail']} failed, "
               f"{counts['pass']} passed, {counts['error']} error/unknown."
               + (f" Score: {score}." if score else ""))
    specs.append({
        "kind": "note", "title": f"CIS-CAT summary ({benchmark or 'benchmark'})",
        "description": summary, "target": target,
        "data": {"tool": "ciscat", "benchmark": benchmark, "score": score,
                 "failed": str(counts["fail"]), "passed": str(counts["pass"]),
                 "errored": str(counts["error"])},
    })
    return specs


# --------------------------------------------------------------------------- #
# Lynis  (lynis-report.dat — key=value, one per line)
# --------------------------------------------------------------------------- #
def parse_lynis_report(dat_text: str, target: str | None = None) -> list[dict]:
    """Parse a Lynis report. warnings -> vuln; suggestions -> note; plus a
    summary note carrying the hardening index."""
    warnings: list[str] = []
    suggestions: list[str] = []
    meta: dict[str, str] = {}
    for raw in dat_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key, val = key.strip(), val.strip()
        if key == "warning[]":
            warnings.append(val)
        elif key == "suggestion[]":
            suggestions.append(val)
        elif key in ("hardening_index", "lynis_version", "hostname", "os_name",
                     "os", "report_version"):
            meta[key] = val

    def _split(field: str) -> tuple[str, str]:
        # Lynis joins fields with '|': TEST-ID|message|details|solution
        parts = [p for p in field.split("|")]
        tid = parts[0] if parts else ""
        msg = parts[1] if len(parts) > 1 and parts[1] not in ("", "-") else tid
        return tid, msg

    specs: list[dict] = []
    for w in warnings:
        tid, msg = _split(w)
        specs.append({
            "kind": "vuln",
            "title": _clip(f"Lynis warning: {msg}"),
            "description": _clip(f"Lynis flagged a hardening warning [{tid}]: {msg}"),
            "target": target,
            "data": {"severity": "medium", "host": target or "", "name": tid,
                     "status": "warning", "tool": "lynis"},
        })
    for s in suggestions:
        tid, msg = _split(s)
        specs.append({
            "kind": "note",
            "title": _clip(f"Lynis suggestion [{tid}]"),
            "description": _clip(f"Hardening suggestion [{tid}]: {msg}"),
            "target": target,
            "data": {"name": tid, "tool": "lynis", "severity": "low"},
        })

    hi = meta.get("hardening_index", "")
    specs.append({
        "kind": "note", "title": "Lynis summary",
        "description": (f"Lynis audit of {meta.get('hostname', target or 'host')}: "
                        f"{len(warnings)} warnings, {len(suggestions)} suggestions."
                        + (f" Hardening index: {hi}." if hi else "")),
        "target": target,
        "data": {"tool": "lynis", "hardening_index": hi,
                 "warnings": str(len(warnings)), "suggestions": str(len(suggestions))},
    })
    return specs


def parse_nmap_xml(xml_text: str, target: str | None = None) -> list[dict]:
    """Parse nmap XML (-oX -) into findings: one `service` per open port, plus a
    per-host `note` summary. Open ports are attack surface, not vulnerabilities,
    so they are `service`/`note`, never `vuln`."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return [{"kind": "note", "title": "nmap report unparseable",
                 "description": f"Could not parse nmap XML: {e}",
                 "target": target, "data": {"tool": "nmap", "status": "parse_error"}}]
    specs: list[dict] = []
    for host in root.iter("host"):
        addr = target or ""
        for a in host.iter("address"):
            if a.get("addr"):
                addr = a.get("addr")
                break
        open_ports = []
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            pid = port.get("portid", "")
            proto = port.get("protocol", "tcp")
            svc = port.find("service")
            name = svc.get("name", "") if svc is not None else ""
            product = " ".join(x for x in [svc.get("product", ""), svc.get("version", "")]
                               if x) if svc is not None else ""
            open_ports.append(f"{pid}/{proto} {name}".strip())
            specs.append({
                "kind": "service",
                "title": _clip(f"{name or 'service'} on {addr}:{pid}"
                               + (f" ({product})" if product else "")),
                "description": _clip(f"Open {proto} port {pid} ({name or 'unknown'})"
                                     + (f": {product}" if product else "") + f" on {addr}."),
                "target": addr,
                "data": {"host": addr, "port": pid, "proto": proto, "service": name,
                         "product": product, "tool": "nmap", "status": "open"},
            })
        if open_ports:
            specs.append({
                "kind": "note", "title": f"nmap: {addr} ({len(open_ports)} open ports)",
                "description": f"{addr}: " + ", ".join(open_ports),
                "target": addr, "data": {"tool": "nmap", "host": addr,
                                         "open_ports": str(len(open_ports))}})
    if not specs:
        specs.append({"kind": "note", "title": "nmap: no open ports",
                      "description": f"nmap found no open ports on {target or 'the target'}.",
                      "target": target, "data": {"tool": "nmap"}})
    return specs


def parse_nuclei_jsonl(text: str, target: str | None = None) -> list[dict]:
    """Parse nuclei JSONL (-jsonl) into findings. Each match -> a `vuln` with its
    severity, matched URL, and OWASP/CWE/CVE references; info-severity -> `note`."""
    specs: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except (ValueError, json.JSONDecodeError):
            continue
        info = o.get("info") or {}
        sev = _SEV.get(str(info.get("severity", "")).lower(), "info")
        tid = o.get("template-id") or o.get("templateID") or ""
        name = info.get("name") or tid or "nuclei finding"
        matched = (o.get("matched-at") or o.get("matched_at") or o.get("host")
                   or target or "")
        cls = info.get("classification") or {}
        tags = info.get("tags") or []
        owasp = next((t for t in tags if isinstance(t, str) and t.lower().startswith("owasp")), "")
        refs = []
        if owasp:
            refs.append(owasp.upper())
        for key in ("cwe-id", "cve-id"):
            v = cls.get(key)
            if v:
                refs.append(", ".join(v) if isinstance(v, list) else str(v))
        data = {"severity": sev, "host": matched, "name": tid,
                "status": "detected", "tool": "nuclei"}
        if refs:
            data["references"] = "; ".join(refs)
        if cls.get("cvss-score"):
            data["cvss"] = str(cls.get("cvss-score"))
        specs.append({
            "kind": "note" if sev == "info" else "vuln",
            "title": _clip(name),
            "description": _clip(f"nuclei [{tid}] matched at {matched}"),
            "target": matched, "data": data,
        })
    if not specs:
        specs.append({"kind": "note", "title": "nuclei: no matches",
                      "description": f"nuclei reported no findings on {target or 'the target'}.",
                      "target": target, "data": {"tool": "nuclei"}})
    return specs


PARSERS = {"ciscat": parse_ciscat_xml, "lynis": parse_lynis_report,
           "nmap": parse_nmap_xml, "nuclei": parse_nuclei_jsonl}


def parse_report(tool: str, text: str, target: str | None = None) -> list[dict]:
    if tool not in PARSERS:
        raise ValueError(f"no parser for tool {tool!r}; known: {sorted(PARSERS)}")
    return PARSERS[tool](text, target)
