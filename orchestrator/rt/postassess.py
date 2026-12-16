"""
rt.postassess — A9 Post-Assessment (remediation retest).

After the client hardens what the assessment found, the same scopes are tested
AGAIN; the deliverable is a verification that each prior finding is now fixed
(or still open), plus anything new the retest surfaced. RT already holds the
baseline findings in the engagement graph, so a retest is a diff.

Model: every vuln carries data["phase"] — "baseline" (the original assessment;
the default for findings with no phase) or "post" (a retest run, tagged by
`rt assess/ingest --phase post`). classify() compares them by a stable identity
(target + rule/test id), yielding:

    resolved     — baseline vuln not seen in the retest  (hardening worked)
    still_open   — baseline vuln seen again in the retest (not fixed)
    new_in_post  — vuln seen only in the retest           (regression / new)

Findings are append-only (audit integrity), so the retest adds new `post`
findings and this module computes the verdict on read — it never mutates the
baseline.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .store import Store


def _ident(f: dict) -> tuple[str, str]:
    d = f.get("data") or {}
    name = d.get("name") or f.get("title") or (f.get("description", "")[:40])
    target = f.get("target") or d.get("host") or ""
    return (target, name)


@dataclass
class PostAssessResult:
    resolved: list[dict] = field(default_factory=list)
    still_open: list[dict] = field(default_factory=list)
    new_in_post: list[dict] = field(default_factory=list)

    @property
    def has_retest(self) -> bool:
        return bool(self.still_open or self.new_in_post or self.resolved)


def classify(store: Store, *, tool: str | None = None,
             target: str | None = None) -> PostAssessResult:
    """Diff post-phase vulns against baseline-phase vulns in the graph."""
    vulns = [f for f in store.list_findings() if f.get("kind") == "vuln"]
    if tool:
        vulns = [f for f in vulns
                 if (f.get("data") or {}).get("tool") == tool or f.get("creator") == tool]
    if target:
        vulns = [f for f in vulns
                 if (f.get("target") == target or (f.get("data") or {}).get("host") == target)]

    baseline: dict[tuple[str, str], dict] = {}
    post: dict[tuple[str, str], dict] = {}
    for f in vulns:
        phase = (f.get("data") or {}).get("phase", "baseline")
        (post if phase == "post" else baseline)[_ident(f)] = f

    res = PostAssessResult()
    for k, f in baseline.items():
        (res.still_open if k in post else res.resolved).append(f)
    for k, f in post.items():
        if k not in baseline:
            res.new_in_post.append(f)
    return res


def render_section(store: Store) -> str:
    """A markdown Post-Assessment Verification section, or '' if no retest yet."""
    r = classify(store)
    # only render once at least one post-phase finding exists
    has_post = any((f.get("data") or {}).get("phase") == "post"
                   for f in store.list_findings())
    if not has_post:
        return ""
    lines = [
        "## Post-Assessment Verification (A9)",
        "",
        f"- Resolved since baseline: {len(r.resolved)}",
        f"- Still open after hardening: {len(r.still_open)}",
        f"- New in retest: {len(r.new_in_post)}",
        "",
    ]
    if r.still_open:
        lines.append("**Still open:**")
        for f in r.still_open:
            d = f.get("data") or {}
            lines.append(f"- `{d.get('name', '')}` {f.get('title') or ''} "
                         f"({f.get('target') or d.get('host', 'n/a')})")
        lines.append("")
    return "\n".join(lines)
