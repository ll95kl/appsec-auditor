"""Markdown report, SARIF 2.1.0 and a consolidated remediation patch bundle."""
from models import ScanReport, Severity

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note"}
_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def to_markdown(r: ScanReport) -> str:
    out = [f"# Security Posture Report: {r.target}", "",
           f"- Profile: `{r.profile}` | Mode: {r.target_mode} | Schema {r.schema_version}",
           f"- Authorization: {r.verification_method or 'n/a'} | Acknowledged by user: {'yes' if r.ownership_acknowledged else 'no'}",
           f"- Scan: `{r.scan_id}` | Started: {r.started_at:%Y-%m-%d %H:%M UTC}", "",
           "## Scores", "", "| Area | Score |", "|---|---|"]
    out += [f"| {k} | {v}/100 |" for k, v in r.scores.items()]
    out += ["", "## Findings", ""]
    for sev in _ORDER:
        for f in (x for x in r.findings if x.severity == sev):
            out += [f"### [{sev.value.upper()}] {f.title}", f"- Rule: `{f.rule_id}` | Location: `{f.location}`"]
            if f.evidence:
                out.append(f"- Evidence: {f.evidence}")
            if f.description:
                out.append(f"- {f.description}")
            if f.remediation:
                x = f.remediation
                out += [f"- **Fix** ({x.file}): {x.summary}", f"```{x.language}", x.after, "```"]
            out.append("")
    if r.notes:
        out += ["## Notes", ""] + [f"- {n}" for n in r.notes]
    return "\n".join(out)


def to_sarif(r: ScanReport) -> dict:
    rules = {f.rule_id: {"id": f.rule_id, "name": f.rule_id, "shortDescription": {"text": f.title}} for f in r.findings}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "Live Web Security Posture Auditor",
                                          "version": r.schema_version, "rules": list(rules.values())}},
                      "results": [{"ruleId": f.rule_id, "level": _LEVEL[f.severity],
                                   "message": {"text": f"{f.title}. {f.evidence}".strip()},
                                   "partialFingerprints": {"appsec/v1": f.fingerprint},
                                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": r.target + f.location}}}]}
                                  for f in r.findings]}]}


def patch_bundle(r: ScanReport) -> dict[str, str]:
    files: dict[str, list[str]] = {}
    for f in r.findings:
        if f.remediation:
            x = f.remediation
            files.setdefault(x.file, []).append(f"// [{f.severity.value}] {f.title}\n// {x.summary}\n{x.after}\n")
    return {name: "\n".join(dict.fromkeys(chunks)) for name, chunks in files.items()}
