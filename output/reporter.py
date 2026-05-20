"""
Reporter: Collects findings and renders output in text, JSON, or Markdown.
"""

import json
import sys
from datetime import datetime
from checks.finding import Finding, SEVERITY_ORDER


SEVERITY_ICONS = {
    "critical": "[CRITICAL]",
    "warning":  "[WARNING] ",
    "info":     "[INFO]    ",
}

SEVERITY_MD = {
    "critical": "🔴 CRITICAL",
    "warning":  "🟡 WARNING",
    "info":     "🔵 INFO",
}


class Reporter:
    def __init__(self, cluster_name, es_version, output_format="text", output_file=None, severity_filter="all"):
        self.cluster_name = cluster_name
        self.es_version = es_version
        self.output_format = output_format
        self.output_file = output_file
        self.severity_filter = severity_filter
        self.findings = []
        self.total = 0
        self.generated_at = datetime.utcnow().isoformat() + "Z"

    def add_finding(self, finding: Finding):
        if self._passes_filter(finding):
            self.findings.append(finding)
            self.total += 1

    def _passes_filter(self, finding: Finding):
        if self.severity_filter == "all":
            return True
        filter_rank = SEVERITY_ORDER.get(self.severity_filter, 99)
        return finding.severity_rank() <= filter_rank

    def finalize(self):
        self.findings.sort(key=lambda f: (f.severity_rank(), f.category, f.title))

        if self.output_format == "json":
            output = self._render_json()
        elif self.output_format == "markdown":
            output = self._render_markdown()
        else:
            output = self._render_text()

        if self.output_file:
            with open(self.output_file, "w") as fh:
                fh.write(output)
        else:
            print(output)

    def _summary_counts(self):
        counts = {"critical": 0, "warning": 0, "info": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    # ── Text ──────────────────────────────────────────────────────────────────

    def _render_text(self):
        lines = []
        sep = "=" * 72
        lines.append(sep)
        lines.append(f"  ES ILM AUDIT REPORT")
        lines.append(f"  Cluster : {self.cluster_name}")
        lines.append(f"  Version : {self.es_version}")
        lines.append(f"  Generated: {self.generated_at}")
        lines.append(sep)

        if not self.findings:
            lines.append("\n  No findings. Cluster ILM configuration looks healthy.\n")
            return "\n".join(lines)

        counts = self._summary_counts()
        lines.append(f"\n  Summary: {counts['critical']} critical  |  {counts['warning']} warning  |  {counts['info']} info\n")

        current_category = None
        for f in self.findings:
            if f.category != current_category:
                current_category = f.category
                lines.append(f"\n── {f.category} " + "─" * max(0, 60 - len(f.category)))

            lines.append(f"\n  {SEVERITY_ICONS.get(f.severity, '[?]')} {f.title}")
            if f.index:
                lines.append(f"    Index  : {f.index}")
            if f.policy:
                lines.append(f"    Policy : {f.policy}")
            if f.phase:
                lines.append(f"    Phase  : {f.phase}")
            if f.step:
                lines.append(f"    Step   : {f.step}")
            lines.append(f"    Detail : {f.detail}")
            lines.append(f"    Fix    : {f.remediation}")
            if f.extra:
                for k, v in f.extra.items():
                    lines.append(f"    {k}: {v}")

        lines.append(f"\n{'=' * 72}")
        lines.append(f"  Total findings: {self.total}")
        lines.append("=" * 72)
        return "\n".join(lines)

    # ── JSON ──────────────────────────────────────────────────────────────────

    def _render_json(self):
        counts = self._summary_counts()
        report = {
            "meta": {
                "cluster_name": self.cluster_name,
                "es_version": self.es_version,
                "generated_at": self.generated_at,
                "total_findings": self.total,
                "summary": counts,
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        return json.dumps(report, indent=2)

    # ── Markdown ──────────────────────────────────────────────────────────────

    def _render_markdown(self):
        lines = []
        lines.append(f"# ES ILM Audit Report")
        lines.append(f"")
        lines.append(f"| Field | Value |")
        lines.append(f"|---|---|")
        lines.append(f"| Cluster | `{self.cluster_name}` |")
        lines.append(f"| Version | `{self.es_version}` |")
        lines.append(f"| Generated | `{self.generated_at}` |")
        lines.append(f"")

        if not self.findings:
            lines.append("> ✅ No findings. Cluster ILM configuration looks healthy.")
            return "\n".join(lines)

        counts = self._summary_counts()
        lines.append(f"## Summary")
        lines.append(f"")
        lines.append(f"| Severity | Count |")
        lines.append(f"|---|---|")
        lines.append(f"| 🔴 Critical | {counts['critical']} |")
        lines.append(f"| 🟡 Warning  | {counts['warning']} |")
        lines.append(f"| 🔵 Info     | {counts['info']} |")
        lines.append(f"| **Total**  | **{self.total}** |")
        lines.append(f"")
        lines.append(f"## Findings")
        lines.append(f"")

        current_category = None
        for f in self.findings:
            if f.category != current_category:
                current_category = f.category
                lines.append(f"### {f.category}")
                lines.append(f"")

            sev = SEVERITY_MD.get(f.severity, f.severity.upper())
            lines.append(f"#### {sev}: {f.title}")
            lines.append(f"")
            lines.append(f"**Detail:** {f.detail}")
            lines.append(f"")
            if f.index:
                lines.append(f"- **Index:** `{f.index}`")
            if f.policy:
                lines.append(f"- **Policy:** `{f.policy}`")
            if f.phase:
                lines.append(f"- **Phase:** `{f.phase}`")
            if f.step:
                lines.append(f"- **Step:** `{f.step}`")
            if f.extra:
                for k, v in f.extra.items():
                    lines.append(f"- **{k}:** `{v}`")
            lines.append(f"")
            lines.append(f"**Remediation:** {f.remediation}")
            lines.append(f"")
            lines.append(f"---")
            lines.append(f"")

        return "\n".join(lines)
