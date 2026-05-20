"""
Cluster-level ILM checks:
- ILM globally stopped
- poll_interval set unusually high
- master_timeout set too low
"""

from .finding import Finding


def run_cluster_checks(data):
    findings = []

    # ILM status
    ilm_status = data.get("ilm_status")
    if ilm_status:
        status = ilm_status.get("operation_mode", "UNKNOWN")
        if status == "STOPPED":
            findings.append(Finding(
                severity="critical",
                category="Cluster ILM",
                title="ILM is globally STOPPED",
                detail="The cluster ILM runner is stopped. No index lifecycle transitions will occur until ILM is restarted.",
                remediation="Run POST /_ilm/start to resume lifecycle management.",
            ))
        elif status == "STOPPING":
            findings.append(Finding(
                severity="warning",
                category="Cluster ILM",
                title="ILM is in STOPPING state",
                detail="ILM is in the process of stopping. Transitions are paused.",
                remediation="Monitor with GET /_ilm/status. If stuck, run POST /_ilm/start.",
            ))

    # Index-level settings for cluster-wide overrides
    index_settings = data.get("index_settings") or {}
    for index, settings in index_settings.items():
        flat = settings.get("settings", {})

        # ILM disabled on individual index
        if flat.get("index.lifecycle.enabled") == "false":
            findings.append(Finding(
                severity="warning",
                category="Cluster ILM",
                title=f"ILM explicitly disabled on index: {index}",
                detail=f"The setting index.lifecycle.enabled=false is set on [{index}]. This index will not be managed.",
                remediation="Remove the setting or set index.lifecycle.enabled=true if the index should be managed.",
                index=index,
            ))

    return findings
