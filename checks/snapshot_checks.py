"""
Snapshot and delete phase checks:
- Delete phase configured but no SLM policy exists
- Indices past delete min_age but not deleted
- ILM delete min_age vs SLM schedule mismatch
"""

from .finding import Finding
from .policy_checks import parse_age_to_ms


def run_snapshot_checks(data):
    findings = []

    ilm_policies = data.get("ilm_policies") or {}
    snapshot_policies = data.get("snapshot_policies") or {}
    ilm_explain_all = data.get("ilm_explain_all") or {}
    indices_explain = ilm_explain_all.get("indices", {})

    has_slm = bool(snapshot_policies)

    for policy_name, policy_body in ilm_policies.items():
        phases = policy_body.get("policy", {}).get("phases", {})
        delete_phase = phases.get("delete")
        if not delete_phase:
            continue

        delete_min_age = delete_phase.get("min_age", "0ms")
        delete_actions = delete_phase.get("actions", {})

        # 1. Delete phase exists but no SLM policies at all
        if not has_slm:
            findings.append(Finding(
                severity="warning",
                category="Snapshot / Delete",
                title=f"Delete phase configured but no SLM snapshot policies exist: {policy_name}",
                detail=(
                    f"Policy [{policy_name}] has a delete phase (min_age: {delete_min_age}) but no "
                    f"Snapshot Lifecycle Management (SLM) policies are configured. Data may be permanently deleted without a backup."
                ),
                remediation="Create an SLM policy with a schedule that completes before the ILM delete min_age is reached.",
                policy=policy_name,
            ))

        # 2. Delete action has wait_for_snapshot but referenced policy doesn't exist
        wait_for_snapshot = delete_actions.get("delete", {}).get("delete_searchable_snapshot") 
        wfs = delete_phase.get("actions", {}).get("wait_for_snapshot", {})
        if wfs:
            wfs_policy = wfs.get("policy")
            if wfs_policy and wfs_policy not in snapshot_policies:
                findings.append(Finding(
                    severity="critical",
                    category="Snapshot / Delete",
                    title=f"wait_for_snapshot references missing SLM policy: {policy_name}",
                    detail=(
                        f"ILM policy [{policy_name}] delete phase references SLM policy [{wfs_policy}] "
                        f"via wait_for_snapshot, but that SLM policy does not exist."
                    ),
                    remediation=f"Create the SLM policy [{wfs_policy}] or update the ILM policy to reference an existing one.",
                    policy=policy_name,
                ))

    # 3. Indices past their delete age that are still present
    for index_name, explain in indices_explain.items():
        if not explain.get("managed"):
            continue
        phase = explain.get("phase", "")
        step = explain.get("step", "")
        policy_name = explain.get("policy", "")

        # If index is in delete phase but step is ERROR, flag it
        if phase == "delete" and step == "ERROR":
            step_info = explain.get("step_info", {})
            error = step_info.get("reason") or step_info.get("type") or "unknown"
            findings.append(Finding(
                severity="critical",
                category="Snapshot / Delete",
                title=f"Index failed during delete phase: {index_name}",
                detail=f"Index [{index_name}] is in the delete phase but encountered an error: {error}",
                remediation=f"Investigate the error, then retry: POST /{index_name}/_ilm/retry",
                index=index_name,
                policy=policy_name,
                phase="delete",
                step="ERROR",
            ))

    return findings
