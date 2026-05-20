"""
Index-level ILM checks:
- Indices with no ILM policy (orphaned)
- Indices referencing a non-existent policy
- Indices in ERROR step
- Indices stuck in WAITING / CHECK_NOOPS unusually long
- rollover_alias set but alias missing or misconfigured
"""

from .finding import Finding


def run_index_checks(data):
    findings = []

    policies = data.get("ilm_policies") or {}
    ilm_explain_all = data.get("ilm_explain_all") or {}
    index_settings = data.get("index_settings") or {}
    aliases_raw = data.get("aliases") or []

    indices_explain = ilm_explain_all.get("indices", {})

    # Build alias name -> list of indices map
    alias_map = {}
    for a in aliases_raw:
        alias_name = a.get("alias")
        index_name = a.get("index")
        is_write = a.get("is_write_index", "false")
        if alias_name:
            alias_map.setdefault(alias_name, []).append({
                "index": index_name,
                "is_write_index": is_write,
            })

    for index_name, explain in indices_explain.items():
        managed = explain.get("managed", False)
        policy_name = explain.get("policy")
        phase = explain.get("phase")
        step = explain.get("step")
        step_info = explain.get("step_info", {})

        # 1. Unmanaged indices (no ILM policy)
        if not managed:
            # Only flag if index has lifecycle.name set but ILM says unmanaged
            flat = index_settings.get(index_name, {}).get("settings", {})
            if flat.get("index.lifecycle.name"):
                findings.append(Finding(
                    severity="warning",
                    category="Index ILM",
                    title=f"Index has lifecycle.name but ILM reports it as unmanaged: {index_name}",
                    detail=f"Index [{index_name}] has index.lifecycle.name set but ILM explain reports managed=false.",
                    remediation="Verify the policy exists and ILM is running. Check for index.lifecycle.enabled=false.",
                    index=index_name,
                ))
            continue

        # 2. Policy does not exist
        if policy_name and policy_name not in policies:
            findings.append(Finding(
                severity="critical",
                category="Index ILM",
                title=f"Assigned ILM policy does not exist: {index_name}",
                detail=f"Index [{index_name}] references policy [{policy_name}] which no longer exists in the cluster.",
                remediation=f"Re-create the policy or assign a valid policy: PUT /{index_name}/_settings with index.lifecycle.name.",
                index=index_name,
                policy=policy_name,
            ))

        # 3. Index in ERROR step
        if step == "ERROR":
            error_msg = step_info.get("reason") or step_info.get("type") or "unknown error"
            failed_step = explain.get("failed_step", "unknown")
            findings.append(Finding(
                severity="critical",
                category="Index ILM",
                title=f"Index stuck in ERROR step: {index_name}",
                detail=(
                    f"Index [{index_name}] (policy: {policy_name}, phase: {phase}) failed at step [{failed_step}]. "
                    f"Error: {error_msg}"
                ),
                remediation=(
                    "Investigate the error, fix the underlying issue, then retry with: "
                    f"POST /{index_name}/_ilm/retry"
                ),
                index=index_name,
                policy=policy_name,
                phase=phase,
                step=step,
                extra={"failed_step": failed_step, "error": error_msg},
            ))

        # 4. Index in WAITING or CHECK_NOOPS — flag as info
        elif step in ("WAITING", "check-rollover-ready"):
            age_millis = explain.get("age")
            findings.append(Finding(
                severity="info",
                category="Index ILM",
                title=f"Index waiting for rollover condition: {index_name}",
                detail=f"Index [{index_name}] is in phase [{phase}], step [{step}]. Waiting for rollover conditions to be met.",
                remediation="Review rollover conditions vs. actual index size/doc count/age. No action needed unless conditions seem misconfigured.",
                index=index_name,
                policy=policy_name,
                phase=phase,
                step=step,
            ))

        # 5. rollover_alias set but alias is missing or misconfigured
        flat = index_settings.get(index_name, {}).get("settings", {})
        rollover_alias = flat.get("index.lifecycle.rollover_alias")
        if rollover_alias:
            if rollover_alias not in alias_map:
                findings.append(Finding(
                    severity="critical",
                    category="Index ILM",
                    title=f"rollover_alias points to non-existent alias: {index_name}",
                    detail=f"Index [{index_name}] has index.lifecycle.rollover_alias=[{rollover_alias}] but that alias does not exist.",
                    remediation=f"Create the alias: POST /_aliases with action add, or bootstrap the index correctly.",
                    index=index_name,
                    policy=policy_name,
                    extra={"rollover_alias": rollover_alias},
                ))
            else:
                alias_entries = alias_map[rollover_alias]
                write_indices = [e for e in alias_entries if e.get("is_write_index") in ("true", True)]
                if len(write_indices) == 0:
                    findings.append(Finding(
                        severity="critical",
                        category="Index ILM",
                        title=f"rollover_alias has no write index: {index_name}",
                        detail=f"Alias [{rollover_alias}] exists but no index has is_write_index=true. Rollover will fail.",
                        remediation=f"Set is_write_index=true on exactly one index under alias [{rollover_alias}].",
                        index=index_name,
                        policy=policy_name,
                        extra={"rollover_alias": rollover_alias},
                    ))
                elif len(write_indices) > 1:
                    findings.append(Finding(
                        severity="critical",
                        category="Index ILM",
                        title=f"rollover_alias has multiple write indices: {index_name}",
                        detail=f"Alias [{rollover_alias}] has {len(write_indices)} write indices. Only one is allowed.",
                        remediation=f"Remove is_write_index=true from all but the active index under [{rollover_alias}].",
                        index=index_name,
                        policy=policy_name,
                        extra={"rollover_alias": rollover_alias, "write_indices": [e["index"] for e in write_indices]},
                    ))

    return findings
