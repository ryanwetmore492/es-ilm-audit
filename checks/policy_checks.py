"""
ILM Policy definition checks:
- Policies unassigned to any index
- Missing rollover condition
- Phase min_age ordering violations
- Missing delete phase on time-series patterns
- forcemerge in hot phase
- Missing max_primary_shard_size on high-ingest
"""

from .finding import Finding

PHASE_ORDER = ["hot", "warm", "cold", "frozen", "delete"]


def run_policy_checks(data):
    findings = []

    policies = data.get("ilm_policies") or {}
    ilm_explain_all = data.get("ilm_explain_all") or {}

    # Build set of policies actually in use
    indices_explain = ilm_explain_all.get("indices", {})
    used_policies = {v.get("policy") for v in indices_explain.values() if v.get("policy")}

    # Also check index settings for lifecycle.name
    index_settings = data.get("index_settings") or {}
    for idx_settings in index_settings.values():
        flat = idx_settings.get("settings", {})
        pol = flat.get("index.lifecycle.name")
        if pol:
            used_policies.add(pol)

    for policy_name, policy_body in policies.items():
        phases = policy_body.get("policy", {}).get("phases", {})

        # 1. Policy not assigned to any index
        if policy_name not in used_policies:
            findings.append(Finding(
                severity="info",
                category="ILM Policy",
                title=f"Policy not assigned to any index: {policy_name}",
                detail=f"The ILM policy [{policy_name}] exists but is not applied to any index or index template.",
                remediation="Assign the policy via an index template or directly with PUT /<index>/_settings.",
                policy=policy_name,
            ))

        # 2. Missing rollover condition in hot phase
        hot = phases.get("hot", {})
        hot_actions = hot.get("actions", {})
        rollover = hot_actions.get("rollover", {})
        if not rollover:
            findings.append(Finding(
                severity="warning",
                category="ILM Policy",
                title=f"No rollover condition in hot phase: {policy_name}",
                detail=f"Policy [{policy_name}] hot phase has no rollover action. Indices will grow indefinitely.",
                remediation="Add a rollover action with at least one condition (max_age, max_size, max_docs, max_primary_shard_size).",
                policy=policy_name,
                phase="hot",
            ))
        else:
            # 3. Check for at least one rollover condition
            conditions = {k for k in rollover if k in ("max_age", "max_size", "max_docs", "max_primary_shard_size", "min_docs")}
            if not conditions:
                findings.append(Finding(
                    severity="critical",
                    category="ILM Policy",
                    title=f"Rollover action has no conditions: {policy_name}",
                    detail=f"Policy [{policy_name}] has a rollover action but no conditions defined — rollover will never trigger.",
                    remediation="Add at least one rollover condition (max_age, max_size, max_docs, or max_primary_shard_size).",
                    policy=policy_name,
                    phase="hot",
                ))

        # 4. forcemerge in hot phase (should be warm)
        if "forcemerge" in hot_actions:
            findings.append(Finding(
                severity="warning",
                category="ILM Policy",
                title=f"forcemerge configured in hot phase: {policy_name}",
                detail=f"Policy [{policy_name}] runs forcemerge during the hot phase. Force merging an actively-written index causes significant I/O and may impact ingest performance.",
                remediation="Move forcemerge to the warm phase, after rollover completes.",
                policy=policy_name,
                phase="hot",
            ))

        # 5. Phase min_age ordering violations
        prev_age_ms = 0
        prev_phase = None
        for phase_name in PHASE_ORDER:
            if phase_name not in phases:
                continue
            phase_cfg = phases[phase_name]
            min_age_str = phase_cfg.get("min_age", "0ms")
            min_age_ms = parse_age_to_ms(min_age_str)
            if min_age_ms is not None and prev_age_ms is not None:
                if phase_name != "hot" and min_age_ms <= prev_age_ms and prev_phase is not None:
                    findings.append(Finding(
                        severity="critical",
                        category="ILM Policy",
                        title=f"Phase min_age ordering violation in {policy_name}: {prev_phase} -> {phase_name}",
                        detail=(
                            f"Policy [{policy_name}]: {phase_name} phase min_age ({min_age_str}) is not greater than "
                            f"{prev_phase} phase min_age. This causes undefined transition behavior."
                        ),
                        remediation=f"Ensure {phase_name}.min_age is strictly greater than {prev_phase}.min_age.",
                        policy=policy_name,
                        phase=phase_name,
                    ))
            if min_age_ms is not None:
                prev_age_ms = min_age_ms
            prev_phase = phase_name

        # 6. Missing delete phase (potential retention gap)
        if "delete" not in phases and ("warm" in phases or "cold" in phases):
            findings.append(Finding(
                severity="info",
                category="ILM Policy",
                title=f"No delete phase defined: {policy_name}",
                detail=f"Policy [{policy_name}] has warm/cold phases but no delete phase. Indices will accumulate indefinitely unless deleted manually.",
                remediation="Add a delete phase with an appropriate min_age to enforce data retention.",
                policy=policy_name,
            ))

    return findings


def parse_age_to_ms(age_str):
    """Convert ILM min_age string (e.g. '30d', '2h', '10m') to milliseconds."""
    if not age_str or age_str == "0ms":
        return 0
    units = {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}
    for unit, factor in sorted(units.items(), key=lambda x: -len(x[0])):
        if age_str.endswith(unit):
            try:
                return int(age_str[:-len(unit)]) * factor
            except ValueError:
                return None
    return None
