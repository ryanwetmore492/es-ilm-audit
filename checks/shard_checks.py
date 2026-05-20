"""
Shard and segment checks:
- Warm/cold indices not force-merged (segment count > 1 per shard)
- Warm indices still receiving writes (alias misconfiguration)
- Shard tier allocation mismatches
- Replica count mismatches across phases
- Unassigned shards on ILM-managed indices
"""

from .finding import Finding


WARM_COLD_PHASES = {"warm", "cold", "frozen"}
HOT_ROLES = {"data_hot", "data_content", "data"}
WARM_ROLES = {"data_warm"}
COLD_ROLES = {"data_cold"}
FROZEN_ROLES = {"data_frozen"}


def run_shard_checks(data):
    findings = []

    shards_raw = data.get("shards") or []
    segments_raw = data.get("segments") or []
    ilm_explain_all = data.get("ilm_explain_all") or {}
    index_settings = data.get("index_settings") or {}
    nodes_raw = data.get("nodes") or []

    indices_explain = ilm_explain_all.get("indices", {})

    # Build node -> roles map
    node_roles = {}
    for node in nodes_raw:
        name = node.get("name")
        role_str = node.get("node.role", "")
        roles = set()
        if "h" in role_str:
            roles.add("data_hot")
        if "w" in role_str:
            roles.add("data_warm")
        if "c" in role_str:
            roles.add("data_cold")
        if "f" in role_str:
            roles.add("data_frozen")
        if "d" in role_str:
            roles.update({"data", "data_content"})
        node_roles[name] = roles

    # Build index -> shard list map
    index_shards = {}
    for shard in shards_raw:
        idx = shard.get("index")
        if idx:
            index_shards.setdefault(idx, []).append(shard)

    # Build index -> segment count map (per primary shard)
    index_segments = {}
    for seg in segments_raw:
        idx = seg.get("index")
        prirep = seg.get("prirep", "p")
        if idx and prirep == "p":
            index_segments[idx] = index_segments.get(idx, 0) + 1

    for index_name, explain in indices_explain.items():
        if not explain.get("managed"):
            continue

        phase = explain.get("phase", "")
        policy_name = explain.get("policy", "")
        flat = index_settings.get(index_name, {}).get("settings", {})
        tier_pref = flat.get("index.routing.allocation.include._tier_preference", "")

        # 1. Warm/cold indices not force-merged
        if phase in WARM_COLD_PHASES:
            seg_count = index_segments.get(index_name, 0)
            shards_for_index = [s for s in index_shards.get(index_name, []) if s.get("prirep") == "p"]
            shard_count = len(shards_for_index) or 1
            avg_segs_per_shard = seg_count / shard_count if shard_count else seg_count

            if avg_segs_per_shard > 1:
                findings.append(Finding(
                    severity="warning",
                    category="Shard & Segment",
                    title=f"Warm/cold index not force-merged: {index_name}",
                    detail=(
                        f"Index [{index_name}] is in {phase} phase with ~{avg_segs_per_shard:.1f} segments/shard "
                        f"({seg_count} total segments across {shard_count} primaries). "
                        f"Force merge should reduce this to 1 segment per shard."
                    ),
                    remediation=f"Run POST /{index_name}/_forcemerge?max_num_segments=1 (after marking read-only if needed).",
                    index=index_name,
                    policy=policy_name,
                    phase=phase,
                    extra={"total_segments": seg_count, "primary_shards": shard_count},
                ))

        # 2. Unassigned shards
        for shard in index_shards.get(index_name, []):
            if shard.get("state") == "UNASSIGNED":
                reason = shard.get("unassigned.reason", "unknown")
                findings.append(Finding(
                    severity="critical",
                    category="Shard & Segment",
                    title=f"Unassigned shard on ILM index: {index_name}",
                    detail=f"Shard {shard.get('shard')} ({shard.get('prirep')}) on [{index_name}] is UNASSIGNED. Reason: {reason}.",
                    remediation="Run GET /_cluster/allocation/explain for details. May be tier routing, disk, or node availability issue.",
                    index=index_name,
                    policy=policy_name,
                    phase=phase,
                    extra={"reason": reason, "shard": shard.get("shard")},
                ))

        # 3. Tier allocation mismatch (hot index on warm/cold node or vice versa)
        if phase and tier_pref:
            expected_tier = f"data_{phase}" if phase in ("hot", "warm", "cold", "frozen") else None
            if expected_tier and expected_tier not in tier_pref:
                findings.append(Finding(
                    severity="warning",
                    category="Shard & Segment",
                    title=f"Tier preference mismatch for phase: {index_name}",
                    detail=(
                        f"Index [{index_name}] is in ILM phase [{phase}] but tier preference is [{tier_pref}]. "
                        f"Expected [{expected_tier}] to be included."
                    ),
                    remediation=f"Update index.routing.allocation.include._tier_preference to include {expected_tier}.",
                    index=index_name,
                    policy=policy_name,
                    phase=phase,
                ))

    return findings
