"""
Rollover health checks:
- Write alias pointing to multiple indices
- Alias missing is_write_index flag
- Indices that should have rolled over but haven't (size/doc thresholds)
"""

from .finding import Finding
from .policy_checks import parse_age_to_ms


SIZE_UNITS = {"kb": 1024, "mb": 1024**2, "gb": 1024**3, "tb": 1024**4, "pb": 1024**5}


def parse_size_to_bytes(size_str):
    if not size_str:
        return None
    s = size_str.lower().strip()
    for unit, factor in sorted(SIZE_UNITS.items(), key=lambda x: -len(x[0])):
        if s.endswith(unit):
            try:
                return float(s[:-len(unit)]) * factor
            except ValueError:
                return None
    try:
        return float(s)
    except ValueError:
        return None


def run_rollover_checks(data):
    findings = []

    aliases_raw = data.get("aliases") or []
    index_stats = data.get("index_stats") or {}
    index_settings = data.get("index_settings") or {}
    ilm_policies = data.get("ilm_policies") or {}
    ilm_explain_all = data.get("ilm_explain_all") or {}
    indices_explain = ilm_explain_all.get("indices", {})

    # Build alias -> indices map with write_index flag
    alias_map = {}
    for a in aliases_raw:
        alias_name = a.get("alias")
        index_name = a.get("index")
        is_write = a.get("is_write_index", "false")
        if alias_name:
            alias_map.setdefault(alias_name, []).append({
                "index": index_name,
                "is_write_index": str(is_write).lower() == "true",
            })

    for alias_name, entries in alias_map.items():
        write_indices = [e for e in entries if e["is_write_index"]]

        # 1. Write alias pointing to multiple write indices
        if len(write_indices) > 1:
            findings.append(Finding(
                severity="critical",
                category="Rollover Health",
                title=f"Alias has multiple write indices: {alias_name}",
                detail=f"Alias [{alias_name}] has {len(write_indices)} write indices: {[e['index'] for e in write_indices]}. Only one is valid.",
                remediation="Use the aliases API to set is_write_index=true on only one index.",
            ))

        # 2. Alias with no write index flag set at all (all False)
        if entries and not write_indices and len(entries) == 1:
            # Single index under alias with no is_write_index — common misconfiguration
            findings.append(Finding(
                severity="warning",
                category="Rollover Health",
                title=f"Alias has no is_write_index set: {alias_name}",
                detail=f"Alias [{alias_name}] has one index but is_write_index is not explicitly true. ILM rollover requires this to be set.",
                remediation=f"Run: POST /_aliases with is_write_index=true for the target index under [{alias_name}].",
            ))

    # 3. Indices that should have rolled over but haven't
    indices_data = index_stats.get("indices", {})
    for index_name, explain in indices_explain.items():
        if not explain.get("managed"):
            continue

        policy_name = explain.get("policy")
        phase = explain.get("phase", "")
        step = explain.get("step", "")

        if phase != "hot":
            continue

        policy = ilm_policies.get(policy_name, {})
        rollover_cfg = policy.get("policy", {}).get("phases", {}).get("hot", {}).get("actions", {}).get("rollover", {})
        if not rollover_cfg:
            continue

        stats = indices_data.get(index_name, {})
        primaries = stats.get("primaries", {})
        store_bytes = primaries.get("store", {}).get("size_in_bytes", 0)
        doc_count = primaries.get("docs", {}).get("count", 0)

        # Check max_size
        max_size_str = rollover_cfg.get("max_size") or rollover_cfg.get("max_primary_shard_size")
        if max_size_str:
            threshold = parse_size_to_bytes(max_size_str)
            if threshold and store_bytes > threshold * 1.1:  # 10% grace
                findings.append(Finding(
                    severity="warning",
                    category="Rollover Health",
                    title=f"Index exceeds rollover size threshold: {index_name}",
                    detail=(
                        f"Index [{index_name}] is {store_bytes / 1024**3:.2f} GB, exceeding rollover threshold of {max_size_str}. "
                        f"Rollover may be blocked or not triggering."
                    ),
                    remediation="Check rollover alias configuration. Manually trigger rollover if needed: POST /<alias>/_rollover",
                    index=index_name,
                    policy=policy_name,
                    phase="hot",
                ))

        # Check max_docs
        max_docs = rollover_cfg.get("max_docs")
        if max_docs:
            try:
                max_docs_int = int(max_docs)
                if doc_count > max_docs_int * 1.1:
                    findings.append(Finding(
                        severity="warning",
                        category="Rollover Health",
                        title=f"Index exceeds rollover doc count threshold: {index_name}",
                        detail=(
                            f"Index [{index_name}] has {doc_count:,} docs, exceeding rollover threshold of {max_docs_int:,}. "
                            f"Rollover may not be triggering."
                        ),
                        remediation="Verify rollover alias and ILM status. Manually trigger: POST /<alias>/_rollover",
                        index=index_name,
                        policy=policy_name,
                        phase="hot",
                    ))
            except (ValueError, TypeError):
                pass

    return findings
