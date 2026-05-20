# es-ilm-audit

**Elasticsearch Index Lifecycle Management (ILM) Auditing Tool**

`es-ilm-audit` connects to an existing Elasticsearch or ECE deployment and performs a comprehensive audit of ILM policy definitions, index assignments, rollover health, shard allocation, snapshot/delete configuration, and cluster-level ILM state.

---

## Features

| Check Category | What It Catches |
|---|---|
| **Cluster ILM** | ILM globally stopped or stopping; `index.lifecycle.enabled=false` overrides |
| **Policy Definitions** | Unassigned policies, missing rollover conditions, phase `min_age` ordering violations, `forcemerge` in hot phase, missing delete phase |
| **Index Assignment** | Orphaned indices (no policy), dangling policy references (policy deleted), `rollover_alias` pointing to missing/misconfigured alias |
| **Index Step State** | Indices stuck in `ERROR` step with reason; indices waiting for rollover conditions |
| **Rollover Health** | Aliases with multiple write indices, aliases missing `is_write_index`, indices exceeding rollover thresholds without rolling over |
| **Shard & Segment** | Warm/cold indices not force-merged, unassigned shards, tier allocation mismatches |
| **Snapshot / Delete** | Delete phase with no SLM policies, `wait_for_snapshot` referencing missing SLM policy, delete phase ERROR state |
| **Templates** | Index templates without ILM policy, templates referencing non-existent policies, data streams missing backing templates |

---

## Requirements

- Python 3.8+
- `requests` library

```bash
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic auth
python es_ilm_audit.py --host https://es01:9200 -u elastic -p changeme

# API key auth
python es_ilm_audit.py --host https://es01:9200 --api-key <base64_api_key>

# Output as Markdown to file
python es_ilm_audit.py --host https://es01:9200 -u elastic -p changeme \
    --format markdown --output report.md

# JSON output, critical findings only
python es_ilm_audit.py --host https://es01:9200 --api-key <key> \
    --format json --output report.json --severity critical

# ECE / Cloud endpoint with custom CA cert
python es_ilm_audit.py --host https://mycluster.ece.example.com:9243 \
    --api-key <key> --ca-cert /path/to/ca.crt

# Disable SSL verification (dev/test only)
python es_ilm_audit.py --host https://es01:9200 -u elastic -p changeme \
    --no-verify-ssl
```

### Environment Variables

You can set credentials via environment variables instead of flags:

```bash
export ES_USERNAME=elastic
export ES_PASSWORD=changeme
# or
export ES_API_KEY=<base64_api_key>

python es_ilm_audit.py --host https://es01:9200
```

---

## Output Formats

### Text (default)
Human-readable console output, grouped by check category with severity labels.

### JSON (`--format json`)
Machine-readable JSON with a `meta` block and an array of `findings`. Suitable for ingesting into Elasticsearch, Kibana dashboards, or alerting pipelines.

### Markdown (`--format markdown`)
Structured markdown report with summary table and per-finding detail sections.

---

## Severity Levels

| Level | Meaning |
|---|---|
| `critical` | Active misconfiguration causing failures, data loss risk, or complete ILM stoppage |
| `warning` | Suboptimal configuration that will likely cause issues or performance degradation |
| `info` | Advisory findings — not immediately harmful but worth reviewing |

---

## Project Structure

```
es-ilm-audit/
├── es_ilm_audit.py          # Main entry point
├── requirements.txt
├── README.md
├── checks/
│   ├── finding.py           # Finding data class
│   ├── cluster_checks.py    # ILM global state checks
│   ├── policy_checks.py     # ILM policy definition checks
│   ├── index_checks.py      # Per-index ILM assignment and step checks
│   ├── rollover_checks.py   # Rollover alias and threshold checks
│   ├── shard_checks.py      # Shard/segment/tier allocation checks
│   ├── snapshot_checks.py   # SLM / delete phase checks
│   └── template_checks.py   # Index template and data stream checks
└── output/
    └── reporter.py          # Output formatter (text / JSON / Markdown)
```

---

## Permissions Required

The connecting user or API key needs the following cluster privileges:

```json
{
  "cluster": ["monitor", "manage_ilm", "manage_slm"],
  "indices": [{ "names": ["*"], "privileges": ["monitor", "view_index_metadata"] }]
}
```

---

## Related Tools

- [es-forcemerge-audit](https://github.com/ryanwetmore/es-forcemerge-audit) — Audits and triggers force merges on Lucene segments across Elasticsearch indices

---

## License

MIT
