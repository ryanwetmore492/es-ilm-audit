#!/usr/bin/env python3
"""
es-ilm-audit: Elastic Index Lifecycle Management (ILM) Auditing Tool
Audits ILM policies, index assignments, rollover health, shard allocation,
snapshot linkage, and cluster-level ILM configuration.
"""

import argparse
import json
import sys
import os
from datetime import datetime

import requests
from requests.auth import HTTPBasicAuth

from checks.policy_checks import run_policy_checks
from checks.index_checks import run_index_checks
from checks.rollover_checks import run_rollover_checks
from checks.shard_checks import run_shard_checks
from checks.snapshot_checks import run_snapshot_checks
from checks.cluster_checks import run_cluster_checks
from checks.template_checks import run_template_checks
from output.reporter import Reporter


def build_session(args):
    session = requests.Session()
    session.verify = not args.no_verify_ssl

    if args.api_key:
        session.headers.update({"Authorization": f"ApiKey {args.api_key}"})
    elif args.username and args.password:
        session.auth = HTTPBasicAuth(args.username, args.password)

    if args.ca_cert:
        session.verify = args.ca_cert

    return session


def fetch(session, base_url, path):
    url = f"{base_url.rstrip('/')}{path}"
    resp = session.get(url, timeout=30)
    resp.raise_for_status()
    return resp.json()


def collect_data(session, base_url):
    """Fetch all required data from the cluster in one pass."""
    print("[*] Collecting cluster data...")
    data = {}

    endpoints = {
        "ilm_policies":      "/_ilm/policy",
        "ilm_status":        "/_ilm/status",
        "ilm_explain_all":   "/*/_ilm/explain?only_managed=false",
        "index_settings":    "/_all/_settings?flat_settings=true",
        "index_stats":       "/_all/_stats/store,docs,segments",
        "aliases":           "/_cat/aliases?format=json&v",
        "shards":            "/_cat/shards?format=json&v&h=index,shard,prirep,state,node,store,ip,segment_count,unassigned.reason",
        "segments":          "/_cat/segments?format=json&v&h=index,shard,prirep,segment,generation,docs.count,size,committed,searchable",
        "index_templates":   "/_index_template",
        "component_templates": "/_component_template",
        "data_streams":      "/_data_stream",
        "snapshot_policies": "/_slm/policy",
        "nodes":             "/_cat/nodes?format=json&v&h=name,node.role,ip,heap.percent,disk.used_percent",
    }

    for key, path in endpoints.items():
        try:
            data[key] = fetch(session, base_url, path)
            print(f"    [+] {key}")
        except requests.exceptions.HTTPError as e:
            print(f"    [!] Could not fetch {key}: {e}")
            data[key] = None
        except Exception as e:
            print(f"    [!] Error fetching {key}: {e}")
            data[key] = None

    return data


def run_audit(args):
    session = build_session(args)
    base_url = args.host

    # Connectivity check
    try:
        cluster_info = fetch(session, base_url, "/")
        cluster_name = cluster_info.get("cluster_name", "unknown")
        version = cluster_info.get("version", {}).get("number", "unknown")
        print(f"[*] Connected to cluster: {cluster_name} (Elasticsearch {version})")
    except Exception as e:
        print(f"[ERROR] Cannot connect to Elasticsearch at {base_url}: {e}")
        sys.exit(1)

    data = collect_data(session, base_url)
    data["cluster_name"] = cluster_name
    data["es_version"] = version

    reporter = Reporter(
        cluster_name=cluster_name,
        es_version=version,
        output_format=args.format,
        output_file=args.output,
        severity_filter=args.severity,
    )

    print("\n[*] Running checks...")

    check_modules = [
        ("Cluster-Level ILM",     run_cluster_checks),
        ("ILM Policy Definitions", run_policy_checks),
        ("Index ILM Assignment",  run_index_checks),
        ("Rollover Health",        run_rollover_checks),
        ("Shard & Segment",        run_shard_checks),
        ("Snapshot / Delete Phase", run_snapshot_checks),
        ("Templates & Data Streams", run_template_checks),
    ]

    for label, fn in check_modules:
        print(f"    [*] {label}")
        try:
            findings = fn(data)
            for f in findings:
                reporter.add_finding(f)
        except Exception as e:
            print(f"    [!] Check module failed ({label}): {e}")

    reporter.finalize()
    print(f"\n[*] Audit complete. {reporter.total} finding(s) reported.")
    if args.output:
        print(f"[*] Report saved to: {args.output}")


def main():
    parser = argparse.ArgumentParser(
        description="es-ilm-audit: Elasticsearch ILM Auditing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic auth
  python es_ilm_audit.py --host https://es01:9200 -u elastic -p changeme

  # API key auth
  python es_ilm_audit.py --host https://es01:9200 --api-key <base64key>

  # JSON output to file, only critical findings
  python es_ilm_audit.py --host https://es01:9200 -u elastic -p changeme \\
      --format json --output report.json --severity critical

  # ECE / Cloud endpoint with custom CA
  python es_ilm_audit.py --host https://mycluster.ece.example.com:9243 \\
      --api-key <key> --ca-cert /path/to/ca.crt
        """
    )

    conn = parser.add_argument_group("Connection")
    conn.add_argument("--host", required=True, help="Elasticsearch base URL (e.g. https://es01:9200)")
    conn.add_argument("-u", "--username", default=os.environ.get("ES_USERNAME"), help="Username (or set ES_USERNAME)")
    conn.add_argument("-p", "--password", default=os.environ.get("ES_PASSWORD"), help="Password (or set ES_PASSWORD)")
    conn.add_argument("--api-key", default=os.environ.get("ES_API_KEY"), help="API key (or set ES_API_KEY)")
    conn.add_argument("--ca-cert", help="Path to CA certificate for TLS verification")
    conn.add_argument("--no-verify-ssl", action="store_true", help="Disable SSL certificate verification")

    out = parser.add_argument_group("Output")
    out.add_argument("--format", choices=["text", "json", "markdown"], default="text", help="Output format (default: text)")
    out.add_argument("--output", "-o", help="Write report to file instead of stdout")
    out.add_argument("--severity", choices=["critical", "warning", "info", "all"], default="all",
                     help="Minimum severity to include in report (default: all)")

    args = parser.parse_args()

    if not args.api_key and not (args.username and args.password):
        parser.error("Provide either --api-key or both --username and --password (or env vars ES_API_KEY / ES_USERNAME+ES_PASSWORD)")

    run_audit(args)


if __name__ == "__main__":
    main()
