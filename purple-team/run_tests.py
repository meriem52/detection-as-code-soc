#!/usr/bin/env python3
"""Evaluate Atomic Red Team runs against Elasticsearch.

For every run recorded by run_atomics.ps1, query Elasticsearch for events matching the
detection logic of that technique inside the run's time window. Produces:
  results/results.json, results/results.md, results/navigator-layer-purple.json

Usage:
  python purple-team/run_tests.py --es http://192.168.56.10:9200 \
      --runs purple-team/results/atomic_runs.json
"""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
import yaml

HERE = Path(__file__).resolve().parent


def parse_ts(value: str) -> datetime:
    value = value.rstrip("Z")
    if "." in value:
        head, frac = value.split(".")
        value = f"{head}.{frac[:6]}"
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def search(es, index, query, start, end, auth):
    body = {
        "size": 1,
        "sort": [{"@timestamp": "asc"}],
        "track_total_hits": True,
        "query": {"bool": {"filter": [
            {"query_string": {"query": query, "analyze_wildcard": True}},
            {"range": {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}},
        ]}},
    }
    r = requests.post(f"{es}/{index}/_search", json=body, auth=auth, timeout=30)
    r.raise_for_status()
    data = r.json()["hits"]
    total = data["total"]["value"]
    first = data["hits"][0]["_source"]["@timestamp"] if data["hits"] else None
    return total, first


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--es", default="http://192.168.56.10:9200")
    ap.add_argument("--index", default="winlogbeat-*")
    ap.add_argument("--runs", default=str(HERE / "results" / "atomic_runs.json"))
    ap.add_argument("--tests", default=str(HERE / "tests.yml"))
    ap.add_argument("--grace", type=int, default=60, help="seconds added after run end")
    ap.add_argument("--user")
    ap.add_argument("--password")
    args = ap.parse_args()

    auth = (args.user, args.password) if args.user else None
    tests = {t["technique"]: t for t in yaml.safe_load(Path(args.tests).read_text())["tests"]}
    runs = json.loads(Path(args.runs).read_text(encoding="utf-8-sig"))
    if isinstance(runs, dict):
        runs = [runs]

    results = []
    for run in runs:
        tid = run["technique"]
        test = tests.get(tid)
        if not test:
            print(f"[skip] no query defined for {tid}")
            continue
        start = parse_ts(run["start"])
        end = parse_ts(run["end"]) + timedelta(seconds=args.grace)
        total, first = search(args.es, args.index, test["query"], start, end, auth)
        delay = None
        if first:
            delay = round((parse_ts(first) - start).total_seconds(), 1)
        status = "DETECTED" if total else "MISSED"
        results.append({"technique": tid, "name": test["name"], "status": status,
                        "hits": total, "seconds_to_first_event": delay})
        print(f"{status:9} {tid:10} {test['name']} (hits={total})")

    out_dir = HERE / "results"
    out_dir.mkdir(exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2))

    detected = sum(r["status"] == "DETECTED" for r in results)
    pct = round(100 * detected / len(results)) if results else 0
    lines = [f"# Purple team results\n", f"Detected {detected}/{len(results)} ({pct}%)\n",
             "| Technique | Test | Status | Hits | Seconds to first event |", "|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['technique']} | {r['name']} | {r['status']} | {r['hits']} | {r['seconds_to_first_event']} |")
    (out_dir / "results.md").write_text("\n".join(lines) + "\n")

    layer = {
        "name": "Purple team results",
        "versions": {"attack": "16", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "techniques": [
            {"techniqueID": r["technique"],
             "color": "#31a354" if r["status"] == "DETECTED" else "#e31a1c",
             "comment": f"{r['status']} - {r['name']}"}
            for r in results
        ],
    }
    (out_dir / "navigator-layer-purple.json").write_text(json.dumps(layer, indent=2))
    print(f"\nCoverage: {detected}/{len(results)} ({pct}%) -> {out_dir}")


if __name__ == "__main__":
    main()
