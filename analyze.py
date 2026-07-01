"""Entry point — APT Campaign Threat Intelligence Report pipeline.

Usage:
    python analyze.py [--data DATA_PATH] [--output OUTPUT_DIR]
"""

import argparse
import os

from aptreport import load_iocs, map_ttps, cluster_campaigns, generate_report


def main():
    parser = argparse.ArgumentParser(description="APT Campaign TI Report")
    parser.add_argument("--data", default="data/threat_intel_events.csv",
                        help="Path to the IOC events CSV")
    parser.add_argument("--output", default="outputs",
                        help="Directory for the generated report")
    args = parser.parse_args()

    os.makedirs(args.output, exist_ok=True)
    report_path = os.path.join(args.output, "ti_report.md")

    # 1. Load & normalise
    print("[1/4] Loading IOC data ...")
    df = load_iocs(args.data)
    print(f"      {len(df)} events loaded.\n")

    # 2. Map TTPs
    print("[2/4] Mapping TTPs to MITRE ATT&CK ...")
    df = map_ttps(df)
    print(f"      Enriched with kill-chain phases.\n")

    # 3. Cluster campaigns
    print("[3/4] Clustering campaigns ...")
    campaigns = cluster_campaigns(df)
    print(f"      {len(campaigns)} campaigns identified.\n")

    # 4. Generate report
    print("[4/4] Generating report ...")
    report = generate_report(campaigns, report_path)
    print(f"      Report written to {report_path}")
    print(f"      ({len(report)} chars)\n")

    # Summary
    print("=" * 50)
    print("Pipeline complete.")
    for name, meta in campaigns.items():
        event_count = len(meta.get("events", []))
        group = meta.get("apt_group", "unknown")
        print(f"  {name}: {event_count} events -> {group}")


if __name__ == "__main__":
    main()
