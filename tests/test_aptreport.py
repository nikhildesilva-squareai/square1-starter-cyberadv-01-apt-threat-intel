"""Contract tests for the aptreport package.

These tests use tiny inline data — they never touch the full dataset.
All three MUST fail against the stubs and pass once implemented.
"""

import os
import textwrap

import pandas as pd
import pytest


# ---------------------------------------------------------------------------
# 1. load_iocs returns a DataFrame with expected columns
# ---------------------------------------------------------------------------

def test_load_iocs_returns_dataframe(tmp_path):
    """load_iocs should return a DataFrame with the expected columns."""
    from aptreport.loader import load_iocs

    csv_content = textwrap.dedent("""\
        event_id,timestamp,source_ip,dest_ip,dest_port,protocol,ioc_type,ioc_value,mitre_tactic,mitre_technique,severity,apt_group,geo_source,geo_dest,alert_source,confidence_score
        EVT-000001,2025-07-01T12:00:00Z,10.28.1.1,192.168.1.1,443,HTTPS,ip,10.28.1.1,TA0001,T1566,high,APT28,RU,US,IDS,0.85
        EVT-000002,2025-07-02T08:30:00Z,10.29.2.2,192.168.1.2,80,HTTP,domain,evil.example.com,TA0002,T1059,medium,APT29,RU,DE,firewall,0.72
    """)

    csv_path = tmp_path / "test_events.csv"
    csv_path.write_text(csv_content, encoding="utf-8")

    df = load_iocs(str(csv_path))

    assert isinstance(df, pd.DataFrame)
    assert len(df) == 2
    for col in ["event_id", "timestamp", "source_ip", "mitre_tactic", "mitre_technique",
                "severity", "apt_group", "confidence_score"]:
        assert col in df.columns, f"Missing column: {col}"


# ---------------------------------------------------------------------------
# 2. map_ttps enriches with kill_chain_phase
# ---------------------------------------------------------------------------

def test_map_ttps_enriches_columns():
    """map_ttps should add a 'kill_chain_phase' column."""
    from aptreport.mapper import map_ttps

    df = pd.DataFrame({
        "event_id": ["E1", "E2"],
        "mitre_tactic": ["TA0001", "TA0002"],
        "mitre_technique": ["T1566", "T1059"],
        "severity": ["high", "medium"],
    })

    result = map_ttps(df)

    assert isinstance(result, pd.DataFrame)
    assert "kill_chain_phase" in result.columns
    assert len(result) == 2


# ---------------------------------------------------------------------------
# 3. cluster_campaigns identifies multiple campaigns
# ---------------------------------------------------------------------------

def test_cluster_identifies_campaigns():
    """cluster_campaigns should return >=2 campaigns for two distinct IP clusters."""
    from aptreport.cluster import cluster_campaigns

    rows = []
    # Cluster A — source IPs in 10.28.x.x
    for i in range(10):
        rows.append({
            "event_id": f"A{i}",
            "timestamp": f"2025-07-01T{10+i}:00:00Z",
            "source_ip": f"10.28.1.{i+1}",
            "dest_ip": "192.168.1.1",
            "dest_port": 443,
            "mitre_tactic": "TA0001",
            "mitre_technique": "T1566",
            "severity": "high",
            "apt_group": "APT28",
            "confidence_score": 0.9,
        })
    # Cluster B — source IPs in 10.38.x.x
    for i in range(10):
        rows.append({
            "event_id": f"B{i}",
            "timestamp": f"2025-08-01T{10+i}:00:00Z",
            "source_ip": f"10.38.2.{i+1}",
            "dest_ip": "192.168.2.1",
            "dest_port": 80,
            "mitre_tactic": "TA0040",
            "mitre_technique": "T1486",
            "severity": "critical",
            "apt_group": "Lazarus",
            "confidence_score": 0.85,
        })

    df = pd.DataFrame(rows)
    campaigns = cluster_campaigns(df)

    assert isinstance(campaigns, dict)
    assert len(campaigns) >= 2, f"Expected >=2 campaigns, got {len(campaigns)}"
