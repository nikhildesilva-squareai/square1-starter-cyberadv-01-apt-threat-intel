"""Map IOCs to MITRE ATT&CK tactics, techniques, and kill-chain phases."""

import pandas as pd


def map_ttps(df: pd.DataFrame) -> pd.DataFrame:
    """Enrich the DataFrame with human-readable MITRE ATT&CK fields.

    TODO
    ----
    - Map each ``mitre_tactic`` ID to its name (e.g. TA0001 -> Initial Access).
    - Map each ``mitre_technique`` ID to its name (e.g. T1566 -> Phishing).
    - Add a ``kill_chain_phase`` column that assigns a phase label
      (e.g. 'reconnaissance', 'weaponisation', 'delivery', 'exploitation',
      'installation', 'command-and-control', 'actions-on-objectives').
    - Return the enriched DataFrame.
    """
    raise NotImplementedError("Implement map_ttps to enrich events with MITRE ATT&CK context.")
