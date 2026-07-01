"""Load and normalise raw threat-intelligence IOC data."""

import pandas as pd


def load_iocs(path: str) -> pd.DataFrame:
    """Load IOC events from a CSV file and return a cleaned DataFrame.

    TODO
    ----
    - Read the CSV at *path* into a DataFrame.
    - Parse the ``timestamp`` column as datetime.
    - Validate and clean IP addresses, ports, and IOC values.
    - Drop or flag duplicates.
    - Return the normalised DataFrame.
    """
    raise NotImplementedError("Implement load_iocs to read and normalise the IOC CSV.")
