"""Generate a structured Markdown threat-intelligence report."""


def generate_report(campaigns: dict, output_path: str) -> str:
    """Produce a Markdown TI report from clustered campaign data.

    TODO
    ----
    - For each campaign, write a section covering:
      attributed APT group, kill-chain TTPs used, targeted sectors/domains,
      IOC summary table, confidence assessment, and recommended mitigations.
    - Include an executive summary at the top.
    - Write the report to *output_path*.
    - Return the report text as a string.
    """
    raise NotImplementedError("Implement generate_report to produce a Markdown TI report.")
