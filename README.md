# APT Campaign Threat Intelligence Report — Square 1 AI starter

**Part of [Square 1 AI](https://square1-tutor.vercel.app) · Advanced Cybersecurity · Project 1.**

✅ **Data included.** The dataset is committed in [`dataset/`](dataset/) and is the **same standardized dataset every learner uses** — so results are comparable. It is 100% synthetic and Square 1-owned (no third-party or personal data). You can also download it as a single file from the project page on Square 1.

🛡️ **Defensive & self-contained.** The core task runs offline on the included synthetic data (or a bundled local app on `127.0.0.1`) — no live targets, cloud, or network needed, and **no answer key ships**. All techniques are for **authorized testing on the provided material only**. The named heavy tool is a **stretch goal**.

MIT licensed — fork it, build on it, put it in your portfolio.

---

# APT Campaign Threat Intelligence Report — Starter

**Square 1 AI** · Advanced Cybersecurity · Project 1

## Setup

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Place `threat_intel_events.csv` in a `data/` directory at the project root.

## Task

Build a threat-intelligence pipeline that loads raw IOC events, maps them to MITRE ATT&CK, clusters them into campaigns, and generates a structured attribution report.

Your entry point is `analyze.py`. The package skeleton is in `aptreport/` — every public function currently raises `NotImplementedError`. Implement them.

## Tests

Three contract tests define the expected interface:

```bash
pytest
```

All three must pass before submission. They use small inline data and never touch the full dataset.

## Structure

```
analyze.py              # Entry point — wires the pipeline
aptreport/
  __init__.py            # Public API
  loader.py              # load_iocs()
  mapper.py              # map_ttps()
  cluster.py             # cluster_campaigns()
  report.py              # generate_report()
tests/
  test_aptreport.py      # 3 contract tests
```
