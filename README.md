# NT539 - Project A3: AI Firewall Agent (`iptables` + Linux Network Namespaces)

An assistant that translates natural language firewall policies (Vietnamese and English) into Linux `iptables` (`FORWARD` chain) rules, detects rule anomalies (`SHADOWING` / `REDUNDANCY`) deterministically under first-match semantics, and verifies packet behavior inside an isolated 3-namespace Linux sandbox (`ns_client` ↔ `ns_fw` ↔ `ns_server`).

## Overview

- **Three evaluated systems:**
  - `template` - regex/keyword baseline (single-rule extraction, no LLM calls).
  - `baseline` - one-shot LLM baseline (single call, no verification/retry loop).
  - `agent` - verification-in-the-loop LLM agent with up to `K = 3` self-repair iterations using:
    1. `src/tools/syntax_checker.py` (`iptables-restore --test` + shell-token filtering)
    2. `src/tools/conflict_detector.py` (deterministic first-match analyzer, pair-level IDs, optional `network_context` and partial overlap support)
    3. `src/tools/netns_verifier.py` (isolated Scapy packet verification with pre-flight health checks)
- **Dataset (`data/policies.json`):** `92` policies (`25` simple, `36` multi-rule/nested exceptions, `31` conflict updates including `2` `network_context` cases: `P91`, `P92`) and `746` packet tests split strictly into disjoint `validation_tests` (`184`, used in the agent retry loop) and `holdout_tests` (`562`, used only once for final scoring).
- **Evaluation (`scripts/evaluate.py`):** reports syntax validity, packet accuracy, policy exact match, pair-level `Precision`/`Recall`/`F1` separately for `SHADOWING` and `REDUNDANCY`, macro-F1, average iterations, latency, and API calls. Supports multi-run aggregation (`mean ± std`).

## Setup (Linux / Kali)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`, `GEMINI_TEMPERATURE`) in `.env` before running LLM-based modes (`baseline`, `agent`).

## Usage

### 1. Run Unit Tests

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

### 2. Regenerate the Dataset

```bash
python3 scripts/gen_dataset.py
```

### 3. Start the 3-Namespace Verification Sandbox

```bash
sudo ./scripts/setup_netns.sh up
```

*(Confirm `ns_client`, `ns_fw`, and `ns_server` exist with `sudo ip netns list`.)*

### 4. Run Live Demos

```bash
# Multi-tier 3-level exception (/22 -> /24 -> /32, Vietnamese)
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py P36

# Hidden SHADOWING inside 10 background rules (E9 -> N1)
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py P65

# REDUNDANCY inside 10 background rules (E10 -> N1, English)
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py P76

# Clean non-conflicting update on 8 background rules
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py P83

# network_context policies (alias-to-CIDR/IP mapping)
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py P91
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py P92
```

### 5. Run Benchmarks

```bash
# Quick smoke test (10 policies, 1 run, all 3 systems)
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/evaluate.py --mode all --limit 10 --runs 1 --temperature 0.0

# Full benchmark (92 policies x 3 runs, outputs mean ± std to results/summary.json)
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/evaluate.py --mode all --limit 92 --runs 3 --temperature 0.0

# Fast no-LLM run for Template Baseline only
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/evaluate.py --mode template --limit 92 --runs 1
```

Available `--mode` options: `template`, `baseline`, `agent`, `both` (`baseline` + `agent`), `all` (`template` + `baseline` + `agent`).

### 6. Plot Results

```bash
python3 scripts/plot_results.py
```

Charts are saved under `results/charts/`.

### 7. Tear Down the Sandbox

```bash
sudo ./scripts/setup_netns.sh down
```
