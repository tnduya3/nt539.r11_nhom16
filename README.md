# NT539 - Project A3: AI Firewall Agent (`iptables` + Linux Network Namespaces)

An assistant that translates natural language firewall policies (Vietnamese and English) into Linux `iptables` (`FORWARD` chain) rules, detects rule anomalies (`SHADOWING` / `REDUNDANCY`) deterministically under first-match semantics, and verifies packet behavior inside an isolated 3-namespace Linux sandbox (`ns_client` ↔ `ns_fw` ↔ `ns_server`).

## Interactive Demo (Quick Start)

Type a natural-language query only — the pipeline infers `default_policy`, resolves sample `network_context` aliases, checks syntax and `SHADOWING`/`REDUNDANCY` against sample `existing_rules`, generates boundary test packets from the produced rules, and verifies them live inside the 3-namespace sandbox.

```bash
sudo ./scripts/setup_netns.sh up
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/interactive_demo.py
```

Quick commands inside the prompt: `:show`, `:clear`, `:exit`. Useful flags: `--query "..."`, `--empty`, `--default-policy DROP|ACCEPT`, `--existing <file>`, `--context <file.json>`, `--skip-netns`.

Sample queries:
- `Cho phép finance_vlan truy cập PostgreSQL (TCP 5432) đến db_server` *(alias + `SHADOWING`)*
- `Cho phép máy 10.0.1.15 trong office_lan truy cập HTTP (TCP 80) đến web_dmz` *(alias + `REDUNDANCY`)*
- `Mặc định cho phép, chỉ chặn 10.0.99.50 truy cập SSH (TCP 22) đến 192.168.10.10` *(blacklist → `ACCEPT`)*

## Overview

- **Three evaluated systems:**
  - `template` — regex/keyword baseline (single-rule extraction, no LLM calls).
  - `baseline` — one-shot LLM baseline (single call, no verification/retry loop).
  - `agent` — verification-in-the-loop LLM agent with up to `K = 3` self-repair iterations using:
    1. `src/tools/syntax_checker.py` (`iptables-restore --test` + shell-token filtering)
    2. `src/tools/conflict_detector.py` (deterministic first-match analyzer, pair-level IDs, partial overlap support)
    3. `src/tools/netns_verifier.py` (isolated Scapy packet verification with pre-flight health checks)
- **Datasets:**
  - `data/policies.json` — `92` synthetic policies (`25` simple, `36` multi-rule/nested exceptions, `31` conflict updates including `P91`, `P92` with `network_context`) and `746` packets split into disjoint `validation_tests` (`184`) and `holdout_tests` (`562`).
  - `data/real_policies.json` — `53` real-world policies (`527` packets) imported from `diekmann/net-network` (`data/diekmann_company_mainfw.v4`).
- **Evaluation (`scripts/evaluate.py`):** reports syntax validity, packet accuracy, policy exact match, pair-level `Precision`/`Recall`/`F1` separately for `SHADOWING` and `REDUNDANCY`, macro-F1, average iterations, latency, and API calls. Supports `--data` and multi-run aggregation (`mean ± std`).

## Setup (Linux / Kali)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`, `GEMINI_TEMPERATURE`) in `.env` before running LLM-based modes (`baseline`, `agent`, `interactive_demo.py`).

## Usage

### 1. Run Unit Tests (Offline, No `sudo` Required)

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

### 2. Run Dataset Demos

```bash
sudo ./scripts/setup_netns.sh up
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py P65
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/demo.py REAL15 --data data/real_policies.json
```

### 3. Run Benchmarks

```bash
# Quick smoke test
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/evaluate.py --mode all --limit 10 --runs 1 --temperature 0.0

# Full benchmark (92 policies x 3 runs, outputs mean ± std to results/summary.json)
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/evaluate.py --mode all --runs 3 --temperature 0.0

# Run on imported real-world dataset
sudo PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python3 scripts/evaluate.py --data data/real_policies.json --mode all --limit 20 --runs 1 --temperature 0.0
```

### 4. Generate Data & Plot Results

```bash
python3 scripts/gen_dataset.py
python3 scripts/plot_results.py
```

### 5. Tear Down the Sandbox

```bash
sudo ./scripts/setup_netns.sh down
```
