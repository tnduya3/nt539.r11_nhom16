import json
from pathlib import Path
from typing import Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"
OUT = RESULTS_DIR / "charts"
OUT.mkdir(parents=True, exist_ok=True)

MODE_META = {
    "template": {"label": "Template (Regex)", "color": "#72B7B2"},
    "baseline": {"label": "Baseline (One-shot LLM)", "color": "#4C78A8"},
    "agent": {"label": "Firewall Agent (3 Tools + Repair)", "color": "#F58518"},
}

CAT_ORDER = ["simple", "multi_rule", "conflict_update"]
CAT_TITLES = {
    "simple": "Simple",
    "multi_rule": "Multi-rule",
    "conflict_update": "Conflict Update",
}


def _load_summaries() -> List[Dict]:
    summary_path = RESULTS_DIR / "summary.json"
    if not summary_path.exists():
        raise FileNotFoundError(f"Khong tim thay {summary_path}")
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or not data:
        raise ValueError("summary.json rong hoac sai dinh dang")
    order = {"template": 0, "baseline": 1, "agent": 2}
    return sorted(data, key=lambda s: order.get(s.get("mode", ""), 99))


def _stat(s: Dict, key: str) -> float:
    return float(s.get(f"{key}_mean", s.get(key, 0.0)))


def _std(s: Dict, key: str) -> float:
    return float(s.get(f"{key}_std", 0.0)) if s.get("num_runs", 1) > 1 else 0.0


def _load_records(mode: str) -> List[Dict]:
    p = RESULTS_DIR / f"{mode}_results.json"
    if not p.exists():
        return []
    return json.loads(p.read_text(encoding="utf-8")).get("records", [])


def _annotate(ax, bars, fmt: str = "{:.1f}%", fontsize: int = 8, stds: List[float] = None):
    for idx, bar in enumerate(bars):
        h = bar.get_height()
        offset = 3
        if stds and stds[idx] > 0:
            offset = 6
        ax.annotate(
            fmt.format(h),
            (bar.get_x() + bar.get_width() / 2, h + (stds[idx] if stds else 0.0)),
            xytext=(0, offset),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=fontsize,
        )


def plot_overall_metrics(summaries: List[Dict], num_policies: int, max_runs: int) -> None:
    labels = [
        "Syntax\nValid",
        "Packet\nAcc",
        "Exact\nMatch",
        "Conf\nPrecision",
        "Conf\nRecall",
        "Conf\nF1",
        "Macro\nF1",
    ]
    keys = [
        "syntax_validity_rate",
        "packet_test_accuracy",
        "policy_exact_match",
        "conflict_precision",
        "conflict_recall",
        "conflict_f1",
        "conflict_macro_f1",
    ]
    n_modes = len(summaries)
    x = np.arange(len(labels))
    w = 0.78 / max(n_modes, 1)

    fig, ax = plt.subplots(figsize=(11.2, 5.2))
    for i, s in enumerate(summaries):
        mode = s["mode"]
        meta = MODE_META.get(mode, {"label": mode.upper(), "color": "#888888"})
        vals = [_stat(s, k) for k in keys]
        errs = [_std(s, k) for k in keys] if max_runs > 1 else None
        pos = x + (i - (n_modes - 1) / 2) * w
        bars = ax.bar(
            pos,
            vals,
            w,
            yerr=errs,
            capsize=3 if errs else 0,
            label=meta["label"],
            color=meta["color"],
        )
        _annotate(ax, bars, "{:.1f}%", fontsize=7.0 if n_modes >= 3 else 8.0, stds=errs)

    run_note = f", {max_runs} runs mean±std" if max_runs > 1 else ", 1 run"
    ax.set_ylabel("Ty le (%)")
    ax.set_title(f"So sanh hieu nang tong hop ({num_policies} kich ban{run_note})")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 114)
    ax.grid(axis="y", ls="--", alpha=0.4)
    ax.legend(loc="lower right", frameon=True)
    plt.tight_layout()
    plt.savefig(OUT / "chart1_metrics.png", dpi=300)
    plt.close()


def plot_by_category(summaries: List[Dict]) -> None:
    mode_records = {s["mode"]: _load_records(s["mode"]) for s in summaries}
    available = [s for s in summaries if mode_records.get(s["mode"])]
    if not available:
        print("[SKIP] Khong co file *_results.json de ve chart2_by_category.png")
        return

    ref_records = mode_records[available[0]["mode"]]
    cat_counts = {c: sum(1 for r in ref_records if r.get("category") == c) for c in CAT_ORDER}
    cat_labels = [f"{CAT_TITLES[c]} ({cat_counts[c]})" for c in CAT_ORDER]

    def _cat_exact(records: List[Dict], cat: str) -> float:
        rs = [r for r in records if r.get("category") == cat]
        if not rs:
            return 0.0
        ok = sum(
            1
            for r in rs
            if r["verification"]["syntax_valid"]
            and not r["verification"].get("error")
            and r["verification"]["passed"] == r["verification"]["total"]
        )
        return 100.0 * ok / len(rs)

    n_modes = len(available)
    x = np.arange(len(CAT_ORDER))
    w = 0.72 / max(n_modes, 1)

    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    for i, s in enumerate(available):
        mode = s["mode"]
        meta = MODE_META.get(mode, {"label": mode.upper(), "color": "#888888"})
        vals = [_cat_exact(mode_records[mode], c) for c in CAT_ORDER]
        pos = x + (i - (n_modes - 1) / 2) * w
        bars = ax.bar(pos, vals, w, label=meta["label"], color=meta["color"])
        _annotate(ax, bars, "{:.1f}%", fontsize=8.0)

    ax.set_ylabel("Policy Exact Match (%)")
    ax.set_title("Policy Exact Match theo nhom kich ban (holdout tests)")
    ax.set_xticks(x)
    ax.set_xticklabels(cat_labels)
    ax.set_ylim(0, 114)
    ax.grid(axis="y", ls="--", alpha=0.4)
    ax.legend(loc="lower right", frameon=True)
    plt.tight_layout()
    plt.savefig(OUT / "chart2_by_category.png", dpi=300)
    plt.close()


def plot_conflict_and_cost(summaries: List[Dict], max_runs: int) -> None:
    n_modes = len(summaries)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.8))

    # Left panel: Pair-level Conflict F1 breakdown
    c_labels = ["SHADOWING\nF1", "REDUNDANCY\nF1", "Macro\nF1"]
    c_keys = ["shadowing_f1", "redundancy_f1", "conflict_macro_f1"]
    x1 = np.arange(len(c_labels))
    w1 = 0.72 / max(n_modes, 1)
    for i, s in enumerate(summaries):
        mode = s["mode"]
        meta = MODE_META.get(mode, {"label": mode.upper(), "color": "#888888"})
        vals = [_stat(s, k) for k in c_keys]
        errs = [_std(s, k) for k in c_keys] if max_runs > 1 else None
        pos = x1 + (i - (n_modes - 1) / 2) * w1
        bars = ax1.bar(pos, vals, w1, yerr=errs, capsize=3 if errs else 0, label=meta["label"], color=meta["color"])
        _annotate(ax1, bars, "{:.1f}%", fontsize=7.5, stds=errs)
    ax1.set_ylabel("F1-Score (%)")
    ax1.set_title("Phat hien xung dot (Pair-level F1)")
    ax1.set_xticks(x1)
    ax1.set_xticklabels(c_labels)
    ax1.set_ylim(0, 116)
    ax1.grid(axis="y", ls="--", alpha=0.4)
    ax1.legend(loc="lower right", frameon=True, fontsize=8)

    # Right panel: Operational cost (Avg Latency & Avg API Calls)
    mode_labels = [MODE_META.get(s["mode"], {"label": s["mode"].upper()})["label"].split(" (")[0] for s in summaries]
    x2 = np.arange(n_modes)
    w2 = 0.36
    lat_vals = [_stat(s, "avg_latency_sec") for s in summaries]
    lat_errs = [_std(s, "avg_latency_sec") for s in summaries] if max_runs > 1 else None
    api_vals = [_stat(s, "avg_api_calls") for s in summaries]
    api_errs = [_std(s, "avg_api_calls") for s in summaries] if max_runs > 1 else None

    b_lat = ax2.bar(x2 - w2 / 2, lat_vals, w2, yerr=lat_errs, capsize=3 if lat_errs else 0, label="Avg Latency (s)", color="#54A24B")
    _annotate(ax2, b_lat, "{:.2f}s", fontsize=8.0, stds=lat_errs)
    ax2.set_ylabel("Thoi gian trung binh / kich ban (s)", color="#3A7A33")
    ax2.set_ylim(0, max(lat_vals + [1.0]) * 1.28)
    ax2.set_xticks(x2)
    ax2.set_xticklabels(mode_labels)
    ax2.grid(axis="y", ls="--", alpha=0.4)

    ax2_r = ax2.twinx()
    b_api = ax2_r.bar(x2 + w2 / 2, api_vals, w2, yerr=api_errs, capsize=3 if api_errs else 0, label="Avg API Calls", color="#E45756")
    _annotate(ax2_r, b_api, "{:.2f}", fontsize=8.0, stds=api_errs)
    ax2_r.set_ylabel("So lan goi API trung binh / kich ban", color="#B33938")
    ax2_r.set_ylim(0, max(api_vals + [1.0]) * 1.45)

    handles = [b_lat, b_api]
    ax2.legend(handles, ["Avg Latency (s)", "Avg API Calls"], loc="upper left", frameon=True, fontsize=8)
    ax2.set_title("Chi phi van hanh trung binh / kich ban")

    plt.tight_layout()
    plt.savefig(OUT / "chart3_conflict_and_cost.png", dpi=300)
    plt.close()


def main() -> None:
    summaries = _load_summaries()
    num_policies = max(int(s.get("num_policies", 0)) for s in summaries)
    max_runs = max(int(s.get("num_runs", 1)) for s in summaries)
    plot_overall_metrics(summaries, num_policies, max_runs)
    plot_by_category(summaries)
    plot_conflict_and_cost(summaries, max_runs)
    print(f"[OK] Da xuat 3 bieu do ({len(summaries)} che do, {num_policies} kich ban) -> {OUT}")


if __name__ == "__main__":
    main()
