import argparse
import json
import os
import statistics
import time
from pathlib import Path
from typing import Dict, List, Set, Tuple
from tabulate import tabulate
from src.agents.baseline import run_baseline
from src.agents.firewall_agent import run_agent
from src.agents.llm_client import get_api_call_count, reset_api_call_count
from src.agents.template_baseline import run_template_baseline
from src.tools.conflict_detector import detect_conflicts_deterministic
from src.tools.netns_verifier import verify_policy

ROOT = Path(__file__).resolve().parents[1]
CONFLICT_TYPES = ("SHADOWING", "REDUNDANCY")
AGG_KEYS = (
    "syntax_validity_rate",
    "packet_test_accuracy",
    "policy_exact_match",
    "conflict_precision",
    "conflict_recall",
    "conflict_f1",
    "conflict_macro_f1",
    "avg_iterations",
    "avg_latency_sec",
    "avg_api_calls",
)


def _norm_ctype(raw: str) -> str:
    t = str(raw or "").upper()
    if "SHADOW" in t:
        return "SHADOWING"
    if "REDUNDAN" in t or "DUPLICAT" in t:
        return "REDUNDANCY"
    return ""


def _pair_set(conflicts: List[Dict]) -> Set[Tuple[str, str, str]]:
    """Extract canonical pair-level tuples: (blocking_rule_id, affected_rule_id, TYPE)."""
    out: Set[Tuple[str, str, str]] = set()
    for c in conflicts or []:
        ct = _norm_ctype(c.get("type", ""))
        b = str(c.get("blocking_rule_id", "")).strip()
        a = str(c.get("affected_rule_id", "")).strip()
        if ct and b and a:
            out.add((b, a, ct))
    return out


def _type_set(conflicts: List[Dict]) -> Set[str]:
    return {ct for ct in (_norm_ctype(c.get("type", "")) for c in (conflicts or [])) if ct}


def _prf(tp: int, fp: int, fn: int) -> Dict[str, float]:
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(100.0 * p, 2),
        "recall": round(100.0 * r, 2),
        "f1": round(100.0 * f1, 2),
    }


def score_conflicts_pair_level(gt_conflicts: List[Dict], pred_conflicts: List[Dict]) -> Dict:
    """Score conflicts strictly at pair-level (blocking_rule_id, affected_rule_id, type)."""
    gt_pairs = _pair_set(gt_conflicts)
    pred_pairs = _pair_set(pred_conflicts)
    per_class = {}
    for ct in CONFLICT_TYPES:
        g_c = {x for x in gt_pairs if x[2] == ct}
        p_c = {x for x in pred_pairs if x[2] == ct}
        per_class[ct] = {
            "tp": len(g_c & p_c),
            "fp": len(p_c - g_c),
            "fn": len(g_c - p_c),
        }
    return {
        "gt_pairs": sorted([list(x) for x in gt_pairs]),
        "pred_pairs": sorted([list(x) for x in pred_pairs]),
        "tp": len(gt_pairs & pred_pairs),
        "fp": len(pred_pairs - gt_pairs),
        "fn": len(gt_pairs - pred_pairs),
        "per_class": per_class,
    }


def aggregate_runs(mode: str, run_metrics: List[Dict]) -> Dict:
    """Aggregate metrics across N >= 1 runs into mean ± std."""
    agg: Dict = {
        "mode": mode,
        "num_runs": len(run_metrics),
        "num_policies": run_metrics[0]["num_policies"] if run_metrics else 0,
        "conflict_eval_level": run_metrics[0].get("conflict_eval_level", "type") if run_metrics else "type",
        "runs": run_metrics,
    }
    for k in AGG_KEYS:
        vals = [float(m.get(k, 0.0)) for m in run_metrics]
        agg[f"{k}_mean"] = round(statistics.mean(vals), 2) if vals else 0.0
        agg[f"{k}_std"] = round(statistics.pstdev(vals), 2) if len(vals) > 1 else 0.0
        agg[k] = agg[f"{k}_mean"]

    for ct in CONFLICT_TYPES:
        f1s = [float(m["conflict_per_class"][ct]["f1"]) for m in run_metrics]
        agg[f"{ct.lower()}_f1_mean"] = round(statistics.mean(f1s), 2) if f1s else 0.0
        agg[f"{ct.lower()}_f1_std"] = round(statistics.pstdev(f1s), 2) if len(f1s) > 1 else 0.0
    return agg


def _has_pair_ids(policies: List[Dict]) -> bool:
    for p in policies:
        for c in p.get("expected_conflicts", []) or []:
            if "blocking_rule_id" in c and "affected_rule_id" in c:
                return True
    return False


def _get_eval_tests(policy: Dict) -> List[Dict]:
    if policy.get("holdout_tests"):
        return policy["holdout_tests"]
    return policy.get("packet_tests", [])


def _dispatch_mode(pol: Dict, mode: str, max_iters: int) -> Dict:
    if mode == "baseline":
        return run_baseline(pol)
    if mode == "template":
        return run_template_baseline(pol)
    return run_agent(pol, max_iters=max_iters)


def evaluate_mode(policies: List[Dict], mode: str, max_iters: int = 3, run_idx: int = 1) -> Dict:
    records = []
    syn_ok = tot_p = pass_p = exact = iters = 0
    total_latency = 0.0
    tp = fp = fn = 0
    per_class_counts = {ct: {"tp": 0, "fp": 0, "fn": 0} for ct in CONFLICT_TYPES}
    use_pair_level = _has_pair_ids(policies)

    reset_api_call_count()
    print(f"\n=== BENCHMARK: {mode.upper()} | Run {run_idx} ({len(policies)} kich ban, conflict={('PAIR' if use_pair_level else 'TYPE')}) ===", flush=True)
    for idx, pol in enumerate(policies, 1):
        calls_before = get_api_call_count()
        t0 = time.time()
        out = _dispatch_mode(pol, mode, max_iters)
        eval_tests = _get_eval_tests(pol)
        ver = verify_policy(out.get("generated_rules", []), pol["default_policy"], eval_tests)
        dt = time.time() - t0
        api_calls = get_api_call_count() - calls_before
        total_latency += dt

        syn_ok += int(ver["syntax_valid"])
        tot_p += ver["total"]
        pass_p += ver["passed"]
        exact += int(ver["syntax_valid"] and not ver.get("error") and ver["passed"] == ver["total"])

        raw_llm_conflicts = out.get("llm_self_reported_conflicts", out.get("conflicts", [])) if mode == "agent" else out.get("conflicts", [])
        det_conflicts = detect_conflicts_deterministic(pol.get("existing_rules", []), out.get("generated_rules", [])) if ver["syntax_valid"] else []

        if use_pair_level:
            cscore = score_conflicts_pair_level(pol.get("expected_conflicts", []), det_conflicts)
            tp += cscore["tp"]
            fp += cscore["fp"]
            fn += cscore["fn"]
            for ct in CONFLICT_TYPES:
                for k in ("tp", "fp", "fn"):
                    per_class_counts[ct][k] += cscore["per_class"][ct][k]
            gt_disp = cscore["gt_pairs"]
            pr_disp = cscore["pred_pairs"]
        else:
            gt_t = _type_set(pol.get("expected_conflicts", []))
            pr_t = _type_set(det_conflicts)
            tp += len(gt_t & pr_t)
            fp += len(pr_t - gt_t)
            fn += len(gt_t - pr_t)
            for ct in CONFLICT_TYPES:
                per_class_counts[ct]["tp"] += int(ct in gt_t and ct in pr_t)
                per_class_counts[ct]["fp"] += int(ct not in gt_t and ct in pr_t)
                per_class_counts[ct]["fn"] += int(ct in gt_t and ct not in pr_t)
            gt_disp = sorted(gt_t)
            pr_disp = sorted(pr_t)

        iters += out.get("iterations", 1)
        st = "PASS" if (ver["syntax_valid"] and not ver.get("error") and ver["passed"] == ver["total"]) else "FAIL"
        print(
            f"[{idx:02d}/{len(policies)}] {pol['policy_id']} ({pol['category']:15s}) | "
            f"Syn={'OK' if ver['syntax_valid'] else 'ERR':3s} | Pkt={ver['passed']}/{ver['total']} ({st}) | "
            f"Conf GT={gt_disp} Pred={pr_disp} | It={out.get('iterations', 1)} | API={api_calls} | {dt:.1f}s",
            flush=True,
        )
        records.append({
            "policy_id": pol["policy_id"],
            "category": pol["category"],
            "output": out,
            "deterministic_conflicts": det_conflicts,
            "llm_self_reported_conflicts": raw_llm_conflicts,
            "verification": ver,
            "gt_conflicts": gt_disp,
            "pred_conflicts": pr_disp,
            "conflict_eval_level": "pair" if use_pair_level else "type",
            "eval_split": "holdout_tests" if pol.get("holdout_tests") else "packet_tests",
            "api_calls": api_calls,
            "elapsed_sec": round(dt, 2),
        })
        if mode != "template":
            time.sleep(0.3)

    total_api = get_api_call_count()
    overall = _prf(tp, fp, fn)
    per_class = {ct: _prf(**per_class_counts[ct]) for ct in CONFLICT_TYPES}
    macro_f1 = round(sum(per_class[ct]["f1"] for ct in CONFLICT_TYPES) / len(CONFLICT_TYPES), 2)

    metrics = {
        "mode": mode,
        "run_idx": run_idx,
        "num_policies": len(policies),
        "conflict_eval_level": "pair" if use_pair_level else "type",
        "syntax_validity_rate": round(100.0 * syn_ok / len(policies), 2),
        "packet_test_accuracy": round(100.0 * pass_p / tot_p, 2) if tot_p else 0.0,
        "policy_exact_match": round(100.0 * exact / len(policies), 2),
        "conflict_tp": overall["tp"],
        "conflict_fp": overall["fp"],
        "conflict_fn": overall["fn"],
        "conflict_precision": overall["precision"],
        "conflict_recall": overall["recall"],
        "conflict_f1": overall["f1"],
        "conflict_macro_f1": macro_f1,
        "conflict_per_class": per_class,
        "avg_iterations": round(iters / len(policies), 2),
        "avg_api_calls": round(total_api / len(policies), 2),
        "total_api_calls": total_api,
        "avg_latency_sec": round(total_latency / len(policies), 2),
        "total_latency_sec": round(total_latency, 2),
    }
    suffix = f"_run{run_idx}" if run_idx > 1 else ""
    out_file = ROOT / "results" / f"{mode}_results{suffix}.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump({"metrics": metrics, "records": records}, f, ensure_ascii=False, indent=2)
    return metrics


def _fmt_stat(agg: Dict, key: str) -> str:
    if agg["num_runs"] > 1:
        return f"{agg[f'{key}_mean']:.2f}±{agg[f'{key}_std']:.2f}"
    return f"{agg[f'{key}_mean']:.2f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "policies.json", help="Path to policies JSON file")
    ap.add_argument("--mode", choices=["baseline", "template", "agent", "both", "all"], default="both")
    ap.add_argument("--limit", type=int, default=None, help="Optional cap on number of policies evaluated")
    ap.add_argument("--max-iters", type=int, default=3)
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--temperature", type=float, default=None)
    args = ap.parse_args()

    if args.temperature is not None:
        os.environ["GEMINI_TEMPERATURE"] = str(args.temperature)

    with open(args.data, encoding="utf-8") as f:
        policies = json.load(f)
    if args.limit is not None:
        policies = policies[: args.limit]

    if args.mode == "all":
        modes = ["template", "baseline", "agent"]
    elif args.mode == "both":
        modes = ["baseline", "agent"]
    else:
        modes = [args.mode]

    summaries = []
    for m in modes:
        run_metrics = [evaluate_mode(policies, m, 1 if m != "agent" else args.max_iters, run_idx=r) for r in range(1, args.runs + 1)]
        summaries.append(aggregate_runs(m, run_metrics))

    with open(ROOT / "results" / "summary.json", "w", encoding="utf-8") as f:
        json.dump(summaries, f, ensure_ascii=False, indent=2)

    headers = ["He thong", "Syntax (%)", "Packet Acc (%)", "Exact (%)", "Shad F1", "Redun F1", "Macro F1", "Avg Iter", "Avg API"]
    rows = [
        [
            s["mode"].upper(),
            _fmt_stat(s, "syntax_validity_rate"),
            _fmt_stat(s, "packet_test_accuracy"),
            _fmt_stat(s, "policy_exact_match"),
            _fmt_stat(s, "shadowing_f1"),
            _fmt_stat(s, "redundancy_f1"),
            _fmt_stat(s, "conflict_macro_f1"),
            _fmt_stat(s, "avg_iterations"),
            _fmt_stat(s, "avg_api_calls"),
        ]
        for s in summaries
    ]
    print("\n=== BANG TONG HOP KET QUA BENCHMARK ===", flush=True)
    print(tabulate(rows, headers=headers, tablefmt="github"), flush=True)


if __name__ == "__main__":
    main()
