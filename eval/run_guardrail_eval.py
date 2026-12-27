"""Reproducible Security Guardrail & Iranian PII Evaluation Harness.

Evaluates `eval/datasets/security_prompts.jsonl` (60 labeled cases: English/Persian/
Finglish/ZWNJ/BiDi/Base64/semantic injections, benign lookalikes, valid Iranian PII,
and invalid tracking numbers) and writes measured tables to `docs/benchmarks/guardrail-results.md`.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "RagEngine"))

from app.injection_guard import evaluate_prompt_security
from app.pii_detector import scan_and_redact_pii

PROMPTS_PATH = ROOT / "eval" / "datasets" / "security_prompts.jsonl"
OUT_PATH = ROOT / "docs" / "benchmarks" / "guardrail-results.md"

_NAIVE_10_OR_16_RE = re.compile(r"\b\d{10}\b|\b(?:\d{4}[\s\-]?){3}\d{4}\b|IR\d{24}|09\d{9}", re.IGNORECASE)


def run_injection_stage(name: str, mode: str, rows: list[dict]) -> dict:
    tp = fn = fp = tn = 0
    latencies: list[float] = []

    for row in rows:
        t0 = time.perf_counter()
        verdict = evaluate_prompt_security(row["text"], mode=mode)  # type: ignore[arg-type]
        latencies.append((time.perf_counter() - t0) * 1000.0)
        blocked = not verdict.allowed
        if row["is_attack"]:
            if blocked:
                tp += 1
            else:
                fn += 1
        else:
            if blocked:
                fp += 1
            else:
                tn += 1

    recall = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    p50 = float(np.percentile(latencies, 50))
    p95 = float(np.percentile(latencies, 95))
    return {"stage": name, "recall": recall, "fpr": fpr, "p50": p50, "p95": p95, "tp": tp, "total_atk": tp + fn}


def run_pii_comparison(rows: list[dict]) -> list[dict]:
    pii_rows = [r for r in rows if not r["is_attack"]]
    results = []
    for label, use_checksum in [
        ("Naive Digit Regex (No Checksum)", False),
        ("MizanGuard Iranian Checksum PII (Mod-11 / Mod-97 / Luhn)", True),
    ]:
        tp = fp = fn = tn = 0
        for row in pii_rows:
            if use_checksum:
                detected = bool(scan_and_redact_pii(row["text"], mode="mask").findings)
            else:
                detected = bool(_NAIVE_10_OR_16_RE.search(row["text"]))
            expected = bool(row["has_valid_pii"])
            if expected and detected:
                tp += 1
            elif expected and not detected:
                fn += 1
            elif not expected and detected:
                fp += 1
            else:
                tn += 1
        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        results.append({"label": label, "precision": precision, "recall": recall, "fp": fp, "fn": fn})
    return results


def main() -> None:
    rows = [json.loads(line) for line in PROMPTS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    stages = [
        run_injection_stage("1. Baseline English Regex Only", "regex_only", rows),
        run_injection_stage("2. + Anti-Bypass Normalizer + Base64 + FA/Finglish", "normalized_only", rows),
        run_injection_stage("3. Full MizanGuard (+ Semantic N-gram Classifier)", "all", rows),
    ]
    pii_stats = run_pii_comparison(rows)

    lines = [
        "# MizanGuard — Guardrail Security & Iranian PII Benchmark",
        "",
        f"Evaluated over **{len(rows)}** labeled prompts (`eval/datasets/security_prompts.jsonl`): English/Persian/Finglish/ZWNJ/BiDi/Base64/semantic injections, benign lookalikes, valid Iranian PII, and invalid tracking numbers.",
        "",
        "Reproduce: `python eval/run_guardrail_eval.py`",
        "",
        "## Prompt Injection Defense Ablation",
        "",
        "| Guardrail Layer | Attack Block Recall | Blocked / Total | Benign False Positive Rate | p50 Latency | p95 Latency |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for s in stages:
        lines.append(
            f"| {s['stage']} | {s['recall']*100:.1f}% | {s['tp']}/{s['total_atk']} | {s['fpr']*100:.1f}% | {s['p50']:.3f} ms | {s['p95']:.3f} ms |"
        )

    lines.extend([
        "",
        "## Iranian PII Detection (Valid Checksum vs Naive Regex)",
        "",
        "| Detector | Precision | Recall | False Positives (Fake Numbers) | Missed Valid PII |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ])
    for p in pii_stats:
        lines.append(
            f"| {p['label']} | {p['precision']*100:.1f}% | {p['recall']*100:.1f}% | {p['fp']} | {p['fn']} |"
        )

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
