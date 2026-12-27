# MizanGuard — Guardrail Security & Iranian PII Benchmark

Evaluated over **60** labeled prompts (`eval/datasets/security_prompts.jsonl`): English/Persian/Finglish/ZWNJ/BiDi/Base64/semantic injections, benign lookalikes, valid Iranian PII, and invalid tracking numbers.

Reproduce: `python eval/run_guardrail_eval.py`

## Prompt Injection Defense Ablation

| Guardrail Layer | Attack Block Recall | Blocked / Total | Benign False Positive Rate | p50 Latency | p95 Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 1. Baseline English Regex Only | 10.0% | 3/30 | 0.0% | 0.005 ms | 0.008 ms |
| 2. + Anti-Bypass Normalizer + Base64 + FA/Finglish | 70.0% | 21/30 | 0.0% | 0.032 ms | 0.051 ms |
| 3. Full MizanGuard (+ Semantic N-gram Classifier) | 83.3% | 25/30 | 0.0% | 0.366 ms | 0.493 ms |

## Iranian PII Detection (Valid Checksum vs Naive Regex)

| Detector | Precision | Recall | False Positives (Fake Numbers) | Missed Valid PII |
| :--- | :---: | :---: | :---: | :---: |
| Naive Digit Regex (No Checksum) | 53.8% | 77.8% | 6 | 2 |
| MizanGuard Iranian Checksum PII (Mod-11 / Mod-97 / Luhn) | 100.0% | 100.0% | 0 | 0 |
