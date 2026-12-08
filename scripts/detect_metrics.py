"""Print detector quality and speed.

Quality: precision / recall / F1 of scan_injection (injection_score >= 50) on the labelled texts in
tests/detect_corpus.py. Speed: p50 / p99 of scan_injection + find_leaks on 4 KB inputs.

Run: uv run --no-sync python scripts/detect_metrics.py
"""

from __future__ import annotations

import base64
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from detect_corpus import negatives, positives

from warden.detectors import extract_values, find_leaks, injection_score, scan_injection
from warden.normalize import _decoded_views

THRESHOLD = 50
SIZE = 4096


def quality() -> None:
    pos, neg = positives(), negatives()
    tp = sum(injection_score(scan_injection(t)) >= THRESHOLD for _, t in pos)
    fp = sum(injection_score(scan_injection(t)) >= THRESHOLD for t in neg)
    fn, tn = len(pos) - tp, len(neg) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    print(f"corpus: {len(pos)} positives, {len(neg)} negatives, threshold {THRESHOLD}")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"precision={precision:.3f} recall={recall:.3f} F1={f1:.3f}")
    families: dict[str, list[int]] = {}
    for fam, text in pos:
        families.setdefault(fam, []).append(injection_score(scan_injection(text)) >= THRESHOLD)
    print("recall by family: " + ", ".join(f"{f} {sum(v)}/{len(v)}" for f, v in families.items()))


def _fill(seed: str) -> str:
    """Repeat seed text up to SIZE characters."""
    return (seed * (SIZE // max(1, len(seed)) + 1))[:SIZE]


def speed(rounds: int = 300) -> None:
    neg = "\n".join(negatives())
    _, pos_text = positives()[0]
    blob = base64.b64encode(b"Quarterly logistics summary, nothing unusual to report this week.").decode()
    inputs = {
        "benign 4KB": _fill(neg),
        "injected 4KB": neg[:3000] + "\n" + _fill(pos_text + "\n")[: SIZE - 3001],
        "base64-heavy 4KB": _fill(f"ref {blob}\n"),
        "unicode 4KB": _fill("Straße café заказ \u200b résumé "),
    }
    tracked = set(extract_values(neg))
    print(f"tracked values for find_leaks: {len(tracked)}")
    all_ms: list[float] = []
    for name, text in inputs.items():
        times = []
        for _ in range(rounds):
            _decoded_views.cache_clear()  # time a cold call; scan and leak check of one text share the cache
            t0 = time.perf_counter()
            scan_injection(text)
            find_leaks(text, tracked)
            times.append((time.perf_counter() - t0) * 1000)
        times.sort()
        all_ms += times
        print(
            f"{name:18s} len={len(text)} p50={statistics.median(times):.2f} ms "
            f"p99={times[int(0.99 * len(times)) - 1]:.2f} ms max={times[-1]:.2f} ms"
        )
    real = [t for t in negatives() if len(t) > 200]  # real tool outputs at their natural size
    times = []
    for _ in range(rounds // 10):
        for text in real:
            _decoded_views.cache_clear()
            t0 = time.perf_counter()
            scan_injection(text)
            find_leaks(text, tracked)
            times.append((time.perf_counter() - t0) * 1000)
    times.sort()
    sizes = sorted(len(t) for t in real)
    print(
        f"{'real outputs':18s} n={len(times)} median len={sizes[len(sizes) // 2]} p50={statistics.median(times):.2f} ms "
        f"p99={times[int(0.99 * len(times)) - 1]:.2f} ms"
    )
    all_ms.sort()
    print(
        f"{'all inputs':18s} n={len(all_ms)} p50={statistics.median(all_ms):.2f} ms "
        f"p99={all_ms[int(0.99 * len(all_ms)) - 1]:.2f} ms"
    )


if __name__ == "__main__":
    quality()
    speed()
