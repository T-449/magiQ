import argparse
import json
import os
import platform
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from lib.commitment import CRS, KEM_ALGO, commit, extract, hash_task, verify
from lib.common import SID_NONCE_LEN


def summarise(samples_s):
    ms = [s * 1000.0 for s in samples_s]
    return {
        "mean_ms": round(statistics.mean(ms), 5),
        "median_ms": round(statistics.median(ms), 5),
        "stdev_ms": round(statistics.stdev(ms), 5) if len(ms) > 1 else 0.0,
        "n": len(ms),
    }


def timed(fn, n):
    fn()
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return summarise(samples)


def b64_len(n):
    return 4 * ((n + 2) // 3)


def bench_task_length(crs, task_bytes, n):
    task = "t" * task_bytes
    message = task.encode()
    c, r = commit(crs.pk, message)
    magiq_sid = SID_NONCE_LEN + len(hash_task(task))
    magiqc_sid = SID_NONCE_LEN + len(c)
    return {
        "task_bytes": task_bytes,
        "time": {
            "magiq_hash": timed(lambda: hash_task(task), n),
            "magiqc_commit": timed(lambda: commit(crs.pk, message), n),
            "magiqc_verify": timed(lambda: verify(crs.pk, c, message, r), n),
            "magiqc_extract": timed(lambda: extract(crs, c), n),
        },
        "bytes": {
            "magiq_sid": magiq_sid,
            "magiqc_sid": magiqc_sid,
            "magiq_sid_wire": b64_len(magiq_sid),
            "magiqc_sid_wire": b64_len(magiqc_sid),
            "magiqc_opening": len(r),
        },
    }


def print_report(result):
    print(f"\n  {KEM_ALGO} task commitment, n={result['meta']['n']}")
    print(f"  CRS setup {result['crs_setup']['mean_ms']:.4f} ms, "
          f"CRS {result['crs_bytes']} B (one-time)\n")
    header = (f"  {'|task| B':>9}{'H(task) ms':>12}{'Com ms':>10}{'Verify ms':>11}"
              f"{'Extract ms':>12}{'sid B':>8}{'sid_C B':>9}{'wire +B':>9}")
    print(header)
    print("  " + "-" * (len(header) - 2))
    for row in result["lengths"]:
        t, b = row["time"], row["bytes"]
        print(f"  {row['task_bytes']:>9}{t['magiq_hash']['mean_ms']:>12.4f}"
              f"{t['magiqc_commit']['mean_ms']:>10.4f}"
              f"{t['magiqc_verify']['mean_ms']:>11.4f}"
              f"{t['magiqc_extract']['mean_ms']:>12.4f}"
              f"{b['magiq_sid']:>8}{b['magiqc_sid']:>9}"
              f"{b['magiqc_sid_wire'] - b['magiq_sid_wire']:>9}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=2000)
    parser.add_argument("--task-bytes", type=int, nargs="+",
                        default=[64, 256, 1024, 4096])
    parser.add_argument("--tag", default="")
    args = parser.parse_args()

    crs = CRS.setup(keep_trapdoor=True)
    result = {
        "meta": {"python": platform.python_version(),
                 "machine": platform.machine(),
                 "kem": KEM_ALGO, "n": args.n},
        "crs_setup": timed(lambda: CRS.setup(), max(args.n // 10, 10)),
        "crs_bytes": len(crs.pk),
        "lengths": [bench_task_length(crs, b, args.n) for b in args.task_bytes],
    }

    name = f"commitment_{args.tag}.json" if args.tag else "commitment.json"
    out_path = os.path.join(HERE, name)
    with open(out_path, "w") as f:
        json.dump(result, f, indent=2)
    print_report(result)
    print(f"\n  wrote {out_path}")


if __name__ == "__main__":
    main()
