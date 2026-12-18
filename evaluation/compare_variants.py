import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

TABLE1_ROWS = [
    "Contact Resolution (Provider)",
    "Contact Resolution (Initiating)",
    "Handshake Phase (Initiating)",
    "Handshake Phase (User)",
    "Handshake Phase (Receiving)",
    "Handshake Response Verify",
    "User-Agent Interaction (MA)",
    "Handshake Phase (Initiating, MA)",
    "Handshake Phase (Receiving, MA)",
    "Data Transfer (Initiating)",
    "Data Transfer (Receiving)",
]


def load(name):
    path = os.path.join(HERE, name)
    if not os.path.exists(path):
        sys.exit(f"missing {path}, run evaluation/run_magiqc_eval.sh first")
    with open(path) as f:
        return json.load(f)


def total(d):
    return d.get("sent", 0) + d.get("recv", 0)


def bandwidth_rows(bw):
    two, ma = bw["two_agent"], bw["multi_agent"]
    steps = ma["steps"]
    rounds = max(two["rounds"], 1)
    return {
        "A-session handshake (two-agent)": total(two["handshake"]),
        "A-session handshake (C-session, mean)":
            sum(total(s["handshake"]) for s in steps) / len(steps),
        "Agent discovery (per A-session)": total(two["contact"]),
        "Data transfer (per request)": total(two["data"]) / rounds,
    }


def compute():
    t_base, t_c = load("table1.json"), load("table1_magiqc.json")
    bw_base, bw_c = load("bw_results.json"), load("bw_results_magiqc.json")
    commitment = load("commitment.json")

    for meta in (t_base["meta"], t_c["meta"]):
        if meta["xmss"] != t_base["meta"]["xmss"]:
            sys.exit("table1.json and table1_magiqc.json use different XMSS sets")

    compute_rows = []
    for row in TABLE1_ROWS:
        a, b = t_base["rows"].get(row), t_c["rows"].get(row)
        if a and b:
            compute_rows.append((row, a["mean_ms"], b["mean_ms"]))

    bw_a, bw_b = bandwidth_rows(bw_base), bandwidth_rows(bw_c)
    bandwidth = [(k, bw_a[k] / 1024, bw_b[k] / 1024) for k in bw_a]
    return t_base["meta"], compute_rows, bandwidth, commitment


def print_report(meta, compute_rows, bandwidth, commitment):
    print(f"\n  MAGIQ vs MAGIQ-C  ({meta['xmss']}, python {meta['python']})")
    print(f"\n  {'Operation (ms)':44}{'MAGIQ':>10}{'MAGIQ-C':>10}{'delta':>10}")
    for row, a, b in compute_rows:
        print(f"  {row:44}{a:>10.3f}{b:>10.3f}{b - a:>+10.3f}")
    print(f"\n  {'Bandwidth (KB)':44}{'MAGIQ':>10}{'MAGIQ-C':>10}{'delta':>10}")
    for row, a, b in bandwidth:
        print(f"  {row:44}{a:>10.2f}{b:>10.2f}{b - a:>+10.2f}")
    print(f"\n  CRS: {commitment['crs_bytes']} B, generated once in "
          f"{commitment['crs_setup']['mean_ms']:.3f} ms")


def latex(compute_rows, bandwidth, commitment):
    lines = [
        r"\begin{tabular}{lrr}",
        r"\toprule",
        r"\textbf{Operation} & \textbf{\sagaplus{}} & \textbf{\sagaplus{}-C} \\",
        r"\midrule",
        r"\multicolumn{3}{l}{\emph{Computation (ms)}} \\",
    ]
    lines += [rf"\quad {row} & {a:.2f} & {b:.2f} \\" for row, a, b in compute_rows]
    lines.append(r"\multicolumn{3}{l}{\emph{Bandwidth (KB)}} \\")
    lines += [rf"\quad {row} & {a:.2f} & {b:.2f} \\" for row, a, b in bandwidth]
    lines.append(rf"\quad CRS (one-time) & -- & {commitment['crs_bytes'] / 1024:.2f} \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def main():
    meta, compute_rows, bandwidth, commitment = compute()
    print_report(meta, compute_rows, bandwidth, commitment)
    out_path = os.path.join(HERE, "magiqc_table.tex")
    with open(out_path, "w") as f:
        f.write(latex(compute_rows, bandwidth, commitment))
    print(f"\n  wrote {out_path}")


if __name__ == "__main__":
    main()
