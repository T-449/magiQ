# MAGIQ: A Post-Quantum Multi-Agentic AI Governance System with Provable Security

## System dependencies

### OpenSSL
Agent-to-agent sessions run over PQ-mTLS (X25519MLKEM768 key exchange, ML-DSA-65 certificates), so OpenSSL 3.5 or newer is required, both as the `openssl` command line and as the library Python's `ssl` module links against.

| Platform | Install |
|----------|---------|
| macOS | `xcode-select --install` and `brew install openssl@3 python@3.13` |
| Ubuntu / Debian | `sudo apt install build-essential git python3-venv libssl-dev` |

Ubuntu 24.04 ships OpenSSL 3.0, so it needs a newer OpenSSL plus a Python built against it.

### liboqs
XMSS, ML-DSA and ML-KEM come from [liboqs](https://github.com/open-quantum-safe/liboqs) and liboqs-python. `setup.sh` builds both, so nothing needs to be installed by hand.

## Project setup
Everything is built into `./.venv` and `./.build`. Nothing is written outside the repository and sudo is never used.
```sh
./setup.sh
source activate.sh
```

`setup.sh` picks a Python and an `openssl` that satisfy the requirement above and stops with instructions if it cannot find a pair. Override its choice with:
```sh
PYTHON=/path/to/python3 OPENSSL=/path/to/openssl ./setup.sh
```
This matters if a conda or distribution Python comes first on your PATH, since those usually link an older OpenSSL.

Before running the demo, point `llm.yaml` at a model. `setup.sh` creates it from `llm.example.yaml`.

## Running the demo
```sh
python main.py > run.log 2>&1
```

`config.json` selects the phases:
- **Phase A** (`run_phase_a`): Bob's and Alice's agents open one A-session and work through three tasks: scheduling a meeting, assembling an expense report and co-writing a blog post.
- **Phase B** (`run_phase_b`, default): Bob's agent orchestrates five receiving agents over a static workflow in one C-session, on the same three tasks.

The scenario (task text, orchestrator, workflow order) lives in `demo.py`. To run your own, expose the same two lists and call `main.run(two_agent_tasks, ma_tasks)`.

## Protocol variants
| Variant | Task commitment in `sid` | Security |
|---------|-------------------------|----------|
| `magiq` (default) | `H(task)` | UC, global random oracle |
| `magiqc` | ML-KEM-768 extractable commitment under a CRS | quantum-UC (Appendix H) |

Select a variant with `"variant"` in `config.json` or with `MAGIQ_VARIANT=magiqc`. Only the task commitment changes, so the per-message path is identical in both.

## Running experiments
Table 1 and bandwidth need no LLM and no API key: the application layer is stubbed with a fixed-size responder.

### Table 1, computational overhead
```sh
python evaluation/bench_table1.py                                    # fast, uses config.json
python evaluation/bench_table1.py --xmss XMSS-SHA2_16_256            # numbers in the paper
python evaluation/bench_table1.py --xmss XMSS-SHA2_16_256 --variant magiqc
```
Results go to `evaluation/table1.json` (`table1_magiqc.json` for MAGIQ-C). `XMSS-SHA2_16_256` generates 13 keys per phase at roughly 36 s each on a Threadripper PRO 5955WX. If your Python links an OpenSSL older than 3.5, pass `--classical-tls` to fall back to ECDSA P-256 for the transport; Table 1 rows are unaffected.

> [!NOTE]
> `--xmss` rewrites `algorithms.xmss` in `config.json`, and every run regenerates `keys/`, `certs/` and `registries/`. Do not benchmark while `main.py` is running.

### Bandwidth
```sh
python evaluation/bw_harness.py                            # 10 rounds, empty payload, 1 repetition
python evaluation/bw_harness.py 10 0 4                     # rounds, payload chars, repetitions
MAGIQ_VARIANT=magiqc python evaluation/bw_harness.py
```
Writes `evaluation/bw_results.json` (`bw_results_magiqc.json` for MAGIQ-C). Byte counts are machine-independent but only meaningful over full PQ-mTLS.

### MAGIQ vs MAGIQ-C
Runs the commitment microbenchmark, Table 1 and bandwidth for both variants, then compares them:
```sh
evaluation/run_magiqc_eval.sh                          # XMSS-SHA2_16_256, 8 reps
evaluation/run_magiqc_eval.sh XMSS-SHA2_10_256 2       # quick check
```
The pieces can also be run on their own:
```sh
python evaluation/bench_commitment.py      # Com/Verify/Extract, CRS setup, sid sizes per task length
python evaluation/compare_variants.py      # side-by-side table, writes evaluation/magiqc_table.tex
```
`config.json` is restored when the script exits. Bandwidth needs full PQ-mTLS, so pass `--classical-tls` as the third argument only on hosts without OpenSSL 3.5, and expect the bandwidth step to fail there.

### Plots
```sh
python evaluation/plots/amortised_proto_oh_a_anywhere.py
python evaluation/plots/amortised_proto_oh_p_fixed.py
python evaluation/plots/oh_initiating_mas.py
python evaluation/plots/provider_overhead_session.py
```
The plots read `evaluation/table1.json` when it exists and fall back to the published constants in `evaluation/plots/shared.py` otherwise. Set `MAGIQ_TABLE1` to pin a specific result file. `amortised_proto_oh_p_fixed.py` pulls inter-region latencies from cloudping.co and needs network access; `amortised_proto_oh_a_anywhere.py` uses CAIDA Ark bounds stored in the script.

## Configuration
- `config.json`: XMSS instance (`_10_256` is fast, `_16_256` is what the paper uses), PQ-mTLS parameters, provider address, protocol variant and phases.
- `data/users/*.json`: users, their agents, ports and tools.
- `data/policies/*.json`: each agent's contact policy. `allowed_contacts` with a per-peer A-session budget `Q`, the initiator policy `icp` (`m` chains of length `n_prime`, total budget `Q_tot`, total time `delta_tot_sec`) and the responder policy `rcp` (`Q` messages within `delta_sec`).

## Layout
```
main.py                      Phase setup and task execution
demo.py                      Example scenario
ca.py                        Certificate authority, MAGIQ-C CRS
provider.py                  Registration, discovery, contact budgets
user.py                      Key custodian and token issuance
agent.py                     Two-agent A-session
agent_ma.py                  Multi-agent C-session
agents_llm.py                AutoGen application agents and tools
lib/common.py                Hash chains, Merkle trees, sid, replay cache
lib/commitment.py            Task commitments for MAGIQ and MAGIQ-C
lib/crypto.py                XMSS and ML-DSA wrappers, certificates
lib/tls_channel.py           PQ-mTLS transport
lib/agent_session.py         Session with per-phase byte accounting
lib/metrics.py               Cost, bandwidth and LLM reporting
lib/xmss_helper.c            C shim over the liboqs stateful signature API
evaluation/                  Table 1, bandwidth and plots
```

A run generates `keys/`, `certs/`, `registries/` and `output/` (agent artefacts), all git-ignored.
