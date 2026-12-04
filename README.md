# Secure Batch Chunk-Level Deduplication — Experiment Package

Reproduction package for the experiments reported in the manuscript
**"A Single-Server Secure Batch Chunk-Level Deduplication Scheme for Cloud Backup Systems"**
(submitted to *Journal of Information Security and Applications*), Section 6 (Performance Evaluation).

It contains the source code, run scripts, raw logs, aggregated results, and figure-generation scripts
behind every number in Section 6 (4.48 s batch deduplication, 0.55 s ownership-proof hashing,
29.39% storage saving, and so on).

## Repository layout

```
src/
  lunwen_exp.cpp                 main implementation measured in the paper: unidirectional
                                 Chow-type PRE + batch proof of ownership + candidate-bucket
                                 deduplication; all Section 6 numbers come from this source
  lunwen_exp_pow_20261105.cpp    snapshot of the source at the 2026-11-05 data collection
                                 (identical content to lunwen_exp.cpp)
  lunwen_pre_corrected.cpp       clean prototype without PoW (historical baseline)
  pre_uni_test.cpp               standalone self-test of the unidirectional PRE construction
  bin/lunwen_exp_pow             Linux executable built from the source above (MD5 6ce759c1…)

scripts/
  run_pow_series_20261105.sh     main series: 12 configurations x (1 warm-up + 5 measured), bucket|onebyone
  run_pow_hashtable_20261105.sh  hash-table baseline: 3 configurations x (1 warm-up + 5 measured)
  run_ext4_1031.sh               ext4 vs /mnt/c (9p) I/O control
  summarize_pow_20261105.py      parse logs -> summary CSV/TXT
  plot_results_pow_20261105.py   summary data -> manuscript Figs. 4-7
  generate_two_files_only.py     test-data generator (each pair shares the first 60%)

logs/
  exp_20261105_pow_bucket.log    raw log, bucket mode (72/72 runs rc=0)
  exp_20261105_pow_onebyone.log  raw log, one-by-one mode (72/72 runs rc=0)
  exp_20261105_pow_hashtable.log raw log, hash-table baseline (18/18 runs rc=0)
  ext4_1031/                     ext4 control logs (run_.log = warm-up, run_1..6 = measured)

results/
  exp_20261105_pow_summary.csv   per-run parsed results (600 rows)
  exp_20261105_pow_summary.txt   per-configuration means over 5 measured runs
```

## Build and run

Environment used for the paper: WSL2 Ubuntu, g++ 13.3.0, OpenSSL 3.0.13.
PRE is instantiated over P-256 (Chow-type unidirectional, rk = a_i·a_k^-1); payloads are AES-256-CTR;
fingerprints and hashes are SHA-256.

```bash
g++ -std=c++17 -O2 -Wall -Wextra -pedantic lunwen_exp.cpp -lcrypto -o lunwen_exp_pow
./lunwen_exp_pow file1_Xmb.bin file2_Xmb.bin <chunk_size_kb> bucket|onebyone|hashtable
```

Recovered files are written to the current directory (`recovered_file1/2.bin`) and can be checked
against the inputs with `cmp`.

## Test data

The 12 input files `file1/file2_{100..600}mb.bin` (100–600 MiB each, ~4.1 GiB in total) are **not**
stored in this repository due to GitHub file-size limits. Two ways to obtain them:

1. Download the `.bin` assets from the **Releases** page (tag `v1.0.0`).
2. Regenerate them byte-for-byte with the generator (fixed default seed 20260712):

```bash
python3 generate_two_files_only.py --output1 file1_200mb.bin \
    --output2 file2_200mb.bin --total-mib 200 --shared-mib 120
```

Each file pair shares the first 60% of its content; the remaining 40% differs.
All timings in the paper were measured with the working directory under `/mnt/c` (9p);
rerun from the same location for comparable numbers.

## Experiment protocol and data reduction

Each configuration runs 1 warm-up + 5 measured runs; the scripts append to the logs with
`@@@ START/END` markers around every run. The main series covers 12 configurations: six chunk
sizes at 100 MiB plus six file sizes at 32 KiB.

```bash
bash scripts/run_pow_series_20261105.sh bucket
bash scripts/run_pow_series_20261105.sh onebyone
bash scripts/run_pow_hashtable_20261105.sh
python3 scripts/summarize_pow_20261105.py
python3 scripts/plot_results_pow_20261105.py
```

Key numbers (mean of 5 runs): 32 KiB / 600 MiB batch deduplication 4475.1 ms (≈4.48 s); ownership
proof hashing 553.6 ms (≈0.55 s); response 3.17 ms; server verification 3.86 ms; recovery+verification
28480.1 ms; end-to-end 51349.6 ms; metadata 7,672,320 B; storage saving 29.46% (29.39% with the
ownership verifier). One-by-one at 32 KiB / 600 MiB: lookup 460.9 vs 16.4 ms (28.1x), dedup +7.9%;
at 4 KiB / 100 MiB: 919.2 vs 22.2 ms (41.4x), dedup +18.1%. ext4 control (32 KiB / 100 MiB):
read 74.8 vs 985.3 ms, write 248.7 vs 2441.0 ms, end-to-end 5927.1 vs 9399.9 ms.

## Notes

- Block counts and storage saving are mode-independent (bucket = one-by-one = hash table).
- Timing CV of upload/dedup/recover across runs: 3.11% / 3.60% / 2.85%.
- The ext4 control measures I/O only and was not affected by the PoW addition; the 2026-11-01 values
  are reused.
