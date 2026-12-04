#!/usr/bin/env bash
# Run one full experiment series (12 configurations) with the batch PoW build.
# Usage: bash run_pow_series_20261105.sh bucket|onebyone
# Each configuration: 1 warm-up + 5 measured runs.
set -u

MODE="${1:?usage: run_pow_series_20261105.sh bucket|onebyone}"
cd /mnt/c/Users/11031/Desktop/lunwen || exit 1

LOG="exp_20261105_pow_${MODE}.log"
BIN=./lunwen_exp_pow
WARMUP=1
REPS=5

{
  echo "########## experiments 2026-11-05 mode=${MODE} start=$(date '+%F %T') ##########"
  echo "kernel: $(uname -sr)"
  echo "gcc: $(g++ --version | head -n1)"
  echo "openssl: $(openssl version)"
  echo "nproc: $(nproc)"
  echo "cwd: $(pwd)"
  echo "protocol: warmup=${WARMUP} measured=${REPS} per configuration"
  echo "scheme: unidirectional PRE + batch ownership proof"
} >> "$LOG"

run_cfg() {
  local tag="$1" f1="$2" f2="$3" kb="$4"
  local total=$((WARMUP + REPS))
  local i rc
  for i in $(seq 1 "$total"); do
    printf '@@@ START mode=%s tag=%s run=%d/%d chunk_kb=%s time=%s\n' \
      "$MODE" "$tag" "$i" "$total" "$kb" "$(date '+%F %T')" >> "$LOG"
    "$BIN" "$f1" "$f2" "$kb" "$MODE" >> "$LOG" 2>&1
    rc=$?
    printf '@@@ END rc=%d time=%s\n' "$rc" "$(date '+%F %T')" >> "$LOG"
    if [ "$rc" -ne 0 ]; then
      echo "FATAL: run failed mode=${MODE} tag=${tag} run=${i}" >> "$LOG"
      exit 1
    fi
  done
}

# Group A: chunk size sweep at 100 MiB per file.
for kb in 4 8 16 32 64 128; do
  run_cfg "chunk${kb}kb_100mb" file1_100mb.bin file2_100mb.bin "$kb"
done

# Group B: file size sweep at 32 KiB chunks (100 MiB repeats group A's 32 KiB point).
for mb in 100 200 300 400 500 600; do
  run_cfg "file${mb}mb_32kb" "file1_${mb}mb.bin" "file2_${mb}mb.bin" 32
done

echo "########## experiments mode=${MODE} done=$(date '+%F %T') ##########" >> "$LOG"
