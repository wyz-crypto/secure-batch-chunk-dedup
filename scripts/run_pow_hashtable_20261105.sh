#!/usr/bin/env bash
set -u
cd /mnt/c/Users/11031/Desktop/lunwen || exit 1
LOG=exp_20261105_pow_hashtable.log
BIN=./lunwen_exp_pow

{
  echo "########## hashtable baseline with PoW start=$(date '+%F %T') ##########"
  echo "protocol: warmup=1 measured=5 per configuration"
} >> "$LOG"

run_cfg() {
  local tag="$1" f1="$2" f2="$3" kb="$4"
  local i rc
  for i in 1 2 3 4 5 6; do
    printf '@@@ START tag=%s run=%d/6 chunk_kb=%s time=%s\n' \
      "$tag" "$i" "$kb" "$(date '+%F %T')" >> "$LOG"
    "$BIN" "$f1" "$f2" "$kb" hashtable >> "$LOG" 2>&1
    rc=$?
    printf '@@@ END rc=%d time=%s\n' "$rc" "$(date '+%F %T')" >> "$LOG"
    if [ "$rc" -ne 0 ]; then
      echo "FATAL: run failed tag=${tag} run=${i}" >> "$LOG"
      exit 1
    fi
  done
}

run_cfg chunk4kb_100mb file1_100mb.bin file2_100mb.bin 4
run_cfg chunk32kb_100mb file1_100mb.bin file2_100mb.bin 32
run_cfg file600mb_32kb file1_600mb.bin file2_600mb.bin 32

echo "########## hashtable baseline with PoW done=$(date '+%F %T') ##########" >> "$LOG"
