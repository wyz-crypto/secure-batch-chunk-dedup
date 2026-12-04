#!/usr/bin/env bash
set -e
cd "$HOME/lunwen_ext4"
for i in 1 2 3 4 5 6; do
  /mnt/c/Users/11031/Desktop/lunwen/lunwen_exp file1_100mb.bin file2_100mb.bin 32 bucket > "run_${i}.log" 2>&1
done
mkdir -p /mnt/c/Users/11031/Desktop/lunwen/ext4_1031
cp run_*.log /mnt/c/Users/11031/Desktop/lunwen/ext4_1031/
echo EXT4_RUNS_DONE
