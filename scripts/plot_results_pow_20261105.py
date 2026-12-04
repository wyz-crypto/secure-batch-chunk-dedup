# -*- coding: utf-8 -*-
"""Regenerate Figs. 4-7 from the 2026-11-05 PoW summary.

Means of 5 measured runs; error bars are one standard deviation.
Backs up the current four figures to figs_backup_pow_20261105.
"""
import csv
import os
import shutil
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE = r"C:\Users\11031\Desktop\lunwen"
OUT_DIR = r"C:\Users\11031\Desktop\Claude Code\lunwen"
CSV_PATH = os.path.join(BASE, "exp_20261105_pow_summary.csv")
BACKUP = os.path.join(OUT_DIR, "figs_backup_pow_20261105")

sys.path.insert(0, OUT_DIR)
import fig_style as S
S.apply()

plt.rcParams.update({
    "font.size": 18,
    "axes.labelsize": 20,
    "xtick.labelsize": 16,
    "ytick.labelsize": 16,
    "font.weight": "normal",
    "axes.labelweight": "normal",
})

stats = {}
with open(CSV_PATH, encoding="utf-8-sig") as f:
    for row in csv.DictReader(f):
        key = (row["mode"], row["tag"], row["metric"])
        stats[key] = (float(row["mean"]), float(row["std"]))

chunk_tags = [("chunk%d" % k, k) for k in (4, 8, 16, 32, 64, 128)]
file_tags = [("file%d" % m, m) for m in (100, 200, 300, 400, 500, 600)]


def series(tags, metric):
    means, stds = [], []
    for stem, _ in tags:
        tag = stem + ("kb_100mb" if stem.startswith("chunk") else "mb_32kb")
        mean, std = stats[("bucket", tag, metric)]
        means.append(mean)
        stds.append(std)
    return means, stds


def bar_chart(labels, values, errors, xlabel, out_name, width):
    fig, ax = plt.subplots(figsize=(10.62, 7.015), dpi=300)
    positions = list(range(len(values)))
    ax.bar(positions, values, width=width, color=S.BLUE, yerr=errors,
           capsize=4, error_kw={"elinewidth": 1.2, "ecolor": S.GRAY})
    ax.plot(positions, values, color=S.ORANGE, marker="o",
            markersize=7, linewidth=2)
    ax.set_xticks(positions)
    ax.set_xticklabels([str(v) for v in labels])
    ax.set_xlabel(xlabel, fontsize=20)
    ax.set_ylabel("Time (ms)", fontsize=20)
    top = max(v + e for v, e in zip(values, errors))
    ax.set_ylim(0, top * 1.15)
    for spine in ax.spines.values():
        spine.set_color(S.GRAY)
    ax.tick_params(colors=S.GRAY)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, out_name), dpi=300)
    plt.close(fig)
    print("saved", out_name)


outputs = [
    "chunksize_batch_deduplication_time.png",
    "chunksize_recovery_verification_time.png",
    "batch_deduplication_time.png",
    "recovery_verification_time.png",
]
os.makedirs(BACKUP, exist_ok=True)
for name in outputs:
    src = os.path.join(OUT_DIR, name)
    if os.path.exists(src):
        shutil.copy2(src, os.path.join(BACKUP, name))

chunk_labels = [k for _, k in chunk_tags]
file_labels = [m for _, m in file_tags]

dedup_chunk, dedup_chunk_err = series(chunk_tags, "dedup_ms")
restore_chunk, restore_chunk_err = series(chunk_tags, "restore_ms")
dedup_file, dedup_file_err = series(file_tags, "dedup_ms")
restore_file, restore_file_err = series(file_tags, "restore_ms")

bar_chart(chunk_labels, dedup_chunk, dedup_chunk_err, "Chunk Size (KiB)",
          outputs[0], 0.2)
bar_chart(chunk_labels, restore_chunk, restore_chunk_err, "Chunk Size (KiB)",
          outputs[1], 0.2)
bar_chart(file_labels, dedup_file, dedup_file_err, "File Size (MiB)",
          outputs[2], 0.55)
bar_chart(file_labels, restore_file, restore_file_err, "File Size (MiB)",
          outputs[3], 0.55)
