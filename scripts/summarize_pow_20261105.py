# -*- coding: utf-8 -*-
"""Summarize exp_20261105_pow_{bucket,onebyone}.log.

The prototype now includes the batch ownership proof:
  o = H_5(0x04 || f || B), aggregate rho over J, server verification.
Writes exp_20261105_pow_summary.csv / .txt.
"""
import csv
import os
import re
import statistics

BASE = r"C:\Users\11031\Desktop\lunwen"
MODES = ["bucket", "onebyone"]

NUM = r"([0-9.]+)"
INT = r"([0-9]+)"
PATTERNS = {
    "upload_ms": r"上传预处理时间\(PRE加密\+签名\): " + NUM + r" ms",
    "dedup_ms": r"批量去重总时间: " + NUM + r" ms",
    "sigverify_ms": r"其中 签名验证时间: " + NUM + r" ms",
    "restore_ms": r"恢复与验证时间: " + NUM + r" ms",
    "read_ms": r"读取文件时间: " + NUM + r" ms",
    "fp_ms": r"上传 指纹计算: " + NUM + r" ms",
    "preenc_ms": r"上传 PRE加密: " + NUM + r" ms",
    "rootsign_ms": r"上传 Merkle根\+文件签名: " + NUM + r" ms",
    "chunksign_ms": r"上传 块签名: " + NUM + r" ms",
    "sort_ms": r"判重 批次排序分组: " + NUM + r" ms",
    "lookup_ms": r"判重 查找与元数据更新: " + NUM + r" ms",
    "pow_hash_ms": r"所有权证明 客户端o哈希: " + NUM + r" ms",
    "pow_resp_ms": r"所有权证明 客户端聚合响应: " + NUM + r" ms",
    "pow_verify_ms": r"所有权证明 服务器验证: " + NUM + r" ms",
    "pow_comm_bytes": r"所有权证明 通信字节: " + INT,
    "reenc_ms": r"恢复 服务器校验与重加密: " + NUM + r" ms",
    "decrypt_ms": r"恢复 客户端解密: " + NUM + r" ms",
    "verify_ms": r"恢复 指纹/Merkle/验签: " + NUM + r" ms",
    "write_ms": r"恢复 文件写出: " + NUM + r" ms",
    "metadata_bytes": r"估算元数据大小: " + INT + r" bytes",
    "stored_payload": r"单副本密文载荷: " + INT + r" bytes",
    "total_stored": r"估算系统总存储: " + INT + r" bytes",
    "comparisons": r"查找比较次数: " + INT,
    "avg_comparisons": r"平均每次查找比较数: " + NUM,
    "max_comparisons": r"最大单次查找比较数: " + INT,
    "bucket_avg_load": r"桶平均负载: " + NUM,
    "bucket_max_load": r"桶最大负载: " + INT,
    "bucket_empty": r"空桶数量: " + INT,
    "unique_chunks": r"唯一块数量: " + INT,
    "duplicate_chunks": r"重复块数量: " + INT,
    "total_chunks": r"上传总块数: " + INT,
    "saving_pct": r"计入元数据后的节省率: " + NUM + r"%",
}
TIMING_METRICS = [
    "upload_ms", "dedup_ms", "sigverify_ms", "restore_ms", "read_ms",
    "fp_ms", "preenc_ms", "rootsign_ms", "chunksign_ms", "sort_ms",
    "lookup_ms", "pow_hash_ms", "pow_resp_ms", "pow_verify_ms",
    "reenc_ms", "decrypt_ms", "verify_ms", "write_ms",
]
CONST_METRICS = [
    "pow_comm_bytes", "metadata_bytes", "stored_payload", "total_stored",
    "comparisons", "avg_comparisons", "max_comparisons",
    "bucket_avg_load", "bucket_max_load", "bucket_empty",
    "unique_chunks", "duplicate_chunks", "total_chunks", "saving_pct",
]

START_RE = re.compile(
    r"@@@ START mode=(\w+) tag=(\S+) run=(\d+)/(\d+) chunk_kb=(\d+)")


def parse_log(mode):
    path = os.path.join(BASE, "exp_20261105_pow_%s.log" % mode)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    runs = []
    for part in text.split("@@@ START ")[1:]:
        header = "@@@ START " + part.split("\n", 1)[0]
        m = START_RE.search(header)
        if not m:
            continue
        block = part.split("@@@ END", 1)[0]
        rec = {"mode": mode, "tag": m.group(2), "run": int(m.group(3)),
               "chunk_kb": int(m.group(5))}
        for key, pat in PATTERNS.items():
            mm = re.search(pat, block)
            rec[key] = float(mm.group(1)) if mm else None
        runs.append(rec)
    return runs


def config_meta(tag, chunk_kb):
    m = re.match(r"chunk(\d+)kb_(\d+)mb", tag)
    if m:
        return "chunk_sweep", int(m.group(1)), int(m.group(2))
    m = re.match(r"file(\d+)mb_(\d+)kb", tag)
    if m:
        return "file_sweep", int(m.group(2)), int(m.group(1))
    return "unknown", chunk_kb, 0


def fmt(v, digits=3):
    return "" if v is None else ("%.*f" % (digits, v))


rows = []
groups = {}
for mode in MODES:
    for rec in parse_log(mode):
        if rec["run"] == 1:
            continue
        groups.setdefault((mode, rec["tag"]), []).append(rec)

for (mode, tag), recs in sorted(groups.items()):
    group, chunk_kb, file_mib = config_meta(tag, recs[0]["chunk_kb"])
    for metric in TIMING_METRICS + CONST_METRICS:
        vals = [r[metric] for r in recs if r[metric] is not None]
        if not vals:
            continue
        rows.append({
            "mode": mode, "group": group, "tag": tag,
            "chunk_kb": chunk_kb, "file_mib": file_mib, "metric": metric,
            "n": len(vals), "mean": statistics.mean(vals),
            "std": statistics.stdev(vals) if len(vals) > 1 else 0.0,
            "min": min(vals), "median": statistics.median(vals), "max": max(vals),
        })

csv_path = os.path.join(BASE, "exp_20261105_pow_summary.csv")
with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
    writer = csv.DictWriter(
        f, fieldnames=["mode", "group", "tag", "chunk_kb", "file_mib",
                       "metric", "n", "mean", "std", "min", "median", "max"])
    writer.writeheader()
    for row in rows:
        writer.writerow({k: (fmt(v, 6) if isinstance(v, float) else v)
                         for k, v in row.items()})


def get(mode, tag, metric):
    for r in rows:
        if r["mode"] == mode and r["tag"] == tag and r["metric"] == metric:
            return r
    return None


lines = []
lines.append("Experiment summary (2026-11-05) - 5 measured runs per configuration")
lines.append("Unidirectional PRE + batch ownership proof (o=H_5(0x04||f||B))")
lines.append("Warm-up discarded; all runs from /mnt/c (9p), WSL2 Ubuntu")
lines.append("")
for mode in MODES:
    lines.append("=== mode: %s ===" % mode)
    lines.append("%-20s %6s %6s %12s %12s %12s %12s %10s" % (
        "tag", "chunk", "file", "upload_ms", "dedup_ms",
        "o_hash_ms", "pow_ver_ms", "saving_%"))
    for (m, tag) in sorted(k for k in groups if k[0] == mode):
        chunk_kb = groups[(m, tag)][0]["chunk_kb"]
        group, _, file_mib = config_meta(tag, chunk_kb)
        def mean_of(metric):
            r = get(mode, tag, metric)
            return r["mean"] if r else None
        lines.append("%-20s %6d %6d %12s %12s %12s %12s %10s" % (
            tag, chunk_kb, file_mib,
            fmt(mean_of("upload_ms")), fmt(mean_of("dedup_ms")),
            fmt(mean_of("pow_hash_ms")), fmt(mean_of("pow_verify_ms")),
            fmt(mean_of("saving_pct"), 2)))
    lines.append("")

lines.append("=== PoW cost and metadata (bucket) ===")
lines.append("%-20s %12s %12s %12s %12s %14s" % (
    "tag", "o_hash_ms", "resp_ms", "verify_ms", "comm_B", "metadata_B"))
for (mode, tag) in sorted(k for k in groups if k[0] == "bucket"):
    def mb(metric):
        r = get("bucket", tag, metric)
        return r["mean"] if r else None
    lines.append("%-20s %12s %12s %12s %12s %14s" % (
        tag, fmt(mb("pow_hash_ms")), fmt(mb("pow_resp_ms")),
        fmt(mb("pow_verify_ms")),
        ("%.0f" % mb("pow_comm_bytes")) if mb("pow_comm_bytes") is not None else "",
        ("%.0f" % mb("metadata_bytes")) if mb("metadata_bytes") is not None else ""))
lines.append("")

lines.append("=== bucket vs one-by-one ===")
tags = sorted(set(t for (m, t) in groups if m == "bucket") &
              set(t for (m, t) in groups if m == "onebyone"))
lines.append("%-20s %12s %12s %8s %12s %12s %8s" % (
    "tag", "bucket_dedup", "o2o_dedup", "d_ratio", "bucket_lookup",
    "o2o_lookup", "l_ratio"))
for tag in tags:
    def mu(metric):
        r = get("bucket", tag, metric)
        return r["mean"] if r else None
    def mo(metric):
        r = get("onebyone", tag, metric)
        return r["mean"] if r else None
    bd, od = mu("dedup_ms"), mo("dedup_ms")
    bl, ol = mu("lookup_ms"), mo("lookup_ms")
    lines.append("%-20s %12s %12s %8s %12s %12s %8s" % (
        tag, fmt(bd), fmt(od), fmt(od / bd, 2) if (bd and od) else "",
        fmt(bl), fmt(ol), fmt(ol / bl, 1) if (bl and ol) else ""))
lines.append("")

summary_path = os.path.join(BASE, "exp_20261105_pow_summary.txt")
with open(summary_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

print("wrote", csv_path)
print("wrote", summary_path)
print("rows:", len(rows), "configs:", len(groups))
