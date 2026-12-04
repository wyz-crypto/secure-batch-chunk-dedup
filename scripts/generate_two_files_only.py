#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
生成两个用于去重实验的二进制文件。

默认效果：
- 每个文件大小为 100 MiB；
- 两个文件前 60 MiB 完全相同；
- 后 40 MiB 分别不同。

本脚本只负责生成文件，不包含分块、哈希或重复率验证功能。
"""

from __future__ import annotations

import argparse
import random
from pathlib import Path

MIB = 1024 * 1024
WRITE_BLOCK_SIZE = 1024 * 1024  # 每次写入 1 MiB，避免占用过多内存


def write_random_data(
    file_obj,
    size_bytes: int,
    rng: random.Random,
) -> None:
    """向文件中写入指定大小的伪随机数据。"""
    remaining = size_bytes

    while remaining > 0:
        current_size = min(WRITE_BLOCK_SIZE, remaining)
        file_obj.write(rng.randbytes(current_size))
        remaining -= current_size


def generate_files(
    output1: Path,
    output2: Path,
    total_mib: int,
    shared_mib: int,
    seed: int,
) -> None:
    """
    生成两个具有公共前缀的数据文件。

    output1、output2：
        两个输出文件路径。

    total_mib：
        每个文件的总大小。

    shared_mib：
        两个文件前部完全相同的数据大小。

    seed：
        随机种子。使用相同种子可重复生成相同文件。
    """
    if total_mib <= 0:
        raise ValueError("文件总大小必须大于 0 MiB")

    if shared_mib < 0 or shared_mib > total_mib:
        raise ValueError("公共数据大小必须位于 0 到文件总大小之间")

    if output1.resolve() == output2.resolve():
        raise ValueError("两个输出文件路径不能相同")

    total_bytes = total_mib * MIB
    shared_bytes = shared_mib * MIB
    unique_bytes = total_bytes - shared_bytes

    output1.parent.mkdir(parents=True, exist_ok=True)
    output2.parent.mkdir(parents=True, exist_ok=True)

    # 公共部分使用同一个随机数生成器。
    shared_rng = random.Random(seed)

    # 两个文件的独立部分使用不同随机数生成器。
    unique_rng1 = random.Random(seed + 1)
    unique_rng2 = random.Random(seed + 2)

    with output1.open("wb") as file1, output2.open("wb") as file2:
        # 生成并同时写入完全相同的公共部分。
        remaining = shared_bytes
        while remaining > 0:
            current_size = min(WRITE_BLOCK_SIZE, remaining)
            common_data = shared_rng.randbytes(current_size)

            file1.write(common_data)
            file2.write(common_data)

            remaining -= current_size

        # 分别写入两个文件各自不同的部分。
        write_random_data(file1, unique_bytes, unique_rng1)
        write_random_data(file2, unique_bytes, unique_rng2)

    print("文件生成完成")
    print(f"文件 1：{output1}")
    print(f"文件 2：{output2}")
    print(f"每个文件大小：{total_mib} MiB")
    print(f"相同数据大小：{shared_mib} MiB")
    print(f"不同数据大小：{total_mib - shared_mib} MiB")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="生成两个具有部分相同内容的二进制测试文件"
    )

    parser.add_argument(
        "--output1",
        default="file1_100mb.bin",
        help="第一个输出文件名",
    )

    parser.add_argument(
        "--output2",
        default="file2_100mb.bin",
        help="第二个输出文件名",
    )

    parser.add_argument(
        "--total-mib",
        type=int,
        default=100,
        help="每个文件的总大小，单位 MiB，默认 100",
    )

    parser.add_argument(
        "--shared-mib",
        type=int,
        default=60,
        help="两个文件相同部分的大小，单位 MiB，默认 60",
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=20260712,
        help="随机种子，默认 20260712",
    )

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    generate_files(
        output1=Path(args.output1),
        output2=Path(args.output2),
        total_mib=args.total_mib,
        shared_mib=args.shared_mib,
        seed=args.seed,
    )


if __name__ == "__main__":
    main()
