"""Availtr V3.1-Ultra — feature vectorizer.

把 Win64_train 的 JSONL 记录（EMBER 风格 PE 静态特征）压成定长 float 向量。
纯 numpy 实现，无第三方依赖，方便多进程并行。

设计原则：
1. 结构固定、无词表 —— 所有字符串类特征用 crc32 哈希分桶，进程间结果一致。
2. 计数量取 log1p 后归一，比例量裁剪到 [0,1]，避免不同量纲互相压制。
3. 不读取 behavior / ttps / mbc / caps —— 那些是动态沙箱产物，
   线上扫描时拿不到，读了会造成离线指标虚高（label leakage）。
"""

from __future__ import annotations

import zlib

import numpy as np

# ---------------------------------------------------------------------------
# 布局：每个片段长度固定，偏移量由累计和算出，避免手写索引错位
# ---------------------------------------------------------------------------
_SPEC = [
    ("hist", 256),       # 字节值直方图
    ("byteent", 256),    # 字节熵直方图
    ("general", 7),      # 文件大小 / 熵 / is_pe / 起始 4 字节
    ("strings", 100),    # 字符串统计
    ("keywords", 48),    # 关键词计数（哈希分桶）
    ("header", 91),      # COFF + 可选头 + DOS 头
    ("sections", 172),   # 节区（最多 8 个）+ overlay + 入口点
    ("datadirs", 19),    # 17 个数据目录
    ("rich", 33),        # Rich Header
    ("auth", 8),         # 数字签名
    ("impexp", 547),     # 导入表 + 导出表
]

OFFSETS: dict[str, int] = {}
_o = 0
for _name, _dim in _SPEC:
    OFFSETS[_name] = _o
    _o += _dim
FEATURE_DIM = _o  # 1537

DIMS = dict(_SPEC)

# 四个分支的取值范围（模型按分支切分输入）
BYTES_RANGE = (OFFSETS["hist"], OFFSETS["byteent"] + DIMS["byteent"])
CONTEXT_RANGE = (OFFSETS["general"], OFFSETS["keywords"] + DIMS["keywords"])
STRUCT_RANGE = (OFFSETS["header"], OFFSETS["auth"] + DIMS["auth"])
IMPEXP_RANGE = (OFFSETS["impexp"], OFFSETS["impexp"] + DIMS["impexp"])

assert BYTES_RANGE[1] == CONTEXT_RANGE[0]
assert CONTEXT_RANGE[1] == STRUCT_RANGE[0]
assert STRUCT_RANGE[1] == IMPEXP_RANGE[0]
assert IMPEXP_RANGE[1] == FEATURE_DIM


# ---------------------------------------------------------------------------
# 小工具：全部对 None / 缺字段 / 类型异常免疫
# ---------------------------------------------------------------------------
def _f(v, default: float = 0.0) -> float:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return default
    if x != x or x in (float("inf"), float("-inf")):
        return default
    return x


def _log(v, scale: float) -> float:
    return min(np.log1p(max(0.0, _f(v))) / scale, 1.0)


def _clamp(v, lo: float = 0.0, hi: float = 1.0) -> float:
    return min(max(_f(v), lo), hi)


def _hash(name, buckets: int) -> int:
    if not name:
        return 0
    return int(zlib.crc32(str(name).encode("utf-8", "ignore"))) % buckets


def _bits(items, buckets: int) -> np.ndarray:
    """把一组字符串映射到 buckets 位图（每项置 1）。"""
    out = np.zeros(buckets, dtype=np.float32)
    if not isinstance(items, (list, tuple)):
        return out
    for it in items:
        out[_hash(it, buckets)] = 1.0
    return out


def _hash_counts(mapping, buckets: int, log_scale: float = 4.0) -> np.ndarray:
    """{name: count} -> 哈希分桶后的 log1p(count) 累加，整体裁剪到 [0,1]。"""
    out = np.zeros(buckets, dtype=np.float32)
    if not isinstance(mapping, dict):
        return out
    for k, v in mapping.items():
        out[_hash(k, buckets)] += min(np.log1p(max(0.0, _f(v))) / log_scale, 1.0)
    return np.minimum(out, 1.0)


# ---------------------------------------------------------------------------
# 主函数
# ---------------------------------------------------------------------------
def featurize(rec: dict) -> np.ndarray:
    """单条 JSONL 记录 -> shape (FEATURE_DIM,) 的 float32 向量。"""
    v = np.zeros(FEATURE_DIM, dtype=np.float32)

    # ---- 字节直方图 / 字节熵：按总和归一，消除文件大小影响 ----
    hist = rec.get("histogram") or []
    if isinstance(hist, list) and len(hist) >= 256:
        h = np.asarray(hist[:256], dtype=np.float32)
        s = h.sum()
        if s > 0:
            h = h / s
        v[OFFSETS["hist"]:OFFSETS["hist"] + 256] = np.clip(h, 0.0, 1.0)

    bent = rec.get("byteentropy") or []
    if isinstance(bent, list) and len(bent) >= 256:
        b = np.asarray(bent[:256], dtype=np.float32)
        s = b.sum()
        if s > 0:
            b = b / s
        v[OFFSETS["byteent"]:OFFSETS["byteent"] + 256] = np.clip(b, 0.0, 1.0)

    # ---- general ----
    g = rec.get("general") or {}
    sb = g.get("start_bytes") or [0, 0, 0, 0]
    o = OFFSETS["general"]
    v[o + 0] = _log(g.get("size"), 30.0)
    v[o + 1] = _clamp(_f(g.get("entropy")) / 8.0)
    v[o + 2] = 1.0 if _f(g.get("is_pe")) > 0 else 0.0
    for i in range(4):
        v[o + 3 + i] = _clamp((sb[i] if i < len(sb) else 0) / 255.0)

    # ---- strings ----
    s = rec.get("strings") or {}
    o = OFFSETS["strings"]
    v[o + 0] = _log(s.get("numstrings"), 14.0)
    v[o + 1] = _log(s.get("avlength"), 6.0)
    pd = s.get("printabledist") or []
    if isinstance(pd, list) and pd:
        arr = np.asarray(pd[:96], dtype=np.float32)
        mx = arr.max()
        if mx > 0:
            arr = arr / mx
        v[o + 2:o + 2 + len(arr)] = np.clip(arr, 0.0, 1.0)
    v[o + 98] = _log(s.get("printables"), 20.0)
    v[o + 99] = _clamp(_f(s.get("entropy")) / 8.0)

    # ---- keywords（字符串关键词计数）----
    v[OFFSETS["keywords"]:OFFSETS["keywords"] + DIMS["keywords"]] = _hash_counts(
        s.get("string_counts") or {}, DIMS["keywords"], log_scale=3.0
    )

    # ---- header ----
    hdr = rec.get("header") or {}
    coff = hdr.get("coff") or {}
    opt = hdr.get("optional") or {}
    dos = hdr.get("dos") or {}
    o = OFFSETS["header"]

    v[o + 0] = _log(coff.get("timestamp"), 40.0)
    machine = str(coff.get("machine") or "")
    for i, key in enumerate(("AMD64", "I386", "ARM64")):
        if key in machine:
            v[o + 1 + i] = 1.0
    if v[o + 1:o + 4].sum() == 0:
        v[o + 4] = 1.0  # other
    v[o + 5] = _clamp(_f(coff.get("number_of_sections")) / 16.0)
    v[o + 6] = _log(coff.get("number_of_symbols"), 20.0)
    v[o + 7] = _clamp(_f(coff.get("sizeof_optional_header")) / 512.0)
    v[o + 8] = _log(coff.get("pointer_to_symbol_table"), 40.0)
    v[o + 9:o + 25] = _bits(coff.get("characteristics"), 16)

    o2 = o + 25
    num_fields = [
        ("magic", 1000.0), ("major_image_version", 20.0), ("minor_image_version", 20.0),
        ("major_linker_version", 50.0), ("minor_linker_version", 50.0),
        ("major_operating_system_version", 20.0), ("minor_operating_system_version", 20.0),
        ("major_subsystem_version", 20.0), ("minor_subsystem_version", 20.0),
        ("sizeof_code", 25.0), ("sizeof_headers", 15.0), ("sizeof_image", 30.0),
        ("sizeof_initialized_data", 30.0), ("sizeof_uninitialized_data", 30.0),
        ("sizeof_stack_reserve", 30.0), ("sizeof_stack_commit", 30.0),
        ("sizeof_heap_reserve", 30.0), ("sizeof_heap_commit", 30.0),
        ("address_of_entrypoint", 25.0), ("base_of_code", 25.0), ("base_of_data", 25.0),
        ("image_base", 40.0), ("section_alignment", 20.0), ("checksum", 25.0),
        ("number_of_rvas_and_sizes", 10.0),
    ]
    for i, (k, sc) in enumerate(num_fields):
        v[o2 + i] = _log(opt.get(k), sc)

    o3 = o2 + 25
    subsystem = str(opt.get("subsystem") or "")
    sub_index = 0
    for i, key in enumerate(("GUI", "CUI", "NATIVE", "EFI", "DRIVER", "RUNTIME", "POSIX")):
        if key in subsystem:
            sub_index = i + 1
            break
    v[o3 + sub_index] = 1.0
    v[o3 + 8:o3 + 24] = _bits(opt.get("dll_characteristics"), 16)

    o4 = o3 + 24
    dos_fields = [
        "e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc",
        "e_ss", "e_sp", "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid",
        "e_oeminfo", "e_lfanew",
    ]
    for i, k in enumerate(dos_fields):
        v[o4 + i] = _clamp(_f(dos.get(k)) / 65535.0)

    assert o4 + 17 - o == 91

    # ---- sections ----
    sec = rec.get("section") or {}
    secs = sec.get("sections") or []
    o = OFFSETS["sections"]
    for i in range(8):
        base = o + i * 20
        if i >= len(secs) or not isinstance(secs[i], dict):
            continue
        it = secs[i]
        v[base + 0] = _clamp(it.get("size_ratio"))
        v[base + 1] = _clamp(_f(it.get("vsize_ratio")) / 10.0)
        v[base + 2] = _clamp(_f(it.get("entropy")) / 8.0)
        v[base + 3:base + 11] = _bits(it.get("props"), 8)
        v[base + 11 + _hash(it.get("name"), 8)] = 1.0

    o5 = o + 160
    overlay = sec.get("overlay") or {}
    v[o5 + 0] = _clamp(len(secs) / 16.0)
    v[o5 + 1] = _log(overlay.get("size"), 30.0)
    v[o5 + 2] = _clamp(overlay.get("size_ratio"))
    v[o5 + 3] = _clamp(_f(overlay.get("entropy")) / 8.0)
    v[o5 + 4 + _hash(sec.get("entry"), 8)] = 1.0

    # ---- data directories ----
    dds = rec.get("datadirectories") or []
    o = OFFSETS["datadirs"]
    for i, d in enumerate(dds[:17]):
        if isinstance(d, dict):
            v[o + i] = _log(d.get("size"), 25.0)
            if i == 0:
                v[o + 17] = _clamp(d.get("has_relocs"))
                v[o + 18] = _clamp(d.get("has_dynamic_relocs"))

    # ---- rich header ----
    rich = rec.get("richheader") or []
    o = OFFSETS["rich"]
    v[o + 0] = _clamp(len(rich) / 172.0)
    if isinstance(rich, list):
        for i in range(0, len(rich) - 1, 2):
            v[o + 1 + _hash(f"{rich[i]}:{rich[i + 1]}", 32)] = 1.0

    # ---- authenticode ----
    au = rec.get("authenticode") or {}
    o = OFFSETS["auth"]
    v[o + 0] = _clamp(_f(au.get("num_certs")) / 8.0)
    v[o + 1] = _clamp(au.get("self_signed"))
    v[o + 2] = _clamp(au.get("empty_program_name"))
    v[o + 3] = _clamp(au.get("no_countersigner"))
    v[o + 4] = _clamp(au.get("parse_error"))
    v[o + 5] = _clamp(_f(au.get("chain_max_depth")) / 10.0)
    v[o + 6] = _log(au.get("latest_signing_time"), 40.0)
    v[o + 7] = _log(au.get("signing_time_diff"), 20.0)

    # ---- imports ----
    imp = rec.get("imports") or {}
    o = OFFSETS["impexp"]
    dll_count = 0
    func_count = 0
    if isinstance(imp, dict):
        for dll, funcs in imp.items():
            if not isinstance(funcs, list):
                continue
            dll_count += 1
            func_count += len(funcs)
            v[o + _hash(dll, 48)] = 1.0
            for fn in funcs[:400]:
                v[o + 48 + _hash(f"{dll}!{fn}", 448)] += 1.0
    v[o + 48:o + 496] = np.minimum(v[o + 48:o + 496], 3.0) / 3.0  # 归一到 [0,1]
    v[o + 496] = _log(dll_count, 8.0)
    v[o + 497] = _log(func_count, 12.0)

    # ---- exports ----
    exp = rec.get("exports") or []
    v[o + 498] = _log(len(exp), 14.0) if isinstance(exp, list) else 0.0
    if isinstance(exp, list):
        for name in exp[:200]:
            if name:
                v[o + 499 + _hash(name, 48)] = 1.0

    assert o + 547 == FEATURE_DIM
    return v


def featurize_batch(records: list[dict]) -> np.ndarray:
    out = np.empty((len(records), FEATURE_DIM), dtype=np.float16)
    for i, r in enumerate(records):
        out[i] = featurize(r)
    return out
