#!/usr/bin/env python3
"""
把 theZoo 的二进制文件转成 Availtr V3.1 能吃的 1537 维向量。

做法：先用 pefile 生成与 EMBER2024 同口径的 raw 记录（histogram / byteentropy /
general / strings / header / section / datadirectories / richheader / authenticode /
imports / exports），再交给工程里那份 features.py 的 featurize() 压缩。

不执行样本，只做静态解析。
"""
import os, re, json, math, pickle, zlib, sys
import numpy as np
import pefile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import featurize, FEATURE_DIM  # 工程原版，保证向量口径一致

MAX_BYTES = 32 * 1024 * 1024

# COFF characteristics 按真实位掩码映射（0x0040 为保留位），与 EMBER2024 官方记录一致
CHAR_COFF = [(0x0001, "RELOCS_STRIPPED"), (0x0002, "EXECUTABLE_IMAGE"), (0x0004, "LINE_NUMS_STRIPPED"),
             (0x0008, "LOCAL_SYMS_STRIPPED"), (0x0010, "AGGRESSIVE_WS_TRIM"), (0x0020, "LARGE_ADDRESS_AWARE"),
             (0x0080, "BYTES_REVERSED_LO"), (0x0100, "32BIT_MACHINE"), (0x0200, "DEBUG_STRIPPED"),
             (0x0400, "REMOVABLE_RUN_FROM_SWAP"), (0x0800, "NET_RUN_FROM_SWAP"), (0x1000, "SYSTEM"),
             (0x2000, "DLL"), (0x4000, "UP_SYSTEM_ONLY"), (0x8000, "BYTES_REVERSED_HI")]

# DllCharacteristics 的位偏移是 0x0020 起（不是 1<<0），必须用真实位掩码
DLL_CHAR = [(0x0020, "HIGH_ENTROPY_VA"), (0x0040, "DYNAMIC_BASE"), (0x0080, "FORCE_INTEGRITY"),
            (0x0100, "NX_COMPAT"), (0x0200, "NO_ISOLATION"), (0x0400, "NO_SEH"), (0x0800, "NO_BIND"),
            (0x1000, "APPCONTAINER"), (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"),
            (0x8000, "TERMINAL_SERVER_AWARE")]

# 节区属性名与 EMBER2024 官方记录一致（CNT_CODE / CNT_INITIALIZED_DATA ...，无 MEM_ 前缀）
SEC_CHAR = [(0x00000001, "TYPE_NOLOAD"), (0x00000020, "CNT_CODE"), (0x00000040, "CNT_INITIALIZED_DATA"),
            (0x00000080, "CNT_UNINITIALIZED_DATA"), (0x00000200, "LNK_INFO"),
            (0x00000800, "LNK_REMOVE"), (0x00001000, "LNK_COMDAT"),
            (0x00008000, "GPREL"), (0x00020000, "MEM_PURGEABLE"), (0x00040000, "MEM_LOCKED"),
            (0x00080000, "MEM_PRELOAD"), (0x01000000, "LNK_OVER"),
            (0x02000000, "MEM_DISCARDABLE"), (0x04000000, "MEM_NOT_CACHED"),
            (0x08000000, "MEM_NOT_PAGED"), (0x10000000, "MEM_SHARED"),
            (0x20000000, "MEM_EXECUTE"), (0x40000000, "MEM_READ"), (0x80000000, "MEM_WRITE")]
ALIGN_NAMES = ["ALIGN_1BYTES", "ALIGN_2BYTES", "ALIGN_4BYTES", "ALIGN_8BYTES", "ALIGN_16BYTES",
               "ALIGN_32BYTES", "ALIGN_64BYTES", "ALIGN_128BYTES", "ALIGN_256BYTES", "ALIGN_512BYTES",
               "ALIGN_1024BYTES", "ALIGN_2048BYTES", "ALIGN_4096BYTES", "ALIGN_8192BYTES", "ALIGN_MASK"]

# 官方 datadirectories 前 16 个数据目录名（第 0 项是 has_relocs 字典）
DDIR_NAMES = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "COPYRIGHT",
              "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED"]

MACHINE = {0x8664: "AMD64", 0x14C: "I386", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARMNT",
           0x200: "IA64", 0x0: "UNKNOWN"}

SUBSYS = {1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 5: "OS2_CUI", 7: "POSIX_CUI",
          9: "WINDOWS_CE_GUI", 10: "EFI_APPLICATION", 11: "EFI_BOOT_SERVICE_DRIVER",
          12: "EFI_RUNTIME_DRIVER", 13: "EFI_ROM", 14: "XBOX", 16: "WINDOWS_BOOT_APPLICATION"}

ALLSTR = re.compile(rb"[\x20-\x7f]{5,}")
# 字符串关键词计数：键名必须与 EMBER2024 官方记录 strings.string_counts 一致
STR_PATTERNS = {
    "btc_wallet": re.compile(rb"bc1[a-zA-HJ-NP-Z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
    "cache": re.compile(rb"cache", re.I),
    "connect": re.compile(rb"connect", re.I),
    "cookie": re.compile(rb"cookie", re.I),
    "debug": re.compile(rb"debug", re.I),
    "decode": re.compile(rb"decode", re.I),
    "delete": re.compile(rb"delete", re.I),
    "directory": re.compile(rb"director", re.I),
    "disk": re.compile(rb"disk", re.I),
    "dos_msg": re.compile(rb"cannot be run in DOS mode", re.I),
    "encode": re.compile(rb"encode", re.I),
    "enum": re.compile(rb"enum", re.I),
    "environment": re.compile(rb"environment", re.I),
    "exit": re.compile(rb"exit", re.I),
    "file": re.compile(rb"file", re.I),
    "http://": re.compile(rb"http://", re.I),
    "install": re.compile(rb"install", re.I),
    "internet": re.compile(rb"internet", re.I),
    "ipv4_addr": re.compile(rb"(?:\d{1,3}\.){3}\d{1,3}"),
    "memory": re.compile(rb"memory", re.I),
    "module": re.compile(rb"module", re.I),
    "mutex": re.compile(rb"mutex", re.I),
    "password": re.compile(rb"password", re.I),
    "privilege": re.compile(rb"privilege", re.I),
    "process": re.compile(rb"process", re.I),
    "resource": re.compile(rb"resource", re.I),
    "security": re.compile(rb"security", re.I),
    "service": re.compile(rb"service", re.I),
    "system": re.compile(rb"system", re.I),
    "thread": re.compile(rb"thread", re.I),
    "token": re.compile(rb"token", re.I),
    "url": re.compile(rb"https?://|www\.", re.I),
}


def shannon(counts):
    total = counts.sum()
    if total <= 0:
        return 0.0
    p = counts[counts > 0] / total
    return float(-(p * np.log2(p)).sum())


def byte_entropy_hist(data):
    """EMBER 的 16×16 字节/局部熵联合直方图。"""
    a = np.frombuffer(data, dtype=np.uint8)
    out = np.zeros((16, 16), dtype=np.int32)
    window, step = 2048, 1024
    if a.shape[0] < window:
        if a.shape[0] == 0:
            return out.flatten()
        c = np.bincount(a >> 4, minlength=16)
        p = c.astype(np.float32) / max(a.shape[0], 1)
        wh = np.where(c)[0]
        H = float(np.sum(-p[wh] * np.log2(p[wh])) * 2)
        hb = min(int(H * 2), 15)
        out[hb, :] += c
        return out.flatten()
    n = a.shape[0]
    for i in range(0, n - window + 1, step):
        block = a[i:i + window]
        c = np.bincount(block >> 4, minlength=16)
        p = c.astype(np.float32) / window
        wh = np.where(c)[0]
        H = float(np.sum(-p[wh] * np.log2(p[wh])) * 2)
        hb = min(int(H * 2), 15)
        out[hb, :] += c
    return out.flatten()


def build_record(path):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read(MAX_BYTES)

    rec = {}
    arr = np.frombuffer(data, dtype=np.uint8) if data else np.zeros(1, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    rec["histogram"] = counts.tolist()
    rec["byteentropy"] = byte_entropy_hist(data).tolist()

    is_pe = len(data) > 0x40 and data[:2] == b"MZ"
    rec["general"] = {"size": size, "entropy": shannon(counts), "is_pe": 1 if is_pe else 0,
                      "start_bytes": list(data[:4]) + [0] * (4 - len(data[:4]))}

    # ---- strings ----
    strs = ALLSTR.findall(data)
    if strs:
        lens = [len(s) for s in strs]
        avlen = sum(lens) / len(lens)
        shifted = np.frombuffer(b"".join(strs), dtype=np.uint8) - 0x20
        shifted = shifted[(shifted >= 0) & (shifted < 96)]
        c = np.bincount(shifted, minlength=96)
        csum = int(c.sum())
        p = c.astype(np.float32) / csum if csum else np.zeros(96, dtype=np.float32)
        wh = np.where(c)[0]
        ent = float(np.sum(-p[wh] * np.log2(p[wh]))) if len(wh) else 0.0
    else:
        avlen, c, csum, ent = 0.0, np.zeros(96, dtype=np.int32), 0, 0.0
    rec["strings"] = {
        "numstrings": len(strs), "avlength": avlen, "printabledist": c.tolist(),
        "printables": csum, "entropy": ent,
        "string_counts": {k: len(p.findall(data)) for k, p in STR_PATTERNS.items() if p.search(data)},
    }

    # ---- header ----
    hdr = {
        "coff": {"timestamp": 0, "machine": "", "number_of_sections": 0, "number_of_symbols": 0,
                 "sizeof_optional_header": 0, "pointer_to_symbol_table": 0, "characteristics": []},
        "optional": {"magic": "", "subsystem": "", "dll_characteristics": [], "major_image_version": 0,
                     "minor_image_version": 0, "major_linker_version": 0, "minor_linker_version": 0,
                     "major_operating_system_version": 0, "minor_operating_system_version": 0,
                     "major_subsystem_version": 0, "minor_subsystem_version": 0, "sizeof_code": 0,
                     "sizeof_headers": 0, "sizeof_image": 0, "sizeof_initialized_data": 0,
                     "sizeof_uninitialized_data": 0, "sizeof_stack_reserve": 0, "sizeof_stack_commit": 0,
                     "sizeof_heap_reserve": 0, "sizeof_heap_commit": 0, "address_of_entrypoint": 0,
                     "base_of_code": 0, "base_of_data": 0, "image_base": 0, "section_alignment": 0,
                     "checksum": 0, "number_of_rvas_and_sizes": 0},
        "dos": {},
    }
    sections, overlay, entry_name, dds, rich, autho, imports, exports = [], {}, "", [], [], {}, {}, []

    if is_pe:
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            ])

            fh = pe.FILE_HEADER
            oh = pe.OPTIONAL_HEADER
            hdr["coff"].update({
                "timestamp": int(fh.TimeDateStamp),
                "machine": MACHINE.get(fh.Machine, "UNKNOWN"),
                "number_of_sections": int(fh.NumberOfSections),
                "number_of_symbols": int(fh.NumberOfSymbols),
                "sizeof_optional_header": int(fh.SizeOfOptionalHeader),
                "pointer_to_symbol_table": int(fh.PointerToSymbolTable),
                "characteristics": [n for bit, n in CHAR_COFF if fh.Characteristics & bit],
            })
            magic = int(oh.Magic)  # 官方为整数：0x20B=523(PE32+) / 0x10B=267(PE32)
            hdr["optional"].update({
                "magic": magic,
                "subsystem": SUBSYS.get(int(oh.Subsystem), "UNKNOWN"),
                "dll_characteristics": [n for bit, n in DLL_CHAR if oh.DllCharacteristics & bit],
                "major_image_version": int(oh.MajorImageVersion), "minor_image_version": int(oh.MinorImageVersion),
                "major_linker_version": int(oh.MajorLinkerVersion), "minor_linker_version": int(oh.MinorLinkerVersion),
                "major_operating_system_version": int(oh.MajorOperatingSystemVersion),
                "minor_operating_system_version": int(oh.MinorOperatingSystemVersion),
                "major_subsystem_version": int(oh.MajorSubsystemVersion),
                "minor_subsystem_version": int(oh.MinorSubsystemVersion),
                "sizeof_code": int(oh.SizeOfCode), "sizeof_headers": int(oh.SizeOfHeaders),
                "sizeof_image": int(oh.SizeOfImage), "sizeof_initialized_data": int(oh.SizeOfInitializedData),
                "sizeof_uninitialized_data": int(oh.SizeOfUninitializedData),
                "sizeof_stack_reserve": int(oh.SizeOfStackReserve), "sizeof_stack_commit": int(oh.SizeOfStackCommit),
                "sizeof_heap_reserve": int(oh.SizeOfHeapReserve), "sizeof_heap_commit": int(oh.SizeOfHeapCommit),
                "address_of_entrypoint": int(oh.AddressOfEntryPoint),
                "base_of_code": int(getattr(oh, "BaseOfCode", 0)),
                "base_of_data": int(getattr(oh, "BaseOfData", 0) or 0),
                "image_base": int(getattr(oh, "ImageBase", 0) or 0),
                "section_alignment": int(oh.SectionAlignment), "checksum": int(oh.CheckSum),
                "number_of_rvas_and_sizes": int(oh.NumberOfRvaAndSizes),
            })
            hdr["dos"] = {k: int(getattr(pe.DOS_HEADER, k, 0)) for k in
                          ["e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc",
                           "e_ss", "e_sp", "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid",
                           "e_oeminfo", "e_lfanew"]}

            # sections
            ep = int(oh.AddressOfEntryPoint)
            max_end = 0
            for s in pe.sections:
                name = s.Name.rstrip(b"\x00").decode("latin-1", "ignore").lower()
                props = [n for bit, n in SEC_CHAR if s.Characteristics & bit]
                al = s.Characteristics & 0x00F00000
                if al:
                    props.append(ALIGN_NAMES[min(al >> 20, 15) - 1])
                sections.append({
                    "name": name,
                    "size_ratio": min(s.SizeOfRawData / max(size, 1), 1.0),
                    "vsize_ratio": min(s.Misc_VirtualSize / max(size, 1), 1.0),
                    "entropy": float(s.get_entropy()),
                    "props": props,
                })
                if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, 1):
                    entry_name = name
                max_end = max(max_end, int(s.PointerToRawData) + int(s.SizeOfRawData))
            if not entry_name:
                for s in sections:
                    if "MEM_EXECUTE" in s["props"]:
                        entry_name = s["name"]
                        break

            # overlay
            if 0 < max_end < size:
                ov = data[max_end:]
                ovc = np.bincount(np.frombuffer(ov, dtype=np.uint8), minlength=256)
                overlay = {"size": size - max_end, "size_ratio": (size - max_end) / size,
                           "entropy": shannon(ovc)}

            # data directories
            # 官方布局：第 0 项是 has_relocs 字典，其后 16 项才是 16 个数据目录
            reloc_sz = int(oh.DATA_DIRECTORY[5].Size)
            has_relocs = 1 if reloc_sz > 0 else 0
            has_dyn = 1 if (has_relocs and (oh.DllCharacteristics & 0x0040)) else 0
            dds.append({"has_relocs": has_relocs, "has_dynamic_relocs": has_dyn})
            for di, d in enumerate(oh.DATA_DIRECTORY[:16]):
                dds.append({"name": DDIR_NAMES[di] if di < len(DDIR_NAMES) else "UNKNOWN",
                            "size": int(d.Size), "virtual_address": int(d.VirtualAddress)})

            # rich header
            try:
                rh = pe.RICH_HEADER
                if rh is not None and getattr(rh, "values", None):
                    vals = rh.values
                    rich = [int(v) & 0xFFFFFFFF for v in vals]
            except Exception:
                rich = []

            # authenticode（只看有没有签名目录）
            sec_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            has_sig = 1 if sec_dir.Size > 0 else 0
            autho = {"num_certs": has_sig, "self_signed": 0, "empty_program_name": 0,
                     "no_countersigner": has_sig, "parse_error": 0, "chain_max_depth": 0,
                     "latest_signing_time": 0, "signing_time_diff": 0}

            # imports
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for lib in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = (lib.dll or b"").decode("latin-1", "ignore")
                    funcs = []
                    for imp in lib.imports:
                        if imp.name:
                            funcs.append(imp.name.decode("latin-1", "ignore"))
                        elif imp.ordinal is not None:
                            funcs.append("ordinal" + str(imp.ordinal))
                    imports[dll] = funcs

            # exports
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for sym in getattr(pe.DIRECTORY_ENTRY_EXPORT, "symbols", []):
                    if sym.name:
                        exports.append(sym.name.decode("latin-1", "ignore"))
            pe.close()
        except Exception:
            pass

    rec["header"] = hdr
    rec["section"] = {"entry": entry_name, "sections": sections, "overlay": overlay}
    rec["datadirectories"] = dds
    rec["richheader"] = rich
    rec["authenticode"] = autho
    rec["imports"] = imports
    rec["exports"] = exports
    return rec


def features_of(path):
    return featurize(build_record(path))


if __name__ == "__main__":
    import glob
    tests = sorted(glob.glob("/home/user/thezoo-work/extracted/*/*"))
    tests = [t for t in tests if os.path.isfile(t) and os.path.getsize(t) > 20000][:5]
    for t in tests:
        v = features_of(t)
        print(os.path.basename(t)[:32], v.shape, "nz", int((v != 0).sum()),
              "is_pe", v[512 + 2] if len(v) > 514 else "?", "ent %.2f" % v[513])