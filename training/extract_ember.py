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

CHAR_COFF = ["RELOCS_STRIPPED", "EXECUTABLE_IMAGE", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED",
             "AGGRESSIVE_WS_TRIM", "LARGE_ADDRESS_AWARE", "BYTES_REVERSED_LO", "32BIT_MACHINE",
             "DEBUG_STRIPPED", "REMOVABLE_RUN_FROM_SWAP", "NET_RUN_FROM_SWAP", "SYSTEM",
             "DLL", "UP_SYSTEM_ONLY", "BYTES_REVERSED_HI"]

DLL_CHAR = ["HIGH_ENTROPY_VA", "DYNAMIC_BASE", "FORCE_INTEGRITY", "NX_COMPAT", "NO_ISOLATION",
            "NO_SEH", "NO_BIND", "APPCONTAINER", "WDM_DRIVER", "GUARD_CF", "TERMINAL_SERVER_AWARE"]

SEC_CHAR = [(0x00000020, "MEM_CNT_CODE"), (0x00000040, "MEM_CNT_INITIALIZED_DATA"),
            (0x00000080, "MEM_CNT_UNINITIALIZED_DATA"), (0x00000200, "MEM_LNK_INFO"),
            (0x00000800, "MEM_LNK_REMOVE"), (0x00001000, "MEM_LNK_COMDAT"),
            (0x00008000, "MEM_GPREL"), (0x00020000, "MEM_MEM16BIT"), (0x00040000, "MEM_LOCKED"),
            (0x00080000, "MEM_PRELOAD"), (0x01000000, "MEM_LNK_NRELOC_OVFL"),
            (0x02000000, "MEM_DISCARDABLE"), (0x04000000, "MEM_NOT_CACHED"),
            (0x08000000, "MEM_NOT_PAGED"), (0x10000000, "MEM_SHARED"),
            (0x20000000, "MEM_EXECUTE"), (0x40000000, "MEM_READ"), (0x80000000, "MEM_WRITE")]

MACHINE = {0x8664: "AMD64", 0x14C: "I386", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARMNT",
           0x200: "IA64", 0x0: "UNKNOWN"}

SUBSYS = {1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 5: "OS2_CUI", 7: "POSIX_CUI",
          9: "WINDOWS_CE_GUI", 10: "EFI_APPLICATION", 11: "EFI_BOOT_SERVICE_DRIVER",
          12: "EFI_RUNTIME_DRIVER", 13: "EFI_ROM", 14: "XBOX", 16: "WINDOWS_BOOT_APPLICATION"}

ALLSTR = re.compile(rb"[\x20-\x7f]{5,}")
STR_PATTERNS = {
    "url": re.compile(rb"https?://", re.I),
    "path": re.compile(rb"[a-z]:\\\\", re.I),
    "registry": re.compile(rb"HKEY_"),
    "mz": re.compile(rb"MZ"),
    "dll": re.compile(rb"\.dll", re.I),
    "exe": re.compile(rb"\.exe", re.I),
    "cmd": re.compile(rb"cmd\.exe", re.I),
    "powershell": re.compile(rb"powershell", re.I),
    "temp": re.compile(rb"%temp%|\\temp\\", re.I),
    "appdata": re.compile(rb"appdata", re.I),
    "base64": re.compile(rb"base64", re.I),
    "socket": re.compile(rb"WSAStartup|socket|connect", re.I),
    "crypto": re.compile(rb"CryptEncrypt|CryptDecrypt|Rijndael|AES", re.I),
    "inject": re.compile(rb"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread", re.I),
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
                "characteristics": [name for i, name in enumerate(CHAR_COFF) if fh.Characteristics & (1 << i)],
            })
            magic = "PE32_PLUS" if oh.Magic == 0x20B else "PE32"
            hdr["optional"].update({
                "magic": magic,
                "subsystem": SUBSYS.get(int(oh.Subsystem), "UNKNOWN"),
                "dll_characteristics": [n for i, n in enumerate(DLL_CHAR) if oh.DllCharacteristics & (1 << i)],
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
                name = s.Name.rstrip(b"\x00").decode("latin-1", "ignore")
                props = [n for bit, n in SEC_CHAR if s.Characteristics & bit]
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
            for d in oh.DATA_DIRECTORY[:16]:
                dds.append({"size": int(d.Size), "has_relocs": 0, "has_dynamic_relocs": 0})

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