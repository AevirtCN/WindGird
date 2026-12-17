using System.Text.Json.Serialization;

namespace WindGird.UI.Models;

/// <summary>
/// 一条完整的 PE 特征记录。字段名通过 JsonPropertyName 与训练侧 JSONL 严格对齐，
/// 这样既能被 C# 向量化器消费，也能直接喂给 training/features.py 做交叉验证。
/// </summary>
public sealed class PeRecord
{
    [JsonPropertyName("sha256")] public string Sha256 { get; set; } = string.Empty;
    [JsonPropertyName("histogram")] public int[] Histogram { get; set; } = new int[256];
    [JsonPropertyName("byteentropy")] public int[] ByteEntropy { get; set; } = new int[256];
    [JsonPropertyName("general")] public GeneralInfo General { get; set; } = new();
    [JsonPropertyName("strings")] public StringsInfo Strings { get; set; } = new();
    [JsonPropertyName("header")] public HeaderInfo Header { get; set; } = new();
    [JsonPropertyName("section")] public SectionRoot Section { get; set; } = new();
    [JsonPropertyName("imports")] public Dictionary<string, List<string>> Imports { get; set; } = [];
    [JsonPropertyName("exports")] public List<string> Exports { get; set; } = [];
    [JsonPropertyName("datadirectories")] public List<DataDirInfo> DataDirectories { get; set; } = [];
    [JsonPropertyName("richheader")] public List<int> RichHeader { get; set; } = [];
    [JsonPropertyName("authenticode")] public AuthenticodeInfo Authenticode { get; set; } = new();
}

public sealed class GeneralInfo
{
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("entropy")] public double Entropy { get; set; }
    [JsonPropertyName("is_pe")] public int IsPe { get; set; }
    [JsonPropertyName("start_bytes")] public int[] StartBytes { get; set; } = new int[4];
}

public sealed class StringsInfo
{
    [JsonPropertyName("numstrings")] public int NumStrings { get; set; }
    [JsonPropertyName("avlength")] public double AvLength { get; set; }
    [JsonPropertyName("printabledist")] public int[] PrintableDist { get; set; } = new int[96];
    [JsonPropertyName("printables")] public int Printables { get; set; }
    [JsonPropertyName("entropy")] public double Entropy { get; set; }
    [JsonPropertyName("string_counts")] public Dictionary<string, int> StringCounts { get; set; } = [];
}

public sealed class HeaderInfo
{
    [JsonPropertyName("coff")] public CoffInfo Coff { get; set; } = new();
    [JsonPropertyName("optional")] public OptionalInfo Optional { get; set; } = new();
    [JsonPropertyName("dos")] public DosInfo Dos { get; set; } = new();
}

public sealed class CoffInfo
{
    [JsonPropertyName("timestamp")] public long Timestamp { get; set; }
    [JsonPropertyName("machine")] public string Machine { get; set; } = string.Empty;
    [JsonPropertyName("number_of_sections")] public int NumberOfSections { get; set; }
    [JsonPropertyName("number_of_symbols")] public int NumberOfSymbols { get; set; }
    [JsonPropertyName("sizeof_optional_header")] public int SizeOfOptionalHeader { get; set; }
    [JsonPropertyName("pointer_to_symbol_table")] public long PointerToSymbolTable { get; set; }
    [JsonPropertyName("characteristics")] public List<string> Characteristics { get; set; } = [];
}

public sealed class OptionalInfo
{
    [JsonPropertyName("magic")] public int Magic { get; set; }
    [JsonPropertyName("major_image_version")] public int MajorImageVersion { get; set; }
    [JsonPropertyName("minor_image_version")] public int MinorImageVersion { get; set; }
    [JsonPropertyName("major_linker_version")] public int MajorLinkerVersion { get; set; }
    [JsonPropertyName("minor_linker_version")] public int MinorLinkerVersion { get; set; }
    [JsonPropertyName("major_operating_system_version")] public int MajorOperatingSystemVersion { get; set; }
    [JsonPropertyName("minor_operating_system_version")] public int MinorOperatingSystemVersion { get; set; }
    [JsonPropertyName("major_subsystem_version")] public int MajorSubsystemVersion { get; set; }
    [JsonPropertyName("minor_subsystem_version")] public int MinorSubsystemVersion { get; set; }
    [JsonPropertyName("sizeof_code")] public long SizeOfCode { get; set; }
    [JsonPropertyName("sizeof_headers")] public long SizeOfHeaders { get; set; }
    [JsonPropertyName("sizeof_image")] public long SizeOfImage { get; set; }
    [JsonPropertyName("sizeof_initialized_data")] public long SizeOfInitializedData { get; set; }
    [JsonPropertyName("sizeof_uninitialized_data")] public long SizeOfUninitializedData { get; set; }
    [JsonPropertyName("sizeof_stack_reserve")] public long SizeOfStackReserve { get; set; }
    [JsonPropertyName("sizeof_stack_commit")] public long SizeOfStackCommit { get; set; }
    [JsonPropertyName("sizeof_heap_reserve")] public long SizeOfHeapReserve { get; set; }
    [JsonPropertyName("sizeof_heap_commit")] public long SizeOfHeapCommit { get; set; }
    [JsonPropertyName("address_of_entrypoint")] public long AddressOfEntryPoint { get; set; }
    [JsonPropertyName("base_of_code")] public long BaseOfCode { get; set; }
    [JsonPropertyName("base_of_data")] public long BaseOfData { get; set; }
    [JsonPropertyName("image_base")] public long ImageBase { get; set; }
    [JsonPropertyName("section_alignment")] public long SectionAlignment { get; set; }
    [JsonPropertyName("checksum")] public long Checksum { get; set; }
    [JsonPropertyName("number_of_rvas_and_sizes")] public int NumberOfRvasAndSizes { get; set; }
    [JsonPropertyName("subsystem")] public string Subsystem { get; set; } = string.Empty;
    [JsonPropertyName("dll_characteristics")] public List<string> DllCharacteristics { get; set; } = [];
}

public sealed class DosInfo
{
    [JsonPropertyName("e_magic")] public int EMagic { get; set; }
    [JsonPropertyName("e_cblp")] public int ECblp { get; set; }
    [JsonPropertyName("e_cp")] public int ECp { get; set; }
    [JsonPropertyName("e_crlc")] public int ECrlc { get; set; }
    [JsonPropertyName("e_cparhdr")] public int ECparhdr { get; set; }
    [JsonPropertyName("e_minalloc")] public int EMinalloc { get; set; }
    [JsonPropertyName("e_maxalloc")] public int EMaxalloc { get; set; }
    [JsonPropertyName("e_ss")] public int ESs { get; set; }
    [JsonPropertyName("e_sp")] public int ESp { get; set; }
    [JsonPropertyName("e_csum")] public int ECsum { get; set; }
    [JsonPropertyName("e_ip")] public int EIp { get; set; }
    [JsonPropertyName("e_cs")] public int ECs { get; set; }
    [JsonPropertyName("e_lfarlc")] public int ELfarlc { get; set; }
    [JsonPropertyName("e_ovno")] public int EOvno { get; set; }
    [JsonPropertyName("e_oemid")] public int EOemid { get; set; }
    [JsonPropertyName("e_oeminfo")] public int EOeminfo { get; set; }
    [JsonPropertyName("e_lfanew")] public int ELfanew { get; set; }
}

public sealed class SectionRoot
{
    [JsonPropertyName("entry")] public string Entry { get; set; } = string.Empty;
    [JsonPropertyName("sections")] public List<SectionItem> Sections { get; set; } = [];
    [JsonPropertyName("overlay")] public OverlayInfo Overlay { get; set; } = new();
}

public sealed class SectionItem
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("size_ratio")] public double SizeRatio { get; set; }
    [JsonPropertyName("vsize_ratio")] public double VsizeRatio { get; set; }
    [JsonPropertyName("entropy")] public double Entropy { get; set; }
    [JsonPropertyName("props")] public List<string> Props { get; set; } = [];
}

public sealed class OverlayInfo
{
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("size_ratio")] public double SizeRatio { get; set; }
    [JsonPropertyName("entropy")] public double Entropy { get; set; }
}

public sealed class DataDirInfo
{
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("has_relocs")] public int HasRelocs { get; set; }
    [JsonPropertyName("has_dynamic_relocs")] public int HasDynamicRelocs { get; set; }
}

public sealed class AuthenticodeInfo
{
    [JsonPropertyName("num_certs")] public int NumCerts { get; set; }
    [JsonPropertyName("self_signed")] public int SelfSigned { get; set; }
    [JsonPropertyName("empty_program_name")] public int EmptyProgramName { get; set; }
    [JsonPropertyName("no_countersigner")] public int NoCounterSigner { get; set; }
    [JsonPropertyName("parse_error")] public int ParseError { get; set; }
    [JsonPropertyName("chain_max_depth")] public int ChainMaxDepth { get; set; }
    [JsonPropertyName("latest_signing_time")] public double LatestSigningTime { get; set; }
    [JsonPropertyName("signing_time_diff")] public double SigningTimeDiff { get; set; }
}

public static class PeRecordJson
{
    public static readonly System.Text.Json.JsonSerializerOptions Options = new()
    {
        WriteIndented = false
    };
}