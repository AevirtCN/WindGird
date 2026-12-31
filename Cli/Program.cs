using System.Globalization;
using System.Text;
using System.Text.Json;
using WindGird.UI.Models;
using WindGird.UI.Services;
using WindGird.UI.Services.Pe;
using WindGird.UI.Services.Engine;

namespace WindGird.Cli;

internal static class Program
{
    private const double DefaultThreshold = 0.90;

    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.WriteLine("WindGird CLI");
            Console.WriteLine("  scan <file>                 扫描单个文件，输出 JSON 结论");
            Console.WriteLine("  sandbox <file> [--timeout N]  在低完整性行为沙箱中运行并输出 JSON（V1.5.0）");
            Console.WriteLine("  batch <dir|file> [...]      批量扫描目录，输出表格");
            Console.WriteLine("  record <file> [out.json]    导出特征记录 JSON（调试/回归用）");
            Console.WriteLine("  vector <file>               输出 1537 维特征（CSV）");
            Console.WriteLine("  vector-json <record.json>   由记录 JSON 生成特征（与 features.py 对拍用）");
            return 0;
        }

        try
        {
            return args[0].ToLowerInvariant() switch
            {
                "scan" => Scan(args[1]),
                "sandbox" => Sandbox(args.Skip(1).ToArray()),
                "batch" => Batch(args.Skip(1).ToArray()),
                "record" => DumpRecord(args[1], args.Length > 2 ? args[2] : null),
                "vector" => DumpVector(args[1]),
                "vector-json" => VectorFromJson(args[1]),
                _ => Unknown(args[0])
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[error] {ex}");
            return 2;
        }
    }

    private static int Scan(string path)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists)
        {
            Console.Error.WriteLine($"[error] 文件不存在: {path}");
            return 2;
        }

        var scanner = LocalScanner.Instance;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var outcome = scanner.ScanBytes(File.ReadAllBytes(fi.FullName), DefaultThreshold);
        sw.Stop();

        var json = JsonSerializer.Serialize(new
        {
            verdict = outcome.Verdict,
            score = Math.Round(outcome.Score, 6),
            sha256 = outcome.Sha256,
            threshold = outcome.Threshold,
            feature_dim = outcome.FeatureDim,
            elapsed_ms = sw.ElapsedMilliseconds,
            family = outcome.Family,
            family_confidence = outcome.FamilyConfidence,
            file = fi.Name
        }, new JsonSerializerOptions { WriteIndented = true });

        Console.WriteLine(json);
        return 0;
    }

    private static int Sandbox(string[] args)
    {
        if (args.Length == 0 || !File.Exists(args[0]))
        {
            Console.Error.WriteLine("[error] 用法: sandbox <file> [--timeout 秒]（0 或省略为无限制）");
            return 2;
        }
        var path = Path.GetFullPath(args[0]);
        var timeoutSec = 0;
        for (var i = 1; i < args.Length - 1; i++)
        {
            if (args[i] == "--timeout" && int.TryParse(args[i + 1], out var t)) timeoutSec = t <= 0 ? 0 : Math.Clamp(t, 1, 3600);
        }
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var data = File.ReadAllBytes(path);
        var family = WindGird.UI.Services.Security.VirusFamilyModel.Classify(
            data, ApiStringAnalyzer.Analyze(data), EntropyAnalyzer.Analyze(data));
        using var cts = new CancellationTokenSource();
        if (timeoutSec > 0) cts.CancelAfter(TimeSpan.FromSeconds(timeoutSec + 15));
        var result = WindGird.UI.Services.Engine.SandboxService.RunOnDiskFile(path, Path.GetFileName(path), timeoutSec * 1000, cts.Token);
        var json = JsonSerializer.Serialize(new
        {
            file = Path.GetFileName(path),
            path,
            verdict = result.Verdict,
            score = result.Score,
            method = result.Method,
            executed = result.Executed,
            summary = result.Summary,
            reasons = result.Reasons,
            family = family.Recognized ? family.Family : string.Empty,
            family_confidence = family.Recognized ? family.Confidence : 0,
            family_detail = family.Detail,
            elapsed_ms = sw.ElapsedMilliseconds
        }, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        Console.WriteLine(json);
        return result.Verdict == "malicious" ? 3 : result.Verdict == "suspicious" ? 4 : 0;
    }

    private static int Batch(string[] targets)
    {
        var files = new List<string>();
        foreach (var t in targets)
        {
            if (Directory.Exists(t))
            {
                files.AddRange(Directory.EnumerateFiles(t, "*.*", SearchOption.TopDirectoryOnly));
            }
            else if (File.Exists(t))
            {
                files.Add(t);
            }
        }

        var scanner = LocalScanner.Instance;
        scanner.EnsureLoaded();

        foreach (var f in files)
        {
            try
            {
                var outcome = scanner.ScanBytes(File.ReadAllBytes(f), DefaultThreshold);
                var mark = outcome.IsMalicious ? "MALICIOUS" : "clean    ";
                Console.WriteLine($"{mark}  {outcome.Score:0.000000}  {new FileInfo(f).Length,12}  {Path.GetFileName(f)}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"SKIP       -           -  {Path.GetFileName(f)}  ({ex.GetType().Name})");
            }
        }

        return 0;
    }

    private static int DumpRecord(string path, string? outPath)
    {
        var data = File.ReadAllBytes(path);
        var record = PeExtractor.Extract(data);
        var json = JsonSerializer.Serialize(record, PeRecordJson.Options);

        if (outPath is null)
        {
            Console.WriteLine(json);
        }
        else
        {
            File.WriteAllText(outPath, json, new UTF8Encoding(false));
            Console.WriteLine($"written {outPath} ({json.Length} chars)");
        }

        return 0;
    }

    private static int DumpVector(string path)
    {
        var data = File.ReadAllBytes(path);
        var vector = FeatureVectorizer.Featurize(PeExtractor.Extract(data));
        Console.WriteLine(ToCsv(vector));
        return 0;
    }

    private static int VectorFromJson(string path)
    {
        var json = File.ReadAllText(path);
        var record = JsonSerializer.Deserialize<PeRecord>(json, PeRecordJson.Options)
                     ?? throw new InvalidOperationException("记录解析失败");
        var vector = FeatureVectorizer.Featurize(record);
        Console.WriteLine(ToCsv(vector));
        return 0;
    }

    private static string ToCsv(float[] v)
    {
        var sb = new StringBuilder(v.Length * 10);
        for (var i = 0; i < v.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }

            sb.Append(v[i].ToString("R", CultureInfo.InvariantCulture));
        }

        return sb.ToString();
    }

    private static int Unknown(string cmd)
    {
        Console.Error.WriteLine($"[error] 未知命令: {cmd}");
        return 1;
    }
}