using System.IO;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using WindGird.UI.Models;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.MindUp;
using WindGird.UI.Services.Pe;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Services;

/// <summary>进程内的扫描器：PE 特征提取 + ONNX Runtime 推理。不再依赖任何外部服务。</summary>
public sealed class LocalScanner : IDisposable
{
    public const string ModelFileName = "availtr_v3.3_speedy.onnx";

    /// <summary>
    /// 允许用环境变量临时换模型（回归对比 V3.1 / V3.2 用），不影响发布产物。
    /// 指向一个 .onnx 绝对路径即生效。
    /// </summary>
    private static string? ModelOverride
    {
        get
        {
            var v = Environment.GetEnvironmentVariable("WINDGIRD_MODEL");
            return string.IsNullOrWhiteSpace(v) ? null : v;
        }
    }

    private static readonly Lazy<LocalScanner> Shared = new(() => new LocalScanner());

    static LocalScanner()
    {
        // Windows 自带 System32\onnxruntime.dll（Windows ML 的旧版本），
        // 默认 DLL 搜索顺序会先命中它，导致 OrtGetApiBase 入口点找不到。
        // 这里显式按完整路径预加载 NuGet 包里的原生库，把它顶到已加载模块列表最前。
        try
        {
            foreach (var candidate in new[]
                     {
                         Path.Combine(AppContext.BaseDirectory, "runtimes", "win-x64", "native", "onnxruntime.dll"),
                         Path.Combine(AppContext.BaseDirectory, "onnxruntime.dll")
                     })
            {
                if (File.Exists(candidate))
                {
                    System.Runtime.InteropServices.NativeLibrary.Load(candidate);
                    break;
                }
            }
        }
        catch
        {
            // 预加载失败就交给默认解析，错误会在 EnsureLoaded 时以更明确的方式抛出
        }
    }

    private readonly object _gate = new();
    private InferenceSession? _session;
    private string _modelPath = string.Empty;
    private string _modelFileName = ModelCatalog.Default.FileName;
    private int _threads = Math.Max(1, Environment.ProcessorCount / 2);
    private readonly List<InferenceSession> _retired = [];

    public static LocalScanner Instance => Shared.Value;

    public bool IsLoaded
    {
        get
        {
            lock (_gate)
            {
                return _session is not null;
            }
        }
    }

    public string ModelPath
    {
        get
        {
            lock (_gate)
            {
                return _modelPath;
            }
        }
    }

    /// <summary>当前已加载的模型文件名（如 availtr_v3.3_speedy.onnx）。</summary>
    public string ActiveModelFileName
    {
        get
        {
            lock (_gate)
            {
                return _modelFileName;
            }
        }
    }

    public int ActiveThreads
    {
        get
        {
            lock (_gate)
            {
                return _threads;
            }
        }
    }

    /// <summary>预热默认模型，避免第一次扫描时才加载。</summary>
    public void EnsureLoaded()
    {
        var strength = ModelCatalog.GetStrength(InferenceStrength.Balanced);
        EnsureLoaded(ModelCatalog.Default.FileName, strength.Workers);
    }

    /// <summary>按需加载指定模型与线程数；模型或线程数变化时会重建推理会话。</summary>
    public void EnsureLoaded(string modelFileName, int intraThreads)
    {
        intraThreads = Math.Max(1, intraThreads);

        lock (_gate)
        {
            if (_session is not null &&
                string.Equals(_modelFileName, modelFileName, StringComparison.OrdinalIgnoreCase) &&
                _threads == intraThreads)
            {
                return;
            }

            var path = ResolveModelPath(modelFileName);
            if (path is null)
            {
                throw new FileNotFoundException(
                    $"未找到模型文件 {modelFileName}。请把它放到程序目录的 Assets 文件夹，或保留在 training\\checkpoints 下。");
            }

            var options = new SessionOptions
            {
                GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
                InterOpNumThreads = 1,
                IntraOpNumThreads = intraThreads
            };

            var fresh = new InferenceSession(path, options);
            if (_session is not null)
            {
                // 不在切换时立刻 Dispose：可能还有线程正抱着旧会话推理，统一留到进程退出再释放
                _retired.Add(_session);
            }

            _session = fresh;
            _modelPath = path;
            _modelFileName = modelFileName;
            _threads = intraThreads;
        }
    }

    /// <summary>切换模型与推理线程数（扫描开始前调用）。</summary>
    public void Configure(string modelFileName, int intraThreads) => EnsureLoaded(modelFileName, intraThreads);

    public static string? ResolveModelPath() => ResolveModelPath(ModelCatalog.Default.FileName);

    public static string? ResolveModelPath(string modelFileName)
    {
        var overridePath = ModelOverride;
        if (overridePath is not null)
        {
            if (File.Exists(overridePath))
            {
                return overridePath;
            }

            throw new FileNotFoundException($"WINDGIRD_MODEL 指向的模型不存在：{overridePath}");
        }

        var candidates = new List<string>
        {
            Path.Combine(AppContext.BaseDirectory, "Assets", modelFileName),
            Path.Combine(AppContext.BaseDirectory, modelFileName)
        };

        // 开发期：从输出目录往上找 training\checkpoints
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 6 && dir is not null; i++)
        {
            candidates.Add(Path.Combine(dir.FullName, "training", "checkpoints", modelFileName));
            dir = dir.Parent;
        }

        return candidates.FirstOrDefault(File.Exists);
    }

    public async Task<ScanOutcome> ScanFileAsync(string path, double threshold, CancellationToken ct = default)
    {
        // 发布者签名信任：这是密码学校验（WinVerifyTrust 验签名 + 比对钉死的证书指纹），
        // 不是按路径放行。改一个字节签名就失效，别人拿自己的证书签也不认。
        var settings = AppSettings.Current;
        if (settings.TrustSignedPublisher &&
            AuthenticodeTrust.IsTrustedPublisher(path, settings.TrustedPublisherThumbprint, out var signer))
        {
            return new ScanOutcome
            {
                Verdict = "trusted",
                Score = 0,
                Sha256 = AuthenticodeTrust.ComputeSha256(path),
                Threshold = threshold,
                FeatureDim = 0,
                Note = $"该文件由受信任发布者签名（{signer}），已跳过模型判定。"
            };
        }

        var data = await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
        return ScanBytes(data, threshold, ct);
    }

    public ScanOutcome ScanBytes(byte[] data, double threshold, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!PeExtractor.IsPe(data))
        {
            throw new NotPeFileException();
        }

        var record = PeExtractor.Extract(data);
        var vector = FeatureVectorizer.Featurize(record);

        var score = Infer(vector);
        ct.ThrowIfCancellationRequested();

        // MindUp 机器自主学习：按用户反馈微调判定阈值（1 档观察不干预）。
        var effectiveThreshold = MindUpService.Instance.AdjustThreshold(threshold);
        var verdict = score >= effectiveThreshold ? "malicious" : "clean";
        try
        {
            MindUpService.Instance.ObserveScan(ActiveModelFileName, score, verdict);
        }
        catch { }
        var family = string.Empty;
        var familyConfidence = 0;
        if (verdict == "malicious")
        {
            // V1.5.0 OneSync：家族判定是静默补充证据，不改变模型 verdict，也不额外访问网络。
            try
            {
                var familyResult = VirusFamilyModel.Classify(data, ApiStringAnalyzer.Analyze(data), EntropyAnalyzer.Analyze(data));
                if (familyResult.Recognized)
                {
                    family = familyResult.Family;
                    familyConfidence = familyResult.Confidence;
                }
            }
            catch { }
        }

        return new ScanOutcome
        {
            Verdict = verdict,
            Score = score,
            Sha256 = record.Sha256,
            Threshold = effectiveThreshold,
            FeatureDim = vector.Length,
            Family = family,
            FamilyConfidence = familyConfidence
        };
    }

    public float[] BuildVector(byte[] data) => FeatureVectorizer.Featurize(PeExtractor.Extract(data));

    private float Infer(float[] features)
    {
        InferenceSession session;
        lock (_gate)
        {
            if (_session is null)
            {
                EnsureLoaded();
            }

            session = _session!;
        }

        var tensor = new DenseTensor<float>(features, [1, features.Length]);
        var inputs = new List<NamedOnnxValue>
        {
            NamedOnnxValue.CreateFromTensor("features", tensor)
        };

        using var results = session.Run(inputs);
        var output = results.First(r => r.Name == "score" || r.Name.Length == 0);
        var value = output.AsTensor<float>().ToArray()[0];

        return float.IsNaN(value) ? 0f : Math.Clamp(value, 0f, 1f);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _session?.Dispose();
            _session = null;
            foreach (var old in _retired)
            {
                old.Dispose();
            }

            _retired.Clear();
        }
    }
}

