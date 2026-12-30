using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using Microsoft.Win32;
using WindGird.UI.Services;

namespace WindGird.UI.Services.OneSync;

/// <summary>
/// V1.5.0 OneSync 私有虚拟显存补充池（默认关闭，仅在用户开启且显存接近溢出时启用）。
///
/// 说明：本方案不修改显卡驱动、不向系统虚报显存容量；它占用一部分空闲内存建立本机共享内存池，
/// 当独显专用显存占用达到预算 85% 时，把 WindGird 自己的模型分段镜像进内存池，
/// 让模型加载/推理在显存不足时优先从内存池取数据，减少显存与磁盘之间的换入换出。
/// 该池只服务 WindGird 自己的 OneSync 组件，不保证加速任意第三方程序。
/// </summary>
public sealed class VirtualVramService
{
    private static readonly Lazy<VirtualVramService> Shared = new(() => new VirtualVramService());
    public static VirtualVramService Instance => Shared.Value;

    private const long PoolBytes = 256L * 1024 * 1024;
    private const double PressureRatio = 0.85;

    private CancellationTokenSource? _cts;
    private Task? _loop;
    private MemoryMappedFile? _mmf;
    private MemoryMappedViewAccessor? _view;
    private volatile bool _pressure;
    private long _poolStagedBytes;
    private long _lastUsageMb;
    private long _lastBudgetMb;
    private DateTime _lastPressureUtc = DateTime.MinValue;
    private string _status = "未开启（在设置中开启：仅显存紧张时启用内存补给池）";

    public bool IsRunning => _loop is not null;
    public bool Pressure => _pressure;
    public long StagedModelBytes => Interlocked.Read(ref _poolStagedBytes);
    public string StatusText => _status;

    public void Start()
    {
        if (!AppSettings.Current.VirtualVramEnabled)
        {
            _status = "未开启（在设置中开启：仅显存紧张时启用内存补给池）";
            return;
        }
        if (IsRunning) return;
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => LoopAsync(_cts.Token));
        AuditLog.Write("onesync", "vram-pool-start", true, "enabled=1 pressure=85% pool=256MB");
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        _cts?.Dispose();
        _cts = null;
        _loop = null;
        ReleasePool();
        _status = "已停止";
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!AppSettings.Current.VirtualVramEnabled)
                {
                    ReleasePool();
                    _pressure = false;
                    _status = "已关闭（用户未开启）";
                    await Task.Delay(3000, ct).ConfigureAwait(false);
                    continue;
                }

                var (usageMb, budgetMb) = ReadGpuMemory();
                _lastUsageMb = usageMb;
                _lastBudgetMb = budgetMb;
                var ratio = budgetMb > 0 ? (double)usageMb / budgetMb : 0;
                var nearLimit = budgetMb > 0 && ratio >= PressureRatio;
                if (nearLimit) _lastPressureUtc = DateTime.UtcNow;

                if (nearLimit && !_pressure)
                {
                    _pressure = true;
                    EnsurePool();
                    StageCurrentModel();
                    AuditLog.Write("onesync", "vram-pressure", true,
                        $"dedicated={usageMb}MB budget={budgetMb}MB ratio={ratio:0.00} staged={StagedModelBytes / (1024 * 1024)}MB");
                }
                else if (_pressure && DateTime.UtcNow - _lastPressureUtc > TimeSpan.FromSeconds(30))
                {
                    _pressure = false;
                    ReleasePool();
                    AuditLog.Write("onesync", "vram-pressure-relieved", true, $"dedicated={usageMb}MB budget={budgetMb}MB");
                }

                _status = budgetMb > 0
                    ? (_pressure
                        ? $"显存补给中 · 专用显存 {usageMb} / {budgetMb} MB（{ratio * 100:0}%）· 内存池已载入模型 {StagedModelBytes / (1024 * 1024)} MB"
                        : $"待命 · 专用显存 {usageMb} / {budgetMb} MB（{ratio * 100:0}%），达到 85% 时自动启用内存补给池")
                    : "待命 · 未读取到独立显卡显存预算（集成显卡/驱动不支持性能计数器），有可用内存时仍可手动启用模型内存镜像";

                await Task.Delay(2500, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                _status = "显存监测异常：" + ex.Message;
                try { await Task.Delay(5000, ct).ConfigureAwait(false); } catch { return; }
            }
        }
    }

    private void EnsurePool()
    {
        if (_mmf is not null) return;
        try
        {
            _mmf = MemoryMappedFile.CreateOrOpen(@"Local\WindGirdOneSyncVRamPool", PoolBytes, MemoryMappedFileAccess.ReadWrite);
            _view = _mmf.CreateViewAccessor(0, PoolBytes, MemoryMappedFileAccess.ReadWrite);
        }
        catch
        {
            ReleasePool();
        }
    }

    private void StageCurrentModel()
    {
        try
        {
            if (_view is null) return;
            var modelPath = LocalScanner.Instance.ModelPath;
            if (string.IsNullOrEmpty(modelPath)) modelPath = LocalScanner.ResolveModelPath() ?? string.Empty;
            if (!File.Exists(modelPath))
            {
                _poolStagedBytes = 0;
                return;
            }
            var length = (int)Math.Min(new FileInfo(modelPath).Length, PoolBytes);
            var buffer = new byte[Math.Min(length, 8 * 1024 * 1024)];
            using var fs = File.OpenRead(modelPath);
            var offset = 0;
            while (offset < length)
            {
                var read = fs.Read(buffer, 0, Math.Min(buffer.Length, length - offset));
                if (read <= 0) break;
                _view.WriteArray(offset, buffer, 0, read);
                offset += read;
            }
            _view.Flush();
            _poolStagedBytes = offset;
        }
        catch { _poolStagedBytes = 0; }
    }

    private void ReleasePool()
    {
        try { _view?.Dispose(); } catch { }
        try { _mmf?.Dispose(); } catch { }
        _view = null;
        _mmf = null;
        _poolStagedBytes = 0;
    }

    /// <summary>读取 GPU 专用显存使用量与总预算（MB）；读不到时返回 (0,0)，不影响主流程。</summary>
    private static (long usageMb, long budgetMb) ReadGpuMemory()
    {
        long usageBytes = 0;
        try
        {
            if (PerformanceCounterCategory.Exists("GPU Adapter Memory"))
            {
                var cat = new PerformanceCounterCategory("GPU Adapter Memory");
                foreach (var inst in cat.GetInstanceNames())
                {
                    try
                    {
                        using var pc = new PerformanceCounter("GPU Adapter Memory", "Dedicated Usage", inst, true);
                        var v = pc.NextValue();
                        if (v > 0) usageBytes += (long)v;
                    }
                    catch { }
                }
            }
        }
        catch { }

        long budgetBytes = 0;
        try
        {
            using var cls = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000");
            if (cls?.GetValue("HardwareInformation.qwMemorySize") is long qw && qw > 0)
            {
                budgetBytes = qw;
            }
            else if (cls?.GetValue("HardwareInformation.MemorySize") is byte[] raw && raw.Length >= 4)
            {
                budgetBytes = BitConverter.ToUInt32(raw, 0);
            }
        }
        catch { }

        // 有些驱动不写 qwMemorySize，退化用当前使用量估算预算（按 90% 占用反推一个保守值），仅用于判断趋势。
        if (budgetBytes <= 0 && usageBytes > 0) budgetBytes = Math.Max(usageBytes, 512L * 1024 * 1024);
        return (usageBytes / (1024 * 1024), budgetBytes / (1024 * 1024));
    }
}
