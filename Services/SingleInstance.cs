using System.IO.Pipes;

namespace WindGird.UI.Services;

/// <summary>
/// 单实例 + 请求转发。
/// 为什么必须有：右键菜单 / 双击 exe 再启动一次时，第二个进程会再建一份托盘图标、
/// 再挂一套实时防护目录监听，两套同时跑会互相抢文件句柄，托盘里也会出现两个图标。
/// 这里的做法是命名互斥体 + 命名管道：第一个实例持锁并开管道服务，
/// 后来的实例把“要扫什么”或“把窗口叫出来”写过去，然后自己退出。
/// </summary>
internal static class SingleInstance
{
    private const string MutexName = @"Local\WindGird.Plus.Single";
    private const string PipeName = "WindGird.Plus.Request";

    private static Mutex? _mutex;

    /// <summary>
    /// 尝试成为唯一实例。
    /// 返回 false 表示已经有实例在跑（请求已转发给它），本进程应当立刻退出。
    /// </summary>
    /// <param name="startupScan">启动时要扫的路径，可为空。</param>
    public static bool TryAcquire(string? startupScan, string? startupNavigate = null, string? startupSandbox = null)
    {
        var mutex = new Mutex(true, MutexName, out var createdNew);
        if (!createdNew)
        {
            mutex.Dispose();
            var payload = !string.IsNullOrWhiteSpace(startupNavigate)
                ? "navigate|" + startupNavigate
                : !string.IsNullOrWhiteSpace(startupSandbox)
                    ? "sandbox|" + startupSandbox
                    : string.IsNullOrWhiteSpace(startupScan) ? "show" : "scan|" + startupScan;
            Forward(payload);
            return false;
        }

        _mutex = mutex;
        StartServer();
        return true;
    }

    /// <summary>把请求写给已经在跑的实例。对方没起好 / 管道满了都只是静默失败。</summary>
    private static void Forward(string payload)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
            client.Connect(1500);
            using var writer = new StreamWriter(client) { AutoFlush = true };
            writer.WriteLine(payload);
            AuditLog.Write("single", "forward", true, payload.StartsWith("scan|", StringComparison.Ordinal) ? "scan" : payload);
        }
        catch (Exception ex)
        {
            // 对方刚好在退出、管道不存在：这次请求就丢了，用户再点一次即可
            AuditLog.Write("single", "forward", false, ex.GetType().Name);
        }
    }

    /// <summary>常驻管道服务：来一条请求处理一条，处理失败就等一秒重来，不退出循环。</summary>
    private static void StartServer()
    {
        _ = Task.Run(async () =>
        {
            while (true)
            {
                try
                {
                    await using var server = new NamedPipeServerStream(
                        PipeName, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

                    await server.WaitForConnectionAsync().ConfigureAwait(false);

                    using var reader = new StreamReader(server);
                    var line = await reader.ReadLineAsync().ConfigureAwait(false);
                    if (!string.IsNullOrWhiteSpace(line))
                    {
                        Dispatch(line);
                    }
                }
                catch
                {
                    // 端口被占用 / 客户端半途断开：歇一下继续服务
                    await Task.Delay(500).ConfigureAwait(false);
                }
            }
        });
    }

    /// <summary>把请求搬到 UI 线程去执行（管道回调在线程池上）。</summary>
    private static void Dispatch(string line)
    {
        var window = App.MainWindow;
        if (window is null)
        {
            return;
        }

        window.DispatcherQueue.TryEnqueue(async () =>
        {
            try
            {
                window.RestoreFromTray();

                if (line.StartsWith("navigate|", StringComparison.Ordinal))
                {
                    var tag = line[9..].Trim();
                    if (tag.Length > 0)
                    {
                        AuditLog.Write("single", "dispatch-navigate", true, tag);
                        window.NavigateTo(tag);
                    }
                }
                else if (line.StartsWith("sandbox|", StringComparison.Ordinal))
                {
                    var path = line[8..].Trim();
                    if (path.Length > 0)
                    {
                        AuditLog.Write("single", "dispatch-sandbox", true, path);
                        await window.NavigateToSandboxAsync(path);
                    }
                }
                else if (line.StartsWith("scan|", StringComparison.Ordinal))
                {
                    var path = line[5..].Trim();
                    if (path.Length > 0)
                    {
                        AuditLog.Write("single", "dispatch-scan", true, path);
                        await window.NavigateToScanAsync(path);
                    }
                }
            }
            catch (Exception ex)
            {
                AuditLog.Write("single", "dispatch", false, ex.Message);
            }
        });
    }
}
