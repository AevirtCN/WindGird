using System.Diagnostics;
using System.Reflection;
using System.Text;

namespace WindGird.Setup.Services;

/// <summary>
/// 载荷定位与解包。
///
/// 支持两种打包形态，优先用第一种：
///   1) 单文件：payload.7z 编译期作为嵌入资源打进 exe（PublishSingleFile 只会剩一个 exe）
///   2) 追加式：[WindGirdSetup.exe 本体][payload.7z 原始字节]["WGSETUP1"][长度 8 字节]
/// 7-Zip 的解包器（7z.exe + 7z.dll）同样是内嵌资源，目标机不需要预装 7-Zip。
/// </summary>
internal static class Payload
{
    /// <summary>
    /// 由单文件引导器（--payload-dir）指定：app/ cert/ 已经解到本地磁盘，
    /// 安装器直接用这份文件，不再从自身末尾切 7z 再解一遍。为空时走原来的内嵌/追加载荷。
    /// </summary>
    public static string? ExternalStage { get; set; }

    /// <summary>外部目录里是否真的有一套可用的安装文件。</summary>
    public static bool HasExternalStage =>
        !string.IsNullOrWhiteSpace(ExternalStage) &&
        File.Exists(Path.Combine(ExternalStage!, "app", "WindGird.exe"));

    private const string EmbeddedPayload = "payload.7z";

    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("WGSETUP1");
    private const int TrailerSize = 16;

    internal sealed record Info(string SelfPath, long Offset, long Length)
    {
        public double SizeMb => Length / 1024d / 1024d;
    }

    /// <summary>定位载荷：先看 exe 尾部标记，没有就退到嵌入资源。两边都没有才算坏包。</summary>
    public static Info Locate()
    {
        var self = Environment.ProcessPath;
        if (string.IsNullOrEmpty(self))
        {
            self = Path.Combine(AppContext.BaseDirectory, "WindGirdSetup.exe");
        }

        var appended = TryLocateAppended(self);
        if (appended is not null)
        {
            return appended;
        }

        using var embedded = Assembly.GetExecutingAssembly().GetManifestResourceStream(EmbeddedPayload);
        if (embedded is not null && embedded.Length > 0)
        {
            return new Info(self!, -1, embedded.Length);
        }

        throw new InvalidOperationException(
            "安装包不完整：既没有尾部载荷，也没有内嵌载荷。\n" +
            "如果这是拆开发布的安装文件，请从 WindGirdPlusSetup.exe 启动安装。");
    }

    private static Info? TryLocateAppended(string self)
    {
        if (!File.Exists(self))
        {
            return null;
        }

        using var fs = new FileStream(self, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        if (fs.Length < TrailerSize)
        {
            return null;
        }

        fs.Seek(-TrailerSize, SeekOrigin.End);
        var tail = new byte[TrailerSize];
        fs.ReadExactly(tail);

        for (var i = 0; i < Magic.Length; i++)
        {
            if (tail[i] != Magic[i])
            {
                return null;
            }
        }

        var length = BitConverter.ToInt64(tail, Magic.Length);
        var offset = fs.Length - TrailerSize - length;
        if (length <= 0 || offset <= 0)
        {
            return null;
        }

        return new Info(self, offset, length);
    }

    /// <summary>把 7z 载荷落到临时目录（带进度回调）。追加式和内嵌式都走这里。</summary>
    public static string SpillArchive(Info info, string tempDir, IProgress<double>? progress)
    {
        Directory.CreateDirectory(tempDir);
        var archive = Path.Combine(tempDir, "payload.7z");

        if (info.Offset < 0)
        {
            using var res = Assembly.GetExecutingAssembly().GetManifestResourceStream(EmbeddedPayload)
                ?? throw new InvalidOperationException("安装程序缺少内嵌载荷。");
            using var dst0 = new FileStream(archive, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20);

            var buf0 = new byte[1 << 20];
            long done0 = 0;
            int read0;
            while ((read0 = res.Read(buf0, 0, buf0.Length)) > 0)
            {
                dst0.Write(buf0, 0, read0);
                done0 += read0;
                progress?.Report(info.Length > 0 ? done0 / (double)info.Length : 0);
            }

            return archive;
        }

        using var src = new FileStream(info.SelfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var dst = new FileStream(archive, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20);

        src.Seek(info.Offset, SeekOrigin.Begin);

        var buffer = new byte[1 << 20];
        long done = 0;
        while (done < info.Length)
        {
            var want = (int)Math.Min(buffer.Length, info.Length - done);
            var read = src.Read(buffer, 0, want);
            if (read <= 0)
            {
                break;
            }

            dst.Write(buffer, 0, read);
            done += read;
            progress?.Report(done / (double)info.Length);
        }

        if (done != info.Length)
        {
            throw new IOException("读取安装包载荷时提前结束，安装包可能已损坏。");
        }

        return archive;
    }

    /// <summary>把内嵌的 7z.exe / 7z.dll 落到临时目录，返回 7z.exe 路径。</summary>
    public static string ExtractSevenZip(string tempDir)
    {
        var dir = Path.Combine(tempDir, "7z");
        Directory.CreateDirectory(dir);

        WriteResource("WindGird.Setup.Assets.7z.exe", Path.Combine(dir, "7z.exe"));
        WriteResource("WindGird.Setup.Assets.7z.dll", Path.Combine(dir, "7z.dll"));

        return Path.Combine(dir, "7z.exe");
    }

    private static void WriteResource(string name, string path)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"安装程序缺少内嵌资源：{name}");
        using var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        stream.CopyTo(file);
    }

    /// <summary>调 7z 解压。失败时把 stderr 一起抛出来，别把错误吞掉。</summary>
    public static void Decompress(string sevenZipExe, string archive, string destDir, Action<string>? log)
    {
        Directory.CreateDirectory(destDir);

        var psi = new ProcessStartInfo(sevenZipExe, $"x \"{archive}\" -o\"{destDir}\" -y -bso0 -bsp0")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("无法启动 7-Zip 解包器。");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"解压失败（7-Zip 退出码 {process.ExitCode}）：{stderr}\n{stdout}");
        }

        log?.Invoke("7-Zip 解压完成。");
    }
}
