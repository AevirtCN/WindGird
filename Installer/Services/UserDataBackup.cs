using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace WindGird.Setup.Services;

internal sealed class ExistingInstallInfo
{
    public bool Installed { get; init; }
    public string TargetDir { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public bool IsDevelopment { get; init; }
    public bool HasUserData { get; init; }
}

internal sealed record BackupResult(string FilePath, int FileCount, long Bytes, string AppVersion);

internal sealed record RestoreResult(int FileCount, long Bytes, string AppVersion, string CreatedUtc);

/// <summary>
/// 旧安装检测与用户配置备份/恢复。
/// 备份文件是一个标准 ZIP 容器（扩展名为 .bin，内含 windgird-backup.json 清单）：
///   local/    ← %LOCALAPPDATA%\WindGird（设置、历史、信任区、OAuth 凭据等配置）
///   roaming/  ← %APPDATA%\WindGird（如有）
/// 不含 Updates\（OTA 下载缓存）、Sandbox\（沙箱临时文件）、quarantine\（隔离区样本）。
/// </summary>
internal static class UserDataBackup
{
    private const string ManifestName = "windgird-backup.json";
    private const string ManifestMagic = "WindGirdConfigBackup";
    private const int FormatVersion = 1;

    public static string UserDataDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WindGird");

    public static string RoamingDataDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WindGird");

    public static bool HasUserData
    {
        get
        {
            try
            {
                if (Directory.Exists(RoamingDataDir) && Directory.EnumerateFileSystemEntries(RoamingDataDir).Any())
                {
                    return true;
                }

                if (!Directory.Exists(UserDataDir))
                {
                    return false;
                }

                foreach (var entry in Directory.EnumerateFileSystemEntries(UserDataDir))
                {
                    var name = Path.GetFileName(entry);
                    if (name.Equals("Updates", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Sandbox", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("quarantine", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("RollbackVault", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    return true;
                }
            }
            catch
            {
                // 权限或占用问题：保守当作没有可备份配置
            }

            return false;
        }
    }

    /// <summary>检测本机是否已安装 WindGird（安装目录、注册表卸载项或用户配置任一存在即视为已安装）。</summary>
    public static ExistingInstallInfo Detect(string? preferredTargetDir = null)
    {
        string? dir = null;
        var isDev = false;
        string version = string.Empty;

        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        {
            foreach (var keyName in new[] { "WindGirdPlus", "WindGirdForDevelopment" })
            {
                try
                {
                    using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                    using var key = baseKey.OpenSubKey(
                        @"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + keyName);
                    if (key is null)
                    {
                        continue;
                    }

                    var loc = key.GetValue("InstallLocation") as string;
                    if (!string.IsNullOrWhiteSpace(loc) && File.Exists(Path.Combine(loc, "WindGird.exe")))
                    {
                        dir = loc;
                        version = key.GetValue("DisplayVersion") as string ?? string.Empty;
                        isDev = keyName == "WindGirdForDevelopment";
                        break;
                    }
                }
                catch
                {
                    // 注册表不可读时继续找其它位置
                }
            }

            if (dir is not null)
            {
                break;
            }
        }

        if (dir is null && !string.IsNullOrWhiteSpace(preferredTargetDir))
        {
            var candidate = Path.GetFullPath(preferredTargetDir);
            if (File.Exists(Path.Combine(candidate, "WindGird.exe")))
            {
                dir = candidate;
            }
            else if (string.IsNullOrWhiteSpace(preferredTargetDir) ||
                     !preferredTargetDir.Equals(new InstallOptions().TargetDir, StringComparison.OrdinalIgnoreCase))
            {
                // 用户手动改了路径：也检查一下默认安装位置
                var def = new InstallOptions().TargetDir;
                if (File.Exists(Path.Combine(def, "WindGird.exe")))
                {
                    dir = def;
                }
            }
        }

        if (dir is null)
        {
            var def = new InstallOptions().TargetDir;
            if (File.Exists(Path.Combine(def, "WindGird.exe")))
            {
                dir = def;
            }
        }

        if (dir is not null)
        {
            var exe = Path.Combine(dir, "WindGird.exe");
            try
            {
                if (string.IsNullOrWhiteSpace(version))
                {
                    var fvi = FileVersionInfo.GetVersionInfo(exe);
                    var text = fvi.ProductVersion ?? fvi.FileVersion ?? string.Empty;
                    var cut = text.IndexOfAny(new[] { '+', ' ' });
                    version = cut > 0 ? text[..cut] : text;
                }
            }
            catch
            {
                // 版本读取失败不影响检测
            }

            if (!isDev)
            {
                isDev = File.Exists(Path.Combine(dir, "dev-edition.flag")) ||
                        File.Exists(Path.Combine(dir, "Driver", DevEdition.DriverFileName)) ||
                        File.Exists(Path.Combine(dir, "Driver"));
            }
        }

        var hasData = HasUserData;
        return new ExistingInstallInfo
        {
            Installed = dir is not null,
            TargetDir = dir ?? string.Empty,
            Version = string.IsNullOrWhiteSpace(version) ? "未知" : version,
            IsDevelopment = isDev,
            HasUserData = hasData
        };
    }

    public static string DefaultBackupDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "WindGirdBackups");

    /// <summary>备份用户配置到指定目录下的 WindGirdConfigBackup-yyyyMMdd-HHmmss.bin。</summary>
    public static BackupResult Backup(string destinationDir, Action<string>? report = null)
    {
        if (string.IsNullOrWhiteSpace(destinationDir))
        {
            throw new InvalidOperationException("请选择配置备份的存储目录。");
        }

        var destDir = Path.GetFullPath(destinationDir.Trim());
        EnsureNotInsideUserData(destDir);
        Directory.CreateDirectory(destDir);

        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        var finalPath = Path.Combine(destDir, $"WindGirdConfigBackup-{stamp}.bin");
        var partPath = finalPath + ".part";
        var appVersion = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";

        try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }

        var count = 0;
        long bytes = 0;

        using (var fs = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            // 1) 清单
            var manifest = zip.CreateEntry(ManifestName, CompressionLevel.Optimal);
            using (var ms = manifest.Open())
            using (var writer = new StreamWriter(ms, new UTF8Encoding(false)))
            {
                writer.Write(JsonSerializer.Serialize(new
                {
                    magic = ManifestMagic,
                    format = FormatVersion,
                    createdUtc = DateTime.UtcNow.ToString("o"),
                    appVersion,
                    machine = Environment.MachineName,
                    note = "WindGird 用户配置备份（ZIP 容器，扩展名 .bin；不含隔离区样本、沙箱临时文件、OTA 下载缓存与回滚金库 RollbackVault）"
                }, new JsonSerializerOptions { WriteIndented = true }));
            }

            // 2) %LOCALAPPDATA%\WindGird（排除 Updates 下载缓存、隔离区、沙箱与体积巨大的回滚金库）
            if (Directory.Exists(UserDataDir))
            {
                report?.Invoke("正在压缩用户配置（%LOCALAPPDATA%\\WindGird）…");
                var excludeDirs = new[]
                {
                    Path.Combine(UserDataDir, "Updates"),
                    Path.Combine(UserDataDir, "Sandbox"),
                    Path.Combine(UserDataDir, "quarantine"),
                    // RollbackVault 是实时防护/回滚的基线镜像，可能有数万文件、数 GB，
                    // 不属于“配置”，备份时必须跳过，否则全新安装会卡在压缩这一步。
                    Path.Combine(UserDataDir, "RollbackVault")
                };
                AddDirectory(zip, UserDataDir, "local", ref count, ref bytes,
                    path => !excludeDirs.Any(d => IsUnder(path, d)));
            }

            // 3) %APPDATA%\WindGird
            if (Directory.Exists(RoamingDataDir))
            {
                report?.Invoke("正在压缩用户配置（%APPDATA%\\WindGird）…");
                AddDirectory(zip, RoamingDataDir, "roaming", ref count, ref bytes, _ => true);
            }
        }

        if (count == 0)
        {
            try { File.Delete(partPath); } catch { }
            throw new InvalidOperationException("没有找到可备份的 WindGird 用户配置。");
        }

        File.Move(partPath, finalPath, overwrite: false);
        return new BackupResult(finalPath, count, new FileInfo(finalPath).Length, appVersion);
    }

    private static void AddDirectory(
        ZipArchive zip,
        string root,
        string prefix,
        ref int count,
        ref long bytes,
        Func<string, bool> filter)
    {
        foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            if (!filter(file))
            {
                continue;
            }

            var rel = Path.GetRelativePath(root, file).Replace('\\', '/');
            var entry = zip.CreateEntry(prefix + "/" + rel, CompressionLevel.Optimal);
            using var src = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var dst = entry.Open();
            src.CopyTo(dst, 81920);
            count++;
            bytes += src.Length;
        }
    }

    public static RestoreResult Inspect(string binPath)
    {
        using var zip = OpenBackup(binPath);
        var manifest = ReadManifest(zip);
        return new RestoreResult(0, 0, GetString(manifest, "appVersion"), GetString(manifest, "createdUtc"));
    }

    /// <summary>把 .bin 备份恢复覆盖到本机用户配置目录。先完整解到临时目录并校验，再替换现有配置。</summary>
    public static RestoreResult Restore(string binPath, Action<string>? report = null)
    {
        if (string.IsNullOrWhiteSpace(binPath) || !File.Exists(binPath))
        {
            throw new FileNotFoundException("找不到配置备份文件。", binPath);
        }

        RestoreResult info;
        var temp = Path.Combine(Path.GetTempPath(), "WindGirdRestore", Guid.NewGuid().ToString("N"));
        var localStage = Path.Combine(temp, "local");
        var roamingStage = Path.Combine(temp, "roaming");
        Directory.CreateDirectory(localStage);
        Directory.CreateDirectory(roamingStage);

        var count = 0;
        long bytes = 0;

        try
        {
            report?.Invoke("正在校验配置备份文件…");
            using (var zip = OpenBackup(binPath))
            {
                var manifest = ReadManifest(zip);
                info = new RestoreResult(0, 0, GetString(manifest, "appVersion"), GetString(manifest, "createdUtc"));

                foreach (var entry in zip.Entries)
                {
                    if (string.Equals(entry.FullName, ManifestName, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var name = entry.FullName.Replace('\\', '/');
                    string? destRoot = null;
                    string? rel = null;
                    if (name.StartsWith("local/", StringComparison.OrdinalIgnoreCase))
                    {
                        destRoot = localStage;
                        rel = name["local/".Length..];
                    }
                    else if (name.StartsWith("roaming/", StringComparison.OrdinalIgnoreCase))
                    {
                        destRoot = roamingStage;
                        rel = name["roaming/".Length..];
                    }
                    else
                    {
                        throw new InvalidDataException("备份文件含未知条目：" + entry.FullName);
                    }

                    if (string.IsNullOrWhiteSpace(rel))
                    {
                        continue;
                    }

                    var dest = Path.GetFullPath(Path.Combine(destRoot, rel));
                    if (!IsUnder(dest, destRoot))
                    {
                        throw new InvalidDataException("备份文件条目路径非法：" + entry.FullName);
                    }

                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    entry.ExtractToFile(dest, overwrite: true);
                    count++;
                    bytes += entry.Length;
                }

                if (count == 0)
                {
                    throw new InvalidDataException("备份文件里没有可恢复的用户配置。");
                }
            }

            report?.Invoke("正在结束正在运行的 WindGird 进程…");
            StopRunningInstances();

            report?.Invoke("正在恢复用户配置到 %LOCALAPPDATA%\\WindGird …");
            // 配置备份不包含隔离区样本 / 沙箱临时文件 / OTA 缓存 / 回滚金库，恢复时保留本机已有的这些目录
            ReplaceDirectory(localStage, UserDataDir, new[] { "quarantine", "Sandbox", "Updates", "RollbackVault" });

            if (Directory.EnumerateFileSystemEntries(roamingStage).Any())
            {
                ReplaceDirectory(roamingStage, RoamingDataDir);
            }

            return info with { FileCount = count, Bytes = bytes };
        }
        finally
        {
            try { Directory.Delete(temp, true); } catch { }
        }
    }

    private static void ReplaceDirectory(string staged, string destination, string[]? preserveDirs = null)
    {
        var backupOld = destination + ".old-" + Guid.NewGuid().ToString("N")[..8];
        var hadOld = Directory.Exists(destination);
        if (hadOld)
        {
            Directory.Move(destination, backupOld);
        }

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            CopyDirectory(staged, destination);

            if (hadOld && preserveDirs is not null)
            {
                foreach (var name in preserveDirs)
                {
                    var src = Path.Combine(backupOld, name);
                    var dst = Path.Combine(destination, name);
                    if (Directory.Exists(src) && !Directory.Exists(dst))
                    {
                        Directory.Move(src, dst);
                    }
                }
            }

            if (hadOld)
            {
                try { Directory.Delete(backupOld, true); } catch { }
            }
        }
        catch
        {
            // 恢复失败时尽量把原配置放回去
            try
            {
                if (hadOld && Directory.Exists(backupOld) && preserveDirs is not null)
                {
                    foreach (var name in preserveDirs)
                    {
                        var moved = Path.Combine(destination, name);
                        var back = Path.Combine(backupOld, name);
                        if (Directory.Exists(moved) && !Directory.Exists(back))
                        {
                            Directory.Move(moved, back);
                        }
                    }
                }

                if (Directory.Exists(destination))
                {
                    Directory.Delete(destination, true);
                }
                if (hadOld && Directory.Exists(backupOld))
                {
                    Directory.Move(backupOld, destination);
                }
            }
            catch
            {
                // 回滚失败保留 .old 目录供人工处理
            }

            throw;
        }
    }

    private static void CopyDirectory(string source, string target)
    {
        Directory.CreateDirectory(target);
        foreach (var dir in Directory.EnumerateDirectories(source, "*", SearchOption.AllDirectories))
        {
            Directory.CreateDirectory(dir.Replace(source, target));
        }

        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            File.Copy(file, file.Replace(source, target), overwrite: true);
        }
    }

    private static ZipArchive OpenBackup(string binPath)
    {
        try
        {
            return ZipFile.OpenRead(binPath);
        }
        catch (InvalidDataException ex)
        {
            throw new InvalidDataException("这不是有效的 WindGird 配置备份文件（.bin）。", ex);
        }
    }

    private static JsonElement ReadManifest(ZipArchive zip)
    {
        var manifest = zip.GetEntry(ManifestName)
            ?? throw new InvalidDataException("备份文件缺少清单，可能不是 WindGird 配置备份。");
        using var stream = manifest.Open();
        using var doc = JsonDocument.Parse(stream);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object ||
            !string.Equals(GetString(root, "magic"), ManifestMagic, StringComparison.Ordinal))
        {
            throw new InvalidDataException("备份文件清单标识不匹配，拒绝恢复。");
        }

        var format = root.TryGetProperty("format", out var f) && f.TryGetInt32(out var v) ? v : 0;
        if (format != FormatVersion)
        {
            throw new InvalidDataException($"不支持的备份格式版本：{format}（当前支持 {FormatVersion}）。");
        }

        return root.Clone();
    }

    private static string GetString(JsonElement element, string property)
    {
        return element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;
    }

    private static void EnsureNotInsideUserData(string path)
    {
        if (IsUnder(path, UserDataDir) || IsUnder(path, RoamingDataDir))
        {
            throw new InvalidOperationException("备份文件不能存放在 WindGird 用户配置目录里（全新安装会清空该目录）。请选择其他目录。");
        }
    }

    private static bool IsUnder(string path, string root)
    {
        var p = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return p.Equals(r, StringComparison.OrdinalIgnoreCase) ||
               p.StartsWith(r + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    public static void DeleteAllUserData(Action<string>? report = null)
    {
        report?.Invoke("正在删除旧用户配置（%LOCALAPPDATA%\\WindGird / %APPDATA%\\WindGird）…");
        foreach (var dir in new[] { UserDataDir, RoamingDataDir })
        {
            if (!Directory.Exists(dir))
            {
                continue;
            }

            Exception? last = null;
            for (var i = 0; i < 4; i++)
            {
                try
                {
                    Directory.Delete(dir, true);
                    last = null;
                    break;
                }
                catch (Exception ex)
                {
                    last = ex;
                    Thread.Sleep(300);
                }
            }

            if (last is not null)
            {
                throw new IOException("无法删除用户配置目录：" + dir, last);
            }
        }
    }

    private static void StopRunningInstances()
    {
        foreach (var process in Process.GetProcessesByName("WindGird"))
        {
            try
            {
                process.Kill(true);
                process.WaitForExit(5000);
            }
            catch
            {
                // 忽略
            }
            finally
            {
                process.Dispose();
            }
        }
    }
}
