using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WindGird.Setup.Services;

/// <summary>开发版自定义 UEFI 引导器：写入 ESP 并创建独立启动项，不覆盖原版 bootmgfw.efi。</summary>
internal static class BootGuardSetup
{
    public const string Description = "WindGird Boot Guard";
    private const string EfiDirName = @"EFI\WindGird";
    private const string EfiFileName = "WindGirdBoot.efi";
    public static string StateFile => Path.Combine(DevEdition.ProgramDataDir, "bootguard-state.txt");

    [DllImport("kernel32.dll")]
    private static extern bool GetFirmwareType(out uint firmwareType);

    private static string? LoadGuid()
    {
        try
        {
            if (!File.Exists(StateFile)) return null;
            foreach (var line in File.ReadAllLines(StateFile))
            {
                if (line.StartsWith("guid=", StringComparison.OrdinalIgnoreCase))
                {
                    var v = line[5..].Trim();
                    if (v.StartsWith('{') && v.EndsWith('}')) return v;
                }
            }
        }
        catch { }
        return null;
    }

    private static void SaveGuid(string guid)
    {
        Directory.CreateDirectory(DevEdition.ProgramDataDir);
        File.WriteAllLines(StateFile, new[] { "# WindGird Boot Guard state", "guid=" + guid });
    }

    private static char? MountEsp()
    {
        for (var c = 'S'; c <= 'Z'; c++)
        {
            var letter = c + ":";
            try { if (Directory.Exists(letter + "\\")) continue; } catch { continue; }
            var r = DevProcess.Run(DevEdition.SystemExe("mountvol.exe"), new[] { letter, "/S" }, 15_000);
            if (r.Ok && Directory.Exists(letter + "\\EFI")) return c;
        }
        return null;
    }

    private static void DismountEsp(char drive)
    {
        DevProcess.Run(DevEdition.SystemExe("mountvol.exe"), new[] { drive + ":", "/D" }, 10_000);
    }

    private static string Sha256File(string path)
    {
        using var sha = SHA256.Create();
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
    }

    private static void DeleteEfiFiles(char drive)
    {
        var dir = Path.Combine(drive + ":\\", EfiDirName);
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
    }

    public static void Install(string stageDir, Action<string, double?> report, CancellationToken ct)
    {
        var source = Path.Combine(stageDir, "boot", EfiFileName);
        if (!File.Exists(source))
            throw new InvalidOperationException("安装包缺少 boot\\" + EfiFileName + "，无法安装自定义引导器。");

        if (!GetFirmwareType(out var fwType) || fwType != 2)
            throw new InvalidOperationException("WindGird Boot Guard 仅支持 UEFI 启动；当前系统不是 UEFI 模式，已停止安装开发版引导器。");

        var probe = DevEnvironmentProbe.Probe();
        if (probe.SecureBoot != false)
            throw new InvalidOperationException("Secure Boot 未关闭或状态未知，无法安全安装自定义 UEFI 引导器。请先在 BIOS/UEFI 中关闭 Secure Boot 并备份 BitLocker 恢复密钥。");

        var drive = MountEsp() ?? throw new InvalidOperationException("无法挂载 EFI 系统分区（ESP）。请确认系统盘为 GPT/UEFI，并以管理员身份运行安装程序。");
        var oldGuid = LoadGuid();
        var backupDir = Path.Combine(drive + ":\\", EfiDirName);
        var backupBoot = Path.Combine(DevEdition.ProgramDataDir, "bootguard-old.efi");
        string? newGuid = null;
        var wroteFiles = false;
        try
        {
            ct.ThrowIfCancellationRequested();
            report("挂载 EFI 系统分区，写入 WindGirdBoot.efi…", 0.906);
            Directory.CreateDirectory(DevEdition.ProgramDataDir);
            if (File.Exists(Path.Combine(backupDir, EfiFileName)))
            {
                try { File.Copy(Path.Combine(backupDir, EfiFileName), backupBoot, true); } catch { }
            }

            var espDir = Path.Combine(drive + ":\\", EfiDirName);
            Directory.CreateDirectory(espDir);
            var target = Path.Combine(espDir, EfiFileName);
            var tmp = target + ".new";
            File.Copy(source, tmp, true);
            using (var fs = new FileStream(tmp, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                fs.Flush(true);
            }
            if (File.Exists(target)) File.Delete(target);
            File.Move(tmp, target);
            if (!string.Equals(Sha256File(source), Sha256File(target), StringComparison.OrdinalIgnoreCase))
                throw new IOException("WindGirdBoot.efi 写入后校验不一致。");
            wroteFiles = true;

            var bootmgfw = Path.Combine(drive + ":\\", @"EFI\Microsoft\Boot\bootmgfw.efi");
            if (!File.Exists(bootmgfw))
                throw new InvalidOperationException("ESP 中未找到原版 \\EFI\\Microsoft\\Boot\\bootmgfw.efi，无法安全链式启动 Windows。");
            var hash = Sha256File(bootmgfw);
            var cfg = "# WindGird Boot Guard config\r\n" +
                      "target=\\EFI\\Microsoft\\Boot\\bootmgfw.efi\r\n" +
                      "target_sha256=" + hash + "\r\n" +
                      "hash_policy=warn\r\n" +
                      "gpt_guard=enforce\r\n" +
                      "fallback=\\EFI\\Microsoft\\Boot\\bootmgfw.efi\r\n" +
                      "timeout_ms=1200\r\n";
            File.WriteAllText(Path.Combine(espDir, "boot.cfg"), cfg, new UTF8Encoding(false));

            if (!File.Exists(DevEdition.BcdBackupPath))
            {
                var en = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/enum", "firmware", "/v" }, 15_000);
                if (en.Ok) File.WriteAllText(DevEdition.BcdBackupPath, "Before WindGird Boot Guard:\r\n" + en.StdOut, Encoding.UTF8);
            }

            report("创建独立 UEFI 启动项 " + Description + "…", 0.912);
            var guidValid = oldGuid is not null && DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/enum", oldGuid }, 8_000).Ok;
            if (guidValid)
            {
                newGuid = oldGuid;
            }
            else
            {
                var copy = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/copy", "{bootmgr}", "/d", Description }, 15_000);
                if (!copy.Ok) throw new InvalidOperationException("创建 UEFI 启动项失败：" + copy.Combined);
                var m = Regex.Match(copy.StdOut + " " + copy.StdErr, @"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}");
                if (!m.Success) throw new InvalidOperationException("无法从 bcdedit 输出解析新启动项 GUID：" + copy.Combined);
                newGuid = m.Value.ToLowerInvariant();
            }

            var guid = newGuid ?? throw new InvalidOperationException("未能生成启动项 GUID。");
            var setPath = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/set", guid, "path", @"\EFI\WindGird\WindGirdBoot.efi" }, 12_000);
            if (!setPath.Ok) throw new InvalidOperationException("设置自定义引导路径失败：" + setPath.Combined);
            DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/set", guid, "description", Description }, 10_000);

            var addFirst = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/set", "{fwbootmgr}", "displayorder", guid, "/addfirst" }, 12_000);
            if (!addFirst.Ok)
            {
                var alt = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/displayorder", guid, "/addfirst" }, 12_000);
                if (!alt.Ok) throw new InvalidOperationException("无法把 WindGird Boot Guard 设为第一启动项：" + addFirst.Combined + " / " + alt.Combined);
            }
            var verify = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/enum", "firmware" }, 10_000);
            if (!verify.Ok || !verify.StdOut.Contains(Description, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("启动项写入后校验失败：未在固件启动项中找到 " + Description);

            SaveGuid(guid);
            report("WindGird Boot Guard 已写入 ESP 并设为第一启动项（原 Windows Boot Manager 保留作回退）。", 0.918);
        }
        catch
        {
            try
            {
                if (newGuid is string rollbackGuid)
                {
                    DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/set", "{fwbootmgr}", "displayorder", rollbackGuid, "/remove" }, 8_000);
                    DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/delete", rollbackGuid, "/f" }, 8_000);
                }
                if (wroteFiles)
                {
                    DeleteEfiFiles(drive);
                    if (File.Exists(backupBoot) && Directory.Exists(backupDir))
                        File.Copy(backupBoot, Path.Combine(backupDir, EfiFileName), true);
                }
            }
            catch { }
            throw;
        }
        finally
        {
            DismountEsp(drive);
        }
    }

    public static void Cleanup(List<string> warnings)
    {
        var guid = LoadGuid();
        try
        {
            if (guid is string g && !string.IsNullOrWhiteSpace(g))
            {
                DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/set", "{fwbootmgr}", "displayorder", g, "/remove" }, 10_000);
                var del = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/delete", g, "/f" }, 10_000);
                if (!del.Ok && !del.Combined.Contains("cannot be found", StringComparison.OrdinalIgnoreCase) && !del.Combined.Contains("找不到", StringComparison.OrdinalIgnoreCase))
                    warnings.Add("移除 WindGird Boot Guard 启动项失败：" + del.Combined);
            }
            var drive = MountEsp();
            if (drive.HasValue)
            {
                var d = drive.Value;
                try { DeleteEfiFiles(d); }
                finally { DismountEsp(d); }
            }
            else
            {
                warnings.Add("无法挂载 ESP 删除自定义引导文件，请手动删除 \\EFI\\WindGird。");
            }
        }
        catch (Exception ex)
        {
            warnings.Add("清理 WindGird Boot Guard 失败：" + ex.Message);
        }
        try { if (File.Exists(StateFile)) File.Delete(StateFile); } catch { }
    }
}
