using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WindGird.UI.Services.Security;

/// <summary>
/// 安全桌面的"备份凭据 + 看门人"。
///
/// 为什么需要它：切桌面这个动作最坏的结果不是"没切过去"，而是"切过去了、进程没了、桌面停在门后"——
/// 用户面对一个空桌面，没有任何窗口可点。所以切换之前必须做三件事：
///   1. 先拿到原桌面句柄，拿不到就根本不切（见 SecureDesktopGate.RunGate）；
///   2. 把 pid / 门桌面名 / 原桌面名 落盘成 gate.lock 面包屑；
///   3. 拉起一个独立进程（本 exe 的 --gate-recover 模式）盯着主进程，主进程一退出它就负责切回原桌面。
///
/// 这个看门进程只做一件事：等主进程死，然后把输入桌面切回原来的那个。它不碰任何 WindGird 数据。
/// </summary>
internal static class GateSentinel
{
    private const uint DesktopAllAccess = 0x000F01FF;

    private static string LockPath => Path.Combine(AppSettings.DataDirectory, "gate.lock");

    /// <summary>切桌面成功后调用：写面包屑并拉起看门进程。</summary>
    public static void Arm(string gateDesktop, string originalDesktop)
    {
        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.WriteAllText(LockPath,
                $"{Environment.ProcessId}|{gateDesktop}|{originalDesktop}",
                new UTF8Encoding(false));

            var exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe))
            {
                return;
            }

            var psi = new ProcessStartInfo(exe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                Arguments = $"--gate-recover {Environment.ProcessId} \"{gateDesktop}\" \"{originalDesktop}\"",
            };
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            AuditLog.Write("gate", "sentinel-arm-failed", false, ex.Message);
        }
    }

    /// <summary>正常退出路径调用：清掉面包屑，看门进程看到没有面包屑就直接退出。</summary>
    public static void Disarm()
    {
        try
        {
            if (File.Exists(LockPath))
            {
                File.Delete(LockPath);
            }
        }
        catch
        {
            // 删不掉也无所谓：看门进程会再核对一次输入桌面，不是门桌面就不动。
        }
    }

    /// <summary>
    /// 在 App 启动最早期调用。返回 true 表示本次进程只是看门进程，调用方应立即退出、不要建主窗口。
    /// </summary>
    public static bool TryRunAsRecovery(string[] args)
    {
        if (args.Length < 1 || !string.Equals(args[0], "--gate-recover", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var pid = args.Length > 1 && int.TryParse(args[1], out var p) ? p : 0;
        var original = args.Length > 2 ? args[2] : "Default";
        try
        {
            if (pid > 0)
            {
                using var target = Process.GetProcessById(pid);
                if (!target.WaitForExit(TimeSpan.FromMinutes(10)))
                {
                    return true; // 主进程还活着，说明门还开着，不该动桌面
                }
            }
        }
        catch (ArgumentException)
        {
            // 进程已经没了，继续往下走收回桌面
        }
        catch (Exception ex)
        {
            AuditLog.Write("gate", "sentinel-wait-failed", false, ex.Message);
        }

        var lockExists = File.Exists(LockPath);
        var lockOriginal = lockExists ? ReadOriginalFromLock() : null;
        var name = string.IsNullOrWhiteSpace(lockOriginal) ? original : lockOriginal;

        // 只在"当前输入桌面确实是门桌面"时才动手，避免误切用户自己的桌面
        if (!IsGateDesktopActive())
        {
            if (lockExists)
            {
                try { File.Delete(LockPath); } catch { }
            }

            return true;
        }

        var ok = SwitchTo(name) || SwitchTo("Default");
        AuditLog.Write("gate", "sentinel-recover", ok, $"gate-desktop-was-active, restored={name}");

        if (lockExists)
        {
            try { File.Delete(LockPath); } catch { }
        }

        return true;
    }

    private static string? ReadOriginalFromLock()
    {
        try
        {
            var parts = File.ReadAllText(LockPath).Split('|');
            return parts.Length >= 3 ? parts[2].Trim() : null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// 外部急救入口（--gate-rescue）：不依赖任何正在运行的 WindGird。
    /// 现场表现是"屏幕一片白/黑，什么都点不了"——输入桌面被留在门后。
    /// 步骤：先把还活着的 WindGird 全部结束（它们的 KeepOnTop 每 500ms 会把桌面抢回门后），
    /// 再反复切回 Default，成功后清掉残留面包屑。
    /// </summary>
    public static bool RescueNow()
    {
        var killed = 0;
        foreach (var p in Process.GetProcessesByName("WindGird"))
        {
            if (p.Id == Environment.ProcessId)
            {
                continue;
            }

            try
            {
                p.Kill(entireProcessTree: true);
                killed++;
            }
            catch
            {
                // 别的用户/权限不足，忽略，后面切桌面才是重点
            }
        }

        Thread.Sleep(700);
        var ok = SwitchTo("Default");
        if (ok)
        {
            try { File.Delete(LockPath); } catch { }
        }

        AuditLog.Write("gate", "rescue", ok, $"killed={killed} lock={(ok ? "cleared" : "kept")}");
        return ok;
    }

    internal static bool SwitchTo(string name)
    {
        // 桌面句柄/切换偶尔会瞬时失败（目标桌面此刻没有窗口、句柄竞态），
        // 单次调用不可靠，重试几轮才敢说"切不回去"。
        for (var attempt = 0; attempt < 6; attempt++)
        {
            var h = OpenDesktopW(name, 0, false, DesktopAllAccess);
            if (h != IntPtr.Zero)
            {
                try
                {
                    if (SwitchDesktop(h) && !IsGateDesktopActive())
                    {
                        return true;
                    }
                }
                finally
                {
                    CloseDesktop(h);
                }
            }

            Thread.Sleep(250);
        }

        return !IsGateDesktopActive();
    }

    /// <summary>
    /// 启动自愈：上一次如果被硬杀在门桌面上（看门进程也没来得及跑），
    /// 这次一启动就先把输入桌面拉回 Default，绝不把人留在空桌面上。
    /// </summary>
    public static void HealOnStartup()
    {
        try
        {
            if (!IsGateDesktopActive())
            {
                // 不在门桌面上，那残留的 gate.lock 就是上次被硬杀留下的垃圾，顺手清掉
                try { File.Delete(LockPath); } catch { }
                return;
            }

            var ok = SwitchTo("Default");
            AuditLog.Write("gate", "startup-heal", ok, ok ? "restored Default" : "still on gate desktop");
            try { File.Delete(LockPath); } catch { }
        }
        catch (Exception ex)
        {
            AuditLog.Write("gate", "startup-heal-failed", false, ex.Message);
        }
    }

    private static bool IsGateDesktopActive()
    {
        var h = OpenInputDesktop(0, false, 0x0001);
        if (h == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            var buf = new StringBuilder(256);
            if (!GetUserObjectInformationW(h, 2, buf, buf.Capacity * 2, out _))
            {
                return false;
            }

            return buf.ToString().StartsWith("WindGirdGate_", StringComparison.Ordinal);
        }
        finally
        {
            CloseDesktop(h);
        }
    }

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenDesktopW(string name, uint flags, bool inherit, uint access);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SwitchDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformationW(IntPtr hObj, int index, StringBuilder info, int length, out int needed);
}
