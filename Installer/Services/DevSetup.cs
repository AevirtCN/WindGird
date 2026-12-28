using System.Security.Cryptography.X509Certificates;

namespace WindGird.Setup.Services;

internal sealed record DevSetupResult(
    bool DriverInstalled,
    bool TestSigningChanged,
    bool RebootRequired,
    bool DriverStartedNow,
    string? Warning);

internal sealed record DevCleanupResult(
    bool RestoredTestSigning,
    bool RebootRequired,
    bool RemovedDriverService,
    string? Note);

/// <summary>
/// 开发版安装的核心：导入测试签名证书 → 铺驱动 → 创建内核服务 → bcdedit /set testsigning on → 写入 WindGird Boot Guard。
/// 每一步都记录到 <see cref="DevInstallState"/>，任何一步失败都会按相反顺序回滚，
/// 避免出现“testsigning 开了但驱动没装上”的半残状态。
/// </summary>
internal static class DevSetup
{
    public static DevSetupResult Install(
        string stageDir,
        string targetDir,
        Action<string, double?> report,
        CancellationToken cancellationToken)
    {
        var stageDriver = Path.Combine(stageDir, "driver", DevEdition.DriverFileName);
        var stageCert = Path.Combine(stageDir, "cert", DevEdition.DevCertFileName);
        if (!File.Exists(stageDriver))
        {
            throw new InvalidOperationException("安装包缺少内核驱动文件 driver\\" + DevEdition.DriverFileName + "，安装包内容不完整。");
        }

        if (!File.Exists(stageCert))
        {
            throw new InvalidOperationException("安装包缺少测试签名证书 cert\\" + DevEdition.DevCertFileName + "，安装包内容不完整。");
        }

        if (!SetupEngine.IsElevated)
        {
            throw new UnauthorizedAccessException("安装内核驱动与开启测试签名需要管理员权限。");
        }

        cancellationToken.ThrowIfCancellationRequested();

        report("检查系统环境（Secure Boot / BitLocker / HVCI / testsigning）…", 0.87);
        var probe = DevEnvironmentProbe.Probe();
        if (probe.BlockingReason is { } blockReason)
        {
            throw new InvalidOperationException(blockReason);
        }

        if (probe.SoftWarnings.Count > 0)
        {
            foreach (var warning in probe.SoftWarnings)
            {
                report("注意：" + warning, null);
            }
        }

        var previousState = DevInstallState.TryLoad();
        var state = new DevInstallState
        {
            // 重装时保留第一次安装前的 testsigning 原值，绝不把“我们改过的 on”误当成用户原值
            OriginalTestSigning = previousState?.OriginalTestSigning ?? (probe.TestSigningOn ? "on" : "off"),
            TestSigningChanged = previousState?.TestSigningChanged ?? false,
            InstalledAtUtc = DateTime.UtcNow.ToString("o")
        };

        // 1) 备份当前启动项，出问题时用户可对照着恢复
        try
        {
            if (!File.Exists(DevEdition.BcdBackupPath))
            {
                var en = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/enum", "{current}", "/v" }, 10_000);
                if (en.Ok)
                {
                    Directory.CreateDirectory(DevEdition.ProgramDataDir);
                    File.WriteAllText(DevEdition.BcdBackupPath,
                        "WindGird For Development 改动前的 bcdedit /enum {current} /v 备份：\r\n" + en.StdOut);
                    report("已备份当前启动配置到 ProgramData\\WindGird。", null);
                }
            }
        }
        catch
        {
            // 备份失败不阻断，但后面状态文件仍会记录原值
        }

        cancellationToken.ThrowIfCancellationRequested();

        var certAdded = false;
        var driverCopied = false;
        var serviceCreated = false;
        var testSigningTurnedOn = false;

        void Rollback(string reason)
        {
            var notes = new List<string>();
            try
            {
                if (serviceCreated)
                {
                    DevProcess.Run(DevEdition.SystemExe("sc.exe"), new[] { "stop", DevEdition.DriverServiceName }, 15_000);
                    var del = DevProcess.Run(DevEdition.SystemExe("sc.exe"), new[] { "delete", DevEdition.DriverServiceName }, 15_000);
                    if (!del.Ok)
                    {
                        notes.Add("删除内核服务失败：" + del.Combined);
                    }
                }

                if (driverCopied)
                {
                    try
                    {
                        if (File.Exists(DevEdition.DriverInstallPath))
                        {
                            File.Delete(DevEdition.DriverInstallPath);
                        }
                    }
                    catch (Exception ex)
                    {
                        notes.Add("删除驱动文件失败：" + ex.Message);
                    }
                }

                if (certAdded && !string.IsNullOrEmpty(state.DevCertThumbprint))
                {
                    try
                    {
                        CertTools.RemoveMachineRoot(state.DevCertThumbprint);
                        CertTools.RemoveMachineTrustedPublisher(state.DevCertThumbprint);
                    }
                    catch (Exception ex)
                    {
                        notes.Add("移除测试签名证书失败：" + ex.Message);
                    }
                }

                if (testSigningTurnedOn)
                {
                    var off = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/set", "testsigning", "off" }, 15_000);
                    if (!off.Ok)
                    {
                        notes.Add("恢复 testsigning off 失败：" + off.Combined
                                  + "（请手动以管理员身份运行：bcdedit /set testsigning off）");
                    }
                    else
                    {
                        notes.Add("已把 testsigning 恢复为 off（重启后生效）。");
                    }
                }

                if (previousState is not null)
                {
                    previousState.Save();
                }
                else
                {
                    DevInstallState.DeleteState();
                }
            }
            catch (Exception ex)
            {
                notes.Add("回滚过程异常：" + ex.Message);
            }

            var detail = notes.Count > 0 ? " 回滚结果：" + string.Join("；", notes) : string.Empty;
            throw new InvalidOperationException("开发版组件安装失败：" + reason + detail);
        }

        try
        {
            // 2) 导入测试签名证书到“受信任的根证书颁发机构”+“受信任的发布者”
            report("导入测试签名证书（本地计算机 → 受信任根 + 受信任发布者）…", 0.875);
            using (var cert = CertTools.Load(stageCert))
            {
                state.DevCertThumbprint = cert.Thumbprint;
                var rootAdded = CertTools.InstallMachineRoot(cert);
                var pubAdded = CertTools.InstallMachineTrustedPublisher(cert);
                certAdded = rootAdded || pubAdded;
                report("测试签名证书：" + CertTools.Describe(cert) +
                       (certAdded ? "（已导入）" : "（此前已存在）"), 0.88);
            }

            // 3) 把驱动与证书留一份在安装目录（方便排查 / 卸载脚本定位）
            report("写入内核驱动到安装目录…", 0.885);
            try
            {
                var driverDir = Path.Combine(targetDir, "Driver");
                Directory.CreateDirectory(driverDir);
                File.Copy(stageDriver, Path.Combine(driverDir, DevEdition.DriverFileName), true);
                File.Copy(stageCert, Path.Combine(driverDir, DevEdition.DevCertFileName), true);
            }
            catch (Exception ex)
            {
                // 安装目录里的副本只作参考，不阻断主流程
                report("提示：驱动参考副本写入失败（不影响安装）：" + ex.Message, null);
            }

            // 4) 铺驱动到 System32\drivers
            cancellationToken.ThrowIfCancellationRequested();
            report("复制内核驱动到 System32\\drivers…", 0.892);

            // 旧服务若存在先停掉，避免文件被占用
            if (DevEnvironmentProbe.ProbeDriverService())
            {
                DevProcess.Run(DevEdition.SystemExe("sc.exe"), new[] { "stop", DevEdition.DriverServiceName }, 15_000);
            }

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(DevEdition.DriverInstallPath)!);
                File.Copy(stageDriver, DevEdition.DriverInstallPath, true);
                driverCopied = !string.Equals(
                    Path.GetFullPath(stageDriver),
                    Path.GetFullPath(DevEdition.DriverInstallPath),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception ex)
            {
                Rollback("无法写入驱动文件（可能被占用，请重启后重试）：" + ex.Message);
            }

            // 5) 创建内核驱动服务（start= system：重启进入测试签名模式后自动加载）
            report("注册内核驱动服务 WindGirdKernel（系统启动时自动加载）…", 0.895);
            var serviceKey = @"HKLM\SYSTEM\CurrentControlSet\Services\" + DevEdition.DriverServiceName;
            var instanceKey = serviceKey + @"\Instances\WindGirdGuard";
            if (DevEnvironmentProbe.ProbeDriverService())
            {
                DevProcess.Run(DevEdition.SystemExe("sc.exe"), new[] { "delete", DevEdition.DriverServiceName }, 15_000);
                DevProcess.Run(DevEdition.SystemExe("reg.exe"), new[] { "delete", serviceKey, "/f" }, 15_000);
                Thread.Sleep(300);
            }

            // Minifilter 服务必须用 filesys 类型（SERVICE_FILE_SYSTEM_DRIVER），由过滤管理器加载。
            var create = DevProcess.Run(
                DevEdition.SystemExe("sc.exe"),
                new[]
                {
                    "create", DevEdition.DriverServiceName,
                    "type=", "filesys",
                    "start=", "system",
                    "error=", "normal",
                    "binPath=", DevEdition.DriverInstallPath,
                    "DisplayName=", DevEdition.DriverServiceDisplayName
                },
                20_000);
            if (!create.Ok)
            {
                Rollback("创建内核驱动服务失败：" + create.Combined);
            }

            serviceCreated = true;

            // 5.1) Minifilter 实例与高度：FltRegisterFilter/FltStartFiltering 需要读取这两项。
            //      Altitude 385200 为开发版使用的自定义高度，避开常见系统 minifilter 的默认值。
            report("配置 Minifilter 实例与 Altitude…", 0.897);
            var regDefault = DevProcess.Run(
                DevEdition.SystemExe("reg.exe"),
                new[] { "add", serviceKey, "/v", "DefaultInstance", "/t", "REG_SZ", "/d", "WindGirdGuard", "/f" },
                15_000);
            var regAlt = DevProcess.Run(
                DevEdition.SystemExe("reg.exe"),
                new[] { "add", instanceKey, "/v", "Altitude", "/t", "REG_SZ", "/d", "385200", "/f" },
                15_000);
            var regFlags = DevProcess.Run(
                DevEdition.SystemExe("reg.exe"),
                new[] { "add", instanceKey, "/v", "Flags", "/t", "REG_DWORD", "/d", "0", "/f" },
                15_000);
            if (!regDefault.Ok || !regAlt.Ok || !regFlags.Ok)
            {
                Rollback("配置 Minifilter 实例失败：" +
                         regDefault.Combined + regAlt.Combined + regFlags.Combined);
            }

            // 6) 开启测试签名（若原本已经开启则不动）
            if (!probe.TestSigningOn)
            {
                report("执行 bcdedit /set testsigning on …", 0.90);
                var on = DevProcess.Run(
                    DevEdition.SystemExe("bcdedit.exe"),
                    new[] { "/set", "testsigning", "on" },
                    15_000);
                if (!on.Ok)
                {
                    Rollback("bcdedit /set testsigning on 失败：" + on.Combined);
                }

                testSigningTurnedOn = true;
                state.TestSigningChanged = true;
                report("测试签名模式已写入启动配置（重启后生效）。", 0.905);
            }
            else
            {
                report("当前 testsigning 已为开启状态，未重复修改。", 0.905);
            }

            // 7) 若测试签名当前已生效（此前就是 on），可以立即尝试启动驱动验证签名
            var startedNow = false;
            if (probe.TestSigningOn)
            {
                var start = DevProcess.Run(
                    DevEdition.SystemExe("sc.exe"),
                    new[] { "start", DevEdition.DriverServiceName },
                    15_000);
                startedNow = start.Ok;
                if (startedNow)
                {
                    report("内核驱动已立即启动（当前测试签名已生效）。", 0.91);
                }
                else
                {
                    report("提示：驱动暂未启动（" + start.Combined + "），重启后再试。", 0.91);
                }
            }

            // 7) 自定义 UEFI 引导器：写入 ESP + 创建独立启动项（不覆盖原版 bootmgfw）
            try
            {
                BootGuardSetup.Install(stageDir, report, cancellationToken);
            }
            catch (Exception ex)
            {
                Rollback("自定义引导器安装失败：" + ex.Message);
                throw;
            }

            state.Save();

            var rebootRequired = !startedNow;
            return new DevSetupResult(
                DriverInstalled: true,
                TestSigningChanged: state.TestSigningChanged,
                RebootRequired: rebootRequired,
                DriverStartedNow: startedNow,
                Warning: probe.SoftWarnings.Count > 0 ? string.Join(" ", probe.SoftWarnings) : null);
        }
        catch (OperationCanceledException)
        {
            Rollback("用户取消安装。");
            throw;
        }
        catch (InvalidOperationException ex) when (ex.Message.StartsWith("开发版组件安装失败：", StringComparison.Ordinal))
        {
            // Rollback 已经执行并写明了细节
            throw;
        }
        catch (Exception ex)
        {
            Rollback(ex.Message);
            throw;
        }
    }

    /// <summary>
    /// 卸载开发版组件：停用/删除内核服务 → 删驱动文件 → 移除测试签名证书 →
    /// 若安装前 testsigning 是 off，则恢复 off（需要重启生效）。
    /// 不会擅自关闭用户本来就开启的测试签名模式。
    /// </summary>
    public static DevCleanupResult Cleanup(
        string targetDir,
        Action<string, double?> report,
        List<string> warnings)
    {
        var state = DevInstallState.TryLoad();
        var driverRefCer = Path.Combine(targetDir, "Driver", DevEdition.DevCertFileName);
        var hasDevDir = Directory.Exists(Path.Combine(targetDir, "Driver")) ||
                        File.Exists(Path.Combine(targetDir, "Driver", DevEdition.DriverFileName));
        if (state is null && !hasDevDir && !File.Exists(BootGuardSetup.StateFile))
        {
            return new DevCleanupResult(false, false, false, null);
        }

        var removedService = false;
        report("移除 WindGird Boot Guard 启动项与 ESP 文件…", 0.40);
        BootGuardSetup.Cleanup(warnings);

        report("停止并移除内核驱动服务 WindGirdKernel…", 0.42);
        try
        {
            var stop = DevProcess.Run(DevEdition.SystemExe("sc.exe"), new[] { "stop", DevEdition.DriverServiceName }, 15_000);
            // 1052 = 不接受停止控制；驱动正在运行但为 stop 挂起时等一会
            var del = DevProcess.Run(DevEdition.SystemExe("sc.exe"), new[] { "delete", DevEdition.DriverServiceName }, 15_000);
            DevProcess.Run(DevEdition.SystemExe("reg.exe"),
                new[] { "delete", @"HKLM\SYSTEM\CurrentControlSet\Services\" + DevEdition.DriverServiceName, "/f" }, 15_000);
            if (del.Ok)
            {
                removedService = true;
            }
            else if (!del.Combined.Contains("1060", StringComparison.OrdinalIgnoreCase) &&
                     !del.Combined.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add("删除内核驱动服务失败：" + del.Combined.Trim());
            }
        }
        catch (Exception ex)
        {
            warnings.Add("移除内核驱动服务异常：" + ex.Message);
        }

        report("删除内核驱动文件…", 0.435);
        try
        {
            if (File.Exists(DevEdition.DriverInstallPath))
            {
                File.Delete(DevEdition.DriverInstallPath);
            }
        }
        catch (Exception ex)
        {
            warnings.Add("删除驱动文件失败（重启后可手动删除 " + DevEdition.DriverInstallPath + "）：" + ex.Message);
        }

        report("移除测试签名证书…", 0.445);
        try
        {
            var thumb = state?.DevCertThumbprint;
            if (string.IsNullOrWhiteSpace(thumb))
            {
                thumb = CertTools.TryReadThumbprint(driverRefCer);
            }

            if (!string.IsNullOrWhiteSpace(thumb))
            {
                CertTools.RemoveMachineRoot(thumb!);
                CertTools.RemoveMachineTrustedPublisher(thumb!);
            }
        }
        catch (Exception ex)
        {
            warnings.Add("移除测试签名证书失败：" + ex.Message);
        }

        var restored = false;
        var reboot = false;
        if (state is not null && state.OriginalWasOff)
        {
            report("恢复 testsigning 为 off（重装/卸载后恢复原状）…", 0.455);
            var off = DevProcess.Run(DevEdition.SystemExe("bcdedit.exe"), new[] { "/set", "testsigning", "off" }, 15_000);
            if (off.Ok)
            {
                restored = true;
                reboot = true;
            }
            else
            {
                warnings.Add("恢复 testsigning off 失败：" + off.Combined
                             + "（请手动以管理员身份运行：bcdedit /set testsigning off）");
            }
        }
        else if (state is not null && state.OriginalTestSigning == "on")
        {
            report("安装前系统已开启测试签名模式，卸载时保持原状未修改。", 0.455);
        }

        if (state is not null && state.OriginalTestSigning == "unknown")
        {
            warnings.Add("安装时未能读取 testsigning 原值；如果不再需要测试签名，请手动执行：bcdedit /set testsigning off");
        }

        DevInstallState.DeleteState();

        return new DevCleanupResult(
            restored,
            reboot,
            removedService,
            restored ? "testsigning 已恢复为 off，重启后“测试模式”水印消失，游戏/反作弊可恢复正常。" : null);
    }
}