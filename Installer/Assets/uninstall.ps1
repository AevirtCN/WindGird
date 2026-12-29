param(
    [string]$TargetDir = '',
    [switch]$Confirmed,
    [switch]$RemoveUserData,
    [switch]$Silent,
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$PinnedThumbprint = 'CBEA3F2C824671AB848A02ABDDF04EB26DE7BA29'
$scriptPath = $MyInvocation.MyCommand.Path
$DevStatePath = Join-Path $env:ProgramData 'WindGird\dev-state.txt'
$DevDriverPath = Join-Path $env:SystemRoot 'System32\drivers\WindGirdKernel.sys'
$DevServiceName = 'WindGirdKernel'

function Read-DevState {
    $map = @{}
    if (Test-Path -LiteralPath $DevStatePath) {
        try {
            foreach ($line in (Get-Content -LiteralPath $DevStatePath -ErrorAction Stop)) {
                $t = $line.Trim()
                if ($t.Length -eq 0 -or $t.StartsWith('#') -or $t.StartsWith(';')) { continue }
                $i = $t.IndexOf('=')
                if ($i -gt 0) { $map[$t.Substring(0, $i).Trim()] = $t.Substring($i + 1).Trim() }
            }
        } catch { }
    }
    return $map
}

if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    $TargetDir = Split-Path -Parent $scriptPath
}
$TargetDir = [System.IO.Path]::GetFullPath($TargetDir)
$DevMarkerPath = Join-Path $TargetDir 'dev-edition.flag'
$DevCertRefPath = Join-Path $TargetDir 'Driver\WindGirdDev.cer'
$devState = Read-DevState
$isDev = (Test-Path -LiteralPath $DevStatePath) -or (Test-Path -LiteralPath (Join-Path $TargetDir 'Driver\WindGirdKernel.sys')) -or (Test-Path -LiteralPath (Join-Path $TargetDir 'Driver'))

function Test-Admin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Show-ConfirmDialog {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = if ($isDev) { '卸载 WindGird For Development' } else { '卸载 WindGird Plus' }
    $devExtra = if ($isDev) { 86 } else { 0 }
    $form.ClientSize = New-Object System.Drawing.Size(500, (330 + $devExtra))
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)
    $form.BackColor = [System.Drawing.Color]::White

    $iconPath = Join-Path $TargetDir 'Assets\WindGird.ico'
    if (Test-Path -LiteralPath $iconPath) {
        try { $form.Icon = New-Object System.Drawing.Icon($iconPath) } catch { }
    }

    $title = New-Object System.Windows.Forms.Label
    $title.Text = if ($isDev) { '卸载 WindGird For Development' } else { '卸载 WindGird Plus' }
    $title.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 15, [System.Drawing.FontStyle]::Bold)
    $title.Location = New-Object System.Drawing.Point(24, 20)
    $title.AutoSize = $true
    $form.Controls.Add($title)

    if ($isDev) {
        $devWarn = New-Object System.Windows.Forms.Label
        $devWarn.Text = '开发版提示：卸载会删除内核驱动 WindGirdKernel，并把 testsigning 恢复为安装前的状态（若安装前为关闭则执行 bcdedit /set testsigning off，需要重启后“测试模式”才会退出，游戏/反作弊才能恢复）。'
        $devWarn.ForeColor = [System.Drawing.Color]::FromArgb(179, 38, 30)
        $devWarn.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 8.5, [System.Drawing.FontStyle]::Bold)
        $devWarn.Location = New-Object System.Drawing.Point(26, 62)
        $devWarn.Size = New-Object System.Drawing.Size(448, 62)
        $form.Controls.Add($devWarn)
    }

    $desc = New-Object System.Windows.Forms.Label
    $desc.Text = "将移除安装目录、桌面与开始菜单快捷方式、右键菜单、系统「应用和功能」卸载项，以及本程序安装的根证书。`r`n`r`n如果在设置里开启了实时防护或后台进程，会先结束正在运行的 WindGird。"
    $desc.Location = New-Object System.Drawing.Point(26, (66 + $devExtra))
    $desc.Size = New-Object System.Drawing.Size(448, 76)
    $form.Controls.Add($desc)

    $check = New-Object System.Windows.Forms.CheckBox
    $check.Text = '同时删除本机用户数据（设置、隔离区、历史、信任区、OAuth 凭据）'
    $check.Location = New-Object System.Drawing.Point(26, (158 + $devExtra))
    $check.AutoSize = $true
    $form.Controls.Add($check)

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = '不勾选时会保留用户数据，方便以后重装后继续使用。'
    $hint.ForeColor = [System.Drawing.Color]::DimGray
    $hint.Location = New-Object System.Drawing.Point(46, (186 + $devExtra))
    $hint.AutoSize = $true
    $form.Controls.Add($hint)

    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = '取消'
    $cancel.Size = New-Object System.Drawing.Size(100, 34)
    $cancel.Location = New-Object System.Drawing.Point(272, (270 + $devExtra))
    $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.Controls.Add($cancel)

    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = '卸载'
    $ok.Size = New-Object System.Drawing.Size(100, 34)
    $ok.Location = New-Object System.Drawing.Point(384, (270 + $devExtra))
    $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.Controls.Add($ok)

    $form.AcceptButton = $ok
    $form.CancelButton = $cancel

    $result = $form.ShowDialog()
    $removeData = $check.Checked
    $form.Dispose()
    return [pscustomobject]@{
        Confirmed  = ($result -eq [System.Windows.Forms.DialogResult]::OK)
        RemoveData = $removeData
    }
}

function Remove-TreeSafe([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    if (Test-Path -LiteralPath $Path) {
        try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    }
}

# 1) 先确认（除脚本化调用带 -Confirmed 外）
if (-not $Confirmed) {
    $choice = Show-ConfirmDialog
    if (-not $choice.Confirmed) {
        exit 0
    }
    $RemoveUserData = $choice.RemoveData

    if (-not (Test-Admin)) {
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -TargetDir "{1}" -Confirmed -Elevated' -f $scriptPath, $TargetDir
        if ($RemoveUserData) {
            $argLine = $argLine + ' -RemoveUserData'
        }
        try {
            Start-Process -FilePath $ps -Verb RunAs -ArgumentList $argLine | Out-Null
        } catch {
            [System.Windows.Forms.MessageBox]::Show('需要管理员权限才能卸载 WindGird Plus。', '卸载 WindGird', 'OK', 'Warning') | Out-Null
            exit 1
        }
        exit 0
    }
}

$warnings = New-Object System.Collections.Generic.List[string]
$isAdmin = Test-Admin

# 2) 停止主程序进程
try {
    Get-Process -Name 'WindGird' -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    Start-Sleep -Milliseconds 800
} catch {
    $warnings.Add('结束进程失败：' + $_.Exception.Message)
}

# 2.5) 开发版：移除内核驱动服务 / 驱动文件 / 测试签名证书，并恢复 testsigning
$devRestoredTestSigning = $false
$devNeedsReboot = $false
if ($isDev) {
    # 移除 WindGird Boot Guard：删除独立启动项与 ESP 中的 \EFI\WindGird
    try {
        $bgState = Join-Path $env:ProgramData 'WindGird\bootguard-state.txt'
        $bgGuid = $null
        if (Test-Path -LiteralPath $bgState) {
            foreach ($line in Get-Content -LiteralPath $bgState -ErrorAction SilentlyContinue) {
                if ($line -match '^guid=(\{[0-9a-fA-F-]+\})') { $bgGuid = $Matches[1]; break }
            }
        }
        if ($bgGuid) {
            & bcdedit.exe /set '{fwbootmgr}' displayorder $bgGuid /remove 2>$null | Out-Null
            & bcdedit.exe /delete $bgGuid /f 2>$null | Out-Null
        }
        $espLetter = $null
        foreach ($c in [char[]]'TUVWXYZ') {
            $rootPath = ($c + ':') + '\'
            if (Test-Path -LiteralPath $rootPath) { continue }
            & mountvol.exe ($c + ':') /S 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath ($rootPath + 'EFI'))) { $espLetter = $c; break }
        }
        if ($espLetter) {
            $bgDir = ($espLetter + ':') + '\EFI\WindGird'
            if (Test-Path -LiteralPath $bgDir) { Remove-Item -LiteralPath $bgDir -Recurse -Force -ErrorAction SilentlyContinue }
            & mountvol.exe ($espLetter + ':') /D 2>$null | Out-Null
        } else {
            $warnings.Add('未能挂载 ESP 清理 WindGird Boot Guard，请手动删除 \EFI\WindGird。')
        }
        if (Test-Path -LiteralPath $bgState) { Remove-Item -LiteralPath $bgState -Force -ErrorAction SilentlyContinue }
    } catch {
        $warnings.Add('移除 WindGird Boot Guard 失败：' + $_.Exception.Message)
    }

    try {
        & sc.exe stop $DevServiceName 2>$null | Out-Null
        & sc.exe delete $DevServiceName 2>$null | Out-Null
    } catch {
        $warnings.Add('移除内核驱动服务失败：' + $_.Exception.Message)
    }

    try {
        if (Test-Path -LiteralPath $DevDriverPath) {
            Remove-Item -LiteralPath $DevDriverPath -Force -ErrorAction Stop
        }
    } catch {
        $warnings.Add('删除驱动文件失败（重启后可手动删除 ' + $DevDriverPath + '）：' + $_.Exception.Message)
    }

    try {
        $devThumb = ''
        if ($devState.ContainsKey('DevCertThumbprint')) { $devThumb = $devState['DevCertThumbprint'] }
        if ([string]::IsNullOrWhiteSpace($devThumb) -and (Test-Path -LiteralPath $DevCertRefPath)) {
            try {
                $devThumb = ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($DevCertRefPath)).Thumbprint
            } catch { }
        }
        if (-not [string]::IsNullOrWhiteSpace($devThumb)) {
            foreach ($store in @('Root', 'TrustedPublisher')) {
                $cp = 'Cert:\LocalMachine\' + $store + '\' + $devThumb
                if (Test-Path -LiteralPath $cp) {
                    Remove-Item -LiteralPath $cp -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } catch {
        $warnings.Add('移除测试签名证书失败：' + $_.Exception.Message)
    }

    $origTs = ''
    if ($devState.ContainsKey('OriginalTestSigning')) { $origTs = $devState['OriginalTestSigning'].ToLowerInvariant() }
    if ($origTs -eq 'off') {
        try {
            & bcdedit.exe /set testsigning off | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $devRestoredTestSigning = $true
                $devNeedsReboot = $true
            } else {
                $warnings.Add('恢复 testsigning off 失败，请手动以管理员身份运行：bcdedit /set testsigning off')
            }
        } catch {
            $warnings.Add('恢复 testsigning off 失败：' + $_.Exception.Message)
        }
    } elseif ($origTs -eq 'on') {
        # 安装前就已开启，保持用户原状
    } else {
        $warnings.Add('未找到安装前的 testsigning 原值记录；如果不再需要测试签名，请手动运行：bcdedit /set testsigning off')
    }

    try { if (Test-Path -LiteralPath $DevStatePath) { Remove-Item -LiteralPath $DevStatePath -Force } } catch { }
}

# 3) 移除当前用户右键菜单（直接删 HKCU，不依赖主程序还能启动）
foreach ($sub in @('Software\Classes\*\shell\WindGird.Scan', 'Software\Classes\Directory\shell\WindGird.Scan')) {
    try {
        $key = 'HKCU:\' + $sub
        if (Test-Path -LiteralPath $key) {
            Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
        }
    } catch {
        $warnings.Add('移除右键菜单失败：' + $_.Exception.Message)
    }
}

# 4) 移除本程序安装的根证书（只删钉死指纹的那一张）
try {
    $certPath = 'Cert:\LocalMachine\Root\' + $PinnedThumbprint
    if (Test-Path -LiteralPath $certPath) {
        Remove-Item -LiteralPath $certPath -Force -ErrorAction Stop
    }
} catch {
    $warnings.Add('移除根证书失败（可稍后在 certmgr.msc 中手动删除）：' + $_.Exception.Message)
}

# 5) 移除“应用和功能”卸载项（HKLM / HKCU 都清）
foreach ($root in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WindGirdPlus',
                    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WindGirdPlus',
                    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WindGirdForDevelopment',
                    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WindGirdForDevelopment')) {
    try {
        if (Test-Path -LiteralPath $root) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    } catch {
        $warnings.Add('移除系统卸载项失败：' + $_.Exception.Message)
    }
}

# 5.5) 移除当前用户开机自启项及 Windows 启动管理标记
foreach ($runKey in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                     'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run')) {
    try {
        if (Test-Path -LiteralPath $runKey) {
            Remove-ItemProperty -LiteralPath $runKey -Name 'WindGirdPlus' -ErrorAction SilentlyContinue
        }
    } catch {
        $warnings.Add('移除开机自启项失败：' + $_.Exception.Message)
    }
}

# 6) 删除快捷方式
try {
    $desktopUser = [Environment]::GetFolderPath('DesktopDirectory')
    $desktopCommon = [Environment]::GetFolderPath('CommonDesktopDirectory')
    foreach ($dir in @($desktopUser, $desktopCommon)) {
        if ([string]::IsNullOrWhiteSpace($dir)) { continue }
        Remove-TreeSafe (Join-Path $dir 'WindGird Plus.lnk')
        Remove-TreeSafe (Join-Path $dir 'WindGird For Development.lnk')
    }

    $programsUser = [Environment]::GetFolderPath('Programs')
    $programsCommon = [Environment]::GetFolderPath('CommonPrograms')
    foreach ($dir in @($programsUser, $programsCommon)) {
        if ([string]::IsNullOrWhiteSpace($dir)) { continue }
        Remove-TreeSafe (Join-Path $dir 'WindGird')
        Remove-TreeSafe (Join-Path $dir 'WindGird For Development')
    }
} catch {
    $warnings.Add('清理快捷方式失败：' + $_.Exception.Message)
}

# 7) 按需删除用户数据
if ($RemoveUserData) {
    try {
        $local = Join-Path $env:LOCALAPPDATA 'WindGird'
        if (Test-Path -LiteralPath $local) {
            Remove-TreeSafe $local
        }
        $roaming = Join-Path $env:APPDATA 'WindGird'
        if (Test-Path -LiteralPath $roaming) {
            Remove-TreeSafe $roaming
        }
    } catch {
        $warnings.Add('删除用户数据失败：' + $_.Exception.Message)
    }
}

# 8) 删除安装目录（脚本自身就在这个目录里，先切出工作目录再删）
$remaining = $false
try {
    Set-Location -LiteralPath $env:TEMP
    if (Test-Path -LiteralPath $TargetDir) {
        for ($i = 0; $i -lt 4; $i++) {
            try {
                Remove-Item -LiteralPath $TargetDir -Recurse -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Milliseconds 500
            }
        }
        if (Test-Path -LiteralPath $TargetDir) {
            $remaining = $true
            # 仍有被占用的文件时，交给系统在进程退出后清理
            $cleanup = '/c ping -n 3 127.0.0.1 >nul & rmdir /s /q "{0}"' -f $TargetDir
            try {
                Start-Process -FilePath 'cmd.exe' -ArgumentList $cleanup -WindowStyle Hidden | Out-Null
            } catch { }
        }
    }
} catch {
    $remaining = $true
    $warnings.Add('删除安装目录失败：' + $_.Exception.Message)
}

# 9) 结果提示
if (-not $Silent) {
    $msg = if ($isDev) { 'WindGird For Development 已卸载。' } else { 'WindGird Plus 已卸载。' }
    if ($isDev) {
        $msg += "`r`n内核驱动服务与测试签名证书已移除。"
        if ($devRestoredTestSigning) {
            $msg += "`r`n已恢复 testsigning off：请重启电脑退出“测试模式”，重启后桌面水印消失、游戏/反作弊恢复正常。"
        } elseif ($devNeedsReboot) {
            $msg += "`r`n需要重启电脑完成清理。"
        }
    }
    if ($RemoveUserData) {
        $msg += "`r`n用户数据（设置、隔离区、历史、OAuth 凭据）已删除。"
    } else {
        $msg += "`r`n用户数据已保留：%LOCALAPPDATA%\WindGird。"
    }
    if ($remaining) {
        $msg += "`r`n`r`n安装目录里有文件正被占用，已安排进程退出后自动清理。如果仍然残留，可稍后手动删除：`r`n$TargetDir"
    }
    if ($warnings.Count -gt 0) {
        $msg += "`r`n`r`n以下步骤未完全成功：`r`n- " + ($warnings -join "`r`n- ")
    }
    [System.Windows.Forms.MessageBox]::Show($msg, ($isDev ? '卸载 WindGird For Development' : '卸载 WindGird Plus'), 'OK', 'Information') | Out-Null
}

if ($warnings.Count -gt 0 -or $remaining) {
    exit 1
}
exit 0