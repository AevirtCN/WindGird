# 组装"单层载荷"目录，供云主机用 7z 极限压缩
#
# 为什么要有这一步：
#   旧做法是双层压缩——主程序 180MB 先压成 payload.7z（约 49MB），塞进安装器 exe，
#   再把整个安装器目录压一遍。外层根本压不动里面那 49MB，等于白背 49MB 死重。
#   现在改成一层：app\ + cert\ + installer\（安装器本体只剩 0.7MB，不带载荷）一起压，
#   同一套 .NET 运行时在 app 和 installer 里各有一份，solid 压缩能直接去重。
#   实测 88.4 MB → 50.6 MB，最终单文件 exe 159.55 MB → 121.82 MB。
#
# 前置：dist\payload（app + cert）与 dist\setup-nopayload（不带载荷的安装器）已就绪
#   - dist\payload 由 build-setup.ps1 的前三步产出
#   - dist\setup-nopayload 用 dotnet publish Installer\WindGird.Setup.csproj -o dist\setup-nopayload
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File tools\build-merged.ps1
#   然后把 dist\merged 传到云主机，用：
#     7z a -t7z -m0=BCJ2 -m1=LZMA2:d=192m -m2=LZMA2:d=64m -m3=LZMA2:d=64m `
#        -mb0:1 -mb0s1:2 -mb0s2:3 -ms=on -mmt=1 -mx=9 merged.7z ./merged/*
#   取回后：powershell -File tools\make-single.ps1 -Archive <merged.7z> -SkipBuild

param(
    [string]$Out = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'

if (-not $Out) { $Out = Join-Path $dist 'merged' }

$appSrc = Join-Path $dist 'payload\app'
$certSrc = Join-Path $dist 'payload\cert'
$setupSrc = Join-Path $dist 'setup-nopayload'
$setupExe = Join-Path $setupSrc 'WindGirdSetup.exe'

foreach ($p in @($appSrc, $certSrc, $setupSrc)) {
    if (-not (Test-Path $p)) { throw "缺少输入目录：$p（先跑 build-setup.ps1 / dotnet publish）" }
}

# 安装器本体不该再带尾部载荷，超过 5MB 说明拿到的是旧的双层版本
$exeSize = (Get-Item $setupExe).Length
if ($exeSize -gt 5MB) {
    throw ("安装器仍带着载荷（{0:N0} 字节）。请重新 publish 到 dist\setup-nopayload：" -f $exeSize) +
          "`n  dotnet publish Installer\WindGird.Setup.csproj -c Release -r win-x64 --self-contained true -o dist\setup-nopayload"
}

# WinUI 3 首次 clean publish 偶尔会漏掉主程序集 WindGirdSetup.dll（只有 exe/deps/runtimeconfig），
# 这样单文件安装包解包后启动安装向导会直接 0x8000809A 闪退。这里强制校验并在可能时从构建输出补齐。
$requiredSetupFiles = @('WindGirdSetup.exe', 'WindGirdSetup.dll', 'WindGirdSetup.deps.json', 'WindGirdSetup.runtimeconfig.json', 'resources.pri')
$buildOut = Join-Path $root 'Installer\bin\Release\net8.0-windows10.0.19041.0\win-x64'
foreach ($name in $requiredSetupFiles) {
    $target = Join-Path $setupSrc $name
    if (Test-Path $target) { continue }
    $fallback = Join-Path $buildOut $name
    if (Test-Path $fallback) {
        Copy-Item $fallback $target -Force
        Write-Host ("[补全] setup-nopayload 缺少 {0}，已从构建输出复制" -f $name) -ForegroundColor Yellow
    }
    else {
        throw "setup-nopayload 缺少关键文件：$name（请重新 publish Installer\WindGird.Setup.csproj 后再组装）"
    }
}

Write-Host '[1/3] 清空输出目录' -ForegroundColor Cyan
if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
New-Item -ItemType Directory -Path $Out -Force | Out-Null

Write-Host '[2/3] 铺主程序与证书' -ForegroundColor Cyan
Copy-Item $appSrc (Join-Path $Out 'app') -Recurse -Force
Copy-Item $certSrc (Join-Path $Out 'cert') -Recurse -Force

Write-Host '[3/3] 铺安装器本体' -ForegroundColor Cyan
$installerOut = Join-Path $Out 'installer'
New-Item -ItemType Directory -Path $installerOut -Force | Out-Null
Copy-Item (Join-Path $setupSrc '*') $installerOut -Recurse -Force -Exclude 'config.txt'

$files = (Get-ChildItem $Out -Recurse -File).Count
$size = (Get-ChildItem $Out -Recurse -File | Measure-Object Length -Sum).Sum / 1MB

Write-Host ''
Write-Host ("完成：{0}" -f $Out) -ForegroundColor Green
Write-Host ("      {0} 个文件 / {1:N1} MB（压缩前）" -f $files, $size)
Write-Host '下一步：把这个目录传到云主机压成 merged.7z，再用 make-single.ps1 -Archive 打包。' -ForegroundColor DarkGray