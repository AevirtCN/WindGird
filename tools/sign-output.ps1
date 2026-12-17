# 给 WindGird 的构建产物打 Authenticode 签名（发布者：WindGird / Arisx Studio）
# 用法：pwsh -File tools\sign-output.ps1 -Path <输出目录>
# 说明：证书与密码在同一仓库的 signing\ 下，仅供本机开发/自用；对外分发请换成正规 CA 证书。

param(
    [Parameter(Mandatory = $true)][string]$Path,
    [switch]$Recurse
)

$ErrorActionPreference = 'Stop'
$Path = $Path.TrimEnd('\')

$root    = Split-Path -Parent $PSScriptRoot
$pfx     = Join-Path $root 'signing\WindGird.pfx'
$pfxPass = 'AevirtCN123456789@'

if (-not (Test-Path -LiteralPath $pfx)) {
    Write-Error "找不到签名证书：$pfx"
}
if (-not (Test-Path -LiteralPath $Path)) {
    Write-Error "找不到输出目录：$Path"
}

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $pfx, $pfxPass,
    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)

$targets = Get-ChildItem -LiteralPath $Path -File -Recurse:$Recurse |
    Where-Object { $_.Extension -in '.exe', '.dll' -and $_.Name -like 'WindGird*' }

$signed = 0
$failed = 0
foreach ($file in $targets) {
    try {
        # 已经签过且指纹一致就跳过，避免每次构建重复写文件
        $existing = Get-AuthenticodeSignature -FilePath $file.FullName
        if ($existing.SignerCertificate -and $existing.SignerCertificate.Thumbprint -eq $cert.Thumbprint) {
            continue
        }

        $result = Set-AuthenticodeSignature -FilePath $file.FullName -Certificate $cert -HashAlgorithm SHA256
        if ($result.Status -in 'Valid', 'UnknownError') {
            # UnknownError = 签名有效但自签根不在系统信任列表；由程序内的指纹钉死逻辑判定
            $signed++
        }
        else {
            $failed++
            Write-Warning ("签名失败 {0}：{1}" -f $file.Name, $result.StatusMessage)
        }
    }
    catch {
        $failed++
        Write-Warning ("签名异常 {0}：{1}" -f $file.Name, $_.Exception.Message)
    }
}

Write-Host ("[sign] 已签名 {0} 个，失败 {1} 个，证书 {2}" -f $signed, $failed, $cert.Thumbprint)


