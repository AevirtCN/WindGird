#requires -Version 7.0
<#
    生成 “WindGird For Development” 测试签名证书（自签根 + 代码签名 / 内核模式代码签名 EKU）。

    产物（全部在 signing\dev\ 下，已被 .gitignore 忽略，绝不入库）：
      WindGirdDev.pfx      含私钥（签名驱动用）
      WindGirdDev.cer      公钥（随安装包分发，安装程序导入 本地计算机\受信任根 + 受信任发布者）
      cert-pass.txt        PFX 密码（构建机本地保存）
      thumbprint.txt       证书指纹

    用法：
      pwsh -File tools\make-dev-cert.ps1
      pwsh -File tools\make-dev-cert.ps1 -Force     # 强制重新生成
#>
param(
    [switch]$Force,
    [string]$Password = ''
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root 'signing\dev'
$pfxPath = Join-Path $dir 'WindGirdDev.pfx'
$cerPath = Join-Path $dir 'WindGirdDev.cer'
$passPath = Join-Path $dir 'cert-pass.txt'
$thumbPath = Join-Path $dir 'thumbprint.txt'

New-Item -ItemType Directory -Force -Path $dir | Out-Null

# 已有证书且未过期（剩余 > 30 天）时复用，避免每次构建指纹变化
if (-not $Force -and (Test-Path $pfxPath) -and (Test-Path $cerPath) -and (Test-Path $passPath)) {
    try {
        $existing = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cerPath)
        if ($existing.NotAfter -gt (Get-Date).AddDays(30)) {
            Write-Host ("[dev-cert] 复用已有测试证书：{0}（有效期至 {1:yyyy-MM-dd}）" -f $existing.Thumbprint, $existing.NotAfter) -ForegroundColor DarkGray
            $existing.Thumbprint | Set-Content -Path $thumbPath -Encoding ascii
            return
        }
    }
    catch {
        Write-Warning '已有测试证书读取失败，将重新生成。'
    }
}

if ([string]::IsNullOrWhiteSpace($Password)) {
    if ($env:WINDGIRD_DEV_CERT_PASS) {
        $Password = $env:WINDGIRD_DEV_CERT_PASS
    }
    elseif (Test-Path $passPath) {
        $Password = (Get-Content -Raw -Path $passPath).Trim()
    }
    else {
        $bytes = New-Object byte[] 24
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $Password = [Convert]::ToBase64String($bytes).Replace('+', 'A').Replace('/', 'B').Replace('=', 'C')
    }
}

$subject = 'CN=WindGird Dev Test Signing, O=Arisx Studio, C=CN'
$rsa = [System.Security.Cryptography.RSA]::Create(3072)
$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    $subject,
    $rsa,
    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

# 自签根（CA=true），会同时进“受信任的根证书颁发机构”和“受信任的发布者”
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CertSign -bor
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign,
        $true))

$eku = [System.Security.Cryptography.OidCollection]::new()
[void]$eku.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3', 'Code Signing'))
# 内核模式代码签名 EKU（1.3.6.1.4.1.311.61.1.1），让签名同时满足用户态与内核态校验
[void]$eku.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.4.1.311.61.1.1', 'Kernel Mode Code Signing'))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $true))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false))

$notBefore = (Get-Date).AddDays(-1)
$notAfter = (Get-Date).AddYears(5)
$cert = $req.CreateSelfSigned($notBefore, $notAfter)

[System.IO.File]::WriteAllBytes($pfxPath, $cert.Export(
    [System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Password))
[System.IO.File]::WriteAllBytes($cerPath, $cert.Export(
    [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
$Password | Set-Content -Path $passPath -Encoding ascii -NoNewline
$cert.Thumbprint | Set-Content -Path $thumbPath -Encoding ascii

# 校验 PFX 可正常重新打开
$reloaded = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $pfxPath, $Password,
    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)

[pscustomobject]@{
    Subject        = $reloaded.Subject
    Thumbprint     = $reloaded.Thumbprint
    NotBefore      = $reloaded.NotBefore.ToString('yyyy-MM-dd HH:mm')
    NotAfter       = $reloaded.NotAfter.ToString('yyyy-MM-dd HH:mm')
    HasPrivateKey  = $reloaded.HasPrivateKey
    KeySize        = $reloaded.PublicKey.Key.KeySize
    Pfx            = $pfxPath
    Cer            = $cerPath
} | Format-List

Write-Host '[dev-cert] 测试签名证书已生成（仅供本地开发测试，请勿用于生产分发）。' -ForegroundColor Yellow