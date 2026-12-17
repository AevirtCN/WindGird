# 生成 WindGird 代码签名证书（纯 .NET API，不依赖 certreq/makecert/OpenSSL）
# 输出：signing\WindGird.pfx（含私钥，带密码）、signing\WindGird.cer（公钥）、signing\thumbprint.txt
# 同时把公钥导入 CurrentUser\Root 与 CurrentUser\TrustedPublisher，否则 WinVerifyTrust 会判"不受信任的根"

$ErrorActionPreference = 'Stop'

$root      = Split-Path -Parent $PSScriptRoot
$signing   = Join-Path $root 'signing'
$subject   = 'CN=WindGird, O=Arisx Studio, S=Heilongjiang, L=Harbin, C=CN'
$pfxPath   = Join-Path $signing 'WindGird.pfx'
$cerPath   = Join-Path $signing 'WindGird.cer'
$thumbPath = Join-Path $signing 'thumbprint.txt'
$password  = 'AevirtCN123456789@'

New-Item -ItemType Directory -Force -Path $signing | Out-Null

$rsa = [System.Security.Cryptography.RSA]::Create(3072)
$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    $subject,
    $rsa,
    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $false))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))

$eku = [System.Security.Cryptography.OidCollection]::new()
[void]$eku.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3', 'Code Signing'))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $true))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false))

$notBefore = (Get-Date).AddDays(-1)
$notAfter  = (Get-Date).AddYears(10)
$cert = $req.CreateSelfSigned($notBefore, $notAfter)

$secure = ConvertTo-SecureString -String $password -Force -AsPlainText
[System.IO.File]::WriteAllBytes($pfxPath, $cert.Export(
    [System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
[System.IO.File]::WriteAllBytes($cerPath, $cert.Export(
    [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))

Import-Certificate -CertStoreLocation 'Cert:\CurrentUser\Root' -FilePath $cerPath | Out-Null
Import-Certificate -CertStoreLocation 'Cert:\CurrentUser\TrustedPublisher' -FilePath $cerPath | Out-Null

$cert.Thumbprint | Set-Content -Path $thumbPath -Encoding ascii

# 校验：从 PFX 重新载入，确认私钥可用、EKU 正确
$reloaded = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $pfxPath, $password,
    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
$ekus = ($reloaded.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })

[pscustomobject]@{
    Subject      = $reloaded.Subject
    Thumbprint   = $reloaded.Thumbprint
    NotBefore    = $reloaded.NotBefore.ToString('yyyy-MM-dd HH:mm')
    NotAfter     = $reloaded.NotAfter.ToString('yyyy-MM-dd HH:mm')
    HasPrivateKey= $reloaded.HasPrivateKey
    KeySize      = $reloaded.PublicKey.Key.KeySize
    HasCodeSignEku = [bool]($ekus -and $ekus.Format($false) -match '1\.3\.6\.1\.5\.5\.7\.3\.3')
    Pfx          = $pfxPath
    Cer          = $cerPath
} | Format-List
