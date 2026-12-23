using System.Security.Cryptography.X509Certificates;

namespace WindGird.Setup.Services;

/// <summary>
/// 根证书安装。装到“本地计算机 / 受信任的根证书颁发机构”，
/// 这样资源管理器属性页、WinVerifyTrust 校验、系统的签名验证链路都认这张证书。
/// 需要管理员权限，非管理员会抛 <see cref="UnauthorizedAccessException"/>。
/// </summary>
internal static class CertTools
{
    public static X509Certificate2 Load(string cerPath)
    {
        if (!File.Exists(cerPath))
        {
            throw new FileNotFoundException("安装包里没有证书文件。", cerPath);
        }

        var cert = new X509Certificate2(cerPath);
        if (!cert.HasPrivateKey)
        {
            // 安装包只带公钥证书（.cer），私钥留在发布方的 signing 目录里，绝不外发
            return cert;
        }

        return cert;
    }

    /// <summary>这张证书是不是已经在“本地计算机 / 受信任的根证书颁发机构”里了。</summary>
    public static bool IsInMachineRoot(string thumbprint)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return store.Certificates
            .Find(X509FindType.FindByThumbprint, thumbprint, false)
            .Count > 0;
    }

    /// <summary>把证书装进本地计算机的受信任根。重复安装是幂等的。</summary>
    public static bool InstallMachineRoot(X509Certificate2 cert)
    {
        if (IsInMachineRoot(cert.Thumbprint))
        {
            return false;
        }

        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(cert);
        return true;
    }

    /// <summary>卸载时把证书摘掉（只在“这是本程序装的那一张”时才动）。</summary>
    public static bool RemoveMachineRoot(string thumbprint)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        var hits = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        if (hits.Count == 0)
        {
            return false;
        }

        foreach (var cert in hits)
        {
            store.Remove(cert);
        }

        return true;
    }

    /// <summary>开发版测试签名证书：是否已在本机“受信任的发布者”里。</summary>
    public static bool IsInMachineTrustedPublisher(string thumbprint)
    {
        using var store = new X509Store(StoreName.TrustedPublisher, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return store.Certificates
            .Find(X509FindType.FindByThumbprint, thumbprint, false)
            .Count > 0;
    }

    /// <summary>测试签名驱动要求证书同时在本机受信任根 + 受信任发布者里。重复安装是幂等的。</summary>
    public static bool InstallMachineTrustedPublisher(X509Certificate2 cert)
    {
        if (IsInMachineTrustedPublisher(cert.Thumbprint))
        {
            return false;
        }

        using var store = new X509Store(StoreName.TrustedPublisher, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(cert);
        return true;
    }

    public static bool RemoveMachineTrustedPublisher(string thumbprint)
    {
        using var store = new X509Store(StoreName.TrustedPublisher, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        var hits = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        if (hits.Count == 0)
        {
            return false;
        }

        foreach (var cert in hits)
        {
            store.Remove(cert);
        }

        return true;
    }

    /// <summary>从 .cer 文件读取指纹（不导入）；文件不存在或损坏时返回空串。</summary>
    public static string TryReadThumbprint(string cerPath)
    {
        try
        {
            if (!File.Exists(cerPath))
            {
                return string.Empty;
            }

            using var cert = new X509Certificate2(cerPath);
            return cert.Thumbprint;
        }
        catch
        {
            return string.Empty;
        }
    }

    /// <summary>证书一句话描述，给界面和日志用。</summary>
    public static string Describe(X509Certificate2 cert) =>
        $"{cert.Subject} · 指纹 {cert.Thumbprint} · 有效期至 {cert.NotAfter:yyyy-MM-dd}";
}
