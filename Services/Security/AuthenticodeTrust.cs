using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace WindGird.UI.Services.Security;

/// <summary>
/// 按"发布者签名"放行文件，替掉原来的路径白名单。
///
/// 为什么不用路径白名单：目录名是任何人都能写的。病毒只要把自己释放到
/// <c>obj\</c> 或程序自己的 bin 目录下，就能白拿一张免检通行证 —— 那等于没人机验证。
///
/// 现在的判定是"密码学身份"：
///   1. <c>WinVerifyTrust</c> 用 WinTrust 的 Authenticode 策略验一遍 PE 的签名与文件哈希。
///      结果接受两种：0（完全可信）、0x800B0109（签名有效，但根证书不在系统信任列表里）。
///      后者可以接受，因为本工具自己的证书是自签的、没有走 CA，签名本身仍然是有效的。
///   2. 再从文件里取出实际签名证书，比对指纹是否等于配置里钉死的那一张。
///      指纹对不上（别人拿自己的证书签的）一律不认，这样"签名有效"不会变成万能通行证。
///
/// 两步都过 → 判定为该发布者的合法产物。改文件一个字节，第 1 步的哈希校验就会失败。
/// </summary>
public static class AuthenticodeTrust
{
    /// <summary>
    /// 默认钉死的发布者证书指纹：CN=WindGird, O=Arisx Studio, S=Heilongjiang, L=Harbin, C=CN。
    /// 可通过 AppSettings.TrustedPublisherThumbprint 覆盖（换证书时只改配置，不用改代码）。
    /// </summary>
    public const string DefaultPublisherThumbprint = "61BFEB13461B071E12096B904DD917B050747945";

    /// <summary>旧发布者证书指纹（V1.2.0 及以前）。仅用于老配置迁移和卸载清理。</summary>
    public const string LegacyPublisherThumbprint = "CBEA3F2C824671AB848A02ABDDF04EB26DE7BA29";

    private const int TrustENoSignature = unchecked((int)0x800B0100);
    private const int TrustEUntrustedRoot = unchecked((int)0x800B0109);
    private const int TrustEBadDigest = unchecked((int)0x80096010);

    private static readonly ConcurrentDictionary<string, (long Length, long Ticks, bool Ok, string Subject, string Thumbprint)> Cache = new(StringComparer.OrdinalIgnoreCase);

    private const int CacheLimit = 4096;

    private static int _trustedHits;
    private static int _microsoftHits;
    private static int _foreignSigners;
    private static int _unsignedOrBroken;

    /// <summary>累计命中本程序钉死发布者的次数。</summary>
    public static int TrustedHits => Volatile.Read(ref _trustedHits);

    /// <summary>累计命中 Microsoft 签名的次数。</summary>
    public static int MicrosoftHits => Volatile.Read(ref _microsoftHits);

    /// <summary>累计"签名有效但不是我们这张证书"的次数。</summary>
    public static int ForeignSigners => Volatile.Read(ref _foreignSigners);

    /// <summary>累计"无签名或签名已损坏"的次数。</summary>
    public static int UnsignedOrBroken => Volatile.Read(ref _unsignedOrBroken);

    /// <summary>该文件是否由指定的发布者证书签名，且签名本身有效。</summary>
    public static bool IsTrustedPublisher(string path, string? pinnedThumbprint, out string signerSubject)
    {
        signerSubject = string.Empty;

        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return false;
        }

        var pin = Normalize(pinnedThumbprint);
        if (pin.Length == 0)
        {
            return false;
        }

        try
        {
            var info = new FileInfo(path);
            if (Cache.TryGetValue(path, out var cached) &&
                cached.Length == info.Length &&
                cached.Ticks == info.LastWriteTimeUtc.Ticks)
            {
                signerSubject = cached.Subject;
                return cached.Ok;
            }

            var ok = Verify(path, pin, out var subject, out var thumbprint);
            Cache[path] = (info.Length, info.LastWriteTimeUtc.Ticks, ok, subject, thumbprint);
            signerSubject = subject;
            return ok;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsTrustedPublisher(string path, string? pinnedThumbprint) =>
        IsTrustedPublisher(path, pinnedThumbprint, out _);

    /// <summary>只报告签名状态，不参与放行判定（设置页展示用）。</summary>
    public static (bool Signed, bool Pinned, string Subject, string Thumbprint) Describe(string path, string? pinnedThumbprint)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return (false, false, string.Empty, string.Empty);
        }

        try
        {
            var status = VerifyTrust(path);
            if (status is TrustENoSignature or TrustEBadDigest)
            {
                return (false, false, string.Empty, string.Empty);
            }

            if (!TryGetSigner(path, out var subject, out var thumbprint))
            {
                return (false, false, string.Empty, string.Empty);
            }

            var pinned = Normalize(thumbprint) == Normalize(pinnedThumbprint);
            return (true, pinned, subject, thumbprint);
        }
        catch
        {
            return (false, false, string.Empty, string.Empty);
        }
    }

    private static bool Verify(string path, string pin, out string subject, out string thumbprint)
    {
        subject = string.Empty;
        thumbprint = string.Empty;

        var status = VerifyTrust(path);
        var haveEmbedded = false;

        // 1) 内嵌 Authenticode 签名：本程序钉死指纹，或微软签名（要求证书链完全可信）
        if (status == 0 || status == TrustEUntrustedRoot)
        {
            haveEmbedded = TryGetSigner(path, out var embeddedSubject, out var embeddedThumbprint);
            if (haveEmbedded)
            {
                subject = embeddedSubject;
                thumbprint = embeddedThumbprint;
                var match = Normalize(embeddedThumbprint) == pin;
                if (match)
                {
                    Interlocked.Increment(ref _trustedHits);
                    WriteCacheGuard();
                    AuditLog.Write("trust", "signed-by-pinned-publisher", true,
                        $"{Path.GetFileName(path)} signer={embeddedSubject} thumb={embeddedThumbprint}");
                    return true;
                }

                if (status == 0 && IsMicrosoftSubject(embeddedSubject))
                {
                    Interlocked.Increment(ref _microsoftHits);
                    WriteCacheGuard();
                    AuditLog.Write("trust", "signed-by-microsoft", true,
                        $"{Path.GetFileName(path)} signer={embeddedSubject} thumb={embeddedThumbprint} via=embedded");
                    return true;
                }
            }
        }

        // 2) 目录签名（.cat）：Windows 系统目录里大量文件只有目录签名，没有内嵌签名。
        //    这里校验文件哈希属于系统目录中的某个目录、目录签名链可信，且签名者 O=Microsoft Corporation。
        if (TryVerifyMicrosoftCatalog(path, out var catalogSubject, out var catalogThumbprint))
        {
            subject = catalogSubject;
            thumbprint = catalogThumbprint;
            Interlocked.Increment(ref _microsoftHits);
            WriteCacheGuard();
            AuditLog.Write("trust", "signed-by-microsoft", true,
                $"{Path.GetFileName(path)} signer={catalogSubject} thumb={catalogThumbprint} via=catalog");
            return true;
        }

        if (haveEmbedded)
        {
            Interlocked.Increment(ref _foreignSigners);
            AuditLog.Write("trust", "signed-by-other-publisher", false,
                $"{Path.GetFileName(path)} signer={subject} thumb={thumbprint}");
        }
        else
        {
            Interlocked.Increment(ref _unsignedOrBroken);
            AuditLog.Write("trust", "signature", false, $"{Path.GetFileName(path)} hr=0x{status:X8}");
        }

        return false;
    }

    private static void WriteCacheGuard()
    {
        if (Cache.Count > CacheLimit)
        {
            // 长期运行不能让缓存无限长，简单粗暴清空重来（代价只是重算一遍签名）
            Cache.Clear();
        }
    }

    private static bool IsMicrosoftSubject(string subject)
    {
        if (string.IsNullOrEmpty(subject))
        {
            return false;
        }

        foreach (var part in subject.Split(','))
        {
            var item = part.Trim();
            if (!item.StartsWith("O=", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var org = item.Substring(2).Trim().Trim('"');
            return string.Equals(org, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    /// <summary>校验目录签名：文件必须是已安装系统目录的成员，目录签名链可信且属于微软。</summary>
    private static bool TryVerifyMicrosoftCatalog(string path, out string subject, out string thumbprint)
    {
        subject = string.Empty;
        thumbprint = string.Empty;

        IntPtr hCat = IntPtr.Zero;
        IntPtr hashBuf = IntPtr.Zero;
        var catalogHandles = new List<IntPtr>();

        try
        {
            if (!CryptCATAdminAcquireContext2(out hCat, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
            {
                return false;
            }

            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                uint cbHash = 0;
                _ = CryptCATAdminCalcHashFromFileHandle2(hCat, fs.SafeFileHandle.DangerousGetHandle(), ref cbHash, IntPtr.Zero, 0);
                if (cbHash == 0)
                {
                    return false;
                }

                hashBuf = Marshal.AllocHGlobal((int)cbHash);
                if (!CryptCATAdminCalcHashFromFileHandle2(hCat, fs.SafeFileHandle.DangerousGetHandle(), ref cbHash, hashBuf, 0))
                {
                    return false;
                }

                var hash = new byte[cbHash];
                Marshal.Copy(hashBuf, hash, 0, (int)cbHash);
                var memberTag = WgCompat.Hex(hash);

                IntPtr prev = IntPtr.Zero;
                while (true)
                {
                    var info = CryptCATAdminEnumCatalogFromHash(hCat, hashBuf, cbHash, 0, ref prev);
                    if (info == IntPtr.Zero)
                    {
                        break;
                    }

                    prev = info;
                    catalogHandles.Add(info);

                    var ci = new CatalogInfo { cbStruct = (uint)Marshal.SizeOf<CatalogInfo>() };
                    if (!CryptCATCatalogInfoFromContext(info, ref ci, 0))
                    {
                        continue;
                    }

                    var catalogPath = (ci.wszCatalogFile ?? string.Empty).TrimEnd('\0');
                    if (string.IsNullOrEmpty(catalogPath) || !File.Exists(catalogPath))
                    {
                        continue;
                    }

                    // 1) 文件哈希确实是该目录的成员
                    if (VerifyCatalogMembership(catalogPath, memberTag, path, hashBuf, cbHash, hCat) != 0)
                    {
                        continue;
                    }

                    // 2) 目录文件自身的签名链可信（0 = 完全可信）
                    if (VerifyTrust(catalogPath) != 0)
                    {
                        continue;
                    }

                    // 3) 目录签名者是微软
                    if (!TryGetSigner(catalogPath, out var catSubject, out var catThumbprint) ||
                        !IsMicrosoftSubject(catSubject))
                    {
                        continue;
                    }

                    subject = catSubject;
                    thumbprint = catThumbprint;
                    return true;
                }
            }

            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (hashBuf != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(hashBuf);
            }

            foreach (var h in catalogHandles)
            {
                if (h != IntPtr.Zero && hCat != IntPtr.Zero)
                {
                    _ = CryptCATAdminReleaseCatalogContext(hCat, h, 0);
                }
            }

            if (hCat != IntPtr.Zero)
            {
                _ = CryptCATAdminReleaseContext(hCat, 0);
            }
        }
    }

    private static int VerifyCatalogMembership(string catalogPath, string memberTag, string filePath, IntPtr hashBuf, uint cbHash, IntPtr hCat)
    {
        var catalogInfo = new WinTrustCatalogInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
            pcwszCatalogFilePath = catalogPath,
            pcwszMemberTag = memberTag,
            pcwszMemberFilePath = filePath,
            hMemberFile = IntPtr.Zero,
            pbCalculatedFileHash = hashBuf,
            cbCalculatedFileHash = cbHash,
            hCatAdmin = hCat
        };

        var pCatalog = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustCatalogInfo>());
        try
        {
            Marshal.StructureToPtr(catalogInfo, pCatalog, false);
            var trustData = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeNone,
                dwUnionChoice = WtdChoiceCatalog,
                pUnion = pCatalog,
                dwStateAction = WtdStateActionVerify,
                dwProvFlags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckNone
            };

            try
            {
                var action = WinTrustActionGenericVerifyV2;
                return WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);
            }
            finally
            {
                trustData.dwStateAction = WtdStateActionClose;
                var action = WinTrustActionGenericVerifyV2;
                _ = WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pCatalog);
        }
    }

    private static int VerifyTrust(string path)
    {
        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = path,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };

        var trustData = new WinTrustData
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
            pPolicyCallbackData = IntPtr.Zero,
            pSIPClientData = IntPtr.Zero,
            dwUIChoice = WtdUiNone,
            fdwRevocationChecks = WtdRevokeNone,
            dwUnionChoice = WtdChoiceFile,
            pUnion = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>()),
            dwStateAction = WtdStateActionVerify,
            hWVTStateData = IntPtr.Zero,
            pwszURLReference = IntPtr.Zero,
            dwProvFlags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckNone,
            dwUIContext = 0
        };

        try
        {
            Marshal.StructureToPtr(fileInfo, trustData.pUnion, false);
            var action = WinTrustActionGenericVerifyV2;
            return WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);
        }
        finally
        {
            // 必须显式 close，否则 WinTrust 的状态数据会泄漏
            trustData.dwStateAction = WtdStateActionClose;
            var action = WinTrustActionGenericVerifyV2;
            _ = WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);
            if (trustData.pUnion != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(trustData.pUnion);
            }
        }
    }

    private static bool TryGetSigner(string path, out string subject, out string thumbprint)
    {
        subject = string.Empty;
        thumbprint = string.Empty;

        try
        {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile 无替代品，这里只取签名者证书，不做验证
            using var raw = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            using var cert = new X509Certificate2(raw);
            subject = cert.Subject;
            thumbprint = cert.Thumbprint;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string Normalize(string? thumbprint) =>
        string.IsNullOrEmpty(thumbprint)
            ? string.Empty
            : thumbprint.Replace(" ", string.Empty).Replace(":", string.Empty).ToUpperInvariant();

    /// <summary>给 UI 用的一句话摘要。</summary>
    public static string DescribeTrust(string? pinnedThumbprint)
    {
        var pin = Normalize(string.IsNullOrWhiteSpace(pinnedThumbprint) ? DefaultPublisherThumbprint : pinnedThumbprint);
        return $"受信任发布者：WindGird / Arisx Studio（指纹 {pin.Substring(0, Math.Min(8, pin.Length))}…）与 Microsoft Corporation";
    }

    /// <summary>算一个文件的 SHA-256（信任放行分支里用来填结果卡）。</summary>
    public static string ComputeSha256(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return WgCompat.Hex(WgCompat.Sha256FromStream(stream)).ToLowerInvariant();
        }
        catch
        {
            return string.Empty;
        }
    }

    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;
    private const uint WtdRevocationCheckNone = 0x00000010;

    private static Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustCatalogInfo
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
    }

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid actionId, ref WinTrustData trustData);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        string pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        IntPtr hFile,
        ref uint pcbHash,
        IntPtr pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        IntPtr pbHash,
        uint cbHash,
        uint dwFlags,
        ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo,
        ref CatalogInfo psCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);
}



