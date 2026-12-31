using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using WindGird.UI.Services;

namespace WindGird.UI.Services.Browser;

/// <summary>
/// V1.5.0 OneSync Edge 扩展全自动安装：
///   1. 把随包分发的扩展目录打成标准 CRX3 包（固定 RSA 密钥签名，扩展 ID 稳定）；
///   2. 写当前用户 + 机器级 Edge 外部扩展注册表（path/version），Edge 启动时自动安装；
///   3. 若当前进程有管理员权限，再写 Edge ExtensionInstallForcelist 策略，指向本机回环更新清单；
///   4. 回环服务提供 update.xml / CRX / 拦截提示页，不需要外部网络。
/// 浏览器安全策略可能延迟到下次重启 Edge 才生效；设置页仍保留手动加载入口作为兜底。
/// </summary>
public static class EdgeAutoInstaller
{
    // 与 browser-extension/edge/manifest.json 的 key 对应的固定签名密钥（仅用于本地扩展签名，不是发布证书）。
    private const string PrivateKeyPem = @"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD4W13Q+RYMJI/N
AePSKH4bKTqePDOtyXkhnAkezn24LiGCxYLVwOxHmqiXfYwo+gfjlhPHdw6ewNfz
e5AvvP7kPT2w/p33HCmguW0FZCTWP+lz60OgtKhDeuIUQOz5MrgwGRMrFEor4EdY
/3goH0zT2UGTdHD0+t3+QPsdsVXZjYd84i/EcICtEotvq3M5+hQvaulD9W27WKFC
ixLpgBvGq15sRX7YDEzXs9OAz+OyhVhJkbXkQ5L31BolOdwhYcT7CRIDkbLS19Sa
jclSmUeLS3kMhiMbl/8+sVFnDvDV923+uEa3mg8cw7uvFBxCnnZmGbENAtTrD07v
/rXVvjvJAgMBAAECggEANLHkF7cF/ckTJs8QGNLlINuwV4sT9vtww1gRWlM7OwU0
sIO6RSLEL1QqEcx+XOJiIqCA7Vk+RaJKn5t3xh0+Ysx4prF7cEcuMO8u6c4r/7Z7
UNBZ3sL+EaVEy0HUVfJ0QKZNWh5Zt3IEiWZZBwBPI4LtBj2WSvBggjYk4dGy0q/p
DqRPB4N3wfPKnUVIN75uNuGT0z1Mod/HJ65kLO7EmIBIe+wRIdoJ1uBAMggv01QQ
n3c2XQT73Vu8AMl1rEpnvBRQGLGdq8bLy2H5mzpDmOLWh3Tz15WQLBPRPVVFudiv
62ZYgu/BTbx8NouBunJZNQsWzsq0WvM7Pov+yTCSxQKBgQD+Ig2kGP6M1Z0G2giT
+/mSqq0pGG6Dg6c4WBG8q4966W78YCyKrM+eOaYhB8sGa5skuc2FTbqN2Vcl8V3H
IWwYVOdrlgN3DfNbD6qu0bfClIfaGNn/Sp20rrZVamWeluWfskDcWbNNwAzULBFG
hixcwiLHBW9wnIYJOQ+sF3T6hQKBgQD6LnM3YHNltyqdRFocLzhqCiVrgR5t9pF0
Ho0hb2oC+0r96hVfOfLGZVkb7Sh0QU5rOX+pGi5VOtjs2OZOGqFSjvFaHfkd9c8t
ZhbSqaTNAVxH4SNflt4G1mZpcCdX58T6tRZfLDiJ6RQd30xEw9TYe9j7VAnEdgP6
Y2WrAUnZdQKBgQDwc9YGUyPeq2tVBU2if4KHtHf870H5q8K3vBSkOIucl2xM3M6o
M5SKOC+pBw+hNoVnvWnpXD9MYb1kiDjb5hK5/vOsRxdmOUvt+CfeG05MjG7x/Buf
wsDvKXQZ437dDBed/3IBS9oska9RvZRm7yLgbUuslcb4fRERfu0GPnePZQKBgBso
M6WNOLmP2nZb1xQ8I/mOxGUZDP6Ox1c9gcBhYbaVJJzPbiZ6GdpjYfrgEYYdGLAW
+76VcvYZfzamjMlppp1ZmuVXX5Va+3RIIq4XcCY4wZWj4L0dmVhQqalEXWDzbbRx
N8549GI0BNUBSjwkrdQaDYGqq6zBysjBRWX8q9GJAoGAC12v00OD+/9JLRKsctod
l0c8hmY3z6t4vt1/jDZ5m+JK1U5hFQtZUZZNmtwRIffjUhD7ZZgO/gG0M6a4Vher
pPEtQ4xsfy68yZVq7Td0wY5UfTw1lcbsl+6enrvQPfofXj7jwU5Imw3elaRNiiV9
nsEC5JdYTjzcZGDJHeQccn4=
-----END PRIVATE KEY-----";

    public const string CrxFileName = "windgird-edge.crx";
    public static string ExtensionDir => Path.Combine(AppSettings.DataDirectory, "EdgeExtension");
    public static string CrxPath => Path.Combine(AppSettings.DataDirectory, CrxFileName);

    public static string LastStatus { get; private set; } = "尚未安装扩展";
    public static bool LastSucceeded { get; private set; }
    public static string ExtensionId { get; private set; } = string.Empty;
    public static string ExtensionVersion { get; private set; } = "1.2.0";

    /// <summary>自动部署扩展：生成 CRX、写外部扩展注册表，并在有管理员权限时写强制安装策略。</summary>
    public static bool EnsureInstalled(bool force = true)
    {
        if (!AppSettings.Current.AutoInstallEdgeExtension && !force)
        {
            LastStatus = "自动安装已关闭";
            return false;
        }

        try
        {
            EdgeBridgeServer.DeployExtensionFiles();
            if (!Directory.Exists(ExtensionDir) || !File.Exists(Path.Combine(ExtensionDir, "manifest.json")))
            {
                LastStatus = "扩展源文件缺失";
                LastSucceeded = false;
                return false;
            }

            using var rsa = RSA.Create();
            rsa.ImportFromPem(PrivateKeyPem);
            var pub = rsa.ExportSubjectPublicKeyInfo();
            var idBytes = SHA256.HashData(pub).AsSpan(0, 16).ToArray();
            const string alphabet = "abcdefghijklmnopqrstuvwxyz";
            var id = string.Concat(idBytes.Select(b => new string(new[] { alphabet[b >> 4], alphabet[b & 15] })));
            ExtensionId = id;
            ExtensionVersion = ReadManifestVersion();

            var zip = BuildExtensionZip();
            var crx = PackCrx3(zip, rsa, idBytes);
            Directory.CreateDirectory(Path.GetDirectoryName(CrxPath)!);
            File.WriteAllBytes(CrxPath, crx);

            var wrote = false;
            wrote |= TryWriteExternalExtension(Registry.CurrentUser, @"Software\Microsoft\Edge\Extensions\" + id, "HKCU");
            wrote |= TryWriteExternalExtension(Registry.LocalMachine, @"SOFTWARE\Microsoft\Edge\Extensions\" + id, "HKLM");
            wrote |= TryWritePolicy(Registry.CurrentUser, @"Software\Policies\Microsoft\Edge\ExtensionInstallForcelist", "HKCU-policy");
            wrote |= TryWritePolicy(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist", "HKLM-policy");

            LastSucceeded = wrote;
            LastStatus = wrote
                ? $"已部署扩展 {id} v{ExtensionVersion}，重启 Edge 后自动启用"
                : "扩展包已生成，但写入 Edge 注册表失败（权限不足），可在设置页手动加载";
            AuditLog.Write("edge-extension", "auto-install", wrote, $"id={id} v{ExtensionVersion} crx={crx.Length} status={LastStatus}");
            return wrote;
        }
        catch (Exception ex)
        {
            LastSucceeded = false;
            LastStatus = "自动安装失败：" + ex.Message;
            AuditLog.Write("edge-extension", "auto-install", false, ex.Message);
            return false;
        }
    }

    private static bool TryWriteExternalExtension(RegistryKey root, string subKey, string label)
    {
        try
        {
            using var key = root.CreateSubKey(subKey, writable: true);
            if (key is null) return false;
            key.SetValue("path", CrxPath, RegistryValueKind.String);
            key.SetValue("version", ExtensionVersion, RegistryValueKind.String);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryWritePolicy(RegistryKey root, string subKey, string label)
    {
        try
        {
            using var key = root.CreateSubKey(subKey, writable: true);
            if (key is null) return false;
            key.SetValue("1", $"{ExtensionId};http://127.0.0.1:{EdgeBridgeServer.Port}/edge/update.xml", RegistryValueKind.String);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string ReadManifestVersion()
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(ExtensionDir, "manifest.json")));
            if (doc.RootElement.TryGetProperty("version", out var v) && v.GetString() is { Length: > 0 } s) return s;
        }
        catch { }
        return "1.1.0";
    }

    private static byte[] BuildExtensionZip()
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var file in Directory.EnumerateFiles(ExtensionDir, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(ExtensionDir, file).Replace('\\', '/');
                if (rel.EndsWith(".crx", StringComparison.OrdinalIgnoreCase) ||
                    rel.EndsWith("signing-key.pem", StringComparison.OrdinalIgnoreCase)) continue;
                var entry = zip.CreateEntry(rel, CompressionLevel.Optimal);
                using var es = entry.Open();
                using var fs = File.OpenRead(file);
                fs.CopyTo(es);
            }
        }
        return ms.ToArray();
    }

    private static byte[] PackCrx3(byte[] zipBytes, RSA rsa, byte[] crxId)
    {
        var signedHeaderData = FieldBytes(1, crxId); // SignedData.crx_id
        using var rsaHash = SHA256.Create();
        var prefix = Encoding.ASCII.GetBytes("CRX3 SignedData\0");
        var lenBytes = BitConverter.GetBytes((uint)signedHeaderData.Length); // Windows little-endian
        var sig = rsa.SignHash(ComputeHash(rsaHash, prefix, lenBytes, signedHeaderData, zipBytes), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var proof = Concat(FieldBytes(1, rsa.ExportSubjectPublicKeyInfo()), FieldBytes(2, sig));
        var header = Concat(FieldBytes(2, proof), FieldTagBytes(10000, signedHeaderData));

        using var outMs = new MemoryStream();
        outMs.Write(Encoding.ASCII.GetBytes("Cr24"));
        outMs.Write(BitConverter.GetBytes((uint)3));
        outMs.Write(BitConverter.GetBytes((uint)header.Length));
        outMs.Write(header);
        outMs.Write(zipBytes);
        return outMs.ToArray();
    }

    private static byte[] ComputeHash(HashAlgorithm algo, params byte[][] parts)
    {
        foreach (var p in parts) algo.TransformBlock(p, 0, p.Length, null, 0);
        algo.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return algo.Hash!;
    }

    private static byte[] FieldTagBytes(int fieldNumber, byte[] payload) =>
        Concat(Varint((ulong)((fieldNumber << 3) | 2)), Varint((ulong)payload.Length), payload);

    private static byte[] FieldBytes(int fieldNumber, byte[] payload) => FieldTagBytes(fieldNumber, payload);

    private static byte[] Varint(ulong value)
    {
        var list = new List<byte>();
        do
        {
            var b = (byte)(value & 0x7F);
            value >>= 7;
            if (value != 0) b |= 0x80;
            list.Add(b);
        } while (value != 0);
        return list.ToArray();
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var result = new byte[total];
        var offset = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, result, offset, p.Length);
            offset += p.Length;
        }
        return result;
    }
}
