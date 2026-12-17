using System.Security.Cryptography;
using System.Text;

namespace WindGird.UI.Services.Security;

/// <summary>
/// 全应用的加密底座：
///   主密钥 32 字节随机生成，用 DPAPI(CurrentUser + 固定 entropy) 封装后落盘，别的用户/别的机器解不开；
///   各功能用 HMACSHA256(master, purpose) 派生独立子密钥，避免一把钥匙开所有锁；
///   加密统一用 AES-256-GCM（12 字节 nonce，16 字节 tag），AAD 绑定条目 id，防密文互换。
/// 文件格式： "WGQ2" | version(1) | nonce(12) | tag(16) | ciphertext
/// </summary>
public static class CryptoBox
{
    private static readonly byte[] Magic = "WGQ2"u8.ToArray();
    private const byte Version = 2;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int HeaderSize = 4 + 1 + NonceSize + TagSize;

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("WindGird.Vault.v1");
    private static readonly object Gate = new();
    private static byte[]? _master;

    public static string KeyDirectory => Path.Combine(AppSettings.DataDirectory, "keys");

    private static string MasterKeyPath => Path.Combine(KeyDirectory, "master.key");

    private static byte[] Master
    {
        get
        {
            lock (Gate)
            {
                return _master ??= LoadOrCreateMasterKey();
            }
        }
    }

    private static byte[] LoadOrCreateMasterKey()
    {
        try
        {
            if (File.Exists(MasterKeyPath))
            {
                var protectedBytes = Convert.FromBase64String(File.ReadAllText(MasterKeyPath).Trim());
                var plain = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
                if (plain.Length == 32)
                {
                    return plain;
                }
            }
        }
        catch
        {
            // 密钥损坏或被换用户：按"重新生成"处理，旧密文会解不开（下面会明确报错，不会静默出错数据）
        }

        var key = RandomNumberGenerator.GetBytes(32);
        Directory.CreateDirectory(KeyDirectory);
        var blob = ProtectedData.Protect(key, Entropy, DataProtectionScope.CurrentUser);

        var tmp = MasterKeyPath + ".tmp";
        File.WriteAllText(tmp, Convert.ToBase64String(blob), new UTF8Encoding(false));
        File.Move(tmp, MasterKeyPath, true);

        try
        {
            File.SetAttributes(MasterKeyPath, FileAttributes.Hidden);
        }
        catch
        {
            // 属性设置失败不影响可用性
        }

        return key;
    }

    /// <summary>按用途派生子密钥（quarantine / trust / index / audit ...）。</summary>
    public static byte[] DeriveKey(string purpose)
    {
        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("purpose 不能为空", nameof(purpose));
        }

        return HMACSHA256.HashData(Master, Encoding.UTF8.GetBytes("WindGird|" + purpose));
    }

    public static byte[] Seal(byte[] plain, string purpose, string aad)
    {
        var key = DeriveKey(purpose);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipher = new byte[plain.Length];
        var tag = new byte[TagSize];

        using (var aes = new AesGcm(key, TagSize))
        {
            aes.Encrypt(nonce, plain, cipher, tag, Encoding.UTF8.GetBytes(aad ?? string.Empty));
        }

        var output = new byte[HeaderSize + plain.Length];
        Magic.CopyTo(output, 0);
        output[4] = Version;
        nonce.CopyTo(output, 5);
        tag.CopyTo(output, 5 + NonceSize);
        cipher.CopyTo(output, HeaderSize);
        return output;
    }

    public static byte[] Open(byte[] blob, string purpose, string aad)
    {
        if (blob.Length < HeaderSize || !blob.AsSpan(0, 4).SequenceEqual(Magic))
        {
            throw new CryptographicException("密文头不合法（不是 WindGird 的加密文件，或已损坏）");
        }

        if (blob[4] != Version)
        {
            throw new CryptographicException($"不支持的密文版本 {blob[4]}");
        }

        var nonce = blob.AsSpan(5, NonceSize);
        var tag = blob.AsSpan(5 + NonceSize, TagSize);
        var cipher = blob.AsSpan(HeaderSize);
        var plain = new byte[cipher.Length];

        using var aes = new AesGcm(DeriveKey(purpose), TagSize);
        aes.Decrypt(nonce, cipher, tag, plain, Encoding.UTF8.GetBytes(aad ?? string.Empty));
        return plain;
    }

    public static void SealFile(string path, byte[] plain, string purpose, string aad)
    {
        var blob = Seal(plain, purpose, aad);
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, blob);
        File.Move(tmp, path, true);
    }

    public static byte[] OpenFile(string path, string purpose, string aad) =>
        Open(File.ReadAllBytes(path), purpose, aad);

    public static bool IsSealedFile(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            using var fs = File.OpenRead(path);
            Span<byte> head = stackalloc byte[5];
            return fs.Read(head) == 5 && head[..4].SequenceEqual(Magic) && head[4] == Version;
        }
        catch
        {
            return false;
        }
    }
}