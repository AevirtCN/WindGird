using System.Security.Cryptography;

namespace WindGird.UI.Services;

/// <summary>跨 net8 与 net48（WPF 宿主）共用源码的兼容辅助。</summary>
internal static class WgCompat
{
    public static int Clamp(int value, int min, int max) => value < min ? min : (value > max ? max : value);
    public static double Clamp(double value, double min, double max) => value < min ? min : (value > max ? max : value);
    public static string Hex(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", string.Empty);

    public static byte[] Sha256(byte[] data)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }

    public static byte[] Sha256FromStream(Stream stream)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(stream);
    }
}