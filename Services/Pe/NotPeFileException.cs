namespace WindGird.UI.Services.Pe;

/// <summary>目标文件不是 PE 映像（MZ/PE 头不合法），模型不对其给结论。</summary>
public sealed class NotPeFileException : Exception
{
    public NotPeFileException() : base("不是有效的 PE 文件") { }
    public NotPeFileException(string message) : base(message) { }
}