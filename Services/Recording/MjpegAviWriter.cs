using System.Text;

namespace WindGird.UI.Services.Recording;

/// <summary>极简 AVI(MJPEG) 写入器：不依赖 ffmpeg，把环形缓冲里的 JPEG 帧写成 Windows 可直接播放的 AVI。</summary>
public static class MjpegAviWriter
{
    public static void Write(string path, int width, int height, int fps, IReadOnlyList<(DateTime Time, byte[] Jpeg)> frames)
    {
        if (frames.Count == 0 || width <= 0 || height <= 0) return;
        width = Math.Max(2, width & ~1);
        height = Math.Max(2, height & ~1);
        fps = Math.Max(1, fps);

        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true);

        bw.Write(Encoding.ASCII.GetBytes("RIFF"));
        var riffSizePos = ms.Position;
        bw.Write(0);
        bw.Write(Encoding.ASCII.GetBytes("AVI "));

        // LIST hdrl
        var hdrlStart = ms.Position;
        bw.Write(Encoding.ASCII.GetBytes("LIST"));
        bw.Write(0);
        bw.Write(Encoding.ASCII.GetBytes("hdrl"));

        // avih
        bw.Write(Encoding.ASCII.GetBytes("avih"));
        bw.Write(56);
        bw.Write((uint)(1_000_000 / fps)); // dwMicroSecPerFrame
        bw.Write((uint)(width * height * 3 * fps)); // dwMaxBytesPerSec
        bw.Write(0u); // padding
        bw.Write(0x10u); // AVIF_HASINDEX
        bw.Write((uint)frames.Count);
        bw.Write(0u); // initial frames
        bw.Write(1u); // streams
        bw.Write((uint)frames.Max(f => f.Jpeg.Length)); // suggested buffer
        bw.Write((uint)width);
        bw.Write((uint)height);
        bw.Write(0u); bw.Write(0u); bw.Write(0u); bw.Write(0u);

        // LIST strl
        var strlStart = ms.Position;
        bw.Write(Encoding.ASCII.GetBytes("LIST"));
        bw.Write(0);
        bw.Write(Encoding.ASCII.GetBytes("strl"));

        bw.Write(Encoding.ASCII.GetBytes("strh"));
        bw.Write(56);
        bw.Write(Encoding.ASCII.GetBytes("vids"));
        bw.Write(Encoding.ASCII.GetBytes("MJPG"));
        bw.Write(0u); // flags
        bw.Write((ushort)0); // priority
        bw.Write((ushort)0); // language
        bw.Write(0u); // initial frames
        bw.Write(1u); // scale
        bw.Write((uint)fps); // rate
        bw.Write(0u); // start
        bw.Write((uint)frames.Count); // length
        bw.Write((uint)frames.Max(f => f.Jpeg.Length)); // suggested buffer
        bw.Write(0xFFFFFFFFu); // quality
        bw.Write(0u); // sample size
        bw.Write((short)0); bw.Write((short)0); bw.Write((short)width); bw.Write((short)height);

        bw.Write(Encoding.ASCII.GetBytes("strf"));
        bw.Write(40);
        bw.Write(40); // biSize
        bw.Write(width);
        bw.Write(height);
        bw.Write((short)1);
        bw.Write((short)24);
        bw.Write(Encoding.ASCII.GetBytes("MJPG"));
        bw.Write(width * height * 3);
        bw.Write(0); bw.Write(0); bw.Write(0u); bw.Write(0u);

        PatchListSize(bw, strlStart);

        PatchListSize(bw, hdrlStart);

        // LIST movi
        var moviListStart = ms.Position;
        bw.Write(Encoding.ASCII.GetBytes("LIST"));
        var moviSizePos = ms.Position;
        bw.Write(0);
        bw.Write(Encoding.ASCII.GetBytes("movi"));
        var moviDataStart = ms.Position;

        var index = new List<(long offset, int size)>();
        foreach (var frame in frames)
        {
            var chunkStart = ms.Position;
            var jpeg = frame.Jpeg;
            bw.Write(Encoding.ASCII.GetBytes("00dc"));
            bw.Write(jpeg.Length);
            bw.Write(jpeg);
            if ((jpeg.Length & 1) != 0) bw.Write((byte)0);
            index.Add((chunkStart - moviDataStart, jpeg.Length));
        }
        PatchListSize(bw, moviListStart);

        // idx1
        bw.Write(Encoding.ASCII.GetBytes("idx1"));
        bw.Write(index.Count * 16);
        foreach (var (offset, size) in index)
        {
            bw.Write(Encoding.ASCII.GetBytes("00dc"));
            bw.Write(0x10u);
            bw.Write((uint)offset);
            bw.Write((uint)size);
        }

        var end = (int)ms.Position;
        ms.Position = riffSizePos;
        bw.Write((uint)(end - riffSizePos - 4));
        File.WriteAllBytes(path, ms.ToArray());
    }

    private static void PatchListSize(BinaryWriter bw, long listStart)
    {
        var end = bw.BaseStream.Position;
        var size = (uint)(end - listStart - 8);
        bw.BaseStream.Position = listStart + 4;
        bw.Write(size);
        bw.BaseStream.Position = end;
    }
}
