# Rasterize the WindGird logo (3 slanted fence posts + scan beam) into a multi-size ICO / PNG.
# Usage: powershell -ExecutionPolicy Bypass -File tools\make-icon.ps1
# Frames <=128px are stored as 32bpp DIB (works with every legacy Icon loader);
# the 256px frame is stored as PNG. Everything keeps a fully transparent background.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

Add-Type -ReferencedAssemblies System.Drawing @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

public static class IcoUtil
{
    // One frame: BITMAPINFOHEADER + bottom-up BGRA + 1bpp AND mask
    public static byte[] Dib(Bitmap bm)
    {
        int w = bm.Width, h = bm.Height;
        var rect = new Rectangle(0, 0, w, h);
        BitmapData bd = bm.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        int srcStride = bd.Stride;
        byte[] src = new byte[srcStride * h];
        Marshal.Copy(bd.Scan0, src, 0, src.Length);
        bm.UnlockBits(bd);

        int maskStride = ((w + 31) / 32) * 4;
        byte[] xor = new byte[w * h * 4];
        byte[] mask = new byte[maskStride * h];

        for (int y = 0; y < h; y++)
        {
            int srcRow = y * srcStride;
            int dstRow = (h - 1 - y) * w * 4;
            int maskRow = (h - 1 - y) * maskStride;
            for (int x = 0; x < w; x++)
            {
                int s = srcRow + x * 4;
                int d = dstRow + x * 4;
                xor[d] = src[s];
                xor[d + 1] = src[s + 1];
                xor[d + 2] = src[s + 2];
                xor[d + 3] = src[s + 3];
                if (src[s + 3] == 0)
                {
                    mask[maskRow + (x >> 3)] |= (byte)(0x80 >> (x & 7));
                }
            }
        }

        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms))
        {
            bw.Write((uint)40);
            bw.Write(w);
            bw.Write(h * 2);
            bw.Write((ushort)1);
            bw.Write((ushort)32);
            bw.Write((uint)0);
            bw.Write((uint)(w * h * 4));
            bw.Write(0); bw.Write(0);
            bw.Write((uint)0); bw.Write((uint)0);
            bw.Write(xor);
            bw.Write(mask);
            bw.Flush();
            return ms.ToArray();
        }
    }

    public static byte[] Png(Bitmap bm)
    {
        using (var ms = new MemoryStream())
        {
            bm.Save(ms, ImageFormat.Png);
            return ms.ToArray();
        }
    }

    public static byte[] Build(Bitmap[] frames)
    {
        var datas = new List<byte[]>();
        var sizes = new List<int>();
        foreach (var bm in frames)
        {
            sizes.Add(bm.Width);
            datas.Add(Dib(bm));
        }

        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms))
        {
            bw.Write((ushort)0);
            bw.Write((ushort)1);
            bw.Write((ushort)frames.Length);
            int offset = 6 + 16 * frames.Length;
            for (int i = 0; i < frames.Length; i++)
            {
                byte dim = (byte)(sizes[i] >= 256 ? 0 : sizes[i]);
                bw.Write(dim);
                bw.Write(dim);
                bw.Write((byte)0);
                bw.Write((byte)0);
                bw.Write((ushort)1);
                bw.Write((ushort)32);
                bw.Write((uint)datas[i].Length);
                bw.Write((uint)offset);
                offset += datas[i].Length;
            }
            foreach (var d in datas) bw.Write(d);
            bw.Flush();
            return ms.ToArray();
        }
    }
}
'@

$root   = Split-Path -Parent $PSScriptRoot
$assets = Join-Path $root 'Assets'
New-Item -ItemType Directory -Force -Path $assets | Out-Null

function New-IconBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g   = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode   = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = $size / 200.0
    $g.ScaleTransform($s, $s)

    $c1 = [System.Drawing.ColorTranslator]::FromHtml('#3FB950')
    $c2 = [System.Drawing.ColorTranslator]::FromHtml('#00F2FE')
    $rect  = New-Object System.Drawing.RectangleF(0, 0, 200, 200)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $c1, $c2, 45.0)

    # Thicken the stroke on small sizes, otherwise 6/200 vanishes at 16px.
    $w = [math]::Max(6.0, 1.6 / $s)

    $pen = New-Object System.Drawing.Pen($brush, $w)
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap   = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round

    $fences = @(
        @(60, 50, 80, 80, 80, 150),
        @(100, 50, 120, 80, 120, 150),
        @(140, 50, 160, 80, 160, 150)
    )
    foreach ($f in $fences) {
        $pts = @(
            (New-Object System.Drawing.PointF($f[0], $f[1])),
            (New-Object System.Drawing.PointF($f[2], $f[3])),
            (New-Object System.Drawing.PointF($f[4], $f[5]))
        )
        $path = New-Object System.Drawing.Drawing2D.GraphicsPath
        $path.AddLines($pts)
        $g.DrawPath($pen, $path)
        $path.Dispose()
    }

    # Horizontal scan beam
    $lw = [math]::Max(3.0, 1.2 / $s)
    $white = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(215, 255, 255, 255), $lw)
    $white.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $white.EndCap   = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawLine($white, 40, 110, 170, 110)

    if ($size -ge 48) {
        $cyan = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(150, 0, 242, 254), ([math]::Max(1.0, $lw / 2.4)))
        $cyan.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $cyan.EndCap   = [System.Drawing.Drawing2D.LineCap]::Round
        $g.DrawLine($cyan, 40, 110, 170, 110)
        $cyan.Dispose()
    }

    $white.Dispose()
    $pen.Dispose()
    $brush.Dispose()
    $g.Dispose()
    return $bmp
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 96, 128, 256
$bitmaps = @()
foreach ($sz in $sizes) {
    $b = New-IconBitmap $sz
    $bitmaps += $b
    if ($sz -eq 256 -or $sz -eq 64 -or $sz -eq 32) {
        $b.Save((Join-Path $assets "WindGird-$sz.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    }
}

[System.IO.File]::WriteAllBytes((Join-Path $assets 'WindGird.ico'), [IcoUtil]::Build([System.Drawing.Bitmap[]]$bitmaps))
foreach ($b in $bitmaps) { $b.Dispose() }

Get-ChildItem $assets -Filter 'WindGird*' | Select-Object Name, Length
