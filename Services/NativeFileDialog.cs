using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace WindGird.UI.Services;

/// <summary>
/// 原生 Win32 文件对话框（IFileOpenDialog / IFileSaveDialog）。
///
/// WinUI 3 未打包应用里的 <c>Windows.Storage.Pickers.*</c> 依赖 CoreWindow 与运行时身份，
/// 在部分 Windows 10/11 环境、提权进程或缺少包身份时会直接失败，表现为“点了没反应”或弹异常。
/// 这里改用系统 Shell 的 COM 文件对话框，只依赖 HWND，与打包状态和权限级别无关。
/// </summary>
public static class NativeFileDialog
{
    private const uint FosPickFolders = 0x00000020;
    private const uint FosForceFileSystem = 0x00000040;
    private const uint FosAllowMultiSelect = 0x00000200;
    private const uint FosPathMustExist = 0x00000800;
    private const uint FosFileMustExist = 0x00001000;
    private const uint FosOverwritePrompt = 0x00000002;
    private const uint FosNoChangeDir = 0x00000008;

    private const int SigdnFileSysPath = unchecked((int)0x80058000);
    private const int ErrorCancelled = unchecked((int)0x800704C7);

    private static readonly Guid ClsidFileOpenDialog = new("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7");
    private static readonly Guid ClsidFileSaveDialog = new("C0B4E2F3-BA21-4773-8DBA-335EC946EB8B");

    /// <summary>选择一个文件；用户取消返回 null。</summary>
    public static string? PickFile(IntPtr owner, string title = "选择文件", string filterName = "所有文件", string filterPattern = "*.*")
    {
        var files = PickFilesCore(owner, title, filterName, filterPattern, allowMultiple: false);
        return files.Count == 0 ? null : files[0];
    }

    /// <summary>选择一个或多个文件；用户取消返回空数组。</summary>
    public static string[] PickFiles(IntPtr owner, string title = "选择文件", string filterName = "所有文件", string filterPattern = "*.*")
        => PickFilesCore(owner, title, filterName, filterPattern, allowMultiple: true).ToArray();

    /// <summary>选择文件夹；用户取消返回 null。</summary>
    public static string? PickFolder(IntPtr owner, string title = "选择文件夹")
    {
        IFileDialog? dialog = null;
        try
        {
            dialog = CreateDialog(ClsidFileOpenDialog);
            dialog.SetOptions(FosPickFolders | FosForceFileSystem | FosPathMustExist | FosNoChangeDir);
            dialog.SetTitle(title);
            dialog.SetOkButtonLabel("选择文件夹");

            var hr = dialog.Show(ResolveOwner(owner));
            if (hr == ErrorCancelled)
            {
                return null;
            }

            Marshal.ThrowExceptionForHR(hr);
            if (dialog.GetResult(out var item) < 0 || item is null)
            {
                return null;
            }

            return GetDisplayPath(item);
        }
        finally
        {
            ReleaseComObject(dialog);
        }
    }

    /// <summary>选择保存路径；用户取消返回 null。</summary>
    public static string? SaveFile(IntPtr owner, string title, string defaultFileName, string filterName = "所有文件", string filterPattern = "*.*", string defaultExtension = "")
    {
        IFileDialog? dialog = null;
        try
        {
            dialog = CreateDialog(ClsidFileSaveDialog);
            dialog.SetOptions(FosForceFileSystem | FosPathMustExist | FosOverwritePrompt | FosNoChangeDir);
            dialog.SetTitle(title);
            dialog.SetFileName(defaultFileName);
            if (!string.IsNullOrWhiteSpace(defaultExtension))
            {
                dialog.SetDefaultExtension(defaultExtension);
            }

            if (!string.IsNullOrWhiteSpace(filterPattern))
            {
                dialog.SetFileTypes(1, new[] { new ComDlgFilterSpec { Name = filterName, Spec = filterPattern } });
            }

            var hr = dialog.Show(ResolveOwner(owner));
            if (hr == ErrorCancelled)
            {
                return null;
            }

            Marshal.ThrowExceptionForHR(hr);
            if (dialog.GetResult(out var item) < 0 || item is null)
            {
                return null;
            }

            return GetDisplayPath(item);
        }
        finally
        {
            ReleaseComObject(dialog);
        }
    }

    private static List<string> PickFilesCore(IntPtr owner, string title, string filterName, string filterPattern, bool allowMultiple)
    {
        var result = new List<string>();
        IFileOpenDialog? dialog = null;
        try
        {
            dialog = (IFileOpenDialog)CreateDialog(ClsidFileOpenDialog);
            var options = FosForceFileSystem | FosPathMustExist | FosFileMustExist | FosNoChangeDir;
            if (allowMultiple)
            {
                options |= FosAllowMultiSelect;
            }

            dialog.SetOptions(options);
            dialog.SetTitle(title);
            if (!string.IsNullOrWhiteSpace(filterPattern))
            {
                dialog.SetFileTypes(1, new[] { new ComDlgFilterSpec { Name = filterName, Spec = filterPattern } });
            }

            var hr = dialog.Show(ResolveOwner(owner));
            if (hr == ErrorCancelled)
            {
                return result;
            }

            Marshal.ThrowExceptionForHR(hr);

            if (!allowMultiple)
            {
                var singleHr = dialog.GetResult(out var single);
                if (singleHr < 0)
                {
                    Marshal.ThrowExceptionForHR(singleHr);
                }
                if (single is not null)
                {
                    var path = GetDisplayPath(single);
                    if (!string.IsNullOrWhiteSpace(path))
                    {
                        result.Add(path);
                    }
                }
                return result;
            }

            // IFileOpenDialog 必须使用完整展开的 vtable 声明（不能写成 : IFileDialog 继承）。
            // COM 互操作对导入接口的继承不会像托管接口那样自动拼接基接口槽位，
            // 之前继承写法会让 GetResults 调到错误的虚表槽，表现为“选完文件没有任何反应”。
            var resultsHr = dialog.GetResults(out var items);
            if (resultsHr < 0 || items is null)
            {
                // 部分 Shell 版本上 GetResults 异常时，退回到当前选中项接口。
                var selectedHr = dialog.GetSelectedItems(out items);
                if (selectedHr < 0 || items is null)
                {
                    // 最后再试一次 GetResult（多选时返回第一个选中项），避免静默丢结果。
                    if (dialog.GetResult(out var fallbackItem) >= 0 && fallbackItem is not null)
                    {
                        var fallbackPath = GetDisplayPath(fallbackItem);
                        if (!string.IsNullOrWhiteSpace(fallbackPath))
                        {
                            result.Add(fallbackPath);
                        }
                    }
                    if (result.Count == 0)
                    {
                        var failHr = resultsHr < 0 ? resultsHr : selectedHr;
                        if (failHr < 0)
                        {
                            Marshal.ThrowExceptionForHR(failHr);
                        }
                        throw new InvalidOperationException("文件对话框没有返回所选文件，请重试或改用拖放添加。");
                    }
                    return result;
                }
            }

            try
            {
                var countHr = items.GetCount(out var count);
                if (countHr < 0)
                {
                    Marshal.ThrowExceptionForHR(countHr);
                }
                for (uint i = 0; i < count; i++)
                {
                    if (items.GetItemAt(i, out var item) >= 0 && item is not null)
                    {
                        var path = GetDisplayPath(item);
                        if (!string.IsNullOrWhiteSpace(path))
                        {
                            result.Add(path);
                        }
                    }
                }
            }
            finally
            {
                ReleaseComObject(items);
            }

            if (result.Count == 0)
            {
                // 如果 GetResults 返回了空集合但窗口确实选中了文件，再用 GetResult 兜底。
                if (dialog.GetResult(out var fallbackItem) >= 0 && fallbackItem is not null)
                {
                    var fallbackPath = GetDisplayPath(fallbackItem);
                    if (!string.IsNullOrWhiteSpace(fallbackPath))
                    {
                        result.Add(fallbackPath);
                    }
                }
                if (result.Count == 0)
                {
                    throw new InvalidOperationException("文件对话框未返回任何所选文件，请重试或改用拖放添加。");
                }
            }
        }
        finally
        {
            ReleaseComObject(dialog);
        }

        return result;
    }

    private static IFileDialog CreateDialog(Guid clsid)
    {
        var type = Type.GetTypeFromCLSID(clsid)
                   ?? throw new InvalidOperationException("系统未注册 Shell 文件对话框。");
        var obj = Activator.CreateInstance(type)
                  ?? throw new InvalidOperationException("无法创建 Shell 文件对话框。");
        if (obj is not IFileDialog dialog)
        {
            ReleaseComObject(obj);
            throw new InvalidOperationException("Shell 文件对话框接口不可用。");
        }

        return dialog;
    }

    private static IntPtr ResolveOwner(IntPtr owner)
    {
        if (owner != IntPtr.Zero)
        {
            return owner;
        }

        return GetForegroundWindow();
    }

    private static string GetDisplayPath(IShellItem item)
    {
        try
        {
            item.GetDisplayName(SigdnFileSysPath, out var path);
            return path ?? string.Empty;
        }
        finally
        {
            ReleaseComObject(item);
        }
    }

    private static void ReleaseComObject(object? value)
    {
        try
        {
            if (value is not null && Marshal.IsComObject(value))
            {
                Marshal.ReleaseComObject(value);
            }
        }
        catch
        {
            // 释放失败不影响对话框结果
        }
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ComDlgFilterSpec
    {
        [MarshalAs(UnmanagedType.LPWStr)]
        public string Name;

        [MarshalAs(UnmanagedType.LPWStr)]
        public string Spec;
    }

    [ComImport]
    [Guid("42f85136-db7e-439c-85f1-e4075d135fc8")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileDialog
    {
        [PreserveSig]
        int Show(IntPtr parent);

        [PreserveSig]
        int SetFileTypes(uint cFileTypes, [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 0)] ComDlgFilterSpec[] rgFilterSpec);

        [PreserveSig]
        int SetFileTypeIndex(uint iFileType);

        [PreserveSig]
        int GetFileTypeIndex(out uint piFileType);

        [PreserveSig]
        int Advise(IntPtr pfde, out uint pdwCookie);

        [PreserveSig]
        int Unadvise(uint dwCookie);

        [PreserveSig]
        int SetOptions(uint fos);

        [PreserveSig]
        int GetOptions(out uint fos);

        [PreserveSig]
        int SetDefaultFolder(IntPtr psi);

        [PreserveSig]
        int SetFolder(IntPtr psi);

        [PreserveSig]
        int GetFolder(out IntPtr ppsi);

        [PreserveSig]
        int GetCurrentSelection(out IntPtr ppsi);

        [PreserveSig]
        int SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);

        [PreserveSig]
        int GetFileName(out IntPtr pszName);

        [PreserveSig]
        int SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);

        [PreserveSig]
        int SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);

        [PreserveSig]
        int SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);

        [PreserveSig]
        int GetResult(out IShellItem ppsi);

        [PreserveSig]
        int AddPlace(IntPtr psi, int fdap);

        [PreserveSig]
        int SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string pszDefaultExtension);

        [PreserveSig]
        int Close(int hr);

        [PreserveSig]
        int SetClientGuid(ref Guid guid);

        [PreserveSig]
        int ClearClientData();

        [PreserveSig]
        int SetFilter(IntPtr pFilter);
    }

    // 注意：这里故意不写 : IFileDialog。C# 的 ComImport 接口继承不会可靠地
    // 拼接 COM 虚表，必须把 IFileDialog 的全部方法按原生顺序完整展开，
    // 然后才是 IFileOpenDialog 自己的 GetResults / GetSelectedItems。
    [ComImport]
    [Guid("d57c7288-d4ad-4768-be02-9d969532d960")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOpenDialog
    {
        [PreserveSig]
        int Show(IntPtr parent);

        [PreserveSig]
        int SetFileTypes(uint cFileTypes, [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 0)] ComDlgFilterSpec[] rgFilterSpec);

        [PreserveSig]
        int SetFileTypeIndex(uint iFileType);

        [PreserveSig]
        int GetFileTypeIndex(out uint piFileType);

        [PreserveSig]
        int Advise(IntPtr pfde, out uint pdwCookie);

        [PreserveSig]
        int Unadvise(uint dwCookie);

        [PreserveSig]
        int SetOptions(uint fos);

        [PreserveSig]
        int GetOptions(out uint fos);

        [PreserveSig]
        int SetDefaultFolder(IntPtr psi);

        [PreserveSig]
        int SetFolder(IntPtr psi);

        [PreserveSig]
        int GetFolder(out IntPtr ppsi);

        [PreserveSig]
        int GetCurrentSelection(out IntPtr ppsi);

        [PreserveSig]
        int SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);

        [PreserveSig]
        int GetFileName(out IntPtr pszName);

        [PreserveSig]
        int SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);

        [PreserveSig]
        int SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);

        [PreserveSig]
        int SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);

        [PreserveSig]
        int GetResult(out IShellItem ppsi);

        [PreserveSig]
        int AddPlace(IntPtr psi, int fdap);

        [PreserveSig]
        int SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string pszDefaultExtension);

        [PreserveSig]
        int Close(int hr);

        [PreserveSig]
        int SetClientGuid(ref Guid guid);

        [PreserveSig]
        int ClearClientData();

        [PreserveSig]
        int SetFilter(IntPtr pFilter);

        [PreserveSig]
        int GetResults(out IShellItemArray ppenum);

        [PreserveSig]
        int GetSelectedItems(out IShellItemArray ppsai);
    }

    [ComImport]
    [Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        [PreserveSig]
        int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);

        [PreserveSig]
        int GetParent(out IShellItem ppsi);

        [PreserveSig]
        int GetDisplayName(int sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);

        [PreserveSig]
        int GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);

        [PreserveSig]
        int Compare(IShellItem psi, uint hint, out int piOrder);
    }

    [ComImport]
    [Guid("b63ea76d-1f85-456f-a19c-48159efa858b")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItemArray
    {
        [PreserveSig]
        int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppvOut);

        [PreserveSig]
        int GetPropertyStore(int flags, ref Guid riid, out IntPtr ppv);

        [PreserveSig]
        int GetPropertyDescriptionList(IntPtr keyType, ref Guid riid, out IntPtr ppv);

        [PreserveSig]
        int GetAttributes(int attribFlags, uint sfgaoMask, out uint psfgaoAttribs);

        [PreserveSig]
        int GetCount(out uint pdwNumItems);

        [PreserveSig]
        int GetItemAt(uint dwIndex, out IShellItem ppsi);

        [PreserveSig]
        int EnumItems(out IntPtr ppenumShellItems);
    }
}
