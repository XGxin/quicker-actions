using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;
using Microsoft.Win32;

public static class FLExplorer
{
    private static readonly Guid SID_STopLevelBrowser = new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837");
    private static readonly Guid IID_IShellBrowser = new Guid("000214E2-0000-0000-C000-000000000046");

    [ComImport, Guid("6D5140C1-7436-11CE-8034-00AA006009FA"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IServiceProviderCom
    {
        [PreserveSig]
        int QueryService(ref Guid guidService, ref Guid riid, out IntPtr ppvObject);
    }

    [ComImport, Guid("000214E2-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellBrowserMin
    {
        [PreserveSig]
        int GetWindow(out IntPtr phwnd);
    }

    private static IntPtr GetTabHwnd(object shellWindow)
    {
        IntPtr pBrowser = IntPtr.Zero;
        try
        {
            var sp = shellWindow as IServiceProviderCom;
            if (sp == null) return IntPtr.Zero;
            Guid sid = SID_STopLevelBrowser;
            Guid iid = IID_IShellBrowser;
            if (sp.QueryService(ref sid, ref iid, out pBrowser) != 0 || pBrowser == IntPtr.Zero)
                return IntPtr.Zero;
            var browser = Marshal.GetObjectForIUnknown(pBrowser) as IShellBrowserMin;
            if (browser == null) return IntPtr.Zero;
            IntPtr tabHwnd;
            if (browser.GetWindow(out tabHwnd) == 0) return tabHwnd;
        }
        catch { }
        finally
        {
            if (pBrowser != IntPtr.Zero) Marshal.Release(pBrowser);
        }
        return IntPtr.Zero;
    }

    /// <summary>
    /// Detects the selected file or folder from:
    /// 1) Active tab of the foreground Explorer window (Win11 multi-tab aware),
    /// 2) Desktop selection (Progman / WorkerW),
    /// 3) Topmost Explorer window behind Windows' "Folder/File In Use" dialog.
    /// </summary>
    public static string DetectTargetFromExplorer(IntPtr fgHwnd)
    {
        try
        {
            string fgCls = FLNative.GetWindowClassName(fgHwnd);
            bool isExplorerWin = fgCls == "CabinetWClass" || fgCls == "ExploreWClass";
            bool isDesktop = fgCls == "Progman" || fgCls == "WorkerW";
            bool isExplorerDialog = fgCls == "OperationStatusWindow" || fgCls == "#32770";

            if (isExplorerDialog && fgHwnd != IntPtr.Zero)
            {
                uint pid;
                FLNative.GetWindowThreadProcessId(fgHwnd, out pid);
                string exe = pid != 0 ? FLNative.GetProcessImagePath(pid) : "";
                if (!exe.EndsWith("explorer.exe", StringComparison.OrdinalIgnoreCase))
                    isExplorerDialog = false;
            }

            if (!isExplorerWin && !isDesktop && !isExplorerDialog)
                return null;

            Type shellType = Type.GetTypeFromProgID("Shell.Application");
            if (shellType == null) return null;
            object shell = Activator.CreateInstance(shellType);
            object windows = shellType.InvokeMember("Windows", BindingFlags.InvokeMethod, null, shell, null);

            if (isDesktop)
            {
                string desk = TryDesktopSelection(windows);
                if (!string.IsNullOrEmpty(desk)) return desk;
                return null;
            }

            IntPtr activeTabHwnd = isExplorerWin
                ? FLNative.FindWindowExW(fgHwnd, IntPtr.Zero, "ShellTabWindowClass", null)
                : IntPtr.Zero;

            int count = (int)windows.GetType().InvokeMember("Count", BindingFlags.GetProperty, null, windows, null);
            string sameWindowFallback = null;
            string anyWindowFallback = null;

            for (int i = 0; i < count; i++)
            {
                object win = windows.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, null, windows, new object[] { i });
                if (win == null) continue;

                long hwndLong;
                try
                {
                    hwndLong = Convert.ToInt64(win.GetType().InvokeMember("HWND", BindingFlags.GetProperty, null, win, null));
                }
                catch { continue; }

                bool sameTopWin = isExplorerWin && hwndLong == fgHwnd.ToInt64();
                if (isExplorerWin && !sameTopWin) continue;

                string picked = ExtractFirstSelectedPath(win);
                if (string.IsNullOrEmpty(picked)) continue;

                if (sameTopWin)
                {
                    if (activeTabHwnd != IntPtr.Zero)
                    {
                        IntPtr thisTab = GetTabHwnd(win);
                        if (thisTab == activeTabHwnd) return picked;
                        if (sameWindowFallback == null) sameWindowFallback = picked;
                    }
                    else
                    {
                        return picked;
                    }
                }
                else if (anyWindowFallback == null)
                {
                    anyWindowFallback = picked;
                }
            }
            return sameWindowFallback ?? anyWindowFallback;
        }
        catch { return null; }
    }

    private static string TryDesktopSelection(object shellWindows)
    {
        try
        {
            // IShellWindows::FindWindowSW(ref pvarLoc, ref pvarLocRoot, SWC_DESKTOP=8, out pHWND, SWFO_NEEDDISPATCH=1)
            object loc = 0;
            object root = 0;
            object[] args = new object[] { loc, root, 8, 0, 1 };
            var mods = new ParameterModifier(5);
            mods[0] = true;
            mods[1] = true;
            mods[3] = true;
            object desktopWin = shellWindows.GetType().InvokeMember(
                "FindWindowSW",
                BindingFlags.InvokeMethod,
                null,
                shellWindows,
                args,
                new[] { mods },
                null,
                null);
            if (desktopWin != null)
                return ExtractFirstSelectedPath(desktopWin);
        }
        catch { }
        return null;
    }

    private static string ExtractFirstSelectedPath(object shellWindow)
    {
        try
        {
            object doc = shellWindow.GetType().InvokeMember("Document", BindingFlags.GetProperty, null, shellWindow, null);
            if (doc == null) return null;
            object sel = doc.GetType().InvokeMember("SelectedItems", BindingFlags.InvokeMethod, null, doc, null);
            if (sel == null) return null;
            int n = (int)sel.GetType().InvokeMember("Count", BindingFlags.GetProperty, null, sel, null);
            for (int j = 0; j < n && j < 10; j++)
            {
                object item = sel.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, null, sel, new object[] { j });
                if (item == null) continue;
                string path = item.GetType().InvokeMember("Path", BindingFlags.GetProperty, null, item, null) as string;
                if (!string.IsNullOrEmpty(path) && (File.Exists(path) || Directory.Exists(path)))
                    return path;
            }
        }
        catch { }
        return null;
    }

    public static string TryGetClipboardPath()
    {
        try
        {
            if (Clipboard.ContainsFileDropList())
            {
                var list = Clipboard.GetFileDropList();
                if (list != null && list.Count > 0)
                {
                    string first = list[0];
                    if (!string.IsNullOrEmpty(first) && (File.Exists(first) || Directory.Exists(first)))
                        return first;
                }
            }
            if (Clipboard.ContainsText())
            {
                string txt = (Clipboard.GetText() ?? "").Trim();
                if (txt.Length > 0 && txt.Length < 400 && !txt.Contains("\n"))
                {
                    string clean = txt.Trim('"').Trim();
                    if (File.Exists(clean) || Directory.Exists(clean))
                        return clean;
                }
            }
        }
        catch { }
        return null;
    }

    public static string PickFile(Window owner)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择被占用的文件",
            CheckFileExists = true,
            Multiselect = false,
            DereferenceLinks = false
        };
        if (dlg.ShowDialog(owner) == true) return dlg.FileName;
        return null;
    }

    public static string PickFolder(Window owner)
    {
        try
        {
            Type dlgType = typeof(OpenFileDialog).Assembly.GetType("Microsoft.Win32.OpenFolderDialog");
            if (dlgType != null)
            {
                object dlg = Activator.CreateInstance(dlgType);
                PropertyInfo titleProp = dlgType.GetProperty("Title");
                if (titleProp != null) titleProp.SetValue(dlg, "选择被占用的文件夹", null);
                MethodInfo showMethod = dlgType.GetMethod("ShowDialog", new[] { typeof(Window) });
                object res = showMethod != null
                    ? showMethod.Invoke(dlg, new object[] { owner })
                    : dlgType.GetMethod("ShowDialog", Type.EmptyTypes).Invoke(dlg, null);
                if (res is bool && (bool)res)
                {
                    PropertyInfo folderProp = dlgType.GetProperty("FolderName");
                    if (folderProp != null) return folderProp.GetValue(dlg, null) as string;
                }
                return null;
            }
        }
        catch { }

        try
        {
            Type shellType = Type.GetTypeFromProgID("Shell.Application");
            if (shellType == null) return null;
            object shell = Activator.CreateInstance(shellType);
            object folder = shellType.InvokeMember(
                "BrowseForFolder",
                BindingFlags.InvokeMethod,
                null,
                shell,
                new object[] { 0, "选择被占用的文件夹", 0x0041, 0 });
            if (folder == null) return null;
            object self = folder.GetType().InvokeMember("Self", BindingFlags.GetProperty, null, folder, null);
            return self.GetType().InvokeMember("Path", BindingFlags.GetProperty, null, self, null) as string;
        }
        catch { return null; }
    }
}
