//.cs
// Quicker 查找解除文件占用 (FileLockFinder)
// 由 build.py 自动合并生成，请修改 src/*.cs 后重新构建。

using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Threading;
using System.Windows.Controls.Primitives;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media.Imaging;
using System.Windows.Media;
using System.Windows;
using System;
using Microsoft.Win32;
using Quicker.Public;

// ==================== quicker/Entry.cs ====================
public static void Exec(IStepContext context)
{
    IList<string> files = null;
    try { files = context.ExtraData != null ? context.ExtraData.Files : null; } catch { }

    string param = "";
    try { param = context.TryGetValue("quicker_in_param", "") as string ?? ""; } catch { }

    Action run = () => FLHost.Show(files, param);
    var app = Application.Current;
    if (app != null && !app.Dispatcher.CheckAccess())
        app.Dispatcher.Invoke(run);
    else
        run();
}

// ==================== src/Models.cs ====================
public class FLHandleRef
{
    public long HandleValue;
    public string Path = "";
    public bool IsDirectory;
}

public class FLLockEntry
{
    public int Pid;
    public string ProcessName = "";
    public string FriendlyName = "";
    public string ExePath = "";
    public string CommandLine = "";
    public string WindowTitle = "";
    public long MainHwnd;
    public bool IsExplorer;
    public bool IsSystemOrCritical;
    public bool IsCurrentProcess;
    public List<string> LockKinds = new List<string>();
    public List<string> LockedPaths = new List<string>();
    public List<FLHandleRef> Handles = new List<FLHandleRef>();

    public bool HasClosableHandles
    {
        get { return Handles.Count > 0; }
    }

    public bool HasImageLock
    {
        get
        {
            for (int i = 0; i < LockKinds.Count; i++)
            {
                if (LockKinds[i] == "程序本体" || LockKinds[i] == "已加载模块") return true;
            }
            return false;
        }
    }

    public bool HasImageLockOnly
    {
        get { return Handles.Count == 0 && HasImageLock; }
    }

    public void AddLockKind(string kind)
    {
        if (string.IsNullOrEmpty(kind)) return;
        for (int i = 0; i < LockKinds.Count; i++)
        {
            if (string.Equals(LockKinds[i], kind, StringComparison.OrdinalIgnoreCase)) return;
        }
        LockKinds.Add(kind);
    }

    public void AddLockedPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        for (int i = 0; i < LockedPaths.Count; i++)
        {
            if (string.Equals(LockedPaths[i], path, StringComparison.OrdinalIgnoreCase)) return;
        }
        if (LockedPaths.Count < 200) LockedPaths.Add(path);
    }

    public void AddHandle(long handleValue, string path, bool isDirectory)
    {
        if (handleValue == 0) return;
        for (int i = 0; i < Handles.Count; i++)
        {
            if (Handles[i].HandleValue == handleValue) return;
        }
        Handles.Add(new FLHandleRef
        {
            HandleValue = handleValue,
            Path = path ?? "",
            IsDirectory = isDirectory
        });
    }
}

public class FLScanResult
{
    public string TargetPath = "";
    public string CanonicalPath = "";
    public bool IsDirectory;
    public bool Exists;
    public bool IsElevated;
    public long ElapsedMs;
    public int TotalProcessesScanned;
    public int SkippedProcesses;
    public string ErrorMessage = "";
    public List<FLLockEntry> Entries = new List<FLLockEntry>();
}

public class FLUnlockReport
{
    public int ClosedCount;
    public int FailedCount;
    public List<int> AccessDeniedPids = new List<int>();
    public string Message = "";
}

// ==================== src/Native.cs ====================
public static class FLNative
{
    // ---------- Kernel32 / Process / Handle ----------
    public const uint PROCESS_TERMINATE = 0x0001;
    public const uint PROCESS_DUP_HANDLE = 0x0040;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    public const uint FILE_TYPE_DISK = 0x0001;
    public const uint FILE_READ_ATTRIBUTES = 0x0080;
    public const uint FILE_SHARE_READ = 0x00000001;
    public const uint FILE_SHARE_WRITE = 0x00000002;
    public const uint FILE_SHARE_DELETE = 0x00000004;
    public const uint OPEN_EXISTING = 3;
    public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    public const uint DUPLICATE_CLOSE_SOURCE = 0x00000001;
    public const uint DUPLICATE_SAME_ACCESS = 0x00000002;
    public const uint VOLUME_NAME_DOS = 0x0;
    public const uint FILE_NAME_NORMALIZED = 0x0;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DuplicateHandle(
        IntPtr hSourceProcessHandle,
        IntPtr hSourceHandle,
        IntPtr hTargetProcessHandle,
        out IntPtr lpTargetHandle,
        uint dwDesiredAccess,
        bool bInheritHandle,
        uint dwOptions);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint GetFileType(IntPtr hFile);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetFinalPathNameByHandleW(IntPtr hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool QueryFullProcessImageNameW(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll")]
    public static extern uint GetCurrentThreadId();

    // ---------- Ntdll ----------
    public const int SystemExtendedHandleInformation = 64;
    public const int ProcessCommandLineInformation = 60;
    public const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

    [DllImport("ntdll.dll")]
    public static extern int NtQuerySystemInformation(
        int SystemInformationClass,
        IntPtr SystemInformation,
        int SystemInformationLength,
        out int ReturnLength);

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(
        IntPtr ProcessHandle,
        int ProcessInformationClass,
        IntPtr ProcessInformation,
        int ProcessInformationLength,
        out int ReturnLength);

    [StructLayout(LayoutKind.Sequential)]
    public struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
    {
        public IntPtr Object;
        public IntPtr UniqueProcessId;
        public IntPtr HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    // ---------- Psapi (Loaded modules) ----------
    public const uint LIST_MODULES_ALL = 0x03;

    [DllImport("psapi.dll", SetLastError = true)]
    public static extern bool EnumProcessModulesEx(
        IntPtr hProcess,
        [Out] IntPtr[] lphModule,
        uint cb,
        out uint lpcbNeeded,
        uint dwFilterFlag);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetModuleFileNameExW(IntPtr hProcess, IntPtr hModule, StringBuilder lpFilename, uint nSize);

    // ---------- Restart Manager (rstrtmgr.dll) ----------
    public const int ERROR_MORE_DATA = 234;
    public const int CCH_RM_MAX_APP_NAME = 255;
    public const int CCH_RM_MAX_SVC_NAME = 63;

    [StructLayout(LayoutKind.Sequential)]
    public struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_APP_NAME + 1)]
        public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_SVC_NAME + 1)]
        public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    public static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

    [DllImport("rstrtmgr.dll")]
    public static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    public static extern int RmRegisterResources(
        uint pSessionHandle,
        uint nFiles,
        string[] rgsFileNames,
        uint nApplications,
        IntPtr rgApplications,
        uint nServices,
        string[] rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    public static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RM_PROCESS_INFO[] rgAffectedApps,
        ref uint lpdwRebootReasons);

    // ---------- Privileges (SeDebugPrivilege) ----------
    public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    public const uint TOKEN_QUERY = 0x0008;
    public const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    public struct LUID { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle,
        bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState,
        uint BufferLength,
        IntPtr PreviousState,
        IntPtr ReturnLength);

    // ---------- User32 (Window enumeration & activation) ----------
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr hWnd, uint cmd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr h);

    // ---------- Shell32 (Recycle Bin - explicit x64 & x86 Pack=1 structs) ----------
    public const uint FO_DELETE = 0x0003;
    public const ushort FOF_ALLOWUNDO = 0x0040;
    public const ushort FOF_NOCONFIRMATION = 0x0010;
    public const ushort FOF_NOERRORUI = 0x0400;
    public const ushort FOF_SILENT = 0x0004;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHFILEOPSTRUCT64
    {
        public IntPtr hwnd;
        public uint wFunc;
        public string pFrom;
        public string pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public string lpszProgressTitle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 1)]
    public struct SHFILEOPSTRUCT32
    {
        public IntPtr hwnd;
        public uint wFunc;
        public string pFrom;
        public string pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public string lpszProgressTitle;
    }

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperation64(ref SHFILEOPSTRUCT64 lpFileOp);

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperation32(ref SHFILEOPSTRUCT32 lpFileOp);

    // ---------- DWM (Dark Title Bar for Quicker 2 look) ----------
    [DllImport("dwmapi.dll")]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int dwAttribute, ref int pvAttribute, int cbAttribute);

    public static void ApplyDarkTitleBar(IntPtr hwnd, bool dark, int captionColorRef)
    {
        if (hwnd == IntPtr.Zero) return;
        try
        {
            int useDark = dark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, 20, ref useDark, sizeof(int));
            if (captionColorRef >= 0)
            {
                int col = captionColorRef;
                DwmSetWindowAttribute(hwnd, 35, ref col, sizeof(int));
            }
        }
        catch { }
    }

    // ---------- Helpers ----------
    public static bool IsAdministrator()
    {
        try
        {
            using (var id = WindowsIdentity.GetCurrent())
            {
                var p = new WindowsPrincipal(id);
                return p.IsInRole(WindowsBuiltInRole.Administrator);
            }
        }
        catch { return false; }
    }

    public static void TryEnableDebugPrivilege()
    {
        IntPtr token = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token)) return;
            LUID luid;
            if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out luid)) return;
            var tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SE_PRIVILEGE_ENABLED
            };
            AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
        catch { }
        finally
        {
            if (token != IntPtr.Zero) CloseHandle(token);
        }
    }

    /// <summary>Standard Windows CommandLineToArgvW quoting (safely handles trailing backslashes and embedded quotes).</summary>
    public static string QuoteArg(string arg)
    {
        if (arg == null) return "\"\"";
        var sb = new StringBuilder(arg.Length + 8);
        sb.Append('"');
        int backslashes = 0;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0)
            sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }

    public static string NormalizeWin32Path(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string p = raw.Trim().Trim('"');
        if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            p = @"\\" + p.Substring(8);
        else if (p.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
            p = p.Substring(4);
        else if (p.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase))
            p = p.Substring(4);

        try
        {
            if (p.Length >= 2 && p[1] == ':')
                p = Path.GetFullPath(p);
        }
        catch { }

        if (p.Length > 3 && p.EndsWith("\\", StringComparison.Ordinal))
            p = p.TrimEnd('\\');
        return p;
    }

    /// <summary>Returns a non-empty reason if deleting this path is blocked for safety (drive root, UNC root, core OS dirs).</summary>
    public static string GetDeleteBlockReason(string path)
    {
        string norm = NormalizeWin32Path(path);
        if (string.IsNullOrEmpty(norm)) return "路径为空。";

        try
        {
            string root = Path.GetPathRoot(norm);
            if (!string.IsNullOrEmpty(root) &&
                string.Equals(norm.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                return "禁止删除磁盘根目录或网络共享根目录：" + norm;
            }
        }
        catch { }

        string[] protectedDirs = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))
        };
        for (int i = 0; i < protectedDirs.Length; i++)
        {
            string pd = NormalizeWin32Path(protectedDirs[i]);
            if (!string.IsNullOrEmpty(pd) && string.Equals(norm, pd, StringComparison.OrdinalIgnoreCase))
                return "禁止删除系统核心目录：" + norm;
        }
        return null;
    }

    public static bool MayBypassRecycleBin(string path)
    {
        string norm = NormalizeWin32Path(path);
        if (string.IsNullOrEmpty(norm)) return false;
        if (norm.StartsWith(@"\\", StringComparison.Ordinal)) return true;
        try
        {
            string root = Path.GetPathRoot(norm);
            if (!string.IsNullOrEmpty(root))
            {
                var di = new DriveInfo(root);
                if (di.DriveType == DriveType.Network || di.DriveType == DriveType.Removable || di.DriveType == DriveType.CDRom)
                    return true;
            }
        }
        catch { }
        return false;
    }

    public static string ResolveCanonicalPath(string path)
    {
        string norm = NormalizeWin32Path(path);
        if (string.IsNullOrEmpty(norm)) return norm;
        IntPtr h = CreateFileW(
            norm,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return norm;
        try
        {
            var sb = new StringBuilder(1024);
            uint len = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED);
            if (len > 0 && len < sb.Capacity)
                return NormalizeWin32Path(sb.ToString());
        }
        catch { }
        finally { CloseHandle(h); }
        return norm;
    }

    public static string GetProcessImagePath(uint pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return "";
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageNameW(h, 0, sb, ref size))
                return NormalizeWin32Path(sb.ToString());
            return "";
        }
        finally { CloseHandle(h); }
    }

    public static string GetProcessCommandLine(uint pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return "";
        IntPtr buf = IntPtr.Zero;
        try
        {
            int retLen = 0;
            int status = NtQueryInformationProcess(h, ProcessCommandLineInformation, IntPtr.Zero, 0, out retLen);
            if (retLen <= 0 || retLen > 1024 * 1024) return "";
            buf = Marshal.AllocHGlobal(retLen);
            status = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, retLen, out retLen);
            if (status != 0) return "";
            var us = (UNICODE_STRING)Marshal.PtrToStructure(buf, typeof(UNICODE_STRING));
            if (us.Buffer == IntPtr.Zero || us.Length == 0) return "";
            return Marshal.PtrToStringUni(us.Buffer, us.Length / 2) ?? "";
        }
        catch { return ""; }
        finally
        {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            CloseHandle(h);
        }
    }

    public static string GetWindowClassName(IntPtr h)
    {
        if (h == IntPtr.Zero) return "";
        var sb = new StringBuilder(256);
        GetClassNameW(h, sb, sb.Capacity);
        return sb.ToString();
    }

    public static string GetWindowTitle(IntPtr h)
    {
        if (h == IntPtr.Zero) return "";
        var sb = new StringBuilder(512);
        GetWindowTextW(h, sb, sb.Capacity);
        return sb.ToString();
    }

    public static Dictionary<uint, KeyValuePair<IntPtr, string>> CollectMainWindows()
    {
        var map = new Dictionary<uint, KeyValuePair<IntPtr, string>>();
        try
        {
            EnumWindows(delegate(IntPtr h, IntPtr l)
            {
                if (!IsWindowVisible(h)) return true;
                uint pid;
                GetWindowThreadProcessId(h, out pid);
                if (pid == 0 || map.ContainsKey(pid)) return true;
                string title = GetWindowTitle(h);
                if (string.IsNullOrWhiteSpace(title)) return true;
                if (GetWindow(h, 4) != IntPtr.Zero) return true;
                map[pid] = new KeyValuePair<IntPtr, string>(h, title);
                return true;
            }, IntPtr.Zero);
        }
        catch { }
        return map;
    }

    public static void ForceForeground(IntPtr h)
    {
        if (h == IntPtr.Zero) return;
        if (IsIconic(h)) ShowWindow(h, 9);
        IntPtr fg = GetForegroundWindow();
        if (fg == h) return;
        uint dummy;
        uint fgThread = GetWindowThreadProcessId(fg, out dummy);
        uint cur = GetCurrentThreadId();
        bool attached = false;
        if (fgThread != 0 && fgThread != cur) attached = AttachThreadInput(cur, fgThread, true);
        try
        {
            BringWindowToTop(h);
            SetForegroundWindow(h);
        }
        finally
        {
            if (attached) AttachThreadInput(cur, fgThread, false);
        }
    }

    public static int MoveToRecycleBin(string path)
    {
        string norm = NormalizeWin32Path(path);
        ushort flags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT);
        if (IntPtr.Size == 8)
        {
            var op = new SHFILEOPSTRUCT64
            {
                hwnd = IntPtr.Zero,
                wFunc = FO_DELETE,
                pFrom = norm + "\0\0",
                pTo = null,
                fFlags = flags,
                fAnyOperationsAborted = false,
                hNameMappings = IntPtr.Zero,
                lpszProgressTitle = null
            };
            return SHFileOperation64(ref op);
        }
        else
        {
            var op = new SHFILEOPSTRUCT32
            {
                hwnd = IntPtr.Zero,
                wFunc = FO_DELETE,
                pFrom = norm + "\0\0",
                pTo = null,
                fFlags = flags,
                fAnyOperationsAborted = false,
                hNameMappings = IntPtr.Zero,
                lpszProgressTitle = null
            };
            return SHFileOperation32(ref op);
        }
    }

    /// <summary>
    /// Isolated per-worker state watchdog for querying GetFileType + GetFinalPathNameByHandleW
    /// without ever freezing on synchronous named-pipe handles, leaking events, or racing across handles.
    /// </summary>
    public sealed class SafeHandlePathQuerier : IDisposable
    {
        private sealed class WorkerState
        {
            public readonly AutoResetEvent WorkReady = new AutoResetEvent(false);
            public readonly AutoResetEvent WorkDone = new AutoResetEvent(false);
            public volatile bool Stop;
            public volatile bool Abandoned;
            public IntPtr CurrentHandle;
            public string ResultPath;
            public Thread Thread;

            public void DisposeEvents()
            {
                try { WorkReady.Close(); } catch { }
                try { WorkDone.Close(); } catch { }
            }
        }

        private WorkerState _active;
        private bool _disposed;

        public SafeHandlePathQuerier()
        {
            _active = SpawnWorker();
        }

        private static WorkerState SpawnWorker()
        {
            var st = new WorkerState();
            st.Thread = new Thread(delegate() { WorkerLoop(st); });
            st.Thread.IsBackground = true;
            st.Thread.Name = "FLHandlePathWorker";
            st.Thread.Start();
            return st;
        }

        private static void WorkerLoop(WorkerState st)
        {
            var sb = new StringBuilder(1024);
            try
            {
                while (!st.Stop && !st.Abandoned)
                {
                    st.WorkReady.WaitOne();
                    if (st.Stop || st.Abandoned) break;

                    string found = null;
                    try
                    {
                        IntPtr h = st.CurrentHandle;
                        if (h != IntPtr.Zero && GetFileType(h) == FILE_TYPE_DISK)
                        {
                            sb.Length = 0;
                            uint len = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED);
                            if (len > 0 && len < sb.Capacity)
                            {
                                found = sb.ToString();
                            }
                            else if (len >= sb.Capacity && len < 32768)
                            {
                                var big = new StringBuilder((int)len + 2);
                                uint len2 = GetFinalPathNameByHandleW(h, big, (uint)big.Capacity, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED);
                                if (len2 > 0 && len2 < big.Capacity)
                                    found = big.ToString();
                            }
                        }
                    }
                    catch { found = null; }

                    // If abandoned while blocked, exit cleanly without touching any new worker
                    if (st.Abandoned || st.Stop) break;
                    st.ResultPath = found;
                    try { st.WorkDone.Set(); } catch { break; }
                }
            }
            catch { }
            finally
            {
                st.DisposeEvents();
            }
        }

        public string QueryDiskPath(IntPtr dupHandle, int timeoutMs)
        {
            if (_disposed) return null;
            WorkerState st = _active;
            st.CurrentHandle = dupHandle;
            st.ResultPath = null;
            st.WorkDone.Reset();
            st.WorkReady.Set();

            if (st.WorkDone.WaitOne(timeoutMs))
                return st.ResultPath;

            // Worker stalled on a blocking handle: isolate & retire it permanently, spawn fresh state
            st.Abandoned = true;
            st.Stop = true;
            _active = SpawnWorker();
            return null;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            WorkerState st = _active;
            if (st != null)
            {
                st.Stop = true;
                try { st.WorkReady.Set(); } catch { }
            }
        }
    }
}

// ==================== src/Scanner.cs ====================
public static class FLScanner
{
    private static readonly HashSet<string> CriticalProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "smss", "csrss", "wininit", "services", "lsass",
        "winlogon", "fontdrvhost", "dwm", "svchost", "MsMpEng", "SecurityHealthService",
        "SearchIndexer", "conhost", "RuntimeBroker", "sihost", "ctfmon"
    };

    public static FLScanResult Scan(string rawTargetPath)
    {
        var sw = Stopwatch.StartNew();
        var res = new FLScanResult();
        res.IsElevated = FLNative.IsAdministrator();
        if (res.IsElevated) FLNative.TryEnableDebugPrivilege();

        string norm = FLNative.NormalizeWin32Path(rawTargetPath);
        res.TargetPath = norm;
        if (string.IsNullOrEmpty(norm))
        {
            res.ErrorMessage = "未指定有效路径。";
            res.ElapsedMs = sw.ElapsedMilliseconds;
            return res;
        }

        bool isDir = Directory.Exists(norm);
        bool isFile = !isDir && File.Exists(norm);
        res.IsDirectory = isDir;
        res.Exists = isDir || isFile;
        res.CanonicalPath = res.Exists ? FLNative.ResolveCanonicalPath(norm) : norm;

        if (!res.Exists)
        {
            res.ErrorMessage = "目标路径不存在：" + norm;
            res.ElapsedMs = sw.ElapsedMilliseconds;
            return res;
        }

        var foundByPid = new Dictionary<int, FLLockEntry>();
        int currentPid = Process.GetCurrentProcess().Id;

        // Layer 1: Restart Manager (fast, works without PROCESS_DUP_HANDLE)
        try
        {
            ScanRestartManager(res.TargetPath, res.CanonicalPath, isDir, foundByPid);
        }
        catch { }

        // Layer 2: NT System Extended Handle Table (catches folders, CWDs, deep sub-files)
        int totalProcs = 0;
        int skippedProcs = 0;
        try
        {
            ScanSystemHandles(res.TargetPath, res.CanonicalPath, isDir, foundByPid, out totalProcs, out skippedProcs);
        }
        catch (Exception ex)
        {
            res.ErrorMessage = "句柄枚举部分受限：" + ex.Message;
        }
        res.TotalProcessesScanned = totalProcs;
        res.SkippedProcesses = skippedProcs;

        // Layer 3: Loaded modules (DLL / EXE image mappings)
        try
        {
            ScanProcessModules(res.TargetPath, res.CanonicalPath, isDir, foundByPid);
        }
        catch { }

        // Enrich metadata for matched processes
        var mainWindows = FLNative.CollectMainWindows();
        var list = new List<FLLockEntry>();
        foreach (var kv in foundByPid)
        {
            var entry = kv.Value;
            EnrichProcessInfo(entry, currentPid, mainWindows);
            // Exclude our own probe process if nothing else
            if (entry.IsCurrentProcess) continue;
            list.Add(entry);
        }

        // Sort: non-system user apps first, then explorer, then system processes; within group by name
        list.Sort(delegate(FLLockEntry a, FLLockEntry b)
        {
            int ra = a.IsSystemOrCritical ? 2 : (a.IsExplorer ? 1 : 0);
            int rb = b.IsSystemOrCritical ? 2 : (b.IsExplorer ? 1 : 0);
            if (ra != rb) return ra.CompareTo(rb);
            int c = string.Compare(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase);
            if (c != 0) return c;
            return a.Pid.CompareTo(b.Pid);
        });

        res.Entries = list;
        sw.Stop();
        res.ElapsedMs = sw.ElapsedMilliseconds;
        return res;
    }

    private static bool IsPathMatch(string candidateRaw, string targetNorm, string targetCanon, bool isDir)
    {
        if (string.IsNullOrEmpty(candidateRaw)) return false;
        string cand = FLNative.NormalizeWin32Path(candidateRaw);
        if (string.IsNullOrEmpty(cand)) return false;

        if (MatchesOne(cand, targetNorm, isDir)) return true;
        if (!string.Equals(targetCanon, targetNorm, StringComparison.OrdinalIgnoreCase) &&
            MatchesOne(cand, targetCanon, isDir))
            return true;
        return false;
    }

    private static bool MatchesOne(string cand, string target, bool isDir)
    {
        if (string.Equals(cand, target, StringComparison.OrdinalIgnoreCase)) return true;
        if (isDir)
        {
            string prefix = target.EndsWith("\\", StringComparison.Ordinal) ? target : (target + "\\");
            if (cand.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static FLLockEntry GetOrCreate(Dictionary<int, FLLockEntry> map, int pid)
    {
        FLLockEntry e;
        if (!map.TryGetValue(pid, out e))
        {
            e = new FLLockEntry { Pid = pid };
            map[pid] = e;
        }
        return e;
    }

    // ---------- Layer 1: Restart Manager ----------
    private static void ScanRestartManager(string targetNorm, string targetCanon, bool isDir, Dictionary<int, FLLockEntry> found)
    {
        var files = new List<string>();
        if (!isDir)
        {
            files.Add(targetNorm);
        }
        else
        {
            // Sample up to 150 files in directory for fast RM check (Layer 2 handles the entire tree)
            CollectFilesBounded(targetNorm, files, 150, 3);
        }
        if (files.Count == 0) return;

        uint session;
        var key = new StringBuilder(Guid.NewGuid().ToString("N"));
        if (FLNative.RmStartSession(out session, 0, key) != 0) return;
        try
        {
            string[] arr = files.ToArray();
            if (FLNative.RmRegisterResources(session, (uint)arr.Length, arr, 0, IntPtr.Zero, 0, null) != 0)
                return;

            uint needed = 0;
            uint count = 0;
            uint reasons = 0;
            int status = FLNative.RmGetList(session, out needed, ref count, null, ref reasons);
            if (status == FLNative.ERROR_MORE_DATA && needed > 0)
            {
                var infos = new FLNative.RM_PROCESS_INFO[needed];
                count = needed;
                status = FLNative.RmGetList(session, out needed, ref count, infos, ref reasons);
                if (status == 0)
                {
                    for (int i = 0; i < count; i++)
                    {
                        int pid = infos[i].Process.dwProcessId;
                        if (pid <= 4) continue;
                        var e = GetOrCreate(found, pid);
                        if (string.IsNullOrEmpty(e.FriendlyName) && !string.IsNullOrWhiteSpace(infos[i].strAppName))
                            e.FriendlyName = infos[i].strAppName.Trim();
                        e.AddLockKind("Restart Manager");
                        if (!isDir) e.AddLockedPath(targetNorm);
                    }
                }
            }
        }
        finally
        {
            FLNative.RmEndSession(session);
        }
    }

    private static void CollectFilesBounded(string dir, List<string> acc, int limit, int maxDepth)
    {
        if (acc.Count >= limit || maxDepth < 0) return;
        try
        {
            foreach (string f in Directory.EnumerateFiles(dir))
            {
                acc.Add(f);
                if (acc.Count >= limit) return;
            }
            if (maxDepth == 0) return;
            foreach (string sub in Directory.EnumerateDirectories(dir))
            {
                if (acc.Count >= limit) return;
                CollectFilesBounded(sub, acc, limit, maxDepth - 1);
            }
        }
        catch { }
    }

    // ---------- Layer 2: NT System Extended Handle Enumeration ----------
    private static void ScanSystemHandles(
        string targetNorm,
        string targetCanon,
        bool isDir,
        Dictionary<int, FLLockEntry> found,
        out int totalProcs,
        out int skippedProcs)
    {
        totalProcs = 0;
        skippedProcs = 0;

        // Open a harmless probe handle to Windows directory so we learn exact File ObjectTypeIndex for this boot
        IntPtr probeHandle = FLNative.CreateFileW(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            FLNative.FILE_READ_ATTRIBUTES,
            FLNative.FILE_SHARE_READ | FLNative.FILE_SHARE_WRITE | FLNative.FILE_SHARE_DELETE,
            IntPtr.Zero,
            FLNative.OPEN_EXISTING,
            FLNative.FILE_FLAG_BACKUP_SEMANTICS,
            IntPtr.Zero);

        if (probeHandle == IntPtr.Zero || probeHandle == new IntPtr(-1))
            return;

        IntPtr buf = IntPtr.Zero;
        try
        {
            int bufSize = 4 * 1024 * 1024; // 4 MB initial
            int retLen = 0;
            int status = 0;
            for (int attempt = 0; attempt < 8; attempt++)
            {
                buf = Marshal.AllocHGlobal(bufSize);
                status = FLNative.NtQuerySystemInformation(FLNative.SystemExtendedHandleInformation, buf, bufSize, out retLen);
                if (status == 0) break;
                Marshal.FreeHGlobal(buf);
                buf = IntPtr.Zero;
                if (status != FLNative.STATUS_INFO_LENGTH_MISMATCH) return;
                bufSize = Math.Max(bufSize * 2, retLen + 1024 * 1024);
                if (bufSize > 256 * 1024 * 1024) return;
            }
            if (buf == IntPtr.Zero || status != 0) return;

            long count = IntPtr.Size == 8 ? Marshal.ReadInt64(buf, 0) : Marshal.ReadInt32(buf, 0);
            if (count <= 0 || count > 20000000) return;

            int entrySize = Marshal.SizeOf(typeof(FLNative.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));
            long baseAddr = buf.ToInt64() + IntPtr.Size * 2;
            long myPid = Process.GetCurrentProcess().Id;
            long probeVal = probeHandle.ToInt64();

            // Pass 1: find File ObjectTypeIndex using our probe handle
            int fileTypeIndex = -1;
            for (long i = 0; i < count; i++)
            {
                IntPtr pEntry = new IntPtr(baseAddr + i * entrySize);
                long pid = IntPtr.Size == 8 ? Marshal.ReadInt64(pEntry, IntPtr.Size) : Marshal.ReadInt32(pEntry, IntPtr.Size);
                if (pid != myPid) continue;
                long hv = IntPtr.Size == 8 ? Marshal.ReadInt64(pEntry, IntPtr.Size * 2) : Marshal.ReadInt32(pEntry, IntPtr.Size * 2);
                if (hv == probeVal)
                {
                    int typeOffset = IntPtr.Size * 3 + 4 + 2; // Object, Pid, HandleValue, GrantedAccess(4), CreatorBackTraceIndex(2)
                    fileTypeIndex = (ushort)Marshal.ReadInt16(pEntry, typeOffset);
                    break;
                }
            }
            if (fileTypeIndex < 0) return;

            // Pass 2: group all File handles by PID
            var handlesByPid = new Dictionary<uint, List<IntPtr>>();
            int objTypeOffset = IntPtr.Size * 3 + 4 + 2;
            for (long i = 0; i < count; i++)
            {
                IntPtr pEntry = new IntPtr(baseAddr + i * entrySize);
                ushort objType = (ushort)Marshal.ReadInt16(pEntry, objTypeOffset);
                if (objType != fileTypeIndex) continue;

                long pidLong = IntPtr.Size == 8 ? Marshal.ReadInt64(pEntry, IntPtr.Size) : Marshal.ReadInt32(pEntry, IntPtr.Size);
                if (pidLong <= 4 || pidLong > uint.MaxValue) continue;
                if (pidLong == myPid) continue;

                uint pid = (uint)pidLong;
                long hv = IntPtr.Size == 8 ? Marshal.ReadInt64(pEntry, IntPtr.Size * 2) : Marshal.ReadInt32(pEntry, IntPtr.Size * 2);
                List<IntPtr> list;
                if (!handlesByPid.TryGetValue(pid, out list))
                {
                    list = new List<IntPtr>(32);
                    handlesByPid[pid] = list;
                }
                list.Add(new IntPtr(hv));
            }

            // Pass 3: duplicate & inspect File handles per process
            IntPtr curProc = FLNative.GetCurrentProcess();
            using (var querier = new FLNative.SafeHandlePathQuerier())
            {
                foreach (var kv in handlesByPid)
                {
                    totalProcs++;
                    uint pid = kv.Key;
                    IntPtr hProc = FLNative.OpenProcess(FLNative.PROCESS_DUP_HANDLE, false, pid);
                    if (hProc == IntPtr.Zero)
                    {
                        skippedProcs++;
                        continue;
                    }
                    try
                    {
                        var hList = kv.Value;
                        for (int j = 0; j < hList.Count; j++)
                        {
                            IntPtr dup;
                            // Try minimal access first; fallback to DUPLICATE_SAME_ACCESS if needed
                            bool ok = FLNative.DuplicateHandle(hProc, hList[j], curProc, out dup, 0, false, FLNative.DUPLICATE_SAME_ACCESS);
                            if (!ok)
                                ok = FLNative.DuplicateHandle(hProc, hList[j], curProc, out dup, 0, false, 0);
                            if (!ok || dup == IntPtr.Zero) continue;

                            try
                            {
                                string rawPath = querier.QueryDiskPath(dup, 20);
                                if (rawPath != null && IsPathMatch(rawPath, targetNorm, targetCanon, isDir))
                                {
                                    string cleanPath = FLNative.NormalizeWin32Path(rawPath);
                                    var entry = GetOrCreate(found, (int)pid);
                                    bool isDirHandle = Directory.Exists(cleanPath);
                                    entry.AddLockKind(isDirHandle ? "目录句柄" : "文件句柄");
                                    entry.AddLockedPath(cleanPath);
                                    entry.AddHandle(hList[j].ToInt64(), cleanPath, isDirHandle);
                                }
                            }
                            finally
                            {
                                FLNative.CloseHandle(dup);
                            }
                        }
                    }
                    finally
                    {
                        FLNative.CloseHandle(hProc);
                    }
                }
            }
        }
        finally
        {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            FLNative.CloseHandle(probeHandle);
        }
    }

    // ---------- Layer 3: Process Executable & Loaded Modules ----------
    private static void ScanProcessModules(string targetNorm, string targetCanon, bool isDir, Dictionary<int, FLLockEntry> found)
    {
        int myPid = Process.GetCurrentProcess().Id;
        Process[] procs = Process.GetProcesses();
        var modBuf = new IntPtr[1024];
        var sb = new StringBuilder(1024);

        for (int i = 0; i < procs.Length; i++)
        {
            Process p = procs[i];
            int pid = 0;
            try { pid = p.Id; } catch { continue; }
            finally { try { p.Dispose(); } catch { } }

            if (pid <= 4 || pid == myPid) continue;

            // Check main exe path
            string exePath = FLNative.GetProcessImagePath((uint)pid);
            if (!string.IsNullOrEmpty(exePath) && IsPathMatch(exePath, targetNorm, targetCanon, isDir))
            {
                var entry = GetOrCreate(found, pid);
                entry.ExePath = exePath;
                entry.AddLockKind("程序本体");
                entry.AddLockedPath(exePath);
            }

            // Check loaded DLLs / modules
            IntPtr hProc = FLNative.OpenProcess(FLNative.PROCESS_QUERY_INFORMATION | FLNative.PROCESS_VM_READ, false, (uint)pid);
            if (hProc == IntPtr.Zero) continue;
            try
            {
                uint needed;
                if (!FLNative.EnumProcessModulesEx(hProc, modBuf, (uint)(modBuf.Length * IntPtr.Size), out needed, FLNative.LIST_MODULES_ALL))
                    continue;
                int modCount = (int)Math.Min(modBuf.Length, needed / (uint)IntPtr.Size);
                for (int m = 0; m < modCount; m++)
                {
                    sb.Length = 0;
                    uint len = FLNative.GetModuleFileNameExW(hProc, modBuf[m], sb, (uint)sb.Capacity);
                    if (len == 0) continue;
                    string modPath = sb.ToString();
                    if (IsPathMatch(modPath, targetNorm, targetCanon, isDir))
                    {
                        var entry = GetOrCreate(found, pid);
                        entry.AddLockKind(m == 0 ? "程序本体" : "已加载模块");
                        entry.AddLockedPath(FLNative.NormalizeWin32Path(modPath));
                    }
                }
            }
            catch { }
            finally { FLNative.CloseHandle(hProc); }
        }
    }

    private static void EnrichProcessInfo(FLLockEntry e, int currentPid, Dictionary<uint, KeyValuePair<IntPtr, string>> mainWindows)
    {
        e.IsCurrentProcess = (e.Pid == currentPid);
        if (string.IsNullOrEmpty(e.ExePath))
            e.ExePath = FLNative.GetProcessImagePath((uint)e.Pid);

        if (string.IsNullOrEmpty(e.ProcessName))
        {
            if (!string.IsNullOrEmpty(e.ExePath))
            {
                try { e.ProcessName = Path.GetFileName(e.ExePath); } catch { }
            }
            if (string.IsNullOrEmpty(e.ProcessName))
            {
                try
                {
                    using (var p = Process.GetProcessById(e.Pid))
                        e.ProcessName = p.ProcessName + ".exe";
                }
                catch { e.ProcessName = "PID " + e.Pid; }
            }
        }

        if (string.IsNullOrEmpty(e.FriendlyName) && !string.IsNullOrEmpty(e.ExePath) && File.Exists(e.ExePath))
        {
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(e.ExePath);
                if (!string.IsNullOrWhiteSpace(vi.FileDescription))
                    e.FriendlyName = vi.FileDescription.Trim();
                else if (!string.IsNullOrWhiteSpace(vi.ProductName))
                    e.FriendlyName = vi.ProductName.Trim();
            }
            catch { }
        }

        if (string.IsNullOrEmpty(e.CommandLine))
            e.CommandLine = FLNative.GetProcessCommandLine((uint)e.Pid);

        KeyValuePair<IntPtr, string> winInfo;
        if (mainWindows.TryGetValue((uint)e.Pid, out winInfo))
        {
            e.MainHwnd = winInfo.Key.ToInt64();
            e.WindowTitle = winInfo.Value;
        }

        string baseName = "";
        try { baseName = Path.GetFileNameWithoutExtension(e.ProcessName); } catch { }
        e.IsExplorer = string.Equals(baseName, "explorer", StringComparison.OrdinalIgnoreCase);
        e.IsSystemOrCritical = !e.IsExplorer && (e.Pid <= 4 || CriticalProcessNames.Contains(baseName));
    }

    // ---------- Remote Handle Unlock (without terminating the process) ----------
    public static FLUnlockReport UnlockHandles(string rawTargetPath, IEnumerable<FLLockEntry> entries)
    {
        var report = new FLUnlockReport();
        if (FLNative.IsAdministrator()) FLNative.TryEnableDebugPrivilege();

        string norm = FLNative.NormalizeWin32Path(rawTargetPath);
        if (string.IsNullOrEmpty(norm))
        {
            report.Message = "目标路径无效。";
            return report;
        }
        bool isDir = Directory.Exists(norm);
        string canon = (isDir || File.Exists(norm)) ? FLNative.ResolveCanonicalPath(norm) : norm;

        IntPtr curProc = FLNative.GetCurrentProcess();
        using (var querier = new FLNative.SafeHandlePathQuerier())
        {
            foreach (var entry in entries)
            {
                if (entry == null || entry.Pid <= 4 || entry.Handles == null || entry.Handles.Count == 0)
                    continue;

                IntPtr hProc = FLNative.OpenProcess(FLNative.PROCESS_DUP_HANDLE, false, (uint)entry.Pid);
                if (hProc == IntPtr.Zero)
                {
                    report.AccessDeniedPids.Add(entry.Pid);
                    continue;
                }
                try
                {
                    for (int i = 0; i < entry.Handles.Count; i++)
                    {
                        IntPtr srcHandle = new IntPtr(entry.Handles[i].HandleValue);

                        // Step 1: Verify handle still points to target path (prevents TOCTOU handle-reuse bug)
                        IntPtr verifyDup;
                        bool dupOk = FLNative.DuplicateHandle(hProc, srcHandle, curProc, out verifyDup, 0, false, FLNative.DUPLICATE_SAME_ACCESS);
                        if (!dupOk)
                            dupOk = FLNative.DuplicateHandle(hProc, srcHandle, curProc, out verifyDup, 0, false, 0);
                        if (!dupOk || verifyDup == IntPtr.Zero)
                            continue; // Already closed by target process

                        bool stillMatches = false;
                        try
                        {
                            string curPath = querier.QueryDiskPath(verifyDup, 25);
                            if (curPath != null && IsPathMatch(curPath, norm, canon, isDir))
                                stillMatches = true;
                        }
                        finally
                        {
                            FLNative.CloseHandle(verifyDup);
                        }

                        if (!stillMatches) continue;

                        // Step 2: Close the handle inside the remote process without terminating it
                        IntPtr closedDup;
                        bool closed = FLNative.DuplicateHandle(hProc, srcHandle, curProc, out closedDup, 0, false, FLNative.DUPLICATE_CLOSE_SOURCE);
                        if (closed)
                        {
                            if (closedDup != IntPtr.Zero) FLNative.CloseHandle(closedDup);
                            report.ClosedCount++;
                        }
                        else
                        {
                            report.FailedCount++;
                        }
                    }
                }
                finally
                {
                    FLNative.CloseHandle(hProc);
                }
            }
        }
        return report;
    }

    public static FLUnlockReport UnlockHandlesByPids(string rawTargetPath, IEnumerable<int> pids)
    {
        var pidSet = new HashSet<int>(pids);
        FLScanResult scan = Scan(rawTargetPath);
        var targets = new List<FLLockEntry>();
        for (int i = 0; i < scan.Entries.Count; i++)
        {
            if (pidSet.Count == 0 || pidSet.Contains(scan.Entries[i].Pid))
                targets.Add(scan.Entries[i]);
        }
        return UnlockHandles(rawTargetPath, targets);
    }

    // ---------- Lightweight TSV/KV serialization for Elevated Helper ----------
    public static string SerializeResult(FLScanResult r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("META\t" + Esc(r.TargetPath) + "\t" + Esc(r.CanonicalPath) + "\t" +
            (r.IsDirectory ? "1" : "0") + "\t" + (r.Exists ? "1" : "0") + "\t" +
            (r.IsElevated ? "1" : "0") + "\t" + r.ElapsedMs + "\t" +
            r.TotalProcessesScanned + "\t" + r.SkippedProcesses + "\t" + Esc(r.ErrorMessage));
        for (int i = 0; i < r.Entries.Count; i++)
        {
            var e = r.Entries[i];
            sb.AppendLine("PROC\t" + e.Pid + "\t" + Esc(e.ProcessName) + "\t" + Esc(e.FriendlyName) + "\t" +
                Esc(e.ExePath) + "\t" + Esc(e.CommandLine) + "\t" + Esc(e.WindowTitle) + "\t" +
                e.MainHwnd + "\t" + (e.IsExplorer ? "1" : "0") + "\t" + (e.IsSystemOrCritical ? "1" : "0"));
            for (int k = 0; k < e.LockKinds.Count; k++)
                sb.AppendLine("KIND\t" + Esc(e.LockKinds[k]));
            for (int p = 0; p < e.LockedPaths.Count; p++)
                sb.AppendLine("PATH\t" + Esc(e.LockedPaths[p]));
            for (int h = 0; h < e.Handles.Count; h++)
                sb.AppendLine("HANDLE\t" + e.Handles[h].HandleValue + "\t" + (e.Handles[h].IsDirectory ? "1" : "0") + "\t" + Esc(e.Handles[h].Path));
        }
        return sb.ToString();
    }

    public static FLScanResult DeserializeResult(string text)
    {
        var res = new FLScanResult();
        if (string.IsNullOrEmpty(text)) return res;
        FLLockEntry cur = null;
        string[] lines = text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < lines.Length; i++)
        {
            string[] parts = lines[i].Split('\t');
            if (parts.Length == 0) continue;
            if (parts[0] == "META" && parts.Length >= 10)
            {
                res.TargetPath = Unesc(parts[1]);
                res.CanonicalPath = Unesc(parts[2]);
                res.IsDirectory = parts[3] == "1";
                res.Exists = parts[4] == "1";
                res.IsElevated = parts[5] == "1";
                long.TryParse(parts[6], out res.ElapsedMs);
                int.TryParse(parts[7], out res.TotalProcessesScanned);
                int.TryParse(parts[8], out res.SkippedProcesses);
                res.ErrorMessage = Unesc(parts[9]);
            }
            else if (parts[0] == "PROC" && parts.Length >= 10)
            {
                cur = new FLLockEntry();
                int.TryParse(parts[1], out cur.Pid);
                cur.ProcessName = Unesc(parts[2]);
                cur.FriendlyName = Unesc(parts[3]);
                cur.ExePath = Unesc(parts[4]);
                cur.CommandLine = Unesc(parts[5]);
                cur.WindowTitle = Unesc(parts[6]);
                long.TryParse(parts[7], out cur.MainHwnd);
                cur.IsExplorer = parts[8] == "1";
                cur.IsSystemOrCritical = parts[9] == "1";
                res.Entries.Add(cur);
            }
            else if (parts[0] == "KIND" && parts.Length >= 2 && cur != null)
            {
                cur.AddLockKind(Unesc(parts[1]));
            }
            else if (parts[0] == "PATH" && parts.Length >= 2 && cur != null)
            {
                cur.AddLockedPath(Unesc(parts[1]));
            }
            else if (parts[0] == "HANDLE" && parts.Length >= 4 && cur != null)
            {
                long hv;
                if (long.TryParse(parts[1], out hv))
                    cur.AddHandle(hv, Unesc(parts[3]), parts[2] == "1");
            }
        }
        return res;
    }

    private static string Esc(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        return s.Replace("\\", "\\\\").Replace("\t", "\\t").Replace("\r", "\\r").Replace("\n", "\\n");
    }

    private static string Unesc(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 1 < s.Length)
            {
                char n = s[++i];
                if (n == 't') sb.Append('\t');
                else if (n == 'r') sb.Append('\r');
                else if (n == 'n') sb.Append('\n');
                else sb.Append(n);
            }
            else sb.Append(s[i]);
        }
        return sb.ToString();
    }
}

// ==================== src/Elevated.cs ====================
public static class FLElevated
{
    // Populated by build.py with base64-encoded UTF-8 source of the standalone elevated scanner helper.
    public static string HelperSourceBase64 = "dXNpbmcgU3lzdGVtLkNvbGxlY3Rpb25zLkdlbmVyaWM7CnVzaW5nIFN5c3RlbS5EaWFnbm9zdGljczsKdXNpbmcgU3lzdGVtLklPOwp1c2luZyBTeXN0ZW0uUnVudGltZS5JbnRlcm9wU2VydmljZXM7CnVzaW5nIFN5c3RlbS5TZWN1cml0eS5QcmluY2lwYWw7CnVzaW5nIFN5c3RlbS5UZXh0Owp1c2luZyBTeXN0ZW0uVGhyZWFkaW5nOwp1c2luZyBTeXN0ZW07CgovLyAtLS0tIHNyYy9Nb2RlbHMuY3MgLS0tLQpwdWJsaWMgY2xhc3MgRkxIYW5kbGVSZWYKewogICAgcHVibGljIGxvbmcgSGFuZGxlVmFsdWU7CiAgICBwdWJsaWMgc3RyaW5nIFBhdGggPSAiIjsKICAgIHB1YmxpYyBib29sIElzRGlyZWN0b3J5Owp9CgpwdWJsaWMgY2xhc3MgRkxMb2NrRW50cnkKewogICAgcHVibGljIGludCBQaWQ7CiAgICBwdWJsaWMgc3RyaW5nIFByb2Nlc3NOYW1lID0gIiI7CiAgICBwdWJsaWMgc3RyaW5nIEZyaWVuZGx5TmFtZSA9ICIiOwogICAgcHVibGljIHN0cmluZyBFeGVQYXRoID0gIiI7CiAgICBwdWJsaWMgc3RyaW5nIENvbW1hbmRMaW5lID0gIiI7CiAgICBwdWJsaWMgc3RyaW5nIFdpbmRvd1RpdGxlID0gIiI7CiAgICBwdWJsaWMgbG9uZyBNYWluSHduZDsKICAgIHB1YmxpYyBib29sIElzRXhwbG9yZXI7CiAgICBwdWJsaWMgYm9vbCBJc1N5c3RlbU9yQ3JpdGljYWw7CiAgICBwdWJsaWMgYm9vbCBJc0N1cnJlbnRQcm9jZXNzOwogICAgcHVibGljIExpc3Q8c3RyaW5nPiBMb2NrS2luZHMgPSBuZXcgTGlzdDxzdHJpbmc+KCk7CiAgICBwdWJsaWMgTGlzdDxzdHJpbmc+IExvY2tlZFBhdGhzID0gbmV3IExpc3Q8c3RyaW5nPigpOwogICAgcHVibGljIExpc3Q8RkxIYW5kbGVSZWY+IEhhbmRsZXMgPSBuZXcgTGlzdDxGTEhhbmRsZVJlZj4oKTsKCiAgICBwdWJsaWMgYm9vbCBIYXNDbG9zYWJsZUhhbmRsZXMKICAgIHsKICAgICAgICBnZXQgeyByZXR1cm4gSGFuZGxlcy5Db3VudCA+IDA7IH0KICAgIH0KCiAgICBwdWJsaWMgYm9vbCBIYXNJbWFnZUxvY2sKICAgIHsKICAgICAgICBnZXQKICAgICAgICB7CiAgICAgICAgICAgIGZvciAoaW50IGkgPSAwOyBpIDwgTG9ja0tpbmRzLkNvdW50OyBpKyspCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGlmIChMb2NrS2luZHNbaV0gPT0gIueoi+W6j+acrOS9kyIgfHwgTG9ja0tpbmRzW2ldID09ICLlt7LliqDovb3mqKHlnZciKSByZXR1cm4gdHJ1ZTsKICAgICAgICAgICAgfQogICAgICAgICAgICByZXR1cm4gZmFsc2U7CiAgICAgICAgfQogICAgfQoKICAgIHB1YmxpYyBib29sIEhhc0ltYWdlTG9ja09ubHkKICAgIHsKICAgICAgICBnZXQgeyByZXR1cm4gSGFuZGxlcy5Db3VudCA9PSAwICYmIEhhc0ltYWdlTG9jazsgfQogICAgfQoKICAgIHB1YmxpYyB2b2lkIEFkZExvY2tLaW5kKHN0cmluZyBraW5kKQogICAgewogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShraW5kKSkgcmV0dXJuOwogICAgICAgIGZvciAoaW50IGkgPSAwOyBpIDwgTG9ja0tpbmRzLkNvdW50OyBpKyspCiAgICAgICAgewogICAgICAgICAgICBpZiAoc3RyaW5nLkVxdWFscyhMb2NrS2luZHNbaV0sIGtpbmQsIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbElnbm9yZUNhc2UpKSByZXR1cm47CiAgICAgICAgfQogICAgICAgIExvY2tLaW5kcy5BZGQoa2luZCk7CiAgICB9CgogICAgcHVibGljIHZvaWQgQWRkTG9ja2VkUGF0aChzdHJpbmcgcGF0aCkKICAgIHsKICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yV2hpdGVTcGFjZShwYXRoKSkgcmV0dXJuOwogICAgICAgIGZvciAoaW50IGkgPSAwOyBpIDwgTG9ja2VkUGF0aHMuQ291bnQ7IGkrKykKICAgICAgICB7CiAgICAgICAgICAgIGlmIChzdHJpbmcuRXF1YWxzKExvY2tlZFBhdGhzW2ldLCBwYXRoLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAoTG9ja2VkUGF0aHMuQ291bnQgPCAyMDApIExvY2tlZFBhdGhzLkFkZChwYXRoKTsKICAgIH0KCiAgICBwdWJsaWMgdm9pZCBBZGRIYW5kbGUobG9uZyBoYW5kbGVWYWx1ZSwgc3RyaW5nIHBhdGgsIGJvb2wgaXNEaXJlY3RvcnkpCiAgICB7CiAgICAgICAgaWYgKGhhbmRsZVZhbHVlID09IDApIHJldHVybjsKICAgICAgICBmb3IgKGludCBpID0gMDsgaSA8IEhhbmRsZXMuQ291bnQ7IGkrKykKICAgICAgICB7CiAgICAgICAgICAgIGlmIChIYW5kbGVzW2ldLkhhbmRsZVZhbHVlID09IGhhbmRsZVZhbHVlKSByZXR1cm47CiAgICAgICAgfQogICAgICAgIEhhbmRsZXMuQWRkKG5ldyBGTEhhbmRsZVJlZgogICAgICAgIHsKICAgICAgICAgICAgSGFuZGxlVmFsdWUgPSBoYW5kbGVWYWx1ZSwKICAgICAgICAgICAgUGF0aCA9IHBhdGggPz8gIiIsCiAgICAgICAgICAgIElzRGlyZWN0b3J5ID0gaXNEaXJlY3RvcnkKICAgICAgICB9KTsKICAgIH0KfQoKcHVibGljIGNsYXNzIEZMU2NhblJlc3VsdAp7CiAgICBwdWJsaWMgc3RyaW5nIFRhcmdldFBhdGggPSAiIjsKICAgIHB1YmxpYyBzdHJpbmcgQ2Fub25pY2FsUGF0aCA9ICIiOwogICAgcHVibGljIGJvb2wgSXNEaXJlY3Rvcnk7CiAgICBwdWJsaWMgYm9vbCBFeGlzdHM7CiAgICBwdWJsaWMgYm9vbCBJc0VsZXZhdGVkOwogICAgcHVibGljIGxvbmcgRWxhcHNlZE1zOwogICAgcHVibGljIGludCBUb3RhbFByb2Nlc3Nlc1NjYW5uZWQ7CiAgICBwdWJsaWMgaW50IFNraXBwZWRQcm9jZXNzZXM7CiAgICBwdWJsaWMgc3RyaW5nIEVycm9yTWVzc2FnZSA9ICIiOwogICAgcHVibGljIExpc3Q8RkxMb2NrRW50cnk+IEVudHJpZXMgPSBuZXcgTGlzdDxGTExvY2tFbnRyeT4oKTsKfQoKcHVibGljIGNsYXNzIEZMVW5sb2NrUmVwb3J0CnsKICAgIHB1YmxpYyBpbnQgQ2xvc2VkQ291bnQ7CiAgICBwdWJsaWMgaW50IEZhaWxlZENvdW50OwogICAgcHVibGljIExpc3Q8aW50PiBBY2Nlc3NEZW5pZWRQaWRzID0gbmV3IExpc3Q8aW50PigpOwogICAgcHVibGljIHN0cmluZyBNZXNzYWdlID0gIiI7Cn0KCi8vIC0tLS0gc3JjL05hdGl2ZS5jcyAtLS0tCnB1YmxpYyBzdGF0aWMgY2xhc3MgRkxOYXRpdmUKewogICAgLy8gLS0tLS0tLS0tLSBLZXJuZWwzMiAvIFByb2Nlc3MgLyBIYW5kbGUgLS0tLS0tLS0tLQogICAgcHVibGljIGNvbnN0IHVpbnQgUFJPQ0VTU19URVJNSU5BVEUgPSAweDAwMDE7CiAgICBwdWJsaWMgY29uc3QgdWludCBQUk9DRVNTX0RVUF9IQU5ETEUgPSAweDAwNDA7CiAgICBwdWJsaWMgY29uc3QgdWludCBQUk9DRVNTX1FVRVJZX0lORk9STUFUSU9OID0gMHgwNDAwOwogICAgcHVibGljIGNvbnN0IHVpbnQgUFJPQ0VTU19WTV9SRUFEID0gMHgwMDEwOwogICAgcHVibGljIGNvbnN0IHVpbnQgUFJPQ0VTU19RVUVSWV9MSU1JVEVEX0lORk9STUFUSU9OID0gMHgxMDAwOwoKICAgIHB1YmxpYyBjb25zdCB1aW50IEZJTEVfVFlQRV9ESVNLID0gMHgwMDAxOwogICAgcHVibGljIGNvbnN0IHVpbnQgRklMRV9SRUFEX0FUVFJJQlVURVMgPSAweDAwODA7CiAgICBwdWJsaWMgY29uc3QgdWludCBGSUxFX1NIQVJFX1JFQUQgPSAweDAwMDAwMDAxOwogICAgcHVibGljIGNvbnN0IHVpbnQgRklMRV9TSEFSRV9XUklURSA9IDB4MDAwMDAwMDI7CiAgICBwdWJsaWMgY29uc3QgdWludCBGSUxFX1NIQVJFX0RFTEVURSA9IDB4MDAwMDAwMDQ7CiAgICBwdWJsaWMgY29uc3QgdWludCBPUEVOX0VYSVNUSU5HID0gMzsKICAgIHB1YmxpYyBjb25zdCB1aW50IEZJTEVfRkxBR19CQUNLVVBfU0VNQU5USUNTID0gMHgwMjAwMDAwMDsKICAgIHB1YmxpYyBjb25zdCB1aW50IERVUExJQ0FURV9DTE9TRV9TT1VSQ0UgPSAweDAwMDAwMDAxOwogICAgcHVibGljIGNvbnN0IHVpbnQgRFVQTElDQVRFX1NBTUVfQUNDRVNTID0gMHgwMDAwMDAwMjsKICAgIHB1YmxpYyBjb25zdCB1aW50IFZPTFVNRV9OQU1FX0RPUyA9IDB4MDsKICAgIHB1YmxpYyBjb25zdCB1aW50IEZJTEVfTkFNRV9OT1JNQUxJWkVEID0gMHgwOwoKICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIFNldExhc3RFcnJvciA9IHRydWUpXQogICAgcHVibGljIHN0YXRpYyBleHRlcm4gSW50UHRyIE9wZW5Qcm9jZXNzKHVpbnQgZHdEZXNpcmVkQWNjZXNzLCBib29sIGJJbmhlcml0SGFuZGxlLCB1aW50IGR3UHJvY2Vzc0lkKTsKCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0KICAgIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgQ2xvc2VIYW5kbGUoSW50UHRyIGhPYmplY3QpOwoKICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIpXQogICAgcHVibGljIHN0YXRpYyBleHRlcm4gSW50UHRyIEdldEN1cnJlbnRQcm9jZXNzKCk7CgogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSldCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiBib29sIER1cGxpY2F0ZUhhbmRsZSgKICAgICAgICBJbnRQdHIgaFNvdXJjZVByb2Nlc3NIYW5kbGUsCiAgICAgICAgSW50UHRyIGhTb3VyY2VIYW5kbGUsCiAgICAgICAgSW50UHRyIGhUYXJnZXRQcm9jZXNzSGFuZGxlLAogICAgICAgIG91dCBJbnRQdHIgbHBUYXJnZXRIYW5kbGUsCiAgICAgICAgdWludCBkd0Rlc2lyZWRBY2Nlc3MsCiAgICAgICAgYm9vbCBiSW5oZXJpdEhhbmRsZSwKICAgICAgICB1aW50IGR3T3B0aW9ucyk7CgogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSldCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiB1aW50IEdldEZpbGVUeXBlKEludFB0ciBoRmlsZSk7CgogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSldCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiB1aW50IEdldEZpbmFsUGF0aE5hbWVCeUhhbmRsZVcoSW50UHRyIGhGaWxlLCBTdHJpbmdCdWlsZGVyIGxwc3pGaWxlUGF0aCwgdWludCBjY2hGaWxlUGF0aCwgdWludCBkd0ZsYWdzKTsKCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRMYXN0RXJyb3IgPSB0cnVlLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlKV0KICAgIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIEludFB0ciBDcmVhdGVGaWxlVygKICAgICAgICBzdHJpbmcgbHBGaWxlTmFtZSwKICAgICAgICB1aW50IGR3RGVzaXJlZEFjY2VzcywKICAgICAgICB1aW50IGR3U2hhcmVNb2RlLAogICAgICAgIEludFB0ciBscFNlY3VyaXR5QXR0cmlidXRlcywKICAgICAgICB1aW50IGR3Q3JlYXRpb25EaXNwb3NpdGlvbiwKICAgICAgICB1aW50IGR3RmxhZ3NBbmRBdHRyaWJ1dGVzLAogICAgICAgIEludFB0ciBoVGVtcGxhdGVGaWxlKTsKCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRMYXN0RXJyb3IgPSB0cnVlLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlKV0KICAgIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgUXVlcnlGdWxsUHJvY2Vzc0ltYWdlTmFtZVcoSW50UHRyIGhQcm9jZXNzLCBpbnQgZHdGbGFncywgU3RyaW5nQnVpbGRlciBscEV4ZU5hbWUsIHJlZiBpbnQgbHBkd1NpemUpOwoKICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIpXQogICAgcHVibGljIHN0YXRpYyBleHRlcm4gdWludCBHZXRDdXJyZW50VGhyZWFkSWQoKTsKCiAgICAvLyAtLS0tLS0tLS0tIE50ZGxsIC0tLS0tLS0tLS0KICAgIHB1YmxpYyBjb25zdCBpbnQgU3lzdGVtRXh0ZW5kZWRIYW5kbGVJbmZvcm1hdGlvbiA9IDY0OwogICAgcHVibGljIGNvbnN0IGludCBQcm9jZXNzQ29tbWFuZExpbmVJbmZvcm1hdGlvbiA9IDYwOwogICAgcHVibGljIGNvbnN0IGludCBTVEFUVVNfSU5GT19MRU5HVEhfTUlTTUFUQ0ggPSB1bmNoZWNrZWQoKGludCkweEMwMDAwMDA0KTsKCiAgICBbRGxsSW1wb3J0KCJudGRsbC5kbGwiKV0KICAgIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGludCBOdFF1ZXJ5U3lzdGVtSW5mb3JtYXRpb24oCiAgICAgICAgaW50IFN5c3RlbUluZm9ybWF0aW9uQ2xhc3MsCiAgICAgICAgSW50UHRyIFN5c3RlbUluZm9ybWF0aW9uLAogICAgICAgIGludCBTeXN0ZW1JbmZvcm1hdGlvbkxlbmd0aCwKICAgICAgICBvdXQgaW50IFJldHVybkxlbmd0aCk7CgogICAgW0RsbEltcG9ydCgibnRkbGwuZGxsIildCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiBpbnQgTnRRdWVyeUluZm9ybWF0aW9uUHJvY2VzcygKICAgICAgICBJbnRQdHIgUHJvY2Vzc0hhbmRsZSwKICAgICAgICBpbnQgUHJvY2Vzc0luZm9ybWF0aW9uQ2xhc3MsCiAgICAgICAgSW50UHRyIFByb2Nlc3NJbmZvcm1hdGlvbiwKICAgICAgICBpbnQgUHJvY2Vzc0luZm9ybWF0aW9uTGVuZ3RoLAogICAgICAgIG91dCBpbnQgUmV0dXJuTGVuZ3RoKTsKCiAgICBbU3RydWN0TGF5b3V0KExheW91dEtpbmQuU2VxdWVudGlhbCldCiAgICBwdWJsaWMgc3RydWN0IFVOSUNPREVfU1RSSU5HCiAgICB7CiAgICAgICAgcHVibGljIHVzaG9ydCBMZW5ndGg7CiAgICAgICAgcHVibGljIHVzaG9ydCBNYXhpbXVtTGVuZ3RoOwogICAgICAgIHB1YmxpYyBJbnRQdHIgQnVmZmVyOwogICAgfQoKICAgIFtTdHJ1Y3RMYXlvdXQoTGF5b3V0S2luZC5TZXF1ZW50aWFsKV0KICAgIHB1YmxpYyBzdHJ1Y3QgU1lTVEVNX0hBTkRMRV9UQUJMRV9FTlRSWV9JTkZPX0VYCiAgICB7CiAgICAgICAgcHVibGljIEludFB0ciBPYmplY3Q7CiAgICAgICAgcHVibGljIEludFB0ciBVbmlxdWVQcm9jZXNzSWQ7CiAgICAgICAgcHVibGljIEludFB0ciBIYW5kbGVWYWx1ZTsKICAgICAgICBwdWJsaWMgdWludCBHcmFudGVkQWNjZXNzOwogICAgICAgIHB1YmxpYyB1c2hvcnQgQ3JlYXRvckJhY2tUcmFjZUluZGV4OwogICAgICAgIHB1YmxpYyB1c2hvcnQgT2JqZWN0VHlwZUluZGV4OwogICAgICAgIHB1YmxpYyB1aW50IEhhbmRsZUF0dHJpYnV0ZXM7CiAgICAgICAgcHVibGljIHVpbnQgUmVzZXJ2ZWQ7CiAgICB9CgogICAgLy8gLS0tLS0tLS0tLSBQc2FwaSAoTG9hZGVkIG1vZHVsZXMpIC0tLS0tLS0tLS0KICAgIHB1YmxpYyBjb25zdCB1aW50IExJU1RfTU9EVUxFU19BTEwgPSAweDAzOwoKICAgIFtEbGxJbXBvcnQoInBzYXBpLmRsbCIsIFNldExhc3RFcnJvciA9IHRydWUpXQogICAgcHVibGljIHN0YXRpYyBleHRlcm4gYm9vbCBFbnVtUHJvY2Vzc01vZHVsZXNFeCgKICAgICAgICBJbnRQdHIgaFByb2Nlc3MsCiAgICAgICAgW091dF0gSW50UHRyW10gbHBoTW9kdWxlLAogICAgICAgIHVpbnQgY2IsCiAgICAgICAgb3V0IHVpbnQgbHBjYk5lZWRlZCwKICAgICAgICB1aW50IGR3RmlsdGVyRmxhZyk7CgogICAgW0RsbEltcG9ydCgicHNhcGkuZGxsIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSldCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiB1aW50IEdldE1vZHVsZUZpbGVOYW1lRXhXKEludFB0ciBoUHJvY2VzcywgSW50UHRyIGhNb2R1bGUsIFN0cmluZ0J1aWxkZXIgbHBGaWxlbmFtZSwgdWludCBuU2l6ZSk7CgogICAgLy8gLS0tLS0tLS0tLSBSZXN0YXJ0IE1hbmFnZXIgKHJzdHJ0bWdyLmRsbCkgLS0tLS0tLS0tLQogICAgcHVibGljIGNvbnN0IGludCBFUlJPUl9NT1JFX0RBVEEgPSAyMzQ7CiAgICBwdWJsaWMgY29uc3QgaW50IENDSF9STV9NQVhfQVBQX05BTUUgPSAyNTU7CiAgICBwdWJsaWMgY29uc3QgaW50IENDSF9STV9NQVhfU1ZDX05BTUUgPSA2MzsKCiAgICBbU3RydWN0TGF5b3V0KExheW91dEtpbmQuU2VxdWVudGlhbCldCiAgICBwdWJsaWMgc3RydWN0IFJNX1VOSVFVRV9QUk9DRVNTCiAgICB7CiAgICAgICAgcHVibGljIGludCBkd1Byb2Nlc3NJZDsKICAgICAgICBwdWJsaWMgU3lzdGVtLlJ1bnRpbWUuSW50ZXJvcFNlcnZpY2VzLkNvbVR5cGVzLkZJTEVUSU1FIFByb2Nlc3NTdGFydFRpbWU7CiAgICB9CgogICAgW1N0cnVjdExheW91dChMYXlvdXRLaW5kLlNlcXVlbnRpYWwsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUpXQogICAgcHVibGljIHN0cnVjdCBSTV9QUk9DRVNTX0lORk8KICAgIHsKICAgICAgICBwdWJsaWMgUk1fVU5JUVVFX1BST0NFU1MgUHJvY2VzczsKICAgICAgICBbTWFyc2hhbEFzKFVubWFuYWdlZFR5cGUuQnlWYWxUU3RyLCBTaXplQ29uc3QgPSBDQ0hfUk1fTUFYX0FQUF9OQU1FICsgMSldCiAgICAgICAgcHVibGljIHN0cmluZyBzdHJBcHBOYW1lOwogICAgICAgIFtNYXJzaGFsQXMoVW5tYW5hZ2VkVHlwZS5CeVZhbFRTdHIsIFNpemVDb25zdCA9IENDSF9STV9NQVhfU1ZDX05BTUUgKyAxKV0KICAgICAgICBwdWJsaWMgc3RyaW5nIHN0clNlcnZpY2VTaG9ydE5hbWU7CiAgICAgICAgcHVibGljIGludCBBcHBsaWNhdGlvblR5cGU7CiAgICAgICAgcHVibGljIHVpbnQgQXBwU3RhdHVzOwogICAgICAgIHB1YmxpYyB1aW50IFRTU2Vzc2lvbklkOwogICAgICAgIFtNYXJzaGFsQXMoVW5tYW5hZ2VkVHlwZS5Cb29sKV0KICAgICAgICBwdWJsaWMgYm9vbCBiUmVzdGFydGFibGU7CiAgICB9CgogICAgW0RsbEltcG9ydCgicnN0cnRtZ3IuZGxsIiwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSldCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiBpbnQgUm1TdGFydFNlc3Npb24ob3V0IHVpbnQgcFNlc3Npb25IYW5kbGUsIGludCBkd1Nlc3Npb25GbGFncywgU3RyaW5nQnVpbGRlciBzdHJTZXNzaW9uS2V5KTsKCiAgICBbRGxsSW1wb3J0KCJyc3RydG1nci5kbGwiKV0KICAgIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGludCBSbUVuZFNlc3Npb24odWludCBwU2Vzc2lvbkhhbmRsZSk7CgogICAgW0RsbEltcG9ydCgicnN0cnRtZ3IuZGxsIiwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSldCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiBpbnQgUm1SZWdpc3RlclJlc291cmNlcygKICAgICAgICB1aW50IHBTZXNzaW9uSGFuZGxlLAogICAgICAgIHVpbnQgbkZpbGVzLAogICAgICAgIHN0cmluZ1tdIHJnc0ZpbGVOYW1lcywKICAgICAgICB1aW50IG5BcHBsaWNhdGlvbnMsCiAgICAgICAgSW50UHRyIHJnQXBwbGljYXRpb25zLAogICAgICAgIHVpbnQgblNlcnZpY2VzLAogICAgICAgIHN0cmluZ1tdIHJnc1NlcnZpY2VOYW1lcyk7CgogICAgW0RsbEltcG9ydCgicnN0cnRtZ3IuZGxsIildCiAgICBwdWJsaWMgc3RhdGljIGV4dGVybiBpbnQgUm1HZXRMaXN0KAogICAgICAgIHVpbnQgZHdTZXNzaW9uSGFuZGxlLAogICAgICAgIG91dCB1aW50IHBuUHJvY0luZm9OZWVkZWQsCiAgICAgICAgcmVmIHVpbnQgcG5Qcm9jSW5mbywKICAgICAgICBbSW4sIE91dF0gUk1fUFJPQ0VTU19JTkZPW10gcmdBZmZlY3RlZEFwcHMsCiAgICAgICAgcmVmIHVpbnQgbHBkd1JlYm9vdFJlYXNvbnMpOwoKICAgIC8vIC0tLS0tLS0tLS0gUHJpdmlsZWdlcyAoU2VEZWJ1Z1ByaXZpbGVnZSkgLS0tLS0tLS0tLQogICAgcHVibGljIGNvbnN0IHVpbnQgVE9LRU5fQURKVVNUX1BSSVZJTEVHRVMgPSAweDAwMjA7CiAgICBwdWJsaWMgY29uc3QgdWludCBUT0tFTl9RVUVSWSA9IDB4MDAwODsKICAgIHB1YmxpYyBjb25zdCB1aW50IFNFX1BSSVZJTEVHRV9FTkFCTEVEID0gMHgwMDAwMDAwMjsKCiAgICBbU3RydWN0TGF5b3V0KExheW91dEtpbmQuU2VxdWVudGlhbCldCiAgICBwdWJsaWMgc3RydWN0IExVSUQgeyBwdWJsaWMgdWludCBMb3dQYXJ0OyBwdWJsaWMgaW50IEhpZ2hQYXJ0OyB9CgogICAgW1N0cnVjdExheW91dChMYXlvdXRLaW5kLlNlcXVlbnRpYWwpXQogICAgcHVibGljIHN0cnVjdCBUT0tFTl9QUklWSUxFR0VTCiAgICB7CiAgICAgICAgcHVibGljIHVpbnQgUHJpdmlsZWdlQ291bnQ7CiAgICAgICAgcHVibGljIExVSUQgTHVpZDsKICAgICAgICBwdWJsaWMgdWludCBBdHRyaWJ1dGVzOwogICAgfQoKICAgIFtEbGxJbXBvcnQoImFkdmFwaTMyLmRsbCIsIFNldExhc3RFcnJvciA9IHRydWUpXQogICAgcHVibGljIHN0YXRpYyBleHRlcm4gYm9vbCBPcGVuUHJvY2Vzc1Rva2VuKEludFB0ciBQcm9jZXNzSGFuZGxlLCB1aW50IERlc2lyZWRBY2Nlc3MsIG91dCBJbnRQdHIgVG9rZW5IYW5kbGUpOwoKICAgIFtEbGxJbXBvcnQoImFkdmFwaTMyLmRsbCIsIFNldExhc3RFcnJvciA9IHRydWUsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUpXQogICAgcHVibGljIHN0YXRpYyBleHRlcm4gYm9vbCBMb29rdXBQcml2aWxlZ2VWYWx1ZVcoc3RyaW5nIGxwU3lzdGVtTmFtZSwgc3RyaW5nIGxwTmFtZSwgb3V0IExVSUQgbHBMdWlkKTsKCiAgICBbRGxsSW1wb3J0KCJhZHZhcGkzMi5kbGwiLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0KICAgIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgQWRqdXN0VG9rZW5Qcml2aWxlZ2VzKAogICAgICAgIEludFB0ciBUb2tlbkhhbmRsZSwKICAgICAgICBib29sIERpc2FibGVBbGxQcml2aWxlZ2VzLAogICAgICAgIHJlZiBUT0tFTl9QUklWSUxFR0VTIE5ld1N0YXRlLAogICAgICAgIHVpbnQgQnVmZmVyTGVuZ3RoLAogICAgICAgIEludFB0ciBQcmV2aW91c1N0YXRlLAogICAgICAgIEludFB0ciBSZXR1cm5MZW5ndGgpOwoKICAgIC8vIC0tLS0tLS0tLS0gVXNlcjMyIChXaW5kb3cgZW51bWVyYXRpb24gJiBhY3RpdmF0aW9uKSAtLS0tLS0tLS0tCiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIildIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIEludFB0ciBHZXRGb3JlZ3JvdW5kV2luZG93KCk7CiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIildIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgU2V0Rm9yZWdyb3VuZFdpbmRvdyhJbnRQdHIgaFduZCk7CiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIildIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgU2hvd1dpbmRvdyhJbnRQdHIgaFduZCwgaW50IG5DbWRTaG93KTsKICAgIFtEbGxJbXBvcnQoInVzZXIzMi5kbGwiKV0gcHVibGljIHN0YXRpYyBleHRlcm4gYm9vbCBJc0ljb25pYyhJbnRQdHIgaFduZCk7CiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIildIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgSXNXaW5kb3dWaXNpYmxlKEludFB0ciBoV25kKTsKICAgIFtEbGxJbXBvcnQoInVzZXIzMi5kbGwiKV0gcHVibGljIHN0YXRpYyBleHRlcm4gdWludCBHZXRXaW5kb3dUaHJlYWRQcm9jZXNzSWQoSW50UHRyIGhXbmQsIG91dCB1aW50IHBpZCk7CiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIildIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgQXR0YWNoVGhyZWFkSW5wdXQodWludCBpZEF0dGFjaCwgdWludCBpZEF0dGFjaFRvLCBib29sIGZBdHRhY2gpOwogICAgW0RsbEltcG9ydCgidXNlcjMyLmRsbCIpXSBwdWJsaWMgc3RhdGljIGV4dGVybiBib29sIEJyaW5nV2luZG93VG9Ub3AoSW50UHRyIGhXbmQpOwogICAgW0RsbEltcG9ydCgidXNlcjMyLmRsbCIsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUpXSBwdWJsaWMgc3RhdGljIGV4dGVybiBpbnQgR2V0Q2xhc3NOYW1lVyhJbnRQdHIgaFduZCwgU3RyaW5nQnVpbGRlciBzYiwgaW50IG1heCk7CiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIiwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSldIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGludCBHZXRXaW5kb3dUZXh0VyhJbnRQdHIgaFduZCwgU3RyaW5nQnVpbGRlciBzYiwgaW50IG1heCk7CiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIildIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgRW51bVdpbmRvd3MoRW51bVdpbmRvd3NQcm9jIGNiLCBJbnRQdHIgbFBhcmFtKTsKICAgIHB1YmxpYyBkZWxlZ2F0ZSBib29sIEVudW1XaW5kb3dzUHJvYyhJbnRQdHIgaFduZCwgSW50UHRyIGxQYXJhbSk7CiAgICBbRGxsSW1wb3J0KCJ1c2VyMzIuZGxsIildIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIEludFB0ciBHZXRXaW5kb3coSW50UHRyIGhXbmQsIHVpbnQgY21kKTsKICAgIFtEbGxJbXBvcnQoInVzZXIzMi5kbGwiLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlKV0gcHVibGljIHN0YXRpYyBleHRlcm4gSW50UHRyIEZpbmRXaW5kb3dFeFcoSW50UHRyIHBhcmVudCwgSW50UHRyIGFmdGVyLCBzdHJpbmcgY2xzLCBzdHJpbmcgdGl0bGUpOwogICAgW0RsbEltcG9ydCgidXNlcjMyLmRsbCIpXSBwdWJsaWMgc3RhdGljIGV4dGVybiBib29sIERlc3Ryb3lJY29uKEludFB0ciBoKTsKCiAgICAvLyAtLS0tLS0tLS0tIFNoZWxsMzIgKFJlY3ljbGUgQmluIC0gZXhwbGljaXQgeDY0ICYgeDg2IFBhY2s9MSBzdHJ1Y3RzKSAtLS0tLS0tLS0tCiAgICBwdWJsaWMgY29uc3QgdWludCBGT19ERUxFVEUgPSAweDAwMDM7CiAgICBwdWJsaWMgY29uc3QgdXNob3J0IEZPRl9BTExPV1VORE8gPSAweDAwNDA7CiAgICBwdWJsaWMgY29uc3QgdXNob3J0IEZPRl9OT0NPTkZJUk1BVElPTiA9IDB4MDAxMDsKICAgIHB1YmxpYyBjb25zdCB1c2hvcnQgRk9GX05PRVJST1JVSSA9IDB4MDQwMDsKICAgIHB1YmxpYyBjb25zdCB1c2hvcnQgRk9GX1NJTEVOVCA9IDB4MDAwNDsKCiAgICBbU3RydWN0TGF5b3V0KExheW91dEtpbmQuU2VxdWVudGlhbCwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSldCiAgICBwdWJsaWMgc3RydWN0IFNIRklMRU9QU1RSVUNUNjQKICAgIHsKICAgICAgICBwdWJsaWMgSW50UHRyIGh3bmQ7CiAgICAgICAgcHVibGljIHVpbnQgd0Z1bmM7CiAgICAgICAgcHVibGljIHN0cmluZyBwRnJvbTsKICAgICAgICBwdWJsaWMgc3RyaW5nIHBUbzsKICAgICAgICBwdWJsaWMgdXNob3J0IGZGbGFnczsKICAgICAgICBbTWFyc2hhbEFzKFVubWFuYWdlZFR5cGUuQm9vbCldCiAgICAgICAgcHVibGljIGJvb2wgZkFueU9wZXJhdGlvbnNBYm9ydGVkOwogICAgICAgIHB1YmxpYyBJbnRQdHIgaE5hbWVNYXBwaW5nczsKICAgICAgICBwdWJsaWMgc3RyaW5nIGxwc3pQcm9ncmVzc1RpdGxlOwogICAgfQoKICAgIFtTdHJ1Y3RMYXlvdXQoTGF5b3V0S2luZC5TZXF1ZW50aWFsLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlLCBQYWNrID0gMSldCiAgICBwdWJsaWMgc3RydWN0IFNIRklMRU9QU1RSVUNUMzIKICAgIHsKICAgICAgICBwdWJsaWMgSW50UHRyIGh3bmQ7CiAgICAgICAgcHVibGljIHVpbnQgd0Z1bmM7CiAgICAgICAgcHVibGljIHN0cmluZyBwRnJvbTsKICAgICAgICBwdWJsaWMgc3RyaW5nIHBUbzsKICAgICAgICBwdWJsaWMgdXNob3J0IGZGbGFnczsKICAgICAgICBbTWFyc2hhbEFzKFVubWFuYWdlZFR5cGUuQm9vbCldCiAgICAgICAgcHVibGljIGJvb2wgZkFueU9wZXJhdGlvbnNBYm9ydGVkOwogICAgICAgIHB1YmxpYyBJbnRQdHIgaE5hbWVNYXBwaW5nczsKICAgICAgICBwdWJsaWMgc3RyaW5nIGxwc3pQcm9ncmVzc1RpdGxlOwogICAgfQoKICAgIFtEbGxJbXBvcnQoInNoZWxsMzIuZGxsIiwgRW50cnlQb2ludCA9ICJTSEZpbGVPcGVyYXRpb25XIiwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSldCiAgICBwcml2YXRlIHN0YXRpYyBleHRlcm4gaW50IFNIRmlsZU9wZXJhdGlvbjY0KHJlZiBTSEZJTEVPUFNUUlVDVDY0IGxwRmlsZU9wKTsKCiAgICBbRGxsSW1wb3J0KCJzaGVsbDMyLmRsbCIsIEVudHJ5UG9pbnQgPSAiU0hGaWxlT3BlcmF0aW9uVyIsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUpXQogICAgcHJpdmF0ZSBzdGF0aWMgZXh0ZXJuIGludCBTSEZpbGVPcGVyYXRpb24zMihyZWYgU0hGSUxFT1BTVFJVQ1QzMiBscEZpbGVPcCk7CgogICAgLy8gLS0tLS0tLS0tLSBEV00gKERhcmsgVGl0bGUgQmFyIGZvciBRdWlja2VyIDIgbG9vaykgLS0tLS0tLS0tLQogICAgW0RsbEltcG9ydCgiZHdtYXBpLmRsbCIpXQogICAgcHVibGljIHN0YXRpYyBleHRlcm4gaW50IER3bVNldFdpbmRvd0F0dHJpYnV0ZShJbnRQdHIgaHduZCwgaW50IGR3QXR0cmlidXRlLCByZWYgaW50IHB2QXR0cmlidXRlLCBpbnQgY2JBdHRyaWJ1dGUpOwoKICAgIHB1YmxpYyBzdGF0aWMgdm9pZCBBcHBseURhcmtUaXRsZUJhcihJbnRQdHIgaHduZCwgYm9vbCBkYXJrLCBpbnQgY2FwdGlvbkNvbG9yUmVmKQogICAgewogICAgICAgIGlmIChod25kID09IEludFB0ci5aZXJvKSByZXR1cm47CiAgICAgICAgdHJ5CiAgICAgICAgewogICAgICAgICAgICBpbnQgdXNlRGFyayA9IGRhcmsgPyAxIDogMDsKICAgICAgICAgICAgRHdtU2V0V2luZG93QXR0cmlidXRlKGh3bmQsIDIwLCByZWYgdXNlRGFyaywgc2l6ZW9mKGludCkpOwogICAgICAgICAgICBpZiAoY2FwdGlvbkNvbG9yUmVmID49IDApCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGludCBjb2wgPSBjYXB0aW9uQ29sb3JSZWY7CiAgICAgICAgICAgICAgICBEd21TZXRXaW5kb3dBdHRyaWJ1dGUoaHduZCwgMzUsIHJlZiBjb2wsIHNpemVvZihpbnQpKTsKICAgICAgICAgICAgfQogICAgICAgIH0KICAgICAgICBjYXRjaCB7IH0KICAgIH0KCiAgICAvLyAtLS0tLS0tLS0tIEhlbHBlcnMgLS0tLS0tLS0tLQogICAgcHVibGljIHN0YXRpYyBib29sIElzQWRtaW5pc3RyYXRvcigpCiAgICB7CiAgICAgICAgdHJ5CiAgICAgICAgewogICAgICAgICAgICB1c2luZyAodmFyIGlkID0gV2luZG93c0lkZW50aXR5LkdldEN1cnJlbnQoKSkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgdmFyIHAgPSBuZXcgV2luZG93c1ByaW5jaXBhbChpZCk7CiAgICAgICAgICAgICAgICByZXR1cm4gcC5Jc0luUm9sZShXaW5kb3dzQnVpbHRJblJvbGUuQWRtaW5pc3RyYXRvcik7CiAgICAgICAgICAgIH0KICAgICAgICB9CiAgICAgICAgY2F0Y2ggeyByZXR1cm4gZmFsc2U7IH0KICAgIH0KCiAgICBwdWJsaWMgc3RhdGljIHZvaWQgVHJ5RW5hYmxlRGVidWdQcml2aWxlZ2UoKQogICAgewogICAgICAgIEludFB0ciB0b2tlbiA9IEludFB0ci5aZXJvOwogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgaWYgKCFPcGVuUHJvY2Vzc1Rva2VuKEdldEN1cnJlbnRQcm9jZXNzKCksIFRPS0VOX0FESlVTVF9QUklWSUxFR0VTIHwgVE9LRU5fUVVFUlksIG91dCB0b2tlbikpIHJldHVybjsKICAgICAgICAgICAgTFVJRCBsdWlkOwogICAgICAgICAgICBpZiAoIUxvb2t1cFByaXZpbGVnZVZhbHVlVyhudWxsLCAiU2VEZWJ1Z1ByaXZpbGVnZSIsIG91dCBsdWlkKSkgcmV0dXJuOwogICAgICAgICAgICB2YXIgdHAgPSBuZXcgVE9LRU5fUFJJVklMRUdFUwogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBQcml2aWxlZ2VDb3VudCA9IDEsCiAgICAgICAgICAgICAgICBMdWlkID0gbHVpZCwKICAgICAgICAgICAgICAgIEF0dHJpYnV0ZXMgPSBTRV9QUklWSUxFR0VfRU5BQkxFRAogICAgICAgICAgICB9OwogICAgICAgICAgICBBZGp1c3RUb2tlblByaXZpbGVnZXModG9rZW4sIGZhbHNlLCByZWYgdHAsIDAsIEludFB0ci5aZXJvLCBJbnRQdHIuWmVybyk7CiAgICAgICAgfQogICAgICAgIGNhdGNoIHsgfQogICAgICAgIGZpbmFsbHkKICAgICAgICB7CiAgICAgICAgICAgIGlmICh0b2tlbiAhPSBJbnRQdHIuWmVybykgQ2xvc2VIYW5kbGUodG9rZW4pOwogICAgICAgIH0KICAgIH0KCiAgICAvLy8gPHN1bW1hcnk+U3RhbmRhcmQgV2luZG93cyBDb21tYW5kTGluZVRvQXJndlcgcXVvdGluZyAoc2FmZWx5IGhhbmRsZXMgdHJhaWxpbmcgYmFja3NsYXNoZXMgYW5kIGVtYmVkZGVkIHF1b3RlcykuPC9zdW1tYXJ5PgogICAgcHVibGljIHN0YXRpYyBzdHJpbmcgUXVvdGVBcmcoc3RyaW5nIGFyZykKICAgIHsKICAgICAgICBpZiAoYXJnID09IG51bGwpIHJldHVybiAiXCJcIiI7CiAgICAgICAgdmFyIHNiID0gbmV3IFN0cmluZ0J1aWxkZXIoYXJnLkxlbmd0aCArIDgpOwogICAgICAgIHNiLkFwcGVuZCgnIicpOwogICAgICAgIGludCBiYWNrc2xhc2hlcyA9IDA7CiAgICAgICAgZm9yIChpbnQgaSA9IDA7IGkgPCBhcmcuTGVuZ3RoOyBpKyspCiAgICAgICAgewogICAgICAgICAgICBjaGFyIGMgPSBhcmdbaV07CiAgICAgICAgICAgIGlmIChjID09ICdcXCcpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGJhY2tzbGFzaGVzKys7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgZWxzZSBpZiAoYyA9PSAnIicpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHNiLkFwcGVuZCgnXFwnLCBiYWNrc2xhc2hlcyAqIDIgKyAxKTsKICAgICAgICAgICAgICAgIHNiLkFwcGVuZCgnIicpOwogICAgICAgICAgICAgICAgYmFja3NsYXNoZXMgPSAwOwogICAgICAgICAgICB9CiAgICAgICAgICAgIGVsc2UKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaWYgKGJhY2tzbGFzaGVzID4gMCkKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICBzYi5BcHBlbmQoJ1xcJywgYmFja3NsYXNoZXMpOwogICAgICAgICAgICAgICAgICAgIGJhY2tzbGFzaGVzID0gMDsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIHNiLkFwcGVuZChjKTsKICAgICAgICAgICAgfQogICAgICAgIH0KICAgICAgICBpZiAoYmFja3NsYXNoZXMgPiAwKQogICAgICAgICAgICBzYi5BcHBlbmQoJ1xcJywgYmFja3NsYXNoZXMgKiAyKTsKICAgICAgICBzYi5BcHBlbmQoJyInKTsKICAgICAgICByZXR1cm4gc2IuVG9TdHJpbmcoKTsKICAgIH0KCiAgICBwdWJsaWMgc3RhdGljIHN0cmluZyBOb3JtYWxpemVXaW4zMlBhdGgoc3RyaW5nIHJhdykKICAgIHsKICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yV2hpdGVTcGFjZShyYXcpKSByZXR1cm4gIiI7CiAgICAgICAgc3RyaW5nIHAgPSByYXcuVHJpbSgpLlRyaW0oJyInKTsKICAgICAgICBpZiAocC5TdGFydHNXaXRoKEAiXFw/XFVOQ1wiLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkKICAgICAgICAgICAgcCA9IEAiXFwiICsgcC5TdWJzdHJpbmcoOCk7CiAgICAgICAgZWxzZSBpZiAocC5TdGFydHNXaXRoKEAiXFw/XCIsIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbElnbm9yZUNhc2UpKQogICAgICAgICAgICBwID0gcC5TdWJzdHJpbmcoNCk7CiAgICAgICAgZWxzZSBpZiAocC5TdGFydHNXaXRoKEAiXD8/XCIsIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbElnbm9yZUNhc2UpKQogICAgICAgICAgICBwID0gcC5TdWJzdHJpbmcoNCk7CgogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgaWYgKHAuTGVuZ3RoID49IDIgJiYgcFsxXSA9PSAnOicpCiAgICAgICAgICAgICAgICBwID0gUGF0aC5HZXRGdWxsUGF0aChwKTsKICAgICAgICB9CiAgICAgICAgY2F0Y2ggeyB9CgogICAgICAgIGlmIChwLkxlbmd0aCA+IDMgJiYgcC5FbmRzV2l0aCgiXFwiLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWwpKQogICAgICAgICAgICBwID0gcC5UcmltRW5kKCdcXCcpOwogICAgICAgIHJldHVybiBwOwogICAgfQoKICAgIC8vLyA8c3VtbWFyeT5SZXR1cm5zIGEgbm9uLWVtcHR5IHJlYXNvbiBpZiBkZWxldGluZyB0aGlzIHBhdGggaXMgYmxvY2tlZCBmb3Igc2FmZXR5IChkcml2ZSByb290LCBVTkMgcm9vdCwgY29yZSBPUyBkaXJzKS48L3N1bW1hcnk+CiAgICBwdWJsaWMgc3RhdGljIHN0cmluZyBHZXREZWxldGVCbG9ja1JlYXNvbihzdHJpbmcgcGF0aCkKICAgIHsKICAgICAgICBzdHJpbmcgbm9ybSA9IE5vcm1hbGl6ZVdpbjMyUGF0aChwYXRoKTsKICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yRW1wdHkobm9ybSkpIHJldHVybiAi6Lev5b6E5Li656m644CCIjsKCiAgICAgICAgdHJ5CiAgICAgICAgewogICAgICAgICAgICBzdHJpbmcgcm9vdCA9IFBhdGguR2V0UGF0aFJvb3Qobm9ybSk7CiAgICAgICAgICAgIGlmICghc3RyaW5nLklzTnVsbE9yRW1wdHkocm9vdCkgJiYKICAgICAgICAgICAgICAgIHN0cmluZy5FcXVhbHMobm9ybS5UcmltRW5kKCdcXCcpLCByb290LlRyaW1FbmQoJ1xcJyksIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbElnbm9yZUNhc2UpKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICByZXR1cm4gIuemgeatouWIoOmZpOejgeebmOagueebruW9leaIlue9kee7nOWFseS6q+agueebruW9le+8miIgKyBub3JtOwogICAgICAgICAgICB9CiAgICAgICAgfQogICAgICAgIGNhdGNoIHsgfQoKICAgICAgICBzdHJpbmdbXSBwcm90ZWN0ZWREaXJzID0gbmV3W10KICAgICAgICB7CiAgICAgICAgICAgIEVudmlyb25tZW50LkdldEZvbGRlclBhdGgoRW52aXJvbm1lbnQuU3BlY2lhbEZvbGRlci5XaW5kb3dzKSwKICAgICAgICAgICAgRW52aXJvbm1lbnQuR2V0Rm9sZGVyUGF0aChFbnZpcm9ubWVudC5TcGVjaWFsRm9sZGVyLlN5c3RlbSksCiAgICAgICAgICAgIEVudmlyb25tZW50LkdldEZvbGRlclBhdGgoRW52aXJvbm1lbnQuU3BlY2lhbEZvbGRlci5Qcm9ncmFtRmlsZXMpLAogICAgICAgICAgICBFbnZpcm9ubWVudC5HZXRGb2xkZXJQYXRoKEVudmlyb25tZW50LlNwZWNpYWxGb2xkZXIuUHJvZ3JhbUZpbGVzWDg2KSwKICAgICAgICAgICAgRW52aXJvbm1lbnQuR2V0Rm9sZGVyUGF0aChFbnZpcm9ubWVudC5TcGVjaWFsRm9sZGVyLkNvbW1vbkFwcGxpY2F0aW9uRGF0YSksCiAgICAgICAgICAgIEVudmlyb25tZW50LkdldEZvbGRlclBhdGgoRW52aXJvbm1lbnQuU3BlY2lhbEZvbGRlci5Vc2VyUHJvZmlsZSksCiAgICAgICAgICAgIFBhdGguR2V0RGlyZWN0b3J5TmFtZShFbnZpcm9ubWVudC5HZXRGb2xkZXJQYXRoKEVudmlyb25tZW50LlNwZWNpYWxGb2xkZXIuVXNlclByb2ZpbGUpKQogICAgICAgIH07CiAgICAgICAgZm9yIChpbnQgaSA9IDA7IGkgPCBwcm90ZWN0ZWREaXJzLkxlbmd0aDsgaSsrKQogICAgICAgIHsKICAgICAgICAgICAgc3RyaW5nIHBkID0gTm9ybWFsaXplV2luMzJQYXRoKHByb3RlY3RlZERpcnNbaV0pOwogICAgICAgICAgICBpZiAoIXN0cmluZy5Jc051bGxPckVtcHR5KHBkKSAmJiBzdHJpbmcuRXF1YWxzKG5vcm0sIHBkLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkKICAgICAgICAgICAgICAgIHJldHVybiAi56aB5q2i5Yig6Zmk57O757uf5qC45b+D55uu5b2V77yaIiArIG5vcm07CiAgICAgICAgfQogICAgICAgIHJldHVybiBudWxsOwogICAgfQoKICAgIHB1YmxpYyBzdGF0aWMgYm9vbCBNYXlCeXBhc3NSZWN5Y2xlQmluKHN0cmluZyBwYXRoKQogICAgewogICAgICAgIHN0cmluZyBub3JtID0gTm9ybWFsaXplV2luMzJQYXRoKHBhdGgpOwogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShub3JtKSkgcmV0dXJuIGZhbHNlOwogICAgICAgIGlmIChub3JtLlN0YXJ0c1dpdGgoQCJcXCIsIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbCkpIHJldHVybiB0cnVlOwogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgc3RyaW5nIHJvb3QgPSBQYXRoLkdldFBhdGhSb290KG5vcm0pOwogICAgICAgICAgICBpZiAoIXN0cmluZy5Jc051bGxPckVtcHR5KHJvb3QpKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICB2YXIgZGkgPSBuZXcgRHJpdmVJbmZvKHJvb3QpOwogICAgICAgICAgICAgICAgaWYgKGRpLkRyaXZlVHlwZSA9PSBEcml2ZVR5cGUuTmV0d29yayB8fCBkaS5Ecml2ZVR5cGUgPT0gRHJpdmVUeXBlLlJlbW92YWJsZSB8fCBkaS5Ecml2ZVR5cGUgPT0gRHJpdmVUeXBlLkNEUm9tKQogICAgICAgICAgICAgICAgICAgIHJldHVybiB0cnVlOwogICAgICAgICAgICB9CiAgICAgICAgfQogICAgICAgIGNhdGNoIHsgfQogICAgICAgIHJldHVybiBmYWxzZTsKICAgIH0KCiAgICBwdWJsaWMgc3RhdGljIHN0cmluZyBSZXNvbHZlQ2Fub25pY2FsUGF0aChzdHJpbmcgcGF0aCkKICAgIHsKICAgICAgICBzdHJpbmcgbm9ybSA9IE5vcm1hbGl6ZVdpbjMyUGF0aChwYXRoKTsKICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yRW1wdHkobm9ybSkpIHJldHVybiBub3JtOwogICAgICAgIEludFB0ciBoID0gQ3JlYXRlRmlsZVcoCiAgICAgICAgICAgIG5vcm0sCiAgICAgICAgICAgIEZJTEVfUkVBRF9BVFRSSUJVVEVTLAogICAgICAgICAgICBGSUxFX1NIQVJFX1JFQUQgfCBGSUxFX1NIQVJFX1dSSVRFIHwgRklMRV9TSEFSRV9ERUxFVEUsCiAgICAgICAgICAgIEludFB0ci5aZXJvLAogICAgICAgICAgICBPUEVOX0VYSVNUSU5HLAogICAgICAgICAgICBGSUxFX0ZMQUdfQkFDS1VQX1NFTUFOVElDUywKICAgICAgICAgICAgSW50UHRyLlplcm8pOwogICAgICAgIGlmIChoID09IEludFB0ci5aZXJvIHx8IGggPT0gbmV3IEludFB0cigtMSkpIHJldHVybiBub3JtOwogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgdmFyIHNiID0gbmV3IFN0cmluZ0J1aWxkZXIoMTAyNCk7CiAgICAgICAgICAgIHVpbnQgbGVuID0gR2V0RmluYWxQYXRoTmFtZUJ5SGFuZGxlVyhoLCBzYiwgKHVpbnQpc2IuQ2FwYWNpdHksIFZPTFVNRV9OQU1FX0RPUyB8IEZJTEVfTkFNRV9OT1JNQUxJWkVEKTsKICAgICAgICAgICAgaWYgKGxlbiA+IDAgJiYgbGVuIDwgc2IuQ2FwYWNpdHkpCiAgICAgICAgICAgICAgICByZXR1cm4gTm9ybWFsaXplV2luMzJQYXRoKHNiLlRvU3RyaW5nKCkpOwogICAgICAgIH0KICAgICAgICBjYXRjaCB7IH0KICAgICAgICBmaW5hbGx5IHsgQ2xvc2VIYW5kbGUoaCk7IH0KICAgICAgICByZXR1cm4gbm9ybTsKICAgIH0KCiAgICBwdWJsaWMgc3RhdGljIHN0cmluZyBHZXRQcm9jZXNzSW1hZ2VQYXRoKHVpbnQgcGlkKQogICAgewogICAgICAgIEludFB0ciBoID0gT3BlblByb2Nlc3MoUFJPQ0VTU19RVUVSWV9MSU1JVEVEX0lORk9STUFUSU9OLCBmYWxzZSwgcGlkKTsKICAgICAgICBpZiAoaCA9PSBJbnRQdHIuWmVybykgcmV0dXJuICIiOwogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgdmFyIHNiID0gbmV3IFN0cmluZ0J1aWxkZXIoMTAyNCk7CiAgICAgICAgICAgIGludCBzaXplID0gc2IuQ2FwYWNpdHk7CiAgICAgICAgICAgIGlmIChRdWVyeUZ1bGxQcm9jZXNzSW1hZ2VOYW1lVyhoLCAwLCBzYiwgcmVmIHNpemUpKQogICAgICAgICAgICAgICAgcmV0dXJuIE5vcm1hbGl6ZVdpbjMyUGF0aChzYi5Ub1N0cmluZygpKTsKICAgICAgICAgICAgcmV0dXJuICIiOwogICAgICAgIH0KICAgICAgICBmaW5hbGx5IHsgQ2xvc2VIYW5kbGUoaCk7IH0KICAgIH0KCiAgICBwdWJsaWMgc3RhdGljIHN0cmluZyBHZXRQcm9jZXNzQ29tbWFuZExpbmUodWludCBwaWQpCiAgICB7CiAgICAgICAgSW50UHRyIGggPSBPcGVuUHJvY2VzcyhQUk9DRVNTX1FVRVJZX0xJTUlURURfSU5GT1JNQVRJT04sIGZhbHNlLCBwaWQpOwogICAgICAgIGlmIChoID09IEludFB0ci5aZXJvKSByZXR1cm4gIiI7CiAgICAgICAgSW50UHRyIGJ1ZiA9IEludFB0ci5aZXJvOwogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgaW50IHJldExlbiA9IDA7CiAgICAgICAgICAgIGludCBzdGF0dXMgPSBOdFF1ZXJ5SW5mb3JtYXRpb25Qcm9jZXNzKGgsIFByb2Nlc3NDb21tYW5kTGluZUluZm9ybWF0aW9uLCBJbnRQdHIuWmVybywgMCwgb3V0IHJldExlbik7CiAgICAgICAgICAgIGlmIChyZXRMZW4gPD0gMCB8fCByZXRMZW4gPiAxMDI0ICogMTAyNCkgcmV0dXJuICIiOwogICAgICAgICAgICBidWYgPSBNYXJzaGFsLkFsbG9jSEdsb2JhbChyZXRMZW4pOwogICAgICAgICAgICBzdGF0dXMgPSBOdFF1ZXJ5SW5mb3JtYXRpb25Qcm9jZXNzKGgsIFByb2Nlc3NDb21tYW5kTGluZUluZm9ybWF0aW9uLCBidWYsIHJldExlbiwgb3V0IHJldExlbik7CiAgICAgICAgICAgIGlmIChzdGF0dXMgIT0gMCkgcmV0dXJuICIiOwogICAgICAgICAgICB2YXIgdXMgPSAoVU5JQ09ERV9TVFJJTkcpTWFyc2hhbC5QdHJUb1N0cnVjdHVyZShidWYsIHR5cGVvZihVTklDT0RFX1NUUklORykpOwogICAgICAgICAgICBpZiAodXMuQnVmZmVyID09IEludFB0ci5aZXJvIHx8IHVzLkxlbmd0aCA9PSAwKSByZXR1cm4gIiI7CiAgICAgICAgICAgIHJldHVybiBNYXJzaGFsLlB0clRvU3RyaW5nVW5pKHVzLkJ1ZmZlciwgdXMuTGVuZ3RoIC8gMikgPz8gIiI7CiAgICAgICAgfQogICAgICAgIGNhdGNoIHsgcmV0dXJuICIiOyB9CiAgICAgICAgZmluYWxseQogICAgICAgIHsKICAgICAgICAgICAgaWYgKGJ1ZiAhPSBJbnRQdHIuWmVybykgTWFyc2hhbC5GcmVlSEdsb2JhbChidWYpOwogICAgICAgICAgICBDbG9zZUhhbmRsZShoKTsKICAgICAgICB9CiAgICB9CgogICAgcHVibGljIHN0YXRpYyBzdHJpbmcgR2V0V2luZG93Q2xhc3NOYW1lKEludFB0ciBoKQogICAgewogICAgICAgIGlmIChoID09IEludFB0ci5aZXJvKSByZXR1cm4gIiI7CiAgICAgICAgdmFyIHNiID0gbmV3IFN0cmluZ0J1aWxkZXIoMjU2KTsKICAgICAgICBHZXRDbGFzc05hbWVXKGgsIHNiLCBzYi5DYXBhY2l0eSk7CiAgICAgICAgcmV0dXJuIHNiLlRvU3RyaW5nKCk7CiAgICB9CgogICAgcHVibGljIHN0YXRpYyBzdHJpbmcgR2V0V2luZG93VGl0bGUoSW50UHRyIGgpCiAgICB7CiAgICAgICAgaWYgKGggPT0gSW50UHRyLlplcm8pIHJldHVybiAiIjsKICAgICAgICB2YXIgc2IgPSBuZXcgU3RyaW5nQnVpbGRlcig1MTIpOwogICAgICAgIEdldFdpbmRvd1RleHRXKGgsIHNiLCBzYi5DYXBhY2l0eSk7CiAgICAgICAgcmV0dXJuIHNiLlRvU3RyaW5nKCk7CiAgICB9CgogICAgcHVibGljIHN0YXRpYyBEaWN0aW9uYXJ5PHVpbnQsIEtleVZhbHVlUGFpcjxJbnRQdHIsIHN0cmluZz4+IENvbGxlY3RNYWluV2luZG93cygpCiAgICB7CiAgICAgICAgdmFyIG1hcCA9IG5ldyBEaWN0aW9uYXJ5PHVpbnQsIEtleVZhbHVlUGFpcjxJbnRQdHIsIHN0cmluZz4+KCk7CiAgICAgICAgdHJ5CiAgICAgICAgewogICAgICAgICAgICBFbnVtV2luZG93cyhkZWxlZ2F0ZShJbnRQdHIgaCwgSW50UHRyIGwpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGlmICghSXNXaW5kb3dWaXNpYmxlKGgpKSByZXR1cm4gdHJ1ZTsKICAgICAgICAgICAgICAgIHVpbnQgcGlkOwogICAgICAgICAgICAgICAgR2V0V2luZG93VGhyZWFkUHJvY2Vzc0lkKGgsIG91dCBwaWQpOwogICAgICAgICAgICAgICAgaWYgKHBpZCA9PSAwIHx8IG1hcC5Db250YWluc0tleShwaWQpKSByZXR1cm4gdHJ1ZTsKICAgICAgICAgICAgICAgIHN0cmluZyB0aXRsZSA9IEdldFdpbmRvd1RpdGxlKGgpOwogICAgICAgICAgICAgICAgaWYgKHN0cmluZy5Jc051bGxPcldoaXRlU3BhY2UodGl0bGUpKSByZXR1cm4gdHJ1ZTsKICAgICAgICAgICAgICAgIGlmIChHZXRXaW5kb3coaCwgNCkgIT0gSW50UHRyLlplcm8pIHJldHVybiB0cnVlOwogICAgICAgICAgICAgICAgbWFwW3BpZF0gPSBuZXcgS2V5VmFsdWVQYWlyPEludFB0ciwgc3RyaW5nPihoLCB0aXRsZSk7CiAgICAgICAgICAgICAgICByZXR1cm4gdHJ1ZTsKICAgICAgICAgICAgfSwgSW50UHRyLlplcm8pOwogICAgICAgIH0KICAgICAgICBjYXRjaCB7IH0KICAgICAgICByZXR1cm4gbWFwOwogICAgfQoKICAgIHB1YmxpYyBzdGF0aWMgdm9pZCBGb3JjZUZvcmVncm91bmQoSW50UHRyIGgpCiAgICB7CiAgICAgICAgaWYgKGggPT0gSW50UHRyLlplcm8pIHJldHVybjsKICAgICAgICBpZiAoSXNJY29uaWMoaCkpIFNob3dXaW5kb3coaCwgOSk7CiAgICAgICAgSW50UHRyIGZnID0gR2V0Rm9yZWdyb3VuZFdpbmRvdygpOwogICAgICAgIGlmIChmZyA9PSBoKSByZXR1cm47CiAgICAgICAgdWludCBkdW1teTsKICAgICAgICB1aW50IGZnVGhyZWFkID0gR2V0V2luZG93VGhyZWFkUHJvY2Vzc0lkKGZnLCBvdXQgZHVtbXkpOwogICAgICAgIHVpbnQgY3VyID0gR2V0Q3VycmVudFRocmVhZElkKCk7CiAgICAgICAgYm9vbCBhdHRhY2hlZCA9IGZhbHNlOwogICAgICAgIGlmIChmZ1RocmVhZCAhPSAwICYmIGZnVGhyZWFkICE9IGN1cikgYXR0YWNoZWQgPSBBdHRhY2hUaHJlYWRJbnB1dChjdXIsIGZnVGhyZWFkLCB0cnVlKTsKICAgICAgICB0cnkKICAgICAgICB7CiAgICAgICAgICAgIEJyaW5nV2luZG93VG9Ub3AoaCk7CiAgICAgICAgICAgIFNldEZvcmVncm91bmRXaW5kb3coaCk7CiAgICAgICAgfQogICAgICAgIGZpbmFsbHkKICAgICAgICB7CiAgICAgICAgICAgIGlmIChhdHRhY2hlZCkgQXR0YWNoVGhyZWFkSW5wdXQoY3VyLCBmZ1RocmVhZCwgZmFsc2UpOwogICAgICAgIH0KICAgIH0KCiAgICBwdWJsaWMgc3RhdGljIGludCBNb3ZlVG9SZWN5Y2xlQmluKHN0cmluZyBwYXRoKQogICAgewogICAgICAgIHN0cmluZyBub3JtID0gTm9ybWFsaXplV2luMzJQYXRoKHBhdGgpOwogICAgICAgIHVzaG9ydCBmbGFncyA9ICh1c2hvcnQpKEZPRl9BTExPV1VORE8gfCBGT0ZfTk9DT05GSVJNQVRJT04gfCBGT0ZfTk9FUlJPUlVJIHwgRk9GX1NJTEVOVCk7CiAgICAgICAgaWYgKEludFB0ci5TaXplID09IDgpCiAgICAgICAgewogICAgICAgICAgICB2YXIgb3AgPSBuZXcgU0hGSUxFT1BTVFJVQ1Q2NAogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBod25kID0gSW50UHRyLlplcm8sCiAgICAgICAgICAgICAgICB3RnVuYyA9IEZPX0RFTEVURSwKICAgICAgICAgICAgICAgIHBGcm9tID0gbm9ybSArICJcMFwwIiwKICAgICAgICAgICAgICAgIHBUbyA9IG51bGwsCiAgICAgICAgICAgICAgICBmRmxhZ3MgPSBmbGFncywKICAgICAgICAgICAgICAgIGZBbnlPcGVyYXRpb25zQWJvcnRlZCA9IGZhbHNlLAogICAgICAgICAgICAgICAgaE5hbWVNYXBwaW5ncyA9IEludFB0ci5aZXJvLAogICAgICAgICAgICAgICAgbHBzelByb2dyZXNzVGl0bGUgPSBudWxsCiAgICAgICAgICAgIH07CiAgICAgICAgICAgIHJldHVybiBTSEZpbGVPcGVyYXRpb242NChyZWYgb3ApOwogICAgICAgIH0KICAgICAgICBlbHNlCiAgICAgICAgewogICAgICAgICAgICB2YXIgb3AgPSBuZXcgU0hGSUxFT1BTVFJVQ1QzMgogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBod25kID0gSW50UHRyLlplcm8sCiAgICAgICAgICAgICAgICB3RnVuYyA9IEZPX0RFTEVURSwKICAgICAgICAgICAgICAgIHBGcm9tID0gbm9ybSArICJcMFwwIiwKICAgICAgICAgICAgICAgIHBUbyA9IG51bGwsCiAgICAgICAgICAgICAgICBmRmxhZ3MgPSBmbGFncywKICAgICAgICAgICAgICAgIGZBbnlPcGVyYXRpb25zQWJvcnRlZCA9IGZhbHNlLAogICAgICAgICAgICAgICAgaE5hbWVNYXBwaW5ncyA9IEludFB0ci5aZXJvLAogICAgICAgICAgICAgICAgbHBzelByb2dyZXNzVGl0bGUgPSBudWxsCiAgICAgICAgICAgIH07CiAgICAgICAgICAgIHJldHVybiBTSEZpbGVPcGVyYXRpb24zMihyZWYgb3ApOwogICAgICAgIH0KICAgIH0KCiAgICAvLy8gPHN1bW1hcnk+CiAgICAvLy8gSXNvbGF0ZWQgcGVyLXdvcmtlciBzdGF0ZSB3YXRjaGRvZyBmb3IgcXVlcnlpbmcgR2V0RmlsZVR5cGUgKyBHZXRGaW5hbFBhdGhOYW1lQnlIYW5kbGVXCiAgICAvLy8gd2l0aG91dCBldmVyIGZyZWV6aW5nIG9uIHN5bmNocm9ub3VzIG5hbWVkLXBpcGUgaGFuZGxlcywgbGVha2luZyBldmVudHMsIG9yIHJhY2luZyBhY3Jvc3MgaGFuZGxlcy4KICAgIC8vLyA8L3N1bW1hcnk+CiAgICBwdWJsaWMgc2VhbGVkIGNsYXNzIFNhZmVIYW5kbGVQYXRoUXVlcmllciA6IElEaXNwb3NhYmxlCiAgICB7CiAgICAgICAgcHJpdmF0ZSBzZWFsZWQgY2xhc3MgV29ya2VyU3RhdGUKICAgICAgICB7CiAgICAgICAgICAgIHB1YmxpYyByZWFkb25seSBBdXRvUmVzZXRFdmVudCBXb3JrUmVhZHkgPSBuZXcgQXV0b1Jlc2V0RXZlbnQoZmFsc2UpOwogICAgICAgICAgICBwdWJsaWMgcmVhZG9ubHkgQXV0b1Jlc2V0RXZlbnQgV29ya0RvbmUgPSBuZXcgQXV0b1Jlc2V0RXZlbnQoZmFsc2UpOwogICAgICAgICAgICBwdWJsaWMgdm9sYXRpbGUgYm9vbCBTdG9wOwogICAgICAgICAgICBwdWJsaWMgdm9sYXRpbGUgYm9vbCBBYmFuZG9uZWQ7CiAgICAgICAgICAgIHB1YmxpYyBJbnRQdHIgQ3VycmVudEhhbmRsZTsKICAgICAgICAgICAgcHVibGljIHN0cmluZyBSZXN1bHRQYXRoOwogICAgICAgICAgICBwdWJsaWMgVGhyZWFkIFRocmVhZDsKCiAgICAgICAgICAgIHB1YmxpYyB2b2lkIERpc3Bvc2VFdmVudHMoKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICB0cnkgeyBXb3JrUmVhZHkuQ2xvc2UoKTsgfSBjYXRjaCB7IH0KICAgICAgICAgICAgICAgIHRyeSB7IFdvcmtEb25lLkNsb3NlKCk7IH0gY2F0Y2ggeyB9CiAgICAgICAgICAgIH0KICAgICAgICB9CgogICAgICAgIHByaXZhdGUgV29ya2VyU3RhdGUgX2FjdGl2ZTsKICAgICAgICBwcml2YXRlIGJvb2wgX2Rpc3Bvc2VkOwoKICAgICAgICBwdWJsaWMgU2FmZUhhbmRsZVBhdGhRdWVyaWVyKCkKICAgICAgICB7CiAgICAgICAgICAgIF9hY3RpdmUgPSBTcGF3bldvcmtlcigpOwogICAgICAgIH0KCiAgICAgICAgcHJpdmF0ZSBzdGF0aWMgV29ya2VyU3RhdGUgU3Bhd25Xb3JrZXIoKQogICAgICAgIHsKICAgICAgICAgICAgdmFyIHN0ID0gbmV3IFdvcmtlclN0YXRlKCk7CiAgICAgICAgICAgIHN0LlRocmVhZCA9IG5ldyBUaHJlYWQoZGVsZWdhdGUoKSB7IFdvcmtlckxvb3Aoc3QpOyB9KTsKICAgICAgICAgICAgc3QuVGhyZWFkLklzQmFja2dyb3VuZCA9IHRydWU7CiAgICAgICAgICAgIHN0LlRocmVhZC5OYW1lID0gIkZMSGFuZGxlUGF0aFdvcmtlciI7CiAgICAgICAgICAgIHN0LlRocmVhZC5TdGFydCgpOwogICAgICAgICAgICByZXR1cm4gc3Q7CiAgICAgICAgfQoKICAgICAgICBwcml2YXRlIHN0YXRpYyB2b2lkIFdvcmtlckxvb3AoV29ya2VyU3RhdGUgc3QpCiAgICAgICAgewogICAgICAgICAgICB2YXIgc2IgPSBuZXcgU3RyaW5nQnVpbGRlcigxMDI0KTsKICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHdoaWxlICghc3QuU3RvcCAmJiAhc3QuQWJhbmRvbmVkKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIHN0LldvcmtSZWFkeS5XYWl0T25lKCk7CiAgICAgICAgICAgICAgICAgICAgaWYgKHN0LlN0b3AgfHwgc3QuQWJhbmRvbmVkKSBicmVhazsKCiAgICAgICAgICAgICAgICAgICAgc3RyaW5nIGZvdW5kID0gbnVsbDsKICAgICAgICAgICAgICAgICAgICB0cnkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIEludFB0ciBoID0gc3QuQ3VycmVudEhhbmRsZTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKGggIT0gSW50UHRyLlplcm8gJiYgR2V0RmlsZVR5cGUoaCkgPT0gRklMRV9UWVBFX0RJU0spCiAgICAgICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHNiLkxlbmd0aCA9IDA7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICB1aW50IGxlbiA9IEdldEZpbmFsUGF0aE5hbWVCeUhhbmRsZVcoaCwgc2IsICh1aW50KXNiLkNhcGFjaXR5LCBWT0xVTUVfTkFNRV9ET1MgfCBGSUxFX05BTUVfTk9STUFMSVpFRCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBpZiAobGVuID4gMCAmJiBsZW4gPCBzYi5DYXBhY2l0eSkKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBmb3VuZCA9IHNiLlRvU3RyaW5nKCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBlbHNlIGlmIChsZW4gPj0gc2IuQ2FwYWNpdHkgJiYgbGVuIDwgMzI3NjgpCiAgICAgICAgICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgdmFyIGJpZyA9IG5ldyBTdHJpbmdCdWlsZGVyKChpbnQpbGVuICsgMik7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgdWludCBsZW4yID0gR2V0RmluYWxQYXRoTmFtZUJ5SGFuZGxlVyhoLCBiaWcsICh1aW50KWJpZy5DYXBhY2l0eSwgVk9MVU1FX05BTUVfRE9TIHwgRklMRV9OQU1FX05PUk1BTElaRUQpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmIChsZW4yID4gMCAmJiBsZW4yIDwgYmlnLkNhcGFjaXR5KQogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBmb3VuZCA9IGJpZy5Ub1N0cmluZygpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgIGNhdGNoIHsgZm91bmQgPSBudWxsOyB9CgogICAgICAgICAgICAgICAgICAgIC8vIElmIGFiYW5kb25lZCB3aGlsZSBibG9ja2VkLCBleGl0IGNsZWFubHkgd2l0aG91dCB0b3VjaGluZyBhbnkgbmV3IHdvcmtlcgogICAgICAgICAgICAgICAgICAgIGlmIChzdC5BYmFuZG9uZWQgfHwgc3QuU3RvcCkgYnJlYWs7CiAgICAgICAgICAgICAgICAgICAgc3QuUmVzdWx0UGF0aCA9IGZvdW5kOwogICAgICAgICAgICAgICAgICAgIHRyeSB7IHN0LldvcmtEb25lLlNldCgpOyB9IGNhdGNoIHsgYnJlYWs7IH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7IH0KICAgICAgICAgICAgZmluYWxseQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBzdC5EaXNwb3NlRXZlbnRzKCk7CiAgICAgICAgICAgIH0KICAgICAgICB9CgogICAgICAgIHB1YmxpYyBzdHJpbmcgUXVlcnlEaXNrUGF0aChJbnRQdHIgZHVwSGFuZGxlLCBpbnQgdGltZW91dE1zKQogICAgICAgIHsKICAgICAgICAgICAgaWYgKF9kaXNwb3NlZCkgcmV0dXJuIG51bGw7CiAgICAgICAgICAgIFdvcmtlclN0YXRlIHN0ID0gX2FjdGl2ZTsKICAgICAgICAgICAgc3QuQ3VycmVudEhhbmRsZSA9IGR1cEhhbmRsZTsKICAgICAgICAgICAgc3QuUmVzdWx0UGF0aCA9IG51bGw7CiAgICAgICAgICAgIHN0LldvcmtEb25lLlJlc2V0KCk7CiAgICAgICAgICAgIHN0LldvcmtSZWFkeS5TZXQoKTsKCiAgICAgICAgICAgIGlmIChzdC5Xb3JrRG9uZS5XYWl0T25lKHRpbWVvdXRNcykpCiAgICAgICAgICAgICAgICByZXR1cm4gc3QuUmVzdWx0UGF0aDsKCiAgICAgICAgICAgIC8vIFdvcmtlciBzdGFsbGVkIG9uIGEgYmxvY2tpbmcgaGFuZGxlOiBpc29sYXRlICYgcmV0aXJlIGl0IHBlcm1hbmVudGx5LCBzcGF3biBmcmVzaCBzdGF0ZQogICAgICAgICAgICBzdC5BYmFuZG9uZWQgPSB0cnVlOwogICAgICAgICAgICBzdC5TdG9wID0gdHJ1ZTsKICAgICAgICAgICAgX2FjdGl2ZSA9IFNwYXduV29ya2VyKCk7CiAgICAgICAgICAgIHJldHVybiBudWxsOwogICAgICAgIH0KCiAgICAgICAgcHVibGljIHZvaWQgRGlzcG9zZSgpCiAgICAgICAgewogICAgICAgICAgICBpZiAoX2Rpc3Bvc2VkKSByZXR1cm47CiAgICAgICAgICAgIF9kaXNwb3NlZCA9IHRydWU7CiAgICAgICAgICAgIFdvcmtlclN0YXRlIHN0ID0gX2FjdGl2ZTsKICAgICAgICAgICAgaWYgKHN0ICE9IG51bGwpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHN0LlN0b3AgPSB0cnVlOwogICAgICAgICAgICAgICAgdHJ5IHsgc3QuV29ya1JlYWR5LlNldCgpOyB9IGNhdGNoIHsgfQogICAgICAgICAgICB9CiAgICAgICAgfQogICAgfQp9CgovLyAtLS0tIHNyYy9TY2FubmVyLmNzIC0tLS0KcHVibGljIHN0YXRpYyBjbGFzcyBGTFNjYW5uZXIKewogICAgcHJpdmF0ZSBzdGF0aWMgcmVhZG9ubHkgSGFzaFNldDxzdHJpbmc+IENyaXRpY2FsUHJvY2Vzc05hbWVzID0gbmV3IEhhc2hTZXQ8c3RyaW5nPihTdHJpbmdDb21wYXJlci5PcmRpbmFsSWdub3JlQ2FzZSkKICAgIHsKICAgICAgICAiU3lzdGVtIiwgIlJlZ2lzdHJ5IiwgInNtc3MiLCAiY3Nyc3MiLCAid2luaW5pdCIsICJzZXJ2aWNlcyIsICJsc2FzcyIsCiAgICAgICAgIndpbmxvZ29uIiwgImZvbnRkcnZob3N0IiwgImR3bSIsICJzdmNob3N0IiwgIk1zTXBFbmciLCAiU2VjdXJpdHlIZWFsdGhTZXJ2aWNlIiwKICAgICAgICAiU2VhcmNoSW5kZXhlciIsICJjb25ob3N0IiwgIlJ1bnRpbWVCcm9rZXIiLCAic2lob3N0IiwgImN0Zm1vbiIKICAgIH07CgogICAgcHVibGljIHN0YXRpYyBGTFNjYW5SZXN1bHQgU2NhbihzdHJpbmcgcmF3VGFyZ2V0UGF0aCkKICAgIHsKICAgICAgICB2YXIgc3cgPSBTdG9wd2F0Y2guU3RhcnROZXcoKTsKICAgICAgICB2YXIgcmVzID0gbmV3IEZMU2NhblJlc3VsdCgpOwogICAgICAgIHJlcy5Jc0VsZXZhdGVkID0gRkxOYXRpdmUuSXNBZG1pbmlzdHJhdG9yKCk7CiAgICAgICAgaWYgKHJlcy5Jc0VsZXZhdGVkKSBGTE5hdGl2ZS5UcnlFbmFibGVEZWJ1Z1ByaXZpbGVnZSgpOwoKICAgICAgICBzdHJpbmcgbm9ybSA9IEZMTmF0aXZlLk5vcm1hbGl6ZVdpbjMyUGF0aChyYXdUYXJnZXRQYXRoKTsKICAgICAgICByZXMuVGFyZ2V0UGF0aCA9IG5vcm07CiAgICAgICAgaWYgKHN0cmluZy5Jc051bGxPckVtcHR5KG5vcm0pKQogICAgICAgIHsKICAgICAgICAgICAgcmVzLkVycm9yTWVzc2FnZSA9ICLmnKrmjIflrprmnInmlYjot6/lvoTjgIIiOwogICAgICAgICAgICByZXMuRWxhcHNlZE1zID0gc3cuRWxhcHNlZE1pbGxpc2Vjb25kczsKICAgICAgICAgICAgcmV0dXJuIHJlczsKICAgICAgICB9CgogICAgICAgIGJvb2wgaXNEaXIgPSBEaXJlY3RvcnkuRXhpc3RzKG5vcm0pOwogICAgICAgIGJvb2wgaXNGaWxlID0gIWlzRGlyICYmIEZpbGUuRXhpc3RzKG5vcm0pOwogICAgICAgIHJlcy5Jc0RpcmVjdG9yeSA9IGlzRGlyOwogICAgICAgIHJlcy5FeGlzdHMgPSBpc0RpciB8fCBpc0ZpbGU7CiAgICAgICAgcmVzLkNhbm9uaWNhbFBhdGggPSByZXMuRXhpc3RzID8gRkxOYXRpdmUuUmVzb2x2ZUNhbm9uaWNhbFBhdGgobm9ybSkgOiBub3JtOwoKICAgICAgICBpZiAoIXJlcy5FeGlzdHMpCiAgICAgICAgewogICAgICAgICAgICByZXMuRXJyb3JNZXNzYWdlID0gIuebruagh+i3r+W+hOS4jeWtmOWcqO+8miIgKyBub3JtOwogICAgICAgICAgICByZXMuRWxhcHNlZE1zID0gc3cuRWxhcHNlZE1pbGxpc2Vjb25kczsKICAgICAgICAgICAgcmV0dXJuIHJlczsKICAgICAgICB9CgogICAgICAgIHZhciBmb3VuZEJ5UGlkID0gbmV3IERpY3Rpb25hcnk8aW50LCBGTExvY2tFbnRyeT4oKTsKICAgICAgICBpbnQgY3VycmVudFBpZCA9IFByb2Nlc3MuR2V0Q3VycmVudFByb2Nlc3MoKS5JZDsKCiAgICAgICAgLy8gTGF5ZXIgMTogUmVzdGFydCBNYW5hZ2VyIChmYXN0LCB3b3JrcyB3aXRob3V0IFBST0NFU1NfRFVQX0hBTkRMRSkKICAgICAgICB0cnkKICAgICAgICB7CiAgICAgICAgICAgIFNjYW5SZXN0YXJ0TWFuYWdlcihyZXMuVGFyZ2V0UGF0aCwgcmVzLkNhbm9uaWNhbFBhdGgsIGlzRGlyLCBmb3VuZEJ5UGlkKTsKICAgICAgICB9CiAgICAgICAgY2F0Y2ggeyB9CgogICAgICAgIC8vIExheWVyIDI6IE5UIFN5c3RlbSBFeHRlbmRlZCBIYW5kbGUgVGFibGUgKGNhdGNoZXMgZm9sZGVycywgQ1dEcywgZGVlcCBzdWItZmlsZXMpCiAgICAgICAgaW50IHRvdGFsUHJvY3MgPSAwOwogICAgICAgIGludCBza2lwcGVkUHJvY3MgPSAwOwogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgU2NhblN5c3RlbUhhbmRsZXMocmVzLlRhcmdldFBhdGgsIHJlcy5DYW5vbmljYWxQYXRoLCBpc0RpciwgZm91bmRCeVBpZCwgb3V0IHRvdGFsUHJvY3MsIG91dCBza2lwcGVkUHJvY3MpOwogICAgICAgIH0KICAgICAgICBjYXRjaCAoRXhjZXB0aW9uIGV4KQogICAgICAgIHsKICAgICAgICAgICAgcmVzLkVycm9yTWVzc2FnZSA9ICLlj6Xmn4TmnprkuL7pg6jliIblj5fpmZDvvJoiICsgZXguTWVzc2FnZTsKICAgICAgICB9CiAgICAgICAgcmVzLlRvdGFsUHJvY2Vzc2VzU2Nhbm5lZCA9IHRvdGFsUHJvY3M7CiAgICAgICAgcmVzLlNraXBwZWRQcm9jZXNzZXMgPSBza2lwcGVkUHJvY3M7CgogICAgICAgIC8vIExheWVyIDM6IExvYWRlZCBtb2R1bGVzIChETEwgLyBFWEUgaW1hZ2UgbWFwcGluZ3MpCiAgICAgICAgdHJ5CiAgICAgICAgewogICAgICAgICAgICBTY2FuUHJvY2Vzc01vZHVsZXMocmVzLlRhcmdldFBhdGgsIHJlcy5DYW5vbmljYWxQYXRoLCBpc0RpciwgZm91bmRCeVBpZCk7CiAgICAgICAgfQogICAgICAgIGNhdGNoIHsgfQoKICAgICAgICAvLyBFbnJpY2ggbWV0YWRhdGEgZm9yIG1hdGNoZWQgcHJvY2Vzc2VzCiAgICAgICAgdmFyIG1haW5XaW5kb3dzID0gRkxOYXRpdmUuQ29sbGVjdE1haW5XaW5kb3dzKCk7CiAgICAgICAgdmFyIGxpc3QgPSBuZXcgTGlzdDxGTExvY2tFbnRyeT4oKTsKICAgICAgICBmb3JlYWNoICh2YXIga3YgaW4gZm91bmRCeVBpZCkKICAgICAgICB7CiAgICAgICAgICAgIHZhciBlbnRyeSA9IGt2LlZhbHVlOwogICAgICAgICAgICBFbnJpY2hQcm9jZXNzSW5mbyhlbnRyeSwgY3VycmVudFBpZCwgbWFpbldpbmRvd3MpOwogICAgICAgICAgICAvLyBFeGNsdWRlIG91ciBvd24gcHJvYmUgcHJvY2VzcyBpZiBub3RoaW5nIGVsc2UKICAgICAgICAgICAgaWYgKGVudHJ5LklzQ3VycmVudFByb2Nlc3MpIGNvbnRpbnVlOwogICAgICAgICAgICBsaXN0LkFkZChlbnRyeSk7CiAgICAgICAgfQoKICAgICAgICAvLyBTb3J0OiBub24tc3lzdGVtIHVzZXIgYXBwcyBmaXJzdCwgdGhlbiBleHBsb3JlciwgdGhlbiBzeXN0ZW0gcHJvY2Vzc2VzOyB3aXRoaW4gZ3JvdXAgYnkgbmFtZQogICAgICAgIGxpc3QuU29ydChkZWxlZ2F0ZShGTExvY2tFbnRyeSBhLCBGTExvY2tFbnRyeSBiKQogICAgICAgIHsKICAgICAgICAgICAgaW50IHJhID0gYS5Jc1N5c3RlbU9yQ3JpdGljYWwgPyAyIDogKGEuSXNFeHBsb3JlciA/IDEgOiAwKTsKICAgICAgICAgICAgaW50IHJiID0gYi5Jc1N5c3RlbU9yQ3JpdGljYWwgPyAyIDogKGIuSXNFeHBsb3JlciA/IDEgOiAwKTsKICAgICAgICAgICAgaWYgKHJhICE9IHJiKSByZXR1cm4gcmEuQ29tcGFyZVRvKHJiKTsKICAgICAgICAgICAgaW50IGMgPSBzdHJpbmcuQ29tcGFyZShhLlByb2Nlc3NOYW1lLCBiLlByb2Nlc3NOYW1lLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKTsKICAgICAgICAgICAgaWYgKGMgIT0gMCkgcmV0dXJuIGM7CiAgICAgICAgICAgIHJldHVybiBhLlBpZC5Db21wYXJlVG8oYi5QaWQpOwogICAgICAgIH0pOwoKICAgICAgICByZXMuRW50cmllcyA9IGxpc3Q7CiAgICAgICAgc3cuU3RvcCgpOwogICAgICAgIHJlcy5FbGFwc2VkTXMgPSBzdy5FbGFwc2VkTWlsbGlzZWNvbmRzOwogICAgICAgIHJldHVybiByZXM7CiAgICB9CgogICAgcHJpdmF0ZSBzdGF0aWMgYm9vbCBJc1BhdGhNYXRjaChzdHJpbmcgY2FuZGlkYXRlUmF3LCBzdHJpbmcgdGFyZ2V0Tm9ybSwgc3RyaW5nIHRhcmdldENhbm9uLCBib29sIGlzRGlyKQogICAgewogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShjYW5kaWRhdGVSYXcpKSByZXR1cm4gZmFsc2U7CiAgICAgICAgc3RyaW5nIGNhbmQgPSBGTE5hdGl2ZS5Ob3JtYWxpemVXaW4zMlBhdGgoY2FuZGlkYXRlUmF3KTsKICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yRW1wdHkoY2FuZCkpIHJldHVybiBmYWxzZTsKCiAgICAgICAgaWYgKE1hdGNoZXNPbmUoY2FuZCwgdGFyZ2V0Tm9ybSwgaXNEaXIpKSByZXR1cm4gdHJ1ZTsKICAgICAgICBpZiAoIXN0cmluZy5FcXVhbHModGFyZ2V0Q2Fub24sIHRhcmdldE5vcm0sIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbElnbm9yZUNhc2UpICYmCiAgICAgICAgICAgIE1hdGNoZXNPbmUoY2FuZCwgdGFyZ2V0Q2Fub24sIGlzRGlyKSkKICAgICAgICAgICAgcmV0dXJuIHRydWU7CiAgICAgICAgcmV0dXJuIGZhbHNlOwogICAgfQoKICAgIHByaXZhdGUgc3RhdGljIGJvb2wgTWF0Y2hlc09uZShzdHJpbmcgY2FuZCwgc3RyaW5nIHRhcmdldCwgYm9vbCBpc0RpcikKICAgIHsKICAgICAgICBpZiAoc3RyaW5nLkVxdWFscyhjYW5kLCB0YXJnZXQsIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbElnbm9yZUNhc2UpKSByZXR1cm4gdHJ1ZTsKICAgICAgICBpZiAoaXNEaXIpCiAgICAgICAgewogICAgICAgICAgICBzdHJpbmcgcHJlZml4ID0gdGFyZ2V0LkVuZHNXaXRoKCJcXCIsIFN0cmluZ0NvbXBhcmlzb24uT3JkaW5hbCkgPyB0YXJnZXQgOiAodGFyZ2V0ICsgIlxcIik7CiAgICAgICAgICAgIGlmIChjYW5kLlN0YXJ0c1dpdGgocHJlZml4LCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgcmV0dXJuIHRydWU7CiAgICAgICAgfQogICAgICAgIHJldHVybiBmYWxzZTsKICAgIH0KCiAgICBwcml2YXRlIHN0YXRpYyBGTExvY2tFbnRyeSBHZXRPckNyZWF0ZShEaWN0aW9uYXJ5PGludCwgRkxMb2NrRW50cnk+IG1hcCwgaW50IHBpZCkKICAgIHsKICAgICAgICBGTExvY2tFbnRyeSBlOwogICAgICAgIGlmICghbWFwLlRyeUdldFZhbHVlKHBpZCwgb3V0IGUpKQogICAgICAgIHsKICAgICAgICAgICAgZSA9IG5ldyBGTExvY2tFbnRyeSB7IFBpZCA9IHBpZCB9OwogICAgICAgICAgICBtYXBbcGlkXSA9IGU7CiAgICAgICAgfQogICAgICAgIHJldHVybiBlOwogICAgfQoKICAgIC8vIC0tLS0tLS0tLS0gTGF5ZXIgMTogUmVzdGFydCBNYW5hZ2VyIC0tLS0tLS0tLS0KICAgIHByaXZhdGUgc3RhdGljIHZvaWQgU2NhblJlc3RhcnRNYW5hZ2VyKHN0cmluZyB0YXJnZXROb3JtLCBzdHJpbmcgdGFyZ2V0Q2Fub24sIGJvb2wgaXNEaXIsIERpY3Rpb25hcnk8aW50LCBGTExvY2tFbnRyeT4gZm91bmQpCiAgICB7CiAgICAgICAgdmFyIGZpbGVzID0gbmV3IExpc3Q8c3RyaW5nPigpOwogICAgICAgIGlmICghaXNEaXIpCiAgICAgICAgewogICAgICAgICAgICBmaWxlcy5BZGQodGFyZ2V0Tm9ybSk7CiAgICAgICAgfQogICAgICAgIGVsc2UKICAgICAgICB7CiAgICAgICAgICAgIC8vIFNhbXBsZSB1cCB0byAxNTAgZmlsZXMgaW4gZGlyZWN0b3J5IGZvciBmYXN0IFJNIGNoZWNrIChMYXllciAyIGhhbmRsZXMgdGhlIGVudGlyZSB0cmVlKQogICAgICAgICAgICBDb2xsZWN0RmlsZXNCb3VuZGVkKHRhcmdldE5vcm0sIGZpbGVzLCAxNTAsIDMpOwogICAgICAgIH0KICAgICAgICBpZiAoZmlsZXMuQ291bnQgPT0gMCkgcmV0dXJuOwoKICAgICAgICB1aW50IHNlc3Npb247CiAgICAgICAgdmFyIGtleSA9IG5ldyBTdHJpbmdCdWlsZGVyKEd1aWQuTmV3R3VpZCgpLlRvU3RyaW5nKCJOIikpOwogICAgICAgIGlmIChGTE5hdGl2ZS5SbVN0YXJ0U2Vzc2lvbihvdXQgc2Vzc2lvbiwgMCwga2V5KSAhPSAwKSByZXR1cm47CiAgICAgICAgdHJ5CiAgICAgICAgewogICAgICAgICAgICBzdHJpbmdbXSBhcnIgPSBmaWxlcy5Ub0FycmF5KCk7CiAgICAgICAgICAgIGlmIChGTE5hdGl2ZS5SbVJlZ2lzdGVyUmVzb3VyY2VzKHNlc3Npb24sICh1aW50KWFyci5MZW5ndGgsIGFyciwgMCwgSW50UHRyLlplcm8sIDAsIG51bGwpICE9IDApCiAgICAgICAgICAgICAgICByZXR1cm47CgogICAgICAgICAgICB1aW50IG5lZWRlZCA9IDA7CiAgICAgICAgICAgIHVpbnQgY291bnQgPSAwOwogICAgICAgICAgICB1aW50IHJlYXNvbnMgPSAwOwogICAgICAgICAgICBpbnQgc3RhdHVzID0gRkxOYXRpdmUuUm1HZXRMaXN0KHNlc3Npb24sIG91dCBuZWVkZWQsIHJlZiBjb3VudCwgbnVsbCwgcmVmIHJlYXNvbnMpOwogICAgICAgICAgICBpZiAoc3RhdHVzID09IEZMTmF0aXZlLkVSUk9SX01PUkVfREFUQSAmJiBuZWVkZWQgPiAwKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICB2YXIgaW5mb3MgPSBuZXcgRkxOYXRpdmUuUk1fUFJPQ0VTU19JTkZPW25lZWRlZF07CiAgICAgICAgICAgICAgICBjb3VudCA9IG5lZWRlZDsKICAgICAgICAgICAgICAgIHN0YXR1cyA9IEZMTmF0aXZlLlJtR2V0TGlzdChzZXNzaW9uLCBvdXQgbmVlZGVkLCByZWYgY291bnQsIGluZm9zLCByZWYgcmVhc29ucyk7CiAgICAgICAgICAgICAgICBpZiAoc3RhdHVzID09IDApCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgZm9yIChpbnQgaSA9IDA7IGkgPCBjb3VudDsgaSsrKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgaW50IHBpZCA9IGluZm9zW2ldLlByb2Nlc3MuZHdQcm9jZXNzSWQ7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmIChwaWQgPD0gNCkgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAgICAgIHZhciBlID0gR2V0T3JDcmVhdGUoZm91bmQsIHBpZCk7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShlLkZyaWVuZGx5TmFtZSkgJiYgIXN0cmluZy5Jc051bGxPcldoaXRlU3BhY2UoaW5mb3NbaV0uc3RyQXBwTmFtZSkpCiAgICAgICAgICAgICAgICAgICAgICAgICAgICBlLkZyaWVuZGx5TmFtZSA9IGluZm9zW2ldLnN0ckFwcE5hbWUuVHJpbSgpOwogICAgICAgICAgICAgICAgICAgICAgICBlLkFkZExvY2tLaW5kKCJSZXN0YXJ0IE1hbmFnZXIiKTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKCFpc0RpcikgZS5BZGRMb2NrZWRQYXRoKHRhcmdldE5vcm0pOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgIH0KICAgICAgICBmaW5hbGx5CiAgICAgICAgewogICAgICAgICAgICBGTE5hdGl2ZS5SbUVuZFNlc3Npb24oc2Vzc2lvbik7CiAgICAgICAgfQogICAgfQoKICAgIHByaXZhdGUgc3RhdGljIHZvaWQgQ29sbGVjdEZpbGVzQm91bmRlZChzdHJpbmcgZGlyLCBMaXN0PHN0cmluZz4gYWNjLCBpbnQgbGltaXQsIGludCBtYXhEZXB0aCkKICAgIHsKICAgICAgICBpZiAoYWNjLkNvdW50ID49IGxpbWl0IHx8IG1heERlcHRoIDwgMCkgcmV0dXJuOwogICAgICAgIHRyeQogICAgICAgIHsKICAgICAgICAgICAgZm9yZWFjaCAoc3RyaW5nIGYgaW4gRGlyZWN0b3J5LkVudW1lcmF0ZUZpbGVzKGRpcikpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGFjYy5BZGQoZik7CiAgICAgICAgICAgICAgICBpZiAoYWNjLkNvdW50ID49IGxpbWl0KSByZXR1cm47CiAgICAgICAgICAgIH0KICAgICAgICAgICAgaWYgKG1heERlcHRoID09IDApIHJldHVybjsKICAgICAgICAgICAgZm9yZWFjaCAoc3RyaW5nIHN1YiBpbiBEaXJlY3RvcnkuRW51bWVyYXRlRGlyZWN0b3JpZXMoZGlyKSkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaWYgKGFjYy5Db3VudCA+PSBsaW1pdCkgcmV0dXJuOwogICAgICAgICAgICAgICAgQ29sbGVjdEZpbGVzQm91bmRlZChzdWIsIGFjYywgbGltaXQsIG1heERlcHRoIC0gMSk7CiAgICAgICAgICAgIH0KICAgICAgICB9CiAgICAgICAgY2F0Y2ggeyB9CiAgICB9CgogICAgLy8gLS0tLS0tLS0tLSBMYXllciAyOiBOVCBTeXN0ZW0gRXh0ZW5kZWQgSGFuZGxlIEVudW1lcmF0aW9uIC0tLS0tLS0tLS0KICAgIHByaXZhdGUgc3RhdGljIHZvaWQgU2NhblN5c3RlbUhhbmRsZXMoCiAgICAgICAgc3RyaW5nIHRhcmdldE5vcm0sCiAgICAgICAgc3RyaW5nIHRhcmdldENhbm9uLAogICAgICAgIGJvb2wgaXNEaXIsCiAgICAgICAgRGljdGlvbmFyeTxpbnQsIEZMTG9ja0VudHJ5PiBmb3VuZCwKICAgICAgICBvdXQgaW50IHRvdGFsUHJvY3MsCiAgICAgICAgb3V0IGludCBza2lwcGVkUHJvY3MpCiAgICB7CiAgICAgICAgdG90YWxQcm9jcyA9IDA7CiAgICAgICAgc2tpcHBlZFByb2NzID0gMDsKCiAgICAgICAgLy8gT3BlbiBhIGhhcm1sZXNzIHByb2JlIGhhbmRsZSB0byBXaW5kb3dzIGRpcmVjdG9yeSBzbyB3ZSBsZWFybiBleGFjdCBGaWxlIE9iamVjdFR5cGVJbmRleCBmb3IgdGhpcyBib290CiAgICAgICAgSW50UHRyIHByb2JlSGFuZGxlID0gRkxOYXRpdmUuQ3JlYXRlRmlsZVcoCiAgICAgICAgICAgIEVudmlyb25tZW50LkdldEZvbGRlclBhdGgoRW52aXJvbm1lbnQuU3BlY2lhbEZvbGRlci5XaW5kb3dzKSwKICAgICAgICAgICAgRkxOYXRpdmUuRklMRV9SRUFEX0FUVFJJQlVURVMsCiAgICAgICAgICAgIEZMTmF0aXZlLkZJTEVfU0hBUkVfUkVBRCB8IEZMTmF0aXZlLkZJTEVfU0hBUkVfV1JJVEUgfCBGTE5hdGl2ZS5GSUxFX1NIQVJFX0RFTEVURSwKICAgICAgICAgICAgSW50UHRyLlplcm8sCiAgICAgICAgICAgIEZMTmF0aXZlLk9QRU5fRVhJU1RJTkcsCiAgICAgICAgICAgIEZMTmF0aXZlLkZJTEVfRkxBR19CQUNLVVBfU0VNQU5USUNTLAogICAgICAgICAgICBJbnRQdHIuWmVybyk7CgogICAgICAgIGlmIChwcm9iZUhhbmRsZSA9PSBJbnRQdHIuWmVybyB8fCBwcm9iZUhhbmRsZSA9PSBuZXcgSW50UHRyKC0xKSkKICAgICAgICAgICAgcmV0dXJuOwoKICAgICAgICBJbnRQdHIgYnVmID0gSW50UHRyLlplcm87CiAgICAgICAgdHJ5CiAgICAgICAgewogICAgICAgICAgICBpbnQgYnVmU2l6ZSA9IDQgKiAxMDI0ICogMTAyNDsgLy8gNCBNQiBpbml0aWFsCiAgICAgICAgICAgIGludCByZXRMZW4gPSAwOwogICAgICAgICAgICBpbnQgc3RhdHVzID0gMDsKICAgICAgICAgICAgZm9yIChpbnQgYXR0ZW1wdCA9IDA7IGF0dGVtcHQgPCA4OyBhdHRlbXB0KyspCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGJ1ZiA9IE1hcnNoYWwuQWxsb2NIR2xvYmFsKGJ1ZlNpemUpOwogICAgICAgICAgICAgICAgc3RhdHVzID0gRkxOYXRpdmUuTnRRdWVyeVN5c3RlbUluZm9ybWF0aW9uKEZMTmF0aXZlLlN5c3RlbUV4dGVuZGVkSGFuZGxlSW5mb3JtYXRpb24sIGJ1ZiwgYnVmU2l6ZSwgb3V0IHJldExlbik7CiAgICAgICAgICAgICAgICBpZiAoc3RhdHVzID09IDApIGJyZWFrOwogICAgICAgICAgICAgICAgTWFyc2hhbC5GcmVlSEdsb2JhbChidWYpOwogICAgICAgICAgICAgICAgYnVmID0gSW50UHRyLlplcm87CiAgICAgICAgICAgICAgICBpZiAoc3RhdHVzICE9IEZMTmF0aXZlLlNUQVRVU19JTkZPX0xFTkdUSF9NSVNNQVRDSCkgcmV0dXJuOwogICAgICAgICAgICAgICAgYnVmU2l6ZSA9IE1hdGguTWF4KGJ1ZlNpemUgKiAyLCByZXRMZW4gKyAxMDI0ICogMTAyNCk7CiAgICAgICAgICAgICAgICBpZiAoYnVmU2l6ZSA+IDI1NiAqIDEwMjQgKiAxMDI0KSByZXR1cm47CiAgICAgICAgICAgIH0KICAgICAgICAgICAgaWYgKGJ1ZiA9PSBJbnRQdHIuWmVybyB8fCBzdGF0dXMgIT0gMCkgcmV0dXJuOwoKICAgICAgICAgICAgbG9uZyBjb3VudCA9IEludFB0ci5TaXplID09IDggPyBNYXJzaGFsLlJlYWRJbnQ2NChidWYsIDApIDogTWFyc2hhbC5SZWFkSW50MzIoYnVmLCAwKTsKICAgICAgICAgICAgaWYgKGNvdW50IDw9IDAgfHwgY291bnQgPiAyMDAwMDAwMCkgcmV0dXJuOwoKICAgICAgICAgICAgaW50IGVudHJ5U2l6ZSA9IE1hcnNoYWwuU2l6ZU9mKHR5cGVvZihGTE5hdGl2ZS5TWVNURU1fSEFORExFX1RBQkxFX0VOVFJZX0lORk9fRVgpKTsKICAgICAgICAgICAgbG9uZyBiYXNlQWRkciA9IGJ1Zi5Ub0ludDY0KCkgKyBJbnRQdHIuU2l6ZSAqIDI7CiAgICAgICAgICAgIGxvbmcgbXlQaWQgPSBQcm9jZXNzLkdldEN1cnJlbnRQcm9jZXNzKCkuSWQ7CiAgICAgICAgICAgIGxvbmcgcHJvYmVWYWwgPSBwcm9iZUhhbmRsZS5Ub0ludDY0KCk7CgogICAgICAgICAgICAvLyBQYXNzIDE6IGZpbmQgRmlsZSBPYmplY3RUeXBlSW5kZXggdXNpbmcgb3VyIHByb2JlIGhhbmRsZQogICAgICAgICAgICBpbnQgZmlsZVR5cGVJbmRleCA9IC0xOwogICAgICAgICAgICBmb3IgKGxvbmcgaSA9IDA7IGkgPCBjb3VudDsgaSsrKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBJbnRQdHIgcEVudHJ5ID0gbmV3IEludFB0cihiYXNlQWRkciArIGkgKiBlbnRyeVNpemUpOwogICAgICAgICAgICAgICAgbG9uZyBwaWQgPSBJbnRQdHIuU2l6ZSA9PSA4ID8gTWFyc2hhbC5SZWFkSW50NjQocEVudHJ5LCBJbnRQdHIuU2l6ZSkgOiBNYXJzaGFsLlJlYWRJbnQzMihwRW50cnksIEludFB0ci5TaXplKTsKICAgICAgICAgICAgICAgIGlmIChwaWQgIT0gbXlQaWQpIGNvbnRpbnVlOwogICAgICAgICAgICAgICAgbG9uZyBodiA9IEludFB0ci5TaXplID09IDggPyBNYXJzaGFsLlJlYWRJbnQ2NChwRW50cnksIEludFB0ci5TaXplICogMikgOiBNYXJzaGFsLlJlYWRJbnQzMihwRW50cnksIEludFB0ci5TaXplICogMik7CiAgICAgICAgICAgICAgICBpZiAoaHYgPT0gcHJvYmVWYWwpCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgaW50IHR5cGVPZmZzZXQgPSBJbnRQdHIuU2l6ZSAqIDMgKyA0ICsgMjsgLy8gT2JqZWN0LCBQaWQsIEhhbmRsZVZhbHVlLCBHcmFudGVkQWNjZXNzKDQpLCBDcmVhdG9yQmFja1RyYWNlSW5kZXgoMikKICAgICAgICAgICAgICAgICAgICBmaWxlVHlwZUluZGV4ID0gKHVzaG9ydClNYXJzaGFsLlJlYWRJbnQxNihwRW50cnksIHR5cGVPZmZzZXQpOwogICAgICAgICAgICAgICAgICAgIGJyZWFrOwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgICAgIGlmIChmaWxlVHlwZUluZGV4IDwgMCkgcmV0dXJuOwoKICAgICAgICAgICAgLy8gUGFzcyAyOiBncm91cCBhbGwgRmlsZSBoYW5kbGVzIGJ5IFBJRAogICAgICAgICAgICB2YXIgaGFuZGxlc0J5UGlkID0gbmV3IERpY3Rpb25hcnk8dWludCwgTGlzdDxJbnRQdHI+PigpOwogICAgICAgICAgICBpbnQgb2JqVHlwZU9mZnNldCA9IEludFB0ci5TaXplICogMyArIDQgKyAyOwogICAgICAgICAgICBmb3IgKGxvbmcgaSA9IDA7IGkgPCBjb3VudDsgaSsrKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBJbnRQdHIgcEVudHJ5ID0gbmV3IEludFB0cihiYXNlQWRkciArIGkgKiBlbnRyeVNpemUpOwogICAgICAgICAgICAgICAgdXNob3J0IG9ialR5cGUgPSAodXNob3J0KU1hcnNoYWwuUmVhZEludDE2KHBFbnRyeSwgb2JqVHlwZU9mZnNldCk7CiAgICAgICAgICAgICAgICBpZiAob2JqVHlwZSAhPSBmaWxlVHlwZUluZGV4KSBjb250aW51ZTsKCiAgICAgICAgICAgICAgICBsb25nIHBpZExvbmcgPSBJbnRQdHIuU2l6ZSA9PSA4ID8gTWFyc2hhbC5SZWFkSW50NjQocEVudHJ5LCBJbnRQdHIuU2l6ZSkgOiBNYXJzaGFsLlJlYWRJbnQzMihwRW50cnksIEludFB0ci5TaXplKTsKICAgICAgICAgICAgICAgIGlmIChwaWRMb25nIDw9IDQgfHwgcGlkTG9uZyA+IHVpbnQuTWF4VmFsdWUpIGNvbnRpbnVlOwogICAgICAgICAgICAgICAgaWYgKHBpZExvbmcgPT0gbXlQaWQpIGNvbnRpbnVlOwoKICAgICAgICAgICAgICAgIHVpbnQgcGlkID0gKHVpbnQpcGlkTG9uZzsKICAgICAgICAgICAgICAgIGxvbmcgaHYgPSBJbnRQdHIuU2l6ZSA9PSA4ID8gTWFyc2hhbC5SZWFkSW50NjQocEVudHJ5LCBJbnRQdHIuU2l6ZSAqIDIpIDogTWFyc2hhbC5SZWFkSW50MzIocEVudHJ5LCBJbnRQdHIuU2l6ZSAqIDIpOwogICAgICAgICAgICAgICAgTGlzdDxJbnRQdHI+IGxpc3Q7CiAgICAgICAgICAgICAgICBpZiAoIWhhbmRsZXNCeVBpZC5UcnlHZXRWYWx1ZShwaWQsIG91dCBsaXN0KSkKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICBsaXN0ID0gbmV3IExpc3Q8SW50UHRyPigzMik7CiAgICAgICAgICAgICAgICAgICAgaGFuZGxlc0J5UGlkW3BpZF0gPSBsaXN0OwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgbGlzdC5BZGQobmV3IEludFB0cihodikpOwogICAgICAgICAgICB9CgogICAgICAgICAgICAvLyBQYXNzIDM6IGR1cGxpY2F0ZSAmIGluc3BlY3QgRmlsZSBoYW5kbGVzIHBlciBwcm9jZXNzCiAgICAgICAgICAgIEludFB0ciBjdXJQcm9jID0gRkxOYXRpdmUuR2V0Q3VycmVudFByb2Nlc3MoKTsKICAgICAgICAgICAgdXNpbmcgKHZhciBxdWVyaWVyID0gbmV3IEZMTmF0aXZlLlNhZmVIYW5kbGVQYXRoUXVlcmllcigpKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBmb3JlYWNoICh2YXIga3YgaW4gaGFuZGxlc0J5UGlkKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIHRvdGFsUHJvY3MrKzsKICAgICAgICAgICAgICAgICAgICB1aW50IHBpZCA9IGt2LktleTsKICAgICAgICAgICAgICAgICAgICBJbnRQdHIgaFByb2MgPSBGTE5hdGl2ZS5PcGVuUHJvY2VzcyhGTE5hdGl2ZS5QUk9DRVNTX0RVUF9IQU5ETEUsIGZhbHNlLCBwaWQpOwogICAgICAgICAgICAgICAgICAgIGlmIChoUHJvYyA9PSBJbnRQdHIuWmVybykKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIHNraXBwZWRQcm9jcysrOwogICAgICAgICAgICAgICAgICAgICAgICBjb250aW51ZTsKICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICB2YXIgaExpc3QgPSBrdi5WYWx1ZTsKICAgICAgICAgICAgICAgICAgICAgICAgZm9yIChpbnQgaiA9IDA7IGogPCBoTGlzdC5Db3VudDsgaisrKQogICAgICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBJbnRQdHIgZHVwOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgLy8gVHJ5IG1pbmltYWwgYWNjZXNzIGZpcnN0OyBmYWxsYmFjayB0byBEVVBMSUNBVEVfU0FNRV9BQ0NFU1MgaWYgbmVlZGVkCiAgICAgICAgICAgICAgICAgICAgICAgICAgICBib29sIG9rID0gRkxOYXRpdmUuRHVwbGljYXRlSGFuZGxlKGhQcm9jLCBoTGlzdFtqXSwgY3VyUHJvYywgb3V0IGR1cCwgMCwgZmFsc2UsIEZMTmF0aXZlLkRVUExJQ0FURV9TQU1FX0FDQ0VTUyk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBpZiAoIW9rKQogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIG9rID0gRkxOYXRpdmUuRHVwbGljYXRlSGFuZGxlKGhQcm9jLCBoTGlzdFtqXSwgY3VyUHJvYywgb3V0IGR1cCwgMCwgZmFsc2UsIDApOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgaWYgKCFvayB8fCBkdXAgPT0gSW50UHRyLlplcm8pIGNvbnRpbnVlOwoKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHRyeQogICAgICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHN0cmluZyByYXdQYXRoID0gcXVlcmllci5RdWVyeURpc2tQYXRoKGR1cCwgMjApOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmIChyYXdQYXRoICE9IG51bGwgJiYgSXNQYXRoTWF0Y2gocmF3UGF0aCwgdGFyZ2V0Tm9ybSwgdGFyZ2V0Q2Fub24sIGlzRGlyKSkKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHN0cmluZyBjbGVhblBhdGggPSBGTE5hdGl2ZS5Ob3JtYWxpemVXaW4zMlBhdGgocmF3UGF0aCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHZhciBlbnRyeSA9IEdldE9yQ3JlYXRlKGZvdW5kLCAoaW50KXBpZCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGJvb2wgaXNEaXJIYW5kbGUgPSBEaXJlY3RvcnkuRXhpc3RzKGNsZWFuUGF0aCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGVudHJ5LkFkZExvY2tLaW5kKGlzRGlySGFuZGxlID8gIuebruW9leWPpeafhCIgOiAi5paH5Lu25Y+l5p+EIik7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGVudHJ5LkFkZExvY2tlZFBhdGgoY2xlYW5QYXRoKTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgZW50cnkuQWRkSGFuZGxlKGhMaXN0W2pdLlRvSW50NjQoKSwgY2xlYW5QYXRoLCBpc0RpckhhbmRsZSk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgICAgICAgICAgZmluYWxseQogICAgICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIEZMTmF0aXZlLkNsb3NlSGFuZGxlKGR1cCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgZmluYWxseQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgRkxOYXRpdmUuQ2xvc2VIYW5kbGUoaFByb2MpOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgIH0KICAgICAgICBmaW5hbGx5CiAgICAgICAgewogICAgICAgICAgICBpZiAoYnVmICE9IEludFB0ci5aZXJvKSBNYXJzaGFsLkZyZWVIR2xvYmFsKGJ1Zik7CiAgICAgICAgICAgIEZMTmF0aXZlLkNsb3NlSGFuZGxlKHByb2JlSGFuZGxlKTsKICAgICAgICB9CiAgICB9CgogICAgLy8gLS0tLS0tLS0tLSBMYXllciAzOiBQcm9jZXNzIEV4ZWN1dGFibGUgJiBMb2FkZWQgTW9kdWxlcyAtLS0tLS0tLS0tCiAgICBwcml2YXRlIHN0YXRpYyB2b2lkIFNjYW5Qcm9jZXNzTW9kdWxlcyhzdHJpbmcgdGFyZ2V0Tm9ybSwgc3RyaW5nIHRhcmdldENhbm9uLCBib29sIGlzRGlyLCBEaWN0aW9uYXJ5PGludCwgRkxMb2NrRW50cnk+IGZvdW5kKQogICAgewogICAgICAgIGludCBteVBpZCA9IFByb2Nlc3MuR2V0Q3VycmVudFByb2Nlc3MoKS5JZDsKICAgICAgICBQcm9jZXNzW10gcHJvY3MgPSBQcm9jZXNzLkdldFByb2Nlc3NlcygpOwogICAgICAgIHZhciBtb2RCdWYgPSBuZXcgSW50UHRyWzEwMjRdOwogICAgICAgIHZhciBzYiA9IG5ldyBTdHJpbmdCdWlsZGVyKDEwMjQpOwoKICAgICAgICBmb3IgKGludCBpID0gMDsgaSA8IHByb2NzLkxlbmd0aDsgaSsrKQogICAgICAgIHsKICAgICAgICAgICAgUHJvY2VzcyBwID0gcHJvY3NbaV07CiAgICAgICAgICAgIGludCBwaWQgPSAwOwogICAgICAgICAgICB0cnkgeyBwaWQgPSBwLklkOyB9IGNhdGNoIHsgY29udGludWU7IH0KICAgICAgICAgICAgZmluYWxseSB7IHRyeSB7IHAuRGlzcG9zZSgpOyB9IGNhdGNoIHsgfSB9CgogICAgICAgICAgICBpZiAocGlkIDw9IDQgfHwgcGlkID09IG15UGlkKSBjb250aW51ZTsKCiAgICAgICAgICAgIC8vIENoZWNrIG1haW4gZXhlIHBhdGgKICAgICAgICAgICAgc3RyaW5nIGV4ZVBhdGggPSBGTE5hdGl2ZS5HZXRQcm9jZXNzSW1hZ2VQYXRoKCh1aW50KXBpZCk7CiAgICAgICAgICAgIGlmICghc3RyaW5nLklzTnVsbE9yRW1wdHkoZXhlUGF0aCkgJiYgSXNQYXRoTWF0Y2goZXhlUGF0aCwgdGFyZ2V0Tm9ybSwgdGFyZ2V0Q2Fub24sIGlzRGlyKSkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgdmFyIGVudHJ5ID0gR2V0T3JDcmVhdGUoZm91bmQsIHBpZCk7CiAgICAgICAgICAgICAgICBlbnRyeS5FeGVQYXRoID0gZXhlUGF0aDsKICAgICAgICAgICAgICAgIGVudHJ5LkFkZExvY2tLaW5kKCLnqIvluo/mnKzkvZMiKTsKICAgICAgICAgICAgICAgIGVudHJ5LkFkZExvY2tlZFBhdGgoZXhlUGF0aCk7CiAgICAgICAgICAgIH0KCiAgICAgICAgICAgIC8vIENoZWNrIGxvYWRlZCBETExzIC8gbW9kdWxlcwogICAgICAgICAgICBJbnRQdHIgaFByb2MgPSBGTE5hdGl2ZS5PcGVuUHJvY2VzcyhGTE5hdGl2ZS5QUk9DRVNTX1FVRVJZX0lORk9STUFUSU9OIHwgRkxOYXRpdmUuUFJPQ0VTU19WTV9SRUFELCBmYWxzZSwgKHVpbnQpcGlkKTsKICAgICAgICAgICAgaWYgKGhQcm9jID09IEludFB0ci5aZXJvKSBjb250aW51ZTsKICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHVpbnQgbmVlZGVkOwogICAgICAgICAgICAgICAgaWYgKCFGTE5hdGl2ZS5FbnVtUHJvY2Vzc01vZHVsZXNFeChoUHJvYywgbW9kQnVmLCAodWludCkobW9kQnVmLkxlbmd0aCAqIEludFB0ci5TaXplKSwgb3V0IG5lZWRlZCwgRkxOYXRpdmUuTElTVF9NT0RVTEVTX0FMTCkpCiAgICAgICAgICAgICAgICAgICAgY29udGludWU7CiAgICAgICAgICAgICAgICBpbnQgbW9kQ291bnQgPSAoaW50KU1hdGguTWluKG1vZEJ1Zi5MZW5ndGgsIG5lZWRlZCAvICh1aW50KUludFB0ci5TaXplKTsKICAgICAgICAgICAgICAgIGZvciAoaW50IG0gPSAwOyBtIDwgbW9kQ291bnQ7IG0rKykKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICBzYi5MZW5ndGggPSAwOwogICAgICAgICAgICAgICAgICAgIHVpbnQgbGVuID0gRkxOYXRpdmUuR2V0TW9kdWxlRmlsZU5hbWVFeFcoaFByb2MsIG1vZEJ1ZlttXSwgc2IsICh1aW50KXNiLkNhcGFjaXR5KTsKICAgICAgICAgICAgICAgICAgICBpZiAobGVuID09IDApIGNvbnRpbnVlOwogICAgICAgICAgICAgICAgICAgIHN0cmluZyBtb2RQYXRoID0gc2IuVG9TdHJpbmcoKTsKICAgICAgICAgICAgICAgICAgICBpZiAoSXNQYXRoTWF0Y2gobW9kUGF0aCwgdGFyZ2V0Tm9ybSwgdGFyZ2V0Q2Fub24sIGlzRGlyKSkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIHZhciBlbnRyeSA9IEdldE9yQ3JlYXRlKGZvdW5kLCBwaWQpOwogICAgICAgICAgICAgICAgICAgICAgICBlbnRyeS5BZGRMb2NrS2luZChtID09IDAgPyAi56iL5bqP5pys5L2TIiA6ICLlt7LliqDovb3mqKHlnZciKTsKICAgICAgICAgICAgICAgICAgICAgICAgZW50cnkuQWRkTG9ja2VkUGF0aChGTE5hdGl2ZS5Ob3JtYWxpemVXaW4zMlBhdGgobW9kUGF0aCkpOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7IH0KICAgICAgICAgICAgZmluYWxseSB7IEZMTmF0aXZlLkNsb3NlSGFuZGxlKGhQcm9jKTsgfQogICAgICAgIH0KICAgIH0KCiAgICBwcml2YXRlIHN0YXRpYyB2b2lkIEVucmljaFByb2Nlc3NJbmZvKEZMTG9ja0VudHJ5IGUsIGludCBjdXJyZW50UGlkLCBEaWN0aW9uYXJ5PHVpbnQsIEtleVZhbHVlUGFpcjxJbnRQdHIsIHN0cmluZz4+IG1haW5XaW5kb3dzKQogICAgewogICAgICAgIGUuSXNDdXJyZW50UHJvY2VzcyA9IChlLlBpZCA9PSBjdXJyZW50UGlkKTsKICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yRW1wdHkoZS5FeGVQYXRoKSkKICAgICAgICAgICAgZS5FeGVQYXRoID0gRkxOYXRpdmUuR2V0UHJvY2Vzc0ltYWdlUGF0aCgodWludCllLlBpZCk7CgogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShlLlByb2Nlc3NOYW1lKSkKICAgICAgICB7CiAgICAgICAgICAgIGlmICghc3RyaW5nLklzTnVsbE9yRW1wdHkoZS5FeGVQYXRoKSkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgdHJ5IHsgZS5Qcm9jZXNzTmFtZSA9IFBhdGguR2V0RmlsZU5hbWUoZS5FeGVQYXRoKTsgfSBjYXRjaCB7IH0KICAgICAgICAgICAgfQogICAgICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yRW1wdHkoZS5Qcm9jZXNzTmFtZSkpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHRyeQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIHVzaW5nICh2YXIgcCA9IFByb2Nlc3MuR2V0UHJvY2Vzc0J5SWQoZS5QaWQpKQogICAgICAgICAgICAgICAgICAgICAgICBlLlByb2Nlc3NOYW1lID0gcC5Qcm9jZXNzTmFtZSArICIuZXhlIjsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIGNhdGNoIHsgZS5Qcm9jZXNzTmFtZSA9ICJQSUQgIiArIGUuUGlkOyB9CiAgICAgICAgICAgIH0KICAgICAgICB9CgogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShlLkZyaWVuZGx5TmFtZSkgJiYgIXN0cmluZy5Jc051bGxPckVtcHR5KGUuRXhlUGF0aCkgJiYgRmlsZS5FeGlzdHMoZS5FeGVQYXRoKSkKICAgICAgICB7CiAgICAgICAgICAgIHRyeQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICB2YXIgdmkgPSBGaWxlVmVyc2lvbkluZm8uR2V0VmVyc2lvbkluZm8oZS5FeGVQYXRoKTsKICAgICAgICAgICAgICAgIGlmICghc3RyaW5nLklzTnVsbE9yV2hpdGVTcGFjZSh2aS5GaWxlRGVzY3JpcHRpb24pKQogICAgICAgICAgICAgICAgICAgIGUuRnJpZW5kbHlOYW1lID0gdmkuRmlsZURlc2NyaXB0aW9uLlRyaW0oKTsKICAgICAgICAgICAgICAgIGVsc2UgaWYgKCFzdHJpbmcuSXNOdWxsT3JXaGl0ZVNwYWNlKHZpLlByb2R1Y3ROYW1lKSkKICAgICAgICAgICAgICAgICAgICBlLkZyaWVuZGx5TmFtZSA9IHZpLlByb2R1Y3ROYW1lLlRyaW0oKTsKICAgICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7IH0KICAgICAgICB9CgogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShlLkNvbW1hbmRMaW5lKSkKICAgICAgICAgICAgZS5Db21tYW5kTGluZSA9IEZMTmF0aXZlLkdldFByb2Nlc3NDb21tYW5kTGluZSgodWludCllLlBpZCk7CgogICAgICAgIEtleVZhbHVlUGFpcjxJbnRQdHIsIHN0cmluZz4gd2luSW5mbzsKICAgICAgICBpZiAobWFpbldpbmRvd3MuVHJ5R2V0VmFsdWUoKHVpbnQpZS5QaWQsIG91dCB3aW5JbmZvKSkKICAgICAgICB7CiAgICAgICAgICAgIGUuTWFpbkh3bmQgPSB3aW5JbmZvLktleS5Ub0ludDY0KCk7CiAgICAgICAgICAgIGUuV2luZG93VGl0bGUgPSB3aW5JbmZvLlZhbHVlOwogICAgICAgIH0KCiAgICAgICAgc3RyaW5nIGJhc2VOYW1lID0gIiI7CiAgICAgICAgdHJ5IHsgYmFzZU5hbWUgPSBQYXRoLkdldEZpbGVOYW1lV2l0aG91dEV4dGVuc2lvbihlLlByb2Nlc3NOYW1lKTsgfSBjYXRjaCB7IH0KICAgICAgICBlLklzRXhwbG9yZXIgPSBzdHJpbmcuRXF1YWxzKGJhc2VOYW1lLCAiZXhwbG9yZXIiLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKTsKICAgICAgICBlLklzU3lzdGVtT3JDcml0aWNhbCA9ICFlLklzRXhwbG9yZXIgJiYgKGUuUGlkIDw9IDQgfHwgQ3JpdGljYWxQcm9jZXNzTmFtZXMuQ29udGFpbnMoYmFzZU5hbWUpKTsKICAgIH0KCiAgICAvLyAtLS0tLS0tLS0tIFJlbW90ZSBIYW5kbGUgVW5sb2NrICh3aXRob3V0IHRlcm1pbmF0aW5nIHRoZSBwcm9jZXNzKSAtLS0tLS0tLS0tCiAgICBwdWJsaWMgc3RhdGljIEZMVW5sb2NrUmVwb3J0IFVubG9ja0hhbmRsZXMoc3RyaW5nIHJhd1RhcmdldFBhdGgsIElFbnVtZXJhYmxlPEZMTG9ja0VudHJ5PiBlbnRyaWVzKQogICAgewogICAgICAgIHZhciByZXBvcnQgPSBuZXcgRkxVbmxvY2tSZXBvcnQoKTsKICAgICAgICBpZiAoRkxOYXRpdmUuSXNBZG1pbmlzdHJhdG9yKCkpIEZMTmF0aXZlLlRyeUVuYWJsZURlYnVnUHJpdmlsZWdlKCk7CgogICAgICAgIHN0cmluZyBub3JtID0gRkxOYXRpdmUuTm9ybWFsaXplV2luMzJQYXRoKHJhd1RhcmdldFBhdGgpOwogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShub3JtKSkKICAgICAgICB7CiAgICAgICAgICAgIHJlcG9ydC5NZXNzYWdlID0gIuebruagh+i3r+W+hOaXoOaViOOAgiI7CiAgICAgICAgICAgIHJldHVybiByZXBvcnQ7CiAgICAgICAgfQogICAgICAgIGJvb2wgaXNEaXIgPSBEaXJlY3RvcnkuRXhpc3RzKG5vcm0pOwogICAgICAgIHN0cmluZyBjYW5vbiA9IChpc0RpciB8fCBGaWxlLkV4aXN0cyhub3JtKSkgPyBGTE5hdGl2ZS5SZXNvbHZlQ2Fub25pY2FsUGF0aChub3JtKSA6IG5vcm07CgogICAgICAgIEludFB0ciBjdXJQcm9jID0gRkxOYXRpdmUuR2V0Q3VycmVudFByb2Nlc3MoKTsKICAgICAgICB1c2luZyAodmFyIHF1ZXJpZXIgPSBuZXcgRkxOYXRpdmUuU2FmZUhhbmRsZVBhdGhRdWVyaWVyKCkpCiAgICAgICAgewogICAgICAgICAgICBmb3JlYWNoICh2YXIgZW50cnkgaW4gZW50cmllcykKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaWYgKGVudHJ5ID09IG51bGwgfHwgZW50cnkuUGlkIDw9IDQgfHwgZW50cnkuSGFuZGxlcyA9PSBudWxsIHx8IGVudHJ5LkhhbmRsZXMuQ291bnQgPT0gMCkKICAgICAgICAgICAgICAgICAgICBjb250aW51ZTsKCiAgICAgICAgICAgICAgICBJbnRQdHIgaFByb2MgPSBGTE5hdGl2ZS5PcGVuUHJvY2VzcyhGTE5hdGl2ZS5QUk9DRVNTX0RVUF9IQU5ETEUsIGZhbHNlLCAodWludCllbnRyeS5QaWQpOwogICAgICAgICAgICAgICAgaWYgKGhQcm9jID09IEludFB0ci5aZXJvKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIHJlcG9ydC5BY2Nlc3NEZW5pZWRQaWRzLkFkZChlbnRyeS5QaWQpOwogICAgICAgICAgICAgICAgICAgIGNvbnRpbnVlOwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgZm9yIChpbnQgaSA9IDA7IGkgPCBlbnRyeS5IYW5kbGVzLkNvdW50OyBpKyspCiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICBJbnRQdHIgc3JjSGFuZGxlID0gbmV3IEludFB0cihlbnRyeS5IYW5kbGVzW2ldLkhhbmRsZVZhbHVlKTsKCiAgICAgICAgICAgICAgICAgICAgICAgIC8vIFN0ZXAgMTogVmVyaWZ5IGhhbmRsZSBzdGlsbCBwb2ludHMgdG8gdGFyZ2V0IHBhdGggKHByZXZlbnRzIFRPQ1RPVSBoYW5kbGUtcmV1c2UgYnVnKQogICAgICAgICAgICAgICAgICAgICAgICBJbnRQdHIgdmVyaWZ5RHVwOwogICAgICAgICAgICAgICAgICAgICAgICBib29sIGR1cE9rID0gRkxOYXRpdmUuRHVwbGljYXRlSGFuZGxlKGhQcm9jLCBzcmNIYW5kbGUsIGN1clByb2MsIG91dCB2ZXJpZnlEdXAsIDAsIGZhbHNlLCBGTE5hdGl2ZS5EVVBMSUNBVEVfU0FNRV9BQ0NFU1MpOwogICAgICAgICAgICAgICAgICAgICAgICBpZiAoIWR1cE9rKQogICAgICAgICAgICAgICAgICAgICAgICAgICAgZHVwT2sgPSBGTE5hdGl2ZS5EdXBsaWNhdGVIYW5kbGUoaFByb2MsIHNyY0hhbmRsZSwgY3VyUHJvYywgb3V0IHZlcmlmeUR1cCwgMCwgZmFsc2UsIDApOwogICAgICAgICAgICAgICAgICAgICAgICBpZiAoIWR1cE9rIHx8IHZlcmlmeUR1cCA9PSBJbnRQdHIuWmVybykKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGNvbnRpbnVlOyAvLyBBbHJlYWR5IGNsb3NlZCBieSB0YXJnZXQgcHJvY2VzcwoKICAgICAgICAgICAgICAgICAgICAgICAgYm9vbCBzdGlsbE1hdGNoZXMgPSBmYWxzZTsKICAgICAgICAgICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHN0cmluZyBjdXJQYXRoID0gcXVlcmllci5RdWVyeURpc2tQYXRoKHZlcmlmeUR1cCwgMjUpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgaWYgKGN1clBhdGggIT0gbnVsbCAmJiBJc1BhdGhNYXRjaChjdXJQYXRoLCBub3JtLCBjYW5vbiwgaXNEaXIpKQogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHN0aWxsTWF0Y2hlcyA9IHRydWU7CiAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgZmluYWxseQogICAgICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBGTE5hdGl2ZS5DbG9zZUhhbmRsZSh2ZXJpZnlEdXApOwogICAgICAgICAgICAgICAgICAgICAgICB9CgogICAgICAgICAgICAgICAgICAgICAgICBpZiAoIXN0aWxsTWF0Y2hlcykgY29udGludWU7CgogICAgICAgICAgICAgICAgICAgICAgICAvLyBTdGVwIDI6IENsb3NlIHRoZSBoYW5kbGUgaW5zaWRlIHRoZSByZW1vdGUgcHJvY2VzcyB3aXRob3V0IHRlcm1pbmF0aW5nIGl0CiAgICAgICAgICAgICAgICAgICAgICAgIEludFB0ciBjbG9zZWREdXA7CiAgICAgICAgICAgICAgICAgICAgICAgIGJvb2wgY2xvc2VkID0gRkxOYXRpdmUuRHVwbGljYXRlSGFuZGxlKGhQcm9jLCBzcmNIYW5kbGUsIGN1clByb2MsIG91dCBjbG9zZWREdXAsIDAsIGZhbHNlLCBGTE5hdGl2ZS5EVVBMSUNBVEVfQ0xPU0VfU09VUkNFKTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKGNsb3NlZCkKICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgaWYgKGNsb3NlZER1cCAhPSBJbnRQdHIuWmVybykgRkxOYXRpdmUuQ2xvc2VIYW5kbGUoY2xvc2VkRHVwKTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHJlcG9ydC5DbG9zZWRDb3VudCsrOwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgICAgIGVsc2UKICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgcmVwb3J0LkZhaWxlZENvdW50Kys7CiAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBmaW5hbGx5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgRkxOYXRpdmUuQ2xvc2VIYW5kbGUoaFByb2MpOwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgfQogICAgICAgIHJldHVybiByZXBvcnQ7CiAgICB9CgogICAgcHVibGljIHN0YXRpYyBGTFVubG9ja1JlcG9ydCBVbmxvY2tIYW5kbGVzQnlQaWRzKHN0cmluZyByYXdUYXJnZXRQYXRoLCBJRW51bWVyYWJsZTxpbnQ+IHBpZHMpCiAgICB7CiAgICAgICAgdmFyIHBpZFNldCA9IG5ldyBIYXNoU2V0PGludD4ocGlkcyk7CiAgICAgICAgRkxTY2FuUmVzdWx0IHNjYW4gPSBTY2FuKHJhd1RhcmdldFBhdGgpOwogICAgICAgIHZhciB0YXJnZXRzID0gbmV3IExpc3Q8RkxMb2NrRW50cnk+KCk7CiAgICAgICAgZm9yIChpbnQgaSA9IDA7IGkgPCBzY2FuLkVudHJpZXMuQ291bnQ7IGkrKykKICAgICAgICB7CiAgICAgICAgICAgIGlmIChwaWRTZXQuQ291bnQgPT0gMCB8fCBwaWRTZXQuQ29udGFpbnMoc2Nhbi5FbnRyaWVzW2ldLlBpZCkpCiAgICAgICAgICAgICAgICB0YXJnZXRzLkFkZChzY2FuLkVudHJpZXNbaV0pOwogICAgICAgIH0KICAgICAgICByZXR1cm4gVW5sb2NrSGFuZGxlcyhyYXdUYXJnZXRQYXRoLCB0YXJnZXRzKTsKICAgIH0KCiAgICAvLyAtLS0tLS0tLS0tIExpZ2h0d2VpZ2h0IFRTVi9LViBzZXJpYWxpemF0aW9uIGZvciBFbGV2YXRlZCBIZWxwZXIgLS0tLS0tLS0tLQogICAgcHVibGljIHN0YXRpYyBzdHJpbmcgU2VyaWFsaXplUmVzdWx0KEZMU2NhblJlc3VsdCByKQogICAgewogICAgICAgIHZhciBzYiA9IG5ldyBTdHJpbmdCdWlsZGVyKCk7CiAgICAgICAgc2IuQXBwZW5kTGluZSgiTUVUQVx0IiArIEVzYyhyLlRhcmdldFBhdGgpICsgIlx0IiArIEVzYyhyLkNhbm9uaWNhbFBhdGgpICsgIlx0IiArCiAgICAgICAgICAgIChyLklzRGlyZWN0b3J5ID8gIjEiIDogIjAiKSArICJcdCIgKyAoci5FeGlzdHMgPyAiMSIgOiAiMCIpICsgIlx0IiArCiAgICAgICAgICAgIChyLklzRWxldmF0ZWQgPyAiMSIgOiAiMCIpICsgIlx0IiArIHIuRWxhcHNlZE1zICsgIlx0IiArCiAgICAgICAgICAgIHIuVG90YWxQcm9jZXNzZXNTY2FubmVkICsgIlx0IiArIHIuU2tpcHBlZFByb2Nlc3NlcyArICJcdCIgKyBFc2Moci5FcnJvck1lc3NhZ2UpKTsKICAgICAgICBmb3IgKGludCBpID0gMDsgaSA8IHIuRW50cmllcy5Db3VudDsgaSsrKQogICAgICAgIHsKICAgICAgICAgICAgdmFyIGUgPSByLkVudHJpZXNbaV07CiAgICAgICAgICAgIHNiLkFwcGVuZExpbmUoIlBST0NcdCIgKyBlLlBpZCArICJcdCIgKyBFc2MoZS5Qcm9jZXNzTmFtZSkgKyAiXHQiICsgRXNjKGUuRnJpZW5kbHlOYW1lKSArICJcdCIgKwogICAgICAgICAgICAgICAgRXNjKGUuRXhlUGF0aCkgKyAiXHQiICsgRXNjKGUuQ29tbWFuZExpbmUpICsgIlx0IiArIEVzYyhlLldpbmRvd1RpdGxlKSArICJcdCIgKwogICAgICAgICAgICAgICAgZS5NYWluSHduZCArICJcdCIgKyAoZS5Jc0V4cGxvcmVyID8gIjEiIDogIjAiKSArICJcdCIgKyAoZS5Jc1N5c3RlbU9yQ3JpdGljYWwgPyAiMSIgOiAiMCIpKTsKICAgICAgICAgICAgZm9yIChpbnQgayA9IDA7IGsgPCBlLkxvY2tLaW5kcy5Db3VudDsgaysrKQogICAgICAgICAgICAgICAgc2IuQXBwZW5kTGluZSgiS0lORFx0IiArIEVzYyhlLkxvY2tLaW5kc1trXSkpOwogICAgICAgICAgICBmb3IgKGludCBwID0gMDsgcCA8IGUuTG9ja2VkUGF0aHMuQ291bnQ7IHArKykKICAgICAgICAgICAgICAgIHNiLkFwcGVuZExpbmUoIlBBVEhcdCIgKyBFc2MoZS5Mb2NrZWRQYXRoc1twXSkpOwogICAgICAgICAgICBmb3IgKGludCBoID0gMDsgaCA8IGUuSGFuZGxlcy5Db3VudDsgaCsrKQogICAgICAgICAgICAgICAgc2IuQXBwZW5kTGluZSgiSEFORExFXHQiICsgZS5IYW5kbGVzW2hdLkhhbmRsZVZhbHVlICsgIlx0IiArIChlLkhhbmRsZXNbaF0uSXNEaXJlY3RvcnkgPyAiMSIgOiAiMCIpICsgIlx0IiArIEVzYyhlLkhhbmRsZXNbaF0uUGF0aCkpOwogICAgICAgIH0KICAgICAgICByZXR1cm4gc2IuVG9TdHJpbmcoKTsKICAgIH0KCiAgICBwdWJsaWMgc3RhdGljIEZMU2NhblJlc3VsdCBEZXNlcmlhbGl6ZVJlc3VsdChzdHJpbmcgdGV4dCkKICAgIHsKICAgICAgICB2YXIgcmVzID0gbmV3IEZMU2NhblJlc3VsdCgpOwogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eSh0ZXh0KSkgcmV0dXJuIHJlczsKICAgICAgICBGTExvY2tFbnRyeSBjdXIgPSBudWxsOwogICAgICAgIHN0cmluZ1tdIGxpbmVzID0gdGV4dC5TcGxpdChuZXdbXSB7ICJcclxuIiwgIlxuIiB9LCBTdHJpbmdTcGxpdE9wdGlvbnMuUmVtb3ZlRW1wdHlFbnRyaWVzKTsKICAgICAgICBmb3IgKGludCBpID0gMDsgaSA8IGxpbmVzLkxlbmd0aDsgaSsrKQogICAgICAgIHsKICAgICAgICAgICAgc3RyaW5nW10gcGFydHMgPSBsaW5lc1tpXS5TcGxpdCgnXHQnKTsKICAgICAgICAgICAgaWYgKHBhcnRzLkxlbmd0aCA9PSAwKSBjb250aW51ZTsKICAgICAgICAgICAgaWYgKHBhcnRzWzBdID09ICJNRVRBIiAmJiBwYXJ0cy5MZW5ndGggPj0gMTApCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHJlcy5UYXJnZXRQYXRoID0gVW5lc2MocGFydHNbMV0pOwogICAgICAgICAgICAgICAgcmVzLkNhbm9uaWNhbFBhdGggPSBVbmVzYyhwYXJ0c1syXSk7CiAgICAgICAgICAgICAgICByZXMuSXNEaXJlY3RvcnkgPSBwYXJ0c1szXSA9PSAiMSI7CiAgICAgICAgICAgICAgICByZXMuRXhpc3RzID0gcGFydHNbNF0gPT0gIjEiOwogICAgICAgICAgICAgICAgcmVzLklzRWxldmF0ZWQgPSBwYXJ0c1s1XSA9PSAiMSI7CiAgICAgICAgICAgICAgICBsb25nLlRyeVBhcnNlKHBhcnRzWzZdLCBvdXQgcmVzLkVsYXBzZWRNcyk7CiAgICAgICAgICAgICAgICBpbnQuVHJ5UGFyc2UocGFydHNbN10sIG91dCByZXMuVG90YWxQcm9jZXNzZXNTY2FubmVkKTsKICAgICAgICAgICAgICAgIGludC5UcnlQYXJzZShwYXJ0c1s4XSwgb3V0IHJlcy5Ta2lwcGVkUHJvY2Vzc2VzKTsKICAgICAgICAgICAgICAgIHJlcy5FcnJvck1lc3NhZ2UgPSBVbmVzYyhwYXJ0c1s5XSk7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgZWxzZSBpZiAocGFydHNbMF0gPT0gIlBST0MiICYmIHBhcnRzLkxlbmd0aCA+PSAxMCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgY3VyID0gbmV3IEZMTG9ja0VudHJ5KCk7CiAgICAgICAgICAgICAgICBpbnQuVHJ5UGFyc2UocGFydHNbMV0sIG91dCBjdXIuUGlkKTsKICAgICAgICAgICAgICAgIGN1ci5Qcm9jZXNzTmFtZSA9IFVuZXNjKHBhcnRzWzJdKTsKICAgICAgICAgICAgICAgIGN1ci5GcmllbmRseU5hbWUgPSBVbmVzYyhwYXJ0c1szXSk7CiAgICAgICAgICAgICAgICBjdXIuRXhlUGF0aCA9IFVuZXNjKHBhcnRzWzRdKTsKICAgICAgICAgICAgICAgIGN1ci5Db21tYW5kTGluZSA9IFVuZXNjKHBhcnRzWzVdKTsKICAgICAgICAgICAgICAgIGN1ci5XaW5kb3dUaXRsZSA9IFVuZXNjKHBhcnRzWzZdKTsKICAgICAgICAgICAgICAgIGxvbmcuVHJ5UGFyc2UocGFydHNbN10sIG91dCBjdXIuTWFpbkh3bmQpOwogICAgICAgICAgICAgICAgY3VyLklzRXhwbG9yZXIgPSBwYXJ0c1s4XSA9PSAiMSI7CiAgICAgICAgICAgICAgICBjdXIuSXNTeXN0ZW1PckNyaXRpY2FsID0gcGFydHNbOV0gPT0gIjEiOwogICAgICAgICAgICAgICAgcmVzLkVudHJpZXMuQWRkKGN1cik7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgZWxzZSBpZiAocGFydHNbMF0gPT0gIktJTkQiICYmIHBhcnRzLkxlbmd0aCA+PSAyICYmIGN1ciAhPSBudWxsKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBjdXIuQWRkTG9ja0tpbmQoVW5lc2MocGFydHNbMV0pKTsKICAgICAgICAgICAgfQogICAgICAgICAgICBlbHNlIGlmIChwYXJ0c1swXSA9PSAiUEFUSCIgJiYgcGFydHMuTGVuZ3RoID49IDIgJiYgY3VyICE9IG51bGwpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGN1ci5BZGRMb2NrZWRQYXRoKFVuZXNjKHBhcnRzWzFdKSk7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgZWxzZSBpZiAocGFydHNbMF0gPT0gIkhBTkRMRSIgJiYgcGFydHMuTGVuZ3RoID49IDQgJiYgY3VyICE9IG51bGwpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGxvbmcgaHY7CiAgICAgICAgICAgICAgICBpZiAobG9uZy5UcnlQYXJzZShwYXJ0c1sxXSwgb3V0IGh2KSkKICAgICAgICAgICAgICAgICAgICBjdXIuQWRkSGFuZGxlKGh2LCBVbmVzYyhwYXJ0c1szXSksIHBhcnRzWzJdID09ICIxIik7CiAgICAgICAgICAgIH0KICAgICAgICB9CiAgICAgICAgcmV0dXJuIHJlczsKICAgIH0KCiAgICBwcml2YXRlIHN0YXRpYyBzdHJpbmcgRXNjKHN0cmluZyBzKQogICAgewogICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShzKSkgcmV0dXJuICIiOwogICAgICAgIHJldHVybiBzLlJlcGxhY2UoIlxcIiwgIlxcXFwiKS5SZXBsYWNlKCJcdCIsICJcXHQiKS5SZXBsYWNlKCJcciIsICJcXHIiKS5SZXBsYWNlKCJcbiIsICJcXG4iKTsKICAgIH0KCiAgICBwcml2YXRlIHN0YXRpYyBzdHJpbmcgVW5lc2Moc3RyaW5nIHMpCiAgICB7CiAgICAgICAgaWYgKHN0cmluZy5Jc051bGxPckVtcHR5KHMpKSByZXR1cm4gIiI7CiAgICAgICAgdmFyIHNiID0gbmV3IFN0cmluZ0J1aWxkZXIocy5MZW5ndGgpOwogICAgICAgIGZvciAoaW50IGkgPSAwOyBpIDwgcy5MZW5ndGg7IGkrKykKICAgICAgICB7CiAgICAgICAgICAgIGlmIChzW2ldID09ICdcXCcgJiYgaSArIDEgPCBzLkxlbmd0aCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgY2hhciBuID0gc1srK2ldOwogICAgICAgICAgICAgICAgaWYgKG4gPT0gJ3QnKSBzYi5BcHBlbmQoJ1x0Jyk7CiAgICAgICAgICAgICAgICBlbHNlIGlmIChuID09ICdyJykgc2IuQXBwZW5kKCdccicpOwogICAgICAgICAgICAgICAgZWxzZSBpZiAobiA9PSAnbicpIHNiLkFwcGVuZCgnXG4nKTsKICAgICAgICAgICAgICAgIGVsc2Ugc2IuQXBwZW5kKG4pOwogICAgICAgICAgICB9CiAgICAgICAgICAgIGVsc2Ugc2IuQXBwZW5kKHNbaV0pOwogICAgICAgIH0KICAgICAgICByZXR1cm4gc2IuVG9TdHJpbmcoKTsKICAgIH0KfQpwdWJsaWMgc3RhdGljIGNsYXNzIEZMRWxldmF0ZWRQcm9ncmFtCnsKICAgIHB1YmxpYyBzdGF0aWMgaW50IE1haW4oc3RyaW5nW10gYXJncykKICAgIHsKICAgICAgICBzdHJpbmcgbW9kZSA9ICJzY2FuIjsKICAgICAgICBzdHJpbmcgdGFyZ2V0ID0gbnVsbDsKICAgICAgICBzdHJpbmcgb3V0RmlsZSA9IG51bGw7CiAgICAgICAgc3RyaW5nIHBpZHNSYXcgPSAiIjsKICAgICAgICBmb3IgKGludCBpID0gMDsgaSA8IGFyZ3MuTGVuZ3RoOyBpKyspCiAgICAgICAgewogICAgICAgICAgICBpZiAoYXJnc1tpXSA9PSAiLS1zY2FuIiAmJiBpICsgMSA8IGFyZ3MuTGVuZ3RoKSB7IG1vZGUgPSAic2NhbiI7IHRhcmdldCA9IGFyZ3NbKytpXTsgfQogICAgICAgICAgICBlbHNlIGlmIChhcmdzW2ldID09ICItLXVubG9jayIgJiYgaSArIDEgPCBhcmdzLkxlbmd0aCkgeyBtb2RlID0gInVubG9jayI7IHRhcmdldCA9IGFyZ3NbKytpXTsgfQogICAgICAgICAgICBlbHNlIGlmIChhcmdzW2ldID09ICItLXBpZHMiICYmIGkgKyAxIDwgYXJncy5MZW5ndGgpIHBpZHNSYXcgPSBhcmdzWysraV07CiAgICAgICAgICAgIGVsc2UgaWYgKGFyZ3NbaV0gPT0gIi0tb3V0IiAmJiBpICsgMSA8IGFyZ3MuTGVuZ3RoKSBvdXRGaWxlID0gYXJnc1srK2ldOwogICAgICAgIH0KICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yRW1wdHkodGFyZ2V0KSB8fCBzdHJpbmcuSXNOdWxsT3JFbXB0eShvdXRGaWxlKSkKICAgICAgICAgICAgcmV0dXJuIDI7CiAgICAgICAgaWYgKG1vZGUgPT0gInVubG9jayIpCiAgICAgICAgewogICAgICAgICAgICB2YXIgcGlkcyA9IG5ldyBMaXN0PGludD4oKTsKICAgICAgICAgICAgc3RyaW5nW10gcGFydHMgPSBwaWRzUmF3LlNwbGl0KG5ld1tdIHsgJywnIH0sIFN0cmluZ1NwbGl0T3B0aW9ucy5SZW1vdmVFbXB0eUVudHJpZXMpOwogICAgICAgICAgICBmb3IgKGludCBpID0gMDsgaSA8IHBhcnRzLkxlbmd0aDsgaSsrKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpbnQgcGlkOwogICAgICAgICAgICAgICAgaWYgKGludC5UcnlQYXJzZShwYXJ0c1tpXS5UcmltKCksIG91dCBwaWQpKSBwaWRzLkFkZChwaWQpOwogICAgICAgICAgICB9CiAgICAgICAgICAgIEZMVW5sb2NrUmVwb3J0IHJlcCA9IEZMU2Nhbm5lci5VbmxvY2tIYW5kbGVzQnlQaWRzKHRhcmdldCwgcGlkcyk7CiAgICAgICAgICAgIEZpbGUuV3JpdGVBbGxUZXh0KG91dEZpbGUsIHJlcC5DbG9zZWRDb3VudCArICJcdCIgKyByZXAuRmFpbGVkQ291bnQsIEVuY29kaW5nLlVURjgpOwogICAgICAgICAgICByZXR1cm4gMDsKICAgICAgICB9CiAgICAgICAgRkxTY2FuUmVzdWx0IHJlcyA9IEZMU2Nhbm5lci5TY2FuKHRhcmdldCk7CiAgICAgICAgc3RyaW5nIHBheWxvYWQgPSBGTFNjYW5uZXIuU2VyaWFsaXplUmVzdWx0KHJlcyk7CiAgICAgICAgRmlsZS5Xcml0ZUFsbFRleHQob3V0RmlsZSwgcGF5bG9hZCwgRW5jb2RpbmcuVVRGOCk7CiAgICAgICAgcmV0dXJuIDA7CiAgICB9Cn0K";
    private static readonly object CompileLock = new object();

    private static string HelperDir
    {
        get
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FileLockFinder");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string EnsureHelperExe(out string error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(HelperSourceBase64))
        {
            error = "未内置管理员扫描器源码，请运行 build.py 重新构建。";
            return null;
        }

        byte[] srcBytes = Convert.FromBase64String(HelperSourceBase64);
        string hash;
        using (var sha = SHA256.Create())
        {
            byte[] h = sha.ComputeHash(srcBytes);
            var sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) sb.Append(h[i].ToString("x2"));
            hash = sb.ToString();
        }

        string exePath = Path.Combine(HelperDir, "flf_helper_" + hash + ".exe");
        if (File.Exists(exePath)) return exePath;

        lock (CompileLock)
        {
            if (File.Exists(exePath)) return exePath;

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string csc = Path.Combine(winDir, @"Microsoft.NET\Framework64\v4.0.30319\csc.exe");
            if (!File.Exists(csc))
                csc = Path.Combine(winDir, @"Microsoft.NET\Framework\v4.0.30319\csc.exe");
            if (!File.Exists(csc))
            {
                error = "未找到系统内置编译器：" + csc;
                return null;
            }

            string nonce = Guid.NewGuid().ToString("N");
            string srcPath = Path.Combine(HelperDir, "flf_tmp_" + nonce + ".cs");
            string tmpExe = Path.Combine(HelperDir, "flf_tmp_" + nonce + ".exe");
            File.WriteAllBytes(srcPath, srcBytes);
            try
            {
                var stderrSb = new StringBuilder();
                var psi = new ProcessStartInfo(csc)
                {
                    Arguments = "/nologo /optimize+ /platform:anycpu /target:winexe /out:" + FLNative.QuoteArg(tmpExe) + " " + FLNative.QuoteArg(srcPath),
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null)
                    {
                        error = "未能启动系统编译器 csc.exe。";
                        return null;
                    }
                    p.ErrorDataReceived += (s, ev) => { if (ev.Data != null) stderrSb.AppendLine(ev.Data); };
                    p.BeginErrorReadLine();
                    string stdout = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(20000))
                    {
                        try { p.Kill(); } catch { }
                        error = "编译管理员扫描组件超时。";
                        return null;
                    }
                    p.WaitForExit();
                    if (p.ExitCode != 0 || !File.Exists(tmpExe))
                    {
                        error = "编译管理员扫描组件失败：" + (stdout + " " + stderrSb.ToString()).Trim();
                        return null;
                    }
                }

                try
                {
                    if (!File.Exists(exePath)) File.Move(tmpExe, exePath);
                }
                catch
                {
                    if (!File.Exists(exePath)) throw;
                }

                CleanupOldHelpers(exePath);
                return exePath;
            }
            finally
            {
                try { if (File.Exists(srcPath)) File.Delete(srcPath); } catch { }
                try { if (File.Exists(tmpExe)) File.Delete(tmpExe); } catch { }
            }
        }
    }

    private static void CleanupOldHelpers(string keepExePath)
    {
        try
        {
            string[] files = Directory.GetFiles(HelperDir, "flf_helper_*.exe");
            for (int i = 0; i < files.Length; i++)
            {
                if (!string.Equals(files[i], keepExePath, StringComparison.OrdinalIgnoreCase))
                {
                    try { File.Delete(files[i]); } catch { }
                }
            }
        }
        catch { }
    }

    public static FLScanResult RunElevatedScan(string targetPath, out bool cancelled, out string error)
    {
        cancelled = false;
        error = null;
        string helper = EnsureHelperExe(out error);
        if (helper == null) return null;

        string normTarget = FLNative.NormalizeWin32Path(targetPath);
        string outFile = Path.Combine(Path.GetTempPath(), "flf_scan_" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var psi = new ProcessStartInfo(helper)
            {
                Arguments = "--scan " + FLNative.QuoteArg(normTarget) + " --out " + FLNative.QuoteArg(outFile),
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (var p = Process.Start(psi))
            {
                if (p == null)
                {
                    error = "未能启动管理员扫描进程。";
                    return null;
                }
                if (!p.WaitForExit(30000))
                {
                    try { p.Kill(); } catch { }
                    error = "管理员扫描超时。";
                    return null;
                }
            }
            if (!File.Exists(outFile))
            {
                error = "未收到管理员扫描结果（参数解析或权限异常）。";
                return null;
            }
            string raw = File.ReadAllText(outFile, Encoding.UTF8);
            return FLScanner.DeserializeResult(raw);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            cancelled = true;
            return null;
        }
        catch (Exception ex)
        {
            error = "管理员扫描出错：" + ex.Message;
            return null;
        }
        finally
        {
            try { if (File.Exists(outFile)) File.Delete(outFile); } catch { }
        }
    }

    public static FLUnlockReport RunElevatedUnlock(string targetPath, IEnumerable<int> pids, out bool cancelled, out string error)
    {
        cancelled = false;
        error = null;
        string helper = EnsureHelperExe(out error);
        if (helper == null) return null;

        string normTarget = FLNative.NormalizeWin32Path(targetPath);
        var pidList = new List<string>();
        foreach (int pid in pids) pidList.Add(pid.ToString());
        string pidArg = string.Join(",", pidList.ToArray());

        string outFile = Path.Combine(Path.GetTempPath(), "flf_unlock_" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var psi = new ProcessStartInfo(helper)
            {
                Arguments = "--unlock " + FLNative.QuoteArg(normTarget) + " --pids " + FLNative.QuoteArg(pidArg) + " --out " + FLNative.QuoteArg(outFile),
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (var p = Process.Start(psi))
            {
                if (p == null)
                {
                    error = "未能启动管理员解锁进程。";
                    return null;
                }
                if (!p.WaitForExit(30000))
                {
                    try { p.Kill(); } catch { }
                    error = "管理员解除占用超时。";
                    return null;
                }
            }
            if (!File.Exists(outFile))
            {
                error = "未收到管理员解除占用结果。";
                return null;
            }
            var rep = new FLUnlockReport();
            string[] parts = File.ReadAllText(outFile, Encoding.UTF8).Trim().Split('\t');
            if (parts.Length >= 2)
            {
                int.TryParse(parts[0], out rep.ClosedCount);
                int.TryParse(parts[1], out rep.FailedCount);
            }
            return rep;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            cancelled = true;
            return null;
        }
        catch (Exception ex)
        {
            error = "管理员解除占用出错：" + ex.Message;
            return null;
        }
        finally
        {
            try { if (File.Exists(outFile)) File.Delete(outFile); } catch { }
        }
    }

    public static bool TryKillProcesses(IEnumerable<int> pids, out List<int> accessDeniedPids, out string error)
    {
        accessDeniedPids = new List<int>();
        error = null;
        var errs = new List<string>();
        foreach (int pid in pids)
        {
            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    if (!p.HasExited)
                    {
                        p.Kill();
                        p.WaitForExit(3000);
                    }
                }
            }
            catch (ArgumentException) { }
            catch (Win32Exception ex)
            {
                if (ex.NativeErrorCode == 5)
                    accessDeniedPids.Add(pid);
                else
                    errs.Add("PID " + pid + ": " + ex.Message);
            }
            catch (UnauthorizedAccessException)
            {
                accessDeniedPids.Add(pid);
            }
            catch (Exception ex)
            {
                errs.Add("PID " + pid + ": " + ex.Message);
            }
        }
        if (errs.Count > 0) error = string.Join("\n", errs);
        return accessDeniedPids.Count == 0 && errs.Count == 0;
    }

    public static bool KillProcessesElevated(IEnumerable<int> pids, out bool cancelled, out string error)
    {
        cancelled = false;
        error = null;
        var args = new StringBuilder();
        int count = 0;
        foreach (int pid in pids)
        {
            if (pid <= 4) continue;
            args.Append("/F /PID ").Append(pid).Append(' ');
            count++;
        }
        if (count == 0) return true;

        try
        {
            var psi = new ProcessStartInfo("taskkill.exe", args.ToString().Trim())
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (var p = Process.Start(psi))
            {
                if (p != null) p.WaitForExit(10000);
            }
            return true;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            cancelled = true;
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static void RestartExplorer()
    {
        try
        {
            foreach (var p in Process.GetProcessesByName("explorer"))
            {
                using (p)
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                }
            }
        }
        catch { }

        // Wait briefly: Windows Shell AutoRestartShell often relaunches explorer.exe automatically
        System.Threading.Thread.Sleep(500);
        try
        {
            var running = Process.GetProcessesByName("explorer");
            bool alreadyUp = running != null && running.Length > 0;
            if (running != null)
            {
                for (int i = 0; i < running.Length; i++) running[i].Dispose();
            }
            if (!alreadyUp)
                Process.Start(new ProcessStartInfo("explorer.exe") { UseShellExecute = true });
        }
        catch { }
    }
}

// ==================== src/ExplorerHelper.cs ====================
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

// ==================== src/Theme.cs ====================
public class FLTheme
{
    public bool IsDark;
    public int CaptionColorRef;
    public SolidColorBrush Bg;
    public SolidColorBrush HeaderBg;
    public SolidColorBrush FooterBg;
    public SolidColorBrush Surface;
    public SolidColorBrush SurfaceHover;
    public SolidColorBrush InputBg;
    public SolidColorBrush Border;
    public SolidColorBrush BorderStrong;
    public SolidColorBrush Text;
    public SolidColorBrush TextMuted;
    public SolidColorBrush TextSubtle;
    public SolidColorBrush Accent;
    public SolidColorBrush AccentHover;
    public SolidColorBrush AccentBar;
    public SolidColorBrush AccentSoft;
    public SolidColorBrush AccentText;
    public SolidColorBrush Danger;
    public SolidColorBrush DangerHover;
    public SolidColorBrush DangerSoft;
    public SolidColorBrush Warning;
    public SolidColorBrush WarningSoft;
    public SolidColorBrush Success;
    public SolidColorBrush SuccessHover;
    public SolidColorBrush SuccessSoft;
    public SolidColorBrush ScrollThumb;
    public SolidColorBrush ScrollThumbHover;

    public static readonly FontFamily UiFont = new FontFamily("Segoe UI Variable Text, Microsoft YaHei UI, Segoe UI");
    public static readonly FontFamily MonoFont = new FontFamily("Cascadia Code, Consolas, Microsoft YaHei UI");

    private static SolidColorBrush B(byte r, byte g, byte b, byte a = 255)
    {
        var br = new SolidColorBrush(Color.FromArgb(a, r, g, b));
        br.Freeze();
        return br;
    }

    /// <summary>Quicker 2 Dark matte charcoal theme matching the Quicker 2.x panel palette.</summary>
    public static FLTheme Quicker2Dark()
    {
        return new FLTheme
        {
            IsDark = true,
            // COLORREF is 0x00BBGGRR for #1C1D20
            CaptionColorRef = 0x00201D1C,
            Bg = B(33, 34, 38),            // #212226 main canvas
            HeaderBg = B(28, 29, 32),      // #1C1D20 top bar
            FooterBg = B(25, 26, 29),      // #191A1D bottom bar
            Surface = B(43, 45, 49),       // #2B2D31 card / tile
            SurfaceHover = B(53, 56, 62),  // #35383E hover
            InputBg = B(24, 25, 28),       // #18191C recessed input
            Border = B(50, 52, 58),        // #32343A subtle hairline
            BorderStrong = B(66, 70, 78),  // #42464E stronger border
            Text = B(236, 238, 241),       // #ECEEF1 primary text
            TextMuted = B(158, 164, 173),  // #9EA4AD secondary text
            TextSubtle = B(118, 124, 135), // #767C87 hint text
            Accent = B(46, 127, 211),      // #2E7FD3 solid primary button
            AccentHover = B(61, 142, 227), // #3D8EE3 primary hover
            AccentBar = B(78, 161, 243),   // #4EA1F3 Quicker 2 ice-blue accent pill/highlight
            AccentSoft = B(30, 48, 69),    // #1E3045 translucent blue tint
            AccentText = B(255, 255, 255),
            Danger = B(224, 82, 82),       // #E05252 soft crimson
            DangerHover = B(204, 64, 64),
            DangerSoft = B(56, 31, 35),    // #381F23 subtle danger tint
            Warning = B(238, 178, 56),     // #EEB238 warm amber
            WarningSoft = B(53, 43, 24),   // #352B18
            Success = B(50, 188, 118),     // #32BC76 calm emerald
            SuccessHover = B(62, 204, 132),
            SuccessSoft = B(25, 50, 38),   // #193226
            ScrollThumb = B(72, 76, 84),
            ScrollThumbHover = B(96, 101, 112)
        };
    }

    public static Border ActionButton(FLTheme th, string text, Action onClick, string variant = "default", string tooltip = null, double height = 30, double padH = 12, double fontSize = 12.5)
    {
        SolidColorBrush bg = th.Surface;
        SolidColorBrush bgHover = th.SurfaceHover;
        SolidColorBrush border = th.BorderStrong;
        SolidColorBrush fg = th.Text;
        SolidColorBrush fgHover = th.Text;
        FontWeight weight = FontWeights.Normal;

        if (variant == "primary")
        {
            bg = th.Accent;
            bgHover = th.AccentHover;
            border = th.Accent;
            fg = th.AccentText;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "accent-soft")
        {
            bg = th.AccentSoft;
            bgHover = th.Accent;
            border = th.Accent;
            fg = th.AccentBar;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "success")
        {
            bg = th.SuccessSoft;
            bgHover = th.Success;
            border = th.Success;
            fg = th.Success;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "danger")
        {
            bg = th.Danger;
            bgHover = th.DangerHover;
            border = th.Danger;
            fg = th.AccentText;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "danger-soft")
        {
            bg = th.DangerSoft;
            bgHover = th.Danger;
            border = th.Danger;
            fg = th.Danger;
            fgHover = th.AccentText;
            weight = FontWeights.Medium;
        }
        else if (variant == "warning-soft")
        {
            bg = th.WarningSoft;
            bgHover = th.SurfaceHover;
            border = th.Warning;
            fg = th.Warning;
            fgHover = th.Warning;
            weight = FontWeights.Medium;
        }

        var tb = new TextBlock
        {
            Text = text,
            FontFamily = UiFont,
            FontSize = fontSize,
            FontWeight = weight,
            Foreground = fg,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Center
        };
        var bd = new Border
        {
            Background = bg,
            BorderBrush = border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(padH, 0, padH, 0),
            Height = height,
            Cursor = Cursors.Hand,
            Child = tb,
            SnapsToDevicePixels = true
        };
        if (!string.IsNullOrEmpty(tooltip)) bd.ToolTip = tooltip;
        bool pressedInside = false;
        bd.MouseEnter += (s, e) =>
        {
            bd.Background = bgHover;
            tb.Foreground = fgHover;
        };
        bd.MouseLeave += (s, e) =>
        {
            pressedInside = false;
            bd.Background = bg;
            tb.Foreground = fg;
        };
        bd.MouseLeftButtonDown += (s, e) =>
        {
            pressedInside = true;
            e.Handled = true;
        };
        bd.MouseLeftButtonUp += (s, e) =>
        {
            bool fire = pressedInside;
            pressedInside = false;
            if (fire && onClick != null) { e.Handled = true; onClick(); }
        };
        return bd;
    }

    public static Border Pill(string text, SolidColorBrush bg, SolidColorBrush fg)
    {
        return new Border
        {
            Background = bg,
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(6, 2, 6, 2),
            Margin = new Thickness(0, 0, 5, 3),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock
            {
                Text = text,
                FontFamily = UiFont,
                FontSize = 11,
                FontWeight = FontWeights.Medium,
                Foreground = fg
            }
        };
    }

    /// <summary>Creates a minimalist single-color folder + unlock icon matching assets/icon.svg.</summary>
    public static ImageSource CreateAppIcon()
    {
        try
        {
            var dv = new DrawingVisual();
            using (var dc = dv.RenderOpen())
            {
                var blue = new SolidColorBrush(Color.FromRgb(78, 161, 243));
                var folderPen = new Pen(blue, 4.0)
                {
                    StartLineCap = PenLineCap.Round,
                    EndLineCap = PenLineCap.Round,
                    LineJoin = PenLineJoin.Round
                };
                var folderGeo = Geometry.Parse("M27.5,48 H13 C9.7,48 7,45.3 7,42 V18 C7,14.7 9.7,12 13,12 H24.2 C25.9,12 27.5,12.8 28.6,14.1 L31.8,18 H49 C52.3,18 55,20.7 55,24 V25.5");
                dc.DrawGeometry(null, folderPen, folderGeo);

                var shacklePen = new Pen(blue, 3.8)
                {
                    StartLineCap = PenLineCap.Round,
                    EndLineCap = PenLineCap.Round,
                    LineJoin = PenLineJoin.Round
                };
                var shackleGeo = Geometry.Parse("M39.5,39 V34.5 C39.5,31.2 42.2,28.5 45.5,28.5 C48.4,28.5 50.8,30.5 51.4,33.2");
                dc.DrawGeometry(null, shacklePen, shackleGeo);

                var bodyGeo = Geometry.Parse("F0 M38.5,39 H52.5 C54.7,39 56.5,40.8 56.5,43 V51 C56.5,53.2 54.7,55 52.5,55 H38.5 C36.3,55 34.5,53.2 34.5,51 V43 C34.5,40.8 36.3,39 38.5,39 Z M45.5,43.4 C44.2,43.4 43.2,44.4 43.2,45.7 C43.2,46.5 43.6,47.2 44.3,47.6 V49.8 C44.3,50.5 44.8,51 45.5,51 C46.2,51 46.7,50.5 46.7,49.8 V47.6 C47.4,47.2 47.8,46.5 47.8,45.7 C47.8,44.4 46.8,43.4 45.5,43.4 Z");
                dc.DrawGeometry(blue, null, bodyGeo);
            }
            var bmp = new RenderTargetBitmap(64, 64, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(dv);
            bmp.Freeze();
            return bmp;
        }
        catch { return null; }
    }

    public static UIElement SectionMarker(FLTheme th, string label)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        sp.Children.Add(new Border
        {
            Width = 3,
            Height = 13,
            CornerRadius = new CornerRadius(1.5),
            Background = th.AccentBar,
            Margin = new Thickness(0, 0, 7, 0),
            VerticalAlignment = VerticalAlignment.Center
        });
        sp.Children.Add(new TextBlock
        {
            Text = label,
            FontFamily = UiFont,
            FontSize = 12,
            FontWeight = FontWeights.Medium,
            Foreground = th.TextMuted,
            VerticalAlignment = VerticalAlignment.Center
        });
        return sp;
    }

    public static void ApplyDarkScrollBarResources(FrameworkElement target, FLTheme th)
    {
        try
        {
            string sbXaml = @"
<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
       TargetType='ScrollBar'>
  <Setter Property='Width' Value='9'/>
  <Setter Property='MinWidth' Value='9'/>
  <Setter Property='Background' Value='Transparent'/>
  <Setter Property='Template'>
    <Setter.Value>
      <ControlTemplate TargetType='ScrollBar'>
        <Grid Background='Transparent'>
          <Track x:Name='PART_Track' IsDirectionReversed='True'>
            <Track.Thumb>
              <Thumb>
                <Thumb.Template>
                  <ControlTemplate TargetType='Thumb'>
                    <Border x:Name='ThumbBd' Background='#484C54' CornerRadius='4' Margin='2,1,2,1'/>
                    <ControlTemplate.Triggers>
                      <Trigger Property='IsMouseOver' Value='True'>
                        <Setter TargetName='ThumbBd' Property='Background' Value='#606570'/>
                      </Trigger>
                      <Trigger Property='IsDragging' Value='True'>
                        <Setter TargetName='ThumbBd' Property='Background' Value='#4EA1F3'/>
                      </Trigger>
                    </ControlTemplate.Triggers>
                  </ControlTemplate>
                </Thumb.Template>
              </Thumb>
            </Track.Thumb>
          </Track>
        </Grid>
      </ControlTemplate>
    </Setter.Value>
  </Setter>
</Style>";
            var sbStyle = (Style)XamlReader.Parse(sbXaml);
            target.Resources[typeof(ScrollBar)] = sbStyle;

            string cbXaml = @"
<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
       TargetType='CheckBox'>
  <Setter Property='Foreground' Value='#ECEEF1'/>
  <Setter Property='Cursor' Value='Hand'/>
  <Setter Property='Template'>
    <Setter.Value>
      <ControlTemplate TargetType='CheckBox'>
        <StackPanel Orientation='Horizontal' VerticalAlignment='Center'>
          <Border x:Name='Box' Width='16' Height='16' CornerRadius='4'
                  Background='#18191C' BorderBrush='#4A4E57' BorderThickness='1.2'
                  VerticalAlignment='Center'>
            <TextBlock x:Name='Mark' Text='✓' FontSize='11' FontWeight='Bold'
                       Foreground='#FFFFFF' HorizontalAlignment='Center' VerticalAlignment='Center'
                       Visibility='Collapsed'/>
          </Border>
          <ContentPresenter Margin='6,0,0,0' VerticalAlignment='Center'/>
        </StackPanel>
        <ControlTemplate.Triggers>
          <Trigger Property='IsChecked' Value='True'>
            <Setter TargetName='Box' Property='Background' Value='#2E7FD3'/>
            <Setter TargetName='Box' Property='BorderBrush' Value='#4EA1F3'/>
            <Setter TargetName='Mark' Property='Visibility' Value='Visible'/>
          </Trigger>
          <Trigger Property='IsChecked' Value='{x:Null}'>
            <Setter TargetName='Box' Property='Background' Value='#1E3045'/>
            <Setter TargetName='Box' Property='BorderBrush' Value='#4EA1F3'/>
            <Setter TargetName='Mark' Property='Text' Value='−'/>
            <Setter TargetName='Mark' Property='Visibility' Value='Visible'/>
          </Trigger>
          <Trigger Property='IsMouseOver' Value='True'>
            <Setter TargetName='Box' Property='BorderBrush' Value='#4EA1F3'/>
          </Trigger>
          <Trigger Property='IsEnabled' Value='False'>
            <Setter Property='Opacity' Value='0.45'/>
          </Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value>
  </Setter>
</Style>";
            var cbStyle = (Style)XamlReader.Parse(cbXaml);
            target.Resources[typeof(CheckBox)] = cbStyle;
        }
        catch { }
    }
}

public static class FLIcons
{
    private static readonly ConcurrentDictionary<string, ImageSource> Cache = new ConcurrentDictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfoW(string pszPath, uint dwFileAttributes, ref SHFILEINFO psfi, uint cbFileInfo, uint uFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFO
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string szTypeName;
    }

    public static ImageSource GetExeIcon(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        ImageSource cached;
        if (Cache.TryGetValue(path, out cached)) return cached;

        try
        {
            var shfi = new SHFILEINFO();
            uint flags = 0x100; // SHGFI_ICON | SHGFI_LARGEICON
            if (!File.Exists(path)) flags |= 0x10; // SHGFI_USEFILEATTRIBUTES
            IntPtr res = SHGetFileInfoW(path, 0x80, ref shfi, (uint)Marshal.SizeOf(typeof(SHFILEINFO)), flags);
            if (res != IntPtr.Zero && shfi.hIcon != IntPtr.Zero)
            {
                try
                {
                    var src = Imaging.CreateBitmapSourceFromHIcon(shfi.hIcon, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                    src.Freeze();
                    Cache[path] = src;
                    return src;
                }
                finally { FLNative.DestroyIcon(shfi.hIcon); }
            }
        }
        catch { }
        return null;
    }
}

// ==================== src/Window.cs ====================
public class FLWindow : Window
{
    private readonly FLTheme _th;
    private TextBox _pathBox;
    private Border _clipboardBar;
    private TextBlock _clipboardText;
    private string _clipboardCandidate;

    private Border _statusBanner;
    private TextBlock _statusTitle;
    private TextBlock _statusSub;

    private StackPanel _listPanel;
    private Border _dropOverlay;
    private CheckBox _selectAllBox;
    private Border _btnUnlockSelected;
    private Border _btnUnlockAndDelete;
    private Border _btnKillSelected;
    private Border _btnAdminScanHeader;
    private TextBlock _privilegeBadgeText;

    private FLScanResult _lastResult;
    private readonly Dictionary<int, CheckBox> _rowChecks = new Dictionary<int, CheckBox>();
    private bool _isBusy;
    private bool _isClosed;
    private int _scanSeq;

    public FLWindow()
    {
        _th = FLTheme.Quicker2Dark();
        Title = "查找解除文件占用";
        Width = 820;
        Height = 590;
        MinWidth = 680;
        MinHeight = 450;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = _th.Bg;
        Foreground = _th.Text;
        FontFamily = FLTheme.UiFont;
        AllowDrop = true;

        var appIcon = FLTheme.CreateAppIcon();
        if (appIcon != null) Icon = appIcon;

        FLTheme.ApplyDarkScrollBarResources(this, _th);

        SourceInitialized += (s, e) =>
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            FLNative.ApplyDarkTitleBar(hwnd, _th.IsDark, _th.CaptionColorRef);
        };
        Closed += (s, e) => { _isClosed = true; _scanSeq++; };

        BuildUi();
        HookEvents();
    }

    public void Present(string initialTarget, string clipboardHint)
    {
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();

        UpdateClipboardChip(clipboardHint, initialTarget);

        if (!string.IsNullOrWhiteSpace(initialTarget))
        {
            string norm = FLNative.NormalizeWin32Path(initialTarget);
            _pathBox.Text = norm;
            StartScan(norm, false);
        }
        else if (string.IsNullOrWhiteSpace(_pathBox.Text))
        {
            RenderInitialEmpty();
        }
    }

    private void SafeUi(Action action)
    {
        if (_isClosed) return;
        Dispatcher.BeginInvoke(new Action(() =>
        {
            if (_isClosed) return;
            action();
        }));
    }

    private MessageBoxResult SafeMessageBox(string text, string caption, MessageBoxButton buttons, MessageBoxImage icon)
    {
        if (_isClosed || !IsVisible)
            return MessageBox.Show(text, caption, buttons, icon);
        return MessageBox.Show(this, text, caption, buttons, icon);
    }

    private void BuildUi()
    {
        var outerGrid = new Grid();
        var root = new DockPanel { LastChildFill = true };

        // 1. Header
        var header = new Border
        {
            Background = _th.HeaderBg,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(0, 0, 0, 1),
            Padding = new Thickness(16, 12, 16, 12)
        };
        var headerStack = new StackPanel();

        var topRow = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };

        var rightBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        DockPanel.SetDock(rightBtns, Dock.Right);

        var btnRefresh = FLTheme.ActionButton(_th, "重新扫描", () => TriggerScanFromInput(false), "default", "重新扫描当前路径 (F5)", 30, 12);
        btnRefresh.Margin = new Thickness(0, 0, 8, 0);
        rightBtns.Children.Add(btnRefresh);

        _btnAdminScanHeader = FLTheme.ActionButton(_th, "管理员扫描", () => TriggerScanFromInput(true), "accent-soft", "以管理员权限扫描系统和高权限进程", 30, 12);
        if (FLNative.IsAdministrator()) _btnAdminScanHeader.Visibility = Visibility.Collapsed;
        rightBtns.Children.Add(_btnAdminScanHeader);

        topRow.Children.Add(rightBtns);

        var titleGroup = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        titleGroup.Children.Add(new Border
        {
            Width = 3.5,
            Height = 16,
            CornerRadius = new CornerRadius(2),
            Background = _th.AccentBar,
            Margin = new Thickness(0, 0, 9, 0),
            VerticalAlignment = VerticalAlignment.Center
        });
        titleGroup.Children.Add(new TextBlock
        {
            Text = "查找解除文件占用",
            FontSize = 15.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = _th.Text,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 10, 0)
        });

        bool isAdmin = FLNative.IsAdministrator();
        var badge = new Border
        {
            Background = isAdmin ? _th.SuccessSoft : _th.AccentSoft,
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(7, 2, 7, 2),
            VerticalAlignment = VerticalAlignment.Center
        };
        _privilegeBadgeText = new TextBlock
        {
            Text = isAdmin ? "管理员模式" : "普通模式",
            FontSize = 11,
            FontWeight = FontWeights.Medium,
            Foreground = isAdmin ? _th.Success : _th.AccentBar
        };
        badge.Child = _privilegeBadgeText;
        titleGroup.Children.Add(badge);

        topRow.Children.Add(titleGroup);
        headerStack.Children.Add(topRow);

        // Path row (rounded input border matching Quicker 2 aesthetic)
        var pathRow = new DockPanel();
        var pickBtns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(8, 0, 0, 0) };
        DockPanel.SetDock(pickBtns, Dock.Right);

        var btnPickFile = FLTheme.ActionButton(_th, "选文件", OnPickFile, "default", "选择要检查的文件", 32, 10);
        btnPickFile.Margin = new Thickness(0, 0, 6, 0);
        var btnPickFolder = FLTheme.ActionButton(_th, "选文件夹", OnPickFolder, "default", "选择要检查的文件夹", 32, 10);
        btnPickFolder.Margin = new Thickness(0, 0, 6, 0);
        var btnReveal = FLTheme.ActionButton(_th, "定位", OnRevealTarget, "default", "在资源管理器中显示目标", 32, 10);

        pickBtns.Children.Add(btnPickFile);
        pickBtns.Children.Add(btnPickFolder);
        pickBtns.Children.Add(btnReveal);
        pathRow.Children.Add(pickBtns);

        var pathBorder = new Border
        {
            Height = 32,
            Background = _th.InputBg,
            BorderBrush = _th.BorderStrong,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 0, 8, 0)
        };
        _pathBox = new TextBox
        {
            FontFamily = FLTheme.UiFont,
            FontSize = 13,
            Background = Brushes.Transparent,
            Foreground = _th.Text,
            CaretBrush = _th.AccentBar,
            SelectionBrush = _th.Accent,
            BorderThickness = new Thickness(0),
            VerticalContentAlignment = VerticalAlignment.Center,
            ToolTip = "输入或粘贴文件/文件夹路径后按 Enter 扫描，也可直接拖入窗口"
        };
        _pathBox.GotFocus += (s, e) => pathBorder.BorderBrush = _th.AccentBar;
        _pathBox.LostFocus += (s, e) => pathBorder.BorderBrush = _th.BorderStrong;
        pathBorder.Child = _pathBox;
        pathRow.Children.Add(pathBorder);
        headerStack.Children.Add(pathRow);

        // Optional clipboard chip
        _clipboardBar = new Border
        {
            Visibility = Visibility.Collapsed,
            Margin = new Thickness(0, 8, 0, 0),
            Background = _th.AccentSoft,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 6, 10, 6)
        };
        var cbDock = new DockPanel();
        var cbScanBtn = FLTheme.ActionButton(_th, "扫描此路径", () =>
        {
            if (!string.IsNullOrEmpty(_clipboardCandidate))
            {
                string norm = FLNative.NormalizeWin32Path(_clipboardCandidate);
                _pathBox.Text = norm;
                _clipboardBar.Visibility = Visibility.Collapsed;
                StartScan(norm, false);
            }
        }, "primary", null, 24, 10, 11.5);
        DockPanel.SetDock(cbScanBtn, Dock.Right);
        cbDock.Children.Add(cbScanBtn);

        _clipboardText = new TextBlock
        {
            FontSize = 12,
            Foreground = _th.AccentBar,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
            Margin = new Thickness(0, 0, 10, 0)
        };
        cbDock.Children.Add(_clipboardText);
        _clipboardBar.Child = cbDock;
        headerStack.Children.Add(_clipboardBar);

        header.Child = headerStack;
        DockPanel.SetDock(header, Dock.Top);
        root.Children.Add(header);

        // 2. Footer
        var footer = new Border
        {
            Background = _th.FooterBg,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(16, 10, 16, 10)
        };
        var footerDock = new DockPanel();

        var hintText = new TextBlock
        {
            Text = "F5 刷新 · Esc 关闭 · 支持拖入",
            FontSize = 11.5,
            Foreground = _th.TextSubtle,
            VerticalAlignment = VerticalAlignment.Center
        };
        DockPanel.SetDock(hintText, Dock.Right);
        footerDock.Children.Add(hintText);

        var batchPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _selectAllBox = new CheckBox
        {
            Content = "全选",
            Foreground = _th.TextMuted,
            FontFamily = FLTheme.UiFont,
            FontSize = 12.5,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 12, 0)
        };
        _selectAllBox.Click += (s, e) => OnToggleSelectAll();
        batchPanel.Children.Add(_selectAllBox);

        _btnUnlockSelected = FLTheme.ActionButton(_th, "解除选中占用", () => UnlockSelected(false), "primary", "不关闭软件，直接释放勾选进程占用的文件/目录句柄", 30, 12);
        _btnUnlockSelected.Margin = new Thickness(0, 0, 8, 0);
        batchPanel.Children.Add(_btnUnlockSelected);

        _btnUnlockAndDelete = FLTheme.ActionButton(_th, "解除并移入回收站", () => UnlockSelected(true), "success", "不关闭软件，先释放占用句柄再将目标安全移入回收站", 30, 12);
        _btnUnlockAndDelete.Margin = new Thickness(0, 0, 8, 0);
        batchPanel.Children.Add(_btnUnlockAndDelete);

        _btnKillSelected = FLTheme.ActionButton(_th, "结束选中进程", () => KillSelected(), "danger-soft", "当仅解除句柄无法释放（如已加载 DLL/程序本体）时，可强制结束进程", 30, 11);
        batchPanel.Children.Add(_btnKillSelected);

        footerDock.Children.Add(batchPanel);
        footer.Child = footerDock;
        DockPanel.SetDock(footer, Dock.Bottom);
        root.Children.Add(footer);

        // 3. Body
        var bodyDock = new DockPanel { LastChildFill = true, Margin = new Thickness(16, 12, 16, 12) };

        _statusBanner = new Border
        {
            Background = _th.Surface,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(14, 10, 14, 10),
            Margin = new Thickness(0, 0, 0, 10),
            Visibility = Visibility.Collapsed
        };
        var sbTexts = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        _statusTitle = new TextBlock { FontSize = 13.5, FontWeight = FontWeights.SemiBold, Foreground = _th.Text };
        _statusSub = new TextBlock { FontSize = 12, Foreground = _th.TextMuted, Margin = new Thickness(0, 3, 0, 0), TextWrapping = TextWrapping.Wrap };
        sbTexts.Children.Add(_statusTitle);
        sbTexts.Children.Add(_statusSub);
        _statusBanner.Child = sbTexts;

        DockPanel.SetDock(_statusBanner, Dock.Top);
        bodyDock.Children.Add(_statusBanner);

        var scroller = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        _listPanel = new StackPanel();
        scroller.Content = _listPanel;
        bodyDock.Children.Add(scroller);

        root.Children.Add(bodyDock);
        outerGrid.Children.Add(root);

        // Drag-over overlay
        _dropOverlay = new Border
        {
            Visibility = Visibility.Collapsed,
            Background = new SolidColorBrush(Color.FromArgb(215, 24, 25, 29)),
            BorderBrush = _th.AccentBar,
            BorderThickness = new Thickness(2),
            Margin = new Thickness(12),
            CornerRadius = new CornerRadius(10),
            IsHitTestVisible = false,
            Child = new TextBlock
            {
                Text = "松开鼠标以立即查找占用并解除锁定",
                FontSize = 17,
                FontWeight = FontWeights.SemiBold,
                Foreground = _th.AccentBar,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            }
        };
        outerGrid.Children.Add(_dropOverlay);

        Content = outerGrid;
        UpdateBatchButtons();
    }

    private void HookEvents()
    {
        KeyDown += (s, e) =>
        {
            if (e.Key == Key.Escape)
            {
                e.Handled = true;
                Close();
            }
            else if (e.Key == Key.F5)
            {
                e.Handled = true;
                TriggerScanFromInput(false);
            }
        };

        _pathBox.KeyDown += (s, e) =>
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                TriggerScanFromInput(false);
            }
        };

        PreviewDragOver += (s, e) =>
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                e.Effects = DragDropEffects.Copy;
                _dropOverlay.Visibility = Visibility.Visible;
                e.Handled = true;
            }
        };
        PreviewDragLeave += (s, e) => _dropOverlay.Visibility = Visibility.Collapsed;
        PreviewDrop += (s, e) =>
        {
            _dropOverlay.Visibility = Visibility.Collapsed;
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                var arr = e.Data.GetData(DataFormats.FileDrop) as string[];
                if (arr != null && arr.Length > 0 && !string.IsNullOrWhiteSpace(arr[0]))
                {
                    e.Handled = true;
                    string norm = FLNative.NormalizeWin32Path(arr[0]);
                    _pathBox.Text = norm;
                    _clipboardBar.Visibility = Visibility.Collapsed;
                    StartScan(norm, false);
                }
            }
        };
    }

    private void UpdateClipboardChip(string clipboardHint, string currentTarget)
    {
        if (!string.IsNullOrWhiteSpace(clipboardHint) &&
            !string.Equals(FLNative.NormalizeWin32Path(clipboardHint), FLNative.NormalizeWin32Path(currentTarget), StringComparison.OrdinalIgnoreCase))
        {
            _clipboardCandidate = clipboardHint;
            _clipboardText.Text = "剪贴板路径：" + clipboardHint;
            _clipboardBar.Visibility = Visibility.Visible;
        }
        else
        {
            _clipboardCandidate = null;
            _clipboardBar.Visibility = Visibility.Collapsed;
        }
    }

    private void OnPickFile()
    {
        if (_isBusy) return;
        string p = FLExplorer.PickFile(this);
        if (!string.IsNullOrEmpty(p))
        {
            string norm = FLNative.NormalizeWin32Path(p);
            _pathBox.Text = norm;
            _clipboardBar.Visibility = Visibility.Collapsed;
            StartScan(norm, false);
        }
    }

    private void OnPickFolder()
    {
        if (_isBusy) return;
        string p = FLExplorer.PickFolder(this);
        if (!string.IsNullOrEmpty(p))
        {
            string norm = FLNative.NormalizeWin32Path(p);
            _pathBox.Text = norm;
            _clipboardBar.Visibility = Visibility.Collapsed;
            StartScan(norm, false);
        }
    }

    private void OnRevealTarget()
    {
        string p = FLNative.NormalizeWin32Path(_pathBox.Text);
        if (File.Exists(p) || Directory.Exists(p))
        {
            try { Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + p + "\"") { UseShellExecute = true }); }
            catch { }
        }
    }

    private void TriggerScanFromInput(bool elevated)
    {
        if (_isBusy) return;
        string p = FLNative.NormalizeWin32Path(_pathBox.Text);
        if (string.IsNullOrEmpty(p))
        {
            RenderInitialEmpty();
            return;
        }
        _pathBox.Text = p;
        StartScan(p, elevated);
    }

    private void SetBusyBanner(string title, string sub)
    {
        _isBusy = true;
        UpdateBatchButtons();
        _statusBanner.Visibility = Visibility.Visible;
        _statusBanner.Background = _th.Surface;
        _statusBanner.BorderBrush = _th.Border;
        _statusTitle.Foreground = _th.Text;
        _statusTitle.Text = title;
        _statusSub.Text = sub ?? "";
    }

    private void StartScan(string path, bool forceElevated, string customNotice = null)
    {
        string norm = FLNative.NormalizeWin32Path(path);
        int seq = ++_scanSeq;
        _rowChecks.Clear();
        _selectAllBox.IsChecked = false;
        SetBusyBanner(
            forceElevated ? "正在请求管理员权限并深度扫描..." : "正在扫描占用进程（句柄、Restart Manager、模块）...",
            norm);

        _listPanel.Children.Clear();
        _listPanel.Children.Add(new TextBlock
        {
            Text = "扫描中，请稍候...",
            Foreground = _th.TextMuted,
            FontSize = 13,
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 48, 0, 0)
        });

        Task.Run(() =>
        {
            if (forceElevated && !FLNative.IsAdministrator())
            {
                bool cancelled;
                string err;
                var elevRes = FLElevated.RunElevatedScan(norm, out cancelled, out err);
                SafeUi(() =>
                {
                    if (seq != _scanSeq) return;
                    _isBusy = false;
                    if (cancelled)
                    {
                        if (_lastResult != null) RenderResult(_lastResult, "已取消管理员授权");
                        else
                        {
                            _statusTitle.Text = "已取消管理员授权";
                            _statusSub.Text = "你可以点击右上角「重新扫描」或再次尝试「管理员扫描」。";
                            _listPanel.Children.Clear();
                            UpdateBatchButtons();
                        }
                        return;
                    }
                    if (elevRes == null)
                    {
                        _statusBanner.Background = _th.DangerSoft;
                        _statusBanner.BorderBrush = _th.Danger;
                        _statusTitle.Foreground = _th.Danger;
                        _statusTitle.Text = "管理员扫描失败";
                        _statusSub.Text = err ?? "未知错误";
                        _listPanel.Children.Clear();
                        UpdateBatchButtons();
                        return;
                    }
                    _lastResult = elevRes;
                    RenderResult(elevRes, customNotice);
                });
                return;
            }

            FLScanResult res = FLScanner.Scan(norm);
            SafeUi(() =>
            {
                if (seq != _scanSeq) return;
                _isBusy = false;
                _lastResult = res;
                RenderResult(res, customNotice);
            });
        });
    }

    private void RenderInitialEmpty()
    {
        _scanSeq++;
        _isBusy = false;
        _rowChecks.Clear();
        _lastResult = null;
        _selectAllBox.IsChecked = false;
        _statusBanner.Visibility = Visibility.Collapsed;
        _listPanel.Children.Clear();

        var card = new Border
        {
            Background = _th.Surface,
            BorderBrush = _th.BorderStrong,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(28, 36, 28, 36),
            Margin = new Thickness(0, 20, 0, 0)
        };
        var sp = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
        sp.Children.Add(new TextBlock
        {
            Text = "拖入删不掉的文件或文件夹",
            FontSize = 16,
            FontWeight = FontWeights.SemiBold,
            Foreground = _th.Text,
            HorizontalAlignment = HorizontalAlignment.Center
        });
        sp.Children.Add(new TextBlock
        {
            Text = "在资源管理器选中文件/文件夹后点击 Quicker 按钮即可自动扫描；支持不关闭软件直接解除占用。",
            FontSize = 12.5,
            Foreground = _th.TextMuted,
            Margin = new Thickness(0, 8, 0, 18),
            TextAlignment = TextAlignment.Center,
            TextWrapping = TextWrapping.Wrap
        });
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
        var b1 = FLTheme.ActionButton(_th, "选择文件", OnPickFile, "primary", null, 32, 16);
        b1.Margin = new Thickness(0, 0, 10, 0);
        var b2 = FLTheme.ActionButton(_th, "选择文件夹", OnPickFolder, "default", null, 32, 16);
        btns.Children.Add(b1);
        btns.Children.Add(b2);
        sp.Children.Add(btns);
        card.Child = sp;
        _listPanel.Children.Add(card);
        UpdateBatchButtons();
    }

    private void RenderResult(FLScanResult res, string customNotice)
    {
        _rowChecks.Clear();
        _listPanel.Children.Clear();
        _statusBanner.Visibility = Visibility.Visible;

        if (!res.Exists)
        {
            _statusBanner.Background = _th.WarningSoft;
            _statusBanner.BorderBrush = _th.Warning;
            _statusTitle.Foreground = _th.Warning;
            _statusTitle.Text = "目标路径不存在或已被删除";
            _statusSub.Text = res.TargetPath;
            UpdateBatchButtons();
            return;
        }

        string kindLabel = res.IsDirectory ? "文件夹" : "文件";
        string privLabel = res.IsElevated ? "管理员模式" : "普通模式";

        if (res.Entries.Count == 0)
        {
            _statusBanner.Background = _th.SuccessSoft;
            _statusBanner.BorderBrush = _th.Success;
            _statusTitle.Foreground = _th.Success;
            _statusTitle.Text = string.IsNullOrEmpty(customNotice)
                ? ("未检测到占用进程（" + kindLabel + "）")
                : (customNotice + " · 当前已无占用");
            string sub = "已扫描 " + res.TotalProcessesScanned + " 个进程，耗时 " + res.ElapsedMs + " ms（" + privLabel + "）。";
            if (!res.IsElevated && res.SkippedProcesses > 0)
                sub += " 有 " + res.SkippedProcesses + " 个高权限/系统进程因权限不足未扫描，若仍删不掉请点右上角「管理员扫描」。";
            _statusSub.Text = sub;

            string blockReason = FLNative.GetDeleteBlockReason(res.TargetPath);
            var cleanCard = new Border
            {
                Background = _th.Surface,
                BorderBrush = _th.Border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(24, 28, 24, 28),
                Margin = new Thickness(0, 8, 0, 0)
            };
            var sp = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
            sp.Children.Add(new TextBlock
            {
                Text = blockReason == null ? "当前未发现占用，可以安全删除目标" : "当前未发现占用（受保护路径，已禁用直接删除）",
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = _th.Text,
                HorizontalAlignment = HorizontalAlignment.Center
            });
            sp.Children.Add(new TextBlock
            {
                Text = res.TargetPath,
                FontSize = 12,
                Foreground = _th.TextMuted,
                Margin = new Thickness(0, 6, 0, 18),
                TextAlignment = TextAlignment.Center,
                TextWrapping = TextWrapping.Wrap
            });
            var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
            if (blockReason == null)
            {
                var delBtn = FLTheme.ActionButton(_th, "移入回收站", () => TryRecycleTargetAsync(null), "success", "安全删除目标到回收站", 34, 18);
                row.Children.Add(delBtn);
            }
            if (!res.IsElevated && res.SkippedProcesses > 0)
            {
                var adminBtn = FLTheme.ActionButton(_th, "管理员深度扫描", () => StartScan(res.TargetPath, true), "accent-soft", "提权扫描所有系统和高权限进程", 34, 16);
                if (row.Children.Count > 0) adminBtn.Margin = new Thickness(10, 0, 0, 0);
                row.Children.Add(adminBtn);
            }
            if (row.Children.Count > 0) sp.Children.Add(row);
            cleanCard.Child = sp;
            _listPanel.Children.Add(cleanCard);
            UpdateBatchButtons();
            return;
        }

        // Locks found
        _statusBanner.Background = _th.Surface;
        _statusBanner.BorderBrush = _th.BorderStrong;
        _statusTitle.Foreground = _th.Text;
        int totalHandles = res.Entries.Sum(x => x.Handles.Count);
        string titleLine = "发现 " + res.Entries.Count + " 个占用进程";
        if (totalHandles > 0) titleLine += "（" + totalHandles + " 个可直接释放的句柄，无需关闭软件）";
        if (!string.IsNullOrEmpty(customNotice)) titleLine = customNotice + " · " + titleLine;
        _statusTitle.Text = titleLine;

        string info = "目标" + kindLabel + "：" + res.TargetPath + "  ·  耗时 " + res.ElapsedMs + " ms（" + privLabel + "）";
        if (!res.IsElevated && res.SkippedProcesses > 0)
            info += "\n另有 " + res.SkippedProcesses + " 个高权限进程未扫描，若解除后仍删不掉请点右上角「管理员扫描」。";
        _statusSub.Text = info;

        var sec = FLTheme.SectionMarker(_th, "占用列表（优先点击「解除占用」即可直接释放句柄，无需关闭原程序）");
        var secWrap = new Border { Margin = new Thickness(2, 0, 0, 8), Child = sec };
        _listPanel.Children.Add(secWrap);

        for (int i = 0; i < res.Entries.Count; i++)
        {
            _listPanel.Children.Add(BuildProcessCard(res.Entries[i], res));
        }

        SyncSelectAllCheckbox();
        UpdateBatchButtons();
    }

    private Border BuildProcessCard(FLLockEntry e, FLScanResult scanRes)
    {
        var card = new Border
        {
            Background = _th.Surface,
            BorderBrush = e.IsSystemOrCritical ? _th.Warning : _th.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(12, 10, 12, 10),
            Margin = new Thickness(0, 0, 0, 8)
        };

        var outer = new DockPanel();

        // Right-side action buttons
        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(10, 0, 0, 0)
        };
        DockPanel.SetDock(actions, Dock.Right);

        if (e.HasClosableHandles)
        {
            var btnUnlock = FLTheme.ActionButton(
                _th,
                "解除占用",
                () => UnlockSingle(e),
                "primary",
                "不关闭「" + e.ProcessName + "」，直接释放其占用的 " + e.Handles.Count + " 个句柄",
                28,
                11,
                12);
            btnUnlock.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(btnUnlock);
        }

        if (e.MainHwnd != 0)
        {
            var btnFocus = FLTheme.ActionButton(_th, "切窗口", () =>
            {
                FLNative.ForceForeground(new IntPtr(e.MainHwnd));
            }, "default", "激活该程序窗口", 28, 9, 12);
            btnFocus.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(btnFocus);
        }

        if (!string.IsNullOrEmpty(e.ExePath) && File.Exists(e.ExePath))
        {
            var btnLoc = FLTheme.ActionButton(_th, "位置", () =>
            {
                try { Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + e.ExePath + "\"") { UseShellExecute = true }); }
                catch { }
            }, "default", "打开程序所在目录", 28, 9, 12);
            btnLoc.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(btnLoc);
        }

        if (e.IsExplorer)
        {
            var btnRestart = FLTheme.ActionButton(_th, "重启桌面", () => OnRestartExplorer(), "warning-soft", "若解除占用后仍锁定，可安全重启 Windows 资源管理器", 28, 9, 12);
            actions.Children.Add(btnRestart);
        }
        else
        {
            var btnKill = FLTheme.ActionButton(_th, "结束进程", () => KillSingle(e), "danger-soft", "强制结束该进程 (PID " + e.Pid + ")", 28, 9, 12);
            actions.Children.Add(btnKill);
        }

        outer.Children.Add(actions);

        // Left checkbox + icon
        var leftCol = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 2, 10, 0)
        };
        DockPanel.SetDock(leftCol, Dock.Left);

        bool defaultChecked = !e.IsSystemOrCritical && (e.HasClosableHandles || !e.IsExplorer);
        var cb = new CheckBox
        {
            IsChecked = defaultChecked,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
        cb.Click += (s, ev) =>
        {
            SyncSelectAllCheckbox();
            UpdateBatchButtons();
        };
        _rowChecks[e.Pid] = cb;
        leftCol.Children.Add(cb);

        var iconHost = new Border
        {
            Width = 34,
            Height = 34,
            CornerRadius = new CornerRadius(7),
            Background = _th.InputBg,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Top
        };
        var imgSrc = FLIcons.GetExeIcon(e.ExePath);
        if (imgSrc != null)
        {
            iconHost.Child = new Image
            {
                Source = imgSrc,
                Width = 22,
                Height = 22,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
        }
        else
        {
            string ch = !string.IsNullOrEmpty(e.ProcessName) ? e.ProcessName.Substring(0, 1).ToUpperInvariant() : "?";
            iconHost.Child = new TextBlock
            {
                Text = ch,
                FontSize = 14,
                FontWeight = FontWeights.Bold,
                Foreground = _th.AccentBar,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
        }
        leftCol.Children.Add(iconHost);
        outer.Children.Add(leftCol);

        // Center info
        var info = new StackPanel();

        var line1 = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        string titleStr = !string.IsNullOrEmpty(e.FriendlyName) && !string.Equals(e.FriendlyName, e.ProcessName, StringComparison.OrdinalIgnoreCase)
            ? e.FriendlyName + " (" + e.ProcessName + ")"
            : e.ProcessName;
        line1.Children.Add(new TextBlock
        {
            Text = titleStr,
            FontSize = 13.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = _th.Text,
            Margin = new Thickness(0, 0, 8, 3)
        });
        line1.Children.Add(FLTheme.Pill("PID " + e.Pid, _th.InputBg, _th.TextMuted));

        if (e.HasClosableHandles && e.HasImageLock)
            line1.Children.Add(FLTheme.Pill("含模块占用 · 彻底释放可能需结束进程", _th.WarningSoft, _th.Warning));
        else if (e.HasClosableHandles)
            line1.Children.Add(FLTheme.Pill("可无损解除 · " + e.Handles.Count + " 句柄", _th.SuccessSoft, _th.Success));
        else if (e.HasImageLockOnly)
            line1.Children.Add(FLTheme.Pill("镜像/模块占用 · 需结束进程", _th.WarningSoft, _th.Warning));
        else if (!scanRes.IsElevated)
            line1.Children.Add(FLTheme.Pill("需管理员扫描后无损解除", _th.WarningSoft, _th.Warning));

        if (e.IsExplorer)
            line1.Children.Add(FLTheme.Pill("资源管理器", _th.WarningSoft, _th.Warning));
        else if (e.IsSystemOrCritical)
            line1.Children.Add(FLTheme.Pill("系统进程", _th.WarningSoft, _th.Warning));

        for (int k = 0; k < e.LockKinds.Count; k++)
            line1.Children.Add(FLTheme.Pill(e.LockKinds[k], _th.AccentSoft, _th.AccentBar));

        info.Children.Add(line1);

        if (!string.IsNullOrWhiteSpace(e.WindowTitle))
        {
            info.Children.Add(new TextBlock
            {
                Text = "窗口：" + e.WindowTitle,
                FontSize = 12,
                Foreground = _th.Text,
                Margin = new Thickness(0, 3, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
                ToolTip = e.WindowTitle
            });
        }

        string cmdDisplay = !string.IsNullOrWhiteSpace(e.CommandLine) ? e.CommandLine : e.ExePath;
        if (!string.IsNullOrWhiteSpace(cmdDisplay))
        {
            var cmdTb = new TextBlock
            {
                Text = cmdDisplay,
                FontFamily = FLTheme.MonoFont,
                FontSize = 11.2,
                Foreground = _th.TextMuted,
                Margin = new Thickness(0, 3, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
                ToolTip = cmdDisplay + "\n（点击可复制）",
                Cursor = Cursors.Hand
            };
            cmdTb.MouseLeftButtonUp += (s, ev) =>
            {
                try { Clipboard.SetText(cmdDisplay); } catch { }
            };
            info.Children.Add(cmdTb);
        }

        if (e.LockedPaths.Count > 0)
        {
            var pathContainer = new Border
            {
                Background = _th.InputBg,
                BorderBrush = _th.Border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 5, 8, 5),
                Margin = new Thickness(0, 6, 0, 0)
            };
            var pathStack = new StackPanel();
            int showInitial = Math.Min(3, e.LockedPaths.Count);
            for (int p = 0; p < showInitial; p++)
                pathStack.Children.Add(MakePathLine(e.LockedPaths[p], scanRes));

            if (e.LockedPaths.Count > showInitial)
            {
                var extraStack = new StackPanel { Visibility = Visibility.Collapsed };
                for (int p = showInitial; p < e.LockedPaths.Count; p++)
                    extraStack.Children.Add(MakePathLine(e.LockedPaths[p], scanRes));

                var toggle = new TextBlock
                {
                    Text = "展开其余 " + (e.LockedPaths.Count - showInitial) + " 项占用路径...",
                    FontSize = 11.5,
                    Foreground = _th.AccentBar,
                    Cursor = Cursors.Hand,
                    Margin = new Thickness(0, 3, 0, 0)
                };
                toggle.MouseLeftButtonUp += (s, ev) =>
                {
                    bool expand = extraStack.Visibility != Visibility.Visible;
                    extraStack.Visibility = expand ? Visibility.Visible : Visibility.Collapsed;
                    toggle.Text = expand ? "收起占用路径" : ("展开其余 " + (e.LockedPaths.Count - showInitial) + " 项占用路径...");
                };
                pathStack.Children.Add(extraStack);
                pathStack.Children.Add(toggle);
            }
            pathContainer.Child = pathStack;
            info.Children.Add(pathContainer);
        }

        outer.Children.Add(info);
        card.Child = outer;
        return card;
    }

    private string FormatDisplayPath(string fullPath, FLScanResult scanRes)
    {
        if (scanRes != null && scanRes.IsDirectory && !string.IsNullOrEmpty(fullPath))
        {
            string baseDir = scanRes.TargetPath;
            if (string.Equals(fullPath, baseDir, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(fullPath, scanRes.CanonicalPath, StringComparison.OrdinalIgnoreCase))
            {
                return ".\\ (目标目录本身)";
            }
            string prefix = baseDir.EndsWith("\\", StringComparison.Ordinal) ? baseDir : (baseDir + "\\");
            if (fullPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return ".\\" + fullPath.Substring(prefix.Length);
            if (!string.IsNullOrEmpty(scanRes.CanonicalPath))
            {
                string cPrefix = scanRes.CanonicalPath.EndsWith("\\", StringComparison.Ordinal) ? scanRes.CanonicalPath : (scanRes.CanonicalPath + "\\");
                if (fullPath.StartsWith(cPrefix, StringComparison.OrdinalIgnoreCase))
                    return ".\\" + fullPath.Substring(cPrefix.Length);
            }
        }
        return fullPath;
    }

    private TextBlock MakePathLine(string path, FLScanResult scanRes)
    {
        string display = FormatDisplayPath(path, scanRes);
        var tb = new TextBlock
        {
            Text = "• " + display,
            FontFamily = FLTheme.MonoFont,
            FontSize = 11.2,
            Foreground = _th.Text,
            TextTrimming = TextTrimming.CharacterEllipsis,
            ToolTip = path + "\n（点击可复制完整路径）",
            Cursor = Cursors.Hand,
            Margin = new Thickness(0, 1, 0, 1)
        };
        tb.MouseLeftButtonUp += (s, ev) =>
        {
            try { Clipboard.SetText(path); } catch { }
        };
        return tb;
    }

    private List<FLLockEntry> GetCheckedEntries()
    {
        var list = new List<FLLockEntry>();
        if (_lastResult == null) return list;
        for (int i = 0; i < _lastResult.Entries.Count; i++)
        {
            var e = _lastResult.Entries[i];
            CheckBox cb;
            if (_rowChecks.TryGetValue(e.Pid, out cb) && cb.IsChecked == true)
                list.Add(e);
        }
        return list;
    }

    private void OnToggleSelectAll()
    {
        bool check = _selectAllBox.IsChecked == true;
        foreach (var kv in _rowChecks)
            kv.Value.IsChecked = check;
        UpdateBatchButtons();
    }

    private void SyncSelectAllCheckbox()
    {
        if (_rowChecks.Count == 0)
        {
            _selectAllBox.IsChecked = false;
            return;
        }
        int checkedCount = _rowChecks.Values.Count(c => c.IsChecked == true);
        if (checkedCount == 0) _selectAllBox.IsChecked = false;
        else if (checkedCount == _rowChecks.Count) _selectAllBox.IsChecked = true;
        else _selectAllBox.IsChecked = null;
    }

    private void UpdateBatchButtons()
    {
        var checkedEntries = GetCheckedEntries();
        int unlockable = checkedEntries.Count(x => x.HasClosableHandles);
        int killable = checkedEntries.Count(x => !x.IsExplorer);

        bool canUnlock = !_isBusy && unlockable > 0;
        _btnUnlockSelected.IsEnabled = canUnlock;
        _btnUnlockSelected.Opacity = canUnlock ? 1.0 : 0.42;

        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        bool deleteAllowed = FLNative.GetDeleteBlockReason(target) == null;
        _btnUnlockAndDelete.IsEnabled = canUnlock && deleteAllowed;
        _btnUnlockAndDelete.Opacity = (canUnlock && deleteAllowed) ? 1.0 : 0.42;

        bool canKill = !_isBusy && killable > 0;
        _btnKillSelected.IsEnabled = canKill;
        _btnKillSelected.Opacity = canKill ? 1.0 : 0.42;

        var tbU = _btnUnlockSelected.Child as TextBlock;
        if (tbU != null) tbU.Text = unlockable > 0 ? ("解除占用 (" + unlockable + ")") : "解除选中占用";
        var tbK = _btnKillSelected.Child as TextBlock;
        if (tbK != null) tbK.Text = killable > 0 ? ("结束进程 (" + killable + ")") : "结束选中进程";
    }

    // ---------- Async Unlock (never freezes UI thread) ----------
    private void UnlockSingle(FLLockEntry e)
    {
        if (_isBusy) return;
        ExecuteUnlockAsync(new List<FLLockEntry> { e }, false);
    }

    private void UnlockSelected(bool deleteAfter)
    {
        if (_isBusy) return;
        var entries = GetCheckedEntries().Where(x => x.HasClosableHandles).ToList();
        if (entries.Count == 0)
        {
            SafeMessageBox("选中的进程没有可直接释放的文件/目录句柄（可能是正在运行的 EXE、已加载 DLL 或高权限进程）。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        if (deleteAfter)
        {
            string block = FLNative.GetDeleteBlockReason(target);
            if (block != null)
            {
                SafeMessageBox(block, "安全拦截", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            if (!ConfirmDeleteIfRisky(target)) return;
        }
        ExecuteUnlockAsync(entries, deleteAfter);
    }

    private void ExecuteUnlockAsync(List<FLLockEntry> entries, bool deleteAfter)
    {
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        if (string.IsNullOrEmpty(target)) return;
        bool wasElevated = _lastResult != null && _lastResult.IsElevated;

        SetBusyBanner("正在无损释放占用句柄（不会关闭原程序）...", target);

        Task.Run(() =>
        {
            FLUnlockReport rep = FLScanner.UnlockHandles(target, entries);
            SafeUi(() =>
            {
                int totalClosed = rep.ClosedCount;
                if (rep.AccessDeniedPids.Count > 0)
                {
                    var ans = SafeMessageBox(
                        "有 " + rep.AccessDeniedPids.Count + " 个高权限进程需要管理员权限才能解除句柄占用（不会关闭这些软件）。\n\n是否提权解除占用？",
                        "需要管理员权限",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    if (ans == MessageBoxResult.Yes)
                    {
                        SetBusyBanner("正在以管理员权限解除占用...", target);
                        var deniedPids = new List<int>(rep.AccessDeniedPids);
                        Task.Run(() =>
                        {
                            bool cancelled;
                            string err;
                            var elevRep = FLElevated.RunElevatedUnlock(target, deniedPids, out cancelled, out err);
                            SafeUi(() =>
                            {
                                if (!cancelled && elevRep != null) totalClosed += elevRep.ClosedCount;
                                else if (!cancelled && !string.IsNullOrEmpty(err))
                                    SafeMessageBox(err, "提权解除占用失败", MessageBoxButton.OK, MessageBoxImage.Error);
                                FinishAfterUnlock(target, totalClosed, deleteAfter, wasElevated);
                            });
                        });
                        return;
                    }
                }
                FinishAfterUnlock(target, totalClosed, deleteAfter, wasElevated);
            });
        });
    }

    private void FinishAfterUnlock(string target, int totalClosed, bool deleteAfter, bool wasElevated)
    {
        string notice = totalClosed > 0
            ? ("已释放 " + totalClosed + " 个占用句柄（原程序保持运行）")
            : "未释放新句柄（可能已被程序自行关闭或受模块锁定）";

        Task.Delay(200).ContinueWith(_ =>
        {
            SafeUi(() =>
            {
                _isBusy = false;
                if (deleteAfter)
                    TryRecycleTargetAsync(notice, true);
                else
                    StartScan(target, wasElevated, notice);
            });
        });
    }

    // ---------- Async Kill ----------
    private void KillSingle(FLLockEntry e)
    {
        if (_isBusy) return;
        if (e.IsSystemOrCritical)
        {
            var r = SafeMessageBox(
                "「" + e.ProcessName + "」(PID " + e.Pid + ") 是系统或关键进程，强制结束可能导致桌面异常或系统不稳定。\n\n确定要结束该进程吗？",
                "安全提醒",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (r != MessageBoxResult.Yes) return;
        }
        ExecuteKillAsync(new List<FLLockEntry> { e });
    }

    private void KillSelected()
    {
        if (_isBusy) return;
        var entries = GetCheckedEntries().Where(x => !x.IsExplorer).ToList();
        if (entries.Count == 0) return;

        var criticals = entries.Where(x => x.IsSystemOrCritical).ToList();
        if (criticals.Count > 0)
        {
            string names = string.Join("、", criticals.Select(x => x.ProcessName));
            var r = SafeMessageBox(
                "选中的进程中包含系统/关键进程：" + names + "\n强制结束可能影响系统稳定性，确定继续吗？",
                "安全提醒",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (r != MessageBoxResult.Yes) return;
        }
        ExecuteKillAsync(entries);
    }

    private void ExecuteKillAsync(List<FLLockEntry> entries)
    {
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        bool wasElevated = _lastResult != null && _lastResult.IsElevated;
        var pids = entries.Select(x => x.Pid).Distinct().ToList();

        SetBusyBanner("正在结束选中的进程...", "共 " + pids.Count + " 个进程");

        Task.Run(() =>
        {
            List<int> denied;
            string err;
            FLElevated.TryKillProcesses(pids, out denied, out err);

            SafeUi(() =>
            {
                if (denied.Count > 0)
                {
                    var ans = SafeMessageBox(
                        "有 " + denied.Count + " 个进程需要管理员权限才能结束（PID: " + string.Join(", ", denied) + "）。\n\n是否提权强制结束？",
                        "需要管理员权限",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    if (ans == MessageBoxResult.Yes)
                    {
                        SetBusyBanner("正在以管理员权限结束进程...", "PID: " + string.Join(", ", denied));
                        Task.Run(() =>
                        {
                            bool cancelled;
                            string elevErr;
                            FLElevated.KillProcessesElevated(denied, out cancelled, out elevErr);
                            SafeUi(() =>
                            {
                                if (!cancelled && !string.IsNullOrEmpty(elevErr))
                                    SafeMessageBox("提权结束进程失败：" + elevErr, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
                                RescanAfterDelay(target, wasElevated, 300);
                            });
                        });
                        return;
                    }
                }
                else if (!string.IsNullOrEmpty(err))
                {
                    SafeMessageBox(err, "部分进程未能结束", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                RescanAfterDelay(target, wasElevated, 300);
            });
        });
    }

    private void RescanAfterDelay(string target, bool wasElevated, int delayMs)
    {
        Task.Delay(delayMs).ContinueWith(_ =>
        {
            SafeUi(() =>
            {
                _isBusy = false;
                if (!string.IsNullOrEmpty(target))
                    StartScan(target, wasElevated);
                else
                    UpdateBatchButtons();
            });
        });
    }

    private void OnRestartExplorer()
    {
        if (_isBusy) return;
        var r = SafeMessageBox(
            "将重启 Windows 资源管理器（任务栏会短暂闪烁 1~2 秒，已打开的资源管理器窗口会关闭）。\n\n提示：通常先点「解除占用」即可直接释放句柄，无需重启资源管理器。\n\n确定要重启吗？",
            "重启资源管理器",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (r != MessageBoxResult.Yes) return;

        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        bool wasElevated = _lastResult != null && _lastResult.IsElevated;
        SetBusyBanner("正在安全重启 Windows 资源管理器...", target);

        Task.Run(() =>
        {
            FLElevated.RestartExplorer();
            RescanAfterDelay(target, wasElevated, 800);
        });
    }

    private bool ConfirmDeleteIfRisky(string target)
    {
        if (FLNative.MayBypassRecycleBin(target))
        {
            var r = SafeMessageBox(
                "目标位于移动磁盘或网络共享路径：\n" + target + "\n\nWindows 在此类位置删除文件时可能无法进入回收站而是永久删除，确定继续吗？",
                "永久删除风险提示",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            return r == MessageBoxResult.Yes;
        }
        return true;
    }

    private void TryRecycleTargetAsync(string prefixNotice, bool alreadyConfirmed = false)
    {
        if (_isBusy) return;
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        if (string.IsNullOrEmpty(target)) return;

        string block = FLNative.GetDeleteBlockReason(target);
        if (block != null)
        {
            SafeMessageBox(block, "安全拦截", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!File.Exists(target) && !Directory.Exists(target))
        {
            StartScan(target, false);
            return;
        }
        if (!alreadyConfirmed && !ConfirmDeleteIfRisky(target)) return;

        bool wasElevated = _lastResult != null && _lastResult.IsElevated;
        SetBusyBanner("正在移入回收站...", target);

        Task.Run(() =>
        {
            int code = FLNative.MoveToRecycleBin(target);
            bool gone = code == 0 && !File.Exists(target) && !Directory.Exists(target);
            SafeUi(() =>
            {
                _isBusy = false;
                if (gone)
                {
                    _statusBanner.Visibility = Visibility.Visible;
                    _statusBanner.Background = _th.SuccessSoft;
                    _statusBanner.BorderBrush = _th.Success;
                    _statusTitle.Foreground = _th.Success;
                    _statusTitle.Text = string.IsNullOrEmpty(prefixNotice)
                        ? "已成功移入回收站！"
                        : (prefixNotice + "，并已移入回收站！");
                    _statusSub.Text = target;
                    _listPanel.Children.Clear();
                    _rowChecks.Clear();
                    UpdateBatchButtons();
                }
                else
                {
                    SafeMessageBox(
                        "未能移入回收站（错误码 " + code + "），目标可能仍被其他句柄、模块映射或高权限进程占用。\n将重新扫描当前占用情况。",
                        "未能删除",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    StartScan(target, wasElevated, prefixNotice);
                }
            });
        });
    }
}

// ==================== src/Host.cs ====================
public static class FLHost
{
    private const string PropKey = "FileLockFinder_Window_Instance_v1";

    public static void Show(IEnumerable<string> droppedFiles = null, string param = null)
    {
        // Capture foreground window BEFORE creating/activating our WPF window
        IntPtr fgHwnd = FLNative.GetForegroundWindow();

        string initialTarget = ResolveInitialTarget(fgHwnd, droppedFiles, param);
        string clipboardHint = FLExplorer.TryGetClipboardPath();

        FLWindow win = GetOrCreateWindow();
        win.Present(initialTarget, clipboardHint);
    }

    private static string ResolveInitialTarget(IntPtr fgHwnd, IEnumerable<string> droppedFiles, string param)
    {
        // 1. Explicit param (e.g. passed from another action or context menu)
        if (!string.IsNullOrWhiteSpace(param) && !param.StartsWith("__", StringComparison.Ordinal))
        {
            string p = param.Trim().Trim('"');
            if (File.Exists(p) || Directory.Exists(p)) return p;
        }

        // 2. Files dragged onto the Quicker button
        if (droppedFiles != null)
        {
            foreach (string f in droppedFiles)
            {
                if (!string.IsNullOrWhiteSpace(f) && (File.Exists(f) || Directory.Exists(f)))
                    return f;
            }
        }

        // 3. Foreground Explorer selection (including behind "Folder In Use" dialog)
        string exp = FLExplorer.DetectTargetFromExplorer(fgHwnd);
        if (!string.IsNullOrEmpty(exp)) return exp;

        // 4. Special param "__clipboard__" forces scanning clipboard path
        if (param == "__clipboard__")
        {
            string cb = FLExplorer.TryGetClipboardPath();
            if (!string.IsNullOrEmpty(cb)) return cb;
        }

        return null;
    }

    private static FLWindow GetOrCreateWindow()
    {
        var app = Application.Current;
        if (app != null && app.Properties.Contains(PropKey))
        {
            object existing = app.Properties[PropKey];
            var same = existing as FLWindow;
            if (same != null)
            {
                try
                {
                    var _ = same.IsVisible;
                    return same;
                }
                catch { }
            }
            else if (existing is Window)
            {
                try { ((Window)existing).Close(); } catch { }
            }
        }

        var win = new FLWindow();
        if (app != null) app.Properties[PropKey] = win;
        win.Closed += (s, e) =>
        {
            try
            {
                if (app != null && ReferenceEquals(app.Properties[PropKey], win))
                    app.Properties.Remove(PropKey);
            }
            catch { }
        };
        return win;
    }
}
