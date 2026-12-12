using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System;

// ---- src/Models.cs ----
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

// ---- src/Native.cs ----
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

// ---- src/Scanner.cs ----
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
public static class FLElevatedProgram
{
    public static int Main(string[] args)
    {
        string mode = "scan";
        string target = null;
        string outFile = null;
        string pidsRaw = "";
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--scan" && i + 1 < args.Length) { mode = "scan"; target = args[++i]; }
            else if (args[i] == "--unlock" && i + 1 < args.Length) { mode = "unlock"; target = args[++i]; }
            else if (args[i] == "--pids" && i + 1 < args.Length) pidsRaw = args[++i];
            else if (args[i] == "--out" && i + 1 < args.Length) outFile = args[++i];
        }
        if (string.IsNullOrEmpty(target) || string.IsNullOrEmpty(outFile))
            return 2;
        if (mode == "unlock")
        {
            var pids = new List<int>();
            string[] parts = pidsRaw.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                int pid;
                if (int.TryParse(parts[i].Trim(), out pid)) pids.Add(pid);
            }
            FLUnlockReport rep = FLScanner.UnlockHandlesByPids(target, pids);
            File.WriteAllText(outFile, rep.ClosedCount + "\t" + rep.FailedCount, Encoding.UTF8);
            return 0;
        }
        FLScanResult res = FLScanner.Scan(target);
        string payload = FLScanner.SerializeResult(res);
        File.WriteAllText(outFile, payload, Encoding.UTF8);
        return 0;
    }
}
