using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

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
