using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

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
