using System;
using System.Collections.Generic;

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
