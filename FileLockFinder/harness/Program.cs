using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--selftest")
        {
            return RunSelfTest();
        }

        var app = new Application();
        app.ShutdownMode = ShutdownMode.OnLastWindowClose;
        string target = args.Length > 0 ? args[0] : null;
        var win = new FLWindow();
        app.MainWindow = win;
        win.Present(target, FLExplorer.TryGetClipboardPath());
        app.Run();
        return 0;
    }

    private static int RunSelfTest()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "FLF_UnlockTest_" + Guid.NewGuid().ToString("N"));
        string subDir = Path.Combine(tempDir, "nested");
        string lockedFile = Path.Combine(subDir, "busy.txt");
        Directory.CreateDirectory(subDir);
        File.WriteAllText(lockedFile, "hello unlock test", Encoding.UTF8);

        var log = new StringBuilder();
        Process holderFile = null;
        Process holderCwd = null;

        try
        {
            // 0. Unit checks: QuoteArg, DeleteBlockReason, AppIcon
            bool quoteOk = FLNative.QuoteArg(@"C:\") == "\"C:\\\\\"" &&
                           FLNative.QuoteArg(@"D:\a b\") == "\"D:\\a b\\\\\"" &&
                           FLNative.QuoteArg("a\"b\\") == "\"a\\\"b\\\\\"";
            bool blockOk = FLNative.GetDeleteBlockReason(@"C:\") != null &&
                           FLNative.GetDeleteBlockReason(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) != null &&
                           FLNative.GetDeleteBlockReason(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) != null &&
                           FLNative.GetDeleteBlockReason(tempDir) == null;
            bool iconOk = FLTheme.CreateAppIcon() != null;

            // 1. Child process holding an exclusive FileStream on nested\busy.txt
            holderFile = Process.Start(new ProcessStartInfo("powershell.exe",
                "-NoProfile -Command \"$fs = [System.IO.File]::Open('" + lockedFile.Replace("'", "''") + "', 'Open', 'ReadWrite', 'None'); Start-Sleep -Seconds 25\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true
            });

            // 2. Child process whose CWD is tempDir
            holderCwd = Process.Start(new ProcessStartInfo("powershell.exe",
                "-NoProfile -Command \"Start-Sleep -Seconds 25\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = tempDir
            });

            Thread.Sleep(1500);

            bool blockedBeforeUnlock = false;
            try { Directory.Delete(tempDir, true); }
            catch { blockedBeforeUnlock = true; }

            // 3. Scan the folder
            var resDir = FLScanner.Scan(tempDir);
            bool foundFileHolder = false;
            bool foundCwdHolder = false;
            log.AppendLine("DIR_SCAN elapsed=" + resDir.ElapsedMs + "ms matches=" + resDir.Entries.Count);
            foreach (var e in resDir.Entries)
            {
                log.AppendLine("  MATCH pid=" + e.Pid + " name=" + e.ProcessName + " handles=" + e.Handles.Count + " kinds=" + string.Join(",", e.LockKinds));
                if (holderFile != null && e.Pid == holderFile.Id && e.Handles.Count > 0) foundFileHolder = true;
                if (holderCwd != null && e.Pid == holderCwd.Id && e.Handles.Count > 0) foundCwdHolder = true;
            }

            // 4. Round-trip serialization check
            string ser = FLScanner.SerializeResult(resDir);
            var deser = FLScanner.DeserializeResult(ser);
            int totalHandlesOrig = 0, totalHandlesDeser = 0;
            foreach (var e in resDir.Entries) totalHandlesOrig += e.Handles.Count;
            foreach (var e in deser.Entries) totalHandlesDeser += e.Handles.Count;
            bool serOk = deser.Entries.Count == resDir.Entries.Count && totalHandlesOrig == totalHandlesDeser && totalHandlesOrig >= 2;

            // 5. UNLOCK handles WITHOUT killing either process!
            var unlockRep = FLScanner.UnlockHandles(tempDir, resDir.Entries);
            log.AppendLine("UNLOCK closed=" + unlockRep.ClosedCount + " failed=" + unlockRep.FailedCount + " denied=" + unlockRep.AccessDeniedPids.Count);
            Thread.Sleep(150);

            bool bothAlive = holderFile != null && !holderFile.HasExited && holderCwd != null && !holderCwd.HasExited;
            bool deletedAfterUnlock = false;
            try
            {
                Directory.Delete(tempDir, true);
                deletedAfterUnlock = !Directory.Exists(tempDir);
            }
            catch (Exception ex)
            {
                log.AppendLine("DELETE_ERR=" + ex.Message);
            }

            log.AppendLine("ASSERT quoteOk=" + quoteOk +
                " blockOk=" + blockOk +
                " iconOk=" + iconOk +
                " blockedBeforeUnlock=" + blockedBeforeUnlock +
                " foundFileHolder=" + foundFileHolder +
                " foundCwdHolder=" + foundCwdHolder +
                " serOk=" + serOk +
                " closedCount=" + unlockRep.ClosedCount +
                " bothStillAlive=" + bothAlive +
                " deletedAfterUnlock=" + deletedAfterUnlock);

            File.WriteAllText(Path.Combine(Path.GetTempPath(), "flf_selftest_out.txt"), log.ToString(), Encoding.UTF8);
            return (quoteOk && blockOk && iconOk && blockedBeforeUnlock && foundFileHolder && foundCwdHolder && serOk && unlockRep.ClosedCount >= 2 && bothAlive && deletedAfterUnlock) ? 0 : 1;
        }
        finally
        {
            try { if (holderFile != null && !holderFile.HasExited) holderFile.Kill(); } catch { }
            try { if (holderCwd != null && !holderCwd.HasExited) holderCwd.Kill(); } catch { }
            Thread.Sleep(200);
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }
}
