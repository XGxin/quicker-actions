using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public static class FLElevated
{
    // Populated by build.py with base64-encoded UTF-8 source of the standalone elevated scanner helper.
    public static string HelperSourceBase64 = "";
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
