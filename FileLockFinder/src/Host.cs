using System;
using System.Collections.Generic;
using System.IO;
using System.Windows;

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
