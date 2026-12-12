using System;
using System.Collections.Generic;
using System.Windows;
using Quicker.Public;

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
