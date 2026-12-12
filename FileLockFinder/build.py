"""Merge FileLockFinder src/*.cs + quicker/Entry.cs into dist/FileLockFinder.cs
and embed the standalone elevated helper C# source (for on-demand UAC scanning)."""
import base64
import os
import re

ROOT = os.path.dirname(os.path.abspath(__file__))

CORE_HELPER_FILES = [
    os.path.join(ROOT, "src", "Models.cs"),
    os.path.join(ROOT, "src", "Native.cs"),
    os.path.join(ROOT, "src", "Scanner.cs"),
]

ALL_SRC_FILES = [
    os.path.join(ROOT, "quicker", "Entry.cs"),
    os.path.join(ROOT, "src", "Models.cs"),
    os.path.join(ROOT, "src", "Native.cs"),
    os.path.join(ROOT, "src", "Scanner.cs"),
    os.path.join(ROOT, "src", "Elevated.cs"),
    os.path.join(ROOT, "src", "ExplorerHelper.cs"),
    os.path.join(ROOT, "src", "Theme.cs"),
    os.path.join(ROOT, "src", "Window.cs"),
    os.path.join(ROOT, "src", "Host.cs"),
]

OUT_PATH = os.path.join(ROOT, "dist", "FileLockFinder.cs")
HELPER_PREVIEW_PATH = os.path.join(ROOT, "dist", "ElevatedHelper.cs")

USING_RE = re.compile(r"^\s*using\s+[A-Za-z0-9_.\s=]+;\s*$")

HELPER_MAIN = """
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
            File.WriteAllText(outFile, rep.ClosedCount + "\\t" + rep.FailedCount, Encoding.UTF8);
            return 0;
        }
        FLScanResult res = FLScanner.Scan(target);
        string payload = FLScanner.SerializeResult(res);
        File.WriteAllText(outFile, payload, Encoding.UTF8);
        return 0;
    }
}
"""


def collect_files(paths):
    usings = []
    seen = set()
    bodies = []
    for path in paths:
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        lines = open(path, encoding="utf-8").read().splitlines()
        body = []
        in_header = True
        for line in lines:
            if in_header and (USING_RE.match(line) or line.strip() == ""):
                if USING_RE.match(line):
                    u = line.strip()
                    if u not in seen:
                        seen.add(u)
                        usings.append(u)
                continue
            in_header = False
            body.append(line)
        bodies.append((rel, "\n".join(body).strip()))

    def sort_key(u):
        if u.startswith("using System"):
            return (0, u)
        if u.startswith("using Microsoft"):
            return (1, u)
        return (2, u)

    usings.sort(key=sort_key)
    return usings, bodies


def build():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)

    # 1. Build standalone C# 5 compatible elevated helper source
    h_usings, h_bodies = collect_files(CORE_HELPER_FILES)
    helper_src = (
        "\n".join(h_usings)
        + "\n\n"
        + "\n\n".join(f"// ---- {rel} ----\n{body}" for rel, body in h_bodies)
        + "\n"
        + HELPER_MAIN.strip()
        + "\n"
    )
    with open(HELPER_PREVIEW_PATH, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(helper_src)

    helper_b64 = base64.b64encode(helper_src.encode("utf-8")).decode("ascii")

    # 2. Build merged Quicker csscript file
    usings, bodies = collect_files(ALL_SRC_FILES)
    rendered_bodies = []
    for rel, body in bodies:
        if rel.endswith("Elevated.cs"):
            body = body.replace(
                'public static string HelperSourceBase64 = "";',
                f'public static string HelperSourceBase64 = "{helper_b64}";',
            )
        rendered_bodies.append(f"// ==================== {rel} ====================\n{body}")

    header = [
        "//.cs",
        "// Quicker 查找解除文件占用 (FileLockFinder)",
        "// 由 build.py 自动合并生成，请修改 src/*.cs 后重新构建。",
        "",
    ]
    out = "\n".join(header + usings) + "\n\n" + "\n\n".join(rendered_bodies) + "\n"
    with open(OUT_PATH, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(out)

    print(f"Built {OUT_PATH} ({len(out)} chars, {out.count(chr(10))} lines)")
    print(f"Built {HELPER_PREVIEW_PATH} ({len(helper_src)} chars, b64={len(helper_b64)} chars)")


if __name__ == "__main__":
    build()
