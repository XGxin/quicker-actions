import json, os, subprocess, threading, queue, time

EXE = r"C:\Program Files\Quicker\quicker.mcp.exe"
ROOT = os.path.dirname(os.path.abspath(__file__))
ACTION_TITLE = "查找解除文件占用"
OLD_TITLES = ["查找解除文件占用", "查找文件占用"]
ACTION_DESC = "零依赖一键查找并无损解除文件/文件夹占用，不关闭原软件即可释放句柄并安全移入回收站；支持查看命令行与具体子路径、切换窗口、结束进程及管理员深度扫描"


class Mcp:
    def __init__(self):
        self.p = subprocess.Popen([EXE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.q = queue.Queue()
        self.nid = 0
        threading.Thread(target=self._rd, daemon=True).start()
        threading.Thread(target=self._err, daemon=True).start()
        self.call("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "file-lock-finder-installer", "version": "1.0"}
        })
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _rd(self):
        for line in self.p.stdout:
            self.q.put(line.decode("utf-8", "replace"))

    def _err(self):
        for line in self.p.stderr:
            pass

    def _send(self, obj):
        self.p.stdin.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def call(self, method, params, timeout=180):
        self.nid += 1
        rid = self.nid
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        end = time.time() + timeout
        while time.time() < end:
            try:
                line = self.q.get(timeout=1)
            except queue.Empty:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg
        return {"error": "timeout"}

    def tool(self, name, args, timeout=180):
        r = self.call("tools/call", {"name": name, "arguments": args}, timeout=timeout)
        if "error" in r:
            return {"_rpc_error": r["error"]}
        blocks = r.get("result", {}).get("content", [])
        texts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
        full = "\n".join(texts)
        try:
            return json.loads(texts[0])
        except Exception:
            return {"_raw": full}

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.wait(3)
        except Exception:
            self.p.kill()


def main():
    m = Mcp()
    try:
        # 1. Import custom Fluent SVG icon (assets/icon.svg)
        icon_ref = None
        svg_path = os.path.join(ROOT, "assets", "icon.svg")
        if os.path.exists(svg_path):
            svg_text = open(svg_path, encoding="utf-8").read()
            imp = m.tool("quicker_import_icon", {"source": {"kind": "svg", "text": svg_text}})
            print("ICON_IMPORT_SVG:", json.dumps(imp, ensure_ascii=False)[:600])
            icon_ref = imp.get("icon") or imp.get("ref") or (imp.get("data", {}) if isinstance(imp.get("data"), dict) else {}).get("icon")
        if not icon_ref:
            ic = m.tool("quicker_icons_read", {"op": "search_catalog", "groups": [["unlock", "lock", "key"]], "limit": 8})
            for item in (ic.get("items") or []):
                if isinstance(item, dict) and item.get("id"):
                    imp = m.tool("quicker_import_icon", {"source": {"kind": "catalog", "id": item["id"]}})
                    icon_ref = imp.get("icon") or imp.get("ref")
                    break

        # 2. Check existing (including old title) or create
        existing = []
        for t in OLD_TITLES:
            srch = m.tool("quicker_search", {"query": t, "scope": "all"})
            existing = [x for x in srch.get("items", []) if x.get("title") == t]
            if existing:
                break
        if existing:
            aid = existing[0].get("actionId") or existing[0].get("id")
            op = m.tool("quicker_open", {"actionId": aid})
            print("OPEN:", json.dumps(op, ensure_ascii=False)[:1000])
        else:
            op = m.tool("quicker_create", {
                "title": ACTION_TITLE,
                "description": ACTION_DESC,
                "creationItemKey": "xaction",
                "requestId": "file-lock-finder-create-v1"
            })
            print("CREATE:", json.dumps(op, ensure_ascii=False)[:1200])
            if op.get("ok") is False or op.get("_rpc_error"):
                return
            aid = op.get("actionId")

        # 3. Read current info.yaml
        info = m.tool("read_file", {"path": "info.yaml"})
        print("INFO_YAML:\n", info.get("content", info))

        # 4. Write files/FileLockFinder.cs
        cs_code = open(os.path.join(ROOT, "dist", "FileLockFinder.cs"), encoding="utf-8").read()
        w_cs = m.tool("write_file", {"path": "files/FileLockFinder.cs", "content": cs_code, "overwrite": True})
        print("WRITE_CS:", json.dumps(w_cs, ensure_ascii=False)[:600])

        # 5. Write program.source.yaml
        yaml_body = """$schema: quicker.program.source.v1
steps:
  - csscript:
      script:
        file: files/FileLockFinder.cs
      runOnUiThread: ui
      enableCache: true
"""
        w_prog = m.tool("write_file", {"path": "program.source.yaml", "content": yaml_body, "overwrite": True})
        print("WRITE_PROG:", json.dumps(w_prog, ensure_ascii=False)[:600])

        # 6. Update info.yaml (title + description + icon + contextMenu)
        info_txt = info.get("content", "")
        if info_txt:
            lines = info_txt.splitlines()
            new_lines = []
            replaced_title = False
            replaced_desc = False
            replaced_icon = False
            in_ctx = False
            for ln in lines:
                if in_ctx:
                    if ln.startswith("  ") or ln.strip() == "":
                        continue
                    in_ctx = False
                if ln.startswith("title:"):
                    new_lines.append(f"title: {ACTION_TITLE}")
                    replaced_title = True
                    continue
                if ln.startswith("description:"):
                    new_lines.append(f"description: {ACTION_DESC}")
                    replaced_desc = True
                    continue
                if ln.startswith("icon:"):
                    if icon_ref:
                        new_lines.append(f'icon: "{icon_ref}"')
                    else:
                        new_lines.append('icon: "fa:Solid_UnlockAlt"')
                    replaced_icon = True
                    continue
                if ln.startswith("contextMenu:"):
                    in_ctx = True
                    continue
                new_lines.append(ln)
            if not replaced_title:
                new_lines.append(f"title: {ACTION_TITLE}")
            if not replaced_desc:
                new_lines.append(f"description: {ACTION_DESC}")
            if not replaced_icon:
                new_lines.append(f'icon: "{icon_ref or "fa:Solid_UnlockAlt"}"')
            new_lines.append("contextMenu: |-")
            new_lines.append("  扫描剪贴板中的路径|__clipboard__")
            w_info = m.tool("write_file", {"path": "info.yaml", "content": "\n".join(new_lines) + "\n", "overwrite": True})
            print("WRITE_INFO:", json.dumps(w_info, ensure_ascii=False)[:600])

        # 7. Check
        chk = m.tool("quicker_check", {"purpose": "authoring"})
        print("CHECK:", json.dumps(chk, ensure_ascii=False)[:2000])

        # 8. Save
        sv = m.tool("quicker_save", {"summary": "查找解除文件占用 v3（商店发布版）：修复全部 P0/P1/P2 问题——Windows 命令行反斜杠安全转义、句柄查询看门狗线程隔离防竞态与句柄泄漏、全异步非阻塞 UI、根目录/系统目录删除保护、x86/x64 回收站 ABI 兼容、Win11 多标签与桌面选中项识别、程序化解锁图标及相对路径展示"})
        print("SAVE:", json.dumps(sv, ensure_ascii=False)[:1500])

        # 9. Promote to global panel if still in staging
        if sv.get("saved") and sv.get("location") == "暂存区" and aid:
            pr = m.tool("quicker_promote", {"actionId": aid, "sceneExe": "_global"})
            print("PROMOTE:", json.dumps(pr, ensure_ascii=False)[:1500])
    finally:
        m.close()


if __name__ == "__main__":
    main()
