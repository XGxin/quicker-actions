# 查找解除文件占用（FileLockFinder）

面向 **Quicker 2.x / 1.x** 的零第三方依赖原生 C# + WPF 动作，一键排查删除、移动或重命名文件/文件夹时提示「文件/文件夹正在使用」的具体占用进程，并支持**不关闭原软件直接无损解除占用**。

- **Quicker 动作库主页**：https://getquicker.net/Sharedaction?code=26622e74-77b6-4c34-9c79-b244fa68de65

## 界面预览

![扫描占用列表](assets/screenshots/01_scan_locks.png)

![无损释放后安全删除](assets/screenshots/02_unlocked_clean.png)

## 呼出方式

- **Quicker 全局面板**：在资源管理器（支持 Win11 多标签当前页及桌面）选中文件或文件夹，即使已弹出「文件夹正在使用」提示框，直接点击「查找解除文件占用」即可自动识别目标并扫描。
- **拖入 / 选择 / 剪贴板**：支持将文件或文件夹拖到 Quicker 按钮或窗口内；右键按钮支持「扫描剪贴板中的路径」。
- **快捷键**：`F5` 重新扫描，`Esc` 关闭窗口，`Enter` 扫描输入框路径。

## 三层原生检测原理

1. **Windows Restart Manager (`rstrtmgr.dll`)**：快速捕获常规文件占用。
2. **NT 系统扩展句柄枚举 (`NtQuerySystemInformation` + `GetFinalPathNameByHandleW`)**：穿透任意深层子目录，定位整个文件夹、终端工作目录（CWD）与子文件占用句柄，内置隔离看门狗线程防止在同步命名管道句柄上卡死。
3. **进程可执行文件与已加载模块扫描 (`EnumProcessModulesEx`)**：捕获正在运行的 EXE 本体及加载的 DLL 模块。

## 主要功能

- **Quicker 2 深色简约界面**：哑光深炭灰配色（`#212226` / `#1C1D20` / `#2B2D31`）+ 冰蓝点缀（`#4EA1F3`）+ Windows 原生深色标题栏与自定义深色滚动条/复选框。
- **无损解除占用（不关闭原软件）**：基于 `DuplicateHandle(DUPLICATE_CLOSE_SOURCE)` 远程句柄关闭技术，关闭前二次校验句柄路径防误关；支持单行 **「解除占用」** 及底部批量 **「解除选中占用 / 解除并移入回收站」**，并支持高权限进程的管理员提权解锁。
- **完整进程信息**：展示图标、友好名称、进程名、PID、窗口标题、完整命令行（点击复制）与相对子路径（可展开、悬停看全路径、点击复制）。
- **安全防护与兜底**：禁止删除盘符根目录与系统核心目录，移动盘/网络共享删除前二次确认，常规删除默认走回收站；支持切换窗口、打开程序位置、重启资源管理器及结束进程兜底。

## 本地构建与同步

```powershell
python build.py
dotnet build harness/FileLockFinderHarness.csproj -c Release
python install_quicker.py
```
