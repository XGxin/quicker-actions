using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;

public class FLWindow : Window
{
    private readonly FLTheme _th;
    private TextBox _pathBox;
    private Border _clipboardBar;
    private TextBlock _clipboardText;
    private string _clipboardCandidate;

    private Border _statusBanner;
    private TextBlock _statusTitle;
    private TextBlock _statusSub;

    private StackPanel _listPanel;
    private Border _dropOverlay;
    private CheckBox _selectAllBox;
    private Border _btnUnlockSelected;
    private Border _btnUnlockAndDelete;
    private Border _btnKillSelected;
    private Border _btnAdminScanHeader;
    private TextBlock _privilegeBadgeText;

    private FLScanResult _lastResult;
    private readonly Dictionary<int, CheckBox> _rowChecks = new Dictionary<int, CheckBox>();
    private bool _isBusy;
    private bool _isClosed;
    private int _scanSeq;

    public FLWindow()
    {
        _th = FLTheme.Quicker2Dark();
        Title = "查找解除文件占用";
        Width = 820;
        Height = 590;
        MinWidth = 680;
        MinHeight = 450;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = _th.Bg;
        Foreground = _th.Text;
        FontFamily = FLTheme.UiFont;
        AllowDrop = true;

        var appIcon = FLTheme.CreateAppIcon();
        if (appIcon != null) Icon = appIcon;

        FLTheme.ApplyDarkScrollBarResources(this, _th);

        SourceInitialized += (s, e) =>
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            FLNative.ApplyDarkTitleBar(hwnd, _th.IsDark, _th.CaptionColorRef);
        };
        Closed += (s, e) => { _isClosed = true; _scanSeq++; };

        BuildUi();
        HookEvents();
    }

    public void Present(string initialTarget, string clipboardHint)
    {
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();

        UpdateClipboardChip(clipboardHint, initialTarget);

        if (!string.IsNullOrWhiteSpace(initialTarget))
        {
            string norm = FLNative.NormalizeWin32Path(initialTarget);
            _pathBox.Text = norm;
            StartScan(norm, false);
        }
        else if (string.IsNullOrWhiteSpace(_pathBox.Text))
        {
            RenderInitialEmpty();
        }
    }

    private void SafeUi(Action action)
    {
        if (_isClosed) return;
        Dispatcher.BeginInvoke(new Action(() =>
        {
            if (_isClosed) return;
            action();
        }));
    }

    private MessageBoxResult SafeMessageBox(string text, string caption, MessageBoxButton buttons, MessageBoxImage icon)
    {
        if (_isClosed || !IsVisible)
            return MessageBox.Show(text, caption, buttons, icon);
        return MessageBox.Show(this, text, caption, buttons, icon);
    }

    private void BuildUi()
    {
        var outerGrid = new Grid();
        var root = new DockPanel { LastChildFill = true };

        // 1. Header
        var header = new Border
        {
            Background = _th.HeaderBg,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(0, 0, 0, 1),
            Padding = new Thickness(16, 12, 16, 12)
        };
        var headerStack = new StackPanel();

        var topRow = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };

        var rightBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        DockPanel.SetDock(rightBtns, Dock.Right);

        var btnRefresh = FLTheme.ActionButton(_th, "重新扫描", () => TriggerScanFromInput(false), "default", "重新扫描当前路径 (F5)", 30, 12);
        btnRefresh.Margin = new Thickness(0, 0, 8, 0);
        rightBtns.Children.Add(btnRefresh);

        _btnAdminScanHeader = FLTheme.ActionButton(_th, "管理员扫描", () => TriggerScanFromInput(true), "accent-soft", "以管理员权限扫描系统和高权限进程", 30, 12);
        if (FLNative.IsAdministrator()) _btnAdminScanHeader.Visibility = Visibility.Collapsed;
        rightBtns.Children.Add(_btnAdminScanHeader);

        topRow.Children.Add(rightBtns);

        var titleGroup = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        titleGroup.Children.Add(new Border
        {
            Width = 3.5,
            Height = 16,
            CornerRadius = new CornerRadius(2),
            Background = _th.AccentBar,
            Margin = new Thickness(0, 0, 9, 0),
            VerticalAlignment = VerticalAlignment.Center
        });
        titleGroup.Children.Add(new TextBlock
        {
            Text = "查找解除文件占用",
            FontSize = 15.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = _th.Text,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 10, 0)
        });

        bool isAdmin = FLNative.IsAdministrator();
        var badge = new Border
        {
            Background = isAdmin ? _th.SuccessSoft : _th.AccentSoft,
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(7, 2, 7, 2),
            VerticalAlignment = VerticalAlignment.Center
        };
        _privilegeBadgeText = new TextBlock
        {
            Text = isAdmin ? "管理员模式" : "普通模式",
            FontSize = 11,
            FontWeight = FontWeights.Medium,
            Foreground = isAdmin ? _th.Success : _th.AccentBar
        };
        badge.Child = _privilegeBadgeText;
        titleGroup.Children.Add(badge);

        topRow.Children.Add(titleGroup);
        headerStack.Children.Add(topRow);

        // Path row (rounded input border matching Quicker 2 aesthetic)
        var pathRow = new DockPanel();
        var pickBtns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(8, 0, 0, 0) };
        DockPanel.SetDock(pickBtns, Dock.Right);

        var btnPickFile = FLTheme.ActionButton(_th, "选文件", OnPickFile, "default", "选择要检查的文件", 32, 10);
        btnPickFile.Margin = new Thickness(0, 0, 6, 0);
        var btnPickFolder = FLTheme.ActionButton(_th, "选文件夹", OnPickFolder, "default", "选择要检查的文件夹", 32, 10);
        btnPickFolder.Margin = new Thickness(0, 0, 6, 0);
        var btnReveal = FLTheme.ActionButton(_th, "定位", OnRevealTarget, "default", "在资源管理器中显示目标", 32, 10);

        pickBtns.Children.Add(btnPickFile);
        pickBtns.Children.Add(btnPickFolder);
        pickBtns.Children.Add(btnReveal);
        pathRow.Children.Add(pickBtns);

        var pathBorder = new Border
        {
            Height = 32,
            Background = _th.InputBg,
            BorderBrush = _th.BorderStrong,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 0, 8, 0)
        };
        _pathBox = new TextBox
        {
            FontFamily = FLTheme.UiFont,
            FontSize = 13,
            Background = Brushes.Transparent,
            Foreground = _th.Text,
            CaretBrush = _th.AccentBar,
            SelectionBrush = _th.Accent,
            BorderThickness = new Thickness(0),
            VerticalContentAlignment = VerticalAlignment.Center,
            ToolTip = "输入或粘贴文件/文件夹路径后按 Enter 扫描，也可直接拖入窗口"
        };
        _pathBox.GotFocus += (s, e) => pathBorder.BorderBrush = _th.AccentBar;
        _pathBox.LostFocus += (s, e) => pathBorder.BorderBrush = _th.BorderStrong;
        pathBorder.Child = _pathBox;
        pathRow.Children.Add(pathBorder);
        headerStack.Children.Add(pathRow);

        // Optional clipboard chip
        _clipboardBar = new Border
        {
            Visibility = Visibility.Collapsed,
            Margin = new Thickness(0, 8, 0, 0),
            Background = _th.AccentSoft,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 6, 10, 6)
        };
        var cbDock = new DockPanel();
        var cbScanBtn = FLTheme.ActionButton(_th, "扫描此路径", () =>
        {
            if (!string.IsNullOrEmpty(_clipboardCandidate))
            {
                string norm = FLNative.NormalizeWin32Path(_clipboardCandidate);
                _pathBox.Text = norm;
                _clipboardBar.Visibility = Visibility.Collapsed;
                StartScan(norm, false);
            }
        }, "primary", null, 24, 10, 11.5);
        DockPanel.SetDock(cbScanBtn, Dock.Right);
        cbDock.Children.Add(cbScanBtn);

        _clipboardText = new TextBlock
        {
            FontSize = 12,
            Foreground = _th.AccentBar,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
            Margin = new Thickness(0, 0, 10, 0)
        };
        cbDock.Children.Add(_clipboardText);
        _clipboardBar.Child = cbDock;
        headerStack.Children.Add(_clipboardBar);

        header.Child = headerStack;
        DockPanel.SetDock(header, Dock.Top);
        root.Children.Add(header);

        // 2. Footer
        var footer = new Border
        {
            Background = _th.FooterBg,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(16, 10, 16, 10)
        };
        var footerDock = new DockPanel();

        var hintText = new TextBlock
        {
            Text = "F5 刷新 · Esc 关闭 · 支持拖入",
            FontSize = 11.5,
            Foreground = _th.TextSubtle,
            VerticalAlignment = VerticalAlignment.Center
        };
        DockPanel.SetDock(hintText, Dock.Right);
        footerDock.Children.Add(hintText);

        var batchPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _selectAllBox = new CheckBox
        {
            Content = "全选",
            Foreground = _th.TextMuted,
            FontFamily = FLTheme.UiFont,
            FontSize = 12.5,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 12, 0)
        };
        _selectAllBox.Click += (s, e) => OnToggleSelectAll();
        batchPanel.Children.Add(_selectAllBox);

        _btnUnlockSelected = FLTheme.ActionButton(_th, "解除选中占用", () => UnlockSelected(false), "primary", "不关闭软件，直接释放勾选进程占用的文件/目录句柄", 30, 12);
        _btnUnlockSelected.Margin = new Thickness(0, 0, 8, 0);
        batchPanel.Children.Add(_btnUnlockSelected);

        _btnUnlockAndDelete = FLTheme.ActionButton(_th, "解除并移入回收站", () => UnlockSelected(true), "success", "不关闭软件，先释放占用句柄再将目标安全移入回收站", 30, 12);
        _btnUnlockAndDelete.Margin = new Thickness(0, 0, 8, 0);
        batchPanel.Children.Add(_btnUnlockAndDelete);

        _btnKillSelected = FLTheme.ActionButton(_th, "结束选中进程", () => KillSelected(), "danger-soft", "当仅解除句柄无法释放（如已加载 DLL/程序本体）时，可强制结束进程", 30, 11);
        batchPanel.Children.Add(_btnKillSelected);

        footerDock.Children.Add(batchPanel);
        footer.Child = footerDock;
        DockPanel.SetDock(footer, Dock.Bottom);
        root.Children.Add(footer);

        // 3. Body
        var bodyDock = new DockPanel { LastChildFill = true, Margin = new Thickness(16, 12, 16, 12) };

        _statusBanner = new Border
        {
            Background = _th.Surface,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(14, 10, 14, 10),
            Margin = new Thickness(0, 0, 0, 10),
            Visibility = Visibility.Collapsed
        };
        var sbTexts = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        _statusTitle = new TextBlock { FontSize = 13.5, FontWeight = FontWeights.SemiBold, Foreground = _th.Text };
        _statusSub = new TextBlock { FontSize = 12, Foreground = _th.TextMuted, Margin = new Thickness(0, 3, 0, 0), TextWrapping = TextWrapping.Wrap };
        sbTexts.Children.Add(_statusTitle);
        sbTexts.Children.Add(_statusSub);
        _statusBanner.Child = sbTexts;

        DockPanel.SetDock(_statusBanner, Dock.Top);
        bodyDock.Children.Add(_statusBanner);

        var scroller = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        _listPanel = new StackPanel();
        scroller.Content = _listPanel;
        bodyDock.Children.Add(scroller);

        root.Children.Add(bodyDock);
        outerGrid.Children.Add(root);

        // Drag-over overlay
        _dropOverlay = new Border
        {
            Visibility = Visibility.Collapsed,
            Background = new SolidColorBrush(Color.FromArgb(215, 24, 25, 29)),
            BorderBrush = _th.AccentBar,
            BorderThickness = new Thickness(2),
            Margin = new Thickness(12),
            CornerRadius = new CornerRadius(10),
            IsHitTestVisible = false,
            Child = new TextBlock
            {
                Text = "松开鼠标以立即查找占用并解除锁定",
                FontSize = 17,
                FontWeight = FontWeights.SemiBold,
                Foreground = _th.AccentBar,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            }
        };
        outerGrid.Children.Add(_dropOverlay);

        Content = outerGrid;
        UpdateBatchButtons();
    }

    private void HookEvents()
    {
        KeyDown += (s, e) =>
        {
            if (e.Key == Key.Escape)
            {
                e.Handled = true;
                Close();
            }
            else if (e.Key == Key.F5)
            {
                e.Handled = true;
                TriggerScanFromInput(false);
            }
        };

        _pathBox.KeyDown += (s, e) =>
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                TriggerScanFromInput(false);
            }
        };

        PreviewDragOver += (s, e) =>
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                e.Effects = DragDropEffects.Copy;
                _dropOverlay.Visibility = Visibility.Visible;
                e.Handled = true;
            }
        };
        PreviewDragLeave += (s, e) => _dropOverlay.Visibility = Visibility.Collapsed;
        PreviewDrop += (s, e) =>
        {
            _dropOverlay.Visibility = Visibility.Collapsed;
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                var arr = e.Data.GetData(DataFormats.FileDrop) as string[];
                if (arr != null && arr.Length > 0 && !string.IsNullOrWhiteSpace(arr[0]))
                {
                    e.Handled = true;
                    string norm = FLNative.NormalizeWin32Path(arr[0]);
                    _pathBox.Text = norm;
                    _clipboardBar.Visibility = Visibility.Collapsed;
                    StartScan(norm, false);
                }
            }
        };
    }

    private void UpdateClipboardChip(string clipboardHint, string currentTarget)
    {
        if (!string.IsNullOrWhiteSpace(clipboardHint) &&
            !string.Equals(FLNative.NormalizeWin32Path(clipboardHint), FLNative.NormalizeWin32Path(currentTarget), StringComparison.OrdinalIgnoreCase))
        {
            _clipboardCandidate = clipboardHint;
            _clipboardText.Text = "剪贴板路径：" + clipboardHint;
            _clipboardBar.Visibility = Visibility.Visible;
        }
        else
        {
            _clipboardCandidate = null;
            _clipboardBar.Visibility = Visibility.Collapsed;
        }
    }

    private void OnPickFile()
    {
        if (_isBusy) return;
        string p = FLExplorer.PickFile(this);
        if (!string.IsNullOrEmpty(p))
        {
            string norm = FLNative.NormalizeWin32Path(p);
            _pathBox.Text = norm;
            _clipboardBar.Visibility = Visibility.Collapsed;
            StartScan(norm, false);
        }
    }

    private void OnPickFolder()
    {
        if (_isBusy) return;
        string p = FLExplorer.PickFolder(this);
        if (!string.IsNullOrEmpty(p))
        {
            string norm = FLNative.NormalizeWin32Path(p);
            _pathBox.Text = norm;
            _clipboardBar.Visibility = Visibility.Collapsed;
            StartScan(norm, false);
        }
    }

    private void OnRevealTarget()
    {
        string p = FLNative.NormalizeWin32Path(_pathBox.Text);
        if (File.Exists(p) || Directory.Exists(p))
        {
            try { Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + p + "\"") { UseShellExecute = true }); }
            catch { }
        }
    }

    private void TriggerScanFromInput(bool elevated)
    {
        if (_isBusy) return;
        string p = FLNative.NormalizeWin32Path(_pathBox.Text);
        if (string.IsNullOrEmpty(p))
        {
            RenderInitialEmpty();
            return;
        }
        _pathBox.Text = p;
        StartScan(p, elevated);
    }

    private void SetBusyBanner(string title, string sub)
    {
        _isBusy = true;
        UpdateBatchButtons();
        _statusBanner.Visibility = Visibility.Visible;
        _statusBanner.Background = _th.Surface;
        _statusBanner.BorderBrush = _th.Border;
        _statusTitle.Foreground = _th.Text;
        _statusTitle.Text = title;
        _statusSub.Text = sub ?? "";
    }

    private void StartScan(string path, bool forceElevated, string customNotice = null)
    {
        string norm = FLNative.NormalizeWin32Path(path);
        int seq = ++_scanSeq;
        _rowChecks.Clear();
        _selectAllBox.IsChecked = false;
        SetBusyBanner(
            forceElevated ? "正在请求管理员权限并深度扫描..." : "正在扫描占用进程（句柄、Restart Manager、模块）...",
            norm);

        _listPanel.Children.Clear();
        _listPanel.Children.Add(new TextBlock
        {
            Text = "扫描中，请稍候...",
            Foreground = _th.TextMuted,
            FontSize = 13,
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 48, 0, 0)
        });

        Task.Run(() =>
        {
            if (forceElevated && !FLNative.IsAdministrator())
            {
                bool cancelled;
                string err;
                var elevRes = FLElevated.RunElevatedScan(norm, out cancelled, out err);
                SafeUi(() =>
                {
                    if (seq != _scanSeq) return;
                    _isBusy = false;
                    if (cancelled)
                    {
                        if (_lastResult != null) RenderResult(_lastResult, "已取消管理员授权");
                        else
                        {
                            _statusTitle.Text = "已取消管理员授权";
                            _statusSub.Text = "你可以点击右上角「重新扫描」或再次尝试「管理员扫描」。";
                            _listPanel.Children.Clear();
                            UpdateBatchButtons();
                        }
                        return;
                    }
                    if (elevRes == null)
                    {
                        _statusBanner.Background = _th.DangerSoft;
                        _statusBanner.BorderBrush = _th.Danger;
                        _statusTitle.Foreground = _th.Danger;
                        _statusTitle.Text = "管理员扫描失败";
                        _statusSub.Text = err ?? "未知错误";
                        _listPanel.Children.Clear();
                        UpdateBatchButtons();
                        return;
                    }
                    _lastResult = elevRes;
                    RenderResult(elevRes, customNotice);
                });
                return;
            }

            FLScanResult res = FLScanner.Scan(norm);
            SafeUi(() =>
            {
                if (seq != _scanSeq) return;
                _isBusy = false;
                _lastResult = res;
                RenderResult(res, customNotice);
            });
        });
    }

    private void RenderInitialEmpty()
    {
        _scanSeq++;
        _isBusy = false;
        _rowChecks.Clear();
        _lastResult = null;
        _selectAllBox.IsChecked = false;
        _statusBanner.Visibility = Visibility.Collapsed;
        _listPanel.Children.Clear();

        var card = new Border
        {
            Background = _th.Surface,
            BorderBrush = _th.BorderStrong,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(28, 36, 28, 36),
            Margin = new Thickness(0, 20, 0, 0)
        };
        var sp = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
        sp.Children.Add(new TextBlock
        {
            Text = "拖入删不掉的文件或文件夹",
            FontSize = 16,
            FontWeight = FontWeights.SemiBold,
            Foreground = _th.Text,
            HorizontalAlignment = HorizontalAlignment.Center
        });
        sp.Children.Add(new TextBlock
        {
            Text = "在资源管理器选中文件/文件夹后点击 Quicker 按钮即可自动扫描；支持不关闭软件直接解除占用。",
            FontSize = 12.5,
            Foreground = _th.TextMuted,
            Margin = new Thickness(0, 8, 0, 18),
            TextAlignment = TextAlignment.Center,
            TextWrapping = TextWrapping.Wrap
        });
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
        var b1 = FLTheme.ActionButton(_th, "选择文件", OnPickFile, "primary", null, 32, 16);
        b1.Margin = new Thickness(0, 0, 10, 0);
        var b2 = FLTheme.ActionButton(_th, "选择文件夹", OnPickFolder, "default", null, 32, 16);
        btns.Children.Add(b1);
        btns.Children.Add(b2);
        sp.Children.Add(btns);
        card.Child = sp;
        _listPanel.Children.Add(card);
        UpdateBatchButtons();
    }

    private void RenderResult(FLScanResult res, string customNotice)
    {
        _rowChecks.Clear();
        _listPanel.Children.Clear();
        _statusBanner.Visibility = Visibility.Visible;

        if (!res.Exists)
        {
            _statusBanner.Background = _th.WarningSoft;
            _statusBanner.BorderBrush = _th.Warning;
            _statusTitle.Foreground = _th.Warning;
            _statusTitle.Text = "目标路径不存在或已被删除";
            _statusSub.Text = res.TargetPath;
            UpdateBatchButtons();
            return;
        }

        string kindLabel = res.IsDirectory ? "文件夹" : "文件";
        string privLabel = res.IsElevated ? "管理员模式" : "普通模式";

        if (res.Entries.Count == 0)
        {
            _statusBanner.Background = _th.SuccessSoft;
            _statusBanner.BorderBrush = _th.Success;
            _statusTitle.Foreground = _th.Success;
            _statusTitle.Text = string.IsNullOrEmpty(customNotice)
                ? ("未检测到占用进程（" + kindLabel + "）")
                : (customNotice + " · 当前已无占用");
            string sub = "已扫描 " + res.TotalProcessesScanned + " 个进程，耗时 " + res.ElapsedMs + " ms（" + privLabel + "）。";
            if (!res.IsElevated && res.SkippedProcesses > 0)
                sub += " 有 " + res.SkippedProcesses + " 个高权限/系统进程因权限不足未扫描，若仍删不掉请点右上角「管理员扫描」。";
            _statusSub.Text = sub;

            string blockReason = FLNative.GetDeleteBlockReason(res.TargetPath);
            var cleanCard = new Border
            {
                Background = _th.Surface,
                BorderBrush = _th.Border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(24, 28, 24, 28),
                Margin = new Thickness(0, 8, 0, 0)
            };
            var sp = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
            sp.Children.Add(new TextBlock
            {
                Text = blockReason == null ? "当前未发现占用，可以安全删除目标" : "当前未发现占用（受保护路径，已禁用直接删除）",
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = _th.Text,
                HorizontalAlignment = HorizontalAlignment.Center
            });
            sp.Children.Add(new TextBlock
            {
                Text = res.TargetPath,
                FontSize = 12,
                Foreground = _th.TextMuted,
                Margin = new Thickness(0, 6, 0, 18),
                TextAlignment = TextAlignment.Center,
                TextWrapping = TextWrapping.Wrap
            });
            var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
            if (blockReason == null)
            {
                var delBtn = FLTheme.ActionButton(_th, "移入回收站", () => TryRecycleTargetAsync(null), "success", "安全删除目标到回收站", 34, 18);
                row.Children.Add(delBtn);
            }
            if (!res.IsElevated && res.SkippedProcesses > 0)
            {
                var adminBtn = FLTheme.ActionButton(_th, "管理员深度扫描", () => StartScan(res.TargetPath, true), "accent-soft", "提权扫描所有系统和高权限进程", 34, 16);
                if (row.Children.Count > 0) adminBtn.Margin = new Thickness(10, 0, 0, 0);
                row.Children.Add(adminBtn);
            }
            if (row.Children.Count > 0) sp.Children.Add(row);
            cleanCard.Child = sp;
            _listPanel.Children.Add(cleanCard);
            UpdateBatchButtons();
            return;
        }

        // Locks found
        _statusBanner.Background = _th.Surface;
        _statusBanner.BorderBrush = _th.BorderStrong;
        _statusTitle.Foreground = _th.Text;
        int totalHandles = res.Entries.Sum(x => x.Handles.Count);
        string titleLine = "发现 " + res.Entries.Count + " 个占用进程";
        if (totalHandles > 0) titleLine += "（" + totalHandles + " 个可直接释放的句柄，无需关闭软件）";
        if (!string.IsNullOrEmpty(customNotice)) titleLine = customNotice + " · " + titleLine;
        _statusTitle.Text = titleLine;

        string info = "目标" + kindLabel + "：" + res.TargetPath + "  ·  耗时 " + res.ElapsedMs + " ms（" + privLabel + "）";
        if (!res.IsElevated && res.SkippedProcesses > 0)
            info += "\n另有 " + res.SkippedProcesses + " 个高权限进程未扫描，若解除后仍删不掉请点右上角「管理员扫描」。";
        _statusSub.Text = info;

        var sec = FLTheme.SectionMarker(_th, "占用列表（优先点击「解除占用」即可直接释放句柄，无需关闭原程序）");
        var secWrap = new Border { Margin = new Thickness(2, 0, 0, 8), Child = sec };
        _listPanel.Children.Add(secWrap);

        for (int i = 0; i < res.Entries.Count; i++)
        {
            _listPanel.Children.Add(BuildProcessCard(res.Entries[i], res));
        }

        SyncSelectAllCheckbox();
        UpdateBatchButtons();
    }

    private Border BuildProcessCard(FLLockEntry e, FLScanResult scanRes)
    {
        var card = new Border
        {
            Background = _th.Surface,
            BorderBrush = e.IsSystemOrCritical ? _th.Warning : _th.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(12, 10, 12, 10),
            Margin = new Thickness(0, 0, 0, 8)
        };

        var outer = new DockPanel();

        // Right-side action buttons
        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(10, 0, 0, 0)
        };
        DockPanel.SetDock(actions, Dock.Right);

        if (e.HasClosableHandles)
        {
            var btnUnlock = FLTheme.ActionButton(
                _th,
                "解除占用",
                () => UnlockSingle(e),
                "primary",
                "不关闭「" + e.ProcessName + "」，直接释放其占用的 " + e.Handles.Count + " 个句柄",
                28,
                11,
                12);
            btnUnlock.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(btnUnlock);
        }

        if (e.MainHwnd != 0)
        {
            var btnFocus = FLTheme.ActionButton(_th, "切窗口", () =>
            {
                FLNative.ForceForeground(new IntPtr(e.MainHwnd));
            }, "default", "激活该程序窗口", 28, 9, 12);
            btnFocus.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(btnFocus);
        }

        if (!string.IsNullOrEmpty(e.ExePath) && File.Exists(e.ExePath))
        {
            var btnLoc = FLTheme.ActionButton(_th, "位置", () =>
            {
                try { Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + e.ExePath + "\"") { UseShellExecute = true }); }
                catch { }
            }, "default", "打开程序所在目录", 28, 9, 12);
            btnLoc.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(btnLoc);
        }

        if (e.IsExplorer)
        {
            var btnRestart = FLTheme.ActionButton(_th, "重启桌面", () => OnRestartExplorer(), "warning-soft", "若解除占用后仍锁定，可安全重启 Windows 资源管理器", 28, 9, 12);
            actions.Children.Add(btnRestart);
        }
        else
        {
            var btnKill = FLTheme.ActionButton(_th, "结束进程", () => KillSingle(e), "danger-soft", "强制结束该进程 (PID " + e.Pid + ")", 28, 9, 12);
            actions.Children.Add(btnKill);
        }

        outer.Children.Add(actions);

        // Left checkbox + icon
        var leftCol = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 2, 10, 0)
        };
        DockPanel.SetDock(leftCol, Dock.Left);

        bool defaultChecked = !e.IsSystemOrCritical && (e.HasClosableHandles || !e.IsExplorer);
        var cb = new CheckBox
        {
            IsChecked = defaultChecked,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
        cb.Click += (s, ev) =>
        {
            SyncSelectAllCheckbox();
            UpdateBatchButtons();
        };
        _rowChecks[e.Pid] = cb;
        leftCol.Children.Add(cb);

        var iconHost = new Border
        {
            Width = 34,
            Height = 34,
            CornerRadius = new CornerRadius(7),
            Background = _th.InputBg,
            BorderBrush = _th.Border,
            BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Top
        };
        var imgSrc = FLIcons.GetExeIcon(e.ExePath);
        if (imgSrc != null)
        {
            iconHost.Child = new Image
            {
                Source = imgSrc,
                Width = 22,
                Height = 22,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
        }
        else
        {
            string ch = !string.IsNullOrEmpty(e.ProcessName) ? e.ProcessName.Substring(0, 1).ToUpperInvariant() : "?";
            iconHost.Child = new TextBlock
            {
                Text = ch,
                FontSize = 14,
                FontWeight = FontWeights.Bold,
                Foreground = _th.AccentBar,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
        }
        leftCol.Children.Add(iconHost);
        outer.Children.Add(leftCol);

        // Center info
        var info = new StackPanel();

        var line1 = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        string titleStr = !string.IsNullOrEmpty(e.FriendlyName) && !string.Equals(e.FriendlyName, e.ProcessName, StringComparison.OrdinalIgnoreCase)
            ? e.FriendlyName + " (" + e.ProcessName + ")"
            : e.ProcessName;
        line1.Children.Add(new TextBlock
        {
            Text = titleStr,
            FontSize = 13.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = _th.Text,
            Margin = new Thickness(0, 0, 8, 3)
        });
        line1.Children.Add(FLTheme.Pill("PID " + e.Pid, _th.InputBg, _th.TextMuted));

        if (e.HasClosableHandles && e.HasImageLock)
            line1.Children.Add(FLTheme.Pill("含模块占用 · 彻底释放可能需结束进程", _th.WarningSoft, _th.Warning));
        else if (e.HasClosableHandles)
            line1.Children.Add(FLTheme.Pill("可无损解除 · " + e.Handles.Count + " 句柄", _th.SuccessSoft, _th.Success));
        else if (e.HasImageLockOnly)
            line1.Children.Add(FLTheme.Pill("镜像/模块占用 · 需结束进程", _th.WarningSoft, _th.Warning));
        else if (!scanRes.IsElevated)
            line1.Children.Add(FLTheme.Pill("需管理员扫描后无损解除", _th.WarningSoft, _th.Warning));

        if (e.IsExplorer)
            line1.Children.Add(FLTheme.Pill("资源管理器", _th.WarningSoft, _th.Warning));
        else if (e.IsSystemOrCritical)
            line1.Children.Add(FLTheme.Pill("系统进程", _th.WarningSoft, _th.Warning));

        for (int k = 0; k < e.LockKinds.Count; k++)
            line1.Children.Add(FLTheme.Pill(e.LockKinds[k], _th.AccentSoft, _th.AccentBar));

        info.Children.Add(line1);

        if (!string.IsNullOrWhiteSpace(e.WindowTitle))
        {
            info.Children.Add(new TextBlock
            {
                Text = "窗口：" + e.WindowTitle,
                FontSize = 12,
                Foreground = _th.Text,
                Margin = new Thickness(0, 3, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
                ToolTip = e.WindowTitle
            });
        }

        string cmdDisplay = !string.IsNullOrWhiteSpace(e.CommandLine) ? e.CommandLine : e.ExePath;
        if (!string.IsNullOrWhiteSpace(cmdDisplay))
        {
            var cmdTb = new TextBlock
            {
                Text = cmdDisplay,
                FontFamily = FLTheme.MonoFont,
                FontSize = 11.2,
                Foreground = _th.TextMuted,
                Margin = new Thickness(0, 3, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
                ToolTip = cmdDisplay + "\n（点击可复制）",
                Cursor = Cursors.Hand
            };
            cmdTb.MouseLeftButtonUp += (s, ev) =>
            {
                try { Clipboard.SetText(cmdDisplay); } catch { }
            };
            info.Children.Add(cmdTb);
        }

        if (e.LockedPaths.Count > 0)
        {
            var pathContainer = new Border
            {
                Background = _th.InputBg,
                BorderBrush = _th.Border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 5, 8, 5),
                Margin = new Thickness(0, 6, 0, 0)
            };
            var pathStack = new StackPanel();
            int showInitial = Math.Min(3, e.LockedPaths.Count);
            for (int p = 0; p < showInitial; p++)
                pathStack.Children.Add(MakePathLine(e.LockedPaths[p], scanRes));

            if (e.LockedPaths.Count > showInitial)
            {
                var extraStack = new StackPanel { Visibility = Visibility.Collapsed };
                for (int p = showInitial; p < e.LockedPaths.Count; p++)
                    extraStack.Children.Add(MakePathLine(e.LockedPaths[p], scanRes));

                var toggle = new TextBlock
                {
                    Text = "展开其余 " + (e.LockedPaths.Count - showInitial) + " 项占用路径...",
                    FontSize = 11.5,
                    Foreground = _th.AccentBar,
                    Cursor = Cursors.Hand,
                    Margin = new Thickness(0, 3, 0, 0)
                };
                toggle.MouseLeftButtonUp += (s, ev) =>
                {
                    bool expand = extraStack.Visibility != Visibility.Visible;
                    extraStack.Visibility = expand ? Visibility.Visible : Visibility.Collapsed;
                    toggle.Text = expand ? "收起占用路径" : ("展开其余 " + (e.LockedPaths.Count - showInitial) + " 项占用路径...");
                };
                pathStack.Children.Add(extraStack);
                pathStack.Children.Add(toggle);
            }
            pathContainer.Child = pathStack;
            info.Children.Add(pathContainer);
        }

        outer.Children.Add(info);
        card.Child = outer;
        return card;
    }

    private string FormatDisplayPath(string fullPath, FLScanResult scanRes)
    {
        if (scanRes != null && scanRes.IsDirectory && !string.IsNullOrEmpty(fullPath))
        {
            string baseDir = scanRes.TargetPath;
            if (string.Equals(fullPath, baseDir, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(fullPath, scanRes.CanonicalPath, StringComparison.OrdinalIgnoreCase))
            {
                return ".\\ (目标目录本身)";
            }
            string prefix = baseDir.EndsWith("\\", StringComparison.Ordinal) ? baseDir : (baseDir + "\\");
            if (fullPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return ".\\" + fullPath.Substring(prefix.Length);
            if (!string.IsNullOrEmpty(scanRes.CanonicalPath))
            {
                string cPrefix = scanRes.CanonicalPath.EndsWith("\\", StringComparison.Ordinal) ? scanRes.CanonicalPath : (scanRes.CanonicalPath + "\\");
                if (fullPath.StartsWith(cPrefix, StringComparison.OrdinalIgnoreCase))
                    return ".\\" + fullPath.Substring(cPrefix.Length);
            }
        }
        return fullPath;
    }

    private TextBlock MakePathLine(string path, FLScanResult scanRes)
    {
        string display = FormatDisplayPath(path, scanRes);
        var tb = new TextBlock
        {
            Text = "• " + display,
            FontFamily = FLTheme.MonoFont,
            FontSize = 11.2,
            Foreground = _th.Text,
            TextTrimming = TextTrimming.CharacterEllipsis,
            ToolTip = path + "\n（点击可复制完整路径）",
            Cursor = Cursors.Hand,
            Margin = new Thickness(0, 1, 0, 1)
        };
        tb.MouseLeftButtonUp += (s, ev) =>
        {
            try { Clipboard.SetText(path); } catch { }
        };
        return tb;
    }

    private List<FLLockEntry> GetCheckedEntries()
    {
        var list = new List<FLLockEntry>();
        if (_lastResult == null) return list;
        for (int i = 0; i < _lastResult.Entries.Count; i++)
        {
            var e = _lastResult.Entries[i];
            CheckBox cb;
            if (_rowChecks.TryGetValue(e.Pid, out cb) && cb.IsChecked == true)
                list.Add(e);
        }
        return list;
    }

    private void OnToggleSelectAll()
    {
        bool check = _selectAllBox.IsChecked == true;
        foreach (var kv in _rowChecks)
            kv.Value.IsChecked = check;
        UpdateBatchButtons();
    }

    private void SyncSelectAllCheckbox()
    {
        if (_rowChecks.Count == 0)
        {
            _selectAllBox.IsChecked = false;
            return;
        }
        int checkedCount = _rowChecks.Values.Count(c => c.IsChecked == true);
        if (checkedCount == 0) _selectAllBox.IsChecked = false;
        else if (checkedCount == _rowChecks.Count) _selectAllBox.IsChecked = true;
        else _selectAllBox.IsChecked = null;
    }

    private void UpdateBatchButtons()
    {
        var checkedEntries = GetCheckedEntries();
        int unlockable = checkedEntries.Count(x => x.HasClosableHandles);
        int killable = checkedEntries.Count(x => !x.IsExplorer);

        bool canUnlock = !_isBusy && unlockable > 0;
        _btnUnlockSelected.IsEnabled = canUnlock;
        _btnUnlockSelected.Opacity = canUnlock ? 1.0 : 0.42;

        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        bool deleteAllowed = FLNative.GetDeleteBlockReason(target) == null;
        _btnUnlockAndDelete.IsEnabled = canUnlock && deleteAllowed;
        _btnUnlockAndDelete.Opacity = (canUnlock && deleteAllowed) ? 1.0 : 0.42;

        bool canKill = !_isBusy && killable > 0;
        _btnKillSelected.IsEnabled = canKill;
        _btnKillSelected.Opacity = canKill ? 1.0 : 0.42;

        var tbU = _btnUnlockSelected.Child as TextBlock;
        if (tbU != null) tbU.Text = unlockable > 0 ? ("解除占用 (" + unlockable + ")") : "解除选中占用";
        var tbK = _btnKillSelected.Child as TextBlock;
        if (tbK != null) tbK.Text = killable > 0 ? ("结束进程 (" + killable + ")") : "结束选中进程";
    }

    // ---------- Async Unlock (never freezes UI thread) ----------
    private void UnlockSingle(FLLockEntry e)
    {
        if (_isBusy) return;
        ExecuteUnlockAsync(new List<FLLockEntry> { e }, false);
    }

    private void UnlockSelected(bool deleteAfter)
    {
        if (_isBusy) return;
        var entries = GetCheckedEntries().Where(x => x.HasClosableHandles).ToList();
        if (entries.Count == 0)
        {
            SafeMessageBox("选中的进程没有可直接释放的文件/目录句柄（可能是正在运行的 EXE、已加载 DLL 或高权限进程）。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        if (deleteAfter)
        {
            string block = FLNative.GetDeleteBlockReason(target);
            if (block != null)
            {
                SafeMessageBox(block, "安全拦截", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            if (!ConfirmDeleteIfRisky(target)) return;
        }
        ExecuteUnlockAsync(entries, deleteAfter);
    }

    private void ExecuteUnlockAsync(List<FLLockEntry> entries, bool deleteAfter)
    {
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        if (string.IsNullOrEmpty(target)) return;
        bool wasElevated = _lastResult != null && _lastResult.IsElevated;

        SetBusyBanner("正在无损释放占用句柄（不会关闭原程序）...", target);

        Task.Run(() =>
        {
            FLUnlockReport rep = FLScanner.UnlockHandles(target, entries);
            SafeUi(() =>
            {
                int totalClosed = rep.ClosedCount;
                if (rep.AccessDeniedPids.Count > 0)
                {
                    var ans = SafeMessageBox(
                        "有 " + rep.AccessDeniedPids.Count + " 个高权限进程需要管理员权限才能解除句柄占用（不会关闭这些软件）。\n\n是否提权解除占用？",
                        "需要管理员权限",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    if (ans == MessageBoxResult.Yes)
                    {
                        SetBusyBanner("正在以管理员权限解除占用...", target);
                        var deniedPids = new List<int>(rep.AccessDeniedPids);
                        Task.Run(() =>
                        {
                            bool cancelled;
                            string err;
                            var elevRep = FLElevated.RunElevatedUnlock(target, deniedPids, out cancelled, out err);
                            SafeUi(() =>
                            {
                                if (!cancelled && elevRep != null) totalClosed += elevRep.ClosedCount;
                                else if (!cancelled && !string.IsNullOrEmpty(err))
                                    SafeMessageBox(err, "提权解除占用失败", MessageBoxButton.OK, MessageBoxImage.Error);
                                FinishAfterUnlock(target, totalClosed, deleteAfter, wasElevated);
                            });
                        });
                        return;
                    }
                }
                FinishAfterUnlock(target, totalClosed, deleteAfter, wasElevated);
            });
        });
    }

    private void FinishAfterUnlock(string target, int totalClosed, bool deleteAfter, bool wasElevated)
    {
        string notice = totalClosed > 0
            ? ("已释放 " + totalClosed + " 个占用句柄（原程序保持运行）")
            : "未释放新句柄（可能已被程序自行关闭或受模块锁定）";

        Task.Delay(200).ContinueWith(_ =>
        {
            SafeUi(() =>
            {
                _isBusy = false;
                if (deleteAfter)
                    TryRecycleTargetAsync(notice, true);
                else
                    StartScan(target, wasElevated, notice);
            });
        });
    }

    // ---------- Async Kill ----------
    private void KillSingle(FLLockEntry e)
    {
        if (_isBusy) return;
        if (e.IsSystemOrCritical)
        {
            var r = SafeMessageBox(
                "「" + e.ProcessName + "」(PID " + e.Pid + ") 是系统或关键进程，强制结束可能导致桌面异常或系统不稳定。\n\n确定要结束该进程吗？",
                "安全提醒",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (r != MessageBoxResult.Yes) return;
        }
        ExecuteKillAsync(new List<FLLockEntry> { e });
    }

    private void KillSelected()
    {
        if (_isBusy) return;
        var entries = GetCheckedEntries().Where(x => !x.IsExplorer).ToList();
        if (entries.Count == 0) return;

        var criticals = entries.Where(x => x.IsSystemOrCritical).ToList();
        if (criticals.Count > 0)
        {
            string names = string.Join("、", criticals.Select(x => x.ProcessName));
            var r = SafeMessageBox(
                "选中的进程中包含系统/关键进程：" + names + "\n强制结束可能影响系统稳定性，确定继续吗？",
                "安全提醒",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (r != MessageBoxResult.Yes) return;
        }
        ExecuteKillAsync(entries);
    }

    private void ExecuteKillAsync(List<FLLockEntry> entries)
    {
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        bool wasElevated = _lastResult != null && _lastResult.IsElevated;
        var pids = entries.Select(x => x.Pid).Distinct().ToList();

        SetBusyBanner("正在结束选中的进程...", "共 " + pids.Count + " 个进程");

        Task.Run(() =>
        {
            List<int> denied;
            string err;
            FLElevated.TryKillProcesses(pids, out denied, out err);

            SafeUi(() =>
            {
                if (denied.Count > 0)
                {
                    var ans = SafeMessageBox(
                        "有 " + denied.Count + " 个进程需要管理员权限才能结束（PID: " + string.Join(", ", denied) + "）。\n\n是否提权强制结束？",
                        "需要管理员权限",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    if (ans == MessageBoxResult.Yes)
                    {
                        SetBusyBanner("正在以管理员权限结束进程...", "PID: " + string.Join(", ", denied));
                        Task.Run(() =>
                        {
                            bool cancelled;
                            string elevErr;
                            FLElevated.KillProcessesElevated(denied, out cancelled, out elevErr);
                            SafeUi(() =>
                            {
                                if (!cancelled && !string.IsNullOrEmpty(elevErr))
                                    SafeMessageBox("提权结束进程失败：" + elevErr, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
                                RescanAfterDelay(target, wasElevated, 300);
                            });
                        });
                        return;
                    }
                }
                else if (!string.IsNullOrEmpty(err))
                {
                    SafeMessageBox(err, "部分进程未能结束", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                RescanAfterDelay(target, wasElevated, 300);
            });
        });
    }

    private void RescanAfterDelay(string target, bool wasElevated, int delayMs)
    {
        Task.Delay(delayMs).ContinueWith(_ =>
        {
            SafeUi(() =>
            {
                _isBusy = false;
                if (!string.IsNullOrEmpty(target))
                    StartScan(target, wasElevated);
                else
                    UpdateBatchButtons();
            });
        });
    }

    private void OnRestartExplorer()
    {
        if (_isBusy) return;
        var r = SafeMessageBox(
            "将重启 Windows 资源管理器（任务栏会短暂闪烁 1~2 秒，已打开的资源管理器窗口会关闭）。\n\n提示：通常先点「解除占用」即可直接释放句柄，无需重启资源管理器。\n\n确定要重启吗？",
            "重启资源管理器",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (r != MessageBoxResult.Yes) return;

        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        bool wasElevated = _lastResult != null && _lastResult.IsElevated;
        SetBusyBanner("正在安全重启 Windows 资源管理器...", target);

        Task.Run(() =>
        {
            FLElevated.RestartExplorer();
            RescanAfterDelay(target, wasElevated, 800);
        });
    }

    private bool ConfirmDeleteIfRisky(string target)
    {
        if (FLNative.MayBypassRecycleBin(target))
        {
            var r = SafeMessageBox(
                "目标位于移动磁盘或网络共享路径：\n" + target + "\n\nWindows 在此类位置删除文件时可能无法进入回收站而是永久删除，确定继续吗？",
                "永久删除风险提示",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            return r == MessageBoxResult.Yes;
        }
        return true;
    }

    private void TryRecycleTargetAsync(string prefixNotice, bool alreadyConfirmed = false)
    {
        if (_isBusy) return;
        string target = _lastResult != null ? _lastResult.TargetPath : FLNative.NormalizeWin32Path(_pathBox.Text);
        if (string.IsNullOrEmpty(target)) return;

        string block = FLNative.GetDeleteBlockReason(target);
        if (block != null)
        {
            SafeMessageBox(block, "安全拦截", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!File.Exists(target) && !Directory.Exists(target))
        {
            StartScan(target, false);
            return;
        }
        if (!alreadyConfirmed && !ConfirmDeleteIfRisky(target)) return;

        bool wasElevated = _lastResult != null && _lastResult.IsElevated;
        SetBusyBanner("正在移入回收站...", target);

        Task.Run(() =>
        {
            int code = FLNative.MoveToRecycleBin(target);
            bool gone = code == 0 && !File.Exists(target) && !Directory.Exists(target);
            SafeUi(() =>
            {
                _isBusy = false;
                if (gone)
                {
                    _statusBanner.Visibility = Visibility.Visible;
                    _statusBanner.Background = _th.SuccessSoft;
                    _statusBanner.BorderBrush = _th.Success;
                    _statusTitle.Foreground = _th.Success;
                    _statusTitle.Text = string.IsNullOrEmpty(prefixNotice)
                        ? "已成功移入回收站！"
                        : (prefixNotice + "，并已移入回收站！");
                    _statusSub.Text = target;
                    _listPanel.Children.Clear();
                    _rowChecks.Clear();
                    UpdateBatchButtons();
                }
                else
                {
                    SafeMessageBox(
                        "未能移入回收站（错误码 " + code + "），目标可能仍被其他句柄、模块映射或高权限进程占用。\n将重新扫描当前占用情况。",
                        "未能删除",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    StartScan(target, wasElevated, prefixNotice);
                }
            });
        });
    }
}
