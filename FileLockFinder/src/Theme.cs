using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;

public class FLTheme
{
    public bool IsDark;
    public int CaptionColorRef;
    public SolidColorBrush Bg;
    public SolidColorBrush HeaderBg;
    public SolidColorBrush FooterBg;
    public SolidColorBrush Surface;
    public SolidColorBrush SurfaceHover;
    public SolidColorBrush InputBg;
    public SolidColorBrush Border;
    public SolidColorBrush BorderStrong;
    public SolidColorBrush Text;
    public SolidColorBrush TextMuted;
    public SolidColorBrush TextSubtle;
    public SolidColorBrush Accent;
    public SolidColorBrush AccentHover;
    public SolidColorBrush AccentBar;
    public SolidColorBrush AccentSoft;
    public SolidColorBrush AccentText;
    public SolidColorBrush Danger;
    public SolidColorBrush DangerHover;
    public SolidColorBrush DangerSoft;
    public SolidColorBrush Warning;
    public SolidColorBrush WarningSoft;
    public SolidColorBrush Success;
    public SolidColorBrush SuccessHover;
    public SolidColorBrush SuccessSoft;
    public SolidColorBrush ScrollThumb;
    public SolidColorBrush ScrollThumbHover;

    public static readonly FontFamily UiFont = new FontFamily("Segoe UI Variable Text, Microsoft YaHei UI, Segoe UI");
    public static readonly FontFamily MonoFont = new FontFamily("Cascadia Code, Consolas, Microsoft YaHei UI");

    private static SolidColorBrush B(byte r, byte g, byte b, byte a = 255)
    {
        var br = new SolidColorBrush(Color.FromArgb(a, r, g, b));
        br.Freeze();
        return br;
    }

    /// <summary>Quicker 2 Dark matte charcoal theme matching the Quicker 2.x panel palette.</summary>
    public static FLTheme Quicker2Dark()
    {
        return new FLTheme
        {
            IsDark = true,
            // COLORREF is 0x00BBGGRR for #1C1D20
            CaptionColorRef = 0x00201D1C,
            Bg = B(33, 34, 38),            // #212226 main canvas
            HeaderBg = B(28, 29, 32),      // #1C1D20 top bar
            FooterBg = B(25, 26, 29),      // #191A1D bottom bar
            Surface = B(43, 45, 49),       // #2B2D31 card / tile
            SurfaceHover = B(53, 56, 62),  // #35383E hover
            InputBg = B(24, 25, 28),       // #18191C recessed input
            Border = B(50, 52, 58),        // #32343A subtle hairline
            BorderStrong = B(66, 70, 78),  // #42464E stronger border
            Text = B(236, 238, 241),       // #ECEEF1 primary text
            TextMuted = B(158, 164, 173),  // #9EA4AD secondary text
            TextSubtle = B(118, 124, 135), // #767C87 hint text
            Accent = B(46, 127, 211),      // #2E7FD3 solid primary button
            AccentHover = B(61, 142, 227), // #3D8EE3 primary hover
            AccentBar = B(78, 161, 243),   // #4EA1F3 Quicker 2 ice-blue accent pill/highlight
            AccentSoft = B(30, 48, 69),    // #1E3045 translucent blue tint
            AccentText = B(255, 255, 255),
            Danger = B(224, 82, 82),       // #E05252 soft crimson
            DangerHover = B(204, 64, 64),
            DangerSoft = B(56, 31, 35),    // #381F23 subtle danger tint
            Warning = B(238, 178, 56),     // #EEB238 warm amber
            WarningSoft = B(53, 43, 24),   // #352B18
            Success = B(50, 188, 118),     // #32BC76 calm emerald
            SuccessHover = B(62, 204, 132),
            SuccessSoft = B(25, 50, 38),   // #193226
            ScrollThumb = B(72, 76, 84),
            ScrollThumbHover = B(96, 101, 112)
        };
    }

    public static Border ActionButton(FLTheme th, string text, Action onClick, string variant = "default", string tooltip = null, double height = 30, double padH = 12, double fontSize = 12.5)
    {
        SolidColorBrush bg = th.Surface;
        SolidColorBrush bgHover = th.SurfaceHover;
        SolidColorBrush border = th.BorderStrong;
        SolidColorBrush fg = th.Text;
        SolidColorBrush fgHover = th.Text;
        FontWeight weight = FontWeights.Normal;

        if (variant == "primary")
        {
            bg = th.Accent;
            bgHover = th.AccentHover;
            border = th.Accent;
            fg = th.AccentText;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "accent-soft")
        {
            bg = th.AccentSoft;
            bgHover = th.Accent;
            border = th.Accent;
            fg = th.AccentBar;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "success")
        {
            bg = th.SuccessSoft;
            bgHover = th.Success;
            border = th.Success;
            fg = th.Success;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "danger")
        {
            bg = th.Danger;
            bgHover = th.DangerHover;
            border = th.Danger;
            fg = th.AccentText;
            fgHover = th.AccentText;
            weight = FontWeights.SemiBold;
        }
        else if (variant == "danger-soft")
        {
            bg = th.DangerSoft;
            bgHover = th.Danger;
            border = th.Danger;
            fg = th.Danger;
            fgHover = th.AccentText;
            weight = FontWeights.Medium;
        }
        else if (variant == "warning-soft")
        {
            bg = th.WarningSoft;
            bgHover = th.SurfaceHover;
            border = th.Warning;
            fg = th.Warning;
            fgHover = th.Warning;
            weight = FontWeights.Medium;
        }

        var tb = new TextBlock
        {
            Text = text,
            FontFamily = UiFont,
            FontSize = fontSize,
            FontWeight = weight,
            Foreground = fg,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Center
        };
        var bd = new Border
        {
            Background = bg,
            BorderBrush = border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(padH, 0, padH, 0),
            Height = height,
            Cursor = Cursors.Hand,
            Child = tb,
            SnapsToDevicePixels = true
        };
        if (!string.IsNullOrEmpty(tooltip)) bd.ToolTip = tooltip;
        bool pressedInside = false;
        bd.MouseEnter += (s, e) =>
        {
            bd.Background = bgHover;
            tb.Foreground = fgHover;
        };
        bd.MouseLeave += (s, e) =>
        {
            pressedInside = false;
            bd.Background = bg;
            tb.Foreground = fg;
        };
        bd.MouseLeftButtonDown += (s, e) =>
        {
            pressedInside = true;
            e.Handled = true;
        };
        bd.MouseLeftButtonUp += (s, e) =>
        {
            bool fire = pressedInside;
            pressedInside = false;
            if (fire && onClick != null) { e.Handled = true; onClick(); }
        };
        return bd;
    }

    public static Border Pill(string text, SolidColorBrush bg, SolidColorBrush fg)
    {
        return new Border
        {
            Background = bg,
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(6, 2, 6, 2),
            Margin = new Thickness(0, 0, 5, 3),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock
            {
                Text = text,
                FontFamily = UiFont,
                FontSize = 11,
                FontWeight = FontWeights.Medium,
                Foreground = fg
            }
        };
    }

    /// <summary>Creates a minimalist single-color folder + unlock icon matching assets/icon.svg.</summary>
    public static ImageSource CreateAppIcon()
    {
        try
        {
            var dv = new DrawingVisual();
            using (var dc = dv.RenderOpen())
            {
                var blue = new SolidColorBrush(Color.FromRgb(78, 161, 243));
                var folderPen = new Pen(blue, 4.0)
                {
                    StartLineCap = PenLineCap.Round,
                    EndLineCap = PenLineCap.Round,
                    LineJoin = PenLineJoin.Round
                };
                var folderGeo = Geometry.Parse("M27.5,48 H13 C9.7,48 7,45.3 7,42 V18 C7,14.7 9.7,12 13,12 H24.2 C25.9,12 27.5,12.8 28.6,14.1 L31.8,18 H49 C52.3,18 55,20.7 55,24 V25.5");
                dc.DrawGeometry(null, folderPen, folderGeo);

                var shacklePen = new Pen(blue, 3.8)
                {
                    StartLineCap = PenLineCap.Round,
                    EndLineCap = PenLineCap.Round,
                    LineJoin = PenLineJoin.Round
                };
                var shackleGeo = Geometry.Parse("M39.5,39 V34.5 C39.5,31.2 42.2,28.5 45.5,28.5 C48.4,28.5 50.8,30.5 51.4,33.2");
                dc.DrawGeometry(null, shacklePen, shackleGeo);

                var bodyGeo = Geometry.Parse("F0 M38.5,39 H52.5 C54.7,39 56.5,40.8 56.5,43 V51 C56.5,53.2 54.7,55 52.5,55 H38.5 C36.3,55 34.5,53.2 34.5,51 V43 C34.5,40.8 36.3,39 38.5,39 Z M45.5,43.4 C44.2,43.4 43.2,44.4 43.2,45.7 C43.2,46.5 43.6,47.2 44.3,47.6 V49.8 C44.3,50.5 44.8,51 45.5,51 C46.2,51 46.7,50.5 46.7,49.8 V47.6 C47.4,47.2 47.8,46.5 47.8,45.7 C47.8,44.4 46.8,43.4 45.5,43.4 Z");
                dc.DrawGeometry(blue, null, bodyGeo);
            }
            var bmp = new RenderTargetBitmap(64, 64, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(dv);
            bmp.Freeze();
            return bmp;
        }
        catch { return null; }
    }

    public static UIElement SectionMarker(FLTheme th, string label)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        sp.Children.Add(new Border
        {
            Width = 3,
            Height = 13,
            CornerRadius = new CornerRadius(1.5),
            Background = th.AccentBar,
            Margin = new Thickness(0, 0, 7, 0),
            VerticalAlignment = VerticalAlignment.Center
        });
        sp.Children.Add(new TextBlock
        {
            Text = label,
            FontFamily = UiFont,
            FontSize = 12,
            FontWeight = FontWeights.Medium,
            Foreground = th.TextMuted,
            VerticalAlignment = VerticalAlignment.Center
        });
        return sp;
    }

    public static void ApplyDarkScrollBarResources(FrameworkElement target, FLTheme th)
    {
        try
        {
            string sbXaml = @"
<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
       TargetType='ScrollBar'>
  <Setter Property='Width' Value='9'/>
  <Setter Property='MinWidth' Value='9'/>
  <Setter Property='Background' Value='Transparent'/>
  <Setter Property='Template'>
    <Setter.Value>
      <ControlTemplate TargetType='ScrollBar'>
        <Grid Background='Transparent'>
          <Track x:Name='PART_Track' IsDirectionReversed='True'>
            <Track.Thumb>
              <Thumb>
                <Thumb.Template>
                  <ControlTemplate TargetType='Thumb'>
                    <Border x:Name='ThumbBd' Background='#484C54' CornerRadius='4' Margin='2,1,2,1'/>
                    <ControlTemplate.Triggers>
                      <Trigger Property='IsMouseOver' Value='True'>
                        <Setter TargetName='ThumbBd' Property='Background' Value='#606570'/>
                      </Trigger>
                      <Trigger Property='IsDragging' Value='True'>
                        <Setter TargetName='ThumbBd' Property='Background' Value='#4EA1F3'/>
                      </Trigger>
                    </ControlTemplate.Triggers>
                  </ControlTemplate>
                </Thumb.Template>
              </Thumb>
            </Track.Thumb>
          </Track>
        </Grid>
      </ControlTemplate>
    </Setter.Value>
  </Setter>
</Style>";
            var sbStyle = (Style)XamlReader.Parse(sbXaml);
            target.Resources[typeof(ScrollBar)] = sbStyle;

            string cbXaml = @"
<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
       TargetType='CheckBox'>
  <Setter Property='Foreground' Value='#ECEEF1'/>
  <Setter Property='Cursor' Value='Hand'/>
  <Setter Property='Template'>
    <Setter.Value>
      <ControlTemplate TargetType='CheckBox'>
        <StackPanel Orientation='Horizontal' VerticalAlignment='Center'>
          <Border x:Name='Box' Width='16' Height='16' CornerRadius='4'
                  Background='#18191C' BorderBrush='#4A4E57' BorderThickness='1.2'
                  VerticalAlignment='Center'>
            <TextBlock x:Name='Mark' Text='✓' FontSize='11' FontWeight='Bold'
                       Foreground='#FFFFFF' HorizontalAlignment='Center' VerticalAlignment='Center'
                       Visibility='Collapsed'/>
          </Border>
          <ContentPresenter Margin='6,0,0,0' VerticalAlignment='Center'/>
        </StackPanel>
        <ControlTemplate.Triggers>
          <Trigger Property='IsChecked' Value='True'>
            <Setter TargetName='Box' Property='Background' Value='#2E7FD3'/>
            <Setter TargetName='Box' Property='BorderBrush' Value='#4EA1F3'/>
            <Setter TargetName='Mark' Property='Visibility' Value='Visible'/>
          </Trigger>
          <Trigger Property='IsChecked' Value='{x:Null}'>
            <Setter TargetName='Box' Property='Background' Value='#1E3045'/>
            <Setter TargetName='Box' Property='BorderBrush' Value='#4EA1F3'/>
            <Setter TargetName='Mark' Property='Text' Value='−'/>
            <Setter TargetName='Mark' Property='Visibility' Value='Visible'/>
          </Trigger>
          <Trigger Property='IsMouseOver' Value='True'>
            <Setter TargetName='Box' Property='BorderBrush' Value='#4EA1F3'/>
          </Trigger>
          <Trigger Property='IsEnabled' Value='False'>
            <Setter Property='Opacity' Value='0.45'/>
          </Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate>
    </Setter.Value>
  </Setter>
</Style>";
            var cbStyle = (Style)XamlReader.Parse(cbXaml);
            target.Resources[typeof(CheckBox)] = cbStyle;
        }
        catch { }
    }
}

public static class FLIcons
{
    private static readonly ConcurrentDictionary<string, ImageSource> Cache = new ConcurrentDictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfoW(string pszPath, uint dwFileAttributes, ref SHFILEINFO psfi, uint cbFileInfo, uint uFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFO
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string szTypeName;
    }

    public static ImageSource GetExeIcon(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        ImageSource cached;
        if (Cache.TryGetValue(path, out cached)) return cached;

        try
        {
            var shfi = new SHFILEINFO();
            uint flags = 0x100; // SHGFI_ICON | SHGFI_LARGEICON
            if (!File.Exists(path)) flags |= 0x10; // SHGFI_USEFILEATTRIBUTES
            IntPtr res = SHGetFileInfoW(path, 0x80, ref shfi, (uint)Marshal.SizeOf(typeof(SHFILEINFO)), flags);
            if (res != IntPtr.Zero && shfi.hIcon != IntPtr.Zero)
            {
                try
                {
                    var src = Imaging.CreateBitmapSourceFromHIcon(shfi.hIcon, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                    src.Freeze();
                    Cache[path] = src;
                    return src;
                }
                finally { FLNative.DestroyIcon(shfi.hIcon); }
            }
        }
        catch { }
        return null;
    }
}
