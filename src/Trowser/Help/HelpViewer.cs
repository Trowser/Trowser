using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

namespace Trowser.Help;

/// <summary>
/// Thread-safe entry point for the Help viewer. The viewer runs on its own STA thread, so it stays
/// usable while a modal dialog has disabled every window on the main UI thread.
/// </summary>
internal static class HelpViewer
{
    private static readonly object Gate = new();
    private static Dispatcher? _helpDispatcher;
    private static HelpViewerWindow? _window;
    private static Dispatcher? _mainDispatcher;
    private static Action<string>? _openExternal;
    private static Action<string>? _openTrowserPage;

    /// <summary>Trowser pages a Help topic may link to, e.g. <c>[Script Console Help](trowser://script-help)</c>.</summary>
    public static readonly IReadOnlySet<string> TrowserPages = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "trowser://script-help"
    };

    /// <summary>
    /// Links clicked in Help that leave Help are handed to the main UI thread: http(s) to
    /// <paramref name="openExternal"/>, allow-listed <c>trowser://</c> pages to <paramref name="openTrowserPage"/>.
    /// </summary>
    public static void Configure(Action<string> openExternal, Action<string> openTrowserPage)
    {
        _mainDispatcher = Dispatcher.CurrentDispatcher;
        _openExternal = openExternal;
        _openTrowserPage = openTrowserPage;
    }

    public static void Show(string? topicId)
    {
        var topic = topicId ?? HelpTopic.StartTopic;
        if (!HelpBook.Exists(topic))
        {
            TrowserLog.Warn($"Help topic '{topic}' does not exist; showing the start page.");
            topic = HelpTopic.StartTopic;
        }
        TrowserLog.Info($"Help: showing topic '{topic}'");

        var dispatcher = EnsureThread();
        dispatcher.BeginInvoke(() =>
        {
            if (_window == null)
            {
                _window = new HelpViewerWindow();
                _window.Closed += (_, _) => _window = null;
            }
            _window.ShowTopic(topic);
        });
    }

    public static void Shutdown()
    {
        var dispatcher = _helpDispatcher;
        if (dispatcher == null) return;
        try
        {
            dispatcher.Invoke(() => _window?.Close(), DispatcherPriority.Normal, CancellationToken.None, TimeSpan.FromSeconds(2));
        }
        catch (Exception ex) { TrowserLog.Warn($"Help viewer close failed: {ex.Message}"); }
        dispatcher.BeginInvokeShutdown(DispatcherPriority.Normal);
    }

    internal static void OpenExternal(string url)
    {
        var page = url.TrimEnd('/');
        if (TrowserPages.Contains(page))
        {
            var openPage = _openTrowserPage;
            if (openPage != null && _mainDispatcher != null)
                _mainDispatcher.BeginInvoke(() => openPage(page.ToLowerInvariant()));
            return;
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            return;
        var open = _openExternal;
        if (open == null || _mainDispatcher == null) return;
        _mainDispatcher.BeginInvoke(() => open(uri.AbsoluteUri));
    }

    private static Dispatcher EnsureThread()
    {
        lock (Gate)
        {
            if (_helpDispatcher != null) return _helpDispatcher;

            using var ready = new ManualResetEventSlim();
            var thread = new Thread(() =>
            {
                var dispatcher = Dispatcher.CurrentDispatcher;
                SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
                dispatcher.UnhandledException += (_, e) =>
                {
                    TrowserLog.Error($"Unhandled Help viewer exception (recovered): {e.Exception}");
                    e.Handled = true;
                };
                _helpDispatcher = dispatcher;
                ready.Set();
                Dispatcher.Run();
            })
            {
                IsBackground = true,
                Name = "Trowser Help viewer"
            };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            ready.Wait();
            return _helpDispatcher!;
        }
    }
}

/// <summary>Help window: a WebView2 with its own profile showing the embedded Help book.</summary>
internal sealed class HelpViewerWindow : Window
{
    private const string Host = "help.trowser";
    private const string BaseUrl = "https://" + Host + "/";

    private readonly WebView2 _web;
    private CoreWebView2Environment? _env;
    private string _pendingTopic = HelpTopic.StartTopic;
    private bool _ready;

    public HelpViewerWindow()
    {
        Title = "Trowser Help";
        Background = new SolidColorBrush(Color.FromRgb(0x1E, 0x1E, 0x1E));
        ShowInTaskbar = true;
        MinWidth = 420;
        MinHeight = 320;
        try { Icon = BitmapFrame.Create(new Uri("pack://application:,,,/Resources/trowser.ico")); }
        catch (Exception ex) { TrowserLog.Warn($"Help viewer icon: {ex.Message}"); }

        HelpWindowPlacement.Apply(this);

        _web = new WebView2 { DefaultBackgroundColor = System.Drawing.Color.FromArgb(0x1E, 0x1E, 0x1E) };
        Content = _web;

        Loaded += async (_, _) => await InitializeAsync();
        Closing += OnClosing;
    }

    public void ShowTopic(string topicId)
    {
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();

        if (_ready) _ = GoToTopicAsync(topicId);
        else _pendingTopic = topicId;
    }

    private async Task GoToTopicAsync(string topicId)
    {
        try
        {
            // topicId is a known topic id (checked in HelpViewer.Show); serialize it anyway.
            await _web.CoreWebView2.ExecuteScriptAsync($"window.trowserHelpGo({JsonSerializer.Serialize(topicId)})");
            _web.Focus();
        }
        catch (Exception ex) { TrowserLog.Warn($"Help navigation failed: {ex.Message}"); }
    }

    private async Task InitializeAsync()
    {
        try
        {
            _env = await CoreWebView2Environment.CreateAsync(BrowserExecutableFolder(), UserDataFolder());
            await _web.EnsureCoreWebView2Async(_env);
            var core = _web.CoreWebView2;

            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreHostObjectsAllowed = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsGeneralAutofillEnabled = false;
            core.Settings.IsPasswordAutosaveEnabled = false;

            core.AddWebResourceRequestedFilter(BaseUrl + "*", CoreWebView2WebResourceContext.All);
            core.WebResourceRequested += OnWebResourceRequested;
            core.NavigationStarting += (_, e) =>
            {
                if (IsHelpUri(e.Uri)) return;
                e.Cancel = true;
                HelpViewer.OpenExternal(e.Uri);
            };
            core.NewWindowRequested += (_, e) =>
            {
                e.Handled = true;
                if (IsHelpUri(e.Uri)) core.Navigate(e.Uri);
                else HelpViewer.OpenExternal(e.Uri);
            };
            core.DownloadStarting += (_, e) => e.Cancel = true;
            core.WebMessageReceived += (_, e) =>
            {
                if (e.TryGetWebMessageAsString() == "close") Close();
            };
            var navigatedTopic = _pendingTopic;
            core.NavigationCompleted += (_, _) =>
            {
                if (_ready) return;
                _ready = true;
                // F1 pressed again while the page was loading.
                if (_pendingTopic != navigatedTopic) _ = GoToTopicAsync(_pendingTopic);
                else _web.Focus();
            };

            core.Navigate(BaseUrl + "#" + Uri.EscapeDataString(navigatedTopic));
        }
        catch (Exception ex)
        {
            TrowserLog.Error($"Help viewer failed to start: {ex}");
            Content = new System.Windows.Controls.TextBlock
            {
                Text = "Help could not be shown: " + ex.Message,
                Foreground = Brushes.White,
                Margin = new Thickness(16),
                TextWrapping = TextWrapping.Wrap
            };
        }
    }

    private static bool IsHelpUri(string uri) =>
        Uri.TryCreate(uri, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps
        && string.Equals(u.Host, Host, StringComparison.OrdinalIgnoreCase);

    private void OnWebResourceRequested(object? sender, CoreWebView2WebResourceRequestedEventArgs e)
    {
        if (_env == null) return;
        var path = Uri.TryCreate(e.Request.Uri, UriKind.Absolute, out var u) ? u.AbsolutePath : "";
        (byte[] Body, string Type)? content = path switch
        {
            "/" or "/index.html" => (Encoding.UTF8.GetBytes(HelpBook.PageHtml), "text/html; charset=utf-8"),
            "/help.css" => (ReadResource("Trowser.Help.help.css"), "text/css; charset=utf-8"),
            "/help.js" => (ReadResource("Trowser.Help.help.js"), "text/javascript; charset=utf-8"),
            _ => null
        };

        if (content is not { } c)
        {
            e.Response = _env.CreateWebResourceResponse(null, 404, "Not Found", "");
            return;
        }

        const string csp = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:";
        e.Response = _env.CreateWebResourceResponse(
            new MemoryStream(c.Body), 200, "OK",
            $"Content-Type: {c.Type}\r\nCache-Control: no-store\r\nContent-Security-Policy: {csp}");
    }

    private static byte[] ReadResource(string logicalName)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(logicalName)
                           ?? throw new FileNotFoundException(logicalName);
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    private static string? BrowserExecutableFolder()
    {
        // Same rule as the main browser: prefer a bundled runtime next to the exe.
        var exeDir = Path.GetDirectoryName(Environment.ProcessPath);
        var bundled = exeDir != null ? Path.Combine(exeDir, "WebView2Runtime") : null;
        return bundled != null && Directory.Exists(bundled) ? bundled : null;
    }

    private static string UserDataFolder()
    {
        // Separate from the session profile: Help must not share cookies, storage, or logs with the site under test.
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Trowser", "HelpViewer");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        HelpWindowPlacement.Save(this);
        _ready = false;
    }
}

/// <summary>Remembers the Help window's size and position in <c>%APPDATA%\Trowser\help-window.json</c>.</summary>
internal static class HelpWindowPlacement
{
    private sealed record Placement(double Left, double Top, double Width, double Height);

    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Trowser", "help-window.json");

    public static void Apply(Window window)
    {
        Placement? p = null;
        try
        {
            if (File.Exists(FilePath))
                p = JsonSerializer.Deserialize<Placement>(File.ReadAllText(FilePath));
        }
        catch (Exception ex) { TrowserLog.Warn($"Help window placement could not be read: {ex.Message}"); }

        var work = SystemParameters.WorkArea;
        var width = Math.Clamp(p?.Width ?? 620, window.MinWidth, Math.Max(window.MinWidth, work.Width));
        var height = Math.Clamp(p?.Height ?? Math.Min(780, work.Height - 40), window.MinHeight, Math.Max(window.MinHeight, work.Height));
        window.Width = width;
        window.Height = height;
        window.WindowStartupLocation = WindowStartupLocation.Manual;

        if (p != null && IsOnScreen(p.Left, p.Top, width))
        {
            window.Left = p.Left;
            window.Top = p.Top;
        }
        else
        {
            window.Left = work.Right - width - 20;
            window.Top = work.Top + 20;
        }
    }

    public static void Save(Window window)
    {
        if (window.WindowState != WindowState.Normal) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(new Placement(window.Left, window.Top, window.Width, window.Height)));
        }
        catch (Exception ex) { TrowserLog.Warn($"Help window placement could not be saved: {ex.Message}"); }
    }

    private static bool IsOnScreen(double left, double top, double width)
    {
        // At least the title bar must be reachable on the virtual screen (a monitor may have been removed).
        var vLeft = SystemParameters.VirtualScreenLeft;
        var vTop = SystemParameters.VirtualScreenTop;
        return left + width - 80 > vLeft && left + 80 < vLeft + SystemParameters.VirtualScreenWidth
               && top >= vTop - 8 && top + 40 < vTop + SystemParameters.VirtualScreenHeight;
    }
}
