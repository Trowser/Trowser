using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Trowser.Peers;

/// <summary>
/// Canaries owned by one peer: generate or enter values, see where they reached this session.
/// </summary>
public class PeerCanaryDialog : Window
{
    private readonly PeerCanaryWatch _watch;
    private readonly string _peer;
    private readonly StackPanel _canaryList;
    private readonly StackPanel _sightingList;
    private readonly TextBox _valueBox;
    private readonly TextBlock _statusText;
    private readonly CheckBox _watchCheck;
    private bool _refreshPending;

    private static readonly SolidColorBrush BgDark = Bc("#1E1E1E");
    private static readonly SolidColorBrush BgMedium = Bc("#2D2D30");
    private static readonly SolidColorBrush BgItem = Bc("#252526");
    private static readonly SolidColorBrush FgText = Bc("#D4D4D4");
    private static readonly SolidColorBrush FgDim = Bc("#888888");
    private static readonly SolidColorBrush BorderClr = Bc("#3F3F46");
    private static readonly SolidColorBrush AccentBlue = Bc("#569CD6");
    private static readonly SolidColorBrush AccentGreen = Bc("#4EC9B0");
    private static readonly SolidColorBrush AccentRed = Bc("#F44747");

    public PeerCanaryDialog(PeerCanaryWatch watch, string peer, Window owner)
    {
        _watch = watch;
        _peer = peer;
        Owner = owner;
        ModelessDialogFocus.WireOwnerFocusRestore(this);
        Title = $"Canaries — {peer}";
        Help.HelpTopic.SetId(this, "peer-canaries");
        Width = 640;
        Height = 560;
        MinWidth = 480;
        MinHeight = 380;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.CanResizeWithGrip;
        Background = BgMedium;
        ShowInTaskbar = false;

        var root = new Grid { Margin = new Thickness(12) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.4, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var help = new TextBlock
        {
            Text = $"A canary is a value that belongs to \"{peer}\": a generated token you paste into data only that user " +
                   "should see, or a value you already know, such as their email. This window's session is searched for it " +
                   "in every response, event stream, and WebSocket message. The peer does not have to be started to use this.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = FgDim,
            FontSize = 12,
            Margin = new Thickness(0, 0, 0, 8)
        };
        Grid.SetRow(help, 0);
        root.Children.Add(help);

        var addRow = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var generateBtn = CreateButton("Generate and copy", AccentGreen);
        generateBtn.FontWeight = FontWeights.SemiBold;
        generateBtn.Click += (_, _) => AddCanary(null);
        DockPanel.SetDock(generateBtn, Dock.Left);
        addRow.Children.Add(generateBtn);

        var addBtn = CreateButton("Add", AccentBlue);
        addBtn.Margin = new Thickness(6, 0, 0, 0);
        addBtn.Click += (_, _) => AddCanary(_valueBox!.Text);
        DockPanel.SetDock(addBtn, Dock.Right);
        addRow.Children.Add(addBtn);

        _valueBox = new TextBox
        {
            Background = BgDark,
            Foreground = FgText,
            BorderBrush = BorderClr,
            Padding = new Thickness(4, 2, 4, 2),
            FontSize = 12,
            Margin = new Thickness(8, 0, 0, 0),
            VerticalContentAlignment = VerticalAlignment.Center,
            ToolTip = $"Your own value, for example {peer}'s email address (at least {PeerCanaryWatch.MinValueLength} characters)"
        };
        _valueBox.KeyDown += (_, e) =>
        {
            if (e.Key == System.Windows.Input.Key.Enter)
                AddCanary(_valueBox.Text);
        };
        addRow.Children.Add(_valueBox);
        Grid.SetRow(addRow, 1);
        root.Children.Add(addRow);

        _canaryList = new StackPanel();
        var canaryScroll = Scroll(_canaryList);
        Grid.SetRow(canaryScroll, 2);
        root.Children.Add(canaryScroll);

        var sightingHeader = new TextBlock
        {
            Text = "Sightings in this session",
            Foreground = FgText,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 10, 0, 4)
        };
        Grid.SetRow(sightingHeader, 3);
        root.Children.Add(sightingHeader);

        _sightingList = new StackPanel();
        var sightingScroll = Scroll(_sightingList);
        Grid.SetRow(sightingScroll, 4);
        root.Children.Add(sightingScroll);

        var bottom = new DockPanel { Margin = new Thickness(0, 8, 0, 0) };
        _watchCheck = new CheckBox
        {
            Content = "Watch for peer canaries",
            Foreground = FgText,
            VerticalAlignment = VerticalAlignment.Center,
            ToolTip = "Applies to every peer's canaries. Turning it off keeps them registered."
        };
        _watchCheck.Click += (_, _) =>
        {
            _watch.Enabled = _watchCheck.IsChecked == true;
            Refresh();
        };
        DockPanel.SetDock(_watchCheck, Dock.Left);
        bottom.Children.Add(_watchCheck);

        var closeBtn = CreateButton("Close", FgText);
        closeBtn.Click += (_, _) => Close();
        DockPanel.SetDock(closeBtn, Dock.Right);
        bottom.Children.Add(closeBtn);

        _statusText = new TextBlock
        {
            Foreground = AccentGreen,
            FontSize = 11,
            Margin = new Thickness(12, 0, 12, 0),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        bottom.Children.Add(_statusText);
        Grid.SetRow(bottom, 5);
        root.Children.Add(bottom);

        Content = root;

        _watch.SightingAdded += OnWatchChanged;
        _watch.CanariesChanged += OnWatchChanged;
        Closed += (_, _) =>
        {
            _watch.SightingAdded -= OnWatchChanged;
            _watch.CanariesChanged -= OnWatchChanged;
        };

        Refresh();
    }

    private void OnWatchChanged(PeerCanarySighting _) => OnWatchChanged();

    private void OnWatchChanged()
    {
        if (_refreshPending) return;
        _refreshPending = true;
        Dispatcher.InvokeAsync(() =>
        {
            _refreshPending = false;
            Refresh();
        });
    }

    private void AddCanary(string? value)
    {
        if (value != null && string.IsNullOrWhiteSpace(value))
        {
            _statusText.Foreground = AccentRed;
            _statusText.Text = "Type a value, or use Generate and copy.";
            return;
        }

        try
        {
            var canary = _watch.Add(_peer, value);
            _valueBox.Text = "";
            if (canary.Generated)
            {
                CopyToClipboard(canary.Value);
                _statusText.Foreground = AccentGreen;
                _statusText.Text = $"Copied {canary.Value}. Paste it in {_peer}'s window into data only {_peer} should see.";
            }
            else
            {
                _statusText.Foreground = AccentGreen;
                _statusText.Text = $"Watching for {canary.Value}.";
            }
        }
        catch (ArgumentException ex)
        {
            _statusText.Foreground = AccentRed;
            _statusText.Text = ex.Message;
        }

        Refresh();
    }

    private void Refresh()
    {
        _watchCheck.IsChecked = _watch.Enabled;

        var canaries = _watch.GetCanaries(_peer);
        var sightings = _watch.GetSightings(peer: _peer);

        _canaryList.Children.Clear();
        if (canaries.Count == 0)
            _canaryList.Children.Add(Dim($"No canaries for {_peer} yet."));
        foreach (var canary in canaries)
            _canaryList.Children.Add(CanaryRow(canary, sightings.Count(s => s.Canary.Equals(canary.Value, StringComparison.OrdinalIgnoreCase))));

        _sightingList.Children.Clear();
        if (sightings.Count == 0)
            _sightingList.Children.Add(Dim(_watch.Enabled
                ? "None yet. Browse as this session; sightings appear here and in Live Authz Shadow."
                : "Watching is off."));
        foreach (var sighting in sightings.OrderByDescending(s => s.Id))
            _sightingList.Children.Add(SightingRow(sighting));
    }

    private UIElement CanaryRow(PeerCanary canary, int sightingCount)
    {
        var row = new DockPanel { Margin = new Thickness(6, 3, 6, 3) };

        var removeBtn = CreateButton("Remove", FgDim);
        removeBtn.Padding = new Thickness(8, 1, 8, 1);
        removeBtn.Margin = new Thickness(4, 0, 0, 0);
        removeBtn.Click += (_, _) =>
        {
            _watch.Remove(_peer, canary.Value);
            Refresh();
        };
        DockPanel.SetDock(removeBtn, Dock.Right);
        row.Children.Add(removeBtn);

        var copyBtn = CreateButton("Copy", FgText);
        copyBtn.Padding = new Thickness(8, 1, 8, 1);
        copyBtn.Click += (_, _) =>
        {
            CopyToClipboard(canary.Value);
            _statusText.Foreground = AccentGreen;
            _statusText.Text = $"Copied {canary.Value}.";
        };
        DockPanel.SetDock(copyBtn, Dock.Right);
        row.Children.Add(copyBtn);

        var text = new TextBlock { VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
        text.Inlines.Add(new System.Windows.Documents.Run(canary.Value)
        {
            Foreground = FgText,
            FontFamily = new FontFamily("Consolas")
        });
        text.Inlines.Add(new System.Windows.Documents.Run(
            $"   {(canary.Generated ? "generated" : "your value")} · " +
            (sightingCount == 0 ? "not seen" : $"seen in {sightingCount} place(s)"))
        {
            Foreground = sightingCount == 0 ? FgDim : AccentRed,
            FontSize = 11
        });
        row.Children.Add(text);
        return row;
    }

    private static UIElement SightingRow(PeerCanarySighting sighting)
    {
        var panel = new StackPanel { Margin = new Thickness(6, 3, 6, 5) };
        panel.Children.Add(new TextBlock
        {
            Text = $"{sighting.Method} {sighting.UrlTemplate}  ({sighting.Source}" +
                   (sighting.Status > 0 ? $", {sighting.Status}" : "") +
                   (sighting.Occurrences > 1 ? $", {sighting.Occurrences}×" : "") + ")",
            Foreground = AccentRed,
            TextTrimming = TextTrimming.CharacterEllipsis
        });
        panel.Children.Add(new TextBlock
        {
            Text = $"{sighting.Canary} · {sighting.FirstSeen.ToLocalTime():HH:mm:ss} · {sighting.Snippet}",
            Foreground = FgDim,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap
        });
        return panel;
    }

    private void CopyToClipboard(string value)
    {
        try
        {
            Clipboard.SetText(value);
        }
        catch (Exception ex)
        {
            // Another process can hold the clipboard; the value is still listed with a Copy button.
            TrowserLog.Warn($"Canary clipboard copy failed: {ex.Message}");
        }
    }

    private static ScrollViewer Scroll(UIElement content) => new()
    {
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        Background = BgDark,
        BorderBrush = BorderClr,
        BorderThickness = new Thickness(1),
        Content = content
    };

    private static TextBlock Dim(string text) => new()
    {
        Text = text,
        Foreground = FgDim,
        FontSize = 11,
        Margin = new Thickness(6, 4, 6, 4),
        TextWrapping = TextWrapping.Wrap
    };

    private static Button CreateButton(string text, Brush foreground) => new()
    {
        Content = text,
        Foreground = foreground,
        Background = BgItem,
        BorderBrush = BorderClr,
        Padding = new Thickness(10, 4, 10, 4),
        Cursor = System.Windows.Input.Cursors.Hand
    };

    private static SolidColorBrush Bc(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
}
