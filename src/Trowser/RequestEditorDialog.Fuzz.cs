using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Trowser.Robustness;
using Trowser.Security;

namespace Trowser;

/// <summary>
/// Fuzz tab of the HTTP Request Editor: Burp-style position marking (select, Add §), payload sets
/// from the <see cref="PayloadLibrary"/>, attack type, run/stop with progress, and clustered results.
/// The tab only builds <see cref="FuzzerOptions"/>; the run goes through
/// <see cref="Automation.AutomationContext.RunFuzzerTest(FuzzerOptions, IProgress{FuzzRequestResult}?, CancellationToken)"/>.
/// </summary>
public partial class RequestEditorDialog
{
    private const int FuzzTabIndex = 2;
    private const int MaxHighlightChars = 200_000;
    private const int ConfirmAboveRequests = 1000;

    private static readonly Regex FuzzKeywordHighlight = new(@"(?<![\w\u00A7{])FUZZ\d*(?![\w\u00A7}])", RegexOptions.Compiled);
    private static readonly SolidColorBrush MarkerBg = Bc("#5A4A1E");

    private RichTextBox _fuzzEditor = null!;
    private TextBlock _fuzzEditorNote = null!;
    private DataGrid _fuzzPositionsGrid = null!;
    private readonly ObservableCollection<FuzzPositionRow> _fuzzPositions = new();
    private ListBox _fuzzPayloadList = null!;
    private TextBox _fuzzPayloadSearch = null!;
    private TextBlock _fuzzPayloadTarget = null!;
    private TextBlock _fuzzPayloadPreview = null!;
    private ComboBox _fuzzEncodingCombo = null!;
    private ComboBox _fuzzAttackCombo = null!;
    private TextBlock _fuzzAttackHelp = null!;
    private TextBlock _fuzzRequestCount = null!;
    private ComboBox _fuzzTransportCombo = null!;
    private TextBox _fuzzConcurrencyBox = null!;
    private TextBox _fuzzDelayBox = null!;
    private TextBox _fuzzTimeoutBox = null!;
    private TextBox _fuzzMaxBox = null!;
    private TextBox _fuzzGrepBox = null!;
    private CheckBox _fuzzFollowCheck = null!;
    private CheckBox _fuzzCalibrateCheck = null!;
    private CheckBox _fuzzInterestingOnly = null!;
    private Button _fuzzRunBtn = null!;
    private Button _fuzzStopBtn = null!;
    private ProgressBar _fuzzProgress = null!;
    private TextBlock _fuzzStatus = null!;
    private ListBox _fuzzClusterList = null!;
    private DataGrid _fuzzResultsGrid = null!;
    private readonly ObservableCollection<FuzzResultRow> _fuzzRows = new();
    private readonly List<FuzzRequestResult> _fuzzResults = new();
    private List<FuzzResponseCluster> _fuzzClusters = new();
    private string? _fuzzClusterFilter;
    private CancellationTokenSource? _fuzzCts;
    private DispatcherTimer _fuzzParseTimer = null!;
    private DispatcherTimer _fuzzClusterTimer = null!;
    private FuzzEditorSettings _fuzzSettings = new();
    private List<PayloadSetInfo> _fuzzLibrary = new();
    private bool _fuzzSuppressPayloadSelection;
    private bool _fuzzHighlighting;
    private bool _fuzzClustersDirty;

    private PayloadLibrary FuzzLibrary => _context.PayloadLibrary;

    /// <summary>A position row in the grid.</summary>
    public sealed class FuzzPositionRow : INotifyPropertyChanged
    {
        private string _payloadSets = "";
        private string _encoding = "auto";
        private string _count = "";

        public string Name { get; init; } = "";
        public string Location { get; init; } = "";
        public string BaseValue { get; init; } = "";

        public string PayloadSets { get => _payloadSets; set { _payloadSets = value; Changed(nameof(PayloadSets)); } }
        public string Encoding { get => _encoding; set { _encoding = value; Changed(nameof(Encoding)); } }
        public string Count { get => _count; set { _count = value; Changed(nameof(Count)); } }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void Changed(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    /// <summary>A result row in the grid.</summary>
    public sealed class FuzzResultRow
    {
        public int Index { get; init; }
        public string Position { get; init; } = "";
        public string Payload { get; init; } = "";
        public string Status { get; init; } = "";
        public int Length { get; init; }
        public int Time { get; init; }
        public string Category { get; init; } = "";
        public string Reason { get; init; } = "";
        public FuzzRequestResult Result { get; init; } = null!;
    }

    // ─────────────────── Layout ───────────────────

    private UIElement BuildFuzzPanel()
    {
        var panel = new StackPanel();
        AddHint(panel,
            "Mark what to fuzz: select a value and click Add \u00A7 (Ctrl+M), or type FUZZ. Pick payload sets per position, then Run. " +
            "Requests use the browser session (fetch in this tab) unless Transport is Direct. Results are grouped; baseline-like responses are hidden.");

        // Toolbar
        var toolbar = new WrapPanel { Margin = new Thickness(0, 6, 0, 4) };
        var loadBtn = CreateSmallButton("Load from Compose", Bc("#3F3F46"));
        loadBtn.ToolTip = "Replace the template with the Compose tab's method, URL, headers and body";
        loadBtn.Click += (_, _) => LoadFuzzFromCompose();
        toolbar.Children.Add(loadBtn);
        var addBtn = CreateSmallButton("Add \u00A7", AccentOrange);
        addBtn.Margin = new Thickness(6, 0, 0, 0);
        addBtn.ToolTip = "Wrap the selection as a position (Ctrl+M). The selected text is the base value sent by the baseline.";
        addBtn.Click += (_, _) => FuzzAddMarker();
        toolbar.Children.Add(addBtn);
        var clearBtn = CreateSmallButton("Clear \u00A7", Bc("#3F3F46"));
        clearBtn.Margin = new Thickness(6, 0, 0, 0);
        clearBtn.ToolTip = "Remove \u00A7 marks in the selection, or everywhere when nothing is selected (values are kept)";
        clearBtn.Click += (_, _) => FuzzClearMarkers();
        toolbar.Children.Add(clearBtn);
        var autoBtn = CreateSmallButton("Auto \u00A7", Bc("#3F3F46"));
        autoBtn.Margin = new Thickness(6, 0, 0, 0);
        autoBtn.ToolTip = "Mark every query value, form value and JSON leaf value";
        autoBtn.Click += (_, _) => FuzzAutoMark();
        toolbar.Children.Add(autoBtn);
        panel.Children.Add(toolbar);

        _fuzzEditor = new RichTextBox
        {
            Background = BgDark,
            Foreground = FgText,
            BorderBrush = BorderClr,
            CaretBrush = FgText,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 12,
            AcceptsReturn = true,
            AcceptsTab = true,
            Height = 190,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            ToolTip = "First line: METHOD URL. Then headers (Name: value), a blank line, and the body.",
        };
        _fuzzEditor.Document.PagePadding = new Thickness(4);
        _fuzzEditor.Document.PageWidth = 4000;
        _fuzzEditor.TextChanged += (_, _) =>
        {
            if (_fuzzHighlighting) return;
            _fuzzParseTimer.Stop();
            _fuzzParseTimer.Start();
        };
        _fuzzEditor.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.M && Keyboard.Modifiers == ModifierKeys.Control)
            {
                FuzzAddMarker();
                e.Handled = true;
            }
        };
        DataObject.AddPastingHandler(_fuzzEditor, (_, e) =>
        {
            // Paste plain text only, so formatting from browsers does not end up in the template.
            if (!e.DataObject.GetDataPresent(DataFormats.UnicodeText)) { e.CancelCommand(); return; }
            var text = (string)e.DataObject.GetData(DataFormats.UnicodeText);
            var plain = new DataObject();
            plain.SetData(DataFormats.UnicodeText, text);
            e.DataObject = plain;
        });
        panel.Children.Add(_fuzzEditor);

        _fuzzEditorNote = new TextBlock { Foreground = FgDim, FontSize = 10, Margin = new Thickness(0, 2, 0, 0), TextWrapping = TextWrapping.Wrap };
        panel.Children.Add(_fuzzEditorNote);

        // Positions
        AddFieldLabel(panel, "Positions (select rows to change their payloads; none selected = all)");
        _fuzzPositionsGrid = CreateFuzzGrid(120);
        _fuzzPositionsGrid.ItemsSource = _fuzzPositions;
        _fuzzPositionsGrid.SelectionMode = DataGridSelectionMode.Extended;
        _fuzzPositionsGrid.Columns.Add(TextColumn("Name", nameof(FuzzPositionRow.Name), 50));
        _fuzzPositionsGrid.Columns.Add(TextColumn("Location", nameof(FuzzPositionRow.Location), 85));
        _fuzzPositionsGrid.Columns.Add(TextColumn("Base value", nameof(FuzzPositionRow.BaseValue), 140));
        _fuzzPositionsGrid.Columns.Add(TextColumn("Payload set", nameof(FuzzPositionRow.PayloadSets), double.NaN, star: true));
        _fuzzPositionsGrid.Columns.Add(TextColumn("Payloads", nameof(FuzzPositionRow.Count), 65));
        _fuzzPositionsGrid.Columns.Add(TextColumn("Encoding", nameof(FuzzPositionRow.Encoding), 65));
        _fuzzPositionsGrid.SelectionChanged += (_, _) => SyncPayloadPickerToPositions();
        panel.Children.Add(_fuzzPositionsGrid);

        // Payload picker
        var pickerHeader = new DockPanel { Margin = new Thickness(0, 10, 0, 2) };
        _fuzzPayloadTarget = new TextBlock { Foreground = FgDim, FontSize = 10, VerticalAlignment = VerticalAlignment.Center };
        var encodingRow = new StackPanel { Orientation = Orientation.Horizontal };
        DockPanel.SetDock(encodingRow, Dock.Right);
        encodingRow.Children.Add(new TextBlock { Text = "Encoding", Foreground = FgDim, FontSize = 10, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 4, 0) });
        _fuzzEncodingCombo = CreateStyledComboBox(false);
        _fuzzEncodingCombo.Width = 170;
        _fuzzEncodingCombo.Items.Add(new ComboBoxItem { Content = "auto (escape for context)", Tag = "auto" });
        _fuzzEncodingCombo.Items.Add(new ComboBoxItem { Content = "raw (as written)", Tag = "raw" });
        _fuzzEncodingCombo.SelectedIndex = 0;
        _fuzzEncodingCombo.ToolTip = "auto: percent-encode in URL/form, escape inside JSON strings, quote non-JSON in JSON values, drop CR/LF in headers.\nraw: send the payload exactly as written (for deliberate structure breaking).";
        _fuzzEncodingCombo.SelectionChanged += (_, _) => ApplyEncodingToTargets();
        encodingRow.Children.Add(_fuzzEncodingCombo);
        pickerHeader.Children.Add(encodingRow);
        pickerHeader.Children.Add(_fuzzPayloadTarget);
        panel.Children.Add(pickerHeader);

        var pickerGrid = new Grid();
        pickerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        pickerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var pickerLeft = new StackPanel();
        _fuzzPayloadSearch = CreateInputBox("");
        _fuzzPayloadSearch.ToolTip = "Filter payload sets by name, id or tag";
        _fuzzPayloadSearch.TextChanged += (_, _) => RefreshPayloadList(reload: false);
        pickerLeft.Children.Add(_fuzzPayloadSearch);
        _fuzzPayloadList = new ListBox
        {
            Height = 170,
            Background = BgDark,
            Foreground = FgText,
            BorderBrush = BorderClr,
            FontSize = 11,
            SelectionMode = SelectionMode.Extended,
            Margin = new Thickness(0, 4, 0, 0),
            ToolTip = "Ctrl+click to merge several sets into one position",
        };
        _fuzzPayloadList.SelectionChanged += (_, _) => PayloadList_SelectionChanged();
        pickerLeft.Children.Add(_fuzzPayloadList);
        Grid.SetColumn(pickerLeft, 0);
        pickerGrid.Children.Add(pickerLeft);

        _fuzzPayloadPreview = new TextBlock
        {
            Foreground = FgDim,
            FontSize = 11,
            FontFamily = new FontFamily("Consolas"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(8, 0, 0, 0),
        };
        var previewScroll = new ScrollViewer { Content = _fuzzPayloadPreview, Height = 196, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Grid.SetColumn(previewScroll, 1);
        pickerGrid.Children.Add(previewScroll);
        panel.Children.Add(pickerGrid);

        var libRow = new WrapPanel { Margin = new Thickness(0, 4, 0, 0) };
        void LibButton(string text, string tip, Action action)
        {
            var b = CreateSmallButton(text, Bc("#3F3F46"));
            b.ToolTip = tip;
            b.Margin = new Thickness(0, 0, 6, 4);
            b.Click += (_, _) => action();
            libRow.Children.Add(b);
        }
        LibButton("Paste list\u2026", "Paste payloads (one per line) and save them to My payloads", FuzzPasteList);
        LibButton("Add file\u2026", "Copy a .txt / .json wordlist (or one column of a .csv) into My payloads", FuzzAddFile);
        LibButton("Add folder\u2026", "Register a wordlist folder (e.g. a SecLists checkout); read in place under Extra folders", FuzzAddFolder);
        LibButton("Generate\u2026", "Number range or pattern (user{N}@example.test) saved to My payloads", FuzzGenerate);
        LibButton("Duplicate", "Copy the selected set into My payloads to edit it", FuzzDuplicate);
        LibButton("Delete", "Delete the selected set from My payloads", FuzzDeleteSet);
        LibButton("Open folder", "Open %APPDATA%\\Trowser\\Payloads in Explorer", FuzzOpenFolder);
        LibButton("Refresh", "Rescan the payload folders", () => RefreshPayloadList(reload: true));
        panel.Children.Add(libRow);

        // Attack type and options
        var attackRow = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
        attackRow.Children.Add(new TextBlock { Text = "Attack", Foreground = FgDim, FontSize = 10, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 4, 0) });
        _fuzzAttackCombo = CreateStyledComboBox(false);
        _fuzzAttackCombo.Width = 130;
        foreach (var (tag, label) in new[] { ("sniper", "Sniper"), ("battering-ram", "Battering ram"), ("pitchfork", "Pitchfork"), ("cluster-bomb", "Cluster bomb") })
            _fuzzAttackCombo.Items.Add(new ComboBoxItem { Content = label, Tag = tag });
        _fuzzAttackCombo.SelectedIndex = 0;
        _fuzzAttackCombo.SelectionChanged += (_, _) => { UpdateAttackHelp(); ScheduleFuzzRefresh(); };
        attackRow.Children.Add(_fuzzAttackCombo);
        _fuzzRequestCount = new TextBlock { Foreground = AccentYellow, FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
        attackRow.Children.Add(_fuzzRequestCount);
        panel.Children.Add(attackRow);
        _fuzzAttackHelp = new TextBlock { Foreground = FgDim, FontSize = 10, Margin = new Thickness(0, 2, 0, 0), TextWrapping = TextWrapping.Wrap };
        panel.Children.Add(_fuzzAttackHelp);

        var optRow = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
        void Opt(string label, FrameworkElement control, string tip)
        {
            optRow.Children.Add(new TextBlock { Text = label, Foreground = FgDim, FontSize = 10, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 4, 4) });
            control.ToolTip = tip;
            control.Margin = new Thickness(0, 0, 12, 4);
            optRow.Children.Add(control);
        }
        _fuzzTransportCombo = CreateStyledComboBox(false);
        _fuzzTransportCombo.Width = 120;
        _fuzzTransportCombo.Items.Add(new ComboBoxItem { Content = "Browser fetch", Tag = "browser" });
        _fuzzTransportCombo.Items.Add(new ComboBoxItem { Content = "Direct", Tag = "direct" });
        _fuzzTransportCombo.SelectedIndex = 0;
        Opt("Transport", _fuzzTransportCombo, "Browser fetch: runs in this tab with the page's cookies and CORS rules.\nDirect: HttpClient with the browser cookie jar; no CORS, forbidden headers allowed.");
        _fuzzConcurrencyBox = CreateInputBox("1", 40);
        Opt("Concurrency", _fuzzConcurrencyBox, "Parallel requests (1–20). Keep 1 for timing comparisons.");
        _fuzzDelayBox = CreateInputBox("0", 55);
        Opt("Delay ms", _fuzzDelayBox, "Pause after each request");
        _fuzzTimeoutBox = CreateInputBox("10000", 60);
        Opt("Timeout ms", _fuzzTimeoutBox, "Per-request timeout; timeouts are listed as 'retest'");
        _fuzzMaxBox = CreateInputBox("1000", 55);
        Opt("Max requests", _fuzzMaxBox, "Safety cap (1–10000)");
        _fuzzGrepBox = CreateInputBox("", 140);
        Opt("Grep", _fuzzGrepBox, "Optional regex; responses that match get their own 'grep match' group");
        _fuzzFollowCheck = new CheckBox { Content = "Follow redirects", Foreground = FgText, FontSize = 11, IsChecked = true, VerticalAlignment = VerticalAlignment.Center };
        _fuzzFollowCheck.ToolTip = "Unchecked: 3xx responses are kept, so off-site Location headers are reported as open redirects";
        _fuzzFollowCheck.Margin = new Thickness(0, 0, 12, 4);
        optRow.Children.Add(_fuzzFollowCheck);
        _fuzzCalibrateCheck = new CheckBox { Content = "Calibrate", Foreground = FgText, FontSize = 11, IsChecked = true, VerticalAlignment = VerticalAlignment.Center };
        _fuzzCalibrateCheck.ToolTip = "Send 2 extra requests with random harmless values to learn what a normal response looks like";
        _fuzzCalibrateCheck.Margin = new Thickness(0, 0, 12, 4);
        _fuzzCalibrateCheck.Checked += (_, _) => ScheduleFuzzRefresh();
        _fuzzCalibrateCheck.Unchecked += (_, _) => ScheduleFuzzRefresh();
        optRow.Children.Add(_fuzzCalibrateCheck);
        _fuzzMaxBox.TextChanged += (_, _) => ScheduleFuzzRefresh();
        panel.Children.Add(optRow);

        // Run / Stop
        var runRow = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
        _fuzzRunBtn = CreateActionButton("Run fuzz \u25B6", AccentOrange,
            "Send the baseline, calibration and every payload request. Requires Active safety (not --safe / --safe-probes-only). Payloads may change server data.");
        _fuzzRunBtn.Click += FuzzRun_Click;
        runRow.Children.Add(_fuzzRunBtn);
        _fuzzStopBtn = CreateActionButton("Stop", AccentRed, "Stop sending; results so far are kept");
        _fuzzStopBtn.Margin = new Thickness(8, 0, 0, 4);
        _fuzzStopBtn.IsEnabled = false;
        _fuzzStopBtn.Click += (_, _) => _fuzzCts?.Cancel();
        runRow.Children.Add(_fuzzStopBtn);
        _fuzzProgress = new ProgressBar { Width = 180, Height = 12, Margin = new Thickness(12, 0, 0, 4), VerticalAlignment = VerticalAlignment.Center, Visibility = Visibility.Collapsed };
        runRow.Children.Add(_fuzzProgress);
        _fuzzStatus = new TextBlock { Foreground = FgText, FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 0, 4) };
        runRow.Children.Add(_fuzzStatus);
        panel.Children.Add(runRow);

        // Results
        var resultsHeader = new DockPanel { Margin = new Thickness(0, 10, 0, 2) };
        _fuzzInterestingOnly = new CheckBox { Content = "Interesting only", Foreground = FgText, FontSize = 11, IsChecked = true };
        _fuzzInterestingOnly.ToolTip = "Hide responses that look like the baseline (and expected rejections)";
        _fuzzInterestingOnly.Checked += (_, _) => RebuildResultRows();
        _fuzzInterestingOnly.Unchecked += (_, _) => RebuildResultRows();
        DockPanel.SetDock(_fuzzInterestingOnly, Dock.Right);
        resultsHeader.Children.Add(_fuzzInterestingOnly);
        resultsHeader.Children.Add(new TextBlock { Text = "Results", Foreground = FgDim, FontSize = 10, VerticalAlignment = VerticalAlignment.Center });
        panel.Children.Add(resultsHeader);

        _fuzzClusterList = new ListBox
        {
            Height = 96,
            Background = BgDark,
            Foreground = FgText,
            BorderBrush = BorderClr,
            FontSize = 11,
            FontFamily = new FontFamily("Consolas"),
        };
        _fuzzClusterList.SelectionChanged += (_, _) =>
        {
            _fuzzClusterFilter = (_fuzzClusterList.SelectedItem as ListBoxItem)?.Tag as string;
            RebuildResultRows();
        };
        panel.Children.Add(_fuzzClusterList);

        _fuzzResultsGrid = CreateFuzzGrid(220, horizontalScroll: true);
        _fuzzResultsGrid.Margin = new Thickness(0, 4, 0, 0);
        _fuzzResultsGrid.ItemsSource = _fuzzRows;
        _fuzzResultsGrid.SelectionMode = DataGridSelectionMode.Single;
        _fuzzResultsGrid.Columns.Add(TextColumn("#", nameof(FuzzResultRow.Index), 40));
        _fuzzResultsGrid.Columns.Add(TextColumn("Pos", nameof(FuzzResultRow.Position), 40));
        _fuzzResultsGrid.Columns.Add(TextColumn("Payload", nameof(FuzzResultRow.Payload), 170));
        _fuzzResultsGrid.Columns.Add(TextColumn("Status", nameof(FuzzResultRow.Status), 50));
        _fuzzResultsGrid.Columns.Add(TextColumn("Length", nameof(FuzzResultRow.Length), 60));
        _fuzzResultsGrid.Columns.Add(TextColumn("ms", nameof(FuzzResultRow.Time), 50));
        _fuzzResultsGrid.Columns.Add(TextColumn("Category", nameof(FuzzResultRow.Category), 120));
        _fuzzResultsGrid.Columns.Add(TextColumn("Reason", nameof(FuzzResultRow.Reason), 420));
        _fuzzResultsGrid.SelectionChanged += (_, _) => ShowSelectedFuzzRow();
        panel.Children.Add(_fuzzResultsGrid);

        var rowActions = new WrapPanel { Margin = new Thickness(0, 4, 0, 0) };
        var composeBtn = CreateSmallButton("Load in Compose", Bc("#3F3F46"));
        composeBtn.ToolTip = "Open the selected request (as sent) in the Compose tab to repeat and tweak it";
        composeBtn.Click += (_, _) => LoadSelectedFuzzRowInCompose();
        rowActions.Children.Add(composeBtn);
        var curlBtn = CreateSmallButton("Copy curl", Bc("#3F3F46"));
        curlBtn.Margin = new Thickness(6, 0, 0, 0);
        curlBtn.ToolTip = "Copy the selected request (as sent) as a bash curl command";
        curlBtn.Click += (s, _) => CopySelectedFuzzRowCurl(s as Button);
        rowActions.Children.Add(curlBtn);
        panel.Children.Add(rowActions);

        _fuzzParseTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) };
        _fuzzParseTimer.Tick += (_, _) => { _fuzzParseTimer.Stop(); RefreshFuzzPositions(); };
        _fuzzClusterTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _fuzzClusterTimer.Tick += (_, _) =>
        {
            if (!_fuzzClustersDirty) return;
            _fuzzClustersDirty = false;
            RebuildClusters(FuzzResponseClusters.Build(_fuzzResults.OrderBy(r => r.Index).ToList()));
        };

        RestoreFuzzState(FuzzGuiState.Load());
        RefreshPayloadList(reload: true);
        UpdateAttackHelp();
        Closed += (_, _) =>
        {
            _fuzzCts?.Cancel();
            _fuzzClusterTimer.Stop();
            FuzzGuiState.Save(CurrentFuzzSetup());
        };
        return panel;
    }

    private DataGrid CreateFuzzGrid(double height, bool horizontalScroll = false)
    {
        var grid = new DataGrid
        {
            AutoGenerateColumns = false,
            CanUserAddRows = false,
            CanUserDeleteRows = false,
            CanUserResizeRows = false,
            IsReadOnly = true,
            HeadersVisibility = DataGridHeadersVisibility.Column,
            Background = BgDark,
            RowBackground = BgDark,
            AlternatingRowBackground = BgItem,
            Foreground = FgText,
            BorderBrush = BorderClr,
            HorizontalGridLinesBrush = BorderClr,
            GridLinesVisibility = DataGridGridLinesVisibility.Horizontal,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 11,
            Height = height,
            SelectionUnit = DataGridSelectionUnit.FullRow,
            HorizontalScrollBarVisibility = horizontalScroll ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled,
        };
        var header = new Style(typeof(DataGridColumnHeader));
        header.Setters.Add(new Setter(BackgroundProperty, BgMedium));
        header.Setters.Add(new Setter(ForegroundProperty, FgDim));
        header.Setters.Add(new Setter(BorderBrushProperty, BorderClr));
        header.Setters.Add(new Setter(BorderThicknessProperty, new Thickness(0, 0, 1, 1)));
        header.Setters.Add(new Setter(PaddingProperty, new Thickness(4, 2, 4, 2)));
        grid.ColumnHeaderStyle = header;
        return grid;
    }

    private static DataGridTextColumn TextColumn(string header, string path, double width, bool star = false) => new()
    {
        Header = header,
        Binding = new Binding(path),
        Width = star ? new DataGridLength(1, DataGridLengthUnitType.Star) : new DataGridLength(width),
        IsReadOnly = true,
    };

    // ─────────────────── Template editor ───────────────────

    private string GetFuzzText()
    {
        var text = new TextRange(_fuzzEditor.Document.ContentStart, _fuzzEditor.Document.ContentEnd).Text;
        return text.Replace("\r\n", "\n").TrimEnd('\n');
    }

    private void SetFuzzText(string text)
    {
        _fuzzHighlighting = true;
        try
        {
            var doc = _fuzzEditor.Document;
            doc.Blocks.Clear();
            foreach (var line in text.Replace("\r\n", "\n").Split('\n'))
                doc.Blocks.Add(new Paragraph(new Run(line)) { Margin = new Thickness(0) });
        }
        finally
        {
            _fuzzHighlighting = false;
        }
        RefreshFuzzPositions();
    }

    private void LoadFuzzFromCompose()
    {
        var url = _urlBox.Text.Trim();
        var method = (_methodCombo.Text ?? "GET").Trim().ToUpperInvariant();
        var body = string.IsNullOrEmpty(_bodyBox.Text.Trim()) ? null : _bodyBox.Text;
        SetFuzzText(FuzzEditorTemplate.Format(method, url, ParseHeaders(_headersBox.Text), body));
    }

    /// <summary>Load a captured request (e.g. from Endpoint Probe) into the Fuzz tab.</summary>
    public void LoadCapturedRequestIntoFuzz(string method, string url, IReadOnlyDictionary<string, string>? headers, string? body)
    {
        LoadCapturedRequest(method, url, headers, body);
        _suppressTabSync = true;
        try
        {
            SetFuzzText(FuzzEditorTemplate.Format(method, url, headers, body));
            _tabs.SelectedIndex = FuzzTabIndex;
            _lastTabIndex = FuzzTabIndex;
        }
        finally
        {
            _suppressTabSync = false;
        }
        _fuzzEditorNote.Text = "Select a value and click Add \u00A7 (Ctrl+M), or click Auto \u00A7 to mark every parameter.";
        _fuzzEditor.Focus();
    }

    private bool FuzzEditorIsEmpty => GetFuzzText().Trim().Length == 0;

    private void FuzzAddMarker()
    {
        var sel = _fuzzEditor.Selection;
        if (sel.IsEmpty)
        {
            _fuzzEditorNote.Text = "Select the value to fuzz first (or type FUZZ where the payload should go).";
            return;
        }
        var text = sel.Text;
        if (text.Contains(FuzzMarkerParser.Mark))
        {
            _fuzzEditorNote.Text = "The selection already contains \u00A7; clear it first.";
            return;
        }
        sel.Text = FuzzMarkerParser.Mark + text + FuzzMarkerParser.Mark;
        RefreshFuzzPositions();
    }

    private void FuzzClearMarkers()
    {
        var sel = _fuzzEditor.Selection;
        if (!sel.IsEmpty && sel.Text.Contains(FuzzMarkerParser.Mark))
        {
            sel.Text = FuzzMarkerParser.Clear(sel.Text);
            RefreshFuzzPositions();
            return;
        }
        SetFuzzText(FuzzMarkerParser.Clear(GetFuzzText()));
    }

    private void FuzzAutoMark()
    {
        var text = GetFuzzText();
        var split = FuzzEditorTemplate.SplitText(text);
        if (split == null) return;
        var (method, url, headers, body) = split.Value;
        var (markedUrl, markedBody) = FuzzMarkerParser.AutoMark(url, body);
        if (markedUrl == url && markedBody == body)
        {
            _fuzzEditorNote.Text = "Nothing to mark: no query, form or JSON values found (or they are already marked).";
            return;
        }
        SetFuzzText(FuzzEditorTemplate.Format(method, markedUrl, headers, markedBody));
    }

    private void ScheduleFuzzRefresh()
    {
        if (_fuzzParseTimer == null) return;
        _fuzzParseTimer.Stop();
        _fuzzParseTimer.Start();
    }

    /// <summary>Re-parse the template: positions grid, highlighting and the request count.</summary>
    private void RefreshFuzzPositions()
    {
        var text = GetFuzzText();
        HighlightFuzzMarkers(text);

        var parsed = FuzzEditorTemplate.Parse(text);
        var selectedNames = _fuzzPositionsGrid.SelectedItems.Cast<FuzzPositionRow>().Select(r => r.Name).ToHashSet();
        _fuzzPositions.Clear();
        foreach (var (name, baseValue, location) in parsed.Positions)
        {
            var setting = PositionSetting(name);
            _fuzzPositions.Add(new FuzzPositionRow
            {
                Name = name,
                Location = location.ToLabel(),
                BaseValue = baseValue == null ? "(none)" : Short(FuzzText.Clean(baseValue), 60),
                PayloadSets = string.Join(" + ", setting.PayloadSets),
                Encoding = setting.Encoding,
                Count = CountFor(setting.PayloadSets),
            });
        }
        foreach (var row in _fuzzPositions.Where(r => selectedNames.Contains(r.Name)))
            _fuzzPositionsGrid.SelectedItems.Add(row);

        if (parsed.Error != null)
            _fuzzEditorNote.Text = parsed.Error;
        else if (parsed.Positions.Count == 0 && text.Trim().Length > 0)
            _fuzzEditorNote.Text = "No positions yet: select a value and click Add \u00A7 (Ctrl+M), or type FUZZ.";
        else if (text.Length > MaxHighlightChars)
            _fuzzEditorNote.Text = $"{parsed.Positions.Count} position(s). Highlighting is off for templates over {MaxHighlightChars / 1000} KB.";
        else
            _fuzzEditorNote.Text = $"{parsed.Positions.Count} position(s).";

        UpdateRequestCount(parsed);
        SyncPayloadPickerToPositions();
    }

    private void HighlightFuzzMarkers(string text)
    {
        if (text.Length > MaxHighlightChars) return;
        _fuzzHighlighting = true;
        try
        {
            var doc = _fuzzEditor.Document;
            new TextRange(doc.ContentStart, doc.ContentEnd).ApplyPropertyValue(TextElement.BackgroundProperty, Brushes.Transparent);
            var ranges = FuzzMarkerParser.FindRanges(text).ToList();
            ranges.AddRange(FuzzKeywordHighlight.Matches(text).Select(m => (m.Index, m.Length)));
            foreach (var (start, length) in ranges)
            {
                var from = PointerAtOffset(doc, start);
                var to = PointerAtOffset(doc, start + length);
                if (from != null && to != null)
                    new TextRange(from, to).ApplyPropertyValue(TextElement.BackgroundProperty, MarkerBg);
            }
        }
        catch (Exception ex)
        {
            TrowserLog.Warn($"Fuzz highlight failed: {ex.Message}");
        }
        finally
        {
            _fuzzHighlighting = false;
        }
    }

    /// <summary>
    /// Pointer at a character offset of <see cref="GetFuzzText"/> (paragraphs joined by "\n").
    /// </summary>
    private static TextPointer? PointerAtOffset(FlowDocument doc, int offset)
    {
        var count = 0;
        var firstParagraph = true;
        foreach (var block in doc.Blocks)
        {
            if (block is not Paragraph p) continue;
            if (!firstParagraph) count++; // the "\n" between paragraphs
            firstParagraph = false;

            var nav = p.ContentStart;
            while (nav != null && nav.CompareTo(p.ContentEnd) < 0)
            {
                if (nav.GetPointerContext(LogicalDirection.Forward) == TextPointerContext.Text)
                {
                    var run = nav.GetTextInRun(LogicalDirection.Forward);
                    if (count + run.Length >= offset)
                        return nav.GetPositionAtOffset(offset - count);
                    count += run.Length;
                    nav = nav.GetPositionAtOffset(run.Length);
                    continue;
                }
                nav = nav.GetNextContextPosition(LogicalDirection.Forward);
            }
            if (count >= offset)
                return p.ContentEnd;
        }
        return null;
    }

    private FuzzPositionSetting PositionSetting(string name)
    {
        if (!_fuzzSettings.Positions.TryGetValue(name, out var s))
        {
            s = new FuzzPositionSetting { PayloadSets = [DefaultPayloadSelection()], Encoding = "auto" };
            _fuzzSettings.Positions[name] = s;
        }
        return s;
    }

    private string DefaultPayloadSelection()
    {
        // New positions follow the last choice, so marking several values in a row keeps one set.
        var last = _fuzzSettings.Positions.Values.LastOrDefault()?.PayloadSets.FirstOrDefault();
        return last ?? FuzzEditorTemplate.DefaultPayloadSet;
    }

    private string CountFor(IEnumerable<string> ids)
    {
        var total = 0;
        foreach (var id in ids)
        {
            var info = _fuzzLibrary.FirstOrDefault(i => i.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (info == null || info.Count < 0)
                info = FuzzLibrary.Find(id, out _);
            if (info == null) return "missing";
            total += info.Count;
        }
        return total.ToString();
    }

    private void UpdateRequestCount(FuzzEditorTemplate.Parsed parsed)
    {
        if (parsed.Error != null || parsed.Positions.Count == 0)
        {
            _fuzzRequestCount.Text = "";
            return;
        }
        try
        {
            var options = FuzzEditorTemplate.ToOptions(parsed, CollectFuzzSettings(), allowDestructive: false, library: FuzzLibrary);
            var (requests, calibration) = RequestFuzzer.CountRequests(options);
            var capped = Math.Min(requests, options.MaxRequests);
            var perPosition = string.Join(" + ", _fuzzPositions.Select(p => p.Count));
            var attack = FuzzEditorTemplate.ParseAttackType(_fuzzSettings.AttackType);
            var formula = attack switch
            {
                FuzzerAttackType.Sniper => $"{perPosition} payloads",
                FuzzerAttackType.ClusterBomb => string.Join(" \u00D7 ", _fuzzPositions.Select(p => p.Count)),
                FuzzerAttackType.Pitchfork => $"shortest of {string.Join(", ", _fuzzPositions.Select(p => p.Count))}",
                _ => $"{_fuzzPositions.FirstOrDefault()?.Count} payloads",
            };
            _fuzzRequestCount.Text = $"{parsed.Positions.Count} position(s): {formula} = {requests} request(s)" +
                                     (capped < requests ? $", capped to {capped}" : "") +
                                     $" + {calibration} baseline/calibration";
            _fuzzRequestCount.Foreground = capped > ConfirmAboveRequests ? AccentRed : AccentYellow;
        }
        catch (ArgumentException ex)
        {
            _fuzzRequestCount.Text = ex.Message;
            _fuzzRequestCount.Foreground = AccentRed;
        }
    }

    private void UpdateAttackHelp()
    {
        _fuzzSettings.AttackType = (_fuzzAttackCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "sniper";
        _fuzzAttackHelp.Text = FuzzEditorTemplate.ParseAttackType(_fuzzSettings.AttackType) switch
        {
            FuzzerAttackType.BatteringRam => "Battering ram: the same payload goes into every position at once (first position's set).",
            FuzzerAttackType.Pitchfork => "Pitchfork: positions advance together, payload i of each set in request i (e.g. user/password pairs).",
            FuzzerAttackType.ClusterBomb => "Cluster bomb: every combination of every set. Grows fast.",
            _ => "Sniper: one position at a time; the others keep their base value. Best for finding which parameter reacts.",
        };
    }

    // ─────────────────── Payload picker ───────────────────

    private List<FuzzPositionRow> TargetPositions()
    {
        var selected = _fuzzPositionsGrid.SelectedItems.Cast<FuzzPositionRow>().ToList();
        return selected.Count > 0 ? selected : _fuzzPositions.ToList();
    }

    private void RefreshPayloadList(bool reload)
    {
        if (reload)
        {
            try
            {
                FuzzLibrary.EnsureUserRoot();
                _fuzzLibrary = FuzzLibrary.List(sampleCount: 12);
            }
            catch (Exception ex)
            {
                TrowserLog.Warn($"Payload library listing failed: {ex.Message}");
                _fuzzLibrary = new();
            }
        }

        var filter = _fuzzPayloadSearch.Text.Trim();
        _fuzzSuppressPayloadSelection = true;
        try
        {
            _fuzzPayloadList.Items.Clear();
            foreach (var group in _fuzzLibrary.GroupBy(s => s.Source))
            {
                var items = group.Where(s => filter.Length == 0 ||
                                             s.Id.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                             s.Tags.Any(t => t.Contains(filter, StringComparison.OrdinalIgnoreCase))).ToList();
                if (items.Count == 0) continue;
                _fuzzPayloadList.Items.Add(new ListBoxItem
                {
                    Content = SourceLabel(group.Key),
                    IsEnabled = false,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = AccentBlue,
                });
                foreach (var s in items)
                {
                    var count = s.Count < 0 ? "?" : s.Count.ToString();
                    var display = group.Key is "ext" or "corpora" ? s.Id[(s.Id.IndexOf('/') + 1)..] : s.Name;
                    _fuzzPayloadList.Items.Add(new ListBoxItem
                    {
                        Content = $"  {display}  ({count}){(s.Destructive ? "  \u26A0 destructive" : "")}{(s.Error != null ? "  \u26A0" : "")}",
                        Tag = s,
                        Foreground = s.Error != null ? AccentRed : s.Destructive ? AccentOrange : FgText,
                        ToolTip = s.Id + (s.Description != null ? "\n" + s.Description : "") + (s.Error != null ? "\n" + s.Error : ""),
                    });
                }
            }
        }
        finally
        {
            _fuzzSuppressPayloadSelection = false;
        }
        SyncPayloadPickerToPositions();
    }

    private static string SourceLabel(string source) => source switch
    {
        "starter" => "Starter (ships with Trowser)",
        "user" => "My payloads",
        "built-in" => "Built-in (full)",
        "ext" => "Extra folders",
        "corpora" => "Corpora",
        _ => source,
    };

    /// <summary>Select the payload sets of the target positions in the list.</summary>
    private void SyncPayloadPickerToPositions()
    {
        if (_fuzzPayloadList == null) return;
        var targets = TargetPositions();
        _fuzzPayloadTarget.Text = targets.Count == 0
            ? "Payloads (no positions yet)"
            : _fuzzPositionsGrid.SelectedItems.Count > 0
                ? $"Payloads for {string.Join(", ", targets.Select(t => t.Name))}"
                : $"Payloads for all positions ({targets.Count})";

        var ids = targets.Count > 0 ? PositionSetting(targets[0].Name).PayloadSets : [];
        _fuzzSuppressPayloadSelection = true;
        try
        {
            _fuzzPayloadList.SelectedItems.Clear();
            foreach (var item in _fuzzPayloadList.Items.OfType<ListBoxItem>())
                if (item.Tag is PayloadSetInfo info && ids.Contains(info.Id, StringComparer.OrdinalIgnoreCase))
                    _fuzzPayloadList.SelectedItems.Add(item);
            var enc = targets.Count > 0 ? PositionSetting(targets[0].Name).Encoding : "auto";
            _fuzzEncodingCombo.SelectedIndex = enc == "raw" ? 1 : 0;
        }
        finally
        {
            _fuzzSuppressPayloadSelection = false;
        }
        ShowPayloadPreview();
    }

    private void PayloadList_SelectionChanged()
    {
        ShowPayloadPreview();
        if (_fuzzSuppressPayloadSelection) return;
        var ids = _fuzzPayloadList.SelectedItems.OfType<ListBoxItem>()
            .Select(i => i.Tag).OfType<PayloadSetInfo>().Select(i => i.Id).ToList();
        if (ids.Count == 0) return;
        foreach (var row in TargetPositions())
        {
            PositionSetting(row.Name).PayloadSets = ids;
            row.PayloadSets = string.Join(" + ", ids);
            row.Count = CountFor(ids);
        }
        UpdateRequestCount(FuzzEditorTemplate.Parse(GetFuzzText()));
    }

    private void ApplyEncodingToTargets()
    {
        if (_fuzzSuppressPayloadSelection || _fuzzPositionsGrid == null) return;
        var enc = (_fuzzEncodingCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "auto";
        foreach (var row in TargetPositions())
        {
            PositionSetting(row.Name).Encoding = enc;
            row.Encoding = enc;
        }
    }

    private PayloadSetInfo? SelectedPayloadSet() =>
        _fuzzPayloadList.SelectedItems.OfType<ListBoxItem>().Select(i => i.Tag).OfType<PayloadSetInfo>().FirstOrDefault();

    private void ShowPayloadPreview()
    {
        var info = SelectedPayloadSet();
        if (info == null)
        {
            _fuzzPayloadPreview.Text = "Select a payload set to preview it.\n\nStarter sets are small and non-destructive; start with quick-check.";
            return;
        }
        var sb = new StringBuilder();
        sb.AppendLine(info.Id);
        if (info.Description != null) sb.AppendLine(info.Description);
        if (info.Tags.Count > 0) sb.AppendLine("Tags: " + string.Join(", ", info.Tags));
        if (info.Error != null) sb.AppendLine("Error: " + info.Error);
        var samples = info.Samples;
        if (samples.Count == 0 && info.Error == null)
        {
            try { samples = FuzzLibrary.Get(info.Id).Take(12).Select(FuzzText.Clean).ToList(); }
            catch (ArgumentException ex) { sb.AppendLine(ex.Message); }
        }
        var count = info.Count >= 0 ? info.Count : samples.Count;
        sb.AppendLine($"{count} payload(s){(info.DuplicatesRemoved > 0 ? $", {info.DuplicatesRemoved} duplicate(s) removed" : "")}:");
        foreach (var s in samples)
            sb.AppendLine("  " + Short(s, 80));
        if (count > samples.Count) sb.AppendLine("  \u2026");
        _fuzzPayloadPreview.Text = sb.ToString();
    }

    private void SelectPayloadSetForTargets(string id)
    {
        RefreshPayloadList(reload: true);
        foreach (var row in TargetPositions())
        {
            PositionSetting(row.Name).PayloadSets = [id];
            row.PayloadSets = id;
            row.Count = CountFor([id]);
        }
        SyncPayloadPickerToPositions();
        UpdateRequestCount(FuzzEditorTemplate.Parse(GetFuzzText()));
    }

    private void FuzzPasteList()
    {
        var input = PromptFuzz("Paste payload list", "Name in My payloads:", "pasted", "One payload per line:", "");
        if (input == null) return;
        var payloads = input.Value.Body.Replace("\r\n", "\n").Split('\n').Where(l => l.Length > 0).ToList();
        SaveUserSet(input.Value.Name, payloads, null, null);
    }

    private void FuzzGenerate()
    {
        var input = PromptFuzz("Generate payloads", "Name in My payloads:", "numbers",
            "range FROM TO [STEP]   or   pattern TEMPLATE FROM TO  (use {N} in the template):", "range 1 100");
        if (input == null) return;
        var parts = input.Value.Body.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var list = new List<string>();
        try
        {
            if (parts.Length >= 3 && parts[0].Equals("range", StringComparison.OrdinalIgnoreCase))
            {
                long from = long.Parse(parts[1]), to = long.Parse(parts[2]);
                var step = parts.Length > 3 ? Math.Max(1, long.Parse(parts[3])) : 1;
                for (var n = from; n <= to && list.Count < PayloadFileFormat.MaxPayloads; n += step) list.Add(n.ToString());
            }
            else if (parts.Length >= 4 && parts[0].Equals("pattern", StringComparison.OrdinalIgnoreCase))
            {
                var template = string.Join(' ', parts[1..^2]);
                long from = long.Parse(parts[^2]), to = long.Parse(parts[^1]);
                for (var n = from; n <= to && list.Count < PayloadFileFormat.MaxPayloads; n++) list.Add(template.Replace("{N}", n.ToString()));
            }
            else
            {
                throw new FormatException("Use: range 1 100 [step]  or  pattern user{N}@example.test 1 50");
            }
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            MessageBox.Show(this, ex.Message, "Generate payloads", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        SaveUserSet(input.Value.Name, list, $"Generated: {input.Value.Body.Trim()}", null);
    }

    private void SaveUserSet(string name, List<string> payloads, string? description, List<string>? tags)
    {
        if (payloads.Count == 0) return;
        try
        {
            PayloadSetInfo info;
            try
            {
                info = FuzzLibrary.Save(name, payloads, description, tags);
            }
            catch (ArgumentException ex) when (ex.Message.Contains("already exists", StringComparison.Ordinal))
            {
                if (MessageBox.Show(this, $"{ex.Message}\n\nReplace it?", "Payload set exists", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
                    return;
                info = FuzzLibrary.Save(name, payloads, description, tags, overwrite: true);
            }
            SelectPayloadSetForTargets(info.Id);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, ex.Message, "Save payload set", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void FuzzAddFile()
    {
        var dlg = new OpenFileDialog
        {
            Title = "Add payload file to My payloads",
            Filter = "Wordlists (*.txt;*.json;*.csv;*.lst)|*.txt;*.json;*.csv;*.lst|All files (*.*)|*.*",
        };
        if (dlg.ShowDialog(this) != true) return;
        var path = dlg.FileName;
        try
        {
            var name = PayloadLibrary.SanitizeName(Path.GetFileNameWithoutExtension(path));
            if (path.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
            {
                var csv = File.ReadAllText(path);
                var header = PayloadFileFormat.ReadCsvHeader(csv);
                var col = PromptCsvColumn(header);
                if (col == null) return;
                SaveUserSet(name, PayloadFileFormat.ReadCsvColumn(csv, col.Value.Column, col.Value.HasHeader), $"Imported from {Path.GetFileName(path)}", null);
                return;
            }

            var parsed = PayloadFileFormat.Read(path);
            SaveUserSet(name, parsed.Payloads, parsed.Description ?? $"Imported from {Path.GetFileName(path)}", parsed.Tags);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or System.Text.Json.JsonException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, ex.Message, "Add payload file", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void FuzzAddFolder()
    {
        var dlg = new OpenFolderDialog { Title = "Register a wordlist folder (read in place)" };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            var folder = FuzzLibrary.AddExtraFolder(dlg.FolderName);
            RefreshPayloadList(reload: true);
            _fuzzPayloadSearch.Text = $"ext/{folder.Label}/";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            MessageBox.Show(this, ex.Message, "Add folder", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void FuzzDuplicate()
    {
        var info = SelectedPayloadSet();
        if (info == null) return;
        var input = PromptFuzz("Duplicate payload set", "Name in My payloads:", PayloadLibrary.SanitizeName(info.Name + "-copy"), null, null);
        if (input == null) return;
        try
        {
            SelectPayloadSetForTargets(FuzzLibrary.Duplicate(info.Id, input.Value.Name).Id);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException)
        {
            MessageBox.Show(this, ex.Message, "Duplicate", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void FuzzDeleteSet()
    {
        var info = SelectedPayloadSet();
        if (info == null) return;
        if (!info.Editable)
        {
            MessageBox.Show(this, "Only sets in My payloads can be deleted. Starter and built-in sets are part of Trowser; extra folders are read in place.",
                "Delete payload set", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (MessageBox.Show(this, $"Delete {info.Id}?", "Delete payload set", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;
        if (!FuzzLibrary.Delete(info.Id, out var error))
            MessageBox.Show(this, error, "Delete payload set", MessageBoxButton.OK, MessageBoxImage.Warning);
        RefreshPayloadList(reload: true);
        RefreshFuzzPositions();
    }

    private void FuzzOpenFolder()
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = FuzzLibrary.EnsureUserRoot(), UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Open folder", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ─────────────────── Run ───────────────────

    private FuzzEditorSettings CollectFuzzSettings()
    {
        static int Int(TextBox box, int fallback) => int.TryParse(box.Text.Trim(), out var v) ? v : fallback;
        _fuzzSettings.AttackType = (_fuzzAttackCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "sniper";
        _fuzzSettings.Transport = (_fuzzTransportCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "browser";
        _fuzzSettings.Concurrency = Math.Clamp(Int(_fuzzConcurrencyBox, 1), 1, 20);
        _fuzzSettings.DelayMs = Math.Max(0, Int(_fuzzDelayBox, 0));
        _fuzzSettings.TimeoutMs = Math.Clamp(Int(_fuzzTimeoutBox, 10000), 500, 120_000);
        _fuzzSettings.MaxRequests = Math.Clamp(Int(_fuzzMaxBox, 1000), 1, 10_000);
        _fuzzSettings.FollowRedirects = _fuzzFollowCheck.IsChecked == true;
        _fuzzSettings.Calibrate = _fuzzCalibrateCheck.IsChecked == true;
        _fuzzSettings.GrepMatch = string.IsNullOrWhiteSpace(_fuzzGrepBox.Text) ? null : _fuzzGrepBox.Text;
        return _fuzzSettings;
    }

    private SavedFuzzSetup CurrentFuzzSetup()
    {
        var settings = CollectFuzzSettings();
        var live = FuzzEditorTemplate.Parse(GetFuzzText()).Positions.Select(p => p.Name).ToHashSet(StringComparer.Ordinal);
        var kept = new FuzzEditorSettings
        {
            AttackType = settings.AttackType,
            Transport = settings.Transport,
            Concurrency = settings.Concurrency,
            DelayMs = settings.DelayMs,
            TimeoutMs = settings.TimeoutMs,
            MaxRequests = settings.MaxRequests,
            FollowRedirects = settings.FollowRedirects,
            Calibrate = settings.Calibrate,
            GrepMatch = settings.GrepMatch,
            Positions = settings.Positions.Where(kv => live.Contains(kv.Key))
                .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal),
        };
        return new SavedFuzzSetup { Template = GetFuzzText(), Settings = kept };
    }

    private void RestoreFuzzState(SavedFuzzSetup? setup)
    {
        if (setup == null) return;
        var s = setup.Settings ?? new FuzzEditorSettings();
        _fuzzSettings = new FuzzEditorSettings
        {
            AttackType = s.AttackType,
            Transport = s.Transport,
            Concurrency = s.Concurrency,
            DelayMs = s.DelayMs,
            TimeoutMs = s.TimeoutMs,
            MaxRequests = s.MaxRequests,
            FollowRedirects = s.FollowRedirects,
            Calibrate = s.Calibrate,
            GrepMatch = s.GrepMatch,
            Positions = new Dictionary<string, FuzzPositionSetting>(s.Positions ?? new(), StringComparer.Ordinal),
        };
        SelectComboByTag(_fuzzAttackCombo, _fuzzSettings.AttackType);
        SelectComboByTag(_fuzzTransportCombo, _fuzzSettings.Transport);
        _fuzzConcurrencyBox.Text = _fuzzSettings.Concurrency.ToString();
        _fuzzDelayBox.Text = _fuzzSettings.DelayMs.ToString();
        _fuzzTimeoutBox.Text = _fuzzSettings.TimeoutMs.ToString();
        _fuzzMaxBox.Text = _fuzzSettings.MaxRequests.ToString();
        _fuzzFollowCheck.IsChecked = _fuzzSettings.FollowRedirects;
        _fuzzCalibrateCheck.IsChecked = _fuzzSettings.Calibrate;
        _fuzzGrepBox.Text = _fuzzSettings.GrepMatch ?? "";
        UpdateAttackHelp();
        if (!string.IsNullOrEmpty(setup.Template))
            SetFuzzText(setup.Template);
    }

    private static void SelectComboByTag(ComboBox combo, string? tag)
    {
        for (var i = 0; i < combo.Items.Count; i++)
            if (combo.Items[i] is ComboBoxItem item && string.Equals(item.Tag as string, tag, StringComparison.OrdinalIgnoreCase))
            {
                combo.SelectedIndex = i;
                return;
            }
    }

    private async void FuzzRun_Click(object sender, RoutedEventArgs e)
    {
        if (_fuzzCts != null) return;
        if (App.Api.SafeMode || App.Api.SafeSecurityProbesOnly)
        {
            MessageBox.Show(this, "Fuzzing needs Active safety. This Trowser was started with --safe or --safe-probes-only.",
                "Fuzz", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var parsed = FuzzEditorTemplate.Parse(GetFuzzText());
        var settings = CollectFuzzSettings();
        FuzzerOptions options;
        int requests, calibration;
        try
        {
            var selected = parsed.Positions
                .SelectMany(p => PositionSetting(p.Name).PayloadSets)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(id => FuzzLibrary.Find(id, out _))
                .Where(i => i != null)
                .Select(i => i!)
                .ToList();
            var destructive = selected.Where(i => i.Destructive).Select(i => i.Id).ToList();
            var partly = selected.Where(i => i.DestructivePayloads > 0).ToList();
            var allowDestructive = false;
            if (destructive.Count > 0)
            {
                if (MessageBox.Show(this,
                        $"These payload sets are tagged destructive (safety mode aggressive): {string.Join(", ", destructive)}.\n\n" +
                        "They may delete or corrupt data on the target. Run them anyway?",
                        "Destructive payloads", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
                    return;
                allowDestructive = true;
            }
            else if (partly.Count > 0)
            {
                var answer = MessageBox.Show(this,
                    $"{string.Join(", ", partly.Select(p => $"{p.Id} ({p.DestructivePayloads})"))} contain destructive payloads " +
                    "such as DROP TABLE or xp_cmdshell (safety mode aggressive).\n\n" +
                    "Yes: include them (may delete or corrupt data).\nNo: skip them and send the rest.\nCancel: do not run.",
                    "Destructive payloads", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.No);
                if (answer == MessageBoxResult.Cancel) return;
                allowDestructive = answer == MessageBoxResult.Yes;
            }

            options = FuzzEditorTemplate.ToOptions(parsed, settings, allowDestructive, library: FuzzLibrary);
            (requests, calibration) = RequestFuzzer.CountRequests(options);
        }
        catch (ArgumentException ex)
        {
            MessageBox.Show(this, ex.Message, "Fuzz", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var toSend = Math.Min(requests, options.MaxRequests);
        var host = Uri.TryCreate(FuzzCompiledTemplate.MarkerRegex.Replace(parsed.Url, "x"), UriKind.Absolute, out var u) ? u.Host : parsed.Url;
        var warning = toSend > ConfirmAboveRequests ? $"\n\nThat is more than {ConfirmAboveRequests} requests." : "";
        if (MessageBox.Show(this,
                $"Send {toSend} fuzz request(s) + {calibration} baseline/calibration to {host}?\n\n" +
                $"This runs at safety mode Active: {parsed.Method} requests with attack payloads may change server data.{warning}",
                "Run fuzz", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        FuzzGuiState.Save(CurrentFuzzSetup());
        _fuzzResults.Clear();
        _fuzzRows.Clear();
        _fuzzClusters = new();
        _fuzzClusterFilter = null;
        _fuzzClusterList.Items.Clear();
        _fuzzProgress.Maximum = Math.Max(1, toSend);
        _fuzzProgress.Value = 0;
        _fuzzProgress.Visibility = Visibility.Visible;
        _fuzzStatus.Text = $"Sending baseline\u2026";
        _fuzzStatus.Foreground = FgText;
        _fuzzRunBtn.IsEnabled = false;
        _fuzzStopBtn.IsEnabled = true;
        _fuzzCts = new CancellationTokenSource();
        _fuzzClusterTimer.Start();

        var progress = new Progress<FuzzRequestResult>(OnFuzzRow);
        try
        {
            var result = await _context.RunFuzzerTest(options, progress, _fuzzCts.Token);
            _fuzzResults.Clear();
            _fuzzResults.AddRange(result.Results);
            RebuildClusters(result.Clusters);
            var stopped = result.StoppedEarly ? $" — stopped: {result.StopReason}" : "";
            var notes = result.Notes.Count > 0 ? " · " + string.Join(" · ", result.Notes.Where(n => !n.Contains("no payloadSet given", StringComparison.Ordinal))) : "";
            _fuzzStatus.Text = $"{result.Completed}/{result.TotalRequests} sent in {result.DurationSeconds:F1}s, {result.Interesting} interesting{stopped}. Baseline: {result.CalibrationSummary}{notes}";
            _fuzzStatus.Foreground = result.Interesting > 0 ? AccentYellow : AccentGreen;
            _context.Log($"Fuzz tab: {result.Completed} request(s), {result.Clusters.Count(c => !c.Collapsed)} interesting group(s)", "#888888");
        }
        catch (ArgumentException ex)
        {
            _fuzzStatus.Text = ex.Message;
            _fuzzStatus.Foreground = AccentRed;
        }
        catch (Exception ex)
        {
            _fuzzStatus.Text = $"Fuzz failed: {ex.Message}";
            _fuzzStatus.Foreground = AccentRed;
            TrowserLog.Error("Fuzz tab run failed", ex);
        }
        finally
        {
            _fuzzClusterTimer.Stop();
            _fuzzCts.Dispose();
            _fuzzCts = null;
            _fuzzRunBtn.IsEnabled = true;
            _fuzzStopBtn.IsEnabled = false;
            _fuzzProgress.Visibility = Visibility.Collapsed;
        }
    }

    private void OnFuzzRow(FuzzRequestResult r)
    {
        if (_fuzzCts == null) return;
        _fuzzResults.Add(r);
        _fuzzProgress.Value = Math.Min(_fuzzProgress.Maximum, _fuzzResults.Count);
        _fuzzStatus.Text = $"{_fuzzResults.Count}/{(int)_fuzzProgress.Maximum} sent, {_fuzzResults.Count(x => x.Interesting)} interesting\u2026";
        _fuzzClustersDirty = true;
        if (RowPassesFilter(r))
            _fuzzRows.Add(ToRow(r));
    }

    private bool RowPassesFilter(FuzzRequestResult r)
    {
        if (_fuzzClusterFilter != null)
            return r.ClusterId == _fuzzClusterFilter;
        return _fuzzInterestingOnly.IsChecked != true || r.Interesting;
    }

    private static FuzzResultRow ToRow(FuzzRequestResult r) => new()
    {
        Index = r.Index,
        Position = string.Join(",", r.ActivePositions()),
        Payload = Short(r.Payload, 80),
        Status = r.Error != null ? "\u2014" : r.Status.ToString(),
        Length = r.ResponseLength,
        Time = r.DurationMs,
        Category = FuzzCategory.Describe(r.Category),
        Reason = Short(FuzzText.Clean(r.Reasons.FirstOrDefault() ?? ""), 160),
        Result = r,
    };

    private void RebuildClusters(List<FuzzResponseCluster> clusters)
    {
        _fuzzClusters = clusters;
        var keep = _fuzzClusterFilter;
        _fuzzClusterList.Items.Clear();
        var hidden = clusters.Where(c => c.Collapsed).Sum(c => c.Count);
        _fuzzClusterList.Items.Add(new ListBoxItem
        {
            Content = $"All groups ({_fuzzResults.Count} responses{(hidden > 0 ? $", {hidden} baseline-like" : "")})",
            Tag = null,
            Foreground = FgDim,
        });
        ListBoxItem? reselect = null;
        foreach (var c in clusters)
        {
            var item = new ListBoxItem
            {
                Content = (c.Collapsed ? "  " : c.Severity >= 3 ? "\u25B2 " : "\u25CF ") + c.Label,
                Tag = c.Id,
                Foreground = c.Severity >= 3 ? AccentRed : c.Severity == 2 ? AccentOrange : c.Severity == 1 ? AccentYellow : FgDim,
                ToolTip = string.Join("\n", c.Reasons.Select(FuzzText.Clean)),
            };
            _fuzzClusterList.Items.Add(item);
            if (c.Id == keep) reselect = item;
        }
        if (reselect != null)
            _fuzzClusterList.SelectedItem = reselect;
        else
            RebuildResultRows();
    }

    private void RebuildResultRows()
    {
        if (_fuzzResultsGrid == null) return;
        var selected = (_fuzzResultsGrid.SelectedItem as FuzzResultRow)?.Index;
        _fuzzRows.Clear();
        foreach (var r in _fuzzResults.OrderBy(r => r.Index).Where(RowPassesFilter))
            _fuzzRows.Add(ToRow(r));
        if (selected != null)
            _fuzzResultsGrid.SelectedItem = _fuzzRows.FirstOrDefault(r => r.Index == selected);
    }

    private FuzzRequestResult? SelectedFuzzResult() => (_fuzzResultsGrid.SelectedItem as FuzzResultRow)?.Result;

    private void ShowSelectedFuzzRow()
    {
        var r = SelectedFuzzResult();
        if (r == null) return;
        if (r.Error != null)
            ShowResponseError($"Client-side failure (request may not have reached the server): {r.Error}");
        else
            ShowResponse(r.Status, r.StatusText ?? "", r.Status is >= 200 and < 300, false, r.InjectedUrl ?? "",
                r.ResponseHeaders ?? new Dictionary<string, string>(), r.Body ?? r.BodySnippet ?? "", null, r.DurationMs);

        if (r.Reasons.Count > 0)
        {
            _sendNote.Text = $"{FuzzCategory.Describe(r.Category)}: " + string.Join(" · ", r.Reasons.Select(FuzzText.Clean)) +
                             (r.Extract != null ? $" · extract: {r.Extract}" : "");
            _sendNote.Visibility = Visibility.Visible;
        }
        ShowRequestSent(FormatSentRequest(r));
    }

    private static string FormatSentRequest(FuzzRequestResult r)
    {
        var sb = new StringBuilder();
        sb.Append(r.InjectedMethod ?? "GET").Append(' ').Append(r.InjectedUrl).Append('\n');
        if (r.InjectedHeaders != null)
            foreach (var h in r.InjectedHeaders)
                sb.Append(h.Key).Append(": ").Append(h.Value).Append('\n');
        if (r.InjectedBody != null)
            sb.Append('\n').Append(r.InjectedBody);
        return sb.ToString();
    }

    private void LoadSelectedFuzzRowInCompose()
    {
        var r = SelectedFuzzResult();
        if (r?.InjectedUrl == null) return;
        LoadCapturedRequest(r.InjectedMethod ?? "GET", r.InjectedUrl, r.InjectedHeaders, r.InjectedBody);
    }

    private void CopySelectedFuzzRowCurl(Button? btn)
    {
        var r = SelectedFuzzResult();
        if (r?.InjectedUrl == null) return;
        try
        {
            Clipboard.SetText(CurlCommandBuilder.ToCommandLine(r.InjectedMethod ?? "GET", r.InjectedUrl,
                r.InjectedHeaders ?? new Dictionary<string, string>(), r.InjectedBody, _fuzzFollowCheck.IsChecked == true));
            if (btn != null) FlashCopied(btn);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not copy cURL command:\n{ex.Message}", "Copy curl", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    // ─────────────────── Small dialogs ───────────────────

    private (string Name, string Body)? PromptFuzz(string title, string nameLabel, string defaultName, string? bodyLabel, string? defaultBody)
    {
        var dlg = new Window
        {
            Title = title,
            Width = 480,
            Height = bodyLabel == null ? 170 : string.IsNullOrEmpty(defaultBody) ? 420 : 230,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            Background = BgMedium,
            ShowInTaskbar = false,
            ResizeMode = ResizeMode.CanResizeWithGrip,
        };
        var stack = new StackPanel { Margin = new Thickness(16) };
        stack.Children.Add(new TextBlock { Text = nameLabel, Foreground = FgText, FontSize = 12, Margin = new Thickness(0, 0, 0, 6) });
        var nameBox = CreateInputBox(defaultName);
        stack.Children.Add(nameBox);
        TextBox? bodyBox = null;
        if (bodyLabel != null)
        {
            stack.Children.Add(new TextBlock { Text = bodyLabel, Foreground = FgText, FontSize = 12, Margin = new Thickness(0, 10, 0, 6), TextWrapping = TextWrapping.Wrap });
            var multi = defaultBody == null || defaultBody.Length == 0;
            bodyBox = multi ? CreateMultilineBox("", 10) : CreateInputBox(defaultBody!);
            if (multi) { bodyBox.Height = 200; bodyBox.TextWrapping = TextWrapping.NoWrap; }
            stack.Children.Add(bodyBox);
        }

        (string, string)? result = null;
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
        var ok = CreateSmallButton("OK", AccentGreen);
        ok.Width = 70;
        ok.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(nameBox.Text)) return;
            result = (nameBox.Text.Trim(), bodyBox?.Text ?? "");
            dlg.Close();
        };
        row.Children.Add(ok);
        var cancel = CreateSmallButton("Cancel", Bc("#3F3F46"));
        cancel.Width = 70;
        cancel.Margin = new Thickness(6, 0, 0, 0);
        cancel.Click += (_, _) => dlg.Close();
        row.Children.Add(cancel);
        stack.Children.Add(row);
        dlg.Content = stack;
        (bodyBox ?? nameBox).Focus();
        dlg.ShowDialog();
        return result;
    }

    private (int Column, bool HasHeader)? PromptCsvColumn(List<string> header)
    {
        if (header.Count <= 1) return (0, false);
        var dlg = new Window
        {
            Title = "CSV column",
            Width = 380,
            Height = 190,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            Background = BgMedium,
            ShowInTaskbar = false,
            ResizeMode = ResizeMode.NoResize,
        };
        var stack = new StackPanel { Margin = new Thickness(16) };
        stack.Children.Add(new TextBlock { Text = "Column to use as payloads:", Foreground = FgText, FontSize = 12, Margin = new Thickness(0, 0, 0, 6) });
        var combo = CreateStyledComboBox(false);
        for (var i = 0; i < header.Count; i++)
            combo.Items.Add($"{i + 1}: {Short(header[i], 40)}");
        combo.SelectedIndex = 0;
        stack.Children.Add(combo);
        var hasHeader = new CheckBox { Content = "First row is a header", Foreground = FgText, IsChecked = true, Margin = new Thickness(0, 8, 0, 0) };
        stack.Children.Add(hasHeader);
        (int, bool)? result = null;
        var ok = CreateSmallButton("OK", AccentGreen);
        ok.Width = 70;
        ok.HorizontalAlignment = HorizontalAlignment.Right;
        ok.Margin = new Thickness(0, 10, 0, 0);
        ok.Click += (_, _) => { result = (combo.SelectedIndex, hasHeader.IsChecked == true); dlg.Close(); };
        stack.Children.Add(ok);
        dlg.Content = stack;
        dlg.ShowDialog();
        return result;
    }

    private static string Short(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "\u2026";
}
