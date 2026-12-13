using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Trowser.Laws;
using Trowser.Recording;

namespace Trowser;

/// <summary>
/// Right-click → Declare as Law: pick what should always be true about the element, see the generated C#,
/// and (for page Laws) a live dry-run verdict on the current page.
/// </summary>
public class LawTemplateDialog : Window
{
    private static readonly (LawTemplateKind Kind, string Label)[] Templates =
    [
        (LawTemplateKind.AlwaysVisible, "is always visible here"),
        (LawTemplateKind.NonNegativeNumber, "number is ≥ 0"),
        (LawTemplateKind.NumberInRange, "number is within a range"),
        (LawTemplateKind.MatchesFormat, "matches a format (email, date, money)"),
        (LawTemplateKind.SameAfterReload, "stays the same after reload"),
        (LawTemplateKind.IncrementsOnClick, "goes up by one when I click…"),
    ];

    private readonly ContextMenuElementInfo _element;
    private readonly Uri? _pageUrl;
    private readonly LawService? _laws;
    private readonly List<RadioButton> _templateButtons = [];
    private readonly TextBox _selectorBox;
    private readonly TextBox _minBox;
    private readonly TextBox _maxBox;
    private readonly ComboBox _formatCombo;
    private readonly TextBox _clickSelectorBox;
    private readonly StackPanel _rangePanel;
    private readonly StackPanel _formatPanel;
    private readonly StackPanel _clickPanel;
    private readonly TextBox _codeBox;
    private readonly TextBlock _verdictText;
    private readonly DispatcherTimer _dryRunTimer;
    private int _dryRunVersion;

    private static readonly SolidColorBrush BgDark = Bc("#1E1E1E");
    private static readonly SolidColorBrush BgMedium = Bc("#2D2D30");
    private static readonly SolidColorBrush FgText = Bc("#D4D4D4");
    private static readonly SolidColorBrush FgDim = Bc("#888888");
    private static readonly SolidColorBrush BorderClr = Bc("#3F3F46");

    /// <summary>Generated Law code (with the Script Console runner line) after OK.</summary>
    public string Code { get; private set; } = "";

    public LawTemplateKind SelectedKind =>
        Templates[Math.Max(0, _templateButtons.FindIndex(b => b.IsChecked == true))].Kind;

    public LawTemplateDialog(Window owner, ContextMenuElementInfo element, Uri? pageUrl, LawService? laws)
    {
        _element = element;
        _pageUrl = pageUrl;
        _laws = laws;

        Owner = owner;
        Title = "Declare as Law";
        Help.HelpTopic.SetId(this, "laws");
        Width = 640;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        Background = BgMedium;

        var stack = new StackPanel { Margin = new Thickness(20, 16, 20, 12) };
        stack.Children.Add(new TextBlock
        {
            Text = $"What should always be true about “{LawCodeGenerator.DefaultSubject(element)}”?",
            Foreground = FgText,
            FontSize = 13,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 8)
        });

        foreach (var (kind, label) in Templates)
        {
            var rb = new RadioButton
            {
                Content = label,
                GroupName = "lawTemplate",
                Foreground = FgText,
                FontSize = 12,
                Margin = new Thickness(0, 1, 0, 1),
                IsChecked = kind == DefaultKind(element)
            };
            rb.Checked += (_, _) => OnInputChanged();
            _templateButtons.Add(rb);
            stack.Children.Add(rb);
        }

        _selectorBox = AddField(stack, "Element selector", element.Selector, out _);

        _rangePanel = new StackPanel { Orientation = Orientation.Horizontal };
        _minBox = AddInlineField(_rangePanel, "Min", "0");
        _maxBox = AddInlineField(_rangePanel, "Max", "100");
        stack.Children.Add(_rangePanel);

        _formatPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 4, 0, 0) };
        _formatPanel.Children.Add(new TextBlock { Text = "Format", Foreground = FgText, FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) });
        _formatCombo = new ComboBox { Width = 160, FontSize = 12 };
        foreach (var f in Enum.GetValues<LawTemplateFormat>())
            _formatCombo.Items.Add(new ComboBoxItem { Content = LawCodeGenerator.FormatLabel(f), Tag = f });
        _formatCombo.SelectedIndex = 0;
        _formatCombo.SelectionChanged += (_, _) => OnInputChanged();
        _formatPanel.Children.Add(_formatCombo);
        stack.Children.Add(_formatPanel);

        _clickPanel = new StackPanel();
        _clickSelectorBox = AddField(_clickPanel, "Selector of the button I click", "", out _);
        stack.Children.Add(_clickPanel);

        stack.Children.Add(new TextBlock { Text = "Generated Law", Foreground = FgText, FontSize = 12, Margin = new Thickness(0, 10, 0, 2) });
        _codeBox = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Height = 170,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 11,
            Background = BgDark,
            Foreground = FgText,
            CaretBrush = FgText,
            BorderBrush = BorderClr,
            Padding = new Thickness(4)
        };
        stack.Children.Add(_codeBox);

        _verdictText = new TextBlock
        {
            Foreground = FgDim,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 0)
        };
        TextCopyMenu.Attach(_verdictText, () => _verdictText.Text);
        stack.Children.Add(_verdictText);

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 14, 0, 0)
        };
        var ok = CreateButton("Open in Script Console", isDefault: true, width: 170);
        ok.Click += (_, _) =>
        {
            Code = Generate(forScriptConsoleRun: true);
            DialogResult = true;
        };
        var cancel = CreateButton("Cancel", isCancel: true);
        cancel.Margin = new Thickness(8, 0, 0, 0);
        buttons.Children.Add(ok);
        buttons.Children.Add(cancel);
        stack.Children.Add(buttons);

        Content = stack;

        _dryRunTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
        _dryRunTimer.Tick += async (_, _) =>
        {
            _dryRunTimer.Stop();
            await DryRunAsync();
        };
        Closed += (_, _) => _dryRunTimer.Stop();

        foreach (var box in new[] { _selectorBox, _minBox, _maxBox, _clickSelectorBox })
            box.TextChanged += (_, _) => OnInputChanged();

        OnInputChanged();
    }

    private static LawTemplateKind DefaultKind(ContextMenuElementInfo el) =>
        LooksNumeric(el.Text) ? LawTemplateKind.NonNegativeNumber : LawTemplateKind.AlwaysVisible;

    private static bool LooksNumeric(string text) =>
        !string.IsNullOrWhiteSpace(text) && text.Length <= 40 && text.Any(char.IsDigit)
        && text.Count(char.IsLetter) <= 4;

    private LawTemplateOptions BuildOptions()
    {
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        var style = System.Globalization.NumberStyles.Float;
        return new LawTemplateOptions
        {
            Selector = _selectorBox.Text,
            Min = double.TryParse(_minBox.Text.Trim(), style, inv, out var min) ? min : 0,
            Max = double.TryParse(_maxBox.Text.Trim(), style, inv, out var max) ? max : 100,
            Format = _formatCombo.SelectedItem is ComboBoxItem { Tag: LawTemplateFormat f } ? f : LawTemplateFormat.Email,
            ClickSelector = _clickSelectorBox.Text
        };
    }

    private string Generate(bool forScriptConsoleRun) =>
        LawCodeGenerator.FromTemplate(SelectedKind, _element, _pageUrl, BuildOptions(), forScriptConsoleRun);

    private void OnInputChanged()
    {
        // Constructor wiring fires Checked before every control exists.
        if (_codeBox == null)
            return;

        var kind = SelectedKind;
        _rangePanel.Visibility = kind == LawTemplateKind.NumberInRange ? Visibility.Visible : Visibility.Collapsed;
        _formatPanel.Visibility = kind == LawTemplateKind.MatchesFormat ? Visibility.Visible : Visibility.Collapsed;
        _clickPanel.Visibility = kind == LawTemplateKind.IncrementsOnClick ? Visibility.Visible : Visibility.Collapsed;

        _codeBox.Text = Generate(forScriptConsoleRun: true);
        _dryRunVersion++;
        _dryRunTimer.Stop();

        if (LawCodeGenerator.IsTransitionTemplate(kind))
        {
            SetVerdict(kind == LawTemplateKind.SameAfterReload
                ? "Transition Law: Run in the Script Console reloads the page and compares before/after."
                : "Transition Law: Run in the Script Console clicks the button and compares before/after.", FgDim);
            return;
        }

        if (_laws == null)
        {
            SetVerdict("Laws are not loaded yet — Run in the Script Console to try it.", FgDim);
            return;
        }

        SetVerdict("Checking on this page…", FgDim);
        _dryRunTimer.Start();
    }

    private async Task DryRunAsync()
    {
        if (_laws == null)
            return;
        var version = _dryRunVersion;
        var code = Generate(forScriptConsoleRun: false);
        try
        {
            var (results, errors) = await _laws.DryRunPageLawsAsync(code);
            if (version != _dryRunVersion)
                return;
            if (errors.Count > 0)
            {
                SetVerdict("Does not compile: " + string.Join("; ", errors.Take(3)), Bc("#F44747"));
                return;
            }
            var r = results.FirstOrDefault();
            if (r == null)
            {
                SetVerdict("No page Law to check.", FgDim);
                return;
            }
            var (label, brush) = r.Verdict switch
            {
                LawVerdict.Pass => ("Holds on this page now.", Bc("#4EC9B0")),
                LawVerdict.Fail => ("Broken on this page now", Bc("#F44747")),
                LawVerdict.NotApplicable => ("Not applicable on this page", FgDim),
                LawVerdict.Error => ("Error", Bc("#CCA700")),
                _ => (r.Verdict.ToString(), FgDim)
            };
            var detail = r.Detail ?? r.Message;
            SetVerdict(string.IsNullOrWhiteSpace(detail) || r.Verdict == LawVerdict.Pass ? label : $"{label}: {detail}", brush);
        }
        catch (Exception ex)
        {
            if (version == _dryRunVersion)
                SetVerdict("Dry run failed: " + ex.Message, Bc("#CCA700"));
        }
    }

    private void SetVerdict(string text, Brush brush)
    {
        _verdictText.Text = text;
        _verdictText.Foreground = brush;
    }

    private static TextBox AddField(StackPanel parent, string label, string value, out TextBlock labelBlock)
    {
        labelBlock = new TextBlock { Text = label, Foreground = FgText, FontSize = 12, Margin = new Thickness(0, 8, 0, 0) };
        parent.Children.Add(labelBlock);
        var box = CreateTextBox(value);
        parent.Children.Add(box);
        return box;
    }

    private static TextBox AddInlineField(StackPanel parent, string label, string value)
    {
        parent.Children.Add(new TextBlock { Text = label, Foreground = FgText, FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 6, 6, 0) });
        var box = CreateTextBox(value);
        box.Width = 90;
        box.Margin = new Thickness(0, 6, 16, 0);
        parent.Children.Add(box);
        return box;
    }

    private static TextBox CreateTextBox(string value) => new()
    {
        Text = value,
        Background = BgDark,
        Foreground = FgText,
        CaretBrush = FgText,
        BorderBrush = BorderClr,
        FontSize = 12,
        Padding = new Thickness(4, 2, 4, 2),
        Margin = new Thickness(0, 2, 0, 0)
    };

    private static Button CreateButton(string text, bool isDefault = false, bool isCancel = false, double width = 90) => new()
    {
        Content = text,
        Width = width,
        Height = 28,
        IsDefault = isDefault,
        IsCancel = isCancel,
        Background = isDefault ? Bc("#0E639C") : Bc("#3F3F46"),
        Foreground = Brushes.White,
        BorderBrush = BorderClr,
        BorderThickness = new Thickness(1),
        FontSize = 12,
        Cursor = Cursors.Hand
    };

    private static SolidColorBrush Bc(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}
