using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Trowser.Laws;
using Trowser.Security.Orchestration;

namespace Trowser;

/// <summary>
/// Shadow → Laws → Explore…: how long to explore, an optional seed, and the safety mode.
/// </summary>
public class LawExploreDialog : Window
{
    private readonly TextBox _durationBox;
    private readonly TextBox _seedBox;
    private readonly ComboBox _safetyCombo;
    private readonly TextBlock _error;

    private static readonly SolidColorBrush BgDark = Bc("#1E1E1E");
    private static readonly SolidColorBrush BgMedium = Bc("#2D2D30");
    private static readonly SolidColorBrush FgText = Bc("#D4D4D4");
    private static readonly SolidColorBrush FgDim = Bc("#888888");
    private static readonly SolidColorBrush BorderClr = Bc("#3F3F46");

    public LawExploreOptions Options { get; private set; } = new();

    public LawExploreDialog(Window owner)
    {
        Owner = owner;
        Title = "Explore with Laws";
        Help.HelpTopic.SetId(this, "laws");
        Width = 420;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        Background = BgMedium;

        var stack = new StackPanel { Margin = new Thickness(20, 16, 20, 12) };
        stack.Children.Add(new TextBlock
        {
            Text = "Trowser clicks around the current site with seeded random actions and checks every loaded Law after each step. "
                   + "When a Law breaks it shrinks the steps and writes a repro script.",
            Foreground = FgDim,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 12)
        });

        _durationBox = AddField(stack, "Duration (seconds, 5–1800)", "60");
        _seedBox = AddField(stack, "Seed (optional; same seed → same run)", "");

        stack.Children.Add(Label("Safety mode"));
        _safetyCombo = new ComboBox { Margin = new Thickness(0, 2, 0, 4), FontSize = 12 };
        _safetyCombo.Items.Add(new ComboBoxItem { Content = "safe — never submits forms" });
        _safetyCombo.Items.Add(new ComboBoxItem { Content = "active — may submit forms (test environments only)" });
        _safetyCombo.SelectedIndex = 0;
        stack.Children.Add(_safetyCombo);

        _error = new TextBlock
        {
            Foreground = Bc("#F44747"),
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 0),
            Visibility = Visibility.Collapsed
        };
        stack.Children.Add(_error);

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 14, 0, 0)
        };
        var ok = CreateButton("Explore", isDefault: true);
        ok.Click += (_, _) => Accept();
        var cancel = CreateButton("Cancel", isCancel: true);
        cancel.Margin = new Thickness(8, 0, 0, 0);
        buttons.Children.Add(ok);
        buttons.Children.Add(cancel);
        stack.Children.Add(buttons);

        Content = stack;
        Loaded += (_, _) => _durationBox.Focus();
    }

    private void Accept()
    {
        if (!int.TryParse(_durationBox.Text.Trim(), out var seconds) || seconds < 5 || seconds > 1800)
        {
            ShowError("Duration must be a whole number of seconds between 5 and 1800.");
            return;
        }

        int? seed = null;
        var seedText = _seedBox.Text.Trim();
        if (seedText.Length > 0)
        {
            if (!int.TryParse(seedText, out var s))
            {
                ShowError("Seed must be a whole number, or empty.");
                return;
            }
            seed = s;
        }

        Options = new LawExploreOptions
        {
            DurationSeconds = seconds,
            Seed = seed,
            SafetyMode = _safetyCombo.SelectedIndex == 1 ? SafetyMode.Active : SafetyMode.Safe
        };
        DialogResult = true;
    }

    private void ShowError(string text)
    {
        _error.Text = text;
        _error.Visibility = Visibility.Visible;
    }

    private static TextBlock Label(string text) => new()
    {
        Text = text,
        Foreground = FgText,
        FontSize = 12,
        Margin = new Thickness(0, 4, 0, 0)
    };

    private static TextBox AddField(StackPanel parent, string label, string value)
    {
        parent.Children.Add(Label(label));
        var box = new TextBox
        {
            Text = value,
            Background = BgDark,
            Foreground = FgText,
            CaretBrush = FgText,
            BorderBrush = BorderClr,
            FontSize = 12,
            Padding = new Thickness(4, 2, 4, 2),
            Margin = new Thickness(0, 2, 0, 4)
        };
        parent.Children.Add(box);
        return box;
    }

    private static Button CreateButton(string text, bool isDefault = false, bool isCancel = false) => new()
    {
        Content = text,
        Width = 90,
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
