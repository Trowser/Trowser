using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Trowser.Laws;
using Trowser.Security;

namespace Trowser;

public partial class ShadowFindingsDialog
{
    private StackPanel? _lawsList;
    private StackPanel? _proposalsList;
    private TabControl? _mainTabs;
    private TabItem? _proposalsTab;
    private Button? _clearAllButton;

    public event Action<string>? OpenLawInEditorRequested;
    public event Action<string>? LawCodeEditRequested;
    public event Action<string, bool>? LawCopiedToUser;
    public event Action<string>? UserLawDeleted;
    public event Action? ShadowConfigPersistRequested;

    private void BuildLawsAndProposalsTabs(TabControl tabs)
    {
        _mainTabs = tabs;

        var lawsTab = new TabItem { Header = "Laws" };
        Help.HelpTopic.SetId(lawsTab, "laws");
        var lawsScroll = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Background = BgDark,
            BorderBrush = BorderClr,
            BorderThickness = new Thickness(1)
        };
        _lawsList = new StackPanel();
        lawsScroll.Content = _lawsList;
        var lawsDock = new DockPanel();
        var lawsActions = BuildLawsActionBar();
        DockPanel.SetDock(lawsActions, Dock.Top);
        lawsDock.Children.Add(lawsActions);
        lawsDock.Children.Add(lawsScroll);
        lawsTab.Content = lawsDock;

        var proposalsTab = new TabItem { Header = "Proposals" };
        Help.HelpTopic.SetId(proposalsTab, "laws");
        var propScroll = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Background = BgDark,
            BorderBrush = BorderClr,
            BorderThickness = new Thickness(1)
        };
        _proposalsList = new StackPanel();
        propScroll.Content = _proposalsList;
        proposalsTab.Content = propScroll;
        _proposalsTab = proposalsTab;

        tabs.Items.Add(lawsTab);
        tabs.Items.Add(proposalsTab);

        tabs.SelectionChanged += (_, e) =>
        {
            if (e.OriginalSource != tabs)
                return;
            if (_clearAllButton != null)
                _clearAllButton.ToolTip = tabs.SelectedItem == proposalsTab
                    ? "Remove all pending proposals without accepting or rejecting them. Mining starts over from new browsing."
                    : "Remove all findings.";
            if (tabs.SelectedIndex == 1)
                RefreshLawsTab();
            else if (tabs.SelectedIndex == 2)
                RefreshProposalsTab();
        };

        if (_laws != null)
        {
            var laws = _laws;
            laws.ResultsChanged += OnLawResultsChanged;
            Closed += (_, _) =>
            {
                laws.ResultsChanged -= OnLawResultsChanged;
                _lawsRefreshTimer?.Stop();
                _lawRunCts?.Cancel();
            };
        }
    }

    /// <summary>Opens the Laws tab (status chip click).</summary>
    public void ShowLawsTab()
    {
        if (_mainTabs == null || _mainTabs.Items.Count < 2)
            return;
        if (_mainTabs.SelectedIndex == 1)
            RefreshLawsTab();
        else
            _mainTabs.SelectedIndex = 1;
    }

    /// <summary>Opens the Proposals tab (a Decision card's "Edit first").</summary>
    public void ShowProposalsTab()
    {
        if (_mainTabs == null || _mainTabs.Items.Count < 3)
            return;
        if (_mainTabs.SelectedIndex == 2)
            RefreshProposalsTab();
        else
            _mainTabs.SelectedIndex = 2;
    }

    /// <summary>Raised with the path of an explore repro script the tester wants to open.</summary>
    public event Action<string>? ExploreReproOpenRequested;

    private System.Windows.Threading.DispatcherTimer? _lawsRefreshTimer;
    private CancellationTokenSource? _lawRunCts;
    private TextBlock? _lawsActionStatus;
    private readonly List<Button> _lawRunButtons = [];
    private Button? _exploreButton;
    private readonly HashSet<string> _expandedViolations = new(StringComparer.Ordinal);

    private void OnLawResultsChanged()
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (_mainTabs?.SelectedIndex != 1)
                return;
            if (_lawsRefreshTimer == null)
            {
                _lawsRefreshTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(750) };
                _lawsRefreshTimer.Tick += (_, _) =>
                {
                    _lawsRefreshTimer.Stop();
                    RefreshLawsTab();
                };
            }
            if (!_lawsRefreshTimer.IsEnabled)
                _lawsRefreshTimer.Start();
        });
    }

    private static Button CreateSmallButton(string text, bool primary = false)
    {
        var b = CreateButton(text, primary);
        b.Width = double.NaN;
        b.Height = 22;
        b.FontSize = 10;
        b.Padding = new Thickness(8, 0, 8, 0);
        b.Margin = new Thickness(0, 0, 6, 0);
        return b;
    }

    private Border BuildLawsActionBar()
    {
        var bar = new StackPanel();
        var buttons = new WrapPanel();

        var checkPage = CreateSmallButton("Check now", true);
        checkPage.ToolTip = "Check page Laws (every loaded file) on the current page";
        checkPage.Click += async (_, _) => await RunLawActionAsync(async ct =>
        {
            var summary = await _laws!.CheckLawsAsync(scope: LawCheckScope.AllLoaded, ct: ct);
            return SummarizeCheck("Page Laws", summary);
        });
        buttons.Children.Add(checkPage);
        _lawRunButtons.Add(checkPage);

        var checkTransitions = CreateSmallButton("Check transitions");
        checkTransitions.ToolTip = "Check transition Laws on this page: Trowser reloads, clicks, … and compares before/after (safe mode)";
        checkTransitions.Click += async (_, _) => await RunLawActionAsync(async ct =>
        {
            var summary = await _laws!.CheckTransitionLawsAsync(
                safetyMode: Security.Orchestration.SafetyMode.Safe, scope: LawCheckScope.AllLoaded, ct: ct);
            return SummarizeCheck("Transition Laws", summary);
        });
        buttons.Children.Add(checkTransitions);
        _lawRunButtons.Add(checkTransitions);

        _exploreButton = CreateSmallButton("Explore…");
        _exploreButton.ToolTip = "Click around this page with seeded random actions and check every Law after each step";
        _exploreButton.Click += async (_, _) =>
        {
            if (_lawRunCts != null)
            {
                _lawRunCts.Cancel();
                return;
            }

            var dlg = new LawExploreDialog(this);
            if (dlg.ShowDialog() != true)
                return;
            var options = dlg.Options;
            await RunLawActionAsync(async ct =>
            {
                var report = await _laws!.ExploreAsync(options, ct);
                return report.SummaryLine;
            }, exploring: true);
        };
        buttons.Children.Add(_exploreButton);

        bar.Children.Add(buttons);
        _lawsActionStatus = new TextBlock
        {
            Foreground = FgDim,
            FontSize = 10,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 0),
            Visibility = Visibility.Collapsed
        };
        TextCopyMenu.Attach(_lawsActionStatus, () => _lawsActionStatus.Text);
        bar.Children.Add(_lawsActionStatus);

        return new Border
        {
            Background = BgItem,
            BorderBrush = BorderClr,
            BorderThickness = new Thickness(1, 1, 1, 0),
            Padding = new Thickness(10, 6, 10, 6),
            Child = bar
        };
    }

    private static string SummarizeCheck(string what, LawCheckSummary summary)
    {
        var pass = summary.Results.Count(r => r.Verdict == LawVerdict.Pass);
        var fail = summary.Results.Count(r => r.Verdict == LawVerdict.Fail);
        var na = summary.Results.Count(r => r.Verdict == LawVerdict.NotApplicable);
        var err = summary.Results.Count(r => r.Verdict == LawVerdict.Error);
        var text = $"{what}: {pass} held, {fail} broken, {na} not applicable" + (err > 0 ? $", {err} error(s)" : "") + ".";
        var broken = summary.Results.Where(r => r.Verdict == LawVerdict.Fail).Select(r => r.Name).Take(5).ToList();
        if (broken.Count > 0)
            text += " Broken: " + string.Join(", ", broken) + (fail > broken.Count ? ", …" : "");
        return text;
    }

    /// <summary>Runs a Law check or explore from the tab: one at a time, buttons disabled, result in the status line.</summary>
    private async Task RunLawActionAsync(Func<CancellationToken, Task<string>> action, bool exploring = false)
    {
        if (_laws == null || _lawRunCts != null)
            return;

        _lawRunCts = new CancellationTokenSource();
        foreach (var b in _lawRunButtons)
            b.IsEnabled = false;
        if (exploring && _exploreButton != null)
            _exploreButton.Content = "Stop explore";
        else if (_exploreButton != null)
            _exploreButton.IsEnabled = false;
        SetLawsActionStatus(exploring ? "Exploring… (Stop explore to end early)" : "Checking…", FgDim);
        try
        {
            var summary = await action(_lawRunCts.Token);
            SetLawsActionStatus(summary, FgText);
        }
        catch (OperationCanceledException)
        {
            SetLawsActionStatus("Stopped.", FgDim);
        }
        catch (Exception ex)
        {
            SetLawsActionStatus("Failed: " + ex.Message, Bc("#F44747"));
        }
        finally
        {
            _lawRunCts.Dispose();
            _lawRunCts = null;
            foreach (var b in _lawRunButtons)
                b.IsEnabled = true;
            if (_exploreButton != null)
            {
                _exploreButton.Content = "Explore…";
                _exploreButton.IsEnabled = true;
            }
            RefreshLawsTab();
            RefreshFindings();
        }
    }

    private void SetLawsActionStatus(string text, Brush brush)
    {
        if (_lawsActionStatus == null)
            return;
        _lawsActionStatus.Text = text;
        _lawsActionStatus.Foreground = brush;
        _lawsActionStatus.Visibility = Visibility.Visible;
    }

    private CheckBox CreateLawCheckBox(string content, bool isChecked, bool isEnabled = true)
    {
        return new CheckBox
        {
            Content = content,
            IsChecked = isChecked,
            IsEnabled = isEnabled,
            Foreground = FgText,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
    }

    private static string FormatLawSourceTitle(string sourceFile)
    {
        if (sourceFile.StartsWith("embedded:", StringComparison.OrdinalIgnoreCase))
            return Path.GetFileName(sourceFile["embedded:".Length..]);
        return Path.GetFileName(sourceFile);
    }

    private static string FormatLawSourceSubtitle(string sourceFile)
    {
        if (sourceFile.StartsWith("embedded:", StringComparison.OrdinalIgnoreCase))
            return "Trowser embedded (read-only)";
        return sourceFile;
    }

    private void RefreshLawsTab()
    {
        if (_lawsList == null || _laws == null)
            return;

        _lawsList.Children.Clear();
        var laws = _laws.Loader.Diagnostics;
        if (laws.Count > 0)
        {
            _lawsList.Children.Add(new TextBlock
            {
                Text = "Compile diagnostics",
                Foreground = Bc("#CCA700"),
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(8, 8, 8, 4)
            });
            foreach (var d in laws)
            {
                _lawsList.Children.Add(new TextBlock
                {
                    Text = $"{d.SourceFile}: {d.Message}",
                    Foreground = FgDim,
                    FontSize = 10,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(8, 0, 8, 4)
                });
            }
        }

        _lawsList.Children.Add(new TextBlock
        {
            Text = "Choose Law files to run in Shadow for this session. Uncheck a file to skip all of its Laws on every site. "
                   + "Use the checkbox beside each Law to mute it without turning the file off.",
            Foreground = FgDim,
            FontSize = 10,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(10, 8, 10, 8)
        });

        var counts = LawStatus.Count(_laws.ActiveLaws());
        _lawsList.Children.Add(new TextBlock
        {
            Text = $"{counts.Total} active · {counts.Holding} holding · {counts.Violated} violated · {counts.Unexercised} not exercised yet",
            Foreground = counts.Violated > 0 ? Bc("#F44747") : FgText,
            FontSize = 11,
            Margin = new Thickness(10, 0, 10, 8)
        });

        var knownSources = _laws.GetLoadedLawSources();
        var bySource = _laws.Registry.All
            .Where(l => !string.IsNullOrEmpty(l.SourceFile) && !LawService.IsEphemeralScriptSource(l.SourceFile))
            .GroupBy(l => ShadowConfig.NormalizeLawSourceKey(l.SourceFile) ?? l.SourceFile!, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key.StartsWith("embedded:", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
            .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase);

        foreach (var group in bySource)
        {
            var sourceKey = group.First().SourceFile!;
            var fileActive = _shadow.Config.IsLawSourceActive(sourceKey);

            var fileBlock = new Border
            {
                Background = BgItem,
                BorderBrush = BorderClr,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(10, 8, 10, 8),
                Margin = new Thickness(0, 0, 0, 1)
            };
            var fileStack = new StackPanel();

            var fileHeader = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            fileHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fileHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fileHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var fileCheck = CreateLawCheckBox("", fileActive);
            fileCheck.ToolTip = "Use this Law file in Shadow for the current session";
            fileCheck.Checked += (_, _) =>
            {
                _shadow.Config.SetLawSourceActive(sourceKey, true, knownSources);
                ShadowConfigPersistRequested?.Invoke();
                RefreshLawsTab();
            };
            fileCheck.Unchecked += (_, _) =>
            {
                _shadow.Config.SetLawSourceActive(sourceKey, false, knownSources);
                ShadowConfigPersistRequested?.Invoke();
                RefreshLawsTab();
            };
            Grid.SetColumn(fileCheck, 0);
            fileHeader.Children.Add(fileCheck);

            var fileTitles = new StackPanel { Margin = new Thickness(0, 0, 8, 0) };
            fileTitles.Children.Add(new TextBlock
            {
                Text = FormatLawSourceTitle(sourceKey),
                Foreground = FgText,
                FontWeight = FontWeights.SemiBold,
                FontSize = 12
            });
            fileTitles.Children.Add(new TextBlock
            {
                Text = FormatLawSourceSubtitle(sourceKey),
                Foreground = FgDim,
                FontSize = 9,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 0)
            });
            Grid.SetColumn(fileTitles, 1);
            fileHeader.Children.Add(fileTitles);

            var fileButtons = new StackPanel { Orientation = Orientation.Horizontal };
            var openBtn = CreateButton("Open", false);
            openBtn.FontSize = 10;
            openBtn.Height = 22;
            openBtn.Margin = new Thickness(0, 0, 6, 0);
            openBtn.Click += (_, _) => OpenLawInEditorRequested?.Invoke(sourceKey);
            fileButtons.Children.Add(openBtn);

            if (sourceKey.StartsWith("embedded:", StringComparison.OrdinalIgnoreCase))
            {
                var copyBtn = CreateButton("Copy to my Laws", false);
                copyBtn.FontSize = 10;
                copyBtn.Height = 22;
                copyBtn.Click += async (_, _) =>
                {
                    var (path, createdNew) = await _laws.CopyEmbeddedLawToUserAsync(sourceKey);
                    if (path != null)
                        LawCopiedToUser?.Invoke(path, createdNew);
                    RefreshLawsTab();
                };
                fileButtons.Children.Add(copyBtn);
            }
            else if (LawService.IsUserLawSource(sourceKey))
            {
                var deleteBtn = CreateButton("Delete file", false);
                deleteBtn.FontSize = 10;
                deleteBtn.Height = 22;
                deleteBtn.Click += async (_, _) =>
                {
                    var confirm = MessageBox.Show(
                        Owner,
                        $"Delete this Law file and unload its definitions?\n\n{sourceKey}",
                        "Delete user Law",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning);
                    if (confirm != MessageBoxResult.Yes)
                        return;

                    if (await _laws.DeleteUserLawFileAsync(sourceKey))
                    {
                        UserLawDeleted?.Invoke(sourceKey);
                        RefreshLawsTab();
                    }
                };
                fileButtons.Children.Add(deleteBtn);
            }

            Grid.SetColumn(fileButtons, 2);
            fileHeader.Children.Add(fileButtons);
            fileStack.Children.Add(fileHeader);

            foreach (var law in group.OrderBy(l => l.Name, StringComparer.OrdinalIgnoreCase))
                fileStack.Children.Add(BuildLawRow(law, sourceKey, fileActive));

            fileBlock.Child = fileStack;
            _lawsList.Children.Add(fileBlock);
        }

        if (_laws.Registry.All.Count(l => !LawService.IsEphemeralScriptSource(l.SourceFile)) == 0)
        {
            _lawsList.Children.Add(new TextBlock
            {
                Text = "No Laws loaded yet. Embedded Laws load in the background after startup.",
                Foreground = FgDim,
                FontStyle = FontStyles.Italic,
                Margin = new Thickness(10)
            });
        }
    }

    private FrameworkElement BuildLawRow(LawDefinition law, string sourceKey, bool fileActive)
    {
        var lawId = law.Id;
        var muted = _shadow.Config.DisabledLaws.Contains(lawId);
        var snoozed = _laws!.IsSnoozed(lawId);
        var health = LawStatus.Health(law);
        var status = muted ? "muted" : snoozed ? "snoozed for this session" : LawStatus.HealthLabel(law);

        var lawRow = new Grid { Margin = new Thickness(20, 0, 0, 6) };
        lawRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        lawRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        lawRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var lawCheck = CreateLawCheckBox("", !muted, fileActive);
        lawCheck.ToolTip = fileActive
            ? "Include this Law when Shadow runs (unchecked = muted, remembered across sessions)"
            : "Enable the Law file above to use this Law";
        lawCheck.Checked += (_, _) => SetLawMuted(lawId, false);
        lawCheck.Unchecked += (_, _) => SetLawMuted(lawId, true);
        Grid.SetColumn(lawCheck, 0);
        lawRow.Children.Add(lawCheck);

        var lawText = new StackPanel { Opacity = fileActive && !muted && !snoozed ? 1.0 : 0.55 };
        lawText.Children.Add(new TextBlock
        {
            Text = law.Name,
            Foreground = FgText,
            FontWeight = FontWeights.SemiBold,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap
        });
        var statusLine = new TextBlock { FontSize = 10, Margin = new Thickness(0, 2, 0, 0), TextWrapping = TextWrapping.Wrap };
        statusLine.Inlines.Add(new System.Windows.Documents.Run($"{law.TriggerLabel} · ") { Foreground = FgDim });
        statusLine.Inlines.Add(new System.Windows.Documents.Run(status) { Foreground = muted || snoozed ? FgDim : HealthBrush(health) });
        statusLine.Inlines.Add(new System.Windows.Documents.Run($" · pass {law.PassCount} · fail {law.FailCount}") { Foreground = FgDim });
        lawText.Children.Add(statusLine);

        var checkedOn = law.CheckedOn;
        if (checkedOn.Count > 0)
        {
            const int shown = 6;
            var text = "Checked on: " + string.Join(", ", checkedOn.Take(shown))
                       + (checkedOn.Count > shown ? $" … (+{checkedOn.Count - shown})" : "");
            lawText.Children.Add(new TextBlock
            {
                Text = text,
                ToolTip = string.Join("\n", checkedOn),
                Foreground = FgDim,
                FontSize = 10,
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new Thickness(0, 1, 0, 0)
            });
        }

        if (law.LastVerdict == LawVerdict.Fail && !muted)
            lawText.Children.Add(BuildViolationCard(law, sourceKey));

        Grid.SetColumn(lawText, 1);
        lawRow.Children.Add(lawText);

        var snoozeBtn = CreateSmallButton(snoozed ? "Wake" : "Snooze");
        snoozeBtn.VerticalAlignment = VerticalAlignment.Top;
        snoozeBtn.Margin = new Thickness(6, 0, 0, 0);
        snoozeBtn.IsEnabled = fileActive && !muted;
        snoozeBtn.ToolTip = snoozed
            ? "Run this Law again"
            : "Skip this Law until Trowser restarts (not saved; use the checkbox to mute for good)";
        snoozeBtn.Click += (_, _) =>
        {
            _laws.SetSnoozed(lawId, !snoozed);
            RefreshLawsTab();
        };
        Grid.SetColumn(snoozeBtn, 2);
        lawRow.Children.Add(snoozeBtn);
        return lawRow;
    }

    private void SetLawMuted(string lawId, bool muted)
    {
        if (muted)
            _shadow.Config.DisabledLaws.Add(lawId);
        else
            _shadow.Config.DisabledLaws.Remove(lawId);
        ShadowConfigPersistRequested?.Invoke();
        RefreshLawsTab();
    }

    private static Brush HealthBrush(LawHealth health) => health switch
    {
        LawHealth.Holding => Bc("#4EC9B0"),
        LawHealth.Violated => Bc("#F44747"),
        LawHealth.Intermittent => Bc("#EF9552"),
        LawHealth.Error => Bc("#CCA700"),
        _ => FgDim
    };

    /// <summary>Expandable card for a Law whose last verdict was a failure: evidence, URL, and what to do next.</summary>
    private Expander BuildViolationCard(LawDefinition law, string sourceKey)
    {
        var lawId = law.Id;
        var body = new StackPanel { Margin = new Thickness(0, 4, 0, 0) };

        if (!string.IsNullOrWhiteSpace(law.LastFailUrl))
        {
            body.Children.Add(new TextBlock
            {
                Text = law.LastFailUrl,
                Foreground = Bc("#569CD6"),
                FontSize = 10,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 4)
            });
        }

        var detail = new TextBlock
        {
            Text = string.IsNullOrWhiteSpace(law.LastFailDetail) ? "(no detail captured)" : law.LastFailDetail,
            Foreground = FgText,
            FontSize = 10,
            FontFamily = new FontFamily("Consolas"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 4)
        };
        TextCopyMenu.Attach(detail, () => law.LastFailDetail);
        body.Children.Add(detail);

        if (law.LastReproSteps.Count > 0)
        {
            body.Children.Add(new TextBlock
            {
                Text = "Steps: " + string.Join(" → ", law.LastReproSteps),
                Foreground = FgDim,
                FontSize = 10,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 4)
            });
        }

        var buttons = new WrapPanel { Margin = new Thickness(0, 2, 0, 0) };

        var copyBtn = CreateSmallButton("Copy bug report", true);
        copyBtn.ToolTip = "Markdown with the Law, URL, evidence and steps";
        copyBtn.Click += (_, _) =>
        {
            try
            {
                Clipboard.SetText(LawStatus.BugReportMarkdown(law));
                copyBtn.Content = "Copied";
            }
            catch (Exception ex)
            {
                SetLawsActionStatus("Could not copy: " + ex.Message, Bc("#F44747"));
            }
        };
        buttons.Children.Add(copyBtn);

        var reproPath = law.LastReproPath;
        if (!string.IsNullOrWhiteSpace(reproPath) && File.Exists(reproPath))
        {
            var reproBtn = CreateSmallButton("Open repro");
            reproBtn.ToolTip = reproPath;
            reproBtn.Click += (_, _) => ExploreReproOpenRequested?.Invoke(reproPath);
            buttons.Children.Add(reproBtn);
        }

        var editBtn = CreateSmallButton("Edit Law");
        editBtn.ToolTip = "Not a bug? Open the Law in the Script Console and fix it";
        editBtn.Click += (_, _) => OpenLawInEditorRequested?.Invoke(sourceKey);
        buttons.Children.Add(editBtn);

        var muteBtn = CreateSmallButton("Mute");
        muteBtn.ToolTip = "Not a bug? Stop running this Law (remembered across sessions)";
        muteBtn.Click += (_, _) => SetLawMuted(lawId, true);
        buttons.Children.Add(muteBtn);

        body.Children.Add(buttons);

        var card = new Expander
        {
            Header = new TextBlock { Text = "Violation — details", Foreground = Bc("#F44747"), FontSize = 10 },
            Content = new Border
            {
                Background = BgDark,
                BorderBrush = Bc("#5A1D1D"),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6),
                Child = body
            },
            Foreground = FgText,
            Margin = new Thickness(0, 4, 0, 2),
            IsExpanded = _expandedViolations.Contains(lawId)
        };
        card.Expanded += (_, _) => _expandedViolations.Add(lawId);
        card.Collapsed += (_, _) => _expandedViolations.Remove(lawId);
        return card;
    }

    private void RefreshProposalsTab()
    {
        if (_proposalsList == null || _laws == null)
            return;

        _proposalsList.Children.Clear();
        foreach (var p in _laws.Proposals.Proposals)
        {
            var row = new Border
            {
                Background = BgItem,
                BorderBrush = BorderClr,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(10, 8, 10, 8)
            };
            var stack = new StackPanel();
            stack.Children.Add(new TextBlock
            {
                Text = p.Title,
                Foreground = FgText,
                FontWeight = FontWeights.SemiBold,
                FontSize = 12
            });
            stack.Children.Add(new TextBlock
            {
                Text = $"score {p.Score} · {p.Source} · {p.Kind ?? "proposal"} · {p.Observations} samples"
                       + (p.Pages > 0 ? $" · {p.Pages} page(s)" : "") + $" · {p.Counterexamples} counterexamples",
                Foreground = FgDim,
                FontSize = 10,
                Margin = new Thickness(0, 2, 0, 4)
            });
            if (!string.IsNullOrWhiteSpace(p.Rationale))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = p.Rationale,
                    Foreground = FgText,
                    FontSize = 10,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 0, 0, 4)
                });
            }
            foreach (var ev in p.Evidence.Take(2))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = "• " + ev,
                    Foreground = FgDim,
                    FontSize = 10,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 0, 0, 2)
                });
            }

            var buttons = new StackPanel { Orientation = Orientation.Horizontal };
            var acceptBtn = CreateButton("Accept", true);
            acceptBtn.FontSize = 10;
            acceptBtn.Height = 22;
            acceptBtn.Margin = new Thickness(0, 0, 6, 0);
            var proposal = p;
            async Task AcceptAsync(Security.Severity? severity)
            {
                try
                {
                    await _laws.AcceptProposalAsync(proposal.Id, severity);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, ex.Message, "Accept proposal", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                RefreshProposalsTab();
                RefreshLawsTab();
            }
            acceptBtn.Click += async (_, _) => await AcceptAsync(null);
            buttons.Children.Add(acceptBtn);

            var acceptLowBtn = CreateButton("Accept as Low", false);
            acceptLowBtn.FontSize = 10;
            acceptLowBtn.Height = 22;
            acceptLowBtn.Margin = new Thickness(0, 0, 6, 0);
            acceptLowBtn.Click += async (_, _) => await AcceptAsync(Security.Severity.Low);
            buttons.Children.Add(acceptLowBtn);

            var rejectBtn = CreateButton("Reject", false);
            rejectBtn.FontSize = 10;
            rejectBtn.Height = 22;
            rejectBtn.Click += (_, _) =>
            {
                _laws.Proposals.Reject(proposal.Id);
                RefreshProposalsTab();
            };
            buttons.Children.Add(rejectBtn);

            var neverBtn = CreateButton("Never similar", false);
            neverBtn.FontSize = 10;
            neverBtn.Height = 22;
            neverBtn.Margin = new Thickness(6, 0, 0, 0);
            neverBtn.ToolTip = "Reject this and stop proposing this kind of Law for the same field or element on this site.";
            neverBtn.Click += (_, _) =>
            {
                _laws.Proposals.Reject(proposal.Id, similar: true);
                RefreshProposalsTab();
            };
            buttons.Children.Add(neverBtn);

            var editBtn = CreateButton("Edit", false);
            editBtn.FontSize = 10;
            editBtn.Height = 22;
            editBtn.Margin = new Thickness(6, 0, 0, 0);
            editBtn.Click += (_, _) => LawCodeEditRequested?.Invoke(proposal.Code);
            buttons.Children.Add(editBtn);

            var refineBtn = CreateButton("Refine (AI)", false);
            refineBtn.FontSize = 10;
            refineBtn.Height = 22;
            refineBtn.Margin = new Thickness(6, 0, 0, 0);
            refineBtn.Click += async (_, _) =>
            {
                refineBtn.IsEnabled = false;
                try
                {
                    var notes = $"{proposal.Observations} observations, {proposal.Counterexamples} counterexamples, host {proposal.Host}";
                    var (ok, code, _) = await _laws.CreateAuthor().RefineMinedProposalAsync(proposal.Code, notes);
                    LawCodeEditRequested?.Invoke(code);
                }
                finally
                {
                    refineBtn.IsEnabled = true;
                }
            };
            buttons.Children.Add(refineBtn);

            stack.Children.Add(buttons);
            row.Child = stack;
            _proposalsList.Children.Add(row);
        }

        if (_laws.Proposals.Proposals.Count == 0)
        {
            _proposalsList.Children.Add(new TextBlock
            {
                Text = "No proposals pending. With Laws mining on (Experimental settings), browsing proposes the strongest invariants it saw here " +
                       $"(at most {LawMiner.MaxPendingPerHost} per site) — Accept / Edit / Refine them into Laws.",
                Foreground = FgDim,
                FontStyle = FontStyles.Italic,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(10)
            });
        }
    }
}
