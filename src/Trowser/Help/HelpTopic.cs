using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Media3D;

namespace Trowser.Help;

/// <summary>
/// Tags a window, panel, tab, or control with the F1 Help topic it belongs to.
/// XAML: <c>help:HelpTopic.Id="journal"</c>; code: <c>HelpTopic.SetId(this, "journal")</c>.
/// </summary>
public static class HelpTopic
{
    public const string StartTopic = "start";

    public static readonly DependencyProperty IdProperty =
        DependencyProperty.RegisterAttached("Id", typeof(string), typeof(HelpTopic), new PropertyMetadata(null));

    public static string? GetId(DependencyObject d) => (string?)d.GetValue(IdProperty);
    public static void SetId(DependencyObject d, string? value) => d.SetValue(IdProperty, value);
}

/// <summary>A window that knows better than the tree walk which topic applies (e.g. the active web page).</summary>
internal interface IHelpTopicProvider
{
    /// <summary>Topic for <paramref name="focused"/>, or null to fall back to the tree walk.</summary>
    string? ResolveHelpTopic(DependencyObject? focused);
}

internal static class HelpTopicResolver
{
    /// <summary>
    /// Nearest tagged element from <paramref name="focused"/> upwards, then the window, then the
    /// window's owners (so a generic prompt inherits the topic of the dialog that opened it), then start.
    /// </summary>
    public static string Resolve(DependencyObject? focused, Window? window)
    {
        for (var d = focused; d != null; d = Parent(d))
        {
            if (LocalTopic(d) is { } topic) return topic;
            if (d is TabControl { SelectedItem: DependencyObject selected } && LocalTopic(selected) is { } tabTopic)
                return tabTopic;
        }

        for (var w = window; w != null; w = w.Owner)
        {
            if (LocalTopic(w) is { } topic) return topic;
        }

        return HelpTopic.StartTopic;
    }

    private static string? LocalTopic(DependencyObject d)
    {
        var value = d.ReadLocalValue(HelpTopic.IdProperty) as string;
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    private static DependencyObject? Parent(DependencyObject d)
    {
        // Logical parent first: TabItem content is visually under the TabControl, logically under the TabItem.
        if (d is ContextMenu menu) return menu.PlacementTarget ?? LogicalTreeHelper.GetParent(d);
        if (d is Popup popup) return popup.PlacementTarget ?? LogicalTreeHelper.GetParent(d);
        var logical = LogicalTreeHelper.GetParent(d);
        if (logical != null) return logical;
        return d is Visual or Visual3D ? VisualTreeHelper.GetParent(d) : null;
    }
}

/// <summary>Routes WPF's built-in F1 command (<see cref="ApplicationCommands.Help"/>) to the Help viewer.</summary>
internal static class HelpCommandRouting
{
    private static bool _registered;

    public static void Register()
    {
        if (_registered) return;
        _registered = true;
        var binding = new CommandBinding(ApplicationCommands.Help, OnHelp, (_, e) => { e.CanExecute = true; e.Handled = true; });
        CommandManager.RegisterClassCommandBinding(typeof(Window), binding);
        // Context menus live in their own popup and do not bubble to the window.
        CommandManager.RegisterClassCommandBinding(typeof(ContextMenu), binding);
    }

    private static void OnHelp(object sender, ExecutedRoutedEventArgs e)
    {
        e.Handled = true;
        if (sender is HelpViewerWindow) return;

        // For a class-level binding WPF reports the window itself as OriginalSource; the focused element is the real context.
        var focused = Keyboard.FocusedElement as DependencyObject ?? e.OriginalSource as DependencyObject;
        var window = sender as Window
                     ?? (sender is ContextMenu { PlacementTarget: { } target } ? Window.GetWindow(target) : null);

        var topic = (window as IHelpTopicProvider)?.ResolveHelpTopic(focused)
                    ?? HelpTopicResolver.Resolve(focused, window);
        TrowserLog.Info($"Help: F1 in {window?.GetType().Name ?? sender.GetType().Name}, focus on {focused?.GetType().Name ?? "nothing"}");
        HelpViewer.Show(topic);
    }
}
