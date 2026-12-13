namespace Trowser.Laws;

/// <summary>
/// Restricted globals for Law file compilation. Only declarative helpers — no browser actions.
/// </summary>
public sealed class LawDeclarationContext
{
    private readonly LawRegistry _registry;
    private string? _siteFilter;
    private string? _siteDefaultPagePattern;
    private string? _sourceFile;
    private string? _siteCulture;
    private readonly HashSet<string> _lawNamesInFile = new(StringComparer.OrdinalIgnoreCase);

    public LawDeclarationContext(LawRegistry registry)
    {
        _registry = registry;
    }

    internal void BeginFile(string sourceFile)
    {
        _sourceFile = sourceFile;
        _siteFilter = null;
        _siteDefaultPagePattern = null;
        _siteCulture = null;
        _lawNamesInFile.Clear();
    }

    /// <summary>
    /// Scope the following Laws in this file to <paramref name="hostPattern"/>. <paramref name="culture"/>
    /// (e.g. <c>"sv-SE"</c>) decides ambiguous numbers like <c>1,234</c> for <c>Number</c>/<c>Money</c>.
    /// </summary>
    public void Site(string hostPattern, string? defaultPagePathPattern = null, string? culture = null)
    {
        _siteFilter = hostPattern;
        _siteDefaultPagePattern = defaultPagePathPattern;
        _siteCulture = culture;
    }

    public LawBuilder Law(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Law name must not be empty.", nameof(name));
        if (!_lawNamesInFile.Add(name.Trim()))
        {
            var where = string.IsNullOrEmpty(_sourceFile) ? "this file" : _sourceFile;
            throw new InvalidOperationException(
                $"Duplicate Law name '{name.Trim()}' (already declared in {where}).");
        }

        return new LawBuilder(_registry, name, _siteFilter, _sourceFile, _siteDefaultPagePattern, _siteCulture);
    }

    /// <summary>No-op during Shadow load; real checks run via Script Console / <see cref="LawService.CheckLawsAsync"/>.</summary>
    public Task CheckLaws(string? nameFilter = null) => Task.CompletedTask;

    public Task AssertLaws(string? nameFilter = null) => Task.CompletedTask;
}
