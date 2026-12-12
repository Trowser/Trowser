using System.Text.Json;
using Trowser.Api;

namespace Trowser.LinkChecking;

public sealed class LinkCheckParameters
{
    public string Scope { get; set; } = "anchors";
    public bool External { get; set; } = true;
    public int TimeoutMs { get; set; } = 5000;
    public int Concurrency { get; set; } = 10;
    public int DelayMs { get; set; } = 100;
    public int PerHostConcurrency { get; set; } = 2;

    internal static bool TryParse(JsonBody body, out LinkCheckParameters parameters, out string? error)
    {
        parameters = new LinkCheckParameters();
        error = null;

        if (body.HasProperty("scope"))
        {
            var scope = body.GetString("scope");
            if (scope == null)
            {
                error = "scope must be a string: anchors, resources, or all";
                return false;
            }

            scope = scope.ToLowerInvariant();
            if (scope is not ("anchors" or "resources" or "all"))
            {
                error = "scope must be anchors, resources, or all";
                return false;
            }

            parameters.Scope = scope;
        }

        if (body.HasProperty("external"))
        {
            if (!body.RootElement.TryGetProperty("external", out var ext)
                || ext.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                error = "external must be a boolean";
                return false;
            }

            parameters.External = ext.GetBoolean();
        }

        if (body.HasProperty("timeoutMs"))
        {
            if (!TryGetBoundedInt(body, "timeoutMs", 1, 120_000, out var timeoutMs, out error))
                return false;
            parameters.TimeoutMs = timeoutMs;
        }

        if (body.HasProperty("concurrency"))
        {
            if (!TryGetBoundedInt(body, "concurrency", 1, 64, out var concurrency, out error))
                return false;
            parameters.Concurrency = concurrency;
        }

        if (body.HasProperty("perHostConcurrency"))
        {
            if (!TryGetBoundedInt(body, "perHostConcurrency", 1, 32, out var perHost, out error))
                return false;
            parameters.PerHostConcurrency = perHost;
        }

        if (body.HasProperty("delayMs"))
        {
            if (!TryGetBoundedInt(body, "delayMs", 0, 60_000, out var delayMs, out error))
                return false;
            parameters.DelayMs = delayMs;
        }

        return true;
    }

    private static bool TryGetBoundedInt(JsonBody body, string property, int min, int max, out int value,
        out string? error)
    {
        error = null;
        value = 0;
        if (!body.RootElement.TryGetProperty(property, out var prop) || prop.ValueKind != JsonValueKind.Number
            || !prop.TryGetInt32(out value))
        {
            error = $"{property} must be an integer between {min} and {max}";
            return false;
        }

        if (value < min || value > max)
        {
            error = $"{property} must be between {min} and {max}";
            return false;
        }

        return true;
    }
}