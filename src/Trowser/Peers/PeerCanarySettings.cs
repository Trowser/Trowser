using System.IO;
using System.Text.Json;

namespace Trowser.Peers;

/// <summary>
/// Persistent peer canary registration for this Trowser instance.
/// Stored in %APPDATA%\Trowser\peer-canaries.json. Sightings stay in memory.
/// </summary>
public static class PeerCanarySettings
{
    /// <summary>When set (unit tests), overrides the default %APPDATA% path.</summary>
    internal static string? TestSettingsPath { get; set; }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private static string SettingsPath
    {
        get
        {
            if (!string.IsNullOrEmpty(TestSettingsPath))
                return TestSettingsPath;
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Trowser");
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, "peer-canaries.json");
        }
    }

    public static PeerCanarySettingsData Load()
    {
        try
        {
            if (!File.Exists(SettingsPath))
                return new PeerCanarySettingsData();
            var json = File.ReadAllText(SettingsPath);
            return JsonSerializer.Deserialize<PeerCanarySettingsData>(json, JsonOptions) ?? new PeerCanarySettingsData();
        }
        catch (Exception ex)
        {
            TrowserLog.Error("Failed to load peer canaries", ex);
            return new PeerCanarySettingsData();
        }
    }

    public static void Save(PeerCanarySettingsData data)
    {
        try
        {
            File.WriteAllText(SettingsPath, JsonSerializer.Serialize(data, JsonOptions));
        }
        catch (Exception ex)
        {
            TrowserLog.Error("Failed to save peer canaries", ex);
        }
    }
}

public sealed class PeerCanarySettingsData
{
    public bool Enabled { get; set; }
    public List<StoredPeerCanary> Canaries { get; set; } = [];
}

public sealed class StoredPeerCanary
{
    public string Peer { get; set; } = "";
    public string Value { get; set; } = "";
    public bool Generated { get; set; }
    public DateTime AddedAt { get; set; }
}