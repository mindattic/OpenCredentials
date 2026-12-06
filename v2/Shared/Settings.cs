using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpenCredentials;

public static class Settings
{
    /// <summary>
    /// The database both the CLI scraper and the Blazor app open (OC-T52, OC-T101; M.ORCH-T3203): <c>OPENCREDS_DB</c>
    /// when set, else the Database setting in MindAttic Vault (OpenCredentials tab), else Vault's
    /// <c>Databases</c> entry <c>OpenCredentials</c> (<c>app_opencredentials</c> on mindattic-01, its password sealed
    /// in a DPAPI passwordFile, never in a code default or a settings file). There is no code default.
    /// </summary>
    /// <exception cref="InvalidOperationException">No override and no Vault entry: one line naming the entry.</exception>
    public static string ResolveConnectionString() =>
        OpenCredentialsSettings.ResolveConnection(OpenCredentialsSettings.Load());

    public static string ConfigPath
    {
        get
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(appData, "MindAttic", "OpenCredentials", "settings.json");
        }
    }

    [Obsolete("Use GitHubTokenProvider; this fallback will be removed once developer machines have migrated to %APPDATA%\\MindAttic\\Tokens\\tokens.json or the GITHUB_TOKEN env var.")]
    public static string? LoadGitHubToken()
    {
        var path = ConfigPath;
        if (!File.Exists(path)) return null;
        try
        {
            using var stream = File.OpenRead(path);
            var doc = JsonSerializer.Deserialize<SettingsFile>(stream);
            return string.IsNullOrWhiteSpace(doc?.GitHubToken) ? null : doc.GitHubToken;
        }
        catch
        {
            return null;
        }
    }

    private sealed class SettingsFile
    {
        [JsonPropertyName("github_token")] public string? GitHubToken { get; set; }
    }
}
