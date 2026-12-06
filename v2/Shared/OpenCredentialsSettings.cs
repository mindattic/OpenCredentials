using Microsoft.Extensions.Configuration;
using MindAttic.Vault.Databases;
using MindAttic.Vault.Paths;
using MindAttic.Vault.Settings;
using MindAttic.Vault.Settings.Manifest;

namespace OpenCredentials;

/// <summary>
/// OpenCredentials' settings, shared by the CLI scraper and the Blazor app, edited in MindAttic.Vault.Desktop
/// (<c>%APPDATA%\MindAttic\OpenCredentials\settings.json</c>; deployed: <c>MindAttic:Settings:OpenCredentials:*</c>).
/// The GitHub token is a Vault credential (Tokens: github), never a setting.
/// </summary>
[SettingsApp(AppId, "OpenCredentials", Icon = "shield",
    Description = "Leaked-credential prevalence scanner and disclosure notices (metadata only).")]
public sealed class OpenCredentialsSettings
{
    public const string AppId = "OpenCredentials";

    /// <summary>The CLI's explicit override, kept for scripts and scheduled runs.</summary>
    public const string ConnectionEnvVar = "OPENCREDS_DB";

    /// <summary>Vault's <c>Databases</c> entry (and <c>ConnectionStrings:</c> name) both tools open when nothing overrides it.</summary>
    public const string DatabaseName = "OpenCredentials";

    [Setting("Database", Group = "Storage", Order = 1, NotSecret = true,
        Help = "Optional SQL Server connection string override. Blank opens Vault's Databases entry OpenCredentials (mindattic-01); OPENCREDS_DB or the CLI's --connection still override it.")]
    public string DatabaseConnection { get; set; } = "";

    [Setting("Notice channel", Group = "Disclosure notices", Order = 1,
        Help = "Kept for compatibility. Disclosure is always a private advisory first, falling back to a public issue when the repo has private reporting off; each notice is recorded under the channel actually used.")]
    [SettingChoices("github_issue", "github_advisory")]
    public string NoticeChannel { get; set; } = NoticeConfig.Default.Channel;

    [Setting("Notice title", Group = "Disclosure notices", Order = 2,
        Help = "Tokens: {provider} {exposure_type} {repo} {file_path} {file_html_url} {key_sha_short} {key_prefix} {detected_at} {author_at}.")]
    public string NoticeTitle { get; set; } = NoticeConfig.Default.Title;

    [Setting("Notice body", Group = "Disclosure notices", Order = 3, Help = "Markdown; same tokens as the title.")]
    [Multiline]
    public string NoticeBody { get; set; } = NoticeConfig.Default.Body;

    /// <summary>The notice template the dashboard sends.</summary>
    public NoticeConfig ToNotice() => new(NoticeChannel, NoticeTitle, NoticeBody);

    /// <summary>
    /// The settings: deployed App Configuration values when present; otherwise the Vault file, importing today's
    /// <c>OpenCredentials:Notice*</c> once. A connection string is never imported: it can carry a password, and this
    /// file is plain text; <see cref="ResolveConnection"/> reads <c>OPENCREDS_DB</c> and Vault's entry at run time.
    /// </summary>
    public static OpenCredentialsSettings Load(IConfiguration? configuration = null, ISettingsStore<OpenCredentialsSettings>? store = null,
        Func<string, string?>? getEnv = null)
    {
        var deployed = configuration?.GetSection(SettingsManifest.PrefixFor(AppId));
        if (deployed is not null && deployed.Exists())
            return deployed.Get<OpenCredentialsSettings>() ?? new OpenCredentialsSettings();

        store ??= JsonSettingsStore<OpenCredentialsSettings>.ForSettingsApp();
        if (!store.Exists())
        {
            var imported = new OpenCredentialsSettings();
            var legacy = configuration?.GetSection(AppId);
            if (legacy?["NoticeChannel"] is { Length: > 0 } channel) imported.NoticeChannel = channel;
            if (legacy?["NoticeTitle"] is { Length: > 0 } title) imported.NoticeTitle = title;
            if (legacy?["NoticeBody"] is { Length: > 0 } body) imported.NoticeBody = body;
            store.Save(imported);
        }
        return store.LoadOrSeed();
    }

    /// <summary>
    /// The connection both tools open: <c>OPENCREDS_DB</c> when set; else this setting when it names one (a value the
    /// old code seeded, LocalDB or the decommissioned Azure server, counts as blank); else Vault's <c>Databases</c>
    /// entry <see cref="DatabaseName"/> (mindattic-01, password from its sealed passwordFile); else
    /// <c>ConnectionStrings:OpenCredentials</c> from <paramref name="configuration"/> (a deployed host's environment).
    /// </summary>
    /// <param name="registry">Vault's Databases bucket; null reads this Windows user's.</param>
    /// <exception cref="InvalidOperationException">Nothing names a database, or the Vault entry's password can't be
    /// read: one line naming the entry, never a secret.</exception>
    public static string ResolveConnection(OpenCredentialsSettings settings, Func<string, string?>? getEnv = null,
        DatabaseRegistry? registry = null, IConfiguration? configuration = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if ((getEnv ?? Environment.GetEnvironmentVariable)(ConnectionEnvVar) is { Length: > 0 } env) return env;
        if (!IsBlankOrRetired(settings.DatabaseConnection)) return settings.DatabaseConnection.Trim();

        registry ??= new DatabaseRegistry(VaultPaths.RoamingBucket(DatabaseRegistry.Bucket));
        if (registry.Get(DatabaseName) is { } entry)
        {
            var cs = registry.ConnectionString(DatabaseName, entry, AppId);
            if (registry.Warnings.Count > 0) throw new InvalidOperationException(registry.Warnings[0]);
            return cs;
        }
        if (configuration?.GetConnectionString(DatabaseName) is { Length: > 0 } configured) return configured;

        throw new InvalidOperationException(
            $"No OpenCredentials database: add the Databases entry '{DatabaseName}' in MindAttic Vault " +
            $"({registry.Directory}), or set {ConnectionEnvVar} or --connection.");
    }

    /// <summary>True for a blank setting, or one the old code seeded (LocalDB, the decommissioned Azure SQL server).</summary>
    internal static bool IsBlankOrRetired(string? connection) =>
        string.IsNullOrWhiteSpace(connection)
        || connection.Contains("(localdb)", StringComparison.OrdinalIgnoreCase)
        || connection.Contains("sql-mindattic-f65744", StringComparison.OrdinalIgnoreCase);
}
