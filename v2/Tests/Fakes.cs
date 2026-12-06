using System.Net;
using System.Text;
using Microsoft.EntityFrameworkCore;

namespace OpenCredentials.Tests;

/// <summary>
/// Fake GitHub API: an HttpMessageHandler that records every request and
/// answers from canned responses. Nothing ever leaves the process.
/// </summary>
public sealed class FakeGitHub : HttpMessageHandler
{
    public sealed record Call(HttpMethod Method, string Path, string Body, string Query = "");

    public List<Call> Calls { get; } = [];

    /// <summary>Response for POST .../security-advisories/reports.</summary>
    public Func<HttpResponseMessage> Advisory { get; set; } =
        () => Json(HttpStatusCode.Created,
            """{"ghsa_id":"GHSA-test-0000-0001","html_url":"https://github.com/o/r/security/advisories/GHSA-test-0000-0001"}""");

    /// <summary>Response for POST .../issues.</summary>
    public Func<HttpResponseMessage> Issue { get; set; } =
        () => Json(HttpStatusCode.Created,
            """{"number":7,"html_url":"https://github.com/o/r/issues/7"}""");

    public IEnumerable<Call> AdvisoryCalls =>
        Calls.Where(c => c.Path.EndsWith("/security-advisories/reports"));
    public IEnumerable<Call> IssueCalls =>
        Calls.Where(c => c.Path.EndsWith("/issues"));

    private readonly Dictionary<string, List<(string Repo, string Path)>> _search = [];
    private readonly Dictionary<string, Func<HttpResponseMessage>> _contents = [];

    /// <summary>Every GET /search/code the client made.</summary>
    public IEnumerable<Call> SearchCalls => Calls.Where(c => c.Path == "/search/code");

    /// <summary>The needle (query minus " in:file") of each search call, in order.</summary>
    public List<string> SearchedNeedles => SearchCalls
        .Select(c => System.Web.HttpUtility.ParseQueryString(c.Query)["q"]!)
        .Select(q => q.EndsWith(" in:file") ? q[..^" in:file".Length] : q)
        .ToList();

    /// <summary>GETs of a file's contents URL.</summary>
    public IEnumerable<Call> ContentCalls =>
        Calls.Where(c => c.Path.Contains("/contents/"));

    /// <summary>Code-search hits for a needle (first page only; later pages are empty).</summary>
    public FakeGitHub Hits(string needle, params (string Repo, string Path)[] files)
    {
        _search[needle] = [.. files];
        return this;
    }

    /// <summary>A file the Contents API serves (base64 body and blob sha).</summary>
    public FakeGitHub File(string repo, string path, string content, string sha = "sha-1") =>
        FileResponds(repo, path, () => Json(HttpStatusCode.OK,
            System.Text.Json.JsonSerializer.Serialize(new
            {
                encoding = "base64",
                content = Convert.ToBase64String(Encoding.UTF8.GetBytes(content)),
                sha,
            })));

    /// <summary>Custom response (or a thrown exception) for a file's Contents request.</summary>
    public FakeGitHub FileResponds(string repo, string path, Func<HttpResponseMessage> respond)
    {
        _contents[ContentsPath(repo, path)] = respond;
        return this;
    }

    private static string ContentsPath(string repo, string path) => $"/repos/{repo}/contents/{path}";

    private static string SearchItemJson(string repo, string path) =>
        System.Text.Json.JsonSerializer.Serialize(new
        {
            path,
            html_url = $"https://github.com/{repo}/blob/main/{path}",
            url = $"https://api.github.com{ContentsPath(repo, path)}",
            repository = new
            {
                full_name = repo,
                url = $"https://api.github.com/repos/{repo}",
                html_url = $"https://github.com/{repo}",
                default_branch = "main",
                owner = new { login = repo.Split('/')[0] },
            },
        });

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken ct)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
        var path = request.RequestUri!.AbsolutePath;
        var query = request.RequestUri.Query;
        Calls.Add(new Call(request.Method, path, body, query));

        if (request.Method == HttpMethod.Get && path == "/search/code")
        {
            var q = System.Web.HttpUtility.ParseQueryString(query);
            var needle = q["q"]!;
            needle = needle.EndsWith(" in:file") ? needle[..^" in:file".Length] : needle;
            var items = q["page"] == "1" && _search.TryGetValue(needle, out var hits)
                ? hits : [];
            return Json(HttpStatusCode.OK,
                "{\"items\":[" + string.Join(",", items.Select(h => SearchItemJson(h.Repo, h.Path))) + "]}");
        }
        if (request.Method == HttpMethod.Get && _contents.TryGetValue(path, out var respond))
            return respond();

        if (request.Method == HttpMethod.Post && path.EndsWith("/security-advisories/reports"))
            return Advisory();
        if (request.Method == HttpMethod.Post && path.EndsWith("/issues"))
            return Issue();
        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    public static HttpResponseMessage Json(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static HttpResponseMessage Status(HttpStatusCode code) =>
        Json(code, """{"message":"fake"}""");

    public GitHubClient Client() => new("fake-token", this);
}

/// <summary>In-memory EF factory: each instance is an isolated database.</summary>
public sealed class InMemoryFactory : IDbContextFactory<OpenCredentialsContext>
{
    private readonly DbContextOptions<OpenCredentialsContext> _opts =
        new DbContextOptionsBuilder<OpenCredentialsContext>()
            .UseInMemoryDatabase("oc-" + Guid.NewGuid())
            .Options;

    public OpenCredentialsContext CreateDbContext() => new(_opts);
}

public static class TestData
{
    /// <summary>
    /// A Db over a fresh in-memory store, seeded like the real one
    /// (every exposure type, auto_inform off; one ScannerControl row).
    /// </summary>
    public static Db NewDb(params string[] autoInformOn) => NewDb(out _, autoInformOn);

    /// <summary>As <see cref="NewDb(string[])"/>, also handing back the factory so a test can read rows Db has no getter for.</summary>
    public static Db NewDb(out InMemoryFactory factory, params string[] autoInformOn)
    {
        factory = new InMemoryFactory();
        using (var ctx = factory.CreateDbContext())
        {
            foreach (var (name, description) in ExposureTypes.All)
            {
                ctx.ExposureTypes.Add(new ExposureTypeEntity
                {
                    Name = name,
                    Description = description,
                    AutoInform = autoInformOn.Contains(name),
                });
            }
            ctx.ScannerControls.Add(new ScannerControlEntity
            {
                Id = 1,
                RequestedState = "running",
                RequestedAtUtc = DateTime.UtcNow,
            });
            ctx.SaveChanges();
        }
        return new Db(factory);
    }

    /// <summary>Synthetic finding — fingerprint only, no real credential anywhere.</summary>
    public static Finding Finding(string repo = "octo/leaky", string path = "src/config.js") => new(
        Provider: "openai",
        ExposureType: "ApiKey",
        ModelHint: null,
        RepoFullName: repo,
        RepoUrl: $"https://api.github.com/repos/{repo}",
        RepoHtmlUrl: $"https://github.com/{repo}",
        AuthorLogin: "octocat",
        FilePath: path,
        FileHtmlUrl: $"https://github.com/{repo}/blob/main/{path}",
        CommitSha: "abc123",
        DefaultBranch: "main",
        KeySha256: new string('a', 64),
        KeyPrefix: "sk-proj-",
        KeyLength: 51);
}
