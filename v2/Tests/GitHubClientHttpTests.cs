using System.Net;
using System.Text.Json;
using NUnit.Framework;

namespace OpenCredentials.Tests;

/// <summary>
/// GitHubClient's HTTP handling, driven through its internal
/// HttpMessageHandler seam: no request ever leaves the process. No test
/// answers a search/fetch path with 403 or 429, since HandleRateLimitAsync
/// would sleep up to 60s.
/// </summary>
[TestFixture]
public sealed class GitHubClientHttpTests
{
    /// <summary>
    /// Answers each request from a routing function and records it, for the
    /// cases FakeGitHub's fixed routes don't cover (a repo GET that resolves,
    /// search pages that never run dry).
    /// </summary>
    private sealed class RoutedHandler(Func<HttpRequestMessage, HttpResponseMessage> route)
        : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(route(request));
        }

        public GitHubClient Client() => new("fake-token", this);
    }

    private static HttpResponseMessage Contents(string base64, string sha = "sha-1") =>
        FakeGitHub.Json(HttpStatusCode.OK,
            JsonSerializer.Serialize(new { encoding = "base64", content = base64, sha }));

    private static CodeSearchItem Item(string repo, string path) => new()
    {
        Path = path,
        Url = $"https://api.github.com/repos/{repo}/contents/{path}",
        Repository = new RepoInfo { FullName = repo },
    };

    private static string SearchPage(int items) =>
        "{\"items\":[" + string.Join(",", Enumerable.Range(0, items).Select(i =>
            JsonSerializer.Serialize(new { path = $"f{i}.txt", url = $"https://api.github.com/repos/o/r/contents/f{i}.txt" })))
        + "]}";

    // ---- RefetchAsync ----

    [Test]
    public async Task Refetch_FileGone_WhenFile404sButRepoResolves()
    {
        var handler = new RoutedHandler(req => req.RequestUri!.AbsolutePath == "/repos/o/r"
            ? FakeGitHub.Json(HttpStatusCode.OK, """{"full_name":"o/r"}""")
            : FakeGitHub.Status(HttpStatusCode.NotFound));
        using var client = handler.Client();

        var result = await client.RefetchAsync("o/r", "src/a.txt");

        Assert.That(result.Status, Is.EqualTo(RefetchStatus.FileGone));
        Assert.That(handler.Requests.Select(u => u.AbsolutePath),
            Is.EqualTo(new[] { "/repos/o/r/contents/src/a.txt", "/repos/o/r" }));
    }

    [Test]
    public async Task Refetch_RepoGone_WhenFileAndRepoBoth404()
    {
        var github = new FakeGitHub(); // every unmapped GET is a 404
        using var client = github.Client();

        var result = await client.RefetchAsync("o/r", "src/a.txt");

        Assert.That(result.Status, Is.EqualTo(RefetchStatus.RepoGone));
        Assert.That(github.Calls.Select(c => c.Path),
            Is.EqualTo(new[] { "/repos/o/r/contents/src/a.txt", "/repos/o/r" }));
    }

    [Test]
    public async Task Refetch_RepoGone_On451()
    {
        var github = new FakeGitHub().FileResponds("o/r", "src/a.txt",
            () => FakeGitHub.Status((HttpStatusCode)451));
        using var client = github.Client();

        var result = await client.RefetchAsync("o/r", "src/a.txt");

        Assert.That(result.Status, Is.EqualTo(RefetchStatus.RepoGone));
        Assert.That(github.Calls, Has.Count.EqualTo(1), "a 451 needs no repo lookup");
    }

    [TestCase(HttpStatusCode.InternalServerError)]
    [TestCase(HttpStatusCode.BadGateway)]
    [TestCase(HttpStatusCode.Gone)]
    [TestCase(HttpStatusCode.BadRequest)]
    public async Task Refetch_FetchFailed_OnOtherErrors(HttpStatusCode code)
    {
        var github = new FakeGitHub().FileResponds("o/r", "src/a.txt", () => FakeGitHub.Status(code));
        using var client = github.Client();

        var result = await client.RefetchAsync("o/r", "src/a.txt");

        Assert.That(result.Status, Is.EqualTo(RefetchStatus.FetchFailed));
        Assert.That(result.Content, Is.Empty);
        Assert.That(github.Calls, Has.Count.EqualTo(1));
    }

    [Test]
    public async Task Refetch_EscapesEachPathSegment_KeepingSlashes()
    {
        var handler = new RoutedHandler(_ => Contents(Convert.ToBase64String("x"u8.ToArray())));
        using var client = handler.Client();

        var result = await client.RefetchAsync("o/r", "dir with space/sub#dir/a?b%c.txt");

        Assert.That(result.Status, Is.EqualTo(RefetchStatus.Present));
        Assert.That(handler.Requests.Single().AbsolutePath,
            Is.EqualTo("/repos/o/r/contents/dir%20with%20space/sub%23dir/a%3Fb%25c.txt"));
        Assert.That(handler.Requests.Single().Query, Is.Empty,
            "'?' in a path segment must not start a query string");
    }

    // ---- FetchFileAsync ----

    [Test]
    public async Task FetchFile_DecodesBase64SplitAcrossNewlines()
    {
        const string text = "line one\nline two: the quick brown fox jumps over the lazy dog";
        var b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(text));
        var split = string.Join("\n", b64.Chunk(12).Select(c => new string(c))) + "\n";
        split = split.Insert(25,"\r"); // a CRLF break too
        var github = new FakeGitHub().FileResponds("o/r", "a.txt", () => Contents(split, "sha-9"));
        using var client = github.Client();

        var result = await client.FetchFileAsync(Item("o/r", "a.txt"));

        Assert.That(result.Ok, Is.True);
        Assert.That(result.Unavailable, Is.False);
        Assert.That(result.Content, Is.EqualTo(text));
        Assert.That(result.CommitSha, Is.EqualTo("sha-9"));
    }

    [Test]
    public async Task FetchFile_UndecodableBase64_IsEmptyContentButOk()
    {
        var github = new FakeGitHub().FileResponds("o/r", "a.txt", () => Contents("!!!not*base64!!!"));
        using var client = github.Client();

        var result = await client.FetchFileAsync(Item("o/r", "a.txt"));

        Assert.That(result.Ok, Is.True);
        Assert.That(result.Content, Is.Empty);
        Assert.That(result.CommitSha, Is.EqualTo("sha-1"));
    }

    [TestCase(HttpStatusCode.InternalServerError, false)]
    [TestCase(HttpStatusCode.BadGateway, false)]
    [TestCase(HttpStatusCode.NotFound, true)]
    [TestCase(HttpStatusCode.Gone, true)]
    [TestCase((HttpStatusCode)451, true)]
    public async Task FetchFile_NotOk_OnNonSuccess(HttpStatusCode code, bool unavailable)
    {
        var github = new FakeGitHub().FileResponds("o/r", "a.txt", () => FakeGitHub.Status(code));
        using var client = github.Client();

        var result = await client.FetchFileAsync(Item("o/r", "a.txt"));

        Assert.That(result.Ok, Is.False);
        Assert.That(result.Unavailable, Is.EqualTo(unavailable));
        Assert.That(result.Content, Is.Empty);
    }

    // ---- SearchCodeAsync ----

    private static async Task<List<CodeSearchItem>> Drain(IAsyncEnumerable<CodeSearchItem> items)
    {
        var all = new List<CodeSearchItem>();
        await foreach (var item in items) all.Add(item);
        return all;
    }

    private static string PageOf(Uri uri) =>
        System.Web.HttpUtility.ParseQueryString(uri.Query)["page"]!;

    [Test]
    public async Task Search_StopsOn422()
    {
        var handler = new RoutedHandler(req => PageOf(req.RequestUri!) == "1"
            ? FakeGitHub.Json(HttpStatusCode.OK, SearchPage(2))
            : FakeGitHub.Status(HttpStatusCode.UnprocessableEntity));
        using var client = handler.Client();

        var items = await Drain(client.SearchCodeAsync("needle", maxPages: 5));

        Assert.That(items, Has.Count.EqualTo(2));
        Assert.That(handler.Requests.Select(PageOf), Is.EqualTo(new[] { "1", "2" }));
    }

    [Test]
    public async Task Search_StopsOnEmptyPage()
    {
        var handler = new RoutedHandler(_ => FakeGitHub.Json(HttpStatusCode.OK, SearchPage(0)));
        using var client = handler.Client();

        var items = await Drain(client.SearchCodeAsync("needle", maxPages: 5));

        Assert.That(items, Is.Empty);
        Assert.That(handler.Requests, Has.Count.EqualTo(1));
    }

    [Test]
    public async Task Search_RespectsMaxPages()
    {
        var handler = new RoutedHandler(_ => FakeGitHub.Json(HttpStatusCode.OK, SearchPage(1)));
        using var client = handler.Client();

        var items = await Drain(client.SearchCodeAsync("needle", perPage: 1, maxPages: 2));

        Assert.That(items, Has.Count.EqualTo(2));
        Assert.That(handler.Requests.Select(PageOf), Is.EqualTo(new[] { "1", "2" }));
        Assert.That(System.Web.HttpUtility.ParseQueryString(handler.Requests[0].Query)["q"],
            Is.EqualTo("needle in:file"));
    }

    // ---- OpenIssueAsync ----

    [Test]
    public async Task OpenIssue_NotOk_WithStatusCodePrefixedError()
    {
        var github = new FakeGitHub
        {
            Issue = () => FakeGitHub.Json(HttpStatusCode.Gone, """{"message":"Issues are disabled"}"""),
        };
        using var client = github.Client();

        var result = await client.OpenIssueAsync("o/r", "title", "body");

        Assert.That(result.Ok, Is.False);
        Assert.That(result.Number, Is.Null);
        Assert.That(result.HtmlUrl, Is.Null);
        Assert.That(result.Error, Is.EqualTo("""410: {"message":"Issues are disabled"}"""));
    }

    // ---- TryOpenSecurityAdvisoryAsync ----

    [Test]
    public async Task Advisory_429_IsFailedResultNotNull()
    {
        var github = new FakeGitHub
        {
            Advisory = () => FakeGitHub.Json(HttpStatusCode.TooManyRequests, """{"message":"slow down"}"""),
        };
        using var client = github.Client();

        var result = await client.TryOpenSecurityAdvisoryAsync("o/r", "summary", "description");

        Assert.That(result, Is.Not.Null, "a 429 is transient, not 'use the issue fallback'");
        Assert.That(result!.Ok, Is.False);
        Assert.That(result.Error, Does.StartWith("429: "));
        Assert.That(github.IssueCalls, Is.Empty);
    }

    [Test]
    public async Task Advisory_SendsSeverityMedium()
    {
        var github = new FakeGitHub();
        using var client = github.Client();

        var result = await client.TryOpenSecurityAdvisoryAsync("o/r", "the summary", "the description");

        Assert.That(result, Is.Not.Null);
        Assert.That(result!.Ok, Is.True);
        var call = github.AdvisoryCalls.Single();
        Assert.That(call.Method, Is.EqualTo(HttpMethod.Post));
        Assert.That(call.Path, Is.EqualTo("/repos/o/r/security-advisories/reports"));
        using var doc = JsonDocument.Parse(call.Body);
        Assert.That(doc.RootElement.GetProperty("severity").GetString(), Is.EqualTo("medium"));
        Assert.That(doc.RootElement.GetProperty("summary").GetString(), Is.EqualTo("the summary"));
        Assert.That(doc.RootElement.GetProperty("description").GetString(), Is.EqualTo("the description"));
    }
}
