using System.Net;
using NUnit.Framework;

namespace OpenCredentials.Tests;

/// <summary>
/// Scraper.RunAsync's scan pass against a FakeGitHub serving /search/code and
/// contents responses: needle grouping, the --provider filter, the claim /
/// release bookkeeping that decides which files are retried (a broken path
/// silently drops coverage), the per-needle fetch cap, the stored commit sha,
/// and the returned count of newly inserted findings.
/// </summary>
public class ScraperRunPassTests
{
    private const string Repo = "acme/widgets";
    private static readonly string KeyA = "sk-proj-" + new string('A', 44);
    private static readonly string KeyB = "sk-proj-" + new string('B', 44);

    private static readonly string[] OpenAi = ["openai"];

    private static Scraper NewScraper(FakeGitHub gh, Db db, int maxPerProvider = 100,
        bool includePasswords = false) =>
        new(gh.Client(), db,
            new FileInfo(Path.Combine(TestContext.CurrentContext.WorkDirectory,
                $"scan-{Guid.NewGuid():N}.json")),
            maxPerProvider, maxRechecks: 0, maxNotices: 0, includePasswords);

    private static HttpResponseMessage ServerError() => FakeGitHub.Status(HttpStatusCode.InternalServerError);

    [Test]
    public async Task Patterns_sharing_a_needle_are_searched_once_per_pass()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb();

        await NewScraper(gh, db, includePasswords: true).RunAsync(
            ["password-contextual", "password-shape-word-num", "password-shape-word-word-num"],
            CancellationToken.None);

        Assert.That(gh.SearchedNeedles, Is.EqualTo(new[] { "\"password\":" }));
    }

    [Test]
    public async Task Provider_filter_limits_the_patterns_searched()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb();

        await NewScraper(gh, db).RunAsync(["openai", "github-pat-classic"], CancellationToken.None);

        Assert.That(gh.SearchedNeedles, Is.EqualTo(new[] { "sk-proj-", "ghp_" }));
    }

    [Test]
    public async Task Without_a_filter_every_distinct_needle_is_searched_once()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb();

        await NewScraper(gh, db).RunAsync(null, CancellationToken.None);

        var expected = Patterns.All.Select(p => p.SearchNeedle).Distinct().ToList();
        Assert.That(gh.SearchedNeedles, Is.EqualTo(expected));
    }

    [Test]
    public async Task A_file_already_claimed_is_skipped_without_a_fetch()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "a.py"))
            .File(Repo, "a.py", $"k = \"{KeyA}\"");
        var db = TestData.NewDb();
        Assert.That(db.ClaimScan(Repo, "a.py"), Is.True);

        var added = await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        Assert.That(gh.ContentCalls, Is.Empty);
        Assert.That(added, Is.EqualTo(0));
        Assert.That(db.Stats().findings, Is.EqualTo(0));
    }

    [Test]
    public async Task A_failed_fetch_releases_the_claim_so_the_file_is_retried_next_pass()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "a.py"))
            .FileResponds(Repo, "a.py", ServerError);
        var db = TestData.NewDb();

        var first = await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        Assert.That(first, Is.EqualTo(0));
        Assert.That(db.IsScanned(Repo, "a.py"), Is.False, "claim released");

        gh.File(Repo, "a.py", $"k = \"{KeyA}\"");
        var second = await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        Assert.That(gh.ContentCalls.Count(), Is.EqualTo(2), "fetched again on the next pass");
        Assert.That(second, Is.EqualTo(1));
        Assert.That(db.IsScanned(Repo, "a.py"), Is.True);
    }

    [Test]
    public async Task An_HttpRequestException_releases_the_claim_so_the_file_is_retried_next_pass()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "a.py"))
            .FileResponds(Repo, "a.py", () => throw new HttpRequestException("connection reset"));
        var db = TestData.NewDb();

        var first = await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        Assert.That(first, Is.EqualTo(0));
        Assert.That(db.IsScanned(Repo, "a.py"), Is.False, "claim released");

        gh.File(Repo, "a.py", $"k = \"{KeyA}\"");
        var second = await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        Assert.That(second, Is.EqualTo(1));
        Assert.That(db.IsScanned(Repo, "a.py"), Is.True);
    }

    [Test]
    public async Task An_unavailable_file_keeps_its_claim_and_is_not_refetched()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "gone.py"))
            .FileResponds(Repo, "gone.py", () => FakeGitHub.Status(HttpStatusCode.NotFound));
        var db = TestData.NewDb();

        await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);
        await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        Assert.That(db.IsScanned(Repo, "gone.py"), Is.True);
        Assert.That(gh.ContentCalls.Count(), Is.EqualTo(1));
    }

    [Test]
    public async Task A_failed_fetch_does_not_count_toward_maxPerProvider()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "bad.py"), (Repo, "good.py"), (Repo, "later.py"))
            .FileResponds(Repo, "bad.py", ServerError)
            .File(Repo, "good.py", $"k = \"{KeyA}\"")
            .File(Repo, "later.py", $"k = \"{KeyB}\"");
        var db = TestData.NewDb();

        var added = await NewScraper(gh, db, maxPerProvider: 1).RunAsync(OpenAi, CancellationToken.None);

        // bad.py failed (not counted), good.py used the one slot, later.py was never claimed.
        Assert.That(gh.ContentCalls.Select(c => c.Path), Is.EqualTo(new[]
        {
            "/repos/acme/widgets/contents/bad.py", "/repos/acme/widgets/contents/good.py",
        }));
        Assert.That(added, Is.EqualTo(1));
        Assert.That(db.IsScanned(Repo, "bad.py"), Is.False);
        Assert.That(db.IsScanned(Repo, "good.py"), Is.True);
        Assert.That(db.IsScanned(Repo, "later.py"), Is.False);
    }

    [Test]
    public async Task maxPerProvider_caps_fetches_per_needle()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "1.py"), (Repo, "2.py"), (Repo, "3.py"))
            .Hits("ghp_", ("acme/other", "x.py"), ("acme/other", "y.py"), ("acme/other", "z.py"));
        foreach (var f in new[] { "1.py", "2.py", "3.py" }) gh.File(Repo, f, "nothing here");
        foreach (var f in new[] { "x.py", "y.py", "z.py" }) gh.File("acme/other", f, "nothing here");
        var db = TestData.NewDb();

        await NewScraper(gh, db, maxPerProvider: 2)
            .RunAsync(["openai", "github-pat-classic"], CancellationToken.None);

        Assert.That(gh.ContentCalls.Count(c => c.Path.Contains("/acme/widgets/")), Is.EqualTo(2));
        Assert.That(gh.ContentCalls.Count(c => c.Path.Contains("/acme/other/")), Is.EqualTo(2),
            "the cap is per needle, not per pass");
        Assert.That(db.IsScanned(Repo, "3.py"), Is.False);
        Assert.That(db.IsScanned("acme/other", "z.py"), Is.False);
    }

    [Test]
    public async Task A_scanned_file_stores_the_commit_sha()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "a.py"))
            .File(Repo, "a.py", $"k = \"{KeyA}\"", sha: "deadbeef1234");
        var db = TestData.NewDb(out var factory);

        await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        using var ctx = factory.CreateDbContext();
        var row = ctx.ScannedFiles.Single(s => s.RepoFullName == Repo && s.FilePath == "a.py");
        Assert.That(row.CommitSha, Is.EqualTo("deadbeef1234"));
        Assert.That(db.AllFindings().Single().CommitSha, Is.EqualTo("deadbeef1234"));
    }

    [Test]
    public async Task RunAsync_returns_the_count_of_newly_inserted_findings_only()
    {
        var gh = new FakeGitHub()
            .Hits("sk-proj-", (Repo, "a.py"))
            .File(Repo, "a.py", $"a = \"{KeyA}\"\nb = \"{KeyB}\"");
        var db = TestData.NewDb();

        var first = await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);
        Assert.That(first, Is.EqualTo(2));

        // Re-scan the same file: both findings already exist, so nothing is new.
        db.ReleaseScan(Repo, "a.py");
        var second = await NewScraper(gh, db).RunAsync(OpenAi, CancellationToken.None);

        Assert.That(second, Is.EqualTo(0));
        Assert.That(db.Stats().findings, Is.EqualTo(2));
    }
}
