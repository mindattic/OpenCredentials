using System.Net;
using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;

namespace OpenCredentials.Tests;

/// <summary>
/// Selection logic of the Scraper's notify pass (SendPendingNoticesAsync) and
/// remediation recheck (RecheckRemediationsAsync) against a FakeGitHub: which
/// findings are picked, in what order, under which caps, and what status a
/// recheck records. No test touches the real GitHub or notifies anyone.
/// </summary>
public class ScraperNotifyRecheckTests
{
    private static readonly DateTime T0 = new(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static readonly string KeyA = "sk-proj-" + new string('A', 44);
    private static readonly string KeyB = "sk-proj-" + new string('B', 44);

    private static string Sha(string key) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();

    /// <summary>A finding whose stored hash is the SHA-256 of <paramref name="key"/>.</summary>
    private static Finding FindingFor(string key, string path, string provider = "openai") =>
        TestData.Finding(path: path) with { KeySha256 = Sha(key), Provider = provider };

    private static void Check(Db db, Finding f, string status, DateTime at) =>
        db.InsertRemediationCheck(new RemediationCheck(
            f.KeySha256, f.RepoFullName, f.FilePath, at.ToString("O"), status, null));

    private static void SentNotice(Db db, Finding f, string channel, string status = "sent") =>
        db.InsertNotice(new Notice(f.KeySha256, f.RepoFullName, f.FilePath, channel,
            1, "https://example.test/1", T0.ToString("O"), status, null));

    private static Scraper NewScraper(GitHubClient client, Db db, int maxRechecks = 10, int maxNotices = 10) =>
        new(client, db, new FileInfo(Path.GetTempFileName()),
            maxPerProvider: 0, maxRechecks, maxNotices, includePasswords: false)
        {
            NoticePacing = TimeSpan.Zero,
            RecheckPacing = TimeSpan.Zero,
        };

    private static string LatestStatus(Db db, Finding f) =>
        db.LatestRemediationChecks()[(f.KeySha256, f.RepoFullName, f.FilePath)].Status;

    private static List<string> FetchedPaths(FakeGitHub gh) =>
        gh.ContentCalls.Select(c => c.Path["/repos/octo/leaky/contents/".Length..]).ToList();

    // ------------------------------------------------------------------ notify

    [Test]
    public async Task Notify_skips_findings_with_a_sent_notice_on_either_channel()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb(autoInformOn: ExposureTypes.ApiKey);
        var viaAdvisory = FindingFor(KeyA, "advisory.js");
        var viaIssue = FindingFor(KeyA, "issue.js");
        var pending = FindingFor(KeyA, "pending.js");
        foreach (var f in new[] { viaAdvisory, viaIssue, pending }) db.UpsertFinding(f);
        SentNotice(db, viaAdvisory, NoticeService.AdvisoryChannel);
        SentNotice(db, viaIssue, "github_issue");

        await NewScraper(gh.Client(), db).RunNotifyPassAsync(CancellationToken.None);

        Assert.That(gh.AdvisoryCalls, Has.Exactly(1).Items);
        Assert.That(gh.IssueCalls, Is.Empty);
        Assert.That(db.AllNotices().Select(n => n.FilePath),
            Is.EquivalentTo(new[] { "advisory.js", "issue.js", "pending.js" }));
        Assert.That(db.GetNotice(pending.KeySha256, pending.RepoFullName, "pending.js",
            NoticeService.AdvisoryChannel), Is.Not.Null);
    }

    [Test]
    public async Task Notify_does_not_treat_a_failed_notice_as_sent()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb(autoInformOn: ExposureTypes.ApiKey);
        var f = FindingFor(KeyA, "retry.js");
        db.UpsertFinding(f);
        SentNotice(db, f, NoticeService.AdvisoryChannel, status: "failed");

        await NewScraper(gh.Client(), db).RunNotifyPassAsync(CancellationToken.None);

        Assert.That(gh.AdvisoryCalls, Has.Exactly(1).Items);
    }

    [Test]
    public async Task Notify_skips_findings_whose_latest_check_is_removed_repo_gone_or_file_gone()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb(autoInformOn: ExposureTypes.ApiKey);
        var byStatus = new[] { "removed", "repo_gone", "file_gone", "present", "fetch_failed", "blocked" }
            .ToDictionary(s => s, s => FindingFor(KeyA, $"{s}.js"));
        foreach (var (status, f) in byStatus)
        {
            db.UpsertFinding(f);
            Check(db, f, status, T0);
        }
        // never checked at all
        var unchecked_ = FindingFor(KeyA, "unchecked.js");
        db.UpsertFinding(unchecked_);

        await NewScraper(gh.Client(), db).RunNotifyPassAsync(CancellationToken.None);

        var notified = db.AllNotices().Select(n => n.FilePath).OrderBy(p => p).ToList();
        Assert.That(notified, Is.EqualTo(new[]
        {
            "blocked.js", "fetch_failed.js", "present.js", "unchecked.js",
        }));
    }

    [Test]
    public async Task Notify_uses_the_latest_check_not_an_older_one()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb(autoInformOn: ExposureTypes.ApiKey);
        var f = FindingFor(KeyA, "back.js");
        db.UpsertFinding(f);
        Check(db, f, "removed", T0);
        Check(db, f, "present", T0.AddDays(1));

        await NewScraper(gh.Client(), db).RunNotifyPassAsync(CancellationToken.None);

        Assert.That(gh.AdvisoryCalls, Has.Exactly(1).Items);
    }

    [Test]
    public async Task Notify_honors_the_maxNotices_cap()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb(autoInformOn: ExposureTypes.ApiKey);
        for (var i = 0; i < 5; i++) db.UpsertFinding(FindingFor(KeyA, $"f{i}.js"));

        await NewScraper(gh.Client(), db, maxNotices: 2).RunNotifyPassAsync(CancellationToken.None);

        Assert.That(gh.AdvisoryCalls, Has.Exactly(2).Items);
        Assert.That(db.AllNotices(), Has.Exactly(2).Items);
    }

    [Test]
    public async Task Notify_keeps_going_after_a_failed_send()
    {
        var issueCalls = 0;
        var gh = new FakeGitHub
        {
            // private reporting off, and the first public issue fails
            Advisory = () => FakeGitHub.Status(HttpStatusCode.NotFound),
            Issue = () => ++issueCalls == 1
                ? FakeGitHub.Status(HttpStatusCode.InternalServerError)
                : FakeGitHub.Json(HttpStatusCode.Created,
                    """{"number":7,"html_url":"https://github.com/o/r/issues/7"}"""),
        };
        var db = TestData.NewDb(autoInformOn: ExposureTypes.ApiKey);
        db.UpsertFinding(FindingFor(KeyA, "one.js"));
        db.UpsertFinding(FindingFor(KeyA, "two.js"));

        await NewScraper(gh.Client(), db).RunNotifyPassAsync(CancellationToken.None);

        Assert.That(gh.IssueCalls, Has.Exactly(2).Items, "the second finding was still tried");
        var notices = db.AllNotices();
        Assert.That(notices.Count(n => n.Status == "sent"), Is.EqualTo(1));
        Assert.That(notices.Count(n => n.Status == "failed"), Is.EqualTo(1));
    }

    // ----------------------------------------------------------------- recheck

    [Test]
    public async Task Recheck_maps_refetch_failures_to_repo_gone_file_gone_and_fetch_failed()
    {
        var gh = new FakeGitHub()
            .FileResponds("octo/leaky", "file.js", () => FakeGitHub.Status(HttpStatusCode.NotFound))
            .FileResponds("octo/leaky", "fail.js", () => FakeGitHub.Status(HttpStatusCode.InternalServerError));
        // repo.js lives in a repo GET /repos/{repo} 404s for; the other two see a live repo.
        var repoGone = FindingFor(KeyA, "repo.js") with
        {
            RepoFullName = "gone/repo",
        };
        gh.FileResponds("gone/repo", "repo.js", () => FakeGitHub.Status(HttpStatusCode.NotFound));
        var fileGone = FindingFor(KeyA, "file.js");
        var failed = FindingFor(KeyA, "fail.js");
        var db = TestData.NewDb();
        foreach (var f in new[] { repoGone, fileGone, failed }) db.UpsertFinding(f);

        var client = new GitHubClient("fake-token", new RepoExistsExcept(gh, "/repos/gone/repo"));
        await NewScraper(client, db).RunRecheckPassAsync(CancellationToken.None);

        Assert.That(LatestStatus(db, repoGone), Is.EqualTo("repo_gone"));
        Assert.That(LatestStatus(db, fileGone), Is.EqualTo("file_gone"));
        Assert.That(LatestStatus(db, failed), Is.EqualTo("fetch_failed"));
    }

    /// <summary>
    /// Wraps a FakeGitHub so GET /repos/{repo} answers 200 (FakeGitHub 404s it)
    /// except for one repo, so a 404 on a file reads as file_gone, and as
    /// repo_gone only in the missing repo.
    /// </summary>
    private sealed class RepoExistsExcept(FakeGitHub inner, string missing) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Get && path.StartsWith("/repos/")
                && !path.Contains("/contents/") && path != missing)
                return Task.FromResult(FakeGitHub.Json(HttpStatusCode.OK, "{}"));
            return base.SendAsync(request, ct);
        }
    }

    [Test]
    public async Task Recheck_records_present_when_the_stored_key_still_hashes_out_of_the_file()
    {
        var gh = new FakeGitHub().File("octo/leaky", "kept.js", $"k = \"{KeyA}\"", sha: "c1");
        var db = TestData.NewDb();
        var f = FindingFor(KeyA, "kept.js");
        db.UpsertFinding(f);

        await NewScraper(gh.Client(), db).RunRecheckPassAsync(CancellationToken.None);

        Assert.That(LatestStatus(db, f), Is.EqualTo("present"));
        Assert.That(db.LatestRemediationChecks()[(f.KeySha256, f.RepoFullName, f.FilePath)].CommitSha,
            Is.EqualTo("c1"));
    }

    [Test]
    public async Task Recheck_records_removed_when_no_match_hashes_to_the_stored_key()
    {
        var gh = new FakeGitHub()
            .File("octo/leaky", "rotated.js", $"k = \"{KeyB}\"")   // a different key now
            .File("octo/leaky", "scrubbed.js", "nothing secret here");
        var db = TestData.NewDb();
        var rotated = FindingFor(KeyA, "rotated.js");
        var scrubbed = FindingFor(KeyA, "scrubbed.js");
        db.UpsertFinding(rotated);
        db.UpsertFinding(scrubbed);

        await NewScraper(gh.Client(), db).RunRecheckPassAsync(CancellationToken.None);

        Assert.That(LatestStatus(db, rotated), Is.EqualTo("removed"));
        Assert.That(LatestStatus(db, scrubbed), Is.EqualTo("removed"));
    }

    [Test]
    public async Task Recheck_skips_findings_whose_latest_status_is_removed_repo_gone_or_blocked()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb();
        foreach (var status in new[] { "removed", "repo_gone", "blocked", "present" })
        {
            var f = FindingFor(KeyA, $"{status}.js");
            db.UpsertFinding(f);
            Check(db, f, status, T0);
            gh.File("octo/leaky", $"{status}.js", $"k = \"{KeyA}\"");
        }

        await NewScraper(gh.Client(), db).RunRecheckPassAsync(CancellationToken.None);

        Assert.That(FetchedPaths(gh), Is.EqualTo(new[] { "present.js" }));
    }

    /// <summary>
    /// Pins an asymmetry: the notify pass treats file_gone as terminal and sends
    /// nothing, but the recheck pass keeps re-fetching a file_gone finding (the
    /// file may come back, or the status may turn out to be a blip).
    /// </summary>
    [Test]
    public async Task Recheck_still_rechecks_file_gone_while_notify_treats_it_as_terminal()
    {
        var gh = new FakeGitHub().File("octo/leaky", "file_gone.js", $"k = \"{KeyA}\"");
        var db = TestData.NewDb(autoInformOn: ExposureTypes.ApiKey);
        var f = FindingFor(KeyA, "file_gone.js");
        db.UpsertFinding(f);
        Check(db, f, "file_gone", T0);

        var scraper = NewScraper(gh.Client(), db);
        await scraper.RunNotifyPassAsync(CancellationToken.None);
        Assert.That(gh.Calls, Is.Empty, "notify sends nothing for file_gone");

        await scraper.RunRecheckPassAsync(CancellationToken.None);

        Assert.That(FetchedPaths(gh), Is.EqualTo(new[] { "file_gone.js" }));
        Assert.That(LatestStatus(db, f), Is.EqualTo("present"));
    }

    [Test]
    public async Task Recheck_orders_never_checked_first_then_oldest_checked()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb();
        var newer = FindingFor(KeyA, "newer.js");
        var older = FindingFor(KeyA, "older.js");
        var never = FindingFor(KeyA, "never.js");
        foreach (var f in new[] { newer, older, never })
        {
            db.UpsertFinding(f);
            gh.File("octo/leaky", f.FilePath, $"k = \"{KeyA}\"");
        }
        Check(db, newer, "present", T0.AddDays(5));
        Check(db, older, "present", T0.AddDays(1));

        await NewScraper(gh.Client(), db).RunRecheckPassAsync(CancellationToken.None);

        Assert.That(FetchedPaths(gh), Is.EqualTo(new[] { "never.js", "older.js", "newer.js" }));
    }

    [Test]
    public async Task Recheck_honors_the_maxRechecks_cap_taking_the_stalest_first()
    {
        var gh = new FakeGitHub();
        var db = TestData.NewDb();
        for (var i = 0; i < 4; i++)
        {
            var f = FindingFor(KeyA, $"f{i}.js");
            db.UpsertFinding(f);
            gh.File("octo/leaky", f.FilePath, $"k = \"{KeyA}\"");
            Check(db, f, "present", T0.AddDays(10 - i)); // f3 is the stalest
        }

        await NewScraper(gh.Client(), db, maxRechecks: 2).RunRecheckPassAsync(CancellationToken.None);

        Assert.That(FetchedPaths(gh), Is.EqualTo(new[] { "f3.js", "f2.js" }));
    }

    [Test]
    public async Task Recheck_skips_findings_whose_provider_has_no_active_pattern()
    {
        var gh = new FakeGitHub().File("octo/leaky", "mystery.js", $"k = \"{KeyA}\"");
        var db = TestData.NewDb();
        var f = FindingFor(KeyA, "mystery.js", provider: "no-such-provider");
        db.UpsertFinding(f);

        await NewScraper(gh.Client(), db).RunRecheckPassAsync(CancellationToken.None);

        Assert.That(gh.ContentCalls, Is.Empty);
        Assert.That(db.AllRemediationChecks(), Is.Empty);
    }
}
