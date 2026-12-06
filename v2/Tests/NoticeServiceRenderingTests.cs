using System.Net;
using System.Text.Json;
using NUnit.Framework;

namespace OpenCredentials.Tests;

/// <summary>
/// NoticeService template rendering and the public-issue path. The disclosure
/// text is public-facing, so every token must be replaced, the right person
/// addressed, and nothing but the fingerprint and prefix ever included.
/// </summary>
public class NoticeServiceRenderingTests
{
    private const string AllTokens =
        "{provider}|{exposure_type}|{repo}|{author_at}|{author_login}|{file_path}|" +
        "{file_html_url}|{key_sha_short}|{key_prefix}|{detected_at}";

    private static NoticeConfig Tokens(string channel = "github_issue") =>
        new(channel, "T:" + AllTokens, "B:" + AllTokens);

    private static Finding Seen(Finding f, string? firstSeen = "2026-01-02T03:04:05Z") =>
        f with { FirstSeenUtc = firstSeen };

    private static JsonElement Sent(FakeGitHub.Call call) =>
        JsonDocument.Parse(call.Body).RootElement;

    private static string Expected(Finding f, string authorAt, string authorLogin, string detected, string sha) =>
        $"{f.Provider}|{f.ExposureType}|{f.RepoFullName}|{authorAt}|{authorLogin}|{f.FilePath}|" +
        $"{f.FileHtmlUrl}|{sha}|{f.KeyPrefix}|{detected}";

    [Test]
    public async Task Issue_title_and_body_replace_every_token()
    {
        var gh = new FakeGitHub();
        var f = Seen(TestData.Finding());
        var svc = new NoticeService(TestData.NewDb(), gh.Client(), Tokens());

        await svc.SendAsync(f);

        var sent = Sent(gh.IssueCalls.Single());
        var expected = Expected(f, "@octocat", "octocat", "2026-01-02T03:04:05Z", new string('a', 16));
        Assert.That(sent.GetProperty("title").GetString(), Is.EqualTo("T:" + expected));
        Assert.That(sent.GetProperty("body").GetString(), Is.EqualTo("B:" + expected));
        Assert.That(sent.GetProperty("title").GetString(), Does.Not.Contain("{"));
        Assert.That(sent.GetProperty("body").GetString(), Does.Not.Contain("{"));
    }

    [Test]
    public async Task Advisory_summary_and_description_replace_every_token()
    {
        var gh = new FakeGitHub();
        var f = Seen(TestData.Finding());
        var svc = new NoticeService(TestData.NewDb(), gh.Client(), Tokens());

        await svc.SendVulnerabilityReportAsync(f);

        var sent = Sent(gh.AdvisoryCalls.Single());
        var expected = Expected(f, "@octocat", "octocat", "2026-01-02T03:04:05Z", new string('a', 16));
        Assert.That(sent.GetProperty("summary").GetString(), Is.EqualTo("T:" + expected));
        Assert.That(sent.GetProperty("description").GetString(), Is.EqualTo("B:" + expected));
    }

    [Test]
    public async Task Default_template_addresses_the_author_and_leaves_no_token_behind()
    {
        var gh = new FakeGitHub();
        var f = Seen(TestData.Finding());
        var svc = new NoticeService(TestData.NewDb(), gh.Client());

        await svc.SendAsync(f);

        var sent = Sent(gh.IssueCalls.Single());
        var title = sent.GetProperty("title").GetString()!;
        var body = sent.GetProperty("body").GetString()!;
        Assert.That(title, Does.Contain("ApiKey"));
        Assert.That(body, Does.StartWith("Hi @octocat,"));
        Assert.That(body, Does.Contain(f.FileHtmlUrl));
        Assert.That(body, Does.Contain("`" + new string('a', 16) + "`"));
        Assert.That(body, Does.Not.Contain(new string('a', 17)), "only the 16-char fingerprint may appear");
        Assert.That(title + body, Does.Not.Match(@"\{[a-z_]+\}"));
    }

    [TestCase(null)]
    [TestCase("")]
    public async Task Author_at_is_there_when_the_author_login_is_empty(string? login)
    {
        var gh = new FakeGitHub();
        var f = Seen(TestData.Finding() with { AuthorLogin = login });
        var svc = new NoticeService(TestData.NewDb(), gh.Client(),
            new NoticeConfig("github_issue", "t", "Hi {author_at} [{author_login}]"));

        await svc.SendAsync(f);

        Assert.That(Sent(gh.IssueCalls.Single()).GetProperty("body").GetString(),
            Is.EqualTo("Hi there []"));
    }

    [TestCase(64, 16)]
    [TestCase(16, 16)]
    [TestCase(10, 10)]
    [TestCase(0, 0)]
    public async Task Key_sha_short_is_the_first_16_chars_or_the_whole_shorter_value(int length, int expected)
    {
        var gh = new FakeGitHub();
        var sha = string.Concat(Enumerable.Range(0, length).Select(i => "0123456789abcdef"[i % 16]));
        var f = Seen(TestData.Finding() with { KeySha256 = sha });
        var svc = new NoticeService(TestData.NewDb(), gh.Client(),
            new NoticeConfig("github_issue", "t", "[{key_sha_short}]"));

        await svc.SendAsync(f);

        Assert.That(Sent(gh.IssueCalls.Single()).GetProperty("body").GetString(),
            Is.EqualTo("[" + sha[..expected] + "]"));
    }

    [Test]
    public async Task Detected_at_falls_back_to_unknown_without_a_first_seen_time()
    {
        var gh = new FakeGitHub();
        var f = Seen(TestData.Finding(), firstSeen: null);
        var svc = new NoticeService(TestData.NewDb(), gh.Client(),
            new NoticeConfig("github_issue", "t", "At {detected_at}"));

        await svc.SendAsync(f);

        Assert.That(Sent(gh.IssueCalls.Single()).GetProperty("body").GetString(),
            Is.EqualTo("At (unknown)"));
    }

    [Test]
    public async Task Custom_channel_in_the_config_does_not_change_the_recorded_issue_channel()
    {
        // The issue path always records and looks up NoticeService.IssueChannel
        // (see its doc comment), so a configured channel never mislabels a row
        // nor makes a sent issue invisible to the skip check.
        var gh = new FakeGitHub();
        var db = TestData.NewDb();
        var f = Seen(TestData.Finding());
        var svc = new NoticeService(db, gh.Client(), Tokens(channel: "github_advisory"));

        var first = await svc.SendAsync(f);
        var second = await svc.SendAsync(f);

        Assert.That(first.Skipped, Is.False);
        Assert.That(second.Skipped, Is.True);
        Assert.That(gh.IssueCalls, Has.Exactly(1).Items);
        var row = db.AllNotices().Single();
        Assert.That(row.Channel, Is.EqualTo(NoticeService.IssueChannel));
        Assert.That(db.GetNotice(f.KeySha256, f.RepoFullName, f.FilePath, NoticeService.AdvisoryChannel), Is.Null);
    }

    [Test]
    public async Task Failed_issue_is_recorded_with_the_error_and_a_retry_replaces_it()
    {
        var gh = new FakeGitHub { Issue = () => FakeGitHub.Status(HttpStatusCode.InternalServerError) };
        var db = TestData.NewDb();
        var f = Seen(TestData.Finding());
        var svc = new NoticeService(db, gh.Client());

        var failed = await svc.SendAsync(f);

        Assert.That(failed.Ok, Is.False);
        Assert.That(failed.Error, Does.StartWith("500"));
        var row = db.AllNotices().Single();
        Assert.That(row.Status, Is.EqualTo("failed"));
        Assert.That(row.Error, Is.EqualTo(failed.Error));
        Assert.That(row.IssueNumber, Is.Null);

        gh.Issue = new FakeGitHub().Issue;
        var retry = await svc.SendAsync(f);

        Assert.That(retry.Ok, Is.True);
        Assert.That(retry.Skipped, Is.False);
        Assert.That(gh.IssueCalls, Has.Exactly(2).Items);
        var replaced = db.AllNotices().Single();
        Assert.That(replaced.Status, Is.EqualTo("sent"));
        Assert.That(replaced.Error, Is.Null);
        Assert.That(replaced.IssueNumber, Is.EqualTo(7));
    }

    [Test]
    public async Task Network_error_opening_an_issue_is_recorded_as_a_failed_notice()
    {
        var gh = new FakeGitHub { Issue = () => throw new HttpRequestException("boom") };
        var db = TestData.NewDb();
        var f = Seen(TestData.Finding());
        var svc = new NoticeService(db, gh.Client());

        var result = await svc.SendAsync(f);

        Assert.That(result.Ok, Is.False);
        Assert.That(result.Error, Is.EqualTo("boom"));
        Assert.That(db.AllNotices().Single().Status, Is.EqualTo("failed"));
    }

    [Test]
    public async Task HttpRequestException_from_the_advisory_call_is_a_failed_advisory_and_never_a_public_issue()
    {
        var gh = new FakeGitHub { Advisory = () => throw new HttpRequestException("connection reset") };
        var db = TestData.NewDb();
        var f = Seen(TestData.Finding());
        var svc = new NoticeService(db, gh.Client());

        var result = await svc.SendVulnerabilityReportAsync(f);

        Assert.That(result.Ok, Is.False);
        Assert.That(result.Skipped, Is.False);
        Assert.That(result.Error, Is.EqualTo("connection reset"));
        Assert.That(gh.IssueCalls, Is.Empty);
        var row = db.AllNotices().Single();
        Assert.That(row.Channel, Is.EqualTo(NoticeService.AdvisoryChannel));
        Assert.That(row.Status, Is.EqualTo("failed"));
        Assert.That(row.Error, Is.EqualTo("connection reset"));
    }
}