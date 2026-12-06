using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using NUnit.Framework;

namespace OpenCredentials.Tests;

/// <summary>
/// Scraper.ScanContent and Scraper.Fingerprint (both private static): finding
/// identity (SHA-256 of the key), per-file dedup, the 200-char model-hint
/// window, metadata copy, and the non-retention promise (OC-LAW-1): no Finding
/// field ever holds the raw matched key.
/// </summary>
public class ScraperScanContentTests
{
    private const string Key = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private static readonly MethodInfo ScanMethod = typeof(Scraper).GetMethod(
        "ScanContent", BindingFlags.NonPublic | BindingFlags.Static)!;

    private static readonly MethodInfo FingerprintMethod = typeof(Scraper).GetMethod(
        "Fingerprint", BindingFlags.NonPublic | BindingFlags.Static)!;

    private static ProviderPattern Pattern(
        string provider = "openai", string exposure = ExposureTypes.ApiKey,
        string regex = @"sk-proj-[A-Za-z0-9\-_]{40,200}", params string[] hints) =>
        new(provider, exposure, new Regex(regex), "needle", hints);

    private static CodeSearchItem Item() => new()
    {
        Path = "src/config.py",
        HtmlUrl = "https://github.com/acme/widgets/blob/main/src/config.py",
        Repository = new RepoInfo
        {
            FullName = "acme/widgets",
            Url = "https://api.github.com/repos/acme/widgets",
            HtmlUrl = "https://github.com/acme/widgets",
            DefaultBranch = "trunk",
            Owner = new OwnerInfo { Login = "acme" },
        },
    };

    private static List<Finding> Scan(string content, params ProviderPattern[] patterns) =>
        (List<Finding>)ScanMethod.Invoke(null, new object[]
        {
            new FileContentResult(content, "abc123"), Item(), patterns,
        })!;

    private static (string sha, string prefix, int length) Fingerprint(string key, ProviderPattern p) =>
        ((string, string, int))FingerprintMethod.Invoke(null, new object[] { key, p })!;

    [Test]
    public void Fingerprint_sha256_is_lowercase_hex_of_the_utf8_key()
    {
        var key = "sk-proj-" + new string('é', 45);
        var (sha, _, _) = Fingerprint(key, Pattern());

        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();
        Assert.That(sha, Is.EqualTo(expected));
        Assert.That(sha, Has.Length.EqualTo(64));
        Assert.That(sha, Does.Match("^[0-9a-f]{64}$"));
    }

    [Test]
    public void Fingerprint_length_is_the_raw_key_length()
    {
        var (_, _, length) = Fingerprint(Key, Pattern());
        Assert.That(length, Is.EqualTo(Key.Length));
    }

    [TestCase("openai", ExposureTypes.ApiKey, "sk-proj-")]
    [TestCase("github-pat-classic", ExposureTypes.ApiKey, "ghp_")]
    [TestCase("postgres", ExposureTypes.ConnectionString, "postgres://")]
    [TestCase("password", ExposureTypes.PlainTextPassword, "")]
    [TestCase("unlisted-provider", ExposureTypes.ApiKey, "")]
    public void Fingerprint_prefix_is_short_and_never_the_secret_part(
        string provider, string exposure, string expectedPrefix)
    {
        var raw = exposure == ExposureTypes.ConnectionString
            ? "postgres://user:hunter2hunter2@db.example.com/app"
            : expectedPrefix + "SECRETPARTSECRETPARTSECRETPART";
        var (_, prefix, _) = Fingerprint(raw, Pattern(provider, exposure));

        Assert.That(prefix, Is.EqualTo(expectedPrefix));
        Assert.That(prefix.Length, Is.LessThanOrEqualTo(16));
        Assert.That(prefix, Does.Not.Contain("SECRETPART"));
        Assert.That(prefix, Does.Not.Contain("hunter2"));
    }

    [Test]
    public void Empty_or_null_content_yields_no_findings()
    {
        Assert.That(Scan("", Pattern()), Is.Empty);
        var nullContent = (List<Finding>)ScanMethod.Invoke(null, new object[]
        {
            new FileContentResult(null!, null), Item(), new[] { Pattern() },
        })!;
        Assert.That(nullContent, Is.Empty);
    }

    [Test]
    public void Content_without_a_match_yields_no_findings()
    {
        Assert.That(Scan("nothing to see here", Pattern()), Is.Empty);
    }

    [Test]
    public void Match_becomes_one_finding_with_fingerprint_fields()
    {
        var f = Scan($"OPENAI_API_KEY = \"{Key}\"", Pattern()).Single();

        var expectedSha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Key))).ToLowerInvariant();
        Assert.That(f.KeySha256, Is.EqualTo(expectedSha));
        Assert.That(f.KeyLength, Is.EqualTo(Key.Length));
        Assert.That(f.KeyPrefix, Is.EqualTo("sk-proj-"));
        Assert.That(f.KeyPrefix.Length, Is.LessThanOrEqualTo(16));
        Assert.That(f.Provider, Is.EqualTo("openai"));
        Assert.That(f.ExposureType, Is.EqualTo(ExposureTypes.ApiKey));
        Assert.That(f.CommitSha, Is.EqualTo("abc123"));
    }

    [Test]
    public void Two_patterns_matching_the_same_literal_yield_one_finding()
    {
        var a = Pattern("openai");
        var b = Pattern("openai-alt", regex: @"sk-[A-Za-z0-9\-_]{40,200}");

        var findings = Scan($"key={Key}\n", a, b);

        Assert.That(findings, Has.Count.EqualTo(1));
        Assert.That(findings[0].Provider, Is.EqualTo("openai"), "first pattern wins");
    }

    [Test]
    public void The_same_literal_repeated_in_one_file_is_one_finding()
    {
        Assert.That(Scan($"a={Key}\nb={Key}\n", Pattern()), Has.Count.EqualTo(1));
    }

    [Test]
    public void Distinct_literals_yield_distinct_findings()
    {
        var other = "sk-proj-" + new string('B', 44);
        var findings = Scan($"a={Key}\nb={other}\n", Pattern());

        Assert.That(findings, Has.Count.EqualTo(2));
        Assert.That(findings.Select(f => f.KeySha256).Distinct().Count(), Is.EqualTo(2));
    }

    [Test]
    public void ModelHint_is_found_within_the_context_window()
    {
        var content = new string('x', 150) + "gpt-4o" + "\n" + Key;
        Assert.That(Scan(content, Pattern(hints: "gpt-4o")).Single().ModelHint, Is.EqualTo("gpt-4o"));

        var after = Key + "\n" + new string('x', 150) + "GPT-4O";
        Assert.That(Scan(after, Pattern(hints: "gpt-4o")).Single().ModelHint, Is.EqualTo("gpt-4o"));
    }

    [Test]
    public void ModelHint_beyond_200_chars_of_the_match_is_ignored()
    {
        var before = "gpt-4o" + new string('x', 201) + Key;
        Assert.That(Scan(before, Pattern(hints: "gpt-4o")).Single().ModelHint, Is.Null);

        var after = Key + new string('x', 201) + "gpt-4o";
        Assert.That(Scan(after, Pattern(hints: "gpt-4o")).Single().ModelHint, Is.Null);
    }

    [Test]
    public void Repo_owner_and_branch_metadata_is_copied_from_the_search_item()
    {
        var f = Scan($"k={Key}", Pattern()).Single();

        Assert.That(f.RepoFullName, Is.EqualTo("acme/widgets"));
        Assert.That(f.RepoUrl, Is.EqualTo("https://api.github.com/repos/acme/widgets"));
        Assert.That(f.RepoHtmlUrl, Is.EqualTo("https://github.com/acme/widgets"));
        Assert.That(f.AuthorLogin, Is.EqualTo("acme"));
        Assert.That(f.DefaultBranch, Is.EqualTo("trunk"));
        Assert.That(f.FilePath, Is.EqualTo("src/config.py"));
        Assert.That(f.FileHtmlUrl, Is.EqualTo("https://github.com/acme/widgets/blob/main/src/config.py"));
    }

    [TestCase(ExposureTypes.ApiKey, "openai", @"sk-proj-[A-Za-z0-9\-_]{40,200}")]
    [TestCase(ExposureTypes.PlainTextPassword, "password", @"hunter2-[A-Za-z0-9]{20}")]
    [TestCase(ExposureTypes.ConnectionString, "postgres", @"postgres://[^\s""]+")]
    public void No_finding_field_contains_the_raw_matched_key(
        string exposure, string provider, string regex)
    {
        var raw = exposure switch
        {
            ExposureTypes.PlainTextPassword => "hunter2-ABCDEFGHIJKLMNOPQRST",
            ExposureTypes.ConnectionString => "postgres://admin:s3cretpassw0rd@db.example.com/app",
            _ => Key,
        };

        var findings = Scan($"value = \"{raw}\"", Pattern(provider, exposure, regex));

        Assert.That(findings, Has.Count.EqualTo(1));
        foreach (var f in findings)
        {
            foreach (var p in typeof(Finding).GetProperties())
            {
                var v = p.GetValue(f)?.ToString();
                if (v is null) continue;
                Assert.That(v, Does.Not.Contain(raw), $"{p.Name} must not hold the raw key");
            }
            Assert.That(f.ToString(), Does.Not.Contain(raw));
        }
    }
}
