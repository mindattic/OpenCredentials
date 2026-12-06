using NUnit.Framework;

namespace OpenCredentials.Tests;

/// <summary>
/// The Db persistence facade over an isolated in-memory EF store
/// (TestData.NewDb): upserts, scan claims, scanner control, remediation
/// checks, watermark and counts.
/// </summary>
public class DbFacadeTests
{
    private static string Iso(DateTime dt) => DateTime.SpecifyKind(dt, DateTimeKind.Utc).ToString("O");

    private static DateTime Utc(string? iso) => DateTime.Parse(
        iso!,System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal);

    private static Notice NoticeAt(Finding f, DateTime at, string channel = "github_issue") =>
        new(f.KeySha256, f.RepoFullName, f.FilePath, channel, 1, "https://x/1", Iso(at), "sent", null);

    private static RemediationCheck CheckAt(Finding f, DateTime at, string status = "present") =>
        new(f.KeySha256, f.RepoFullName, f.FilePath, Iso(at), status, null);

    // --- UpsertFinding -------------------------------------------------

    [Test]
    public void UpsertFinding_true_on_insert_false_on_repeat()
    {
        var db = TestData.NewDb();
        var f = TestData.Finding();
        Assert.That(db.UpsertFinding(f), Is.True);
        Assert.That(db.UpsertFinding(f), Is.False);
        Assert.That(db.AllFindings(), Has.Count.EqualTo(1));
    }

    [Test]
    public void UpsertFinding_repeat_bumps_LastSeenUtc_not_FirstSeenUtc()
    {
        var db = TestData.NewDb();
        var f = TestData.Finding();
        db.UpsertFinding(f, "2020-01-01T00:00:00Z");
        var first = db.AllFindings().Single();
        db.UpsertFinding(f);
        var second = db.AllFindings().Single();
        Assert.That(second.FirstSeenUtc, Is.EqualTo(first.FirstSeenUtc));
        Assert.That(Utc(second.LastSeenUtc), Is.GreaterThanOrEqualTo(Utc(first.LastSeenUtc)));
    }

    [Test]
    public void UpsertFinding_honors_firstSeenOverride_on_insert()
    {
        var db = TestData.NewDb();
        db.UpsertFinding(TestData.Finding(), "2021-03-04T05:06:07Z");
        var row = db.AllFindings().Single();
        Assert.That(Utc(row.FirstSeenUtc),
            Is.EqualTo(new DateTime(2021, 3, 4, 5, 6, 7, DateTimeKind.Utc)));
    }

    [Test]
    public void UpsertFinding_backfills_ModelHint_only_when_null()
    {
        var db = TestData.NewDb();
        var f = TestData.Finding();
        db.UpsertFinding(f);
        db.UpsertFinding(f with { ModelHint = "gpt-4" });
        Assert.That(db.AllFindings().Single().ModelHint, Is.EqualTo("gpt-4"));
        db.UpsertFinding(f with { ModelHint = "other" });
        Assert.That(db.AllFindings().Single().ModelHint, Is.EqualTo("gpt-4"));
    }

    [Test]
    public void UpsertFinding_overwrites_CommitSha_and_DefaultBranch_only_with_non_empty()
    {
        var db = TestData.NewDb();
        var f = TestData.Finding();
        db.UpsertFinding(f);

        db.UpsertFinding(f with { CommitSha = "", DefaultBranch = null });
        var kept = db.AllFindings().Single();
        Assert.That(kept.CommitSha, Is.EqualTo("abc123"));
        Assert.That(kept.DefaultBranch, Is.EqualTo("main"));

        db.UpsertFinding(f with { CommitSha = "def456", DefaultBranch = "trunk" });
        var changed = db.AllFindings().Single();
        Assert.That(changed.CommitSha, Is.EqualTo("def456"));
        Assert.That(changed.DefaultBranch, Is.EqualTo("trunk"));
    }

    // --- scan claims ---------------------------------------------------

    [Test]
    public void ClaimScan_true_first_false_when_already_claimed()
    {
        var db = TestData.NewDb();
        Assert.That(db.ClaimScan("o/r", "a.js"), Is.True);
        Assert.That(db.ClaimScan("o/r", "a.js"), Is.False);
        Assert.That(db.ClaimScan("o/r", "b.js"), Is.True);
        Assert.That(db.IsScanned("o/r", "a.js"), Is.True);
    }

    [Test]
    public void ReleaseScan_removes_claim_and_is_noop_when_missing()
    {
        var db = TestData.NewDb();
        db.ClaimScan("o/r", "a.js");
        db.ReleaseScan("o/r", "a.js");
        Assert.That(db.IsScanned("o/r", "a.js"), Is.False);
        Assert.DoesNotThrow(() => db.ReleaseScan("o/r", "a.js"));
        Assert.That(db.ClaimScan("o/r", "a.js"), Is.True);
    }

    [Test]
    public void MarkScanned_inserts_then_updates_sha()
    {
        var db = TestData.NewDb(out var factory);
        db.MarkScanned("o/r", "a.js", "sha1");
        db.MarkScanned("o/r", "a.js", "sha2");
        using var ctx = factory.CreateDbContext();
        Assert.That(ctx.ScannedFiles.Single().CommitSha, Is.EqualTo("sha2"));
    }

    [Test]
    public void RecordCommitForScan_updates_existing_row_and_is_noop_when_missing()
    {
        var db = TestData.NewDb(out var factory);
        db.RecordCommitForScan("o/r", "missing.js", "sha0");
        Assert.That(db.IsScanned("o/r", "missing.js"), Is.False);

        db.ClaimScan("o/r", "a.js");
        db.RecordCommitForScan("o/r", "a.js", "sha1");
        using var ctx = factory.CreateDbContext();
        Assert.That(ctx.ScannedFiles.Single().CommitSha, Is.EqualTo("sha1"));
    }

    // --- scanner control -----------------------------------------------

    [Test]
    public void SetScannerRequestedState_rejects_anything_but_running_or_paused()
    {
        var db = TestData.NewDb();
        Assert.Throws<ArgumentException>(() => db.SetScannerRequestedState("stopped"));
        Assert.Throws<ArgumentException>(() => db.SetScannerRequestedState("Running"));
        Assert.Throws<ArgumentException>(() => db.SetScannerRequestedState(""));
        db.SetScannerRequestedState("paused");
        Assert.That(db.GetScannerControl().RequestedState, Is.EqualTo("paused"));
        db.SetScannerRequestedState("running");
        Assert.That(db.GetScannerControl().RequestedState, Is.EqualTo("running"));
    }

    [Test]
    public void GetScannerControl_defaults_to_running_with_no_row()
    {
        var db = new Db(new InMemoryFactory());
        var snap = db.GetScannerControl();
        Assert.That(snap.RequestedState, Is.EqualTo("running"));
        Assert.That(snap.LastHeartbeatUtc, Is.Null);
        Assert.That(snap.CurrentLabel, Is.Null);
    }

    [Test]
    public void SetScannerRequestedState_creates_the_row_when_missing()
    {
        var db = new Db(new InMemoryFactory());
        db.SetScannerRequestedState("paused");
        Assert.That(db.GetScannerControl().RequestedState, Is.EqualTo("paused"));
    }

    [Test]
    public void WriteScannerHeartbeat_noop_with_no_row_and_records_label_with_one()
    {
        var empty = new Db(new InMemoryFactory());
        Assert.DoesNotThrow(() => empty.WriteScannerHeartbeat("x"));
        Assert.That(empty.GetScannerControl().LastHeartbeatUtc, Is.Null);

        var db = TestData.NewDb();
        db.WriteScannerHeartbeat("pass 3");
        var snap = db.GetScannerControl();
        Assert.That(snap.CurrentLabel, Is.EqualTo("pass 3"));
        Assert.That(snap.LastHeartbeatUtc, Is.Not.Null);
    }

    // --- remediation checks --------------------------------------------

    [Test]
    public void InsertRemediationCheck_ignores_exact_duplicates()
    {
        var db = TestData.NewDb();
        var f = TestData.Finding();
        var at = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        db.InsertRemediationCheck(CheckAt(f, at));
        db.InsertRemediationCheck(CheckAt(f, at, "removed"));
        db.InsertRemediationCheck(CheckAt(f, at.AddMinutes(1), "removed"));
        Assert.That(db.AllRemediationChecks(), Has.Count.EqualTo(2));
    }

    [Test]
    public void LatestRemediationChecks_picks_newest_per_finding()
    {
        var db = TestData.NewDb();
        var a = TestData.Finding(path: "a.js");
        var b = TestData.Finding(path: "b.js");
        var t = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        db.InsertRemediationCheck(CheckAt(a, t.AddDays(2), "removed"));
        db.InsertRemediationCheck(CheckAt(a, t, "present"));
        db.InsertRemediationCheck(CheckAt(b, t, "present"));

        var latest = db.LatestRemediationChecks();
        Assert.That(latest, Has.Count.EqualTo(2));
        Assert.That(latest[(a.KeySha256, a.RepoFullName, "a.js")].Status, Is.EqualTo("removed"));
        Assert.That(latest[(b.KeySha256, b.RepoFullName, "b.js")].Status, Is.EqualTo("present"));
    }

    [Test]
    public void RemediationCheckCounts_groups_per_finding()
    {
        var db = TestData.NewDb();
        var a = TestData.Finding(path: "a.js");
        var b = TestData.Finding(path: "b.js");
        var t = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        db.InsertRemediationCheck(CheckAt(a, t));
        db.InsertRemediationCheck(CheckAt(a, t.AddHours(1)));
        db.InsertRemediationCheck(CheckAt(a, t.AddHours(2)));
        db.InsertRemediationCheck(CheckAt(b, t));

        var counts = db.RemediationCheckCounts();
        Assert.That(counts[(a.KeySha256, a.RepoFullName, "a.js")], Is.EqualTo(3));
        Assert.That(counts[(b.KeySha256, b.RepoFullName, "b.js")], Is.EqualTo(1));
        Assert.That(counts, Has.Count.EqualTo(2));
    }

    // --- MaxLastSeenUtc / RepoScanCounts -------------------------------

    [Test]
    public void MaxLastSeenUtc_is_null_when_empty()
    {
        Assert.That(TestData.NewDb().MaxLastSeenUtc(), Is.Null);
    }

    [Test]
    public void MaxLastSeenUtc_takes_the_max_across_findings_notices_and_checks()
    {
        var f = TestData.Finding();
        var future = new DateTime(2099, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var farther = future.AddYears(1);

        // Finding alone: LastSeenUtc is "now".
        var db1 = TestData.NewDb();
        db1.UpsertFinding(f);
        Assert.That(Utc(db1.MaxLastSeenUtc()!), Is.LessThan(future));

        // A notice in the future wins over the finding.
        var db2 = TestData.NewDb();
        db2.UpsertFinding(f);
        db2.InsertNotice(NoticeAt(f, future));
        Assert.That(Utc(db2.MaxLastSeenUtc()!), Is.EqualTo(future));

        // A later check wins over the notice.
        db2.InsertRemediationCheck(CheckAt(f, farther));
        Assert.That(Utc(db2.MaxLastSeenUtc()!), Is.EqualTo(farther));

        // A check alone is enough.
        var db3 = TestData.NewDb();
        db3.InsertRemediationCheck(CheckAt(f, future));
        Assert.That(Utc(db3.MaxLastSeenUtc()!), Is.EqualTo(future));
    }

    [Test]
    public void RepoScanCounts_counts_distinct_repos()
    {
        var db = TestData.NewDb();
        Assert.That(db.RepoScanCounts(), Is.EqualTo((0, 0)));

        db.ClaimScan("o/one", "a.js");
        db.ClaimScan("o/one", "b.js");
        db.ClaimScan("o/two", "a.js");
        db.UpsertFinding(TestData.Finding("o/one", "a.js"));
        db.UpsertFinding(TestData.Finding("o/one", "b.js"));

        Assert.That(db.RepoScanCounts(), Is.EqualTo((2, 1)));
    }

    // --- auto-inform ---------------------------------------------------

    [Test]
    public void GetAutoInform_false_for_unknown_type_and_reflects_seed_for_known()
    {
        var known = ExposureTypes.All.First().Name;
        var db = TestData.NewDb(known);
        Assert.That(db.GetAutoInform("no-such-type"), Is.False);
        Assert.That(db.GetAutoInform(known), Is.True);
    }

    [Test]
    public void SetAutoInform_toggles_known_type_and_is_noop_on_unknown()
    {
        var known = ExposureTypes.All.First().Name;
        var db = TestData.NewDb();
        var before = db.AllExposureTypes().Count;

        Assert.DoesNotThrow(() => db.SetAutoInform("no-such-type", true));
        Assert.That(db.AllExposureTypes(), Has.Count.EqualTo(before));
        Assert.That(db.GetAutoInform("no-such-type"), Is.False);

        db.SetAutoInform(known, true);
        Assert.That(db.GetAutoInform(known), Is.True);
        db.SetAutoInform(known, false);
        Assert.That(db.GetAutoInform(known), Is.False);
    }
}
