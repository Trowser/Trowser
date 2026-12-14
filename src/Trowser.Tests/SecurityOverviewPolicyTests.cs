using System.IO;
using Trowser.Security;
using Trowser.Security.Overview;
using Xunit;
using P = Trowser.Security.Overview.SecurityOverviewPolicy;

namespace Trowser.Tests;

public class SecurityOverviewPolicyTests
{
    [Theory]
    [InlineData(SecurityFindingTier.Exploitable, "high", SecurityConfidence.Confirmed, OverviewVerdict.Fail)]
    [InlineData(SecurityFindingTier.Exploitable, "medium", SecurityConfidence.Likely, OverviewVerdict.Fail)]
    [InlineData(SecurityFindingTier.Exploitable, "high", SecurityConfidence.Tentative, OverviewVerdict.Warn)]
    [InlineData(SecurityFindingTier.Exploitable, "low", SecurityConfidence.Confirmed, OverviewVerdict.Warn)]
    [InlineData(SecurityFindingTier.Hygiene, "critical", SecurityConfidence.Confirmed, OverviewVerdict.Warn)]
    [InlineData(SecurityFindingTier.Informational, "high", SecurityConfidence.Confirmed, OverviewVerdict.Info)]
    [InlineData(SecurityFindingTier.Exploitable, "info", SecurityConfidence.Confirmed, OverviewVerdict.Info)]
    public void Judge_only_fails_likely_exploitable_findings(string tier, string severity, string confidence, string expected) =>
        Assert.Equal(expected, P.Judge(tier, severity, confidence));

    [Fact]
    public void Fingerprint_is_stable_and_ignores_ids_and_query()
    {
        var a = P.Make("cors", "c", "t", "high", SecurityConfidence.Likely, SecurityFindingTier.Exploitable,
            "https://x.test/api/users/123?x=1");
        var b = P.Make("cors", "c", "t", "high", SecurityConfidence.Likely, SecurityFindingTier.Exploitable,
            "https://X.test/api/users/456");
        Assert.Equal(a.Fingerprint, b.Fingerprint);
        Assert.Equal(24, a.Fingerprint.Length);
        Assert.Equal(P.Fingerprint("a", "b"), P.Fingerprint("A ", "b"));
    }

    [Theory]
    [InlineData(null, P.CspNone)]
    [InlineData("default-src 'self'; script-src 'self' 'unsafe-inline'", P.CspBypassable)]
    [InlineData("script-src 'self' https:; object-src 'none'; base-uri 'none'", P.CspBypassable)]
    [InlineData("script-src 'self' cdnjs.cloudflare.com; object-src 'none'; base-uri 'none'", P.CspBypassable)]
    [InlineData("img-src 'self'", P.CspBypassable)]
    [InlineData("script-src 'self'", P.CspPartial)]
    [InlineData("script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'", P.CspStrong)]
    [InlineData("default-src 'self'; base-uri 'self'", P.CspStrong)]
    public void GradeCsp_grades_protection_not_presence(string? policy, string expected) =>
        Assert.Equal(expected, P.GradeCsp(policy == null ? [] : [policy]).Grade);

    [Fact]
    public void GradeCsp_report_only_is_not_protection()
    {
        var g = P.GradeCsp([], "default-src 'self'");
        Assert.Equal(P.CspNone, g.Grade);
        Assert.Contains("Report-Only", g.Reasons[0]);
    }

    [Theory]
    [InlineData("JSESSIONID", "A1B2C3D4E5F6A7B8C9D0", false, true)]
    [InlineData("connect.sid", "s%3Aabcdefghijklmnopqrstuvwxyz", false, true)]
    [InlineData("_ga", "GA1.1.123456789.1234567890", false, false)]
    [InlineData("XSRF-TOKEN", "abcdefghijklmnopqrstuvwxyz", true, false)]
    [InlineData("session", "1", false, false)]
    [InlineData("appstate", "abcdefghijklmnopqrstuvwxyz", true, true)]
    [InlineData("appstate", "abcdefghijklmnopqrstuvwxyz", false, false)]
    public void IsLikelyAuthCookie_separates_login_cookies(string name, string value, bool setByLogin, bool expected) =>
        Assert.Equal(expected, P.IsLikelyAuthCookie(name, value, setByLogin));

    [Fact]
    public void IsLikelyAuthCookie_explicit_lists_win()
    {
        Assert.True(P.IsLikelyAuthCookie("x", "1", authNames: ["X"]));
        Assert.False(P.IsLikelyAuthCookie("JSESSIONID", "A1B2C3D4E5F6A7B8C9D0", ignoreNames: ["jsessionid"]));
    }

    private static P.CorsObservation Cors(string label, string? acao, bool creds, bool cookieSession, string origin = "https://evil.example") =>
        new("https://app.example/api/me", label, origin, acao, creds, false, cookieSession);

    [Fact]
    public void ClassifyCors_wildcard_is_info_even_with_credentials() =>
        Assert.Equal(OverviewVerdict.Info, Judged(P.ClassifyCors(Cors(P.OriginArbitrary, "*", true, true))));

    [Fact]
    public void ClassifyCors_reflected_with_credentials_and_cookie_session_fails() =>
        Assert.Equal(OverviewVerdict.Fail, Judged(P.ClassifyCors(Cors(P.OriginArbitrary, "https://evil.example", true, true))));

    [Fact]
    public void ClassifyCors_reflected_with_credentials_without_cookie_session_warns() =>
        Assert.Equal(OverviewVerdict.Warn, Judged(P.ClassifyCors(Cors(P.OriginArbitrary, "https://evil.example", true, false))));

    [Fact]
    public void ClassifyCors_trusted_subdomain_warns_and_unrelated_answer_is_ignored()
    {
        Assert.Equal(OverviewVerdict.Warn,
            Judged(P.ClassifyCors(Cors(P.OriginSubdomain, "https://evil.app.example", true, true, "https://evil.app.example"))));
        Assert.Null(P.ClassifyCors(Cors(P.OriginArbitrary, "https://app.example", true, true)));
        Assert.Equal(OverviewVerdict.Info, Judged(P.ClassifyCors(Cors(P.OriginArbitrary, "https://evil.example", false, true))));
    }

    private static string? Judged(SecurityOverviewFinding? f)
    {
        if (f == null) return null;
        P.ApplyVerdict(f, "medium", SecurityConfidence.Likely);
        return f.Verdict;
    }

    [Theory]
    [InlineData("/.env", "<!doctype html><html><body>app</body></html>")]
    [InlineData("/.git/HEAD", "<html>Not found</html>")]
    [InlineData("/backup.zip", "<!DOCTYPE html><html></html>")]
    [InlineData("/phpinfo.php", "Welcome")]
    public void ValidateExposure_ignores_spa_catch_all(string path, string body) =>
        Assert.Null(P.ValidateExposure(path, 200, "text/html", body));

    [Fact]
    public void ValidateExposure_confirms_real_files()
    {
        var env = P.ValidateExposure("/.env", 200, "text/plain", "APP_NAME=x\nDB_PASSWORD=hunter2\n");
        Assert.Equal("high", env!.Severity);
        Assert.Equal(SecurityFindingTier.Exploitable, env.Tier);
        Assert.Equal("git", P.ValidateExposure("/.git/HEAD", 200, "text/plain", "ref: refs/heads/main\n")!.Kind);
        Assert.Null(P.ValidateExposure("/.git/HEAD", 404, "text/plain", "ref: refs/heads/main\n"));
        Assert.Equal(SecurityFindingTier.Informational,
            P.ValidateExposure("/swagger.json", 200, "application/json", "{\"openapi\":\"3.0.0\"}")!.Tier);
    }

    [Theory]
    [InlineData("https://a.example/cb?access_token=abcdefghijklmnopqrstu", "token")]
    [InlineData("https://a.example/x;jsessionid=ABCDEF1234567890", "session id in path")]
    [InlineData("https://a.example/x?t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig", "JWT")]
    [InlineData("https://a.example/x?token=12345678901234567890", null)]
    [InlineData("https://a.example/x?page=abcdefghijklmnopqrstu", null)]
    [InlineData("https://a.example/socket.io/?EIO=4&transport=polling&sid=Ab12Cd34Ef56Gh78Ij90", null)]
    [InlineData("https://a.example/x?sid=Ab12Cd34Ef56Gh78Ij90", "token")]
    public void FindTokenInUrl_finds_tokens_only(string url, string? kind) =>
        Assert.Equal(kind, P.FindTokenInUrl(url)?.Kind);

    private static string Jwt(string header, string payload)
    {
        static string B64(string s) => Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{B64(header)}.{B64(payload)}.sig";
    }

    [Fact]
    public void JudgeJwt_flags_alg_none_and_missing_expiry_but_not_a_normal_token()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var bad = P.JudgeJwt(Jwt("{\"alg\":\"none\"}", "{\"sub\":\"1\",\"password\":\"x\"}"), "cookie sid", null, now);
        Assert.Contains(bad, f => f.Category == "jwt-alg-none");
        Assert.Contains(bad, f => f.Category == "jwt-no-exp");
        Assert.Contains(bad, f => f.Category == "jwt-sensitive-claims");

        var good = P.JudgeJwt(Jwt("{\"alg\":\"RS256\"}", "{\"sub\":\"1\",\"iat\":1700000000,\"exp\":1700003600}"), "Authorization header", null, now);
        Assert.Empty(good);
    }

    [Fact]
    public void Cache_helpers_distinguish_shared_and_private()
    {
        Assert.True(P.IsSharedCacheable(new Dictionary<string, string> { ["cache-control"] = "public, max-age=60" }));
        Assert.True(P.IsSharedCacheable(new Dictionary<string, string> { ["Cache-Control"] = "s-maxage=300" }));
        Assert.False(P.IsSharedCacheable(new Dictionary<string, string> { ["Cache-Control"] = "private, max-age=60" }));
        Assert.False(P.IsSharedCacheable(new Dictionary<string, string> { ["Cache-Control"] = "no-cache" }));
        Assert.True(P.LooksPersonal("{\"email\":\"a@b.example\"}"));
        Assert.True(P.LooksPersonalStrong("{\"email\":\"a@b.example\"}"));
        Assert.False(P.LooksPersonal("{\"items\":[1,2,3]}"));
        Assert.True(P.LooksPersonalWeak("{\"username\":\"display\"}"));
        Assert.False(P.LooksPersonalStrong("{\"username\":\"display\",\"theme\":\"dark\"}"));
        Assert.True(P.LooksPersonalStrong("{\"userId\":\"550e8400-e29b-41d4-a716-446655440000\"}"));
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("192.168.1.10", true)]
    [InlineData("trowser-regression.test", true)]
    [InlineData("example.com", false)]
    [InlineData("8.8.8.8", false)]
    public void IsDevelopmentHost(string host, bool expected) => Assert.Equal(expected, P.IsDevelopmentHost(host));
}

public class SecurityOverviewMemoryTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "trowser-overview-mem-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
    }

    private static SecurityOverviewFinding F(string section, string title, string verdict)
    {
        var f = SecurityOverviewPolicy.Make(section, "c", title, "medium", SecurityConfidence.Likely, SecurityFindingTier.Exploitable);
        f.Verdict = verdict;
        return f;
    }

    [Fact]
    public void Apply_marks_new_and_fixed_only_for_tested_sections()
    {
        var mem = new SecurityOverviewMemory(_dir);
        var a = F("cookies", "A", OverviewVerdict.Fail);
        var b = F("cors", "B", OverviewVerdict.Warn);
        var first = mem.Apply("app.example", [a, b], ["cookies", "cors"], 10);
        Assert.Equal(0, first.PreviousRuns);
        Assert.False(a.IsNew);

        // Run 2: cookies fixed, cors not tested, a new finding appears.
        var c = F("headers", "C", OverviewVerdict.Warn);
        var second = mem.Apply("app.example", [c], ["cookies", "headers"], 10);
        Assert.Equal(1, second.PreviousRuns);
        Assert.True(c.IsNew);
        Assert.Single(second.Fixed);
        Assert.Equal(a.Fingerprint, second.Fixed[0].Fingerprint);

        // Run 3: cors tested and gone now — still reported as fixed although it was untested in run 2.
        var third = mem.Apply("app.example", [F("headers", "C", OverviewVerdict.Warn)], ["cors", "headers"], 10);
        Assert.Contains(third.Fixed, x => x.Fingerprint == b.Fingerprint);
    }

    [Fact]
    public void Triage_is_applied_on_next_run_and_info_is_not_remembered()
    {
        var mem = new SecurityOverviewMemory(_dir);
        var a = F("cookies", "A", OverviewVerdict.Fail);
        mem.Triage("app.example", a.Fingerprint.ToLowerInvariant(), "accepted", "known");
        var again = F("cookies", "A", OverviewVerdict.Fail);
        mem.Apply("app.example", [again, F("cookies", "I", OverviewVerdict.Info)], ["cookies"], 1);
        Assert.True(again.IsSuppressed);
        var loaded = mem.Load("app.example");
        Assert.Single(loaded.Entries);
        Assert.Equal("known", loaded.Entries[a.Fingerprint].Note);
        Assert.Throws<ArgumentException>(() => mem.Triage("app.example", a.Fingerprint, "maybe"));
    }

    [Theory]
    [InlineData(200, "{\"email\":\"a@b.test\"}", 401, "{\"error\":\"login\"}", false, true, true)]
    [InlineData(200, "<html>shell</html>", 302, "", false, false, true)]
    [InlineData(200, "<html>shell</html>", 200, "<html>login</html>", true, false, true)]
    [InlineData(200, "{\"email\":\"a@b.test\"}", 200, "{\"guest\":true}", false, true, true)]
    [InlineData(200, "{\"userId\":1,\"name\":\"A\"}", 200, "{\"userId\":2,\"name\":\"B\"}", false, true, true)]
    [InlineData(200, "<html>shell</html>", 200, "<html>shell</html>", false, false, false)]
    [InlineData(200, "<html>nonce=1 a@b.test</html>", 200, "<html>nonce=2 a@b.test</html>", false, false, false)]
    [InlineData(200, "x", 0, "", false, false, false)]
    [InlineData(500, "x", 401, "", false, false, false)]
    [InlineData(200, "x", 503, "", false, false, false)]
    public void Cookie_removal_check_needs_a_real_change(int sWith, string bWith, int sWithout, string bWithout,
        bool redirectedWithout, bool json, bool expected) =>
        Assert.Equal(expected, P.CookieRemovalChangesResponse(sWith, bWith, false, sWithout, bWithout, redirectedWithout, json));
}
