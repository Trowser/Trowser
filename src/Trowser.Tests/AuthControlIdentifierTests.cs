using Trowser.EndpointProbe;
using Trowser.Security;
using Xunit;

namespace Trowser.Tests;

public class AuthControlIdentifierTests
{
    [Fact]
    public void tamper_one_char_flips_middle_alnum()
    {
        // "abcW" alnums 0..3, middle index 2 → 'c'→'d'
        Assert.Equal("abdW", AuthControlIdentifier.TamperOneChar("abcW"));
        // "token9" alnums 0..5, middle index 3 → 'e'→'f'
        Assert.Equal("tokfn9", AuthControlIdentifier.TamperOneChar("token9"));
        Assert.Equal("A", AuthControlIdentifier.TamperOneChar("Z"));
        Assert.Equal("---X", AuthControlIdentifier.TamperOneChar("---"));
        // Prefer middle over edge: "abcd" middle index 2 → 'c'→'d'
        Assert.Equal("abdd", AuthControlIdentifier.TamperOneChar("abcd"));
    }

    [Fact]
    public void collect_candidates_splits_cookies_and_filters_headers()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Cookie"] = "session=abc123; theme=dark; csrftoken=tok1",
            ["Authorization"] = "Bearer eyJhbGciOiJub25lIn0.e30.",
            ["RequestVerificationToken"] = "rvt-value",
            ["Accept"] = "application/json",
            ["Content-Type"] = "application/json",
            ["Host"] = "example.com"
        };
        var body = "{\"__RequestVerificationToken\":\"form-tok\",\"name\":\"alice\"}";
        var options = new AuthControlIdentifier.ProbeOptions
        {
            Endpoints = Array.Empty<EndpointProbeItem>(),
            AllHeaders = false
        };

        var candidates = AuthControlIdentifier.CollectCandidates(
            "https://example.com/api/me?access_token=qtok&page=1",
            headers,
            body,
            options);

        Assert.Contains(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == "session");
        Assert.Contains(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == "theme");
        Assert.Contains(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == "csrftoken");
        Assert.Contains(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Header && c.Name == "Authorization");
        Assert.Contains(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Header && c.Name == "RequestVerificationToken");
        Assert.DoesNotContain(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Header && c.Name == "Accept");
        Assert.DoesNotContain(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Header && c.Name == "Host");
        Assert.Contains(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Body && c.Name == "__RequestVerificationToken");
        Assert.DoesNotContain(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Body && c.Name == "name");
        Assert.Contains(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Query && c.Name == "access_token");
        Assert.DoesNotContain(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.Query && c.Name == "page");
    }

    [Fact]
    public void collect_candidates_all_headers_includes_accept()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Accept"] = "application/json",
            ["X-Custom"] = "1"
        };
        var options = new AuthControlIdentifier.ProbeOptions
        {
            Endpoints = Array.Empty<EndpointProbeItem>(),
            AllHeaders = true
        };

        var candidates = AuthControlIdentifier.CollectCandidates(
            "https://example.com/",
            headers,
            null,
            options);

        Assert.Contains(candidates, c => c.Name == "Accept");
        Assert.Contains(candidates, c => c.Name == "X-Custom");
    }

    [Theory]
    [InlineData(true, true, true, AuthControlIdentifier.ControlVerdict.Enforced)]
    [InlineData(true, true, false, AuthControlIdentifier.ControlVerdict.PresenceOnly)]
    [InlineData(true, false, false, AuthControlIdentifier.ControlVerdict.Ignored)]
    [InlineData(true, false, true, AuthControlIdentifier.ControlVerdict.ValueCheckedButOptional)]
    [InlineData(false, true, true, AuthControlIdentifier.ControlVerdict.Inconclusive)]
    public void classify_verdicts(
        bool baselineOk,
        bool omitChanged,
        bool tamperChanged,
        AuthControlIdentifier.ControlVerdict expected)
    {
        var omit = new AuthControlIdentifier.MutationResult
        {
            Mutation = AuthControlIdentifier.MutationKind.Omit,
            Status = omitChanged ? 401 : 200,
            ResponseChanged = omitChanged,
            BodiesMatchBaseline = !omitChanged
        };
        var tamper = new AuthControlIdentifier.MutationResult
        {
            Mutation = AuthControlIdentifier.MutationKind.Tamper,
            Status = tamperChanged ? 401 : 200,
            ResponseChanged = tamperChanged,
            BodiesMatchBaseline = !tamperChanged
        };

        Assert.Equal(expected, AuthControlIdentifier.Classify(baselineOk, omit, tamper));
    }

    [Theory]
    [InlineData("X-XSRF-TOKEN", "X-XSRF-TOKEN", true)]
    [InlineData("XSRF-TOKEN", "X-XSRF-TOKEN", true)]
    [InlineData("X-XSRF-TOKEN", "XSRF-TOKEN", true)]
    [InlineData("session", "Session", true)]
    [InlineData("session", "Authorization", false)]
    public void cookie_header_pair_names_match(string cookieName, string headerName, bool expected)
    {
        Assert.Equal(expected, AuthControlIdentifier.CookieHeaderPairNamesMatch(cookieName, headerName));
    }

    [Fact]
    public void collect_candidates_adds_cookie_header_pair_when_values_match()
    {
        var token = "abc123def4567890";
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Cookie"] = $"session=s1; XSRF-TOKEN={token}",
            ["X-XSRF-TOKEN"] = token,
            ["Authorization"] = "Bearer x"
        };
        var options = new AuthControlIdentifier.ProbeOptions
        {
            Endpoints = Array.Empty<EndpointProbeItem>(),
            AllHeaders = false
        };

        var candidates = AuthControlIdentifier.CollectCandidates("https://example.com/api", headers, null, options);

        var pair = Assert.Single(candidates, c => c.Kind == AuthControlIdentifier.CandidateKind.CookieHeaderPair);
        Assert.Equal("XSRF-TOKEN + X-XSRF-TOKEN", pair.Name);
        Assert.Equal(token, pair.OriginalValue);
        Assert.Equal("XSRF-TOKEN", pair.PairedCookieName);
        Assert.Equal("X-XSRF-TOKEN", pair.PairedHeaderName);
    }

    [Fact]
    public void apply_mutation_cookie_header_pair_tampers_both_identically()
    {
        var token = "sameTokenValue9";
        var candidate = new AuthControlIdentifier.Candidate
        {
            Kind = AuthControlIdentifier.CandidateKind.CookieHeaderPair,
            Name = "X-XSRF-TOKEN",
            OriginalValue = token,
            PairedCookieName = "XSRF-TOKEN",
            PairedHeaderName = "X-XSRF-TOKEN"
        };
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Cookie"] = $"XSRF-TOKEN={token}",
            ["X-XSRF-TOKEN"] = token
        };

        AuthControlIdentifier.ApplyMutation(
            "https://example.com/", headers, null, candidate,
            AuthControlIdentifier.MutationKind.Tamper,
            out _, out var tamperedHeaders, out _, out var tamperedValue);

        Assert.NotNull(tamperedValue);
        Assert.Equal(tamperedValue, tamperedHeaders["X-XSRF-TOKEN"]);
        Assert.Contains($"{candidate.PairedCookieName}={tamperedValue}", tamperedHeaders["Cookie"]);
        Assert.NotEqual(token, tamperedValue);
    }

    [Fact]
    public void apply_mutation_cookie_header_pair_omits_both()
    {
        var candidate = new AuthControlIdentifier.Candidate
        {
            Kind = AuthControlIdentifier.CandidateKind.CookieHeaderPair,
            Name = "X-XSRF-TOKEN",
            OriginalValue = "tok",
            PairedCookieName = "X-XSRF-TOKEN",
            PairedHeaderName = "X-XSRF-TOKEN"
        };
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Cookie"] = "X-XSRF-TOKEN=tok; other=1",
            ["X-XSRF-TOKEN"] = "tok"
        };

        AuthControlIdentifier.ApplyMutation(
            "https://example.com/", headers, null, candidate,
            AuthControlIdentifier.MutationKind.Omit,
            out _, out var omitHeaders, out _, out _);

        Assert.False(omitHeaders.ContainsKey("X-XSRF-TOKEN"));
        Assert.Equal("other=1", omitHeaders["Cookie"]);
    }

    [Fact]
    public void interesting_header_and_field_names()
    {
        Assert.True(AuthControlIdentifier.IsInterestingHeaderName("Authorization"));
        Assert.True(AuthControlIdentifier.IsInterestingHeaderName("X-My-Api-Token"));
        Assert.False(AuthControlIdentifier.IsInterestingHeaderName("Accept-Language"));
        Assert.True(AuthControlIdentifier.IsInterestingFieldName("__RequestVerificationToken"));
        Assert.True(AuthControlIdentifier.IsInterestingFieldName("csrf_token"));
        Assert.False(AuthControlIdentifier.IsInterestingFieldName("username"));
    }

    [Fact]
    public void enforced_cookie_flags_warn_when_weak()
    {
        var jar = new List<Dictionary<string, object>>
        {
            new()
            {
                ["name"] = "session",
                ["httpOnly"] = false,
                ["secure"] = false,
                ["sameSite"] = "none",
                ["domain"] = "example.com"
            }
        };

        var warning = AuthControlIdentifier.EvaluateEnforcedCookieFlags("session", jar, "https://example.com/api");
        Assert.NotNull(warning);
        Assert.Contains("HttpOnly", warning);
        Assert.Contains("Secure", warning);
        Assert.Contains("SameSite", warning);
    }

    [Fact]
    public void enforced_cookie_flags_ok_when_httponly_secure_lax()
    {
        var jar = new List<Dictionary<string, object>>
        {
            new()
            {
                ["name"] = "session",
                ["httpOnly"] = true,
                ["secure"] = true,
                ["sameSite"] = "lax",
                ["domain"] = "example.com"
            }
        };

        Assert.Null(AuthControlIdentifier.EvaluateEnforcedCookieFlags("session", jar, "https://example.com/"));
        Assert.True(AuthControlIdentifier.IsSameSiteAtLeastLax("strict"));
        Assert.True(AuthControlIdentifier.IsSameSiteAtLeastLax("Lax"));
        Assert.False(AuthControlIdentifier.IsSameSiteAtLeastLax("none"));
        Assert.False(AuthControlIdentifier.IsSameSiteAtLeastLax(""));
    }

    [Fact]
    public void apply_jar_cookie_header_keeps_every_cookie_name()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Accept"] = "application/json"
        };

        var merged = AuthControlIdentifier.ApplyJarCookieHeader(
            headers,
            ".AspNetCore.Cookies=abc; theme=dark; XSRF-TOKEN=tok");

        Assert.Equal(".AspNetCore.Cookies=abc; theme=dark; XSRF-TOKEN=tok", merged["Cookie"]);
        Assert.False(AuthControlIdentifier.HasCookieHeader(headers));

        var options = new AuthControlIdentifier.ProbeOptions
        {
            Endpoints = Array.Empty<EndpointProbeItem>(),
            AllHeaders = false
        };
        var all = AuthControlIdentifier.CollectCandidates("https://example.com/api/me", merged, null, options);
        Assert.Contains(all, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == ".AspNetCore.Cookies");
        Assert.Contains(all, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == "theme");
        Assert.Contains(all, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == "XSRF-TOKEN");

        var jarLimited = AuthControlIdentifier.CollectCandidates(
            "https://example.com/api/me", merged, null, options, testEveryCookie: false);
        Assert.Contains(jarLimited, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == "XSRF-TOKEN");
        Assert.Contains(jarLimited, c => c.Kind == AuthControlIdentifier.CandidateKind.Cookie && c.Name == ".AspNetCore.Cookies");
        Assert.DoesNotContain(jarLimited, c => c.Name == "theme");
        Assert.True(AuthControlIdentifier.IsJarAuthCookieCandidate(".AspNetCore.Identity.Application"));
        Assert.True(AuthControlIdentifier.IsJarAuthCookieCandidate(".ASPXAUTH"));
        Assert.True(AuthControlIdentifier.IsJarAuthCookieCandidate("RememberMe"));
        Assert.False(AuthControlIdentifier.IsJarAuthCookieCandidate("theme"));
    }

    [Fact]
    public void jar_has_session_cookies_matches_host_and_session_names()
    {
        var jar = new List<Dictionary<string, object>>
        {
            new() { ["name"] = "session", ["value"] = "abc", ["domain"] = "example.com" },
            new() { ["name"] = "theme", ["value"] = "dark", ["domain"] = "example.com" },
            new() { ["name"] = "session", ["value"] = "other", ["domain"] = "other.test" }
        };

        Assert.True(AuthControlIdentifier.JarHasSessionCookiesForUrl(jar, "https://api.example.com/me"));
        Assert.True(AuthControlIdentifier.JarHasSessionCookiesForUrl(jar, "https://other.test/me"));
        Assert.False(AuthControlIdentifier.JarHasSessionCookiesForUrl(jar, "https://elsewhere.test/me"));

        var themeOnly = new List<Dictionary<string, object>>
        {
            new() { ["name"] = "theme", ["value"] = "dark", ["domain"] = "example.com" }
        };
        Assert.False(AuthControlIdentifier.JarHasSessionCookiesForUrl(themeOnly, "https://example.com/"));
    }

    [Fact]
    public void apply_jar_cookie_header_does_not_replace_explicit_cookie()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Cookie"] = "session=kept"
        };

        var merged = AuthControlIdentifier.ApplyJarCookieHeader(headers, ".AspNetCore.Cookies=abc; theme=dark");

        Assert.Same(headers, merged);
        Assert.Equal("session=kept", merged["Cookie"]);
    }

    [Fact]
    public void should_probe_auth_cookie_skips_cdn_and_analytics()
    {
        Assert.False(AuthControlIdentifier.ShouldProbeAuthCookie("__cf_bm"));
        Assert.False(AuthControlIdentifier.ShouldProbeAuthCookie("__dpl"));
        Assert.False(AuthControlIdentifier.ShouldProbeAuthCookie("_ga"));
        Assert.True(AuthControlIdentifier.ShouldProbeAuthCookie("session"));
        Assert.True(AuthControlIdentifier.ShouldProbeAuthCookie(".AspNetCore.Cookies"));
    }

    [Fact]
    public void collect_candidates_skips_cf_bm_on_explicit_cookie_header()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Cookie"] = "session=sess-ok; __cf_bm=abc123456789012345; __dpl=xyz123456789012345"
        };
        var options = new AuthControlIdentifier.ProbeOptions
        {
            Endpoints = Array.Empty<EndpointProbeItem>(),
            AllHeaders = false
        };

        var candidates = AuthControlIdentifier.CollectCandidates("https://example.com/", headers, null, options);

        Assert.Contains(candidates, c => c.Name == "session");
        Assert.DoesNotContain(candidates, c => c.Name == "__cf_bm");
        Assert.DoesNotContain(candidates, c => c.Name == "__dpl");
    }

    [Fact]
    public void twin_baselines_match_after_learning_rotating_token()
    {
        const string a = """{"ok":true,"csrf":"aaabbbcccdddeeefffggg1111"}""";
        const string b = """{"ok":true,"csrf":"zzzbbbcccdddeeefffggg2222"}""";
        var learn = AuthzVolatileResponseLearn.Learn(a, b);

        Assert.True(AuthControlIdentifier.TwinBaselinesMatch(a, b, learn, Array.Empty<string>()));
    }

    [Fact]
    public void twin_baselines_differing_beyond_learned_fields_do_not_match()
    {
        const string a = """{"ok":true,"hits":1}""";
        const string b = """{"ok":true,"hits":2}""";
        var learn = AuthzVolatileResponseLearn.Learn(a, b);

        Assert.False(AuthControlIdentifier.TwinBaselinesMatch(a, b, learn, Array.Empty<string>()));
    }

    [Fact]
    public void apply_jar_cookie_header_ignores_blank_jar_and_blank_template()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Cookie"] = "   "
        };

        Assert.False(AuthControlIdentifier.HasCookieHeader(headers));
        Assert.Same(headers, AuthControlIdentifier.ApplyJarCookieHeader(headers, "  "));

        var merged = AuthControlIdentifier.ApplyJarCookieHeader(headers, " session=abc ");
        Assert.Equal("session=abc", merged["Cookie"]);
    }
}
