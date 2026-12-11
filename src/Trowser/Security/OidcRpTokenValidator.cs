using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Trowser.Automation;

namespace Trowser.Security;

/// <summary>
/// Validates OIDC tokens the browser actually received (relying-party checks).
/// Works without discovery metadata when JWKS can be resolved from the token or network log.
/// </summary>
public static class OidcRpTokenValidator
{
    public sealed class RpTokenFinding
    {
        public string Category { get; init; } = "rp-token";
        public string Severity { get; init; } = "info";
        public string Title { get; init; } = "";
        public string Description { get; init; } = "";
        public string? Recommendation { get; init; }
        public string? ArtifactLocation { get; init; }
    }

    public sealed class RpTokenOptions
    {
        public string? ExpectedClientId { get; set; }
        public string? ExpectedNonce { get; set; }
        /// <summary>Nonces from every captured authorize request; an ID token matching any of them is fine.</summary>
        public IReadOnlyCollection<string> ExpectedNonces { get; set; } = [];
        /// <summary>client_id values from every captured authorize request; any of them is an acceptable ID token audience.</summary>
        public IReadOnlyCollection<string> ExpectedClientIds { get; set; } = [];
        public string? ExpectedIssuer { get; set; }
        public JsonElement? DiscoveryConfiguration { get; set; }
    }

    public static async Task<List<RpTokenFinding>> ValidateSessionAsync(
        AutomationContext ctx,
        RpTokenOptions options,
        CancellationToken ct = default)
    {
        var findings = new List<RpTokenFinding>();
        var samples = await CollectTokenSamplesAsync(ctx, ct);
        if (samples.Count == 0)
        {
            findings.Add(new RpTokenFinding
            {
                Severity = "info",
                Title = "No OIDC JWT artifacts in the browser to validate",
                Description =
                    "Typical for BFF/proxy logins. Relying-party signature and audience checks need id_token or access_token visible to the client.",
                Recommendation = "Test the session cookie and API authorization instead."
            });
            return findings;
        }

        foreach (var sample in samples)
        {
            ct.ThrowIfCancellationRequested();
            findings.AddRange(await ValidateOneAsync(ctx, sample, options, ct));
        }

        findings.AddRange(FindExpiredTokenAcceptance(ctx.Network.Entries, options));

        return findings;
    }

    private sealed class TokenSample
    {
        public string Raw { get; init; } = "";
        public string Kind { get; init; } = "jwt";
        public string Location { get; init; } = "";
    }

    private static async Task<List<TokenSample>> CollectTokenSamplesAsync(
        AutomationContext ctx, CancellationToken ct)
    {
        var list = new List<TokenSample>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        void Add(string? raw, string kind, string location)
        {
            raw = JwtProbeHelpers.NormalizeBearerToken(raw ?? "");
            if (string.IsNullOrEmpty(raw) || !seen.Add(raw)) return;
            list.Add(new TokenSample { Raw = raw, Kind = kind, Location = location });
        }

        foreach (var entry in ctx.Network.Entries)
        {
            if (OidcIssuerDetector.TryGetHeader(entry.RequestHeaders, "Authorization", out var auth)
                && auth.StartsWith("Bearer eyJ", StringComparison.OrdinalIgnoreCase))
                Add(auth["Bearer ".Length..], "access_token", $"header:authorization ({entry.Url})");

            ExtractJwtsFromBody(entry.ResponseBody, list, seen, "network:response");
            ExtractJwtsFromBody(entry.RequestBody, list, seen, "network:request");
        }

        try
        {
            var cookies = await ctx.GetCookies();
            foreach (var c in cookies)
            {
                c.TryGetValue("name", out var n);
                c.TryGetValue("value", out var v);
                var val = v?.ToString() ?? "";
                if (val.StartsWith("eyJ", StringComparison.Ordinal))
                    Add(val, "jwt", $"cookie:{n}");
            }

            foreach (var store in new[] { "local", "session" })
            {
                ct.ThrowIfCancellationRequested();
                foreach (var kv in await ctx.GetAllStorage(store))
                {
                    if (kv.Value.StartsWith("eyJ", StringComparison.Ordinal))
                        Add(kv.Value, "jwt", $"storage:{store}:{kv.Key}");
                }
            }
        }
        catch { /* optional */ }

        return list;
    }

    private static void ExtractJwtsFromBody(
        string? body, List<TokenSample> list, HashSet<string> seen, string prefix)
    {
        if (string.IsNullOrEmpty(body) || body.Length > 200_000) return;
        foreach (var prop in new[] { "id_token", "access_token" })
        {
            var idx = body.IndexOf($"\"{prop}\"", StringComparison.OrdinalIgnoreCase);
            while (idx >= 0)
            {
                var start = body.IndexOf('"', idx + prop.Length + 2);
                if (start < 0) break;
                start++;
                var end = body.IndexOf('"', start);
                if (end <= start) break;
                var token = body[start..end];
                if (token.StartsWith("eyJ", StringComparison.Ordinal))
                {
                    var raw = JwtProbeHelpers.NormalizeBearerToken(token);
                    if (!string.IsNullOrEmpty(raw) && seen.Add(raw))
                        list.Add(new TokenSample { Raw = raw, Kind = prop, Location = prefix });
                }

                idx = body.IndexOf($"\"{prop}\"", end, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    private static async Task<List<RpTokenFinding>> ValidateOneAsync(
        AutomationContext ctx,
        TokenSample sample,
        RpTokenOptions options,
        CancellationToken ct)
    {
        if (!TryParse(sample.Raw, out var header, out var payload, out var parseFinding))
            return parseFinding == null ? [] : [WithLocation(parseFinding, sample.Location)];

        if (!IsInScope(payload, options))
            return [];

        var findings = CheckClaims(sample.Raw, sample.Kind, sample.Location, options, DateTimeOffset.UtcNow);

        var alg = header.TryGetProperty("alg", out var algEl) && algEl.ValueKind == JsonValueKind.String
            ? algEl.GetString()
            : null;
        var parts = sample.Raw.Split('.');
        if (!string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase)
            && parts.Length == 3 && parts[2].Length >= 8)
        {
            var sigOk = await TryVerifySignatureAsync(ctx, sample.Raw, header, payload, options, ct);
            if (sigOk == false)
                findings.Add(High(sample, "JWT signature verification failed",
                    "A key from the issuer JWKS with the token's kid and algorithm did not verify the signature."));
            else if (sigOk == null)
                findings.Add(Info(sample, "JWT signature not verified",
                    "No usable JWKS key (unavailable, unknown kid, symmetric HS* algorithm, or a provider-private token format). Signature was not checked."));
        }

        return findings;
    }

    private static bool TryParse(string raw, out JsonElement header, out JsonElement payload, out RpTokenFinding? finding)
    {
        header = default;
        payload = default;
        finding = null;
        var parts = raw.Split('.');
        if (parts.Length == 5)
            return false; // JWE: encrypted, nothing to inspect client-side
        if (parts.Length != 3)
        {
            finding = new RpTokenFinding { Severity = "info", Title = "Malformed JWT structure", Description = "Token is not a three-part JWT." };
            return false;
        }

        try
        {
            header = JsonDocument.Parse(JwtProbeHelpers.Base64UrlDecode(parts[0])).RootElement;
            payload = JsonDocument.Parse(JwtProbeHelpers.Base64UrlDecode(parts[1])).RootElement;
            return header.ValueKind == JsonValueKind.Object && payload.ValueKind == JsonValueKind.Object;
        }
        catch
        {
            finding = new RpTokenFinding { Severity = "info", Title = "Token is not a JSON JWT", Description = "Header or payload could not be parsed; it may be an opaque token that starts with eyJ." };
            return false;
        }
    }

    /// <summary>
    /// Tokens from other issuers (the app's own session JWT, a third-party widget) are not part of this
    /// OIDC login and must not be judged against its issuer, client_id, or nonce.
    /// </summary>
    internal static bool IsInScope(JsonElement payload, RpTokenOptions options)
    {
        if (string.IsNullOrEmpty(options.ExpectedIssuer)) return true;
        var iss = payload.TryGetProperty("iss", out var issEl) && issEl.ValueKind == JsonValueKind.String
            ? issEl.GetString()
            : null;
        if (string.IsNullOrEmpty(iss)) return true;
        return IssuerMatches(iss, options.ExpectedIssuer);
    }

    internal static bool IssuerMatches(string iss, string expected)
    {
        var a = iss.TrimEnd('/');
        var b = expected.TrimEnd('/');
        if (a.Equals(b, StringComparison.OrdinalIgnoreCase)) return true;
        // Entra v1 tokens (sts.windows.net/{tid}) are issued for the same tenant as login.microsoftonline.com/{tid}/v2.0.
        if (Uri.TryCreate(a, UriKind.Absolute, out var ua) && Uri.TryCreate(b, UriKind.Absolute, out var ub))
        {
            var ta = ua.AbsolutePath.Trim('/').Split('/')[0];
            var tb = ub.AbsolutePath.Trim('/').Split('/')[0];
            var entra = new[] { "sts.windows.net", "login.microsoftonline.com", "login.windows.net" };
            if (entra.Contains(ua.Host, StringComparer.OrdinalIgnoreCase)
                && entra.Contains(ub.Host, StringComparer.OrdinalIgnoreCase)
                && Guid.TryParse(ta, out _)
                && string.Equals(ta, tb, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    /// <summary>
    /// True when the token is an OpenID Connect ID token rather than an access token. Access tokens
    /// legitimately carry the resource API as aud and are opaque to the client, so client_id, nonce
    /// and issuer-format checks only apply to ID tokens.
    /// </summary>
    internal static bool IsIdToken(string kind, JsonElement payload)
    {
        if (kind == "id_token") return true;
        if (kind == "access_token") return false;
        if (payload.TryGetProperty("at_hash", out _) || payload.TryGetProperty("c_hash", out _)) return true;
        if (payload.TryGetProperty("typ", out var typ) && typ.ValueKind == JsonValueKind.String
            && string.Equals(typ.GetString(), "ID", StringComparison.OrdinalIgnoreCase))
            return true;
        if (payload.TryGetProperty("nonce", out _) && !payload.TryGetProperty("scp", out _)
            && !payload.TryGetProperty("scope", out _))
            return true;
        return false;
    }

    /// <summary>Claim checks that need no network access. <paramref name="now"/> is injectable for tests.</summary>
    internal static List<RpTokenFinding> CheckClaims(
        string raw, string kind, string location, RpTokenOptions options, DateTimeOffset now)
    {
        var sample = new TokenSample { Raw = raw, Kind = kind, Location = location };
        var findings = new List<RpTokenFinding>();
        if (!TryParse(raw, out var header, out var payload, out var parseFinding))
        {
            if (parseFinding != null) findings.Add(WithLocation(parseFinding, location));
            return findings;
        }

        var parts = raw.Split('.');
        var alg = header.TryGetProperty("alg", out var algEl) && algEl.ValueKind == JsonValueKind.String
            ? algEl.GetString()
            : null;
        if (string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase))
            findings.Add(High(sample, "JWT uses alg none",
                "An unsigned token reached the browser. The relying party and APIs must reject it."));
        else if (parts[2].Length < 8)
            findings.Add(Medium(sample, "JWT has no signature segment",
                "Signed algorithms require a non-empty signature."));

        var isId = IsIdToken(kind, payload);

        var nowSec = now.ToUnixTimeSeconds();
        if (payload.TryGetProperty("exp", out var expEl) && expEl.TryGetInt64(out var exp))
        {
            if (exp < nowSec - 60)
                findings.Add(Info(sample, "JWT is expired",
                    "exp is in the past. Normal for a token left in storage or the network log; see 'Expired bearer token accepted' for whether an API still honors it."));
        }
        else
        {
            findings.Add(Low(sample, "JWT has no exp claim", "Tokens without expiry cannot be bounded."));
        }

        if (payload.TryGetProperty("nbf", out var nbfEl) && nbfEl.TryGetInt64(out var nbf) && nbf > nowSec + 300)
            findings.Add(Low(sample, "JWT not yet valid", "nbf is more than five minutes in the future."));

        var iss = payload.TryGetProperty("iss", out var issEl) && issEl.ValueKind == JsonValueKind.String
            ? issEl.GetString()
            : null;
        if (isId)
        {
            if (string.IsNullOrEmpty(iss))
                findings.Add(Medium(sample, "ID token missing iss claim", "OpenID Connect requires iss in the ID token."));
            else if (!string.IsNullOrEmpty(options.ExpectedIssuer) && !IssuerMatches(iss, options.ExpectedIssuer))
                findings.Add(Low(sample, "ID token issuer differs from audited issuer",
                    "iss does not match the issuer being audited. Confirm the issuer setting, or that the RP pins the issuer."));

            CheckAudience(payload, options, sample, findings);
            CheckNonce(payload, options, sample, findings);
        }

        return findings;
    }

    private static void CheckAudience(
        JsonElement payload, RpTokenOptions options, TokenSample sample, List<RpTokenFinding> findings)
    {
        var clients = options.ExpectedClientIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrEmpty(options.ExpectedClientId)) clients.Add(options.ExpectedClientId);
        if (clients.Count == 0) return;

        var audMatch = false;
        if (payload.TryGetProperty("aud", out var audEl))
        {
            if (audEl.ValueKind == JsonValueKind.String)
                audMatch = clients.Contains(audEl.GetString() ?? "");
            else if (audEl.ValueKind == JsonValueKind.Array)
                audMatch = audEl.EnumerateArray().Any(el => el.ValueKind == JsonValueKind.String && clients.Contains(el.GetString() ?? ""));
        }

        if (!audMatch && payload.TryGetProperty("azp", out var azpEl) && azpEl.ValueKind == JsonValueKind.String)
            audMatch = clients.Contains(azpEl.GetString() ?? "");

        if (!audMatch)
            findings.Add(Medium(sample, "ID token audience does not match client_id",
                "The ID token aud/azp does not include the client_id from the captured authorize request. Either the RP accepts ID tokens minted for another client, or several clients share this login."));
    }

    private static void CheckNonce(
        JsonElement payload, RpTokenOptions options, TokenSample sample, List<RpTokenFinding> findings)
    {
        var expected = options.ExpectedNonces.ToHashSet(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(options.ExpectedNonce)) expected.Add(options.ExpectedNonce);
        if (expected.Count == 0) return;

        if (payload.TryGetProperty("nonce", out var nonceEl) && nonceEl.ValueKind == JsonValueKind.String)
        {
            if (!expected.Contains(nonceEl.GetString() ?? ""))
                findings.Add(Info(sample, "ID token nonce not seen in captured authorize requests",
                    "The nonce does not match any captured authorize request. The login may predate the capture, or ran in another tab."));
        }
        else
        {
            findings.Add(Low(sample, "ID token without nonce claim",
                "A nonce was sent on authorize but this ID token has none. ID tokens from a refresh_token grant may legitimately omit it; one from the authorize response must not."));
        }
    }

    /// <summary>
    /// Finds API calls that returned 2xx with a bearer JWT whose exp was already well past when the
    /// request was sent. A five-minute grace absorbs clock skew between browser and server.
    /// </summary>
    internal static List<RpTokenFinding> FindExpiredTokenAcceptance(IEnumerable<NetworkEntry> entries, RpTokenOptions options)
    {
        var findings = new List<RpTokenFinding>();
        var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in entries)
        {
            if (entry.IsTrowserGenerated || entry.StatusCode is < 200 or >= 300) continue;
            if (entry.Timestamp.Year < 2000) continue;
            if (!OidcIssuerDetector.TryGetHeader(entry.RequestHeaders, "Authorization", out var auth)
                || !auth.StartsWith("Bearer eyJ", StringComparison.OrdinalIgnoreCase))
                continue;
            var raw = JwtProbeHelpers.NormalizeBearerToken(auth["Bearer ".Length..]);
            if (string.IsNullOrEmpty(raw) || !TryParse(raw, out _, out var payload, out _)) continue;
            if (!IsInScope(payload, options)) continue;
            if (!payload.TryGetProperty("exp", out var expEl) || !expEl.TryGetInt64(out var exp)) continue;

            var sentUtc = entry.Timestamp.Kind == DateTimeKind.Local ? entry.Timestamp.ToUniversalTime() : entry.Timestamp;
            var sent = new DateTimeOffset(DateTime.SpecifyKind(sentUtc, DateTimeKind.Utc));
            var lateBy = sent.ToUnixTimeSeconds() - exp;
            if (lateBy <= 300) continue;
            if (!Uri.TryCreate(entry.Url, UriKind.Absolute, out var u) || !seenHosts.Add(u.Host)) continue;

            findings.Add(new RpTokenFinding
            {
                Severity = "medium",
                Title = "API returned 2xx for an expired bearer token",
                Description =
                    $"{entry.Method} {u.GetLeftPart(UriPartial.Path)} returned {entry.StatusCode} with a token that expired {lateBy / 60} min earlier. "
                    + "Either the API does not check exp, or this endpoint does not require authentication at all. Replay the request without the token to tell which.",
                Recommendation = "Validate exp (with small skew) on every API that accepts the token.",
                ArtifactLocation = $"header:authorization ({OAuthFlowTester.RedactAuthorizeUrl(entry.Url)})"
            });
        }

        return findings;
    }

    private static async Task<bool?> TryVerifySignatureAsync(
        AutomationContext ctx,
        string token,
        JsonElement header,
        JsonElement payload,
        RpTokenOptions options,
        CancellationToken ct)
    {
        var alg = header.TryGetProperty("alg", out var algEl) ? algEl.GetString() : null;
        if (string.IsNullOrEmpty(alg) || alg.Equals("none", StringComparison.OrdinalIgnoreCase))
            return null;
        // Entra Graph access tokens carry a header nonce that is hashed before signing; they are
        // not meant for the client to verify.
        if (header.TryGetProperty("nonce", out _)) return null;
        if (alg.StartsWith("HS", StringComparison.OrdinalIgnoreCase)) return null;

        var jwksUrl = ResolveJwksUrl(ctx, payload, options);
        if (string.IsNullOrEmpty(jwksUrl)) return null;

        var jwksBody = await FetchJwksAsync(ctx, jwksUrl, ct);
        if (string.IsNullOrEmpty(jwksBody)) return null;

        return VerifyWithJwks(token, jwksBody);
    }

    /// <summary>
    /// Verifies an RS*/PS*/ES* JWS against a JWKS document. Returns null when no key matches the kid
    /// and algorithm family (unknown kid, rotated key, unsupported algorithm), false only when a
    /// matching key exists and every one of them fails.
    /// </summary>
    internal static bool? VerifyWithJwks(string token, string jwksJson)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return null;
        JsonElement header;
        try { header = JsonDocument.Parse(JwtProbeHelpers.Base64UrlDecode(parts[0])).RootElement; }
        catch { return null; }

        var alg = header.TryGetProperty("alg", out var algEl) && algEl.ValueKind == JsonValueKind.String
            ? algEl.GetString() ?? ""
            : "";
        var family = alg.Length >= 2 ? alg[..2].ToUpperInvariant() : "";
        var kty = family switch { "RS" or "PS" => "RSA", "ES" => "EC", _ => null };
        if (kty == null) return null;
        var hash = alg[2..] switch
        {
            "256" => HashAlgorithmName.SHA256,
            "384" => HashAlgorithmName.SHA384,
            "512" => HashAlgorithmName.SHA512,
            _ => (HashAlgorithmName?)null
        };
        if (hash == null) return null;

        JsonElement keys;
        try
        {
            var root = JsonDocument.Parse(jwksJson).RootElement;
            if (!root.TryGetProperty("keys", out keys) || keys.ValueKind != JsonValueKind.Array) return null;
        }
        catch { return null; }

        var kid = header.TryGetProperty("kid", out var kidEl) && kidEl.ValueKind == JsonValueKind.String
            ? kidEl.GetString()
            : null;
        var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        byte[] signature;
        try { signature = JwtProbeHelpers.Base64UrlDecode(parts[2]); }
        catch { return false; }

        var candidates = 0;
        foreach (var key in keys.EnumerateArray())
        {
            if (!key.TryGetProperty("kty", out var ktyEl) || ktyEl.GetString() != kty) continue;
            if (!string.IsNullOrEmpty(kid))
            {
                if (!key.TryGetProperty("kid", out var keyKid) || keyKid.GetString() != kid) continue;
            }
            if (key.TryGetProperty("use", out var use) && use.GetString() is { } u && u != "sig") continue;

            candidates++;
            try
            {
                if (kty == "RSA" && VerifyRsa(key, signingInput, signature, hash.Value,
                        family == "PS" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1))
                    return true;
                if (kty == "EC" && VerifyEc(key, signingInput, signature, hash.Value))
                    return true;
            }
            catch { /* treat as failed for this key */ }
        }

        return candidates == 0 ? null : false;
    }

    private static bool VerifyRsa(JsonElement jwk, byte[] input, byte[] sig, HashAlgorithmName hash, RSASignaturePadding padding)
    {
        if (!jwk.TryGetProperty("n", out var nEl) || !jwk.TryGetProperty("e", out var eEl)) return false;
        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = JwtProbeHelpers.Base64UrlDecode(nEl.GetString()!),
            Exponent = JwtProbeHelpers.Base64UrlDecode(eEl.GetString()!)
        });
        return rsa.VerifyData(input, sig, hash, padding);
    }

    private static bool VerifyEc(JsonElement jwk, byte[] input, byte[] sig, HashAlgorithmName hash)
    {
        if (!jwk.TryGetProperty("x", out var xEl) || !jwk.TryGetProperty("y", out var yEl)
            || !jwk.TryGetProperty("crv", out var crvEl))
            return false;
        var curve = crvEl.GetString() switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => (ECCurve?)null
        };
        if (curve == null) return false;
        using var ec = ECDsa.Create(new ECParameters
        {
            Curve = curve.Value,
            Q = new ECPoint
            {
                X = JwtProbeHelpers.Base64UrlDecode(xEl.GetString()!),
                Y = JwtProbeHelpers.Base64UrlDecode(yEl.GetString()!)
            }
        });
        return ec.VerifyData(input, sig, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static string? ResolveJwksUrl(AutomationContext ctx, JsonElement payload, RpTokenOptions options)
    {
        var iss = payload.TryGetProperty("iss", out var issEl) && issEl.ValueKind == JsonValueKind.String
            ? issEl.GetString()?.TrimEnd('/')
            : null;

        if (options.DiscoveryConfiguration is { } cfg
            && (string.IsNullOrEmpty(iss) || string.IsNullOrEmpty(options.ExpectedIssuer)
                || IssuerMatches(iss, options.ExpectedIssuer)))
        {
            var fromDiscovery = OidcDiscoveryFetcher.GetString(cfg, "jwks_uri");
            if (!string.IsNullOrEmpty(fromDiscovery)) return fromDiscovery;
        }

        // A JWKS seen in the network log only counts when it is on the token issuer's host;
        // otherwise a page that loads two providers' keys would "fail" every token.
        var issHost = Uri.TryCreate(iss, UriKind.Absolute, out var issUri) ? issUri.Host : null;
        if (issHost != null)
        {
            foreach (var entry in ctx.Network.Entries.AsEnumerable().Reverse())
            {
                if (entry.StatusCode is >= 200 and < 300
                    && (entry.Url.Contains("jwks", StringComparison.OrdinalIgnoreCase)
                        || entry.Url.Contains("/certs", StringComparison.OrdinalIgnoreCase)
                        || entry.Url.Contains("/keys", StringComparison.OrdinalIgnoreCase))
                    && Uri.TryCreate(entry.Url, UriKind.Absolute, out var u)
                    && u.Host.Equals(issHost, StringComparison.OrdinalIgnoreCase))
                    return entry.Url;
            }
        }

        if (!string.IsNullOrEmpty(iss) && iss.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return $"{iss}/.well-known/jwks.json|{iss}/protocol/openid-connect/certs";

        return null;
    }

    private static async Task<string?> FetchJwksAsync(AutomationContext ctx, string? jwksUrl, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(jwksUrl)) return null;

        var urls = jwksUrl.Contains('|', StringComparison.Ordinal) ? jwksUrl.Split('|') : [jwksUrl];
        foreach (var url in urls)
        {
            try
            {
                var resp = await SecurityProbeHttp.FetchAsync(
                    ctx, url, "GET", null, null, 12000, includeBrowserCookies: false, ct);
                if (resp.Status is >= 200 and < 300 && !string.IsNullOrWhiteSpace(resp.Body))
                    return resp.Body;
            }
            catch { /* try next */ }
        }

        return null;
    }

    private static RpTokenFinding WithLocation(RpTokenFinding f, string location) =>
        new() { Severity = f.Severity, Title = f.Title, Description = f.Description, Recommendation = f.Recommendation, ArtifactLocation = location };

    private static RpTokenFinding Info(TokenSample s, string title, string desc) => Finding(s, "info", title, desc);
    private static RpTokenFinding Low(TokenSample s, string title, string desc) => Finding(s, "low", title, desc);
    private static RpTokenFinding Medium(TokenSample s, string title, string desc) => Finding(s, "medium", title, desc);
    private static RpTokenFinding High(TokenSample s, string title, string desc) => Finding(s, "high", title, desc);

    private static RpTokenFinding Finding(TokenSample s, string severity, string title, string desc) =>
        new()
        {
            Severity = severity,
            Title = title,
            Description = desc,
            ArtifactLocation = s.Location,
            Recommendation = severity is "high" or "critical"
                ? "Reject the token server-side; do not trust client-only checks."
                : null
        };
}
