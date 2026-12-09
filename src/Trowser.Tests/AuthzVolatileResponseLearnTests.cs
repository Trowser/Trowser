using Trowser.Security;
using Xunit;

namespace Trowser.Tests;

public class AuthzVolatileResponseLearnTests
{
  private static readonly AuthzBodyMatchOptions JsonOptions = new()
  {
    Strategy = AuthzBodyMatchStrategy.NormalizedJson
  };

  [Fact]
  public void learn_json_rotating_token_field()
  {
    const string a = """{"ok":true,"csrf":"aaabbbcccdddeeefffggg1111"}""";
    const string b = """{"ok":true,"csrf":"zzzbbbcccdddeeefffggg2222"}""";

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.False(learn.Unstable);
    Assert.Contains("csrf", learn.JsonIgnoreFields);

    var probe = """{"ok":true,"csrf":"tamperedValueHere12"}""";
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, probe, learn, JsonOptions, null));
  }

  [Fact]
  public void discover_masks_short_html_attribute_value()
  {
    const string a = """<input name="__VIEWSTATE" value="aaaaaaaaaaaaaaaa11"/>""";
    const string b = """<input name="__VIEWSTATE" value="bbbbbbbbbbbbbbbb22"/>""";

    var masks = AuthzVolatileResponseLearn.DiscoverAnchoredTokenMasks(a, b);
    Assert.NotEmpty(masks);
  }

  [Fact]
  public void learn_html_hidden_viewstate_rotates()
  {
    var viewStateA = new string('A', 9_990) + "1111";
    var viewStateB = new string('B', 9_990) + "2222";
    var a = $"""<html><input name="__VIEWSTATE" value="{viewStateA}"/><p>hello</p></html>""";
    var b = $"""<html><input name="__VIEWSTATE" value="{viewStateB}"/><p>hello</p></html>""";

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.False(learn.Unstable);
    Assert.NotEmpty(learn.TokenMasks);

    var probe = $"""<html><input name="__VIEWSTATE" value="tampered{new string('X', 12)}9999"/><p>hello</p></html>""";
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, probe, learn, JsonOptions, null));
  }

  [Fact]
  public void readable_text_diff_is_not_masked()
  {
    const string a = """{"user":"alice-alice-alice"}""";
    const string b = """{"user":"guest-guest-guest"}""";

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.DoesNotContain("user", learn.JsonIgnoreFields);
    Assert.Empty(learn.TokenMasks);

    Assert.False(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, b, learn, JsonOptions, null));
  }

  [Fact]
  public void scrub_echoed_request_token()
  {
    const string token = "JtYoYl9LhYF7NxNBVRGpfP0Wd8nyJoH4nwuKCu_plKxgWZalfPJq-G4PUfFnDFuIbxoF3V40V1D8YsVljtnF-1zBP1_XLfY6y6UKabjNteeDEGDgWzr7BqnIq1W44IZICi2J97cctTz2tLE1HrWkwQ2";
    const string tampered = "JtYoYl9LhYF7NxNBVRGpfP0Wd8nyJoH4nwuKCu_plKxgWZalfPJq-G4PUfFnDFuIbxoF3V40V1D8YsVljtnF-1zBP1_XLfY6y6UKabjNteeDEGDgWzr7BqnIq1W44IZICi2J97cctTz2tLE1HrWkwa";

    var baseline = $$"""{"ok":true,"echo":"{{token}}"}""";
    var probe = $$"""{"ok":true,"echo":"{{tampered}}"}""";
    var learn = AuthzVolatileResponseLearn.Learn(baseline, baseline);

    var scrub = new[] { token, tampered };
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(baseline, probe, learn, JsonOptions, scrub));
  }

  [Fact]
  public void too_many_masks_marks_unstable()
  {
    var a = string.Concat(Enumerable.Range(0, 20).Select(i => $"""<meta data-t{i}="{new string('a', 18)}{i:00}"/>"""));
    var b = string.Concat(Enumerable.Range(0, 20).Select(i => $"""<meta data-t{i}="{new string('b', 18)}{i:00}"/>"""));

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.True(learn.Unstable);
    Assert.False(learn.HasEffectiveMasks);
  }

  [Fact]
  public void learn_script_tag_data_context_token_with_sibling_data_attrs()
  {
    const string tokA =
      "v1.eyJwcm9qZWN0X2lkIjoibG92cF80YzhhNTBrN2VnOXQ4OXo0MGY5bXBqNjJiNCIsImFydGlmYWN0X2tpbmQiOiJkd2xfY29udGVudF9oYXNoIiwiYXJ0aWZhY3RfaWQiOiIyNTM3YTE3YjgwMDcyODk4OTM1OGY1Mjc2N2IwOGE5ZDA2MmQzNDQ0YzFiOTdmZmI2Njc2NTQ4MzQ5YWFiMTZlIiwiY29tbWl0X3NoYSI6ImZmMTgyZTFhNjIwODhjNDlhYzA3MGQ2ODZlMDYwOTIzZWNmYWYxZmIiLCJleHAiOjE3OTkzOTUyNjN9.8pW7OBSXiGdzIWHU9s8zT-x_dxEr_FIgBdJxZqcV5M0";
    const string tokB =
      "v1.eyJwcm9qZWN0X2lkIjoibG92cF80YzhhNTBrN2VnOXQ4OXo0MGY5bXBqNjJiNCIsImFydGlmYWN0X2tpbmQiOiJkd2xfY29udGVudF9oYXNoIiwiYXJ0aWZhY3RfaWQiOiIyNTM3YTE3YjgwMDcyODk4OTM1OGY1Mjc2N2IwOGE5ZDA2MmQzNDQ0YzFiOTdmZmI2Njc2NTQ4MzQ5YWFiMTZlIiwiY29tbWl0X3NoYSI6ImZmMTgyZTFhNjIwODhjNDlhYzA3MGQ2ODZlMDYwOTIzZWNmYWYxZmIiLCJleHAiOjE3OTkzOTU0ODd9.zJZfx3YOXc1QgnciVg6Njw2Pm0sR1XANpm6EFRmDa8E";
    var a =
      $"""<script data-artifact-kind="dwl_content_hash" data-artifact-id="2537a17b800728989358f52767b08a9d062d3444c1b97ffb6676548349aab16e" data-commit-sha="ff182e1a62088c49ac070d686e060923ecfaf1fb" data-context-token="{tokA}" data-autocapture="1" data-consent="1"></script>""";
    var b =
      $"""<script data-artifact-kind="dwl_content_hash" data-artifact-id="2537a17b800728989358f52767b08a9d062d3444c1b97ffb6676548349aab16e" data-commit-sha="ff182e1a62088c49ac070d686e060923ecfaf1fb" data-context-token="{tokB}" data-autocapture="1" data-consent="1"></script>""";

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.False(learn.Unstable);
    Assert.Contains(learn.TokenMasks, m => m.Anchor.Equals("data-context-token=\"", StringComparison.OrdinalIgnoreCase));

    var probe =
      $"""<script data-artifact-kind="dwl_content_hash" data-artifact-id="2537a17b800728989358f52767b08a9d062d3444c1b97ffb6676548349aab16e" data-commit-sha="ff182e1a62088c49ac070d686e060923ecfaf1fb" data-context-token="{tokA[..^4]}ZZZZ" data-autocapture="1" data-consent="1"></script>""";
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, probe, learn, JsonOptions, null));
  }

  [Fact]
  public void learn_data_context_token_jwt_rotates()
  {
    const string tokA =
      "v1.eyJwcm9qZWN0X2lkIjoibG92cF80YzhhNTBrN2VnOXQ4OXo0MGY5bXBqNjJiNCIsImFydGlmYWN0X2tpbmQiOiJkd2xfY29udGVudF9oYXNoIiwiYXJ0aWZhY3RfaWQiOiIyNTM3YTE3YjgwMDcyODk4OTM1OGY1Mjc2N2IwOGE5ZDA2MmQzNDQ0YzFiOTdmZmI2Njc2NTQ4MzQ5YWFiMTZlIiwiY29tbWl0X3NoYSI6ImZmMTgyZTFhNjIwODhjNDlhYzA3MGQ2ODZlMDYwOTIzZWNmYWYxZmIiLCJleHAiOjE3OTkzOTQ1NzB9.gvZoIVXqZ_e219F6NcQaf5NDSi65pgKjVgSs8pnpgdk";
    const string tokB =
      "v1.eyJwcm9qZWN0X2lkIjoibG92cF80YzhhNTBrN2VnOXQ4OXo0MGY5bXBqNjJiNCIsImFydGlmYWN0X2tpbmQiOiJkd2xfY29udGVudF9oYXNoIiwiYXJ0aWZhY3RfaWQiOiIyNTM3YTE3YjgwMDcyODk4OTM1OGY1Mjc2N2IwOGE5ZDA2MmQzNDQ0YzFiOTdmZmI2Njc2NTQ4MzQ5YWFiMTZlIiwiY29tbWl0X3NoYSI6ImZmMTgyZTFhNjIwODhjNDlhYzA3MGQ2ODZlMDYwOTIzZWNmYWYxZmIiLCJleHAiOjE3OTkzOTQ1OTN9.b8XbUDJWXhkfmWhviZ0V-r6sWwi5Z8GPbQs8kO6JqJk";

    var a = $$"""<motion.div data-context-token="{{tokA}}">content</motion.div>""";
    var b = $$"""<motion.div data-context-token="{{tokB}}">content</motion.div>""";

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.False(learn.Unstable);
    Assert.Contains(learn.TokenMasks, m => m.Anchor.Equals("data-context-token=\"", StringComparison.OrdinalIgnoreCase));

    var probe = $$"""<motion.div data-context-token="v1.tamperedPayload9999.signature9">content</motion.div>""";
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, probe, learn, JsonOptions, null));
  }

  [Fact]
  public async Task learn_live_homepage_data_context_token_rotates()
  {
    if (!string.Equals(Environment.GetEnvironmentVariable("TROWSER_LIVE_HTTP_TESTS"), "1", StringComparison.Ordinal))
      return;

    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
    var r1 = await http.GetStringAsync("https://aivarmland.se/");
    await Task.Delay(300);
    var r2 = await http.GetStringAsync("https://aivarmland.se/");

    var masks = AuthzVolatileResponseLearn.DiscoverQuotedHtmlAttributeMasks(r1, r2);
    var learn = AuthzVolatileResponseLearn.Learn(r1, r2);
    Assert.False(learn.Unstable);
    Assert.Contains(
      masks,
      m => m.Anchor.Contains("context-token", StringComparison.OrdinalIgnoreCase));
    Assert.Contains(
      learn.TokenMasks,
      m => m.Anchor.Contains("context-token", StringComparison.OrdinalIgnoreCase));
  }

  [Fact]
  public void learn_identical_jwt_context_token_still_masks_v1_envelope()
  {
    const string tok =
      "v1.eyJwcm9qZWN0X2lkIjoibG92cF80YzhhNTBrN2VnOXQ4OXo0MGY5bXBqNjJiNCIsImFydGlmYWN0X2tpbmQiOiJkd2xfY29udGVudF9oYXNoIiwiYXJ0aWZhY3RfaWQiOiIyNTM3YTE3YjgwMDcyODk4OTM1OGY1Mjc2N2IwOGE5ZDA2MmQzNDQ0YzFiOTdmZmI2Njc2NTQ4MzQ5YWFiMTZlIiwiY29tbWl0X3NoYSI6ImZmMTgyZTFhNjIwODhjNDlhYzA3MGQ2ODZlMDYwOTIzZWNmYWYxZmIiLCJleHAiOjE3OTkzOTUyNjN9.8pW7OBSXiGdzIWHU9s8zT-x_dxEr_FIgBdJxZqcV5M0";
    var html = $$"""<script data-context-token="{{tok}}"></script>""";

    var learn = AuthzVolatileResponseLearn.Learn(html, html);
    Assert.Contains(learn.TokenMasks, m => m.Anchor.Equals("data-context-token=\"", StringComparison.OrdinalIgnoreCase));

    var probe = html.Replace(tok, tok[..^4] + "ZZZZ", StringComparison.Ordinal);
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(html, probe, learn, JsonOptions, null));
  }

  [Fact]
  public void learned_json_field_keeps_default_ignore_fields()
  {
    const string a = """{"ok":true,"csrf":"aaabbbcccdddeeefffggg1111","timestamp":1000}""";
    const string b = """{"ok":true,"csrf":"zzzbbbcccdddeeefffggg2222","timestamp":1000}""";

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.Contains("csrf", learn.JsonIgnoreFields);

    const string probe = """{"ok":true,"csrf":"qqqbbbcccdddeeefffggg3333","timestamp":2000}""";
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, probe, learn, JsonOptions, null));
  }

  [Fact]
  public void learned_attribute_mask_does_not_hide_readable_values()
  {
    const string a = """<input name="csrf" value="aaabbbcccdddeeefffggg1111"/><input name="email" value="alice@example.com"/>""";
    const string b = """<input name="csrf" value="zzzbbbcccdddeeefffggg2222"/><input name="email" value="alice@example.com"/>""";

    var learn = AuthzVolatileResponseLearn.Learn(a, b);
    Assert.Contains(learn.TokenMasks, m => m.Anchor == "value=\"");

    const string sameUser = """<input name="csrf" value="qqqbbbcccdddeeefffggg3333"/><input name="email" value="alice@example.com"/>""";
    Assert.True(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, sameUser, learn, JsonOptions, null));

    const string otherUser = """<input name="csrf" value="qqqbbbcccdddeeefffggg3333"/><input name="email" value="guest@example.com"/>""";
    Assert.False(AuthzVolatileResponseLearn.BodiesMatchForAuthControl(a, otherUser, learn, JsonOptions, null));
  }

  [Fact]
  public void is_token_like_accepts_viewstate_shape()
  {
    Assert.True(AuthzVolatileResponseLearn.IsTokenLike("9129028420033345509:4298321865666795035"));
    Assert.False(AuthzVolatileResponseLearn.IsTokenLike("alice"));
  }
}