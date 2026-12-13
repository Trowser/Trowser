using System.Text.Json;

namespace Trowser.Laws;

/// <summary>Mining glue: the bounded page sample taken after a Light Shadow run.</summary>
public sealed partial class LawService
{
    /// <summary>
    /// Read-only page sample for the miner: stable-selector elements (single landmarks, <c>[data-testid]</c>,
    /// non-generated <c>#id</c>, and unique non-generated classes holding a short number) with their text, one
    /// selector per element, and table columns with cell texts.
    /// Bounded so a huge page costs the same as a small one. Page content is data only: the miner
    /// escapes everything it puts in Law code.
    /// </summary>
    internal const string PageSampleJs = """
      (function(){
        var MAX_ITEMS = 250, MAX_TABLES = 6, MAX_COLS = 12, MAX_ROWS = 50, MAX_TEXT = 120;
        function txt(el){ var t = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim(); return t.length > MAX_TEXT ? t.slice(0, MAX_TEXT) : t; }
        function stableId(id){ return /^[A-Za-z][\w-]{0,79}$/.test(id) && !/\d{3,}/.test(id) && !/^(ember|ext-|ui-id-|mui-|radix-|headlessui-|react-|rc-|cdk-|mat-|ng-)/i.test(id); }
        function stableTestId(v){ return /^[\w.:-]{1,80}$/.test(v) && !/\d{4,}/.test(v); }
        function stableClass(c){
          if (!/^[A-Za-z][\w-]{1,59}$/.test(c) || /\d{3,}/.test(c)) return false;
          if (/^(css-|sc-|jsx-|emotion-|svelte-|tw-|ng-|js-|is-|has-)/i.test(c)) return false;
          if (/^(active|selected|hidden|show|open|disabled|focus|hover)$/i.test(c)) return false;
          var last = c.split(/[-_]/).pop();
          return !(last.length >= 5 && /\d/.test(last) && /[A-Za-z]/.test(last));
        }
        var items = [], seen = {}, seenEl = new Set();
        function add(sel, el){ if (items.length >= MAX_ITEMS || seen[sel] || seenEl.has(el)) return; seen[sel] = 1; seenEl.add(el); items.push({ Selector: sel, Text: txt(el) }); }
        ['h1','nav','main','header','footer'].forEach(function(tag){ var all = document.getElementsByTagName(tag); if (all.length === 1) add(tag, all[0]); });
        var tids = document.querySelectorAll('[data-testid]');
        for (var i = 0; i < tids.length && items.length < MAX_ITEMS; i++) {
          var v = tids[i].getAttribute('data-testid');
          if (stableTestId(v) && document.querySelectorAll('[data-testid="' + v + '"]').length === 1) add('[data-testid="' + v + '"]', tids[i]);
        }
        var ids = document.querySelectorAll('[id]');
        for (var j = 0; j < ids.length && items.length < MAX_ITEMS; j++) {
          var id = ids[j].id;
          if (stableId(id) && document.querySelectorAll('#' + id).length === 1) add('#' + id, ids[j]);
        }
        // Class-only markup: a short value with a digit in an element whose class is unique on the page.
        var classCount = {}, classEl = {}, all = document.body ? document.body.getElementsByTagName('*') : [];
        for (var m = 0; m < all.length && m < 5000; m++) {
          var cl = all[m].classList;
          for (var q = 0; q < cl.length; q++) { var c = cl[q]; classCount[c] = (classCount[c] || 0) + 1; classEl[c] = all[m]; }
        }
        Object.keys(classCount).forEach(function(c){
          if (items.length >= MAX_ITEMS || classCount[c] !== 1 || !stableClass(c)) return;
          var el = classEl[c];
          if (el.children.length > 2) return;
          var t = txt(el);
          if (t.length > 0 && t.length <= 40 && /\d/.test(t)) add('.' + c, el);
        });
        var columns = [];
        var tables = document.querySelectorAll('table');
        for (var t = 0, used = 0; t < tables.length && used < MAX_TABLES; t++) {
          var tb = tables[t], tsel = null;
          if (tb.id && stableId(tb.id)) tsel = '#' + tb.id;
          else if (tb.getAttribute('data-testid') && stableTestId(tb.getAttribute('data-testid'))) tsel = 'table[data-testid="' + tb.getAttribute('data-testid') + '"]';
          else if (tables.length === 1) tsel = 'table';
          if (!tsel) continue;
          var rows = tb.querySelectorAll(':scope > tbody > tr');
          if (rows.length === 0) continue;
          var n = rows[0].children.length, regular = true;
          for (var r = 0; r < rows.length && r < MAX_ROWS; r++) {
            var cells = rows[r].children;
            if (cells.length !== n) { regular = false; break; }
            for (var c = 0; c < cells.length; c++) if (cells[c].tagName !== 'TD' || cells[c].colSpan > 1) { regular = false; break; }
            if (!regular) break;
          }
          if (!regular || n === 0) continue;
          used++;
          var heads = tb.querySelectorAll(':scope > thead > tr:last-child > th');
          for (var k = 0; k < n && k < MAX_COLS; k++) {
            var col = { Rows: tsel + ' tbody tr', Index: k + 1, Header: heads.length === n ? txt(heads[k]) : '', Cells: [] };
            for (var r2 = 0; r2 < rows.length && r2 < MAX_ROWS; r2++) col.Cells.push(txt(rows[r2].children[k]));
            columns.push(col);
          }
        }
        return JSON.stringify({ Url: location.href, Items: items, Columns: columns });
      })()
      """;

    /// <summary>Takes one page sample for the miner. Never throws: mining is best effort.</summary>
    private async Task SampleForMiningAsync(CancellationToken ct)
    {
        if (_context == null || _shadow == null || !_shadow.Config.LawsMiningEnabled)
            return;
        try
        {
            ct.ThrowIfCancellationRequested();
            var raw = await _context.ExecuteJs(PageSampleJs);
            if (string.IsNullOrWhiteSpace(raw))
                return;
            var sample = JsonSerializer.Deserialize<LawPageSample>(UnwrapJsString(raw));
            if (sample != null)
            {
                Miner.ObservePage(sample);
                Miner.RankAndPropose();
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            /* page navigated away, JS blocked, malformed result: skip this sample */
        }
    }

    /// <summary>
    /// What an LLM author may build a Law from: the open page's URL and title, elements with stable selectors and
    /// their text, and the page's recent first-party JSON endpoints with their top-level fields. Null without an
    /// http(s) page. Bounded; page text is quoted data for the prompt, never code.
    /// </summary>
    public async Task<string?> BuildAuthoringContextAsync(CancellationToken ct = default)
    {
        if (_context == null)
            return null;
        string url;
        try { url = await _context.GetCurrentUrl(); }
        catch { return null; }
        if (!IsHttpDocumentUrl(url) || !Uri.TryCreate(url, UriKind.Absolute, out var page))
            return null;

        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"Page URL: {url}");
        sb.AppendLine($"Host for Site(...): {page.Host}");
        try { sb.AppendLine($"Title: {Clip(await _context.GetTitle(), 100)}"); }
        catch { /* title is optional */ }

        try
        {
            ct.ThrowIfCancellationRequested();
            var raw = await _context.ExecuteJs(PageSampleJs);
            var sample = string.IsNullOrWhiteSpace(raw) ? null : JsonSerializer.Deserialize<LawPageSample>(UnwrapJsString(raw));
            if (sample is { Items.Count: > 0 })
            {
                sb.AppendLine("Elements with stable selectors (selector = current text):");
                foreach (var item in sample.Items.Take(60))
                    sb.AppendLine($"- {item.Selector} = {JsonSerializer.Serialize(Clip(item.Text, 60))}");
            }
            if (sample is { Columns.Count: > 0 })
            {
                sb.AppendLine("Table columns (row selector, column index, header):");
                foreach (var col in sample.Columns.Take(20))
                    sb.AppendLine($"- {col.Rows} td:nth-child({col.Index}) {JsonSerializer.Serialize(Clip(col.Header, 40))}");
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            /* page may block scripts; the URL and endpoints still help */
        }

        var endpoints = _context.Network.PageEntries
            .Where(e => e.StatusCode is >= 200 and < 300
                        && e.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase)
                        && LawPathMatch.SameSite(page.Host, string.IsNullOrEmpty(e.Host) ? page.Host : e.Host))
            .Reverse()
            .GroupBy(e => e.Method + " " + LawMiner.NormalizeEndpointPath(e.Url), StringComparer.Ordinal)
            .Take(15)
            .ToList();
        if (endpoints.Count > 0)
        {
            sb.AppendLine("Recent JSON endpoints (pattern for OnResponse / p.Response: top-level fields):");
            foreach (var g in endpoints)
                sb.AppendLine($"- {g.Key}: {string.Join(", ", TopLevelFields(g.First().ResponseBody).Take(15))}");
        }
        return sb.ToString();

        static string Clip(string? s, int max)
        {
            s = (s ?? "").Replace('\r', ' ').Replace('\n', ' ').Trim();
            return s.Length <= max ? s : s[..max] + "…";
        }

        static IEnumerable<string> TopLevelFields(string? body)
        {
            if (string.IsNullOrWhiteSpace(body) || body.Length > 2_000_000)
                return [];
            try
            {
                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() > 0)
                    root = root[0];
                return root.ValueKind == JsonValueKind.Object
                    ? root.EnumerateObject().Select(p => $"{p.Name} ({p.Value.ValueKind.ToString().ToLowerInvariant()})").ToList()
                    : [];
            }
            catch (JsonException)
            {
                return [];
            }
        }
    }

    /// <summary>Ranks everything observed so far now (instead of waiting for the next periodic pass).</summary>
    public IReadOnlyList<LawProposal> MineNow(int minObservations = 5)
    {
        Miner.RankAndPropose(Math.Max(1, minObservations));
        return Proposals.Proposals;
    }

    /// <summary>
    /// Empties the proposal list without accepting or rejecting anything, and makes the miner forget what it
    /// observed so the same proposals do not come straight back. Returns how many proposals were removed.
    /// </summary>
    public int ClearProposals()
    {
        Miner.Reset();
        return Proposals.Clear();
    }

    /// <summary>
    /// Writes a pending proposal into the user's <c>mined-&lt;host&gt;.csx</c> and removes it from the list.
    /// <paramref name="severity"/> overrides the proposal's severity. Null when the id is unknown;
    /// throws when the file cannot be written (the proposal then stays pending).
    /// </summary>
    public async Task<(LawProposal Proposal, string? Path)?> AcceptProposalAsync(
        string id, Trowser.Security.Severity? severity = null, CancellationToken ct = default)
    {
        var proposal = Proposals.Get(id);
        if (proposal == null)
            return null;
        if (severity is { } s)
            proposal = proposal.WithCode(LawMinerCode.WithSeverity(proposal.Code, s));
        var path = await AppendProposalToUserLawsAsync(proposal, ct);
        Proposals.Accept(id);
        return (proposal, path);
    }
}
