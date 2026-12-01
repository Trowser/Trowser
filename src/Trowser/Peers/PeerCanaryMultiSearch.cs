namespace Trowser.Peers;

/// <summary>Case-insensitive multi-pattern search — one pass over <paramref name="text"/> for all canaries.</summary>
internal sealed class PeerCanaryMultiSearch
{
    private sealed class Node
    {
        public readonly Dictionary<char, Node> Next = new();
        public Node? Fail;
        public readonly List<int> Output = [];
    }

    private readonly Node _root = new();
    private readonly PeerCanary[] _patterns;
    private readonly int[] _patternLengths;

    public PeerCanaryMultiSearch(IReadOnlyList<PeerCanary> canaries)
    {
        _patterns = canaries.ToArray();
        _patternLengths = new int[_patterns.Length];

        for (var i = 0; i < _patterns.Length; i++)
        {
            var value = _patterns[i].Value;
            _patternLengths[i] = value.Length;
            var node = _root;
            foreach (var ch in value)
            {
                var c = char.ToUpperInvariant(ch);
                if (!node.Next.TryGetValue(c, out var next))
                {
                    next = new Node();
                    node.Next[c] = next;
                }
                node = next;
            }
            node.Output.Add(i);
        }

        BuildFailureLinks();
    }

    private void BuildFailureLinks()
    {
        var queue = new Queue<Node>();
        foreach (var child in _root.Next.Values)
        {
            child.Fail = _root;
            queue.Enqueue(child);
        }

        while (queue.Count > 0)
        {
            var node = queue.Dequeue();
            foreach (var (c, child) in node.Next)
            {
                queue.Enqueue(child);
                var fail = node.Fail ?? _root;
                while (fail != _root && !fail.Next.ContainsKey(c))
                    fail = fail.Fail ?? _root;
                child.Fail = fail.Next.TryGetValue(c, out var f) ? f : _root;
                foreach (var idx in child.Fail.Output)
                    child.Output.Add(idx);
            }
        }
    }

    /// <summary>First match per pattern still in <paramref name="remaining"/> (OrdinalIgnoreCase).</summary>
    public void FindFirst(string text, List<(PeerCanary Canary, int Index)> matches, HashSet<int> remaining)
    {
        matches.Clear();
        if (text.Length == 0 || _patterns.Length == 0) return;

        var state = _root;
        for (var i = 0; i < text.Length; i++)
        {
            var c = char.ToUpperInvariant(text[i]);
            while (state != _root && !state.Next.ContainsKey(c))
                state = state.Fail ?? _root;
            if (state.Next.TryGetValue(c, out var next))
                state = next;

            foreach (var pi in state.Output)
            {
                if (!remaining.Contains(pi)) continue;

                var start = i - _patternLengths[pi] + 1;
                if (start < 0) continue;
                if (!text.AsSpan(start, _patternLengths[pi]).Equals(_patterns[pi].Value, StringComparison.OrdinalIgnoreCase))
                    continue;

                remaining.Remove(pi);
                matches.Add((_patterns[pi], start));
            }
        }
    }
}