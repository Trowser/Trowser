using System.Net;

namespace Trowser.Api;

public partial class TrowserApiServer
{
    private Task HandlePostPeerCanary(HttpListenerRequest request, HttpListenerResponse response) =>
        RespondAsync(request, response, BuildPeerCanaryAsync);

    /// <summary>
    /// Shared REST/MCP entry point for peer canaries. <c>action</c>: status (default) | add | remove |
    /// sightings | clear | enable | disable. Canaries persist in %APPDATA%; sightings are in-memory. Sends no requests.
    /// </summary>
    internal Task<object> BuildPeerCanaryAsync(JsonBody body)
    {
        var watch = _context.PeerCanaryWatch;
        var action = (body.GetString("action") ?? "status").Trim().ToLowerInvariant();
        var peer = body.GetString("peer")?.Trim();

        switch (action)
        {
            case "status":
                return Task.FromResult(watch.GetStatus());

            case "add":
            {
                if (string.IsNullOrWhiteSpace(peer))
                    throw new ApiCommandException(400, "peer is required: the peer session that owns the canary.");

                var values = body.GetStringArray("values") ?? [];
                var single = body.GetString("value");
                if (single != null) values.Insert(0, single);
                if (values.Count == 0) values.Add("");

                var added = new List<object>();
                try
                {
                    foreach (var value in values)
                    {
                        var canary = watch.Add(peer, value);
                        added.Add(new { peer = canary.Peer, value = canary.Value, generated = canary.Generated });
                    }
                }
                catch (ArgumentException ex)
                {
                    throw new ApiCommandException(400, ex.Message);
                }

                return Task.FromResult<object>(new { added, status = watch.GetStatus() });
            }

            case "remove":
            {
                if (string.IsNullOrWhiteSpace(peer))
                    throw new ApiCommandException(400, "peer is required.");
                var removed = watch.Remove(peer, body.GetString("value"));
                return Task.FromResult<object>(new { removed, status = watch.GetStatus() });
            }

            case "sightings":
            {
                var sinceId = body.GetInt("sinceId");
                var sightings = watch.GetSightings(sinceId > 0 ? sinceId : null, peer);
                return Task.FromResult<object>(new { status = watch.GetStatus(), sightings });
            }

            case "clear":
                watch.ClearSightings();
                return Task.FromResult(watch.GetStatus());

            case "enable":
                watch.Enabled = true;
                return Task.FromResult(watch.GetStatus());

            case "disable":
                watch.Enabled = false;
                return Task.FromResult(watch.GetStatus());

            default:
                throw new ApiCommandException(400,
                    "action must be one of: status, add, remove, sightings, clear, enable, disable.");
        }
    }
}
