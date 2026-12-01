---
id: peer-canaries
title: Peer canaries
chapter: Dialogs
order: 85
related: [peer-sessions, authz-shadow]
---
### Why it is useful

Live Authz Shadow only checks requests you make. Another user's data can still reach you through search, feeds, notifications, exports, or WebSocket messages. A canary is a value that belongs to one peer. If it turns up in this session, that user's data leaked to you, wherever it came from.

### How to use it

1. In [Peer sessions](#peer-sessions), click **Canaries…** on a peer's row.
2. **Generate and copy**, then paste the value in the peer's window into something only that user should see: a note title, a comment, a display name. Or type a value you already know, such as the peer's email, and click **Add**.
3. Browse as yourself. Every response, event stream, and received WebSocket message in this window is searched for the peer's canaries.
4. Sightings are listed here, added to [Live Authz Shadow](#authz-shadow) as a confirmed leak, and raised as a Shadow finding.

### Tips

- Adding a canary turns watching on. **Watch for peer canaries** turns it off for all peers; the canaries stay.
- Matching ignores case and also looks inside JSON, HTML-entity, and URL encoding. Values need at least 6 characters.
- Canaries are kept until Trowser closes.
