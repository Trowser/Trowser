---
id: authz-shadow
title: Live Authz Shadow
chapter: Dialogs
order: 100
related: [peer-sessions, auth-control-results]
---
### Why it is useful

Access-control bugs are found by asking, for every request: *would another user get this too?* The shadow asks that for you, in the background, while you browse as usual.

### How to use it

1. Register at least one peer in [Peer sessions](#peer-sessions).
2. Tick **Enabled** and browse normally.
3. Each row is one endpoint. Classify results under **Needs classification** (**Apply**).
4. **Export** / **Import** keep classifications for later; **Clear results** drops them.

[Peer canaries](#peer-canaries) sightings also appear here as confirmed leaks, with the response where the canary was seen.

### Tips

Results are leads needing your judgment — a lot of requests should be the same for differernt users.
