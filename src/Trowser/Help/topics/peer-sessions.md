---
id: peer-sessions
title: Peer sessions
chapter: Dialogs
order: 80
related: [authz-shadow, race-lab, endpoint-probe]
---
### Why it is useful

Can user A see user B's data? To find out you need both users at once. Peers are extra Trowser sessions, each logged in as someone else.

### How to use it

1. **+ Add peer**, then **Launch** (or **Launch all**). Log in as another user in each peer.
2. Tick **Use for tests** on peers that BOLA tests and [Live Authz Shadow](#authz-shadow) should use.
3. **Test BOLA** replays your requests as the peers and reports what they could reach.
4. **Mirror Mode** repeats what you do here in all mirrored peers.
