---
id: safety-modes
title: Safety modes
chapter: Concepts
order: 10
related: [settings, endpoint-probe, ai-assistant]
---
### Why it is useful

Some tests change data on the server: they create, edit, or delete. That is fine in a test environment and harmful in production. Safety modes decide how far Trowser's probes may go.

### How to use it

- **Safe** — read-only probes.
- **Active** — also probes that may change server state.
- **Aggressive** — also stress and load. Only where you are allowed to break things.

Choose the mode in the dialog that runs the probe, for example [Endpoint Probe](#endpoint-probe). Check it before you run: the Endpoint Probe starts at **Active**.

### Tips

*Safe mode* in [Settings](#settings) is something else: it blocks scripts, JavaScript, mocks, and cookie changes for the whole session. Use it when you browse sites you do not trust.
