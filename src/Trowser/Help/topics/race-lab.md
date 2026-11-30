---
id: race-lab
title: Race Lab
chapter: Dialogs
order: 90
related: [peer-sessions, request-editor]
---
### Why it is useful

Redeem a voucher twice, overdraw an account, book the last seat twice: race conditions happen when requests arrive at the same moment. They are difficult to test by hand and easy to provoke here. If you want to use many user threads, use JMeter or similar instead.

### How to use it

1. Pick a preset, or add requests with **From network log…** or **Add manually…**.
2. Give each request a role: *observe*, *mutate*, or *check*, and optionally a regex for a successful response.
3. **Run**. Trowser syncs, takes a baseline, then sends the requests in tight bursts and lists **Findings**. **Ask AI** on a finding gets a second opinion.

### Tips

Races change server data. Use test accounts and a test environment.
