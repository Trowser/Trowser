---
id: network-intercept
title: Network Interception
chapter: Dialogs
order: 30
related: [breakpoint-hit, status-bar, request-editor]
---
### Why it is useful

How does the page behave when the server is slow, returns an error, or sends odd data? Mocks and breakpoints let you find out without changing the server.

### How to use it

- **Mocks** — enter a **URL Pattern**, **Status**, **Body**, and optional **Delay ms**, then **Add Mock**. Matching requests get your response.
- **Breakpoints** — enter a **URL Regex** and **Method**, then **Add Breakpoint**. Matching requests pause so you can inspect and change them. See [Breakpoint](#breakpoint-hit).
- **Export…** / **Import…** save and share rules.

### Tips

**Net** in the status bar shows when rules are active. Clear them when you are done, or later results will confuse you.
