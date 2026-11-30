---
id: breakpoint-hit
title: Breakpoint
chapter: Dialogs
order: 40
related: [network-intercept, request-editor]
---
### Why it is useful

A paused request can be changed before the server sees it, and the response before the page sees it. This tests what the server and the page do with input they do not expect.

### How to use it

- **Forward** sends the request on, as it is or after your edits.
- **Forward & Edit Response** lets you change the answer before the page gets it; **Send to Browser** delivers it.
- **Replay** sends the request again. **Abort** cancels it.
