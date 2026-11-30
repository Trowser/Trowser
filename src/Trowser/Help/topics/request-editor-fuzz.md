---
id: request-editor-fuzz
title: Fuzzing a request
chapter: Dialogs
order: 20
related: [request-editor, test-data, safety-modes]
---
### Why it is useful

Fuzzing sends many variations of one request to see what breaks: long strings, odd characters, injections. A crash, an error page, or an unusual response time is a lead.

### How to use it

1. **Load from Compose** brings in the request from the Compose tab.
2. Select a part of the request and click **Add §** to mark it as a place to vary. **Auto §** is Trowser's best suggestion. **Clear §** removes the marks.
3. Choose payloads and start. Responses that differ from the baseline are marked as interesting.

### Tips

Fuzzing sends a lot of requests. Only fuzz systems you are allowed to test.
