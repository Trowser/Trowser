---
id: endpoint-probe
title: Endpoint Probe
chapter: Dialogs
order: 60
related: [safety-modes, auth-control-results, peer-sessions]
---
### Why it is useful

The API calls behind a page are where many security bugs live. The probe shows the endpoints Trowser fins interesting, so you can do more tests on them. If a request is missing, you can copy as cURL from developer tools (F12) and import in Network Request Editor.

### How to use it

1. Browse the application first, so the network log has endpoints.
2. Select endpoints and probes.
3. Choose **Safety** and **Depth**, then run. Results appear in the Script Console output.

### Tips

**Safety** starts at **Active**, which may change data on the server. Choose **Safe** on systems where that is not allowed. See [Safety modes](#safety-modes).
