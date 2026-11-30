---
id: script-console
title: Script Console
chapter: Panels
order: 30
shortcut: Ctrl+0
related: [quicktests, recording, endpoint-probe, automation]
---
### Why it is useful

Some checks are faster to write than to click: try 50 inputs, read every link, assert a value. C# scripts drive the same browser you test in.

### How to use it

- Type a script and press **Run** (Ctrl+Enter). **Pause** and **Stop** control a running script.
- **Quicktests** runs ready-made tests. See [Quicktests](#quicktests).
- **Help** opens the [Script Console Help](trowser://script-help): every script command, with examples. **Load** and **Save** handle `.csx` files.
- **Endpoints** opens the [Endpoint Probe](#endpoint-probe) for API calls seen in the network log.
- **Watch** reruns the script on every page navigation.
- **Clear All** resets all test state: console, network log, cookies, mocks, intercepts, assertions, storage.
