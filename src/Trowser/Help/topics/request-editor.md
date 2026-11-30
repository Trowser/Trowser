---
id: request-editor
title: HTTP Request Editor
chapter: Dialogs
order: 10
shortcut: Ctrl+Shift+R
related: [request-editor-fuzz, header-override, network-intercept]
---
### Why it is useful

The page only sends what its buttons allow. Many bugs hide in what it *doesn't* send: a changed id, a missing field, a different method. Here you edit a request and send it yourself.

### How to use it

- **Compose** — method, URL, headers, body. **Load Session Headers** copies cookies and tokens from the page.
- **Send (Browser)** sends from inside the page, with its login. **Send (Direct)** sends from Trowser, without browser rules such as CORS.
- **Raw** — write the exact HTTP text and **Send Raw**.
- **Save** / **Save As…** keep requests for later. **Import…** / **Export…** share them; you can also import a cURL command.
- **Override…** sets headers for every request. See [Header overrides](#header-override).

### Tips

Requests reach the real server. Changing data there changes it for real.
