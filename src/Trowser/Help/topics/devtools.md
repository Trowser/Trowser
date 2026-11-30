---
id: devtools
title: Developer Tools
chapter: Panels
order: 50
shortcut: F12
related: [network-intercept, script-console]
---
### Why it is useful

The page shows what the user sees. Developer Tools show what lies behind it: error messages, failed requests, hidden fields, stored data. Many bugs are visible there long before they are visible on screen.

### How to use it

Press **F12**. These are the standard Microsoft Edge (Chromium) Developer Tools, the same as in Edge and Chrome. They open in their own window for the current tab. **Ctrl+Shift+C** picks an element on the page.

The panels you will use most:

- **Elements** — the page's HTML and CSS. Select an element to see its attributes and styles. Edit them to try things the page does not allow, such as enabling a disabled button.
- **Console** — JavaScript errors and warnings. A red message here is often a bug. You can also run JavaScript.
- **Network** — every request and response, with status, timing, headers, and body. Look for errors (4xx, 5xx), slow calls, and data the user should not get. **Disable cache** and throttling (e.g. *Slow 4G*) are at the top.
- **Application** — cookies, local storage, and session storage. Clear or change them to test logged-out or expired states.
- **Sources** — the page's scripts. Set breakpoints to pause the code.
- **Performance** and **Memory** — what makes the page slow or keeps growing.

### Tips

Once you press F12, tabs that the page opens get Developer Tools from their first request, so you do not miss their early traffic.
