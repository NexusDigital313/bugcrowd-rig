# Oversecured canonical articles (the method's primary sources)

Sergey Toshin / Oversecured writeups behind each vulnerability class. These are the authoritative, first-party references — read the article when a class needs depth beyond the SKILL body.

| Class | Article | URL |
|---|---|---|
| Deeplinks → account takeover | Android deep link vulnerabilities: how intent filters lead to account takeover | https://oversecured.com/blog/android-deep-link-vulnerabilities |
| Implicit intent interception / redirection | Interception of Android implicit intents | https://oversecured.com/blog/interception-of-android-implicit-intents |
| Reaching protected components | Android: Access to app protected components | https://oversecured.com/blog/android-access-to-app-protected-components |
| WebView | Android security checklist: WebView | https://oversecured.com/blog/android-security-checklist-webview |
| WebView (WebResourceResponse) | Android: Exploring vulnerabilities in WebResourceResponse | https://oversecured.com/blog/android-exploring-vulnerabilities-in-webresourceresponse |
| Content provider grant chain | Gaining access to arbitrary Content Providers | https://oversecured.com/blog/gaining-access-to-arbitrary-content-providers |
| Content provider weak spots | Content Providers and the potential weak spots they can have | https://oversecured.com/blog/content-providers-and-the-potential-weak-spots-they-can-have |
| Arbitrary file theft | Android security checklist: theft of arbitrary files | https://oversecured.com/blog/android-security-checklist-theft-of-arbitrary-files |
| Dynamic code loading | Why dynamic code loading could be dangerous for your apps: a Google example | https://oversecured.com/blog/why-dynamic-code-loading-could-be-dangerous-for-your-apps-a-google-example |

## Practice target
- OVAA repo: https://github.com/oversecured/ovaa  (18 vulns; local copy at `~/bugcrowd/practice/ovaa/ovaa-src`)
- Third-party walkthroughs (concrete PoCs, cross-check only):
  - https://payatu.com/blog/oversecured-ovaa-walkthrough-part1/
  - https://payatu.com/blog/oversecured-ovaa-walkthrough-part2/

## The method in Toshin's own framing
Decompile the app and read it like the scanner does — line by line — following each piece of
untrusted input from where it enters (an exported component, a deeplink, an IPC object, a file
on shared storage) to where it does something dangerous (file I/O, WebView, dynamic loading,
deserialization). The bug is the missing or bypassable check on that path. Automate the taint
(SAST) but always verify by hand and by dynamic PoC. Source: Oversecured blog + methodology
interviews, 2020–2025.
