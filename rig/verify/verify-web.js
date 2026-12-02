// Web oracle: reflection RECON + execution PROOF in one Chromium pass.
//   - execution: did the payload ACTUALLY run JS? (dialog fired) — the §3.4 EXIT gate, boolean.
//   - reflection: did a --canary marker come back, WHERE (html/attr/js/url), and which of < > " '
//     survived literally next to it (the kxss tell) — Phase 1-2 recon the execution-only oracle lacked.
// Reflection is RECON, never proof: it enriches the steering signal; only `executed` flips pass/fail.
// The JSON verdict is the "correlating result" curl/WebFetch cannot produce (real browser, real DOM).
// Usage: node verify-web.js <url> [--hash '<frag>'] [--name label] [--wait ms] [--cookies file]
//                           [--canary '<marker>']        (reflection recon: is this string reflected?)
//                           [--header 'Name: Value']     (repeatable; e.g. program traffic-ID header)
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

// The 7 fixed response-security-header flags the signal channel carries (names map to HEADER_FLAGS
// in hunt_mcp.py). Presence bools only — never the header value — so this can't widen the side channel.
const SEC_HEADERS = {
  hsts:          'strict-transport-security',
  csp:           'content-security-policy',
  xfo:           'x-frame-options',
  xcto:          'x-content-type-options',
  set_cookie:    'set-cookie',
  cors_acao:     'access-control-allow-origin',
  cache_control: 'cache-control',
};

// Classify the reflection context of the FIRST canary occurrence in `body`. Heuristic but honest:
// we say which structural position the marker landed in, so the model can pick the right breakout.
// none = absent; js = inside a <script>; attr = inside a tag's quoted attribute; url = in a URL-ish
// value; html = between tags (element text); other = present but unclassifiable.
function reflectionContext(body, canary) {
  if (!canary || !body) return { context: 'none', specials: [] };
  const i = body.indexOf(canary);
  if (i < 0) return { context: 'none', specials: [] };

  // which of the four XSS-relevant specials appear literally within +-60 chars of the marker
  // (did the server leave < > " ' un-encoded next to our input — the reflected-XSS precondition).
  const lo = Math.max(0, i - 60), hi = Math.min(body.length, i + canary.length + 60);
  const window = body.slice(lo, hi);
  const specials = ['<', '>', '"', "'"].filter(ch => window.includes(ch));

  // look at the markup BEFORE the marker to place it structurally
  const before = body.slice(0, i);
  const lastOpenScript = before.lastIndexOf('<script');
  const lastCloseScript = before.lastIndexOf('</script');
  if (lastOpenScript > lastCloseScript) return { context: 'js', specials };

  const lastLt = before.lastIndexOf('<');
  const lastGt = before.lastIndexOf('>');
  if (lastLt > lastGt) {
    // we're INSIDE a tag (after a '<' with no closing '>') -> attribute position;
    // call it url iff the attribute token looks URL-bearing (href/src/action/formaction/data/url)
    const tagText = before.slice(lastLt).toLowerCase();
    if (/\b(href|src|action|formaction|data|url|poster|cite|background)\s*=\s*["']?[^"']*$/.test(tagText))
      return { context: 'url', specials };
    return { context: 'attr', specials };
  }
  // between tags -> element text; but if the text run around it reads like a bare URL, call it url
  if (/https?:\/\/[^\s"'<>]*$/.test(before) || /^[^\s"'<>]*\?/.test(body.slice(i)))
    return { context: 'url', specials };
  return { context: 'html', specials };
}

(async () => {
  const url = process.argv[2];
  const a = process.argv.slice(3);
  const opt = (k, d=null) => { const i = a.indexOf(k); return i > -1 ? a[i+1] : d; };
  // collect every --header occurrence -> extraHTTPHeaders (required by some programs, e.g. Skyscanner-Security: Bugcrowd)
  const reqHeaders = {};
  a.forEach((tok, i) => {
    if (tok === '--header' && a[i+1]) {
      const raw = a[i+1]; const c = raw.indexOf(':');
      if (c > -1) reqHeaders[raw.slice(0, c).trim()] = raw.slice(c+1).trim();
    }
  });
  const hash = opt('--hash');
  const name = opt('--name', 'shot');
  const wait = parseInt(opt('--wait', '1500'));
  const cookiesFile = opt('--cookies');
  const canary = opt('--canary');

  const result = {
    url, hash: hash || null, canary: canary || null,
    executed: false, signal: null,
    http_status: null, content_type_raw: null, csp: null,
    security_headers: null, reflected_context: null, reflection: null,
    reqHeaders: Object.keys(reqHeaders),           // request header NAMES we sent (was `headers`)
    dialogs: [], consoleErrors: [], pageErrors: [],
  };
  const browser = await chromium.launch();
  const context = await browser.newContext(
    Object.keys(reqHeaders).length ? { extraHTTPHeaders: reqHeaders } : {}
  );
  if (cookiesFile && fs.existsSync(cookiesFile)) {
    try { await context.addCookies(JSON.parse(fs.readFileSync(cookiesFile,'utf8'))); } catch(e){ result.cookieError = String(e); }
  }
  const page = await context.newPage();

  page.on('dialog', async d => {          // alert/confirm/prompt => proof of JS execution
    result.executed = true; result.signal = 'dialog:' + d.type();
    result.dialogs.push({ type: d.type(), message: d.message() });
    await d.dismiss().catch(()=>{});
  });
  page.on('pageerror', e => result.pageErrors.push(String(e)));
  page.on('console', m => { if (m.type() === 'error') result.consoleErrors.push(m.text()); });

  const target = hash ? url + '#' + hash : url;
  let resp = null;
  try { resp = await page.goto(target, { waitUntil: 'load', timeout: 10000 }); }
  catch (e) { result.gotoError = String(e); }

  // --- navigation response: status, headers, security-header flags, content-type (reflection RECON) ---
  if (resp) {
    try { result.http_status = resp.status(); } catch {}
    let rh = {};
    try { rh = resp.headers() || {}; } catch {}
    const low = {};
    for (const k of Object.keys(rh)) low[k.toLowerCase()] = rh[k];
    result.content_type_raw = low['content-type'] || null;
    result.csp = low['content-security-policy'] || null;        // raw value for the bundle/human, not the signal
    result.security_headers = {};
    for (const [flag, hdr] of Object.entries(SEC_HEADERS)) result.security_headers[flag] = hdr in low;
  }

  // raw navigation body (server reflection) + settled DOM (async/DOM reflection)
  let rawBody = '';
  if (resp) { try { rawBody = await resp.text(); } catch {} }

  await page.waitForTimeout(wait);

  let domBody = '';
  try { domBody = await page.content(); } catch {}

  // --- reflection: prefer the raw server body; fall back to the settled DOM (async-rendered reflection) ---
  if (canary) {
    const inBody = rawBody.includes(canary);
    const inDom = domBody.includes(canary);
    const src = inBody ? rawBody : (inDom ? domBody : '');
    const rc = reflectionContext(src, canary);
    result.reflected_context = rc.context;                       // enum: none/html/attr/js/url/other
    result.reflection = {
      in_body: inBody, in_dom: inDom,
      source: inBody ? 'response' : (inDom ? 'dom' : null),
      context: rc.context, specials_survived: rc.specials,       // which of < > " ' came back literal
    };
  }

  const shot = path.join(__dirname, 'evidence', `${name}.png`);
  try { await page.screenshot({ path: shot }); result.screenshot = shot; } catch {}
  console.log(JSON.stringify(result));
  await browser.close();
})();
