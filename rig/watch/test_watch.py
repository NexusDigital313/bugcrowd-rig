"""Offline tests: fake fetcher, temp workspace. python3 rig/watch/test_watch.py"""
import json, os, tempfile, unittest, urllib.error

TMP = tempfile.mkdtemp()
os.environ["WATCH_ROOT"] = TMP
import watch

PAGE = "https://app.example.test/"
CFG = {"pages": [PAGE], "apps": {"com.example.app": None}}


def site(js_name, js, version="1.0.0", extra=""):
    pages = {PAGE: '<script src="/%s"></script>%s' % (js_name, extra),
             PAGE + js_name: js,
             watch.PLAY + "com.example.app": 'x [[["%s"]],[[[33]]' % version}
    seen = []

    def get(url, headers, allowed):
        assert allowed(url), url
        seen.append(url)
        if url not in pages:
            raise urllib.error.URLError("down")
        return url, pages[url].encode()
    get.seen = seen
    return get


class Watch(unittest.TestCase):
    def setUp(self):
        self.t = self.id().split(".")[-1]
        d = os.path.join(TMP, "targets", self.t)
        os.makedirs(d)
        with open(os.path.join(d, "scope.txt"), "w") as f:
            f.write("# c\n*.example.test\n")
        with open(os.path.join(d, "oos.txt"), "w") as f:
            f.write("bad.example.test\n")
        self.local = {"confirmed": [self.t]}

    def run_(self, get, cfg=CFG, local=None):
        return watch.run_target(self.t, cfg, self.local if local is None else local, get=get)

    def test_scope(self):
        self.assertTrue(watch.in_scope(self.t, PAGE))
        for bad in ("http://app.example.test/", "https://bad.example.test/", "https://evil.test/",
                    "https://app.example.test.evil.test/", "https://app.example.test@evil.test/",
                    "https://app.example.test:8443/"):
            self.assertFalse(watch.in_scope(self.t, bad), bad)

    def test_baseline_then_quiet(self):
        get = site("main.aaaa1111.js", 'f("/api/users")')
        self.assertIsNone(self.run_(get)[2])
        self.assertIsNone(self.run_(get)[2])

    def test_change_reported(self):
        self.run_(site("main.aaaa1111.js", 'f("/api/users")'))
        _, _, report = self.run_(site("main.bbbb2222.js", 'f("/api/users","/api/admin")', "1.1.0"))
        with open(report) as f:
            text = f.read()
        self.assertIn("changed bundle", text)
        self.assertNotIn("removed bundle", text)
        self.assertIn("/api/admin", text)
        self.assertIn("1.0.0 -> **1.1.0**", text)

    def test_outage_keeps_snapshot_and_alerts_once(self):
        good = site("main.aaaa1111.js", 'f("/api/users")')
        self.run_(good)

        def down(url, headers, allowed):
            raise urllib.error.URLError("down")
        changes, errors, _ = self.run_(down)
        self.assertEqual((changes, len(errors)), ([], 2))
        self.assertIsNone(self.run_(down)[2])
        self.assertIsNone(self.run_(good)[2])

    def test_offscope_script_never_fetched(self):
        get = site("a.js", "x", extra='<script src="https://cdn.evil.test/t.js"></script>')
        self.run_(get)
        self.assertFalse([u for u in get.seen if "evil" in u])

    def test_unconfirmed_sends_nothing_to_target(self):
        get = site("a.js", "x")
        self.run_(get, local={})
        self.assertEqual(get.seen, [watch.PLAY + "com.example.app"])

    def test_required_header(self):
        cfg = dict(CFG, headers={"X-Bug-Bounty": "BugCrowd-{username}"})
        get = site("a.js", "x")
        self.run_(get, cfg)
        self.assertNotIn(PAGE, get.seen)
        sent, inner = [], site("a.js", "x")

        def spy(url, headers, allowed):
            sent.append((url, headers))
            return inner(url, headers, allowed)
        self.run_(spy, cfg, dict(self.local, username="me"))
        self.assertEqual(len(sent), 3)
        for url, headers in sent:
            want = None if url.startswith(watch.PLAY) else "BugCrowd-me"
            self.assertEqual(headers.get("X-Bug-Bounty"), want, url)

    def test_redirect_offscope_refused(self):
        h = watch._Redirect(lambda u: watch.in_scope(self.t, u))
        with self.assertRaises(watch.OutOfScope):
            h.redirect_request(None, None, 302, "", {}, "https://evil.test/")


class RealConfig(unittest.TestCase):
    def test_configured_pages_are_in_real_scope(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "watch.json")) as f:
            cfg = json.load(f)
        old, watch.ROOT = watch.ROOT, os.path.dirname(os.path.dirname(here))
        try:
            for target, c in cfg.items():
                for page in c["pages"]:
                    self.assertTrue(watch.in_scope(target, page), page)
        finally:
            watch.ROOT = old


if __name__ == "__main__":
    unittest.main()
