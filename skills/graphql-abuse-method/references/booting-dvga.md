# Booting DVGA (the live dynamic tier)

The enumeration recall meter (`rig/graphql/selftest-graphql.sh`) runs offline against a mock. The
**dynamic** eval tier — proving each class with the oracle — needs DVGA actually running at
`http://127.0.0.1:5013/graphql`.

## Working recipe (proven 2026-11-19, boots on this host)
The pinned `gevent==22.10.2` and `greenlet==2.0.1` have no arm64/py3.9 wheel and fail to C-compile.
Un-pin both so pip takes a modern wheel (`gevent==24.2.1` + `greenlet 3.2.5` work); everything else
installs as-is.
```sh
cd ~/bugcrowd/practice/Damn-Vulnerable-GraphQL-Application
/usr/bin/python3 -m venv .venv-dvga                       # CLT python 3.9.6
.venv-dvga/bin/pip install --only-binary :all: 'gevent==24.2.1'   # wheel, no compile
sed -E 's/^(gevent|gevent-websocket|greenlet)==.*/\1/' requirements.txt > /tmp/dvga-req.txt
.venv-dvga/bin/pip install -r /tmp/dvga-req.txt           # flask/graphene/etc (the resolver warning is cosmetic)
# boot (venv on PATH so app.py's `python3 setup.py` db-seed uses the venv):
export PATH="$PWD/.venv-dvga/bin:$PATH" WEB_HOST=127.0.0.1 WEB_PORT=5013 WEB_DEBUG=False
python app.py                                            # serves http://127.0.0.1:5013/graphql
```
Validated live: `introspect.py` enumerated 21/23 classes (field suggestions + stack traces are
genuinely disabled on DVGA, correctly not claimed), and `prove-graphql.py` returned CONFIRMED for
introspection, GraphiQL, batching, aliasing, and real OS command injection.

## Original blocker (for reference)
`requirements.txt` pins `gevent==22.10.2` (and `greenlet==2.0.1`), which have **no wheel for arm64 /
Python 3.9.6** and fail to C-compile, aborting the whole install. Fixed by the un-pin above.

## Workarounds (pick one, when you want the live tier)
1. **Un-pin gevent** — `gevent` only backs the websocket (`graphql-ws`) path; the HTTP `/graphql`
   endpoint the oracle hits does not need it. Install a gevent with an arm64/py3.9 wheel
   (e.g. `gevent==22.10.1` or `>=23`) and let the rest of `requirements.txt` install, then boot.
2. **Bypass gevent at boot** — run the Flask app under its built-in server instead of `gevent.pywsgi`:
   serve `app` with `flask run` / `app.run(port=5013)`; you lose live websockets (irrelevant to the
   GraphQL abuse classes) but keep introspection, queries, and mutations.
3. **Docker** — the upstream `Dockerfile` works where Docker is available (not on this host's PATH yet).

Boot env: `WEB_HOST=127.0.0.1 WEB_PORT=5013`. On first run `app.py` calls `setup.py` to seed `dvga.db`.
Add `127.0.0.1` to `targets/dvga/scope.txt` so the enumerator and oracle green it.
