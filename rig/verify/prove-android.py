#!/usr/bin/env python3
"""prove-android.py — the Android EXIT adapter: scope-gate -> reproduce on device -> evidence bundle.

The Android sibling of prove.py (which is web/headless-Chromium only). A finding does not exist
without a bundle. Shell-reachable classes (deeplinks, providers, services) run via adb am/content;
companion-app classes install + launch a prebuilt attacker APK. Proof is captured from logcat, an
adb pull of a leaked file, and/or an OOB callback into rig/verify/listener.js. No device attached
(or a companion class with no APK built) -> a BLOCKED verdict bundle naming the exact blocker, so
the ledger discipline still closes the row.

Device safety (review 2026-12-01, finding 10): every adb/frida call is pinned to ONE device serial —
RIG_ANDROID_SERIAL / --serial if set, otherwise the first attached EMULATOR (serial emulator-NNNN AND
ro.kernel.qemu=1 on the device). An attached physical device that is not pinned is never touched (no
logcat -c, no install, no shell). No allowed device -> a BLOCKED bundle. Every shell string
(--poc / --launch / --frida-trigger) must be ONE `am …` or `content …` command with no shell chaining.

Usage:
  prove-android.py --class C9_provider_traversal --poc "content read --uri '...'" \
                   --target example-target --name prov-traversal [--expect password] \
                   [--pull /sdcard/logs.txt] [--oob] [--host h --scope f --oos f] \
                   [--companion-apk app.apk --launch 'am start -n pkg/.Evil']
"""
import argparse, subprocess, json, sys, os, time, pathlib, shutil, re, shlex

RIG = pathlib.Path(__file__).resolve().parents[1]
WS = pathlib.Path(os.environ.get('RIG_REPO') or RIG.parent)
SERIAL = None          # the ONE device every adb/frida call targets; set by pick_device()
SHELL_VERBS = ('am', 'content')
# practice packages for lab auto-green; override with --practice-pkg. Empty by default so
# nothing silently assumes a specific app — you name the target each run (fence, not a sign).
PRACTICE_PKGS = set(p for p in os.environ.get('RIG_PRACTICE_PKGS', '').split(',') if p)


def _adb_raw(*args, timeout=60):
    return subprocess.run(['adb', *args], capture_output=True, text=True, timeout=timeout)


def adb(*args, timeout=60):
    """adb against the pinned device ONLY. Refuses to run unpinned (never the default device)."""
    if not SERIAL:
        raise RuntimeError('adb called with no pinned device serial')
    return _adb_raw('-s', SERIAL, *args, timeout=timeout)


def attached_serials():
    try:
        out = _adb_raw('devices').stdout
    except Exception:
        return []
    return [l.split('\t')[0] for l in out.splitlines()[1:] if l.endswith('\tdevice')]


def is_emulator(serial):
    """An emulator by name AND by the device's own qemu property. A physical device is never queried."""
    if not re.match(r'^emulator-\d+$', serial):
        return False
    try:
        r = _adb_raw('-s', serial, 'shell', 'getprop', 'ro.kernel.qemu', timeout=15)
        return r.stdout.strip() == '1'
    except Exception:
        return False


def pick_device(pinned):
    """(serial, None) for the device to use, or (None, blocker)."""
    serials = attached_serials()
    if pinned:
        if pinned in serials:
            return pinned, None
        return None, f'pinned device {pinned!r} (RIG_ANDROID_SERIAL/--serial) is not attached'
    for s_ in serials:
        if is_emulator(s_):
            return s_, None
    if serials:
        return None, ('only non-emulator device(s) attached and none is pinned — refusing to touch them. Boot the '
                      'AVD, or pin a test device explicitly with RIG_ANDROID_SERIAL=<serial>')
    return None, 'no adb device attached — boot the AVD (rootable Google-APIs image) and install the target app'


def shell_cmd(label, cmd):
    """Validate a device shell string: ONE `am`/`content` command, no chaining/redirection/substitution.
    Returns the safely re-quoted string, or raises ValueError."""
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=';&|<>()')
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError as e:
        raise ValueError(f'{label}: cannot parse ({e})')
    if not toks or toks[0] not in SHELL_VERBS:
        raise ValueError(f'{label} must start with one of {SHELL_VERBS} (got {toks[0] if toks else "nothing"!r})')
    bad = [t for t in toks if set(t) <= set(';&|<>()')]
    if bad or any('`' in t or '$(' in t or '\n' in t for t in toks):
        raise ValueError(f'{label}: shell chaining / redirection / substitution is not allowed')
    return ' '.join(shlex.quote(t) for t in toks)


def frida_available():
    try:
        return subprocess.run(['frida', '--version'], capture_output=True, text=True, timeout=10).returncode == 0
    except Exception:
        return False


def run_frida(script, pkg, trigger, window, spawn=True):
    """Spawn/attach frida on `pkg` with `script`, optionally fire `trigger` (adb shell command)
    to exercise the hooked codepath, capture console output for `window` seconds, detach.
    Returns the captured text (frida's `send()` lines land on stdout). Never raises — any
    frida-side failure is folded into the returned text so the caller still gets a bundle."""
    cmd = ['frida', '-D', SERIAL]
    cmd += (['-f', pkg] if spawn else ['-n', pkg])
    # -q: quiet/no REPL prompt; -t inf: don't let frida self-timeout — WE own the capture window
    # and terminate() below. (No pause flag needed: this frida CLI does NOT pause by default on
    # spawn; --pause would be the opt-IN to pausing, which we don't want.)
    cmd += ['-l', script, '-q', '-t', 'inf']
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except FileNotFoundError:
        return '[frida] frida CLI not found on PATH — pip install frida-tools'
    except Exception as e:
        return f'[frida] failed to start: {e}'
    time.sleep(3)  # let the hooks attach before we trigger anything
    trig_out = ''
    if trigger:
        try:
            tr = adb('shell', trigger, timeout=30)
            trig_out = f"\n[frida-trigger]\n{tr.stdout}{tr.stderr}"
        except Exception as e:
            trig_out = f"\n[frida-trigger failed: {e}]"
    time.sleep(window)
    try:
        proc.terminate()
        out, _ = proc.communicate(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        out = ''
    return (out or '') + trig_out


def scope_gate(host, scope, oos, pkg):
    if host:
        g = subprocess.run([sys.executable, str(RIG / 'scope-gate/scope.py'), host]
                           + (['--scope', scope] if scope else [])
                           + (['--oos', oos] if oos else []), capture_output=True, text=True)
        print(g.stdout.strip())
        return g.returncode == 0
    # pure-IPC PoC: no network host. Practice package auto-green; else require explicit scope note.
    if pkg in PRACTICE_PKGS:
        print(f"GREEN (practice package): {pkg}")
        return True
    print(f"RED: pure-IPC PoC against live package {pkg!r} needs explicit authorization. "
          f"Confirm the app is in-scope, then pass --host <program host> or add to PRACTICE_PKGS only for labs.")
    return False


def write_bundle(target, name, verdict):
    stamp = time.strftime('%Y%m%d-%H%M%S')
    # canonical pass/verdict so every oracle's bundle reads the same to the MCP layer (DESIGN §3.4)
    verdict.setdefault('pass', verdict.get('status') == 'PASS')
    verdict.setdefault('verdict', verdict.get('status'))
    bundle = WS / 'targets' / target / 'evidence' / f'{name}-{stamp}'
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / 'verdict.json').write_text(json.dumps(verdict, indent=2))
    (bundle / 'summary.md').write_text(
        f"# Evidence (android) — {name}\n\n"
        f"- class: `{verdict.get('class')}`\n- poc: `{verdict.get('poc')}`\n"
        f"- verdict: **{verdict.get('status')}**\n- marker found: **{verdict.get('marker_found')}**\n"
        f"- when: {stamp}\n\n## proof\n```\n{(verdict.get('proof') or '')[:4000]}\n```\n")
    return bundle


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--class', dest='klass', required=True)
    ap.add_argument('--poc', default='', help="adb subcommand, e.g. \"am start -a ... -d '...'\" or \"content read --uri '...'\"")
    ap.add_argument('--name', default='android-poc')
    ap.add_argument('--target', default='_scratch')
    ap.add_argument('--pkg', default='', help='victim package (required for pure-IPC scope note)')
    ap.add_argument('--expect', help='substring expected in captured proof = success marker')
    ap.add_argument('--pull', help='device path to adb pull as proof (e.g. /sdcard/logs.txt)')
    ap.add_argument('--oob', action='store_true', help='check rig/verify/listener.log for a callback')
    ap.add_argument('--host'); ap.add_argument('--scope'); ap.add_argument('--oos')
    ap.add_argument('--companion-apk'); ap.add_argument('--launch')
    ap.add_argument('--practice-pkg', action='append', default=[], help='treat this package as a practice lab (auto-green)')
    ap.add_argument('--frida-script', help='path to a frida JS hook; capture send() output as proof (pre-transport interception — '
                                            'no live request, so no listener/scope-gate needed for the capture itself)')
    ap.add_argument('--frida-pkg', help='package to spawn/attach frida on (default: --pkg)')
    ap.add_argument('--frida-trigger', help="adb shell command to fire AFTER hooks attach (e.g. the am start that exercises the sink)")
    ap.add_argument('--frida-window', type=float, default=6.0, help='seconds to capture frida output after the trigger (default 6)')
    ap.add_argument('--lead-key', default='', help='the lead this proves, "<class_id>@<anchor_file>" from candidates.json; '
                    'correlate.py --evidence promotes that lead to high only on a PASS bundle that used --frida-script')
    ap.add_argument('--frida-attach', action='store_true', help='attach to an already-running process (-n) instead of spawning fresh (-f)')
    ap.add_argument('--serial', default=os.environ.get('RIG_ANDROID_SERIAL', ''),
                    help='pin the ONE device to use (default: $RIG_ANDROID_SERIAL, else the first emulator)')
    a = ap.parse_args()

    # --- device-shell strings: one am/content command each, validated before ANY device contact ---
    try:
        if a.poc and not a.frida_script and not a.companion_apk:
            a.poc = shell_cmd('--poc', a.poc)
        elif a.poc and a.frida_script and not a.frida_trigger:
            a.poc = shell_cmd('--poc (used as the frida trigger)', a.poc)
        if a.launch:
            a.launch = shell_cmd('--launch', a.launch)
        if a.frida_trigger:
            a.frida_trigger = shell_cmd('--frida-trigger', a.frida_trigger)
    except ValueError as e:
        print(f"ABORT: {e}"); sys.exit(2)

    if not a.poc and not a.companion_apk and not a.frida_script:
        ap.error('need --poc (adb class), --companion-apk (companion class), or --frida-script (hook-based proof)')

    for pp in a.practice_pkg:
        PRACTICE_PKGS.add(pp)

    # --- ENTRY: scope gate ---
    if not scope_gate(a.host, a.scope, a.oos, a.pkg):
        print("ABORT: entry precondition failed (scope gate RED)."); sys.exit(2)

    # --- device / companion preconditions ---
    global SERIAL
    SERIAL, blocker = pick_device(a.serial.strip())
    if not SERIAL:
        v = {'class': a.klass, 'poc': a.poc, 'status': 'BLOCKED', 'blocker': blocker, 'marker_found': False}
        b = write_bundle(a.target, a.name, v)
        print(f"BLOCKED: {blocker}. bundle -> {b}"); sys.exit(3)

    companion_class = a.klass in ('C5_intent_redirect', 'C6_implicit_pick', 'C7_insecure_bcast',
                                  'C8_deser_extras', 'C10_wide_fileprovider')
    if companion_class and not a.companion_apk:
        v = {'class': a.klass, 'poc': a.poc, 'status': 'BLOCKED',
             'blocker': 'companion-app class — build rig/android/companion (gradle assembleDebug) and pass --companion-apk',
             'marker_found': False}
        b = write_bundle(a.target, a.name, v)
        print(f"BLOCKED: companion app needed. bundle -> {b}"); sys.exit(3)

    if a.frida_script and not frida_available():
        v = {'class': a.klass, 'poc': a.poc, 'status': 'BLOCKED',
             'blocker': 'frida CLI not available — pip install frida-tools (device needs frida-server running for -U)',
             'marker_found': False}
        b = write_bundle(a.target, a.name, v)
        print(f"BLOCKED: frida unavailable. bundle -> {b}"); sys.exit(3)

    # stream logcat to a file across the whole PoC window (robust vs scrollback on noisy emulators)
    adb('logcat', '-c')
    logf = open(f'/tmp/{a.name}-logcat.txt', 'w')
    import subprocess as _sp
    logproc = _sp.Popen(['adb', '-s', SERIAL, 'logcat', '-b', 'all', '-v', 'time'], stdout=logf, stderr=_sp.DEVNULL)
    proof_parts = []

    if a.companion_apk:
        ins = adb('install', '-r', a.companion_apk, timeout=180)
        proof_parts.append(f"[install]\n{ins.stdout}{ins.stderr}")
        if a.launch:
            lc = adb('shell', a.launch, timeout=60)
            proof_parts.append(f"[launch]\n{lc.stdout}{lc.stderr}")
        if a.frida_script:
            # frida observes the companion's effect on the victim process rather than triggering it itself
            fout = run_frida(a.frida_script, a.frida_pkg or a.pkg, a.frida_trigger, a.frida_window, spawn=not a.frida_attach)
            proof_parts.append(f"[frida]\n{fout}")
    elif a.frida_script:
        # pre-transport interception: frida spawns/attaches the victim, hooks attach, THEN we
        # fire the trigger (--frida-trigger, or --poc reused as the trigger) and capture send()
        # output. No live network request is required for the capture itself.
        trigger = a.frida_trigger or a.poc or None
        fout = run_frida(a.frida_script, a.frida_pkg or a.pkg, trigger, a.frida_window, spawn=not a.frida_attach)
        proof_parts.append(f"[frida]\n{fout}")
    else:
        # shell-reachable PoC: run via `adb shell <poc>`
        pc = adb('shell', a.poc, timeout=90)
        proof_parts.append(f"[poc stdout]\n{pc.stdout}\n[poc stderr]\n{pc.stderr}")

    time.sleep(4)
    logproc.terminate()
    try: logproc.wait(timeout=5)
    except Exception: logproc.kill()
    logf.close()
    try:
        logtext = open(f'/tmp/{a.name}-logcat.txt', errors='replace').read()
    except Exception:
        logtext = ''
    # keep the relevant lines (START/activity/our markers) + a tail, so the marker survives
    keep = [l for l in logtext.splitlines()
            if ('START u0' in l or 'ActivityTaskManager' in l or 'RIG_COMPANION' in l
                or (a.expect and a.expect in l))]
    proof_parts.append('[logcat filtered]\n' + '\n'.join(keep[-120:]))
    proof_parts.append('[logcat tail]\n' + logtext[-4000:])

    pull_bytes = None; pull_text = ''
    if a.pull:
        dst = f"/tmp/{a.name}-pull"
        adb('pull', a.pull, dst, timeout=60)
        try:
            pull_text = open(dst, errors='replace').read()
            pull_bytes = os.path.getsize(dst)
            proof_parts.append(f"[pulled {a.pull}]\n{pull_text[:4000]}")
        except Exception as e:
            proof_parts.append(f"[pull failed: {e}]")

    oob_hit = None
    if a.oob:
        llog = RIG / 'verify' / 'listener.log'
        if llog.exists():
            tail = llog.read_text(errors='replace')[-2000:]
            proof_parts.append(f"[listener.log tail]\n{tail}")
            oob_hit = True

    proof = "\n\n".join(proof_parts)
    marker_found = (a.expect in proof) if a.expect else None
    ok = bool(marker_found) if a.expect else (oob_hit if a.oob else True)
    status = 'PASS' if ok else 'FAIL'

    # Steering signal (DESIGN §12.3): fixed-vocab buckets only — the MCP sanitize_signal re-clamps
    # whatever we emit, so this can never widen the channel. It tells the model WHICH proof channel
    # fired so the next probe can adapt (e.g. null logcat but a callback -> try the OOB variant).
    marker_in_logcat = bool(a.expect and any(a.expect in l for l in keep))
    marker_in_pull = bool(a.expect and a.expect in pull_text)
    if oob_hit:
        ipc_proof = 'callback'
    elif marker_in_pull:
        ipc_proof = 'file-pull'
    elif marker_in_logcat:
        ipc_proof = 'logcat'
    elif marker_found:
        ipc_proof = 'other'
    else:
        ipc_proof = 'none'
    sig = {'ipc_proof': ipc_proof, 'oob_interaction': bool(oob_hit)}
    if a.expect:
        sig['marker_map'] = {a.expect: bool(marker_found)}
    if pull_bytes is not None:
        sig['body_len'] = pull_bytes
    v = {'class': a.klass, 'poc': a.poc, 'device': SERIAL, 'status': status, 'marker_found': marker_found,
         'expect': a.expect, 'oob': bool(a.oob), 'proof': proof, 'signal': sig,
         'frida': bool(a.frida_script), 'lead_key': a.lead_key or None}
    b = write_bundle(a.target, a.name, v)
    print(f"{status}: class={a.klass} marker={marker_found}")
    print(f"evidence bundle -> {b}")
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
