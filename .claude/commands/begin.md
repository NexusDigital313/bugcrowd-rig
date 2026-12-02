---
description: Open the green light — enter RUNNING, arm the Stop hook, run the hunt loop.
disable-model-invocation: true
---
The kernel ratchet advanced the phase to **RUNNING** and armed the ledger-guard Stop hook. GREEN LIGHT.

Run the HUNT-LOOP (`~/bugcrowd/rig/HUNT-LOOP.md`): take the oldest `OPEN` ledger row, fire ONE real probe, write the captured result to the row, and route any candidate finding through the evidence rig. The session will not end while any row is `OPEN`/`TESTING`. Write reports LAST, in a separate session. Do not advance the phase.
