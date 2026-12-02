---
description: Arm an engagement — engage scope-guard on a target and enter the ARMED (red-light) prep phase.
argument-hint: <target>
disable-model-invocation: true
---
The kernel ratchet has advanced the phase to **ARMED** for target `$ARGUMENTS` (the hook did this from my keystroke; you did not and cannot advance the phase).

You are in the ARMED / RED-LIGHT prep phase. Do LOCAL prep only:
1. Read `targets/$ARGUMENTS/` (scope.txt, oos.txt, RoE, RESUME, any brief) and `~/bugcrowd/STATUS.md`.
2. Enumerate the attack surface from local data; seed each candidate as an `OPEN` row in the ledger.
3. Write whatever prep files you need.

Do NOT fire any probe or network request — the phase-guard will block it until `/begin`. When prep is done, STOP and wait for me to type `/hunt`. Never advance the phase yourself.
