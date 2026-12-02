---
name: claude-coverage
description: Log and track Claude work in the Claude Coverage ledger so nothing falls through. Use when jacob says /claude-coverage, asks to log this session or an earlier one, add or finish a tracked item, triage unlogged sessions, or open the Claude Coverage app.
---

# Claude Coverage

The ledger lives in `~/claude/claude-coverage/projects/<project>/`. The Claude Coverage app reads it.

## Rules
- Write only through `ccov`. Never edit the TSV or `events.log` files by hand.
- Log only true things. If an outcome is unknown, say so in `-n`.
- Run `ccov list [project] --all` first, and update an existing row with `ccov set` instead of adding a duplicate.
- Keep replies short: what was logged, then any decision needed.

## Statuses
`OPEN`, `ACTIVE`, `NEEDS-YOU`, `WAITING`, `DONE`, `DROPPED`

## Forms

### `/claude-coverage` or `log`: log this session
1. Get the session id with `ccov here`.
2. Work out what this session did and where it stands, from the conversation.
3. Add or update a row:
   - `ccov add <project> "<task>" -S <STATUS> -n "<next>" -e session:<uuid>`
   - `ccov set <id> <STATUS> -n "<next>" -e session:<uuid>`

### `log <id>`: log an earlier session
Run `ccov session <id-prefix>` to read its prompts and PRs, then add or update a row as above. That output is a summary, so if the outcome isn't clear from it, say so in `-n`.

### `add <text>`: add an item
Pick the project with `ccov projects`, then run `ccov add <project> "<text>"`. Use `-s chat` for work that leaves nothing on disk, such as claude.ai chat, phone Claude or Reminders.

### `done <id>`: finish an item
Run `ccov set <id> DONE`. Add `-n` or `-e` if there is a result worth keeping.

### `triage`: handle unlogged sessions
1. Run `ccov sessions --unlogged`.
2. Show about 8 at a time, with what each one looks like.
3. Log the ones worth tracking, and run `ccov ignore <id-prefix>... -r "<reason>"` on one-offs.

### `open`: open the app
Run `ccov open [panel]`.
