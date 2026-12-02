# arm.zsh — DEPRECATED. Engagements are now driven by the phase ratchet (slash commands in
# Claude), not by shell functions. A shell lever could arm a target WITHOUT engaging the phase
# machine — a foot-gun that defeats the single-path guarantee. These shims stay only so an old
# `source ~/bugcrowd/bin/arm.zsh` in your shell does not error; they do nothing but redirect you.
# Full flow + rationale: ~/bugcrowd/rig/DESIGN.md.

arm() {
  print -u2 -- "⚠ 'arm' is retired. Engage in Claude with the phase ratchet:"
  print -u2 -- "    /arm <target>  →  /hunt  →  /method <name>  →  /begin   (disarm: /disarm)"
  print -u2 -- "  The ratchet (a UserPromptExpansion hook) is the only sanctioned way to engage;"
  print -u2 -- "  it is what enforces the red light. A shell 'arm' would bypass it."
  return 1
}

hunt-start() {
  print -u2 -- "⚠ 'hunt-start' is retired. In Claude: /arm <target> → /hunt → /method <name> → /begin."
  return 1
}
