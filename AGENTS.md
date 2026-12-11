# Agent instructions

## Skills

Reusable agent skills live in `.claude/skills/<name>/SKILL.md`. Read the `description` in each
`SKILL.md` front matter to decide whether one applies, then follow it. Scripts a skill relies on
sit next to it under `scripts/`.

- `user-field-coverage`: find ES|QL and EQL rules whose alerts lack `user.name`, `user.id`, or
  `user.email`, judge whether adding them would change detections, and propose the edits.
