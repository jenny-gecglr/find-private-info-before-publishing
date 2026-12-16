---
name: find-private-info-before-publishing
description: Check a Claude Code skill or small repository before publishing it (personal data, secrets, image metadata, broken links, lost rules, git history) and publish only after the user approves; use when the user asks to publish, share or release a skill on GitHub.
---
# find-private-info-before-publishing

Publishing cannot be undone: copies of a public repository survive after it is deleted. This skill puts a mechanical check and a human decision in front of every push.

## Setup check (first run)

| Tool | Check | If missing |
|---|---|---|
| Python 3 | `python --version` | required, ask before installing |
| git | `git --version` | required for `--history` and for publishing |
| GitHub CLI | `gh auth status` | only for publishing; the user signs in, never type a token |

## Steps

1. **Copy, never edit the original.** Put a copy of the skill in a new staging folder whose name equals the `name` in its frontmatter.
2. **Generalise the copy.** Replace personal names, private paths, channel or client names. Keep the method, numbers and lessons: they are the value.
3. **Write the config** from `~/.claude/skills/find-private-info-before-publishing/guard.example.json`: names, blocklisted words, allowed strings. Keep this file outside the folder you publish.
4. **Write markers** (optional): one regular expression per rule that must survive the rewrite.
5. **Run the guard.** Always:

   ```bash
   python ~/.claude/skills/find-private-info-before-publishing/scripts/guard.py <folder> --config guard.json
   ```

   With a markers file and the original, to see what the rewrite lost:

   ```bash
   python ~/.claude/skills/find-private-info-before-publishing/scripts/guard.py <folder> --config guard.json --markers markers.txt --original <original SKILL.md>
   ```

   When the folder is its own git repository, also check its history. For a new copy, commit first, then run this before anything is pushed:

   ```bash
   python ~/.claude/skills/find-private-info-before-publishing/scripts/guard.py <folder> --config guard.json --history
   ```

6. **Fix every finding and run it again.** There are no warnings to wave through. Every `[note]` (lost numbers, skipped files, history not scanned) must be read and explained. Exit code 2 means nothing was checked: that is not a pass.
7. **Read what a pattern cannot see.** Ask a reader who did not write the copy (a second agent or a person): is anything private, is any claim unsupported, does the copy still do what the original does? After fixing what the reader found, run the guard again. At most two rounds; if a problem remains, stop and ask the user.
8. **Show the user** the repository name, visibility, file list, guard output and the reader's verdict. **Wait for an explicit yes.**
9. **Publish**, then open the page as a visitor and check that it shows what was approved.

## Never

- Publish with a finding open, or because "it is probably fine".
- Add a string to `allowed` or a pattern to `ignore` without telling the user which one and why.
- Print a secret or a blocklisted word in a reply; the report leaves them out.
- Rewrite history or force push without asking.
