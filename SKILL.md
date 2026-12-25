---
name: find-private-info-before-publishing
description: Check a Claude Code skill or small repository before publishing it (personal data, secrets, image metadata, broken links, lost rules, git history) and publish only after the user approves; use when the user asks to publish, share or release a skill on GitHub.
---
# find-private-info-before-publishing

Publishing cannot be undone: copies of a public repository survive after it is deleted. This skill puts a mechanical check and a human decision in front of every push. Every update goes through the same steps as the first release. Do not ask "shall I publish?" before steps 5 to 8 are finished.

## Setup check (first run)

| Tool | Check | If missing |
|---|---|---|
| Python 3 | `python --version` | required, ask before installing |
| git | `git --version` | required for `--history` and for publishing |
| GitHub CLI | `gh auth status` | only for publishing; the user signs in, never type a token |

## Steps

1. **Copy, never edit the original.** Re-read the original first: it may have changed since the last release. Put the copy in a new staging folder whose name equals the `name` in its frontmatter. For an update, work in a fresh full clone of the published repository, so that step 8 reads its real history. Suggest a name that says in plain words what the skill does; the user picks it.
2. **Generalise the copy.** Replace personal names, private paths, channel or client names. Write a placeholder such as `<notes folder>` where a private path stood. Keep the method, numbers and lessons: they are the value. Then make it usable for a stranger:
   - Add a licence; the user chooses which one.
   - Give `SKILL.md` a setup check: each tool it needs, how to test for it, how to install it, and "ask before installing".
   - Keep every claim in the README true: `SKILL.md` or the code must support it.
3. **Write the config** from `~/.claude/skills/find-private-info-before-publishing/guard.example.json`: names, blocklisted words, allowed strings. Keep this file outside the folder you publish. If the blocklist is empty, ask the user for employers, clients and code names; a CV or a client list is a good reminder. After a rename, add the old name to the blocklist and clear every file; take it out again before step 8 if older public commits carry it and it is not private.
4. **Write markers** when the copy comes from a private original: one regular expression for each rule, number, approval step and command that must survive. Write them from the original, not from the copy. Without markers it cannot be proven that no rule was lost.
5. **Run the guard.** Always:

   ```bash
   python ~/.claude/skills/find-private-info-before-publishing/scripts/guard.py <folder> --config guard.json
   ```

   With a markers file and the original, to see what the rewrite lost:

   ```bash
   python ~/.claude/skills/find-private-info-before-publishing/scripts/guard.py <folder> --config guard.json --markers markers.txt --original <original SKILL.md>
   ```

   For a repository that is not a skill, such as a playbook or a profile README, set `require_skill` to `false`; markers are then looked up in every text file. For a profile README without a licence, set `require_license` to `false` too.

6. **Fix every finding and run it again.** There are no warnings to wave through. Every `[note]` (lost numbers, skipped files, history not scanned yet) must be read and explained. Exit code 2 means nothing was checked: that is not a pass.
7. **Read what a pattern cannot see.** Ask a reader who did not write the copy (a second agent or a person): is anything private, is any claim unsupported, does the copy still do what the original does? The reader compares with the full original; if that file only points to another file, read the other file. The guard does not read the words in a picture, so the reader opens every image: names, paths, an old repository name. After fixing what the reader found, run the guard again. At most two rounds; if a problem remains, stop and ask the user.
8. **Commit, then check the history.** Before the first commit, set the git name and email you want to be public; GitHub offers a `noreply` address for this. Commit, and run this before anything is pushed:

   ```bash
   python ~/.claude/skills/find-private-info-before-publishing/scripts/guard.py <folder> --config guard.json --history
   ```

   A new commit does not remove a finding from the history. Stop and ask the user. If nothing was pushed yet, offer to start the staging repository again with one clean commit. If it is already public, count it as exposed: a key must be revoked.
9. **Show the user a summary**: the repository name, visibility, repository description, file list, whether it is new or an update and what changed, guard output, the reader's verdict, and the release notes if there is a release. The description and the notes are public text too: read them for private information yourself, the guard only reads files. **Wait for an explicit yes.**
10. **Publish**, then open the page as a visitor, signed out, and check that it shows what was approved:
   - the description and the README are the approved ones, and nothing private or unexpected is visible;
   - the visibility is what the user chose, and an old name is nowhere;
   - every diagram is drawn: GitHub can refuse one that worked on your computer;
   - a fresh clone holds the same files as the approved folder;
   - if a release was approved, create it and check that its page shows the approved notes.

   If something is wrong, go back to step 6. A new fix needs a new yes. If something private became public, tell the user at once.

## Never

- Publish with a finding open, or because "it is probably fine".
- Add a string to `allowed` or `allowed_in`, or a pattern to `ignore`, without the user's yes: say which one and why. Prefer `allowed_in`, which opens one file and not the whole repository.
- Create a repository, push, change visibility, rename or delete without the user's yes.
- Print a secret or a blocklisted word in a reply; the report leaves them out.
- Rewrite history or force push without asking.
