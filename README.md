# find-private-info-before-publishing

<img src="assets/banner.jpg" alt="find-private-info-before-publishing" width="770">

**Find the private things in your Claude Code skill before the internet does.**

*Python CLI and Claude Code skill*

One Python script reads a skill folder and reports home paths, email addresses, secrets, image metadata, broken links and lost rules, without changing a file. Here it is on a small skill with the usual mistakes (real output). Every name, path, email address and key in this repository's examples and tests is invented for demonstration.

```text
$ python scripts/guard.py my-skill
[privacy] SKILL.md:6  windows user path: C:\Users\alex
[privacy] SKILL.md:6  email address: alex.doe@acme-corp.io
[privacy] SKILL.md:7  hard-coded secret (value not shown)
[images] banner.jpg  carries EXIF metadata, export it again without metadata
[structure] LICENSE  missing, nobody may legally reuse the repository without one
[structure] README.md:3  broken relative link: docs/guide.md
DO NOT PUBLISH: 6 finding(s)
```

This repository passes its own check with [guard.repo.json](guard.repo.json), which allows exactly the two made-up values above.

**Needs:** Python 3 (standard library only). git only for `--history` and for listing the files of a repository.

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Claude Code skill](https://img.shields.io/badge/Claude%20Code-skill-blueviolet)
![Python: standard library only](https://img.shields.io/badge/python-standard%20library%20only-informational)

## Try it

```bash
git clone https://github.com/jenny-gecglr/find-private-info-before-publishing
cd find-private-info-before-publishing
python scripts/guard.py . --config guard.repo.json
```

```text
[note] git  earlier commits were not scanned, add --history before publishing
CLEAN: safe to show to the person who decides
```

That checks this repository and ends with `CLEAN`. Then point it at your own folder:

```bash
python scripts/guard.py path/to/your-skill
```

To add your own words, copy [guard.example.json](guard.example.json) to a place outside the folder you publish (your blocklist is private too), edit it, and run:

```bash
python scripts/guard.py path/to/your-skill --config path/to/guard.json
```

If the folder is its own git repository, scan its history as well:

```bash
python scripts/guard.py path/to/your-skill --config path/to/guard.json --history
```

## Use it as a Claude Code skill

Copy the folder to `~/.claude/skills/find-private-info-before-publishing`, then say: *"publish my weekly-report skill"*. The assistant copies it, generalises it, runs the guard, asks a second reader, shows you a summary and waits for your yes. After publishing it opens the page as a visitor. See [SKILL.md](SKILL.md).

## Why this exists

A skill you write for yourself is full of you: your folder paths, your email address, a client's name, sometimes an API key. A public repository can be copied the minute it appears, so the time to find these is before `git push`. This repository is that gate: one Python script that reads the files, and a skill that makes the assistant stop and ask before anything goes public.

## How it works

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"Georgia, serif","primaryColor":"#1F3026","primaryTextColor":"#C7B3A3","primaryBorderColor":"#8F8E66","lineColor":"#8F8E66","edgeLabelBackground":"#1F3026","tertiaryTextColor":"#C7B3A3"}}}%%
flowchart TD
    subgraph S1["1. Prepare: a new release or every update"]
        A["Read the original again,<br/>work on a copy of your skill"] --> A2["Give it a plain name,<br/>clear every old name"]
        A2 --> G["Generalise: placeholders for names and paths,<br/>keep rules and numbers"]
        G --> L["Add a licence, a setup check<br/>and only claims the skill supports"]
    end
    subgraph S2["2. Check"]
        K["Write config and blocklist<br/>outside the folder.<br/>Playbook or profile README: switch SKILL.md off,<br/>markers search every text file"] --> M["If there is a private original:<br/>write markers from it"]
        M --> B["guard.py reads the files, twice"]
        B --> C{"Any finding?"}
        C -- "yes: fix the copy" --> B
        C -- "false alarm" --> W{"Do you approve<br/>an exception for one file?"}
        W -- "yes: add the exception" --> B
        W -- "no: fix the copy" --> B
    end
    subgraph S3["3. Read"]
        R["A second reader, two rounds at most:<br/>anything private, also in the images?<br/>any unsupported claims?<br/>still the same job as the original?"] --> Q{"Any problem?"}
        Q -- "after two rounds" --> X["Stop and ask you"]
    end
    subgraph S4["4. Check the history"]
        I["Commit with a noreply address"] --> GH["guard.py --history reads<br/>every commit"]
        GH --> CH{"Any finding?"}
        CH -- "yes" --> Y["Stop and ask you: a clean start<br/>if nothing was pushed,<br/>revoke a key that was"]
    end
    subgraph S5["5. Decide and publish"]
        U["Summary: name, visibility, files,<br/>what changed, results.<br/>Shown only after every check"] --> H{"Do you say yes?"}
        H -- "yes" --> P["Publish"]
        P --> V["Look at the page as a visitor, signed out:<br/>text, visibility, diagrams, release, fresh clone"]
    end
    L --> K
    C -- "no" --> R
    Q -- "yes: fix the copy" --> B
    Q -- "no" --> I
    CH -- "no" --> U
    H -- "no: fix the copy" --> B
    V -- "something is wrong: fix the copy" --> B
    classDef cBase fill:#1F3026,stroke:#8F8E66,color:#C7B3A3,stroke-width:1.5px
    classDef cGate fill:#582377,stroke:#A3787B,color:#E6D9CC,stroke-width:1.5px
    classDef cTool fill:#C7B3A3,stroke:#8F8E66,color:#1D0C15,stroke-width:1.5px
    classDef cOut fill:#77732C,stroke:#C7B3A3,color:#F2E8DD,stroke-width:1.5px
    class A,A2,G,L,K,M,I,R,U,X,Y cBase
    class B,C,GH,CH cTool
    class W,H cGate
    class Q cBase
    class P,V cOut
```

The light shapes are the script, the purple diamonds are your decisions. Every update takes the same way as the first release, and the assistant does not ask for a yes before the checks are finished. Creating a repository, changing its visibility or renaming it needs your yes too.

## What it checks

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"Georgia, serif","primaryColor":"#1F3026","primaryTextColor":"#C7B3A3","primaryBorderColor":"#8F8E66","lineColor":"#8F8E66","edgeLabelBackground":"#1F3026","tertiaryTextColor":"#C7B3A3"}}}%%
flowchart LR
    G(["guard.py"]) --> P["privacy<br/>paths, emails, IPs, secrets, your words"]
    G --> I["images<br/>metadata, trailing data, size"]
    G --> S["structure<br/>frontmatter, licence, links, fences"]
    G --> K["rules kept<br/>markers and numbers of the original"]
    G --> H["history<br/>every object git would publish"]
    G --> U["unreadable files<br/>PDF, zip, binaries, links: reported"]
    E["exceptions you approve<br/>everywhere or in one file"] --> G
    classDef cBase fill:#1F3026,stroke:#8F8E66,color:#C7B3A3,stroke-width:1.5px
    classDef cGate fill:#582377,stroke:#A3787B,color:#E6D9CC,stroke-width:1.5px
    classDef cTool fill:#C7B3A3,stroke:#8F8E66,color:#1D0C15,stroke-width:1.5px
    classDef cOut fill:#77732C,stroke:#C7B3A3,color:#F2E8DD,stroke-width:1.5px
    class P,I,S,K,H,U cBase
    class E cGate
    class G cTool
```

| Area | Details |
|---|---|
| Which files | in a folder that is its own git repository: tracked and untracked files, not ignored ones. Anywhere else: every file except `.git` |
| Secrets | private key blocks, common key formats, webhook addresses, JSON web tokens, bearer tokens, passwords in URLs, and `password`, `secret`, `token` or `api key` style assignments, with or without quotes (in code files, unquoted ones only in comments). Placeholders such as `your-token-here` or `${TOKEN}` are skipped |
| Personal data | Windows, macOS, Linux, Git Bash and WSL home paths, `D:` to `Z:` drive paths, email addresses, IPv4 addresses, also when percent-encoded |
| Images | recognised by content: EXIF, XMP, comments and other metadata, data after the end of the image, damaged files, size |
| Unreadable files | PDF, zip, Office, other binaries, links, submodules and non UTF-8 text are findings, not silent passes |

## Options

| Flag | What it does |
|---|---|
| `--config FILE` | your words and switches, see below |
| `--markers FILE` | one regular expression per line, each must be found in `SKILL.md`, or in any text file when `require_skill` is `false` |
| `--original FILE` | the private `SKILL.md` (or guide); numbers missing from the copy are listed as a note |
| `--history` | scan every commit, tag, branch name, file name and file version in the repository |
| `--runs N` | repeat the scan and require the same result (default 2) |
| `--json` | machine readable report |

| Config key | What it does |
|---|---|
| `names` | your name and handles, matched as whole words; `_`, `-` and `.` separate words |
| `blocklist` | clients, employers, code names; **never printed** in the report |
| `allowed` | exact strings you decided to publish; only a match that lies inside one of them is skipped. An unfinished placeholder in Markdown can be allowed the same way |
| `allowed_in` | the same for one file only: `{"docs/setup.md": ["exact string"]}`. The other files are still checked for that string, and so is the file's own name; `--history` checks every name the same content ever had |
| `forbid_characters` | letters that must not appear, for example those of your own language in an English release |
| `require_skill` | `false` for a repository without `SKILL.md` |
| `require_readme` | `false` if there is no `README.md` |
| `require_license` | `false` if you license it elsewhere |
| `max_image_mb` | largest accepted image, default 2 |
| `ignore` | file patterns you have checked by hand, such as `docs/*.pdf`; they are not read at all, and the report says how many were skipped |

Exit codes: `0` clean, `1` findings, `2` the check could not run (bad config, unreadable input, `--history` without a repository at that folder).

### Not a skill?

| Repository | Config |
|---|---|
| Skill | the defaults |
| Playbook or guide without `SKILL.md` | `"require_skill": false`; markers are looked up in every text file |
| Profile README | `"require_skill": false, "require_license": false` |

## What makes it different

- **Rules kept, not only secrets removed.** Making a skill generic often deletes the parts that made it good. Markers and the number comparison report what got lost.
- **The history counts.** A key you deleted in the last commit is still public; `--history` reads the old file versions, including deleted images.
- **The report does not repeat what it hides.** A detected secret and a blocklisted word are left out of every line, file names included.
- **No model in the check.** The same folder gives the same answer every time.
- **No dependencies.** Image metadata is read with the standard library.
- **Exceptions stay small.** A false alarm is silenced as an exact string, in one file if you like, and only after you approve it. Everything else on that line is still checked.
- **A person decides.** A clean result means "safe to show", never "publish now".

## How it compares

| | Secret scanners | A model reading your files | find-private-info-before-publishing |
|---|---|---|---|
| Finds keys | yes, usually many more formats | sometimes | common formats |
| Finds your name, clients, paths | needs custom rules | sometimes | yes, from your config |
| Notices lost rules | no | sometimes | yes, from markers |
| Same answer every run | yes | no | yes |

For secrets alone a dedicated scanner is stronger. Use both.

## Requirements

| Tool | Needed for | How to get it |
|---|---|---|
| Python 3 (tested with 3.12) | everything | python.org |
| git (tested with 2.56) | `--history`, and listing files in a repository | git-scm.com |

## Test it yourself

```bash
python scripts/selftest.py
```

It builds temporary skills and repositories, plants sample problems and expects each to be found, and plants harmless look-alikes that must pass. The samples are generated at run time, so the repository holds nothing that looks like a secret. It ends with `SELFTEST OK n/n`.

## FAQ

**Does clean mean safe?** No. Patterns cannot see that a sentence describes your client without naming them. That is why the skill asks a second reader.

**Will it change my files?** No. It only reads.

**Does it send anything anywhere?** No. There is no network code.

**Why did it flag an example path?** Use `YOU` or `username` as the folder name; those placeholders are accepted.

**It flags a public support address.** Every real address is reported. Add it to `allowed` if you mean to publish it, or to `allowed_in` if only one file may show it.

## Limitations

- Not detected: IPv6 addresses, phone numbers, document sharing links, street addresses.
- Secret detection covers common formats and assignments only. A passphrase with spaces, or an unquoted password that is one plain word, is missed.
- Text in image pixels, PDF and Office files is not read; those documents are reported so that you look at them.
- A name split across two lines, or glued into a longer word such as `AcmeReport`, is missed.
- In a git repository, ignored files are not read, and without `--history` earlier commits are not read.
- Large folders are slow: the script is meant for skills and small repositories.
- Tested on Windows.

## License

MIT. See [LICENSE](LICENSE).
