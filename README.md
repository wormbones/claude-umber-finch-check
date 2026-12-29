# claude-umber-finch-check

Read-only Linux checks for the "Umber Finch" device-inspection component that
shipped inside Claude Desktop builds between 15 and 28 December 2026.

Umber Finch was an encrypted module (`resources/umber-finch.bin`) in the
desktop app that Anthropic's servers could unlock after sign-in. The teardowns
linked under [Sources](#sources) describe what it could query and report.
Anthropic says the test has been disabled and the module removed in builds
19.39161.8 and 20.3155.2. This script looks for the artifacts those reports
describe on your machine, so you can tell whether any of it is present or left
traces in your logs.

## What it does

1. **Installed package version** — dpkg, rpm, Portage (`portageq`/`eix`) or
   flatpak, compared against the published affected series.
2. **Application files** — searches for an `umber-finch*` file and for the
   strings `umber-finch` and `umberFinchAsk` inside the Claude app's resources
   (`*.asar`, helper binaries, scripts).
3. **Runtime records and logs** — looks for `~/.config/Claude/umber-finch*`
   records and `umber-finch` lines in `~/.config/Claude/logs/main*.log`.
4. **Log coverage** — counts `worker forked` helper starts in each log, so a
   clean result on an empty or stale log is reported as inconclusive instead of
   as a pass.

The script only reads files. It makes no network requests, runs no application
code, changes nothing, and needs no root.

## Usage

```bash
chmod +x claude-umber-finch-check.sh
./claude-umber-finch-check.sh
```

```text
Usage: claude-umber-finch-check.sh [options] [extra-scan-root ...]

  -h, --help          Show help
  -v, --verbose       Extra detail (digests, search roots, per-file results)
  --no-scan           Skip the filesystem search, use well-known paths only
  --claude-dir DIR    Claude data folder (default: $CLAUDE_CONFIG_DIR or
                      ~/.config/Claude)
  --root DIR          Additional filesystem root to search (repeatable)
```

| Exit code | Meaning |
|---|---|
| 0 | Nothing found: component absent, no records, no log lines |
| 2 | Component and/or runtime traces found |
| 3 | Could not fully determine — expected files or logs were missing |
| 1 | Usage or internal error |

## Reading the result

- A `[HIT]` on `umber-finch.bin` means the component shipped in your build. It
  does not prove it ran: the module was inert until Anthropic's servers sent a
  key for a flagged account.
- A `[HIT]` on a record file or a log line is the stronger signal — the
  module started, and possibly completed a report.
- `[warn]` on a log with no `worker forked` lines means that log cannot rule
  anything out; the script will exit 3 rather than 0 if that is the only
  evidence available.

## Caveats

- The known-affected `app.asar` SHA-256 list comes from the LayoutXML project
  and was verified on macOS builds. Linux builds hash differently, so a miss
  means nothing; the string scan is the real check.
- Affected version numbers are upstream Anthropic numbering. Repackaged builds
  use their own; the script says so and defers to the file checks.
- A clean result is only as good as the log coverage your install kept. If the
  app was never run during the window, or the logs were rotated away, the
  script cannot say what happened.
- This is a first look at the documented indicators, not a forensic audit, and
  it cannot prove an absence of collection.

## Sources

- Tom's Hardware — *Anthropic disables hidden Claude Desktop device-inspection
  test following 'spyware' accusations*, 28 December 2026.
  <https://www.tomshardware.com/tech-industry/artificial-intelligence/anthropic-disables-hidden-claude-desktop-device-inspection-test-following-spyware-accusations-umber-finch-component-could-tally-keypresses-check-open-ports-and-scan-hardware-to-detect-misuse>
- MindStudio — *What Was Umber Finch? Anthropic's Hidden Claude Scanner
  Explained*.
  <https://www.mindstudio.ai/blog/anthropic-umber-finch-spyware-scandal>
- LLMs Blog — *Anthropic Disabled A Hidden Claude Desktop Probe That Could
  Report 136 Device Fields*, 28 December 2026.
  <https://www.llms.blog/posts/anthropic-disabled-a-hidden-claude-desktop-probe-that-could-report-136-device-fields>
- LaoZhang AI Blog — *Claude Umber Finch: How to Check If It Ran on Your
  Computer*, 29 December 2026 (Linux commands, affected version numbers).
  <https://blog.laozhang.ai/en/posts/claude-umber-finch-check>
- LayoutXML — *umber-finch-check* on GitHub (known-affected `app.asar` hashes,
  version list, record/log locations).
  <https://github.com/LayoutXML/umber-finch-check>

All sources accessed 29 December 2026.

## Disclaimer

Not affiliated with or endorsed by Anthropic. Provided as-is, without warranty.
