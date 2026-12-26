# SkillGuard 0.7.3 · local skill review for Hermes

![SkillGuard: a winged guardian inspecting a skill file](docs/banner.jpg)

**See what changed before you trust a skill again.** SkillGuard checks the skills Hermes reports for your active profile, flags potentially risky behavior, and tracks your review decisions against specific revisions.

A weather skill that starts reading credentials deserves a second look. SkillGuard can flag that change and show which other skills refer to it. **It does not run, sandbox, disable, or block skills.** A finding is a reason to inspect the source, not proof of malicious behavior.

[Download the reviewed ZIP](https://github.com/Kushygrows/skillguard/releases/download/v0.7.3/skillguard-0.7.3.zip) · [SHA-256 checksums](https://github.com/Kushygrows/skillguard/releases/download/v0.7.3/SHA256SUMS.txt) · [MIT license](LICENSE)

## Install

The manifest requires Hermes 1.1.0 or newer. Tested in an isolated Windows profile with Hermes Desktop 1.1.1. This is an independent community plugin.

1. Download the ZIP above. Compare its SHA-256 digest with the checksum file. Extract it outside your profile and inspect the source.
2. Copy the extracted `skillguard` folder into the active Hermes profile’s `plugins` directory. The manifest should be at `plugins/skillguard/plugin.yaml`. Do not overwrite an existing installation.
3. From a terminal using that profile, run:

```sh
hermes plugins enable skillguard --no-allow-tool-override
```

4. Restart Hermes. In a local session, run `/skillguard scan`, then `/skillguard pending`. Use `/skillguard demo` for a synthetic example.

For a source install, use `hermes plugins install Kushygrows/skillguard --ref FULL_COMMIT_SHA --no-enable` instead of steps 1–2. Replace `FULL_COMMIT_SHA` with the entire commit ID from the release notes. Review the installed code before enabling it.

**Desktop guide:** Open Hermes Market, select Installed, turn on SkillGuard’s Desktop component, then open SkillGuard in the sidebar. The guide explains the commands. Your inventory stays out of the guide.

## Remove

If you want to clear review records, run `/skillguard forget` and confirm **before** disabling the plugin. The fingerprint key, transcripts and backups are not erased. Turn off the Desktop component, then run:

```sh
hermes plugins disable skillguard
hermes plugins remove skillguard
```

Restart Desktop to refresh the sidebar. Removing the plugin is not a secure erase of its data directory.

## Review a skill

In a compatible host the plugin checks the inventory on activation, new sessions, local session close and explicit scans. A recorded skill-use event triggers a narrower check of matching entries. It is not a filesystem watcher or a pre-install gate. Changes between checks can be missed. On supported local session finalization a changed pending set generates an aggregate notice; the host controls delivery. No background worker. A skipped or failed hook is not assurance: **/skillguard scan** is the explicit check.

- `/skillguard pending` shows the highest priority entries first. `/skillguard list 2` includes observed and decided items, ten per page. A quiet first scan is not an endorsement. Hidden or disabled entries depend on what the SDK supplies.
- `/skillguard find NAME` returns the reference for a unique SDK name. Review records omit raw names. The confirmation prompt displays a local name; the host can retain prompts. A typed name can enter host command history; avoid typing sensitive names. `/skillguard inspect SG-…` explains the current status. Use the entire reference shown, not the ellipsis.
- `/skillguard accept SG-…` records that exact snapshot as reviewed. `/skillguard deny SG-…` records a rejection, not a runtime restriction: disable the skill separately in Hermes. `/skillguard reopen SG-…` restores the review. Changes are limited to supported local surfaces with a confirmation picker. Cancel or no picker leaves decisions unchanged. Revalidation after the prompt refuses stale snapshots. Never approve an unidentified entry.
- `/skillguard mode balanced` is the default: surface changed snapshots, text and executable indicators and verification problems. Relaxed keeps urgent, incomplete, signature problems and changes; Strict adds all undecided entries. Modes affect notices only. Never auto-approve. Current decisions are discarded on observed change or removal; missing entries are not a history log.

## Identity and privacy

State is owned by the active profile's SDK state service. It contains keyed fingerprints of entries and revisions, fixed risk labels, decisions, mode, activity and notice state. No raw paths, instructions or signature bytes are saved. A matching local fingerprint detects drift, not authorship. A writer with control of plugin state or the host can subvert this check. A profile setting `publisher_keys` accepts up to sixteen independently verified Ed25519 public keys as hex strings. Never take a pin from an untrusted skill. Signature support uses existing cryptography when available, with no installer. The optional skillguard.sig is the hex signature of canonical(files) in monitor.py excluding that single sidecar. This custom format is not an existing marketplace signature standard. It binds exact file names and bytes, including any embedded version, not a remote repository claim. A pinned key match does not establish safe intent. No signature means unsigned, not verified. Unknown keys, invalid signatures and incomplete scans never qualify for acceptance.

The monitor expects a stable profile skills directory. It skips hidden or sensitive-looking names, links, special files and hard-linked files and bounds depth, entry count and bytes. It can read ordinary files containing unexpected sensitive text; filename screening is not a secret detector or a secure sandbox against concurrent filesystem substitution. Unsupported or binary content is incomplete. Guard limits: 128 files, 256 entries per skill, 256 KiB per file, 2 MiB per skill, 64 MiB per scan, 4096 inventory entries. Failure is not a clean verdict. An in-process lock and a nonblocking profile file lock serialize supported writers. Retry busy checks. Disable the plugin in the host to stop hooks; disabling does not erase profile state.

## Offline examples and testing

Review.html, `/skillguard demo`, `/skillguard review` and `/skillguard rehearse` are synthetic, not live dashboards. The action simulation counts effects only. Run unittest discovery from the parent directory with the matching SDK and cryptography available. The tests use disposable invented profile data only. No installed skills are required. Native lifecycle timing, real picker delivery, concurrent-host operation, catalog API compatibility and safe enforcement remain unqualified.

## Desktop workflow

The sidebar and palette open a private guide, not live results. The inventory RPC is no longer registered: a profile match is not authentication. Use local commands for results. No direct disable: the host cannot atomically identify an unchanged target by name. Check the exact skill in Hermes Skills separately.

Use `/skillguard forget` locally to clear this profile’s review records and activity after confirmation. This does not erase transcripts, backups or the separate random fingerprint key in the SDK data directory. Protect that directory: restricted file creation is not an OS vault. Records are pseudonymous. Event history is trimmed after 30 days on full reconciliation; expired activity is deleted during reconciliation. Current decisions remain until invalidated or cleared. Upgrading invalidates earlier decisions. Do not mix old and new writers. Concurrent scans fail busy; retry after other hosts finish. The global scan caps are 8192 directory entries and 65536 dependency edges. A focused scan is not a substitute for a full refresh. Use only on a stable trusted local filesystem.

## Components

`monitor.py` bounds reads and owns state, confirmations and local commands. `signals.py` classifies evidence and traverses dependencies. `review.py` provides isolated comparisons; `rehearsal.py` exercises synthetic decisions only. `__init__.py` binds SDK events and local commands. `desktop/plugin.js` renders the offline guide. Review.html is a synthetic demonstration, not the live dashboard.

## What the analysis means

Signals describe possible capabilities, not observed effects. Purpose mismatch uses a short vocabulary of narrow tasks and sensitive-access terms. Examples or documentation can trigger matches; novel wording can be missed. Co-occurrence does not prove a data flow. Optional blocked_sha256 in plugin settings is a local list of up to 4096 lowercase SHA-256 file digests from independent sources, not a downloaded feed. Use an empty list to turn off matching. A match requires investigation, not a malware verdict. Explicit skill references such as `skill: helper` are followed statically (32 reference matches per entry, 128 reachable slots); ambiguity, missing or incomplete dependencies prevent acceptance. No dependency is run or installed. Content is reread, with a bounded in-process cache of summaries keyed by profile, content and policy. Neither a quiet scan nor a signed file is proof of safety.

Enabled denials stay in pending notices. Both decisions require complete dependency coverage. If coverage is missing, verify the target separately in Hermes Skills, disable it if appropriate, then scan again. Forget works even when inspection fails.
