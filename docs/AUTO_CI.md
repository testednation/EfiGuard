# Automated upstream tracking, signature adaptation, build and release

`.github/workflows/auto-adapt-build.yml` runs daily at 06:00 UTC and on
manual dispatch. Each run:

1. Merges `Mattiwatti/EfiGuard` `master` into this fork. A merge conflict
   fails the run loudly (nothing is pushed) until a human resolves it.
2. Runs `scripts/ci_offset_updater.py`, which
   - obtains `bootmgfw.efi`/`bootmgr.efi`, `winload.efi` and
     `ntoskrnl.exe` for the newest amd64 Windows Server / Insider build
     known to UUP dump (or for the `target_build` you pass to a manual
     run; anything you drop into `samples/` yourself is used as-is),
   - downloads the matching PDBs from the Microsoft symbol server into
     `symbols/` when they are published (404s on bleeding-edge builds
     are warnings, not failures),
   - tests every `Sig...[]` byte signature in `PatchBootmgr.c`,
     `PatchWinload.c` and `PatchNtoskrnl.c` (`0xCC` = wildcard) against
     the executable sections of its target binary,
   - repairs a broken signature with an LLM (Anthropic preferred,
     OpenAI fallback) **only** if the proposal validates: exactly one
     match in the target binary, no all-wildcard patterns, and
     offset-sensitive signatures keep their length and key bytes.
     If a signature is broken and cannot be repaired, the run fails
     and nothing is released.
3. If anything updated — upstream commits, a repaired signature, a new
   Windows build checked, or a forced manual run — it **bumps the
   version** (`scripts/bump_version.py`: seeded at upstream's latest
   release `1.4`, so updates go `1.5` → `1.6` → …,
   synced into `VERSION`, `EfiGuardPkg.dec`/`.dsc`, both `.inf`
   `VERSION_STRING`s and `EfiDSEFix.exe`'s version resource), commits
   with `[skip ci]`, and pushes.
4. Builds on `windows-latest`: `EfiGuardDxe.efi` + `Loader.efi` with
   EDK2 (the Visual Studio solution does not produce them — its `.efi`
   projects need VisualUefi and don't link standalone) and
   `EfiDSEFix.exe` with MSBuild, then publishes a GitHub Release tagged
   `v<version>` with the three binaries and `SHA256SUMS.txt`.

If a run bumps the version but the build/release then fails, the next
run detects the missing `v<version>` tag and retries the build without
bumping again.

## One-time setup in the fork

1. **Enable Actions.** GitHub disables scheduled workflows in forks.
   Open the fork's **Actions** tab and enable workflows, otherwise the
   daily cron never runs. (Manual dispatch works either way once
   Actions are enabled.)
2. **Add an LLM key** (optional but required for automatic signature
   repair): repo **Settings → Secrets and variables → Actions** →
   add `ANTHROPIC_API_KEY` and/or `OPENAI_API_KEY`. Without a key, a
   broken signature fails the run instead of being repaired.
3. Optional **variables** (same settings page): `ANTHROPIC_MODEL`,
   `OPENAI_MODEL`, `EDK2_REF` (branch/tag of tianocore/edk2 to build
   with; default `master`).

## Manual runs

Actions → *Auto-adapt, build and release* → *Run workflow*:

- `target_build`: e.g. `26100.34034`, a search string, or a UUP dump
  update UUID. Empty = newest Server/Insider build.
- `force_build`: build + release (with a version bump) even if nothing
  changed.

## Honest limitations

- UUP cumulative-update sets do not always contain every boot file, so
  some signatures may go unchecked on a given day; the run summary says
  exactly which samples were obtained. Dropping binaries into
  `samples/` (they are git-ignored) checks those signatures for sure.
- An LLM-repaired signature is validated for uniqueness, not for
  semantics. Review the auto-update commit before booting a release
  that contains one.
- PDBs for Insider/Server builds are often unpublished; the symbol
  step is best-effort and never blocks a release.
