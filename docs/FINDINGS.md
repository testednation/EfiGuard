# EfiGuard fork — findings log

Latest findings per release of [testednation/EfiGuard](https://github.com/testednation/EfiGuard),
plus where the signature checks and BSOD-related code live. Updated
2026-12-17. Line numbers are against `master` at the v1.7 update and will
drift as upstream merges land.

## Releases

### v1.4 — upstream baseline (Mattiwatti/EfiGuard)

- Fork point: upstream `master` at `60a6a575`, latest upstream tag v1.4.
  The fork's `VERSION` was seeded at 1.4; no fork release was cut from it.
- Finding: `EfiGuard.sln` only builds `EfiDSEFix.exe`. `EfiGuardDxe.efi`
  and `Loader.efi` are EDK2 modules and must be built with EDK2
  (`EfiGuardPkg.dsc`), with the fork checked out as `EfiGuardPkg` inside
  the EDK2 tree (`PACKAGES_PATH`).

### v1.5 — first automated release (run #8, 2026-12-16)

- Published: <https://github.com/testednation/EfiGuard/releases/tag/v1.5>
  Assets: `EfiGuardDxe.efi` (364 KB), `Loader.efi` (48 KB),
  `EfiDSEFix.exe` (22 KB), `SHA256SUMS.txt`.
- Windows build checked: Insider **26320.10270**. The UUP dump set for
  that build yielded no `bootmgfw.efi` / `winload.efi` / `ntoskrnl.exe`
  samples (cumulative sets often omit boot/kernel files), so all 8
  signatures were **unchecked**, not validated, against that build.
  v1.5 is a clean build of current upstream, nothing more.
- Build fixes found getting CI green (runs #1–#7, all fixed in turn,
  version bumped exactly once):
  1. UUP candidates can have `"created": null` — sort key must normalise
     null/number/date-string; UUP fetch is best-effort.
  2. `git add` with an exclude pathspec naming an ignored file exits 1 —
     stage all, then `git reset` the scratch paths.
  3. EDK2 BaseTools C tools are 32-bit host binaries — MSVC env must be
     `arch: x86`, or C4311/C4312 + `/WX` fail the build.
  4. Current EDK2 rejects `!else if` in `EfiGuardPkg.dsc` — use `!elseif`.
  5. Current EDK2 `UefiHiiLib` (via `UefiBootManagerLib`) needs a
     `SafeIntLib` instance in the DSC common LibraryClasses.
  6. `EfiDSEFix.vcxproj` expects `../MdePkg/Include` — junction
     `MdePkg`/`MdeModulePkg` from the EDK2 clone, with absolute targets.
  7. PowerShell unwraps a single-match pipeline to a scalar string —
     force `@(...)` when collecting release files.

### v1.6 — SignatureScanner (run #9, 2026-12-16)

- Published: <https://github.com/testednation/EfiGuard/releases/tag/v1.6>
  Run #9 succeeded (4m 36s). Release files: `EfiGuardDxe.efi`,
  `Loader.efi`, `EfiDSEFix.exe`, `SignatureScanner.exe`,
  `SHA256SUMS.txt`. Windows build checked: Insider **26320.10270**.

- Adds `tools/SignatureScanner/SignatureScanner.cpp`: report-only C++
  tool that parses the `Sig...[]` arrays from `Patch*.c` and reports
  ok / broken / unchecked per signature, with file offset and RVA.
  Never modifies binaries. Text, `--json`, and `--markdown` output;
  exit 0 ok, 2 broken, 3 no samples.
- CI now builds and runs it in job 1 against any fetched samples, ships
  `SignatureScanner.exe` in the release, and appends the Markdown scan
  table to the release notes — so every release states plainly whether
  signatures were actually checked or unchecked.
- The v1.6 release notes carry the scan table; samples were again
  absent for 26320.10270, so all 8 report "unchecked (no sample)".

### v1.7 — release packaging (run #10, 2026-12-16)

- Published: <https://github.com/testednation/EfiGuard/releases/tag/v1.7>
  Run #10 succeeded (4m 26s). Release files: `EfiGuardDxe.efi`,
  `boot64.efi`, `EfiDSEFix.exe`, `SignatureScanner.exe`,
  `SHA256SUMS.txt`, and `EfiGuard-v1.7.zip`. Windows build checked:
  Insider **26320.10270**; all 8 signatures again "unchecked (no
  sample)" — the UUP set yielded no boot/kernel binaries.
- `Loader.efi` now ships renamed as **`boot64.efi`** in releases.
- Every release also ships **`EfiGuard-v<version>.zip`** containing all
  release files, alongside the individual assets. Both are workflow
  defaults from v1.7 on.
- DSE bypass is on by default, confirmed 2026-12-16: driver default is
  `DSE_DISABLE_SETVARIABLE_HOOK` (`EfiGuardDxe.c:45`) and the loader
  menu defaults to `[1] Runtime SetVariable hook` on ENTER. No change
  was needed.

### v1.8 — new Insider build (2026-12-17)

- Published: <https://github.com/testednation/EfiGuard/releases/tag/v1.8>
  Windows build checked: Insider **26340.10280**. Release files follow
  the v1.7 packaging defaults (`boot64.efi`, `EfiGuard-v1.8.zip`,
  scanner, scan table). All 8 signatures again "unchecked (no
  sample)" — the UUP set yielded no boot/kernel binaries.
- Finding: the scheduled run initially skipped the new build silently.
  The "new build" trigger required samples, but UUP cumulative sets
  never yield boot/kernel binaries, so a new Insider build alone did
  not trigger a release. Fixed in the updater script and re-ran; a new
  checked build now triggers adapt/bump/release even when signatures
  can only be reported unchecked.

### v1.9 — new Insider build (2026-12-19)

- Published: <https://github.com/testednation/EfiGuard/releases/tag/v1.9>
  Windows build checked: **29728.1002** (Experimental Future
  Platforms). Scheduled run succeeded unaided — the v1.8 trigger fix
  works. All 8 signatures again "unchecked (no sample)".

### Related project — NoMoreBugCheck (separate, not part of EfiGuard)

- `ibay770/NoMoreBugCheck` is a separate project, recorded here only so
  the relationship is clear next to the BSOD locations below. It is not
  part of EfiGuard, is not built or released by this fork's CI, and its
  functionality was not folded into EfiGuard (asked 2026-12-17).

### Standing rules

- Every automated update that produces a release bumps the version
  exactly once (1.4 → 1.5 → 1.6 …); a failed build retries the same
  version without bumping again.
- Daily workflow (06:00 UTC) merges upstream, checks the newest
  Windows Insider/Server build, repairs broken signatures if LLM API
  secrets are present, otherwise fails loudly rather than releasing a
  known-broken build.
- Still pending (repo owner): `ANTHROPIC_API_KEY` and/or
  `OPENAI_API_KEY` Actions secrets for automated signature repair.

## Signature checks — where they live

Wildcard byte is `0xCC`. Short signatures (< 12 bytes) use first-match
semantics (upstream `FindPattern` in `EfiGuardDxe/util.c:316`); long
signatures must match exactly once or they count as broken. The same
rules are enforced by `scripts/ci_offset_updater.py` in CI and by
`tools/SignatureScanner` locally.

| Signature | Defined | Target binary | Searched from |
|---|---|---|---|
| `SigImgArchStartBootApplication` | `EfiGuardDxe/PatchBootmgr.c:35` | `bootmgfw.efi`, `bootmgr.efi` | `PatchBootmgr.c:293` |
| `SigOslFwpKernelSetupPhase1` | `EfiGuardDxe/PatchWinload.c:12` | `winload.efi` | `PatchWinload.c:470` |
| `SigBlStatusPrint` | `EfiGuardDxe/PatchWinload.c:22` | `winload.efi` (RS4 and earlier) | `PatchWinload.c:746` |
| `SigKeInitAmd64SpecificState` | `EfiGuardDxe/PatchNtoskrnl.c:19` | `ntoskrnl.exe`, `ntkrnlmp.exe` | via exception-handler hook setup, `PatchNtoskrnl.c` |
| `SigKiVerifyScopesExecute` | `EfiGuardDxe/PatchNtoskrnl.c:33` | `ntoskrnl.exe`, `ntkrnlmp.exe` | `PatchNtoskrnl.c:270` |
| `SigKiMcaDeferredRecoveryService` | `EfiGuardDxe/PatchNtoskrnl.c:41` | `ntoskrnl.exe`, `ntkrnlmp.exe` | `PatchNtoskrnl.c` |
| `SigKiSwInterrupt` | `EfiGuardDxe/PatchNtoskrnl.c:53` | `ntoskrnl.exe`, `ntkrnlmp.exe` | `PatchNtoskrnl.c:382` |
| `SigSeCodeIntegrityQueryInformation` | `EfiGuardDxe/PatchNtoskrnl.c:64` | `ntoskrnl.exe`, `ntkrnlmp.exe` | `PatchNtoskrnl.c:802` |

Constraints a repair must preserve (enforced in `ci_offset_updater.py`):

- `SigKiSwInterrupt`: offset 5 must stay `0xE8` (call opcode,
  `SigKiSwInterruptCallOffset`) and offset 10 must stay `0xFA` (cli,
  `SigKiSwInterruptCliOffset`) — `PatchNtoskrnl.c:59`.
- `SigSeCodeIntegrityQueryInformation`: length must not shrink; the
  replacement bytes are copied over the match.
- Any repaired pattern: exactly one match in the target, not all
  wildcards, length 4–80, not shorter than the original.

Non-signature patch sites (found by disassembly/string search, not byte
patterns):

- `ImgpValidateImageHash` — `PatchWinload.c:179`, called for winload at
  `PatchWinload.c:795` and for bootmgr at `PatchBootmgr.c:340`.
- `ImgpFilterValidationFailure` — `PatchWinload.c:313`, called at
  `PatchWinload.c:803` / `PatchBootmgr.c:348`. Located via the
  integrity-failure string: string search `PatchWinload.c:353–366`,
  `lea` referencing it `PatchWinload.c:407–414`, backtrack to function
  start `PatchWinload.c:426`.

Where checks run:

- CI: `.github/workflows/auto-adapt-build.yml` job 1 —
  `scripts/ci_offset_updater.py` (fetch samples via UUP dump, verify,
  repair) then `SignatureScanner --markdown` (report in release notes).
- Local: build `tools/SignatureScanner`, run against a `samples/`
  directory or explicit binary paths.

## BSOD-related locations

- **Fake BSOD on patch failure** — `EfiGuardDxe/EfiGuardDxe.c:369–392`:
  if kernel patching failed, the ExitBootServices handler paints a blue
  screen with `BOOTKIT_KERNEL_PATCH_FAILED` and
  `*** STOP: 0X<status> (...)` (`EfiGuardDxe.c:376`), waits 2 s, then
  prompts: any key to continue anyway, ESC to cold-reboot. This is the
  screen you see when a signature no longer matches a new Windows build.
- **`KiMcaDeferredRecoveryService` (bugcode 0x109)** —
  signature at `PatchNtoskrnl.c:41`, described at `PatchNtoskrnl.c:39`:
  present since Windows 8.1, bugchecks with `0x109`
  (CRITICAL_STRUCTURE_CORRUPTION) after zeroing registers; queued by the
  PatchGuard DPCs `KiScanQueues` / `KiSchedulerDpc`.
- **`KiSwInterrupt` / int 20h** — signature at `PatchNtoskrnl.c:53`,
  notes at `PatchNtoskrnl.c:50–52`: kernel-mode int 20h calls the
  PatchGuard verification routine `KiSwInterruptDispatch`;
  `PatchNtoskrnl.c:391` notes that after patching, issuing int 20h from
  kernel mode later will bugcheck.
- **`KeInitAmd64SpecificState` #DE** — signature at
  `PatchNtoskrnl.c:19`: generates a divide-error (#DE) via 32-bit `idiv`
  quotient overflow; the exception path is what EfiGuard hooks.
- **Integrity-failure ("unable to verify the signature") screen** —
  the winload string and its referencing `lea` are located at
  `PatchWinload.c:353–366` and `PatchWinload.c:407–414`
  (`ImgpFilterValidationFailure`, `PatchWinload.c:313`); this is the
  boot-time signature-failure path, distinct from a kernel BSOD.
