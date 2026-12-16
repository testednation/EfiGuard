# SignatureScanner

Report-only C++ tool that checks whether EfiGuard's byte signatures still
match a given set of Windows boot/kernel binaries. It never modifies the
binaries it scans.

It parses the `Sig...[]` arrays directly from `EfiGuardDxe/PatchBootmgr.c`,
`PatchWinload.c`, and `PatchNtoskrnl.c` (`0xCC` = wildcard), so it always
checks the signatures as they currently are in the tree, including any
auto-repaired ones.

## Build

```sh
# Linux / macOS
g++ -std=c++17 -O2 -o SignatureScanner SignatureScanner.cpp

# Windows (MSVC)
cl /std:c++17 /EHsc /O2 SignatureScanner.cpp
```

## Use

```sh
# Scan samples/bootmgfw.efi, samples/winload.efi, samples/ntoskrnl.exe, ...
./SignatureScanner

# Scan explicit files, emit a Markdown table for release notes
./SignatureScanner --markdown path/to/winload.efi path/to/ntoskrnl.exe

# Machine-readable
./SignatureScanner --json --samples-dir samples
```

Per signature it reports `ok` (unique match, or first-match for short
signatures — same semantics as `scripts/ci_offset_updater.py`),
`broken (no match)`, `broken (N matches)`, or `unchecked (no sample)`,
with the match file offset and RVA.

Exit codes: `0` all checked signatures ok, `2` at least one broken,
`3` no samples found, `1` usage/IO error.

The daily workflow builds this scanner, runs it against any samples it
fetched, ships `SignatureScanner.exe` in the release, and puts the
Markdown report in the release notes.
