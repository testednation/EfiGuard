#!/usr/bin/env python3
"""Check EfiGuard byte signatures against current Windows binaries.

What this does, in order:

1.  Obtains target binaries (``bootmgfw.efi`` / ``bootmgr.efi``,
    ``winload.efi``, ``ntoskrnl.exe``):
      * anything already placed in ``samples/`` is used as-is;
      * if ``TARGET_BUILD`` is set (e.g. ``26100.34034`` or a UUP dump
        update UUID), the matching UUP set is looked up through the
        UUP dump JSON API and the relevant component packages are
        downloaded and unpacked (``cabextract`` / ``wimlib-imagex``
        are used when present);
      * otherwise the newest amd64 Windows Server / Insider build known
        to UUP dump is checked the same way, so a daily run notices new
        builds without anyone supplying samples by hand.
    Extraction from UUP packages is best-effort: cumulative-update sets
    do not always contain every boot file.  Whatever could not be
    obtained is reported, never faked.

2.  For every PE binary obtained, parses the CodeView (RSDS) debug
    directory and tries to download the matching PDB from the Microsoft
    symbol server into ``symbols/``.  A 404 (common for bleeding-edge
    Insider / Server builds whose PDBs are not published yet) is a
    warning, not a failure.

3.  Parses every ``CONST UINT8 Sig...[]`` array in
    ``EfiGuardDxe/PatchBootmgr.c``, ``PatchWinload.c`` and
    ``PatchNtoskrnl.c`` (``0xCC`` is the wildcard byte, matching
    ``FindPattern`` in ``util.c``) and tests each signature against the
    executable sections of its target binary.

4.  A signature with zero matches -- or, for longer signatures, more
    than one match -- is "broken".  For each broken signature the
    surrounding bytes are disassembled with Capstone and an LLM
    (Anthropic if ``ANTHROPIC_API_KEY`` is set, otherwise OpenAI if
    ``OPENAI_API_KEY`` is set) is asked for a replacement byte mask.
    A proposal is only written back to the C file if it validates:
    it must match exactly once in the target binary, must not be all
    wildcards, and signatures with hard-coded offsets into the pattern
    (see ``OFFSET_SENSITIVE``) must keep their length and key bytes.
    If no API key is available or no proposal validates, the script
    exits non-zero so the workflow fails loudly instead of publishing
    a build with a known-broken signature.

Results are written to ``ci_result.json`` in the repo root for the
workflow to consume:

    {
      "windows_build": "26100.34034" | null,
      "new_windows_build": true/false,
      "samples_checked": ["ntoskrnl.exe", ...],
      "signatures": [{"file": ..., "name": ..., "status": ...}, ...],
      "changed_files": ["EfiGuardDxe/PatchWinload.c", ...],
      "broken_unresolved": ["Sig...", ...]
    }

Environment:
    TARGET_BUILD        build number / search text / UUP update UUID
    ANTHROPIC_API_KEY   preferred LLM for signature repair
    OPENAI_API_KEY      fallback LLM
    ANTHROPIC_MODEL     default "claude-sonnet-4-5"
    OPENAI_MODEL        default "gpt-4o"
    UUP_MAX_PACKAGE_MB  per-package download cap (default 700)

Exit codes: 0 = ok (including "no samples could be obtained"),
2 = a signature is broken and could not be repaired automatically.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "samples"
SYMBOLS_DIR = ROOT / "symbols"
RESULT_FILE = ROOT / "ci_result.json"
LAST_BUILD_FILE = ROOT / ".ci" / "last_windows_build.txt"

WILDCARD = 0xCC
SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"
UUP_API = "https://api.uupdump.net"

# C file -> sample binary names its signatures are searched in.
SIGNATURE_SOURCES: dict[str, list[str]] = {
    "EfiGuardDxe/PatchBootmgr.c": ["bootmgfw.efi", "bootmgr.efi"],
    "EfiGuardDxe/PatchWinload.c": ["winload.efi"],
    "EfiGuardDxe/PatchNtoskrnl.c": ["ntoskrnl.exe", "ntkrnlmp.exe"],
}
TARGET_BINARIES = sorted({name for names in SIGNATURE_SOURCES.values() for name in names})

# Signatures whose surrounding code hard-codes offsets into the pattern.
# A repair must keep the exact length and the listed bytes at the listed
# offsets, or the patch logic that consumes the match would break.
#   SigKiSwInterrupt: SigKiSwInterruptCallOffset=5 must stay the 0xE8 call
#                     opcode, SigKiSwInterruptCliOffset=10 must stay 0xFA.
#   SigSeCodeIntegrityQueryInformation: the patch bytes are copied over
#                     the match, so the match must stay >= patch length;
#                     keeping the length is the safe constraint.
OFFSET_SENSITIVE: dict[str, dict[int, int]] = {
    "SigKiSwInterrupt": {5: 0xE8, 10: 0xFA},
    "SigSeCodeIntegrityQueryInformation": {},
}

# Short signatures are expected to be found by first-match semantics
# (that is how FindPattern uses them); only longer ones are treated as
# broken when they match more than once.
MULTI_MATCH_MIN_LENGTH = 12


def log(message: str) -> None:
    print(message, flush=True)


def warn(message: str) -> None:
    print(f"::warning::{message}", flush=True)


# --------------------------------------------------------------------------
# Signature parsing and matching
# --------------------------------------------------------------------------

@dataclass
class Signature:
    source_file: str          # repo-relative C file
    name: str                 # e.g. SigKiSwInterrupt
    pattern: list[int]        # bytes, WILDCARD = don't care
    span: tuple[int, int]     # (start, end) of the array body in the file text
    status: str = "unchecked"
    matches: list[int] = field(default_factory=list)  # file offsets in sample


SIG_RE = re.compile(
    r"(?:STATIC\s+)?CONST\s+UINT8\s+(Sig\w+)\s*\[\]\s*=\s*\{(.*?)\};",
    re.DOTALL,
)
HEX_BYTE_RE = re.compile(r"0[xX]([0-9a-fA-F]{1,2})\b")


def parse_signatures(source_file: str) -> list[Signature]:
    path = ROOT / source_file
    text = path.read_text(encoding="utf-8")
    signatures: list[Signature] = []
    for match in SIG_RE.finditer(text):
        body = re.sub(r"//[^\n]*", "", match.group(2))          # strip // comments
        body = re.sub(r"/\*.*?\*/", "", body, flags=re.DOTALL)  # strip /* */ comments
        pattern = [int(b, 16) for b in HEX_BYTE_RE.findall(body)]
        if not pattern:
            warn(f"{source_file}: {match.group(1)} parsed to zero bytes; skipping")
            continue
        signatures.append(Signature(
            source_file=source_file,
            name=match.group(1),
            pattern=pattern,
            span=(match.start(2), match.end(2)),
        ))
    return signatures


def find_matches(pattern: list[int], data: bytes) -> list[int]:
    """All (including overlapping) offsets where pattern matches data."""
    if not pattern or len(pattern) > len(data):
        return []
    regex = b"".join(b"." if b == WILDCARD else re.escape(bytes([b])) for b in pattern)
    return [m.start() for m in re.finditer(b"(?=" + regex + b")", data, re.DOTALL)]


def best_partial_match(pattern: list[int], data: bytes) -> tuple[int, int]:
    """(offset, matched_prefix_length) of the longest prefix match.

    Gives the LLM (and the log) a concrete place to look when a
    signature no longer matches at all.
    """
    best_offset, best_len = 0, 0
    # Anchor on the first non-wildcard byte to keep this fast.
    anchor_index = next((i for i, b in enumerate(pattern) if b != WILDCARD), 0)
    anchor = bytes([pattern[anchor_index]])
    start = 0
    while True:
        pos = data.find(anchor, start)
        if pos < 0:
            break
        offset = pos - anchor_index
        if offset >= 0:
            matched = 0
            for i, byte in enumerate(pattern):
                if offset + i >= len(data):
                    break
                if byte != WILDCARD and data[offset + i] != byte:
                    break
                matched += 1
            if matched > best_len:
                best_offset, best_len = offset, matched
                if best_len == len(pattern):
                    break
        start = pos + 1
    return best_offset, best_len


def executable_ranges(pe_path: Path, data: bytes) -> list[tuple[int, int]]:
    """(offset, length) of executable sections; whole file as fallback."""
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        ranges = []
        for section in pe.sections:
            if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                ranges.append((section.PointerToRawData, section.SizeOfRawData))
        pe.close()
        if ranges:
            return ranges
    except Exception as exc:  # not a PE, truncated, pefile missing, ...
        warn(f"{pe_path.name}: could not parse PE sections ({exc}); scanning whole file")
    return [(0, len(data))]


def search_signature(sig: Signature, sample_path: Path) -> list[int]:
    data = sample_path.read_bytes()
    offsets: list[int] = []
    for start, length in executable_ranges(sample_path, data):
        chunk = data[start:start + length]
        offsets.extend(start + hit for hit in find_matches(sig.pattern, chunk))
    return offsets


# --------------------------------------------------------------------------
# PDB download via the CodeView (RSDS) debug directory
# --------------------------------------------------------------------------

@dataclass
class CodeViewInfo:
    pdb_name: str
    guid: str   # symbol-server form: 32 uppercase hex digits
    age: int

    @property
    def symbol_path(self) -> str:
        # Age is appended in hex, without leading zeros.
        return f"{self.pdb_name}/{self.guid}{self.age:X}/{self.pdb_name}"


def parse_codeview(pe_path: Path) -> CodeViewInfo | None:
    """Extract PDB name/GUID/Age from the RSDS debug directory entry."""
    try:
        import pefile
        pe = pefile.PE(str(pe_path), fast_load=False)
    except Exception as exc:
        warn(f"{pe_path.name}: PE parse failed ({exc}); skipping PDB lookup")
        return None
    try:
        data = pe_path.read_bytes()
        for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            struct_ = entry.struct
            offset = struct_.PointerToRawData
            size = struct_.SizeOfData
            blob = data[offset:offset + size]
            if len(blob) < 24 or blob[:4] != b"RSDS":
                continue
            guid_bytes = blob[4:20]
            age = struct.unpack_from("<I", blob, 20)[0]
            pdb_path = blob[24:].split(b"\x00", 1)[0].decode("utf-8", "replace")
            pdb_name = Path(pdb_path.replace("\\", "/")).name
            if not pdb_name.lower().endswith(".pdb"):
                continue
            # GUID fields: Data1/Data2/Data3 are little-endian, Data4 raw.
            data1, data2, data3 = struct.unpack_from("<IHH", guid_bytes, 0)
            data4 = guid_bytes[8:16]
            guid = f"{data1:08X}{data2:04X}{data3:04X}" + data4.hex().upper()
            return CodeViewInfo(pdb_name=pdb_name, guid=guid, age=age)
    finally:
        pe.close()
    return None


def download_pdb(pe_path: Path) -> Path | None:
    info = parse_codeview(pe_path)
    if info is None:
        log(f"{pe_path.name}: no RSDS debug entry; no PDB to fetch")
        return None
    url = f"{SYMBOL_SERVER}/{info.symbol_path}"
    log(f"{pe_path.name}: PDB {info.pdb_name} GUID {info.guid} age {info.age}")
    try:
        import requests
        response = requests.get(url, timeout=120, stream=True)
    except Exception as exc:
        warn(f"{pe_path.name}: PDB download error ({exc})")
        return None
    if response.status_code == 404:
        warn(f"{pe_path.name}: PDB not on symbol server yet (404) -- "
             "normal for bleeding-edge Insider/Server builds; continuing")
        return None
    if response.status_code != 200:
        warn(f"{pe_path.name}: PDB download returned HTTP {response.status_code}")
        return None
    SYMBOLS_DIR.mkdir(exist_ok=True)
    dest = SYMBOLS_DIR / info.pdb_name
    with open(dest, "wb") as handle:
        for chunk in response.iter_content(chunk_size=1 << 20):
            handle.write(chunk)
    magic = dest.read_bytes()[:4]
    if magic == b"SZDD":  # compressed PDB served instead of the raw file
        compressed = dest.with_suffix(".pd_")
        dest.replace(compressed)
        warn(f"{pe_path.name}: symbol server returned a compressed PDB; "
             f"saved as {compressed.name}")
        return compressed
    log(f"{pe_path.name}: PDB saved to symbols/{dest.name} ({dest.stat().st_size} bytes)")
    return dest


# --------------------------------------------------------------------------
# Obtaining samples from UUP dump
# --------------------------------------------------------------------------

def uup_get(endpoint: str, params: dict) -> dict | None:
    try:
        import requests
        response = requests.get(f"{UUP_API}/{endpoint}", params=params, timeout=60)
        response.raise_for_status()
        payload = response.json()
    except Exception as exc:
        warn(f"UUP dump API {endpoint} failed: {exc}")
        return None
    return payload.get("response", payload)


def uup_find_build(target_build: str) -> dict | None:
    """Resolve TARGET_BUILD (or 'newest Server/Insider') to a UUP build."""
    if target_build:
        try:
            uuid.UUID(target_build)
            return {"uuid": target_build, "build": target_build, "title": target_build}
        except ValueError:
            pass
        searches = [target_build]
    else:
        searches = ["Windows Server", "Insider Preview"]

    candidates: list[dict] = []
    for search in searches:
        payload = uup_get("listid.php", {"search": search, "sortByDate": "1"})
        if not payload:
            continue
        builds = payload.get("builds", {})
        if isinstance(builds, dict):
            builds = list(builds.values())
        for build in builds:
            if build.get("arch") != "amd64":
                continue
            if target_build and target_build not in str(build.get("build", "")) \
                    and target_build.lower() not in str(build.get("title", "")).lower():
                continue
            candidates.append(build)
    if not candidates:
        warn(f"UUP dump: no amd64 build found for {target_build or 'Server/Insider search'}")
        return None
    # Dedupe (the Server and Insider searches can return the same build) and
    # sort newest first. "created" may be null, a number, or a date string
    # depending on the UUP dump API response, so normalise before comparing.
    seen: set[str] = set()
    unique: list[dict] = []
    for build in candidates:
        key = str(build.get("uuid") or build.get("build") or id(build))
        if key not in seen:
            seen.add(key)
            unique.append(build)

    def created_key(build: dict) -> float:
        created = build.get("created")
        if isinstance(created, (int, float)):
            return float(created)
        if isinstance(created, str):
            try:
                return float(created)
            except ValueError:
                pass
            try:
                from datetime import datetime
                return datetime.fromisoformat(
                    created.replace("Z", "+00:00")).timestamp()
            except ValueError:
                return 0.0
        return 0.0

    unique.sort(key=created_key, reverse=True)
    candidates = unique
    chosen = candidates[0]
    log(f"UUP dump: using {chosen.get('title')} (build {chosen.get('build')}, "
        f"uuid {chosen.get('uuid')})")
    return chosen


# Package filename fragments worth downloading when hunting for boot/kernel
# binaries inside a UUP set.  Everything else in the set is skipped.
PACKAGE_HINTS = ("boot", "winload", "kernel", "ntoskrnl", "secureboot",
                 "efi", "hal", "osloader", "codeintegrity")


def extract_targets_from_package(package: Path, wanted: set[str]) -> list[Path]:
    """Pull any wanted binaries out of a .cab/.esd package into samples/."""
    found: list[Path] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        suffix = package.suffix.lower()
        if suffix == ".cab" and shutil.which("cabextract"):
            subprocess.run(["cabextract", "-q", "-d", str(tmp_path), str(package)],
                           check=False, timeout=600,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif suffix in (".esd", ".wim") and shutil.which("wimlib-imagex"):
            listing = subprocess.run(
                ["wimlib-imagex", "dir", str(package), "1"],
                check=False, timeout=300, capture_output=True, text=True)
            for line in listing.stdout.splitlines():
                inner = line.strip().lstrip("\\/")
                if Path(inner.replace("\\", "/")).name.lower() in wanted:
                    subprocess.run(
                        ["wimlib-imagex", "extract", str(package), "1", inner,
                         f"--dest-dir={tmp_path}", "--no-acls"],
                        check=False, timeout=600,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            warn(f"{package.name}: no extractor available for {suffix} "
                 "(need cabextract / wimlib-imagex); skipping")
            return found
        for path in tmp_path.rglob("*"):
            if path.is_file() and path.name.lower() in wanted:
                dest = SAMPLES_DIR / path.name.lower()
                shutil.copyfile(path, dest)
                found.append(dest)
                log(f"  extracted {dest.name} from {package.name}")
    return found


def fetch_samples_from_uup(target_build: str) -> str | None:
    """Download target binaries for a build into samples/. Returns build str."""
    build = uup_find_build(target_build)
    if not build:
        return None
    build_id = build.get("uuid")
    payload = uup_get("get.php", {"id": build_id})
    if not payload:
        return str(build.get("build") or "") or None
    files = payload.get("files", {})
    if isinstance(files, list):
        files = {f.get("name", ""): f for f in files}
    if not files:
        warn("UUP dump: build has no downloadable file list (links may have expired)")
        return str(build.get("build") or "") or None

    wanted = {name.lower() for name in TARGET_BINARIES
              if not (SAMPLES_DIR / name).exists()}
    if not wanted:
        return str(build.get("build") or "") or None

    max_bytes = int(os.environ.get("UUP_MAX_PACKAGE_MB", "700")) * 1024 * 1024
    import requests
    for filename, info in files.items():
        if not wanted:
            break
        lower = filename.lower()
        if lower in wanted:  # the binary itself is in the set
            url = info.get("url")
        elif lower.endswith((".cab", ".esd")) and any(h in lower for h in PACKAGE_HINTS):
            url = info.get("url")
        else:
            continue
        size = int(info.get("size") or 0)
        if not url or (size and size > max_bytes):
            if size > max_bytes:
                log(f"  skipping {filename}: {size // (1024*1024)} MB over cap")
            continue
        log(f"  downloading {filename} ({size // (1024*1024)} MB) ...")
        try:
            with requests.get(url, timeout=900, stream=True) as response:
                response.raise_for_status()
                with tempfile.NamedTemporaryFile(
                        suffix=Path(filename).suffix, delete=False) as tmp:
                    for chunk in response.iter_content(chunk_size=1 << 20):
                        tmp.write(chunk)
                    tmp_path = Path(tmp.name)
        except Exception as exc:
            warn(f"  download of {filename} failed: {exc}")
            continue
        try:
            if lower in wanted:
                dest = SAMPLES_DIR / lower
                shutil.copyfile(tmp_path, dest)
                log(f"  saved samples/{lower}")
                wanted.discard(lower)
            else:
                for extracted in extract_targets_from_package(tmp_path, wanted):
                    wanted.discard(extracted.name.lower())
        finally:
            tmp_path.unlink(missing_ok=True)
    if wanted:
        warn(f"UUP set did not yield: {', '.join(sorted(wanted))} "
             "(cumulative sets often omit boot files; drop them into "
             "samples/ manually to check those signatures)")
    return str(build.get("build") or "") or None


# --------------------------------------------------------------------------
# LLM-assisted signature repair
# --------------------------------------------------------------------------

def disassemble(data: bytes, offset: int, length: int = 96) -> str:
    start = max(0, offset - 32)
    chunk = data[start:start + length]
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        lines = []
        for insn in md.disasm(chunk, start):
            marker = " <==" if insn.address == offset else ""
            lines.append(f"  {insn.address:08x}: {insn.bytes.hex(' '):<32} "
                         f"{insn.mnemonic} {insn.op_str}{marker}")
        if lines:
            return "\n".join(lines)
    except Exception as exc:
        warn(f"capstone disassembly failed: {exc}")
    return "  (disassembly unavailable) " + chunk.hex(" ")


def format_pattern(pattern: list[int]) -> str:
    return " ".join("CC" if b == WILDCARD else f"{b:02X}" for b in pattern)


def ask_llm_for_signature(sig: Signature, sample_name: str, data: bytes,
                          context_offset: int, problem: str) -> list[int] | None:
    """Ask Anthropic (preferred) or OpenAI for a replacement signature."""
    sensitive = OFFSET_SENSITIVE.get(sig.name)
    length_rule = (
        f"The replacement MUST be exactly {len(sig.pattern)} bytes long "
        "(surrounding code hard-codes offsets into this pattern)."
        if sensitive is not None else
        f"Prefer exactly {len(sig.pattern)} bytes; you may extend by up to "
        "16 bytes if that is the only way to make the match unique, but "
        "never shorten it."
    )
    fixed_rule = ""
    if sensitive:
        fixed_rule = "\nBytes that MUST stay at their offsets: " + ", ".join(
            f"offset {off} = 0x{byte:02X}" for off, byte in sorted(sensitive.items()))
    prompt = f"""You are repairing a byte signature in EfiGuard, a UEFI bootkit that
locates Windows boot/kernel functions by pattern matching. 0xCC is a wildcard
byte that matches anything; every other byte must match literally.

Signature: {sig.name} in {sig.source_file}
Current pattern ({len(sig.pattern)} bytes): {format_pattern(sig.pattern)}
Target binary: {sample_name}
Problem: {problem}

Bytes and disassembly around the most relevant location in the new binary
(file offset 0x{context_offset:x} marked with <==; disassembly may be
misaligned before that point, trust the hex bytes):
{disassemble(data, context_offset)}

Raw bytes from 0x{max(0, context_offset - 32):x}:
{data[max(0, context_offset - 32):context_offset + 96].hex(' ')}

Rules:
- {length_rule}{fixed_rule}
- Use 0xCC wildcards for bytes that vary between builds: relative call/jump
  displacements, RIP-relative displacements, register-allocation-dependent
  ModRM bytes, and immediates that are addresses or build-specific values.
- Keep enough literal bytes that the pattern matches exactly once in the
  whole binary.
- The pattern must match the code at/near the marked location, i.e. the
  same function the old pattern found.

Reply with ONLY a JSON object, no markdown fences:
{{"signature": ["48", "8B", "CC", ...], "rationale": "one sentence"}}
Each entry is a two-digit hex byte; use "CC" for wildcards."""

    text: str | None = None
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if anthropic_key:
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=anthropic_key)
            message = client.messages.create(
                model=os.environ.get("ANTHROPIC_MODEL") or "claude-sonnet-4-5",
                max_tokens=1024,
                messages=[{"role": "user", "content": prompt}],
            )
            text = "".join(block.text for block in message.content
                           if getattr(block, "type", "") == "text")
        except Exception as exc:
            warn(f"{sig.name}: Anthropic call failed ({exc}); trying fallback")
    if text is None and openai_key:
        try:
            import openai
            client = openai.OpenAI(api_key=openai_key)
            completion = client.chat.completions.create(
                model=os.environ.get("OPENAI_MODEL") or "gpt-4o",
                messages=[{"role": "user", "content": prompt}],
            )
            text = completion.choices[0].message.content
        except Exception as exc:
            warn(f"{sig.name}: OpenAI call failed ({exc})")
    if not text:
        return None

    json_match = re.search(r"\{.*\}", text, re.DOTALL)
    if not json_match:
        warn(f"{sig.name}: LLM reply contained no JSON object")
        return None
    try:
        payload = json.loads(json_match.group(0))
        raw = payload["signature"]
        if isinstance(raw, str):
            raw = raw.replace(",", " ").split()
        pattern = [int(str(b), 16) for b in raw]
    except Exception as exc:
        warn(f"{sig.name}: could not parse LLM signature ({exc})")
        return None
    log(f"{sig.name}: LLM proposed {format_pattern(pattern)} "
        f"({payload.get('rationale', 'no rationale')})")
    return pattern


def validate_replacement(sig: Signature, candidate: list[int],
                         sample_path: Path) -> str | None:
    """Return None if the candidate is acceptable, else the rejection reason."""
    if not (4 <= len(candidate) <= 80):
        return f"length {len(candidate)} out of range"
    if all(b == WILDCARD for b in candidate):
        return "all wildcards"
    sensitive = OFFSET_SENSITIVE.get(sig.name)
    if sensitive is not None and len(candidate) != len(sig.pattern):
        return (f"offset-sensitive signature must stay {len(sig.pattern)} bytes, "
                f"got {len(candidate)}")
    if sensitive:
        for offset, byte in sensitive.items():
            if candidate[offset] != byte:
                return f"offset {offset} must stay 0x{byte:02X}"
    if len(candidate) < len(sig.pattern):
        return "shorter than the original signature"
    probe = Signature(sig.source_file, sig.name, candidate, sig.span)
    matches = search_signature(probe, sample_path)
    if len(matches) != 1:
        return f"matches {len(matches)} times in {sample_path.name}, need exactly 1"
    return None


def write_signature(sig: Signature, new_pattern: list[int]) -> None:
    path = ROOT / sig.source_file
    text = path.read_text(encoding="utf-8")
    # Re-locate the array in the current text (earlier writes shift offsets).
    for match in SIG_RE.finditer(text):
        if match.group(1) != sig.name:
            continue
        lines = []
        for i in range(0, len(new_pattern), 8):
            chunk = new_pattern[i:i + 8]
            lines.append("\t" + ", ".join(f"0x{b:02X}" for b in chunk)
                         + ("," if i + 8 < len(new_pattern) else ""))
        body = "\n" + "\n".join(lines) + "\n"
        text = text[:match.start(2)] + body + text[match.end(2):]
        path.write_text(text, encoding="utf-8")
        sig.pattern = new_pattern
        return
    raise RuntimeError(f"{sig.name} not found in {sig.source_file} when writing repair")


def repair_signature(sig: Signature, sample_path: Path, problem: str) -> bool:
    data = sample_path.read_bytes()
    if sig.matches:
        context = sig.matches[0]
    else:
        context, matched = best_partial_match(sig.pattern, data)
        log(f"{sig.name}: longest partial match {matched}/{len(sig.pattern)} "
            f"bytes at offset 0x{context:x} in {sample_path.name}")
    if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("OPENAI_API_KEY")):
        warn(f"{sig.name}: broken ({problem}) but neither ANTHROPIC_API_KEY "
             "nor OPENAI_API_KEY is set; cannot auto-repair")
        return False
    for attempt in range(1, 4):
        candidate = ask_llm_for_signature(sig, sample_path.name, data, context, problem)
        if candidate is None:
            continue
        reason = validate_replacement(sig, candidate, sample_path)
        if reason is None:
            write_signature(sig, candidate)
            log(f"{sig.name}: repaired on attempt {attempt}: {format_pattern(candidate)}")
            return True
        warn(f"{sig.name}: proposal rejected ({reason}); retrying")
        problem = f"{problem}. Previous proposal {format_pattern(candidate)} " \
                  f"was rejected: {reason}."
    warn(f"{sig.name}: no valid repair after 3 attempts")
    return False


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> int:
    SAMPLES_DIR.mkdir(exist_ok=True)
    SYMBOLS_DIR.mkdir(exist_ok=True)
    target_build = os.environ.get("TARGET_BUILD", "").strip()

    # UUP fetching is best-effort: an API shape change or network failure
    # must not kill the whole check when local samples may still be usable.
    try:
        windows_build = fetch_samples_from_uup(target_build)
    except Exception as exc:  # noqa: BLE001 - deliberate broad guard
        warn(f"UUP sample fetch failed ({exc!r}); continuing with local samples")
        windows_build = None

    samples = {name: SAMPLES_DIR / name for name in TARGET_BINARIES
               if (SAMPLES_DIR / name).exists()}
    log(f"Samples available: {', '.join(sorted(samples)) or '(none)'}")

    for sample_path in samples.values():
        download_pdb(sample_path)

    changed_files: list[str] = []
    broken_unresolved: list[str] = []
    signature_report: list[dict] = []

    for source_file, sample_names in SIGNATURE_SOURCES.items():
        sample_path = next((samples[n] for n in sample_names if n in samples), None)
        for sig in parse_signatures(source_file):
            if sample_path is None:
                sig.status = "unchecked (no sample)"
                log(f"{sig.name}: no sample ({'/'.join(sample_names)}); skipping")
            else:
                sig.matches = search_signature(sig, sample_path)
                if len(sig.matches) == 1:
                    sig.status = "ok"
                    log(f"{sig.name}: unique match at 0x{sig.matches[0]:x} "
                        f"in {sample_path.name}")
                elif len(sig.matches) == 0:
                    sig.status = "broken (no match)"
                    if repair_signature(sig, sample_path,
                                        "signature no longer matches anywhere"):
                        sig.status = "repaired"
                        if source_file not in changed_files:
                            changed_files.append(source_file)
                    else:
                        broken_unresolved.append(sig.name)
                elif len(sig.pattern) >= MULTI_MATCH_MIN_LENGTH:
                    sig.status = f"broken ({len(sig.matches)} matches)"
                    if repair_signature(
                            sig, sample_path,
                            f"signature matches {len(sig.matches)} times, "
                            "it must match exactly once"):
                        sig.status = "repaired"
                        if source_file not in changed_files:
                            changed_files.append(source_file)
                    else:
                        broken_unresolved.append(sig.name)
                else:
                    # Short signature, first-match semantics (as in FindPattern).
                    sig.status = f"ok (first of {len(sig.matches)} matches)"
                    log(f"{sig.name}: {len(sig.matches)} matches in "
                        f"{sample_path.name}; short signature, first match "
                        f"at 0x{sig.matches[0]:x} is used by FindPattern")
            signature_report.append({
                "file": source_file, "name": sig.name, "status": sig.status,
                "matches": len(sig.matches),
            })

    last_build = ""
    if LAST_BUILD_FILE.exists():
        last_build = LAST_BUILD_FILE.read_text(encoding="utf-8").strip()
    # A new Windows build counts as an update even when the UUP set
    # yielded no boot/kernel samples (cumulative sets usually omit
    # them): signatures are then reported unchecked, as in previous
    # releases, instead of the new build being silently ignored daily.
    new_windows_build = bool(
        windows_build and windows_build != last_build)
    if windows_build:
        log(f"Windows build checked: {windows_build} "
            f"(previously recorded: {last_build or 'none'}; "
            f"new: {new_windows_build})")

    result = {
        "windows_build": windows_build,
        "new_windows_build": new_windows_build,
        "samples_checked": sorted(samples),
        "signatures": signature_report,
        "changed_files": changed_files,
        "broken_unresolved": broken_unresolved,
    }
    RESULT_FILE.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    log(f"Wrote {RESULT_FILE.name}: changed={changed_files or '[]'} "
        f"broken_unresolved={broken_unresolved or '[]'}")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write("## Signature check\n\n")
            handle.write(f"- Windows build: {windows_build or 'unknown'}\n")
            handle.write(f"- Samples: {', '.join(sorted(samples)) or 'none'}\n")
            for entry in signature_report:
                handle.write(f"- `{entry['name']}`: {entry['status']}\n")

    if broken_unresolved:
        print(f"::error::Broken signatures could not be auto-repaired: "
              f"{', '.join(broken_unresolved)}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
