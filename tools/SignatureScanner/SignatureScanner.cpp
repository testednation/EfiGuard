// SignatureScanner - report-only checker for EfiGuard's byte signatures.
//
// Reads the Sig...[] arrays from EfiGuardDxe/PatchBootmgr.c,
// PatchWinload.c and PatchNtoskrnl.c (0xCC = wildcard, same convention as
// EfiGuardDxe and scripts/ci_offset_updater.py), then scans Windows boot /
// kernel binaries (bootmgfw.efi, bootmgr.efi, winload.efi, ntoskrnl.exe,
// ntkrnlmp.exe) and reports, per signature, whether it still matches
// uniquely, with file offsets and RVAs.
//
// This tool never modifies the binaries it scans. It exists so a new
// Windows Insider / Server build can be checked before booting anything:
// a signature with zero matches (or several, for long signatures) means
// EfiGuard would not find its patch site on that build.
//
// Usage:
//   SignatureScanner [--source-dir <dir>] [--samples-dir <dir>]
//                    [--json] [--markdown] [binary ...]
//
//   --source-dir   Directory holding Patch*.c (default: EfiGuardDxe,
//                  then ../EfiGuardDxe relative to the executable's cwd)
//   --samples-dir  Directory to scan for known binary names
//                  (default: samples)
//   --json         Emit JSON instead of text
//   --markdown     Emit a Markdown table (for release notes)
//   binary ...     Explicit binary files to scan (overrides samples-dir)
//
// Exit codes: 0 = every checked signature ok, 2 = at least one broken,
//             1 = usage / IO error, 3 = no samples found to check.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr uint8_t kWildcard = 0xCC;
// Mirrors ci_offset_updater.py: short signatures use first-match semantics
// (upstream FindPattern), long ones must match exactly once.
constexpr size_t kMultiMatchMinLength = 12;

struct Signature {
    std::string name;
    std::string source_file;
    std::vector<std::string> targets;  // binary basenames, lowercase
    std::vector<uint8_t> pattern;
};

struct Section {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_offset = 0;
    uint32_t raw_size = 0;
    bool executable = false;
};

struct Match {
    size_t file_offset = 0;
    uint32_t rva = 0;
    bool has_rva = false;
    std::string section;
};

struct Result {
    const Signature* sig = nullptr;
    std::string binary;       // basename actually scanned, empty if none
    std::string status;       // ok / broken (no match) / broken (N matches) / unchecked
    std::vector<Match> matches;
};

std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}

bool ReadFile(const fs::path& path, std::vector<uint8_t>& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    std::streamoff size = in.tellg();
    if (size < 0) return false;
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    return size == 0 ||
           static_cast<bool>(in.read(reinterpret_cast<char*>(out.data()), size));
}

bool ReadText(const fs::path& path, std::string& out) {
    std::vector<uint8_t> bytes;
    if (!ReadFile(path, bytes)) return false;
    out.assign(bytes.begin(), bytes.end());
    return true;
}

// Parse `STATIC CONST UINT8 SigName[] = { 0x.., ... };` arrays.
std::vector<Signature> ParseSignatures(const fs::path& source_dir) {
    static const std::pair<const char*, std::vector<std::string>> kSources[] = {
        {"PatchBootmgr.c", {"bootmgfw.efi", "bootmgr.efi"}},
        {"PatchWinload.c", {"winload.efi"}},
        {"PatchNtoskrnl.c", {"ntoskrnl.exe", "ntkrnlmp.exe"}},
    };
    std::vector<Signature> sigs;
    const std::regex array_re(
        R"((?:STATIC\s+)?CONST\s+UINT8\s+(Sig\w+)\s*\[\]\s*=\s*\{([^}]*)\})");
    const std::regex byte_re(R"(0[xX]([0-9a-fA-F]{1,2}))");
    for (const auto& [file, targets] : kSources) {
        std::string text;
        if (!ReadText(source_dir / file, text)) continue;
        // Strip // comments so hex in comments is not parsed as pattern.
        std::string clean;
        clean.reserve(text.size());
        std::istringstream lines(text);
        std::string line;
        while (std::getline(lines, line)) {
            size_t pos = line.find("//");
            clean += (pos == std::string::npos ? line : line.substr(0, pos));
            clean += '\n';
        }
        for (auto it = std::sregex_iterator(clean.begin(), clean.end(), array_re);
             it != std::sregex_iterator(); ++it) {
            Signature sig;
            sig.name = (*it)[1].str();
            sig.source_file = file;
            sig.targets = targets;
            std::string body = (*it)[2].str();
            for (auto b = std::sregex_iterator(body.begin(), body.end(), byte_re);
                 b != std::sregex_iterator(); ++b) {
                sig.pattern.push_back(static_cast<uint8_t>(
                    std::stoul((*b)[1].str(), nullptr, 16)));
            }
            if (!sig.pattern.empty()) sigs.push_back(std::move(sig));
        }
    }
    return sigs;
}

uint16_t ReadU16(const std::vector<uint8_t>& d, size_t off) {
    return static_cast<uint16_t>(d[off] | (d[off + 1] << 8));
}
uint32_t ReadU32(const std::vector<uint8_t>& d, size_t off) {
    return static_cast<uint32_t>(d[off]) |
           (static_cast<uint32_t>(d[off + 1]) << 8) |
           (static_cast<uint32_t>(d[off + 2]) << 16) |
           (static_cast<uint32_t>(d[off + 3]) << 24);
}

// Minimal PE section table parse. Returns empty on non-PE input.
std::vector<Section> ParseSections(const std::vector<uint8_t>& d) {
    std::vector<Section> sections;
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z') return sections;
    uint32_t pe_off = ReadU32(d, 0x3C);
    if (pe_off + 24 > d.size() || std::memcmp(&d[pe_off], "PE\0\0", 4) != 0)
        return sections;
    uint16_t count = ReadU16(d, pe_off + 6);
    uint16_t opt_size = ReadU16(d, pe_off + 20);
    size_t table = pe_off + 24 + opt_size;
    for (uint16_t i = 0; i < count; ++i) {
        size_t off = table + i * 40;
        if (off + 40 > d.size()) break;
        Section s;
        s.name.assign(reinterpret_cast<const char*>(&d[off]), 8);
        s.name = s.name.c_str();  // trim at NUL
        s.virtual_size = ReadU32(d, off + 8);
        s.virtual_address = ReadU32(d, off + 12);
        s.raw_size = ReadU32(d, off + 16);
        s.raw_offset = ReadU32(d, off + 20);
        uint32_t chars = ReadU32(d, off + 36);
        s.executable = (chars & 0x20000000) != 0;  // IMAGE_SCN_MEM_EXECUTE
        sections.push_back(std::move(s));
    }
    return sections;
}

std::vector<Match> FindMatches(const std::vector<uint8_t>& data,
                               const std::vector<Section>& sections,
                               const std::vector<uint8_t>& pattern) {
    std::vector<Match> matches;
    if (pattern.empty() || data.size() < pattern.size()) return matches;

    // Scan executable sections when the PE has any; else the whole file.
    struct Range { size_t begin, end; const Section* section; };
    std::vector<Range> ranges;
    for (const auto& s : sections) {
        if (!s.executable || s.raw_size == 0) continue;
        size_t begin = s.raw_offset;
        size_t end = std::min(data.size(), begin + s.raw_size);
        if (begin < end) ranges.push_back({begin, end, &s});
    }
    if (ranges.empty()) ranges.push_back({0, data.size(), nullptr});

    for (const auto& r : ranges) {
        if (r.end - r.begin < pattern.size()) continue;
        for (size_t i = r.begin; i + pattern.size() <= r.end; ++i) {
            bool ok = true;
            for (size_t j = 0; j < pattern.size(); ++j) {
                if (pattern[j] != kWildcard && data[i + j] != pattern[j]) {
                    ok = false;
                    break;
                }
            }
            if (!ok) continue;
            Match m;
            m.file_offset = i;
            if (r.section) {
                m.has_rva = true;
                m.rva = r.section->virtual_address +
                        static_cast<uint32_t>(i - r.section->raw_offset);
                m.section = r.section->name;
            }
            matches.push_back(std::move(m));
        }
    }
    return matches;
}

std::string Hex(size_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%zx", v);
    return buf;
}
std::string Hex32(uint32_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%x", v);
    return buf;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out;
}

void PrintUsage() {
    std::cerr
        << "Usage: SignatureScanner [--source-dir <dir>] [--samples-dir <dir>]\n"
           "                        [--json] [--markdown] [binary ...]\n"
           "Report-only: scans binaries, never modifies them.\n";
}

}  // namespace

int main(int argc, char** argv) {
    fs::path source_dir;
    fs::path samples_dir = "samples";
    bool json = false, markdown = false;
    std::vector<fs::path> explicit_binaries;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_value = [&](const char* flag) -> const char* {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << flag << "\n";
                return nullptr;
            }
            return argv[++i];
        };
        if (arg == "--source-dir") {
            const char* v = need_value("--source-dir");
            if (!v) return 1;
            source_dir = v;
        } else if (arg == "--samples-dir") {
            const char* v = need_value("--samples-dir");
            if (!v) return 1;
            samples_dir = v;
        } else if (arg == "--json") {
            json = true;
        } else if (arg == "--markdown") {
            markdown = true;
        } else if (arg == "--help" || arg == "-h") {
            PrintUsage();
            return 0;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Unknown option: " << arg << "\n";
            PrintUsage();
            return 1;
        } else {
            explicit_binaries.emplace_back(arg);
        }
    }

    if (source_dir.empty()) {
        for (const char* candidate : {"EfiGuardDxe", "../EfiGuardDxe",
                                      "EfiGuardPkg/EfiGuardDxe"}) {
            if (fs::exists(fs::path(candidate) / "PatchWinload.c")) {
                source_dir = candidate;
                break;
            }
        }
        if (source_dir.empty()) source_dir = "EfiGuardDxe";
    }

    std::vector<Signature> sigs = ParseSignatures(source_dir);
    if (sigs.empty()) {
        std::cerr << "No Sig...[] arrays found in " << source_dir
                  << " (use --source-dir)\n";
        return 1;
    }

    // Resolve which file to scan for each target basename.
    std::map<std::string, fs::path> binaries;
    if (!explicit_binaries.empty()) {
        for (const auto& p : explicit_binaries)
            binaries[ToLower(p.filename().string())] = p;
    } else {
        static const char* kNames[] = {"bootmgfw.efi", "bootmgr.efi",
                                       "winload.efi", "ntoskrnl.exe",
                                       "ntkrnlmp.exe"};
        for (const char* name : kNames) {
            fs::path p = samples_dir / name;
            if (fs::exists(p)) binaries[name] = p;
        }
    }

    // Load each needed binary once.
    struct Loaded {
        std::vector<uint8_t> data;
        std::vector<Section> sections;
    };
    std::map<std::string, Loaded> loaded;
    for (const auto& [name, path] : binaries) {
        Loaded l;
        if (!ReadFile(path, l.data)) {
            std::cerr << "Cannot read " << path << "\n";
            return 1;
        }
        l.sections = ParseSections(l.data);
        loaded[name] = std::move(l);
    }

    std::vector<Result> results;
    bool any_checked = false, any_broken = false;
    for (const auto& sig : sigs) {
        Result r;
        r.sig = &sig;
        const Loaded* target = nullptr;
        for (const auto& name : sig.targets) {
            auto it = loaded.find(name);
            if (it != loaded.end()) {
                target = &it->second;
                r.binary = name;
                break;
            }
        }
        if (!target) {
            r.status = "unchecked (no sample)";
        } else {
            any_checked = true;
            r.matches = FindMatches(target->data, target->sections, sig.pattern);
            if (r.matches.size() == 1 ||
                (!r.matches.empty() && sig.pattern.size() < kMultiMatchMinLength)) {
                r.status = "ok";
            } else if (r.matches.empty()) {
                r.status = "broken (no match)";
                any_broken = true;
            } else {
                r.status = "broken (" + std::to_string(r.matches.size()) +
                           " matches)";
                any_broken = true;
            }
        }
        results.push_back(std::move(r));
    }

    if (json) {
        std::cout << "{\n  \"signatures\": [\n";
        for (size_t i = 0; i < results.size(); ++i) {
            const Result& r = results[i];
            std::cout << "    {\"name\": \"" << JsonEscape(r.sig->name)
                      << "\", \"source\": \"" << JsonEscape(r.sig->source_file)
                      << "\", \"binary\": "
                      << (r.binary.empty() ? "null"
                                           : "\"" + JsonEscape(r.binary) + "\"")
                      << ", \"status\": \"" << JsonEscape(r.status)
                      << "\", \"matches\": [";
            for (size_t j = 0; j < r.matches.size(); ++j) {
                const Match& m = r.matches[j];
                if (j) std::cout << ", ";
                std::cout << "{\"file_offset\": \"" << Hex(m.file_offset) << "\"";
                if (m.has_rva)
                    std::cout << ", \"rva\": \"" << Hex32(m.rva)
                              << "\", \"section\": \"" << JsonEscape(m.section)
                              << "\"";
                std::cout << "}";
            }
            std::cout << "]}" << (i + 1 < results.size() ? "," : "") << "\n";
        }
        std::cout << "  ]\n}\n";
    } else if (markdown) {
        std::cout << "| Signature | Binary | Status | Match RVA |\n"
                     "|---|---|---|---|\n";
        for (const Result& r : results) {
            std::cout << "| `" << r.sig->name << "` | "
                      << (r.binary.empty() ? "-" : "`" + r.binary + "`")
                      << " | " << r.status << " | ";
            if (!r.matches.empty() && r.matches[0].has_rva)
                std::cout << "`" << Hex32(r.matches[0].rva) << "`";
            else if (!r.matches.empty())
                std::cout << "offset `" << Hex(r.matches[0].file_offset) << "`";
            else
                std::cout << "-";
            std::cout << " |\n";
        }
    } else {
        for (const Result& r : results) {
            std::cout << r.sig->name << " [" << r.sig->source_file << "]: "
                      << r.status;
            if (!r.binary.empty()) std::cout << " in " << r.binary;
            if (!r.matches.empty()) {
                const Match& m = r.matches[0];
                std::cout << " at offset " << Hex(m.file_offset);
                if (m.has_rva)
                    std::cout << " (RVA " << Hex32(m.rva) << ", " << m.section
                              << ")";
                if (r.matches.size() > 1)
                    std::cout << " (+" << (r.matches.size() - 1) << " more)";
            }
            std::cout << "\n";
        }
        if (!any_checked)
            std::cout << "No samples found to check (looked in " << samples_dir
                      << ").\n";
    }

    if (!any_checked) return 3;
    return any_broken ? 2 : 0;
}
