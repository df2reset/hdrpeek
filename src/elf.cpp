#include "hdrpeek.hpp"

#include <sstream>

namespace hdrpeek {

namespace {

std::string elf_machine_name(uint16_t m) {
    switch (m) {
    case 0x03: return "x86";
    case 0x3E: return "x86_64";
    case 0x28: return "ARM";
    case 0xB7: return "AArch64";
    case 0xF3: return "RISC-V";
    default: {
        std::ostringstream oss;
        oss << "unknown(0x" << std::hex << m << ")";
        return oss.str();
    }
    }
}

std::string elf_type_name(uint16_t t) {
    switch (t) {
    case 1: return "REL";
    case 2: return "EXEC";
    case 3: return "DYN";
    case 4: return "CORE";
    default: return "UNKNOWN";
    }
}

std::string read_cstr(const Buffer& buf, size_t start, size_t limit) {
    if (start >= limit || limit > buf.data.size()) return "";
    size_t end = start;
    while (end < limit && buf.data[end] != 0) ++end;
    return std::string(reinterpret_cast<const char*>(buf.data.data() + start), end - start);
}

} // namespace

bool parse_elf(const Buffer& buf, BinaryReport& report, std::string& err) {
    if (!buf.has(0, 64)) {
        err = "truncated ELF64 header";
        return false;
    }

    const uint8_t cls = buf.data[4];
    const uint8_t data_enc = buf.data[5];
    if (cls != 2) {
        err = "only ELF64 is supported";
        return false;
    }
    if (data_enc != 1 && data_enc != 2) {
        err = "invalid ELF endianness";
        return false;
    }

    const bool le = (data_enc == 1);
    auto r16 = [&](size_t o) { return le ? buf.u16_le(o) : buf.u16_be(o); };
    auto r32 = [&](size_t o) { return le ? buf.u32_le(o) : buf.u32_be(o); };
    auto r64 = [&](size_t o) { return le ? buf.u64_le(o) : buf.u64_be(o); };

    report.format = le ? "ELF64-LE" : "ELF64-BE";
    report.type = elf_type_name(r16(16));
    report.arch = elf_machine_name(r16(18));
    report.entry = r64(24);

    const uint64_t shoff = r64(40);
    const uint16_t shentsize = r16(58);
    const uint16_t shnum = r16(60);
    const uint16_t shstrndx = r16(62);

    if (shoff == 0 || shnum == 0 || shentsize < 64) {
        return true;
    }

    const size_t table_size = static_cast<size_t>(shentsize) * static_cast<size_t>(shnum);
    if (!buf.has(static_cast<size_t>(shoff), table_size)) {
        err = "ELF section header table out of bounds";
        return false;
    }

    size_t strtab_off = 0;
    size_t strtab_size = 0;
    if (shstrndx < shnum) {
        const size_t str_sh = static_cast<size_t>(shoff) + static_cast<size_t>(shstrndx) * shentsize;
        const uint64_t off = r64(str_sh + 24);
        const uint64_t sz = r64(str_sh + 32);
        if (buf.has(static_cast<size_t>(off), static_cast<size_t>(sz))) {
            strtab_off = static_cast<size_t>(off);
            strtab_size = static_cast<size_t>(sz);
        }
    }

    report.sections.reserve(shnum);
    for (uint16_t i = 0; i < shnum; ++i) {
        const size_t sh = static_cast<size_t>(shoff) + static_cast<size_t>(i) * shentsize;
        const uint32_t name_off = r32(sh + 0);
        const uint32_t sh_type = r32(sh + 4);
        const uint64_t sh_flags = r64(sh + 8);
        const uint64_t sh_addr = r64(sh + 16);
        const uint64_t sh_offset = r64(sh + 24);
        const uint64_t sh_size = r64(sh + 32);

        SectionInfo sec;
        if (strtab_size > 0 && name_off < strtab_size) {
            sec.name = read_cstr(buf, strtab_off + name_off, strtab_off + strtab_size);
        }
        if (sec.name.empty()) sec.name = "<unnamed>";

        sec.vaddr = sh_addr;
        sec.offset = sh_offset;
        sec.size = sh_size;

        if (sh_flags & 0x2) sec.flags += 'R';
        if (sh_flags & 0x1) sec.flags += 'W';
        if (sh_flags & 0x4) sec.flags += 'X';
        if (sec.flags.empty()) sec.flags = "-";

        // SHT_NOBITS (8) не занимает места в файле
        if (sh_type != 8 && sh_size > 0 && buf.has(static_cast<size_t>(sh_offset), static_cast<size_t>(sh_size))) {
            sec.entropy = shannon_entropy(buf.data.data() + sh_offset, static_cast<size_t>(sh_size));
        }

        report.sections.push_back(std::move(sec));
    }

    return true;
}

} // namespace hdrpeek