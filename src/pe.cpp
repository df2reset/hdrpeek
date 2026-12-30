#include "hdrpeek.hpp"

#include <sstream>

namespace hdrpeek {

namespace {

std::string pe_machine_name(uint16_t m) {
    switch (m) {
    case 0x014c: return "x86";
    case 0x8664: return "x86_64";
    case 0x01c0: return "ARM";
    case 0xaa64: return "AArch64";
    default: {
        std::ostringstream oss;
        oss << "unknown(0x" << std::hex << m << ")";
        return oss.str();
    }
    }
}

std::string pe_subsystem_name(uint16_t s) {
    switch (s) {
    case 1: return "NATIVE";
    case 2: return "WINDOWS_GUI";
    case 3: return "WINDOWS_CUI";
    case 10: return "EFI_APP";
    case 11: return "EFI_BOOT_DRIVER";
    case 12: return "EFI_RUNTIME_DRIVER";
    default: return "OTHER";
    }
}

} // namespace

bool parse_pe(const Buffer& buf, BinaryReport& report, std::string& err) {
    if (!buf.has(0, 64)) {
        err = "truncated DOS header";
        return false;
    }

    const uint32_t pe_off = buf.u32_le(0x3C);
    if (!buf.has(pe_off, 24)) {
        err = "invalid PE header offset";
        return false;
    }

    if (buf.data[pe_off] != 'P' || buf.data[pe_off + 1] != 'E' ||
        buf.data[pe_off + 2] != 0 || buf.data[pe_off + 3] != 0) {
        err = "missing PE signature";
        return false;
    }

    const size_t coff = pe_off + 4;
    const uint16_t machine = buf.u16_le(coff + 0);
    const uint16_t num_sections = buf.u16_le(coff + 2);
    const uint16_t opt_size = buf.u16_le(coff + 16);

    const size_t opt = coff + 20;
    if (!buf.has(opt, opt_size) || opt_size < 2) {
        err = "truncated PE optional header";
        return false;
    }

    const uint16_t magic = buf.u16_le(opt);
    report.arch = pe_machine_name(machine);

    if (magic == 0x20B && opt_size >= 70) {
        report.format = "PE32+";
        report.entry = buf.u32_le(opt + 16);
        report.image_base = buf.u64_le(opt + 24);
        report.type = pe_subsystem_name(buf.u16_le(opt + 68));
    } else if (magic == 0x10B && opt_size >= 70) {
        report.format = "PE32";
        report.entry = buf.u32_le(opt + 16);
        report.image_base = buf.u32_le(opt + 28);
        report.type = pe_subsystem_name(buf.u16_le(opt + 68));
    } else {
        report.format = "PE/COFF";
        report.type = "UNKNOWN";
    }

    const size_t sec_table = opt + opt_size;
    const size_t table_size = static_cast<size_t>(num_sections) * 40;
    if (!buf.has(sec_table, table_size)) {
        err = "PE section table out of bounds";
        return false;
    }

    report.sections.reserve(num_sections);
    for (uint16_t i = 0; i < num_sections; ++i) {
        const size_t s = sec_table + static_cast<size_t>(i) * 40;
        std::string name(reinterpret_cast<const char*>(buf.data.data() + s), 8);
        const size_t nul = name.find('\0');
        if (nul != std::string::npos) name.resize(nul);

        const uint32_t vsize = buf.u32_le(s + 8);
        const uint32_t vaddr = buf.u32_le(s + 12);
        const uint32_t raw_size = buf.u32_le(s + 16);
        const uint32_t raw_off = buf.u32_le(s + 20);
        const uint32_t chars = buf.u32_le(s + 36);

        SectionInfo sec;
        sec.name = name.empty() ? "<unnamed>" : name;
        sec.vaddr = vaddr;
        sec.offset = raw_off;
        sec.size = raw_size ? raw_size : vsize;

        if (chars & 0x40000000) sec.flags += 'R';
        if (chars & 0x80000000) sec.flags += 'W';
        if (chars & 0x20000000) sec.flags += 'X';
        if (sec.flags.empty()) sec.flags = "-";

        if (raw_size > 0 && buf.has(raw_off, raw_size)) {
            sec.entropy = shannon_entropy(buf.data.data() + raw_off, raw_size);
        }

        report.sections.push_back(std::move(sec));
    }

    return true;
}

} // namespace hdrpeek