#include "hdrpeek.hpp"

#include <array>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>

namespace hdrpeek {

uint16_t Buffer::u16_le(size_t off) const {
    return static_cast<uint16_t>(data[off]) |
           (static_cast<uint16_t>(data[off + 1]) << 8);
}

uint32_t Buffer::u32_le(size_t off) const {
    return static_cast<uint32_t>(data[off]) |
           (static_cast<uint32_t>(data[off + 1]) << 8) |
           (static_cast<uint32_t>(data[off + 2]) << 16) |
           (static_cast<uint32_t>(data[off + 3]) << 24);
}

uint64_t Buffer::u64_le(size_t off) const {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(data[off + i]) << (i * 8);
    }
    return v;
}

uint16_t Buffer::u16_be(size_t off) const {
    return (static_cast<uint16_t>(data[off]) << 8) |
           static_cast<uint16_t>(data[off + 1]);
}

uint32_t Buffer::u32_be(size_t off) const {
    return (static_cast<uint32_t>(data[off]) << 24) |
           (static_cast<uint32_t>(data[off + 1]) << 16) |
           (static_cast<uint32_t>(data[off + 2]) << 8) |
           static_cast<uint32_t>(data[off + 3]);
}

uint64_t Buffer::u64_be(size_t off) const {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<uint64_t>(data[off + i]);
    }
    return v;
}

bool load_file(const std::string& path, Buffer& out) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return false;
    const auto size = file.tellg();
    if (size < 0) return false;
    out.data.resize(static_cast<size_t>(size));
    if (size == 0) return true;
    file.seekg(0);
    return static_cast<bool>(file.read(reinterpret_cast<char*>(out.data.data()), size));
}

double shannon_entropy(const uint8_t* data, size_t size) {
    if (size == 0) return 0.0;
    std::array<size_t, 256> freq{};
    for (size_t i = 0; i < size; ++i) {
        ++freq[data[i]];
    }
    double entropy = 0.0;
    const double total = static_cast<double>(size);
    for (size_t count : freq) {
        if (count == 0) continue;
        const double p = static_cast<double>(count) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (unsigned char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                static const char hex[] = "0123456789abcdef";
                out += "\\u00";
                out += hex[(c >> 4) & 0xF];
                out += hex[c & 0xF];
            } else {
                out += static_cast<char>(c);
            }
        }
    }
    return out;
}

void print_text(const BinaryReport& r, const Options& opts) {
    std::cout << "format:     " << r.format << "\n"
              << "arch:       " << r.arch << "\n"
              << "type:       " << r.type << "\n"
              << "entry:      0x" << std::hex << r.entry << "\n";
    if (r.image_base != 0) {
        std::cout << "image_base: 0x" << r.image_base << "\n";
    }
    std::cout << std::dec << "sections:   " << r.sections.size() << "\n";

    if (!opts.show_sections && !opts.show_entropy) return;

    std::cout << "\n";
    std::cout << std::left << std::setw(18) << "NAME"
              << std::right << std::setw(18) << "VADDR"
              << std::setw(12) << "SIZE"
              << "  " << std::left << std::setw(6) << "FLAGS";
    if (opts.show_entropy) {
        std::cout << std::right << std::setw(9) << "ENTROPY";
    }
    std::cout << "\n";

    for (const auto& s : r.sections) {
        std::cout << std::left << std::setw(18) << s.name
                  << "  0x" << std::hex << std::right << std::setw(14) << std::setfill('0') << s.vaddr
                  << std::setfill(' ') << std::dec
                  << std::setw(12) << s.size
                  << "  " << std::left << std::setw(6) << s.flags;
        if (opts.show_entropy) {
            std::cout << std::right << std::setw(9) << std::fixed << std::setprecision(2) << s.entropy;
        }
        std::cout << "\n";
    }
}

void print_json(const BinaryReport& r, const Options& opts) {
    std::cout << "{\n"
              << "  \"format\": \"" << json_escape(r.format) << "\",\n"
              << "  \"arch\": \"" << json_escape(r.arch) << "\",\n"
              << "  \"type\": \"" << json_escape(r.type) << "\",\n"
              << "  \"entry\": " << r.entry << ",\n"
              << "  \"image_base\": " << r.image_base << ",\n"
              << "  \"section_count\": " << r.sections.size();

    if (opts.show_sections || opts.show_entropy) {
        std::cout << ",\n  \"sections\": [\n";
        for (size_t i = 0; i < r.sections.size(); ++i) {
            const auto& s = r.sections[i];
            std::cout << "    {\"name\": \"" << json_escape(s.name)
                      << "\", \"vaddr\": " << s.vaddr
                      << ", \"offset\": " << s.offset
                      << ", \"size\": " << s.size
                      << ", \"flags\": \"" << json_escape(s.flags) << "\"";
            if (opts.show_entropy) {
                std::cout << ", \"entropy\": " << std::fixed << std::setprecision(4) << s.entropy;
            }
            std::cout << "}" << (i + 1 < r.sections.size() ? "," : "") << "\n";
        }
        std::cout << "  ]";
    }
    std::cout << "\n}\n";
}

} // namespace hdrpeek