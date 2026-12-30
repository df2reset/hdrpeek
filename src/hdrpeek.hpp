#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace hdrpeek {

    struct Buffer {
        std::vector<uint8_t> data;

        bool has(size_t offset, size_t size) const {
            return offset <= data.size() && size <= data.size() - offset;
        }

        uint16_t u16_le(size_t off) const;
        uint32_t u32_le(size_t off) const;
        uint64_t u64_le(size_t off) const;
        uint16_t u16_be(size_t off) const;
        uint32_t u32_be(size_t off) const;
        uint64_t u64_be(size_t off) const;
    };

    struct SectionInfo {
        std::string name;
        uint64_t vaddr = 0;
        uint64_t offset = 0;
        uint64_t size = 0;
        std::string flags;
        double entropy = 0.0;
    };

    struct BinaryReport {
        std::string format;
        std::string arch;
        std::string type;
        uint64_t entry = 0;
        uint64_t image_base = 0;
        std::vector<SectionInfo> sections;
    };

    struct Options {
        bool show_sections = false;
        bool show_entropy = false;
        bool json = false;
        std::string path;
    };

    bool load_file(const std::string& path, Buffer& out);
    double shannon_entropy(const uint8_t* data, size_t size);
    std::string json_escape(const std::string& s);

    bool parse_elf(const Buffer& buf, BinaryReport& report, std::string& err);
    bool parse_pe(const Buffer& buf, BinaryReport& report, std::string& err);

    void print_text(const BinaryReport& report, const Options& opts);
    void print_json(const BinaryReport& report, const Options& opts);

} // namespace hdrpeek
