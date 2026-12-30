#include "hdrpeek.hpp"

#include <iostream>
#include <string>

namespace {

void print_usage() {
    std::cout << "usage: hdrpeek [options] <binary>\n"
              << "\noptions:\n"
              << "  --sections   list sections with vaddr, size, and flags\n"
              << "  --entropy    include Shannon entropy per section\n"
              << "  --json       output JSON instead of text\n"
              << "  -h, --help   show this help\n";
}

} // namespace

int main(int argc, char** argv) {
    hdrpeek::Options opts;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        } else if (arg == "--sections") {
            opts.show_sections = true;
        } else if (arg == "--entropy") {
            opts.show_entropy = true;
            opts.show_sections = true;
        } else if (arg == "--json") {
            opts.json = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "unknown option: " << arg << "\n";
            return 1;
        } else if (opts.path.empty()) {
            opts.path = arg;
        } else {
            std::cerr << "unexpected argument: " << arg << "\n";
            return 1;
        }
    }

    if (opts.path.empty()) {
        print_usage();
        return 1;
    }

    hdrpeek::Buffer buf;
    if (!hdrpeek::load_file(opts.path, buf)) {
        std::cerr << "failed to read file: " << opts.path << "\n";
        return 1;
    }

    hdrpeek::BinaryReport report;
    std::string err;
    bool ok = false;

    if (buf.has(0, 4) && buf.data[0] == 0x7F && buf.data[1] == 'E' &&
        buf.data[2] == 'L' && buf.data[3] == 'F') {
        ok = hdrpeek::parse_elf(buf, report, err);
    } else if (buf.has(0, 2) && buf.data[0] == 'M' && buf.data[1] == 'Z') {
        ok = hdrpeek::parse_pe(buf, report, err);
    } else {
        err = "unknown binary format (expected ELF64 or PE/COFF)";
    }

    if (!ok) {
        std::cerr << "error: " << err << "\n";
        return 1;
    }

    if (opts.json) {
        hdrpeek::print_json(report, opts);
    } else {
        hdrpeek::print_text(report, opts);
    }

    return 0;
}