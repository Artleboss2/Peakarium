// SPDX-License-Identifier: GPL-2.0-or-later
#include "converter.hpp"

#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct Options {
    std::string mode;
    std::string input;
    std::string output;
    bool json = false;
};

void print_usage() {
    std::cerr << "usage: peakarium-converter check <lib.so> [--json]\n"
                 "       peakarium-converter convert <lib.so> -o <out.dylib> [--json]\n";
}

std::string json_escape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof buffer, "\\u%04x", c & 0xFF);
                    out += buffer;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

bool read_file(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    const std::streamoff length = in.tellg();
    if (length < 0) return false;
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(length));
    if (length > 0 && !in.read(reinterpret_cast<char*>(out.data()), length)) return false;
    return true;
}

bool write_file(const std::string& path, const std::vector<uint8_t>& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    if (!bytes.empty()) {
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    return static_cast<bool>(out);
}

void print_report(const Options& options, const peakarium::Analysis& analysis,
                  const std::string& output_path, size_t output_bytes, bool converted,
                  const std::string& build_error) {
    if (options.json) {
        std::cout << "{\n";
        std::cout << "  \"input\": \"" << json_escape(options.input) << "\",\n";
        std::cout << "  \"input_bytes\": " << analysis.elf.bytes.size() << ",\n";
        std::cout << "  \"convertible\": "
                  << ((analysis.ok() && build_error.empty()) ? "true" : "false") << ",\n";
        std::cout << "  \"needed\": [";
        for (size_t i = 0; i < analysis.elf.needed.size(); ++i) {
            if (i != 0) std::cout << ", ";
            std::cout << "\"" << json_escape(analysis.elf.needed[i]) << "\"";
        }
        std::cout << "],\n";
        std::cout << "  \"load_segments\": " << analysis.elf.loads.size() << ",\n";
        std::cout << "  \"function_ranges\": " << analysis.function_ranges.size() << ",\n";
        std::cout << "  \"x18_uses\": " << analysis.x18_uses << ",\n";
        std::cout << "  \"first_x18\": ";
        if (analysis.x18_uses != 0) {
            std::cout << analysis.first_x18;
        } else {
            std::cout << "null";
        }
        std::cout << ",\n";
        std::cout << "  \"x18_rewrites\": " << analysis.x18_rewrites << ",\n";
        std::cout << "  \"x18_refusals\": " << analysis.x18_refusals << ",\n";
        std::cout << "  \"first_x18_refusal\": ";
        if (analysis.x18_refusals != 0) {
            std::cout << analysis.first_x18_refusal;
        } else {
            std::cout << "null";
        }
        std::cout << ",\n";
        std::cout << "  \"sve_sme_instructions\": " << analysis.sve_sme_instructions << ",\n";
        std::cout << "  \"first_sve_sme\": ";
        if (analysis.sve_sme_instructions != 0) {
            std::cout << analysis.first_sve_sme;
        } else {
            std::cout << "null";
        }
        std::cout << ",\n";
        std::cout << "  \"rewrites\": {\"tp_read\": " << analysis.tp_reads
                  << ", \"tp_write\": " << analysis.tp_writes << ", \"svc\": " << analysis.svcs
                  << ", \"nop_read\": " << analysis.nop_reads
                  << ", \"x18\": " << analysis.x18_rewrites << "},\n";
        if (converted) {
            std::cout << "  \"output\": \"" << json_escape(output_path) << "\",\n";
            std::cout << "  \"output_bytes\": " << output_bytes << ",\n";
        }
        std::cout << "  \"refusals\": [";
        for (size_t i = 0; i < analysis.elf.reasons.size(); ++i) {
            if (i != 0) std::cout << ", ";
            std::cout << "\"" << json_escape(analysis.elf.reasons[i]) << "\"";
        }
        std::cout << "],\n";
        std::cout << "  \"error\": ";
        if (build_error.empty()) {
            std::cout << "null\n}\n";
        } else {
            std::cout << "\"" << json_escape(build_error) << "\"\n}\n";
        }
        return;
    }

    std::cout << "input       " << options.input << " (" << analysis.elf.bytes.size()
              << " bytes)\n";
    std::cout << "needed      ";
    if (analysis.elf.needed.empty()) {
        std::cout << "(none)";
    } else {
        for (size_t i = 0; i < analysis.elf.needed.size(); ++i) {
            if (i != 0) std::cout << ", ";
            std::cout << analysis.elf.needed[i];
        }
    }
    std::cout << "\n";
    std::cout << "loads       " << analysis.elf.loads.size() << " PT_LOAD\n";
    std::cout << "ranges      " << analysis.function_ranges.size() << " function ranges\n";
    std::cout << "rewrites    tp_read=" << analysis.tp_reads
              << " tp_write=" << analysis.tp_writes << " svc=" << analysis.svcs
              << " nop_read=" << analysis.nop_reads << " x18=" << analysis.x18_rewrites << "\n";
    std::cout << "x18         " << analysis.x18_uses
              << (analysis.x18_uses == 1 ? " use" : " uses");
    if (analysis.x18_uses != 0) {
        std::cout << " (" << analysis.x18_rewrites << " rewritten, " << analysis.x18_refusals
                  << " refused)";
    }
    std::cout << "\n";
    std::cout << "sve/sme     " << analysis.sve_sme_instructions
              << (analysis.sve_sme_instructions == 1 ? " instruction" : " instructions")
              << (analysis.sve_sme_instructions != 0 ? " (refused, unsupported on A13)" : "")
              << "\n";
    if (converted) {
        std::cout << "output      " << output_path << " (" << output_bytes << " bytes)\n";
    }
    if (analysis.ok()) {
        std::cout << "refusals    none\n";
    } else {
        std::cout << "refusals    " << analysis.elf.reasons.size() << "\n";
        for (const std::string& reason : analysis.elf.reasons) {
            std::cout << "  - " << reason << "\n";
        }
    }
    if (!build_error.empty()) {
        std::cout << "error       " << build_error << "\n";
    }
    if (analysis.x18_refusals != 0) {
        std::cout << "limits      x18 uses in branch, multi-register or unsupported "
                     "thread-pointer instructions are refused, not rewritten\n";
    }
    if (analysis.sve_sme_instructions != 0) {
        std::cout << "limits      SVE/SME instructions are refused, not supported on the A13\n";
    }
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    if (argc < 3) {
        print_usage();
        return 64;
    }
    options.mode = argv[1];
    if (options.mode != "check" && options.mode != "convert") {
        print_usage();
        return 64;
    }
    options.input = argv[2];
    for (int i = 3; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--json") {
            options.json = true;
        } else if (arg == "-o" && i + 1 < argc) {
            options.output = argv[++i];
        } else {
            std::cerr << "peakarium-converter: unknown argument '" << arg << "'\n";
            print_usage();
            return 64;
        }
    }
    if (options.mode == "convert" && options.output.empty()) {
        std::cerr << "peakarium-converter: convert needs -o <out.dylib>\n";
        return 64;
    }

    std::vector<uint8_t> bytes;
    if (!read_file(options.input, bytes)) {
        std::cerr << "peakarium-converter: cannot read '" << options.input << "'\n";
        return 2;
    }

    peakarium::Analysis analysis = peakarium::analyze_elf(std::move(bytes));
    if (options.mode == "check") {
        std::string error;
        if (analysis.ok()) {
            const std::vector<uint8_t> container = peakarium::build_container(analysis, error);
            if (container.empty() && error.empty()) error = "conversion failed";
        }
        print_report(options, analysis, "", 0, false, error);
        return (analysis.ok() && error.empty()) ? 0 : 2;
    }

    if (!analysis.ok()) {
        print_report(options, analysis, "", 0, false, "");
        return 2;
    }
    std::string error;
    std::vector<uint8_t> container = peakarium::build_container(analysis, error);
    if (container.empty()) {
        if (error.empty()) error = "conversion failed";
        print_report(options, analysis, "", 0, false, error);
        std::cerr << "peakarium-converter: conversion failed: " << error << "\n";
        return 2;
    }
    if (!write_file(options.output, container)) {
        std::cerr << "peakarium-converter: cannot write '" << options.output << "'\n";
        return 2;
    }
    print_report(options, analysis, options.output, container.size(), true, "");
    return 0;
}
