// Optional installed C++17 client for check_codeasm --requests TSV.
// Like the Python client it only assembles data in memory.
#include <varcha.hpp>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>

namespace {
using namespace varcha;
using fields = std::vector<std::string>;

fields split(const std::string &text, char delim) {
    std::istringstream input(text);
    fields result;
    std::string s;
    while (std::getline(input, s, delim)) result.push_back(s);
    return result;
}

void require(bool ok, const char *why) {
    if (!ok) throw std::runtime_error(why);
}

operand argument(const std::string &s) {
    const auto parts = split(s, ':');
    const auto &v = parts.at(1);
    operand op{};
    if (parts[0]=="r") { op.kind=VA_REG; op.value=std::stoull(v); }
    else if (parts[0]=="i") op=x86::immediate(std::stoull(v));
    else if (parts[0]=="s") op=x86::signed_immediate(std::stoll(v));
    else if (parts[0]=="t") op=x86::target(std::stoull(v));
    else {
        require(parts[0]=="m" && parts.size()==6, "unknown operand");
        op.kind=VA_MEM;
        op.base=static_cast<std::uint16_t>(std::stoul(v));
        op.index=static_cast<std::uint16_t>(std::stoul(parts[2]));
        op.scale=static_cast<std::uint8_t>(std::stoul(parts[3]));
        op.displacement=std::stoll(parts[4]);
        op.width=static_cast<std::uint16_t>(std::stoul(parts[5]));
    }
    return op;
}

status build(profile p, const fields &r, instruction &out) {
    const auto &api=r[6], &name=r[7];
    std::vector<operand> a;
    if (r[8]!="-") for (const auto &s : split(r[8], ',')) a.push_back(argument(s));
    if (api=="moffs") return x86::mov_moffs(p,a.at(0),a.at(1),static_cast<std::uint8_t>(p.mode),out);
    if (api=="reserved_nop") {
        auto byte=static_cast<std::uint8_t>(std::stoul(name.substr(name.size()-2),nullptr,16));
        return x86::reserved_nop(p,byte,a.at(0),a.at(1),out);
    }
    if (api=="flags") {
        const std::uint8_t bits=name.back()=='f' ? 16 : name.back()=='d' ? 32 : 64;
        return name.find("push")==0 ? x86::push_flags(p,bits,out) : x86::pop_flags(p,bits,out);
    }
    if (api=="retf") {
        std::optional<std::uint16_t> release;
        if (!a.empty()) release=static_cast<std::uint16_t>(a[0].value);
        return x86::retf(p,static_cast<std::uint8_t>(p.mode),out,release);
    }
    const auto select=[&](std::initializer_list<operand> args) {
        if (api=="vector") {
            x86::vector_options o{};
            o.prefix=static_cast<std::uint8_t>(std::stoul(r[10]));
            o.bits=static_cast<std::uint16_t>(std::stoul(r[11]));
            o.evex.mask=static_cast<std::uint8_t>(std::stoul(r[12]));
            o.evex.broadcast=static_cast<std::uint8_t>(std::stoul(r[13]));
            return x86::select_vector(p,name,args,out,o);
        }
        require(api=="scalar" || api=="wait", "unknown selector");
        return x86::select(p,name,args,out,static_cast<std::uint32_t>(std::stoul(r[9])));
    };
    switch (a.size()) {
        case 0: return select({});
        case 1: return select({a[0]});
        case 2: return select({a[0],a[1]});
        case 3: return select({a[0],a[1],a[2]});
        case 4: return select({a[0],a[1],a[2],a[3]});
        case 5: return select({a[0],a[1],a[2],a[3],a[4]});
        default: throw std::runtime_error("operand count");
    }
}

struct counts {
    std::set<std::string> names;
    std::size_t emitted=0, empty=0, rejected=0;

    void check(const fields &r) {
        require(r.size()==20, "expected 20 fields");
        names.insert(r[0]);
        profile p{};
        p.target=VA_X86;
        p.mode=static_cast<std::uint32_t>(std::stoul(r[1]));
        p.options=std::stoull(r[2]);
        p.extensions=std::stoull(r[3]);
        p.extensions_hi=std::stoull(r[4]);
        p.extensions_2=std::stoull(r[5]);
        const auto ip=std::stoull(r[15]);
        if (r[6]=="empty") {
            x86::assembler a(p);
            result res;
            require(r[16]=="ok" && !a.zero_bytes() && !a.assemble(ip,res) && res.output.empty() &&
                    res.map.size()==1 && !res.map[0].len, "empty marker");
            ++empty;
            return;
        }
        instruction made;
        const auto rc=build(p,r,made);
        if (rc!=VA_OK) {
            require((rc==VA_OPERAND && r[16]=="operand") || (rc==VA_PROFILE && r[16]=="profile") ||
                    (rc==VA_INVALID && r[16]=="invalid"), "unexpected failure");
            ++rejected;
            return;
        }
        require(r[16]=="ok", "unexpected acceptance");
        const auto edits=std::stoull(r[14]);
        if (edits) made.edit().modifiers |= edits;
        require(made.view().code==std::stoul(r[17]) && made.view().modifiers==std::stoull(r[18]),
                "opcode or modifiers");
        bytes encoded, expected;
        require(!made.encode(ip,encoded), "encode");
        for (std::size_t k=0;k<r[19].size();k+=2)
            expected.push_back(static_cast<std::uint8_t>(std::stoul(r[19].substr(k,2),nullptr,16)));
        require(expected==encoded, "encoded bytes");
        if (r[6]=="wait") {
            x86::assembler a(p);
            result res;
            expected.insert(expected.begin(),0x9b);
            require(!a.emit("wait") && !a.append(item::emit(made)) && !a.assemble(ip,res) &&
                    res.output==expected, "waiting pair");
        }
        ++emitted;
    }
};
}

int main(int argc, char **argv) {
    if (argc!=2 || !varcha::compatible_abi()) return 2;
    std::ifstream input(argv[1]);
    std::size_t line=1;
    std::string row;
    counts totals;
    try {
        require(static_cast<bool>(std::getline(input,row)), "missing header");
        while (std::getline(input,row)) {
            ++line;
            if (!row.empty() && row.back()=='\r') row.pop_back();
            totals.check(split(row,'\t'));
        }
        require(totals.names.size()==2280 && totals.emitted==35098 && totals.empty==3 &&
                totals.rejected==570, "unexpected reference inventory");
    } catch (const std::exception &error) {
        std::cerr << "line " << line << ' ' << error.what() << '\n' << row << '\n';
        return 1;
    }
    std::cout << totals.names.size() << " methods, " << totals.emitted << " emissions, "
              << totals.empty << " empty, " << totals.rejected << " rejected\n";
}
