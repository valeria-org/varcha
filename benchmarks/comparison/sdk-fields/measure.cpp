// Compare public SDK paths on the same bytes. Inputs are never executed.
#include <varcha.hpp>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <tuple>
#include <type_traits>

using u64 = std::uint64_t;
using Field = va_x86_field_summary;
constexpr std::size_t batch = 64;
constexpr int lanes = 6;
static const char *names[lanes] = {
    "C_scan", "C_fields", "C_full", "CPP_scan", "CPP_fields", "CPP_full"
};

static void require(bool ok) {
    if (!ok) throw std::runtime_error("SDK or stream mismatch");
}

static varcha::bytes load(const char *file) {
    std::ifstream in(file, std::ios::binary);
    require(in.good());
    return {std::istreambuf_iterator<char>(in), {}};
}

// Never include structure padding. Normalize full + detail to the field
// projection. The other fields computed by these APIs are outside this task.
static Field project(const va_instruction &i, const va_x86_detail &d) {
    require(i.size == sizeof(i) && i.len <= 15 && i.advance == i.len);
    return {sizeof(Field), i.code, i.origin.position, i.origin.ip, i.modifiers,
            std::uint8_t(i.len), std::uint8_t(i.advance), i.flow, i.available,
            d.prefix_len, d.opcode_offset, d.opcode_len, d.modrm, d.sib,
            d.displacement, d.displacement_len, d.immediate, d.immediate_len,
            d.immediate2, d.immediate2_len};
}

template<class T> static auto common(const T &r) {
    return std::tie(r.position,r.ip,r.len,r.advance,r.code,r.available,r.flow);
}
static auto spans(const Field &r) {
    return std::tie(r.modifiers,r.prefix_len,r.opcode_offset,r.opcode_len,r.modrm,r.sib,
                    r.displacement,r.displacement_len,r.immediate,r.immediate_len,
                    r.immediate2,r.immediate2_len);
}

static u64 mix(u64 a, u64 b) {
    return ((a << 11) | (a >> 53)) ^ b;
}

struct Digest {
    u64 summary{}, fields{};
    std::size_t records{};
    template<bool check, class T> void add(const T &r, const std::vector<Field> &expected) {
        require(r.size == sizeof(T));
        if constexpr (check) {
            const auto &want = expected.at(records);
            require(common(r) == common(want));
            if constexpr (std::is_same_v<T,Field>) require(spans(r) == spans(want));
        }
        ++records;
        summary = mix(mix(summary + r.size,r.ip) + r.position, (u64(r.code) << 32) |
            (u64(r.len) << 24) | (u64(r.advance) << 16) | (u64(r.flow) << 8) | r.available);
        if constexpr (std::is_same_v<T,Field>) {
            u64 a = r.prefix_len | (u64(r.opcode_offset) << 8) | (u64(r.opcode_len) << 16) |
                (u64(r.modrm) << 24) | (u64(r.sib) << 32) | (u64(r.displacement) << 40) |
                (u64(r.displacement_len) << 48) | (u64(r.immediate) << 56);
            u64 b = r.immediate_len | (u64(r.immediate2) << 8) | (u64(r.immediate2_len) << 16);
            fields = mix(mix(fields,r.modifiers) + a,b);
        }
    }
};

struct Case {
    va_profile profile{};
    varcha::bytes input;
    varcha::decoder seed;
    std::vector<Field> expected;
    std::vector<va_summary> summaries;
    std::vector<Field> indexed;
    std::vector<va_instruction> full;
    std::vector<varcha::instruction> owned;
    Digest reference;

    static va_profile make(unsigned mode) {
        va_profile p{};
        require(va_default(VA_X86,&p)==VA_OK);
        p.mode = mode;
        require(va_check_profile(p)==VA_OK);
        return p;
    }
    Case(unsigned mode, const char *file, const char *widths, std::size_t count)
        : profile(make(mode)), input(load(file)), seed(profile,input),
          summaries(batch), indexed(batch), full(batch) {
        bool known = std::string(widths)!="-";
        auto sizes = known ? load(widths) : varcha::bytes{};
        require(input.size() && (!known || sizes.size()==count));
        expected.reserve(count);
        va_cursor at{};
        while (at.position < input.size()) {
            va_instruction i{};
            i.size=sizeof(i);
            std::size_t needed{};
            va_x86_detail detail;
            require(!va_step(profile,input.data()+at.position,input.size()-at.position,
                             1,&at,&i,&needed));
            require(i.available && (!known || sizes.at(expected.size())==i.len));
            require(!va_x86_details(&i,VA_ARCHITECTURAL,-1,&detail));
            expected.push_back(project(i,detail));
            reference.add<false>(expected.back(),expected);
        }
        require(at.position==input.size() && expected.size()==count);
        for (int k=0;k<lanes;++k) run<true>(k);
    }

    template<bool check, bool cpp, int job> void pass() {
        va_cursor at{};
        // A copy shares the immutable bytes and starts at checkpoint zero.
        // No decoder object is constructed in the C loop.
        using Stream = std::conditional_t<cpp,varcha::decoder,va_cursor>;
        Stream stream = [&]() -> Stream {
            if constexpr (cpp) return seed;
            else return {};
        }();
        if constexpr (!cpp) {
            if constexpr (job==0) summaries.resize(batch);
            if constexpr (job==1) indexed.resize(batch);
        }
        Digest result;
        while (at.position < input.size()) {
            std::size_t n{};
            if constexpr (cpp) {
                if constexpr (job==0) {
                    require(!stream.scan(summaries,batch));
                    n=summaries.size();
                } else if constexpr (job==1) {
                    require(!stream.scan_x86_fields(indexed,batch));
                    n=indexed.size();
                } else {
                    require(!stream.batch(owned,batch));
                    n=owned.size();
                }
                at=stream.cursor();
            } else {
                const auto *p=input.data()+at.position;
                const auto len=input.size()-at.position;
                std::size_t more{};
                if constexpr (job==0)
                    require(!va_scan(profile,p,len,1,&at,summaries.data(),sizeof(va_summary),batch,&n,&more));
                else if constexpr (job==1)
                    require(!va_x86_scan_fields(profile,p,len,1,&at,indexed.data(),sizeof(Field),batch,&n,&more));
                else
                    require(!va_batch(profile,p,len,1,&at,full.data(),sizeof(va_instruction),batch,&n,&more));
            }
            require(n>0 && n<=batch);
            for (std::size_t j=0;j<n;++j) {
                if constexpr (job==0) result.add<check>(summaries[j],expected);
                else if constexpr (job==1) result.add<check>(indexed[j],expected);
                else {
                    va_x86_detail d;
                    if constexpr (cpp) {
                        require(!owned[j].x86_details(d));
                        result.add<check>(project(owned[j].view(),d),expected);
                    } else {
                        require(!va_x86_details(&full[j],VA_ARCHITECTURAL,-1,&d));
                        result.add<check>(project(full[j],d),expected);
                    }
                }
            }
        }
        require(at.position==input.size() && result.records==reference.records &&
                result.summary==reference.summary && (job==0 || result.fields==reference.fields));
    }
    template<bool check> void run(int k) {
        switch(k) {
            case 0: return pass<check,false,0>();
            case 1: return pass<check,false,1>();
            case 2: return pass<check,false,2>();
            case 3: return pass<check,true,0>();
            case 4: return pass<check,true,1>();
            case 5: return pass<check,true,2>();
        }
    }
};
int main(int argc, char **argv) {
    require(varcha::compatible_abi() && argc>3 && (argc-3)%5==0);
    const int rounds=std::stoi(argv[1]);
    const unsigned minimum=std::stoul(argv[2]);
    std::cerr << "summary=" << sizeof(va_summary) << " fields=" << sizeof(Field)
              << " full=" << sizeof(va_instruction) << " detail=" << sizeof(va_x86_detail)
              << " owned=" << sizeof(varcha::instruction) << " decoder=" << sizeof(varcha::decoder)
              << " arrays=" << batch << '\n';
    std::vector<Case> streams;
    for (int k=3;k<argc;k+=5)
        streams.emplace_back(std::stoul(argv[k+1]),argv[k+2],argv[k+3],std::stoul(argv[k+4]));
    std::cout << "stream,mode,round,slot,path,bytes,records,summary,fields,passes,ns\n";
    for (std::size_t i=0;i<streams.size();++i) {
        auto &s=streams[i];
        const auto count=s.expected.size(), passes=(minimum+count-1)/count;
        for (int r=0;r<rounds;++r) for (int slot=0;slot<lanes;++slot) {
            const int k=(r+slot)%lanes;
            auto start=std::chrono::steady_clock::now();
            for (std::size_t j=0;j<passes;++j) s.run<false>(k);
            auto elapsed=std::chrono::steady_clock::now()-start;
            std::cout << argv[3+i*5] << ',' << s.profile.mode << ',' << r << ',' << slot
                      << ',' << names[k] << ',' << s.input.size() << ',' << count << ','
                      << s.reference.summary << ',' << (k%3 ? s.reference.fields : 0) << ','
                      << passes << ',' << std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count()
                      << '\n';
        }
    }
}
