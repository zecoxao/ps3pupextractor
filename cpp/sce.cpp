#include "sce.hpp"
#include "keys.hpp"
#include "util.hpp"
#include <stdexcept>
#include <algorithm>
#include <cstring>
#include <filesystem>

namespace fs = std::filesystem;

namespace ps3 { namespace sce {

static const uint32_t SCE_MAGIC = 0x53434500u;

bool is_sce(const bytes& b) { return b.size() >= 4 && be::u32(b, 0) == SCE_MAGIC; }

// ---- sce_decrypt_header: try each keyset, decrypt metadata in place ----
static bool decrypt_header(bytes& ptr, const std::vector<Keyset>& keys) {
    size_t meta_off = be::u32(ptr, 0x0c);
    uint64_t header_len = be::u64(ptr, 0x10);
    int matched = -1;
    for (size_t i = 0; i < keys.size(); i++) {
        bytes dec = crypto::cbc_dec_copy(keys[i].erk, keys[i].riv, ptr.data() + meta_off + 0x20, 0x40);
        bool ok = true;
        for (int j = 0x10; j < 0x20; j++) if (dec[j] != 0) ok = false;
        for (int j = 0x30; j < 0x40; j++) if (dec[j] != 0) ok = false;
        if (ok) { std::memcpy(ptr.data() + meta_off + 0x20, dec.data(), 0x40); matched = (int)i; break; }
    }
    if (matched < 0) return false;

    bytes ctr_key(ptr.begin() + meta_off + 0x20, ptr.begin() + meta_off + 0x30);
    bytes ctr_iv(ptr.begin() + meta_off + 0x40, ptr.begin() + meta_off + 0x50);
    int64_t meta_len = (int64_t)header_len - (int64_t)meta_off;
    crypto::ctr128(ctr_key, ctr_iv, ptr, meta_off + 0x60, (size_t)(meta_len - 0x60));
    return true;
}

// ---- sce_decrypt_data: decrypt each data section in place ----
static void decrypt_data(bytes& ptr) {
    size_t meta_off = be::u32(ptr, 0x0c);
    uint32_t n_hdr = be::u32(ptr, meta_off + 0x60 + 0xc);
    size_t keys_base = meta_off + 0x80 + 0x30 * n_hdr;
    for (uint32_t i = 0; i < n_hdr; i++) {
        size_t t = meta_off + 0x80 + 0x30 * i;
        uint64_t offset = be::u64(ptr, t);
        uint64_t size = be::u64(ptr, t + 8);
        uint32_t keyid = be::u32(ptr, t + 0x24);
        uint32_t ivid = be::u32(ptr, t + 0x28);
        if (keyid == 0xffffffffu || ivid == 0xffffffffu) continue;
        bytes key(ptr.begin() + keys_base + keyid * 0x10, ptr.begin() + keys_base + keyid * 0x10 + 16);
        bytes iv(ptr.begin() + keys_base + ivid * 0x10, ptr.begin() + keys_base + ivid * 0x10 + 16);
        crypto::ctr128(key, iv, ptr, (size_t)offset, (size_t)size);
    }
}

static const std::vector<Keyset>& keys_for_self(const bytes& buf) {
    uint64_t info_off = be::u64(buf, 0x28);
    uint32_t app_type = be::u32(buf, (size_t)info_off + 0x0c);
    return keys::self_keys((int)app_type);
}

bool decrypt_in_place(bytes& buf, bool is_pkg) {
    uint16_t key_rev = be::u16(buf, 0x08);
    if (key_rev == 0x8000) return true;  // already decrypted / debug
    const std::vector<Keyset>& keys = is_pkg ? keys::pkg_keys() : keys_for_self(buf);
    if (!decrypt_header(buf, keys)) return false;
    decrypt_data(buf);
    return true;
}

bytes unpkg_content(bytes& pkg) {
    uint16_t type = be::u16(pkg, 0x0a);
    if (type != 3) throw std::runtime_error("not a .pkg SCE (type " + std::to_string(type) + ")");
    if (!decrypt_in_place(pkg, true)) throw std::runtime_error("pkg: no key matched");
    size_t meta_off = be::u32(pkg, 0x0c);
    uint64_t dec_size = be::u64(pkg, 0x18);
    size_t t = meta_off + 0x80 + 0x30 * 2;  // section 2 = content
    uint64_t offset = be::u64(pkg, t);
    uint64_t size = be::u64(pkg, t + 8);
    uint32_t compressed = be::u32(pkg, t + 0x2c);
    if (compressed == 2) {
        size_t out_len = (size_t)(dec_size - 0x80);
        return crypto::inflate_raw(pkg.data(), (size_t)offset, (size_t)size, out_len);
    }
    return bytes(pkg.begin() + offset, pkg.begin() + offset + size);
}

std::vector<std::pair<std::string, bytes>> cos_unpack(const bytes& pkg) {
    std::vector<std::pair<std::string, bytes>> res;
    uint32_t n_files = be::u32(pkg, 4);
    for (uint32_t i = 0; i < n_files; i++) {
        size_t p = 0x10 + 0x30 * i;
        uint64_t offset = be::u64(pkg, p);
        uint64_t size = be::u64(pkg, p + 8);
        int nl = 0; while (nl < 0x20 && pkg[p + 0x10 + nl] != 0) nl++;
        std::string name((const char*)pkg.data() + p + 0x10, (size_t)nl);
        res.emplace_back(name, bytes(pkg.begin() + offset, pkg.begin() + offset + size));
    }
    return res;
}

// ===================== SELF -> ELF (unself.c) =====================
struct ElfHdr { uint8_t ident[16]; bool arch64; uint16_t phnum, phentsize, shnum; };
struct SelfSec { uint32_t idx; uint64_t offset, size, next; bool compressed; };
struct OutSec { int64_t self_off, size, size_uncomp, elf_off; bool compressed; };

static ElfHdr read_elf_hdr(const bytes& buf, int64_t elf_off) {
    ElfHdr h; std::memcpy(h.ident, buf.data() + elf_off, 16);
    h.arch64 = h.ident[4] == 2;
    if (h.arch64) { h.phentsize = be::u16(buf, elf_off + 0x36); h.phnum = be::u16(buf, elf_off + 0x38); h.shnum = be::u16(buf, elf_off + 0x3c); }
    else { h.phentsize = be::u16(buf, elf_off + 0x2a); h.phnum = be::u16(buf, elf_off + 0x2c); h.shnum = be::u16(buf, elf_off + 0x30); }
    return h;
}
static void read_phdr(const bytes& buf, bool arch64, int64_t p, uint64_t& p_off, uint64_t& p_filesz) {
    if (arch64) { p_off = be::u64(buf, p + 8); p_filesz = be::u64(buf, p + 0x20); }
    else { p_off = be::u32(buf, p + 4); p_filesz = be::u32(buf, p + 0x10); }
}

static void remove_sh_names(bytes& elf, int64_t e, int64_t shdr_off, uint16_t n_shdr,
                            int64_t shstr_off, int str_size, bool arch64) {
    int sz = arch64 ? 0x40 : 0x28;
    for (int i = 0; i < n_shdr; i++) {
        int64_t sh = e + shdr_off + (int64_t)i * sz;
        be::w32(elf, sh + 0, 0);  // sh_name = 0
        uint32_t sh_type = be::u32(elf, sh + 4);
        if (sh_type == 3) {
            if (arch64) { be::w64(elf, sh + 0x18, (uint64_t)shstr_off); be::w64(elf, sh + 0x20, (uint64_t)str_size); }
            else { be::w32(elf, sh + 0x10, (uint32_t)shstr_off); be::w32(elf, sh + 0x14, (uint32_t)str_size); }
        }
    }
}

// check_elf: if the reconstructed file lacks an ELF header, rebuild phdr/shdr.
static bytes check_elf(bytes& self, const bytes& cur, int64_t elf_off, const ElfHdr& ehdr) {
    if (cur.size() >= 4 && cur[0] == 0x7f && cur[1] == 'E' && cur[2] == 'L' && cur[3] == 'F') return cur;

    int64_t phdr_off = (int64_t)be::u64(self, 0x38) - elf_off;
    int64_t shdr_off = (int64_t)be::u64(self, 0x40) - elf_off;
    int64_t e = elf_off;
    static const uint8_t shstr[10] = { '.','u','n','k','n','o','w','n',0,0 };
    const int str_size = 10;

    if (ehdr.arch64) {
        int64_t phdr_new = 0x48, shdr_new = (int64_t)cur.size();
        uint16_t n_phdr = be::u16(self, e + 0x38), n_shdr = be::u16(self, e + 0x3c);
        int64_t shstr_off = shdr_new + (int64_t)n_shdr * 0x40;
        remove_sh_names(self, e, shdr_off, n_shdr, shstr_off, str_size, true);
        bytes out((size_t)(shstr_off + str_size), 0);
        std::memcpy(out.data(), cur.data(), cur.size());
        std::memcpy(out.data() + phdr_new, self.data() + e + phdr_off, (size_t)(0x38 * n_phdr));
        std::memcpy(out.data() + shdr_new, self.data() + e + shdr_off, (size_t)(0x40 * n_shdr));
        be::w64(self, e + 0x20, (uint64_t)phdr_new); be::w64(self, e + 0x28, (uint64_t)shdr_new);
        std::memcpy(out.data(), self.data() + e, 0x48);
        std::memcpy(out.data() + shstr_off, shstr, str_size);
        return out;
    } else {
        int64_t phdr_new = 0x34, shdr_new = (int64_t)cur.size();
        uint16_t n_phdr = be::u16(self, e + 0x2c), n_shdr = be::u16(self, e + 0x30);
        int64_t shstr_off = shdr_new + (int64_t)n_shdr * 0x40;
        remove_sh_names(self, e, shdr_off, n_shdr, shstr_off, str_size, false);
        bytes out((size_t)(shstr_off + str_size), 0);
        std::memcpy(out.data(), cur.data(), cur.size());
        std::memcpy(out.data() + phdr_new, self.data() + e + phdr_off, (size_t)(0x20 * n_phdr));
        std::memcpy(out.data() + shdr_new, self.data() + e + shdr_off, (size_t)(0x28 * n_shdr));
        be::w32(self, e + 0x1c, (uint32_t)phdr_new); be::w32(self, e + 0x20, (uint32_t)shdr_new);
        std::memcpy(out.data(), self.data() + e, 0x34);
        std::memcpy(out.data() + shstr_off, shstr, str_size);
        return out;
    }
}

bytes self_to_elf(bytes self) {
    if (!is_sce(self)) throw std::runtime_error("not a SELF");
    uint16_t key_rev = be::u16(self, 0x08);
    int64_t elf_off = (int64_t)be::u64(self, 0x30);
    int64_t phdr_off = (int64_t)be::u64(self, 0x38) - elf_off;
    int64_t sec_off = (int64_t)be::u64(self, 0x48);
    uint64_t header_len = be::u64(self, 0x10);
    uint64_t filesize = be::u64(self, 0x18);

    ElfHdr ehdr = read_elf_hdr(self, elf_off);

    std::vector<SelfSec> s;
    for (int i = 0; i < ehdr.phnum; i++) {
        int64_t ptr = sec_off + (int64_t)i * 0x20;
        SelfSec sec;
        sec.idx = (uint32_t)i;
        sec.offset = be::u64(self, ptr + 0x00);
        sec.size = be::u64(self, ptr + 0x08);
        sec.compressed = be::u32(self, ptr + 0x10) == 2;
        sec.next = be::u64(self, ptr + 0x20);
        if (sec.compressed) s.push_back(sec);
    }
    std::sort(s.begin(), s.end(), [](const SelfSec& a, const SelfSec& b) { return a.offset < b.offset; });

    if (key_rev != 0x8000) {
        if (!decrypt_in_place(self, false))
            throw std::runtime_error("SELF: no key matched (type " +
                std::to_string(be::u32(self, (size_t)be::u64(self, 0x28) + 0x0c)) + ")");
    }

    std::vector<OutSec> outs;
    int64_t cur_elf = 0, self_offset = (int64_t)header_len;
    size_t si = 0, n_secs = s.size();
    while (cur_elf < (int64_t)filesize) {
        OutSec o;
        if (si == n_secs) {
            o.self_off = self_offset; o.size = (int64_t)filesize - cur_elf; o.compressed = false;
            o.size_uncomp = o.size; o.elf_off = cur_elf; cur_elf = (int64_t)filesize;
        } else if (self_offset == (int64_t)s[si].offset) {
            o.self_off = self_offset; o.size = (int64_t)s[si].size; o.compressed = true;
            uint64_t p_off, p_filesz;
            read_phdr(self, ehdr.arch64, elf_off + phdr_off + (int64_t)ehdr.phentsize * s[si].idx, p_off, p_filesz);
            o.size_uncomp = (int64_t)p_filesz; o.elf_off = (int64_t)p_off;
            cur_elf = (int64_t)p_off + (int64_t)p_filesz; self_offset = (int64_t)s[si].next; si++;
        } else {
            uint64_t p_off, p_filesz;
            read_phdr(self, ehdr.arch64, elf_off + phdr_off + (int64_t)ehdr.phentsize * s[si].idx, p_off, p_filesz);
            o.self_off = self_offset; o.size = (int64_t)p_off - cur_elf; o.compressed = false;
            o.size_uncomp = o.size; o.elf_off = cur_elf;
            cur_elf += o.size; self_offset += (int64_t)s[si].offset - self_offset;
        }
        outs.push_back(o);
    }

    int64_t total = 0;
    for (auto& o : outs) total = std::max(total, o.elf_off + o.size_uncomp);
    bytes out_elf((size_t)total, 0);
    for (auto& o : outs) {
        // The C# reference truncates the source offset/length to int (ms.Write/Zlib.Inflate
        // take int args). The last section's bogus `next` (e.g. 0x100000000) wraps to 0, so a
        // few garbage header bytes get copied -- replicated here to stay byte-identical.
        uint32_t so = (uint32_t)o.self_off, sz = (uint32_t)o.size;
        if (o.compressed) {
            bytes d = crypto::inflate_raw(self.data(), so, sz, (size_t)o.size_uncomp);
            std::memcpy(out_elf.data() + o.elf_off, d.data(), d.size());
        } else {
            std::memcpy(out_elf.data() + o.elf_off, self.data() + so, sz);
        }
    }
    return check_elf(self, out_elf, elf_off, ehdr);
}

}} // namespace ps3::sce

// ============================ tar ============================
namespace ps3 { namespace tar {

static std::string cstr(const bytes& b, int64_t off, int max) {
    int n = 0; while (n < max && off + n < (int64_t)b.size() && b[off + n] != 0) n++;
    return std::string((const char*)b.data() + off, (size_t)n);
}
static int64_t octal(const bytes& b, int64_t off, int len) {
    int64_t v = 0;
    for (int i = 0; i < len; i++) {
        uint8_t c = b[off + i];
        if (c == 0 || c == ' ') continue;
        if (c < '0' || c > '7') break;
        v = v * 8 + (c - '0');
    }
    return v;
}

int extract(const bytes& t, const std::string& out_dir) {
    int count = 0; int64_t pos = 0;
    while (pos + 512 <= (int64_t)t.size()) {
        bool zero = true;
        for (int i = 0; i < 512; i++) if (t[pos + i] != 0) { zero = false; break; }
        if (zero) break;

        std::string name = cstr(t, pos, 100);
        std::string prefix = cstr(t, pos + 345, 155);
        if (!prefix.empty()) name = prefix + "/" + name;
        int64_t size = octal(t, pos + 124, 12);
        uint8_t typeflag = t[pos + 156];
        pos += 512;

        if (typeflag == '5' || (!name.empty() && name.back() == '/')) {
            std::error_code ec; fs::create_directories(fs::path(out_dir) / fs::path(name), ec);
        } else if (typeflag == 0 || typeflag == '0' || typeflag == '7') {
            fs::path full = fs::path(out_dir) / fs::path(name);
            std::error_code ec; fs::create_directories(full.parent_path(), ec);
            write_file(full.string(), t.data() + pos, (size_t)size);
            count++;
        }
        pos += (size + 511) & ~511LL;
    }
    return count;
}

}} // namespace ps3::tar
