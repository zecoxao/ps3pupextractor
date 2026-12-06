// PS3 crypto primitives: AES-128/256-CBC, AES-128-CTR (BE carry), raw inflate,
// HMAC-SHA1 + big-endian readers. Ported from Sce.cs Crypto/Zlib/BE.
#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <cstddef>

namespace ps3 {

using bytes = std::vector<uint8_t>;

namespace be {
    inline uint16_t u16(const uint8_t* b, size_t o) { return (uint16_t)(((uint16_t)b[o] << 8) | b[o + 1]); }
    inline uint32_t u32(const uint8_t* b, size_t o) {
        return ((uint32_t)b[o] << 24) | ((uint32_t)b[o + 1] << 16) | ((uint32_t)b[o + 2] << 8) | b[o + 3];
    }
    inline uint64_t u64(const uint8_t* b, size_t o) { uint64_t r = 0; for (int i = 0; i < 8; i++) r = (r << 8) | b[o + i]; return r; }
    inline void w32(uint8_t* b, size_t o, uint32_t v) { b[o] = (uint8_t)(v >> 24); b[o + 1] = (uint8_t)(v >> 16); b[o + 2] = (uint8_t)(v >> 8); b[o + 3] = (uint8_t)v; }
    inline void w64(uint8_t* b, size_t o, uint64_t v) { for (int i = 0; i < 8; i++) b[o + 7 - i] = (uint8_t)(v >> (i * 8)); }
    inline uint16_t u16(const bytes& b, size_t o) { return u16(b.data(), o); }
    inline uint32_t u32(const bytes& b, size_t o) { return u32(b.data(), o); }
    inline uint64_t u64(const bytes& b, size_t o) { return u64(b.data(), o); }
    inline void w32(bytes& b, size_t o, uint32_t v) { w32(b.data(), o, v); }
    inline void w64(bytes& b, size_t o, uint64_t v) { w64(b.data(), o, v); }
}

namespace crypto {
    // AES-CBC decrypt a copy of src[off..off+len) (len multiple of 16); key 16 or 32 bytes.
    bytes cbc_dec_copy(const bytes& key, const bytes& iv, const uint8_t* src, size_t len);
    // AES-128-CTR in place over buf[off..off+len), BE counter in low 64 bits w/ carry (tools.c).
    void ctr128(const bytes& key, const bytes& iv, bytes& buf, size_t off, size_t len);
    // zlib stream: skip 2-byte header, raw-inflate the rest to out_len bytes (Zlib.Inflate).
    bytes inflate_raw(const uint8_t* input, size_t off, size_t len, size_t out_len);
    // HMAC-SHA1 (header/section verify; optional).
    bytes hmac_sha1(const bytes& key, const uint8_t* d, size_t n);
}

} // namespace ps3
