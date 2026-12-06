#include "crypto.hpp"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <zlib.h>
#include <cstring>
#include <stdexcept>

namespace ps3 { namespace crypto {

bytes cbc_dec_copy(const bytes& key, const bytes& iv, const uint8_t* src, size_t len) {
    const EVP_CIPHER* c = (key.size() == 32) ? EVP_aes_256_cbc() : EVP_aes_128_cbc();
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    bytes out(len + 16);
    int ol = 0, tmp = 0;
    EVP_DecryptInit_ex(ctx, c, nullptr, key.data(), iv.data());
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_DecryptUpdate(ctx, out.data(), &ol, src, (int)len);
    EVP_DecryptFinal_ex(ctx, out.data() + ol, &tmp);
    EVP_CIPHER_CTX_free(ctx);
    out.resize(len);
    return out;
}

void ctr128(const bytes& key, const bytes& iv_in, bytes& buf, size_t off, size_t len) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, key.data(), nullptr);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    uint8_t iv[16]; std::memcpy(iv, iv_in.data(), 16);
    uint8_t ctr[16]; int ol = 0;
    for (size_t i = 0; i < len; i++) {
        if ((i & 0xf) == 0) {
            EVP_EncryptUpdate(ctx, ctr, &ol, iv, 16);
            uint64_t lo = be::u64(iv, 8) + 1;
            be::w64(iv, 8, lo);
            if (lo == 0) be::w64(iv, 0, be::u64(iv, 0) + 1);
        }
        buf[off + i] ^= ctr[i & 0xf];
    }
    EVP_CIPHER_CTX_free(ctx);
}

bytes inflate_raw(const uint8_t* input, size_t off, size_t len, size_t out_len) {
    bytes out(out_len);
    z_stream zs; std::memset(&zs, 0, sizeof zs);
    if (inflateInit2(&zs, -15) != Z_OK) throw std::runtime_error("inflateInit2 failed");
    zs.next_in = const_cast<uint8_t*>(input + off + 2);  // skip 2-byte zlib header
    zs.avail_in = (uInt)(len - 2);
    zs.next_out = out.data();
    zs.avail_out = (uInt)out_len;
    int r = inflate(&zs, Z_FINISH);
    inflateEnd(&zs);
    if (r != Z_STREAM_END && r != Z_OK && r != Z_BUF_ERROR)
        throw std::runtime_error("inflate failed");
    return out;
}

bytes hmac_sha1(const bytes& key, const uint8_t* d, size_t n) {
    bytes out(20); unsigned int ol = 0;
    HMAC(EVP_sha1(), key.data(), (int)key.size(), d, n, out.data(), &ol);
    out.resize(ol);
    return out;
}

}} // namespace ps3::crypto
