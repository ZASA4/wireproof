// WIREPROOF v1.0.0 — Single-Pass O(N) C++20 Wire Security Engine
// Zero external dependencies; compiles cleanly with clang++/g++ -O3 -std=c++20 -shared -fPIC.

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>

extern "C" {

struct ScanResult {
    uint32_t unicode_tags;
    uint32_t zero_width;
    uint32_t bidi_overrides;
    uint32_t high_entropy_tokens;
    uint32_t estimated_tokens;
    uint32_t max_entropy_x100;
};

namespace {

inline bool is_token_char(uint8_t b) noexcept {
    return (b >= '0' && b <= '9') ||
           (b >= 'A' && b <= 'Z') ||
           (b >= 'a' && b <= 'z') ||
           b == '_' || b == '-' || b == '+' || b == '/' || b == '=';
}

inline bool is_word_or_punct(uint8_t b) noexcept {
    return b > 0x20 && b != 0x7F;
}

inline void finalize_token(
    std::array<uint32_t, 128>& freq,
    uint32_t tok_len,
    uint32_t& high_entropy_tokens,
    uint32_t& max_entropy_x100
) noexcept {
    if (tok_len < 20) {
        return;
    }
    double entropy = 0.0;
    const double inv_len = 1.0 / static_cast<double>(tok_len);
    for (uint32_t count : freq) {
        if (count > 0) {
            const double p = static_cast<double>(count) * inv_len;
            entropy -= p * std::log2(p);
        }
    }
    const uint32_t scaled = static_cast<uint32_t>(std::lround(entropy * 100.0));
    if (scaled > max_entropy_x100) {
        max_entropy_x100 = scaled;
    }
    if (entropy >= 4.3) {
        ++high_entropy_tokens;
    }
}

inline uint32_t rotr(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32U - n));
}

}  // namespace

void wp_scan_payload(const uint8_t* data, size_t len, ScanResult* out) {
    if (!out) {
        return;
    }
    out->unicode_tags = 0;
    out->zero_width = 0;
    out->bidi_overrides = 0;
    out->high_entropy_tokens = 0;
    out->estimated_tokens = 0;
    out->max_entropy_x100 = 0;
    if (!data || len == 0) {
        return;
    }

    std::array<uint32_t, 128> freq{};
    uint32_t tok_len = 0;
    bool in_word = false;

    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = data[i];

        // 1. UTF-8 Multi-byte Invisible / BiDi / Unicode Tag Detection (O(N))
        if (b == 0xF3 && i + 3 < len) {
            const uint8_t b1 = data[i + 1];
            const uint8_t b2 = data[i + 2];
            const uint8_t b3 = data[i + 3];
            // U+E0000..U+E007F -> F3 A0 (80..81) (80..BF)
            if (b1 == 0xA0 && (b2 == 0x80 || b2 == 0x81) && b3 >= 0x80 && b3 <= 0xBF) {
                ++out->unicode_tags;
            }
        } else if (b == 0xE2 && i + 2 < len) {
            const uint8_t b1 = data[i + 1];
            const uint8_t b2 = data[i + 2];
            if (b1 == 0x80) {
                // U+200B..U+200F
                if (b2 >= 0x8B && b2 <= 0x8F) {
                    ++out->zero_width;
                // U+202A..U+202E
                } else if (b2 >= 0xAA && b2 <= 0xAE) {
                    ++out->bidi_overrides;
                }
            } else if (b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9) {
                // U+2066..U+2069
                ++out->bidi_overrides;
            }
        } else if (b == 0xEF && i + 2 < len) {
            // U+FEFF
            if (data[i + 1] == 0xBB && data[i + 2] == 0xBF) {
                ++out->zero_width;
            }
        }

        // 2. Token-Boundary Shannon Entropy Secret Scanner (O(N))
        if (b < 128 && is_token_char(b)) {
            ++freq[b];
            ++tok_len;
        } else if (tok_len > 0) {
            finalize_token(freq, tok_len, out->high_entropy_tokens, out->max_entropy_x100);
            freq.fill(0);
            tok_len = 0;
        }

        // 3. Fast Token Estimator (whitespace/punctuation transition heuristic)
        const bool wp = is_word_or_punct(b);
        if (wp) {
            if (!in_word) {
                ++out->estimated_tokens;
                in_word = true;
            } else if (b < 128 && !is_token_char(b)) {
                ++out->estimated_tokens;
            }
        } else {
            in_word = false;
        }
    }

    if (tok_len > 0) {
        finalize_token(freq, tok_len, out->high_entropy_tokens, out->max_entropy_x100);
    }
}

void wp_sha256_hex(const uint8_t* data, size_t len, char out_hex[65]) {
    if (!out_hex) {
        return;
    }
    static constexpr uint32_t K[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    const size_t rem = len % 64;
    const size_t pad_len = (rem < 56) ? (56 - rem) : (120 - rem);
    const size_t total_len = len + pad_len + 8;

    auto get_byte = [&](size_t idx) noexcept -> uint8_t {
        if (idx < len) {
            return data[idx];
        }
        if (idx == len) {
            return 0x80;
        }
        if (idx >= total_len - 8) {
            const size_t shift = (total_len - 1 - idx) * 8;
            return static_cast<uint8_t>((bit_len >> shift) & 0xFFU);
        }
        return 0x00;
    };

    for (size_t offset = 0; offset < total_len; offset += 64) {
        uint32_t w[64];
        for (size_t i = 0; i < 16; ++i) {
            const size_t b = offset + i * 4;
            w[i] = (static_cast<uint32_t>(get_byte(b)) << 24) |
                   (static_cast<uint32_t>(get_byte(b + 1)) << 16) |
                   (static_cast<uint32_t>(get_byte(b + 2)) << 8) |
                   static_cast<uint32_t>(get_byte(b + 3));
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

        for (size_t i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + S1 + ch + K[i] + w[i];
            const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;

            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    static constexpr char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < 8; ++i) {
        for (int j = 7; j >= 0; --j) {
            out_hex[i * 8 + (7 - j)] = HEX[(state[i] >> (j * 4)) & 0xFU];
        }
    }
    out_hex[64] = '\0';
}

}  // extern "C"
