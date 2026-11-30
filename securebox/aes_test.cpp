#include "aes.h" 
#include <cstdio>
#include <cstdint>

int main() {
    uint8_t key[16], plain[16], out[16];
    for (int i = 0; i < 16; ++i) {
        key[i]   = static_cast<uint8_t>(i);
        plain[i] = static_cast<uint8_t>(i * 0x11);
    }
    aes128_encrypt_block(key, plain, out);
    for (int i = 0; i < 16; ++i) std::printf("%02x", out[i]);
    std::printf("\n");
}