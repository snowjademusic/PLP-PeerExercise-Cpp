#pragma once
#include <cstdint>

void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

void aes128_decrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
