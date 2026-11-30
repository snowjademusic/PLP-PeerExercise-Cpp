#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "aes.h"

struct Block {
    std::array<uint8_t, 16> b{};
};

Block operator^(const Block& x, const Block& y);
bool operator==(const Block& x, const Block& y);
bool operator!=(const Block& x, const Block& y);

// PKCS#7 padding and block conversion
std::vector<uint8_t> pad(const std::vector<uint8_t>& data);
std::optional<std::vector<uint8_t>> unpad(const std::vector<uint8_t>& data);
std::vector<Block> splitBlocks(const std::vector<uint8_t>& paddedData);
std::vector<uint8_t> joinBlocks(const std::vector<Block>& blocks);

// Hex conversion
std::string toHex(const std::vector<uint8_t>& data);
std::string toHex(const Block& block);
std::optional<std::vector<uint8_t>> fromHex(const std::string& hex);

// Key handling with RAII wiping
void wipeBytes(uint8_t* data, std::size_t size);

class SecretKey {
public:
    explicit SecretKey(const std::array<uint8_t, 16>& bytes);
    ~SecretKey();

    SecretKey(const SecretKey&) = delete;
    SecretKey& operator=(const SecretKey&) = delete;
    SecretKey(SecretKey&& other) noexcept;
    SecretKey& operator=(SecretKey&& other) noexcept;

    const std::array<uint8_t, 16>& bytes() const;

private:
    std::array<uint8_t, 16> bytes_;
    void wipe();
};

struct KeyPair {
    SecretKey enc;
    SecretKey mac;
};

std::optional<KeyPair> loadKeys(const std::string& path);

// AES-128 block cipher adapter and generic CBC mode
struct AES128Cipher {
    static Block encryptBlock(const SecretKey& key, const Block& in);
    static Block decryptBlock(const SecretKey& key, const Block& in);
};

template <typename Cipher>
class CBC {
public:
    static std::vector<Block> encrypt(const SecretKey& key,
                                      const Block& iv,
                                      const std::vector<Block>& plainBlocks) {
        std::vector<Block> cipherBlocks;
        cipherBlocks.reserve(plainBlocks.size());
        Block prev = iv;
        for (const Block& p : plainBlocks) {
            Block c = Cipher::encryptBlock(key, p ^ prev);
            cipherBlocks.push_back(c);
            prev = c;
        }
        return cipherBlocks;
    }

    static std::vector<Block> decrypt(const SecretKey& key,
                                      const Block& iv,
                                      const std::vector<Block>& cipherBlocks) {
        std::vector<Block> plainBlocks;
        plainBlocks.reserve(cipherBlocks.size());
        Block prev = iv;
        for (const Block& c : cipherBlocks) {
            Block p = Cipher::decryptBlock(key, c) ^ prev;
            plainBlocks.push_back(p);
            prev = c;
        }
        return plainBlocks;
    }
};

// Box representation, IV generation, MAC, and high-level operations
struct EncryptedBox {
    Block iv;
    std::vector<Block> ciphertext;
    Block tag;
};

Block generateIV();
Block computeMac(const SecretKey& macKey, const Block& iv, const std::vector<Block>& ciphertext);
bool verifyMac(const KeyPair& keys, const EncryptedBox& box);

std::optional<EncryptedBox> parseBox(const std::string& formatted);
std::string formatBox(const EncryptedBox& box);

std::string encryptBytes(const KeyPair& keys, const std::vector<uint8_t>& plaintext);
std::string encrypt(const KeyPair& keys, const std::string& message);

std::optional<std::vector<uint8_t>> decryptBytes(const KeyPair& keys, const EncryptedBox& box);
std::optional<std::string> decrypt(const KeyPair& keys, const EncryptedBox& box);
std::optional<std::string> decrypt(const KeyPair& keys, const std::string& formattedBox);
