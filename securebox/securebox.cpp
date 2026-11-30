#include "securebox.h"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <utility>

namespace {

std::string bytesToHex(const uint8_t* data, std::size_t size) {
    static constexpr char HEX_DIGITS[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(HEX_DIGITS[(data[i] >> 4) & 0x0F]);
        out.push_back(HEX_DIGITS[data[i] & 0x0F]);
    }
    return out;
}

int hexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::string stripTrailingCR(std::string s) {
    if (!s.empty() && s.back() == '\r') {
        s.pop_back();
    }
    return s;
}

std::string trimWhitespace(const std::string& s) {
    const std::string ws = " \t\r\n";
    const std::size_t start = s.find_first_not_of(ws);
    if (start == std::string::npos) return "";
    const std::size_t end = s.find_last_not_of(ws);
    return s.substr(start, end - start + 1);
}

std::optional<SecretKey> parseSecretKeyLine(const std::string& rawLine) {
    std::string line = stripTrailingCR(rawLine);
    if (line.size() != 32) return std::nullopt;

    auto bytesOpt = fromHex(line);
    if (!bytesOpt || bytesOpt->size() != 16) return std::nullopt;

    std::array<uint8_t, 16> arr{};
    std::copy_n(bytesOpt->begin(), 16, arr.begin());
    wipeBytes(bytesOpt->data(), bytesOpt->size());

    SecretKey key(arr);
    wipeBytes(arr.data(), arr.size());
    return key;
}

Block bytesToBlock(const uint8_t* ptr) {
    Block blk;
    std::copy_n(ptr, 16, blk.b.begin());
    return blk;
}

std::optional<std::vector<uint8_t>> readFileBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return std::nullopt;

    std::ifstream::pos_type size = in.tellg();
    if (size < 0) return std::nullopt;

    std::vector<uint8_t> data(static_cast<std::size_t>(size));
    in.seekg(0, std::ios::beg);
    if (!data.empty() && !in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()))) {
        return std::nullopt;
    }
    return data;
}

bool writeFileBytes(const std::string& path, const uint8_t* data, std::size_t size) {
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;
    if (size > 0) {
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    }
    return static_cast<bool>(out);
}

void printUsage() {
    std::cerr << "Usage:\n"
              << "  securebox encrypt <keys.txt> <message>\n"
              << "  securebox verify <keys.txt> <iv:ciphertext:tag>\n"
              << "  securebox decrypt <keys.txt> <iv:ciphertext:tag>\n"
              << "  securebox encrypt-file <keys.txt> <input_file> <output_file>\n"
              << "  securebox decrypt-file <keys.txt> <input_file> <output_file>\n";
}

std::optional<KeyPair> loadKeysOrReport(const char* path) {
    auto keys = loadKeys(path);
    if (!keys) {
        std::cerr << "Error: could not load valid keys from " << path << '\n';
    }
    return keys;
}

std::optional<EncryptedBox> parseBoxOrReport(const std::string& formatted) {
    auto box = parseBox(formatted);
    if (!box) {
        std::cerr << "Error: malformed input format\n";
    }
    return box;
}

}  // namespace

Block operator^(const Block& x, const Block& y) {
    Block r;
    for (std::size_t i = 0; i < 16; ++i) {
        r.b[i] = x.b[i] ^ y.b[i];
    }
    return r;
}

bool operator==(const Block& x, const Block& y) {
    uint8_t diff = 0;
    for (std::size_t i = 0; i < 16; ++i) {
        diff |= static_cast<uint8_t>(x.b[i] ^ y.b[i]);
    }
    return diff == 0;
}

bool operator!=(const Block& x, const Block& y) {
    return !(x == y);
}

std::vector<uint8_t> pad(const std::vector<uint8_t>& data) {
    std::size_t paddingLen = 16 - (data.size() % 16);
    std::vector<uint8_t> padded = data;
    padded.reserve(data.size() + paddingLen);
    for (std::size_t i = 0; i < paddingLen; ++i) {
        padded.push_back(static_cast<uint8_t>(paddingLen));
    }
    return padded;
}

std::optional<std::vector<uint8_t>> unpad(const std::vector<uint8_t>& data) {
    if (data.empty() || (data.size() % 16) != 0) {
        return std::nullopt;
    }

    const uint8_t n = data.back();
    if (n < 1 || n > 16 || n > data.size()) {
        return std::nullopt;
    }

    for (std::size_t i = data.size() - n; i < data.size(); ++i) {
        if (data[i] != n) {
            return std::nullopt;
        }
    }

    return std::vector<uint8_t>(data.begin(), data.end() - n);
}

std::vector<Block> splitBlocks(const std::vector<uint8_t>& paddedData) {
    if (paddedData.size() % 16 != 0) {
        throw std::invalid_argument("paddedData length must be a multiple of 16");
    }

    std::vector<Block> blocks;
    blocks.reserve(paddedData.size() / 16);
    for (std::size_t i = 0; i < paddedData.size(); i += 16) {
        blocks.push_back(bytesToBlock(paddedData.data() + i));
    }
    return blocks;
}

std::vector<uint8_t> joinBlocks(const std::vector<Block>& blocks) {
    std::vector<uint8_t> out;
    out.reserve(blocks.size() * 16);
    for (const Block& blk : blocks) {
        out.insert(out.end(), blk.b.begin(), blk.b.end());
    }
    return out;
}

std::string toHex(const std::vector<uint8_t>& data) {
    return bytesToHex(data.data(), data.size());
}

std::string toHex(const Block& block) {
    return bytesToHex(block.b.data(), block.b.size());
}

std::optional<std::vector<uint8_t>> fromHex(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        return std::nullopt;
    }

    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        int hi = hexValue(hex[i]);
        int lo = hexValue(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

void wipeBytes(uint8_t* data, std::size_t size) {
    volatile uint8_t* p = data;
    for (std::size_t i = 0; i < size; ++i) {
        p[i] = 0;
    }
}

SecretKey::SecretKey(const std::array<uint8_t, 16>& bytes) : bytes_(bytes) {}

SecretKey::~SecretKey() {
    wipe();
}

SecretKey::SecretKey(SecretKey&& other) noexcept : bytes_(other.bytes_) {
    other.wipe();
}

SecretKey& SecretKey::operator=(SecretKey&& other) noexcept {
    if (this != &other) {
        wipe();
        bytes_ = other.bytes_;
        other.wipe();
    }
    return *this;
}

const std::array<uint8_t, 16>& SecretKey::bytes() const {
    return bytes_;
}

void SecretKey::wipe() {
    wipeBytes(bytes_.data(), bytes_.size());
}

std::optional<KeyPair> loadKeys(const std::string& path) {
    std::ifstream in(path);
    if (!in) return std::nullopt;

    std::string line1;
    std::string line2;
    if (!std::getline(in, line1) || !std::getline(in, line2)) {
        return std::nullopt;
    }

    std::string extra;
    while (std::getline(in, extra)) {
        if (!stripTrailingCR(extra).empty()) {
            return std::nullopt;
        }
    }

    auto enc = parseSecretKeyLine(line1);
    auto mac = parseSecretKeyLine(line2);
    if (!enc || !mac) {
        return std::nullopt;
    }

    return KeyPair{std::move(*enc), std::move(*mac)};
}

Block AES128Cipher::encryptBlock(const SecretKey& key, const Block& in) {
    Block out;
    aes128_encrypt_block(key.bytes().data(), in.b.data(), out.b.data());
    return out;
}

Block AES128Cipher::decryptBlock(const SecretKey& key, const Block& in) {
    Block out;
    aes128_decrypt_block(key.bytes().data(), in.b.data(), out.b.data());
    return out;
}

Block generateIV() {
    std::random_device rd;
    std::uniform_int_distribution<unsigned int> dist(0, 255);
    Block iv;
    for (std::size_t i = 0; i < 16; ++i) {
        iv.b[i] = static_cast<uint8_t>(dist(rd));
    }
    return iv;
}

Block computeMac(const SecretKey& macKey, const Block& iv, const std::vector<Block>& ciphertext) {
    // CBC-MAC always starts with an all-zero IV, and processes IV followed by ciphertext blocks.
    Block prev{};
    prev = AES128Cipher::encryptBlock(macKey, iv ^ prev);
    for (const Block& c : ciphertext) {
        prev = AES128Cipher::encryptBlock(macKey, c ^ prev);
    }
    return prev;
}

bool verifyMac(const KeyPair& keys, const EncryptedBox& box) {
    Block expected = computeMac(keys.mac, box.iv, box.ciphertext);
    return expected == box.tag;
}

std::optional<EncryptedBox> parseBox(const std::string& formatted) {
    std::size_t firstColon = formatted.find(':');
    if (firstColon == std::string::npos) return std::nullopt;

    std::size_t secondColon = formatted.find(':', firstColon + 1);
    if (secondColon == std::string::npos) return std::nullopt;

    if (formatted.find(':', secondColon + 1) != std::string::npos) {
        return std::nullopt;
    }

    std::string ivHex = formatted.substr(0, firstColon);
    std::string cipherHex = formatted.substr(firstColon + 1, secondColon - firstColon - 1);
    std::string tagHex = formatted.substr(secondColon + 1);

    auto ivBytes = fromHex(ivHex);
    auto cipherBytes = fromHex(cipherHex);
    auto tagBytes = fromHex(tagHex);

    if (!ivBytes || !cipherBytes || !tagBytes) return std::nullopt;
    if (ivBytes->size() != 16 || tagBytes->size() != 16) return std::nullopt;
    if (cipherBytes->empty() || (cipherBytes->size() % 16) != 0) return std::nullopt;

    EncryptedBox box;
    box.iv = bytesToBlock(ivBytes->data());
    box.ciphertext = splitBlocks(*cipherBytes);
    box.tag = bytesToBlock(tagBytes->data());
    return box;
}

std::string formatBox(const EncryptedBox& box) {
    return toHex(box.iv) + ":" + toHex(joinBlocks(box.ciphertext)) + ":" + toHex(box.tag);
}

std::string encryptBytes(const KeyPair& keys, const std::vector<uint8_t>& plaintext) {
    std::vector<Block> plainBlocks = splitBlocks(pad(plaintext));
    Block iv = generateIV();
    std::vector<Block> cipherBlocks = CBC<AES128Cipher>::encrypt(keys.enc, iv, plainBlocks);
    Block tag = computeMac(keys.mac, iv, cipherBlocks);
    return formatBox(EncryptedBox{iv, std::move(cipherBlocks), tag});
}

std::string encrypt(const KeyPair& keys, const std::string& message) {
    std::vector<uint8_t> bytes(message.begin(), message.end());
    return encryptBytes(keys, bytes);
}

std::optional<std::vector<uint8_t>> decryptBytes(const KeyPair& keys, const EncryptedBox& box) {
    if (!verifyMac(keys, box)) {
        return std::nullopt;
    }
    std::vector<Block> paddedBlocks = CBC<AES128Cipher>::decrypt(keys.enc, box.iv, box.ciphertext);
    return unpad(joinBlocks(paddedBlocks));
}

std::optional<std::string> decrypt(const KeyPair& keys, const EncryptedBox& box) {
    auto plainBytes = decryptBytes(keys, box);
    if (!plainBytes) return std::nullopt;
    return std::string(plainBytes->begin(), plainBytes->end());
}

std::optional<std::string> decrypt(const KeyPair& keys, const std::string& formattedBox) {
    auto parsed = parseBox(formattedBox);
    if (!parsed) return std::nullopt;
    return decrypt(keys, *parsed);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage();
        return 2;
    }

    const std::string cmd = argv[1];
    const int expectedArgc = (cmd == "encrypt" || cmd == "verify" || cmd == "decrypt") ? 4
                           : (cmd == "encrypt-file" || cmd == "decrypt-file")       ? 5
                                                                                      : -1;
    if (expectedArgc < 0 || argc != expectedArgc) {
        printUsage();
        return 2;
    }

    auto keys = loadKeysOrReport(argv[2]);
    if (!keys) {
        return 2;
    }

    if (cmd == "encrypt") {
        std::cout << encrypt(*keys, argv[3]) << '\n';
        return 0;
    }

    if (cmd == "verify") {
        auto box = parseBoxOrReport(argv[3]);
        if (!box) return 2;
        if (verifyMac(*keys, *box)) {
            std::cout << "OK\n";
            return 0;
        }
        std::cout << "FAILED\n";
        return 1;
    }

    if (cmd == "decrypt") {
        auto box = parseBoxOrReport(argv[3]);
        if (!box) return 2;
        auto plain = decrypt(*keys, *box);
        if (!plain) {
            std::cerr << "Error: integrity check failed\n";
            return 1;
        }
        std::cout.write(plain->data(), static_cast<std::streamsize>(plain->size())) << '\n';
        return 0;
    }

    auto fileData = readFileBytes(argv[3]);
    if (!fileData) {
        std::cerr << "Error: could not read input file " << argv[3] << '\n';
        return 2;
    }

    if (cmd == "encrypt-file") {
        std::string output = encryptBytes(*keys, *fileData) + "\n";
        if (!writeFileBytes(argv[4], reinterpret_cast<const uint8_t*>(output.data()), output.size())) {
            std::cerr << "Error: could not write output file " << argv[4] << '\n';
            return 2;
        }
        return 0;
    }

    // cmd == "decrypt-file"
    std::string content(fileData->begin(), fileData->end());
    auto box = parseBoxOrReport(trimWhitespace(content));
    if (!box) return 2;

    auto plain = decryptBytes(*keys, *box);
    if (!plain) {
        std::cerr << "Error: integrity check failed\n";
        return 1;
    }
    if (!writeFileBytes(argv[4], plain->data(), plain->size())) {
        std::cerr << "Error: could not write output file " << argv[4] << '\n';
        return 2;
    }
    return 0;
}
