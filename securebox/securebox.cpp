#include <iostream>
#include <cstdint>

class SecretKey { 
    public:     // constructor: store the key bytes inside the object     
    explicit SecretKey(const std::array<uint8_t, 16>& bytes) : bytes_(bytes) {} 
  
    // destructor: runs automatically when the key goes out of scope     
    ~SecretKey() { wipe(); } 
  
    // read access for the AES functions     
    const std::array<uint8_t, 16>& bytes() const { return bytes_; } 
  
private:     
    std::array<uint8_t, 16> bytes_;   // the actual key, 16 bytes 
  
    void wipe() {         
        volatile uint8_t* p = bytes_.data();         
        for (std::size_t i = 0; i < bytes_.size(); ++i) p[i] = 0;     
    } 
};