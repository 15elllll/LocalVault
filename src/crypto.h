#ifndef CRYPTO_H
#define CRYPTO_H

#include <cstddef>
#include <string>
#include <vector>

namespace crypto {

std::vector<unsigned char> random_bytes(std::size_t count);

std::vector<unsigned char> derive_key(
    const std::string& password,
    const std::vector<unsigned char>& salt,
    int iterations);

void encrypt_gcm(
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& nonce,
    const std::vector<unsigned char>& aad,
    const std::string& plaintext,
    std::vector<unsigned char>& ciphertext,
    std::vector<unsigned char>& tag);

std::string decrypt_gcm(
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& nonce,
    const std::vector<unsigned char>& aad,
    const std::vector<unsigned char>& ciphertext,
    const std::vector<unsigned char>& tag);

void cleanse(std::vector<unsigned char>& value) noexcept;

}

#endif
