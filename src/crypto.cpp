#include "crypto.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <memory>
#include <stdexcept>

namespace crypto {
namespace {

using ctx_ptr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

int checked_size(std::size_t size) {
    if (size > static_cast<std::size_t>(0x7fffffff)) {
        throw std::runtime_error("Слишком большой буфер");
    }
    return static_cast<int>(size);
}

}

std::vector<unsigned char> random_bytes(std::size_t count) {
    std::vector<unsigned char> result(count);

    if (count != 0 && RAND_bytes(result.data(), checked_size(count)) != 1) {
        throw std::runtime_error("Ошибка генератора случайных чисел");
    }

    return result;
}

std::vector<unsigned char> derive_key(
    const std::string& password,
    const std::vector<unsigned char>& salt,
    int iterations) {
    if (password.empty() || password.size() > 1024 || salt.size() != 16 || iterations < 100000) {
        throw std::runtime_error("Некорректные параметры ключа");
    }

    std::vector<unsigned char> key(32);
    if (PKCS5_PBKDF2_HMAC(
            password.data(),
            checked_size(password.size()),
            salt.data(),
            checked_size(salt.size()),
            iterations,
            EVP_sha256(),
            checked_size(key.size()),
            key.data()) != 1) {
        throw std::runtime_error("Не удалось получить ключ");
    }

    return key;
}

void encrypt_gcm(
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& nonce,
    const std::vector<unsigned char>& aad,
    const std::string& plaintext,
    std::vector<unsigned char>& ciphertext,
    std::vector<unsigned char>& tag) {
    if (key.size() != 32 || nonce.size() != 12) {
        throw std::runtime_error("Некорректные параметры AES-GCM");
    }

    ctx_ptr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        throw std::runtime_error("Не удалось создать контекст шифрования");
    }

    int count = 0;
    int total = 0;
    ciphertext.resize(plaintext.size() + 16);
    tag.resize(16);

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, checked_size(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        throw std::runtime_error("Ошибка настройки шифрования");
    }

    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &count, aad.data(), checked_size(aad.size())) != 1) {
        throw std::runtime_error("Ошибка обработки заголовка");
    }

    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(
                ctx.get(),
                ciphertext.data(),
                &count,
                reinterpret_cast<const unsigned char*>(plaintext.data()),
                checked_size(plaintext.size())) != 1) {
            throw std::runtime_error("Ошибка шифрования");
        }
        total = count;
    }

    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + total, &count) != 1) {
        throw std::runtime_error("Ошибка завершения шифрования");
    }
    total += count;
    ciphertext.resize(static_cast<std::size_t>(total));

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) != 1) {
        throw std::runtime_error("Не удалось получить тег");
    }
}

std::string decrypt_gcm(
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& nonce,
    const std::vector<unsigned char>& aad,
    const std::vector<unsigned char>& ciphertext,
    const std::vector<unsigned char>& tag) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16) {
        throw std::runtime_error("Повреждённый файл хранилища");
    }

    ctx_ptr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        throw std::runtime_error("Не удалось создать контекст расшифровки");
    }

    std::string plaintext(ciphertext.size(), '\0');
    int count = 0;
    int total = 0;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, checked_size(nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        throw std::runtime_error("Ошибка настройки расшифровки");
    }

    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx.get(), nullptr, &count, aad.data(), checked_size(aad.size())) != 1) {
        throw std::runtime_error("Повреждённый файл хранилища");
    }

    if (!ciphertext.empty()) {
        if (EVP_DecryptUpdate(
                ctx.get(),
                reinterpret_cast<unsigned char*>(plaintext.data()),
                &count,
                ciphertext.data(),
                checked_size(ciphertext.size())) != 1) {
            throw std::runtime_error("Неверный мастер-пароль или файл повреждён");
        }
        total = count;
    }

    std::vector<unsigned char> tag_copy = tag;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag_copy.data()) != 1 ||
        EVP_DecryptFinal_ex(
            ctx.get(),
            reinterpret_cast<unsigned char*>(plaintext.data()) + total,
            &count) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw std::runtime_error("Неверный мастер-пароль или файл повреждён");
    }

    total += count;
    plaintext.resize(static_cast<std::size_t>(total));
    return plaintext;
}

void cleanse(std::vector<unsigned char>& value) noexcept {
    if (!value.empty()) {
        OPENSSL_cleanse(value.data(), value.size());
    }
    value.clear();
}

}
