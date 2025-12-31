#include "CryptoEngine.h"
#include "Logger.h"
#include "Config.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <fstream>
#include <cstring>

bool CryptoEngine::initialized = false;

void CryptoEngine::Initialize() {
    // OpenSSL 1.1.0+ automatically initializes
    // In OpenSSL 3.x, this is still valid but mostly automatic
    initialized = true;
    Logger::Info("Crypto Engine initialized with OpenSSL");
}

bool CryptoEngine::EncryptFile(
    const std::string& inputFilePath,
    const std::string& outputFilePath,
    const std::string& password) {
    
    if (!initialized) {
        Logger::Error("Crypto Engine not initialized");
        return false;
    }

    Logger::Info("Encrypting file: " + inputFilePath);

    try {
        // Read input file
        std::ifstream inputFile(inputFilePath, std::ios::binary);
        if (!inputFile.is_open()) {
            Logger::Error("Cannot open input file: " + inputFilePath);
            return false;
        }

        std::vector<unsigned char> plaintext(
            (std::istreambuf_iterator<char>(inputFile)),
            std::istreambuf_iterator<char>()
        );
        inputFile.close();

        // Generate random salt
        std::vector<unsigned char> salt = GenerateRandomBytes(16);
        
        // Derive key from password
        std::vector<unsigned char> key = DeriveKey(password, salt, AES_KEY_SIZE);
        
        // Generate random IV
        std::vector<unsigned char> iv = GenerateRandomBytes(AES_BLOCK_SIZE);

        // Create cipher context
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) {
            Logger::Error("Failed to create cipher context");
            return false;
        }

        // Allocate buffer for ciphertext (plaintext + padding)
        std::vector<unsigned char> ciphertext(plaintext.size() + AES_BLOCK_SIZE);
        int len = 0;
        int ciphertext_len = 0;

        // Initialize encryption
        if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data())) {
            Logger::Error("Encryption initialization failed");
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }

        // Encrypt data
        if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), (int)plaintext.size())) {
            Logger::Error("Encryption update failed");
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        ciphertext_len = len;

        // Finalize encryption
        if (1 != EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len)) {
            Logger::Error("Encryption finalization failed");
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        ciphertext_len += len;

        EVP_CIPHER_CTX_free(ctx);

        // Write output file: SALT + IV + CIPHERTEXT
        std::ofstream outputFile(outputFilePath, std::ios::binary);
        if (!outputFile.is_open()) {
            Logger::Error("Cannot open output file: " + outputFilePath);
            return false;
        }

        outputFile.write((const char*)salt.data(), salt.size());
        outputFile.write((const char*)iv.data(), iv.size());
        outputFile.write((const char*)ciphertext.data(), ciphertext_len);
        outputFile.close();

        Logger::Info("File encrypted successfully: " + outputFilePath);
        return true;

    } catch (const std::exception& e) {
        Logger::Error("Encryption exception: " + std::string(e.what()));
        return false;
    }
}

bool CryptoEngine::DecryptFile(
    const std::string& inputFilePath,
    const std::string& outputFilePath,
    const std::string& password) {
    
    if (!initialized) {
        Logger::Error("Crypto Engine not initialized");
        return false;
    }

    Logger::Info("Decrypting file: " + inputFilePath);

    try {
        // Read input file
        std::ifstream inputFile(inputFilePath, std::ios::binary);
        if (!inputFile.is_open()) {
            Logger::Error("Cannot open input file: " + inputFilePath);
            return false;
        }

        std::vector<unsigned char> fileData(
            (std::istreambuf_iterator<char>(inputFile)),
            std::istreambuf_iterator<char>()
        );
        inputFile.close();

        // Extract salt, IV, and ciphertext
        if (fileData.size() < 32) {
            Logger::Error("Invalid encrypted file format");
            return false;
        }

        std::vector<unsigned char> salt(fileData.begin(), fileData.begin() + 16);
        std::vector<unsigned char> iv(fileData.begin() + 16, fileData.begin() + 32);
        std::vector<unsigned char> ciphertext(fileData.begin() + 32, fileData.end());

        // Derive key from password
        std::vector<unsigned char> key = DeriveKey(password, salt, AES_KEY_SIZE);

        // Create cipher context
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) {
            Logger::Error("Failed to create cipher context");
            return false;
        }

        std::vector<unsigned char> plaintext(ciphertext.size());
        int len = 0;
        int plaintext_len = 0;

        // Initialize decryption
        if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data())) {
            Logger::Error("Decryption initialization failed");
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }

        // Decrypt data
        if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), (int)ciphertext.size())) {
            Logger::Error("Decryption update failed");
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        plaintext_len = len;

        // Finalize decryption
        if (1 != EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len)) {
            Logger::Error("Decryption finalization failed - wrong password?");
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        plaintext_len += len;

        EVP_CIPHER_CTX_free(ctx);

        // Write output file
        std::ofstream outputFile(outputFilePath, std::ios::binary);
        if (!outputFile.is_open()) {
            Logger::Error("Cannot open output file: " + outputFilePath);
            return false;
        }

        outputFile.write((const char*)plaintext.data(), plaintext_len);
        outputFile.close();

        Logger::Info("File decrypted successfully: " + outputFilePath);
        return true;

    } catch (const std::exception& e) {
        Logger::Error("Decryption exception: " + std::string(e.what()));
        return false;
    }
}

std::vector<unsigned char> CryptoEngine::GenerateRandomBytes(size_t length) {
    std::vector<unsigned char> buffer(length);
    
    if (1 != RAND_bytes(buffer.data(), (int)length)) {
        Logger::Error("Failed to generate random bytes");
        return {};
    }
    
    return buffer;
}

std::vector<unsigned char> CryptoEngine::DeriveKey(
    const std::string& password,
    const std::vector<unsigned char>& salt,
    size_t keyLength) {
    
    std::vector<unsigned char> key(keyLength);
    
    if (1 != PKCS5_PBKDF2_HMAC(
        password.c_str(),
        (int)password.length(),
        salt.data(),
        (int)salt.size(),
        PBKDF2_ITERATIONS,
        EVP_sha256(),
        (int)keyLength,
        key.data()
    )) {
        Logger::Error("Key derivation failed");
        return {};
    }
    
    return key;
}

void CryptoEngine::Cleanup() {
    // OpenSSL cleanup if needed (mostly automatic in modern versions)
    Logger::Info("Crypto Engine cleanup");
}
