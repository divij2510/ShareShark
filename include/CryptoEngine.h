#pragma once

#include <string>
#include <vector>

/**
 * @class CryptoEngine
 * @brief AES encryption/decryption using OpenSSL
 * 
 * Provides secure file encryption before sharing.
 * Demonstrates best practices for handling sensitive data.
 */
class CryptoEngine {
public:
    /**
     * @brief Initialize OpenSSL context
     * Must be called before any crypto operations
     */
    static void Initialize();

    /**
     * @brief Encrypt file using AES-256-CBC
     * @param inputFilePath Path to plaintext file
     * @param outputFilePath Path to save encrypted file
     * @param password Password/passphrase for encryption
     * @return true if encryption successful, false otherwise
     */
    static bool EncryptFile(
        const std::string& inputFilePath,
        const std::string& outputFilePath,
        const std::string& password
    );

    /**
     * @brief Decrypt file using AES-256-CBC
     * @param inputFilePath Path to encrypted file
     * @param outputFilePath Path to save decrypted file
     * @param password Decryption password
     * @return true if decryption successful, false otherwise
     */
    static bool DecryptFile(
        const std::string& inputFilePath,
        const std::string& outputFilePath,
        const std::string& password
    );

    /**
     * @brief Generate secure random bytes (for IV/salt)
     * @param length Number of random bytes to generate
     * @return Random byte vector
     */
    static std::vector<unsigned char> GenerateRandomBytes(size_t length);

    /**
     * @brief Derive encryption key from password using PBKDF2
     * @param password User password
     * @param salt Random salt
     * @param keyLength Desired key length in bytes
     * @return Derived key
     */
    static std::vector<unsigned char> DeriveKey(
        const std::string& password,
        const std::vector<unsigned char>& salt,
        size_t keyLength
    );

    /**
     * @brief Cleanup OpenSSL resources
     */
    static void Cleanup();

private:
    static bool initialized;
};
