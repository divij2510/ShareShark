#ifndef PROTECTED_FILE_H
#define PROTECTED_FILE_H

#include <string>
#include <ctime>

// Protected file format:
// [HEADER: 256 bytes]
//   - Magic number: "SSAP" (ShareShark Protected)
//   - Version: 1 byte
//   - Classification: 20 bytes
//   - Created timestamp: 8 bytes (time_t)
//   - Expiry days: 4 bytes
//   - Original filename: 64 bytes
//   - Access level: 20 bytes
//   - Policy flags: 4 bytes (encryption, readonly, etc)
//   - Reserved: 110 bytes
// [ENCRYPTED CONTENT: variable]

struct ProtectedFileHeader {
    char magic[4];              // "SSAP"
    unsigned char version;      // File format version
    char classification[20];    // PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED
    time_t createdTime;         // When policy was applied
    int expiryDays;             // Days until expiry (0 = no expiry)
    char originalFilename[64];  // Original filename
    char accessLevel[20];       // EDITOR, VIEWER
    unsigned int policyFlags;   // Bit flags for encryption, readonly, etc
    char reserved[110];         // Future use
};

class ProtectedFileManager {
public:
    // Create a protected file package
    static bool CreateProtectedPackage(
        const std::string& inputFile,
        const std::string& outputFile,
        const std::string& classification,
        const std::string& accessLevel,
        int expiryDays,
        bool requiresEncryption,
        const std::string& encryptionPassword);
    
    // Check if protected file is still accessible
    static bool IsFileAccessible(const std::string& protectedFile);
    
    // Get policy information from protected file
    static bool GetPolicyInfo(
        const std::string& protectedFile,
        std::string& classification,
        std::string& accessLevel,
        int& expiryDays,
        bool& requiresEncryption,
        std::string& originalFilename,
        std::string& createdTime);
    
    // Decrypt and extract protected file
    static bool ExtractProtectedFile(
        const std::string& protectedFile,
        const std::string& outputFile,
        const std::string& decryptionPassword);

private:
    static const char MAGIC_NUMBER[5];
    static const unsigned char FORMAT_VERSION;
};

#endif
