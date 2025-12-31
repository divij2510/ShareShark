#include "ProtectedFileManager.h"
#include "CryptoEngine.h"
#include "Logger.h"
#include <fstream>
#include <ctime>
#include <cstring>
#include <sstream>
#include <iomanip>

const char ProtectedFileManager::MAGIC_NUMBER[5] = "SSAP";
const unsigned char ProtectedFileManager::FORMAT_VERSION = 1;

bool ProtectedFileManager::CreateProtectedPackage(
    const std::string& inputFile,
    const std::string& outputFile,
    const std::string& classification,
    const std::string& accessLevel,
    int expiryDays,
    bool requiresEncryption,
    const std::string& encryptionPassword) {
    
    try {
        // Read input file
        std::ifstream inFile(inputFile, std::ios::binary);
        if (!inFile.is_open()) {
            Logger::Error("Cannot open input file: " + inputFile);
            return false;
        }
        
        inFile.seekg(0, std::ios::end);
        size_t fileSize = inFile.tellg();
        inFile.seekg(0, std::ios::beg);
        
        std::vector<char> fileContent(fileSize);
        inFile.read(fileContent.data(), fileSize);
        inFile.close();
        
        // Encrypt content if required
        std::vector<char> contentToStore = fileContent;
        if (requiresEncryption) {
            std::string tempInput = inputFile + ".tmp";
            std::string tempOutput = inputFile + ".tmp.enc";
            
            // Write content to temp file
            std::ofstream tempFile(tempInput, std::ios::binary);
            tempFile.write(fileContent.data(), fileContent.size());
            tempFile.close();
            
            // Encrypt
            if (!CryptoEngine::EncryptFile(tempInput, tempOutput, encryptionPassword)) {
                Logger::Error("Encryption failed");
                return false;
            }
            
            // Read encrypted content
            std::ifstream encFile(tempOutput, std::ios::binary);
            encFile.seekg(0, std::ios::end);
            size_t encSize = encFile.tellg();
            encFile.seekg(0, std::ios::beg);
            contentToStore.resize(encSize);
            encFile.read(contentToStore.data(), encSize);
            encFile.close();
            
            // Cleanup temp files
            std::remove(tempInput.c_str());
            std::remove(tempOutput.c_str());
        }
        
        // Create output file with header
        std::ofstream outFile(outputFile, std::ios::binary);
        if (!outFile.is_open()) {
            Logger::Error("Cannot create output file: " + outputFile);
            return false;
        }
        
        // Build header
        ProtectedFileHeader header;
        memcpy(header.magic, MAGIC_NUMBER, 4);
        header.version = FORMAT_VERSION;
        strncpy_s(header.classification, sizeof(header.classification), classification.c_str(), classification.size());
        header.createdTime = time(nullptr);
        header.expiryDays = expiryDays;
        
        // Extract filename from path
        size_t lastSlash = inputFile.find_last_of("/\\");
        std::string filename = (lastSlash == std::string::npos) ? inputFile : inputFile.substr(lastSlash + 1);
        strncpy_s(header.originalFilename, sizeof(header.originalFilename), filename.c_str(), filename.size());
        strncpy_s(header.accessLevel, sizeof(header.accessLevel), accessLevel.c_str(), accessLevel.size());
        
        header.policyFlags = 0;
        if (requiresEncryption) header.policyFlags |= 0x01;  // Encryption flag
        memset(header.reserved, 0, sizeof(header.reserved));
        
        // Write header
        outFile.write((char*)&header, sizeof(ProtectedFileHeader));
        
        // Write encrypted content
        outFile.write(contentToStore.data(), contentToStore.size());
        outFile.close();
        
        Logger::Info("Protected package created: " + outputFile);
        return true;
        
    } catch (const std::exception& e) {
        Logger::Error("CreateProtectedPackage failed: " + std::string(e.what()));
        return false;
    }
}

bool ProtectedFileManager::IsFileAccessible(const std::string& protectedFile) {
    try {
        std::ifstream file(protectedFile, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        ProtectedFileHeader header;
        file.read((char*)&header, sizeof(ProtectedFileHeader));
        
        // Check magic number
        if (strncmp(header.magic, MAGIC_NUMBER, 4) != 0) {
            Logger::Warning("Invalid protected file format");
            return false;
        }
        
        // Check expiry
        if (header.expiryDays > 0) {
            time_t now = time(nullptr);
            time_t expiryTime = header.createdTime + (header.expiryDays * 86400);  // 86400 seconds per day
            
            if (now > expiryTime) {
                Logger::Warning("File access expired");
                return false;
            }
        }
        
        return true;
        
    } catch (const std::exception& e) {
        Logger::Error("IsFileAccessible check failed: " + std::string(e.what()));
        return false;
    }
}

bool ProtectedFileManager::GetPolicyInfo(
    const std::string& protectedFile,
    std::string& classification,
    std::string& accessLevel,
    int& expiryDays,
    bool& requiresEncryption,
    std::string& originalFilename,
    std::string& createdTime) {
    
    try {
        std::ifstream file(protectedFile, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        ProtectedFileHeader header;
        file.read((char*)&header, sizeof(ProtectedFileHeader));
        file.close();
        
        // Check magic
        if (strncmp(header.magic, MAGIC_NUMBER, 4) != 0) {
            return false;
        }
        
        classification = std::string(header.classification);
        accessLevel = std::string(header.accessLevel);
        expiryDays = header.expiryDays;
        originalFilename = std::string(header.originalFilename);
        requiresEncryption = (header.policyFlags & 0x01) != 0;
        
        // Format creation time
        char timeBuffer[64];
        struct tm timeinfo;
        localtime_s(&timeinfo, &header.createdTime);
        strftime(timeBuffer, sizeof(timeBuffer), "%Y-%m-%d %H:%M:%S", &timeinfo);
        createdTime = std::string(timeBuffer);
        
        return true;
        
    } catch (const std::exception& e) {
        Logger::Error("GetPolicyInfo failed: " + std::string(e.what()));
        return false;
    }
}

bool ProtectedFileManager::ExtractProtectedFile(
    const std::string& protectedFile,
    const std::string& outputFile,
    const std::string& decryptionPassword) {
    
    try {
        // Check if file is accessible
        if (!IsFileAccessible(protectedFile)) {
            Logger::Error("File access denied - policy violation");
            std::cout << "[ERROR] This file's access policy has expired or been revoked.\n";
            return false;
        }
        
        // Read protected file
        std::ifstream file(protectedFile, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        ProtectedFileHeader header;
        file.read((char*)&header, sizeof(ProtectedFileHeader));
        
        // Read encrypted content
        file.seekg(0, std::ios::end);
        size_t totalSize = file.tellg();
        file.seekg(sizeof(ProtectedFileHeader));
        
        size_t contentSize = totalSize - sizeof(ProtectedFileHeader);
        std::vector<char> encryptedContent(contentSize);
        file.read(encryptedContent.data(), contentSize);
        file.close();
        
        // Check if decryption is needed
        bool isEncrypted = (header.policyFlags & 0x01) != 0;
        
        if (isEncrypted) {
            // Write encrypted content to temp file
            std::string tempEnc = outputFile + ".tmp.enc";
            std::ofstream tempFile(tempEnc, std::ios::binary);
            tempFile.write(encryptedContent.data(), encryptedContent.size());
            tempFile.close();
            
            // Decrypt
            if (!CryptoEngine::DecryptFile(tempEnc, outputFile, decryptionPassword)) {
                std::remove(tempEnc.c_str());
                Logger::Error("Decryption failed");
                return false;
            }
            
            // Cleanup
            std::remove(tempEnc.c_str());
        } else {
            // Write directly
            std::ofstream outFile(outputFile, std::ios::binary);
            outFile.write(encryptedContent.data(), encryptedContent.size());
            outFile.close();
        }
        
        Logger::Info("Protected file extracted: " + outputFile);
        return true;
        
    } catch (const std::exception& e) {
        Logger::Error("ExtractProtectedFile failed: " + std::string(e.what()));
        return false;
    }
}
