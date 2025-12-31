#pragma once

#include <string>
#include <vector>
#include <cstdint>

/**
 * @class FileAnalyzer
 * @brief Analyzes file metadata using Win32 APIs
 * 
 * Extracts file properties (name, extension, size, creation date, etc.)
 * which are essential input for AI-based sensitivity assessment.
 */
class FileAnalyzer {
public:
    /**
     * @struct FileMetadata
     * @brief Contains analyzed file information
     */
    struct FileMetadata {
        std::string filePath;
        std::string fileName;
        std::string fileExtension;
        uint64_t fileSize;
        std::string createdTime;
        std::string modifiedTime;
        bool exists;
        bool isReadable;

        // For AI context
        std::string mimeType;
        
        std::string toString() const;
    };

    /**
     * @brief Analyze a file and extract metadata
     * @param filePath Full path to file (supports UNC paths)
     * @return FileMetadata structure with extracted information
     */
    static FileMetadata AnalyzeFile(const std::string& filePath);

    /**
     * @brief Check if file is readable and accessible
     * @param filePath Path to file
     * @return true if file exists and is readable
     */
    static bool IsFileAccessible(const std::string& filePath);

    /**
     * @brief Get MIME type based on file extension
     * @param extension File extension (e.g., "pdf", "docx")
     * @return MIME type string
     */
    static std::string GetMimeType(const std::string& extension);

    /**
     * @brief Format file size as human-readable string
     * @param sizeInBytes Size in bytes
     * @return Formatted string (e.g., "5.2 MB")
     */
    static std::string FormatFileSize(uint64_t sizeInBytes);

private:
    static std::string getFileExtension(const std::string& filePath);
    static std::string formatWindowsTime(uint64_t fileTime);
};
