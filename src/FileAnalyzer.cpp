#include "FileAnalyzer.h"
#include "Logger.h"
#include <windows.h>
#include <shlwapi.h>
#include <cctype>
#include <algorithm>
#include <map>

#pragma comment(lib, "shlwapi.lib")

FileAnalyzer::FileMetadata FileAnalyzer::AnalyzeFile(const std::string& filePath) {
    FileMetadata metadata;
    metadata.filePath = filePath;
    metadata.fileExtension = getFileExtension(filePath);
    metadata.mimeType = GetMimeType(metadata.fileExtension);
    metadata.isReadable = false;
    metadata.exists = false;
    
    Logger::Debug("Analyzing file: " + filePath);

    // Convert to wide string for Windows APIs
    int wideSize = MultiByteToWideChar(CP_UTF8, 0, filePath.c_str(), -1, NULL, 0);
    std::wstring widePath(wideSize, 0);
    MultiByteToWideChar(CP_UTF8, 0, filePath.c_str(), -1, &widePath[0], wideSize);

    // Get file handle
    HANDLE fileHandle = CreateFileW(
        widePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (fileHandle == INVALID_HANDLE_VALUE) {
        Logger::Warning("Cannot access file: " + filePath);
        return metadata;
    }

    metadata.exists = true;
    metadata.isReadable = true;

    // Get file size
    LARGE_INTEGER fileSize;
    if (GetFileSizeEx(fileHandle, &fileSize)) {
        metadata.fileSize = fileSize.QuadPart;
    }

    // Get file times
    FILETIME creationTime, lastWriteTime;
    if (GetFileTime(fileHandle, &creationTime, NULL, &lastWriteTime)) {
        metadata.createdTime = formatWindowsTime(
            ((uint64_t)creationTime.dwHighDateTime << 32) | creationTime.dwLowDateTime
        );
        metadata.modifiedTime = formatWindowsTime(
            ((uint64_t)lastWriteTime.dwHighDateTime << 32) | lastWriteTime.dwLowDateTime
        );
    }

    CloseHandle(fileHandle);

    // Extract filename
    size_t lastSlash = filePath.find_last_of("/\\");
    if (lastSlash != std::string::npos) {
        metadata.fileName = filePath.substr(lastSlash + 1);
    } else {
        metadata.fileName = filePath;
    }

    Logger::Info("File analysis complete - " + metadata.fileName + 
                 " (" + FormatFileSize(metadata.fileSize) + ")");
    
    return metadata;
}

bool FileAnalyzer::IsFileAccessible(const std::string& filePath) {
    int wideSize = MultiByteToWideChar(CP_UTF8, 0, filePath.c_str(), -1, NULL, 0);
    std::wstring widePath(wideSize, 0);
    MultiByteToWideChar(CP_UTF8, 0, filePath.c_str(), -1, &widePath[0], wideSize);

    HANDLE fileHandle = CreateFileW(
        widePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (fileHandle == INVALID_HANDLE_VALUE) {
        return false;
    }
    
    CloseHandle(fileHandle);
    return true;
}

std::string FileAnalyzer::GetMimeType(const std::string& extension) {
    std::string ext = extension;
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

    static const std::map<std::string, std::string> mimeMap = {
        {"pdf", "application/pdf"},
        {"doc", "application/msword"},
        {"docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
        {"xls", "application/vnd.ms-excel"},
        {"xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
        {"txt", "text/plain"},
        {"csv", "text/csv"},
        {"json", "application/json"},
        {"xml", "application/xml"},
        {"jpg", "image/jpeg"},
        {"png", "image/png"},
        {"gif", "image/gif"},
        {"zip", "application/zip"},
        {"exe", "application/x-msdownload"},
        {"dll", "application/x-msdownload"},
    };

    auto it = mimeMap.find(ext);
    return (it != mimeMap.end()) ? it->second : "application/octet-stream";
}

std::string FileAnalyzer::FormatFileSize(uint64_t sizeInBytes) {
    const char* units[] = {"B", "KB", "MB", "GB"};
    double size = static_cast<double>(sizeInBytes);
    int unitIndex = 0;

    while (size >= 1024.0 && unitIndex < 3) {
        size /= 1024.0;
        unitIndex++;
    }

    char buffer[32];
    sprintf_s(buffer, sizeof(buffer), "%.2f %s", size, units[unitIndex]);
    return std::string(buffer);
}

std::string FileAnalyzer::getFileExtension(const std::string& filePath) {
    size_t dotPos = filePath.rfind('.');
    if (dotPos != std::string::npos && dotPos < filePath.length() - 1) {
        return filePath.substr(dotPos + 1);
    }
    return "";
}

std::string FileAnalyzer::formatWindowsTime(uint64_t fileTime) {
    // Convert Windows FILETIME to readable format
    SYSTEMTIME st;
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(fileTime & 0xFFFFFFFF);
    ft.dwHighDateTime = (DWORD)(fileTime >> 32);
    
    FileTimeToSystemTime(&ft, &st);
    
    char buffer[32];
    sprintf_s(buffer, sizeof(buffer), "%04d-%02d-%02d %02d:%02d:%02d",
              st.wYear, st.wMonth, st.wDay,
              st.wHour, st.wMinute, st.wSecond);
    
    return std::string(buffer);
}

std::string FileAnalyzer::FileMetadata::toString() const {
    return "File: " + fileName + 
           "\nPath: " + filePath + 
           "\nSize: " + FormatFileSize(fileSize) +
           "\nMIME: " + mimeType +
           "\nCreated: " + createdTime +
           "\nModified: " + modifiedTime +
           "\nReadable: " + std::string(isReadable ? "Yes" : "No");
}
