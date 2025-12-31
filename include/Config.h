#pragma once

#include <string>

// Config.h - Application constants

// Directories
constexpr const char* LOG_DIRECTORY = "logs";
constexpr const char* CONFIG_DIRECTORY = "config";
constexpr const char* LOG_FILE = "logs/activity.log";
constexpr const char* POLICY_FILE = "config/policies.xml";

// API Configuration
constexpr const char* GEMINI_API_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-pro:generateContent";
constexpr int API_TIMEOUT_SECONDS = 30;
constexpr int MAX_RETRIES = 3;

// Encryption
constexpr int AES_KEY_SIZE = 32;  // 256 bits
constexpr int AES_BLOCK_SIZE = 16;  // 128 bits
constexpr int PBKDF2_ITERATIONS = 100000;

// Sensitivity Thresholds
constexpr int SENSITIVITY_HIGH = 70;
constexpr int SENSITIVITY_MEDIUM = 40;
constexpr int SENSITIVITY_LOW = 0;

// File size limits for processing (e.g., don't analyze files > 100MB for metadata)
constexpr uint64_t MAX_FILE_ANALYSIS_SIZE = 100 * 1024 * 1024;  // 100 MB
