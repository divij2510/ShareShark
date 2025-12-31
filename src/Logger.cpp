#include "Logger.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <mutex>

std::ofstream Logger::logFile;
bool Logger::initialized = false;
static std::recursive_mutex logMutex;

void Logger::Initialize(const std::string& logFilePath) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    
    logFile.open(logFilePath, std::ios::app);
    if (!logFile.is_open()) {
        std::cerr << "ERROR: Could not open log file: " << logFilePath << std::endl;
        return;
    }
    initialized = true;
    Log(INFO, "=== Logger Initialized ===");
}

void Logger::Log(LogLevel level, const std::string& message) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    
    if (!initialized) {
        std::cerr << "[" << levelToString(level) << "] " << message << std::endl;
        return;
    }

    std::string timestamp = getCurrentTimestamp();
    std::string levelStr = levelToString(level);
    
    std::string logEntry = "[" + timestamp + "] [" + levelStr + "] " + message;
    
    // Log to file
    logFile << logEntry << std::endl;
    logFile.flush();
    
    // Also output to console
    if (level == ERROR || level == CRITICAL) {
        std::cerr << logEntry << std::endl;
    } else {
        std::cout << logEntry << std::endl;
    }
}

void Logger::Shutdown() {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    
    if (initialized && logFile.is_open()) {
        Log(INFO, "=== Logger Shutdown ===");
        logFile.close();
        initialized = false;
    }
}

std::string Logger::levelToString(LogLevel level) {
    switch (level) {
        case DEBUG:     return "DEBUG";
        case INFO:      return "INFO";
        case WARNING:   return "WARN";
        case ERROR:     return "ERROR";
        case CRITICAL:  return "CRITICAL";
        default:        return "UNKNOWN";
    }
}

std::string Logger::getCurrentTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto time = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    
    std::stringstream ss;
    ss << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S");
    ss << "." << std::setfill('0') << std::setw(3) << ms.count();
    
    return ss.str();
}
