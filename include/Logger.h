#pragma once

#include <string>
#include <fstream>
#include <iostream>
#include <chrono>
#include <thread>

/**
 * @class Logger
 * @brief Thread-safe logging utility for audit trails and debugging
 * 
 * Logs all major events to file and console with timestamps.
 * Essential for enterprise security auditing and debugging.
 */
class Logger {
public:
    enum LogLevel {
        DEBUG,
        INFO,
        WARNING,
        ERROR,
        CRITICAL
    };

    /**
     * @brief Initialize logger with output file
     * @param logFilePath Path to log file (e.g., "logs/activity.log")
     */
    static void Initialize(const std::string& logFilePath);

    /**
     * @brief Log message with timestamp and level
     * @param level LogLevel enum
     * @param message Message to log
     */
    static void Log(LogLevel level, const std::string& message);

    // Convenience methods
    static void Debug(const std::string& msg) { Log(DEBUG, msg); }
    static void Info(const std::string& msg) { Log(INFO, msg); }
    static void Warning(const std::string& msg) { Log(WARNING, msg); }
    static void Error(const std::string& msg) { Log(ERROR, msg); }
    static void Critical(const std::string& msg) { Log(CRITICAL, msg); }

    /**
     * @brief Close logger and flush to disk
     */
    static void Shutdown();

private:
    static std::ofstream logFile;
    static bool initialized;
    static std::string levelToString(LogLevel level);
    static std::string getCurrentTimestamp();
};
