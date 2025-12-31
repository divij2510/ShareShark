#include <iostream>
#include <string>
#include <filesystem>
#include <fstream>
#include <vector>
#include <algorithm>
#include "Logger.h"
#include "FileAnalyzer.h"
#include "GeminiClient.h"
#include "CryptoEngine.h"
#include "PolicyEngine.h"
#include "ProtectedFileManager.h"
#include "PolicyRulesEngine.h"
#include "Config.h"

namespace fs = std::filesystem;

void PrintWelcome();
void PrintMainMenu();
void PrintPolicyMenu();
void AIRecommendedProtection();
void CustomProtectedPackage();
void AccessProtectedFile();
void ViewLogs();

void PrintWelcome() {
    std::cout << "\n";
    std::cout << "============================================================\n";
    std::cout << "                                                            \n";
    std::cout << "   [*] ShareShark - AI-Powered Data Security               \n";
    std::cout << "       Inspired by Seclore's Data Protection Platform     \n";
    std::cout << "                                                            \n";
    std::cout << "   Analyze - Assess - Recommend - Protect                  \n";
    std::cout << "                                                            \n";
    std::cout << "============================================================\n\n";
}

void PrintMainMenu() {
    std::cout << "\n============== MAIN MENU ===============\n";
    std::cout << "  1. AI-Recommended Protection\n";
    std::cout << "  2. Create Protected File to Send\n";
    std::cout << "  3. Access Protected File\n";
    std::cout << "  4. View Recent Logs\n";
    std::cout << "  5. Exit\n";
    std::cout << "========================================\n";
    std::cout << "\nSelect option (1-5): ";
}

void PrintPolicyMenu() {
    std::cout << "\n========== SELECT POLICY PRESET ========\n";
    std::cout << "  1. PUBLIC     - No restrictions\n";
    std::cout << "  2. INTERNAL   - Organization only (30 days)\n";
    std::cout << "  3. CONFIDENTIAL - Encrypted, restricted (15 days)\n";
    std::cout << "  4. RESTRICTED - Max security (7 days)\n";
    std::cout << "========================================\n";
    std::cout << "\nSelect policy (1-4): ";
}

void AIRecommendedProtection() {
    std::cout << "\n=========================================\n";
    std::cout << "  AI-RECOMMENDED PROTECTION\n";
    std::cout << "=========================================\n\n";

    std::string filePath;
    std::cout << "Enter file path to protect: ";
    std::getline(std::cin, filePath);

    if (filePath.empty()) {
        std::cout << "[ERROR] File path cannot be empty\n";
        Logger::Warning("User provided empty file path");
        return;
    }

    // Analyze file
    Logger::Info("User initiated AI protection: " + filePath);
    auto metadata = FileAnalyzer::AnalyzeFile(filePath);

    if (!metadata.exists) {
        std::cout << "[ERROR] File not found or not accessible\n";
        Logger::Error("File not accessible: " + filePath);
        return;
    }

    std::cout << "\n[OK] File analyzed: " << metadata.fileName << " (" << FileAnalyzer::FormatFileSize(metadata.fileSize) << ")\n";

    // Get sharing context
    std::cout << "\nSharing Scenario:\n";
    std::cout << "  1. Internal sharing (within organization)\n";
    std::cout << "  2. External sharing (to trusted partner)\n";
    std::cout << "  3. Public sharing (unrestricted access)\n";
    std::cout << "\nSelect scenario (1-3): ";
    
    int scenario;
    std::cin >> scenario;
    std::cin.ignore();

    std::string sharingScenario;
    switch (scenario) {
        case 1:
            sharingScenario = "internal";
            break;
        case 2:
            sharingScenario = "external";
            break;
        case 3:
            sharingScenario = "public";
            break;
        default:
            sharingScenario = "internal";
    }

    // Read file content for keyword analysis (first 8KB for scanning)
    std::ifstream fileStream(filePath, std::ios::binary);
    std::string fileContent;
    if (fileStream.is_open()) {
        const int SCAN_SIZE = 8192;
        char buffer[SCAN_SIZE];
        fileStream.read(buffer, SCAN_SIZE);
        fileContent = std::string(buffer, fileStream.gcount());
        fileStream.close();
    }

    // Analyze using PolicyRulesEngine
    std::cout << "\n[...] Analyzing with XML policy rules engine...\n";
    RuleAnalysisResult ruleAnalysis = PolicyRulesEngine::AnalyzeFile(
        metadata.fileName,
        metadata.fileExtension,
        metadata.fileSize,
        fileContent,
        sharingScenario);

    std::cout << "\n[OK] Analysis Complete:\n";
    std::cout << "  Risk Level: " << ruleAnalysis.riskLevel << "\n";
    std::cout << "  Recommended Policy: " << ruleAnalysis.recommendedPolicy << "\n";
    std::cout << "  Encryption Required: " << (ruleAnalysis.requiresEncryption ? "YES" : "NO") << "\n";
    std::cout << "  Reason: " << ruleAnalysis.reason << "\n";
    std::cout << "  Confidence: " << ruleAnalysis.confidenceScore << "%\n";

    // Get the policy
    PolicyEngine::SecurityPolicy policy = PolicyEngine::GetPolicyByClassification(ruleAnalysis.recommendedPolicy);

    std::cout << "\nApplying Policy: " << policy.classification << "\n";
    std::cout << "  " << PolicyEngine::ExplainPolicy(policy) << "\n";

    // Get output path
    std::string outputPath;
    std::cout << "\nEnter output file path (e.g., protected_file.spkg): ";
    std::getline(std::cin, outputPath);

    if (outputPath.empty()) {
        outputPath = filePath + ".spkg";
    }

    // Get password if encryption is required
    std::string password = "default";
    if (ruleAnalysis.requiresEncryption) {
        std::cout << "Enter encryption password: ";
        std::getline(std::cin, password);
        if (password.empty()) {
            std::cout << "[ERROR] Password cannot be empty for encrypted files\n";
            return;
        }
    }

    // Create protected package
    std::cout << "\n[...] Creating protected package...\n";
    bool success = ProtectedFileManager::CreateProtectedPackage(
        filePath,
        outputPath,
        ruleAnalysis.recommendedPolicy,
        policy.recommendedAccessLevel,
        policy.expiryDays,
        ruleAnalysis.requiresEncryption,
        password);

    if (success) {
        std::cout << "\n[OK] Protected file created!\n";
        std::cout << "  Output: " << outputPath << "\n";
        std::cout << "  Policy Applied: " << ruleAnalysis.recommendedPolicy << "\n";
        std::cout << "  Encryption: " << (ruleAnalysis.requiresEncryption ? "YES" : "NO") << "\n";
        std::cout << "  Expiry: " << policy.expiryDays << " days\n";
        std::cout << "  This file can now be shared safely.\n";
        std::cout << "  Recipients must use ShareShark to access it.\n";
        Logger::Info("Protected package created with AI rules: " + outputPath);
    } else {
        std::cout << "[ERROR] Failed to create protected package\n";
        Logger::Error("Failed to create protected package");
    }
}

void CustomProtectedPackage() {
    std::cout << "\n=========================================\n";
    std::cout << "  CREATE PROTECTED FILE TO SEND\n";
    std::cout << "=========================================\n\n";

    std::string filePath;
    std::cout << "Enter file path to protect: ";
    std::getline(std::cin, filePath);

    if (filePath.empty()) {
        std::cout << "[ERROR] File path cannot be empty\n";
        return;
    }

    // Verify file exists
    auto metadata = FileAnalyzer::AnalyzeFile(filePath);
    if (!metadata.exists) {
        std::cout << "[ERROR] File not found\n";
        return;
    }

    std::cout << "\n[OK] File found: " << metadata.fileName << " (" << FileAnalyzer::FormatFileSize(metadata.fileSize) << ")\n";

    // Select policy
    PrintPolicyMenu();
    int policyChoice;
    std::cin >> policyChoice;
    std::cin.ignore();

    if (policyChoice < 1 || policyChoice > 4) {
        std::cout << "[ERROR] Invalid policy selection\n";
        return;
    }

    PolicyEngine::SecurityPolicy policy = PolicyEngine::GetPolicyByIndex(policyChoice - 1);

    std::cout << "\nSelected Policy: " << policy.classification << "\n";
    std::cout << "  " << PolicyEngine::ExplainPolicy(policy) << "\n";

    // Get output path
    std::string outputPath;
    std::cout << "\nEnter output file path (e.g., protected_file.spkg): ";
    std::getline(std::cin, outputPath);

    if (outputPath.empty()) {
        outputPath = filePath + ".spkg";
    }

    // Get password if needed
    std::string password = "default";
    if (policy.requiresEncryption) {
        std::cout << "Enter encryption password: ";
        std::getline(std::cin, password);
        if (password.empty()) {
            std::cout << "[ERROR] Password cannot be empty\n";
            return;
        }
    }

    // Create protected package
    std::cout << "\n[...] Creating protected file...\n";
    bool success = ProtectedFileManager::CreateProtectedPackage(
        filePath,
        outputPath,
        policy.classification,
        policy.recommendedAccessLevel,
        policy.expiryDays,
        policy.requiresEncryption,
        password);

    if (success) {
        std::cout << "\n[OK] Protected file created and ready to send!\n";
        std::cout << "  File: " << outputPath << "\n";
        std::cout << "  Policy: " << policy.classification << "\n";
        std::cout << "  Encryption: " << (policy.requiresEncryption ? "YES" : "NO") << "\n";
        std::cout << "  Expiry: " << policy.expiryDays << " days\n";
        std::cout << "  Share this file securely. Recipients will need ShareShark to access.\n";
        Logger::Info("Protected file created for sending: " + outputPath);
    } else {
        std::cout << "[ERROR] Failed to create protected file\n";
    }
}

void AccessProtectedFile() {
    std::cout << "\n=========================================\n";
    std::cout << "  ACCESS PROTECTED FILE\n";
    std::cout << "=========================================\n\n";

    std::string protectedFile;
    std::cout << "Enter protected file path: ";
    std::getline(std::cin, protectedFile);

    if (protectedFile.empty()) {
        std::cout << "[ERROR] File path cannot be empty\n";
        return;
    }

    // Get policy info
    std::string classification, accessLevel, originalFilename, createdTime;
    int expiryDays;
    bool requiresEncryption;

    std::cout << "\n[...] Reading file information...\n";
    if (!ProtectedFileManager::GetPolicyInfo(
        protectedFile,
        classification,
        accessLevel,
        expiryDays,
        requiresEncryption,
        originalFilename,
        createdTime)) {
        std::cout << "[ERROR] Not a valid ShareShark protected file\n";
        return;
    }

    // Display policy
    std::cout << "\n[OK] File Information:\n";
    std::cout << "  Original Name: " << originalFilename << "\n";
    std::cout << "  Classification: " << classification << "\n";
    std::cout << "  Access Level: " << accessLevel << "\n";
    std::cout << "  Created: " << createdTime << "\n";
    std::cout << "  Expiry: " << (expiryDays > 0 ? std::to_string(expiryDays) + " days" : "None") << "\n";
    std::cout << "  Encrypted: " << (requiresEncryption ? "YES" : "NO") << "\n";

    // Check if accessible
    if (!ProtectedFileManager::IsFileAccessible(protectedFile)) {
        std::cout << "\n[ERROR] This file cannot be accessed:\n";
        std::cout << "  - Access period has expired, OR\n";
        std::cout << "  - Access has been revoked by the sender\n";
        Logger::Warning("Access denied to: " + protectedFile);
        return;
    }

    std::cout << "\n[OK] File is accessible\n";

    // Get output path
    std::string outputPath;
    std::cout << "\nEnter output file path: ";
    std::getline(std::cin, outputPath);

    if (outputPath.empty()) {
        outputPath = "extracted_" + originalFilename;
    }

    // Get password if encrypted
    std::string password = "default";
    if (requiresEncryption) {
        std::cout << "Enter decryption password: ";
        std::getline(std::cin, password);
    }

    // Extract file
    std::cout << "\n[...] Extracting file...\n";
    if (ProtectedFileManager::ExtractProtectedFile(protectedFile, outputPath, password)) {
        std::cout << "\n[OK] File extracted successfully!\n";
        std::cout << "  Saved to: " << outputPath << "\n";
        std::cout << "  Access granted based on policy: " << classification << "\n";
        Logger::Info("Protected file accessed: " + protectedFile);
    } else {
        std::cout << "[ERROR] Failed to extract file (wrong password?)\n";
        Logger::Error("Failed to access protected file: " + protectedFile);
    }
}

void ViewLogs() {
    std::cout << "\n=========================================\n";
    std::cout << "  RECENT ACTIVITY LOGS (Last 20 lines)\n";
    std::cout << "=========================================\n\n";

    std::ifstream logFile(LOG_FILE);
    if (!logFile.is_open()) {
        std::cout << "[ERROR] Cannot open log file\n";
        return;
    }

    std::vector<std::string> lines;
    std::string line;
    while (std::getline(logFile, line)) {
        lines.push_back(line);
    }
    logFile.close();

    // Show last 20 lines
    int start = std::max(0, (int)lines.size() - 20);
    for (int i = start; i < lines.size(); ++i) {
        std::cout << lines[i] << "\n";
    }
}

int main() {
    // Initialize systems
    Logger::Initialize(LOG_FILE);
    PolicyRulesEngine::Initialize();
    
    // Load Gemini API key from environment variable
    const char* apiKeyEnv = std::getenv("GEMINI_API_KEY");
    std::string geminiApiKey = apiKeyEnv ? std::string(apiKeyEnv) : "NULL";
    
    if (geminiApiKey == "NULL") {
        Logger::Warning("GEMINI_API_KEY environment variable not set - using fallback");
        std::cout << "[WARN] GEMINI_API_KEY not set - AI assessments will use fallback responses\n\n";
    }
    
    GeminiClient::Initialize(geminiApiKey);
    CryptoEngine::Initialize();
    PolicyEngine::LoadPolicies(POLICY_FILE);

    Logger::Info("=== ShareShark Application Started ===");

    PrintWelcome();

    bool running = true;
    while (running) {
        PrintMainMenu();

        int choice;
        std::cin >> choice;
        std::cin.ignore();

        try {
            switch (choice) {
                case 1:
                    AIRecommendedProtection();
                    break;
                case 2:
                    CustomProtectedPackage();
                    break;
                case 3:
                    AccessProtectedFile();
                    break;
                case 4:
                    ViewLogs();
                    break;
                case 5:
                    running = false;
                    break;
                default:
                    std::cout << "[ERROR] Invalid option. Please select 1-5.\n";
            }
        } catch (const std::exception& e) {
            std::cout << "[ERROR] An error occurred: " << e.what() << "\n";
            Logger::Error("Exception in main loop: " + std::string(e.what()));
        }
    }

    std::cout << "\n[OK] Shutting down...\n";
    PolicyRulesEngine::Shutdown();
    Logger::Info("=== ShareShark Application Closed ===");
    Logger::Shutdown();

    std::cout << "Goodbye!\n\n";
    return 0;
}
