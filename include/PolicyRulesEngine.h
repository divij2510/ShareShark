#pragma once

#include <string>
#include <vector>
#include <map>

// Forward declaration
namespace tinyxml2 {
    class XMLDocument;
    class XMLElement;
}

struct RuleAnalysisResult {
    std::string riskLevel;           // "low", "medium", "high"
    std::string recommendedPolicy;   // "PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"
    bool requiresEncryption;         // true if encryption should be forced
    std::string reason;              // One-line reason for the verdict
    int confidenceScore;             // 0-100
};

class PolicyRulesEngine {
public:
    // Initialize the engine with policy.xml
    static bool Initialize();
    
    // Shutdown and cleanup
    static void Shutdown();
    
    // Analyze file based on multiple factors
    // Returns recommendation with policy preset, encryption flag, and reason
    static RuleAnalysisResult AnalyzeFile(
        const std::string& fileName,
        const std::string& fileExtension,
        long long fileSizeBytes,
        const std::string& fileContent,     // First N bytes of file for keyword scanning
        const std::string& sharingScenario   // "internal", "external", "public"
    );
    
    // Get risk level based on file extension
    static std::string GetRiskByExtension(const std::string& extension);
    
    // Get recommended policy by extension
    static std::string GetPolicyByExtension(const std::string& extension);
    
    // Check if keywords in content indicate high risk
    static std::string ScanContentForKeywords(const std::string& content);
    
    // Get encryption requirement for policy
    static bool IsEncryptionRequiredForPolicy(const std::string& policy);
    
private:
    static tinyxml2::XMLDocument* policyDoc;
    static bool initialized;
    
    static std::string DeterminePolicyFromRisk(
        const std::string& fileRisk,
        const std::string& contentRisk,
        const std::string& sharingScenario
    );
};
