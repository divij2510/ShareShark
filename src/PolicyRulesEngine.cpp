#include "PolicyRulesEngine.h"
#include "Logger.h"
#include "../third_party/tinyxml2/tinyxml2.h"
#include <sstream>
#include <algorithm>
#include <cctype>
#include <filesystem>

namespace fs = std::filesystem;
using namespace tinyxml2;

// Static member initialization
XMLDocument* PolicyRulesEngine::policyDoc = nullptr;
bool PolicyRulesEngine::initialized = false;

bool PolicyRulesEngine::Initialize() {
    if (initialized) {
        return true;
    }

    policyDoc = new XMLDocument();
    
    // Try to load policy.xml from config directory
    std::string policyPath = "config/policy.xml";
    
    // If running from build directory, try different path
    if (!fs::exists(policyPath)) {
        policyPath = "../config/policy.xml";
    }
    if (!fs::exists(policyPath)) {
        policyPath = "../../config/policy.xml";
    }

    XMLError error = policyDoc->LoadFile(policyPath.c_str());
    if (error != XML_SUCCESS) {
        Logger::Warning("PolicyRulesEngine: Failed to load " + policyPath + " - using fallback rules");
        delete policyDoc;
        policyDoc = nullptr;
        initialized = true;
        return true;
    }

    Logger::Info("PolicyRulesEngine: Successfully loaded policy.xml");
    initialized = true;
    return true;
}

void PolicyRulesEngine::Shutdown() {
    if (policyDoc != nullptr) {
        delete policyDoc;
        policyDoc = nullptr;
    }
    initialized = false;
}

std::string PolicyRulesEngine::GetRiskByExtension(const std::string& extension) {
    if (policyDoc == nullptr) {
        // Fallback hardcoded risk levels
        std::string ext = extension;
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
        
        if (ext == ".exe" || ext == ".dll" || ext == ".bat" || ext == ".ps1") return "high";
        if (ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".zip") return "high";
        if (ext == ".pdf" || ext == ".json" || ext == ".xml") return "medium";
        if (ext == ".cpp" || ext == ".cs" || ext == ".java" || ext == ".py") return "medium";
        return "low";
    }

    XMLElement* root = policyDoc->RootElement();
    if (!root) return "low";

    XMLElement* extensionRules = root->FirstChildElement("extension_rules");
    if (!extensionRules) return "low";

    std::string ext = extension;
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

    for (XMLElement* rule = extensionRules->FirstChildElement("extension"); rule; rule = rule->NextSiblingElement("extension")) {
        const char* value = rule->Attribute("value");
        if (value && ext == value) {
            const char* risk = rule->Attribute("risk");
            return risk ? std::string(risk) : "low";
        }
    }

    // Check default
    XMLElement* defaultExt = extensionRules->FirstChildElement("default_extension");
    if (defaultExt) {
        const char* risk = defaultExt->Attribute("risk");
        return risk ? std::string(risk) : "medium";
    }

    return "low";
}

std::string PolicyRulesEngine::GetPolicyByExtension(const std::string& extension) {
    if (policyDoc == nullptr) {
        // Fallback hardcoded policies
        std::string ext = extension;
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
        
        if (ext == ".exe" || ext == ".dll" || ext == ".db" || ext == ".mdb") return "RESTRICTED";
        if (ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".zip") return "CONFIDENTIAL";
        if (ext == ".pdf" || ext == ".json" || ext == ".xml") return "CONFIDENTIAL";
        if (ext == ".cpp" || ext == ".cs" || ext == ".java" || ext == ".py") return "INTERNAL";
        return "PUBLIC";
    }

    XMLElement* root = policyDoc->RootElement();
    if (!root) return "PUBLIC";

    XMLElement* extensionRules = root->FirstChildElement("extension_rules");
    if (!extensionRules) return "PUBLIC";

    std::string ext = extension;
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

    for (XMLElement* rule = extensionRules->FirstChildElement("extension"); rule; rule = rule->NextSiblingElement("extension")) {
        const char* value = rule->Attribute("value");
        if (value && ext == value) {
            const char* policy = rule->Attribute("policy");
            return policy ? std::string(policy) : "INTERNAL";
        }
    }

    // Check default
    XMLElement* defaultExt = extensionRules->FirstChildElement("default_extension");
    if (defaultExt) {
        const char* policy = defaultExt->Attribute("policy");
        return policy ? std::string(policy) : "INTERNAL";
    }

    return "INTERNAL";
}

std::string PolicyRulesEngine::ScanContentForKeywords(const std::string& content) {
    if (policyDoc == nullptr) {
        // Fallback hardcoded keyword check
        std::string lowerContent = content;
        std::transform(lowerContent.begin(), lowerContent.end(), lowerContent.begin(), ::tolower);
        
        if (lowerContent.find("salary") != std::string::npos ||
            lowerContent.find("financial") != std::string::npos ||
            lowerContent.find("password") != std::string::npos ||
            lowerContent.find("secret") != std::string::npos) {
            return "high";
        }
        if (lowerContent.find("contract") != std::string::npos ||
            lowerContent.find("invoice") != std::string::npos ||
            lowerContent.find("customer") != std::string::npos) {
            return "medium";
        }
        return "low";
    }

    XMLElement* root = policyDoc->RootElement();
    if (!root) return "low";

    XMLElement* keywordRules = root->FirstChildElement("keyword_rules");
    if (!keywordRules) return "low";

    std::string lowerContent = content;
    std::transform(lowerContent.begin(), lowerContent.end(), lowerContent.begin(), ::tolower);

    // Track highest risk found
    std::string highestRisk = "low";

    for (XMLElement* rule = keywordRules->FirstChildElement("keyword"); rule; rule = rule->NextSiblingElement("keyword")) {
        const char* keyword = rule->Attribute("value");
        if (keyword && lowerContent.find(keyword) != std::string::npos) {
            const char* risk = rule->Attribute("risk");
            std::string riskLevel = risk ? std::string(risk) : "low";
            
            // Escalate to highest risk found
            if (riskLevel == "high" || (riskLevel == "medium" && highestRisk != "high")) {
                highestRisk = riskLevel;
            }
        }
    }

    return highestRisk;
}

bool PolicyRulesEngine::IsEncryptionRequiredForPolicy(const std::string& policy) {
    // RESTRICTED and CONFIDENTIAL require encryption
    return policy == "RESTRICTED" || policy == "CONFIDENTIAL";
}

std::string PolicyRulesEngine::DeterminePolicyFromRisk(
    const std::string& fileRisk,
    const std::string& contentRisk,
    const std::string& sharingScenario)
{
    // Use highest risk level between file and content
    std::string highestRisk = fileRisk;
    if ((fileRisk == "low" && contentRisk != "low") ||
        (fileRisk == "medium" && contentRisk == "high")) {
        highestRisk = contentRisk;
    }

    // Map risk to policy
    std::string basePolicy;
    if (highestRisk == "high") {
        basePolicy = "RESTRICTED";
    } else if (highestRisk == "medium") {
        basePolicy = "CONFIDENTIAL";
    } else {
        basePolicy = "INTERNAL";  // Default to at least INTERNAL for safety
    }

    // Escalate for external/public sharing
    if (sharingScenario == "external" && basePolicy != "RESTRICTED") {
        basePolicy = "CONFIDENTIAL";  // At least CONFIDENTIAL for external
    } else if (sharingScenario == "public") {
        basePolicy = "RESTRICTED";    // Maximum security for public
    }

    return basePolicy;
}

RuleAnalysisResult PolicyRulesEngine::AnalyzeFile(
    const std::string& fileName,
    const std::string& fileExtension,
    long long fileSizeBytes,
    const std::string& fileContent,
    const std::string& sharingScenario)
{
    RuleAnalysisResult result;

    // 1. Get risk from file extension
    std::string fileRisk = GetRiskByExtension(fileExtension);
    
    // 2. Get risk from file content keywords
    std::string contentRisk = ScanContentForKeywords(fileContent);
    
    // 3. Determine policy based on combined risk
    std::string determinedPolicy = DeterminePolicyFromRisk(fileRisk, contentRisk, sharingScenario);
    
    // 4. Check if file size requires escalation
    long long fileSizeMB = fileSizeBytes / (1024 * 1024);
    if (fileSizeMB > 100 && determinedPolicy == "PUBLIC") {
        determinedPolicy = "INTERNAL";  // Large files should be at least INTERNAL
    }

    result.recommendedPolicy = determinedPolicy;
    result.requiresEncryption = IsEncryptionRequiredForPolicy(determinedPolicy);
    result.riskLevel = fileRisk == "high" || contentRisk == "high" ? "high" : 
                       (fileRisk == "medium" || contentRisk == "medium") ? "medium" : "low";
    result.confidenceScore = 90;

    // Generate one-line reason
    std::stringstream reasonStream;
    
    if (!fileContent.empty() && contentRisk == "high") {
        reasonStream << "File contains sensitive keywords (high-risk content detected)";
    } else if (fileRisk == "high") {
        reasonStream << "File type " << fileExtension << " is inherently sensitive";
    } else if (sharingScenario == "external" && determinedPolicy != "PUBLIC") {
        reasonStream << "External sharing requires elevated security policy";
    } else if (fileSizeMB > 100) {
        reasonStream << "Large file (" << fileSizeMB << "MB) requires secure handling";
    } else if (sharingScenario == "public") {
        reasonStream << "Public sharing requires maximum security enforcement";
    } else {
        reasonStream << "Based on file type and content analysis";
    }

    result.reason = reasonStream.str();

    Logger::Debug("PolicyRulesEngine: " + fileName + " -> " + determinedPolicy + 
                  " (encrypt: " + (result.requiresEncryption ? "yes" : "no") + ")");

    return result;
}
