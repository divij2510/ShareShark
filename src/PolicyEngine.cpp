#include "PolicyEngine.h"
#include "Logger.h"
#include <sstream>

PolicyEngine::SecurityPolicy PolicyEngine::policies[4];
bool PolicyEngine::initialized = false;

void PolicyEngine::LoadPolicies(const std::string& xmlFilePath) {
    // Hard-coded policies for MVP
    policies[0] = {
        "PUBLIC",
        false,      // no encryption
        false,      // no read-only
        true,       // allow external
        0,          // no expiry
        "EDITOR",
        "File is classified as PUBLIC"
    };
    
    policies[1] = {
        "INTERNAL",
        false,      // no encryption required
        true,       // enforce read-only
        false,      // no external sharing
        30,         // 30 day expiry
        "VIEWER",
        "AI classified as INTERNAL - restrict to organization"
    };
    
    policies[2] = {
        "CONFIDENTIAL",
        true,       // require encryption
        true,       // read-only
        false,      // no external
        15,         // 15 day expiry
        "VIEWER",
        "AI classified as CONFIDENTIAL - strong controls required"
    };
    
    policies[3] = {
        "RESTRICTED",
        true,       // require encryption
        true,       // read-only
        false,      // no external
        7,          // 7 day expiry
        "VIEWER",
        "AI classified as RESTRICTED - maximum security controls"
    };
    
    initialized = true;
    Logger::Info("Policies loaded successfully");
}

PolicyEngine::SecurityPolicy PolicyEngine::GeneratePolicy(
    const GeminiClient::SensitivityAssessment& assessment,
    const std::string& sharingContext,
    const std::string& fileExtension) {
    
    SecurityPolicy policy = GetPolicyByClassification(assessment.classification);
    
    // Adjust based on sharing context
    if (sharingContext.find("external") != std::string::npos ||
        sharingContext.find("External") != std::string::npos) {
        policy.allowExternalSharing = false;
        policy.enableReadOnlyAccess = true;
    }
    
    if (sharingContext.find("public") != std::string::npos ||
        sharingContext.find("Public") != std::string::npos) {
        policy.allowExternalSharing = false;
        policy.expiryDays = std::min(policy.expiryDays, 7);  // Max 7 days for public
    }
    
    Logger::Info("Generating policy for classification: " + policy.classification);
    
    return policy;
}

PolicyEngine::SecurityPolicy PolicyEngine::GetPolicyByClassification(const std::string& classification) {
    for (int i = 0; i < 4; ++i) {
        if (policies[i].classification == classification) {
            return policies[i];
        }
    }
    
    // Default to INTERNAL if not found
    return policies[1];
}

PolicyEngine::SecurityPolicy PolicyEngine::GetPolicyByIndex(int index) {
    if (index >= 0 && index < 4) {
        return policies[index];
    }
    return policies[1];  // Default to INTERNAL
}

std::string PolicyEngine::ExplainPolicy(const SecurityPolicy& policy) {
    std::stringstream explanation;
    
    explanation << "\n=== SECURITY POLICY RECOMMENDATION ===\n\n";
    
    explanation << "CONTROLS TO ENABLE:\n";
    if (policy.requiresEncryption) {
        explanation << "  [+] Enable file encryption (AES-256)\n";
    }
    if (policy.enableReadOnlyAccess) {
        explanation << "  [+] Enforce read-only access\n";
    }
    if (!policy.allowExternalSharing) {
        explanation << "  [+] Restrict to organization (internal only)\n";
    }
    if (policy.expiryDays > 0) {
        explanation << "  [+] Set access expiry: " << policy.expiryDays << " days\n";
    }
    
    explanation << "\nRECOMMENDED ACCESS LEVEL: " << policy.recommendedAccessLevel << "\n";
    
    explanation << "\nAUDIT TRAIL:\n";
    explanation << "  " << policy.auditReason << "\n";
    
    explanation << "\n========================================\n";
    
    return explanation.str();
}

int PolicyEngine::getSensitivityThreshold(const std::string& classification) {
    if (classification == "PUBLIC") return 0;
    if (classification == "INTERNAL") return 25;
    if (classification == "CONFIDENTIAL") return 60;
    if (classification == "RESTRICTED") return 75;
    return 50;
}
