#pragma once

#include <string>
#include "GeminiClient.h"

class PolicyEngine {
public:
    struct SecurityPolicy {
        std::string classification;           // PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED
        bool requiresEncryption;              // Whether file must be encrypted
        bool enableReadOnlyAccess;            // Whether to enforce read-only
        bool allowExternalSharing;            // Whether external sharing is allowed
        int expiryDays;                       // Days until access expires (0 = no expiry)
        std::string recommendedAccessLevel;   // VIEWER, EDITOR
        std::string auditReason;              // Explanation of policy decision
    };

    // Load policies from XML configuration
    static void LoadPolicies(const std::string& xmlFilePath);
    
    // Generate policy based on AI assessment
    static SecurityPolicy GeneratePolicy(
        const GeminiClient::SensitivityAssessment& assessment,
        const std::string& sharingContext,
        const std::string& fileExtension);
    
    // Get policy by classification name
    static SecurityPolicy GetPolicyByClassification(const std::string& classification);
    
    // Get policy by index (0-3)
    static SecurityPolicy GetPolicyByIndex(int index);
    
    // Explain policy decision
    static std::string ExplainPolicy(const SecurityPolicy& policy);

private:
    static SecurityPolicy policies[4];
    static bool initialized;
    static int getSensitivityThreshold(const std::string& classification);
};
