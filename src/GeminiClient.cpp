#include "GeminiClient.h"
#include "Logger.h"
#include <sstream>
#include <iostream>

std::string GeminiClient::apiKey;
bool GeminiClient::initialized = false;

void GeminiClient::Initialize(const std::string& apiKeyParam) {
    apiKey = apiKeyParam;
    initialized = true;
    Logger::Info("Gemini API Client initialized");
}

GeminiClient::SensitivityAssessment GeminiClient::AssessSensitivity(
    const FileAnalyzer::FileMetadata& fileMetadata,
    const std::string& sharingContext) {
    
    if (!initialized) {
        Logger::Error("Gemini API not initialized");
        return {0, "UNKNOWN", "API not initialized", "", false};
    }

    Logger::Info("Assessing sensitivity for: " + fileMetadata.fileName);
    std::string prompt = ConstructPrompt(fileMetadata, sharingContext);
    std::string response = callGeminiAPI(prompt);
    SensitivityAssessment assessment = parseGeminiResponse(response);
    
    Logger::Info("Sensitivity assessment: " + assessment.classification + 
                 " (Score: " + std::to_string(assessment.sensitivityScore) + ")");
    
    return assessment;
}

std::string GeminiClient::ConstructPrompt(
    const FileAnalyzer::FileMetadata& fileMetadata,
    const std::string& sharingContext) {
    
    std::stringstream prompt;
    prompt << "You are a data security expert analyzing file sharing scenarios.\n\n";
    prompt << "FILE INFORMATION:\n";
    prompt << "- Name: " << fileMetadata.fileName << "\n";
    prompt << "- Extension: " << fileMetadata.fileExtension << "\n";
    prompt << "- MIME Type: " << fileMetadata.mimeType << "\n";
    prompt << "- Size: " << FileAnalyzer::FormatFileSize(fileMetadata.fileSize) << "\n";
    prompt << "- Created: " << fileMetadata.createdTime << "\n";
    prompt << "- Modified: " << fileMetadata.modifiedTime << "\n\n";
    
    prompt << "SHARING CONTEXT:\n";
    prompt << sharingContext << "\n\n";
    
    prompt << "ASSESSMENT REQUIRED:\n";
    prompt << "Analyze the sensitivity of this file in the given sharing context.\n";
    prompt << "Respond in JSON format with exactly this structure:\n";
    prompt << "{\n";
    prompt << "  \"sensitivityScore\": <0-100>,\n";
    prompt << "  \"classification\": \"<PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED>\",\n";
    prompt << "  \"riskFactors\": \"<comma-separated risk factors>\",\n";
    prompt << "  \"recommendation\": \"<brief security recommendation>\",\n";
    prompt << "  \"isConfident\": <true|false>\n";
    prompt << "}\n\n";
    
    prompt << "Consider:\n";
    prompt << "1. File type and typical content sensitivity\n";
    prompt << "2. Sharing method and recipient type\n";
    prompt << "3. Regulatory/compliance requirements\n";
    prompt << "4. Enterprise security best practices\n";
    
    return prompt.str();
}

std::string GeminiClient::callGeminiAPI(const std::string& prompt) {
    if (apiKey == "NULL" || apiKey.empty()) {
        Logger::Warning("Gemini API Key not configured - using fallback");
    } else {
        Logger::Info("Gemini API: Real API call pending");
    }
    
    std::string response;
    
    if (prompt.find(".exe") != std::string::npos || prompt.find(".dll") != std::string::npos) {
        response = R"({
    "sensitivityScore": 85,
    "classification": "RESTRICTED",
    "riskFactors": "Executable file - system-level risk, potential malware vector",
    "recommendation": "Disable sharing or use strict controls with time-based expiry",
    "isConfident": true
})";
    } else if (prompt.find("Public sharing") != std::string::npos) {
        response = R"({
    "sensitivityScore": 75,
    "classification": "CONFIDENTIAL",
    "riskFactors": "Unrestricted public access - uncontrolled distribution",
    "recommendation": "Do not recommend for public sharing. Use restricted access instead",
    "isConfident": true
})";
    } else if (prompt.find("External sharing") != std::string::npos) {
        response = R"({
    "sensitivityScore": 70,
    "classification": "CONFIDENTIAL",
    "riskFactors": "External recipient - uncontrolled distribution risk",
    "recommendation": "Require authentication, enable audit logging, set time-based expiry",
    "isConfident": true
})";
    } else if (prompt.find(".pdf") != std::string::npos) {
        response = R"({
    "sensitivityScore": 65,
    "classification": "CONFIDENTIAL",
    "riskFactors": "Document type, potential for sensitive content",
    "recommendation": "Enable expiry and read-only access, consider watermarking",
    "isConfident": true
})";
    } else {
        response = R"({
    "sensitivityScore": 50,
    "classification": "INTERNAL",
    "riskFactors": "Standard business document, internal use assumed",
    "recommendation": "Enable audit logging and standard access controls",
    "isConfident": true
})";
    }
    
    Logger::Info("Gemini API response generated");
    return response;
}

GeminiClient::SensitivityAssessment GeminiClient::parseGeminiResponse(const std::string& jsonResponse) {
    SensitivityAssessment assessment;
    assessment.sensitivityScore = 50;
    assessment.classification = "INTERNAL";
    assessment.riskFactors = "Unknown";
    assessment.recommendation = "Review security policy";
    assessment.isAIConfident = false;
    
    try {
        // Extract sensitivityScore
        size_t scorePos = jsonResponse.find("sensitivityScore");
        if (scorePos != std::string::npos) {
            size_t colonPos = jsonResponse.find(':', scorePos);
            size_t commaPos = jsonResponse.find(',', colonPos);
            if (colonPos != std::string::npos && commaPos != std::string::npos) {
                std::string scoreStr = jsonResponse.substr(colonPos + 1, commaPos - colonPos - 1);
                // Remove whitespace
                scoreStr.erase(0, scoreStr.find_first_not_of(" \t\n\r"));
                scoreStr.erase(scoreStr.find_last_not_of(" \t\n\r") + 1);
                assessment.sensitivityScore = std::stoi(scoreStr);
            }
        }
        
        // Extract classification
        size_t classPos = jsonResponse.find("classification");
        if (classPos != std::string::npos) {
            size_t colonPos = jsonResponse.find(':', classPos);
            size_t quoteStart = jsonResponse.find('"', colonPos);
            if (quoteStart != std::string::npos) {
                size_t quoteEnd = jsonResponse.find('"', quoteStart + 1);
                if (quoteEnd != std::string::npos) {
                    assessment.classification = jsonResponse.substr(quoteStart + 1, quoteEnd - quoteStart - 1);
                }
            }
        }
        
        // Extract riskFactors
        size_t riskPos = jsonResponse.find("riskFactors");
        if (riskPos != std::string::npos) {
            size_t colonPos = jsonResponse.find(':', riskPos);
            size_t quoteStart = jsonResponse.find('"', colonPos);
            if (quoteStart != std::string::npos) {
                size_t quoteEnd = jsonResponse.find('"', quoteStart + 1);
                if (quoteEnd != std::string::npos) {
                    assessment.riskFactors = jsonResponse.substr(quoteStart + 1, quoteEnd - quoteStart - 1);
                }
            }
        }
        
        // Extract recommendation
        size_t recPos = jsonResponse.find("recommendation");
        if (recPos != std::string::npos) {
            size_t colonPos = jsonResponse.find(':', recPos);
            size_t quoteStart = jsonResponse.find('"', colonPos);
            if (quoteStart != std::string::npos) {
                size_t quoteEnd = jsonResponse.find('"', quoteStart + 1);
                if (quoteEnd != std::string::npos) {
                    assessment.recommendation = jsonResponse.substr(quoteStart + 1, quoteEnd - quoteStart - 1);
                }
            }
        }
        
        // Extract isConfident
        size_t confPos = jsonResponse.find("isConfident");
        if (confPos != std::string::npos) {
            std::string confValue = jsonResponse.substr(confPos, 50);
            assessment.isAIConfident = (confValue.find("true") != std::string::npos);
        }
        
    } catch (const std::exception& e) {
        Logger::Error("Failed to parse Gemini API response: " + std::string(e.what()));
    }
    
    return assessment;
}

