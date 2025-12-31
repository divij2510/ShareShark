#pragma once

#include <string>
#include <vector>
#include "FileAnalyzer.h"

/**
 * @class GeminiClient
 * @brief Interface to Google Gemini API for AI-powered sensitivity assessment
 * 
 * Constructs prompts with file metadata and sharing context,
 * calls Gemini API via WinHTTP, and parses JSON responses.
 * 
 * NOTE: AI is ADVISORY ONLY. All enforcement is deterministic.
 */
class GeminiClient {
public:
    /**
     * @struct SensitivityAssessment
     * @brief AI-generated assessment of data sensitivity
     */
    struct SensitivityAssessment {
        int sensitivityScore;  // 0-100, where 100 is most sensitive
        std::string classification;  // PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED
        std::string riskFactors;
        std::string recommendation;
        bool isAIConfident;
    };

    /**
     * @brief Initialize API client with Gemini API key
     * @param apiKey Your Gemini API key from Google Cloud
     */
    static void Initialize(const std::string& apiKey);

    /**
     * @brief Assess data sensitivity using Gemini AI
     * @param fileMetadata File metadata from FileAnalyzer
     * @param sharingContext User's sharing scenario (internal/external, method)
     * @return SensitivityAssessment from AI
     * 
     * This method:
     * 1. Constructs a detailed prompt with file info and context
     * 2. Calls Gemini API via WinHTTP
     * 3. Parses JSON response
     * 4. Returns structured assessment
     */
    static SensitivityAssessment AssessSensitivity(
        const FileAnalyzer::FileMetadata& fileMetadata,
        const std::string& sharingContext
    );

    /**
     * @brief Construct prompt for Gemini based on file and context
     * @param fileMetadata File information
     * @param sharingContext Sharing scenario
     * @return Formatted prompt string for API
     */
    static std::string ConstructPrompt(
        const FileAnalyzer::FileMetadata& fileMetadata,
        const std::string& sharingContext
    );

private:
    static std::string apiKey;
    static bool initialized;
    static std::string callGeminiAPI(const std::string& prompt);
    static SensitivityAssessment parseGeminiResponse(const std::string& jsonResponse);
};
