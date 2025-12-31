# 🦈 ShareShark

**AI-Powered Data Security & Policy Enforcement System** — A Windows desktop application that automatically analyzes files, recommends security policies, and enforces encryption for safe sharing.

## 📌 What Is ShareShark?

ShareShark is a **mini-project learning tool** built in C++17 that explores how enterprise data loss prevention (DLP) systems work. When you share a sensitive file, it:

1. **Analyzes your file** - Extracts name, type, size, and scans content for sensitive keywords
2. **Recommends a policy** - Automatically suggests the right security level (Public → Internal → Confidential → Restricted)
3. **Enforces encryption** - Packages your file with AES-256 encryption if needed
4. **Controls access** - Adds expiry dates and read-only restrictions to protected files

The system uses an **XML-based policy engine** (not ML) to make intelligent but rule-based decisions. The Gemini API integration is a *placeholder* showing what a real ML model could do—currently it falls back to hardcoded intelligent responses.

## 🎯 The Problem It Addresses

Real problem: **Users don't think about data security when sharing files.**
- A spreadsheet with employee salaries gets sent to the wrong person
- A confidential contract gets shared via public email
- A source code file gets exposed accidentally

ShareShark shows how *automatic* policy enforcement could prevent these accidents by:
- Detecting sensitive content without user input
- Forcing encryption for risky file types
- Expiring access after 7-30 days
- Creating an audit trail of who accessed what

## 🚀 Key Features

✨ **XML-Based Policy Engine** (60+ configurable rules)
- Keyword detection (salary, financial, password, proprietary, etc.)
- File extension risk assessment (40+ file types)
- Sharing scenario awareness (internal/external/public)
- One-line reasoning for every policy decision

🔐 **AES-256 Encryption with PBKDF2**
- Industry-standard encryption for sensitive files
- Password-protected access
- Metadata embedded in protected files

📦 **Protected File Format (.spkg)**
- ShareShark Protected file container
- 256-byte policy header with metadata
- Original file content (encrypted if needed)
- Built-in expiry and access control

🎯 **Three Smart Workflows**
1. **AI-Recommended Protection** - File analysis → automatic policy selection
2. **Create Protected File to Send** - Manual policy selection from presets
3. **Access Protected File** - Automatic policy verification before decryption

## 🛠️ System Requirements

- Windows 10 or 11 (64-bit)
- Visual Studio 2022
- CMake
- OpenSSL 3.x

## 📖 Quick Start Guide

### Step 1: Clone or Download Project

```powershell
# Option A: Clone with Git
git clone <repository-url>
cd ShareShark

# Option B: Download as ZIP
# Extract to desired location, navigate to folder
```

### Step 2: Build the Project

```powershell
# Navigate to project root
cd S:\Desktop\ShareShark  # or wherever you extracted it

# Create and enter build directory
mkdir build
cd build

# Generate build files
cmake ..

# Compile (Release mode, optimized)
cmake --build . --config Release
```

### Step 3: Run ShareShark

```powershell
# From the project root directory
.\build\bin\Release\ShareShark.exe
```

**You should see:**
```
============================================================
   [*] ShareShark - AI-Powered Data Security
   Analyze - Assess - Recommend - Protect
============================================================

============== MAIN MENU ===============
  1. AI-Recommended Protection
  2. Create Protected File to Send
  3. Access Protected File
  4. View Recent Logs
  5. Exit
========================================

Select option (1-5):
```

## 🎮 How to Use

### Workflow 1: AI-Recommended Protection
```
1. Select option 1
2. Enter file path (e.g., ./salary_document.xlsx)
3. Choose sharing scenario:
   - 1 = Internal (within organization)
   - 2 = External (trusted partner)
   - 3 = Public (unrestricted)
4. System analyzes and recommends policy
5. Enter output path (e.g., salary_protected.spkg)
6. Enter password if encryption required
7. Done! File is protected and ready to share
```

### Workflow 2: Create Protected File to Send
```
1. Select option 2
2. Enter file path
3. Choose policy preset:
   - 1 = PUBLIC (no encryption, permanent)
   - 2 = INTERNAL (no encryption, 30 days)
   - 3 = CONFIDENTIAL (encrypted, 15 days)
   - 4 = RESTRICTED (encrypted, 7 days)
4. Enter output path
5. Enter password if selected policy requires encryption
6. Done! Ready to send securely
```

### Workflow 3: Access Protected File
```
1. Select option 3
2. Enter protected file path (the .spkg file you received)
3. System checks if file is still accessible (not expired)
4. Enter decryption password if file is encrypted
5. Enter where to extract the file
6. Done! Original file is extracted
```

## 📁 Project Structure

```
ShareShark/
├── src/
│   ├── main.cpp                    # Application entry point & workflows
│   ├── Logger.cpp                  # Thread-safe audit logging
│   ├── FileAnalyzer.cpp            # File metadata extraction
│   ├── CryptoEngine.cpp            # AES-256 encryption/decryption
│   ├── PolicyEngine.cpp            # 4 policy presets & explanations
│   ├── PolicyRulesEngine.cpp       # XML-based rule parsing & analysis
│   ├── GeminiClient.cpp            # AI integration (fallback responses)
│   └── ProtectedFileManager.cpp    # .spkg file creation & extraction
├── include/
│   ├── *.h                         # Corresponding headers
│   └── Config.h                    # Constants & configuration
├── config/
│   └── policy.xml                  # 60+ policy rules (edit to customize!)
├── third_party/
│   └── tinyxml2/                   # XML parsing library
├── CMakeLists.txt                  # Build configuration
└── README.md                        # This file
```

## 🔧 Common Issues & Solutions

### "OpenSSL not found"
**Solution**: Make sure `OPENSSL_DIR` environment variable is set correctly
```powershell
# Check current value
$env:OPENSSL_DIR

# Set if missing
$env:OPENSSL_DIR = "C:\Program Files\FireDaemon OpenSSL 3"
```

### "CMake not found"
**Solution**: Add CMake to PATH or restart terminal after installation
```powershell
# Verify CMake works
cmake --version
```

### "Cannot open file 'ShareShark.exe'"
**Solution**: The file might be locked by antivirus. Try:
1. Close all instances: `taskkill /IM ShareShark.exe /F`
2. Rebuild: `cmake --build . --config Release`

### Build fails with C++ errors
**Solution**: Make sure Visual Studio 2022 is fully installed with C++ tools:
- Open Visual Studio Installer
- Click Modify
- Check "Desktop development with C++"
- Install

## 📜 License

This is an educational/learning project. Feel free to fork, modify, and learn from it.

## 🤝 Contributing

This is a mini-project for learning C++. Suggestions and improvements welcome!

## 📞 Questions?

Feel free to open an issue or check the documentation in the project.

---

**Built with**: C++17 | OpenSSL 3.x | TinyXML-2 | Windows Win32 APIs  
**Date**: January 2026  
**Status**: Complete learning project ✓

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    User Interface (CLI)                 │
└────────────────────┬────────────────────────────────────┘
                     │
         ┌───────────┴────────────┐
         │                        │
    ┌────▼─────────┐        ┌────▼──────────┐
    │File Analyzer │        │Crypto Engine  │
    │(Win32 APIs)  │        │(OpenSSL)      │
    └────┬─────────┘        └────┬──────────┘
         │                       │
    ┌────▼───────────────────────▼────┐
    │      Gemini AI Client (API)      │
    │   - Sensitivity Assessment       │
    │   - Risk Factor Analysis         │
    │   - Advisory Recommendations     │
    └────┬───────────────────────────┬─┘
         │                           │
    ┌────▼──────────┐          ┌─────▼──────────┐
    │Policy Engine  │          │    Logger      │
    │(Deterministic)│          │(Audit Trail)   │
    └────┬──────────┘          └────────────────┘
         │
    ┌────▼──────────────────────────┐
    │  Enforceable Recommendations   │
    │  - Read-Only Access            │
    │  - Expiry Controls             │
    │  - Encryption Requirement      │
    │  - Access Revocation           │
    └────────────────────────────────┘
```

### Data Flow

```
User Input
    ↓
File Path + Sharing Context
    ↓
[FileAnalyzer] → Extract Metadata (name, size, extension, dates)
    ↓
[GeminiClient] → AI Assessment (sensitivity score, classification)
    ↓
[PolicyEngine] → Deterministic Rules (apply business logic)
    ↓
[Recommendation] → Security Controls (encryption, expiry, access level)
    ↓
[CryptoEngine] → Optional File Encryption (AES-256)
    ↓
[Logger] → Audit Trail (all decisions logged)
```

## 🔑 Core Modules

### 1. **FileAnalyzer** - Win32-Based Metadata Extraction
Extracts file properties using Windows APIs:
- File name, extension, MIME type
- File size with human-readable formatting
- Creation/modification timestamps
- Access permissions

**Why Win32 APIs?**
- Direct OS integration without external dependencies
- Accurate NTFS file metadata
- Performance for enterprise-scale operations

### 2. **GeminiClient** - AI-Powered Sensitivity Assessment
Calls Google Gemini API to evaluate data sensitivity:
- Constructs context-aware prompts
- Parses JSON responses
- Returns sensitivity scores (0-100) and classifications

**Classification Levels:**
- `PUBLIC` (0-30): Safe for unrestricted sharing
- `INTERNAL` (31-60): Organization-only, no external sharing
- `CONFIDENTIAL` (61-85): Requires encryption, limited access
- `RESTRICTED` (86-100): Maximum controls, short expiry

### 3. **PolicyEngine** - Deterministic Policy Enforcement
**Core Philosophy:** *AI informs, policies enforce.*

Takes AI assessment and applies business rules from `policies.xml`:
- Sensitivity-based thresholds
- File type specific policies
- Sharing context adjustments
- Generates concrete, enforceable recommendations

### 4. **CryptoEngine** - AES-256 Encryption
Secure file encryption using OpenSSL:
- AES-256-CBC mode
- PBKDF2 key derivation (100,000 iterations)
- Random salt + IV per file
- Binary-safe implementation

**Encryption Flow:**
```
Password → PBKDF2 KDF → Key (256-bit)
Random Salt (16 bytes)
Random IV (16 bytes)
File Content → AES-256-CBC → Encrypted Output
Format: [Salt:16B][IV:16B][Ciphertext:variable]
```

### 5. **Logger** - Audit Trail
Thread-safe logging with:
- Timestamp precision (milliseconds)
- Log levels (DEBUG, INFO, WARN, ERROR, CRITICAL)
- File + console output
- Comprehensive audit trail for compliance
