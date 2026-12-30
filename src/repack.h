#pragma once
#include "core.h"
#include <functional>

struct Replacement {
    int item = -1;                    // index into items()
    Decoded image;                    // for FTC / STH-FTC (RGBA, original dims)
    std::vector<uint8_t> fileBytes;   // for WEBP/PNG/BMP/JPG/ICO (encoded file)
};

// Rebuild APK with replacements applied. Output is unsigned; sign afterwards.
bool saveModifiedApk(ApkImages& app, const std::string& outPath,
                     const std::vector<Replacement>& reps, std::string& err,
                     const std::function<void(const std::string&)>& progress);

// SHA-256 hex (also used for bundle-index update)
std::string sha256Hex(const uint8_t* data, size_t n);
void sha256(const uint8_t* data, size_t n, uint8_t out[32]);
