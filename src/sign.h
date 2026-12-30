#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <functional>

// Insert APK Signature Scheme v2 block into an unsigned APK (in place).
// signFn receives signed-data bytes, returns RSA PKCS#1 v1.5 SHA-256 signature.
bool signApkV2(const std::string& apkPath,
               const std::vector<uint8_t>& certDer,
               const std::vector<uint8_t>& spkiDer,
               const std::function<std::vector<uint8_t>(const std::vector<uint8_t>&)>& signFn,
               std::string& err);
