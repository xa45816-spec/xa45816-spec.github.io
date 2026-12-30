#pragma once
#include <cstdint>
#include <vector>
// Encode RGBA (w*h*4) to ETC2 RGB8 (8 bytes/block) or ETC2 RGBA8 (16 bytes/block)
std::vector<uint8_t> encodeEtc2Rgb(const uint8_t* rgba,int w,int h);
std::vector<uint8_t> encodeEtc2Rgba(const uint8_t* rgba,int w,int h);
