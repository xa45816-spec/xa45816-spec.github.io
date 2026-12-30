#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <map>

struct ImageItem {
    std::string source;   // APK entry (pak / sth / res file)
    std::string path;     // inner path inside pak, or APK path
    std::string kind;     // FTC, WEBP, PNG, BMP, ICO, STH-FTC, MIP0
    int apkIndex = -1;    // zip entry index in APK
    // location inside a pak (possibly nested one level)
    bool inPak = false;
    uint32_t pakEntryOff = 0, pakEntrySize = 0, pakEntryZip = 0, pakEntryZsize = 0;      // nested pak location in outer pak (0 = top pak is apk entry)
    uint32_t off = 0, size = 0;                      // entry data location in (inner) pak
    uint32_t zipFlag = 0, zsize = 0;
    uint32_t fileOff = 0;                            // for STH embedded: offset in apk entry file
    // paired mip0 (same pak)
    bool hasMip0 = false;
    int mip0Item = -1; // index into mip0Items_
    // ftc header info (filled at index time when cheap)
    int w = 0, h = 0, fmt = -1, mips = 0;
    uint32_t rawSize = 0;
};

struct Decoded {
    int w = 0, h = 0;
    std::vector<uint8_t> rgba; // w*h*4
    std::string note;
    bool ok = false;
};

class ApkImages {
public:
    bool load(const std::string& apkPath, std::string& err);
    const std::vector<ImageItem>& items() const { return items_; }
    // raw bytes of the item as stored (ftc/webp/png...)
    std::vector<uint8_t> rawBytes(const ImageItem& it);
    // decode FTC/STH-FTC/MIP0 to RGBA; returns ok=false for webp/png (use WIC)
    Decoded decodeFtc(const ImageItem& it);
    std::string apkPath_;
    struct ZipEnt{int idx; std::string name; int method;};
    const std::vector<ZipEnt>& zipEntries() const { return zipEnts_; }
    std::vector<uint8_t> extractEntry(int idx){ return zipExtract(idx); }
private:
    std::vector<uint8_t> apk_;                 // whole APK in memory
    std::vector<ImageItem> items_;
    std::vector<ImageItem> mip0Items_;
    std::vector<ZipEnt> zipEnts_;
    // cache of extracted pak data by apk index
    std::map<int, std::vector<uint8_t>> pakCache_;
    std::vector<uint8_t> zipExtract(int index);
    const std::vector<uint8_t>& pakData(int apkIndex);
    void indexPak(const std::vector<uint8_t>& data, int apkIndex, const std::string& srcName,
                  uint32_t nestedOff, uint32_t nestedSize, uint32_t nestedZip, uint32_t nestedZsize, int depth);
};

std::string lowerExt(const std::string& p);
