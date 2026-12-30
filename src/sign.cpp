#include <array>
#include "sign.h"
#include "repack.h"
#include <cstring>
#include <fstream>
#include <algorithm>

static void put32(std::vector<uint8_t>& v,uint32_t x){v.push_back(x);v.push_back(x>>8);v.push_back(x>>16);v.push_back(x>>24);}
static void put64(std::vector<uint8_t>& v,uint64_t x){for(int i=0;i<8;i++)v.push_back((uint8_t)(x>>(8*i)));}
static uint32_t get32(const uint8_t* p){uint32_t v;memcpy(&v,p,4);return v;}
static void set32(uint8_t* p,uint32_t x){memcpy(p,&x,4);}
// length-prefixed field
static void putLP(std::vector<uint8_t>& v,const std::vector<uint8_t>& data){
    put32(v,(uint32_t)data.size());
    v.insert(v.end(),data.begin(),data.end());
}

static std::vector<uint8_t> contentDigest(const std::vector<uint8_t>& apk,
                                          uint32_t cdOff,uint32_t cdSize,uint32_t eocdOff,
                                          uint32_t signingBlockOff){
    // sections: [0,cdOff) entries, [cdOff,cdOff+cdSize) CD, EOCD with cdOff=signingBlockOff
    struct Sec{const uint8_t* p;size_t n;};
    std::vector<uint8_t> eocd(apk.begin()+eocdOff,apk.end());
    set32(&eocd[16],signingBlockOff);
    Sec secs[3]={{apk.data(),cdOff},{apk.data()+cdOff,cdSize},{eocd.data(),eocd.size()}};
    std::vector<std::array<uint8_t,32>> chunkDigests;
    const size_t CHUNK=1<<20;
    for(auto& s:secs){
        size_t off=0;
        while(off<s.n){
            size_t len=std::min(CHUNK,s.n-off);
            std::vector<uint8_t> buf;
            buf.reserve(5+len);
            buf.push_back(0xa5);
            put32(buf,(uint32_t)len);
            buf.insert(buf.end(),s.p+off,s.p+off+len);
            std::array<uint8_t,32> d; sha256(buf.data(),buf.size(),d.data());
            chunkDigests.push_back(d);
            off+=len;
        }
        if(s.n==0){
            std::vector<uint8_t> buf; buf.push_back(0xa5); put32(buf,0);
            std::array<uint8_t,32> d; sha256(buf.data(),buf.size(),d.data());
            chunkDigests.push_back(d);
        }
    }
    std::vector<uint8_t> top;
    top.push_back(0x5a);
    put32(top,(uint32_t)chunkDigests.size());
    for(auto& d:chunkDigests)top.insert(top.end(),d.begin(),d.end());
    std::vector<uint8_t> out(32);
    sha256(top.data(),top.size(),out.data());
    return out;
}

bool signApkV2(const std::string& apkPath,const std::vector<uint8_t>& certDer,
               const std::vector<uint8_t>& spkiDer,
               const std::function<std::vector<uint8_t>(const std::vector<uint8_t>&)>& signFn,
               std::string& err){
    std::ifstream f(apkPath,std::ios::binary|std::ios::ate);
    if(!f){err="sign: cannot open";return false;}
    size_t sz=(size_t)f.tellg(); f.seekg(0);
    std::vector<uint8_t> apk(sz);
    if(!f.read((char*)apk.data(),sz)){err="sign: read";return false;}
    f.close();
    // find EOCD
    int eocdOff=-1;
    for(int i=(int)sz-22;i>=0&&i>=(int)sz-66000;i--){
        if(get32(&apk[i])==0x06054b50){eocdOff=i;break;}
    }
    if(eocdOff<0){err="sign: no EOCD";return false;}
    uint32_t cdSize=get32(&apk[eocdOff+12]);
    uint32_t cdOff=get32(&apk[eocdOff+16]);
    if(cdOff+cdSize!=(uint32_t)eocdOff){err="sign: CD not before EOCD";return false;}

    const uint32_t ALG_RSA_PKCS1_SHA256=0x0103;
    // signer block size estimation: build signed data with placeholder digest first
    // (digest length fixed 32, signature length = key size; get via signing dummy later)
    auto buildSignedData=[&](const std::vector<uint8_t>& digest){
        std::vector<uint8_t> digests,certs,attrs,signedData;
        std::vector<uint8_t> oneDigest;
        put32(oneDigest,ALG_RSA_PKCS1_SHA256);
        putLP(oneDigest,digest);
        putLP(digests,oneDigest);
        putLP(certs,certDer);
        putLP(signedData,digests);
        putLP(signedData,certs);
        putLP(signedData,attrs);
        return signedData;
    };
    // signing block offset = cdOff (block inserted where CD was)
    auto digest=contentDigest(apk,cdOff,cdSize,eocdOff,cdOff);
    auto signedData=buildSignedData(digest);
    auto signature=signFn(signedData);
    if(signature.empty()){err="sign: signing failed";return false;}
    std::vector<uint8_t> signatures,oneSig,signer,signers;
    put32(oneSig,ALG_RSA_PKCS1_SHA256);
    putLP(oneSig,signature);
    putLP(signatures,oneSig);
    putLP(signer,signedData);
    putLP(signer,signatures);
    putLP(signer,spkiDer);
    putLP(signers,signer);
    // v2 block value = signers sequence
    std::vector<uint8_t> block;
    uint64_t pairLen=4+signers.size();
    uint64_t storedSize=pairLen+32; // total block size minus first size field
    put64(block,storedSize);
    put64(block,pairLen);
    put32(block,0x7109871a);
    block.insert(block.end(),signers.begin(),signers.end());
    put64(block,storedSize);
    const char* magic="APK Sig Block 42";
    block.insert(block.end(),magic,magic+16);

    std::string tmpPath=apkPath+".signed.tmp";
    std::ofstream o(tmpPath,std::ios::binary);
    if(!o){err="sign: cannot create tmp";return false;}
    o.write((char*)apk.data(),cdOff);
    o.write((char*)block.data(),block.size());
    o.write((char*)apk.data()+cdOff,cdSize);
    std::vector<uint8_t> eocd(apk.begin()+eocdOff,apk.end());
    // CD offset stays cdOff+blockSize in file; EOCD field must point to actual CD start
    set32(&eocd[16],cdOff+(uint32_t)block.size());
    o.write((char*)eocd.data(),eocd.size());
    o.close();
    if(!o){err="sign: write";return false;}
    if(std::rename(tmpPath.c_str(),apkPath.c_str())!=0){
        std::remove(apkPath.c_str());
        if(std::rename(tmpPath.c_str(),apkPath.c_str())!=0){err="sign: rename";return false;}
    }
    return true;
}
