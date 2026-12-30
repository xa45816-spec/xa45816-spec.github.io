#include "repack.h"
#include "etc_encode.h"
#include <cstring>
#include <cmath>
#include <algorithm>
#include <fstream>
#include <map>
extern "C" {
#include "third_party/miniz.h"
typedef struct ZSTD_CCtx_s ZSTD_CCtx;
size_t ZSTD_compress(void*,size_t,const void*,size_t,int);
size_t ZSTD_compressBound(size_t);
unsigned ZSTD_isError(size_t);
typedef struct ZSTD_DStream_s ZSTD_DStream;
typedef struct { const void* src; size_t size; size_t pos; } ZSTD_inBuffer;
typedef struct { void* dst; size_t size; size_t pos; } ZSTD_outBuffer;
ZSTD_DStream* ZSTD_createDStream(void);
size_t ZSTD_freeDStream(ZSTD_DStream*);
size_t ZSTD_initDStream(ZSTD_DStream*);
size_t ZSTD_decompressStream(ZSTD_DStream*, ZSTD_outBuffer*, ZSTD_inBuffer*);
}

static uint32_t rd32(const uint8_t* p){uint32_t v;memcpy(&v,p,4);return v;}
static uint16_t rd16(const uint8_t* p){uint16_t v;memcpy(&v,p,2);return v;}
static void wr32(std::vector<uint8_t>& v,uint32_t x){v.push_back(x);v.push_back(x>>8);v.push_back(x>>16);v.push_back(x>>24);}
static void wr16(std::vector<uint8_t>& v,uint16_t x){v.push_back(x);v.push_back(x>>8);}
static void put32(uint8_t* p,uint32_t x){memcpy(p,&x,4);}

// ---------------- SHA-256 ----------------
static const uint32_t K256[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
void sha256(const uint8_t* data,size_t n,uint8_t out[32]){
    uint32_t h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    auto rotr=[](uint32_t x,int r){return (x>>r)|(x<<(32-r));};
    std::vector<uint8_t> msg(data,data+n);
    uint64_t bits=(uint64_t)n*8;
    msg.push_back(0x80);
    while(msg.size()%64!=56) msg.push_back(0);
    for(int i=7;i>=0;i--) msg.push_back((uint8_t)(bits>>(8*i)));
    for(size_t off=0;off<msg.size();off+=64){
        uint32_t w[64];
        for(int i=0;i<16;i++) w[i]=(msg[off+i*4]<<24)|(msg[off+i*4+1]<<16)|(msg[off+i*4+2]<<8)|msg[off+i*4+3];
        for(int i=16;i<64;i++){
            uint32_t s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
            w[i]=w[i-16]+s0+w[i-7]+s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;i++){
            uint32_t S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
            uint32_t ch=(e&f)^(~e&g);
            uint32_t t1=hh+S1+ch+K256[i]+w[i];
            uint32_t S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
            uint32_t mj=(a&b)^(a&c)^(b&c);
            uint32_t t2=S0+mj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    for(int i=0;i<8;i++){out[i*4]=h[i]>>24;out[i*4+1]=h[i]>>16;out[i*4+2]=h[i]>>8;out[i*4+3]=h[i];}
}
std::string sha256Hex(const uint8_t* data,size_t n){
    uint8_t d[32]; sha256(data,n,d);
    char buf[65]; for(int i=0;i<32;i++) snprintf(buf+i*2,3,"%02x",d[i]);
    return buf;
}

// ---------------- helpers ----------------
static std::vector<uint8_t> zstdCompress(const uint8_t* d,size_t n){
    std::vector<uint8_t> out(ZSTD_compressBound(n));
    size_t r=ZSTD_compress(out.data(),out.size(),d,n,19);
    if(ZSTD_isError(r)) return {};
    out.resize(r); return out;
}
static Decoded downscaleHalf(const Decoded& in){
    Decoded out; out.w=std::max(1,in.w/2); out.h=std::max(1,in.h/2); out.ok=true;
    out.rgba.assign((size_t)out.w*out.h*4,0);
    for(int y=0;y<out.h;y++)for(int x=0;x<out.w;x++){
        long sum[4]={0,0,0,0}; int cnt=0;
        for(int dy=0;dy<2;dy++)for(int dx=0;dx<2;dx++){
            int sx=std::min(in.w-1,x*2+dx), sy=std::min(in.h-1,y*2+dy);
            const uint8_t* p=&in.rgba[((size_t)sy*in.w+sx)*4];
            for(int c=0;c<4;c++)sum[c]+=p[c];
            cnt++;
        }
        uint8_t* q=&out.rgba[((size_t)y*out.w+x)*4];
        for(int c=0;c<4;c++)q[c]=(uint8_t)(sum[c]/cnt);
    }
    return out;
}

// Encode one mip level according to base format family / bpp of original
static std::vector<uint8_t> encodeLevel(const Decoded& img,int baseFmt,double bpp){
    bool etcFamily=(baseFmt==0x19||baseFmt==0x1b||baseFmt==0x1d||baseFmt==0x1e||baseFmt==0x1f||baseFmt==0x21||baseFmt==0x22);
    if(etcFamily || (bpp>0.4&&bpp<0.6) || (bpp>0.9&&bpp<1.1&&baseFmt>=0x19)){
        if(bpp>0.75) return encodeEtc2Rgba(img.rgba.data(),img.w,img.h);
        return encodeEtc2Rgb(img.rgba.data(),img.w,img.h);
    }
    std::vector<uint8_t> out;
    if(bpp>3.5){ out=img.rgba; }
    else if(bpp>1.75){ for(size_t i=0;i<img.rgba.size();i+=4){out.push_back(img.rgba[i]);out.push_back(img.rgba[i+1]);} }
    else if(bpp>0.9){ for(size_t i=0;i<img.rgba.size();i+=4)out.push_back(img.rgba[i]); }
    else if(bpp>7){ for(uint8_t v:img.rgba){out.push_back(v);out.push_back(v);} }
    else if(bpp>2.75){ for(size_t i=0;i<img.rgba.size();i+=4){out.push_back(img.rgba[i]);out.push_back(img.rgba[i+1]);out.push_back(img.rgba[i+2]);} }
    else out=img.rgba;
    return out;
}

// Build new FTC bytes (+ optional new MIP0 bytes) from replacement image.
// origRaw: original ftc. Returns false on unsupported.
static bool buildFtc(const std::vector<uint8_t>& origRaw,const Decoded& img,
                     std::vector<uint8_t>& newFtc,std::vector<uint8_t>& newMip0,std::string& err){
    if(origRaw.size()<20||memcmp(origRaw.data(),"FTC5",4)!=0){err="not FTC5";return false;}
    uint32_t total=rd32(&origRaw[4]); uint32_t b=rd32(&origRaw[8]);
    int w=rd16(&origRaw[12]),h=rd16(&origRaw[14]),fmt=rd16(&origRaw[16]),mips=rd16(&origRaw[18]);
    Decoded img2=img;
    if(img.w==w/2&&img.h==h/2){
        // half-res (streamed preview) -> upscale 2x
        Decoded up; up.w=w; up.h=h; up.ok=true; up.rgba.assign((size_t)w*h*4,0);
        for(int y=0;y<h;y++)for(int x=0;x<w;x++)
            memcpy(&up.rgba[((size_t)y*w+x)*4],&img.rgba[((size_t)(y/2)*img.w+(x/2))*4],4);
        img2=up;
    }
    if(img2.w!=w||img2.h!=h){err="dimensions must match original";return false;}
    const Decoded& imgRef=img2;
    if(mips<=0||mips>16)mips=1;
    int slices=1; bool streamed=false;
    if(fmt>=0x100&&b>0&&b<=64&&total%b==0)slices=(int)b;
    else if(fmt&0x80)streamed=true;
    int baseFmt=fmt&0x7f;
    double bpp;
    {
        // estimate from original total
        int sw=streamed?w/2:w, sh=streamed?h/2:h;
        double chainFactor=(mips>1)?1.3333:1.0;
        bpp=(double)(total/slices)/(sw*sh)/chainFactor;
        // snap
        double cands[]={0.5,1,2,3,4,8};
        double best=1e9; for(double c:cands)if(fabs(c-bpp)<best){best=fabs(c-bpp);bpp=c;}
    }
    // mip chain images
    std::vector<Decoded> levels; levels.push_back(imgRef);
    for(int i=1;i<mips;i++)levels.push_back(downscaleHalf(levels.back()));

    std::vector<uint8_t> chain;      // data stored in ftc
    if(streamed){
        // mip0 = full base level; ftc chain starts at half
        auto base=encodeLevel(levels[0],baseFmt,bpp);
        auto comp=zstdCompress(base.data(),base.size());
        newMip0={'M','I','P','0'};
        newMip0.insert(newMip0.end(),comp.begin(),comp.end());
        for(int i=1;i<mips;i++){
            auto enc=encodeLevel(levels[i],baseFmt,bpp);
            chain.insert(chain.end(),enc.begin(),enc.end());
        }
        if(mips==1){ // only base, stored half in ftc
            auto half=downscaleHalf(imgRef);
            chain=encodeLevel(half,baseFmt,bpp);
        }
    }else{
        for(int i=0;i<mips;i++){
            auto enc=encodeLevel(levels[i],baseFmt,bpp);
            chain.insert(chain.end(),enc.begin(),enc.end());
        }
    }
    if(slices>1){
        // decompress original, replace slice 0, keep other slices
        std::vector<uint8_t> origChain;
        {
            ZSTD_DStream* ds=ZSTD_createDStream(); ZSTD_initDStream(ds);
            ZSTD_inBuffer ib{origRaw.data()+20,origRaw.size()-20,0};
            std::vector<uint8_t> chunk(1<<20);
            while(ib.pos<ib.size){
                ZSTD_outBuffer ob{chunk.data(),chunk.size(),0};
                size_t r=ZSTD_decompressStream(ds,&ob,&ib);
                if(ZSTD_isError(r))break;
                origChain.insert(origChain.end(),chunk.data(),chunk.data()+ob.pos);
            }
            ZSTD_freeDStream(ds);
        }
        size_t sliceBytes=origChain.size()/slices;
        if(chain.size()!=sliceBytes){
            // chain may be full-res while slices stored half (streamed array): rebuild chain at stored dims
            // try half levels
            std::vector<uint8_t> halfChain;
            for(int i=1;i<mips;i++){
                auto enc=encodeLevel(levels[i],baseFmt,bpp);
                halfChain.insert(halfChain.end(),enc.begin(),enc.end());
            }
            if(halfChain.size()==sliceBytes)chain=halfChain;
            else {err="array slice size mismatch";return false;}
        }
        memcpy(origChain.data(),chain.data(),sliceBytes);
        chain=origChain;
    }
    auto comp=zstdCompress(chain.data(),chain.size());
    newFtc.assign(origRaw.begin(),origRaw.begin()+20);
    put32(&newFtc[4],(uint32_t)chain.size());
    // keep b field as-is (often compressed size hint); set to 0 to be safe? Original b for
    // non-streamed often = first-frame compressed size. Game likely ignores. Keep original.
    newFtc.insert(newFtc.end(),comp.begin(),comp.end());
    return true;
}

// ---------------- KPX rebuild ----------------
struct PakEnt{std::string path;uint32_t size,off,zip,crc,zsize;};
struct PakFolder{std::string name;uint32_t xf,xd,fpos,dpos;};
static bool parsePakFull(const uint8_t* d,size_t n,std::vector<PakFolder>& folders,std::vector<PakEnt>& files){
    if(n<16||d[1]!='K'||d[2]!='P'||d[3]!='X')return false;
    uint32_t nf=rd32(d+4),ne=rd32(d+8);
    size_t off=16;
    if(off+(size_t)nf*20+(size_t)ne*24>n)return false;
    struct F{uint32_t name,xf,xd,fpos,dpos;}; std::vector<F> fs(nf);
    for(uint32_t i=0;i<nf;i++){fs[i]={rd32(d+off),rd32(d+off+4),rd32(d+off+8),rd32(d+off+12),rd32(d+off+16)};off+=20;}
    struct E{uint32_t name,size,off,zip,crc,zsize;}; std::vector<E> es(ne);
    for(uint32_t i=0;i<ne;i++){es[i]={rd32(d+off),rd32(d+off+4),rd32(d+off+8),rd32(d+off+12),rd32(d+off+16),rd32(d+off+20)};off+=24;}
    size_t namesOff=off;
    auto name=[&](uint32_t o)->std::string{
        if(namesOff+o>=n)return "?";
        const char* s=(const char*)d+namesOff+o; size_t ml=n-(namesOff+o),l=0;
        while(l<ml&&s[l])l++;
        return std::string(s,l);
    };
    folders.clear(); files.clear();
    // folder names are single components; file paths need full walk for matching,
    // but rebuild keeps structure: store folder component name + counts/positions,
    // and file entries in original order with component name.
    for(auto& f:fs) folders.push_back({name(f.name),f.xf,f.xd,f.fpos,f.dpos});
    for(auto& e:es) files.push_back({name(e.name),e.size,e.off,e.zip,e.crc,e.zsize});
    return true;
}
static std::vector<uint8_t> pakEntryData(const uint8_t* d,size_t n,const PakEnt& e){
    uint32_t stored=e.zip?e.zsize:e.size;
    if(e.off+stored>n)return {};
    if(!e.zip)return std::vector<uint8_t>(d+e.off,d+e.off+e.size);
    if(e.zip==2){
        std::vector<uint8_t> out(e.size);
        ZSTD_DStream* ds=ZSTD_createDStream(); ZSTD_initDStream(ds);
        ZSTD_inBuffer ib{d+e.off,e.zsize,0};
        ZSTD_outBuffer ob{out.data(),out.size(),0};
        ZSTD_decompressStream(ds,&ob,&ib);
        ZSTD_freeDStream(ds);
        return out;
    }
    std::vector<uint8_t> out(e.size);
    mz_ulong outLen=e.size;
    if(mz_uncompress(out.data(),&outLen,d+e.off,e.zsize)!=MZ_OK){
        mz_stream s{};s.next_in=d+e.off;s.avail_in=e.zsize;s.next_out=out.data();s.avail_out=e.size;
        if(mz_inflateInit2(&s,-MZ_DEFAULT_WINDOW_BITS)==MZ_OK){mz_inflate(&s,MZ_FINISH);mz_inflateEnd(&s);}
    }
    return out;
}
// replacements keyed by full inner path (as in ImageItem.path)
static bool rebuildPak(const std::vector<uint8_t>& orig,
                       const std::map<std::string,std::vector<uint8_t>>& replByPath,
                       std::vector<uint8_t>& out,std::string& err){
    std::vector<PakFolder> folders; std::vector<PakEnt> files;
    if(!parsePakFull(orig.data(),orig.size(),folders,files)){err="pak parse failed";return false;}
    // full paths via walk
    std::vector<std::string> fullPath(files.size());
    std::function<void(uint32_t,const std::string&,int)> walk=[&](uint32_t fi,const std::string& path,int depth){
        if(fi>=folders.size()||depth>32)return;
        auto& f=folders[fi];
        std::string p=path+f.name+"/";
        for(uint32_t i=0;i<f.xf&&f.fpos+i<files.size();i++)fullPath[f.fpos+i]=p+files[f.fpos+i].path;
        for(uint32_t i=0;i<f.xd;i++)walk(f.dpos+i,p,depth+1);
    };
    if(!folders.empty())walk(0,"",0);
    // names blob
    std::vector<uint8_t> names;
    std::map<std::string,uint32_t> nameOff;
    auto addName=[&](const std::string& s)->uint32_t{
        auto it=nameOff.find(s); if(it!=nameOff.end())return it->second;
        uint32_t o=(uint32_t)names.size();
        names.insert(names.end(),s.begin(),s.end()); names.push_back(0);
        nameOff[s]=o; return o;
    };
    for(auto& f:folders)addName(f.name);
    for(auto& e:files)addName(e.path);
    size_t headerSize=16+folders.size()*20+files.size()*24+names.size();
    // data section
    std::vector<uint8_t> data;
    std::vector<PakEnt> newFiles=files;
    for(size_t i=0;i<files.size();i++){
        std::vector<uint8_t> raw;
        auto r=replByPath.find(fullPath[i]);
        if(r!=replByPath.end())raw=r->second;
        else raw=pakEntryData(orig.data(),orig.size(),files[i]);
        newFiles[i].size=(uint32_t)raw.size();
        newFiles[i].off=(uint32_t)(headerSize+data.size());
        if(files[i].zip==2){
            auto comp=zstdCompress(raw.data(),raw.size());
            newFiles[i].zsize=(uint32_t)comp.size();
            data.insert(data.end(),comp.begin(),comp.end());
        }else if(files[i].zip==1){
            mz_ulong bound=mz_compressBound((mz_ulong)raw.size());
            std::vector<uint8_t> comp(bound);
            mz_ulong clen=bound;
            if(mz_compress(comp.data(),&clen,raw.data(),(mz_ulong)raw.size())!=MZ_OK){err="deflate failed";return false;}
            comp.resize(clen);
            newFiles[i].zsize=(uint32_t)clen;
            data.insert(data.end(),comp.begin(),comp.end());
        }else{
            newFiles[i].zsize=0;
            data.insert(data.end(),raw.begin(),raw.end());
        }
    }
    out.clear();
    out.push_back(orig[0]); out.push_back('K');out.push_back('P');out.push_back('X');
    wr32(out,(uint32_t)folders.size()); wr32(out,(uint32_t)files.size()); wr32(out,(uint32_t)names.size());
    for(auto& f:folders){wr32(out,addName(f.name));wr32(out,f.xf);wr32(out,f.xd);wr32(out,f.fpos);wr32(out,f.dpos);}
    for(size_t i=0;i<files.size();i++){
        wr32(out,addName(files[i].path));wr32(out,newFiles[i].size);wr32(out,newFiles[i].off);
        wr32(out,newFiles[i].zip);wr32(out,newFiles[i].crc);wr32(out,newFiles[i].zsize);
    }
    out.insert(out.end(),names.begin(),names.end());
    out.insert(out.end(),data.begin(),data.end());
    return true;
}

// ---------------- APK zip writer ----------------
static bool writeApk(const std::string& outPath,ApkImages& app,
                     const std::map<int,std::vector<uint8_t>>& newEntryBytes,
                     std::string& err,const std::function<void(const std::string&)>& progress){
    std::ofstream f(outPath,std::ios::binary);
    if(!f){err="cannot create output";return false;}
    struct Central{std::string name;uint16_t method;uint32_t crc,compSize,size,localOff;};
    std::vector<Central> centrals;
    uint64_t offset=0;
    auto write=[&](const void* p,size_t n){f.write((const char*)p,n);offset+=n;};
    for(auto& ent:app.zipEntries()){
        std::vector<uint8_t> raw;
        auto it=newEntryBytes.find(ent.idx);
        if(it!=newEntryBytes.end())raw=it->second;
        else raw=app.extractEntry(ent.idx);
        uint16_t method=(uint16_t)ent.method;
        std::vector<uint8_t> comp;
        if(method==8){
            mz_ulong bound=mz_compressBound((mz_ulong)raw.size());
            comp.resize(bound); mz_ulong clen=bound;
            // raw deflate for zip
            mz_stream s{}; s.next_in=raw.data(); s.avail_in=(mz_uint)raw.size();
            s.next_out=comp.data(); s.avail_out=(mz_uint)comp.size();
            if(mz_deflateInit2(&s,MZ_DEFAULT_COMPRESSION,MZ_DEFLATED,-MZ_DEFAULT_WINDOW_BITS,9,MZ_DEFAULT_STRATEGY)!=MZ_OK){err="deflate init";return false;}
            int r=mz_deflate(&s,MZ_FINISH);
            clen=s.total_out; mz_deflateEnd(&s);
            if(r!=MZ_STREAM_END){err="deflate failed";return false;}
            comp.resize(clen);
        }else{
            method=0; comp=raw;
        }
        uint32_t crc=(uint32_t)mz_crc32(MZ_CRC32_INIT,raw.data(),raw.size());
        // alignment for stored entries
        uint16_t extraLen=0;
        if(method==0){
            uint64_t align=(ent.name.size()>=3&&ent.name.substr(ent.name.size()-3)==".so")?4096:4;
            uint64_t dataOff=offset+30+ent.name.size();
            uint64_t pad=(align-(dataOff%align))%align;
            if(pad<4&&pad>0)pad+=align;
            if(pad>0)extraLen=(uint16_t)pad;
        }
        uint32_t localOff=(uint32_t)offset;
        std::vector<uint8_t> hdr;
        wr32(hdr,0x04034b50); wr16(hdr,20); wr16(hdr,0x0800); wr16(hdr,method);
        wr16(hdr,0); wr16(hdr,0x21); // time/date 1980-01-01-ish
        wr32(hdr,crc); wr32(hdr,(uint32_t)comp.size()); wr32(hdr,(uint32_t)raw.size());
        wr16(hdr,(uint16_t)ent.name.size()); wr16(hdr,extraLen);
        write(hdr.data(),hdr.size());
        write(ent.name.data(),ent.name.size());
        if(extraLen){
            std::vector<uint8_t> extra(extraLen,0);
            extra[0]=0xFE;extra[1]=0xCA; // custom padding id
            uint16_t dlen=extraLen-4; memcpy(&extra[2],&dlen,2);
            write(extra.data(),extra.size());
        }
        write(comp.data(),comp.size());
        centrals.push_back({ent.name,method,crc,(uint32_t)comp.size(),(uint32_t)raw.size(),localOff});
        if(progress&&(centrals.size()%200==0))progress("writing "+ent.name);
    }
    uint32_t cdOff=(uint32_t)offset;
    for(auto& c:centrals){
        std::vector<uint8_t> hdr;
        wr32(hdr,0x02014b50); wr16(hdr,20); wr16(hdr,20); wr16(hdr,0x0800); wr16(hdr,c.method);
        wr16(hdr,0); wr16(hdr,0x21);
        wr32(hdr,c.crc); wr32(hdr,c.compSize); wr32(hdr,c.size);
        wr16(hdr,(uint16_t)c.name.size()); wr16(hdr,0); wr16(hdr,0); wr16(hdr,0); wr16(hdr,0);
        wr32(hdr,0); wr32(hdr,c.localOff);
        write(hdr.data(),hdr.size());
        write(c.name.data(),c.name.size());
    }
    uint32_t cdSize=(uint32_t)(offset-cdOff);
    std::vector<uint8_t> eocd;
    wr32(eocd,0x06054b50); wr16(eocd,0); wr16(eocd,0);
    wr16(eocd,(uint16_t)centrals.size()); wr16(eocd,(uint16_t)centrals.size());
    wr32(eocd,cdSize); wr32(eocd,cdOff); wr16(eocd,0);
    write(eocd.data(),eocd.size());
    f.close();
    if(!f){err="write failed";return false;}
    return true;
}

// ---------------- main entry ----------------
bool saveModifiedApk(ApkImages& app,const std::string& outPath,
                     const std::vector<Replacement>& reps,std::string& err,
                     const std::function<void(const std::string&)>& progress){
    const auto& items=app.items();
    std::map<int,std::vector<uint8_t>> newEntryBytes;
    // group pak replacements by apkIndex + nested pak identity
    struct PakGroup{int apkIndex;uint32_t nestedOff,nestedSize,nestedZip,nestedZsize;
                    std::map<std::string,std::vector<uint8_t>> byPath;};
    std::vector<PakGroup> groups;
    auto groupFor=[&](const ImageItem& it)->PakGroup&{
        for(auto& g:groups)if(g.apkIndex==it.apkIndex&&g.nestedOff==it.pakEntryOff)return g;
        groups.push_back({it.apkIndex,it.pakEntryOff,it.pakEntrySize,it.pakEntryZip,it.pakEntryZsize,{}});
        return groups.back();
    };
    for(auto& rep:reps){
        if(rep.item<0||rep.item>=(int)items.size()){err="bad replacement index";return false;}
        const auto& it=items[rep.item];
        if(progress)progress("encoding "+it.path);
        if(it.kind=="FTC"){
            auto orig=app.rawBytes(it);
            std::vector<uint8_t> newFtc,newMip0;
            if(!buildFtc(orig,rep.image,newFtc,newMip0,err)){err=it.path+": "+err;return false;}
            groupFor(it).byPath[it.path]=newFtc;
            if(!newMip0.empty()){
                // mip0 path = same path with .mip0 extension, in whichever pak holds it.
                // Find mip0 item through app items? mip0 items are internal; use path guess in same group
                // and also register in droicer packs by basename search below.
                std::string mipPath=it.path.substr(0,it.path.size()-4)+".mip0";
                groupFor(it).byPath[mipPath]=newMip0;
                // also stash for cross-pak mip0 replacement
                groupFor(it).byPath["__mip0__"+mipPath]=newMip0;
            }
        }else if(it.kind=="STH-FTC"){
            auto orig=app.rawBytes(it);
            std::vector<uint8_t> newFtc,newMip0;
            if(!buildFtc(orig,rep.image,newFtc,newMip0,err)){err=it.path+": "+err;return false;}
            if(newFtc.size()>it.size){err=it.path+": new texture larger than STH slot";return false;}
            auto& entry=newEntryBytes[it.apkIndex];
            if(entry.empty())entry=app.extractEntry(it.apkIndex);
            memcpy(entry.data()+it.fileOff,newFtc.data(),newFtc.size());
            if(newFtc.size()<it.size)memset(entry.data()+it.fileOff+newFtc.size(),0,it.size-newFtc.size());
        }else{
            if(rep.fileBytes.empty()){err=it.path+": no encoded bytes";return false;}
            if(it.inPak)groupFor(it).byPath[it.path]=rep.fileBytes;
            else newEntryBytes[it.apkIndex]=rep.fileBytes;
        }
    }
    // cross-pak mip0: find paks containing a .mip0 with matching basename
    // (scan droicer packs + data paks)
    std::map<std::string,std::vector<uint8_t>> mip0ByBase;
    for(auto& g:groups)for(auto& kv:g.byPath){
        if(kv.first.rfind("__mip0__",0)==0){
            std::string p=kv.first.substr(8);
            std::string base=p.substr(p.find_last_of('/')+1);
            mip0ByBase[base]=kv.second;
        }
    }
    for(auto& g:groups){
        for(auto it=g.byPath.begin();it!=g.byPath.end();){
            if(it->first.rfind("__mip0__",0)==0)it=g.byPath.erase(it); else ++it;
        }
    }
    if(!mip0ByBase.empty()){
        for(auto& ent:app.zipEntries()){
            if(lowerExt(ent.name)!=".pak")continue;
            bool already=false; for(auto& g:groups)if(g.apkIndex==ent.idx&&g.nestedOff==0)already=true;
            auto data=app.extractEntry(ent.idx);
            std::vector<PakFolder> fo; std::vector<PakEnt> fi;
            if(!parsePakFull(data.data(),data.size(),fo,fi))continue;
            // full paths
            std::vector<std::string> full(fi.size());
            std::function<void(uint32_t,const std::string&,int)> walk=[&](uint32_t idx,const std::string& path,int depth){
                if(idx>=fo.size()||depth>32)return;
                std::string p=path+fo[idx].name+"/";
                for(uint32_t i=0;i<fo[idx].xf&&fo[idx].fpos+i<fi.size();i++)full[fo[idx].fpos+i]=p+fi[fo[idx].fpos+i].path;
                for(uint32_t i=0;i<fo[idx].xd;i++)walk(fo[idx].dpos+i,p,depth+1);
            };
            if(!fo.empty())walk(0,"",0);
            for(size_t i=0;i<fi.size();i++){
                std::string base=fi[i].path;
                auto f=mip0ByBase.find(base);
                if(f!=mip0ByBase.end()){
                    PakGroup* g=nullptr;
                    for(auto& gg:groups)if(gg.apkIndex==ent.idx&&gg.nestedOff==0)g=&gg;
                    if(!g){groups.push_back({ent.idx,0,0,0,0,{}});g=&groups.back();}
                    if(g->byPath.find(full[i])==g->byPath.end())g->byPath[full[i]]=f->second;
                }
            }
            (void)already;
        }
    }
    // rebuild paks (nested first, then outer)
    std::sort(groups.begin(),groups.end(),[](const PakGroup& a,const PakGroup& b){
        return (a.nestedOff!=0)>(b.nestedOff!=0);
    });
    std::map<int,std::vector<uint8_t>> rebuiltOuter; // apkIndex -> bytes (for outer rebuild input)
    for(auto& g:groups){
        if(progress)progress("rebuilding pak");
        std::vector<uint8_t> pakBytes;
        if(g.nestedOff){
            auto outer=app.extractEntry(g.apkIndex);
            // locate nested entry data
            std::vector<PakFolder> fo; std::vector<PakEnt> fi;
            if(!parsePakFull(outer.data(),outer.size(),fo,fi)){err="outer pak parse";return false;}
            PakEnt* ne=nullptr;
            for(auto& e:fi)if(e.off==g.nestedOff)ne=&e;
            if(!ne){err="nested pak not found";return false;}
            pakBytes=pakEntryData(outer.data(),outer.size(),*ne);
        }else{
            auto it=rebuiltOuter.find(g.apkIndex);
            pakBytes=(it!=rebuiltOuter.end())?it->second:app.extractEntry(g.apkIndex);
        }
        std::vector<uint8_t> rebuilt;
        if(!rebuildPak(pakBytes,g.byPath,rebuilt,err))return false;
        if(g.nestedOff){
            // replace nested pak inside outer: rebuild outer with that entry replaced.
            // find nested entry full path
            auto outer=app.extractEntry(g.apkIndex);
            auto oit=rebuiltOuter.find(g.apkIndex);
            if(oit!=rebuiltOuter.end())outer=oit->second;
            std::vector<PakFolder> fo; std::vector<PakEnt> fi;
            if(!parsePakFull(outer.data(),outer.size(),fo,fi)){err="outer pak parse 2";return false;}
            std::vector<std::string> full(fi.size());
            std::function<void(uint32_t,const std::string&,int)> walk=[&](uint32_t idx,const std::string& path,int depth){
                if(idx>=fo.size()||depth>32)return;
                std::string p=path+fo[idx].name+"/";
                for(uint32_t i=0;i<fo[idx].xf&&fo[idx].fpos+i<fi.size();i++)full[fo[idx].fpos+i]=p+fi[fo[idx].fpos+i].path;
                for(uint32_t i=0;i<fo[idx].xd;i++)walk(fo[idx].dpos+i,p,depth+1);
            };
            if(!fo.empty())walk(0,"",0);
            std::string nestedPath;
            for(size_t i=0;i<fi.size();i++)if(fi[i].off==g.nestedOff)nestedPath=full[i];
            std::map<std::string,std::vector<uint8_t>> outerRepl{{nestedPath,rebuilt}};
            std::vector<uint8_t> newOuter;
            if(!rebuildPak(outer,outerRepl,newOuter,err))return false;
            rebuiltOuter[g.apkIndex]=newOuter;
        }else{
            rebuiltOuter[g.apkIndex]=rebuilt;
        }
    }
    for(auto& kv:rebuiltOuter)newEntryBytes[kv.first]=kv.second;

    // update droicer bundle-index.json sha256/bytes for changed packs
    for(auto& ent:app.zipEntries()){
        if(ent.name=="assets/droicer/bundle-index.json"){
            auto data=app.extractEntry(ent.idx);
            std::string json(data.begin(),data.end());
            bool changed=false;
            for(auto& kv:newEntryBytes){
                std::string packName=app.zipEntries()[kv.first].name;
                if(packName.rfind("assets/droicer/packs/",0)!=0)continue;
                std::string base=packName.substr(packName.find_last_of('/')+1);
                size_t pos=json.find("\""+base+"\"");
                if(pos==std::string::npos)continue;
                // search within following 600 chars for sha256/bytes/packedBytes
                std::string window=json.substr(pos,800);
                auto replaceField=[&](const std::string& field,const std::string& value,bool quoted){
                    size_t p=window.find("\""+field+"\"");
                    if(p==std::string::npos)return;
                    size_t colon=window.find(':',p); if(colon==std::string::npos)return;
                    size_t s=colon+1; while(s<window.size()&&(window[s]==' '||window[s]=='\t'))s++;
                    size_t e=s;
                    if(quoted){ if(window[s]=='"'){e=window.find('"',s+1); if(e==std::string::npos)return; e++;} }
                    else while(e<window.size()&&(isdigit((unsigned char)window[e])))e++;
                    std::string nv=quoted?("\""+value+"\""):value;
                    json.replace(pos+s,e-s,nv);
                    window=json.substr(pos,800);
                    changed=true;
                };
                replaceField("sha256",sha256Hex(kv.second.data(),kv.second.size()),true);
                replaceField("bytes",std::to_string(kv.second.size()),false);
                replaceField("packedBytes",std::to_string(kv.second.size()),false);
            }
            if(changed)newEntryBytes[ent.idx]=std::vector<uint8_t>(json.begin(),json.end());
            break;
        }
    }
    if(progress)progress("writing APK");
    return writeApk(outPath,app,newEntryBytes,err,progress);
}
