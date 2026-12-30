#include <functional>
#include "core.h"
#include <cstring>
#include <cmath>
#include <algorithm>
#include <fstream>
extern "C" {
#include "third_party/miniz.h"
typedef struct ZSTD_DStream_s ZSTD_DStream;
typedef struct { const void* src; size_t size; size_t pos; } ZSTD_inBuffer;
typedef struct { void* dst; size_t size; size_t pos; } ZSTD_outBuffer;
ZSTD_DStream* ZSTD_createDStream(void);
size_t ZSTD_freeDStream(ZSTD_DStream*);
size_t ZSTD_initDStream(ZSTD_DStream*);
size_t ZSTD_decompressStream(ZSTD_DStream*, ZSTD_outBuffer*, ZSTD_inBuffer*);
unsigned ZSTD_isError(size_t);
}
#include "third_party/etc.h"

static uint32_t rd32(const uint8_t* p){ uint32_t v; memcpy(&v,p,4); return v; }
static uint16_t rd16(const uint8_t* p){ uint16_t v; memcpy(&v,p,2); return v; }

std::string lowerExt(const std::string& p){
    size_t d = p.find_last_of('.');
    if(d==std::string::npos) return "";
    std::string e = p.substr(d);
    for(char& c: e) c = (char)tolower((unsigned char)c);
    return e;
}
static std::string lowerStr(std::string s){ for(char& c:s) c=(char)tolower((unsigned char)c); return s; }

// ---------- KPX pak ----------
struct PakEntry{ std::string path; uint32_t size,off,zip,zsize; };
static bool parsePak(const uint8_t* d, size_t n, std::vector<PakEntry>& out){
    if(n<16 || d[1]!='K'||d[2]!='P'||d[3]!='X') return false;
    uint32_t folders=rd32(d+4), files=rd32(d+8);
    if(folders>100000 || files>1000000) return false;
    size_t off=16;
    if(off + (size_t)folders*20 + (size_t)files*24 > n) return false;
    struct F{uint32_t name,xf,xd,fpos,dpos;};
    std::vector<F> fs(folders);
    for(uint32_t i=0;i<folders;i++){ fs[i]={rd32(d+off),rd32(d+off+4),rd32(d+off+8),rd32(d+off+12),rd32(d+off+16)}; off+=20; }
    struct E{uint32_t name,size,off,zip,crc,zsize;};
    std::vector<E> es(files);
    for(uint32_t i=0;i<files;i++){ es[i]={rd32(d+off),rd32(d+off+4),rd32(d+off+8),rd32(d+off+12),rd32(d+off+16),rd32(d+off+20)}; off+=24; }
    size_t namesOff=off;
    auto name=[&](uint32_t o)->std::string{
        if(namesOff+o>=n) return "?";
        const char* s=(const char*)d+namesOff+o;
        size_t maxlen=n-(namesOff+o), len=0;
        while(len<maxlen && s[len]) len++;
        return std::string(s,len);
    };
    std::function<void(uint32_t,const std::string&,int)> walk=[&](uint32_t fi,const std::string& path,int depth){
        if(fi>=folders || depth>32) return;
        const F& f=fs[fi];
        std::string p=path+name(f.name)+"/";
        for(uint32_t i=0;i<f.xf && f.fpos+i<files;i++){
            const E& e=es[f.fpos+i];
            out.push_back({p+name(e.name),e.size,e.off,e.zip,e.zsize});
        }
        for(uint32_t i=0;i<f.xd;i++) walk(f.dpos+i,p,depth+1);
    };
    if(folders) walk(0,"",0);
    return true;
}
static std::vector<uint8_t> zstdAll(const uint8_t* d,size_t n,size_t expect);
static std::vector<uint8_t> pakExtract(const uint8_t* d,size_t n,uint32_t off,uint32_t size,uint32_t zip,uint32_t zsize){
    std::vector<uint8_t> out;
    uint32_t stored = zip? zsize : size;
    if(off+stored>n) return out;
    if(!zip){ out.assign(d+off,d+off+size); return out; }
    if(zip==2){ return zstdAll(d+off,zsize,size); } // zstd-compressed entry
    out.resize(size);
    mz_ulong outLen=size;
    // entries use zlib format
    if(mz_uncompress(out.data(),&outLen,d+off,zsize)!=MZ_OK){
        // try raw deflate
        mz_stream s{}; s.next_in=d+off; s.avail_in=zsize; s.next_out=out.data(); s.avail_out=size;
        if(mz_inflateInit2(&s,-MZ_DEFAULT_WINDOW_BITS)==MZ_OK){
            mz_inflate(&s,MZ_FINISH); mz_inflateEnd(&s);
        }
    }
    return out;
}

// ---------- zstd multi-frame ----------
static std::vector<uint8_t> zstdAll(const uint8_t* d,size_t n,size_t expect){
    std::vector<uint8_t> out;
    out.reserve(expect?expect:n*3);
    ZSTD_DStream* ds=ZSTD_createDStream();
    ZSTD_initDStream(ds);
    ZSTD_inBuffer ib{d,n,0};
    std::vector<uint8_t> chunk(1<<20);
    while(ib.pos<ib.size){
        ZSTD_outBuffer ob{chunk.data(),chunk.size(),0};
        size_t r=ZSTD_decompressStream(ds,&ob,&ib);
        if(ZSTD_isError(r)) break;
        out.insert(out.end(),chunk.data(),chunk.data()+ob.pos);
        if(expect && out.size()>=expect) break;
    }
    ZSTD_freeDStream(ds);
    if(expect && out.size()>expect) out.resize(expect);
    return out;
}

// ---------- ApkImages ----------
std::vector<uint8_t> ApkImages::zipExtract(int index){
    mz_zip_archive zip{};
    if(!mz_zip_reader_init_mem(&zip,apk_.data(),apk_.size(),0)) return {};
    size_t sz=0;
    void* p=mz_zip_reader_extract_to_heap(&zip,(mz_uint)index,&sz,0);
    mz_zip_reader_end(&zip);
    if(!p) return {};
    std::vector<uint8_t> out((uint8_t*)p,(uint8_t*)p+sz);
    mz_free(p);
    return out;
}
const std::vector<uint8_t>& ApkImages::pakData(int apkIndex){
    auto it=pakCache_.find(apkIndex);
    if(it!=pakCache_.end()) return it->second;
    if(pakCache_.size()>3) pakCache_.clear();
    auto v=zipExtract(apkIndex);
    return pakCache_.emplace(apkIndex,std::move(v)).first->second;
}

void ApkImages::indexPak(const std::vector<uint8_t>& data,int apkIndex,const std::string& srcName,
                         uint32_t nestedOff,uint32_t nestedSize,uint32_t nestedZip,uint32_t nestedZsize,int depth){
    std::vector<PakEntry> entries;
    if(!parsePak(data.data(),data.size(),entries)) return;
    // mip0 map by basename without extension
    std::map<std::string,PakEntry> mip0;
    for(auto& e: entries) if(lowerExt(e.path)==".mip0"){
        std::string base=e.path.substr(0,e.path.size()-5);
        mip0[lowerStr(base)]=e;
    }
    for(auto& e: entries){
        std::string ext=lowerExt(e.path);
        if(ext==".mip0"){
            ImageItem mi; mi.source=srcName; mi.path=e.path; mi.kind="MIP0"; mi.apkIndex=apkIndex;
            mi.inPak=true; mi.pakEntryOff=nestedOff; mi.pakEntrySize=nestedSize; mi.pakEntryZip=nestedZip; mi.pakEntryZsize=nestedZsize;
            mi.off=e.off; mi.size=e.size; mi.zipFlag=e.zip; mi.zsize=e.zsize;
            mip0Items_.push_back(std::move(mi));
            continue;
        }
        if(ext==".pak" && depth<3){
            auto inner=pakExtract(data.data(),data.size(),e.off,e.size,e.zip,e.zsize);
            if(inner.size()>16 && inner[1]=='K')
                indexPak(inner,apkIndex,srcName,e.off,e.size,e.zip,e.zsize,depth+1);
            continue;
        }
        std::string kind;
        if(ext==".ftc") kind="FTC";
        else if(ext==".webp") kind="WEBP";
        else if(ext==".png") kind="PNG";
        else if(ext==".bmp") kind="BMP";
        else if(ext==".jpg"||ext==".jpeg") kind="JPG";
        else continue;
        ImageItem it;
        it.source=srcName; it.path=e.path; it.kind=kind; it.apkIndex=apkIndex;
        it.inPak=true; it.pakEntryOff=nestedOff; it.pakEntrySize=nestedSize; it.pakEntryZip=nestedZip; it.pakEntryZsize=nestedZsize;
        it.off=e.off; it.size=e.size; it.zipFlag=e.zip; it.zsize=e.zsize; it.rawSize=e.size;
        if(kind=="FTC"){
            auto raw=pakExtract(data.data(),data.size(),e.off,e.size,e.zip,e.zsize);
            if(raw.size()>=20 && memcmp(raw.data(),"FTC5",4)==0){
                it.w=rd16(&raw[12]); it.h=rd16(&raw[14]); it.fmt=rd16(&raw[16]); it.mips=rd16(&raw[18]);
            }
        }
        items_.push_back(std::move(it));
    }
}

bool ApkImages::load(const std::string& apkPath,std::string& err){
    apkPath_=apkPath;
    std::ifstream f(apkPath,std::ios::binary|std::ios::ate);
    if(!f){ err="cannot open file"; return false; }
    size_t sz=(size_t)f.tellg(); f.seekg(0);
    apk_.resize(sz);
    if(!f.read((char*)apk_.data(),sz)){ err="read failed"; return false; }
    mz_zip_archive zip{};
    if(!mz_zip_reader_init_mem(&zip,apk_.data(),apk_.size(),0)){ err="not a zip/apk"; return false; }
    mz_uint count=mz_zip_reader_get_num_files(&zip);
    struct Ent{int idx; std::string name;};
    std::vector<Ent> ents;
    for(mz_uint i=0;i<count;i++){
        mz_zip_archive_file_stat st;
        if(mz_zip_reader_file_stat(&zip,i,&st)){ ents.push_back({(int)i,st.m_filename}); zipEnts_.push_back({(int)i,st.m_filename,(int)st.m_method}); }
    }
    mz_zip_reader_end(&zip);
    for(auto& e: ents){
        std::string ext=lowerExt(e.name);
        if(ext==".pak"){
            auto data=zipExtract(e.idx);
            indexPak(data,e.idx,e.name,0,0,0,0,0);
        }else if(ext==".sth"){
            auto data=zipExtract(e.idx);
            int n=0;
            for(size_t i=0;i+20<data.size();i++){
                if(memcmp(&data[i],"FTC5",4)==0){
                    int w=rd16(&data[i+12]),h=rd16(&data[i+14]),fmt=rd16(&data[i+16]),mips=rd16(&data[i+18]);
                    if(w>0&&h>0&&w<=8192&&h<=8192&&mips<=16){
                        ImageItem it;
                        it.source=e.name; it.kind="STH-FTC"; it.apkIndex=e.idx; it.fileOff=(uint32_t)i;
                        it.path=e.name+" #"+std::to_string(n++);
                        it.w=w; it.h=h; it.fmt=fmt; it.mips=mips;
                        // size until next FTC5 or EOF (upper bound)
                        size_t j=i+20; while(j+4<data.size() && memcmp(&data[j],"FTC5",4)!=0) j++;
                        it.rawSize=(uint32_t)((j<data.size()?j:data.size())-i);
                        it.size=it.rawSize;
                        items_.push_back(std::move(it));
                        i=j-1;
                    }
                }
            }
        }else if(ext==".png"||ext==".jpg"||ext==".jpeg"||ext==".webp"||ext==".bmp"||ext==".ico"){
            ImageItem it;
            it.source=e.name; it.path=e.name; it.apkIndex=e.idx;
            it.kind=ext.substr(1); for(char& c:it.kind)c=(char)toupper((unsigned char)c);
            items_.push_back(std::move(it));
        }
    }
    {
        std::map<std::string,int> byBase;
        for(int i=0;i<(int)mip0Items_.size();i++){
            std::string p=mip0Items_[i].path;
            std::string base=p.substr(p.find_last_of('/')+1);
            base=base.substr(0,base.size()-5);
            byBase[lowerStr(base)]=i;
        }
        for(auto& it: items_){
            if(it.kind!="FTC") continue;
            std::string base=it.path.substr(it.path.find_last_of('/')+1);
            base=base.substr(0,base.size()-4);
            auto f=byBase.find(lowerStr(base));
            if(f!=byBase.end()){ it.hasMip0=true; it.mip0Item=f->second; }
        }
    }
    std::sort(items_.begin(),items_.end(),[](const ImageItem& a,const ImageItem& b){
        if(a.source!=b.source) return a.source<b.source;
        return a.path<b.path;
    });
    return true;
}

std::vector<uint8_t> ApkImages::rawBytes(const ImageItem& it){
    if(it.kind=="STH-FTC"){
        auto data=zipExtract(it.apkIndex);
        if(it.fileOff+it.size<=data.size())
            return std::vector<uint8_t>(data.begin()+it.fileOff,data.begin()+it.fileOff+it.size);
        return {};
    }
    if(!it.inPak) return zipExtract(it.apkIndex);
    const auto& pak=pakData(it.apkIndex);
    if(it.pakEntrySize){
        auto inner=pakExtract(pak.data(),pak.size(),it.pakEntryOff,it.pakEntrySize,it.pakEntryZip,it.pakEntryZsize);
        // nested pak entry itself may be zip-compressed in outer pak; size field was stored size.
        // We stored nestedSize=e.size (uncompressed). If inner is not KPX, try treating as compressed:
        if(inner.size()<16 || inner[1]!='K'){
            // re-derive: outer entry zip flag unknown here; scan is handled at index time only.
            return {};
        }
        return pakExtract(inner.data(),inner.size(),it.off,it.size,it.zipFlag,it.zsize);
    }
    return pakExtract(pak.data(),pak.size(),it.off,it.size,it.zipFlag,it.zsize);
}

// ---------- FTC decode ----------
static size_t chainSize(int w,int h,double bpp,int mips,bool block4){
    size_t s=0;
    for(int i=0;i<mips;i++){
        int ww=std::max(1,w>>i), hh=std::max(1,h>>i);
        if(block4) s+=(size_t)((ww+3)/4)*((hh+3)/4)*(size_t)(16*bpp);
        else s+=(size_t)(ww*hh*bpp);
    }
    return s;
}
static void swapRB(std::vector<uint8_t>& rgba){
    for(size_t i=0;i+3<rgba.size();i+=4) std::swap(rgba[i],rgba[i+2]);
}

Decoded ApkImages::decodeFtc(const ImageItem& it){
    Decoded out;
    auto raw=rawBytes(it);
    if(raw.size()<20 || memcmp(raw.data(),"FTC5",4)!=0){ out.note="not FTC5"; return out; }
    uint32_t total=rd32(&raw[4]);
    uint32_t b=rd32(&raw[8]);
    int w=rd16(&raw[12]), h=rd16(&raw[14]), fmt=rd16(&raw[16]), mips=rd16(&raw[18]);
    if(w<=0||h<=0||mips<=0||mips>16) mips=1;
    auto dec=zstdAll(raw.data()+20,raw.size()-20,total);
    if(dec.empty()){ out.note="zstd failed"; return out; }

    int slices=1;
    bool streamed=false;
    if(fmt>=0x100 && b>0 && b<=64 && total%b==0) slices=(int)b;
    else if(fmt&0x80) streamed=true;
    size_t sliceBytes=dec.size()/slices;
    int baseFmt=fmt&0x7f;

    // paired mip0 gives full-res base
    std::vector<uint8_t> mip0dec;
    if(streamed && it.hasMip0 && it.mip0Item>=0){
        auto mraw=rawBytes(mip0Items_[it.mip0Item]);
        if(mraw.size()>4 && memcmp(mraw.data(),"MIP0",4)==0){
            auto cand=zstdAll(mraw.data()+4,mraw.size()-4,0);
            // full-res base must be at least ~3x the half-res chain; reject mismatched pairs
            if(cand.size()>=sliceBytes*2) mip0dec=std::move(cand);
        }
    }

    int dw=w, dh=h;
    const uint8_t* src=dec.data();
    size_t srcSize=sliceBytes;
    bool useMip0=false;
    if(!mip0dec.empty()){ useMip0=true; src=mip0dec.data(); srcSize=mip0dec.size(); }
    else if(streamed || slices>1){
        // stored may be half res: pick dims whose chain matches sliceBytes best
        // try full and half for candidate bpps
        auto score=[&](int tw,int th){
            double best=1e18;
            for(double bpp:{0.5,1.0,2.0,3.0,4.0,8.0}){
                bool blk=(bpp<=1.0);
                size_t cs=chainSize(tw,th,bpp,mips,blk);
                double d=fabs((double)cs-(double)sliceBytes);
                if(d<best)best=d;
            }
            return best;
        };
        if(score(w/2,h/2)<score(w,h)){ dw=w/2; dh=h/2; }
    }
    if(dw<=0||dh<=0){ out.note="bad dims"; return out; }

    // determine format by base size
    size_t baseBlock=((dw+3)/4)*((size_t)(dh+3)/4);
    double bpp=(double)srcSize/(dw*dh);
    // for mip chains srcSize includes mips; estimate base bpp
    if(!useMip0 && mips>1) bpp=bpp/1.3333;
    out.w=dw; out.h=dh;
    out.rgba.assign((size_t)dw*dh*4,255);
    bool etcFamily=(baseFmt==0x19||baseFmt==0x1b||baseFmt==0x1d||baseFmt==0x1e||baseFmt==0x1f||baseFmt==0x21||baseFmt==0x22);
    if(etcFamily || (bpp>0.4&&bpp<0.6) || (bpp>0.9&&bpp<1.1&&baseFmt>=0x19)){
        if(bpp>0.75){
            if(srcSize<baseBlock*16){ out.note="short etc2a8"; return out; }
            decode_etc2a8(src,dw,dh,(uint32_t*)out.rgba.data());
            out.note="ETC2 RGBA8";
        }else{
            if(srcSize<baseBlock*8){ out.note="short etc2"; return out; }
            decode_etc2(src,dw,dh,(uint32_t*)out.rgba.data());
            out.note="ETC2 RGB8";
        }
        swapRB(out.rgba);
    }else if(bpp>3.5&&bpp<4.5){
        if(srcSize<(size_t)dw*dh*4){ out.note="short rgba"; return out; }
        memcpy(out.rgba.data(),src,(size_t)dw*dh*4);
        out.note="RGBA8 raw";
    }else if(bpp>1.75&&bpp<2.25){
        if(srcSize<(size_t)dw*dh*2){ out.note="short rg"; return out; }
        for(size_t i=0;i<(size_t)dw*dh;i++){
            out.rgba[i*4]=src[i*2]; out.rgba[i*4+1]=src[i*2+1]; out.rgba[i*4+2]=128; out.rgba[i*4+3]=255;
        }
        out.note="RG8 raw";
    }else if(bpp>0.9&&bpp<1.1){
        if(srcSize<(size_t)dw*dh){ out.note="short r"; return out; }
        for(size_t i=0;i<(size_t)dw*dh;i++){
            out.rgba[i*4]=out.rgba[i*4+1]=out.rgba[i*4+2]=src[i]; out.rgba[i*4+3]=255;
        }
        out.note="R8 raw";
    }else if(bpp>7&&bpp<9){
        if(srcSize<(size_t)dw*dh*8){ out.note="short rgba16"; return out; }
        for(size_t i=0;i<(size_t)dw*dh*4;i++) out.rgba[i]=src[i*2+1];
        out.note="RGBA16 raw";
    }else if(bpp>2.75&&bpp<3.25){
        if(srcSize<(size_t)dw*dh*3){ out.note="short rgb"; return out; }
        for(size_t i=0;i<(size_t)dw*dh;i++){
            out.rgba[i*4]=src[i*3]; out.rgba[i*4+1]=src[i*3+1]; out.rgba[i*4+2]=src[i*3+2]; out.rgba[i*4+3]=255;
        }
        out.note="RGB8 raw";
    }else{
        out.note="unknown fmt "+std::to_string(fmt)+" bpp "+std::to_string(bpp);
        return out;
    }
    if(slices>1) out.note+=" slice 1/"+std::to_string(slices);
    if(useMip0) out.note+=" +MIP0 full";
    else if(streamed) out.note+=" (top mip streamed, half res)";
    out.ok=true;
    return out;
}
