#define UNICODE
#define _UNICODE
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <wincodec.h>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cstdio>
#include "core.h"
#include "repack.h"
#include "sign.h"
#include <bcrypt.h>
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "third_party/stb_image_write.h"

static ApkImages g_app;
static std::vector<int> g_filtered;
static HWND hList,hSearch,hKind,hInfo,hCount,hPreview;
static HBITMAP hBitmap=nullptr;
static int g_bmpW=0,g_bmpH=0;
static std::map<int,HBITMAP> g_thumbCache;
static IWICImagingFactory* g_wic=nullptr;

static std::wstring widen(const std::string& s){
    if(s.empty()) return L"";
    int n=MultiByteToWideChar(CP_UTF8,0,s.c_str(),-1,nullptr,0);
    std::wstring w(n-1,0);
    MultiByteToWideChar(CP_UTF8,0,s.c_str(),-1,w.data(),n);
    return w;
}
static std::string narrow(const std::wstring& w){
    if(w.empty()) return "";
    int n=WideCharToMultiByte(CP_UTF8,0,w.c_str(),-1,nullptr,0,nullptr,nullptr);
    std::string s(n-1,0);
    WideCharToMultiByte(CP_UTF8,0,w.c_str(),-1,s.data(),n,nullptr,nullptr);
    return s;
}
static std::string lowerS(std::string s){ for(char&c:s)c=(char)tolower((unsigned char)c); return s; }

// WIC decode webp/png/bmp/jpg/ico from memory to RGBA
static bool wicDecode(const std::vector<uint8_t>& data, Decoded& out, int maxDim=0){
    if(!g_wic || data.empty()) return false;
    IWICStream* stream=nullptr;
    if(FAILED(g_wic->CreateStream(&stream))) return false;
    stream->InitializeFromMemory((BYTE*)data.data(),(DWORD)data.size());
    IWICBitmapDecoder* dec=nullptr;
    HRESULT hr=g_wic->CreateDecoderFromStream(stream,nullptr,WICDecodeMetadataCacheOnLoad,&dec);
    stream->Release();
    if(FAILED(hr)) return false;
    IWICBitmapFrameDecode* frame=nullptr;
    hr=dec->GetFrame(0,&frame);
    dec->Release();
    if(FAILED(hr)) return false;
    UINT w=0,h=0; frame->GetSize(&w,&h);
    IWICBitmapSource* src=frame;
    IWICBitmapScaler* scaler=nullptr;
    if(maxDim>0 && (int)std::max(w,h)>maxDim){
        double s=(double)maxDim/std::max(w,h);
        UINT nw=std::max(1u,(UINT)(w*s)), nh=std::max(1u,(UINT)(h*s));
        if(SUCCEEDED(g_wic->CreateBitmapScaler(&scaler))){
            scaler->Initialize(frame,nw,nh,WICBitmapInterpolationModeFant);
            src=scaler; w=nw; h=nh;
        }
    }
    IWICFormatConverter* conv=nullptr;
    hr=g_wic->CreateFormatConverter(&conv);
    if(SUCCEEDED(hr)) hr=conv->Initialize(src,GUID_WICPixelFormat32bppRGBA,WICBitmapDitherTypeNone,nullptr,0,WICBitmapPaletteTypeCustom);
    if(SUCCEEDED(hr)){
        out.w=w; out.h=h; out.rgba.assign((size_t)w*h*4,0);
        hr=conv->CopyPixels(nullptr,w*4,(UINT)out.rgba.size(),out.rgba.data());
        out.ok=SUCCEEDED(hr);
    }
    if(conv)conv->Release();
    if(scaler)scaler->Release();
    frame->Release();
    return out.ok;
}

static Decoded decodeAny(const ImageItem& it,int maxDim=0){
    if(it.kind=="FTC"||it.kind=="STH-FTC"){
        Decoded d=g_app.decodeFtc(it);
        if(d.ok && maxDim>0 && std::max(d.w,d.h)>maxDim){
            double s=(double)maxDim/std::max(d.w,d.h);
            int nw=std::max(1,(int)(d.w*s)), nh=std::max(1,(int)(d.h*s));
            std::vector<uint8_t> small((size_t)nw*nh*4);
            for(int y=0;y<nh;y++)for(int x=0;x<nw;x++){
                int sx=x*d.w/nw, sy=y*d.h/nh;
                memcpy(&small[((size_t)y*nw+x)*4],&d.rgba[((size_t)sy*d.w+sx)*4],4);
            }
            d.w=nw; d.h=nh; d.rgba=std::move(small);
        }
        return d;
    }
    Decoded d;
    auto raw=g_app.rawBytes(it);
    wicDecode(raw,d,maxDim);
    if(d.ok) d.note=it.kind+" via WIC";
    return d;
}

static HBITMAP makeBitmap(const Decoded& d){
    if(!d.ok) return nullptr;
    BITMAPINFO bi{}; bi.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth=d.w; bi.bmiHeader.biHeight=-d.h;
    bi.bmiHeader.biPlanes=1; bi.bmiHeader.biBitCount=32; bi.bmiHeader.biCompression=BI_RGB;
    void* bits=nullptr;
    HDC dc=GetDC(nullptr);
    HBITMAP bmp=CreateDIBSection(dc,&bi,DIB_RGB_COLORS,&bits,nullptr,0);
    ReleaseDC(nullptr,dc);
    if(!bmp) return nullptr;
    uint8_t* dst=(uint8_t*)bits;
    for(size_t i=0;i<(size_t)d.w*d.h;i++){
        dst[i*4+0]=d.rgba[i*4+2]; dst[i*4+1]=d.rgba[i*4+1]; dst[i*4+2]=d.rgba[i*4+0]; dst[i*4+3]=d.rgba[i*4+3];
    }
    return bmp;
}

static void applyFilter(){
    wchar_t buf[512]={}; GetWindowTextW(hSearch,buf,512);
    std::string q=lowerS(narrow(buf));
    int kindSel=(int)SendMessageW(hKind,CB_GETCURSEL,0,0);
    wchar_t kbuf[64]={}; if(kindSel>=0) SendMessageW(hKind,CB_GETLBTEXT,kindSel,(LPARAM)kbuf);
    std::string kind=narrow(kbuf);
    g_filtered.clear();
    const auto& items=g_app.items();
    for(int i=0;i<(int)items.size();i++){
        if(kindSel>0 && items[i].kind!=kind) continue;
        if(!q.empty()){
            std::string hay=lowerS(items[i].source+" "+items[i].path+" "+items[i].kind);
            if(hay.find(q)==std::string::npos) continue;
        }
        g_filtered.push_back(i);
    }
    SendMessageW(hList,LB_RESETCONTENT,0,0);
    SendMessageW(hList,WM_SETREDRAW,FALSE,0);
    for(int idx:g_filtered){
        const auto& it=items[idx];
        std::wstring label=widen(it.kind+"  "+it.path);
        SendMessageW(hList,LB_ADDSTRING,0,(LPARAM)label.c_str());
    }
    SendMessageW(hList,WM_SETREDRAW,TRUE,0);
    InvalidateRect(hList,nullptr,TRUE);
    std::wstring c=L"المعروض: "+std::to_wstring(g_filtered.size())+L" / "+std::to_wstring(items.size());
    SetWindowTextW(hCount,c.c_str());
}

static int selectedItem(){
    int sel=(int)SendMessageW(hList,LB_GETCURSEL,0,0);
    if(sel<0||sel>=(int)g_filtered.size()) return -1;
    return g_filtered[sel];
}

static void showSelected(){
    int idx=selectedItem(); if(idx<0) return;
    const auto& it=g_app.items()[idx];
    Decoded d=decodeAny(it);
    if(hBitmap){ DeleteObject(hBitmap); hBitmap=nullptr; }
    if(d.ok){ hBitmap=makeBitmap(d); g_bmpW=d.w; g_bmpH=d.h; }
    std::wstring info=L"المسار: "+widen(it.path)+L"\r\nالمصدر: "+widen(it.source)
        +L"\r\nالنوع: "+widen(it.kind);
    if(it.fmt>=0) info+=L"  fmt=0x"+widen([&]{char b[16];snprintf(b,16,"%x",it.fmt);return std::string(b);}())
        +L"  mips="+std::to_wstring(it.mips);
    if(d.ok) info+=L"\r\nالأبعاد: "+std::to_wstring(d.w)+L"×"+std::to_wstring(d.h)+L"  ("+widen(d.note)+L")";
    else info+=L"\r\nتعذّر فكّ الصورة: "+widen(d.note);
    info+=L"\r\nالحجم الخام: "+std::to_wstring(it.rawSize)+L" بايت";
    SetWindowTextW(hInfo,info.c_str());
    InvalidateRect(hPreview,nullptr,TRUE);
}

static std::wstring saveDialog(const wchar_t* filter,const std::wstring& defName){
    wchar_t path[MAX_PATH]={};
    wcsncpy(path,defName.c_str(),MAX_PATH-1);
    OPENFILENAMEW ofn{}; ofn.lStructSize=sizeof(ofn);
    ofn.lpstrFilter=filter; ofn.lpstrFile=path; ofn.nMaxFile=MAX_PATH;
    ofn.Flags=OFN_OVERWRITEPROMPT|OFN_PATHMUSTEXIST;
    if(GetSaveFileNameW(&ofn)) return path;
    return L"";
}
static std::string baseName(const std::string& p){
    size_t s=p.find_last_of('/');
    std::string b=(s==std::string::npos?p:p.substr(s+1));
    for(char&c:b) if(strchr("\\/:*?\"<>| #",c)) c='_';
    return b;
}
static void exportPng(){
    int idx=selectedItem(); if(idx<0) return;
    const auto& it=g_app.items()[idx];
    Decoded d=decodeAny(it);
    if(!d.ok){ MessageBoxW(nullptr,L"تعذّر فكّ هذه الصورة",L"خطأ",MB_OK); return; }
    std::wstring out=saveDialog(L"PNG\0*.png\0",widen(baseName(it.path)+".png"));
    if(out.empty()) return;
    stbi_write_png(narrow(out).c_str(),d.w,d.h,4,d.rgba.data(),d.w*4);
}
static void exportOriginal(){
    int idx=selectedItem(); if(idx<0) return;
    const auto& it=g_app.items()[idx];
    auto raw=g_app.rawBytes(it);
    std::wstring out=saveDialog(L"All\0*.*\0",widen(baseName(it.path)));
    if(out.empty()) return;
    FILE* f=_wfopen(out.c_str(),L"wb");
    if(f){ fwrite(raw.data(),1,raw.size(),f); fclose(f); }
}
static void exportAllFiltered(){
    wchar_t folder[MAX_PATH]={};
    BROWSEINFOW bi{}; bi.lpszTitle=L"اختر مجلد تصدير PNG";
    bi.ulFlags=BIF_RETURNONLYFSDIRS|BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl=SHBrowseForFolderW(&bi);
    if(!pidl) return;
    SHGetPathFromIDListW(pidl,folder);
    CoTaskMemFree(pidl);
    int done=0,fail=0;
    for(int idx:g_filtered){
        const auto& it=g_app.items()[idx];
        Decoded d=decodeAny(it);
        if(!d.ok){ fail++; continue; }
        std::string name=baseName(it.source)+ "__" + baseName(it.path) + ".png";
        std::wstring out=std::wstring(folder)+L"\\"+widen(name);
        if(stbi_write_png(narrow(out).c_str(),d.w,d.h,4,d.rgba.data(),d.w*4)) done++; else fail++;
        if((done+fail)%200==0){
            std::wstring c=L"جارٍ التصدير... "+std::to_wstring(done+fail)+L" / "+std::to_wstring(g_filtered.size());
            SetWindowTextW(hCount,c.c_str());
            MSG msg; while(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){ TranslateMessage(&msg); DispatchMessageW(&msg); }
        }
    }
    std::wstring msg=L"تم تصدير "+std::to_wstring(done)+L" صورة PNG، وفشل "+std::to_wstring(fail);
    MessageBoxW(nullptr,msg.c_str(),L"انتهى التصدير",MB_OK);
    applyFilter();
}

static bool loadApk(const std::wstring& path){
    std::string err;
    SetWindowTextW(hCount,L"جارٍ قراءة وفهرسة الصور...");
    UpdateWindow(hCount);
    if(!g_app.load(narrow(path),err)){
        MessageBoxW(nullptr,widen("فشل فتح الملف: "+err).c_str(),L"خطأ",MB_OK);
        return false;
    }
    for(auto&kv:g_thumbCache) DeleteObject(kv.second);
    g_thumbCache.clear();
    applyFilter();
    if(!g_filtered.empty()){ SendMessageW(hList,LB_SETCURSEL,0,0); showSelected(); }
    return true;
}

// ---------- replacement + signing ----------
static std::map<int,Replacement> g_replacements;

static Decoded resizeDecoded(const Decoded& in,int nw,int nh){
    if(in.w==nw&&in.h==nh)return in;
    Decoded out; out.w=nw; out.h=nh; out.ok=true; out.rgba.assign((size_t)nw*nh*4,0);
    for(int y=0;y<nh;y++)for(int x=0;x<nw;x++){
        // box sample
        int x0=x*in.w/nw, x1=std::max(x0+1,(x+1)*in.w/nw);
        int y0=y*in.h/nh, y1=std::max(y0+1,(y+1)*in.h/nh);
        long sum[4]={0,0,0,0}; int cnt=0;
        for(int sy=y0;sy<y1&&sy<in.h;sy++)for(int sx=x0;sx<x1&&sx<in.w;sx++){
            const uint8_t* p=&in.rgba[((size_t)sy*in.w+sx)*4];
            for(int c=0;c<4;c++)sum[c]+=p[c];
            cnt++;
        }
        uint8_t* q=&out.rgba[((size_t)y*nw+x)*4];
        for(int c=0;c<4;c++)q[c]=(uint8_t)(sum[c]/std::max(1,cnt));
    }
    return out;
}

static bool wicEncode(const Decoded& img,const GUID& format,std::vector<uint8_t>& out){
    if(!g_wic)return false;
    IWICStream* stream=nullptr;
    IStream* mem=nullptr;
    if(FAILED(CreateStreamOnHGlobal(nullptr,TRUE,&mem)))return false;
    if(FAILED(g_wic->CreateStream(&stream))){mem->Release();return false;}
    stream->InitializeFromIStream(mem);
    IWICBitmapEncoder* enc=nullptr;
    HRESULT hr=g_wic->CreateEncoder(format,nullptr,&enc);
    if(SUCCEEDED(hr))hr=enc->Initialize(stream,WICBitmapEncoderNoCache);
    IWICBitmapFrameEncode* frame=nullptr;
    if(SUCCEEDED(hr))hr=enc->CreateNewFrame(&frame,nullptr);
    if(SUCCEEDED(hr))hr=frame->Initialize(nullptr);
    if(SUCCEEDED(hr))hr=frame->SetSize(img.w,img.h);
    WICPixelFormatGUID pf=GUID_WICPixelFormat32bppRGBA;
    if(SUCCEEDED(hr))hr=frame->SetPixelFormat(&pf);
    if(SUCCEEDED(hr))hr=frame->WritePixels(img.h,img.w*4,(UINT)img.rgba.size(),(BYTE*)img.rgba.data());
    if(SUCCEEDED(hr))hr=frame->Commit();
    if(SUCCEEDED(hr))hr=enc->Commit();
    if(frame)frame->Release();
    if(enc)enc->Release();
    stream->Release();
    if(SUCCEEDED(hr)){
        HGLOBAL hg=nullptr;
        if(SUCCEEDED(GetHGlobalFromStream(mem,&hg))){
            SIZE_T n=GlobalSize(hg);
            void* p=GlobalLock(hg);
            out.assign((uint8_t*)p,(uint8_t*)p+n);
            GlobalUnlock(hg);
        }
    }
    mem->Release();
    return SUCCEEDED(hr)&&!out.empty();
}

static void replaceSelected(){
    int idx=selectedItem(); if(idx<0)return;
    const auto& it=g_app.items()[idx];
    wchar_t path[MAX_PATH]={};
    OPENFILENAMEW ofn{}; ofn.lStructSize=sizeof(ofn);
    ofn.lpstrFilter=L"Images\0*.png;*.jpg;*.jpeg;*.webp;*.bmp\0All\0*.*\0";
    ofn.lpstrFile=path; ofn.nMaxFile=MAX_PATH; ofn.Flags=OFN_FILEMUSTEXIST;
    if(!GetOpenFileNameW(&ofn))return;
    FILE* f=_wfopen(path,L"rb");
    if(!f)return;
    fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
    std::vector<uint8_t> data(n);
    fread(data.data(),1,n,f); fclose(f);
    Decoded img;
    if(!wicDecode(data,img)){MessageBoxW(nullptr,L"تعذّر قراءة الصورة المختارة",L"خطأ",MB_OK);return;}
    Replacement rep; rep.item=idx;
    if(it.kind=="FTC"||it.kind=="STH-FTC"){
        int tw=it.w, th=it.h;
        if(tw<=0){Decoded orig=decodeAny(it);tw=orig.w;th=orig.h;}
        rep.image=resizeDecoded(img,tw,th);
    }else{
        Decoded orig=decodeAny(it);
        Decoded sized=orig.ok?resizeDecoded(img,orig.w,orig.h):img;
        bool ok=false;
        if(it.kind=="WEBP"){
            static const GUID WEBP_FMT={0xe094f0e7,0x2f45,0x4245,{0xbc,0x8d,0x77,0x42,0xc9,0xd0,0xc9,0x0b}};
            ok=wicEncode(sized,WEBP_FMT,rep.fileBytes);
            if(!ok){MessageBoxW(nullptr,L"ويندوز عندك لا يدعم ترميز WEBP. جرّب صورة أخرى أو حدّث ويندوز.",L"خطأ",MB_OK);return;}
        }else if(it.kind=="PNG"){
            int len=0;
            unsigned char* png=stbi_write_png_to_mem(sized.rgba.data(),sized.w*4,sized.w,sized.h,4,&len);
            if(png){rep.fileBytes.assign(png,png+len);free(png);ok=true;}
        }else if(it.kind=="BMP") ok=wicEncode(sized,GUID_ContainerFormatBmp,rep.fileBytes);
        else if(it.kind=="JPG") ok=wicEncode(sized,GUID_ContainerFormatJpeg,rep.fileBytes);
        else {MessageBoxW(nullptr,L"استبدال هذا النوع غير مدعوم بعد",L"تنبيه",MB_OK);return;}
        if(!ok){MessageBoxW(nullptr,L"فشل ترميز الصورة",L"خطأ",MB_OK);return;}
        rep.image=sized;
    }
    g_replacements[idx]=rep;
    std::wstring msg=L"أُضيف الاستبدال ("+std::to_wstring(g_replacements.size())+L" حتى الآن). اضغط «حفظ APK معدّل وموقّع» عند الانتهاء.";
    SetWindowTextW(hCount,msg.c_str());
    // preview replacement
    if(hBitmap){DeleteObject(hBitmap);hBitmap=nullptr;}
    Decoded prev=rep.image.ok?rep.image:img;
    hBitmap=makeBitmap(prev); g_bmpW=prev.w; g_bmpH=prev.h;
    InvalidateRect(hPreview,nullptr,TRUE);
}

// ----- DER helpers -----
static void derLen(std::vector<uint8_t>& v,size_t n){
    if(n<128)v.push_back((uint8_t)n);
    else if(n<256){v.push_back(0x81);v.push_back((uint8_t)n);}
    else{v.push_back(0x82);v.push_back((uint8_t)(n>>8));v.push_back((uint8_t)n);}
}
static std::vector<uint8_t> derTLV(uint8_t tag,const std::vector<uint8_t>& body){
    std::vector<uint8_t> v; v.push_back(tag); derLen(v,body.size());
    v.insert(v.end(),body.begin(),body.end()); return v;
}
static std::vector<uint8_t> derSeq(std::initializer_list<std::vector<uint8_t>> parts){
    std::vector<uint8_t> body;
    for(auto& p:parts)body.insert(body.end(),p.begin(),p.end());
    return derTLV(0x30,body);
}
static std::vector<uint8_t> derInt(const uint8_t* d,size_t n){
    std::vector<uint8_t> body;
    if(n&&d[0]&0x80)body.push_back(0);
    body.insert(body.end(),d,d+n);
    return derTLV(0x02,body);
}
static std::vector<uint8_t> derOid(std::initializer_list<uint8_t> bytes){
    return derTLV(0x06,std::vector<uint8_t>(bytes));
}

struct SigningKey{
    BCRYPT_ALG_HANDLE alg=nullptr;
    BCRYPT_KEY_HANDLE key=nullptr;
    std::vector<uint8_t> certDer,spkiDer;
    std::vector<uint8_t> sign(const std::vector<uint8_t>& data){
        uint8_t hash[32]; sha256(data.data(),data.size(),hash);
        BCRYPT_PKCS1_PADDING_INFO pad{(LPCWSTR)L"SHA256"};
        DWORD sigLen=0;
        if(BCryptSignHash(key,&pad,hash,32,nullptr,0,&sigLen,BCRYPT_PAD_PKCS1)!=0)return {};
        std::vector<uint8_t> sig(sigLen);
        if(BCryptSignHash(key,&pad,hash,32,sig.data(),sigLen,&sigLen,BCRYPT_PAD_PKCS1)!=0)return {};
        sig.resize(sigLen);
        return sig;
    }
};

static bool loadOrCreateKey(SigningKey& sk,std::string& err){
    if(BCryptOpenAlgorithmProvider(&sk.alg,BCRYPT_RSA_ALGORITHM,nullptr,0)!=0){err="bcrypt open";return false;}
    wchar_t exe[MAX_PATH]={}; GetModuleFileNameW(nullptr,exe,MAX_PATH);
    std::wstring dir=exe; dir=dir.substr(0,dir.find_last_of(L'\\')+1);
    std::wstring keyPath=dir+L"viewer-signing-key.bin";
    FILE* f=_wfopen(keyPath.c_str(),L"rb");
    if(f){
        fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
        std::vector<uint8_t> blob(n); fread(blob.data(),1,n,f); fclose(f);
        if(BCryptImportKeyPair(sk.alg,nullptr,BCRYPT_RSAPRIVATE_BLOB,&sk.key,blob.data(),(ULONG)blob.size(),0)!=0){
            err="import saved key failed"; return false;
        }
    }else{
        if(BCryptGenerateKeyPair(sk.alg,&sk.key,2048,0)!=0){err="keygen";return false;}
        if(BCryptFinalizeKeyPair(sk.key,0)!=0){err="finalize key";return false;}
        DWORD blobLen=0;
        BCryptExportKey(sk.key,nullptr,BCRYPT_RSAPRIVATE_BLOB,nullptr,0,&blobLen,0);
        std::vector<uint8_t> blob(blobLen);
        BCryptExportKey(sk.key,nullptr,BCRYPT_RSAPRIVATE_BLOB,blob.data(),blobLen,&blobLen,0);
        FILE* o=_wfopen(keyPath.c_str(),L"wb");
        if(o){fwrite(blob.data(),1,blob.size(),o);fclose(o);}
    }
    // public key -> SPKI + cert
    DWORD pubLen=0;
    BCryptExportKey(sk.key,nullptr,BCRYPT_RSAPUBLIC_BLOB,nullptr,0,&pubLen,0);
    std::vector<uint8_t> pub(pubLen);
    BCryptExportKey(sk.key,nullptr,BCRYPT_RSAPUBLIC_BLOB,pub.data(),pubLen,&pubLen,0);
    auto* hdr=(BCRYPT_RSAKEY_BLOB*)pub.data();
    const uint8_t* exp=pub.data()+sizeof(BCRYPT_RSAKEY_BLOB);
    const uint8_t* mod=exp+hdr->cbPublicExp;
    auto rsaPub=derSeq({derInt(mod,hdr->cbModulus),derInt(exp,hdr->cbPublicExp)});
    std::vector<uint8_t> bitBody; bitBody.push_back(0);
    bitBody.insert(bitBody.end(),rsaPub.begin(),rsaPub.end());
    auto algId=derSeq({derOid({0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01}),derTLV(0x05,{})});
    sk.spkiDer=derSeq({algId,derTLV(0x03,bitBody)});
    // certificate
    auto sigAlg=derSeq({derOid({0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b}),derTLV(0x05,{})});
    std::string cn="DLS27 Image Viewer";
    auto name=derSeq({derTLV(0x31,derSeq({derOid({0x55,0x04,0x03}),
        derTLV(0x0c,std::vector<uint8_t>(cn.begin(),cn.end()))}))});
    auto validity=derSeq({
        derTLV(0x17,std::vector<uint8_t>{'2','5','0','1','0','1','0','0','0','0','0','0','Z'}),
        derTLV(0x17,std::vector<uint8_t>{'5','5','0','1','0','1','0','0','0','0','0','0','Z'})});
    uint8_t serial=1;
    auto version=derTLV(0xa0,derInt(&serial,1)); // [0] EXPLICIT 2 -> value below fixed
    version=derTLV(0xa0,derTLV(0x02,{2}));
    auto tbs=derSeq({version,derInt(&serial,1),sigAlg,name,validity,name,sk.spkiDer});
    auto sig=sk.sign(tbs);
    if(sig.empty()){err="cert sign";return false;}
    std::vector<uint8_t> sigBits; sigBits.push_back(0);
    sigBits.insert(sigBits.end(),sig.begin(),sig.end());
    sk.certDer=derSeq({tbs,sigAlg,derTLV(0x03,sigBits)});
    return true;
}

static void saveModified(){
    if(g_replacements.empty()){
        MessageBoxW(nullptr,L"لا توجد استبدالات بعد. اختر صورة واضغط «استبدال بصورة...» أولًا.",L"تنبيه",MB_OK);
        return;
    }
    std::wstring out=saveDialog(L"APK\0*.apk\0",L"DLS27-modified.apk");
    if(out.empty())return;
    std::vector<Replacement> reps;
    for(auto& kv:g_replacements)reps.push_back(kv.second);
    std::string err;
    auto progress=[&](const std::string& s){
        SetWindowTextW(hCount,widen(s).c_str());
        MSG msg; while(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageW(&msg);}
    };
    progress("جارٍ إعادة الحزم...");
    if(!saveModifiedApk(g_app,narrow(out),reps,err,progress)){
        MessageBoxW(nullptr,widen("فشل الحفظ: "+err).c_str(),L"خطأ",MB_OK);
        return;
    }
    progress("جارٍ التوقيع...");
    SigningKey sk;
    if(!loadOrCreateKey(sk,err)){
        MessageBoxW(nullptr,widen("حُفظ الـAPK بدون توقيع: "+err).c_str(),L"تنبيه",MB_OK);
        return;
    }
    if(!signApkV2(narrow(out),sk.certDer,sk.spkiDer,
                  [&](const std::vector<uint8_t>& d){return sk.sign(d);},err)){
        MessageBoxW(nullptr,widen("حُفظ الـAPK لكن فشل التوقيع: "+err).c_str(),L"تنبيه",MB_OK);
        return;
    }
    MessageBoxW(nullptr,
        L"تم حفظ APK معدّل وموقّع (v2).\n\n"
        L"ملاحظة: التوقيع بمفتاح جديد (viewer-signing-key.bin بجانب البرنامج)، "
        L"لذلك احذف النسخة المثبتة حاليًا قبل تثبيت المعدّلة، واحتفظ بملف المفتاح "
        L"لأن التعديلات القادمة بنفس المفتاح تُثبّت كتحديث.",
        L"تم",MB_OK);
    SetWindowTextW(hCount,L"تم الحفظ والتوقيع");
}


enum{ ID_OPEN=101,ID_EXPORT_PNG,ID_EXPORT_ORIG,ID_EXPORT_ALL,ID_SEARCH,ID_KIND,ID_LIST,ID_REPLACE,ID_SAVE_APK };

static LRESULT CALLBACK WndProc(HWND hwnd,UINT msg,WPARAM wp,LPARAM lp){
    switch(msg){
    case WM_CREATE:{
        HINSTANCE hi=GetModuleHandleW(nullptr);
        CreateWindowW(L"BUTTON",L"فتح APK",WS_CHILD|WS_VISIBLE,10,10,110,32,hwnd,(HMENU)ID_OPEN,hi,nullptr);
        hSearch=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_AUTOHSCROLL,130,10,340,32,hwnd,(HMENU)ID_SEARCH,hi,nullptr);
        SendMessageW(hSearch,EM_SETCUEBANNER,TRUE,(LPARAM)L"ابحث بالاسم أو المسار... (مثال: kits أو t2 أو playerphotos)");
        hKind=CreateWindowW(L"COMBOBOX",L"",WS_CHILD|WS_VISIBLE|CBS_DROPDOWNLIST,480,10,140,200,hwnd,(HMENU)ID_KIND,hi,nullptr);
        for(auto k:{L"كل الأنواع",L"FTC",L"WEBP",L"PNG",L"STH-FTC",L"BMP",L"JPG",L"ICO"})
            SendMessageW(hKind,CB_ADDSTRING,0,(LPARAM)k);
        SendMessageW(hKind,CB_SETCURSEL,0,0);
        CreateWindowW(L"BUTTON",L"تصدير PNG",WS_CHILD|WS_VISIBLE,630,10,120,32,hwnd,(HMENU)ID_EXPORT_PNG,hi,nullptr);
        CreateWindowW(L"BUTTON",L"تصدير الأصلي",WS_CHILD|WS_VISIBLE,760,10,120,32,hwnd,(HMENU)ID_EXPORT_ORIG,hi,nullptr);
        CreateWindowW(L"BUTTON",L"تصدير الكل PNG",WS_CHILD|WS_VISIBLE,890,10,140,32,hwnd,(HMENU)ID_EXPORT_ALL,hi,nullptr);
        CreateWindowW(L"BUTTON",L"استبدال بصورة...",WS_CHILD|WS_VISIBLE,10,46,160,30,hwnd,(HMENU)ID_REPLACE,hi,nullptr);
        CreateWindowW(L"BUTTON",L"حفظ APK معدّل وموقّع",WS_CHILD|WS_VISIBLE,180,46,200,30,hwnd,(HMENU)ID_SAVE_APK,hi,nullptr);
        hCount=CreateWindowW(L"STATIC",L"",WS_CHILD|WS_VISIBLE,390,50,640,22,hwnd,nullptr,hi,nullptr);
        hList=CreateWindowW(L"LISTBOX",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|WS_VSCROLL|LBS_NOTIFY|LBS_OWNERDRAWFIXED|LBS_HASSTRINGS,
                            10,84,620,600,hwnd,(HMENU)ID_LIST,hi,nullptr);
        SendMessageW(hList,LB_SETITEMHEIGHT,0,56);
        hPreview=CreateWindowW(L"STATIC",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|SS_OWNERDRAW,640,84,560,440,hwnd,nullptr,hi,nullptr);
        hInfo=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_MULTILINE|ES_READONLY,640,528,560,150,hwnd,nullptr,hi,nullptr);
        DragAcceptFiles(hwnd,TRUE);
        return 0;
    }
    case WM_SIZE:{
        int W=LOWORD(lp),H=HIWORD(lp);
        MoveWindow(hList,10,84,W/2-20,H-94,TRUE);
        MoveWindow(hPreview,W/2+10,84,W/2-20,H-266,TRUE);
        MoveWindow(hInfo,W/2+10,H-172,W/2-20,162,TRUE);
        return 0;
    }
    case WM_MEASUREITEM:{
        auto* mi=(MEASUREITEMSTRUCT*)lp; mi->itemHeight=56; return TRUE;
    }
    case WM_DRAWITEM:{
        auto* di=(DRAWITEMSTRUCT*)lp;
        if(di->CtlID==ID_LIST && di->itemID!=(UINT)-1 && di->itemID<g_filtered.size()){
            int idx=g_filtered[di->itemID];
            bool sel=di->itemState&ODS_SELECTED;
            FillRect(di->hDC,&di->rcItem,(HBRUSH)GetStockObject(sel?LTGRAY_BRUSH:WHITE_BRUSH));
            auto tc=g_thumbCache.find(idx);
            HBITMAP thumb=nullptr;
            if(tc!=g_thumbCache.end()) thumb=tc->second;
            else{
                Decoded d=decodeAny(g_app.items()[idx],48);
                thumb=d.ok?makeBitmap(d):nullptr;
                if(g_thumbCache.size()>400){
                    for(auto&kv:g_thumbCache) if(kv.second) DeleteObject(kv.second);
                    g_thumbCache.clear();
                }
                g_thumbCache[idx]=thumb;
            }
            if(thumb){
                BITMAP bm{}; GetObjectW(thumb,sizeof(bm),&bm);
                HDC mem=CreateCompatibleDC(di->hDC);
                SelectObject(mem,thumb);
                int tw=48,th=48;
                if(bm.bmWidth>bm.bmHeight) th=48*bm.bmHeight/std::max(1L,bm.bmWidth);
                else tw=48*bm.bmWidth/std::max(1L,bm.bmHeight);
                SetStretchBltMode(di->hDC,HALFTONE);
                StretchBlt(di->hDC,di->rcItem.left+4,di->rcItem.top+4,tw,th,mem,0,0,bm.bmWidth,bm.bmHeight,SRCCOPY);
                DeleteDC(mem);
            }
            const auto& it=g_app.items()[idx];
            std::wstring line1=widen(it.path);
            std::wstring line2=widen(it.kind+"  •  "+it.source);
            SetBkMode(di->hDC,TRANSPARENT);
            TextOutW(di->hDC,di->rcItem.left+60,di->rcItem.top+6,line1.c_str(),(int)line1.size());
            SetTextColor(di->hDC,RGB(110,110,110));
            TextOutW(di->hDC,di->rcItem.left+60,di->rcItem.top+30,line2.c_str(),(int)line2.size());
            SetTextColor(di->hDC,RGB(0,0,0));
            return TRUE;
        }
        if(di->hwndItem==hPreview){
            RECT rc=di->rcItem;
            // checkerboard
            for(int y=rc.top;y<rc.bottom;y+=16)for(int x=rc.left;x<rc.right;x+=16){
                RECT cell{x,y,std::min(x+16,(int)rc.right),std::min(y+16,(int)rc.bottom)};
                FillRect(di->hDC,&cell,(HBRUSH)GetStockObject(((x+y)/16)%2?LTGRAY_BRUSH:WHITE_BRUSH));
            }
            if(hBitmap){
                int aw=rc.right-rc.left, ah=rc.bottom-rc.top;
                double s=std::min((double)aw/g_bmpW,(double)ah/g_bmpH);
                if(s>4)s=4;
                int dw=(int)(g_bmpW*s), dh=(int)(g_bmpH*s);
                HDC mem=CreateCompatibleDC(di->hDC);
                SelectObject(mem,hBitmap);
                SetStretchBltMode(di->hDC,HALFTONE);
                BLENDFUNCTION bf{AC_SRC_OVER,0,255,AC_SRC_ALPHA};
                AlphaBlend(di->hDC,rc.left+(aw-dw)/2,rc.top+(ah-dh)/2,dw,dh,mem,0,0,g_bmpW,g_bmpH,bf);
                DeleteDC(mem);
            }
            return TRUE;
        }
        return FALSE;
    }
    case WM_COMMAND:{
        int id=LOWORD(wp), code=HIWORD(wp);
        if(id==ID_OPEN){
            wchar_t path[MAX_PATH]={};
            OPENFILENAMEW ofn{}; ofn.lStructSize=sizeof(ofn);
            ofn.lpstrFilter=L"APK\0*.apk\0All\0*.*\0"; ofn.lpstrFile=path; ofn.nMaxFile=MAX_PATH;
            ofn.Flags=OFN_FILEMUSTEXIST;
            if(GetOpenFileNameW(&ofn)) loadApk(path);
        }
        else if(id==ID_EXPORT_PNG) exportPng();
        else if(id==ID_EXPORT_ORIG) exportOriginal();
        else if(id==ID_EXPORT_ALL) exportAllFiltered();
        else if(id==ID_REPLACE) replaceSelected();
        else if(id==ID_SAVE_APK) saveModified();
        else if(id==ID_SEARCH && code==EN_CHANGE) applyFilter();
        else if(id==ID_KIND && code==CBN_SELCHANGE) applyFilter();
        else if(id==ID_LIST && code==LBN_SELCHANGE) showSelected();
        return 0;
    }
    case WM_DROPFILES:{
        HDROP drop=(HDROP)wp;
        wchar_t path[MAX_PATH]={};
        if(DragQueryFileW(drop,0,path,MAX_PATH)) loadApk(path);
        DragFinish(drop);
        return 0;
    }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(hwnd,msg,wp,lp);
}

int WINAPI WinMain(HINSTANCE hi,HINSTANCE,LPSTR,int show){
    CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    CoCreateInstance(CLSID_WICImagingFactory,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&g_wic));
    WNDCLASSW wc{}; wc.lpfnWndProc=WndProc; wc.hInstance=hi;
    wc.lpszClassName=L"DLSImageViewer"; wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    wc.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);
    RegisterClassW(&wc);
    HWND hwnd=CreateWindowW(L"DLSImageViewer",L"عارض صور DLS27 — كل صور التطبيق",
        WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,1240,780,nullptr,nullptr,hi,nullptr);
    ShowWindow(hwnd,show); UpdateWindow(hwnd);
    // auto-load: argv path, else DLS27V2.apk beside exe / cwd
    int argc=0; LPWSTR* argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    bool loaded=false;
    if(argc>1) loaded=loadApk(argv[1]);
    if(!loaded){
        wchar_t exe[MAX_PATH]={}; GetModuleFileNameW(nullptr,exe,MAX_PATH);
        std::wstring dir=exe; dir=dir.substr(0,dir.find_last_of(L'\\')+1);
        if(GetFileAttributesW((dir+L"DLS27V2.apk").c_str())!=INVALID_FILE_ATTRIBUTES)
            loaded=loadApk(dir+L"DLS27V2.apk");
        else if(GetFileAttributesW(L"DLS27V2.apk")!=INVALID_FILE_ATTRIBUTES)
            loaded=loadApk(L"DLS27V2.apk");
    }
    if(!loaded) SetWindowTextW(hCount,L"اضغط «فتح APK» أو اسحب ملف اللعبة هنا");
    MSG msg;
    while(GetMessageW(&msg,nullptr,0,0)>0){ TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}
