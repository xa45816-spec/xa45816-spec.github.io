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

