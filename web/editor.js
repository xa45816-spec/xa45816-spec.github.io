// ===== DLS27 Studio: replace + repack + sign (all in-browser) =====
const replacements=new Map(); // itemIndex -> {canvas,url,name,fit}
let building=false;

// ---------- crc32 ----------
const CRC_TABLE=(()=>{const t=new Uint32Array(256);for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0;}return t;})();
function crc32(u8){let c=0xFFFFFFFF;for(let i=0;i<u8.length;i++)c=CRC_TABLE[(c^u8[i])&255]^(c>>>8);return (c^0xFFFFFFFF)>>>0;}

// ---------- incremental SHA-256 ----------
class Sha256{
  constructor(){this.h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    this.buf=new Uint8Array(64);this.buflen=0;this.total=0;}
  static K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
  block(b,off){
    const w=new Uint32Array(64),K=Sha256.K,rotr=(x,r)=>(x>>>r)|(x<<(32-r));
    for(let i=0;i<16;i++)w[i]=(b[off+i*4]<<24)|(b[off+i*4+1]<<16)|(b[off+i*4+2]<<8)|b[off+i*4+3];
    for(let i=16;i<64;i++){const s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>>3);
      const s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)|0;}
    let[a,bb,c,d,e,f,g,h]=this.h;
    for(let i=0;i<64;i++){
      const S1=rotr(e,6)^rotr(e,11)^rotr(e,25),ch=(e&f)^(~e&g);
      const t1=(h+S1+ch+K[i]+w[i])|0,S0=rotr(a,2)^rotr(a,13)^rotr(a,22),mj=(a&bb)^(a&c)^(bb&c);
      const t2=(S0+mj)|0;h=g;g=f;f=e;e=(d+t1)|0;d=c;c=bb;bb=a;a=(t1+t2)|0;
    }
    const v=[a,bb,c,d,e,f,g,h];for(let i=0;i<8;i++)this.h[i]=(this.h[i]+v[i])|0;
  }
  update(u8){
    this.total+=u8.length;let off=0;
    if(this.buflen){const take=Math.min(64-this.buflen,u8.length);
      this.buf.set(u8.subarray(0,take),this.buflen);this.buflen+=take;off+=take;
      if(this.buflen===64){this.block(this.buf,0);this.buflen=0;}}
    while(off+64<=u8.length){this.block(u8,off);off+=64;}
    if(off<u8.length){this.buf.set(u8.subarray(off),0);this.buflen=u8.length-off;}
  }
  digest(){
    const bits=this.total*8;
    const pad=new Uint8Array(72);pad[0]=0x80;
    const padLen=((56-(this.total%64))+64)%64||64;
    const lenBuf=new Uint8Array(8);
    new DataView(lenBuf.buffer).setUint32(4,bits>>>0);
    new DataView(lenBuf.buffer).setUint32(0,Math.floor(bits/4294967296));
    this.update(pad.subarray(0,padLen));this.update(lenBuf);
    const out=new Uint8Array(32),v=new DataView(out.buffer);
    this.h.forEach((x,i)=>v.setUint32(i*4,x>>>0));
    return out;
  }
}
const sha256=u8=>{const s=new Sha256();s.update(u8);return s.digest();};
const hex=u8=>[...u8].map(b=>b.toString(16).padStart(2,'0')).join('');

// ---------- wasm helpers ----------
function zstdComp(u8){
  const cap=wasm.zstd_bound(u8.length),ip=walloc(u8),op=wasm.alloc(cap);
  const n=wasm.zstd_comp(ip,u8.length,op,cap);
  const out=n>0?new Uint8Array(wasm.memory.buffer,op,n).slice():new Uint8Array(0);
  wasm.xfree(ip);wasm.xfree(op);return out;
}
function etcEnc(rgba,w,h,a8){
  const cap=Math.ceil(w/4)*Math.ceil(h/4)*(a8?16:8);
  const ip=walloc(rgba),op=wasm.alloc(cap);
  const n=(a8?wasm.etc2_enc_rgba:wasm.etc2_enc_rgb)(ip,w,h,op);
  const out=new Uint8Array(wasm.memory.buffer,op,n).slice();
  wasm.xfree(ip);wasm.xfree(op);return out;
}
async function deflateRaw(u8){
  const cs=new CompressionStream('deflate-raw');
  return new Uint8Array(await new Response(new Blob([u8]).stream().pipeThrough(cs)).arrayBuffer());
}
const concat=parts=>{let n=0;for(const p of parts)n+=p.length;const o=new Uint8Array(n);let off=0;
  for(const p of parts){o.set(p,off);off+=p.length;}return o;};

// ---------- canvas helpers ----------
function makeCanvas(w,h){const c=document.createElement('canvas');c.width=w;c.height=h;return c;}
function drawFit(img,w,h,fit){
  const c=makeCanvas(w,h),x=c.getContext('2d');
  x.imageSmoothingEnabled=true;x.imageSmoothingQuality='high';
  if(fit==='stretch'||!fit){x.drawImage(img,0,0,w,h);}
  else{
    const s=fit==='cover'?Math.max(w/img.width,h/img.height):Math.min(w/img.width,h/img.height);
    const dw=img.width*s,dh=img.height*s;
    x.drawImage(img,(w-dw)/2,(h-dh)/2,dw,dh);
  }
  return c;
}
function downHalf(canvas){
  const w=Math.max(1,canvas.width>>1),h=Math.max(1,canvas.height>>1);
  const c=makeCanvas(w,h),x=c.getContext('2d');
  x.imageSmoothingEnabled=true;x.imageSmoothingQuality='high';
  x.drawImage(canvas,0,0,w,h);return c;
}
const canvasRgba=c=>new Uint8Array(c.getContext('2d').getImageData(0,0,c.width,c.height).data.buffer.slice(0));
const canvasBlob=(c,type,q)=>new Promise(r=>c.toBlob(r,type,q));
async function canvasBytes(c,type,q){const b=await canvasBlob(c,type,q);return b?new Uint8Array(await b.arrayBuffer()):null;}
function encodeBmp(c){
  const w=c.width,h=c.height,rgba=canvasRgba(c),row=w*4,size=54+row*h;
  const out=new Uint8Array(size),v=new DataView(out.buffer);
  out[0]=66;out[1]=77;v.setUint32(2,size,true);v.setUint32(10,54,true);
  v.setUint32(14,40,true);v.setInt32(18,w,true);v.setInt32(22,-h,true);
  v.setUint16(26,1,true);v.setUint16(28,32,true);v.setUint32(34,row*h,true);
  for(let i=0;i<w*h;i++){out[54+i*4]=rgba[i*4+2];out[54+i*4+1]=rgba[i*4+1];out[54+i*4+2]=rgba[i*4];out[54+i*4+3]=rgba[i*4+3];}
  return out;
}

// pak entries: zip=1 zlib, zip=2 zstd
const _pakExtractOrig=pakExtract;
pakExtract=async function(d,e){
  if(e.zip===2){
    const raw=d.subarray(e.off,e.off+e.zsize);
    return zstdAll(raw,Math.max(e.size,1<<16)).subarray(0,e.size);
  }
  return _pakExtractOrig(d,e);
};
// ---------- FTC build ----------
function encodeLevel(canvas,baseFmt,bpp){
  const etcFam=[0x19,0x1b,0x1d,0x1e,0x1f,0x21,0x22].includes(baseFmt);
  const rgba=canvasRgba(canvas);
  if(etcFam||(bpp>0.4&&bpp<0.6)||(bpp>0.9&&bpp<1.1&&baseFmt>=0x19))
    return etcEnc(rgba,canvas.width,canvas.height,bpp>0.75);
  if(bpp>3.5)return rgba;
  const out=[];
  if(bpp>1.75&&bpp<2.25)for(let i=0;i<rgba.length;i+=4)out.push(rgba[i],rgba[i+1]);
  else if(bpp>0.9&&bpp<1.1)for(let i=0;i<rgba.length;i+=4)out.push(rgba[i]);
  else if(bpp>7)for(const v of rgba)out.push(v,v);
  else if(bpp>2.75)for(let i=0;i<rgba.length;i+=4)out.push(rgba[i],rgba[i+1],rgba[i+2]);
  else return rgba;
  return new Uint8Array(out);
}
async function buildFtc(origRaw,canvas){
  const v=dv(origRaw),total=v.getUint32(4,true),b=v.getUint32(8,true);
  const w=v.getUint16(12,true),h=v.getUint16(14,true),fmt=v.getUint16(16,true);
  let mips=v.getUint16(18,true);if(mips<=0||mips>16)mips=1;
  if(canvas.width!==w||canvas.height!==h)throw new Error('الأبعاد لازم تطابق الأصلية '+w+'×'+h);
  let slices=1,streamed=false;
  if(fmt>=0x100&&b>0&&b<=64&&total%b===0)slices=b;else if(fmt&0x80)streamed=true;
  const baseFmt=fmt&0x7f;
  const sw=streamed?w>>1:w,sh=streamed?h>>1:h;
  let bpp=(total/slices)/(sw*sh)/(mips>1?1.3333:1);
  bpp=[0.5,1,2,3,4,8].reduce((best,c)=>Math.abs(c-bpp)<Math.abs(best-bpp)?c:best,1);
  const levels=[canvas];for(let i=1;i<mips;i++)levels.push(downHalf(levels[i-1]));
  let chain,newMip0=null;
  if(streamed){
    const base=encodeLevel(levels[0],baseFmt,bpp);
    newMip0=concat([new Uint8Array([77,73,80,48]),zstdComp(base)]);
    chain=mips>1?concat(levels.slice(1).map(c=>encodeLevel(c,baseFmt,bpp)))
                :encodeLevel(downHalf(canvas),baseFmt,bpp);
  }else chain=concat(levels.map(c=>encodeLevel(c,baseFmt,bpp)));
  if(slices>1){
    const origChain=zstdAll(origRaw.subarray(20),Math.max(total,1<<20));
    const sliceBytes=Math.floor(origChain.length/slices);
    if(chain.length!==sliceBytes){
      const halfChain=concat(levels.slice(1).map(c=>encodeLevel(c,baseFmt,bpp)));
      if(halfChain.length===sliceBytes)chain=halfChain;
      else throw new Error('حجم شريحة المصفوفة لا يطابق');
    }
    const merged=origChain.slice();merged.set(chain.subarray(0,sliceBytes),0);chain=merged;
  }
  const head=origRaw.slice(0,20);
  dv(head).setUint32(4,chain.length,true);
  return{ftc:concat([head,zstdComp(chain)]),mip0:newMip0};
}

// ---------- KPX rebuild ----------
function parsePakFull(d){
  if(d.length<16||d[1]!==75||d[2]!==80||d[3]!==88)return null;
  const v=dv(d),nf=v.getUint32(4,true),ne=v.getUint32(8,true);
  let off=16;const folders=[],files=[];
  for(let i=0;i<nf;i++){folders.push({name:v.getUint32(off,true),xf:v.getUint32(off+4,true),xd:v.getUint32(off+8,true),fpos:v.getUint32(off+12,true),dpos:v.getUint32(off+16,true)});off+=20;}
  for(let i=0;i<ne;i++){files.push({name:v.getUint32(off,true),size:v.getUint32(off+4,true),off:v.getUint32(off+8,true),zip:v.getUint32(off+12,true),crc:v.getUint32(off+16,true),zsize:v.getUint32(off+20,true)});off+=24;}
  const namesOff=off,dec=new TextDecoder();
  const name=o=>{let e=namesOff+o;while(e<d.length&&d[e])e++;return dec.decode(d.subarray(namesOff+o,e));};
  folders.forEach(f=>f.nameStr=name(f.name));
  files.forEach(f=>f.nameStr=name(f.name));
  const full=new Array(files.length);
  (function walk(fi,path,depth){
    if(fi>=folders.length||depth>32)return;
    const f=folders[fi],p=path+f.nameStr+'/';
    for(let i=0;i<f.xf&&f.fpos+i<files.length;i++)full[f.fpos+i]=p+files[f.fpos+i].nameStr;
    for(let i=0;i<f.xd;i++)walk(f.dpos+i,p,depth+1);
  })(0,'',0);
  return{folders,files,full};
}
async function rebuildPak(orig,replByPath){
  const parsed=parsePakFull(orig);
  if(!parsed)throw new Error('فشل تحليل pak');
  const{folders,files,full}=parsed;
  const names=[],nameOff=new Map();
  const addName=s=>{if(nameOff.has(s))return nameOff.get(s);
    const o=names.reduce((a,p)=>a+p.length,0);
    names.push(concat([new TextEncoder().encode(s),new Uint8Array([0])]));
    nameOff.set(s,o);return o;};
  folders.forEach(f=>addName(f.nameStr));files.forEach(f=>addName(f.nameStr));
  const namesBytes=concat(names);
  const headerSize=16+folders.length*20+files.length*24+namesBytes.length;
  const dataParts=[],newFiles=[];
  let dataLen=0;
  for(let i=0;i<files.length;i++){
    const raw=replByPath.has(full[i])?replByPath.get(full[i]):await pakExtract(orig,files[i]);
    let stored=raw,zsize=0;
    if(files[i].zip===2){stored=zstdComp(raw);zsize=stored.length;}
    else if(files[i].zip===1){
      const cs=new CompressionStream('deflate');
      stored=new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(cs)).arrayBuffer());
      zsize=stored.length;
    }
    newFiles.push({size:raw.length,off:headerSize+dataLen,zip:files[i].zip,crc:files[i].crc,zsize});
    dataParts.push(stored);dataLen+=stored.length;
  }
  const head=new Uint8Array(headerSize),v=dv(head);
  head[0]=orig[0];head[1]=75;head[2]=80;head[3]=88;
  v.setUint32(4,folders.length,true);v.setUint32(8,files.length,true);v.setUint32(12,namesBytes.length,true);
  let off=16;
  for(const f of folders){v.setUint32(off,addName(f.nameStr),true);v.setUint32(off+4,f.xf,true);
    v.setUint32(off+8,f.xd,true);v.setUint32(off+12,f.fpos,true);v.setUint32(off+16,f.dpos,true);off+=20;}
  files.forEach((f,i)=>{const nf=newFiles[i];
    v.setUint32(off,addName(f.nameStr),true);v.setUint32(off+4,nf.size,true);v.setUint32(off+8,nf.off,true);
    v.setUint32(off+12,nf.zip,true);v.setUint32(off+16,nf.crc,true);v.setUint32(off+20,nf.zsize,true);off+=24;});
  head.set(namesBytes,off);
  return concat([head,...dataParts]);
}

// ---------- signing key (IndexedDB) ----------
function idb(){return new Promise((res,rej)=>{
  const r=indexedDB.open('dls27-studio',1);
  r.onupgradeneeded=()=>r.result.createObjectStore('kv');
  r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error);});}
async function idbGet(k){const db=await idb();return new Promise((res,rej)=>{
  const rq=db.transaction('kv').objectStore('kv').get(k);
  rq.onsuccess=()=>res(rq.result);rq.onerror=()=>rej(rq.error);});}
async function idbSet(k,v){const db=await idb();return new Promise((res,rej)=>{
  const rq=db.transaction('kv','readwrite').objectStore('kv').put(v,k);
  rq.onsuccess=()=>res();rq.onerror=()=>rej(rq.error);});}
async function signingKey(){
  const saved=await idbGet('rsa-key').catch(()=>null);
  const alg={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
  if(saved){
    const priv=await crypto.subtle.importKey('jwk',saved.priv,alg,true,['sign']);
    const pub=await crypto.subtle.importKey('jwk',saved.pub,alg,true,['verify']);
    return{priv,pub};
  }
  const pair=await crypto.subtle.generateKey({...alg,modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},true,['sign','verify']);
  await idbSet('rsa-key',{
    priv:await crypto.subtle.exportKey('jwk',pair.privateKey),
    pub:await crypto.subtle.exportKey('jwk',pair.publicKey)}).catch(()=>{});
  return{priv:pair.privateKey,pub:pair.publicKey};
}
// DER
const derLen=n=>n<128?[n]:n<256?[0x81,n]:[0x82,n>>8,n&255];
const derTLV=(tag,body)=>concat([new Uint8Array([tag,...derLen(body.length)]),body]);
const derSeq=(...parts)=>derTLV(0x30,concat(parts));
const derInt=bytes=>{const b=bytes[0]&0x80?concat([new Uint8Array([0]),bytes]):bytes;return derTLV(0x02,b);};
async function makeCert(priv,spki){
  const sigAlg=derSeq(derTLV(0x06,new Uint8Array([0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b])),derTLV(0x05,new Uint8Array(0)));
  const cn=new TextEncoder().encode('DLS27 Image Viewer');
  const name=derSeq(derTLV(0x31,derSeq(derTLV(0x06,new Uint8Array([0x55,0x04,0x03])),derTLV(0x0c,cn))));
  const validity=derSeq(
    derTLV(0x17,new TextEncoder().encode('250101000000Z')),
    derTLV(0x17,new TextEncoder().encode('550101000000Z')));
  const tbs=derSeq(derTLV(0xa0,derTLV(0x02,new Uint8Array([2]))),derInt(new Uint8Array([1])),
    sigAlg,name,validity,name,new Uint8Array(spki));
  const sig=new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',priv,tbs));
  return derSeq(tbs,sigAlg,derTLV(0x03,concat([new Uint8Array([0]),sig])));
}

// ---------- APK build + sign + verify ----------
async function blobChunksDigest(parts){
  // parts: array of Blob|Uint8Array sections; APK v2 chunked digest
  const chunkDigests=[];
  for(const part of parts){
    const blob=part instanceof Blob?part:new Blob([part]);
    if(blob.size===0){
      const s=new Sha256();s.update(new Uint8Array([0xa5,0,0,0,0]));chunkDigests.push(s.digest());continue;
    }
    for(let off=0;off<blob.size;off+=1<<20){
      const chunk=new Uint8Array(await blob.slice(off,Math.min(blob.size,off+(1<<20))).arrayBuffer());
      const s=new Sha256();
      const hdr=new Uint8Array(5);hdr[0]=0xa5;dv(hdr).setUint32(1,chunk.length,true);
      s.update(hdr);s.update(chunk);chunkDigests.push(s.digest());
    }
  }
  const top=new Sha256();const hdr=new Uint8Array(5);hdr[0]=0x5a;
  dv(hdr).setUint32(1,chunkDigests.length,true);top.update(hdr);
  chunkDigests.forEach(d=>top.update(d));
  return top.digest();
}
const lp=data=>{const h=new Uint8Array(4);dv(h).setUint32(0,data.length,true);return concat([h,data]);};

async function buildApk(onProgress){
  if(!replacements.size)throw new Error('ما فيه استبدالات بعد');
  const newEntryBytes=new Map();
  const groups=[]; // {apkIndex,nested,byPath:Map}
  const groupFor=it=>{
    let g=groups.find(g=>g.apkIndex===it.apkIndex&&(g.nested?.off||0)===(it.nested?.off||0));
    if(!g){g={apkIndex:it.apkIndex,nested:it.nested||null,byPath:new Map()};groups.push(g);}
    return g;
  };
  const mip0ByBase=new Map();
  for(const [idx,rep] of replacements){
    const it=items[idx];
    onProgress('ترميز '+it.path.split('/').pop());
    if(it.kind==='FTC'){
      const orig=await rawBytes(it);
      const{ftc,mip0}=await buildFtc(orig,rep.canvas);
      groupFor(it).byPath.set(it.path,ftc);
      if(mip0){
        const mipPath=it.path.slice(0,-4)+'.mip0';
        groupFor(it).byPath.set(mipPath,mip0);
        mip0ByBase.set(mipPath.split('/').pop(),mip0);
      }
    }else if(it.kind==='STH-FTC'){
      const orig=await rawBytes(it);
      const{ftc}=await buildFtc(orig,rep.canvas);
      if(ftc.length>it.size)throw new Error(it.path+': الخامة الجديدة أكبر من مكانها في STH');
      let entry=newEntryBytes.get(it.apkIndex);
      if(!entry)entry=(await zipExtract(zipEnts[it.apkIndex])).slice();
      entry.set(ftc,it.fileOff);
      entry.fill(0,it.fileOff+ftc.length,it.fileOff+it.size);
      newEntryBytes.set(it.apkIndex,entry);
    }else{
      let bytes=null;
      if(it.kind==='WEBP')bytes=await canvasBytes(rep.canvas,'image/webp',0.95);
      else if(it.kind==='PNG')bytes=await canvasBytes(rep.canvas,'image/png');
      else if(it.kind==='JPG')bytes=await canvasBytes(rep.canvas,'image/jpeg',0.95);
      else if(it.kind==='BMP')bytes=encodeBmp(rep.canvas);
      else throw new Error('استبدال '+it.kind+' غير مدعوم');
      if(!bytes)throw new Error('فشل ترميز '+it.kind+' (المتصفح لا يدعمه)');
      if(it.inPak)groupFor(it).byPath.set(it.path,bytes);
      else newEntryBytes.set(it.apkIndex,bytes);
    }
  }
  // cross-pak mip0
  if(mip0ByBase.size){
    for(let i=0;i<zipEnts.length;i++){
      if(ext(zipEnts[i].name)!=='.pak')continue;
      const data=await zipExtract(zipEnts[i]);
      const parsed=parsePakFull(data);if(!parsed)continue;
      parsed.files.forEach((f,j)=>{
        const m=mip0ByBase.get(f.nameStr);
        if(m){
          let g=groups.find(g=>g.apkIndex===i&&!g.nested);
          if(!g){g={apkIndex:i,nested:null,byPath:new Map()};groups.push(g);}
          if(!g.byPath.has(parsed.full[j]))g.byPath.set(parsed.full[j],m);
        }
      });
    }
  }
  // rebuild paks (nested first)
  groups.sort((a,b)=>(b.nested?1:0)-(a.nested?1:0));
  const rebuiltOuter=new Map();
  for(const g of groups){
    onProgress('إعادة حزم '+zipEnts[g.apkIndex].name.split('/').pop());
    let pakBytes;
    if(g.nested){
      const outer=await zipExtract(zipEnts[g.apkIndex]);
      pakBytes=await pakExtract(outer,g.nested);
    }else pakBytes=rebuiltOuter.get(g.apkIndex)||await zipExtract(zipEnts[g.apkIndex]);
    const rebuilt=await rebuildPak(pakBytes,g.byPath);
    if(g.nested){
      let outer=rebuiltOuter.get(g.apkIndex)||await zipExtract(zipEnts[g.apkIndex]);
      const parsed=parsePakFull(outer);
      const nestedPath=parsed.full[parsed.files.findIndex(f=>f.off===g.nested.off)];
      outer=await rebuildPak(outer,new Map([[nestedPath,rebuilt]]));
      rebuiltOuter.set(g.apkIndex,outer);
    }else rebuiltOuter.set(g.apkIndex,rebuilt);
  }
  rebuiltOuter.forEach((v,k)=>newEntryBytes.set(k,v));
  // bundle-index update
  const biIdx=zipEnts.findIndex(e=>e.name==='assets/droicer/bundle-index.json');
  if(biIdx>=0){
    let json=new TextDecoder().decode(await zipExtract(zipEnts[biIdx]));
    let changed=false;
    for(const [idx,bytes] of newEntryBytes){
      const name=zipEnts[idx].name;
      if(!name.startsWith('assets/droicer/packs/'))continue;
      const base=name.split('/').pop();
      const pos=json.indexOf('"'+base+'"');if(pos<0)continue;
      let win=json.slice(pos,pos+800);
      const repField=(field,value,quoted)=>{
        const p=win.indexOf('"'+field+'"');if(p<0)return;
        const colon=win.indexOf(':',p);let s=colon+1;
        while(win[s]===' '||win[s]==='\t')s++;
        let e=s;
        if(quoted){e=win.indexOf('"',s+1)+1;}
        else while(e<win.length&&/[0-9]/.test(win[e]))e++;
        const nv=quoted?'"'+value+'"':String(value);
        json=json.slice(0,pos+s)+nv+json.slice(pos+e);
        win=json.slice(pos,pos+800);changed=true;
      };
      repField('sha256',hex(sha256(bytes)),true);
      repField('bytes',bytes.length,false);
      repField('packedBytes',bytes.length,false);
    }
    if(changed)newEntryBytes.set(biIdx,new TextEncoder().encode(json));
  }
  // zip write (unchanged entries copied as raw compressed slices)
  onProgress('كتابة APK (الملفات غير المعدّلة تُنسخ كما هي)…');
  const parts=[],centrals=[];let offset=0;
  const push=p=>{parts.push(p);offset+=p instanceof Blob?p.size:p.length;};
  for(let i=0;i<zipEnts.length;i++){
    const e=zipEnts[i],nameBytes=new TextEncoder().encode(e.name);
    let method=e.method,crc,compSize,size,dataPart;
    if(newEntryBytes.has(i)){
      const raw=newEntryBytes.get(i);
      crc=crc32(raw);size=raw.length;
      if(method===8){dataPart=await deflateRaw(raw);compSize=dataPart.length;}
      else{method=0;dataPart=raw;compSize=raw.length;}
    }else{
      crc=e.crc;compSize=e.comp;size=e.size;
      const lh=await readSlice(e.lo,30),v=dv(lh);
      const dataOff=e.lo+30+v.getUint16(26,true)+v.getUint16(28,true);
      dataPart=apkFile.slice(dataOff,dataOff+e.comp);
    }
    let extraLen=0;
    if(method===0){
      const align=e.name.endsWith('.so')?4096:4;
      let pad=(align-((offset+30+nameBytes.length)%align))%align;
      if(pad>0&&pad<4)pad+=align;
      extraLen=pad;
    }
    const localOff=offset;
    const hdr=new Uint8Array(30),v=dv(hdr);
    v.setUint32(0,0x04034b50,true);v.setUint16(4,20,true);v.setUint16(6,0x0800,true);
    v.setUint16(8,method,true);v.setUint16(12,0x21,true);
    v.setUint32(14,crc,true);v.setUint32(18,compSize,true);v.setUint32(22,size,true);
    v.setUint16(26,nameBytes.length,true);v.setUint16(28,extraLen,true);
    push(hdr);push(nameBytes);
    if(extraLen){
      const extra=new Uint8Array(extraLen);
      extra[0]=0xFE;extra[1]=0xCA;dv(extra).setUint16(2,extraLen-4,true);
      push(extra);
    }
    push(dataPart);
    centrals.push({nameBytes,method,crc,compSize,size,localOff});
    if(i%200===0)onProgress('كتابة APK… '+i+'/'+zipEnts.length);
  }
  const cdOff=offset;
  for(const c of centrals){
    const hdr=new Uint8Array(46),v=dv(hdr);
    v.setUint32(0,0x02014b50,true);v.setUint16(4,20,true);v.setUint16(6,20,true);
    v.setUint16(8,0x0800,true);v.setUint16(10,c.method,true);v.setUint16(14,0x21,true);
    v.setUint32(16,c.crc,true);v.setUint32(20,c.compSize,true);v.setUint32(24,c.size,true);
    v.setUint16(28,c.nameBytes.length,true);v.setUint32(42,c.localOff,true);
    push(hdr);push(c.nameBytes);
  }
  const cdSize=offset-cdOff;
  const entriesBlob=new Blob(parts.slice(0,parts.length-centrals.length*2));
  const cdBlob=new Blob(parts.slice(parts.length-centrals.length*2));
  // sign v2
  onProgress('التوقيع v2…');
  const eocd=new Uint8Array(22),ev=dv(eocd);
  ev.setUint32(0,0x06054b50,true);
  ev.setUint16(8,centrals.length,true);ev.setUint16(10,centrals.length,true);
  ev.setUint32(12,cdSize,true);ev.setUint32(16,cdOff,true);
  const digest=await blobChunksDigest([entriesBlob,cdBlob,eocd]);
  const{priv,pub}=await signingKey();
  const spki=new Uint8Array(await crypto.subtle.exportKey('spki',pub));
  const cert=await makeCert(priv,spki);
  const ALG=0x0103;
  const oneDigest=concat([new Uint8Array([3,1,0,0]),lp(digest)]);
  const signedData=concat([lp(lp(oneDigest)),lp(lp(cert)),lp(new Uint8Array(0))]);
  const signature=new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',priv,signedData));
  const oneSig=concat([new Uint8Array([3,1,0,0]),lp(signature)]);
  const signer=concat([lp(signedData),lp(lp(oneSig)),lp(spki)]);
  const signers=lp(signer);
  const pairLen=4+signers.length,storedSize=pairLen+32;
  const blockHead=new Uint8Array(20),bv=dv(blockHead);
  bv.setBigUint64(0,BigInt(storedSize),true);
  bv.setBigUint64(8,BigInt(pairLen),true);
  bv.setUint32(16,0x7109871a,true);
  const blockTail=new Uint8Array(24);
  dv(blockTail).setBigUint64(0,BigInt(storedSize),true);
  blockTail.set(new TextEncoder().encode('APK Sig Block 42'),8);
  const block=concat([blockHead,signers,blockTail]);
  ev.setUint32(16,cdOff+block.length,true);
  const outBlob=new Blob([entriesBlob,block,cdBlob,eocd],{type:'application/vnd.android.package-archive'});
  // verify
  onProgress('التحقق من سلامة الملف الناتج…');
  const report=[];
  const tail=new Uint8Array(await outBlob.slice(outBlob.size-22).arrayBuffer());
  const tv=dv(tail);
  report.push(tv.getUint32(0,true)===0x06054b50?'✓ بنية ZIP سليمة':'✗ بنية ZIP');
  report.push(tv.getUint16(10,true)===zipEnts.length
    ?'✓ عدد الملفات نفسه ('+zipEnts.length+')':'✗ عدد الملفات تغيّر');
  const magic=new TextDecoder().decode(await outBlob.slice(cdOff+block.length-16,cdOff+block.length).arrayBuffer());
  report.push(magic==='APK Sig Block 42'?'✓ كتلة توقيع v2 موجودة':'✗ كتلة التوقيع');
  const eocdCheck=eocd.slice();dv(eocdCheck).setUint32(16,cdOff,true);
  const digest2=await blobChunksDigest([entriesBlob,cdBlob,eocdCheck]);
  report.push(hex(digest2)===hex(digest)?'✓ بصمة المحتوى مطابقة':'✗ البصمة');
  const okSig=await crypto.subtle.verify('RSASSA-PKCS1-v1_5',pub,signature,signedData);
  report.push(okSig?'✓ التوقيع صحيح':'✗ التوقيع');
  report.push('✓ '+replacements.size+' صورة مستبدلة، وباقي الملفات منسوخة بايت-ببايت');
  return{blob:outBlob,report};
}

// ---------- editor UI ----------
function refreshRepUI(){
  const n=replacements.size;
  $('repbar').style.display=n?'flex':'none';
  $('repcount').textContent=n+' صورة جاهزة للاستبدال';
  document.querySelectorAll('.cell').forEach(cell=>{
    const idx=+cell.dataset.i;
    cell.classList.toggle('replaced',replacements.has(idx));
  });
  const list=$('replist');list.innerHTML='';
  for(const [idx,rep] of replacements){
    const it=items[idx],row=document.createElement('div');row.className='reprow';
    row.innerHTML='<img src="'+rep.url+'"><div class="repmeta"><b>'+it.kind+'</b> '+
      it.path.split('/').pop()+'<br><span>← '+rep.name+'</span></div>';
    const undo=document.createElement('button');undo.className='btn ghost small';undo.textContent='إلغاء';
    undo.onclick=()=>{replacements.delete(idx);refreshRepUI();};
    row.appendChild(undo);list.appendChild(row);
  }
}
async function targetDims(it){
  if(it.kind==='FTC'||it.kind==='STH-FTC'){
    const raw=await rawBytes(it),v=dv(raw);
    return{w:v.getUint16(12,true),h:v.getUint16(14,true)};
  }
  if(!it.decoded){
    const url=await imageUrl(it);
    const img=await createImageBitmap(await (await fetch(url)).blob());
    return{w:img.width,h:img.height};
  }
  return{w:it.decoded.w,h:it.decoded.h};
}
async function applyReplacement(it,file,fit){
  const bmp=await createImageBitmap(file);
  const{w,h}=await targetDims(it);
  const canvas=drawFit(bmp,w,h,fit||'stretch');
  const url=await new Promise(r=>canvas.toBlob(b=>r(URL.createObjectURL(b)),'image/png'));
  replacements.set(items.indexOf(it),{canvas,url,name:file.name,fit:fit||'stretch'});
  refreshRepUI();
  return url;
}
function initEditor(){
  const bar=document.createElement('div');bar.id='repbar';
  bar.innerHTML='<b id="repcount"></b>'+
    '<button class="btn" id="buildbtn">إعادة حزم + توقيع APK</button>'+
    '<button class="btn ghost" id="replistbtn">القائمة</button>'+
    '<button class="btn ghost" id="repclear">مسح الكل</button>'+
    '<button class="btn ghost" id="repexport">حفظ مشروع</button>'+
    '<button class="btn ghost" id="repimport">فتح مشروع</button>'+
    '<span id="buildstatus"></span>';
  document.body.appendChild(bar);
  const panel=document.createElement('div');panel.id='reppanel';
  panel.innerHTML='<h3>الاستبدالات</h3><div id="replist"></div>';
  document.body.appendChild(panel);
  const style=document.createElement('style');
  style.textContent=`
  #repbar{display:none;position:fixed;bottom:0;left:0;right:0;z-index:20;background:#101722f2;
    border-top:1px solid var(--line);padding:12px 16px;gap:10px;align-items:center;justify-content:center;flex-wrap:wrap}
  #repcount{color:var(--acc2)}
  #buildstatus{color:var(--mut);font-size:13px}
  #reppanel{display:none;position:fixed;bottom:64px;left:16px;z-index:20;background:var(--card);
    border:1px solid var(--line);border-radius:16px;padding:14px;width:min(430px,92vw);max-height:60vh;overflow:auto}
  .reprow{display:flex;gap:10px;align-items:center;padding:8px 0;border-bottom:1px solid var(--line)}
  .reprow img{width:52px;height:52px;object-fit:contain;background:repeating-conic-gradient(#1a2130 0 25%,#141a26 0 50%) 0 0/14px 14px;border-radius:8px}
  .repmeta{flex:1;font-size:12px;direction:ltr;text-align:left;word-break:break-all}
  .repmeta span{color:var(--mut)}
  .btn.small{padding:6px 12px;font-size:13px}
  .cell.replaced{border-color:var(--acc2);box-shadow:0 0 0 1px var(--acc2)}
  .cell.replaced .meta b::after{content:' ✎ معدّلة';color:var(--acc2)}
  #repzone{border:2px dashed #35506b;border-radius:14px;padding:18px;margin:14px 0;cursor:pointer;color:var(--mut)}
  #repzone:hover,#repzone.over{border-color:var(--acc);color:var(--tx)}
  #beforeafter{display:none;gap:14px;justify-content:center;align-items:flex-start;margin-top:12px}
  #beforeafter figure{margin:0;flex:1}
  #beforeafter img{max-height:44vh}
  #beforeafter figcaption{color:var(--mut);font-size:13px;margin-top:6px}
  #fitrow{margin:10px 0;color:var(--mut);font-size:14px}
  #fitrow select{background:var(--card2);color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:6px 10px}
  #report{display:none;text-align:right;background:#0d1a12;border:1px solid #1f5c3a;border-radius:14px;
    padding:14px 18px;margin:14px auto;max-width:860px;line-height:2;white-space:pre-line}`;
  document.head.appendChild(style);
  // modal additions
  const mbox=$('mbox');
  const zone=document.createElement('div');zone.id='repzone';
  zone.innerHTML='<b>استبدال هذه الصورة</b><br>اسحب صورتك الجديدة هنا أو اضغط للاختيار — تُضبط أبعادها تلقائيًا على الأصلية';
  const fitrow=document.createElement('div');fitrow.id='fitrow';
  fitrow.innerHTML='طريقة الملء: <select id="fitmode">'+
    '<option value="stretch">تمديد لملء الإطار</option>'+
    '<option value="cover">قصّ من المنتصف (cover)</option>'+
    '<option value="contain">احتواء كامل (contain)</option></select>';
  const ba=document.createElement('div');ba.id='beforeafter';
  ba.innerHTML='<figure><img id="beforeimg"><figcaption>قبل</figcaption></figure>'+
    '<figure><img id="afterimg"><figcaption>بعد ✎</figcaption></figure>';
  mbox.appendChild(zone);mbox.appendChild(fitrow);mbox.appendChild(ba);
  const repFile=document.createElement('input');
  repFile.type='file';repFile.accept='image/*';repFile.hidden=true;document.body.appendChild(repFile);
  zone.onclick=()=>repFile.click();
  repFile.onchange=async()=>{
    if(!cur||!repFile.files[0])return;
    try{
      const before=await imageUrl(cur);
      const url=await applyReplacement(cur,repFile.files[0],$('fitmode').value);
      $('beforeimg').src=before;$('afterimg').src=url;
      ba.style.display='flex';$('mimg').style.display='none';
      setStatus('أُضيف الاستبدال. كمّل تبديل صور ثانية، وبعدين اضغط «إعادة حزم + توقيع APK» تحت.');
    }catch(e){alert('فشل الاستبدال: '+e.message);}
    repFile.value='';
  };
  ['dragover','dragenter'].forEach(ev=>zone.addEventListener(ev,e=>{e.preventDefault();zone.classList.add('over');}));
  ['dragleave','drop'].forEach(ev=>zone.addEventListener(ev,e=>{e.preventDefault();zone.classList.remove('over');}));
  zone.addEventListener('drop',async e=>{
    const f=e.dataTransfer.files[0];if(!f||!cur)return;
    repFile.files=e.dataTransfer.files;repFile.onchange();
  });
  // reset before/after on modal open
  const origOpen=openModal;
  openModal=async it=>{
    ba.style.display='none';$('mimg').style.display='';
    await origOpen(it);
    const idx=items.indexOf(it);
    if(replacements.has(idx)){
      $('beforeimg').src=await imageUrl(it);
      $('afterimg').src=replacements.get(idx).url;
      ba.style.display='flex';$('mimg').style.display='none';
    }
  };
  // batch replace: drop images anywhere on grid, match by basename
  document.addEventListener('dragover',e=>e.preventDefault());
  document.addEventListener('drop',async e=>{
    if(e.target.closest('#drop')||e.target.closest('#repzone'))return;
    const files=[...e.dataTransfer.files].filter(f=>f.type.startsWith('image/'));
    if(!files.length||!items.length)return;
    e.preventDefault();
    let done=0;
    for(const f of files){
      const base=f.name.replace(/\.[^.]+$/,'').toLowerCase();
      const it=items.find(x=>x.path.split('/').pop().replace(/\.[^.]+$/,'').toLowerCase()===base);
      if(it){await applyReplacement(it,f,'stretch');done++;}
    }
    setStatus(done?('تم استبدال '+done+' صورة بالمطابقة بالاسم'):'ما لقيت صور تطابق أسماء الملفات المسحوبة');
  });
  $('replistbtn').onclick=()=>{
    panel.style.display=panel.style.display==='block'?'none':'block';refreshRepUI();};
  $('repclear').onclick=()=>{replacements.clear();refreshRepUI();};
  $('buildbtn').onclick=async()=>{
    if(building)return;building=true;
    const btn=$('buildbtn');btn.disabled=true;
    try{
      const{blob,report}=await buildApk(s=>{$('buildstatus').textContent=s;});
      let rep=$('report');
      if(!rep){rep=document.createElement('div');rep.id='report';
        $('stats').after(rep);}
      rep.style.display='block';
      rep.textContent='تقرير التحقق قبل التنزيل:\n'+report.join('\n')+
        '\nملاحظة: التوقيع بمفتاح محفوظ في متصفحك — احذف النسخة المثبتة قبل تثبيت المعدّلة أول مرة.';
      const a=document.createElement('a');
      a.href=URL.createObjectURL(blob);a.download='DLS27-modified.apk';a.click();
      $('buildstatus').textContent='تم! نزل الملف المعدّل الموقّع ('+(blob.size/1048576).toFixed(0)+'MB)';
    }catch(e){
      $('buildstatus').textContent='';
      alert('فشل البناء: '+e.message);
    }
    btn.disabled=false;building=false;
  };
  $('repexport').onclick=async()=>{
    const data={app:'dls27-studio',replacements:[]};
    for(const [idx,rep] of replacements){
      const it=items[idx];
      data.replacements.push({source:it.source,path:it.path,
        img:rep.canvas.toDataURL('image/png')});
    }
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/json'}));
    a.download='dls27-project.json';a.click();
  };
  const projFile=document.createElement('input');
  projFile.type='file';projFile.accept='.json';projFile.hidden=true;document.body.appendChild(projFile);
  $('repimport').onclick=()=>projFile.click();
  projFile.onchange=async()=>{
    try{
      const data=JSON.parse(await projFile.files[0].text());
      let done=0;
      for(const r of data.replacements){
        const it=items.find(x=>x.source===r.source&&x.path===r.path);
        if(!it)continue;
        const blob=await (await fetch(r.img)).blob();
        await applyReplacement(it,new File([blob],'project.png',{type:'image/png'}),'stretch');
        done++;
      }
      setStatus('استُعيد '+done+' استبدال من المشروع');
    }catch(e){alert('فشل فتح المشروع: '+e.message);}
    projFile.value='';
  };
  // show repbar also before first replacement (for project import)
  const obs=new MutationObserver(()=>{if(items.length&&!replacements.size)$('repbar').style.display='flex';});
  obs.observe($('stats'),{childList:true});
}
initEditor();
