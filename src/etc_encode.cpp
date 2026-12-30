#include <climits>
#include "etc_encode.h"
#include <cstring>
#include <cmath>
#include <algorithm>

static const int kMod[8][2]={{2,8},{5,17},{9,29},{13,42},{18,60},{24,80},{33,106},{47,183}};
static const int kAlphaMod[16][8]={
 {-3,-6,-9,-15,2,5,8,14},{-3,-7,-10,-13,2,6,9,12},{-2,-5,-8,-13,1,4,7,12},
 {-2,-4,-6,-13,1,3,5,12},{-3,-6,-8,-12,2,5,7,11},{-3,-7,-9,-11,2,6,8,10},
 {-4,-7,-8,-11,3,6,7,10},{-3,-5,-8,-11,2,4,7,10},{-2,-6,-8,-10,1,5,7,9},
 {-2,-5,-8,-10,1,4,7,9},{-2,-4,-8,-10,1,3,7,9},{-2,-5,-7,-10,1,4,6,9},
 {-3,-4,-7,-10,2,3,6,9},{-1,-2,-3,-10,0,1,2,9},{-4,-6,-8,-9,3,5,7,8},
 {-3,-5,-7,-9,2,4,6,8}};
static int clamp255(int v){return v<0?0:v>255?255:v;}

// pixel index order in block: index i corresponds to (x=i/4? ) per decoder WriteOrder:
// decoder iterates i 0..15, writes to out[WriteOrder[i]], WriteOrder={0,4,8,12,1,5,...}
// so i = x*4+y where out index = y*4+x. Subblock table indexed by i:
// flip=0: i<8 => x<2 (left half); flip=1: pattern rows.
static int subblockOf(int flip,int x,int y){
    if(flip==0) return x<2?0:1;
    return y<2?0:1;
}

struct BlockCand{
    long err=LONG_MAX;
    uint8_t data[8]={};
};

static void encodeRgbBlock(const uint8_t px[16][4], uint8_t out[8]){
    BlockCand best;
    // try flip 0/1, individual (4-bit) and differential (5-bit) modes
    for(int flip=0;flip<2;flip++){
        // gather subblock pixels
        int idx[2][8], cnt[2]={0,0};
        for(int y=0;y<4;y++)for(int x=0;x<4;x++){
            int s=subblockOf(flip,x,y);
            idx[s][cnt[s]++]=y*4+x;
        }
        for(int diff=0;diff<2;diff++){
            // base colors from averages
            int base[2][3];
            for(int s=0;s<2;s++){
                long sum[3]={0,0,0}; long wsum=0;
                for(int i=0;i<cnt[s];i++){ long wgt=px[idx[s][i]][3]+1; wsum+=wgt; for(int c=0;c<3;c++)sum[c]+=px[idx[s][i]][c]*wgt; }
                for(int c=0;c<3;c++)base[s][c]=(int)(sum[c]/std::max(1L,wsum));
            }
            // quantize
            int q[2][3]; bool ok=true;
            if(diff){
                // 5-bit base0, 3-bit signed delta
                for(int c=0;c<3;c++){
                    int b0=(base[0][c]>>3)&31;
                    int d=(int)lround((base[1][c]-base[0][c])/8.0);
                    if(d<-4||d>3){ ok=false; break; }
                    q[0][c]=b0; q[1][c]=d;
                }
                if(!ok) continue;
            }else{
                for(int s=0;s<2;s++)for(int c=0;c<3;c++)q[s][c]=(base[s][c]>>4)&15;
            }
            int recon[2][3];
            if(diff){
                for(int c=0;c<3;c++){
                    recon[0][c]=(q[0][c]<<3)|(q[0][c]>>2);
                    int b1=q[0][c]+q[1][c];
                    recon[1][c]=(b1<<3)|(b1>>2);
                }
            }else{
                for(int s=0;s<2;s++)for(int c=0;c<3;c++)recon[s][c]=(q[s][c]<<4)|q[s][c];
            }
            // table search per subblock
            int table[2]; long subErr[2]; int pixIdx[16];
            for(int s=0;s<2;s++){
                long bestE=LONG_MAX; int bestT=0; int bestIdx[8]={};
                for(int t=0;t<8;t++){
                    long e=0; int curIdx[8];
                    const int mods[4]={kMod[t][0],kMod[t][1],-kMod[t][0],-kMod[t][1]};
                    // index bits: msb = sign, lsb = magnitude select (decoder: m=mod[j], sign=k)
                    for(int i=0;i<cnt[s];i++){
                        const uint8_t* p=px[idx[s][i]];
                        long be=LONG_MAX; int bi=0;
                        for(int m=0;m<4;m++){
                            long ee=0;
                            for(int c=0;c<3;c++){ long d=(long)p[c]-clamp255(recon[s][c]+mods[m]); ee+=d*d*(p[3]+1)/256; }
                            if(ee<be){be=ee;bi=m;}
                        }
                        curIdx[i]=bi; e+=be;
                    }
                    if(e<bestE){bestE=e;bestT=t;memcpy(bestIdx,curIdx,sizeof(curIdx));}
                }
                table[s]=bestT; subErr[s]=bestE;
                for(int i=0;i<cnt[s];i++)pixIdx[idx[s][i]]=bestIdx[i];
            }
            long err=subErr[0]+subErr[1];
            if(err<best.err){
                best.err=err;
                uint8_t d[8]={};
                if(diff){
                    for(int c=0;c<3;c++) d[c]=(uint8_t)((q[0][c]<<3)|(q[1][c]&7));
                }else{
                    for(int c=0;c<3;c++) d[c]=(uint8_t)((q[0][c]<<4)|q[1][c]);
                }
                d[3]=(uint8_t)((table[0]<<5)|(table[1]<<2)|(diff<<1)|flip);
                // pixel index bits: i=x*4+y order; msb plane data[4..5], lsb data[6..7], bit (15-i)
                uint16_t msb=0,lsb=0;
                for(int y=0;y<4;y++)for(int x=0;x<4;x++){
                    int i=x*4+y;
                    int pi=pixIdx[y*4+x]; // 0:+a 1:+b 2:-a 3:-b
                    int sign=(pi>=2)?1:0;
                    int mag=(pi&1)?1:0;
                    if(sign) msb|=(1<<(15-i));
                    if(mag) lsb|=(1<<(15-i));
                }
                d[4]=(uint8_t)(msb>>8); d[5]=(uint8_t)msb;
                d[6]=(uint8_t)(lsb>>8); d[7]=(uint8_t)lsb;
                memcpy(best.data,d,8);
            }
        }
    }
    memcpy(out,best.data,8);
}

static void encodeAlphaBlock(const uint8_t px[16][4], uint8_t out[8]){
    // EAC alpha: base(8) multiplier(4) table(4) indices 3bit*16
    long sum=0; for(int i=0;i<16;i++)sum+=px[i][3];
    int avg=(int)(sum/16);
    long bestErr=LONG_MAX; uint8_t best[8]={};
    for(int baseDelta=-24;baseDelta<=24;baseDelta+=2){
        int base=clamp255(avg+baseDelta);
        for(int mult=0;mult<16;mult++){
            for(int table=0;table<16;table++){
                long err=0; int idx[16];
                for(int i=0;i<16;i++){
                    long be=LONG_MAX; int bi=0;
                    for(int m=0;m<8;m++){
                        int v=clamp255(base + kAlphaMod[table][m]*mult);
                        long d=(long)px[i][3]-v; long e=d*d;
                        if(e<be){be=e;bi=m;}
                    }
                    idx[i]=bi; err+=be;
                }
                if(err<bestErr){
                    bestErr=err;
                    best[0]=(uint8_t)base;
                    best[1]=(uint8_t)((mult<<4)|table);
                    // indices in i=x*4+y order, 3 bits each, big-endian bitstream from byte2
                    uint64_t bits=0;
                    for(int x=0;x<4;x++)for(int y=0;y<4;y++){
                        int i=x*4+y;
                        bits=(bits<<3)|(uint64_t)idx[y*4+x];
                        (void)i;
                    }
                    for(int i=0;i<6;i++) best[2+i]=(uint8_t)(bits>>(40-8*i));
                }
            }
        }
    }
    memcpy(out,best,8);
}

static void gather(const uint8_t* rgba,int w,int h,int bx,int by,uint8_t px[16][4]){
    for(int y=0;y<4;y++)for(int x=0;x<4;x++){
        int sx=std::min(bx*4+x,w-1), sy=std::min(by*4+y,h-1);
        memcpy(px[y*4+x],rgba+((size_t)sy*w+sx)*4,4);
    }
}
std::vector<uint8_t> encodeEtc2Rgb(const uint8_t* rgba,int w,int h){
    int bw=(w+3)/4,bh=(h+3)/4;
    std::vector<uint8_t> out((size_t)bw*bh*8);
    for(int by=0;by<bh;by++)for(int bx=0;bx<bw;bx++){
        uint8_t px[16][4]; gather(rgba,w,h,bx,by,px);
        encodeRgbBlock(px,&out[((size_t)by*bw+bx)*8]);
    }
    return out;
}
std::vector<uint8_t> encodeEtc2Rgba(const uint8_t* rgba,int w,int h){
    int bw=(w+3)/4,bh=(h+3)/4;
    std::vector<uint8_t> out((size_t)bw*bh*16);
    for(int by=0;by<bh;by++)for(int bx=0;bx<bw;bx++){
        uint8_t px[16][4]; gather(rgba,w,h,bx,by,px);
        // transparent pixels: borrow rgb from opaque neighbours to avoid colour bleed
        long sr=0,sg=0,sb=0; int n=0;
        for(int i=0;i<16;i++) if(px[i][3]>16){ sr+=px[i][0]; sg+=px[i][1]; sb+=px[i][2]; n++; }
        if(n) for(int i=0;i<16;i++) if(px[i][3]<=16){ px[i][0]=sr/n; px[i][1]=sg/n; px[i][2]=sb/n; }
        uint8_t* dst=&out[((size_t)by*bw+bx)*16];
        encodeAlphaBlock(px,dst);
        encodeRgbBlock(px,dst+8);
    }
    return out;
}
