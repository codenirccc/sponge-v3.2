#include<algorithm>
#include<chrono>
#include<cstdint>
#include<cstdio>
#include<cstdlib>
#include<cstring>
#include<immintrin.h>
#include<windows.h>
#include<bcrypt.h>
using namespace std;
namespace sponge{
constexpr size_t NK=4,Nn=32,Tg=64,MK=32,SV=128,RV=64,R=RV*32,KEYB=253956;
constexpr uint8_t MASK[NK]={0x1F,0x1F,0x0F,0x0F};
using B=__m256i;
inline B rc(uint64_t x){return _mm256_set1_epi64x((long long)x);}
inline B rr32(B x,unsigned n){n=1+(n%31);return _mm256_or_si256(_mm256_slli_epi32(x,n),_mm256_srli_epi32(x,32-n));}
inline void P(B*s){B t[SV];for(size_t i=0;i<SV;i++)t[i]=_mm256_add_epi64(s[i],s[(i+1)%SV]);for(size_t i=0;i<SV;i++){B x=_mm256_mullo_epi32(t[i],_mm256_set1_epi32((int)0x9E3779B9));x=rr32(x,(unsigned)(13+i%19));s[i]=_mm256_xor_si256(_mm256_xor_si256(x,t[(i+17)%SV]),t[(i+43)%SV]);s[i]=_mm256_xor_si256(s[i],rc(0xE227D58CDull+i));}s[64]=_mm256_xor_si256(s[64],rc(0x1505A463C7ull));}
struct S{B a[SV]{};inline void xr(const uint8_t*p,size_t n){auto b=(uint8_t*)a;for(size_t i=0;i<n;i++)b[i]^=p[i];}inline void ab(const uint8_t*p,size_t n,uint8_t d){while(n>=R){xr(p,R);P(a);p+=R;n-=R;}uint8_t b[R]={};if(n)memcpy(b,p,n);b[n]=0x80;b[R-1]^=d;xr(b,R);P(a);}inline void st(uint8_t*o,size_t n){while(n){P(a);size_t z=min(n,R);memcpy(o,a,z);o+=z;n-=z;}}};
bool keygen(uint8_t*const*k,uint8_t*mk){BCRYPT_ALG_HANDLE h=nullptr;if(BCryptOpenAlgorithmProvider(&h,BCRYPT_RNG_ALGORITHM,nullptr,0))return 0;bool ok=1;for(size_t i=0;i<NK;i++){if(!k[i]||BCryptGenRandom(h,k[i],(ULONG)KEYB,0)){ok=0;continue;}k[i][KEYB-1]&=MASK[i];}if(!mk||BCryptGenRandom(h,mk,(ULONG)MK,0))ok=0;BCryptCloseAlgorithmProvider(h,0);return ok;}
bool otp_seal(uint8_t*const*k,const uint8_t*p,uint8_t*c,size_t m){if(m>KEYB||((m)&&(!p||!c)))return 0;if(m)memcpy(c,p,m);for(size_t i=0;i<NK;i++)for(size_t j=0;j<m;j++)c[j]^=k[i][j];return 1;}
bool otp_open(uint8_t*const*k,const uint8_t*c,uint8_t*p,size_t m){if(m>KEYB||((m)&&(!p||!c)))return 0;if(m)memcpy(p,c,m);for(size_t i=NK;i--;)for(size_t j=0;j<m;j++)p[j]^=k[i][j];return 1;}
void commit(uint8_t*o,uint8_t*const*k){S s;for(size_t i=0;i<NK;i++)s.ab(k[i],KEYB,(uint8_t)(8+i));s.st(o,Tg);}
bool seal(uint8_t*const*k,const uint8_t*mk,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*p,uint8_t*c,size_t m,uint8_t*g){if(!mk||!n||!g||(z&&!a)||!otp_seal(k,p,c,m))return 0;uint8_t cm[Tg];commit(cm,k);S s;s.ab(mk,MK,1);s.ab(n,Nn,2);s.ab(a,z,3);s.ab(c,m,4);s.ab(cm,Tg,5);s.st(g,Tg);return 1;}
struct D{uint8_t n[Nn]{},mk[MK]{},g[Tg]{},cg[Tg]{};uint8_t*k[NK]{};const uint8_t*a=nullptr,*c=nullptr;uint8_t*p=nullptr;size_t z=0,m=0;S s;bool f=0,u=0;
bool s1(uint8_t*const*kk,const uint8_t*mkk,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!mkk||!na||!ga||ma>KEYB||(za&&!aa)||(ma&&(!ca||!pa)))return 0;for(size_t i=0;i<NK;i++){if(!kk[i])return 0;k[i]=kk[i];}memcpy(mk,mkk,MK);memcpy(n,na,Nn);memcpy(g,ga,Tg);a=aa;c=ca;z=za;p=pa;m=ma;f=1;u=0;if(m)memcpy(p,ca,m);return 1;}
void s2(){s=S{};}void s3(){for(size_t i=NK;i--;)for(size_t j=0;j<m;j++)p[j]^=k[i][j];}void s4(){s.ab(mk,MK,1);s.ab(n,Nn,2);s.ab(a,z,3);}void s5(){uint8_t cm[Tg];commit(cm,k);s.ab(c,m,4);s.ab(cm,Tg,5);}void s6(){s.st(cg,Tg);uint8_t d=0;for(size_t i=0;i<Tg;i++)d|=cg[i]^g[i];u=(d==0);if(!u&&p&&m)memset(p,0,m);}bool s7(){return f&&u;}
bool go(uint8_t*const*kk,const uint8_t*mkk,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!s1(kk,mkk,na,aa,za,ca,ma,ga,pa))return 0;s2();s3();s4();s5();s6();return s7();}};
bool open(uint8_t*const*k,const uint8_t*mk,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*c,size_t m,const uint8_t*g,uint8_t*p){D d;return d.go(k,mk,n,a,z,c,m,g,p);}
}
static void hx(const char*t,const uint8_t*p,size_t n){printf("%s ",t);for(size_t i=0;i<n;i++)printf("%02x",p[i]);puts("");}
static bool test(){using namespace sponge;const size_t M=64;uint8_t*k[NK],mk[MK];for(size_t i=0;i<NK;i++)k[i]=(uint8_t*)malloc(KEYB);if(!keygen(k,mk)){for(size_t i=0;i<NK;i++)free(k[i]);return 0;}uint8_t n[Nn],g[Tg],c[M],p[M],src[M];for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;for(size_t i=0;i<M;i++)src[i]=(uint8_t)i;bool b1=seal(k,mk,n,0,0,src,c,M,g)&&open(k,mk,n,0,0,c,M,g,p)&&!memcmp(p,src,M);uint8_t c2[M],p2[M];bool b2=otp_seal(k,src,c2,M)&&otp_open(k,c2,p2,M)&&!memcmp(p2,src,M);bool b3=!seal(k,mk,n,0,0,src,c,KEYB+1,g);uint8_t*bad=(uint8_t*)malloc(KEYB);memcpy(bad,k[3],KEYB);bad[0]^=1;uint8_t*kk[NK]={k[0],k[1],k[2],bad};bool b4=!open(kk,mk,n,0,0,c,M,g,p);c[0]^=1;bool b5=!open(k,mk,n,0,0,c,M,g,p);c[0]^=1;g[0]^=1;bool b6=!open(k,mk,n,0,0,c,M,g,p);bool o=b1&&b2&&b3&&b4&&b5&&b6;printf("self-test: %s\n",o?"PASS":"FAIL");for(size_t i=0;i<NK;i++)free(k[i]);free(bad);return o;}
static void bm(){using namespace sponge;const size_t M=64u*1024u,I=200;uint8_t*k[NK],mk[MK];for(size_t i=0;i<NK;i++)k[i]=(uint8_t*)malloc(KEYB);if(!keygen(k,mk)){for(size_t i=0;i<NK;i++)free(k[i]);return;}uint8_t n[Nn],g[Tg],p[M],c[M];for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;for(size_t i=0;i<M;i++)p[i]=0x11;volatile uint64_t s=0;auto a=chrono::steady_clock::now();for(size_t i=0;i<I;i++){seal(k,mk,n,0,0,p,c,M,g);s^=g[0];}auto b=chrono::steady_clock::now();double t=chrono::duration<double>(b-a).count();printf("throughput: %.1f MiB/s (sink %llu)\n",(double(M)*I/(1024.0*1024.0))/t,(unsigned long long)s);for(size_t i=0;i<NK;i++)free(k[i]);}
static void trym(){using namespace sponge;const size_t M=6;uint8_t*k[NK],mk[MK];for(size_t i=0;i<NK;i++)k[i]=(uint8_t*)malloc(KEYB);if(!keygen(k,mk)){for(size_t i=0;i<NK;i++)free(k[i]);return;}uint8_t n[Nn],g[Tg],c[M],p[M];for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const char*m="hi bob";bool r=seal(k,mk,n,0,0,(const uint8_t*)m,c,M,g)&&open(k,mk,n,0,0,c,M,g,p);printf("open: %s\nkeys: %zu layers: %zu\n",r?"PASS":"FAIL",NK,NK);hx("ct    ",c,M);hx("tag   ",g,16);printf("pt out: %.*s\n",(int)M,p);for(size_t i=0;i<NK;i++)free(k[i]);}
int main(int c,char**v){if(c>1&&!strcmp(v[1],"--try")){trym();return 0;}if(!test())return 1;bm();return 0;}
