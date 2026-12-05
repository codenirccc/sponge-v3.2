#include<algorithm>
#include<chrono>
#include<cstdint>
#include<cstdio>
#include<cstring>
#include<immintrin.h>
using namespace std;
namespace sponge{
constexpr size_t K=1024,Nn=256,Tg=1024,SV=128,RV=64,R=RV*32;
using B=__m256i;
inline B rc(uint64_t x){return _mm256_set1_epi64x((long long)x);}
inline B rol(B x,unsigned n){return _mm256_or_si256(_mm256_slli_epi64(x,n),_mm256_srli_epi64(x,64-n));}
constexpr uint64_t C[2]={0xE227D58CDull,0x1505A463C7ull};
inline void P(B*s){for(size_t i=0;i<SV;i++)s[i]=_mm256_add_epi64(s[i],s[(i+1)%SV]);s[0]=_mm256_xor_si256(s[0],rc(C[0]));s[64]=_mm256_xor_si256(s[64],rc(C[1]));}
struct S{B a[SV]{};inline void xr(const uint8_t*p,size_t n){auto b=(uint8_t*)a;for(size_t i=0;i<n;i++)b[i]^=p[i];}inline void ab(const uint8_t*p,size_t n,uint8_t d){while(n>=R){xr(p,R);P(a);p+=R;n-=R;}uint8_t b[R]={};if(n)memcpy(b,p,n);b[n]=0x80;b[R-1]^=d;xr(b,R);P(a);}inline void st(uint8_t*o,size_t n){while(n){P(a);size_t z=min(n,R);memcpy(o,a,z);o+=z;n-=z;}}inline void sx(uint8_t*o,size_t n){while(n){P(a);size_t z=min(n,R);auto b=(uint8_t*)a;for(size_t i=0;i<z;i++)o[i]^=b[i];o+=z;n-=z;}}inline void w(const uint8_t*in,uint8_t*out,size_t n,bool e){while(n){size_t z=min(n,R);auto b=(uint8_t*)a;for(size_t i=0;i<z;i++)out[i]=in[i]^b[i];for(size_t i=0;i<z;i++)b[i]^=e?out[i]:in[i];P(a);in+=z;out+=z;n-=z;}}};
void H(uint8_t*o,const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*p,size_t m){S s;s.ab(k,K,1);s.ab(n,Nn,2);s.ab(a,z,3);s.ab(p,m,4);s.st(o,Tg);}
void seal(const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*p,uint8_t*c,size_t m,uint8_t*g){S s;s.ab(k,K,1);s.ab(n,Nn,2);s.ab(a,z,3);s.w(p,c,m,1);s.st(g,Tg);}
struct D{uint8_t k[K]{},n[Nn]{},g[Tg]{},cc[Tg]{};const uint8_t*a=nullptr,*c=nullptr;uint8_t*p=nullptr;size_t z=0,m=0;S h;bool f=0,u=0;
inline bool s1(const uint8_t*ka,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!ka||!na||!ga||(za&&!aa)||(ma&&(!ca||!pa)))return 0;memcpy(k,ka,K);memcpy(n,na,Nn);memcpy(g,ga,Tg);a=aa;c=ca;z=za;p=pa;m=ma;f=1;u=0;if(m)memcpy(p,ca,m);return 1;}
inline void s2(){h=S{};}inline void s3(){h.ab(k,K,1);h.ab(n,Nn,2);h.ab(a,z,3);}inline void s4(){h.w(c,p,m,0);}inline void s5(){h.st(cc,Tg);}
inline bool s6(){uint8_t d=0;for(size_t i=0;i<Tg;i++)d|=cc[i]^g[i];return u=(d==0);}inline bool s7(){if(!f||!u){if(p&&m)memset(p,0,m);return 0;}return 1;}
inline bool go(const uint8_t*ka,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!s1(ka,na,aa,za,ca,ma,ga,pa))return 0;s2();s3();s4();s5();s6();return s7();}};
inline bool open(const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*c,size_t m,const uint8_t*g,uint8_t*p){D d;return d.go(k,n,a,z,c,m,g,p);}
}
static void hx(const char*t,const uint8_t*p,size_t n){printf("%s ",t);for(size_t i=0;i<n;i++)printf("%02x",p[i]);puts("");}
static bool test(){using namespace sponge;bool o=1;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)i;for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const uint8_t m[]={0x6f,0x6c,0x6c,0x69,0x45};uint8_t c[5],p[5];seal(k,n,0,0,m,c,5,g);o&=open(k,n,0,0,c,5,g,p)&&!memcmp(p,m,5);c[0]^=1;o&=!open(k,n,0,0,c,5,g,p);c[0]^=1;g[0]^=1;o&=!open(k,n,0,0,c,5,g,p);printf("self-test: %s\n",o?"PASS":"FAIL");return o;}
static void bm(){using namespace sponge;const size_t M=64u*1024u;const int I=1000;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)(i*7);for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;uint8_t p[M],c[M];memset(p,0x11,M);volatile uint64_t s=0;auto a=chrono::steady_clock::now();for(int i=0;i<I;i++){seal(k,n,0,0,p,c,M,g);s^=g[0];}auto b=chrono::steady_clock::now();double t=chrono::duration<double>(b-a).count();printf("throughput: %.1f MiB/s (sink %llu)\n",(double(M)*I/(1024.0*1024.0))/t,(unsigned long long)s);}
static void trym(){using namespace sponge;uint8_t k[K],n[Nn],g[Tg],c[6],p[6];for(size_t i=0;i<K;i++)k[i]=(uint8_t)i;for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const char*m="hi bob";seal(k,n,0,0,(const uint8_t*)m,c,6,g);bool r=open(k,n,0,0,c,6,g,p);printf("open: %s\n",r?"PASS":"FAIL");hx("ct    ",c,6);hx("tag   ",g,16);printf("pt out: %.*s\n",6,p);}
int main(int c,char**v){if(c>1&&!strcmp(v[1],"--try")){trym();return 0;}if(!test())return 1;bm();return 0;}
