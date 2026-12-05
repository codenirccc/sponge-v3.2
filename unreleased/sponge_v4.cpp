#include<algorithm>
#include<cstdint>
#include<cstdio>
#include<cstring>
#include<chrono>
using namespace std;
namespace sponge{
constexpr size_t K=32,Nn=16,Tg=16,L=8,R=32;
constexpr int STAGES=48,LAYERS=45;
inline uint64_t rl(uint64_t x,unsigned n){n=1+(n%63);return x<<n|x>>(64-n);}
constexpr uint64_t C[4]={0xE227D58CDull,0x1505A463C7ull,0x1902C78FF7ull,0x1E6CC4AE89ull};
inline void P(uint64_t*s){for(int r=0;r<4;r++){uint64_t t[L];for(size_t i=0;i<L;i++){uint64_t x=s[i]+s[(i+1)&7];x^=rl(s[(i+3)&7],9+7*i);x^=x>>29;t[i]=rl(x,11+5*i);}for(size_t i=0;i<L;i++)s[i]=t[i]^rl(t[(i+2)&7],17)^rl(t[(i+5)&7],37);s[0]^=C[r];s[4]^=rl(C[r],31);}}
struct S{uint64_t a[L]{};inline void x(const uint8_t*p,size_t n){auto b=(uint8_t*)a;for(size_t i=0;i<n;i++)b[i]^=p[i];}inline void ab(const uint8_t*p,size_t n,uint8_t d){while(n>=R){x(p,R);P(a);p+=R;n-=R;}uint8_t b[R]={};if(n)memcpy(b,p,n);b[n]=0x80;b[R-1]^=d;x(b,R);P(a);}inline void st(uint8_t*o,size_t n){while(n){P(a);size_t k=n<R?n:R;memcpy(o,a,k);o+=k;n-=k;}}};
inline void H(uint8_t*o,const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*p,size_t m){S s;s.ab(k,K,1);s.ab(n,Nn,2);s.ab(a,z,3);s.ab(p,m,4);s.st(o,Tg);}
inline void sub(uint8_t*o,const uint8_t*k,const uint8_t*g){S s;s.ab(k,K,5);s.ab(g,Tg,6);s.st(o,LAYERS*16);}
inline void lay(uint8_t*p,size_t n,const uint8_t*k){for(size_t j=0;j<n;){size_t e=min((size_t)16,n-j);for(size_t l=0;l<e;l++)p[j+l]^=k[l];j+=e;}}
void seal(const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*p,uint8_t*c,size_t m,uint8_t*g){H(g,k,n,a,z,p,m);uint8_t sb[LAYERS*16];sub(sb,k,g);if(m)memcpy(c,p,m);for(int i=0;i<LAYERS;i++)lay(c,m,sb+i*16);}
struct D{uint8_t k[K]{},n[Nn]{},g[Tg]{},sb[LAYERS*16]{},cg[Tg]{};const uint8_t*a=nullptr;uint8_t*p=nullptr;size_t z=0,m=0;bool f=0,u=0;
inline bool s1(const uint8_t*ka,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!ka||!na||!ga||(za&&!aa)||(ma&&(!ca||!pa)))return 0;memcpy(k,ka,K);memcpy(n,na,Nn);memcpy(g,ga,Tg);a=aa;z=za;p=pa;m=ma;f=1;u=0;if(m)memcpy(p,ca,m);return 1;}
inline void s2(){}inline void s3(){sub(sb,k,g);}
inline void fin(){H(cg,k,n,a,z,p,m);uint8_t d=0;for(size_t j=0;j<Tg;j++)d|=cg[j]^g[j];u=(d==0);if(!u&&p&&m)memset(p,0,m);}
inline void st(int i){lay(p,m,sb+(STAGES-i)*16);if(i==STAGES)fin();}
inline bool go(const uint8_t*ka,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!s1(ka,na,aa,za,ca,ma,ga,pa))return 0;s2();s3();for(int i=4;i<=STAGES;i++)st(i);return u;}};
inline bool open(const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*c,size_t m,const uint8_t*g,uint8_t*p){D d;return d.go(k,n,a,z,c,m,g,p);}
}
static void hx(const char*t,const uint8_t*p,size_t n){printf("%s ",t);for(size_t i=0;i<n;i++)printf("%02x",p[i]);puts("");}
static void vec(){using namespace sponge;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)i;for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const char*m="olliE";size_t z=5;uint8_t c[5],p[5];seal(k,n,0,0,(const uint8_t*)m,c,z,g);hx("key   ",k,K);hx("nonce ",n,Nn);hx("pt    ",(const uint8_t*)m,z);hx("ct    ",c,z);hx("tag   ",g,Tg);if(!open(k,n,0,0,c,z,g,p))puts("KAT FAILED");}
static void bm(){using namespace sponge;const size_t M=64u*1024u;const int I=2000;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)(i*7);for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;uint8_t p[M],c[M];memset(p,0x11,M);volatile uint64_t s=0;auto a=chrono::steady_clock::now();for(int i=0;i<I;i++){seal(k,n,0,0,p,c,M,g);s^=g[0];}auto b=chrono::steady_clock::now();double t=chrono::duration<double>(b-a).count();printf("throughput: %.1f MiB/s (sink %llu)\n",(double(M)*I/(1024.0*1024.0))/t,(unsigned long long)s);}
static void trym(){using namespace sponge;uint8_t k[K],n[Nn],g[Tg],c[6],p[6];for(size_t i=0;i<K;i++)k[i]=(uint8_t)i;for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const char*m="hi bob";seal(k,n,0,0,(const uint8_t*)m,c,6,g);bool r=open(k,n,0,0,c,6,g,p);printf("stages: %d\nopen: %s\n",sponge::STAGES,r?"PASS":"FAIL");hx("ct    ",c,6);hx("tag   ",g,Tg);printf("pt out: %.*s\n",6,p);}
static bool test(){using namespace sponge;bool o=1;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)i;for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const uint8_t m[]={0x6f,0x6c,0x6c,0x69,0x45},ec[5]={0x98,0x8b,0xf4,0xd9,0x57},et[Tg]={0x5a,0x78,0xb5,0x55,0xce,0xcd,0x3a,0x03,0xbb,0xe7,0xf4,0x99,0xe1,0xbb,0x7f,0xdf};uint8_t c[5],p[5];seal(k,n,0,0,m,c,5,g);o&=!memcmp(c,ec,5)&&!memcmp(g,et,Tg);o&=open(k,n,0,0,c,5,g,p)&&!memcmp(p,m,5);D d;o&=d.s1(k,n,0,0,c,5,g,p);d.s2();d.s3();for(int i=4;i<STAGES;i++)d.st(i);o&=memcmp(p,m,5);c[0]^=1;o&=!open(k,n,0,0,c,5,g,p);c[0]^=1;g[0]^=1;o&=!open(k,n,0,0,c,5,g,p);g[0]^=1;uint8_t c2[5],g2[Tg];seal(k,n,0,0,m,c2,5,g2);o&=!memcmp(c,c2,5)&&!memcmp(g,g2,Tg);printf("self-test: %s\n",o?"PASS":"FAIL");return o;}
int main(int c,char**v){if(c>1&&!strcmp(v[1],"--vector")){vec();return 0;}if(c>1&&!strcmp(v[1],"--try")){trym();return 0;}if(!test())return 1;bm();return 0;}
