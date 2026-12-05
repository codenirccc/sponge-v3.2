#include<algorithm>
#include<chrono>
#include<cstdint>
#include<cstdio>
#include<cstring>
#include<random>
#include<vector>
using namespace std;
namespace sponge{
constexpr size_t K=32,Nn=24,Tg=32,L=24,R=128;
inline uint64_t rl(uint64_t x,unsigned n){n=1+(n%63);return x<<n|x>>(64-n);}
constexpr uint64_t C[10]={0xE227D58CDull,0x1505A463C7ull,0x1902C78FF7ull,0x1E6CC4AE89ull,0x20EF60323Bull,0x25960FC595ull,0x28EB312B4Full,0x2B53BB1314ull,0x3001519172ull,0x31C619E2A0ull};
inline void P(uint64_t*s){for(int r=0;r<10;r++){uint64_t t[L];for(size_t i=0;i<L;i++){uint64_t x=s[i]+s[(i+1)&23];x^=rl(s[(i+3)&23],9+7*i);x*=0x9E3779B97F4A7C15ull;x^=x>>31;t[i]=rl(x,11+5*i);}for(size_t i=0;i<L;i++)s[i]=t[i]^rl(t[(i+2)&23],17)^rl(t[(i+7)&23],37);s[0]^=C[r];s[12]^=rl(C[r],31);}}
struct S{uint64_t a[L]{};inline void x(const uint8_t*p,size_t n){auto b=(uint8_t*)a;for(size_t i=0;i<n;i++)b[i]^=p[i];}inline void ab(const uint8_t*p,size_t n,uint8_t d){while(n>=R){x(p,R);P(a);p+=R;n-=R;}uint8_t b[R]={};if(n)memcpy(b,p,n);b[n]=0x80;b[R-1]^=d;x(b,R);P(a);}inline void st(uint8_t*o,size_t n){while(n){P(a);size_t k=n<R?n:R;memcpy(o,a,k);o+=k;n-=k;}}};
inline void sx(S&s,uint8_t*p,size_t n){while(n){P(s.a);size_t k=n<R?n:R;auto b=(uint8_t*)s.a;for(size_t i=0;i<k;i++)p[i]^=b[i];p+=k;n-=k;}}
void H3(uint8_t*o,const uint8_t*a,size_t x,const uint8_t*b,size_t y,const uint8_t*c,size_t z,uint8_t d){uint8_t t[32];S s;s.ab(a,x,d);if(y)s.ab(b,y,d);if(z)s.ab(c,z,d);s.st(t,32);memcpy(o,t,32);}
void Rnd(uint8_t*p,size_t n){random_device r;for(size_t i=0;i<n;i++)p[i]=(uint8_t)r();}
void kdf(const uint8_t*sec,uint8_t*k,uint8_t*nn){uint8_t b[K+Nn];S s;const uint8_t info[]="sponge v3.1";s.ab(sec,K,0x30);s.ab(info,10,0x31);s.st(b,sizeof(b));memcpy(k,b,K);memcpy(nn,b+K,Nn);}
void seal(const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*p,uint8_t*c,size_t m,uint8_t*g){S h;h.ab(k,K,1);h.ab(n,Nn,2);h.ab(a,z,3);h.ab(p,m,4);h.st(g,Tg);S e;e.ab(k,K,5);e.ab(g,Tg,6);if(m)memcpy(c,p,m);sx(e,c,m);}
struct D{uint8_t k[K]{},n[Nn]{},cc[Tg]{};const uint8_t*a=nullptr,*c=nullptr,*g=nullptr;uint8_t*p=nullptr;size_t z=0,m=0;S h,e;bool f=0,u=0;
inline bool s1(const uint8_t*ka,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!ka||!na||!ga||(za&&!aa)||(ma&&(!ca||!pa)))return 0;memcpy(k,ka,K);memcpy(n,na,Nn);a=aa;z=za;c=ca;m=ma;g=ga;p=pa;f=1;u=0;return 1;}
inline void s2(){h=S{};e=S{};}inline void s3(){h.ab(k,K,1);h.ab(n,Nn,2);h.ab(a,z,3);}inline void s4(){e.ab(k,K,5);e.ab(g,Tg,6);if(m)memcpy(p,c,m);sx(e,p,m);}inline void s5(){h.ab(p,m,4);h.st(cc,Tg);}
inline bool s6(){uint8_t d=0;for(size_t i=0;i<Tg;i++)d|=cc[i]^g[i];return u=(d==0);}inline bool s7(){if(!f||!u){if(p&&m)memset(p,0,m);return 0;}return 1;}
inline bool go(const uint8_t*ka,const uint8_t*na,const uint8_t*aa,size_t za,const uint8_t*ca,size_t ma,const uint8_t*ga,uint8_t*pa){if(!s1(ka,na,aa,za,ca,ma,ga,pa))return 0;s2();s3();s4();s5();s6();return s7();}};
inline bool open(const uint8_t*k,const uint8_t*n,const uint8_t*a,size_t z,const uint8_t*c,size_t m,const uint8_t*g,uint8_t*p){D d;return d.go(k,n,a,z,c,m,g,p);}
constexpr int Q=12289,N=512,CT=2*N*2;using Pol=int16_t[N];
inline int Md(long long x){x%=Q;if(x<0)x+=Q;return(int)x;}
void Ex(const uint8_t*sd,int*o,int n,uint8_t d){S s;s.ab(sd,32,d);uint8_t z[1024];for(int p=0;p<n;p+=512){int k=min(512,n-p);s.st(z,2*k);for(int i=0;i<k;i++)o[p+i]=((uint16_t)z[2*i]|(uint16_t)z[2*i+1]<<8)%Q;}}
void Sm(const uint8_t*sd,int*o,int n,uint8_t d){S s;s.ab(sd,32,d);uint8_t z[512];for(int p=0;p<n;p+=512){int k=min(512,n-p);s.st(z,k);for(int i=0;i<k;i++)o[p+i]=(int)(z[i]%5)-2;}}
void Mul(const Pol&a,const Pol&b,Pol&o){int32_t t[N]{};for(int i=0;i<N;i++)for(int j=0;j<N;j++){int k=i+j,v=(int)((int32_t)a[i]*b[j]%Q);if(k<N)t[k]+=v;else t[k-N]-=v;}for(int i=0;i<N;i++)o[i]=Md(t[i]);}
void W(const Pol&a,uint8_t*o){for(int i=0;i<N;i++){o[2*i]=(uint8_t)a[i];o[2*i+1]=(uint8_t)(a[i]>>8);}}
void Ld(const uint8_t*p,Pol&a){for(int i=0;i<N;i++)a[i]=(uint16_t)(p[2*i]|(uint16_t)p[2*i+1]<<8)%Q;}
struct KS{uint8_t sd[32]{};Pol s{},t{};};struct KP{uint8_t sd[32]{};Pol t{};};
void KG(KP&p,KS&k){Rnd(k.sd,32);memcpy(p.sd,k.sd,32);int a[N],s[N],e[N];Ex(k.sd,a,N,0x20);Sm(k.sd,s,N,0x21);Sm(k.sd,e,N,0x22);for(int i=0;i<N;i++)k.s[i]=s[i];Pol A{},Z{};for(int i=0;i<N;i++)A[i]=a[i];Mul(A,k.s,Z);for(int i=0;i<N;i++){p.t[i]=Md(Z[i]+e[i]);k.t[i]=p.t[i];}}
void Re(const uint8_t*m,int*r,int*e1,int*e2){uint8_t h[32];H3(h,m,32,nullptr,0,nullptr,0,0x23);Sm(h,r,N,0x24);Sm(h,e1,N,0x25);Sm(h,e2,N,0x26);}
void Enc(uint8_t ct[CT],uint8_t out[32],const KP&p){uint8_t m[32];Rnd(m,32);int r[N],e1[N],e2[N],a[N];Re(m,r,e1,e2);Ex(p.sd,a,N,0x20);Pol A{},R{},E{},U{},Z{},V{};for(int i=0;i<N;i++){A[i]=a[i];R[i]=r[i];E[i]=e1[i];}Mul(A,R,U);Mul(p.t,R,Z);for(int i=0;i<N;i++){U[i]=Md(U[i]+E[i]);int j=i>>1,b=(m[j>>3]>>(j&7))&1;V[i]=Md(Z[i]+e2[i]+b*(Q/2));}W(U,ct);W(V,ct+2*N);S s;s.ab(m,32,0x27);s.ab(ct,CT,0x28);s.st(out,32);}
void Dec(uint8_t out[32],const uint8_t ct[CT],const KS&k){Pol U{},V{},Z{};Ld(ct,U);Ld(ct+2*N,V);Mul(k.s,U,Z);uint8_t m[32]{};for(int i=0;i<N;i++){int x=Md(V[i]-Z[i]);if(x>Q/2)x-=Q;int y=x<0?-x:x;if(y>Q/4){int j=i>>1;m[j>>3]|=(uint8_t)(1u<<(j&7));}}int r[N],e1[N],e2[N],a[N];Re(m,r,e1,e2);Ex(k.sd,a,N,0x20);Pol A{},R{},E{},U2{},Z2{},V2{};for(int i=0;i<N;i++){A[i]=a[i];R[i]=r[i];E[i]=e1[i];}Mul(A,R,U2);Mul(k.t,R,Z2);uint8_t c2[CT];for(int i=0;i<N;i++){U2[i]=Md(U2[i]+E[i]);int j=i>>1,b=(m[j>>3]>>(j&7))&1;V2[i]=Md(Z2[i]+e2[i]+b*(Q/2));}W(U2,c2);W(V2,c2+2*N);uint8_t d=0;for(int i=0;i<CT;i++)d|=c2[i]^ct[i];S s;if(d){s.ab(k.sd,32,0x29);s.ab(ct,CT,0x2A);}else{s.ab(m,32,0x27);s.ab(ct,CT,0x28);}s.st(out,32);}
constexpr int CH=15,CN=67,LL=16,SGL=CN*32+4*32+1;
struct SS{uint8_t sd[32]{};uint8_t tr[5][LL][32]{};int ix=0;};struct SP{uint8_t sd[32]{};uint8_t rt[32]{};};
void LS(uint8_t*o,const uint8_t*sd,int leaf){S s;uint8_t b[1]={(uint8_t)leaf};s.ab(sd,32,0x40);s.ab(b,1,0x41);s.st(o,CN*32);}
void Ch(uint8_t*o,const uint8_t*in,int n,const uint8_t*sd,int ad){memcpy(o,in,32);uint8_t b[2]={(uint8_t)ad,(uint8_t)(ad>>8)};for(int j=0;j<n;j++){uint8_t z[32];H3(z,sd,32,b,2,o,32,0x50);memcpy(o,z,32);}}
void LP(uint8_t*o,const uint8_t*sd,int leaf){uint8_t sk[CN*32],x[CN*32];LS(sk,sd,leaf);for(int j=0;j<CN;j++)Ch(x+j*32,sk+j*32,CH,sd,leaf*CN+j);H3(o,x,CN*32,nullptr,0,nullptr,0,0x60);}
void SG(SS&k,SP&p){Rnd(k.sd,32);memcpy(p.sd,k.sd,32);for(int i=0;i<LL;i++)LP(k.tr[0][i],k.sd,i);for(int d=0;d<4;d++)for(int i=0;i<(LL>>d);i+=2)H3(k.tr[d+1][i/2],k.tr[d][i],32,k.tr[d][i+1],32,nullptr,0,(uint8_t)(0x70+d));memcpy(p.rt,k.tr[4][0],32);k.ix=0;}
void Nb(uint8_t*n,const uint8_t*h){int sm=0;for(int i=0;i<32;i++){n[2*i]=(uint8_t)(h[i]>>4);n[2*i+1]=(uint8_t)(h[i]&15);sm+=15-n[2*i]+15-n[2*i+1];}for(int i=0;i<3;i++){n[66-i]=(uint8_t)(sm&15);sm>>=4;}}
void SGn(uint8_t*sg,SS&k,const uint8_t*m,size_t z){if(k.ix>=LL)return;uint8_t h[32],n[CN],sk[CN*32];H3(h,m,z,nullptr,0,nullptr,0,0x80);Nb(n,h);LS(sk,k.sd,k.ix);for(int j=0;j<CN;j++)Ch(sg+j*32,sk+j*32,n[j],k.sd,k.ix*CN+j);int x=k.ix;for(int d=0;d<4;d++){memcpy(sg+CN*32+d*32,k.tr[d][x^1],32);x>>=1;}sg[SGL-1]=(uint8_t)k.ix;k.ix++;}
bool VF(const SP&p,const uint8_t*m,size_t z,const uint8_t*sg){int ix=sg[SGL-1];if(ix>=LL)return 0;uint8_t h[32],n[CN],x[CN*32],pk[32];H3(h,m,z,nullptr,0,nullptr,0,0x80);Nb(n,h);for(int j=0;j<CN;j++)Ch(x+j*32,sg+j*32,CH-n[j],p.sd,ix*CN+j);H3(pk,x,CN*32,nullptr,0,nullptr,0,0x60);for(int d=0;d<4;d++){uint8_t b[32];memcpy(b,sg+CN*32+d*32,32);if(ix&1)H3(pk,b,32,pk,32,nullptr,0,(uint8_t)(0x70+d));else H3(pk,pk,32,b,32,nullptr,0,(uint8_t)(0x70+d));ix>>=1;}return !memcmp(pk,p.rt,32);}
}
static void hx(const char*t,const uint8_t*p,size_t n){printf("%s ",t);for(size_t i=0;i<n;i++)printf("%02x",p[i]);puts("");}
static void vec(){using namespace sponge;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)i;for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const char*m="olliE";size_t z=5;uint8_t c[5],p[5];seal(k,n,0,0,(const uint8_t*)m,c,z,g);hx("key   ",k,K);hx("nonce ",n,Nn);hx("pt    ",(const uint8_t*)m,z);hx("ct    ",c,z);hx("tag   ",g,Tg);if(!open(k,n,0,0,c,z,g,p))puts("KAT FAILED");}
static void bm(){using namespace sponge;const size_t M=64u*1024u;const int I=200;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)(i*7);for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;uint8_t p[M],c[M];memset(p,0x11,M);volatile uint64_t s=0;auto a=chrono::steady_clock::now();for(int i=0;i<I;i++){seal(k,n,0,0,p,c,M,g);s^=g[0];}auto b=chrono::steady_clock::now();double t=chrono::duration<double>(b-a).count();printf("throughput: %.1f MiB/s (sink %llu)\n",(double(M)*I/(1024.0*1024.0))/t,(unsigned long long)s);}
static void trym(){using namespace sponge;uint8_t sec[K];for(size_t i=0;i<K;i++)sec[i]=(uint8_t)i;uint8_t k[K],nn[Nn],ct[6],g[Tg],pt[6];kdf(sec,k,nn);const char*m="hi bob";seal(k,nn,0,0,(const uint8_t*)m,ct,6,g);bool r=open(k,nn,0,0,ct,6,g,pt);printf("open: %s\n",r?"PASS":"FAIL");hx("ct    ",ct,6);hx("tag   ",g,Tg);printf("pt out: %.*s\n",6,pt);}
static bool test(){using namespace sponge;bool o=1;uint8_t k[K],n[Nn],g[Tg];for(size_t i=0;i<K;i++)k[i]=(uint8_t)i;for(size_t i=0;i<Nn;i++)n[i]=(uint8_t)i;const uint8_t m[]={0x6f,0x6c,0x6c,0x69,0x45},ec[5]={0x2f,0x87,0xcc,0x54,0x3a},et[Tg]={0xfe,0xb1,0x43,0x21,0x94,0x9f,0x6f,0xb8,0x60,0x61,0xf3,0xdc,0x52,0xae,0x48,0xbe,0x06,0x6e,0x44,0xd3,0x69,0xf4,0xd2,0x44,0xe7,0x02,0x48,0x3f,0x5a,0x37,0x38,0x27};uint8_t c[5],p[5];seal(k,n,0,0,m,c,5,g);o&=!memcmp(c,ec,5)&&!memcmp(g,et,Tg);o&=open(k,n,0,0,c,5,g,p)&&!memcmp(p,m,5);c[0]^=1;o&=!open(k,n,0,0,c,5,g,p);c[0]^=1;g[0]^=1;o&=!open(k,n,0,0,c,5,g,p);g[0]^=1;KP pk;KS sk;KG(pk,sk);uint8_t kc[CT],K1[32],K2[32];Enc(kc,K1,pk);Dec(K2,kc,sk);o&=!memcmp(K1,K2,32);kc[0]^=1;Dec(K2,kc,sk);o&=memcmp(K1,K2,32);kc[0]^=1;SS ss;SP spu;SG(ss,spu);uint8_t sg[SGL];const char*msg="hi bob";SGn(sg,ss,(const uint8_t*)msg,6);o&=VF(spu,(const uint8_t*)msg,6,sg);sg[0]^=1;o&=!VF(spu,(const uint8_t*)msg,6,sg);printf("self-test: %s\n",o?"PASS":"FAIL");return o;}
int main(int c,char**v){if(c>1&&!strcmp(v[1],"--vector")){vec();return 0;}if(c>1&&!strcmp(v[1],"--try")){trym();return 0;}if(!test())return 1;bm();return 0;}
